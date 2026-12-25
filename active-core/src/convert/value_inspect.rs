//! Path-based value inspection (TOOLING INSPECT.001-005).
//!
//! Given an evaluated tree, report one path's value (redacted), kind,
//! taint, size, content-addressed identity, schema contract, and
//! dependency provenance. Secrets never leave this module as material:
//! values render through the canonical redacting JSON mapping, and a
//! secret cone is reported as `"***SECRET***"` with `tainted: true`.

use serde_json::{json, Value as JsonValue};

use crate::ir::{Module, Node, SchemaField, Value};
use crate::secret::{SecretProfile, MARKER};
use crate::types::ActiveType;

/// Inspect one dotted/index path of an evaluated document.
///
/// Runtime environment values are not visible to this wrapper. It does
/// recover computed out-of-tree secrets by re-evaluating the module
/// hermetically for seeds; a document that reads the host environment
/// should use [`inspect_path_with_profile_env`] with the evaluator's
/// seeds and environment.
pub fn inspect_path(module: &Module, root: &Value, path: &str) -> Result<JsonValue, String> {
    inspect_path_with_profile(module, root, path, None)
}

/// Inspect with an explicit profile override (the engine's `--profile`
/// selection). Taint must follow the profile that produced the tree.
///
/// Hermetic seeds only; see [`inspect_path`].
pub fn inspect_path_with_profile(
    module: &Module,
    root: &Value,
    path: &str,
    override_profile: Option<&str>,
) -> Result<JsonValue, String> {
    inspect_path_with_profile_capabilities(
        module,
        root,
        path,
        override_profile,
        crate::CapabilitySet::all(),
    )
}

/// L-P35 review M6: inspection under an explicit held authority set.
pub fn inspect_path_with_profile_capabilities(
    module: &Module,
    root: &Value,
    path: &str,
    override_profile: Option<&str>,
    capabilities: crate::CapabilitySet,
) -> Result<JsonValue, String> {
    // Only a `secret(...)` node can bind a value outside the tree; a
    // document without one needs no seed pass. When one exists, recover
    // the seeds hermetically under the shipped default budget (a
    // document that evaluates within it still inspects) and fail closed
    // if that is impossible: an unseeded report could return raw
    // material.
    let has_secret = module
        .arena
        .iter()
        .any(|node| matches!(node, crate::ir::Node::Secret { .. }));
    let seeds = if has_secret {
        let mut engine = crate::eval::Engine::hermetic();
        engine.capabilities = capabilities;
        engine.profile_override = override_profile.map(str::to_string);
        engine
            .evaluate_with_seeds(module)
            .map(|(_, _, seeds)| seeds)
            .map_err(|error| {
                format!(
                    "cannot recover runtime secret seeds ({error}); \
                     use inspect_path_with_profile_env with the evaluator seeds"
                )
            })?
    } else {
        crate::secret::SecretRedactor::new()
    };
    inspect_path_with_profile_env(module, root, path, override_profile, None, Some(&seeds))
}

/// Inspect with the environment snapshot and runtime secret seeds that
/// produced the tree. A secret copied through a `let` binding or a lazy
/// host lookup has no authored literal in the profile, so the evaluator
/// seeds are required for the report to stay redacted.
pub fn inspect_path_with_profile_env(
    module: &Module,
    root: &Value,
    path: &str,
    override_profile: Option<&str>,
    env: Option<&std::collections::HashMap<String, String>>,
    seeds: Option<&crate::secret::SecretRedactor>,
) -> Result<JsonValue, String> {
    // Build the profile first: the request path itself is display text
    // and may contain a material key, including in an error message.
    let profile = SecretProfile::with_context(module, override_profile, env, seeds);
    profile.begin_redaction_pass();
    let shown_path = profile.redact_path(path);
    let cone = crate::convert::project_path(root, path).map_err(|why| {
        let why = profile.redact_authored_text(&why).unwrap_or(why);
        format!("cannot inspect `{shown_path}`: {why}")
    })?;
    // Runtime secrets live in the evaluated tree, not in the profile's
    // authored literals; seed both so a copy in any inspected value is
    // redacted.
    let redactor = crate::convert::redactor_with_runtime_secrets(&profile, root);
    let kind = kind_name(cone);
    // A media type sourced from material (an env lookup used as a
    // secret locator) is not publishable, even when the blob's data is
    // public; the identity is material as a whole. A path-material blob
    // (a profile selection) is material for the same reason.
    let path_material = profile.path_is_secret(path);
    let media_secret = path_material
        || matches!(
            profile.path_node(path).and_then(|id| module.get(id)),
            Some(Node::ContentAddressed { media_type, .. }) if profile.node_is_secret(*media_type)
        );
    // A value used as a secret locator (or built from one) carries no
    // `Value::Secret` marker, so taint is structural. Render with the
    // profile's path map, then sweep authored literals out of any
    // string that embedded one.
    // Payload materiality is memoized by content hash across the cone
    // and the identity block, so an aliased blob is scanned once.
    let mut blob_material: std::collections::HashMap<[u8; 32], bool> =
        std::collections::HashMap::new();
    let (mut value, marked) = render_cone(&profile, &redactor, &mut blob_material, path, cone);
    let redacted = redactor.redact(&mut value);
    let tainted =
        profile.path_is_secret(path) || contains_secret(cone) || redacted || marked || media_secret;
    // Size of the REDACTED rendering (the bytes a consumer actually
    // receives). Secret payloads therefore report the marker length,
    // never the material's length.
    let size = serde_json::to_string(&value)
        .map(|text| text.len())
        .unwrap_or(0);
    let mut dependencies: Vec<String> = crate::graph::resolve_key(module, path)
        .map(|id| crate::graph::why_paths(module, id))
        .unwrap_or_default()
        .into_iter()
        // Internal arena labels (`nodeN`) are noise for a consumer;
        // only named paths answer "where did this come from". A real
        // key such as `node_id` is not an internal label.
        .filter(|label| !is_internal_label(module, label))
        // A label is a value path: redact its key segments like any
        // other path copy.
        .map(|label| profile.redact_path(&label))
        .collect();
    dependencies.dedup();
    let mut report = json!({
        "version": 2,
        "path": profile.redact_path(path),
        "kind": kind,
        "tainted": tainted,
        "value": value,
        "size_bytes": size,
        "dependencies": dependencies,
    });
    if let Some(schema) = schema_for_path(module, &profile, path) {
        report["schema"] = schema;
    }
    if let Some(root) = module.schema {
        if let Some(Node::SchemaTable { meta, .. }) = module.get(root) {
            if meta.version.is_some() || meta.min_reader.is_some() || meta.min_writer.is_some() {
                let redact_meta = |value: &Option<String>| {
                    value.as_ref().map(|text| {
                        profile
                            .redact_authored_text(text)
                            .unwrap_or_else(|| text.clone())
                    })
                };
                report["schema_evolution"] = json!({
                    "version": redact_meta(&meta.version),
                    "min_reader": redact_meta(&meta.min_reader),
                    "min_writer": redact_meta(&meta.min_writer),
                });
            }
        }
    }
    if let Value::Blob {
        hash,
        size: blob_size,
        tainted: blob_tainted,
        media_type,
        payload,
        ..
    } = cone
    {
        // A media type sourced from material (an env lookup used as a
        // secret locator) is not publishable, even though the blob's
        // data taint flag is separate. A materialised payload that
        // embeds a secret literal is material for the same reason.
        let media_literal = redactor.redact_text(media_type).is_some()
            || profile.blob_identity_is_material(media_type);
        let payload_literal = if let Some(bytes) = payload.as_ref() {
            let key = crate::convert::payload_scan_key(bytes);
            match blob_material.get(&key) {
                Some(known) => *known,
                None => {
                    let material =
                        crate::convert::blob_payload_is_material(&redactor, &profile, Some(bytes));
                    blob_material.insert(key, material);
                    material
                }
            }
        } else {
            false
        };
        let media_node_secret = matches!(
            profile.path_node(path).and_then(|id| module.get(id)),
            Some(Node::ContentAddressed { media_type, .. }) if profile.node_is_secret(*media_type)
        );
        let media_secret = path_material || media_literal || payload_literal || media_node_secret;
        // Withhold the hash when the identity itself is material (media
        // type or retained payload), or when an untainted value is
        // promoted only by its serving path: a caller-supplied hash is
        // not proof of a salted v2 provenance. An evaluated tainted blob
        // derived from a secret keeps its real salted identity.
        let identity_material = media_literal || payload_literal || media_node_secret;
        let withhold = identity_material || (!*blob_tainted && path_material);
        let identity = if withhold {
            crate::blob::redacted_identity()
        } else {
            crate::blob::verified_identity(hash, *blob_tainted, media_type, payload.as_ref())
        };
        report["content_addressed"] = json!({
            "hash": format!("blake3:{}", crate::blob::hash_hex(&identity)),
            "size": blob_size,
            // A tainted identity redacts its media type (spec/blob.md
            // §5/§7), matching every other export path.
            "media_type": if *blob_tainted || media_secret { MARKER } else { media_type },
            "tainted": *blob_tainted || media_secret,
        });
    }
    Ok(report)
}

/// Render a selected cone, replacing material leaves with the marker.
/// Containers keep their shape so non-secret siblings stay visible;
/// every leaf carries its own path, including array indexes, so the
/// structural taint set applies at the right granularity. The bool
/// reports whether anything was marked, so the report's `tainted` flag
/// never says false on a value that contains markers.
fn render_cone(
    profile: &SecretProfile,
    redactor: &crate::secret::SecretRedactor,
    blob_material: &mut std::collections::HashMap<[u8; 32], bool>,
    path: &str,
    value: &Value,
) -> (JsonValue, bool) {
    match value {
        Value::Array(items) => {
            let mut marked = false;
            let rendered = items
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    let (child, hit) = render_cone(
                        profile,
                        redactor,
                        blob_material,
                        &format!("{path}[{index}]"),
                        item,
                    );
                    marked |= hit;
                    child
                })
                .collect();
            (JsonValue::Array(rendered), marked)
        }
        Value::Table(map) => {
            let mut out = serde_json::Map::new();
            let mut marked = false;
            for (key, item) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let (rendered, hit) = render_cone(profile, redactor, blob_material, &child, item);
                marked |= hit;
                // A key that is material text is a copy: render the marker
                // in its place (the child path stays authored).
                let export_key = if profile.redact_text(key).is_some() {
                    marked = true;
                    MARKER.to_string()
                } else {
                    key.clone()
                };
                out.insert(export_key, rendered);
            }
            (JsonValue::Object(out), marked)
        }
        _ if profile.path_is_secret(path) => (JsonValue::String(MARKER.to_string()), true),
        // A whole value identical to a material value is a copy, at any
        // length; short values are not in the substring redactor.
        Value::String(text) if profile.is_material_text(text) => {
            (JsonValue::String(MARKER.to_string()), true)
        }
        // A materialised payload can carry a secret even when the
        // blob's own taint flag is clear. The encoded bytes would not
        // match a literal sweep, so the identity is redacted as a whole
        // and the payload is never rendered.
        Value::Blob {
            size,
            media_type,
            payload,
            ..
        } => {
            // The media type is part of the identity: a material (or a
            // copy of a short material value) makes the blob material
            // even without a payload.
            let media_material = profile.blob_identity_is_material(media_type);
            let material = media_material
                || if let Some(bytes) = payload.as_ref() {
                    let key = crate::convert::payload_scan_key(bytes);
                    match blob_material.get(&key) {
                        Some(known) => *known,
                        None => {
                            let material = crate::convert::blob_payload_is_material(
                                redactor,
                                profile,
                                Some(bytes),
                            );
                            blob_material.insert(key, material);
                            material
                        }
                    }
                } else {
                    false
                };
            if material {
                // The identity itself is material (media type or
                // payload): a caller-supplied hash is not proof of a
                // salted v2 provenance, so withhold it.
                (
                    crate::convert::redacted_blob_json(&crate::blob::redacted_identity(), *size),
                    true,
                )
            } else {
                // Inspect reports are identity-only: a clean payload is
                // used for the taint check, never emitted.
                (
                    crate::convert::value_to_json(&crate::convert::strip_blob_payloads(value)),
                    false,
                )
            }
        }
        _ => (crate::convert::value_to_json(value), false),
    }
}

/// Arena labels are `node` followed by ASCII digits AND resolve to no
/// real path or binding. A genuine key named `node1` stays provenance.
fn is_internal_label(module: &Module, label: &str) -> bool {
    let base = label.split('.').next().unwrap_or(label);
    let base = base.split('[').next().unwrap_or(base);
    if module.resolve_value_path(base).is_some() || module.bindings.contains_key(base) {
        return false;
    }
    base.strip_prefix("node")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Render an inspection report as a compact human tree.
pub fn render_text(report: &JsonValue) -> String {
    let mut out = String::new();
    let path = report["path"].as_str().unwrap_or("");
    out.push_str(&format!(
        "{path}: {} ({} bytes{})\n",
        report["kind"].as_str().unwrap_or("?"),
        report["size_bytes"].as_u64().unwrap_or(0),
        if report["tainted"].as_bool().unwrap_or(false) {
            ", tainted"
        } else {
            ""
        }
    ));
    if let Some(layer) = report.get("layer").and_then(JsonValue::as_str) {
        out.push_str(&format!("  layer: {layer}\n"));
    }
    if let Some(effects) = report.get("effects") {
        match effects {
            JsonValue::String(text) => out.push_str(&format!("  effects: {text}\n")),
            JsonValue::Object(map) => {
                let set = map
                    .get("set")
                    .and_then(JsonValue::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(JsonValue::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                out.push_str(&format!("  effects: {set}\n"));
                for name in ["reads-env", "came-from-include", "came-from-profile"] {
                    if let Some(items) = map.get(name).and_then(JsonValue::as_array) {
                        for item in items.iter().filter_map(JsonValue::as_str) {
                            out.push_str(&format!(
                                "  {name}: {}\n",
                                crate::unify::escape_text(item)
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(merge) = report.get("merge") {
        let source_text = |source: &JsonValue| {
            format!(
                "{} {} ({}:{})",
                crate::unify::escape_text(source["kind"].as_str().unwrap_or("?")),
                crate::unify::escape_text(source["label"].as_str().unwrap_or("?")),
                crate::unify::escape_text(source["file"].as_str().unwrap_or("-")),
                source["line"].as_u64().unwrap_or(0)
            )
        };
        out.push_str(&format!(
            "  merge winner: {}\n",
            source_text(&merge["winner"])
        ));
        if let Some(losers) = merge["losers"].as_array() {
            for loser in losers {
                out.push_str(&format!("  merge loser: {}\n", source_text(loser)));
            }
        }
        if merge["losers_truncated"].as_bool().unwrap_or(false) {
            out.push_str("  merge losers truncated\n");
        }
    }
    if report["merge_truncated"].as_bool().unwrap_or(false) {
        out.push_str("  merge records truncated\n");
    }
    if let Some(schema) = report.get("schema") {
        out.push_str(&format!(
            "  schema: {}{}\n",
            schema["type"].as_str().unwrap_or("?"),
            if schema["required"].as_bool().unwrap_or(false) {
                " (required)"
            } else {
                ""
            }
        ));
        if let Some(list) = schema.get("constraints").and_then(JsonValue::as_array) {
            for constraint in list {
                if let Some(text) = constraint.as_str() {
                    out.push_str(&format!("  constraint: {text}\n"));
                }
            }
        }
        if let Some(description) = schema.get("description").and_then(JsonValue::as_str) {
            out.push_str(&format!("  description: {description}\n"));
        }
        if let Some(deprecated) = schema.get("deprecated").and_then(JsonValue::as_str) {
            out.push_str(&format!("  deprecated: {deprecated}\n"));
        }
    }
    out.push_str(&format!(
        "  value: {}\n",
        serde_json::to_string(&report["value"]).unwrap_or_else(|_| "null".into())
    ));
    if let Some(blob) = report.get("content_addressed") {
        out.push_str(&format!(
            "  blob: {} {} bytes media={}\n",
            blob["hash"].as_str().unwrap_or("?"),
            blob["size"].as_u64().unwrap_or(0),
            blob["media_type"].as_str().unwrap_or("?")
        ));
    }
    if let Some(deps) = report.get("dependencies").and_then(JsonValue::as_array) {
        for dep in deps {
            if let Some(text) = dep.as_str() {
                out.push_str(&format!("  depends on: {text}\n"));
            }
        }
    }
    out
}

fn kind_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "Null",
        Value::Bool(_) => "Bool",
        Value::Int(_) => "Int",
        Value::Float(_) => "Float",
        Value::String(_) => "String",
        Value::DurationMs(_) => "Duration",
        Value::Quantity(_, _) => "Quantity",
        Value::Array(_) => "Array",
        Value::Table(_) => "Table",
        Value::Secret(_) => "Secret",
        Value::Blob { .. } => "Blob",
        Value::Instant(_) => "Instant",
    }
}

fn contains_secret(value: &Value) -> bool {
    match value {
        Value::Secret(_) => true,
        Value::Blob { tainted, .. } => *tainted,
        Value::Array(items) => items.iter().any(contains_secret),
        Value::Table(map) => map.values().any(contains_secret),
        _ => false,
    }
}

/// Schema contract at a dotted path, when a schema covers it. Each
/// segment may carry any number of indices (`arr[0][1].key`): the key
/// selects the field, then every index descends one array level.
fn schema_for_path(module: &Module, profile: &SecretProfile, path: &str) -> Option<JsonValue> {
    let root = module.schema?;
    let mut current = root;
    for segment in path.split('.') {
        let key_end = segment.find('[').unwrap_or(segment.len());
        let key = &segment[..key_end];
        if !key.is_empty() {
            current = match module.get(current) {
                Some(Node::SchemaTable { fields, .. }) => *fields.get(key)?,
                Some(Node::SchemaArray { element }) => *element,
                _ => return None,
            };
        }
        for _ in segment.matches('[') {
            let Some(Node::SchemaArray { element }) = module.get(current) else {
                return None;
            };
            current = *element;
        }
    }
    match module.get(current) {
        Some(Node::SchemaField { field }) => Some(schema_field_json(module, profile, field)),
        Some(Node::SchemaTable { closed, .. }) => Some(json!({
            "type": if *closed { "Table(closed)" } else { "Table" },
            // A table entry carries no default and no Null alternative
            // (the parser returns the table node directly), so the
            // validator's missing-key path requires it. The schema view
            // (`schema_inspect`) reports the same thing.
            "required": true,
            "constraints": [],
        })),
        _ => None,
    }
}

fn schema_field_json(module: &Module, profile: &SecretProfile, field: &SchemaField) -> JsonValue {
    let redact = |text: String| -> String { profile.redact_authored_text(&text).unwrap_or(text) };
    let mut constraints: Vec<String> = Vec::new();
    if let Some(value) = literal_text(module, field.min) {
        constraints.push(format!("min {value}"));
    }
    if let Some(value) = literal_text(module, field.max) {
        constraints.push(format!("max {value}"));
    }
    if let Some(len) = literal_text(module, field.min_len) {
        constraints.push(format!("min_len {len}"));
    }
    if let Some(len) = literal_text(module, field.max_len) {
        constraints.push(format!("max_len {len}"));
    }
    if let Some(pattern) = literal_string(module, field.pattern) {
        constraints.push(redact(format!("pattern {pattern}")));
    }
    if let Some(format) = literal_string(module, field.format) {
        constraints.push(redact(format!("format {format}")));
    }
    if let Some(media) = literal_string(module, field.blob_media_type) {
        constraints.push(redact(format!("media_type {media}")));
    }
    if let Some(size) = literal_text(module, field.blob_max_size) {
        constraints.push(format!("max_size {size}"));
    }
    if let Some(requires) = literal_string(module, field.requires) {
        // A real field reference stays raw so the contract resolves.
        if crate::convert::schema_path_exists(module, &requires) {
            constraints.push(format!("requires {requires}"));
        } else {
            constraints.push(redact(format!("requires {requires}")));
        }
    }
    let mut out = json!({
        "type": redact(type_name(&field.typ)),
        "required": super::static_default(module, field).is_none()
            && !matches!(field.typ, ActiveType::Null),
        "constraints": constraints,
    });
    if let Some(description) = literal_string(module, field.description) {
        out["description"] = json!(redact(description));
    }
    if let Some(deprecated) = &field.deprecated {
        out["deprecated"] = json!(redact(deprecated.clone()));
    }
    if let Some(removed_in) = &field.removed_in {
        out["removed_in"] = json!(redact(removed_in.clone()));
    }
    out
}

fn type_name(typ: &ActiveType) -> String {
    typ.name()
}

fn literal_text(module: &Module, node: Option<crate::ir::NodeId>) -> Option<String> {
    match node.and_then(|id| module.get(id)) {
        Some(Node::Literal(Value::Int(i))) => Some(i.to_string()),
        Some(Node::Literal(Value::Float(f))) => Some(f.to_string()),
        _ => None,
    }
}

fn literal_string(module: &Module, node: Option<crate::ir::NodeId>) -> Option<String> {
    match node.and_then(|id| module.get(id)) {
        Some(Node::Literal(Value::String(text))) => Some(text.clone()),
        _ => None,
    }
}

/// Inspect a path AND report which layer wrote it last (LANG-F-014).
///
/// The wire form is layer-flattened by design; this surface is where a value's
/// provenance is available: `layer` is `profile:<name>` or `patch:<op>` when a
/// merge or patch wrote the path, and absent for base-document values. Merge
/// semantics are unchanged - only bookkeeping is reported.
pub fn inspect_path_with_layers(
    module: &Module,
    root: &Value,
    path: &str,
    override_profile: Option<&str>,
    env: Option<&std::collections::HashMap<String, String>>,
    seeds: Option<&crate::secret::SecretRedactor>,
    layers: &std::collections::BTreeMap<String, String>,
) -> Result<JsonValue, String> {
    let mut report =
        inspect_path_with_profile_env(module, root, path, override_profile, env, seeds)?;
    if let Some(layer) = layers.get(path) {
        // A profile name is authored text and can be material (a profile
        // named after a secret literal or an environment value): redact it
        // like every other authored label, or the layer becomes a leak
        // (round-21 review).
        let profile =
            crate::secret::SecretProfile::with_context(module, override_profile, env, seeds);
        profile.begin_redaction_pass();
        let redacted = profile
            .redact_authored_text(layer)
            .unwrap_or_else(|| layer.clone());
        report["layer"] = JsonValue::String(redacted);
    }
    Ok(report)
}

/// Inspect a value path with both layer and L-P09 merge provenance.
/// `merge` names the winning source and the losers for this path; source
/// labels and paths are redacted like any other authored text.
#[allow(clippy::too_many_arguments)]
pub fn inspect_path_with_layers_and_merges(
    module: &Module,
    root: &Value,
    path: &str,
    override_profile: Option<&str>,
    env: Option<&std::collections::HashMap<String, String>>,
    seeds: Option<&crate::secret::SecretRedactor>,
    layers: &std::collections::BTreeMap<String, String>,
    merges: Option<&crate::unify::MergeProvenance>,
) -> Result<JsonValue, String> {
    let mut report =
        inspect_path_with_layers(module, root, path, override_profile, env, seeds, layers)?;
    if let Some(map) = merges {
        report["merge_truncated"] = JsonValue::Bool(map.truncated());
    }
    // A patch rewrote this value (or a subtree containing it): the value
    // has no merge author, and the parser's include map describes the
    // pre-patch tree (round-21 review).
    let patched = merges.is_some_and(|map| map.is_patched(path));
    // Runtime records resolve exactly like diagnostics: the deepest record
    // at the path or at an array container above it wins. A complete runtime
    // map also takes precedence over the include map when one matches: a
    // container replacement means the include's deeper records describe a
    // value the final tree no longer contains. A truncated map proves
    // neither precedence nor absence — a deeper record may have been
    // dropped — so it reports no merge at all (round-22 review), matching
    // diagnostics.
    let runtime = if patched || merges.is_some_and(|map| map.truncated()) {
        None
    } else {
        merges.and_then(|map| {
            map.iter()
                .filter(|(record_path, _)| crate::contracts::path_matches(record_path, path))
                .max_by_key(|(record_path, _)| record_path.len())
                .map(|(_, record)| record)
        })
    };
    // A plain include fill has no runtime merge record. Attribute it from
    // the parser's include map only when the caller supplied a complete map:
    // `None` cannot prove that no runtime record exists, and a truncated
    // map could have dropped the profile override (L-P21, round-21 review).
    let from_include =
        if runtime.is_none() && !patched && merges.is_some_and(|map| !map.truncated()) {
            module
                .include_sources
                .iter()
                .filter(|(record_path, _)| crate::contracts::path_matches(record_path, path))
                .max_by_key(|(record_path, _)| record_path.len())
                .map(|(_, source)| source)
        } else {
            None
        };
    if let Some(record) = runtime {
        // Use the same context as the value report: runtime env values
        // and seeds can appear in source labels/paths.
        let profile =
            crate::secret::SecretProfile::with_context(module, override_profile, env, seeds);
        profile.begin_redaction_pass();
        let source = |source: &crate::unify::MergeSource| -> JsonValue {
            let redact = |text: &str| {
                profile
                    .redact_authored_text(text)
                    .unwrap_or_else(|| text.to_string())
            };
            serde_json::json!({
                "kind": serde_json::to_value(source.priority).unwrap_or(JsonValue::Null),
                "file": source.file.as_deref().map(redact),
                "line": source.line,
                "label": redact(&source.label),
            })
        };
        report["merge"] = serde_json::json!({
            "winner": source(&record.winner),
            "losers": record.losers.iter().map(source).collect::<Vec<_>>(),
            "losers_truncated": record.losers_truncated,
        });
    } else if let Some(include) = from_include {
        let profile =
            crate::secret::SecretProfile::with_context(module, override_profile, env, seeds);
        profile.begin_redaction_pass();
        let redact = |text: &str| {
            profile
                .redact_authored_text(text)
                .unwrap_or_else(|| text.to_string())
        };
        report["merge"] = serde_json::json!({
            "winner": {
                "kind": serde_json::to_value(include.priority).unwrap_or(JsonValue::Null),
                "file": include.file.as_deref().map(redact),
                "line": include.line,
                "label": redact(&include.label),
            },
            "losers": [],
            "losers_truncated": false,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::render_text;
    use serde_json::json;

    #[test]
    fn text_rendering_escapes_effect_and_merge_labels() {
        let report = json!({
            "path": "p",
            "kind": "String",
            "tainted": false,
            "value": "x",
            "size_bytes": 1,
            "effects": {
                "set": ["reads-env"],
                "reads-env": ["PORT\n#forged"],
                "contains-secret": [],
                "came-from-include": [],
                "came-from-profile": []
            },
            "merge": {
                "winner": {
                    "kind": "include",
                    "label": "lib\u{1b}[2J",
                    "file": "a\nb",
                    "line": 1
                },
                "losers": [],
                "losers_truncated": false
            }
        });
        let text = render_text(&report);
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(
            !text.lines().any(|line| line.starts_with("#forged")),
            "{text:?}"
        );
        assert!(text.contains("\\n#forged"), "{text:?}");
        assert!(text.contains("\\u{1b}"), "{text:?}");
    }
}
