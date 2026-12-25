//! Conversion between Active Value and JSON / simple map representations

use crate::ir::Value;
use crate::secret::{SecretProfile, SecretRedactor};
use serde_json::{json, Value as JsonValue};

pub mod capability;
pub mod compat;
pub mod doc;
pub mod explain;
pub mod export;
pub mod gen;
pub mod import;
pub mod inspect;
pub mod json_value;
pub mod membrane;
pub mod project;
pub mod repair;
pub mod schema_extract;
pub mod suggest;
pub mod value_inspect;

pub use capability::{
    profile as sandbox_profile, profiles as sandbox_profiles, refused as refused_capabilities,
};
pub use compat::{compare as compare_schemas, CompatFinding};
pub use doc::{
    collect_items, collect_items_with_profile, doc_to_html, doc_to_man, doc_to_markdown, DocItem,
};
pub use project::project as project_path;
pub use repair::{
    repair as repair_document, repair_with_engine, PlannedStep, RepairOutcome, StepStatus,
};

pub use explain::{explain_all, explain_code, explain_structured, Explanation};
pub use export::{
    value_to_toml_string, value_to_toml_string_materialised, value_to_yaml_string,
    value_to_yaml_string_materialised,
};
pub use gen::{
    schema_to_cdk, schema_to_cdk_with_profile, schema_to_go, schema_to_go_with_profile,
    schema_to_json_schema, schema_to_json_schema_with_profile, schema_to_openapi,
    schema_to_openapi_with_profile, schema_to_pulumi, schema_to_pulumi_with_profile,
    schema_to_python, schema_to_python_with_profile, schema_to_rust, schema_to_rust_with_profile,
    schema_to_terraform, schema_to_terraform_with_profile, schema_to_typescript,
    schema_to_typescript_with_profile, CODEGEN_VERSION,
};
pub use import::{
    json_text_to_active, json_value_to_active, jsonschema_to_active, toml_text_to_active,
    yaml_text_to_active,
};
pub use inspect::{schema_inspect, schema_inspect_with_profile, INSPECT_VERSION};
pub use membrane::RedactedValue;
pub use suggest::{
    suggest_patches, suggest_patches_structured, suggest_patches_structured_with_profile,
    PatchKind, PatchSuggestion,
};
pub use value_inspect::{
    inspect_path, inspect_path_with_layers, inspect_path_with_layers_and_merges,
    inspect_path_with_profile, inspect_path_with_profile_env,
    render_text as render_inspection_text,
};

/// Profile-unaware JSON mapping. Identity-only: retained blob payload
/// bytes are NEVER emitted here, so a hand-built untainted blob cannot
/// leak its bytes through a generic serializer. Explicit materialisation
/// uses [`value_to_json_materialised`]. Callers handling secret material
/// must use [`value_to_json_with`] (or [`redact_value`] first), which
/// sweeps authored and runtime secrets.
///
/// Typed values use reserved wrappers so the mapping is injective
/// (LANG-F-001/F-002), and a DATA key that spells one is escaped by
/// [`crate::ir::wire_key`].
pub fn value_to_json(v: &Value) -> JsonValue {
    json_of(v, false)
}

/// The EXPLICIT materialisation renderer: like [`value_to_json`] but it
/// emits `payload_b64` for a retained untainted payload. It takes the
/// sealed [`RedactedValue`], so a raw evaluated tree cannot reach it: the
/// profile-redaction precondition is enforced by the type (L-P36).
pub fn value_to_json_materialised(v: &RedactedValue) -> JsonValue {
    json_of(v.as_value(), true)
}

fn json_of(v: &Value, include_payloads: bool) -> JsonValue {
    match v {
        Value::Null => JsonValue::Null,
        Value::Bool(b) => json!(b),
        Value::Int(i) => json!(i),
        // Non-finite floats are rejected at parse, at arithmetic, and at
        // coercion (LANG-B-009/B-901), so this arm is defense in depth.
        // The tagged OBJECT form is the fix for LANG-F-003: a bare string
        // (`"inf"`) collides with a genuine string value, and a bare `null`
        // (what serde would produce) collides with null - either way the
        // export would stop being injective. `content_hash` hashes this
        // tagged form, so an inf and a null can never share an identity.
        // `-0.0` renders as `0.0`: the canonical scalar spelling (G13)
        // and the wire fixed point (P3b) agree that zero has one sign.
        Value::Float(f) if f.is_finite() => {
            if *f == 0.0 {
                json!(0.0)
            } else {
                json!(f)
            }
        }
        Value::Float(f) => json!({
            "$active.float": if f.is_nan() {
                "nan"
            } else if f.is_sign_negative() {
                "-inf"
            } else {
                "inf"
            }
        }),
        Value::String(s) => json!(s),
        // Duration wrapper (LANG-F-001/F-002): the bare `{"ms": N}` form is
        // byte-identical to a plain table, so the export was not injective
        // and the importer could not tell a duration from data. The wrapper
        // is the same convention `$active.quantity` and `$active.blob` use.
        Value::DurationMs(ms) => json!({ "$active.duration": { "ms": ms } }),
        // Quantities export under a reserved wrapper so the mapping is
        // a fixed point: the bare `{ "%": n }` / `{ "MiB": n }` forms
        // were table-shaped, and `%` is not even an identifier, so
        // import mangled the unit and lost the type (LANG-B-019).
        Value::Instant(epoch) => json!({
            "$active.instant": { "epoch_s": epoch }
        }),
        Value::Quantity(n, unit) => {
            // Zero is signless in the canonical spelling (G13/P3b).
            let value = if !n.is_finite() {
                // A non-finite quantity is refused with T001 before export
                // on the evaluation path; a host-built Value can still
                // reach this choke point. serde would turn it into null,
                // indistinguishable from a real null (SOLID-095), so tag
                // it exactly like a non-finite float.
                json!({
                    "$active.float": if n.is_nan() {
                        "nan"
                    } else if n.is_sign_negative() {
                        "-inf"
                    } else {
                        "inf"
                    }
                })
            } else if *n == 0.0 {
                json!(0.0)
            } else {
                json!(*n)
            };
            json!({
                "$active.quantity": { "unit": unit.suffix(), "value": value }
            })
        }
        Value::Array(arr) => JsonValue::Array(
            arr.iter()
                .map(|item| json_of(item, include_payloads))
                .collect(),
        ),
        Value::Table(map) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in map {
                obj.insert(crate::ir::wire_key(k), json_of(val, include_payloads));
            }
            JsonValue::Object(obj)
        }
        Value::Secret(_) => json!("***SECRET***"),
        // Identity shape: payload bytes serialize ONLY when the
        // value carries them, which happens exclusively under explicit
        // materialisation (engine.materialise_blobs) on an untainted blob.
        Value::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => {
            // A retained payload verifies the identity; never publish a
            // caller-supplied hash beside bytes it does not describe.
            let identity =
                crate::blob::verified_identity(hash, *tainted, media_type, payload.as_ref());
            let mut inner = serde_json::Map::new();
            inner.insert(
                "hash".to_string(),
                json!(format!("blake3:{}", crate::blob::hash_hex(&identity))),
            );
            inner.insert("size".to_string(), json!(size));
            inner.insert(
                "media_type".to_string(),
                // A tainted identity may carry a material media type;
                // fail closed and redact it (spec/blob.md §5).
                json!(if *tainted {
                    crate::secret::MARKER
                } else {
                    media_type
                }),
            );
            inner.insert("tainted".to_string(), json!(tainted));
            if include_payloads && !*tainted {
                if let Some(bytes) = payload {
                    inner.insert(
                        "payload_b64".to_string(),
                        json!(base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            bytes
                        )),
                    );
                }
            }
            json!({ "$active.blob": inner })
        }
    }
}

/// Seed a redactor with the authored literals plus every runtime secret
/// reachable in the evaluated tree. A runtime secret (an env read
/// wrapped by `secret()`) has no authored literal to find, and a
/// profile-selected plain value is material only by its path, so both
/// forms must be collected here; their copies in a plain string, a blob
/// media type, or materialised payload bytes would otherwise render
/// verbatim.
pub fn redactor_with_runtime_secrets(profile: &SecretProfile, value: &Value) -> SecretRedactor {
    redactor_and_exact_with_runtime_secrets(profile, value).0
}

/// Runtime secrets split into the two matching policies document data
/// needs: an exact set at any length (a copied whole value must redact)
/// and a substring redactor that only holds values of 4+ bytes (a
/// 1-byte secret must not rewrite unrelated text). Display prose keeps
/// using [`redactor_with_runtime_secrets`], where over-redaction is the
/// safer trade.
pub fn redactor_and_exact_with_runtime_secrets(
    profile: &SecretProfile,
    value: &Value,
) -> (SecretRedactor, std::collections::HashSet<String>) {
    fn seed(
        profile: &SecretProfile,
        redactor: &mut SecretRedactor,
        exact: &mut std::collections::HashSet<String>,
        path: &str,
        value: &Value,
    ) {
        match value {
            Value::Secret(text) => {
                exact.insert(text.to_string());
                if text.len() >= 4 {
                    redactor.insert(text.to_string());
                }
            }
            // Seed a plain string only when its node is globally
            // material. A profile selection can place a BENIGN value at
            // a material path; seeding that would hide the same value
            // in its own data slot. A selected env read is in `nodes`
            // (its env name is material), so it still seeds.
            Value::String(text)
                if profile
                    .value_node_at(path)
                    .is_some_and(|id| profile.node_is_secret(id)) =>
            {
                exact.insert(text.to_string());
                if text.len() >= 4 {
                    redactor.insert(text.to_string());
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    seed(profile, redactor, exact, &format!("{path}[{index}]"), item);
                }
            }
            Value::Table(map) => {
                for (key, item) in map {
                    let child = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    seed(profile, redactor, exact, &child, item);
                }
            }
            _ => {}
        }
    }
    let mut redactor = profile.literals().clone();
    let mut exact = std::collections::HashSet::new();
    seed(profile, &mut redactor, &mut exact, "", value);
    (redactor, exact)
}

/// True when a blob payload's raw bytes carry a secret. The bytes are
/// swept before base64 encoding, which cannot be matched against a
/// literal again.
pub(crate) fn blob_payload_is_material(
    redactor: &SecretRedactor,
    profile: &SecretProfile,
    payload: Option<&Vec<u8>>,
) -> bool {
    payload.is_some_and(|bytes| {
        // A short material value is not in the substring redactor; an
        // exact UTF-8 payload match still counts.
        if let Ok(text) = std::str::from_utf8(bytes) {
            if profile.is_material_text(text) {
                return true;
            }
            // A short material value embedded in a longer payload still
            // makes the payload material; withholding a blob cannot
            // corrupt text.
            if profile.exact_literals().redact_text(text).is_some() {
                return true;
            }
        }
        redactor
            .redact_text(&String::from_utf8_lossy(bytes))
            .is_some()
    })
}

/// Static text of a literal, or of an interpolation whose parts are
/// all literals (`"a${}b"` cannot occur: a literal part is plain text).
/// A `let` binding resolves through its `Ref` chain to the authored
/// literal, exactly as evaluation does; anything that needs runtime
/// input returns `None`, so callers never call a dynamic value "static".
pub(crate) fn static_string(
    module: &crate::ir::Module,
    id: Option<crate::ir::NodeId>,
) -> Option<String> {
    let mut current = id?;
    // The cap bounds a malformed or hostile reference cycle; a real
    // binding chain is one or two hops.
    for _ in 0..32 {
        match module.get(current) {
            Some(crate::ir::Node::Literal(crate::ir::Value::String(text))) => {
                return Some(text.clone());
            }
            Some(crate::ir::Node::Interpolate { parts }) => {
                let mut out = String::new();
                for part in parts {
                    match part {
                        crate::ir::InterpPart::Literal(text) => out.push_str(text),
                        crate::ir::InterpPart::Expr(_) => return None,
                    }
                }
                return Some(out);
            }
            Some(crate::ir::Node::Ref(next)) => current = *next,
            _ => return None,
        }
    }
    None
}

/// The statically known `requires` target of a field: a string literal,
/// an all-literal interpolation, or a `let` binding chain to one.
/// `None` means the target is computed at evaluation time, which no
/// generated contract can express (the generator annotates it instead).
pub fn requires_target(
    module: &crate::ir::Module,
    field: &crate::ir::SchemaField,
) -> Option<String> {
    static_string(module, field.requires)
}

/// The statically known value an expression evaluates to: a literal, a
/// unit literal in its canonical form (time becomes `DurationMs`, bytes
/// become `Int`, any other unit stays a `Quantity`), or a `let` binding
/// chain to one. Anything needing runtime input returns `None`.
pub(crate) fn static_value(
    module: &crate::ir::Module,
    id: crate::ir::NodeId,
) -> Option<crate::ir::Value> {
    let mut current = id;
    for _ in 0..32 {
        match module.get(current)? {
            crate::ir::Node::Literal(value) => return Some(value.clone()),
            crate::ir::Node::Ref(next) => current = *next,
            // A table/array default is a value expression, not a Literal
            // node; every element must be static for the whole default to
            // be static. Without this arm a `{ flag = true }` default was
            // treated as dynamic and the field as required.
            crate::ir::Node::Table { fields } => {
                let mut map = indexmap::IndexMap::new();
                for (key, child) in fields {
                    map.insert(key.clone(), static_value(module, *child)?);
                }
                return Some(crate::ir::Value::Table(map));
            }
            crate::ir::Node::Array { elements } => {
                let mut items = Vec::with_capacity(elements.len());
                for element in elements {
                    items.push(static_value(module, *element)?);
                }
                return Some(crate::ir::Value::Array(items));
            }
            crate::ir::Node::Quantity { value, unit } => {
                let raw = match module.get(*value)? {
                    crate::ir::Node::Literal(crate::ir::Value::Int(n)) => *n as f64,
                    crate::ir::Node::Literal(crate::ir::Value::Float(f)) => *f,
                    _ => return None,
                };
                if let Some(ms) = unit.normalize_time_to_ms(raw) {
                    return Some(crate::ir::Value::DurationMs(ms));
                }
                if let Some(bytes) = unit.normalize_to_bytes(raw) {
                    return Some(crate::ir::Value::Int(
                        i64::try_from(bytes).unwrap_or(i64::MAX),
                    ));
                }
                return Some(crate::ir::Value::Quantity(raw, unit.clone()));
            }
            _ => return None,
        }
    }
    None
}

/// Static default value: a scalar/array/table literal, a unit literal, or
/// an all-literal interpolation (a string). Dynamic defaults (env reads,
/// arithmetic) return `None` and count as required, matching the
/// generators and the schema view. A unit-spelled default (`30s`, `1KiB`)
/// is static; missing it made the field unconditionally required.
pub(crate) fn static_default(
    module: &crate::ir::Module,
    field: &crate::ir::SchemaField,
) -> Option<JsonValue> {
    let id = field.default?;
    if let Some(text) = static_string(module, Some(id)) {
        return Some(JsonValue::String(text));
    }
    Some(value_to_json(&static_value(module, id)?))
}

/// True when a dotted path resolves to a schema node. Used to tell a
/// structural reference (a real field name) from authored text that
/// merely looks like one. A contract's keys are members of the owning
/// table's path (`v|C`), so they resolve at that same path.
pub(crate) fn schema_path_exists(module: &crate::ir::Module, path: &str) -> bool {
    let Some(mut id) = module.schema else {
        return false;
    };
    for segment in path.split('.') {
        match module.get(id) {
            Some(crate::ir::Node::SchemaTable {
                fields, contracts, ..
            }) => {
                let next = fields.get(segment).copied().or_else(|| {
                    contracts
                        .iter()
                        .find_map(|contract| match module.get(contract.schema) {
                            Some(crate::ir::Node::SchemaTable {
                                fields: contract_fields,
                                ..
                            }) => contract_fields.get(segment).copied(),
                            _ => None,
                        })
                });
                match next {
                    Some(next) => id = next,
                    None => return false,
                }
            }
            _ => return false,
        }
    }
    matches!(
        module.get(id),
        Some(crate::ir::Node::SchemaField { .. })
            | Some(crate::ir::Node::SchemaTable { .. })
            | Some(crate::ir::Node::SchemaArray { .. })
    )
}

/// True when a `requires` target names a schema path relative to the
/// field that declares it (its containing table), falling back to a
/// root-absolute path. One rule for validation, lint (L011), and codegen
/// (`dependentRequired`), so the surfaces cannot contradict each other
/// (LANG-B-002).
pub fn requires_target_exists(
    module: &crate::ir::Module,
    field_id: crate::ir::NodeId,
    target: &str,
) -> bool {
    if schema_path_exists(module, target) {
        return true;
    }
    let Some(parent) = field_parent_path(module, field_id) else {
        return false;
    };
    if parent.is_empty() {
        return false;
    }
    schema_path_exists(module, &format!("{parent}.{target}"))
}

/// Whether `target` names a schema path under the table that contains
/// `field_id` — the sibling spelling alone. [`requires_target_exists`]
/// also accepts the document-root spelling; validation needs to know
/// which spelling is authoritative so the cone's materialisation check
/// resolves the trigger the same way enablement does (SOLID-138).
pub fn requires_target_exists_relative(
    module: &crate::ir::Module,
    field_id: crate::ir::NodeId,
    target: &str,
) -> bool {
    let Some(parent) = field_parent_path(module, field_id) else {
        return false;
    };
    if parent.is_empty() {
        // A root-level field's sibling spelling is the root path itself;
        // a root contract field projects its keys at the root, so the same
        // resolution (contract edges included) answers both spellings.
        return schema_path_exists(module, target);
    }
    schema_path_exists(module, &format!("{parent}.{target}"))
}

/// Dotted path of the table that contains `field_id`, or `None` when the
/// schema tree does not reach it.
fn field_parent_path(module: &crate::ir::Module, field_id: crate::ir::NodeId) -> Option<String> {
    let root = module.schema?;
    let mut stack = vec![(root, String::new())];
    // Contract edges can revisit a shared table (or, in a host-built
    // module, a cyclic one); (node, prefix) is the visit identity because
    // a shared node still has a distinct parent at each path.
    let mut seen: std::collections::HashSet<(u32, String)> = std::collections::HashSet::new();
    while let Some((id, prefix)) = stack.pop() {
        if !seen.insert((id.0, prefix.clone())) {
            continue;
        }
        match module.get(id) {
            Some(crate::ir::Node::SchemaTable {
                fields, contracts, ..
            }) => {
                for (name, child) in fields {
                    if *child == field_id {
                        return Some(prefix);
                    }
                    let path = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}.{name}")
                    };
                    stack.push((*child, path));
                }
                // A contract's fields project at the owning table's path,
                // so a contract field's parent path is that same prefix.
                for contract in contracts {
                    stack.push((contract.schema, prefix.clone()));
                }
            }
            Some(crate::ir::Node::SchemaArray { element }) => stack.push((*element, prefix)),
            _ => {}
        }
    }
    None
}

/// Identity shape for a blob whose identity must be withheld: the
/// payload is absent and the media type is the marker, wrapped exactly
/// like every other export (spec/blob.md §5).
/// Cache key for scanning a retained blob payload. The caller-supplied
/// blob hash is never used as a key: host-built values can lie about it,
/// and two payloads with the same claimed hash must both be scanned.
pub(crate) fn payload_scan_key(payload: &[u8]) -> [u8; 32] {
    *blake3::hash(payload).as_bytes()
}

pub(crate) fn redacted_blob_json(hash: &[u8; 32], size: u64) -> JsonValue {
    json!({ "$active.blob": {
        "hash": format!("blake3:{}", crate::blob::hash_hex(hash)),
        "size": size,
        "media_type": crate::secret::MARKER,
        "tainted": true,
    }})
}

/// Profile-unaware pretty JSON. Identity-only. Secret-bearing callers
/// must use [`value_to_pretty_json_with`]; explicit materialisation uses
/// [`value_to_pretty_json_materialised`].
///
/// Redact first: route a raw evaluated tree through [`redact_value`] with
/// the profile that produced it (the pattern every shipped exporter
/// follows).
///
/// ```
/// # use active_core::{parse, Engine};
/// # let module = parse("port = 8080\n", "doc").expect("parse");
/// # let engine = Engine::hermetic();
/// # let (value, _, seeds) = engine.evaluate_with_seeds(&module).expect("eval");
/// let profile = active_core::secret::SecretProfile::for_engine(&module, &engine, &seeds);
/// let redacted = active_core::convert::redact_value(&profile, &value);
/// let json = active_core::convert::value_to_pretty_json(redacted.as_value());
/// # assert!(json.contains("8080"));
/// ```
pub fn value_to_pretty_json(v: &Value) -> String {
    serde_json::to_string_pretty(&value_to_json(v)).unwrap_or_else(|_| "{}".into())
}

/// The explicit materialisation form of [`value_to_pretty_json`]. Takes
/// the sealed [`RedactedValue`] (L-P36).
pub fn value_to_pretty_json_materialised(v: &RedactedValue) -> String {
    serde_json::to_string_pretty(&value_to_json_materialised(v)).unwrap_or_else(|_| "{}".into())
}

/// Deep copy with every structurally material leaf replaced by a
/// `Secret` value (which every exporter renders as the marker).
/// Containers keep their shape; a benign sibling stays visible, while
/// a material scalar of any kind is hidden. A string that merely
/// contains a known secret substring is redacted in place.
///
/// Seed the profile first when a secret may be bound outside the
/// exported tree: `Engine::evaluate_with_seeds` returns the evaluator's
/// material node values, `SecretProfile::absorb_secrets` merges them,
/// and `absorb_environment` covers material environment values. The
/// CLI, FFI, WASM, LSP, inspect, and replay front ends all do this.
///
/// Returns the sealed [`RedactedValue`]: the only generic serializer and
/// the only materialised payload exporters accept it, so a raw evaluated
/// tree cannot reach either without a compile error (L-P36).
pub fn redact_value(profile: &SecretProfile, value: &Value) -> RedactedValue {
    profile.begin_redaction_pass();
    // Runtime secrets live in the evaluated tree; authored literals
    // live in the profile. Copies need both.
    let (redactor, runtime_exact) = redactor_and_exact_with_runtime_secrets(profile, value);
    let mut blob_material: std::collections::HashMap<[u8; 32], bool> =
        std::collections::HashMap::new();
    fn walk(
        profile: &SecretProfile,
        redactor: &SecretRedactor,
        runtime_exact: &std::collections::HashSet<String>,
        blob_material: &mut std::collections::HashMap<[u8; 32], bool>,
        path: &str,
        value: &Value,
    ) -> Value {
        match value {
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(index, item)| {
                        walk(
                            profile,
                            redactor,
                            runtime_exact,
                            blob_material,
                            &format!("{path}[{index}]"),
                            item,
                        )
                    })
                    .collect(),
            ),
            Value::Table(map) => {
                let mut out = indexmap::IndexMap::new();
                for (key, item) in map {
                    let child = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    // A key is data too: a key that spells (or embeds) a
                    // material value is a copy and is rendered as the
                    // marker. The child path stays the authored path so
                    // profile lookups keep working.
                    let export_key =
                        if profile.redact_text(key).is_some() || runtime_exact.contains(key) {
                            crate::secret::MARKER.to_string()
                        } else {
                            key.clone()
                        };
                    out.insert(
                        export_key,
                        walk(
                            profile,
                            redactor,
                            runtime_exact,
                            blob_material,
                            &child,
                            item,
                        ),
                    );
                }
                Value::Table(out)
            }
            // A material (or already tainted) blob keeps its identity
            // shape: only the media type is redacted and the payload is
            // dropped. Exports must always carry `$active.blob`.
            Value::Blob {
                hash,
                size,
                media_type,
                tainted,
                payload,
            } => {
                // A secret can appear in identity metadata or inside a
                // payload: sweep both. The cache is keyed by the bytes
                // actually scanned, never by the caller-supplied hash: a
                // host-built value can assign two different payloads the
                // same hash, and trusting it would let the first scan's
                // verdict hide a secret in the second.
                let media_redacted = redactor.redact_text(media_type);
                let media_exact = profile.blob_identity_is_material(media_type);
                let payload_secret = if let Some(bytes) = payload.as_ref() {
                    let key = payload_scan_key(bytes);
                    match blob_material.get(&key) {
                        Some(known) => *known,
                        None => {
                            let material = blob_payload_is_material(redactor, profile, Some(bytes));
                            blob_material.insert(key, material);
                            material
                        }
                    }
                } else {
                    false
                };
                if *tainted
                    || profile.path_is_secret(path)
                    || media_redacted.is_some()
                    || media_exact
                    || payload_secret
                {
                    // The identity is material when the media type or the
                    // retained payload is: a caller-supplied hash cannot
                    // be authenticated as the salted v2 digest, so
                    // publish the synthetic redacted identity instead of
                    // vouching for a possibly v1-guessable one. An
                    // untainted value promoted only by its serving path
                    // (a profile override) is withheld too; an evaluated
                    // tainted blob derived from a secret keeps its real
                    // salted identity, which its path materiality alone
                    // does not make guessable.
                    let identity_material = media_redacted.is_some()
                        || media_exact
                        || payload_secret
                        || (!*tainted && profile.path_is_secret(path));
                    let hash = if identity_material {
                        crate::blob::redacted_identity()
                    } else {
                        *hash
                    };
                    Value::Blob {
                        hash,
                        size: *size,
                        media_type: crate::secret::MARKER.to_string(),
                        tainted: true,
                        payload: None,
                    }
                } else {
                    Value::Blob {
                        hash: *hash,
                        size: *size,
                        media_type: media_type.clone(),
                        tainted: false,
                        payload: payload.clone(),
                    }
                }
            }
            _ if profile.path_is_secret(path) => {
                Value::Secret(zeroize::Zeroizing::new(String::new()))
            }
            // A whole value identical to a material value (at any
            // length) is material too; short values never enter the
            // substring redactor.
            Value::String(text)
                if profile.is_material_text(text) || runtime_exact.contains(text) =>
            {
                Value::Secret(zeroize::Zeroizing::new(String::new()))
            }
            Value::String(text) => match redactor.redact_text(text) {
                Some(redacted) => Value::String(redacted),
                None => value.clone(),
            },
            _ => value.clone(),
        }
    }
    RedactedValue::new(walk(
        profile,
        &redactor,
        &runtime_exact,
        &mut blob_material,
        "",
        value,
    ))
}

/// Drop retained blob payloads, keeping identity and taint. Content
/// hashes (audit, replay) use this so `--materialise-blobs` cannot
/// change the identity of a document.
pub fn strip_blob_payloads(value: &Value) -> Value {
    match value {
        Value::Blob {
            hash,
            size,
            media_type,
            tainted,
            payload,
        } => {
            // A retained payload lets us verify the identity: never trust
            // a caller-supplied hash when the bytes are here. `content_hash`
            // and identity-only exports use this, so two payloads sharing a
            // forged hash cannot share an identity.
            let verified =
                crate::blob::verified_identity(hash, *tainted, media_type, payload.as_ref());
            Value::Blob {
                hash: verified,
                size: *size,
                media_type: media_type.clone(),
                tainted: *tainted,
                payload: None,
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(strip_blob_payloads).collect()),
        Value::Table(map) => Value::Table(
            map.iter()
                .map(|(key, item)| (key.clone(), strip_blob_payloads(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// JSON export with structural-material redaction.
pub fn value_to_json_with(profile: &SecretProfile, value: &Value) -> JsonValue {
    value_to_json(redact_value(profile, value).as_value())
}

/// Pretty JSON export with structural-material redaction.
pub fn value_to_pretty_json_with(profile: &SecretProfile, value: &Value) -> String {
    serde_json::to_string_pretty(&value_to_json_with(profile, value))
        .unwrap_or_else(|_| "{}".into())
}

/// YAML export with structural-material redaction.
pub fn value_to_yaml_string_with(profile: &SecretProfile, value: &Value) -> Result<String, String> {
    export::value_to_yaml_string(redact_value(profile, value).as_value())
}

/// TOML export with structural-material redaction.
pub fn value_to_toml_string_with(
    profile: &SecretProfile,
    value: &Value,
) -> Result<(String, Vec<crate::diag::Diagnostic>), String> {
    export::value_to_toml_string(redact_value(profile, value).as_value())
}

/// Enforce a materialisation demand (spec/blob.md §5, `--materialise-blobs`):
/// every blob in the tree must carry its payload. Tainted blobs fail
/// with B003 (never emitted), payload-less untainted blobs fail with
/// B005 (fail closed instead of silently emitting identity). Called by
/// entry points after evaluation when the caller demanded materialised
/// output; identity-only paths never call this.
pub fn require_materialised(v: &Value) -> Result<(), crate::eval::EvalError> {
    let mut stack = vec![v];
    while let Some(node) = stack.pop() {
        match node {
            Value::Array(items) => stack.extend(items.iter()),
            Value::Table(map) => stack.extend(map.values()),
            Value::Blob { tainted: true, .. } => {
                return Err(crate::eval::EvalError::BlobError {
                    code: crate::blob::code::TAINTED_MATERIALISE,
                    message: "tainted blob payloads are never emitted".to_string(),
                    span: None,
                    file: None,
                });
            }
            Value::Blob { payload: None, .. } => {
                return Err(crate::eval::EvalError::BlobError {
                    code: crate::blob::code::NO_PAYLOAD,
                    message: "blob payload was not retained; re-evaluate from source with materialisation enabled".to_string(),
                    span: None,
                    file: None,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

/// Active brace-style emission (`key = value` lines plus `[table]`
/// headers): doubles as the unit round-trip path (every suffix from
/// `Unit::suffix()` re-parses — see `tests/unit_roundtrip.rs`), so it
/// stays exactly as is. Real TOML interchange lives in
/// `export::value_to_toml_string`.
pub fn value_to_simple_toml(v: &Value, prefix: &str) -> String {
    let mut out = String::new();
    if let Value::Table(map) = v {
        for (k, val) in map {
            let path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{}.{}", prefix, k)
            };
            match val {
                Value::Table(_) => {
                    out.push_str(&format!("\n[{}]\n", path));
                    out.push_str(&value_to_simple_toml(val, &path));
                }
                _ => {
                    out.push_str(&format!("{} = {}\n", k, value_to_toml_literal(val)));
                }
            }
        }
    }
    out
}

fn value_to_toml_literal(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::String(s) => format!("\"{}\"", s.replace('"', "\\\"")),
        Value::DurationMs(ms) => format!("{}ms", ms),
        Value::Quantity(n, unit) => unit.format_amount(*n),
        Value::Secret(_) => "\"***SECRET***\"".into(),
        Value::Instant(epoch) => {
            format!("{{ \"$active.instant\" = {{ epoch_s = {epoch} }} }}")
        }
        // Identity reference: TOML carries the blob identity, never
        // payload bytes (same contract as JSON).
        Value::Blob {
            hash,
            size,
            media_type,
            tainted,
            payload,
        } => {
            let identity =
                crate::blob::verified_identity(hash, *tainted, media_type, payload.as_ref());
            let media =
                serde_json::to_string(crate::secret::exposed_media_type(*tainted, media_type))
                    .unwrap_or_else(|_| "\"\"".to_string());
            format!(
                "{{ \"$active.blob\" = {{ hash = \"blake3:{}\", size = {size}, media_type = {media}, tainted = {tainted} }} }}",
                crate::blob::hash_hex(&identity),
            )
        }
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(value_to_toml_literal).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Table(_) => "{...}".into(),
    }
}
