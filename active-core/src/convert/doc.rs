//! Documentation generation: schema + intent + comments →
//! Markdown, searchable HTML, and man pages (C-048, spec/docgen.md).
//! Secret values render redacted in every format (C-036).

use super::gen::literal_string;
use crate::ir::{AnnotationKind, Attachment, Module, Node, NodeId, Value};
use crate::types::{ActiveType, Unit};
use std::collections::HashMap;

/// One documented configuration item: a dotted value path with its
/// type, value, and prose.
#[derive(Debug, Clone)]
pub struct DocItem {
    pub path: String,
    pub depth: usize,
    pub section: String,
    pub is_table: bool,
    pub type_text: String,
    pub required: bool,
    pub default_text: Option<String>,
    pub value_text: String,
    pub description: String,
    pub constraints: Vec<String>,
    pub deprecated: Option<String>,
}

/// Collect documentation items depth-first in source order from the
/// evaluated value tree, enriched with schema data, annotations,
/// and attached comments.
pub fn collect_items(module: &Module, value: &Value) -> Vec<DocItem> {
    // The public convenience API has no seed channel. Keep Match
    // results conservative here: the engine path supplies the exact
    // selected-arm replay through `collect_items_with_profile`.
    let mut profile = crate::secret::SecretProfile::analyze(module);
    profile.mark_match_results_conservative(module);
    collect_items_with_profile(module, value, &profile)
}

/// Documentation items under an already analyzed profile: descriptions
/// are redacted with the same material set as values, so an `@intent`
/// or comment that quotes a secret cannot leak it.
pub fn collect_items_with_profile(
    module: &Module,
    value: &Value,
    profile: &crate::secret::SecretProfile,
) -> Vec<DocItem> {
    // Node per dotted path (tables win ties, like resolution) for
    // annotations and comment matching.
    let mut by_path: HashMap<String, NodeId> = HashMap::new();
    for (name, id) in &module.bindings {
        by_path.insert(name.clone(), *id);
    }
    for (id, path) in module.value_paths() {
        by_path.insert(path, id);
    }
    let mut comments: HashMap<String, Vec<String>> = HashMap::new();
    // Keyed by path only (no file): intended — an included schema's
    // contract comments and the document's own notes on the same key
    // render together. Attachment itself already matched (line, file)
    // at parse time, so same-path entries from different files are
    // genuinely about the same key.
    for trivia in &module.trivia {
        let key = match &trivia.attachment {
            Attachment::Leading(key) | Attachment::Trailing(key) => key.clone(),
            _ => continue,
        };
        let text = strip_comment(&trivia.text);
        // Annotation payloads (`# @intent: …`) already render from
        // the parsed annotations — echoing their source comments
        // would duplicate them verbatim.
        if text.starts_with('@') {
            continue;
        }
        comments.entry(key).or_default().push(text);
    }
    let ctx = DocContext {
        module,
        profile,
        by_path: &by_path,
        comments: &comments,
    };
    let mut items = Vec::new();
    if let Value::Table(map) = value {
        for (key, val) in map {
            walk_value(&ctx, val, key, 0, &mut items);
        }
        push_contract_field_items(&ctx, module.schema, "", 0, &mut items);
    }
    items
}

/// One value plus, for containers, its descendants: tables recurse
/// by key, arrays by index (`items[0]`). Sections group by the
/// first segment (`General` for root-level scalars).
struct DocContext<'a> {
    module: &'a Module,
    profile: &'a crate::secret::SecretProfile,
    by_path: &'a HashMap<String, NodeId>,
    comments: &'a HashMap<String, Vec<String>>,
}

fn walk_value(
    ctx: &DocContext<'_>,
    val: &Value,
    path: &str,
    depth: usize,
    items: &mut Vec<DocItem>,
) {
    let module = ctx.module;
    let profile = ctx.profile;
    let by_path = ctx.by_path;
    let comments = ctx.comments;
    let section = if depth == 0 && !matches!(val, Value::Table(_) | Value::Array(_)) {
        "General".to_string()
    } else {
        let raw = path.split('.').next().unwrap_or(path);
        let raw = raw.split('[').next().unwrap_or(raw);
        // A section heading is a whole root field name, so it follows the
        // field-name rule (any-length material), not the value-text rule.
        profile
            .redact_authored_text(raw)
            .unwrap_or_else(|| raw.to_string())
    };
    let node = by_path.get(path).copied();
    let schema = schema_node_at(module, path);
    let is_table = matches!(val, Value::Table(_));
    let (mut type_text, required, mut default_text, mut constraints, mut deprecated) =
        describe_schema(module, schema, val);
    // An enum type label spells its members; redact material text.
    type_text = profile
        .redact_authored_text(&type_text)
        .unwrap_or(type_text);
    // Schema prose is authored text too: a deprecated reason, pattern,
    // or default can quote a secret.
    if let Some(text) = default_text.as_mut() {
        *text = profile
            .redact_authored_text(text)
            .unwrap_or_else(|| text.clone());
    }
    for constraint in constraints.iter_mut() {
        *constraint = profile
            .redact_authored_text(constraint)
            .unwrap_or_else(|| constraint.clone());
    }
    if let Some(text) = deprecated.as_mut() {
        *text = profile
            .redact_authored_text(text)
            .unwrap_or_else(|| text.clone());
    }
    let mut description_parts: Vec<String> = Vec::new();
    // Schema `description` metadata leads: the contract prose lives with
    // the contract, and docgen is its renderer (spec/schema-extensions
    // §2). Validation never reads it; rendering always surfaces it.
    if let Some(text) = schema_description(module, schema) {
        description_parts.push(text);
    }
    if let Some(id) = node {
        if let Some(anns) = module.annotations.get(&id) {
            for ann in anns {
                match &ann.kind {
                    AnnotationKind::Intent(text) => description_parts.push(text.clone()),
                    AnnotationKind::Constraint { source, .. } => {
                        description_parts.push(format!("Constraint: `{source}`."));
                    }
                    AnnotationKind::AiImmutable(true) => {
                        description_parts.push("Agent-immutable.".to_string());
                    }
                    AnnotationKind::AiImmutable(false) => {}
                }
            }
        }
    }
    if let Some(lines) = comments.get(path) {
        description_parts.extend(lines.iter().cloned());
    }
    // L-P22: a contract's check rules have no documentation form; say so
    // once per table, exactly as the generator names its own gap.
    if matches!(val, Value::Table(_)) {
        if let Some(Node::SchemaTable { contracts, .. }) = schema.and_then(|id| module.get(id)) {
            if contracts.iter().any(|contract| {
                module
                    .schema_checks
                    .get(&contract.schema)
                    .is_some_and(|rules| !rules.is_empty())
            }) {
                description_parts
                    .push("contract check rules are not represented in documentation".to_string());
            }
        }
    }
    // Bare `#` markers contribute nothing; drop empties so they
    // never widen paragraph spacing.
    description_parts.retain(|part| !part.trim().is_empty());
    // Annotation and comment prose is untrusted for secrets too: an
    // `@intent` that quotes a locator would otherwise publish it.
    let description = description_parts.join("\n\n");
    let description = profile
        .redact_authored_text(&description)
        .unwrap_or(description);
    // The public API may receive an unredacted value: the item's own
    // value text is redacted here, not only at the CLI boundary. A blob
    // whose identity itself is material renders the marker, and the
    // displayed path is redacted per key segment.
    let blob_identity_material = match val {
        Value::Blob { media_type, .. } => profile.blob_identity_is_material(media_type),
        _ => false,
    };
    let value_text = if profile.path_is_secret(path) || blob_identity_material {
        crate::secret::MARKER.to_string()
    } else {
        let rendered = render_value(val);
        // Document value text follows the data rule: exact matches at
        // any length, substring matches only for values of 4+ bytes.
        // Authored prose (descriptions, comments) keeps the broader
        // sweep above.
        profile.redact_text(&rendered).unwrap_or(rendered)
    };
    items.push(DocItem {
        path: redact_doc_path(profile, path),
        depth,
        section,
        is_table,
        type_text,
        required,
        default_text,
        value_text,
        description,
        constraints,
        deprecated,
    });
    match val {
        Value::Table(nested) => {
            // L-P22: name the contract's declared fields even when the
            // value omits them (a contract key is optional or required,
            // and documentation describes the promise).
            push_contract_field_items(ctx, schema, path, depth, items);
            for (key, child) in nested {
                walk_value(ctx, child, &format!("{path}.{key}"), depth + 1, items);
            }
        }
        Value::Array(elements) => {
            for (i, element) in elements.iter().enumerate() {
                walk_value(ctx, element, &format!("{path}[{i}]"), depth + 1, items);
            }
        }
        _ => {}
    }
}

/// Add documentation items for a table's contract fields that the value
/// does not carry, so the contract's promise is named. Present keys are
/// already documented by the value walk.
fn push_contract_field_items(
    ctx: &DocContext<'_>,
    table_schema: Option<NodeId>,
    base_path: &str,
    depth: usize,
    items: &mut Vec<DocItem>,
) {
    let Some(id) = table_schema else {
        return;
    };
    let Some(Node::SchemaTable { contracts, .. }) = ctx.module.get(id) else {
        return;
    };
    let mut emitted: std::collections::HashSet<String> = std::collections::HashSet::new();
    for contract in contracts {
        push_contract_table_fields(ctx, contract.schema, base_path, depth, items, &mut emitted);
    }
}

fn push_contract_table_fields(
    ctx: &DocContext<'_>,
    contract: NodeId,
    base_path: &str,
    depth: usize,
    items: &mut Vec<DocItem>,
    emitted: &mut std::collections::HashSet<String>,
) {
    let Some(Node::SchemaTable {
        fields, contracts, ..
    }) = ctx.module.get(contract)
    else {
        return;
    };
    for (name, field_id) in fields {
        let child_path = if base_path.is_empty() {
            name.clone()
        } else {
            format!("{base_path}.{name}")
        };
        if ctx.by_path.contains_key(&child_path) || !emitted.insert(child_path.clone()) {
            continue;
        }
        push_absent_schema_item(ctx, &child_path, *field_id, depth + 1, items, emitted);
    }
    for nested in contracts {
        push_contract_table_fields(ctx, nested.schema, base_path, depth, items, emitted);
    }
}

fn push_absent_schema_item(
    ctx: &DocContext<'_>,
    path: &str,
    id: NodeId,
    depth: usize,
    items: &mut Vec<DocItem>,
    emitted: &mut std::collections::HashSet<String>,
) {
    let module = ctx.module;
    let profile = ctx.profile;
    match module.get(id) {
        Some(Node::SchemaField { .. }) => {
            let (mut type_text, required, mut default_text, mut constraints, mut deprecated) =
                describe_schema(module, Some(id), &Value::Null);
            type_text = profile
                .redact_authored_text(&type_text)
                .unwrap_or(type_text);
            if let Some(text) = default_text.as_mut() {
                *text = profile
                    .redact_authored_text(text)
                    .unwrap_or_else(|| text.clone());
            }
            for constraint in constraints.iter_mut() {
                *constraint = profile
                    .redact_authored_text(constraint)
                    .unwrap_or_else(|| constraint.clone());
            }
            if let Some(text) = deprecated.as_mut() {
                *text = profile
                    .redact_authored_text(text)
                    .unwrap_or_else(|| text.clone());
            }
            let description = schema_description(module, Some(id))
                .map(|text| profile.redact_authored_text(&text).unwrap_or(text))
                .unwrap_or_default();
            items.push(DocItem {
                path: redact_doc_path(profile, path),
                depth,
                section: doc_section(profile, path),
                is_table: false,
                type_text,
                required,
                default_text,
                value_text: String::new(),
                description,
                constraints,
                deprecated,
            });
        }
        Some(Node::SchemaTable { fields, .. }) => {
            items.push(DocItem {
                path: redact_doc_path(profile, path),
                depth,
                section: doc_section(profile, path),
                is_table: true,
                type_text: "Table".to_string(),
                required: true,
                default_text: None,
                value_text: String::new(),
                description: String::new(),
                constraints: Vec::new(),
                deprecated: None,
            });
            for (name, child) in fields {
                let child_path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                if ctx.by_path.contains_key(&child_path) || !emitted.insert(child_path.clone()) {
                    continue;
                }
                push_absent_schema_item(ctx, &child_path, *child, depth + 1, items, emitted);
            }
        }
        Some(Node::SchemaArray { .. }) => {
            let (mut type_text, required, default_text, mut constraints, deprecated) =
                describe_schema(module, Some(id), &Value::Null);
            type_text = profile
                .redact_authored_text(&type_text)
                .unwrap_or(type_text);
            for constraint in constraints.iter_mut() {
                *constraint = profile
                    .redact_authored_text(constraint)
                    .unwrap_or_else(|| constraint.clone());
            }
            items.push(DocItem {
                path: redact_doc_path(profile, path),
                depth,
                section: doc_section(profile, path),
                is_table: false,
                type_text,
                required,
                default_text,
                value_text: String::new(),
                description: String::new(),
                constraints,
                deprecated,
            });
        }
        _ => {}
    }
}

/// Whole-field path redaction (L-P22): every path segment is a field name
/// decided by the any-length authored-text predicate, indices preserved.
fn redact_doc_path(profile: &crate::secret::SecretProfile, path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(path.len());
    for (index, segment) in path.split('.').enumerate() {
        if index > 0 {
            out.push('.');
        }
        let (key, indices) = match segment.find('[') {
            Some(bracket) => (&segment[..bracket], &segment[bracket..]),
            None => (segment, ""),
        };
        match profile.redact_authored_text(key) {
            Some(redacted) => out.push_str(&redacted),
            None => out.push_str(key),
        }
        out.push_str(indices);
    }
    out
}

fn doc_section(profile: &crate::secret::SecretProfile, path: &str) -> String {
    let raw = path.split('.').next().unwrap_or(path);
    let raw = raw.split('[').next().unwrap_or(raw);
    // Whole root field name: the field-name rule, any-length material.
    profile
        .redact_authored_text(raw)
        .unwrap_or_else(|| raw.to_string())
}

/// Schema `description` metadata for an item, if the schema node is a
/// field carrying one. Tables and arrays carry no description slot;
/// their prose comes from comments and annotations as before.
fn schema_description(module: &Module, schema: Option<NodeId>) -> Option<String> {
    match module.get(schema?) {
        Some(Node::SchemaField { field }) => literal_string(module, field.description),
        _ => None,
    }
}

/// Schema data for an item: (type text, required, default,
/// constraints, deprecated). Falls back to the value kind without a
/// schema; dynamic constraint expressions are skipped (validation
/// still enforces them).
fn describe_schema(
    module: &Module,
    schema: Option<NodeId>,
    val: &Value,
) -> (String, bool, Option<String>, Vec<String>, Option<String>) {
    let fallback = (value_kind_name(val), true, None, Vec::new(), None);
    let Some(id) = schema else {
        return fallback;
    };
    match module.get(id) {
        Some(Node::SchemaTable { closed, .. }) => (
            "Table".to_string(),
            true,
            None,
            if *closed {
                vec!["closed table".to_string()]
            } else {
                Vec::new()
            },
            None,
        ),
        Some(Node::SchemaArray { element }) => {
            let inner = match module.get(*element) {
                Some(Node::SchemaField { field }) => field.typ.name(),
                Some(Node::SchemaTable { .. }) => "Table".to_string(),
                Some(Node::SchemaArray { .. }) => "Array".to_string(),
                _ => "Any".to_string(),
            };
            (format!("Array<{inner}>"), true, None, Vec::new(), None)
        }
        Some(Node::SchemaField { field }) => {
            let mut constraints = Vec::new();
            match &field.typ {
                ActiveType::Int => {
                    push_bound(module, field.min, "min", &mut constraints);
                    push_bound(module, field.max, "max", &mut constraints);
                }
                ActiveType::Float => {
                    push_bound(module, field.min, "min", &mut constraints);
                    push_bound(module, field.max, "max", &mut constraints);
                }
                ActiveType::String => {
                    push_bound(module, field.min_len, "min_len", &mut constraints);
                    push_bound(module, field.max_len, "max_len", &mut constraints);
                    if let Some(pattern) = literal_string(module, field.pattern) {
                        constraints.push(format!("pattern `{pattern}`"));
                    }
                }
                _ => {}
            }
            let static_default = super::static_default(module, field);
            let default_text = match field.default.and_then(|d| module.get(d)) {
                Some(Node::Literal(value)) => Some(render_value(value)),
                // An all-literal interpolation is a static string; a
                // dynamic one is not a default the doc can spell.
                Some(Node::Interpolate { .. }) => static_default
                    .as_ref()
                    .and_then(|value| value.as_str())
                    .map(str::to_string),
                _ => None,
            };
            let required = !matches!(field.typ, ActiveType::Null) && static_default.is_none();
            (
                field.typ.name(),
                required,
                default_text,
                constraints,
                field.deprecated.clone(),
            )
        }
        _ => fallback,
    }
}

/// Schema node for a dotted value path: table segments index
/// `SchemaTable` fields; every index in a `key[i][j]` segment descends
/// one array level, so `matrix[0][1].cell` resolves to `cell`'s field.
fn schema_node_at(module: &Module, path: &str) -> Option<NodeId> {
    let mut id = module.schema?;
    for segment in path.split('.') {
        let key_end = segment.find('[').unwrap_or(segment.len());
        let key = &segment[..key_end];
        if !key.is_empty() {
            id = match module.get(id) {
                Some(Node::SchemaTable { fields, .. }) => *fields.get(key)?,
                Some(Node::SchemaArray { element }) => *element,
                _ => return None,
            };
        }
        for _ in segment.matches('[') {
            let Some(Node::SchemaArray { element }) = module.get(id) else {
                return None;
            };
            id = *element;
        }
    }
    Some(id)
}

fn push_bound(module: &Module, bound: Option<NodeId>, name: &str, constraints: &mut Vec<String>) {
    let rendered = match bound.and_then(|id| module.get(id)) {
        Some(Node::Literal(crate::ir::Value::Int(i))) => Some(i.to_string()),
        Some(Node::Literal(crate::ir::Value::Float(f))) => Some(f.to_string()),
        _ => None,
    };
    if let Some(text) = rendered {
        constraints.push(format!("{name} {text}"));
    }
}

fn value_kind_name(val: &Value) -> String {
    match val {
        Value::Null => "Null".to_string(),
        Value::Bool(_) => "Bool".to_string(),
        Value::Int(_) => "Int".to_string(),
        Value::Float(_) => "Float".to_string(),
        Value::String(_) => "String".to_string(),
        Value::DurationMs(_) => "Duration".to_string(),
        Value::Quantity(_, _) => "Quantity".to_string(),
        Value::Array(_) => "Array".to_string(),
        Value::Table(map) => format!("Table({})", map.len()),
        Value::Secret(_) => "Secret".to_string(),
        Value::Blob { .. } => "Blob".to_string(),
        Value::Instant(_) => "Instant".to_string(),
    }
}

/// Short safe rendering for documentation values: scalars inline,
/// composites by kind, secrets redacted.
fn render_value(val: &Value) -> String {
    match val {
        Value::Secret(_) => "***SECRET***".to_string(),
        Value::String(s) => s.clone(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        Value::DurationMs(ms) => format!("{ms} ms"),
        // L-P63: Instant has no source literal; render the wire wrapper.
        Value::Instant(epoch) => format!("{{\"$active.instant\":{{\"epoch_s\":{epoch}}}}}"),
        Value::Quantity(n, unit) => match unit {
            Unit::Percent => format!("{}%", n * 100.0),
            _ => format!("{n} {}", unit.suffix()),
        },
        Value::Array(items) => format!("array[{}]", items.len()),
        Value::Table(map) => format!("table{{{}}}", map.len()),
        // Identity only: docs never carry payload bytes.
        Value::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => {
            let identity =
                crate::blob::verified_identity(hash, *tainted, media_type, payload.as_ref());
            format!(
                "blob(blake3:{}, size={size})",
                crate::blob::hash_hex(&identity)
            )
        }
    }
}

fn strip_comment(text: &str) -> String {
    let stripped = text.trim_start_matches('#');
    stripped.strip_prefix(' ').unwrap_or(stripped).to_string()
}

// ------------------------------------------------------------------
// Markdown.
// ------------------------------------------------------------------

/// Reference page: `# Title`, one `## table` section per top-level
/// table (`## General` for root scalars), `### path` items with a
/// type/required/default/value line, description paragraphs,
/// constraint bullets, and deprecation quotes.
pub fn doc_to_markdown(title: &str, items: &[DocItem]) -> String {
    let mut out = format!("# {title}\n\n");
    let mut section: Option<&str> = None;
    for item in items {
        if section != Some(item.section.as_str()) {
            out.push_str(&format!("## {}\n\n", item.section));
            section = Some(item.section.as_str());
        }
        out.push_str(&format!("### {}\n\n", item.path));
        let mut line = format!("**Type:** {}", item.type_text);
        line.push_str(&format!(
            " · **Required:** {}",
            if item.required { "yes" } else { "no" }
        ));
        if let Some(default) = &item.default_text {
            line.push_str(&format!(" · **Default:** `{default}`"));
        }
        line.push_str(&format!(" · **Value:** `{}`", item.value_text));
        out.push_str(&line);
        out.push_str("\n\n");
        if !item.description.is_empty() {
            out.push_str(&item.description);
            out.push_str("\n\n");
        }
        for constraint in &item.constraints {
            out.push_str(&format!("- {constraint}\n"));
        }
        if !item.constraints.is_empty() {
            out.push('\n');
        }
        if let Some(reason) = &item.deprecated {
            if reason.is_empty() {
                out.push_str("> Deprecated.\n\n");
            } else {
                out.push_str(&format!("> Deprecated: {reason}\n\n"));
            }
        }
    }
    out
}

// ------------------------------------------------------------------
// HTML (single self-contained searchable page).
// ------------------------------------------------------------------

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// One page with inline CSS and a filter box: typing hides
/// non-matching `.field` blocks (substring, case-insensitive).
pub fn doc_to_html(title: &str, items: &[DocItem]) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str(&format!("<title>{}</title>\n", escape_html(title)));
    out.push_str(
        "<style>body{font-family:sans-serif;max-width:60em;margin:2em auto;padding:0 1em}\
        .field{border-top:1px solid #ccc;padding:.5em 0}code{background:#f4f4f4;padding:0 .3em}\
        #q{width:100%;font-size:1.1em;padding:.3em;margin:1em 0}</style>\n",
    );
    out.push_str("</head>\n<body>\n");
    out.push_str(&format!("<h1>{}</h1>\n", escape_html(title)));
    out.push_str(
        "<input type=\"search\" id=\"q\" placeholder=\"Filter fields…\" oninput=\"\
        const q=this.value.toLowerCase();\
        document.querySelectorAll('.field').forEach(el=>{\
        el.style.display=el.textContent.toLowerCase().includes(q)?'':'none'})\">\n",
    );
    let mut section: Option<&str> = None;
    for item in items {
        if section != Some(item.section.as_str()) {
            out.push_str(&format!("<h2>{}</h2>\n", escape_html(&item.section)));
            section = Some(item.section.as_str());
        }
        out.push_str("<div class=\"field\">\n");
        out.push_str(&format!(
            "<h3><code>{}</code></h3>\n",
            escape_html(&item.path)
        ));
        out.push_str("<p>");
        out.push_str(&format!(
            "<code>{}</code> · {} · <code>{}</code>",
            escape_html(&item.type_text),
            if item.required {
                "required"
            } else {
                "optional"
            },
            escape_html(&item.value_text),
        ));
        if let Some(default) = &item.default_text {
            out.push_str(&format!(" · default <code>{}</code>", escape_html(default)));
        }
        out.push_str("</p>\n");
        for para in item.description.split("\n\n") {
            if !para.is_empty() {
                out.push_str(&format!("<p>{}</p>\n", escape_html(para)));
            }
        }
        if !item.constraints.is_empty() {
            out.push_str("<ul>\n");
            for constraint in &item.constraints {
                out.push_str(&format!(
                    "<li><code>{}</code></li>\n",
                    escape_html(constraint)
                ));
            }
            out.push_str("</ul>\n");
        }
        if let Some(reason) = &item.deprecated {
            if reason.is_empty() {
                out.push_str("<p><strong>Deprecated.</strong></p>\n");
            } else {
                out.push_str(&format!(
                    "<p><strong>Deprecated:</strong> {}</p>\n",
                    escape_html(reason)
                ));
            }
        }
        out.push_str("</div>\n");
    }
    out.push_str("</body>\n</html>\n");
    out
}

// ------------------------------------------------------------------
// Man page.
// ------------------------------------------------------------------

/// Escape one output line for man(7): backslashes doubled, and a
/// `\&` guard before leading `'` or `.` (which would otherwise open
/// a request or macro).
fn escape_man_line(line: &str) -> String {
    let mut out = line.replace('\\', "\\\\");
    if out.starts_with('\'') || out.starts_with('.') {
        out.insert_str(0, "\\&");
    }
    out
}

/// Man page: `.TH` header, `.SH NAME` summary, one `.TP` entry per
/// item with type/required/value/description body lines.
pub fn doc_to_man(title: &str, items: &[DocItem]) -> String {
    let mut out = format!(".TH \"{}\" 5\n", title.to_uppercase().replace('"', ""));
    out.push_str(".SH NAME\n");
    out.push_str(&escape_man_line(&format!(
        "{title} \\- configuration reference"
    )));
    out.push('\n');
    out.push_str(".SH FIELDS\n");
    for item in items {
        out.push_str(".TP\n");
        out.push_str(&escape_man_line(&item.path));
        out.push('\n');
        let mut body = format!(
            "Type: {}. Required: {}. Value: {}.",
            item.type_text,
            if item.required { "yes" } else { "no" },
            item.value_text
        );
        if let Some(default) = &item.default_text {
            body.push_str(&format!(" Default: {default}."));
        }
        if !item.constraints.is_empty() {
            body.push_str(&format!(" Constraints: {}.", item.constraints.join("; ")));
        }
        if let Some(reason) = &item.deprecated {
            if reason.is_empty() {
                body.push_str(" Deprecated.");
            } else {
                body.push_str(&format!(" Deprecated: {reason}."));
            }
        }
        for line in body.split('\n') {
            out.push_str(&escape_man_line(line));
            out.push('\n');
        }
        for para in item.description.split("\n\n") {
            if para.is_empty() {
                continue;
            }
            for line in para.split('\n') {
                out.push_str(&escape_man_line(line));
                out.push('\n');
            }
            out.push_str(".br\n");
        }
    }
    out
}
