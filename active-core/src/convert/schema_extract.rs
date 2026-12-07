//! Redacted schema-only extraction for live-config retention (L-P59 §6.8).
//!
//! Compatibility needs old and new schema modules, but a journaled copy of
//! the parsed document would put source text and secret literals on disk.
//! This module builds a deterministic, self-contained schema form instead:
//! exactly the closure reachable from the schema roots, with material
//! expressions replaced by the secret marker. [`module_from_schema_form`]
//! rebuilds a module that `compat::compare` accepts, so compatibility
//! findings survive a restart without retaining source.
//!
//! The encoding is canonical: defined field order, length-prefixed strings,
//! no map iteration order. Two identical schema closures produce identical
//! bytes. Every node variant is encoded explicitly; an expression variant
//! this module cannot preserve is refused, never silently dropped.

use std::collections::{HashMap, HashSet};

use crate::ir::{
    BinOp, CheckRule, InterpPart, Module, Node, NodeId, PatchOp, SchemaField, SchemaMeta,
    SemanticTag, UnOp, Value,
};
use crate::secret::{SecretProfile, MARKER};
use crate::types::{ActiveType, Constraint, Unit};

/// Domain separator for the canonical schema-form hash.
pub const SCHEMA_FORM_HASH_DOMAIN: &[u8] = b"active/live-config/schema-form/v1\0";

/// The largest schema form accepted, matching the document payload ceiling.
pub const MAX_SCHEMA_FORM_BYTES: usize = 32 * 1024 * 1024;

/// The largest schema-form value nesting accepted. A hostile retained form
/// cannot exhaust the stack during compatibility or recovery.
const MAX_SCHEMA_FORM_DEPTH: usize = 256;

/// The header every schema form starts with.
const FORM_MAGIC: &[u8] = b"active-live-schema\0";
/// The format version. A bump is a format change. Version 2 adds the
/// root-schema `check` rules; version 1 forms decode with no checks.
const FORM_VERSION: u32 = 2;
/// A hostile count cannot force an allocation past this many entries.
const MAX_FORM_ENTRIES: usize = 1_000_000;

/// A schema-closure encoding failure. The caller refuses the mutation; no
/// source text is ever used as a fallback.
pub type ExtractError = &'static str;

const T_LITERAL: u8 = 0;
const T_ENV: u8 = 1;
const T_CONTENT: u8 = 3;
const T_REF: u8 = 4;
const T_IDENT: u8 = 5;
const T_INTERPOLATE: u8 = 6;
const T_BINARY: u8 = 7;
const T_UNARY: u8 = 8;
const T_ARRAY: u8 = 9;
const T_COMPREHENSION: u8 = 10;
const T_TABLE: u8 = 11;
const T_QUANTITY: u8 = 12;
const T_APPLY: u8 = 13;
const T_PATCH: u8 = 14;
const T_SCHEMA_FIELD: u8 = 15;
const T_SCHEMA_TABLE: u8 = 16;
const T_SCHEMA_ARRAY: u8 = 17;
const T_SEMANTIC: u8 = 18;
const T_REDACTED: u8 = 19;

const V_NULL: u8 = 0;
const V_BOOL: u8 = 1;
const V_INT: u8 = 2;
const V_FLOAT: u8 = 3;
const V_STRING: u8 = 4;
const V_DURATION: u8 = 5;
const V_QUANTITY: u8 = 6;
const V_ARRAY: u8 = 7;
const V_TABLE: u8 = 8;
const V_BLOB: u8 = 9;
const V_REDACTED: u8 = 10;

/// Extract the redacted schema-only form of a parsed module.
///
/// `Ok(None)` only when the document declares no schema at all. A schema
/// expression this encoder cannot preserve is an error: the caller refuses
/// the mutation rather than journaling something weaker.
pub fn extract_schema_form(
    module: &Module,
    profile: &SecretProfile,
) -> Result<Option<Vec<u8>>, ExtractError> {
    if module.schema.is_none() && module.schemas.is_empty() {
        return Ok(None);
    }
    let mut roots: Vec<NodeId> = module.schemas.values().copied().collect();
    roots.sort_by_key(|id| id.0);
    if let Some(root) = module.schema {
        roots.push(root);
    }
    let mut order = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        collect(module, root, profile, &mut seen, &mut order, 0)?;
    }
    if order.is_empty() {
        return Err("schema root is missing");
    }
    let indices: HashMap<NodeId, u32> = order
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, index as u32))
        .collect();

    let mut writer = Writer::new();
    writer.raw(FORM_MAGIC);
    writer.u32(FORM_VERSION);
    {
        let count = writer.checked_count(order.len());
        writer.u32(count);
    }
    for id in &order {
        encode_node(&mut writer, module, *id, &indices, profile)?;
    }
    match module.schema {
        Some(root) => {
            writer.u8(1);
            writer.u32(*indices.get(&root).ok_or("schema root is unreachable")?);
        }
        None => writer.u8(0),
    }
    let mut named: Vec<(&String, &NodeId)> = module.schemas.iter().collect();
    named.sort_by(|a, b| a.0.cmp(b.0));
    {
        let count = writer.checked_count(named.len());
        writer.u32(count);
    }
    for (name, id) in named {
        writer.text(name);
        writer.u32(*indices.get(id).ok_or("named schema is unreachable")?);
    }
    // Cross-field check rules are not node-closure content, but C045 compares
    // them. Retain the effective root's redacted (name, source) pairs so a
    // check add/remove/reword can never disappear from compatibility.
    let checks: &[CheckRule] = module
        .schema
        .and_then(|root| module.schema_checks.get(&root))
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    {
        let count = writer.checked_count(checks.len());
        writer.u32(count);
    }
    for rule in checks {
        writer.text(&sweep(profile, &rule.name));
        writer.text(&sweep(profile, &rule.source));
    }
    Ok(Some(writer.finish()?))
}

/// The canonical identity of a schema form: `sha256:<hex>` over the
/// domain-separated bytes.
pub fn schema_form_hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(SCHEMA_FORM_HASH_DOMAIN);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    let digest: [u8; 32] = hasher.finalize().into();
    format!("sha256:{}", crate::blob::hash_hex(&digest))
}

/// Rebuild a module from a schema form for `compat::compare`.
///
/// The module carries only the retained schema closure: no root value tree,
/// no bindings, no source text, no spans. Every reference is bounds-checked
/// and trailing bytes are refused.
pub fn module_from_schema_form(bytes: &[u8]) -> Result<Module, ExtractError> {
    if bytes.len() > MAX_SCHEMA_FORM_BYTES {
        return Err("schema form exceeds its size ceiling");
    }
    let mut reader = Reader::new(bytes);
    if reader.bytes(FORM_MAGIC.len())? != FORM_MAGIC {
        return Err("schema form header is invalid");
    }
    let version = reader.u32()?;
    if version == 0 || version > FORM_VERSION {
        return Err("schema form version is unsupported");
    }
    let count = reader.count()?;
    if count == 0 {
        return Err("schema form has no nodes");
    }
    let mut arena: Vec<Node> = Vec::with_capacity(count);
    for _ in 0..count {
        arena.push(decode_node(&mut reader, count)?);
    }
    let has_root = reader.u8()?;
    let root = match has_root {
        0 => None,
        1 => Some(NodeId(reader.index(count)?)),
        _ => return Err("schema form root flag is invalid"),
    };
    let named_count = reader.count()?;
    let mut schemas = HashMap::new();
    for _ in 0..named_count {
        let name = reader.text()?;
        let id = NodeId(reader.index(count)?);
        schemas.insert(name, id);
    }
    let mut checks = Vec::new();
    if version >= 2 {
        let check_count = reader.count()?;
        for _ in 0..check_count {
            let name = reader.text()?;
            let source = reader.text()?;
            checks.push(CheckRule {
                name,
                source,
                expr: NodeId(0),
                span: crate::diag::Span {
                    line: 0,
                    column: 0,
                    end_line: 0,
                    end_column: 0,
                },
            });
        }
    }
    if !reader.is_empty() {
        return Err("schema form has trailing bytes");
    }
    let mut module = empty_module();
    module.arena = arena;
    module.schema = root;
    module.schemas = schemas;
    if !checks.is_empty() {
        let root = root.ok_or("schema form has checks but no root")?;
        module.schema_checks.insert(root, checks);
    }
    Ok(module)
}

/// A module with no value tree, source, or metadata: the container the
/// schema form is rebuilt into.
fn empty_module() -> Module {
    Module {
        arena: Vec::new(),
        bindings: HashMap::new(),
        graph: petgraph::graph::DiGraph::new(),
        node_to_graph: HashMap::new(),
        root: None,
        schemas: HashMap::new(),
        diagnostics: Vec::new(),
        source_name: "schema-extraction".to_string(),
        source_sha256: String::new(),
        source_text: String::new(),
        node_spans: HashMap::new(),
        node_files: HashMap::new(),
        healing: Vec::new(),
        trivia: Vec::new(),
        source_style: crate::ir::Style::Brace,
        includes: Vec::new(),
        include_pins: Vec::new(),
        include_resolutions: Vec::new(),
        include_sources: Default::default(),
        profiles: Default::default(),
        patches: Vec::new(),
        schema: None,
        annotations: HashMap::new(),
        schema_checks: HashMap::new(),
        check_nodes: HashSet::new(),
        merge_pending: HashMap::new(),
        repeated_tables: HashMap::new(),
        body_fields: HashMap::new(),
        replaced_paths: HashSet::new(),
        replaced_sources: Default::default(),
        depends_on: HashMap::new(),
        mode: crate::ir::Mode::Config,
        mode_marker: false,
        capabilities: Vec::new(),
        mixed_syntax: false,
        origins: HashMap::new(),
        parse_node_cap: 0,
    }
}

fn is_schema_node(node: &Node) -> bool {
    matches!(
        node,
        Node::SchemaField { .. } | Node::SchemaTable { .. } | Node::SchemaArray { .. }
    )
}

/// Depth-first closure from a schema root. A material expression node is a
/// leaf: its children are secret material and are never encoded.
fn collect(
    module: &Module,
    id: NodeId,
    profile: &SecretProfile,
    seen: &mut HashSet<NodeId>,
    order: &mut Vec<NodeId>,
    depth: usize,
) -> Result<(), ExtractError> {
    if depth > MAX_SCHEMA_FORM_DEPTH {
        return Err("schema is nested too deeply");
    }
    if !seen.insert(id) {
        return Ok(());
    }
    let Some(node) = module.get(id) else {
        return Ok(());
    };
    order.push(id);
    if !is_schema_node(node) && profile.node_is_secret(id) {
        return Ok(());
    }
    let mut children: Vec<NodeId> = Vec::new();
    match node {
        Node::Env { name: _, default } => {
            if let Some(id) = default {
                children.push(*id);
            }
        }
        Node::Secret { locator } => children.push(*locator),
        Node::ContentAddressed { media_type, data } => {
            children.push(*media_type);
            children.push(*data);
        }
        Node::Ref(target) => children.push(*target),
        Node::Interpolate { parts } => {
            for part in parts {
                if let InterpPart::Expr(inner) = part {
                    children.push(*inner);
                }
            }
        }
        Node::Binary { lhs, rhs, .. } => {
            children.push(*lhs);
            children.push(*rhs);
        }
        Node::Unary { expr, .. } => children.push(*expr),
        Node::Array { elements } => children.extend(elements.iter().copied()),
        Node::Comprehension {
            element, source, ..
        } => {
            children.push(*element);
            children.push(*source);
        }
        Node::Table { fields } => children.extend(fields.values().copied()),
        Node::Quantity { value, .. } => children.push(*value),
        Node::ApplyConstraint { target, .. } => children.push(*target),
        Node::PatchDirective { op } => {
            if let PatchOp::Set { value, .. } = op {
                children.push(*value);
            }
        }
        Node::SchemaField { field } => {
            for slot in field_slots(field) {
                children.extend(slot);
            }
            children.extend(field.one_of.iter().copied());
        }
        Node::SchemaTable { fields, .. } => children.extend(fields.values().copied()),
        Node::SchemaArray { element } => children.push(*element),
        Node::Semantic { inner, .. } => children.push(*inner),
        Node::Literal(_) | Node::Ident(_) => {}
    }
    for child in children {
        collect(module, child, profile, seen, order, depth + 1)?;
    }
    Ok(())
}

fn field_slots(field: &SchemaField) -> [Option<NodeId>; 12] {
    [
        field.min,
        field.max,
        field.min_len,
        field.max_len,
        field.pattern,
        field.format,
        field.description,
        field.enum_descriptions,
        field.requires,
        field.default,
        field.blob_media_type,
        field.blob_max_size,
    ]
}

fn encode_node(
    writer: &mut Writer,
    module: &Module,
    id: NodeId,
    indices: &HashMap<NodeId, u32>,
    profile: &SecretProfile,
) -> Result<(), ExtractError> {
    let node = module
        .get(id)
        .ok_or("schema closure references a missing node")?;
    if !is_schema_node(node) && profile.node_is_secret(id) {
        writer.u8(T_REDACTED);
        return Ok(());
    }
    match node {
        Node::Literal(value) => {
            writer.u8(T_LITERAL);
            encode_value(writer, value, profile, 0)?;
        }
        Node::Env { name, default } => {
            writer.u8(T_ENV);
            writer.text(&sweep(profile, name));
            encode_optional_index(writer, *default, indices)?;
        }
        Node::Secret { .. } => writer.u8(T_REDACTED),
        Node::ContentAddressed { media_type, data } => {
            writer.u8(T_CONTENT);
            writer.u32(index_of(*media_type, indices)?);
            writer.u32(index_of(*data, indices)?);
        }
        Node::Ref(target) => {
            writer.u8(T_REF);
            writer.u32(index_of(*target, indices)?);
        }
        Node::Ident(name) => {
            writer.u8(T_IDENT);
            writer.text(&sweep(profile, name));
        }
        Node::Interpolate { parts } => {
            writer.u8(T_INTERPOLATE);
            {
                let count = writer.checked_count(parts.len());
                writer.u32(count);
            }
            for part in parts {
                match part {
                    InterpPart::Literal(text) => {
                        writer.u8(0);
                        writer.text(&sweep(profile, text));
                    }
                    InterpPart::Expr(inner) => {
                        writer.u8(1);
                        writer.u32(index_of(*inner, indices)?);
                    }
                }
            }
        }
        Node::Binary { op, lhs, rhs } => {
            writer.u8(T_BINARY);
            writer.u8(binary_tag(*op));
            writer.u32(index_of(*lhs, indices)?);
            writer.u32(index_of(*rhs, indices)?);
        }
        Node::Unary { op, expr } => {
            writer.u8(T_UNARY);
            writer.u8(match op {
                UnOp::Neg => 0,
                UnOp::Not => 1,
            });
            writer.u32(index_of(*expr, indices)?);
        }
        Node::Array { elements } => {
            writer.u8(T_ARRAY);
            {
                let count = writer.checked_count(elements.len());
                writer.u32(count);
            }
            for element in elements {
                writer.u32(index_of(*element, indices)?);
            }
        }
        Node::Comprehension {
            element,
            binder,
            source,
        } => {
            writer.u8(T_COMPREHENSION);
            writer.u32(index_of(*element, indices)?);
            writer.text(&sweep(profile, binder));
            writer.u32(index_of(*source, indices)?);
        }
        Node::Table { fields } => {
            writer.u8(T_TABLE);
            {
                let count = writer.checked_count(fields.len());
                writer.u32(count);
            }
            for (name, value) in fields {
                writer.text(&sweep(profile, name));
                writer.u32(index_of(*value, indices)?);
            }
        }
        Node::Quantity { value, unit } => {
            writer.u8(T_QUANTITY);
            writer.u32(index_of(*value, indices)?);
            writer.text(&unit.suffix());
        }
        Node::ApplyConstraint { target, constraint } => {
            writer.u8(T_APPLY);
            writer.u32(index_of(*target, indices)?);
            encode_constraint(writer, constraint, profile);
        }
        Node::PatchDirective { op } => {
            writer.u8(T_PATCH);
            match op {
                PatchOp::Set { path, value } => {
                    writer.u8(0);
                    writer.text(&sweep(profile, path));
                    writer.u32(index_of(*value, indices)?);
                }
                PatchOp::Remove { path } => {
                    writer.u8(1);
                    writer.text(&sweep(profile, path));
                }
                PatchOp::Rename { from, to } => {
                    writer.u8(2);
                    writer.text(&sweep(profile, from));
                    writer.text(&sweep(profile, to));
                }
            }
        }
        Node::SchemaField { field } => {
            writer.u8(T_SCHEMA_FIELD);
            encode_type(writer, &field.typ, profile);
            for slot in field_slots(field) {
                encode_optional_index(writer, slot, indices)?;
            }
            writer.optional_text(field.removed_in.as_deref().map(|text| sweep(profile, text)));
            writer.optional_text(field.deprecated.as_deref().map(|text| sweep(profile, text)));
            {
                let count = writer.checked_count(field.one_of.len());
                writer.u32(count);
            }
            for branch in &field.one_of {
                writer.u32(index_of(*branch, indices)?);
            }
        }
        Node::SchemaTable {
            fields,
            closed,
            meta,
        } => {
            writer.u8(T_SCHEMA_TABLE);
            {
                let count = writer.checked_count(fields.len());
                writer.u32(count);
            }
            for (name, child) in fields {
                writer.text(&sweep(profile, name));
                writer.u32(index_of(*child, indices)?);
            }
            writer.bool(*closed);
            encode_meta(writer, meta, profile);
        }
        Node::SchemaArray { element } => {
            writer.u8(T_SCHEMA_ARRAY);
            writer.u32(index_of(*element, indices)?);
        }
        Node::Semantic { tag, inner } => {
            writer.u8(T_SEMANTIC);
            writer.u8(match tag {
                SemanticTag::Prompt => 0,
                SemanticTag::Policy => 1,
                SemanticTag::Template => 2,
            });
            writer.u32(index_of(*inner, indices)?);
        }
    }
    Ok(())
}

fn encode_type(writer: &mut Writer, typ: &ActiveType, profile: &SecretProfile) {
    match typ {
        ActiveType::Null => writer.u8(0),
        ActiveType::Bool => writer.u8(1),
        ActiveType::Int => writer.u8(2),
        ActiveType::Float => writer.u8(3),
        ActiveType::String => writer.u8(4),
        ActiveType::Duration => writer.u8(5),
        ActiveType::Bytes => writer.u8(6),
        ActiveType::Table { closed } => {
            writer.u8(7);
            writer.bool(*closed);
        }
        ActiveType::Enum(members) => {
            writer.u8(8);
            let count = writer.checked_count(members.len());
            writer.u32(count);
            for member in members {
                writer.text(&sweep(profile, member));
            }
        }
        ActiveType::Secret => writer.u8(9),
        ActiveType::Blob => writer.u8(10),
        ActiveType::Any => writer.u8(11),
        ActiveType::OneOf => writer.u8(12),
    }
}

fn decode_type(reader: &mut Reader<'_>) -> Result<ActiveType, ExtractError> {
    Ok(match reader.u8()? {
        0 => ActiveType::Null,
        1 => ActiveType::Bool,
        2 => ActiveType::Int,
        3 => ActiveType::Float,
        4 => ActiveType::String,
        5 => ActiveType::Duration,
        6 => ActiveType::Bytes,
        7 => ActiveType::Table {
            closed: reader.bool()?,
        },
        8 => {
            let count = reader.count()?;
            let mut members = Vec::with_capacity(count);
            for _ in 0..count {
                members.push(reader.text()?);
            }
            ActiveType::Enum(members)
        }
        9 => ActiveType::Secret,
        10 => ActiveType::Blob,
        11 => ActiveType::Any,
        12 => ActiveType::OneOf,
        _ => return Err("schema form type tag is invalid"),
    })
}

fn encode_meta(writer: &mut Writer, meta: &SchemaMeta, profile: &SecretProfile) {
    writer.optional_text(meta.version.as_deref().map(|text| sweep(profile, text)));
    writer.optional_text(meta.min_reader.as_deref().map(|text| sweep(profile, text)));
    writer.optional_text(meta.min_writer.as_deref().map(|text| sweep(profile, text)));
}

fn decode_meta(reader: &mut Reader<'_>) -> Result<SchemaMeta, ExtractError> {
    Ok(SchemaMeta {
        version: reader.optional_text()?,
        min_reader: reader.optional_text()?,
        min_writer: reader.optional_text()?,
    })
}

fn encode_constraint(writer: &mut Writer, constraint: &Constraint, profile: &SecretProfile) {
    match constraint {
        Constraint::MinMax { min, max } => {
            writer.u8(0);
            writer.optional_i64(*min);
            writer.optional_i64(*max);
        }
        Constraint::Enum(members) => {
            writer.u8(1);
            let count = writer.checked_count(members.len());
            writer.u32(count);
            for member in members {
                writer.text(&sweep(profile, member));
            }
        }
        Constraint::Pattern(text) => {
            writer.u8(2);
            writer.text(&sweep(profile, text));
        }
        Constraint::Odd => writer.u8(3),
        Constraint::Custom(text) => {
            writer.u8(4);
            writer.text(&sweep(profile, text));
        }
    }
}

fn decode_constraint(reader: &mut Reader<'_>) -> Result<Constraint, ExtractError> {
    Ok(match reader.u8()? {
        0 => Constraint::MinMax {
            min: reader.optional_i64()?,
            max: reader.optional_i64()?,
        },
        1 => {
            let count = reader.count()?;
            let mut members = Vec::with_capacity(count);
            for _ in 0..count {
                members.push(reader.text()?);
            }
            Constraint::Enum(members)
        }
        2 => Constraint::Pattern(reader.text()?),
        3 => Constraint::Odd,
        4 => Constraint::Custom(reader.text()?),
        _ => return Err("schema form constraint tag is invalid"),
    })
}

fn encode_value(
    writer: &mut Writer,
    value: &Value,
    profile: &SecretProfile,
    depth: usize,
) -> Result<(), ExtractError> {
    if depth > MAX_SCHEMA_FORM_DEPTH {
        return Err("schema form value is nested too deeply");
    }
    match value {
        Value::Null => writer.u8(V_NULL),
        Value::Bool(flag) => {
            writer.u8(V_BOOL);
            writer.bool(*flag);
        }
        Value::Int(number) => {
            writer.u8(V_INT);
            writer.i64(*number);
        }
        Value::Float(number) => {
            writer.u8(V_FLOAT);
            writer.u64(number.to_bits());
        }
        Value::String(text) => {
            writer.u8(V_STRING);
            writer.text(&sweep(profile, text));
        }
        Value::DurationMs(ms) => {
            writer.u8(V_DURATION);
            writer.u64(*ms);
        }
        Value::Quantity(amount, unit) => {
            writer.u8(V_QUANTITY);
            writer.u64(amount.to_bits());
            writer.text(&unit.suffix());
        }
        Value::Array(items) => {
            writer.u8(V_ARRAY);
            {
                let count = writer.checked_count(items.len());
                writer.u32(count);
            }
            for item in items {
                encode_value(writer, item, profile, depth + 1)?;
            }
        }
        Value::Table(entries) => {
            writer.u8(V_TABLE);
            {
                let count = writer.checked_count(entries.len());
                writer.u32(count);
            }
            for (name, item) in entries {
                writer.text(&sweep(profile, name));
                encode_value(writer, item, profile, depth + 1)?;
            }
        }
        Value::Secret(_) => writer.u8(V_REDACTED),
        Value::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => {
            if *tainted {
                // A tainted identity, size, hash, and media type are all
                // material: only presence may be retained.
                writer.u8(V_REDACTED);
                return Ok(());
            }
            writer.u8(V_BLOB);
            writer.raw(hash);
            writer.u64(*size);
            writer.text(&sweep(profile, media_type));
            match payload {
                Some(bytes) => {
                    writer.u8(1);
                    writer.bytes(bytes);
                }
                None => writer.u8(0),
            }
        }
    }
    Ok(())
}

fn decode_value(reader: &mut Reader<'_>, depth: usize) -> Result<Value, ExtractError> {
    if depth > MAX_SCHEMA_FORM_DEPTH {
        return Err("schema form value is nested too deeply");
    }
    Ok(match reader.u8()? {
        V_NULL => Value::Null,
        V_BOOL => Value::Bool(reader.bool()?),
        V_INT => Value::Int(reader.i64()?),
        V_FLOAT => Value::Float(f64::from_bits(reader.u64()?)),
        V_STRING => Value::String(reader.text()?),
        V_DURATION => Value::DurationMs(reader.u64()?),
        V_QUANTITY => {
            let amount = f64::from_bits(reader.u64()?);
            let unit =
                Unit::from_suffix(&reader.text()?).ok_or("schema form quantity unit is unknown")?;
            Value::Quantity(amount, unit)
        }
        V_ARRAY => {
            let count = reader.count()?;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(decode_value(reader, depth + 1)?);
            }
            Value::Array(items)
        }
        V_TABLE => {
            let count = reader.count()?;
            let mut entries = indexmap::IndexMap::with_capacity(count);
            for _ in 0..count {
                let name = reader.text()?;
                entries.insert(name, decode_value(reader, depth + 1)?);
            }
            Value::Table(entries)
        }
        V_BLOB => {
            let hash: [u8; 32] = reader
                .bytes(32)?
                .try_into()
                .map_err(|_| "schema form blob hash is truncated")?;
            let size = reader.u64()?;
            let media_type = reader.text()?;
            let payload = match reader.u8()? {
                0 => None,
                1 => {
                    let length = reader.count()?;
                    Some(reader.bytes(length)?.to_vec())
                }
                _ => return Err("schema form blob payload flag is invalid"),
            };
            Value::Blob {
                hash,
                size,
                tainted: false,
                media_type,
                payload,
            }
        }
        V_REDACTED => Value::String(MARKER.to_string()),
        _ => return Err("schema form value tag is invalid"),
    })
}

fn decode_node(reader: &mut Reader<'_>, count: usize) -> Result<Node, ExtractError> {
    Ok(match reader.u8()? {
        T_REDACTED => Node::Literal(Value::String(MARKER.to_string())),
        T_LITERAL => Node::Literal(decode_value(reader, 0)?),
        T_ENV => Node::Env {
            name: reader.text()?,
            default: reader.optional_index(count)?,
        },
        T_CONTENT => Node::ContentAddressed {
            media_type: NodeId(reader.index(count)?),
            data: NodeId(reader.index(count)?),
        },
        T_REF => Node::Ref(NodeId(reader.index(count)?)),
        T_IDENT => Node::Ident(reader.text()?),
        T_INTERPOLATE => {
            let count = reader.count()?;
            let mut parts = Vec::with_capacity(count);
            for _ in 0..count {
                parts.push(match reader.u8()? {
                    0 => InterpPart::Literal(reader.text()?),
                    1 => InterpPart::Expr(NodeId(reader.index(count)?)),
                    _ => return Err("schema form interpolation part is invalid"),
                });
            }
            Node::Interpolate { parts }
        }
        T_BINARY => Node::Binary {
            op: match reader.u8()? {
                0 => BinOp::Add,
                1 => BinOp::Sub,
                2 => BinOp::Mul,
                3 => BinOp::Div,
                4 => BinOp::Eq,
                5 => BinOp::Ne,
                6 => BinOp::Lt,
                7 => BinOp::Le,
                8 => BinOp::Gt,
                9 => BinOp::Ge,
                10 => BinOp::And,
                11 => BinOp::Or,
                _ => return Err("schema form binary operator is invalid"),
            },
            lhs: NodeId(reader.index(count)?),
            rhs: NodeId(reader.index(count)?),
        },
        T_UNARY => Node::Unary {
            op: match reader.u8()? {
                0 => UnOp::Neg,
                1 => UnOp::Not,
                _ => return Err("schema form unary operator is invalid"),
            },
            expr: NodeId(reader.index(count)?),
        },
        T_ARRAY => {
            let item_count = reader.count()?;
            let mut elements = Vec::with_capacity(item_count);
            for _ in 0..item_count {
                elements.push(NodeId(reader.index(count)?));
            }
            Node::Array { elements }
        }
        T_COMPREHENSION => Node::Comprehension {
            element: NodeId(reader.index(count)?),
            binder: reader.text()?,
            source: NodeId(reader.index(count)?),
        },
        T_TABLE => {
            let field_count = reader.count()?;
            let mut fields = indexmap::IndexMap::with_capacity(field_count);
            for _ in 0..field_count {
                let name = reader.text()?;
                fields.insert(name, NodeId(reader.index(count)?));
            }
            Node::Table { fields }
        }
        T_QUANTITY => {
            let value = NodeId(reader.index(count)?);
            let unit =
                Unit::from_suffix(&reader.text()?).ok_or("schema form quantity unit is unknown")?;
            Node::Quantity { value, unit }
        }
        T_APPLY => Node::ApplyConstraint {
            target: NodeId(reader.index(count)?),
            constraint: decode_constraint(reader)?,
        },
        T_PATCH => Node::PatchDirective {
            op: match reader.u8()? {
                0 => PatchOp::Set {
                    path: reader.text()?,
                    value: NodeId(reader.index(count)?),
                },
                1 => PatchOp::Remove {
                    path: reader.text()?,
                },
                2 => PatchOp::Rename {
                    from: reader.text()?,
                    to: reader.text()?,
                },
                _ => return Err("schema form patch operation is invalid"),
            },
        },
        T_SCHEMA_FIELD => {
            let typ = decode_type(reader)?;
            let mut slots: [Option<NodeId>; 12] = [None; 12];
            for slot in &mut slots {
                *slot = reader.optional_index(count)?;
            }
            let removed_in = reader.optional_text()?;
            let deprecated = reader.optional_text()?;
            let branch_count = reader.count()?;
            let mut one_of = Vec::with_capacity(branch_count);
            for _ in 0..branch_count {
                one_of.push(NodeId(reader.index(count)?));
            }
            Node::SchemaField {
                field: SchemaField {
                    typ,
                    min: slots[0],
                    max: slots[1],
                    min_len: slots[2],
                    max_len: slots[3],
                    pattern: slots[4],
                    format: slots[5],
                    description: slots[6],
                    enum_descriptions: slots[7],
                    requires: slots[8],
                    default: slots[9],
                    blob_media_type: slots[10],
                    blob_max_size: slots[11],
                    removed_in,
                    deprecated,
                    one_of,
                    span: None,
                },
            }
        }
        T_SCHEMA_TABLE => {
            let field_count = reader.count()?;
            let mut fields = indexmap::IndexMap::with_capacity(field_count);
            for _ in 0..field_count {
                let name = reader.text()?;
                fields.insert(name, NodeId(reader.index(count)?));
            }
            Node::SchemaTable {
                fields,
                closed: reader.bool()?,
                meta: decode_meta(reader)?,
            }
        }
        T_SCHEMA_ARRAY => Node::SchemaArray {
            element: NodeId(reader.index(count)?),
        },
        T_SEMANTIC => Node::Semantic {
            tag: match reader.u8()? {
                0 => SemanticTag::Prompt,
                1 => SemanticTag::Policy,
                2 => SemanticTag::Template,
                _ => return Err("schema form semantic tag is invalid"),
            },
            inner: NodeId(reader.index(count)?),
        },
        _ => return Err("schema form node tag is invalid"),
    })
}

fn encode_optional_index(
    writer: &mut Writer,
    value: Option<NodeId>,
    indices: &HashMap<NodeId, u32>,
) -> Result<(), ExtractError> {
    match value {
        Some(id) => {
            writer.u8(1);
            writer.u32(index_of(id, indices)?);
        }
        None => writer.u8(0),
    }
    Ok(())
}

fn index_of(id: NodeId, indices: &HashMap<NodeId, u32>) -> Result<u32, ExtractError> {
    indices
        .get(&id)
        .copied()
        .ok_or("schema expression is unreachable")
}

fn binary_tag(op: BinOp) -> u8 {
    match op {
        BinOp::Add => 0,
        BinOp::Sub => 1,
        BinOp::Mul => 2,
        BinOp::Div => 3,
        BinOp::Eq => 4,
        BinOp::Ne => 5,
        BinOp::Lt => 6,
        BinOp::Le => 7,
        BinOp::Gt => 8,
        BinOp::Ge => 9,
        BinOp::And => 10,
        BinOp::Or => 11,
    }
}

/// Sweep material text from a retained schema string. An exact material
/// value becomes the marker; embedded occurrences are replaced at any length
/// (schema text is contract, not arbitrary prose, and a 1-3 byte secret
/// embedded in a pattern must not survive). Markers are opaque.
fn sweep(profile: &SecretProfile, text: &str) -> String {
    if profile.exact_literals().contains_exact(text) {
        return MARKER.to_string();
    }
    if !text.contains(MARKER) {
        return redact_any_occurrence(profile, text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(position) = rest.find(MARKER) {
        out.push_str(&redact_any_occurrence(profile, &rest[..position]));
        out.push_str(MARKER);
        rest = &rest[position + MARKER.len()..];
    }
    out.push_str(&redact_any_occurrence(profile, rest));
    out
}

fn redact_any_occurrence(profile: &SecretProfile, text: &str) -> String {
    profile
        .exact_literals()
        .redact_every_occurrence(text)
        .unwrap_or_else(|| text.to_string())
}

struct Writer {
    bytes: Vec<u8>,
    /// A length or count did not fit the u32 field. `finish` refuses the form
    /// rather than writing a length that disagrees with its bytes.
    invalid: bool,
}

impl Writer {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            invalid: false,
        }
    }

    fn checked_len(&mut self, length: usize) -> u32 {
        match u32::try_from(length) {
            Ok(value) => value,
            Err(_) => {
                self.invalid = true;
                u32::MAX
            }
        }
    }

    /// A counted element list must fit both the u32 field and the decoder's
    /// entry ceiling; otherwise the form would decode as corrupt.
    fn checked_count(&mut self, count: usize) -> u32 {
        if count > MAX_FORM_ENTRIES {
            self.invalid = true;
        }
        self.checked_len(count)
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn bool(&mut self, value: bool) {
        self.u8(u8::from(value));
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn i64(&mut self, value: i64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        let length = self.checked_len(value.len());
        self.u32(length);
        self.bytes.extend_from_slice(value);
    }

    /// Raw bytes with no length prefix (magic, fixed-width hashes).
    fn raw(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    fn text(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn optional_text(&mut self, value: Option<String>) {
        match value {
            Some(text) => {
                self.u8(1);
                self.text(&text);
            }
            None => self.u8(0),
        }
    }

    fn optional_i64(&mut self, value: Option<i64>) {
        match value {
            Some(number) => {
                self.u8(1);
                self.i64(number);
            }
            None => self.u8(0),
        }
    }

    fn finish(self) -> Result<Vec<u8>, ExtractError> {
        if self.invalid {
            return Err("schema form length exceeds its field width");
        }
        if self.bytes.len() > MAX_SCHEMA_FORM_BYTES {
            return Err("schema form exceeds its size ceiling");
        }
        Ok(self.bytes)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ExtractError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or("schema form length overflows")?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or("schema form is truncated")?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ExtractError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, ExtractError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("schema form boolean is invalid"),
        }
    }

    fn u32(&mut self) -> Result<u32, ExtractError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| "schema form integer is truncated")?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, ExtractError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| "schema form integer is truncated")?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn i64(&mut self) -> Result<i64, ExtractError> {
        Ok(self.u64()? as i64)
    }

    /// A count bounded by the remaining bytes: every counted element costs
    /// at least one byte, so a hostile count cannot pre-allocate arbitrarily.
    fn count(&mut self) -> Result<usize, ExtractError> {
        let count = self.u32()? as usize;
        if count
            > self
                .bytes
                .len()
                .saturating_sub(self.position)
                .min(MAX_FORM_ENTRIES)
        {
            return Err("schema form count exceeds the remaining bytes");
        }
        Ok(count)
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], ExtractError> {
        self.take(length)
    }

    fn text(&mut self) -> Result<String, ExtractError> {
        let length = self.u32()? as usize;
        let bytes = self.take(length)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| "schema form text is not UTF-8")
    }

    fn optional_text(&mut self) -> Result<Option<String>, ExtractError> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(self.text()?),
            _ => return Err("schema form presence flag is invalid"),
        })
    }

    fn optional_i64(&mut self) -> Result<Option<i64>, ExtractError> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(self.i64()?),
            _ => return Err("schema form presence flag is invalid"),
        })
    }

    fn index(&mut self, count: usize) -> Result<u32, ExtractError> {
        let index = self.u32()?;
        if (index as usize) < count {
            Ok(index)
        } else {
            Err("schema form reference is out of range")
        }
    }

    fn optional_index(&mut self, count: usize) -> Result<Option<NodeId>, ExtractError> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(NodeId(self.index(count)?)),
            _ => return Err("schema form presence flag is invalid"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    fn form(source: &str) -> (Module, Vec<u8>) {
        let module = parser::parse(source, "test").expect("parse");
        let profile = SecretProfile::analyze(&module);
        let bytes = extract_schema_form(&module, &profile)
            .expect("extract")
            .expect("schema present");
        (module, bytes)
    }

    #[test]
    fn extraction_is_deterministic_and_rebuilds_a_comparable_module() {
        let source = "schema {\n  version = \"1.2.0\"\n  port = Int(min = 1, max = 65535)\n  name = String(pattern = \"^[a-z]+$\")\n}\nport = 8080\nname = \"svc\"\n";
        let (_, first) = form(source);
        let (_, second) = form(source);
        assert_eq!(first, second);
        let rebuilt = module_from_schema_form(&first).expect("rebuild");
        assert!(rebuilt.schema.is_some());
        assert_eq!(
            crate::envelope::document_schema_version(&rebuilt),
            Some("1.2.0".into())
        );
        let original = parser::parse(source, "test").expect("parse");
        let old = module_from_schema_form(&first).expect("rebuild old");
        let findings = crate::convert::compat::compare(&old, &original).expect("compare");
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(schema_form_hash(&first), schema_form_hash(&second));
    }

    #[test]
    fn secret_defaults_and_enum_members_never_enter_the_form() {
        let source = "schema {\n  token = String(default = secret(\"hunter2\"))\n  kind = Enum(\"a\", \"hunter2\")\n}\ntoken = secret(\"hunter2\")\nkind = \"a\"\n";
        let (_, bytes) = form(source);
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("hunter2"), "{text}");
        let rebuilt = module_from_schema_form(&bytes).expect("rebuild");
        let rendered = format!("{rebuilt:?}");
        assert!(!rendered.contains("hunter2"), "{rendered}");
    }

    #[test]
    fn two_secret_defaults_differing_only_in_value_compare_equal() {
        let one = "schema {\n  token = String(default = secret(\"hunter2\"))\n}\ntoken = secret(\"hunter2\")\n";
        let two = "schema {\n  token = String(default = secret(\"other-secret\"))\n}\ntoken = secret(\"other-secret\")\n";
        let (_, first) = form(one);
        let (_, second) = form(two);
        let left = module_from_schema_form(&first).expect("left");
        let right = module_from_schema_form(&second).expect("right");
        let findings = crate::convert::compat::compare(&left, &right).expect("compare");
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn truncated_and_hostile_forms_are_refused() {
        let (_, bytes) = form("schema {\n  port = Int\n}\nport = 1\n");
        assert!(module_from_schema_form(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(module_from_schema_form(&trailing).is_err());
        assert!(module_from_schema_form(b"not a form").is_err());
    }

    #[test]
    fn a_document_without_a_schema_has_no_form() {
        let module = parser::parse("port = 8080\n", "test").expect("parse");
        let profile = SecretProfile::analyze(&module);
        assert_eq!(extract_schema_form(&module, &profile), Ok(None));
    }

    #[test]
    fn check_rules_survive_the_form_and_drive_c045() {
        let with_check = "schema {\n  port = Int\n  check {\n    ok = port > 0\n  }\n}\nport = 1\n";
        let (original, bytes) = form(with_check);
        let rebuilt = module_from_schema_form(&bytes).expect("rebuild");
        let same = crate::convert::compat::compare(&original, &rebuilt).expect("compare");
        assert!(same.is_empty(), "{same:?}");

        let without_check = "schema {\n  port = Int\n}\nport = 1\n";
        let changed = parser::parse(without_check, "changed").expect("parse");
        let findings =
            crate::convert::compat::compare(&rebuilt, &changed).expect("compare removed");
        assert!(
            findings
                .iter()
                .any(|finding| finding.code == "C045" && finding.is_breaking()),
            "{findings:?}"
        );

        let reworded = "schema {\n  port = Int\n  check {\n    ok = port > 1\n  }\n}\nport = 1\n";
        let changed = parser::parse(reworded, "changed").expect("parse");
        let findings =
            crate::convert::compat::compare(&rebuilt, &changed).expect("compare reworded");
        assert!(
            findings.iter().any(|finding| finding.code == "C045"),
            "{findings:?}"
        );
    }

    #[test]
    fn a_check_source_never_retains_secret_material() {
        let source = "schema {\n  port = Int\n  check {\n    ok = secret(\"canary\") == \"canary\"\n  }\n}\nport = 1\n";
        let (_, bytes) = form(source);
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("canary"), "{text}");
        let rebuilt = module_from_schema_form(&bytes).expect("rebuild");
        assert!(!format!("{rebuilt:?}").contains("canary"));
    }

    #[test]
    fn embedded_short_secrets_are_swept_from_schema_text() {
        let source = "let s = secret(\"ab\")\nschema = { v = String(pattern = \"prefix-ab-suffix\") }\nv = \"x\"\n";
        let (_, bytes) = form(source);
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("prefix-ab"), "{text}");
        let rebuilt = module_from_schema_form(&bytes).expect("rebuild");
        let rendered = format!("{rebuilt:?}");
        assert!(!rendered.contains("prefix-ab"), "{rendered}");
    }

    #[test]
    fn an_overlong_length_is_refused_rather_than_written() {
        let mut writer = Writer::new();
        assert_eq!(writer.checked_len(u32::MAX as usize + 1), u32::MAX);
        assert!(writer.finish().is_err());
    }

    #[test]
    fn a_deeply_nested_form_is_refused_without_recursing_forever() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(FORM_MAGIC);
        bytes.extend_from_slice(&FORM_VERSION.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.push(T_LITERAL);
        for _ in 0..(MAX_SCHEMA_FORM_DEPTH + 8) {
            bytes.push(V_ARRAY);
            bytes.extend_from_slice(&1u32.to_le_bytes());
        }
        bytes.push(V_NULL);
        bytes.push(1);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        assert!(module_from_schema_form(&bytes).is_err());
    }
}

#[cfg(test)]
mod form_bound_tests {
    use super::*;

    #[test]
    fn an_oversized_form_is_refused_before_parsing() {
        let bytes = vec![0u8; MAX_SCHEMA_FORM_BYTES + 1];
        assert!(module_from_schema_form(&bytes).is_err());
    }

    #[test]
    fn an_inflated_node_count_is_refused_without_allocating_an_arena() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(FORM_MAGIC);
        bytes.extend_from_slice(&FORM_VERSION.to_le_bytes());
        bytes.extend_from_slice(&1_000_000u32.to_le_bytes());
        assert!(module_from_schema_form(&bytes).is_err());
    }
}
