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
const FORM_VERSION: u32 = 5;
/// A hostile count cannot force an allocation past this many entries.
const MAX_FORM_ENTRIES: usize = 1_000_000;

/// A schema-closure encoding failure. The caller refuses the mutation; no
/// source text is ever used as a fallback.
pub type ExtractError = &'static str;

/// A decoded check entry carries no predicate node: `expr` is `NodeId(0)`
/// and the span is the zero sentinel. It counts for contract identity,
/// compatibility and generation description only; every consumer that
/// would evaluate, footprint, owner-search or check a predicate skips it
/// before any use of `expr`.
pub(crate) fn is_decoded_check_sentinel(rule: &CheckRule) -> bool {
    rule.expr == NodeId(0)
        && rule.span.line == 0
        && rule.span.column == 0
        && rule.span.end_line == 0
        && rule.span.end_column == 0
}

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
/// Item 9 (form >= 4): exhaustive match.
const T_MATCH: u8 = 20;
/// Item 12 (form >= 5): clock node.
const T_CLOCK: u8 = 21;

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
const V_INSTANT: u8 = 11;

/// Extract the redacted schema-only form of a parsed module.
///
/// `Ok(None)` only when the document declares no schema at all. A schema
/// expression this encoder cannot preserve is an error: the caller refuses
/// the mutation rather than journaling something weaker.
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
    let version = schema_form_version(module, profile, module.schema, &order)?;
    pre_validate_schema_form(module, profile, module.schema, &order, &indices, version)?;

    let mut writer = Writer::new();
    writer.raw(FORM_MAGIC);
    writer.u32(version);
    {
        let count = writer.checked_count(order.len());
        writer.u32(count);
    }
    for id in &order {
        encode_node(&mut writer, module, *id, &indices, profile, version)?;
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
        writer.text(&sweep(profile, name));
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
    if version >= 3 {
        encode_per_table_checks(
            &mut writer,
            module,
            module.schema,
            &order,
            &indices,
            profile,
        )?;
    }
    Ok(Some(writer.finish()?))
}

/// The feature-floor version actually encoded: 2 baseline; 3 when a
/// collected table carries contracts or a non-root table carries checks;
/// 4 when a collected, non-redacted node is a Match (a Match redacted to
/// T_REDACTED or living outside the closure does not raise it); 5 iff a
/// collected, non-redacted node is Clock or any collected field type is
/// Instant (L-P63, gated the same way).
fn schema_form_version(
    module: &Module,
    profile: &SecretProfile,
    root: Option<NodeId>,
    order: &[NodeId],
) -> Result<u32, ExtractError> {
    let mut version = 2;
    for id in order {
        if matches!(module.get(*id), Some(Node::Match { .. })) && !profile.node_is_secret(*id) {
            version = version.max(4);
        }
        // L-P63: a collected Clock node or an Instant-typed field raises
        // form 5, unless the node is emitted redacted (a secret Clock
        // node encodes as T_REDACTED and does not raise it).
        let clock_or_instant = match module.get(*id) {
            Some(Node::Clock) => true,
            Some(Node::SchemaField { field }) => {
                matches!(field.typ, ActiveType::Instant)
            }
            Some(Node::Literal(Value::Instant(_))) => true,
            _ => false,
        };
        if clock_or_instant && !profile.node_is_secret(*id) {
            version = version.max(5);
        }
        if let Some(Node::SchemaTable { contracts, .. }) = module.get(*id) {
            if !contracts.is_empty() {
                version = version.max(3);
            }
            if Some(*id) != root
                && module
                    .schema_checks
                    .get(id)
                    .is_some_and(|rules| !rules.is_empty())
            {
                version = version.max(3);
            }
        }
    }
    if version > FORM_VERSION {
        return Err("schema form feature version exceeds the encoder");
    }
    Ok(version)
}

/// The per-table checks section (form >= 3): entries in collect-index order
/// for collected non-root tables with non-empty checks.
fn encode_per_table_checks(
    writer: &mut Writer,
    module: &Module,
    root: Option<NodeId>,
    order: &[NodeId],
    indices: &HashMap<NodeId, u32>,
    profile: &SecretProfile,
) -> Result<(), ExtractError> {
    let mut entries: Vec<(u32, &Vec<CheckRule>)> = Vec::new();
    for id in order {
        if Some(*id) == root {
            continue;
        }
        if !matches!(module.get(*id), Some(Node::SchemaTable { .. })) {
            continue;
        }
        if let Some(rules) = module.schema_checks.get(id) {
            if !rules.is_empty() {
                entries.push((index_of(*id, indices)?, rules));
            }
        }
    }
    {
        let count = writer.checked_count(entries.len());
        writer.u32(count);
    }
    for (index, rules) in entries {
        writer.u32(index);
        {
            let count = writer.checked_count(rules.len());
            writer.u32(count);
        }
        for rule in rules {
            writer.text(&sweep(profile, &rule.name));
            writer.text(&sweep(profile, &rule.source));
        }
    }
    Ok(())
}

/// Encoder pre-validation (L-P22): the encoder never emits a form its own
/// decoder refuses, and sweeping can create a refused shape from distinct
/// originals, so this validates the swept representation before any byte.
fn pre_validate_schema_form(
    module: &Module,
    profile: &SecretProfile,
    root: Option<NodeId>,
    order: &[NodeId],
    indices: &HashMap<NodeId, u32>,
    version: u32,
) -> Result<(), ExtractError> {
    if order.len() > MAX_FORM_ENTRIES {
        return Err("schema form exceeds its entry ceiling");
    }
    if version > FORM_VERSION {
        return Err("schema form feature version exceeds the encoder");
    }
    if let Some(root) = root {
        if !matches!(module.get(root), Some(Node::SchemaTable { .. })) {
            return Err("schema form root is not a table");
        }
    }
    let mut swept_names: HashSet<String> = HashSet::new();
    for name in module.schemas.keys() {
        check_text(name)?;
        let swept = sweep(profile, name);
        if !swept_names.insert(swept) {
            return Err("schema form has duplicate swept named schema names");
        }
    }
    for id in module.schemas.values() {
        if !matches!(module.get(*id), Some(Node::SchemaTable { .. })) {
            return Err("schema form named schema is not a table");
        }
    }
    for id in order {
        if let Some(Node::SchemaTable {
            fields, contracts, ..
        }) = module.get(*id)
        {
            let mut swept_fields: HashSet<String> = HashSet::new();
            for name in fields.keys() {
                check_text(name)?;
                if !swept_fields.insert(sweep(profile, name)) {
                    return Err("schema form has duplicate swept field names");
                }
            }
            let mut contract_ids: HashSet<u32> = HashSet::new();
            let mut contract_keys: HashSet<String> = HashSet::new();
            let mut swept_contract_keys: HashSet<String> = HashSet::new();
            for contract in contracts {
                if !contract_ids.insert(contract.schema.0) {
                    return Err("schema form has a duplicate contract index");
                }
                match module.get(contract.schema) {
                    Some(Node::SchemaTable {
                        closed,
                        contracts: target_contracts,
                        ..
                    }) => {
                        if *closed {
                            return Err("schema form contract root is closed");
                        }
                        if !target_contracts.is_empty() {
                            return Err("schema form has a contract inside a contract");
                        }
                    }
                    _ => return Err("schema form contract target is not a table"),
                }
                let key = crate::ir::contract_identity_key(module, contract)?;
                if !contract_keys.insert(key) {
                    return Err("schema form has duplicate contract identities");
                }
                let key = crate::ir::contract_identity_key_swept(module, contract, profile)?;
                if !swept_contract_keys.insert(key) {
                    return Err("schema form has duplicate swept contract identities");
                }
            }
            for name in fields.keys() {
                if !indices.contains_key(&fields[name]) {
                    return Err("schema form field is outside the closure");
                }
            }
        }
    }
    // Per-table checks: outside-closure entries are dropped, a collected
    // non-root entry must be keyed by a table, and a zero-rule vec emits no
    // entry. A root-keyed entry is the root section above.
    for (key, rules) in &module.schema_checks {
        if Some(*key) == root {
            // The root check section is written from this entry; its text
            // is authored input and gets the same NUL refusal.
            for rule in rules {
                check_text(&rule.name)?;
                check_text(&rule.source)?;
            }
            continue;
        }
        if !indices.contains_key(key) {
            continue;
        }
        if rules.is_empty() {
            continue;
        }
        if !matches!(module.get(*key), Some(Node::SchemaTable { .. })) {
            return Err("schema form checks are keyed by a non-table");
        }
        if rules.len() > MAX_FORM_ENTRIES {
            return Err("schema form exceeds its entry ceiling");
        }
        for rule in rules {
            check_text(&rule.name)?;
            check_text(&rule.source)?;
        }
    }
    for id in order {
        validate_units(module, *id, profile)?;
        validate_node_texts(module, *id)?;
    }
    validate_match_graph(module, order, profile)?;
    validate_schema_graph(module, order)?;
    Ok(())
}

fn match_path_byte_len(path: &[String]) -> usize {
    path.iter()
        .map(String::len)
        .fold(0usize, |acc, len| acc.saturating_add(len))
        .saturating_add(path.len().saturating_sub(1))
}

/// Encoder pre-validation for Match (L-P23). The decoder refuses these
/// shapes, so the encoder must never emit them. Checks run over the swept
/// representation, so two distinct members that redact to one member are
/// refused rather than written as duplicate arms. Redacted/outside-closure
/// Matches are not visited, matching the encoding path.
fn validate_match_graph(
    module: &Module,
    order: &[NodeId],
    profile: &SecretProfile,
) -> Result<(), ExtractError> {
    fn validate_match_shape(
        module: &Module,
        id: NodeId,
        path: &[String],
        arms: &[crate::ir::MatchArm],
        profile: &SecretProfile,
        context: &str,
    ) -> Result<(), ExtractError> {
        if path.is_empty()
            || path.len() > crate::ir::MAX_MATCH_PATH_SEGMENTS
            || path.iter().any(|segment| {
                segment.is_empty()
                    || segment.contains('.')
                    || segment.len() > crate::ir::MAX_MATCH_PATH_SEGMENT_BYTES
            })
            || match_path_byte_len(path) > crate::ir::MAX_MATCH_PATH_BYTES
        {
            return Err("schema form match path is invalid");
        }
        for segment in path {
            check_text(segment)?;
            let swept = sweep(profile, segment);
            if swept.is_empty() || swept.contains('.') {
                return Err("schema form swept match path segment is invalid");
            }
        }
        let mut members: HashSet<String> = HashSet::new();
        let mut raw_members: HashSet<String> = HashSet::new();
        let mut wildcard = false;
        for arm in arms {
            match &arm.member {
                Some(member) => {
                    check_text(member)?;
                    if !raw_members.insert(member.clone()) {
                        return Err("schema form match has a duplicate member arm");
                    }
                    let swept = sweep(profile, member);
                    if !members.insert(swept) {
                        return Err("schema form has duplicate swept match members");
                    }
                    if wildcard {
                        return Err("schema form match wildcard arm is not last");
                    }
                }
                None => {
                    if wildcard {
                        return Err("schema form match has a duplicate wildcard");
                    }
                    wildcard = true;
                }
            }
        }
        if !matches!(module.get(id), Some(Node::Match { .. })) {
            return Err("schema form match node missing");
        }
        let _ = context;
        Ok(())
    }
    for id in order {
        let Some(node) = module.get(*id) else {
            continue;
        };
        let Node::Match {
            path,
            scrutinee,
            arms,
        } = node
        else {
            continue;
        };
        // Mirror the encoder's redaction condition: a Match encoded as
        // T_REDACTED is opaque and has no shape to validate.
        if !is_schema_node(node) && module_contains_material_node(module, *id, profile) {
            continue;
        }
        validate_match_shape(module, *id, path, arms, profile, "match")?;
        if matches!(
            module.get(*scrutinee),
            Some(Node::SchemaField { .. } | Node::SchemaTable { .. } | Node::SchemaArray { .. })
        ) {
            return Err("schema form match scrutinee is a schema node");
        }
    }
    validate_match_cycles(module, order)
}

fn module_contains_material_node(module: &Module, id: NodeId, profile: &SecretProfile) -> bool {
    // Use the same predicate as collect/encode_node: a non-schema node the
    // profile marks secret is emitted as T_REDACTED.
    module
        .get(id)
        .is_some_and(|node| !is_schema_node(node) && profile.node_is_secret(id))
}

/// Refuse a Match that reaches itself through scrutinee/arm edges. The
/// encoder writes those edges, so it must reject a cycle before writing.
fn validate_match_cycles(module: &Module, order: &[NodeId]) -> Result<(), ExtractError> {
    fn children(module: &Module, id: NodeId) -> Vec<NodeId> {
        module
            .get(id)
            .map(crate::secret::node_children)
            .unwrap_or_default()
    }
    if !module
        .arena
        .iter()
        .any(|node| matches!(node, Node::Match { .. }))
    {
        return Ok(());
    }
    let count = module.arena.len();
    let wanted: HashSet<u32> = order.iter().map(|id| id.0).collect();
    let mut visited = vec![false; count];
    let mut finish = Vec::with_capacity(count);
    for start in 0..count {
        if visited[start] {
            continue;
        }
        let mut stack = vec![(start, false)];
        while let Some((index, exiting)) = stack.pop() {
            if exiting {
                finish.push(index);
                continue;
            }
            if visited[index] {
                continue;
            }
            visited[index] = true;
            stack.push((index, true));
            for child in children(module, NodeId(index as u32)) {
                let child = child.0 as usize;
                if child < count && !visited[child] {
                    stack.push((child, false));
                }
            }
        }
    }
    let mut reverse: Vec<Vec<usize>> = vec![Vec::new(); count];
    for index in 0..count {
        for child in children(module, NodeId(index as u32)) {
            let child = child.0 as usize;
            if child < count {
                reverse[child].push(index);
            }
        }
    }
    let mut component = vec![usize::MAX; count];
    let mut sizes = Vec::new();
    for &start in finish.iter().rev() {
        if component[start] != usize::MAX {
            continue;
        }
        let id = sizes.len();
        sizes.push(0usize);
        let mut stack = vec![start];
        while let Some(index) = stack.pop() {
            if component[index] != usize::MAX {
                continue;
            }
            component[index] = id;
            sizes[id] += 1;
            stack.extend(reverse[index].iter().copied());
        }
    }
    for index in 0..count {
        if !wanted.contains(&(index as u32)) {
            continue;
        }
        if !matches!(module.get(NodeId(index as u32)), Some(Node::Match { .. })) {
            continue;
        }
        let id = NodeId(index as u32);
        if sizes[component[index]] > 1 || children(module, id).contains(&id) {
            return Err("schema form match graph has a cycle");
        }
    }
    Ok(())
}

/// Host-built text containing a NUL is not a form the decoder can rebuild.
fn check_text(text: &str) -> Result<(), ExtractError> {
    if text.contains('\0') {
        return Err("schema form text contains a NUL");
    }
    Ok(())
}

/// Host-built text containing a NUL is not a form the decoder can rebuild;
/// every authored string the encoder writes is checked here (the decoder's
/// text reader is UTF-8 and would otherwise carry the NUL through).
fn validate_node_texts(module: &Module, id: NodeId) -> Result<(), ExtractError> {
    fn check_value(value: &crate::ir::Value) -> Result<(), ExtractError> {
        match value {
            crate::ir::Value::String(text) => check_text(text),
            crate::ir::Value::Quantity(_, crate::types::Unit::Custom(text)) => check_text(text),
            crate::ir::Value::Array(items) => {
                for item in items {
                    check_value(item)?;
                }
                Ok(())
            }
            crate::ir::Value::Table(map) => {
                for (key, item) in map {
                    check_text(key)?;
                    check_value(item)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    match module.get(id) {
        Some(Node::SchemaTable { fields, meta, .. }) => {
            for key in fields.keys() {
                check_text(key)?;
            }
            for text in [&meta.version, &meta.min_reader, &meta.min_writer]
                .into_iter()
                .flatten()
            {
                check_text(text)?;
            }
            Ok(())
        }
        Some(Node::SchemaField { field }) => {
            if let crate::types::ActiveType::Enum(members) = &field.typ {
                for member in members {
                    check_text(member)?;
                }
            }
            for text in [&field.deprecated, &field.removed_in].into_iter().flatten() {
                check_text(text)?;
            }
            Ok(())
        }
        Some(Node::Ident(name)) => check_text(name),
        Some(Node::Env { name, .. }) => check_text(name),
        Some(Node::Interpolate { parts }) => {
            for part in parts {
                if let crate::ir::InterpPart::Literal(text) = part {
                    check_text(text)?;
                }
            }
            Ok(())
        }
        Some(Node::Comprehension { binder, .. }) => check_text(binder),
        Some(Node::Table { fields }) => {
            for key in fields.keys() {
                check_text(key)?;
            }
            Ok(())
        }
        Some(Node::Quantity {
            unit: crate::types::Unit::Custom(text),
            ..
        }) => check_text(text),
        Some(Node::ApplyConstraint {
            constraint: crate::types::Constraint::Enum(members),
            ..
        }) => {
            for member in members {
                check_text(member)?;
            }
            Ok(())
        }
        Some(Node::ApplyConstraint {
            constraint: crate::types::Constraint::Pattern(text),
            ..
        }) => check_text(text),
        Some(Node::ApplyConstraint {
            constraint: crate::types::Constraint::Custom(text),
            ..
        }) => check_text(text),
        Some(Node::PatchDirective { op }) => match op {
            crate::ir::PatchOp::Set { path, .. } => check_text(path),
            crate::ir::PatchOp::Remove { path } => check_text(path),
            crate::ir::PatchOp::Rename { from, to } => {
                check_text(from)?;
                check_text(to)
            }
        },
        Some(Node::Literal(value)) => check_value(value),
        Some(Node::Match { path, arms, .. }) => {
            for segment in path {
                check_text(segment)?;
            }
            for arm in arms {
                if let Some(member) = &arm.member {
                    check_text(member)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Refuse a quantity unit whose swept suffix differs from the original or is
/// not a suffix the decoder can rebuild (a redacted unit is not a unit).
fn validate_units(
    module: &Module,
    id: NodeId,
    profile: &SecretProfile,
) -> Result<(), ExtractError> {
    fn check_unit(unit: &crate::types::Unit, profile: &SecretProfile) -> Result<(), ExtractError> {
        let suffix = unit.suffix();
        let swept = sweep(profile, &suffix);
        if swept != suffix || crate::types::Unit::from_suffix(&swept).is_none() {
            return Err("schema form unit suffix is material");
        }
        Ok(())
    }
    fn check_value(value: &crate::ir::Value, profile: &SecretProfile) -> Result<(), ExtractError> {
        match value {
            crate::ir::Value::Quantity(_, unit) => check_unit(unit, profile),
            crate::ir::Value::Array(items) => {
                for item in items {
                    check_value(item, profile)?;
                }
                Ok(())
            }
            crate::ir::Value::Table(map) => {
                for (key, item) in map {
                    check_text(key)?;
                    check_value(item, profile)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    match module.get(id) {
        Some(Node::Quantity { unit, .. }) => check_unit(unit, profile),
        Some(Node::Literal(value)) => check_value(value, profile),
        _ => Ok(()),
    }
}

/// The schema-structural graph: tables (fields + contracts), fields (OneOf
/// branches) and arrays (element). Shared DAG nodes are legal; a back-edge is
/// a cycle and depth beyond the form bound refuses.
fn validate_schema_graph(module: &Module, order: &[NodeId]) -> Result<(), ExtractError> {
    let mut color: HashMap<u32, u8> = HashMap::new();
    for start in order {
        if color.get(&start.0).copied() == Some(2) {
            continue;
        }
        let mut stack: Vec<(NodeId, usize, bool)> = vec![(*start, 0, false)];
        while let Some((id, depth, exiting)) = stack.pop() {
            if exiting {
                color.insert(id.0, 2);
                continue;
            }
            match color.get(&id.0).copied() {
                Some(1) => return Err("schema form has a cycle in the schema graph"),
                Some(2) => continue,
                _ => {}
            }
            if depth > MAX_SCHEMA_FORM_DEPTH {
                return Err("schema is nested too deeply");
            }
            color.insert(id.0, 1);
            stack.push((id, depth, true));
            let mut children: Vec<NodeId> = Vec::new();
            match module.get(id) {
                Some(Node::SchemaTable {
                    fields, contracts, ..
                }) => {
                    children.extend(fields.values().copied());
                    children.extend(contracts.iter().map(|contract| contract.schema));
                }
                Some(Node::SchemaField { field }) => {
                    children.extend(field.one_of.iter().copied());
                }
                Some(Node::SchemaArray { element }) => children.push(*element),
                _ => {}
            }
            for child in children.into_iter().rev() {
                stack.push((child, depth + 1, false));
            }
        }
    }
    Ok(())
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
/// Rebuild a module from a schema form for `compat::compare`.
///
/// The module carries only the retained schema closure: no root value tree,
/// no bindings, no source text, no spans. Every reference is bounds-checked,
/// duplicate insertions are refused, and trailing bytes are refused. A
/// decoded form is untrusted input, never assumed encoder-shaped, so the
/// structural validation runs after the checks sections are rebuilt.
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
        arena.push(decode_node(&mut reader, count, version)?);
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
        if schemas.insert(name, id).is_some() {
            return Err("schema form has a duplicate named schema");
        }
    }
    let mut root_checks = Vec::new();
    if version >= 2 {
        let check_count = reader.count()?;
        for _ in 0..check_count {
            let name = reader.text()?;
            let source = reader.text()?;
            root_checks.push(decoded_rule(name, source));
        }
    }
    let mut table_checks: Vec<(NodeId, Vec<CheckRule>)> = Vec::new();
    if version >= 3 {
        let entry_count = reader.count()?;
        let mut seen = HashSet::new();
        for _ in 0..entry_count {
            let table = NodeId(reader.index(count)?);
            if !seen.insert(table.0) {
                return Err("schema form has duplicate checks entries");
            }
            if Some(table) == root {
                return Err("schema form has a checks entry for the root");
            }
            let rule_count = reader.count()?;
            if rule_count == 0 {
                return Err("schema form has a zero-rule checks entry");
            }
            let mut rules = Vec::with_capacity(rule_count);
            for _ in 0..rule_count {
                let name = reader.text()?;
                let source = reader.text()?;
                rules.push(decoded_rule(name, source));
            }
            table_checks.push((table, rules));
        }
    }
    if !reader.is_empty() {
        return Err("schema form has trailing bytes");
    }
    let mut module = empty_module();
    module.arena = arena;
    module.schema = root;
    module.schemas = schemas;
    if !root_checks.is_empty() {
        let root = root.ok_or("schema form has checks but no root")?;
        module.schema_checks.insert(root, root_checks);
    }
    for (table, rules) in table_checks {
        if !matches!(module.get(table), Some(Node::SchemaTable { .. })) {
            return Err("schema form checks entry target is not a table");
        }
        module.schema_checks.insert(table, rules);
    }
    validate_decoded_schema(&module)?;
    Ok(module)
}

/// A decoded, identity-only check rule: the name and source are the
/// contract's; the predicate is the zero sentinel and is skipped by every
/// consumer before any use of `expr`.
fn decoded_rule(name: String, source: String) -> CheckRule {
    CheckRule {
        name,
        source,
        expr: NodeId(0),
        span: crate::diag::Span {
            line: 0,
            column: 0,
            end_line: 0,
            end_column: 0,
        },
    }
}

/// Structural validation of a decoded form, after the checks sections are
/// rebuilt (contract identity includes check rules).
fn validate_decoded_schema(module: &Module) -> Result<(), ExtractError> {
    if let Some(root) = module.schema {
        if !matches!(module.get(root), Some(Node::SchemaTable { .. })) {
            return Err("schema form root is not a table");
        }
    }
    for id in module.schemas.values() {
        if !matches!(module.get(*id), Some(Node::SchemaTable { .. })) {
            return Err("schema form named schema is not a table");
        }
    }
    let mut starts: Vec<NodeId> = Vec::new();
    for (index, node) in module.arena.iter().enumerate() {
        match node {
            Node::Match {
                path,
                scrutinee,
                arms,
            } => {
                if path.is_empty()
                    || path.len() > crate::ir::MAX_MATCH_PATH_SEGMENTS
                    || path.iter().any(|segment| {
                        segment.is_empty()
                            || segment.contains('.')
                            || segment.len() > crate::ir::MAX_MATCH_PATH_SEGMENT_BYTES
                    })
                    || match_path_byte_len(path) > crate::ir::MAX_MATCH_PATH_BYTES
                {
                    return Err("schema form match path is invalid");
                }
                if matches!(
                    module.get(*scrutinee),
                    Some(
                        Node::SchemaField { .. }
                            | Node::SchemaTable { .. }
                            | Node::SchemaArray { .. }
                    )
                ) {
                    return Err("schema form match scrutinee is a schema node");
                }
                let mut members = HashSet::new();
                let mut wildcard = false;
                for arm in arms {
                    match &arm.member {
                        Some(member) => {
                            if !members.insert(member.clone()) {
                                return Err("schema form match has a duplicate member arm");
                            }
                            if wildcard {
                                return Err("schema form match wildcard arm is not last");
                            }
                        }
                        None => {
                            if wildcard {
                                return Err("schema form match has a duplicate wildcard");
                            }
                            wildcard = true;
                        }
                    }
                }
                starts.push(NodeId(index as u32));
            }
            Node::SchemaTable { contracts, .. } => {
                let mut seen_indices = HashSet::new();
                let mut seen_keys = HashSet::new();
                for contract in contracts {
                    if !seen_indices.insert(contract.schema.0) {
                        return Err("schema form has a duplicate contract index");
                    }
                    match module.get(contract.schema) {
                        Some(Node::SchemaTable {
                            closed,
                            contracts: target_contracts,
                            ..
                        }) => {
                            if *closed {
                                return Err("schema form contract root is closed");
                            }
                            if !target_contracts.is_empty() {
                                return Err("schema form has a contract inside a contract");
                            }
                        }
                        _ => return Err("schema form contract target is not a table"),
                    }
                    let key = crate::ir::contract_identity_key(module, contract)?;
                    if !seen_keys.insert(key) {
                        return Err("schema form has duplicate contract identities");
                    }
                }
                starts.push(NodeId(index as u32));
            }
            Node::SchemaField { .. } | Node::SchemaArray { .. } => {
                starts.push(NodeId(index as u32));
            }
            _ => {}
        }
    }
    validate_schema_graph(module, &starts)?;
    validate_decoded_match_graph(module)
}

/// Refuse a Match that participates in a cycle. The decoder may rebuild
/// arbitrary index references, so a Match could otherwise reach itself
/// through its scrutinee or arm bodies and hang every later graph walk.
/// The check is SCC-based and linear: a Match in a cyclic strongly
/// connected component is refused, unrelated cycles are left alone.
fn validate_decoded_match_graph(module: &Module) -> Result<(), ExtractError> {
    fn children(module: &Module, id: NodeId) -> Vec<NodeId> {
        module
            .get(id)
            .map(crate::secret::node_children)
            .unwrap_or_default()
    }
    if !module
        .arena
        .iter()
        .any(|node| matches!(node, Node::Match { .. }))
    {
        return Ok(());
    }
    let count = module.arena.len();
    // Iterative Kosaraju: finishing order, then reverse-graph components.
    let mut visited = vec![false; count];
    let mut order = Vec::with_capacity(count);
    for start in 0..count {
        if visited[start] {
            continue;
        }
        let mut stack = vec![(start, false)];
        while let Some((index, exiting)) = stack.pop() {
            if exiting {
                order.push(index);
                continue;
            }
            if visited[index] {
                continue;
            }
            visited[index] = true;
            stack.push((index, true));
            for child in children(module, NodeId(index as u32)) {
                let child = child.0 as usize;
                if child < count && !visited[child] {
                    stack.push((child, false));
                }
            }
        }
    }
    let mut reverse: Vec<Vec<usize>> = vec![Vec::new(); count];
    for index in 0..count {
        for child in children(module, NodeId(index as u32)) {
            let child = child.0 as usize;
            if child < count {
                reverse[child].push(index);
            }
        }
    }
    let mut component = vec![usize::MAX; count];
    let mut sizes = Vec::new();
    for &start in order.iter().rev() {
        if component[start] != usize::MAX {
            continue;
        }
        let id = sizes.len();
        sizes.push(0usize);
        let mut stack = vec![start];
        while let Some(index) = stack.pop() {
            if component[index] != usize::MAX {
                continue;
            }
            component[index] = id;
            sizes[id] += 1;
            stack.extend(reverse[index].iter().copied());
        }
    }
    for (index, node) in module.arena.iter().enumerate() {
        if !matches!(node, Node::Match { .. }) {
            continue;
        }
        let id = NodeId(index as u32);
        let self_loop = children(module, id).contains(&id);
        if sizes[component[index]] > 1 || self_loop {
            return Err("schema form Match graph has a cycle");
        }
    }
    Ok(())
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
        resolved_spellings: HashMap::new(),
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
        Node::SchemaTable {
            fields, contracts, ..
        } => {
            children.extend(fields.values().copied());
            children.extend(contracts.iter().map(|contract| contract.schema));
        }
        Node::SchemaArray { element } => children.push(*element),
        Node::Semantic { inner, .. } => children.push(*inner),
        Node::Match {
            scrutinee, arms, ..
        } => {
            children.push(*scrutinee);
            children.extend(arms.iter().map(|arm| arm.body));
        }
        Node::Clock => {}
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
    version: u32,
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
        Node::Clock => writer.u8(T_CLOCK),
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
            contracts,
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
            if version >= 3 {
                // Every form >= 3 table carries the contract count, so a
                // contract-free table is four bytes longer than at form 2.
                {
                    let count = writer.checked_count(contracts.len());
                    writer.u32(count);
                }
                for contract in contracts {
                    writer.u32(index_of(contract.schema, indices)?);
                }
            }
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
        Node::Match {
            path,
            scrutinee,
            arms,
        } => {
            writer.u8(T_MATCH);
            let count = writer.checked_count(path.len());
            writer.u32(count);
            for segment in path {
                writer.text(&sweep(profile, segment));
            }
            writer.u32(index_of(*scrutinee, indices)?);
            let count = writer.checked_count(arms.len());
            writer.u32(count);
            for arm in arms {
                match &arm.member {
                    Some(member) => {
                        writer.u8(1);
                        writer.text(&sweep(profile, member));
                    }
                    None => writer.u8(0),
                }
                writer.u32(index_of(arm.body, indices)?);
            }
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
        ActiveType::Instant => writer.u8(13),
    }
}

fn decode_type(reader: &mut Reader<'_>, version: u32) -> Result<ActiveType, ExtractError> {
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
        13 => {
            if version < 5 {
                return Err("schema form version does not support Instant");
            }
            ActiveType::Instant
        }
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
        Value::Instant(epoch) => {
            writer.u8(V_INSTANT);
            writer.i64(*epoch);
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

fn decode_value(
    reader: &mut Reader<'_>,
    depth: usize,
    version: u32,
) -> Result<Value, ExtractError> {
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
        V_INSTANT => {
            if version < 5 {
                return Err("schema form version does not support Instant");
            }
            Value::Instant(reader.i64()?)
        }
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
                items.push(decode_value(reader, depth + 1, version)?);
            }
            Value::Array(items)
        }
        V_TABLE => {
            let count = reader.count()?;
            let mut entries = indexmap::IndexMap::with_capacity(count);
            for _ in 0..count {
                let name = reader.text()?;
                entries.insert(name, decode_value(reader, depth + 1, version)?);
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

fn decode_node(reader: &mut Reader<'_>, count: usize, version: u32) -> Result<Node, ExtractError> {
    Ok(match reader.u8()? {
        T_REDACTED => Node::Literal(Value::String(MARKER.to_string())),
        T_LITERAL => Node::Literal(decode_value(reader, 0, version)?),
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
            let typ = decode_type(reader, version)?;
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
                // A duplicate field name is refused at insertion: an
                // IndexMap insert would overwrite and hide it from any later
                // check.
                if fields.contains_key(&name) {
                    return Err("schema form has a duplicate field name");
                }
                fields.insert(name, NodeId(reader.index(count)?));
            }
            let closed = reader.bool()?;
            let meta = decode_meta(reader)?;
            let mut contracts = Vec::new();
            if version >= 3 {
                let contract_count = reader.count()?;
                contracts.reserve(contract_count);
                for _ in 0..contract_count {
                    contracts.push(crate::ir::Contract {
                        schema: NodeId(reader.index(count)?),
                        span: None,
                    });
                }
            }
            Node::SchemaTable {
                fields,
                closed,
                meta,
                contracts,
            }
        }
        T_SCHEMA_ARRAY => Node::SchemaArray {
            element: NodeId(reader.index(count)?),
        },
        T_SEMANTIC => Node::Semantic {
            tag: match reader.u8()? {
                0 => crate::ir::SemanticTag::Prompt,
                1 => crate::ir::SemanticTag::Policy,
                2 => crate::ir::SemanticTag::Template,
                _ => return Err("schema form semantic tag is invalid"),
            },
            inner: NodeId(reader.index(count)?),
        },
        T_MATCH => {
            if version < 4 {
                return Err("schema form version does not support Match");
            }
            let path_count = reader.count()?;
            if path_count == 0 || path_count > crate::ir::MAX_MATCH_PATH_SEGMENTS {
                return Err("schema form match path length is invalid");
            }
            let mut path = Vec::with_capacity(path_count);
            let mut path_bytes = 0usize;
            for _ in 0..path_count {
                let segment = reader.text()?;
                if segment.is_empty()
                    || segment.contains('.')
                    || segment.len() > crate::ir::MAX_MATCH_PATH_SEGMENT_BYTES
                {
                    return Err("schema form match path segment is invalid");
                }
                check_text(&segment)?;
                if !path.is_empty() {
                    path_bytes = path_bytes.saturating_add(1);
                }
                path_bytes = path_bytes.saturating_add(segment.len());
                if path_bytes > crate::ir::MAX_MATCH_PATH_BYTES {
                    return Err("schema form match path is invalid");
                }
                path.push(segment);
            }
            let scrutinee = NodeId(reader.index(count)?);
            let arm_count = reader.count()?;
            let mut arms = Vec::with_capacity(arm_count);
            let mut members: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut wildcard = false;
            for _ in 0..arm_count {
                let presence = reader.u8()?;
                let member = match presence {
                    0 => None,
                    1 => {
                        let member = reader.text()?;
                        check_text(&member)?;
                        if !members.insert(member.clone()) {
                            return Err("schema form match has a duplicate member arm");
                        }
                        Some(member)
                    }
                    _ => return Err("schema form match arm presence is invalid"),
                };
                if member.is_none() {
                    if wildcard {
                        return Err("schema form match has a duplicate wildcard");
                    }
                    wildcard = true;
                } else if wildcard {
                    return Err("schema form match wildcard arm is not last");
                }
                let body = NodeId(reader.index(count)?);
                arms.push(crate::ir::MatchArm {
                    member,
                    body,
                    span: None,
                });
            }
            Node::Match {
                path,
                scrutinee,
                arms,
            }
        }
        T_CLOCK => {
            if version < 5 {
                return Err("schema form version does not support Clock");
            }
            Node::Clock
        }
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
pub(crate) fn sweep(profile: &SecretProfile, text: &str) -> String {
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
        // A host-built literal secret value follows the same rule: the
        // value encoder substitutes V_REDACTED, and the decoder rebuilds
        // the marker string, never the material.
        let mut host = parser::parse(
            "schema { token = String(default = \"x\") }\ntoken = \"x\"\n",
            "host",
        )
        .expect("parse");
        let root = host.schema.expect("root");
        let token = match host.get(root) {
            Some(Node::SchemaTable { fields, .. }) => *fields.get("token").expect("token"),
            _ => panic!("root"),
        };
        let default = match host.get(token) {
            Some(Node::SchemaField { field }) => field.default.expect("default slot"),
            _ => panic!("token field"),
        };
        *host.get_mut(default).expect("default node") = Node::Literal(crate::Value::Secret(
            zeroize::Zeroizing::new("hunter2".to_string()),
        ));
        let profile = SecretProfile::analyze(&host);
        let bytes = extract_schema_form(&host, &profile)
            .expect("extract")
            .expect("form");
        assert!(!bytes.windows(7).any(|window| window == b"hunter2"));
        let rebuilt = module_from_schema_form(&bytes).expect("rebuild");
        let root = rebuilt.schema.expect("root");
        let token = match rebuilt.get(root) {
            Some(Node::SchemaTable { fields, .. }) => *fields.get("token").expect("token"),
            _ => panic!("rebuilt root"),
        };
        let default = match rebuilt.get(token) {
            Some(Node::SchemaField { field }) => field.default.expect("default slot"),
            _ => panic!("rebuilt token field"),
        };
        match rebuilt.get(default) {
            Some(Node::Literal(crate::Value::String(text))) => {
                assert_eq!(
                    text,
                    crate::secret::MARKER,
                    "V_REDACTED decodes as the marker"
                )
            }
            other => panic!("V_REDACTED decodes as the marker: {other:?}"),
        }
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
