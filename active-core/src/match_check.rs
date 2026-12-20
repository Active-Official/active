//! L-P23 exhaustive `match`: lockstep scrutinee resolution, the E055 static
//! check, and the one runtime selection helper used by the evaluator and
//! by check/annotation predicates.
//!
//! The static check is whole-arena and runs once per `evaluate_walk` call,
//! after DP bounds and before schema validation. It is the only authority
//! for scrutinee typing, arm exhaustiveness, secret scrutinee refusal, and
//! profile/patch transform stability. Runtime selection consumes the plan
//! and never re-derives the enum.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::diag::Span;
use crate::eval::{Accountant, EvalError};
use crate::ir::{
    MatchArm, Module, Node, NodeId, Value, MAX_MATCH_PATH_BYTES, MAX_MATCH_PATH_SEGMENT_BYTES,
};
use crate::secret::SecretProfile;
use crate::types::ActiveType;

/// Static path/shape bounds shared by the document/schema path maps and
/// the contract-owner walk. They bound host-built graphs that the parser
/// would never produce.
const MAX_STATIC_PATH_DEPTH: usize = 256;
const MAX_STATIC_PATH_ENTRIES: usize = 65_536;
const MAX_STATIC_PATH_BYTES: usize = 16_000_000;
const MAX_INDEX_PATH_BYTES: usize = 16_000_000;

fn match_path_byte_len(path: &[String]) -> usize {
    path.iter()
        .map(String::len)
        .fold(0usize, |acc, len| acc.saturating_add(len))
        .saturating_add(path.len().saturating_sub(1))
}

/// Crate-private static-resolution failure (L-P23 §1.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MatchFailure {
    NoSchema,
    NoSchemaField,
    ShapeMismatch,
    NotAField,
    Secret,
    NotEnum { label: String },
    SecretBranch,
    NoEnumBranch,
}

/// The deduplicated member set of one enum terminal. It is built once
/// per terminal schema node and shared by every Match on that schema:
/// N Matches over a 500k-member enum share one set instead of cloning
/// the member strings N times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemberSet {
    /// Declaration order, used for missing-member diagnostics. Each
    /// member is one `Arc<str>` shared with `lookup` (no second string
    /// allocation).
    pub ordered: Vec<Arc<str>>,
    /// O(1) membership test, shared with every plan on this schema.
    pub lookup: HashSet<Arc<str>>,
}

impl MemberSet {
    fn empty() -> Self {
        Self {
            ordered: Vec::new(),
            lookup: HashSet::new(),
        }
    }

    fn from_ordered(ordered: Vec<Arc<str>>) -> Self {
        let lookup = ordered.iter().cloned().collect();
        Self { ordered, lookup }
    }

    pub(crate) fn contains(&self, member: &str) -> bool {
        self.lookup.contains(member)
    }
}

/// One match's static resolution: a shared reference to the enum member
/// set and the terminal ids/secret classification used at runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatchPlan {
    pub members: Arc<MemberSet>,
    /// Terminal value node resolved by the static check.
    pub terminal_value: NodeId,
    /// Whether the terminal schema is a Secret or has a Secret OneOf
    /// branch. Classification is cached here so runtime guards never
    /// rescan OneOf branches per Match.
    pub secret_schema: bool,
}

/// Plans are sparse: one entry per Match, not one slot per arena node.
/// A 10M-node arena with a single Match must not pay 240 MB of empty
/// Option<MatchPlan> slots on every evaluation.
pub(crate) type MatchPlans = HashMap<NodeId, MatchPlan>;

/// Fetch a plan by node id. The returned plan is borrowed: selection
/// must not clone the shared member set per Match.
pub(crate) fn plan_for(plans: &MatchPlans, id: NodeId) -> Option<&MatchPlan> {
    plans.get(&id)
}

/// The per-call adapter inputs the selection helper shares between the
/// main evaluator and check/annotation predicates.
pub(crate) struct MatchEvalContext<'a> {
    pub match_id: NodeId,
    pub authored_path: &'a str,
    pub span: Option<Span>,
    pub file: Option<String>,
    pub scrutinee_secret: bool,
    /// Main-walk selection treats a missing arm value as S003. Predicate
    /// scope treats it as an unevaluable predicate (T009 or the
    /// annotation-unevaluable result), matching ordinary predicate
    /// semantics for missing/material operands.
    pub predicate_scope: bool,
}

/// The one caller-side secret predicate used by both the main evaluator
/// and check/annotation adapters. A static plan carries the resolved
/// terminal and schema-secret verdict from `check_matches`, so the
/// per-Match guard is O(1) profile lookups plus the kind/structural runtime
/// value check. The plan-less fallback keeps direct callers working.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scrutinee_is_secret(
    profile: &SecretProfile,
    module: &Module,
    plan: Option<&MatchPlan>,
    root: Option<NodeId>,
    schema: Option<NodeId>,
    authored_path: &[String],
    authored_text: &str,
    scrutinee: Option<&Value>,
) -> bool {
    let static_secret = match plan {
        Some(plan) => {
            plan.secret_schema
                || profile.node_is_secret(plan.terminal_value)
                || profile.path_is_secret(authored_text)
        }
        None => root
            .and_then(|root| resolve_terminal_ids(module, root, schema, authored_path).ok())
            .is_some_and(|(value_id, schema_id)| {
                static_secret_identity(profile, module, value_id, authored_path, schema_id)
            }),
    };
    static_secret || scrutinee.is_some_and(runtime_secret_value)
}

/// The one exact-arm/wildcard lookup used by selection and clone accounting.
pub(crate) fn arm_index_for_string(arms: &[MatchArm], text: &str) -> Option<usize> {
    arms.iter()
        .position(|arm| arm.member.as_deref() == Some(text))
        .or_else(|| arms.iter().position(|arm| arm.member.is_none()))
}

/// The static plan's membership verdict for a runtime string.
pub(crate) fn plan_selects_member(plan: Option<&MatchPlan>, text: &str) -> bool {
    match plan {
        Some(plan) => plan.members.contains(text),
        None => false,
    }
}

/// The caller-side arm index used for clone accounting.
pub(crate) fn selected_arm_index(
    plan: Option<&MatchPlan>,
    arms: &[MatchArm],
    text: &str,
) -> Option<usize> {
    match plan {
        Some(_) if !plan_selects_member(plan, text) => {
            arms.iter().position(|arm| arm.member.is_none())
        }
        _ => arm_index_for_string(arms, text),
    }
}

/// The result of a successful lockstep resolution.
#[derive(Debug)]
struct Resolved {
    plan: MatchPlan,
    terminal_value: NodeId,
    /// A Secret type or nested OneOf Secret branch anywhere in the
    /// terminal schema. Classification is deferred until after the
    /// path/scrutinee check, so message 3 still wins over message 13
    /// in the documented order.
    secret_schema: bool,
}

/// E055's whole-match span/file.
fn match_site(module: &Module, id: NodeId) -> (Option<Span>, Option<String>) {
    (
        module.node_spans.get(&id).cloned(),
        module.node_files.get(&id).cloned(),
    )
}

/// An arm-pattern span, falling back to the whole match span for
/// host-built arms that record none.
fn arm_site(module: &Module, match_id: NodeId, arm: &MatchArm) -> (Option<Span>, Option<String>) {
    let (fallback_span, file) = match_site(module, match_id);
    (arm.span.clone().or(fallback_span), file)
}

fn authored(profile: &SecretProfile, text: &str) -> String {
    profile
        .redact_authored_text(text)
        .unwrap_or_else(|| text.to_string())
}

fn authored_path(profile: &SecretProfile, path: &[String]) -> String {
    let joined = path
        .iter()
        .map(|segment| authored(profile, segment))
        .collect::<Vec<_>>()
        .join(".");
    // A secret equal to the whole dotted path spans segments and is
    // not a substring of any single one. Redact the joined path too so
    // `db.password` can never survive as a diagnostic path.
    profile.redact_authored_text(&joined).unwrap_or(joined)
}

fn match_error(message: String, span: Option<Span>, file: Option<String>) -> EvalError {
    EvalError::Match {
        message,
        span,
        file,
    }
}

fn missing_members_message(path: &str, shown: &[String], total: usize) -> String {
    if total == 1 {
        return format!(
            "match scrutinee '{path}' is missing member '{}'",
            shown.first().map(String::as_str).unwrap_or("")
        );
    }
    let shown = shown
        .iter()
        .take(8)
        .map(|member| format!("'{member}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let suffix = if total > 8 {
        format!(" (+{} more)", total - 8)
    } else {
        String::new()
    };
    format!("match scrutinee '{path}' is missing members {shown}{suffix}")
}

/// Dereference the three transparent value wrappers (Ref, Semantic,
/// ApplyConstraint) until a concrete node is reached. A wrapper cycle is
/// msg13. Schema nodes have no wrappers.
fn deref_value(module: &Module, id: NodeId) -> Result<NodeId, MatchFailure> {
    let mut current = id;
    let mut seen: HashSet<NodeId> = HashSet::new();
    for _ in 0..=MAX_STATIC_PATH_DEPTH {
        if !seen.insert(current) {
            return Err(MatchFailure::ShapeMismatch);
        }
        match module.get(current) {
            Some(Node::Ref(target)) => current = *target,
            Some(Node::Semantic { inner, .. }) => current = *inner,
            Some(Node::ApplyConstraint { target, .. }) => current = *target,
            Some(_) => return Ok(current),
            None => return Err(MatchFailure::ShapeMismatch),
        }
    }
    Err(MatchFailure::ShapeMismatch)
}

/// Metered wrapper dereference for the static check. Each hop is charged
/// before it runs and the canonical target is memoized for every node on
/// the chain, so N Matches sharing one long wrapper chain pay it once
/// (plus one tick per lookup). A cycle is message 13.
fn deref_value_metered(
    module: &Module,
    id: NodeId,
    work: &mut StaticMatchWork,
    cache: &mut HashMap<NodeId, NodeId>,
) -> Result<Result<NodeId, MatchFailure>, EvalError> {
    let mut current = id;
    let mut chain: Vec<NodeId> = Vec::new();
    let mut seen: HashSet<NodeId> = HashSet::new();
    loop {
        work.tick(module, current)?;
        if let Some(&target) = cache.get(&current) {
            for node in chain {
                work.tick(module, node)?;
                cache.insert(node, target);
            }
            return Ok(Ok(target));
        }
        if !seen.insert(current) {
            return Ok(Err(MatchFailure::ShapeMismatch));
        }
        chain.push(current);
        match module.get(current) {
            Some(Node::Ref(target)) => current = *target,
            Some(Node::Semantic { inner, .. }) => current = *inner,
            Some(Node::ApplyConstraint { target, .. }) => current = *target,
            Some(_) => {
                for node in chain {
                    work.tick(module, node)?;
                    cache.insert(node, current);
                }
                return Ok(Ok(current));
            }
            None => return Ok(Err(MatchFailure::ShapeMismatch)),
        }
    }
}

/// Root-anchored value-path resolution used by the graph and by tests.
/// Value-side wrappers are transparent; schema nodes are never consulted.
pub(crate) fn resolve_root_document_path(
    module: &Module,
    root: NodeId,
    path: &[String],
) -> Option<NodeId> {
    let mut current = root;
    for segment in path {
        let id = deref_value(module, current).ok()?;
        let Node::Table { fields } = module.get(id)? else {
            return None;
        };
        current = *fields.get(segment)?;
    }
    Some(current)
}

/// Collect enum members from a terminal `OneOf` field. All branches must
/// be enum branches (a Secret branch is secret; any other branch is mixed
/// or has no enum). Nested OneOf branch lists are followed with a visited
/// set so host-built cycles terminate as `NotEnum`. Every branch and
/// member is charged to the shared static work counter before cloning.
fn one_of_members(
    module: &Module,
    field: &crate::ir::SchemaField,
    work: &mut StaticMatchWork,
) -> Result<Result<Vec<Arc<str>>, MatchFailure>, EvalError> {
    let mut members: Vec<Arc<str>> = Vec::new();
    let mut seen: HashSet<NodeId> = HashSet::new();
    let mut saw_enum = false;
    let mut saw_secret = false;
    let mut saw_malformed = false;
    let mut pending: Vec<NodeId> = field.one_of.iter().rev().copied().collect();
    while let Some(id) = pending.pop() {
        work.tick(module, id)?;
        if !seen.insert(id) {
            // A repeated branch is a malformed shape. Keep scanning for a
            // Secret branch anywhere in the list so message 3 wins over
            // message 2 regardless of source position.
            saw_malformed = true;
            continue;
        }
        match module.get(id) {
            Some(Node::SchemaField { field }) => match &field.typ {
                ActiveType::Secret => saw_secret = true,
                ActiveType::Enum(values) => {
                    saw_enum = true;
                    for value in values {
                        work.tick(module, id)?;
                        members.push(Arc::from(value.as_str()));
                    }
                }
                ActiveType::OneOf => {
                    if field.one_of.is_empty() {
                        saw_malformed = true;
                    }
                    pending.extend(field.one_of.iter().rev().copied());
                }
                _ => saw_malformed = true,
            },
            _ => saw_malformed = true,
        }
    }
    Ok(if saw_secret {
        Err(MatchFailure::SecretBranch)
    } else if saw_malformed {
        Err(MatchFailure::NotEnum {
            label: "OneOf".to_string(),
        })
    } else if saw_enum {
        Ok(members)
    } else {
        Err(MatchFailure::NoEnumBranch)
    })
}

fn dedupe_metered<'a, I>(
    module: &Module,
    members: I,
    site: NodeId,
    work: &mut StaticMatchWork,
) -> Result<Vec<Arc<str>>, EvalError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    for member in members {
        work.tick(module, site)?;
        if seen.insert(member) {
            out.push(Arc::from(member));
        }
    }
    Ok(out)
}

fn classify_terminal_metered(
    module: &Module,
    terminal_schema: NodeId,
    work: &mut StaticMatchWork,
) -> Result<Result<MemberSet, MatchFailure>, EvalError> {
    let outcome = match module.get(terminal_schema) {
        Some(Node::SchemaField { field }) => match &field.typ {
            ActiveType::Secret => Err(MatchFailure::Secret),
            ActiveType::Enum(members) => {
                let deduped = dedupe_metered(
                    module,
                    members.iter().map(String::as_str),
                    terminal_schema,
                    work,
                )?;
                Ok(MemberSet::from_ordered(deduped))
            }
            ActiveType::OneOf => match one_of_members(module, field, work)? {
                Ok(raw) => {
                    let deduped = dedupe_metered(
                        module,
                        raw.iter().map(|member| &**member),
                        terminal_schema,
                        work,
                    )?;
                    Ok(MemberSet::from_ordered(deduped))
                }
                Err(failure) => Err(failure),
            },
            other => Err(MatchFailure::NotEnum {
                label: other.name().to_string(),
            }),
        },
        Some(Node::SchemaTable { .. }) => Err(MatchFailure::NotEnum {
            label: "Table".to_string(),
        }),
        Some(Node::SchemaArray { .. }) => Err(MatchFailure::NotEnum {
            label: "Array".to_string(),
        }),
        _ => Err(MatchFailure::NotAField),
    };
    Ok(outcome)
}

/// Lockstep document/schema descent shared by check_matches and callers
/// that need the terminal ids (secret identity). Schema is wrapper-free.
fn validate_match_path_shape(path: &[String]) -> Result<(), MatchFailure> {
    // Host-built modules must satisfy the same path shape the parser and
    // schema-form decoder enforce; the closed E055 failure is message 13.
    if path.is_empty()
        || path.len() > crate::ir::MAX_MATCH_PATH_SEGMENTS
        || match_path_byte_len(path) > MAX_MATCH_PATH_BYTES
        || path.iter().any(|segment| {
            segment.is_empty()
                || segment.contains('.')
                || segment.len() > MAX_MATCH_PATH_SEGMENT_BYTES
        })
    {
        return Err(MatchFailure::ShapeMismatch);
    }
    Ok(())
}

fn resolve_terminal_ids(
    module: &Module,
    root: NodeId,
    schema: Option<NodeId>,
    path: &[String],
) -> Result<(NodeId, NodeId), MatchFailure> {
    validate_match_path_shape(path)?;
    let mut schema_id = schema.ok_or(MatchFailure::NoSchema)?;
    let mut value_id = deref_value(module, root)?;
    for (index, segment) in path.iter().enumerate() {
        let final_segment = index + 1 == path.len();
        let value_table = match module.get(value_id) {
            Some(Node::Table { fields }) => fields,
            _ => return Err(MatchFailure::ShapeMismatch),
        };
        let schema_table = match module.get(schema_id) {
            Some(Node::SchemaTable { fields, .. }) => fields,
            _ => return Err(MatchFailure::ShapeMismatch),
        };
        let Some(next_schema) = schema_table.get(segment) else {
            return Err(MatchFailure::NoSchemaField);
        };
        let Some(next_value) = value_table.get(segment) else {
            return Err(MatchFailure::ShapeMismatch);
        };
        value_id = deref_value(module, *next_value)?;
        schema_id = *next_schema;
        if final_segment {
            break;
        }
        if !matches!(module.get(value_id), Some(Node::Table { .. })) {
            return Err(MatchFailure::ShapeMismatch);
        }
        if !matches!(module.get(schema_id), Some(Node::SchemaTable { .. })) {
            return Err(MatchFailure::ShapeMismatch);
        }
    }
    Ok((value_id, schema_id))
}

/// Metered lockstep value/schema descent shared by the static check. The
/// schema is wrapper-free; value wrappers are dereferenced through the
/// per-pass cache with every hop charged.
fn resolve_terminal_ids_metered(
    module: &Module,
    root: NodeId,
    schema: Option<NodeId>,
    path: &[String],
    work: &mut StaticMatchWork,
    deref_cache: &mut HashMap<NodeId, NodeId>,
) -> Result<Result<(NodeId, NodeId), MatchFailure>, EvalError> {
    if let Err(failure) = validate_match_path_shape(path) {
        return Ok(Err(failure));
    }
    let mut schema_id = match schema {
        Some(id) => id,
        None => return Ok(Err(MatchFailure::NoSchema)),
    };
    let mut value_id = match deref_value_metered(module, root, work, deref_cache)? {
        Ok(id) => id,
        Err(failure) => return Ok(Err(failure)),
    };
    for (index, segment) in path.iter().enumerate() {
        let final_segment = index + 1 == path.len();
        work.tick(module, value_id)?;
        charge_path_bytes(work, module, value_id, segment.len())?;
        let value_table = match module.get(value_id) {
            Some(Node::Table { fields }) => fields,
            _ => return Ok(Err(MatchFailure::ShapeMismatch)),
        };
        let schema_table = match module.get(schema_id) {
            Some(Node::SchemaTable { fields, .. }) => fields,
            _ => return Ok(Err(MatchFailure::ShapeMismatch)),
        };
        let Some(next_schema) = schema_table.get(segment) else {
            return Ok(Err(MatchFailure::NoSchemaField));
        };
        let Some(next_value) = value_table.get(segment) else {
            return Ok(Err(MatchFailure::ShapeMismatch));
        };
        value_id = match deref_value_metered(module, *next_value, work, deref_cache)? {
            Ok(id) => id,
            Err(failure) => return Ok(Err(failure)),
        };
        schema_id = *next_schema;
        if final_segment {
            break;
        }
        if !matches!(module.get(value_id), Some(Node::Table { .. })) {
            return Ok(Err(MatchFailure::ShapeMismatch));
        }
        if !matches!(module.get(schema_id), Some(Node::SchemaTable { .. })) {
            return Ok(Err(MatchFailure::ShapeMismatch));
        }
    }
    Ok(Ok((value_id, schema_id)))
}

#[allow(clippy::too_many_arguments)]
fn resolve_with_terminal(
    module: &Module,
    root: NodeId,
    schema: Option<NodeId>,
    path: &[String],
    scrutinee: NodeId,
    member_cache: &mut HashMap<NodeId, Arc<MemberSet>>,
    deref_cache: &mut HashMap<NodeId, NodeId>,
    work: &mut StaticMatchWork,
) -> Result<Result<Resolved, MatchFailure>, EvalError> {
    if let Err(failure) = validate_match_path_shape(path) {
        return Ok(Err(failure));
    }
    // Charge the path descent before it runs so a host-built document
    // with many long paths cannot spend unticketed O(matches * path)
    // work; the shape validation above bounds the length to 256.
    for _ in path {
        work.tick(module, scrutinee)?;
    }
    let (terminal_value, terminal_schema) =
        match resolve_terminal_ids_metered(module, root, schema, path, work, deref_cache)? {
            Ok(ids) => ids,
            Err(failure) => return Ok(Err(failure)),
        };
    // E055 message 13 precedes classification: a host-built module must
    // not hide a path/scrutinee mismatch behind a secret/enum verdict.
    let scrutinee_value = match deref_value_metered(module, scrutinee, work, deref_cache)? {
        Ok(value) => value,
        Err(failure) => return Ok(Err(failure)),
    };
    if scrutinee_value != terminal_value {
        return Ok(Err(MatchFailure::ShapeMismatch));
    }
    if let Some(cached) = member_cache.get(&terminal_schema) {
        return Ok(Ok(Resolved {
            plan: MatchPlan {
                members: cached.clone(),
                terminal_value,
                secret_schema: false,
            },
            terminal_value,
            secret_schema: false,
        }));
    }
    let (members, secret_schema) = match classify_terminal_metered(module, terminal_schema, work)? {
        Ok(set) => {
            let arc = Arc::new(set);
            member_cache.insert(terminal_schema, arc.clone());
            (arc, false)
        }
        Err(MatchFailure::Secret | MatchFailure::SecretBranch) => {
            // Secret classification is a value verdict, not an enum
            // shape. Keep resolution successful so the caller can apply
            // message 3 after the path/scrutinee check, including for a
            // Secret branch nested inside a OneOf.
            (Arc::new(MemberSet::empty()), true)
        }
        Err(failure) => return Ok(Err(failure)),
    };
    Ok(Ok(Resolved {
        plan: MatchPlan {
            members,
            terminal_value,
            secret_schema,
        },
        terminal_value,
        secret_schema,
    }))
}

/// True when a schema terminal is Secret or contains a Secret branch at
/// any OneOf nesting depth. Iterative and cycle-safe; shared with the
/// plan-less runtime fallback so nested OneOf Secret branches cannot slip
/// past a direct-branch-only scan.
fn schema_has_secret(module: &Module, terminal: NodeId) -> bool {
    let mut stack = vec![terminal];
    let mut seen: HashSet<NodeId> = HashSet::new();
    while let Some(node) = stack.pop() {
        if !seen.insert(node) {
            continue;
        }
        if let Some(Node::SchemaField { field }) = module.get(node) {
            if matches!(field.typ, ActiveType::Secret) {
                return true;
            }
            if matches!(field.typ, ActiveType::OneOf) {
                stack.extend(field.one_of.iter().copied());
            }
        }
    }
    false
}

/// The three static secret-identity checks, identical in every caller.
pub(crate) fn static_secret_identity(
    profile: &SecretProfile,
    module: &Module,
    terminal_value: NodeId,
    authored: &[String],
    terminal_schema: NodeId,
) -> bool {
    profile.node_is_secret(terminal_value)
        || profile.path_is_secret(&authored.join("."))
        || schema_has_secret(module, terminal_schema)
}

/// The runtime evaluated-scrutinee secret predicate, identical in both
/// scopes. Only a top-level Secret (or tainted blob) can carry an opaque
/// value into the member comparison; composite values are already a
/// non-member refusal (message 12) and are not walked, so a huge or
/// deeply nested composite never spends unticketed traversal here.
fn runtime_secret_value(value: &Value) -> bool {
    matches!(value, Value::Secret(_)) || matches!(value, Value::Blob { tainted: true, .. })
}

pub(crate) fn resolve_terminal_ids_public(
    module: &Module,
    root: NodeId,
    schema: Option<NodeId>,
    path: &[String],
) -> Option<(NodeId, NodeId)> {
    resolve_terminal_ids(module, root, schema, path).ok()
}

/// Resolve a node to the path its value occupies after following
/// transparent wrappers. Root/table paths win over let labels, so a let
/// alias of `server.tls` is read and written at `server.tls`, not at the
/// binding name. A wrapper cycle yields no path.
fn resolved_value_paths<'a>(
    module: &Module,
    value_paths: &'a HashMap<NodeId, Vec<String>>,
    id: NodeId,
    work: &mut StaticMatchWork,
) -> Result<Vec<&'a str>, EvalError> {
    let mut current = id;
    let mut seen = HashSet::new();
    for _ in 0..=MAX_STATIC_PATH_DEPTH {
        work.tick(module, current)?;
        if !seen.insert(current) {
            return Ok(Vec::new());
        }
        // A root field that is itself a transparent wrapper (for example
        // `tls = other`) owns its document path at the wrapper node; do
        // not dereference away from that path. Binding nodes have no
        // real document path in this map, so they still unwrap.
        if let Some(paths) = value_paths.get(&current) {
            // Charge each alias path before building the result Vec.
            work.charge_work(module, current, paths.len() as u64)?;
            return Ok(paths.iter().map(String::as_str).collect());
        }
        match module.get(current) {
            Some(Node::Ref(target)) => current = *target,
            Some(Node::Semantic { inner, .. }) => current = *inner,
            Some(Node::ApplyConstraint { target, .. }) => current = *target,
            _ => return Ok(Vec::new()),
        }
    }
    Ok(Vec::new())
}

/// Cap on retained owner/key bytes across all check sites. Shared by
/// contract, so a rule count cannot multiply owner paths or key names.
const MAX_RETAINED_SITE_BYTES: usize = 16_000_000;

/// One check-predicate context a match can occur in. A shared contract
/// node can have several owning table paths, so every owner is retained;
/// sites for the same contract share one Arc so 50k rules never clone
/// long owner paths or key sets per rule.
#[derive(Debug)]
struct CheckSite {
    expr: NodeId,
    /// The owning table paths for a contract check; empty for a root check.
    owners: Arc<Vec<String>>,
    /// The contract's declared keys for a contract check.
    contract_keys: Option<Arc<HashSet<String>>>,
}

/// Check-site mapping is built once per static pass. Contract ownership and
/// projected-path joining are the same canonical helpers the demand cone
/// uses, so root contracts, shared contracts, and OneOf-nested contracts
/// cannot drift from the rest of the evaluator.
fn check_sites(
    module: &Module,
    owners: &HashMap<NodeId, Vec<String>>,
    work: &mut StaticMatchWork,
) -> Result<Vec<CheckSite>, EvalError> {
    type SharedCheckContext = (Arc<Vec<String>>, Option<Arc<HashSet<String>>>);
    let mut sites = Vec::new();
    let mut shared: HashMap<NodeId, SharedCheckContext> = HashMap::new();
    let mut retained_bytes = 0usize;
    let mut checks: Vec<(&NodeId, &Vec<crate::ir::CheckRule>)> =
        module.schema_checks.iter().collect();
    for (key, _) in &checks {
        work.tick(module, **key)?;
    }
    checks.sort_unstable_by_key(|(key, _)| key.0);
    for (key, rules) in checks {
        for rule in rules {
            work.tick(module, *key)?;
            if crate::convert::schema_extract::is_decoded_check_sentinel(rule) {
                continue;
            }
            let (owner_paths, keys) = if Some(*key) == module.schema {
                (Arc::new(Vec::new()), None)
            } else if let Some((owner_paths, keys)) = shared.get(key) {
                (owner_paths.clone(), keys.clone())
            } else {
                let mut owner_paths = Vec::new();
                if let Some(paths) = owners.get(key) {
                    owner_paths.reserve(paths.len());
                    for path in paths {
                        charge_path_bytes(work, module, *key, path.len())?;
                        retained_bytes = retained_bytes.saturating_add(path.len());
                        if retained_bytes > MAX_RETAINED_SITE_BYTES {
                            return Err(EvalError::budget_exceeded(
                                crate::eval::BudgetKind::Nodes,
                                work.tick_limit,
                                module,
                                Some(*key),
                            ));
                        }
                        owner_paths.push(path.clone());
                    }
                }
                let keys = match module.get(*key) {
                    Some(Node::SchemaTable { fields, .. }) => {
                        let mut keys = HashSet::with_capacity(fields.len());
                        for name in fields.keys() {
                            charge_path_bytes(work, module, *key, name.len())?;
                            retained_bytes = retained_bytes.saturating_add(name.len());
                            if retained_bytes > MAX_RETAINED_SITE_BYTES {
                                return Err(EvalError::budget_exceeded(
                                    crate::eval::BudgetKind::Nodes,
                                    work.tick_limit,
                                    module,
                                    Some(*key),
                                ));
                            }
                            keys.insert(name.clone());
                        }
                        Some(Arc::new(keys))
                    }
                    _ => None,
                };
                let owner_paths = Arc::new(owner_paths);
                shared.insert(*key, (owner_paths.clone(), keys.clone()));
                (owner_paths, keys)
            };
            sites.push(CheckSite {
                expr: rule.expr,
                owners: owner_paths,
                contract_keys: keys,
            });
        }
    }
    Ok(sites)
}

/// Direct reachability from each check expression to the match. Sites are
/// propagated 64 at a time as bitsets over one shared child adjacency, so
/// shared check subtrees are traversed once per block rather than once per
/// site. The result is the same relation as a per-site DFS.
fn check_reachability(
    module: &Module,
    sites: &[CheckSite],
    work: &mut StaticMatchWork,
) -> Result<HashMap<NodeId, Vec<usize>>, EvalError> {
    let mut reaches_match: HashMap<NodeId, Vec<usize>> = HashMap::new();
    if sites.is_empty() {
        return Ok(reaches_match);
    }
    // `node_children` follows value dependencies, not schema metadata.
    // Sorting makes propagation order independent of table HashMap order.
    let mut children: Vec<Vec<NodeId>> = Vec::with_capacity(module.arena.len());
    for (index, node) in module.arena.iter().enumerate() {
        let id = NodeId(index as u32);
        work.tick(module, id)?;
        let mut child_list = crate::secret::node_children(node);
        // Charge every child edge before sorting/deduping so a host-built
        // fan-out cannot spend O(edges log edges) work unticketed.
        for child in &child_list {
            work.tick(module, *child)?;
        }
        child_list.sort_unstable_by_key(|id| id.0);
        child_list.dedup();
        children.push(child_list);
    }
    let mut labels = vec![0u64; module.arena.len()];
    let mut queued = vec![false; module.arena.len()];
    let mut touched = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    for block_start in (0..sites.len()).step_by(64) {
        queue.clear();
        touched.clear();
        let block_end = (block_start + 64).min(sites.len());
        for (offset, site) in sites[block_start..block_end].iter().enumerate() {
            let bit = 1u64 << offset;
            let Some(slot) = labels.get_mut(site.expr.0 as usize) else {
                continue;
            };
            if *slot == 0 {
                touched.push(site.expr);
            }
            if *slot & bit == 0 {
                *slot |= bit;
                if !queued[site.expr.0 as usize] {
                    queued[site.expr.0 as usize] = true;
                    queue.push_back(site.expr);
                }
            }
        }
        while let Some(id) = queue.pop_front() {
            queued[id.0 as usize] = false;
            work.tick(module, id)?;
            let label = labels[id.0 as usize];
            for child in &children[id.0 as usize] {
                work.tick(module, *child)?;
                let Some(slot) = labels.get_mut(child.0 as usize) else {
                    continue;
                };
                if *slot == 0 {
                    touched.push(*child);
                }
                let missing = label & !*slot;
                if missing != 0 {
                    *slot |= label;
                    if !queued[child.0 as usize] {
                        queued[child.0 as usize] = true;
                        queue.push_back(*child);
                    }
                }
            }
        }
        for id in touched.drain(..) {
            let label = labels[id.0 as usize];
            labels[id.0 as usize] = 0;
            if label == 0 || !matches!(module.get(id), Some(Node::Match { .. })) {
                continue;
            }
            let entry = reaches_match.entry(id).or_default();
            for offset in 0..(block_end - block_start) {
                if label & (1u64 << offset) != 0 {
                    entry.push(block_start + offset);
                }
            }
        }
    }
    Ok(reaches_match)
}

/// Whether a value is definitely a table after transparent wrappers.
/// Match and Env are deliberately false: their evaluated value may be a
/// scalar, so treating them as tables would let a profile replace a
/// Match result without recording a write.
fn is_concrete_table(
    module: &Module,
    id: NodeId,
    work: &mut StaticMatchWork,
) -> Result<bool, EvalError> {
    let mut current = id;
    let mut seen = HashSet::new();
    for _ in 0..=MAX_STATIC_PATH_DEPTH {
        work.tick(module, current)?;
        if !seen.insert(current) {
            return Ok(false);
        }
        match module.get(current) {
            // An empty table is a replacement, not a merge: there are
            // no child paths to descend into, so the parent is written.
            Some(Node::Table { fields }) => return Ok(!fields.is_empty()),
            Some(Node::Ref(target)) => current = *target,
            Some(Node::Semantic { inner, .. }) => current = *inner,
            Some(Node::ApplyConstraint { target, .. }) => current = *target,
            _ => return Ok(false),
        }
    }
    Ok(false)
}

/// Profile write paths (all profiles, selected or not) and patch targets
/// in deterministic source order.
fn write_paths(
    module: &Module,
    work: &mut StaticMatchWork,
) -> Result<(Vec<String>, bool), EvalError> {
    let mut writes = Vec::new();
    let mut unbounded = false;
    // Base paths are document paths only. Module::value_paths()
    // also contains binding labels, and a let target can collide with
    // a same-named root field; classifying through a binding would
    // make the verdict depend on HashMap iteration order.
    work.tick(module, NodeId(0))?;
    let mut base_paths: HashMap<String, NodeId> = HashMap::new();
    if !module.profiles.is_empty() {
        if let Some(root) = module.root {
            enum BaseStep {
                Enter {
                    id: NodeId,
                    path: String,
                    depth: usize,
                },
                Exit(NodeId),
            }
            let mut active: HashSet<NodeId> = HashSet::new();
            let mut stack = vec![BaseStep::Enter {
                id: root,
                path: String::new(),
                depth: 0,
            }];
            let mut entries = 0usize;
            let mut truncated = false;
            while let Some(step) = stack.pop() {
                match step {
                    BaseStep::Exit(id) => {
                        active.remove(&id);
                    }
                    BaseStep::Enter { id, path, depth } => {
                        work.tick(module, id)?;
                        if depth > MAX_STATIC_PATH_DEPTH || entries >= MAX_STATIC_PATH_ENTRIES {
                            truncated = true;
                            break;
                        }
                        if !active.insert(id) {
                            // A root/table cycle has no finite path set.
                            truncated = true;
                            break;
                        }
                        stack.push(BaseStep::Exit(id));
                        if let Some(Node::Table { fields }) = module.get(id) {
                            for (key, child) in fields {
                                work.tick(module, *child)?;
                                if entries >= MAX_STATIC_PATH_ENTRIES
                                    || depth >= MAX_STATIC_PATH_DEPTH
                                {
                                    truncated = true;
                                    break;
                                }
                                charge_path_bytes(
                                    work,
                                    module,
                                    *child,
                                    path.len().saturating_add(key.len()).saturating_add(1),
                                )?;
                                let child_path = if path.is_empty() {
                                    key.clone()
                                } else {
                                    format!("{path}.{key}")
                                };
                                entries += 1;
                                base_paths.insert(child_path.clone(), *child);
                                stack.push(BaseStep::Enter {
                                    id: *child,
                                    path: child_path,
                                    depth: depth + 1,
                                });
                            }
                            if truncated {
                                break;
                            }
                        }
                    }
                }
            }
            if truncated {
                unbounded = true;
            }
        }
    }
    work.tick(module, NodeId(0))?;
    let mut path_entries = 0usize;
    for profile in module.profiles.values() {
        if unbounded {
            break;
        }
        let mut stack = vec![(*profile, String::new(), 0usize, false, 0usize)];
        let mut seen: HashSet<(NodeId, usize, bool)> = HashSet::new();
        let mut next_path_id = 1usize;
        while let Some((id, path, path_id, wrote_path, depth)) = stack.pop() {
            work.tick(module, id)?;
            if depth > MAX_STATIC_PATH_DEPTH {
                unbounded = true;
                break;
            }
            if seen.len() >= MAX_STATIC_PATH_ENTRIES {
                unbounded = true;
                break;
            }
            if !seen.insert((id, path_id, wrote_path)) {
                // A revisited (node, path) is a wrapper/profile cycle.
                // Fail closed rather than silently producing no write.
                unbounded = true;
                break;
            }
            match module.get(id) {
                Some(Node::Table { fields }) => {
                    if fields.is_empty() {
                        // A table with no children cannot be descended;
                        // the profile replaces the value at `path`. A
                        // root replacement is unbounded (it rewrites the
                        // whole document), never an empty-path no-op.
                        if path.is_empty() {
                            unbounded = true;
                        } else {
                            charge_path_bytes(work, module, id, path.len())?;
                            writes.push(path.clone());
                        }
                        continue;
                    }
                    for (key, child) in fields {
                        work.tick(module, *child)?;
                        if path_entries >= MAX_STATIC_PATH_ENTRIES || depth >= MAX_STATIC_PATH_DEPTH
                        {
                            unbounded = true;
                            break;
                        }
                        charge_path_bytes(
                            work,
                            module,
                            *child,
                            path.len().saturating_add(key.len()).saturating_add(1),
                        )?;
                        let child_path = if path.is_empty() {
                            key.clone()
                        } else {
                            format!("{path}.{key}")
                        };
                        path_entries += 1;
                        let child_path_id = next_path_id;
                        next_path_id = next_path_id.saturating_add(1);
                        // Profile merge semantics use the evaluated
                        // value: a Match can select a scalar, an Env can
                        // be a scalar, and an empty table is a
                        // replacement. Only a concrete table on both
                        // sides proves a table-to-table merge.
                        let child_is_table = is_concrete_table(module, *child, work)?;
                        let base_is_table = match base_paths.get(&child_path) {
                            Some(base) => is_concrete_table(module, *base, work)?,
                            None => false,
                        };
                        if child_is_table && base_is_table {
                            // Table-to-table merge descends; only leaves
                            // are writes, so a sibling edit stays disjoint.
                            stack.push((*child, child_path, child_path_id, false, depth + 1));
                        } else {
                            // A leaf write, or a scalar-to-table
                            // replacement: the parent path is a real
                            // overwrite and must be recorded.
                            charge_path_bytes(work, module, *child, child_path.len())?;
                            writes.push(child_path.clone());
                            stack.push((*child, child_path, child_path_id, true, depth + 1));
                        }
                    }
                    if unbounded {
                        break;
                    }
                }
                Some(Node::Array { elements }) => {
                    if path.is_empty() {
                        // A root array body rewrites the root with no
                        // document path set proven stable.
                        unbounded = true;
                        break;
                    }
                    for (index, child) in elements.iter().enumerate() {
                        work.tick(module, *child)?;
                        if path_entries >= MAX_STATIC_PATH_ENTRIES || depth >= MAX_STATIC_PATH_DEPTH
                        {
                            unbounded = true;
                            break;
                        }
                        let index_text = index.to_string();
                        charge_path_bytes(
                            work,
                            module,
                            *child,
                            path.len()
                                .saturating_add(index_text.len())
                                .saturating_add(2),
                        )?;
                        path_entries += 1;
                        let child_path_id = next_path_id;
                        next_path_id = next_path_id.saturating_add(1);
                        stack.push((
                            *child,
                            format!("{path}[{index}]"),
                            child_path_id,
                            true,
                            depth + 1,
                        ));
                    }
                    if unbounded {
                        break;
                    }
                }
                Some(Node::Ref(target)) => stack.push((*target, path, path_id, wrote_path, depth)),
                Some(Node::Semantic { inner, .. }) => {
                    stack.push((*inner, path, path_id, wrote_path, depth))
                }
                Some(Node::ApplyConstraint { target, .. }) => {
                    stack.push((*target, path, path_id, wrote_path, depth))
                }
                Some(Node::Env { .. }) if !wrote_path => {
                    // Env is a runtime value: even with a table default,
                    // a host can supply a scalar. It is never a provable
                    // table-to-table merge, so the current path is a
                    // real write regardless of the fallback shape. A
                    // root Env body rewrites the whole document.
                    if path.is_empty() {
                        unbounded = true;
                    } else {
                        charge_path_bytes(work, module, id, path.len())?;
                        writes.push(path.clone());
                    }
                }
                Some(Node::Match { .. }) if !wrote_path && path.is_empty() => {
                    unbounded = true;
                }
                _ if !wrote_path && path.is_empty() => {
                    // A host-built non-table profile body can evaluate to
                    // a table and rewrite the root with no knowable paths.
                    unbounded = true;
                }
                Some(Node::Match { .. }) if !wrote_path && !path.is_empty() => {
                    unbounded = true;
                }
                _ => {}
            }
        }
    }
    for patch in &module.patches {
        work.tick(module, *patch)?;
        if let Some(Node::PatchDirective { op }) = module.get(*patch) {
            match op {
                crate::ir::PatchOp::Set { path, .. } | crate::ir::PatchOp::Remove { path } => {
                    match crate::secret::canonical_patch_path(path) {
                        Some(canonical) => writes.push(canonical),
                        None => unbounded = true,
                    }
                }
                crate::ir::PatchOp::Rename { from, to } => {
                    match crate::secret::canonical_patch_path(from) {
                        Some(canonical_from) => {
                            writes.push(canonical_from.clone());
                            let destination = crate::ir::rename_destination(&canonical_from, to);
                            match crate::secret::canonical_patch_path(&destination) {
                                Some(canonical_to) => writes.push(canonical_to),
                                None => unbounded = true,
                            }
                        }
                        None => unbounded = true,
                    }
                }
            }
        }
    }
    Ok((writes, unbounded))
}
/// Segment-aware write/footprint overlap. `footprint` is sorted. The
/// relation is symmetric, so each write is checked for an exact hit, an
/// ancestor already in the footprint, and a descendant in a contiguous
/// prefix range. This is O(W log F) after one sort, rather than W*F.
/// Length of the shared byte prefix, used to charge only bytes actually
/// scanned by a comparison.
fn common_prefix_len(left: &[u8], right: &[u8]) -> usize {
    let max = left.len().min(right.len());
    let mut index = 0usize;
    while index < max && left[index] == right[index] {
        index += 1;
    }
    index
}

fn footprint_contains_metered(
    footprint: &[String],
    target: &str,
    module: &Module,
    match_id: NodeId,
    work: &mut StaticMatchWork,
) -> Result<bool, EvalError> {
    let target_bytes = target.as_bytes();
    let mut lo = 0usize;
    let mut hi = footprint.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let candidate = &footprint[mid];
        work.tick(module, match_id)?;
        let candidate_bytes = candidate.as_bytes();
        let common = common_prefix_len(candidate_bytes, target_bytes);
        charge_path_bytes(work, module, match_id, common)?;
        let ordering = if common == candidate_bytes.len() && common == target_bytes.len() {
            std::cmp::Ordering::Equal
        } else if common == candidate_bytes.len() {
            std::cmp::Ordering::Less
        } else if common == target_bytes.len() {
            std::cmp::Ordering::Greater
        } else {
            candidate_bytes[common].cmp(&target_bytes[common])
        };
        match ordering {
            std::cmp::Ordering::Equal => return Ok(true),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok(false)
}

fn has_child_prefix_metered(
    footprint: &[String],
    parent: &str,
    separator: u8,
    module: &Module,
    match_id: NodeId,
    work: &mut StaticMatchWork,
) -> Result<bool, EvalError> {
    let parent_bytes = parent.as_bytes();
    let mut lo = 0usize;
    let mut hi = footprint.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let candidate = &footprint[mid];
        work.tick(module, match_id)?;
        let candidate_bytes = candidate.as_bytes();
        let common = common_prefix_len(candidate_bytes, parent_bytes);
        charge_path_bytes(work, module, match_id, common)?;
        let before = if common < candidate_bytes.len() && common < parent_bytes.len() {
            candidate_bytes[common] < parent_bytes[common]
        } else if common == candidate_bytes.len() {
            // Candidate is a prefix of (or equal to) parent: sorts before
            // parent plus any separator byte.
            true
        } else {
            // Parent is a prefix of candidate; check the next byte
            // against the legal separator.
            candidate_bytes[parent_bytes.len()] < separator
        };
        if before {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let Some(candidate) = footprint.get(lo) else {
        return Ok(false);
    };
    let bytes = candidate.as_bytes();
    work.tick(module, match_id)?;
    let common = common_prefix_len(bytes, parent_bytes);
    charge_path_bytes(work, module, match_id, common)?;
    Ok(bytes.len() > parent_bytes.len()
        && common == parent_bytes.len()
        && bytes[parent_bytes.len()] == separator)
}

const MAX_OVERLAP_PATH_BYTES: usize = 4_000_000;
const MAX_OVERLAP_SEGMENTS: usize = 65_536;

fn write_overlaps_footprint(
    module: &Module,
    match_id: NodeId,
    write: &str,
    footprint: &[String],
    work: &mut StaticMatchWork,
) -> Result<bool, EvalError> {
    // Charge the write path bytes before any comparison or prefix split.
    charge_overlap_bytes(work, module, match_id, write.len())?;
    if write.len() > MAX_OVERLAP_PATH_BYTES {
        return Ok(true);
    }
    if footprint_contains_metered(footprint, write, module, match_id, work)? {
        return Ok(true);
    }
    // Descendants occupy one contiguous sorted range. Restrict the range
    // to the two legal child prefixes before walking ancestors.
    if has_child_prefix_metered(footprint, write, b'.', module, match_id, work)?
        || has_child_prefix_metered(footprint, write, b'[', module, match_id, work)?
    {
        return Ok(true);
    }
    // An ancestor of the write is one of its segment prefixes. Split once,
    // cap the segment count, and charge every prefix comparison.
    let bytes = write.as_bytes();
    let mut prefixes: Vec<usize> = Vec::new();
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(byte, b'.' | b'[') && index > 0 {
            if prefixes.len() >= MAX_OVERLAP_SEGMENTS {
                return Ok(true);
            }
            prefixes.push(index);
        }
    }
    for index in prefixes {
        let prefix = &write[..index];
        charge_overlap_bytes(work, module, match_id, prefix.len())?;
        if footprint_contains_metered(footprint, prefix, module, match_id, work)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn overlap(
    module: &Module,
    match_id: NodeId,
    writes: &[String],
    footprint: &[String],
    work: &mut StaticMatchWork,
) -> Result<bool, EvalError> {
    if writes.is_empty() || footprint.is_empty() {
        return Ok(false);
    }
    for write in writes {
        work.tick(module, match_id)?;
        if write.is_empty() {
            // A root write overlaps every non-empty footprint; it must
            // never be treated as disjoint because "" has no segment.
            return Ok(true);
        }
        if write_overlaps_footprint(module, match_id, write, footprint, work)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn overlap_components(
    module: &Module,
    match_id: NodeId,
    writes: &[String],
    components: &[&[String]],
    work: &mut StaticMatchWork,
) -> Result<bool, EvalError> {
    if writes.is_empty() || components.iter().all(|component| component.is_empty()) {
        return Ok(false);
    }
    for write in writes {
        if write.is_empty() {
            work.tick(module, match_id)?;
            return Ok(true);
        }
        for component in components {
            if component.is_empty() {
                continue;
            }
            // Tick per comparison: an unbounded component count must trip
            // the shared static work ceiling rather than run behind a
            // per-write tick.
            work.tick(module, match_id)?;
            if write_overlaps_footprint(module, match_id, write, component, work)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
/// One shared path index for every Match static verdict. Building
/// `Module::value_paths()` and its node-to-path inverse once per pass
/// avoids a full arena scan per match/owner.
struct StaticMatchIndexes {
    /// Built on first use. Documents with no profile/patch never pay for
    /// the whole-arena value-path walk. Every document path is retained
    /// per node so shared-node aliases all enter check footprints.
    value_paths: Option<HashMap<NodeId, Vec<String>>>,
    /// Built from the complete first-wins path map (including aliases),
    /// once, after the transform root walk.
    reverse_paths: Option<HashMap<NodeId, Vec<String>>>,
    /// Direct path membership per node: node -> the touched/reverse
    /// paths registered at exactly that node. Built once, so N Matches
    /// sharing a closure share the expensive path collection instead of
    /// cloning a cumulative path vector at every node.
    direct_paths: Option<HashMap<NodeId, Vec<String>>>,
    /// Closure read union keyed by the closure's root child NodeId.
    /// N Matches sharing one arm body walk that closure once.
    closure_reads: HashMap<NodeId, Arc<[String]>>,
    /// Whether `value_paths` stopped on a cycle, depth cap, or path cap.
    value_paths_unbounded: bool,
    /// Inverse binding target -> smallest binding name, built once per
    /// static pass. A Ref arm to a non-path binding no longer scans the
    /// whole bindings map per visited node.
    binding_targets: Option<HashMap<NodeId, String>>,
    /// Retained path bytes in `reverse_paths`, `direct_paths`, and
    /// `closure_reads`; each index bucket is capped fail-closed.
    reverse_path_bytes: usize,
    direct_path_bytes: usize,
    closure_path_bytes: usize,
}

impl StaticMatchIndexes {
    fn new() -> Self {
        Self {
            value_paths: None,
            reverse_paths: None,
            direct_paths: None,
            closure_reads: HashMap::new(),
            value_paths_unbounded: false,
            binding_targets: None,
            reverse_path_bytes: 0,
            direct_path_bytes: 0,
            closure_path_bytes: 0,
        }
    }

    fn ensure_binding_targets(
        &mut self,
        module: &Module,
        work: &mut StaticMatchWork,
    ) -> Result<(), EvalError> {
        if self.binding_targets.is_none() {
            let mut targets: HashMap<NodeId, String> = HashMap::new();
            let mut total_bytes = 0usize;
            for (name, id) in &module.bindings {
                work.tick(module, *id)?;
                charge_path_bytes(work, module, *id, name.len())?;
                total_bytes = total_bytes.saturating_add(name.len());
                if total_bytes > MAX_RETAINED_SITE_BYTES {
                    return Err(EvalError::budget_exceeded(
                        crate::eval::BudgetKind::Nodes,
                        work.tick_limit,
                        module,
                        Some(*id),
                    ));
                }
                match targets.entry(*id) {
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(name.clone());
                    }
                    std::collections::hash_map::Entry::Occupied(mut slot) => {
                        let compare_bytes = name.len().min(slot.get().len()).max(1);
                        charge_path_bytes(work, module, *id, compare_bytes)?;
                        if name < slot.get() {
                            *slot.get_mut() = name.clone();
                        }
                    }
                }
            }
            self.binding_targets = Some(targets);
        }
        Ok(())
    }

    fn value_paths<'a>(
        &'a mut self,
        module: &Module,
        work: &mut StaticMatchWork,
    ) -> Result<(&'a HashMap<NodeId, Vec<String>>, bool), EvalError> {
        if self.value_paths.is_none() {
            work.tick(module, NodeId(0))?;
            // Real document paths only (root tables and arrays). Binding
            // labels never enter this map, so a binding-only Ref target
            // falls back to the deterministic sorted binding name in
            // collect_expr_reads instead of a HashMap-order label.
            let mut paths: HashMap<NodeId, Vec<String>> = HashMap::new();
            let mut truncated = false;
            if let Some(root) = module.root {
                enum PathStep {
                    Enter {
                        id: NodeId,
                        path: String,
                        depth: usize,
                    },
                    Exit(NodeId),
                }
                let mut active: HashSet<NodeId> = HashSet::new();
                let mut stack = vec![PathStep::Enter {
                    id: root,
                    path: String::new(),
                    depth: 0,
                }];
                let mut entries = 0usize;
                let mut total_bytes = 0usize;
                'walk: while let Some(step) = stack.pop() {
                    match step {
                        PathStep::Exit(id) => {
                            active.remove(&id);
                        }
                        PathStep::Enter { id, path, depth } => {
                            work.tick(module, id)?;
                            if depth > MAX_STATIC_PATH_DEPTH || entries >= MAX_STATIC_PATH_ENTRIES {
                                truncated = true;
                                break 'walk;
                            }
                            if !active.insert(id) {
                                truncated = true;
                                break 'walk;
                            }
                            stack.push(PathStep::Exit(id));
                            match module.get(id) {
                                Some(Node::Table { fields }) => {
                                    for (key, child) in fields {
                                        work.tick(module, *child)?;
                                        if entries >= MAX_STATIC_PATH_ENTRIES
                                            || depth >= MAX_STATIC_PATH_DEPTH
                                        {
                                            truncated = true;
                                            break 'walk;
                                        }
                                        let bytes =
                                            path.len().saturating_add(key.len()).saturating_add(1);
                                        if total_bytes.saturating_add(bytes) > MAX_STATIC_PATH_BYTES
                                        {
                                            truncated = true;
                                            break 'walk;
                                        }
                                        total_bytes = total_bytes.saturating_add(bytes);
                                        charge_path_bytes(work, module, *child, bytes)?;
                                        let child_path = if path.is_empty() {
                                            key.clone()
                                        } else {
                                            format!("{path}.{key}")
                                        };
                                        charge_path_bytes(work, module, *child, child_path.len())?;
                                        entries += 1;
                                        paths.entry(*child).or_default().push(child_path.clone());
                                        stack.push(PathStep::Enter {
                                            id: *child,
                                            path: child_path,
                                            depth: depth + 1,
                                        });
                                    }
                                }
                                Some(Node::Array { elements }) => {
                                    for (index, child) in elements.iter().enumerate() {
                                        work.tick(module, *child)?;
                                        if entries >= MAX_STATIC_PATH_ENTRIES
                                            || depth >= MAX_STATIC_PATH_DEPTH
                                        {
                                            truncated = true;
                                            break 'walk;
                                        }
                                        let index_text = index.to_string();
                                        let bytes = path
                                            .len()
                                            .saturating_add(index_text.len())
                                            .saturating_add(2);
                                        if total_bytes.saturating_add(bytes) > MAX_STATIC_PATH_BYTES
                                        {
                                            truncated = true;
                                            break 'walk;
                                        }
                                        total_bytes = total_bytes.saturating_add(bytes);
                                        charge_path_bytes(work, module, *child, bytes)?;
                                        entries += 1;
                                        let child_path = format!("{path}[{index}]");
                                        charge_path_bytes(work, module, *child, child_path.len())?;
                                        paths.entry(*child).or_default().push(child_path.clone());
                                        stack.push(PathStep::Enter {
                                            id: *child,
                                            path: child_path,
                                            depth: depth + 1,
                                        });
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            for values in paths.values_mut() {
                for _ in 0..values.len() {
                    work.tick(module, NodeId(0))?;
                }
                values.sort();
                values.dedup();
            }
            self.value_paths_unbounded = truncated;
            self.value_paths = Some(paths);
            work.tick(module, NodeId(0))?;
        }
        let truncated = self.value_paths_unbounded;
        Ok((
            self.value_paths.as_ref().expect("just initialized"),
            truncated,
        ))
    }

    fn ensure_reverse_paths(
        &mut self,
        paths: &HashMap<String, NodeId>,
        work: &mut StaticMatchWork,
        module: &Module,
    ) -> Result<(), EvalError> {
        if self.reverse_paths.is_some() {
            return Ok(());
        }
        let mut reverse: HashMap<NodeId, Vec<String>> = HashMap::new();
        for (path, id) in paths {
            work.tick(module, *id)?;
            let bytes = path.len();
            if self.reverse_path_bytes.saturating_add(bytes) > MAX_INDEX_PATH_BYTES {
                return Err(EvalError::budget_exceeded(
                    crate::eval::BudgetKind::Nodes,
                    work.tick_limit,
                    module,
                    Some(*id),
                ));
            }
            self.reverse_path_bytes = self.reverse_path_bytes.saturating_add(bytes);
            charge_index_path_bytes(work, module, *id, bytes)?;
            reverse.entry(*id).or_default().push(path.clone());
        }
        for (id, paths) in reverse.iter_mut() {
            let bytes: usize = paths.iter().map(String::len).sum();
            work.charge_work(module, *id, paths.len() as u64)?;
            charge_index_path_bytes(work, module, *id, bytes)?;
            paths.sort();
        }
        self.reverse_paths = Some(reverse);
        Ok(())
    }

    fn ensure_direct_paths(
        &mut self,
        touched: &HashMap<NodeId, std::collections::BTreeSet<String>>,
        work: &mut StaticMatchWork,
        module: &Module,
    ) -> Result<(), EvalError> {
        if self.direct_paths.is_some() {
            return Ok(());
        }
        let mut direct: HashMap<NodeId, Vec<String>> = HashMap::new();
        for (id, names) in touched {
            work.tick(module, *id)?;
            for name in names {
                work.tick(module, *id)?;
                let bytes = name.len();
                if self.direct_path_bytes.saturating_add(bytes) > MAX_INDEX_PATH_BYTES {
                    return Err(EvalError::budget_exceeded(
                        crate::eval::BudgetKind::Nodes,
                        work.tick_limit,
                        module,
                        Some(*id),
                    ));
                }
                self.direct_path_bytes = self.direct_path_bytes.saturating_add(bytes);
                charge_index_path_bytes(work, module, *id, bytes)?;
                direct.entry(*id).or_default().push(name.clone());
            }
        }
        let reverse_entries: Vec<(&NodeId, &Vec<String>)> = match self.reverse_paths.as_ref() {
            Some(reverse) => reverse.iter().collect(),
            None => Vec::new(),
        };
        for (id, names) in reverse_entries {
            work.tick(module, *id)?;
            for name in names {
                work.tick(module, *id)?;
                let bytes = name.len();
                if self.direct_path_bytes.saturating_add(bytes) > MAX_INDEX_PATH_BYTES {
                    return Err(EvalError::budget_exceeded(
                        crate::eval::BudgetKind::Nodes,
                        work.tick_limit,
                        module,
                        Some(*id),
                    ));
                }
                self.direct_path_bytes = self.direct_path_bytes.saturating_add(bytes);
                charge_index_path_bytes(work, module, *id, bytes)?;
                direct.entry(*id).or_default().push(name.clone());
            }
        }
        for (id, names) in direct.iter_mut() {
            let bytes: usize = names.iter().map(String::len).sum();
            work.charge_work(module, *id, names.len() as u64)?;
            charge_index_path_bytes(work, module, *id, bytes)?;
            names.sort();
            names.dedup();
        }
        self.direct_paths = Some(direct);
        Ok(())
    }

    fn full_closure_reads(
        &mut self,
        module: &Module,
        root_id: NodeId,
        work: &mut StaticMatchWork,
    ) -> Result<Arc<[String]>, EvalError> {
        let direct = self
            .direct_paths
            .as_ref()
            .expect("direct paths are built before closure reads");
        let mut reads = HashSet::new();
        let mut seen = HashSet::new();
        work.tick(module, root_id)?;
        let mut stack = vec![root_id];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(names) = direct.get(&id) {
                for name in names {
                    work.tick(module, id)?;
                    let bytes = name.len();
                    if self.closure_path_bytes.saturating_add(bytes) > MAX_INDEX_PATH_BYTES {
                        return Err(EvalError::budget_exceeded(
                            crate::eval::BudgetKind::Nodes,
                            work.tick_limit,
                            module,
                            Some(id),
                        ));
                    }
                    self.closure_path_bytes = self.closure_path_bytes.saturating_add(bytes);
                    charge_index_path_bytes(work, module, id, bytes)?;
                    reads.insert(name.clone());
                }
            }
            if let Some(node) = module.get(id) {
                for child in crate::secret::node_children(node) {
                    work.tick(module, child)?;
                    stack.push(child);
                }
            }
        }
        let mut list: Vec<String> = reads.into_iter().collect();
        let bytes: usize = list.iter().map(String::len).sum();
        work.charge_work(module, root_id, list.len() as u64)?;
        charge_index_path_bytes(work, module, root_id, bytes)?;
        list.sort();
        let arc: Arc<[String]> = Arc::from(list);
        self.closure_reads.insert(root_id, arc.clone());
        Ok(arc)
    }

    fn closure_reads(
        &mut self,
        module: &Module,
        root_id: NodeId,
        work: &mut StaticMatchWork,
    ) -> Result<Arc<[String]>, EvalError> {
        // Per-node memoization: each node's reachable direct-path union is
        // computed once. A wrapper/table that adds no direct path and has
        // one non-empty child reuses that child's Arc pointer without
        // copying or re-walking the shared subgraph.
        if let Some(cached) = self.closure_reads.get(&root_id) {
            return Ok(cached.clone());
        }
        enum Step {
            Enter(NodeId),
            Exit(NodeId),
        }
        let mut stack: Vec<Step> = vec![Step::Enter(root_id)];
        let mut active: HashSet<NodeId> = HashSet::new();
        let mut computed: HashSet<NodeId> = HashSet::new();
        while let Some(step) = stack.pop() {
            match step {
                Step::Enter(id) => {
                    work.tick(module, id)?;
                    if self.closure_reads.contains_key(&id) || computed.contains(&id) {
                        continue;
                    }
                    if active.contains(&id) {
                        return self.full_closure_reads(module, root_id, work);
                    }
                    let children = module
                        .get(id)
                        .map(crate::secret::node_children)
                        .unwrap_or_default();
                    let mut cyclic = false;
                    for child in &children {
                        // Charge duplicate and cached child edges before
                        // any dedup can skip them.
                        work.tick(module, *child)?;
                        if active.contains(child) {
                            cyclic = true;
                        }
                    }
                    if cyclic {
                        // Cycle: fall back to the seen-guarded full walk
                        // for this root instead of memoizing a partial
                        // closure.
                        return self.full_closure_reads(module, root_id, work);
                    }
                    active.insert(id);
                    stack.push(Step::Exit(id));
                    for child in children {
                        stack.push(Step::Enter(child));
                    }
                }
                Step::Exit(id) => {
                    active.remove(&id);
                    let direct_bytes = self
                        .direct_paths
                        .as_ref()
                        .and_then(|direct| direct.get(&id))
                        .map(|names| names.iter().map(String::len).sum::<usize>())
                        .unwrap_or(0);
                    charge_index_path_bytes(work, module, id, direct_bytes)?;
                    let direct_names: Vec<String> = self
                        .direct_paths
                        .as_ref()
                        .and_then(|direct| direct.get(&id))
                        .cloned()
                        .unwrap_or_default();
                    let children = module
                        .get(id)
                        .map(crate::secret::node_children)
                        .unwrap_or_default();
                    let mut child_arcs: Vec<Arc<[String]>> = Vec::new();
                    let mut seen_ptrs: HashSet<usize> = HashSet::new();
                    for child in children {
                        work.tick(module, child)?;
                        if let Some(arc) = self.closure_reads.get(&child) {
                            if !arc.is_empty()
                                && seen_ptrs.insert(Arc::as_ptr(arc) as *const String as usize)
                            {
                                child_arcs.push(arc.clone());
                            }
                        }
                    }
                    let arc: Arc<[String]> = if direct_names.is_empty() && child_arcs.len() == 1 {
                        child_arcs[0].clone()
                    } else if direct_names.is_empty() && child_arcs.is_empty() {
                        Arc::from(Vec::<String>::new())
                    } else {
                        let mut merged: Vec<&str> = Vec::new();
                        for name in &direct_names {
                            work.tick(module, id)?;
                            charge_index_path_bytes(work, module, id, name.len())?;
                            merged.push(name.as_str());
                        }
                        for child in &child_arcs {
                            for name in child.iter() {
                                // Charge every sort/merge input entry before
                                // deduplicating or sorting it.
                                work.tick(module, id)?;
                                charge_index_path_bytes(work, module, id, name.len())?;
                                merged.push(name.as_str());
                            }
                        }
                        merged.sort_unstable();
                        merged.dedup();
                        let mut owned = Vec::with_capacity(merged.len());
                        for name in merged {
                            work.tick(module, id)?;
                            let bytes = name.len();
                            if self.closure_path_bytes.saturating_add(bytes) > MAX_INDEX_PATH_BYTES
                            {
                                return Err(EvalError::budget_exceeded(
                                    crate::eval::BudgetKind::Nodes,
                                    work.tick_limit,
                                    module,
                                    Some(id),
                                ));
                            }
                            self.closure_path_bytes = self.closure_path_bytes.saturating_add(bytes);
                            charge_index_path_bytes(work, module, id, bytes)?;
                            owned.push(name.to_string());
                        }
                        Arc::from(owned)
                    };
                    computed.insert(id);
                    self.closure_reads.insert(id, arc);
                }
            }
        }
        Ok(self
            .closure_reads
            .get(&root_id)
            .cloned()
            .expect("root closure computed"))
    }
}

/// Arm-body read paths for a check-predicate footprint. A projected field
/// resolves under the contract's owner; a let resolves in its definition
/// scope; anything else stays root-anchored. All traversal is iterative:
/// host-built binding chains and expression graphs cannot exhaust the call
/// stack. An over-deep/cyclic chain fails closed as an unbounded footprint.
struct ReadWalk<'a> {
    visited_lets: &'a mut HashSet<String>,
    reads: &'a mut HashSet<String>,
    value_paths: &'a HashMap<NodeId, Vec<String>>,
    binding_targets: &'a HashMap<NodeId, String>,
    unbounded: bool,
}

fn collect_expr_reads(
    module: &Module,
    id: NodeId,
    owner: Option<&str>,
    contract_keys: &HashSet<String>,
    work: &mut StaticMatchWork,
    walk: &mut ReadWalk<'_>,
) -> Result<(), EvalError> {
    /// One pending expression read: the node, the projected owner in force
    /// for it, and the remaining traversal depth. Entering a let resets the
    /// owner because a let resolves in its definition scope.
    struct Pending<'a> {
        id: NodeId,
        owner: Option<&'a str>,
        keys: Option<&'a HashSet<String>>,
        depth: usize,
    }

    let mut seen = HashSet::new();
    let mut stack = vec![Pending {
        id,
        owner,
        keys: Some(contract_keys),
        depth: 0,
    }];
    while let Some(Pending {
        id: node_id,
        owner,
        keys,
        depth,
    }) = stack.pop()
    {
        work.tick(module, node_id)?;
        if depth > 256 {
            walk.unbounded = true;
            continue;
        }
        // The owner is fixed for the whole footprint call; only whether an
        // owner is in force matters for the seen key, so no multi-MB owner
        // string is copied per visited node.
        if !seen.insert((node_id, owner.is_some(), depth)) {
            continue;
        }
        match module.get(node_id) {
            Some(Node::Ident(name)) => {
                let first = name.split('.').next().unwrap_or(name);
                if let (Some(owner), Some(keys)) = (owner, keys) {
                    if keys.contains(name) {
                        charge_path_bytes(
                            work,
                            module,
                            node_id,
                            owner.len().saturating_add(name.len()).saturating_add(1),
                        )?;
                        walk.reads
                            .insert(crate::eval::demand::join_owned_path(owner, name));
                        continue;
                    }
                    if keys.contains(first) {
                        charge_path_bytes(
                            work,
                            module,
                            node_id,
                            owner.len().saturating_add(name.len()).saturating_add(1),
                        )?;
                        walk.reads
                            .insert(crate::eval::demand::join_owned_path(owner, name));
                        continue;
                    }
                }
                if module.bindings.contains_key(first) {
                    if !walk.visited_lets.insert(first.to_string()) {
                        // A repeated binding name is either a legal shared
                        // DAG read or a host-built let cycle. The path is
                        // already recorded; a cycle adds no new read.
                        continue;
                    }
                    if let Some(binding) = module.bindings.get(first) {
                        // A let resolves in its definition scope: bare names
                        // read there are root paths, never the caller's
                        // projected owner path.
                        work.tick(module, *binding)?;
                        stack.push(Pending {
                            id: *binding,
                            owner: None,
                            keys: None,
                            depth: depth + 1,
                        });
                    }
                    if first != name {
                        charge_path_bytes(work, module, node_id, name.len())?;
                        walk.reads.insert(name.clone());
                    }
                } else {
                    charge_path_bytes(work, module, node_id, name.len())?;
                    walk.reads.insert(name.clone());
                }
            }
            Some(Node::Ref(target)) => {
                // A real document path always wins over a binding label:
                // `value_paths` maps a root field to its own path, and a
                // host-built binding must not turn that into `alias`.
                let resolved_paths = crate::match_check::resolved_value_paths(
                    module,
                    walk.value_paths,
                    *target,
                    work,
                )?;
                if !resolved_paths.is_empty() {
                    // In contract scope a single-segment Ref reads the
                    // projected table field, matching check_value_inner's
                    // Node::Ref scope branch. Record the owner-qualified
                    // path so a profile write to the projected field
                    // overlaps the Match footprint. A shared node's alias
                    // paths are all retained conservatively.
                    for path in resolved_paths {
                        if let (Some(owner), Some(keys)) = (owner, keys) {
                            if !path.contains('.') && !path.contains('[') && keys.contains(path) {
                                charge_path_bytes(
                                    work,
                                    module,
                                    node_id,
                                    owner.len().saturating_add(path.len()).saturating_add(1),
                                )?;
                                walk.reads
                                    .insert(crate::eval::demand::join_owned_path(owner, path));
                            } else {
                                charge_path_bytes(work, module, node_id, path.len())?;
                                walk.reads.insert(path.to_string());
                            }
                        } else {
                            charge_path_bytes(work, module, node_id, path.len())?;
                            walk.reads.insert(path.to_string());
                        }
                    }
                } else if let Some(binding_name) = walk.binding_targets.get(target) {
                    // Graph construction rewrites a let reference to its
                    // target, which has no root path. Resolve it in the
                    // binding's own definition scope. The inverse map
                    // picked the smallest aliasing name once, so this is
                    // O(1) per arm instead of a bindings scan.
                    charge_path_bytes(work, module, node_id, binding_name.len())?;
                    let binding_name = binding_name.clone();
                    if walk.visited_lets.insert(binding_name) {
                        work.tick(module, *target)?;
                        stack.push(Pending {
                            id: *target,
                            owner: None,
                            keys: None,
                            depth: depth + 1,
                        });
                    }
                } else {
                    work.tick(module, *target)?;
                    stack.push(Pending {
                        id: *target,
                        owner,
                        keys,
                        depth: depth + 1,
                    });
                }
            }
            Some(Node::Match { arms, .. }) => {
                for arm in arms {
                    work.tick(module, arm.body)?;
                    stack.push(Pending {
                        id: arm.body,
                        owner,
                        keys,
                        depth: depth + 1,
                    });
                }
            }
            Some(node) => {
                for child in crate::secret::node_children(node) {
                    work.tick(module, child)?;
                    stack.push(Pending {
                        id: child,
                        owner,
                        keys,
                        depth: depth + 1,
                    });
                }
            }
            None => {}
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct FootprintCtx<'a> {
    owner: Option<&'a str>,
    contract_keys: &'a HashSet<String>,
}

fn check_footprint(
    module: &Module,
    match_id: NodeId,
    path: &[String],
    ctx: &FootprintCtx<'_>,
    indexes: &mut StaticMatchIndexes,
    work: &mut StaticMatchWork,
) -> Result<(Vec<String>, bool), EvalError> {
    let joined_bytes = path
        .iter()
        .map(String::len)
        .fold(0usize, |acc, len| acc.saturating_add(len))
        .saturating_add(path.len().saturating_sub(1));
    charge_path_bytes(work, module, match_id, joined_bytes)?;
    let mut reads = HashSet::new();
    reads.insert(path.join("."));
    let mut unbounded = false;
    if let Some(Node::Match { arms, .. }) = module.get(match_id) {
        indexes.ensure_binding_targets(module, work)?;
        let paths_truncated = indexes.value_paths(module, work)?.1;
        if paths_truncated {
            return Ok((Vec::new(), true));
        }
        let value_paths = indexes.value_paths.as_ref().expect("value paths built");
        let binding_targets = indexes
            .binding_targets
            .as_ref()
            .expect("binding targets built");
        for arm in arms {
            work.tick(module, arm.body)?;
            let mut walk = ReadWalk {
                visited_lets: &mut HashSet::new(),
                reads: &mut reads,
                value_paths,
                binding_targets,
                unbounded: false,
            };
            collect_expr_reads(
                module,
                arm.body,
                ctx.owner,
                ctx.contract_keys,
                work,
                &mut walk,
            )?;
            unbounded |= walk.unbounded;
        }
    }
    let mut list: Vec<String> = reads.into_iter().collect();
    for _ in 0..list.len() {
        work.tick(module, match_id)?;
    }
    list.sort();
    Ok((list, unbounded))
}

type RootFootprints = (Vec<String>, Vec<Arc<[String]>>);

fn extend_direct_names(
    direct: &HashMap<NodeId, Vec<String>>,
    node: NodeId,
    work: &mut StaticMatchWork,
    module: &Module,
    into: &mut Vec<String>,
) -> Result<(), EvalError> {
    if let Some(names) = direct.get(&node) {
        for name in names {
            work.tick(module, node)?;
            into.push(name.clone());
        }
    }
    Ok(())
}

fn root_registered_footprints(
    module: &Module,
    match_id: NodeId,
    indexes: &mut StaticMatchIndexes,
    work: &mut StaticMatchWork,
) -> Result<RootFootprints, EvalError> {
    let mut direct_names: Vec<String> = Vec::new();
    let mut canonical_children: Vec<NodeId> = Vec::new();
    {
        let direct = indexes
            .direct_paths
            .as_ref()
            .expect("direct paths are built before the footprint walk");
        if let Some(names) = direct.get(&match_id) {
            for name in names {
                work.tick(module, match_id)?;
                direct_names.push(name.clone());
            }
        }
        if let Some(node) = module.get(match_id) {
            let mut children = crate::secret::node_children(node);
            for child in &children {
                work.tick(module, *child)?;
            }
            children.sort_unstable_by_key(|id| id.0);
            for child in children {
                let mut current = child;
                let mut seen = HashSet::new();
                for _ in 0..=MAX_STATIC_PATH_DEPTH {
                    work.tick(module, current)?;
                    if !seen.insert(current) {
                        break;
                    }
                    match module.get(current) {
                        Some(Node::Ref(target)) => {
                            extend_direct_names(direct, current, work, module, &mut direct_names)?;
                            current = *target;
                        }
                        Some(Node::Semantic { inner, .. }) => {
                            extend_direct_names(direct, current, work, module, &mut direct_names)?;
                            current = *inner;
                        }
                        Some(Node::ApplyConstraint { target, .. }) => {
                            extend_direct_names(direct, current, work, module, &mut direct_names)?;
                            current = *target;
                        }
                        _ => break,
                    }
                }
                canonical_children.push(current);
            }
        }
    }
    for _ in 0..direct_names.len() {
        work.tick(module, match_id)?;
    }
    direct_names.sort();
    direct_names.dedup();
    for id in &canonical_children {
        work.tick(module, *id)?;
    }
    let mut seen_canonical = HashSet::new();
    canonical_children.retain(|id| seen_canonical.insert(*id));
    let mut closures: Vec<Arc<[String]>> = Vec::new();
    // Pointer identity is O(1); hashing Arc<[String]> content per Match
    // would re-hash every closure string and bypass the work counter.
    let mut seen_closures: HashSet<usize> = HashSet::new();
    for canonical in canonical_children {
        work.tick(module, canonical)?;
        let reads = indexes.closure_reads(module, canonical, work)?;
        if !reads.is_empty() && seen_closures.insert(Arc::as_ptr(&reads) as *const String as usize)
        {
            closures.push(reads);
        }
    }
    Ok((direct_names, closures))
}

/// Static-pass work context. `check_matches` runs before the runtime
/// accountant exists, so it samples the shared evaluation deadline and
/// fails closed on an unbounded footprint. A small operation counter
/// bounds clock-less targets (wasm/Miri) without changing ordinary
/// documents; the normal node/depth/size caps still apply first.
struct StaticMatchWork {
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    ticks: u64,
    tick_limit: u64,
}

impl StaticMatchWork {
    /// The fixed floor is the parser's own node ceiling; check-site
    /// bitset blocks may legitimately revisit a large shared arena, so
    /// `check_matches` raises the limit in proportion to block count.
    const MIN_TICK_LIMIT: u64 = 1_000_000;

    fn new(deadline: Option<std::time::Instant>, wall_limit: u64) -> Self {
        Self {
            deadline,
            wall_limit,
            ticks: 0,
            tick_limit: Self::MIN_TICK_LIMIT,
        }
    }

    fn tick(&mut self, module: &Module, node: NodeId) -> Result<(), EvalError> {
        self.ticks = self.ticks.saturating_add(1);
        if self.ticks > self.tick_limit {
            return Err(EvalError::budget_exceeded(
                crate::eval::BudgetKind::Nodes,
                self.tick_limit,
                module,
                Some(node),
            ));
        }
        // Clock read is amortized; a deadline already exceeded on entry
        // must still fail before any work.
        if self.ticks == 1 || self.ticks.is_multiple_of(256) {
            if let Some(end) = self.deadline {
                if std::time::Instant::now() >= end {
                    return Err(EvalError::budget_exceeded(
                        crate::eval::BudgetKind::WallClock,
                        self.wall_limit,
                        module,
                        Some(node),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Charge an amount of byte/segment work in one step. The deadline is
    /// sampled whenever the counter crosses a 256-tick boundary (or on the
    /// first charge), so a single large path comparison still fails closed
    /// promptly.
    fn charge_work(&mut self, module: &Module, node: NodeId, amount: u64) -> Result<(), EvalError> {
        let before = self.ticks;
        self.ticks = self.ticks.saturating_add(amount.max(1));
        if self.ticks > self.tick_limit {
            return Err(EvalError::budget_exceeded(
                crate::eval::BudgetKind::Nodes,
                self.tick_limit,
                module,
                Some(node),
            ));
        }
        if before == 0 || before / 256 != self.ticks / 256 {
            if let Some(end) = self.deadline {
                if std::time::Instant::now() >= end {
                    return Err(EvalError::budget_exceeded(
                        crate::eval::BudgetKind::WallClock,
                        self.wall_limit,
                        module,
                        Some(node),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Charge overlap-path bytes at one tick per 64 bytes (minimum one tick).
fn charge_overlap_bytes(
    work: &mut StaticMatchWork,
    module: &Module,
    match_id: NodeId,
    bytes: usize,
) -> Result<(), EvalError> {
    let ticks = (bytes as u64 / 64).saturating_add(1);
    work.charge_work(module, match_id, ticks)
}

/// Charge long path-copy bytes at one tick per 64 bytes; short paths add
/// no synthetic tick because their node/edge visits are already charged.
fn charge_path_bytes(
    work: &mut StaticMatchWork,
    module: &Module,
    node: NodeId,
    bytes: usize,
) -> Result<(), EvalError> {
    let ticks = if bytes == 0 {
        0
    } else {
        (bytes as u64 / 64).max(1)
    };
    if ticks > 0 {
        work.charge_work(module, node, ticks)?;
    }
    Ok(())
}

/// Index builds already tick once per retained entry, so their byte charge
/// needs no minimum tick: short paths pay their entry tick, long paths pay
/// their byte ticks on top of it.
fn charge_index_path_bytes(
    work: &mut StaticMatchWork,
    module: &Module,
    node: NodeId,
    bytes: usize,
) -> Result<(), EvalError> {
    let ticks = bytes as u64 / 64;
    if ticks > 0 {
        work.charge_work(module, node, ticks)?;
    }
    Ok(())
}

/// First root-path walk for transform stability. The walk's own limits
/// are injectable so the fail-closed truncation tail is testable; normal
/// callers pass `WalkLimits::default()`. A truncated map is never used for
/// a verdict: the caller returns the conservative stability conflict.
fn transform_root_paths(
    module: &Module,
    work: &StaticMatchWork,
    limits: crate::secret::WalkLimits,
) -> Result<Option<HashMap<String, NodeId>>, EvalError> {
    let mut paths = HashMap::new();
    if let Some(root) = module.root {
        let mut walk_work = 0;
        let truncated = crate::secret::walk_paths_budgeted(
            module,
            root,
            "",
            &mut paths,
            false,
            false,
            limits,
            crate::secret::WalkBudget {
                module,
                deadline: work.deadline,
                wall_limit: work.wall_limit,
                work: &mut walk_work,
                work_limit: work.tick_limit,
            },
        )?;
        if truncated {
            return Ok(None);
        }
    }
    Ok(Some(paths))
}

/// Build the whole-arena transform-stability verdict for one match.
#[allow(clippy::too_many_arguments)]
fn transform_conflict(
    module: &Module,
    match_id: NodeId,
    path: &[String],
    writes: &[String],
    owners_truncated: bool,
    root_paths: &mut Option<HashMap<String, NodeId>>,
    mut touched: &mut Option<HashMap<NodeId, std::collections::BTreeSet<String>>>,
    sites: &[CheckSite],
    reachability: &HashMap<NodeId, Vec<usize>>,
    indexes: &mut StaticMatchIndexes,
    work: &mut StaticMatchWork,
    first_walk_limits: crate::secret::WalkLimits,
) -> Result<bool, EvalError> {
    if module.profiles.is_empty() && module.patches.is_empty() {
        return Ok(false);
    }
    work.tick(module, match_id)?;
    if owners_truncated {
        // Contract ownership could not be bounded; any check-site match
        // is conservatively unstable (message 9).
        return Ok(true);
    }
    let paths = match root_paths.as_ref() {
        Some(paths) => paths,
        None => {
            let Some(paths) = transform_root_paths(module, work, first_walk_limits)? else {
                return Ok(true);
            };
            root_paths.insert(paths)
        }
    };
    let touched_owner = &mut touched;
    let touched = match touched_owner.as_ref() {
        Some(touched) => touched,
        None => {
            let mut clone_bytes = 0usize;
            for key in paths.keys() {
                work.tick(module, match_id)?;
                clone_bytes = clone_bytes.saturating_add(key.len());
            }
            if clone_bytes > 0 {
                work.charge_work(module, match_id, (clone_bytes as u64 / 64).max(1))?;
            }
            let mut paths = paths.clone();
            let mut touched = HashMap::new();
            if let Some(root) = module.root {
                let mut walk_work = 0;
                let truncated = crate::secret::walk_footprint_budgeted(
                    module,
                    root,
                    "",
                    &mut paths,
                    &mut touched,
                    crate::secret::WalkLimits::default(),
                    crate::secret::WalkBudget {
                        module,
                        deadline: work.deadline,
                        wall_limit: work.wall_limit,
                        work: &mut walk_work,
                        work_limit: work.tick_limit,
                    },
                )?;
                if truncated {
                    touched.insert(NodeId(u32::MAX), std::iter::once(String::new()).collect());
                }
            }
            touched_owner.insert(touched)
        }
    };
    if touched.contains_key(&NodeId(u32::MAX)) {
        return Ok(true);
    }
    let root_registered = touched
        .get(&match_id)
        .is_some_and(|paths| !paths.is_empty());
    if root_registered {
        indexes.ensure_reverse_paths(paths, work, module)?;
        indexes.ensure_direct_paths(touched, work, module)?;
        let (direct, closures) = root_registered_footprints(module, match_id, indexes, work)?;
        let mut components: Vec<&[String]> = Vec::new();
        if !direct.is_empty() {
            components.push(direct.as_slice());
        }
        for closure in &closures {
            components.push(closure.as_ref());
        }
        return overlap_components(module, match_id, writes, &components, work);
    }
    let Some(context_indices) = reachability.get(&match_id) else {
        // Non-root-registered and not a check predicate: stability cannot
        // be proved, so any profile or patch is msg9.
        return Ok(true);
    };
    // A check predicate reads the final transformed tree; its scrutinee
    // and arm reads are stable by construction. The footprint is the
    // union over every check context and every owner path.
    let mut set = HashSet::new();
    for index in context_indices {
        let Some(site) = sites.get(*index) else {
            return Ok(true);
        };
        let keys = site
            .contract_keys
            .clone()
            .unwrap_or_else(|| Arc::new(HashSet::new()));
        if site.owners.is_empty() {
            let (reads, unbounded) = check_footprint(
                module,
                match_id,
                path,
                &FootprintCtx {
                    owner: None,
                    contract_keys: keys.as_ref(),
                },
                indexes,
                work,
            )?;
            if unbounded {
                return Ok(true);
            }
            for read in reads {
                work.tick(module, match_id)?;
                set.insert(read);
            }
            continue;
        }
        for owner in site.owners.iter() {
            let (reads, unbounded) = check_footprint(
                module,
                match_id,
                path,
                &FootprintCtx {
                    owner: Some(owner),
                    contract_keys: keys.as_ref(),
                },
                indexes,
                work,
            )?;
            if unbounded {
                return Ok(true);
            }
            for read in reads {
                work.tick(module, match_id)?;
                set.insert(read);
            }
        }
    }
    let mut footprint: Vec<String> = set.into_iter().collect();
    for _ in 0..footprint.len() {
        work.tick(module, match_id)?;
    }
    footprint.sort();
    overlap(module, match_id, writes, &footprint, work)
}

/// The E055 static check over the whole arena. Returns one plan per
/// Match node. The first failure is the only failure.
pub(crate) fn check_matches(
    module: &Module,
    profile: &SecretProfile,
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
) -> Result<MatchPlans, EvalError> {
    check_matches_with_cap(module, profile, deadline, wall_limit, None)
}

/// Deterministic static check with an optional lower work ceiling. The
/// production entry point passes `None`; tests pin low-cap fail-closed
/// behavior without weakening the shipped linear-in-arena ceiling.
fn check_matches_with_cap(
    module: &Module,
    profile: &SecretProfile,
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    tick_cap: Option<u64>,
) -> Result<MatchPlans, EvalError> {
    check_matches_with_cap_and_ticks(module, profile, deadline, wall_limit, tick_cap)
        .map(|(plans, _)| plans)
}

fn check_matches_with_cap_and_ticks(
    module: &Module,
    profile: &SecretProfile,
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    tick_cap: Option<u64>,
) -> Result<(MatchPlans, u64), EvalError> {
    let root = module.root.ok_or(EvalError::MissingRoot)?;
    let mut work = StaticMatchWork::new(deadline, wall_limit);
    let rule_count: usize = module.schema_checks.values().map(Vec::len).sum();
    // A document with no profile/patch does not need transform indexes
    // or write paths at all.
    let has_transforms = !module.profiles.is_empty() || !module.patches.is_empty();
    // Linear-in-arena work ceiling. Shared Match closures are memoized,
    // so the ceiling is never derived from a match_count * arena product
    // that would permit quadratic clockless work.
    work.tick_limit = work.tick_limit.max(
        (module.arena.len() as u64)
            .saturating_mul(128)
            .saturating_add((rule_count as u64).saturating_mul(1024)),
    );
    if let Some(cap) = tick_cap {
        work.tick_limit = work.tick_limit.min(cap);
    }
    // Contract ownership is needed only for transform-bearing documents
    // with check rules; compute it once under the metered work counter.
    let (owners, owners_truncated) = if has_transforms && !module.schema_checks.is_empty() {
        crate::eval::demand::contract_owning_paths_budgeted(
            module,
            MAX_STATIC_PATH_ENTRIES,
            |node, amount| work.charge_work(module, node, amount),
        )?
    } else {
        (HashMap::new(), false)
    };
    let owner_count: u64 = owners.values().map(|paths| paths.len() as u64).sum();
    if tick_cap.is_none() {
        work.tick_limit = work.tick_limit.max(
            (module.arena.len() as u64)
                .saturating_mul(128)
                .saturating_add((rule_count as u64).saturating_mul(1024))
                .saturating_add(owner_count.saturating_mul(1024)),
        );
    }
    let (writes, writes_unbounded) = if has_transforms {
        write_paths(module, &mut work)?
    } else {
        (Vec::new(), false)
    };
    let mut plans: MatchPlans = HashMap::new();
    let mut member_cache: HashMap<NodeId, Arc<MemberSet>> = HashMap::new();
    let mut deref_cache: HashMap<NodeId, NodeId> = HashMap::new();
    let mut root_paths: Option<HashMap<String, NodeId>> = None;
    let mut touched: Option<HashMap<NodeId, std::collections::BTreeSet<String>>> = None;
    // Build the shared check-site and reachability indexes once, not once
    // per match. A document with no profile/patch does not need them.
    let sites = if has_transforms && !owners_truncated {
        check_sites(module, &owners, &mut work)?
    } else {
        Vec::new()
    };
    let reachability = if has_transforms && !owners_truncated {
        check_reachability(module, &sites, &mut work)?
    } else {
        HashMap::new()
    };
    let mut indexes = StaticMatchIndexes::new();
    let report = |id: NodeId, message: String, span: Option<Span>, file: Option<String>| {
        let _ = id;
        match_error(message, span, file)
    };
    for index in 0..module.arena.len() {
        let id = NodeId(index as u32);
        let Some(Node::Match {
            path,
            arms,
            scrutinee: scrutinee_node,
            ..
        }) = module.get(id)
        else {
            continue;
        };
        let (match_span, match_file) = match_site(module, id);
        let path_shape = validate_match_path_shape(path);
        let path_text = if path_shape.is_ok() {
            let path_bytes = match_path_byte_len(path);
            charge_path_bytes(&mut work, module, id, path_bytes)?;
            for _ in path {
                work.tick(module, id)?;
            }
            authored_path(profile, path)
        } else {
            String::new()
        };
        let resolved = match resolve_with_terminal(
            module,
            root,
            module.schema,
            path,
            *scrutinee_node,
            &mut member_cache,
            &mut deref_cache,
            &mut work,
        )? {
            Ok(resolved) => resolved,
            Err(failure) => {
                let message = match failure {
                    MatchFailure::NoSchema
                    | MatchFailure::NoSchemaField
                    | MatchFailure::NotAField => {
                        format!("match scrutinee '{path_text}' names no schema path")
                    }
                    MatchFailure::ShapeMismatch => format!(
                        "match scrutinee '{path_text}' does not resolve to the same document and schema path"
                    ),
                    MatchFailure::Secret | MatchFailure::SecretBranch => {
                        "cannot match on a secret value: the member would be an oracle".to_string()
                    }
                    MatchFailure::NotEnum { label } => format!(
                        "match scrutinee '{path_text}' has no enum type (it is {})",
                        authored(profile, &label)
                    ),
                    MatchFailure::NoEnumBranch => format!(
                        "match scrutinee '{path_text}' has no enum type (it is OneOf)"
                    ),
                };
                // A Secret branch anywhere in a OneOf remains message 3,
                // but only after every branch has been seen so source
                // order cannot select message 2 instead.
                return Err(report(id, message, match_span, match_file));
            }
        };
        // Classification already proved a non-secret schema terminal for
        // every cached/classified plan; only the profile's value/path
        // identity remains to check (no per-Match OneOf rescan).
        if resolved.secret_schema
            || profile.node_is_secret(resolved.terminal_value)
            || profile.path_is_secret(&path.join("."))
        {
            return Err(report(
                id,
                "cannot match on a secret value: the member would be an oracle".to_string(),
                match_span,
                match_file,
            ));
        }
        // An unprovable profile-write set is a stability failure, but only
        // after the scrutinee has resolved and classified (E055 order).
        if writes_unbounded {
            return Err(report(
                id,
                format!(
                    "match on '{path_text}' cannot prove its input and result are stable under a profile or patch"
                ),
                match_span,
                match_file,
            ));
        }
        if transform_conflict(
            module,
            id,
            path,
            &writes,
            owners_truncated,
            &mut root_paths,
            &mut touched,
            &sites,
            &reachability,
            &mut indexes,
            &mut work,
            crate::secret::WalkLimits::default(),
        )? {
            return Err(report(
                id,
                format!(
                    "match on '{path_text}' cannot prove its input and result are stable under a profile or patch"
                ),
                match_span,
                match_file,
            ));
        }
        work.tick(module, id)?;
        // Wildcard cardinality (8), then position (7).
        let mut wildcard_seen = false;
        let mut first_after_wildcard: Option<&MatchArm> = None;
        for arm in arms {
            work.tick(module, id)?;
            if arm.member.is_none() {
                if wildcard_seen {
                    let (span, file) = arm_site(module, id, arm);
                    return Err(report(id, "duplicate wildcard arm".to_string(), span, file));
                }
                wildcard_seen = true;
            } else if wildcard_seen && first_after_wildcard.is_none() {
                first_after_wildcard = Some(arm);
            }
        }
        if let Some(arm) = first_after_wildcard {
            let (span, file) = arm_site(module, id, arm);
            return Err(report(
                id,
                "wildcard arm must be last".to_string(),
                span,
                file,
            ));
        }
        // Arms in source order: message 5 then 6 for each arm. Borrow the
        // member strings from the arena rather than cloning them.
        let mut seen_members: HashSet<&str> = HashSet::new();
        let mut covered: HashSet<&str> = HashSet::new();
        for arm in arms {
            work.tick(module, id)?;
            if let Some(member) = arm.member.as_deref() {
                let shown = authored(profile, member);
                if !resolved.plan.members.contains(member) {
                    let (span, file) = arm_site(module, id, arm);
                    return Err(report(
                        id,
                        format!("match arm '{shown}' is not a member of the enum"),
                        span,
                        file,
                    ));
                }
                if !seen_members.insert(member) {
                    let (span, file) = arm_site(module, id, arm);
                    return Err(report(
                        id,
                        format!("duplicate arm for member '{shown}'"),
                        span,
                        file,
                    ));
                }
                covered.insert(member);
            }
        }
        if !wildcard_seen {
            let mut missing_shown: Vec<String> = Vec::new();
            let mut missing_total = 0usize;
            for member in &resolved.plan.members.ordered {
                let member_str: &str = member.as_ref();
                if !covered.contains(member_str) {
                    work.tick(module, id)?;
                    missing_total += 1;
                    if missing_shown.len() < 8 {
                        missing_shown.push(authored(profile, member_str));
                    }
                }
            }
            if missing_total > 0 {
                return Err(report(
                    id,
                    missing_members_message(&path_text, &missing_shown, missing_total),
                    match_span,
                    match_file,
                ));
            }
        }
        plans.insert(id, resolved.plan);
    }
    Ok((plans, work.ticks))
}

/// One runtime arm selection, shared by the main evaluator and predicate
/// adapters. The caller evaluates every arm in source order through
/// `eval_arm` (or supplies already-evaluated arms by returning them from
/// the closure); the helper returns the selected arm's evaluated value.
/// Keeping the value tied to the arm, never to the scrutinee, holds even
/// when an adapter supplies borrowed values.
pub(crate) fn evaluate_match_selection<'a, F>(
    ctx: &MatchEvalContext<'_>,
    scrutinee: Option<&Value>,
    arms: &[MatchArm],
    profile: &SecretProfile,
    account: &mut Accountant,
    mut eval_arm: F,
) -> Result<Option<Cow<'a, Value>>, EvalError>
where
    F: FnMut(NodeId, &mut Accountant) -> Result<Option<Cow<'a, Value>>, EvalError>,
{
    if ctx.scrutinee_secret {
        return Err(match_error(
            "cannot match on a secret value: the member would be an oracle".to_string(),
            ctx.span.clone(),
            ctx.file.clone(),
        ));
    }
    let path = authored(profile, ctx.authored_path);
    let mut evaluated: Vec<Option<Cow<'a, Value>>> = Vec::with_capacity(arms.len());
    for arm in arms {
        evaluated.push(eval_arm(arm.body, account)?);
    }
    let Some(value) = scrutinee else {
        return Err(match_error(
            format!("match scrutinee '{path}' is null or missing"),
            ctx.span.clone(),
            ctx.file.clone(),
        ));
    };
    let selected_index = match value {
        Value::String(text) => {
            if let Some(index) = arm_index_for_string(arms, text) {
                index
            } else {
                return Err(match_error(
                    format!("match scrutinee '{path}' evaluated to a non-member"),
                    ctx.span.clone(),
                    ctx.file.clone(),
                ));
            }
        }
        Value::Null => {
            return Err(match_error(
                format!("match scrutinee '{path}' is null or missing"),
                ctx.span.clone(),
                ctx.file.clone(),
            ))
        }
        _ => {
            return Err(match_error(
                format!("match scrutinee '{path}' did not evaluate to a string"),
                ctx.span.clone(),
                ctx.file.clone(),
            ))
        }
    };
    let selected_body = arms.get(selected_index).map(|arm| arm.body);
    match evaluated.into_iter().nth(selected_index).flatten() {
        Some(value) => Ok(Some(value)),
        None if ctx.predicate_scope => Ok(None),
        None => Err(EvalError::MissingNode(
            selected_body.unwrap_or(ctx.match_id),
        )),
    }
}

/// The one clone-charge formula shared by Node::Ref, Node::Match, and
/// predicate-scope selection.
pub(crate) struct CloneCharge<'a> {
    pub module: &'a Module,
    pub account: &'a mut Accountant,
    pub actual: u64,
    pub dp_bound: u64,
    pub report: u64,
    pub taint_probe: bool,
    pub clone_node: NodeId,
}

pub(crate) fn clone_value_with_charge(
    mut cx: CloneCharge<'_>,
    value: Value,
) -> Result<Value, EvalError> {
    charge_clone(&mut cx, Some(&value))?;
    Ok(value)
}

/// Charge a clone before the caller materialises it. `value` is borrowed
/// only to inspect an already-present blob payload; the caller still owns
/// cloning, and the enforcement charge precedes that clone.
pub(crate) fn clone_ref_with_charge(
    cx: &mut CloneCharge<'_>,
    value: &Value,
) -> Result<Value, EvalError> {
    charge_clone(cx, Some(value))?;
    Ok(value.clone())
}

pub(crate) fn charge_clone(
    cx: &mut CloneCharge<'_>,
    value: Option<&Value>,
) -> Result<(), EvalError> {
    if cx.actual > 0 {
        cx.account.charge_scoped(
            cx.module,
            Some(cx.clone_node),
            cx.actual.saturating_sub(cx.dp_bound),
            cx.report,
        )?;
    }
    if !cx.taint_probe {
        if let Some(Value::Blob {
            payload: Some(bytes),
            ..
        }) = value
        {
            cx.account
                .charge(cx.module, Some(cx.clone_node), bytes.len() as u64)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reachability_matches_per_site_dfs() {
        // Bitset blocks must agree with the straightforward per-site DFS
        // over host-built DAGs with shared nodes and multiple Matches.
        for seed in 0..32u64 {
            let mut module = crate::parse(
                "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 1 }\n",
                "reachability-bitset",
            )
            .expect("parse");
            let root = module.root.expect("root");
            let mut rng = seed.wrapping_mul(0x9E3779B97F4A7C15).wrapping_add(1);
            let mut rand = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            let mut leaves = vec![root];
            for _ in 0..24 {
                leaves.push(module.add_node(Node::Literal(Value::Int((rand() % 5) as i64))));
            }
            for _ in 0..6 {
                let body = leaves[(rand() as usize) % leaves.len()];
                let match_id = module.add_node(Node::Match {
                    path: vec!["state".to_string()],
                    scrutinee: root,
                    arms: vec![MatchArm {
                        member: None,
                        body,
                        span: None,
                    }],
                });
                module.add_edge(body, match_id);
                leaves.push(match_id);
            }
            let mut sites = Vec::new();
            for _ in 0..12 {
                let lhs = leaves[(rand() as usize) % leaves.len()];
                let rhs = leaves[(rand() as usize) % leaves.len()];
                let expr = module.add_node(Node::Binary {
                    op: crate::ir::BinOp::Eq,
                    lhs,
                    rhs,
                });
                module.add_edge(lhs, expr);
                module.add_edge(rhs, expr);
                leaves.push(expr);
                sites.push(CheckSite {
                    expr,
                    owners: Arc::new(Vec::new()),
                    contract_keys: None,
                });
            }
            let mut expected: HashMap<NodeId, Vec<usize>> = HashMap::new();
            for (index, site) in sites.iter().enumerate() {
                let mut seen = HashSet::new();
                let mut stack = vec![site.expr];
                while let Some(id) = stack.pop() {
                    if !seen.insert(id) {
                        continue;
                    }
                    if matches!(module.get(id), Some(Node::Match { .. })) {
                        expected.entry(id).or_default().push(index);
                    }
                    if let Some(node) = module.get(id) {
                        stack.extend(crate::secret::node_children(node));
                    }
                }
            }
            let mut work = StaticMatchWork::new(None, 0);
            let actual = check_reachability(&module, &sites, &mut work).expect("reachability");
            assert_eq!(actual, expected, "seed {seed}");
        }
    }

    fn footprint_let_scope_and_cycle_unit() {
        let mut module = crate::parse(
            "schema = { server = Table { tls = Bool } }\nserver = { tls = true }\ntls = true\n",
            "probe",
        )
        .expect("parse");
        let root = module.root.expect("root");
        let flag = module.add_node(Node::Literal(Value::Bool(true)));
        let match_id = module.add_node(Node::Match {
            path: vec!["server".to_string()],
            scrutinee: root,
            arms: vec![
                MatchArm {
                    member: Some("idle".to_string()),
                    body: flag,
                    span: None,
                },
                MatchArm {
                    member: None,
                    body: flag,
                    span: None,
                },
            ],
        });
        let owner = HashSet::from(["tls".to_string()]);
        let mut module = module;
        module.bindings.insert("flag".to_string(), flag);
        let mut work = StaticMatchWork::new(None, 0);
        let mut indexes = StaticMatchIndexes::new();
        let (footprint, unbounded) = check_footprint(
            &module,
            match_id,
            &["server".to_string()],
            &FootprintCtx {
                owner: Some("server"),
                contract_keys: &owner,
            },
            &mut indexes,
            &mut work,
        )
        .expect("footprint");
        assert!(!unbounded);
        assert_eq!(footprint, vec!["server".to_string()]);

        let mut module = module;
        let a = module.add_node(Node::Ident("b".to_string()));
        let b = module.add_node(Node::Ident("a".to_string()));
        module.bindings.insert("a".to_string(), a);
        module.bindings.insert("b".to_string(), b);
        let arm = module.add_node(Node::Match {
            path: vec!["server".to_string()],
            scrutinee: root,
            arms: vec![MatchArm {
                member: None,
                body: a,
                span: None,
            }],
        });
        let mut work = StaticMatchWork::new(None, 0);
        let mut indexes = StaticMatchIndexes::new();
        let (footprint, unbounded) = check_footprint(
            &module,
            arm,
            &["server".to_string()],
            &FootprintCtx {
                owner: Some("server"),
                contract_keys: &owner,
            },
            &mut indexes,
            &mut work,
        )
        .expect("footprint");
        assert!(!unbounded);
        assert_eq!(footprint, vec!["server".to_string()]);
    }

    #[test]
    fn match_runtime_secret_guard_unit() {
        reachability_matches_per_site_dfs();
        footprint_let_scope_and_cycle_unit();
        // Deep host-built binding chain: the iterative read walk must
        // terminate without touching the call stack. The over-depth tail
        // fails closed as an unbounded footprint.
        let mut module = crate::parse(
            "schema = { server = Table { tls = Bool } }\nserver = { tls = true }\n",
            "deep",
        )
        .expect("parse");
        let root = module.root.expect("root");
        let mut target = root;
        for index in 0..10_000usize {
            let next = module.add_node(Node::Ident(format!("v{index}")));
            module.bindings.insert(format!("v{}", index + 1), next);
            target = next;
        }
        let match_id = module.add_node(Node::Match {
            path: vec!["server".to_string()],
            scrutinee: root,
            arms: vec![MatchArm {
                member: None,
                body: target,
                span: None,
            }],
        });
        let keys = HashSet::new();
        let mut work = StaticMatchWork::new(None, 0);
        let mut indexes = StaticMatchIndexes::new();
        let (reads, unbounded) = check_footprint(
            &module,
            match_id,
            &["server".to_string()],
            &FootprintCtx {
                owner: Some("server"),
                contract_keys: &keys,
            },
            &mut indexes,
            &mut work,
        )
        .expect("footprint");
        // The deep tail is unprovable. The walk charges the shared counter
        // up to the depth bound, then stops without walking the rest; the
        // one-time inverse-binding index is linear in bindings (built once,
        // not per arm visit), so the total stays linear, never 10k x 10k.
        assert!(unbounded);
        assert!(reads.iter().any(|read| read == "server"));
        assert!(
            work.ticks > 260 && work.ticks < 40_000,
            "bounded depth walk plus one-time index init: {}",
            work.ticks
        );

        // A shallow walk that reaches the bound still charges every
        // visited expression node to the shared static work counter.
        let wide = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "wide-footprint",
        )
        .expect("parse");
        let wide_match = wide
            .arena
            .iter()
            .position(|node| matches!(node, Node::Match { .. }))
            .map(|index| NodeId(index as u32))
            .expect("match");
        let mut work = StaticMatchWork::new(None, 0);
        let mut indexes = StaticMatchIndexes::new();
        let _ = check_footprint(
            &wide,
            wide_match,
            &["state".to_string()],
            &FootprintCtx {
                owner: None,
                contract_keys: &keys,
            },
            &mut indexes,
            &mut work,
        )
        .expect("footprint");
        assert!(
            work.ticks > 1,
            "the expression walk must charge the shared static work counter"
        );

        // The same expression walk samples the shared wall deadline, so
        // a pathological check predicate cannot run past it.
        let mut expired = StaticMatchWork::new(
            Some(
                std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_millis(1))
                    .expect("instant"),
            ),
            1,
        );
        let mut indexes = StaticMatchIndexes::new();
        let error = check_footprint(
            &wide,
            wide_match,
            &["state".to_string()],
            &FootprintCtx {
                owner: None,
                contract_keys: &keys,
            },
            &mut indexes,
            &mut expired,
        )
        .expect_err("expired deadline");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::WallClock,
                ..
            }
        ));
        // A 10k selected-arm chain replays iteratively.
        let mut replay = module.clone();
        let mut selections = Vec::new();
        let mut previous_match = None;
        for index in 0..10_000u32 {
            let body = if let Some(previous) = previous_match {
                previous
            } else {
                replay.add_node(Node::Literal(Value::Int(index as i64)))
            };
            let match_id = replay.add_node(Node::Match {
                path: vec!["server".to_string()],
                scrutinee: root,
                arms: vec![MatchArm {
                    member: None,
                    body,
                    span: None,
                }],
            });
            selections.push(crate::secret::MatchSelection {
                match_id,
                body,
                material_paths: std::sync::Arc::from(Vec::<String>::new()),
                result_paths: Vec::new(),
                material_texts: std::sync::Arc::from(Vec::<String>::new()),
                node_material: false,
            });
            previous_match = Some(match_id);
        }
        let replayed = crate::secret::module_with_match_selections(&replay, &selections)
            .expect("selection replay");
        assert!(replayed.arena.len() >= replay.arena.len());
        for selection in &selections {
            assert!(
                !matches!(replayed.get(selection.match_id), Some(Node::Match { .. })),
                "selected match {} was not replayed",
                selection.match_id.0
            );
        }
        // A directly nested selected Match is replayed in both orders.
        let mut nested = crate::parse(
            "schema = { s = Enum(\"run\") }\ns = \"run\"\ncode = match s { \"run\" => match s { \"run\" => 1 } }\n",
            "nested-replay",
        )
        .expect("parse");
        let mut selections = Vec::new();
        for (index, node) in nested.arena.iter().enumerate() {
            if let Node::Match { arms, .. } = node {
                selections.push(crate::secret::MatchSelection {
                    match_id: NodeId(index as u32),
                    body: arms[0].body,
                    material_paths: std::sync::Arc::from(Vec::<String>::new()),
                    result_paths: Vec::new(),
                    material_texts: std::sync::Arc::from(Vec::<String>::new()),
                    node_material: false,
                });
            }
        }
        let mut reversed = selections.clone();
        reversed.reverse();
        let replay_one =
            crate::secret::module_with_match_selections(&nested, &selections).expect("replay one");
        let replay_two =
            crate::secret::module_with_match_selections(&nested, &reversed).expect("replay two");
        for selection in &selections {
            assert_eq!(
                format!("{:?}", replay_one.get(selection.match_id)),
                format!("{:?}", replay_two.get(selection.match_id)),
                "replay is independent of selection input order"
            );
        }
        for selection in &selections {
            assert!(!matches!(
                replay_one.get(selection.match_id),
                Some(Node::Match { .. })
            ));
            assert!(!matches!(
                replay_two.get(selection.match_id),
                Some(Node::Match { .. })
            ));
        }
        let _ = &mut nested;
        let profile = SecretProfile::default();
        let ctx = MatchEvalContext {
            match_id: NodeId(0),
            authored_path: "state",
            span: None,
            file: None,
            scrutinee_secret: true,
            predicate_scope: false,
        };
        let arms: Vec<MatchArm> = Vec::new();
        let mut account = Accountant::new_for_tests();
        let result = evaluate_match_selection(
            &ctx,
            Some(&Value::String("x".to_string())),
            &arms,
            &profile,
            &mut account,
            |_, _| Ok(None),
        );
        assert!(matches!(result, Err(EvalError::Match { .. })));

        // The static check itself consults the shared wall clock before
        // doing its first unit of work. An already-expired deadline
        // refuses X002 even on a document with no profiles/patches.
        let module = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "budget",
        )
        .expect("parse");
        let profile = SecretProfile::analyze(&module);
        let past = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_millis(1))
            .expect("instant");
        let error = check_matches(&module, &profile, Some(past), 1).expect_err("deadline");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::WallClock,
                ..
            }
        ));
        // The same expired deadline is enforced when a profile and a
        // check predicate make the expensive index path reachable.
        let module = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => true } } }\nstate = \"idle\"\nprofile \"p\" { state = \"idle\" }\n",
            "budget-transform",
        )
        .expect("parse");
        let profile = SecretProfile::analyze(&module);
        let error = check_matches(&module, &profile, Some(past), 1).expect_err("deadline");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::WallClock,
                ..
            }
        ));

        // L1: the first root-path walk's own truncation is a stability
        // conflict, not a partially-populated path map. A one-path cap
        // cannot even register both root fields, so `check_matches` must
        // return msg9 (the default limit would succeed).
        let limited = crate::parse(
            "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\nprofile \"p\" { unrelated = 1 }\n",
            "first-walk-truncated",
        )
        .expect("parse");
        let match_id = limited
            .arena
            .iter()
            .position(|node| matches!(node, Node::Match { .. }))
            .map(|index| NodeId(index as u32))
            .expect("match node");
        let match_span = limited.node_spans.get(&match_id).cloned();
        let mut work = StaticMatchWork::new(None, 0);
        let writes = vec!["unrelated".to_string()];
        let mut root_paths = None;
        let mut touched = None;
        let reached = check_reachability(&limited, &[], &mut work).expect("reachability");
        let mut indexes = StaticMatchIndexes::new();
        let conflict = transform_conflict(
            &limited,
            match_id,
            &["state".to_string()],
            &writes,
            false,
            &mut root_paths,
            &mut touched,
            &[],
            &reached,
            &mut indexes,
            &mut work,
            crate::secret::WalkLimits {
                max_paths: 1,
                max_depth: 2048,
            },
        )
        .expect("truncation is a verdict");
        assert!(conflict, "truncated first walk must fail closed");
        assert!(
            touched.is_none(),
            "the footprint walk must not run on a truncated path map"
        );
        assert!(root_paths.is_none(), "a truncated map is never cached");

        // Round-5 M2: 12 checks can share a 90k-node expression DAG. The
        // reachability relation must be computed with 64-site bitsets,
        // not one DFS per site; the old code spent >1,000,000 synthetic
        // ticks and refused this legal shape as X001(1000000).
        let mut shared = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = shared.x == 1 } }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n",
            "shared-check-dag",
        )
        .expect("parse");
        let shared_schema = shared.schema.expect("schema");
        let shared_template = shared
            .schema_checks
            .get(&shared_schema)
            .and_then(|rules| rules.first())
            .cloned()
            .expect("check rule");
        let mut shared_tip = shared_template.expr;
        for index in 0..90_000u32 {
            let _ = index;
            let rhs = shared.add_node(Node::Literal(Value::Bool(true)));
            let next = shared.add_node(Node::Binary {
                op: crate::ir::BinOp::And,
                lhs: shared_tip,
                rhs,
            });
            shared.add_edge(shared_tip, next);
            shared_tip = next;
        }
        let mut shared_rule = shared_template.clone();
        shared_rule.expr = shared_tip;
        shared
            .schema_checks
            .insert(shared_schema, vec![shared_rule; 12]);
        let profile = SecretProfile::analyze(&shared);
        let mut work = StaticMatchWork::new(None, 0);
        let owners = crate::eval::demand::contract_owning_paths(&shared);
        let sites = check_sites(&shared, &owners, &mut work).expect("check sites");
        let reached = check_reachability(&shared, &sites, &mut work).expect("reachability");
        assert_eq!(sites.len(), 12);
        assert!(reached.is_empty(), "no shared check reads a match");
        assert!(
            work.ticks < 1_000_000,
            "shared reachability must stay under the synthetic ceiling: {}",
            work.ticks
        );
        let plans = check_matches(&shared, &profile, None, 0).expect("legal shared checks");
        // Sparse plans: one entry per Match, not one slot per arena node.
        assert_eq!(plans.len(), 1);

        // M2: the shared check-site and reachability indexes are metered
        // too. A large check set must trip the shared deadline inside
        // `check_matches`; it may not run to completion past the wall
        // budget. The deadline is armed after parsing and profiling so
        // only the static index work is charged to it.
        let mut many = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = true } }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n",
            "static-index-budget",
        )
        .expect("parse");
        let schema = many.schema.expect("schema");
        let template = many
            .schema_checks
            .get(&schema)
            .and_then(|rules| rules.first())
            .cloned()
            .expect("check rule");
        many.schema_checks.insert(schema, vec![template; 200_000]);
        let profile = SecretProfile::analyze(&many);
        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(5))
            .expect("deadline");
        let error = check_matches(&many, &profile, Some(deadline), 5)
            .expect_err("static index must hit the wall budget");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Segment-aware overlap: `a.b` must not collide with `a.bc`, and
        // `a[0]` must not collide with `a[1]`. Exact and true descendants
        // are still overlaps.
        let mut overlap_work = StaticMatchWork::new(None, 0);
        let writes = vec!["a.b".to_string(), "a[0]".to_string()];
        let disjoint = vec!["a.bc".to_string(), "a[1]".to_string()];
        assert!(
            !overlap(&limited, match_id, &writes, &disjoint, &mut overlap_work)
                .expect("disjoint overlap")
        );
        let ancestors = vec!["a".to_string()];
        assert!(
            overlap(&limited, match_id, &writes, &ancestors, &mut overlap_work)
                .expect("ancestor overlap")
        );
        let descendants = vec!["a.b.c".to_string(), "a[0].x".to_string()];
        assert!(
            overlap(&limited, match_id, &writes, &descendants, &mut overlap_work)
                .expect("descendant overlap")
        );
        // Round-10 low: an empty root write overlaps every non-empty
        // footprint.
        assert!(overlap(
            &limited,
            match_id,
            &[String::new()],
            &descendants,
            &mut overlap_work
        )
        .expect("empty root write overlap"));

        // Round-5 H1 / round-15 H2: a wide profile write set and a wide
        // match footprint meet in the metered sorted join. Comparisons
        // are charged per search step and per compared byte; the work
        // counter bounds clock-less targets, and the shared wall deadline
        // bounds clocked targets without W*F component work.
        let wide_writes: Vec<String> = (0..4_000).map(|index| format!("w{index:04}")).collect();
        let wide_footprint: Vec<String> = (0..4_000).map(|index| format!("f{index:04}")).collect();
        let mut wide_work = StaticMatchWork::new(None, 0);
        assert!(!overlap(
            &limited,
            match_id,
            &wide_writes,
            &wide_footprint,
            &mut wide_work,
        )
        .expect("wide disjoint overlap"));
        assert!(
            wide_work.ticks > 4_000 && wide_work.ticks < 400_000,
            "metered comparison ticks, not W*F: {}",
            wide_work.ticks
        );
        let mut bounded = StaticMatchWork::new(None, 0);
        bounded.tick_limit = 100;
        let error = overlap(
            &limited,
            match_id,
            &wide_writes,
            &wide_footprint,
            &mut bounded,
        )
        .expect_err("clock-less overlap must hit the work bound");
        assert_eq!(error.code(), "X001");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::Nodes,
                limit: 100,
                ..
            }
        ));
        let mut expired = StaticMatchWork::new(
            Some(
                std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_millis(1))
                    .expect("instant"),
            ),
            1,
        );
        let error = overlap(
            &limited,
            match_id,
            &wide_writes,
            &wide_footprint,
            &mut expired,
        )
        .expect_err("expired overlap must hit the wall bound");
        assert_eq!(error.code(), "X002");

        // Round-5 L3: seed text is merged from a high-water mark, so a
        // growing seed set is copied once rather than once per Match.
        let mut redactor = crate::secret::SecretRedactor::new();
        redactor.insert("secret-a".to_string());
        redactor.insert("secret-b".to_string());
        let mut profile = SecretProfile::default();
        let mark = profile.absorb_seed_text_from(&redactor, 0);
        assert_eq!(mark, 2);
        assert!(profile.redact_authored_text("secret-a").is_some());
        assert!(profile.redact_authored_text("secret-b").is_some());
        redactor.insert("secret-c".to_string());
        let mark = profile.absorb_seed_text_from(&redactor, mark);
        assert_eq!(mark, 3);
        assert!(profile.redact_authored_text("secret-c").is_some());
        assert_eq!(
            profile.absorb_seed_text_from(&redactor, mark),
            3,
            "an unchanged seed set does no work"
        );

        // Many Matches over many secrets must remain linear in the
        // number of seed insertions. All secrets are evaluated before
        // any Match by the Match-aware order, so the high-water mark
        // absorbs the batch once.
        let mut seed_heavy =
            String::from("schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\n");
        for index in 0..10_000 {
            seed_heavy.push_str(&format!("s{index} = secret(\"sec{index:04}xxxx\")\n"));
        }
        for index in 0..10_000 {
            seed_heavy.push_str(&format!(
                "m{index} = match state {{ \"idle\" => {index}, \"running\" => 0 }}\n"
            ));
        }
        let seed_heavy = crate::parse(&seed_heavy, "seed-high-water").expect("parse");
        let mut engine = crate::eval::Engine::hermetic();
        engine.budget.max_wall_ms = crate::eval::UNLIMITED;
        let (_, _, seeds) = engine
            .evaluate_with_seeds(&seed_heavy)
            .expect("seed-heavy Match document");
        assert!(seeds.len() >= 10_000, "every secret must seed");

        // Round-5 M1: N root Matches have N result paths. The index is
        // built once, so each Match reads only its own entry instead of
        // scanning all N paths.
        let mut many_matches =
            String::from("schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\n");
        for index in 0..10_000 {
            many_matches.push_str(&format!(
                "m{index} = match state {{ \"idle\" => {index}, \"running\" => 0 }}\n"
            ));
        }
        let many_matches = crate::parse(&many_matches, "many-match-results").expect("parse");
        let mut engine = crate::eval::Engine::hermetic();
        engine.budget.max_wall_ms = 10_000;
        let (value, diagnostics) = engine.evaluate(&many_matches).expect("many matches");
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        match value {
            Value::Table(fields) => {
                assert_eq!(fields.len(), 10_001);
                assert!(matches!(fields.get("m9999"), Some(Value::Int(9_999))));
            }
            other => panic!("expected root table, got {other:?}"),
        }

        // Round-6 low: a host-built profile whose body is not a table
        // can still evaluate to a table and rewrite the root. With no
        // knowable write set, the stability verdict must fail closed.
        let mut host = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "host-profile-body",
        )
        .expect("parse");
        let profile_body = host.add_node(Node::Match {
            path: vec!["state".to_string()],
            scrutinee: host.root.expect("root"),
            arms: vec![MatchArm {
                member: Some("idle".to_string()),
                body: host.root.expect("root"),
                span: None,
            }],
        });
        host.profiles.insert("p".to_string(), profile_body);
        let profile = SecretProfile::analyze(&host);
        let plans = check_matches(&host, &profile, None, 0);
        assert!(matches!(
            plans,
            Err(EvalError::Match { message, .. })
                if message == "match on 'state' cannot prove its input and result are stable under a profile or patch"
        ));

        // Round-6 low: the static E055 order is resolution (msg13)
        // before classification (msg3). A secret-typed terminal and a
        // decoupled scrutinee must report the path mismatch.
        let mut host = crate::parse(
            "schema = { state = Secret }\nstate = \"x\"\ncode = match state { _ => 0 }\n",
            "secret-terminal-order",
        )
        .expect("parse");
        let root = host.root.expect("root");
        let match_id = match host.get(root) {
            Some(Node::Table { fields }) => *fields.get("code").expect("code"),
            _ => panic!("root"),
        };
        let decoy = host.add_node(Node::Literal(Value::String("x".to_string())));
        if let Some(Node::Match { scrutinee, .. }) = host.get_mut(match_id) {
            *scrutinee = decoy;
        }
        let profile = SecretProfile::analyze(&host);
        let error = check_matches(&host, &profile, None, 0)
            .expect_err("resolution precedes classification");
        assert!(matches!(
            error,
            EvalError::Match { message, .. }
                if message == "match scrutinee 'state' does not resolve to the same document and schema path"
        ));

        // Round-6 low: is_table_like must remain conservative for a
        // host-built Ref cycle while a shared DAG still terminates.
        let mut cyc = crate::parse("x = 1\n", "table-cycle").expect("parse");
        let a = cyc.add_node(Node::Ref(NodeId(0)));
        let b = cyc.add_node(Node::Ref(a));
        if let Some(Node::Ref(target)) = cyc.get_mut(a) {
            *target = b;
        }
        assert!(crate::secret::is_table_like(&cyc, a));
        let shared = cyc.add_node(Node::Ref(a));
        assert!(crate::secret::is_table_like(&cyc, shared));

        // Round-7 M4: many Matches can share one large arm closure. Each
        // Match re-walks its arm closure, so the clock-less ceiling must
        // include per-Match closure work instead of rejecting the
        // document as X001. One shared table with 12k distinct children
        // is reached by 200 Matches: legitimate work is about 2.4M
        // ticks, above the old 1M fixed ceiling.
        let mut shared = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\nprofile \"p\" { unrelated = 1 }\n",
            "many-shared-closure",
        )
        .expect("parse");
        let root = shared.root.expect("root");
        let mut wide_fields = indexmap::IndexMap::new();
        for index in 0..12_000u32 {
            let literal = shared.add_node(Node::Literal(Value::Int(index as i64)));
            wide_fields.insert(format!("k{index}"), literal);
        }
        let shared_closure = shared.add_node(Node::Table {
            fields: wide_fields,
        });
        let state_id = match shared.get(root) {
            Some(Node::Table { fields }) => *fields.get("state").expect("state"),
            _ => panic!("root"),
        };
        for index in 0..200u32 {
            let match_id = shared.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: state_id,
                arms: vec![MatchArm {
                    member: Some("idle".to_string()),
                    body: shared_closure,
                    span: None,
                }],
            });
            shared.add_edge(state_id, match_id);
            shared.add_edge(shared_closure, match_id);
            if let Some(Node::Table { fields }) = shared.get_mut(root) {
                fields.insert(format!("m{index}"), match_id);
            }
        }
        let profile = SecretProfile::analyze(&shared);
        let plans =
            check_matches(&shared, &profile, None, 0).expect("shared closure is legal, not X001");
        assert_eq!(plans.len(), 200);

        let error = match_error(
            "match on 'state' cannot prove its input and result are stable under a profile or patch"
                .to_string(),
            match_span.clone(),
            limited.node_files.get(&match_id).cloned(),
        );
        let EvalError::Match { span, file, .. } = error else {
            panic!("E055");
        };
        let span = span.expect("whole-match span");
        let expected = match_span.expect("whole-match span");
        assert_eq!(
            (span.line, span.column, span.end_line, span.end_column),
            (
                expected.line,
                expected.column,
                expected.end_line,
                expected.end_column
            )
        );
        assert_eq!(file, limited.node_files.get(&match_id).cloned());

        // Round-8 low: an Enum over the parser cap is E020, and the cap
        // boundary itself (4096) still parses.
        let mut cap_source = String::from("schema = { state = Enum(");
        for index in 0..=4096usize {
            if index > 0 {
                cap_source.push_str(", ");
            }
            cap_source.push_str(&format!("\"m{index}\""));
        }
        cap_source.push_str(") }\nstate = \"m0\"\n");
        let diagnostics = crate::parse(&cap_source, "enum-cap").expect_err("over-cap Enum");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == "E020" && d.message.contains("at most 4096")),
            "{diagnostics:?}"
        );

        // Round-8 high: enum member classification is charged to the
        // static work counter before cloning. A 20k-member host-built
        // enum with a 10k tick ceiling must fail X001 rather than clone
        // the whole member set (300 Matches match the reviewer's shape).
        let mut scale = crate::parse(
            "schema = { state = Int }\nstate = \"m0\"\ncode = match state { _ => 0 }\n",
            "enum-scale",
        )
        .expect("parse");
        let scale_schema = scale.schema.expect("schema");
        let members: Vec<String> = (0..20_000usize).map(|index| format!("m{index}")).collect();
        let state_schema = scale.add_node(Node::SchemaField {
            field: crate::ir::SchemaField::bare(ActiveType::Enum(members), None),
        });
        if let Some(Node::SchemaTable { fields, .. }) = scale.get_mut(scale_schema) {
            fields.insert("state".to_string(), state_schema);
        }
        let scale_root = scale.root.expect("root");
        let state_value = match scale.get(scale_root) {
            Some(Node::Table { fields }) => *fields.get("state").expect("state"),
            _ => panic!("root"),
        };
        let arm_body = scale.add_node(Node::Literal(Value::Int(0)));
        for index in 0..300u32 {
            let match_id = scale.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: state_value,
                arms: vec![MatchArm {
                    member: Some("m0".to_string()),
                    body: arm_body,
                    span: None,
                }],
            });
            scale.add_edge(state_value, match_id);
            if let Some(Node::Table { fields }) = scale.get_mut(scale_root) {
                fields.insert(format!("x{index}"), match_id);
            }
        }
        let mut work = StaticMatchWork::new(None, 0);
        work.tick_limit = 10_000;
        let mut cache: HashMap<NodeId, Arc<MemberSet>> = HashMap::new();
        let mut deref_cache: HashMap<NodeId, NodeId> = HashMap::new();
        let error = resolve_with_terminal(
            &scale,
            scale_root,
            scale.schema,
            &["state".to_string()],
            state_value,
            &mut cache,
            &mut deref_cache,
            &mut work,
        )
        .expect_err("member ticks must trip");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::Nodes,
                limit: 10_000,
                ..
            }
        ));

        // Round-8 high: N Matches selecting one shared large body must
        // share the body-local relative material paths through Arc and
        // classify the body once, not retain N copies.
        let mut shared_body = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "shared-body",
        )
        .expect("parse");
        let shared_root = shared_body.root.expect("root");
        let shared_state = match shared_body.get(shared_root) {
            Some(Node::Table { fields }) => *fields.get("state").expect("state"),
            _ => panic!("root"),
        };
        let mut body_fields = indexmap::IndexMap::new();
        let mut secret_children = Vec::new();
        for index in 0..200u32 {
            let secret = shared_body.add_node(Node::Literal(Value::Secret(
                zeroize::Zeroizing::new(format!("body-secret-{index:04}")),
            )));
            secret_children.push(secret);
            body_fields.insert(format!("s{index}"), secret);
        }
        let shared_closure = shared_body.add_node(Node::Table {
            fields: body_fields,
        });
        for child in secret_children {
            shared_body.add_edge(child, shared_closure);
        }
        for index in 0..100u32 {
            let match_id = shared_body.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: shared_state,
                arms: vec![MatchArm {
                    member: Some("idle".to_string()),
                    body: shared_closure,
                    span: None,
                }],
            });
            shared_body.add_edge(shared_state, match_id);
            shared_body.add_edge(shared_closure, match_id);
            shared_body.add_edge(match_id, shared_root);
            if let Some(Node::Table { fields }) = shared_body.get_mut(shared_root) {
                fields.insert(format!("m{index}"), match_id);
            }
        }
        let mut engine = crate::eval::Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine.budget.max_total_value_size = crate::eval::UNLIMITED;
        let (_, diagnostics, seeds) = engine
            .evaluate_with_seeds(&shared_body)
            .expect("shared body evaluates");
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let selections = seeds.sorted_match_selections();
        assert_eq!(selections.len(), 100);
        assert!(selections
            .iter()
            .all(|selection| selection.body == shared_closure));
        let first_paths = selections[0].material_paths.clone();
        assert_eq!(first_paths.len(), 200);
        for selection in &selections {
            assert!(
                Arc::ptr_eq(&first_paths, &selection.material_paths),
                "N Matches sharing one body must share one material-path Arc"
            );
        }

        // Round-8 low: duplicate binding names for one target must not
        // make footprint work (or a boundary verdict) depend on HashMap
        // iteration order.
        let build_aliases = |reverse: bool| -> (crate::ir::Module, NodeId) {
            let mut module = crate::parse(
                "schema = { server = Table { tls = Bool } }\nserver = { tls = true }\n",
                "alias-determinism",
            )
            .expect("parse");
            let root = module.root.expect("root");
            let target = module.add_node(Node::Literal(Value::Bool(true)));
            let ref_node = module.add_node(Node::Ref(target));
            let ident_node = module.add_node(Node::Ident("b".to_string()));
            let mut fields = indexmap::IndexMap::new();
            fields.insert("r".to_string(), ref_node);
            fields.insert("b".to_string(), ident_node);
            let body = module.add_node(Node::Table { fields });
            let match_id = module.add_node(Node::Match {
                path: vec!["server".to_string()],
                scrutinee: root,
                arms: vec![MatchArm {
                    member: None,
                    body,
                    span: None,
                }],
            });
            if reverse {
                module.bindings.insert("b".to_string(), target);
                module.bindings.insert("a".to_string(), target);
            } else {
                module.bindings.insert("a".to_string(), target);
                module.bindings.insert("b".to_string(), target);
            }
            (module, match_id)
        };
        let alias_run = |reverse: bool, limit: Option<u64>| -> (Vec<String>, bool, u64) {
            let (module, match_id) = build_aliases(reverse);
            let mut work = StaticMatchWork::new(None, 0);
            if let Some(limit) = limit {
                work.tick_limit = limit;
            }
            let mut indexes = StaticMatchIndexes::new();
            let keys = HashSet::new();
            let (reads, unbounded) = check_footprint(
                &module,
                match_id,
                &["server".to_string()],
                &FootprintCtx {
                    owner: Some("server"),
                    contract_keys: &keys,
                },
                &mut indexes,
                &mut work,
            )
            .expect("alias footprint");
            (reads, unbounded, work.ticks)
        };
        let (reads_a, unbounded_a, ticks_a) = alias_run(false, None);
        let (reads_b, unbounded_b, ticks_b) = alias_run(true, None);
        assert_eq!(reads_a, reads_b);
        assert_eq!(unbounded_a, unbounded_b);
        assert_eq!(ticks_a, ticks_b, "binding order must not change work");
        let (_, _, limited_a) = alias_run(false, Some(ticks_a));
        let (_, _, limited_b) = alias_run(true, Some(ticks_b));
        assert_eq!(limited_a, limited_b);
        assert_eq!(limited_a, ticks_a);

        // Round-8 low: host-build ApplyConstraint wrappers directly around
        // the terminal value (with and without a Ref) and around the root
        // table, and assert the static plan resolves through every wrapper
        // arm in deref_value.
        for wrap_root in [false, true] {
            let mut module = crate::parse(
                "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
                "apply-wrapper",
            )
            .expect("parse");
            let root = module.root.expect("root");
            let state_id = match module.get(root) {
                Some(Node::Table { fields }) => *fields.get("state").expect("state"),
                _ => panic!("root"),
            };
            let match_id = match module.get(root) {
                Some(Node::Table { fields }) => *fields.get("code").expect("code"),
                _ => panic!("root"),
            };
            let apply = module.add_node(Node::ApplyConstraint {
                target: state_id,
                constraint: crate::types::Constraint::Custom("ok".to_string()),
            });
            let ref_apply = module.add_node(Node::Ref(apply));
            if let Some(Node::Table { fields }) = module.get_mut(root) {
                fields.insert("state".to_string(), ref_apply);
            }
            if let Some(Node::Match { scrutinee, .. }) = module.get_mut(match_id) {
                *scrutinee = ref_apply;
            }
            if wrap_root {
                let root_apply = module.add_node(Node::ApplyConstraint {
                    target: root,
                    constraint: crate::types::Constraint::Custom("root".to_string()),
                });
                module.root = Some(root_apply);
            }
            let profile = SecretProfile::analyze(&module);
            let plans = check_matches(&module, &profile, None, 0)
                .expect("ApplyConstraint wrapper resolves statically");
            assert_eq!(plans.len(), 1, "wrap_root={wrap_root}");
        }

        // Round-9/10 high+low: host-built root profile bodies (Env, Ref
        // to Env, Array, empty root Table, scalar, and wrapper cycles)
        // cannot be proven stable; they must fail closed with msg9.
        for kind in [
            "env",
            "env-ref",
            "array",
            "empty-root-table",
            "scalar",
            "ref-cycle",
            "semantic-cycle",
            "apply-cycle",
        ] {
            let mut module = crate::parse(
                "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
                "root-profile",
            )
            .expect("parse");
            let body = match kind {
                "env" | "env-ref" => {
                    let lit = module.add_node(Node::Literal(Value::String("running".to_string())));
                    let mut fields = indexmap::IndexMap::new();
                    fields.insert("state".to_string(), lit);
                    let table = module.add_node(Node::Table { fields });
                    let env = module.add_node(Node::Env {
                        name: "PROFILE_ROOT".to_string(),
                        default: Some(table),
                    });
                    if kind == "env-ref" {
                        module.add_node(Node::Ref(env))
                    } else {
                        env
                    }
                }
                "array" => {
                    let lit = module.add_node(Node::Literal(Value::Int(1)));
                    module.add_node(Node::Array {
                        elements: vec![lit],
                    })
                }
                "scalar" => module.add_node(Node::Literal(Value::Int(1))),
                "ref-cycle" => {
                    let a = module.add_node(Node::Ref(NodeId(0)));
                    let b = module.add_node(Node::Ref(a));
                    if let Some(Node::Ref(target)) = module.get_mut(a) {
                        *target = b;
                    }
                    a
                }
                "semantic-cycle" => {
                    let a = module.add_node(Node::Semantic {
                        tag: crate::ir::SemanticTag::Prompt,
                        inner: NodeId(0),
                    });
                    let b = module.add_node(Node::Semantic {
                        tag: crate::ir::SemanticTag::Prompt,
                        inner: a,
                    });
                    if let Some(Node::Semantic { inner, .. }) = module.get_mut(a) {
                        *inner = b;
                    }
                    a
                }
                "apply-cycle" => {
                    let a = module.add_node(Node::ApplyConstraint {
                        target: NodeId(0),
                        constraint: crate::types::Constraint::Custom("x".to_string()),
                    });
                    let b = module.add_node(Node::ApplyConstraint {
                        target: a,
                        constraint: crate::types::Constraint::Custom("x".to_string()),
                    });
                    if let Some(Node::ApplyConstraint { target, .. }) = module.get_mut(a) {
                        *target = b;
                    }
                    a
                }
                _ => module.add_node(Node::Table {
                    fields: indexmap::IndexMap::new(),
                }),
            };
            module.profiles.insert("p".to_string(), body);
            let profile = SecretProfile::analyze(&module);
            let error = check_matches(&module, &profile, None, 0)
                .expect_err("root profile body must fail closed");
            assert!(
                matches!(
                    error,
                    EvalError::Match { ref message, .. } if message.contains("cannot prove")
                ),
                "{kind}: {error}"
            );
        }

        // Round-9 high: the 20k-member / 300-Match scale fixture must
        // trip X001 under a low static work cap and X002 with an expired
        // deadline before unmetered allocations.
        let scale_profile = SecretProfile::analyze(&scale);
        let error = check_matches_with_cap(&scale, &scale_profile, None, 0, Some(10_000))
            .expect_err("low static cap");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::Nodes,
                limit: 10_000,
                ..
            }
        ));
        let past = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_millis(1))
            .expect("past");
        let error = check_matches_with_cap(&scale, &scale_profile, Some(past), 1, None)
            .expect_err("expired static deadline");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::WallClock,
                ..
            }
        ));

        // Round-9 high: arm validation loops are metered per arm. A
        // host-built module with 100 Matches x 50 arms exceeds a 2k cap
        // quickly instead of cloning/matching every arm unboundedly.
        let mut arms_mod = crate::parse(
            "schema = { state = Int }\nstate = \"m0\"\ncode = match state { _ => 0 }\n",
            "arm-scale",
        )
        .expect("parse");
        let arms_schema_root = arms_mod.schema.expect("schema");
        let arm_members: Vec<String> = (0..50).map(|index| format!("m{index}")).collect();
        let arms_state_schema = arms_mod.add_node(Node::SchemaField {
            field: crate::ir::SchemaField::bare(ActiveType::Enum(arm_members.clone()), None),
        });
        if let Some(Node::SchemaTable { fields, .. }) = arms_mod.get_mut(arms_schema_root) {
            fields.insert("state".to_string(), arms_state_schema);
        }
        let arms_root = arms_mod.root.expect("root");
        let arms_state = match arms_mod.get(arms_root) {
            Some(Node::Table { fields }) => *fields.get("state").expect("state"),
            _ => panic!("root"),
        };
        let arms_body = arms_mod.add_node(Node::Literal(Value::Int(0)));
        let full_arms: Vec<MatchArm> = arm_members
            .iter()
            .map(|member| MatchArm {
                member: Some(member.clone()),
                body: arms_body,
                span: None,
            })
            .collect();
        for index in 0..100u32 {
            let match_id = arms_mod.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: arms_state,
                arms: full_arms.clone(),
            });
            arms_mod.add_edge(arms_state, match_id);
            if let Some(Node::Table { fields }) = arms_mod.get_mut(arms_root) {
                fields.insert(format!("a{index}"), match_id);
            }
        }
        let arms_profile = SecretProfile::analyze(&arms_mod);
        let error = check_matches_with_cap(&arms_mod, &arms_profile, None, 0, Some(2_000))
            .expect_err("arm loop cap");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::Nodes,
                limit: 2_000,
                ..
            }
        ));

        // Round-9 medium: a shared body with a locally-material large
        // string shares material_texts via Arc across every selecting
        // Match instead of cloning it N times.
        let material_text = "M".repeat(4096);
        let shared_text_src = format!(
            "schema = {{ state = Enum(\"idle\") }}\nstate = \"idle\"\nmarker = secret(\"{material_text}\")\n"
        );
        let mut shared_text = crate::parse(&shared_text_src, "shared-body-text").expect("parse");
        let shared_text_root = shared_text.root.expect("root");
        let shared_text_state = match shared_text.get(shared_text_root) {
            Some(Node::Table { fields }) => *fields.get("state").expect("state"),
            _ => panic!("root"),
        };
        let secret_leaf = shared_text
            .arena
            .iter()
            .position(|node| matches!(node, Node::Secret { .. }))
            .map(|index| NodeId(index as u32))
            .expect("parsed secret node");
        let text_leaf = shared_text.add_node(Node::Literal(Value::String(material_text.clone())));
        let mut text_fields = indexmap::IndexMap::new();
        text_fields.insert("sec".to_string(), secret_leaf);
        text_fields.insert("txt".to_string(), text_leaf);
        let shared_text_body = shared_text.add_node(Node::Table {
            fields: text_fields,
        });
        shared_text.add_edge(secret_leaf, shared_text_body);
        shared_text.add_edge(text_leaf, shared_text_body);
        for index in 0..50u32 {
            let match_id = shared_text.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: shared_text_state,
                arms: vec![MatchArm {
                    member: Some("idle".to_string()),
                    body: shared_text_body,
                    span: None,
                }],
            });
            shared_text.add_edge(shared_text_state, match_id);
            shared_text.add_edge(shared_text_body, match_id);
            shared_text.add_edge(match_id, shared_text_root);
            if let Some(Node::Table { fields }) = shared_text.get_mut(shared_text_root) {
                fields.insert(format!("m{index}"), match_id);
            }
        }
        let mut engine = crate::eval::Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine.budget.max_total_value_size = crate::eval::UNLIMITED;
        let (_, diagnostics, seeds) = engine
            .evaluate_with_seeds(&shared_text)
            .expect("shared body text evaluates");
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let selections = seeds.sorted_match_selections();
        assert_eq!(selections.len(), 50);
        let first_paths = selections[0].material_paths.clone();
        let first_texts = selections[0].material_texts.clone();
        for selection in &selections {
            assert_eq!(selection.body, shared_text_body);
            assert!(
                Arc::ptr_eq(&first_paths, &selection.material_paths),
                "material_paths must be shared"
            );
            assert!(
                Arc::ptr_eq(&first_texts, &selection.material_texts),
                "local material_texts must be shared through Arc"
            );
        }
        assert_eq!(first_paths.len(), 2);
        assert!(
            first_texts.iter().any(|text| text == &material_text),
            "shared material text must be present: {}",
            first_texts.len()
        );

        // Round-9 medium: duplicate binding names must not vary reads,
        // ticks, or a profile-write stability decision across repeated
        // module builds (profile write to a and to b agree).
        let build_alias_match = |reverse: bool, profile_key: &str| -> bool {
            let mut module = crate::parse(
                "schema = { server = Table { tls = Enum(\"on\", \"off\") } }\nserver = { tls = \"on\" }\ncode = match server.tls { \"on\" => true, \"off\" => false }\n",
                "alias-match",
            )
            .expect("parse");
            let root = module.root.expect("root");
            let target = module.add_node(Node::Literal(Value::Bool(true)));
            let ref_node = module.add_node(Node::Ref(target));
            let ident_node = module.add_node(Node::Ident("b".to_string()));
            let mut fields = indexmap::IndexMap::new();
            fields.insert("r".to_string(), ref_node);
            fields.insert("b".to_string(), ident_node);
            let body = module.add_node(Node::Table { fields });
            let match_id = match module.get(root) {
                Some(Node::Table { fields }) => *fields.get("code").expect("code"),
                _ => panic!("root"),
            };
            if let Some(Node::Match { arms, .. }) = module.get_mut(match_id) {
                for arm in arms {
                    arm.body = body;
                }
            }
            if reverse {
                module.bindings.insert("b".to_string(), target);
                module.bindings.insert("a".to_string(), target);
            } else {
                module.bindings.insert("a".to_string(), target);
                module.bindings.insert("b".to_string(), target);
            }
            let lit = module.add_node(Node::Literal(Value::Int(1)));
            let mut profile_fields = indexmap::IndexMap::new();
            profile_fields.insert(profile_key.to_string(), lit);
            let table = module.add_node(Node::Table {
                fields: profile_fields,
            });
            module.profiles.insert("p".to_string(), table);
            let profile = SecretProfile::analyze(&module);
            check_matches(&module, &profile, None, 0).is_ok()
        };
        let mut decision: Option<bool> = None;
        for _ in 0..16 {
            for reverse in [false, true] {
                for profile_key in ["a", "b"] {
                    let current = build_alias_match(reverse, profile_key);
                    assert_eq!(
                        *decision.get_or_insert(current),
                        current,
                        "reverse={reverse} key={profile_key}"
                    );
                }
            }
        }

        // Round-10 high: parsed arm bodies are distinct Ref wrappers
        // around one shared table; closure memoization must canonicalize
        // the wrapper so 200 Matches over a 12k-key table stay linear.
        let mut parsed_src =
            String::from("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\nlet big = {");
        for index in 0..12_000u32 {
            if index > 0 {
                parsed_src.push_str(", ");
            }
            parsed_src.push_str(&format!("k{index} = 1"));
        }
        parsed_src.push_str("}\n");
        for index in 0..200u32 {
            parsed_src.push_str(&format!("m{index} = match state {{ \"idle\" => big }}\n"));
        }
        parsed_src.push_str("profile \"p\" { unrelated = 1 }\n");
        let parsed = crate::parse(&parsed_src, "parsed-shared-closure").expect("parse");
        let parsed_profile = SecretProfile::analyze(&parsed);
        let parsed_plans = check_matches(&parsed, &parsed_profile, None, 0)
            .expect("parsed shared closure is legal clockless");
        assert_eq!(parsed_plans.len(), 200);
        let error = check_matches_with_cap(&parsed, &parsed_profile, None, 0, Some(5_000))
            .expect_err("parsed shared closure low cap");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::Nodes,
                limit: 5_000,
                ..
            }
        ));

        // Round-10 medium: one 1000-arm Match all returning the same
        // shared table plus 10,000 unrelated profile writes must not do
        // component x write work behind the tick counter.
        let arm_names: Vec<String> = (0..1_000).map(|index| format!("m{index}")).collect();
        let enum_list = arm_names
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let mut wide_src =
            format!("schema = {{ state = Enum({enum_list}) }}\nstate = \"m0\"\nbig = {{");
        for index in 0..200u32 {
            if index > 0 {
                wide_src.push_str(", ");
            }
            wide_src.push_str(&format!("k{index} = 1"));
        }
        wide_src.push_str("}\ncode = match state {");
        for (index, name) in arm_names.iter().enumerate() {
            if index > 0 {
                wide_src.push_str(", ");
            }
            wide_src.push_str(&format!("\"{name}\" => big"));
        }
        wide_src.push_str("}\nprofile \"p\" {");
        for index in 0..10_000u32 {
            if index > 0 {
                wide_src.push_str(", ");
            }
            wide_src.push_str(&format!("f{index} = 1"));
        }
        wide_src.push_str("}\n");
        let wide = crate::parse(&wide_src, "wide-arm-overlap").expect("parse");
        let wide_profile = SecretProfile::analyze(&wide);
        let wide_plans =
            check_matches(&wide, &wide_profile, None, 0).expect("clockless wide overlap");
        assert_eq!(wide_plans.len(), 1);
        // 1M covers the deduplicated ticks plus the per-edge/merge/sort
        // and comparison charges; 1000 x 10k component work would exceed
        // it by orders of magnitude without dedup.
        let wide_plans = check_matches_with_cap(&wide, &wide_profile, None, 0, Some(1_000_000))
            .expect("deduped wide overlap fits the 1M cap");
        assert_eq!(wide_plans.len(), 1);
        let error = check_matches_with_cap(&wide, &wide_profile, None, 0, Some(5_000))
            .expect_err("wide overlap low cap");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: crate::eval::BudgetKind::Nodes,
                limit: 5_000,
                ..
            }
        ));

        // Round-11 medium: root-visible shared closures are deduped by
        // pointer identity, so work is independent of Match count under a
        // low clockless cap (content hashing would re-hash every closure
        // string per Match outside the tick counter).
        let shared_root_source = |matches: usize| -> String {
            let mut source =
                String::from("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\nbig = { ");
            for index in 0..2_000u32 {
                if index > 0 {
                    source.push_str(", ");
                }
                source.push_str(&format!("k{index} = 1"));
            }
            source.push_str(" }\n");
            for index in 0..matches {
                source.push_str(&format!("m{index} = match state {{ \"idle\" => big }}\n"));
            }
            source.push_str("profile \"p\" { unrelated = 1 }\n");
            source
        };
        let ten = crate::parse(&shared_root_source(10), "shared-root-10").expect("parse");
        let hundred = crate::parse(&shared_root_source(100), "shared-root-100").expect("parse");
        let ten_profile = SecretProfile::analyze(&ten);
        let hundred_profile = SecretProfile::analyze(&hundred);
        let (ten_plans, ten_ticks) =
            check_matches_with_cap_and_ticks(&ten, &ten_profile, None, 0, Some(50_000))
                .expect("10-Match shared root closure");
        let (hundred_plans, hundred_ticks) =
            check_matches_with_cap_and_ticks(&hundred, &hundred_profile, None, 0, Some(50_000))
                .expect("100-Match shared root closure");
        assert_eq!(ten_plans.len(), 10);
        assert_eq!(hundred_plans.len(), 100);
        assert!(
            hundred_ticks.saturating_sub(ten_ticks) < 20_000,
            "90 extra Matches must add O(1) work each: 10={ten_ticks}, 100={hundred_ticks}"
        );
        assert!(hundred_ticks < 50_000, "{hundred_ticks}");

        // Round-12 medium: distinct inline table bodies wrapping one
        // shared 2k-key closure must be memoized per node, so adding
        // Match sites adds O(1) work per wrapper instead of re-walking
        // the shared subgraph (which would exceed the clockless cap).
        let wrapped_shared_source = |matches: usize| -> String {
            let mut source =
                String::from("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\nbig = { ");
            for index in 0..2_000u32 {
                if index > 0 {
                    source.push_str(", ");
                }
                source.push_str(&format!("k{index} = 1"));
            }
            source.push_str(" }\n");
            for index in 0..matches {
                source.push_str(&format!(
                    "m{index} = match state {{ \"idle\" => {{ p = big }} }}\n"
                ));
            }
            source.push_str("profile \"p\" { unrelated = 1 }\n");
            source
        };
        let ten = crate::parse(&wrapped_shared_source(10), "wrapped-shared-10").expect("parse");
        let hundred =
            crate::parse(&wrapped_shared_source(100), "wrapped-shared-100").expect("parse");
        let ten_profile = SecretProfile::analyze(&ten);
        let hundred_profile = SecretProfile::analyze(&hundred);
        let (ten_plans, ten_ticks) =
            check_matches_with_cap_and_ticks(&ten, &ten_profile, None, 0, Some(50_000))
                .expect("10 wrapped Match closures fit the cap");
        let (hundred_plans, hundred_ticks) =
            check_matches_with_cap_and_ticks(&hundred, &hundred_profile, None, 0, Some(50_000))
                .expect("100 wrapped Match closures fit the cap");
        assert_eq!(ten_plans.len(), 10);
        assert_eq!(hundred_plans.len(), 100);
        assert!(
            hundred_ticks.saturating_sub(ten_ticks) < 20_000,
            "90 extra wrapped Matches must add O(1) work each: 10={ten_ticks}, 100={hundred_ticks}"
        );
        assert!(hundred_ticks < 50_000, "{hundred_ticks}");

        // A few hundred wrappers around the same closure still stay
        // inside a low clockless cap: the pre-memoization walk would
        // have multiplied by the 2k-key closure size.
        let five_hundred =
            crate::parse(&wrapped_shared_source(500), "wrapped-shared-500").expect("parse");
        let five_hundred_profile = SecretProfile::analyze(&five_hundred);
        let five_hundred_plans =
            check_matches_with_cap(&five_hundred, &five_hundred_profile, None, 0, Some(120_000))
                .expect("500 wrapped Match closures fit the low cap");
        assert_eq!(five_hundred_plans.len(), 500);

        // Round-13 medium: every duplicate/shared child edge is charged
        // before dedup or caching can skip it. A host-built arm wrapper
        // with thousands of fields pointing at one shared node must fail
        // a low tick cap instead of doing O(edges) work for O(1) ticks.
        let fanout_source = "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n";
        let find_match = |module: &Module| -> NodeId {
            module
                .arena
                .iter()
                .enumerate()
                .find_map(|(index, node)| {
                    matches!(node, Node::Match { .. }).then_some(NodeId(index as u32))
                })
                .expect("match node")
        };
        let mut fanout = crate::parse(fanout_source, "fanout-closure").expect("parse");
        let match_id = find_match(&fanout);
        let shared = fanout.add_node(Node::Literal(Value::Int(1)));
        let mut fan_fields = indexmap::IndexMap::new();
        for index in 0..5_000usize {
            fan_fields.insert(format!("f{index}"), shared);
        }
        let fan_table = fanout.add_node(Node::Table { fields: fan_fields });
        if let Some(Node::Match { arms, .. }) = fanout.get_mut(match_id) {
            arms[0].body = fan_table;
        }
        let fanout_profile = SecretProfile::analyze(&fanout);
        assert!(
            check_matches(&fanout, &fanout_profile, None, 0).is_ok(),
            "fan-out stays legal under the ordinary ceiling"
        );
        let error = check_matches_with_cap(&fanout, &fanout_profile, None, 0, Some(500))
            .expect_err("fan-out closure must fail a low tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );

        // A cyclic wrapper forces the full_closure_reads fallback; its
        // duplicate edges are charged too, so the fallback cannot hide
        // fan-out work.
        let mut cyclic = crate::parse(fanout_source, "fanout-cyclic-closure").expect("parse");
        let cyclic_match = find_match(&cyclic);
        let cyclic_shared = cyclic.add_node(Node::Literal(Value::Int(1)));
        let wrapper = cyclic.add_node(Node::Table {
            fields: indexmap::IndexMap::new(),
        });
        if let Some(Node::Table { fields }) = cyclic.get_mut(wrapper) {
            for index in 0..5_000usize {
                fields.insert(format!("f{index}"), cyclic_shared);
            }
            fields.insert("self_ref".to_string(), wrapper);
        }
        if let Some(Node::Match { arms, .. }) = cyclic.get_mut(cyclic_match) {
            arms[0].body = wrapper;
        }
        let cyclic_profile = SecretProfile::analyze(&cyclic);
        let error = check_matches_with_cap(&cyclic, &cyclic_profile, None, 0, Some(500))
            .expect_err("cyclic fan-out closure must fail a low tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );

        // collect_expr_reads (check-predicate footprint) charges the same
        // duplicate edges before its seen set can skip them.
        let mut footprint = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => true } } }\nstate = \"idle\"\n",
            "fanout-footprint",
        )
        .expect("parse");
        let footprint_match = find_match(&footprint);
        let footprint_shared = footprint.add_node(Node::Literal(Value::Bool(true)));
        let mut footprint_fields = indexmap::IndexMap::new();
        for index in 0..5_000usize {
            footprint_fields.insert(format!("f{index}"), footprint_shared);
        }
        let footprint_table = footprint.add_node(Node::Table {
            fields: footprint_fields,
        });
        if let Some(Node::Match { arms, .. }) = footprint.get_mut(footprint_match) {
            arms[0].body = footprint_table;
        }
        let keys = HashSet::new();
        let mut work = StaticMatchWork::new(None, 0);
        work.tick_limit = 500;
        let mut indexes = StaticMatchIndexes::new();
        let error = check_footprint(
            &footprint,
            footprint_match,
            &["state".to_string()],
            &FootprintCtx {
                owner: None,
                contract_keys: &keys,
            },
            &mut indexes,
            &mut work,
        )
        .expect_err("fan-out footprint must fail a low tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );

        // check_reachability charges the shared adjacency build and each
        // propagated child edge, so fan-out cannot run unticketed.
        let mut reach = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "fanout-reach",
        )
        .expect("parse");
        let reach_shared = reach.add_node(Node::Literal(Value::Int(1)));
        let mut reach_fields = indexmap::IndexMap::new();
        for index in 0..5_000usize {
            reach_fields.insert(format!("f{index}"), reach_shared);
        }
        let reach_table = reach.add_node(Node::Table {
            fields: reach_fields,
        });
        let sites = vec![CheckSite {
            expr: reach_table,
            owners: Arc::new(Vec::new()),
            contract_keys: None,
        }];
        let mut work = StaticMatchWork::new(None, 0);
        work.tick_limit = 500;
        let error = check_reachability(&reach, &sites, &mut work)
            .expect_err("fan-out reachability must fail a low tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );

        // The full_closure_reads fallback charges duplicate shared children
        // directly (its seen guard must not skip the tick).
        let mut indexes = StaticMatchIndexes::new();
        indexes.direct_paths = Some(HashMap::new());
        let mut work = StaticMatchWork::new(None, 0);
        work.tick_limit = 500;
        let error = indexes
            .full_closure_reads(&reach, reach_table, &mut work)
            .expect_err("fan-out full closure reads must fail a low tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-14 high: write_paths/value_paths bound cycles, depth,
        // and path count before allocating paths. A root Table that
        // points to itself must fail closed quickly (no self.self...).
        let cycle_source = "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n";
        let mut root_cycle = crate::parse(cycle_source, "root-table-cycle").expect("parse");
        let cycle_root = root_cycle.root.expect("root");
        if let Some(Node::Table { fields }) = root_cycle.get_mut(cycle_root) {
            fields.insert("self_ref".to_string(), cycle_root);
        }
        let cycle_profile = SecretProfile::analyze(&root_cycle);
        let error = check_matches_with_cap(&root_cycle, &cycle_profile, None, 0, Some(500))
            .expect_err("root table self-cycle must fail closed");
        assert_eq!(error.code(), "E055", "{error:?}");
        assert!(
            error.to_string().contains("cannot prove"),
            "cycle is a stability failure: {error}"
        );
        let mut cycle_indexes = StaticMatchIndexes::new();
        let mut work = StaticMatchWork::new(None, 0);
        let (cycle_paths, cycle_truncated) = cycle_indexes
            .value_paths(&root_cycle, &mut work)
            .expect("value paths on cycle");
        assert!(cycle_truncated, "value_paths cycle marks unbounded");
        assert!(
            cycle_paths.len() < 100,
            "value_paths must not grow self.self paths: {}",
            cycle_paths.len()
        );
        let error = check_matches_with_cap_and_ticks(
            &root_cycle,
            &cycle_profile,
            Some(std::time::Instant::now()),
            0,
            None,
        )
        .expect_err("expired deadline on cyclic root");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-14 high: a wide root Table fan-out trips the low cap
        // while walking children, before allocating O(fields) paths; the
        // path-count bound also fails closed under the ordinary ceiling.
        let mut wide_root = crate::parse(cycle_source, "root-table-wide").expect("parse");
        let wide_root_id = wide_root.root.expect("root");
        let wide_shared = wide_root.add_node(Node::Literal(Value::Int(1)));
        if let Some(Node::Table { fields }) = wide_root.get_mut(wide_root_id) {
            for index in 0..66_000usize {
                fields.insert(format!("w{index}"), wide_shared);
            }
        }
        let wide_root_profile = SecretProfile::analyze(&wide_root);
        let error = check_matches_with_cap(&wide_root, &wide_root_profile, None, 0, Some(500))
            .expect_err("wide root Table must fail a low cap before path allocation");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );
        let error =
            check_matches_with_cap(&wide_root, &wide_root_profile, None, 0, Some(1_000_000))
                .expect_err("wide root Table path bound fails closed");
        assert_eq!(error.code(), "E055", "{error:?}");
        assert!(
            error.to_string().contains("cannot prove"),
            "path-count truncation is a stability failure: {error}"
        );
        let mut wide_indexes = StaticMatchIndexes::new();
        let mut work = StaticMatchWork::new(None, 0);
        let (_wide_paths, wide_truncated) = wide_indexes
            .value_paths(&wide_root, &mut work)
            .expect("wide value paths");
        assert!(wide_truncated, "value_paths path bound truncates");

        // Round-14 medium: contract_owning_paths is skipped when there
        // are no check rules, and metered/bounded when checks exist on a
        // shared schema DAG (2^25 distinct paths from 25 nodes).
        let attach_schema_dag = |module: &mut Module| {
            let leaf = module.add_node(Node::SchemaField {
                field: crate::ir::SchemaField::bare(ActiveType::Bool, None),
            });
            let mut dag = leaf;
            for _ in 0..25 {
                let mut fields = indexmap::IndexMap::new();
                fields.insert("l".to_string(), dag);
                fields.insert("r".to_string(), dag);
                dag = module.add_node(Node::SchemaTable {
                    fields,
                    closed: false,
                    meta: Default::default(),
                    contracts: Vec::new(),
                });
            }
            let schema_root = module.schema.expect("schema");
            if let Some(Node::SchemaTable { fields, .. }) = module.get_mut(schema_root) {
                fields.insert("dag".to_string(), dag);
            }
        };
        let mut dag_fast = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "schema-dag-fast",
        )
        .expect("parse");
        attach_schema_dag(&mut dag_fast);
        let dag_fast_profile = SecretProfile::analyze(&dag_fast);
        let (fast_plans, fast_ticks) =
            check_matches_with_cap_and_ticks(&dag_fast, &dag_fast_profile, None, 0, None)
                .expect("no-check fast path must skip owner walk");
        assert_eq!(fast_plans.len(), 1);
        assert!(
            fast_ticks < 10_000,
            "no-check fast path must not walk the shared schema DAG: {fast_ticks}"
        );
        let mut dag_checks = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = true } }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n",
            "schema-dag-checks",
        )
        .expect("parse");
        attach_schema_dag(&mut dag_checks);
        let dag_checks_profile = SecretProfile::analyze(&dag_checks);
        let error = check_matches_with_cap(&dag_checks, &dag_checks_profile, None, 0, Some(500))
            .expect_err("shared schema DAG owner walk must fail a low cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = check_matches_with_cap_and_ticks(
            &dag_checks,
            &dag_checks_profile,
            Some(std::time::Instant::now()),
            0,
            None,
        )
        .expect_err("shared schema DAG owner walk must observe expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = check_matches_with_cap(&dag_checks, &dag_checks_profile, None, 0, None)
            .expect_err("shared schema DAG owner walk truncation fails closed");
        assert_eq!(error.code(), "E055", "{error:?}");
        assert!(
            error.to_string().contains("cannot prove"),
            "owner truncation is a stability failure: {error}"
        );

        // Round-14 medium: a 100k wrapper chain around the root is
        // metered per hop and memoized, so 10k Matches cannot pay
        // 10k * 100k hops behind a near-zero tick count.
        let mut chain = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "wrapper-chain",
        )
        .expect("parse");
        let parsed_match = find_match(&chain);
        let parsed_scrutinee = match chain.get(parsed_match) {
            Some(Node::Match { scrutinee, .. }) => *scrutinee,
            _ => panic!("match"),
        };
        let chain_orig_root = chain.root.expect("root");
        let mut chain_top = chain_orig_root;
        for _ in 0..100_000 {
            chain_top = chain.add_node(Node::Ref(chain_top));
        }
        chain.root = Some(chain_top);
        let chain_body = chain.add_node(Node::Literal(Value::Int(0)));
        for _ in 0..10_000 {
            chain.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: parsed_scrutinee,
                arms: vec![MatchArm {
                    member: Some("idle".to_string()),
                    body: chain_body,
                    span: None,
                }],
            });
        }
        let chain_profile = SecretProfile::analyze(&chain);
        let error = check_matches_with_cap(&chain, &chain_profile, None, 0, Some(150_000))
            .expect_err("long wrapper chain must trip a low cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 150_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = check_matches_with_cap_and_ticks(
            &chain,
            &chain_profile,
            Some(std::time::Instant::now()),
            0,
            None,
        )
        .expect_err("expired deadline on long wrapper chain");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-14 medium: a cached OneOf terminal does not rescan its
        // branches per Match. 100k enum branches + 10k Matches fit the
        // capped budget with the classification work charged once.
        let mut oneof = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "oneof-branches",
        )
        .expect("parse");
        let oneof_match = find_match(&oneof);
        let oneof_scrutinee = match oneof.get(oneof_match) {
            Some(Node::Match { scrutinee, .. }) => *scrutinee,
            _ => panic!("match"),
        };
        let mut branches = Vec::with_capacity(100_000);
        for _ in 0..100_000 {
            branches.push(oneof.add_node(Node::SchemaField {
                field: crate::ir::SchemaField::bare(ActiveType::Enum(vec!["m0".to_string()]), None),
            }));
        }
        let mut oneof_field = crate::ir::SchemaField::bare(ActiveType::OneOf, None);
        oneof_field.one_of = branches;
        let oneof_terminal = oneof.add_node(Node::SchemaField { field: oneof_field });
        let oneof_schema = oneof.schema.expect("schema");
        if let Some(Node::SchemaTable { fields, .. }) = oneof.get_mut(oneof_schema) {
            fields.insert("state".to_string(), oneof_terminal);
        }
        if let Some(Node::Match { arms, .. }) = oneof.get_mut(oneof_match) {
            arms[0].member = Some("m0".to_string());
        }
        let oneof_body = oneof.add_node(Node::Literal(Value::Int(0)));
        for _ in 0..10_000 {
            oneof.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: oneof_scrutinee,
                arms: vec![MatchArm {
                    member: Some("m0".to_string()),
                    body: oneof_body,
                    span: None,
                }],
            });
        }
        let oneof_profile = SecretProfile::analyze(&oneof);
        let oneof_plans = check_matches_with_cap(&oneof, &oneof_profile, None, 0, Some(500_000))
            .expect("100k OneOf branches + 10k Matches fit the capped budget");
        assert_eq!(oneof_plans.len(), 10_001);
        let error = check_matches_with_cap(&oneof, &oneof_profile, None, 0, Some(50_000))
            .expect_err("OneOf classification work trips a low cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 50_000,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-14 medium: root-registered footprint canonicalization
        // charges per arm edge and per wrapper hop, so many arms through
        // wrapper chains trip a low cap before the untracked work.
        let mut arm_fanout = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n",
            "arm-wrapper-fanout",
        )
        .expect("parse");
        let fanout_match = find_match(&arm_fanout);
        let fanout_lit = arm_fanout.add_node(Node::Literal(Value::Int(0)));
        let mut fanout_top = fanout_lit;
        for _ in 0..256 {
            fanout_top = arm_fanout.add_node(Node::Ref(fanout_top));
        }
        if let Some(Node::Match { arms, .. }) = arm_fanout.get_mut(fanout_match) {
            *arms = vec![
                MatchArm {
                    member: Some("idle".to_string()),
                    body: fanout_top,
                    span: None,
                };
                20_000
            ];
        }
        let arm_fanout_profile = SecretProfile::analyze(&arm_fanout);
        let error =
            check_matches_with_cap(&arm_fanout, &arm_fanout_profile, None, 0, Some(500_000))
                .expect_err("arm wrapper fan-out must fail a low cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500_000,
                    ..
                }
            ),
            "{error:?}"
        );

        // Direct root_registered_footprints tick accounting: ticks scale
        // with arm edges plus wrapper hops, not just the final closure.
        let mut footprint_ticks = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "root-footprint-ticks",
        )
        .expect("parse");
        let ticks_match = find_match(&footprint_ticks);
        let ticks_lit = footprint_ticks.add_node(Node::Literal(Value::Int(0)));
        let mut ticks_top = ticks_lit;
        for _ in 0..10 {
            ticks_top = footprint_ticks.add_node(Node::Ref(ticks_top));
        }
        if let Some(Node::Match { arms, .. }) = footprint_ticks.get_mut(ticks_match) {
            *arms = vec![
                MatchArm {
                    member: Some("idle".to_string()),
                    body: ticks_top,
                    span: None,
                };
                100
            ];
        }
        let mut tick_indexes = StaticMatchIndexes::new();
        tick_indexes.direct_paths = Some(HashMap::new());
        let mut work = StaticMatchWork::new(None, 0);
        let (_direct, _closures) =
            root_registered_footprints(&footprint_ticks, ticks_match, &mut tick_indexes, &mut work)
                .expect("root footprints");
        assert!(
            work.ticks >= 100 * 10,
            "arm edges and wrapper hops must be ticked: {}",
            work.ticks
        );

        // Round-15 high: overlap charges path bytes and comparison scans,
        // so a long key with many index prefixes fails closed promptly.
        let huge_key = "h".repeat(100_000);
        let mut huge_write = String::with_capacity(huge_key.len() + 10_000 * 3);
        huge_write.push_str(&huge_key);
        for _ in 0..10_000 {
            huge_write.push_str("[0]");
        }
        let huge_footprint = vec![format!("{huge_key}.field")];
        let overlap_probe = crate::parse("x = 1\n", "overlap-probe").expect("parse");
        let probe_node = overlap_probe.root.unwrap_or(NodeId(0));
        let mut overlap_work = StaticMatchWork::new(None, 0);
        overlap_work.tick_limit = 500;
        let error = overlap(
            &overlap_probe,
            probe_node,
            std::slice::from_ref(&huge_write),
            &huge_footprint,
            &mut overlap_work,
        )
        .expect_err("long-key overlap must trip a low tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut expired_overlap = StaticMatchWork::new(Some(std::time::Instant::now()), 0);
        let error = overlap(
            &overlap_probe,
            probe_node,
            std::slice::from_ref(&huge_write),
            &huge_footprint,
            &mut expired_overlap,
        )
        .expect_err("expired overlap deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-15 high: a long profile key whose value is a deep wrapper
        // chain charges path bytes before cloning and bounds the seen map.
        let mut profile_chain = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n",
            "profile-long-key-chain",
        )
        .expect("parse");
        let profile_chain_profile = SecretProfile::analyze(&profile_chain);
        let profile_table = profile_chain.profiles.get("p").copied().expect("profile");
        let chain_lit = profile_chain.add_node(Node::Literal(Value::Int(1)));
        let mut chain_top = chain_lit;
        for _ in 0..1_000 {
            chain_top = profile_chain.add_node(Node::Ref(chain_top));
        }
        let huge_profile_key = "k".repeat(100_000);
        if let Some(Node::Table { fields }) = profile_chain.get_mut(profile_table) {
            fields.insert(huge_profile_key, chain_top);
        }
        let error =
            check_matches_with_cap(&profile_chain, &profile_chain_profile, None, 0, Some(1_500))
                .expect_err("long profile key with deep wrapper chain must trip the cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 1_500,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-15 high: check-site footprint keys `seen` by owner
        // presence, not by cloning the multi-MB owner string per node;
        // long owner joins charge their bytes before allocation.
        let mut owner_module = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "owner-footprint-bytes",
        )
        .expect("parse");
        let owner_match = find_match(&owner_module);
        let owner_ident = owner_module.add_node(Node::Ident("tls".to_string()));
        if let Some(Node::Match { arms, .. }) = owner_module.get_mut(owner_match) {
            *arms = vec![
                MatchArm {
                    member: Some("idle".to_string()),
                    body: owner_ident,
                    span: None,
                };
                1_000
            ];
        }
        let huge_owner = "o".repeat(100_000);
        let owner_keys: HashSet<String> = std::iter::once("tls".to_string()).collect();
        let mut owner_work = StaticMatchWork::new(None, 0);
        owner_work.tick_limit = 5_000;
        let mut owner_indexes = StaticMatchIndexes::new();
        let error = check_footprint(
            &owner_module,
            owner_match,
            &["state".to_string()],
            &FootprintCtx {
                owner: Some(&huge_owner),
                contract_keys: &owner_keys,
            },
            &mut owner_indexes,
            &mut owner_work,
        )
        .expect_err("huge owner footprint must trip the byte cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 5_000,
                    ..
                }
            ),
            "{error:?}"
        );

        // Parsed long contract owner key + large arm expression.
        let parsed_owner_key = "p".repeat(20_000);
        let parsed_owner_source = format!(
            "schema = {{ {parsed_owner_key} = Table {{ state = Enum(\"idle\"), tls = Bool, contract = Table {{ tls = Bool, check {{ c = match {parsed_owner_key}.state {{ \"idle\" => tls }} }} }} }} }}\n{parsed_owner_key} = {{ state = \"idle\", tls = true }}\nprofile \"p\" {{ unrelated = 1 }}\n"
        );
        let mut parsed_owner =
            crate::parse(&parsed_owner_source, "parsed-long-owner").expect("parse");
        let parsed_owner_match = find_match(&parsed_owner);
        let parsed_ident = parsed_owner.add_node(Node::Ident("tls".to_string()));
        if let Some(Node::Match { arms, .. }) = parsed_owner.get_mut(parsed_owner_match) {
            *arms = vec![
                MatchArm {
                    member: Some("idle".to_string()),
                    body: parsed_ident,
                    span: None,
                };
                1_000
            ];
        }
        let parsed_owner_profile = SecretProfile::analyze(&parsed_owner);
        let error =
            check_matches_with_cap(&parsed_owner, &parsed_owner_profile, None, 0, Some(5_000))
                .expect_err("parsed long owner + large arm expression must trip the cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 5_000,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-15 medium: shared-contract diamond DAG. Owner dedup is
        // O(1) per path, insertions are ticked, and low/expired budgets
        // fail closed instead of scanning owners quadratically.
        let mut diamond = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n",
            "contract-owner-diamond",
        )
        .expect("parse");
        let contract_schema = diamond.add_node(Node::SchemaTable {
            fields: Default::default(),
            closed: false,
            meta: Default::default(),
            contracts: Vec::new(),
        });
        let mut dag_node = diamond.add_node(Node::SchemaTable {
            fields: Default::default(),
            closed: false,
            meta: Default::default(),
            contracts: vec![crate::ir::Contract {
                schema: contract_schema,
                span: None,
            }],
        });
        for _ in 0..15 {
            let mut fields = indexmap::IndexMap::new();
            fields.insert("l".to_string(), dag_node);
            fields.insert("r".to_string(), dag_node);
            dag_node = diamond.add_node(Node::SchemaTable {
                fields,
                closed: false,
                meta: Default::default(),
                contracts: Vec::new(),
            });
        }
        let diamond_schema = diamond.schema.expect("schema");
        if let Some(Node::SchemaTable { fields, .. }) = diamond.get_mut(diamond_schema) {
            fields.insert("dag".to_string(), dag_node);
        }
        let mut owner_work = StaticMatchWork::new(None, 0);
        let (owners, truncated) = crate::eval::demand::contract_owning_paths_budgeted(
            &diamond,
            100_000,
            |node, amount| owner_work.charge_work(&diamond, node, amount),
        )
        .expect("diamond owner walk");
        assert!(!truncated);
        let owner_count: usize = owners.values().map(Vec::len).sum();
        assert_eq!(owner_count, 32_768);
        assert!(
            owner_work.ticks >= owner_count as u64,
            "distinct owner insertions must be charged: {} vs {owner_count}",
            owner_work.ticks
        );
        let mut diamond_low = StaticMatchWork::new(None, 0);
        diamond_low.tick_limit = 500;
        let error = crate::eval::demand::contract_owning_paths_budgeted(
            &diamond,
            100_000,
            |node, amount| diamond_low.charge_work(&diamond, node, amount),
        )
        .expect_err("diamond owner walk low cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut diamond_wall = StaticMatchWork::new(Some(std::time::Instant::now()), 0);
        let error = crate::eval::demand::contract_owning_paths_budgeted(
            &diamond,
            100_000,
            |node, amount| diamond_wall.charge_work(&diamond, node, amount),
        )
        .expect_err("diamond owner walk expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-15 high: runtime secret guard is O(1) per Match through
        // the cached plan (no OneOf branch rescan / wrapper deref per
        // Match). 100k OneOf branches + 10k Matches evaluate within a
        // small wall budget.
        let mut oneof_eval = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "oneof-runtime-guard",
        )
        .expect("parse");
        let eval_match = find_match(&oneof_eval);
        let eval_scrutinee = match oneof_eval.get(eval_match) {
            Some(Node::Match { scrutinee, .. }) => *scrutinee,
            _ => panic!("match"),
        };
        let mut eval_branches = Vec::with_capacity(100_000);
        for _ in 0..100_000 {
            eval_branches.push(oneof_eval.add_node(Node::SchemaField {
                field: crate::ir::SchemaField::bare(ActiveType::Enum(vec!["m0".to_string()]), None),
            }));
        }
        let mut eval_field = crate::ir::SchemaField::bare(ActiveType::OneOf, None);
        eval_field.one_of = eval_branches;
        let eval_terminal = oneof_eval.add_node(Node::SchemaField { field: eval_field });
        let eval_schema = oneof_eval.schema.expect("schema");
        if let Some(Node::SchemaTable { fields, .. }) = oneof_eval.get_mut(eval_schema) {
            fields.insert("state".to_string(), eval_terminal);
        }
        if let Some(Node::Match { arms, .. }) = oneof_eval.get_mut(eval_match) {
            arms[0].member = Some("m0".to_string());
        }
        let eval_root = oneof_eval.root.expect("root");
        let old_state = match oneof_eval.get(eval_root) {
            Some(Node::Table { fields }) => *fields.get("state").expect("state"),
            _ => panic!("root"),
        };
        if let Some(Node::Literal(value)) = oneof_eval.get_mut(old_state) {
            *value = Value::String("m0".to_string());
        }
        let eval_body = oneof_eval.add_node(Node::Literal(Value::Int(0)));
        for index in 0..10_000 {
            let node = oneof_eval.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: eval_scrutinee,
                arms: vec![MatchArm {
                    member: Some("m0".to_string()),
                    body: eval_body,
                    span: None,
                }],
            });
            oneof_eval.add_edge(eval_body, node);
            oneof_eval.add_edge(eval_scrutinee, node);
            oneof_eval.add_edge(node, eval_root);
            if let Some(Node::Table { fields }) = oneof_eval.get_mut(eval_root) {
                fields.insert(format!("m{index}"), node);
            }
        }
        let mut eval_engine = crate::Engine::hermetic();
        eval_engine.budget.max_wall_ms = 5_000;
        eval_engine.budget.max_nodes = 1_000_000;
        let (eval_value, eval_diags) = eval_engine
            .evaluate(&oneof_eval)
            .expect("100k OneOf + 10k Matches evaluates within the wall budget");
        assert!(eval_diags.is_empty(), "{eval_diags:?}");
        assert_eq!(crate::convert::value_to_json(&eval_value)["code"], 0);

        // Round-16 high: shared-node short alias fan-out in a check
        // footprint. 10k aliases x 1k arms would be 10M unticketed path
        // copies/inserts before; metered hops + per-path ticks fail a
        // 100k cap and an expired deadline promptly.
        let alias_base = "schema = { state = Enum(\"idle\"), alias = Bool, check { c = match state { \"idle\" => alias } } }\nstate = \"idle\"\nalias = true\nprofile \"p\" { unrelated = 1 }\n";
        let mut alias_fanout = crate::parse(alias_base, "check-alias-fanout").expect("parse");
        let alias_match = find_match(&alias_fanout);
        let alias_root = alias_fanout.root.expect("root");
        let alias_node = match alias_fanout.get(alias_root) {
            Some(Node::Table { fields }) => *fields.get("alias").expect("alias"),
            _ => panic!("root"),
        };
        let alias_ref = alias_fanout.add_node(Node::Ref(alias_node));
        if let Some(Node::Match { arms, .. }) = alias_fanout.get_mut(alias_match) {
            *arms = vec![
                MatchArm {
                    member: Some("idle".to_string()),
                    body: alias_ref,
                    span: None,
                };
                1_000
            ];
        }
        if let Some(Node::Table { fields }) = alias_fanout.get_mut(alias_root) {
            for index in 0..10_000usize {
                fields.insert(format!("a{index}"), alias_node);
            }
        }
        let alias_profile = SecretProfile::analyze(&alias_fanout);
        let error = check_matches_with_cap(&alias_fanout, &alias_profile, None, 0, Some(100_000))
            .expect_err("shared alias fan-out must trip the cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 100_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = check_matches_with_cap_and_ticks(
            &alias_fanout,
            &alias_profile,
            Some(std::time::Instant::now()),
            0,
            None,
        )
        .expect_err("shared alias fan-out must observe expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-16 high: check_sites shares long owner paths and key sets
        // per contract via Arc, charges bytes once, and caps retained
        // bytes. 5k rules under a 20k owner key stay bounded and cheap.
        let long_owner_key = "c".repeat(20_000);
        let long_owner_source = format!(
            "schema = {{ {long_owner_key} = Table {{ state = Enum(\"idle\"), tls = Bool, contract = Table {{ tls = Bool, check {{ c = tls }} }} }} }}\n{long_owner_key} = {{ state = \"idle\", tls = true }}\nprofile \"p\" {{ unrelated = 1 }}\n"
        );
        let mut site_module = crate::parse(&long_owner_source, "long-owner-rules").expect("parse");
        let contract_key = site_module
            .schema_checks
            .keys()
            .next()
            .copied()
            .expect("contract check key");
        let template_rule = site_module.schema_checks[&contract_key][0].clone();
        site_module
            .schema_checks
            .insert(contract_key, vec![template_rule; 5_000]);
        let mut owner_walk = StaticMatchWork::new(None, 0);
        let (site_owners, owners_truncated) = crate::eval::demand::contract_owning_paths_budgeted(
            &site_module,
            MAX_STATIC_PATH_ENTRIES,
            |node, amount| owner_walk.charge_work(&site_module, node, amount),
        )
        .expect("owner walk for check_sites");
        assert!(!owners_truncated);
        let mut site_work = StaticMatchWork::new(None, 0);
        let sites = check_sites(&site_module, &site_owners, &mut site_work).expect("check sites");
        assert_eq!(sites.len(), 5_000);
        assert!(
            Arc::ptr_eq(&sites[0].owners, &sites[1].owners),
            "same contract shares one owner Arc"
        );
        assert!(
            site_work.ticks < 10_000,
            "owner/key charged once, not per rule: {}",
            site_work.ticks
        );
        let mut site_low = StaticMatchWork::new(None, 0);
        site_low.tick_limit = 500;
        let error = check_sites(&site_module, &site_owners, &mut site_low)
            .expect_err("check_sites low cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut site_expired = StaticMatchWork::new(Some(std::time::Instant::now()), 0);
        let error = check_sites(&site_module, &site_owners, &mut site_expired)
            .expect_err("check_sites expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-16 high: long-key shared-contract diamond. Owner path
        // copies are byte-charged before allocation and capped; low cap
        // and expired deadline fail closed without allocating GBs.
        let long_key_l = "l".repeat(1024);
        let long_key_r = "r".repeat(1024);
        let mut long_diamond = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = true } }\nstate = \"idle\"\n",
            "long-contract-diamond",
        )
        .expect("parse");
        let long_contract = long_diamond.add_node(Node::SchemaTable {
            fields: Default::default(),
            closed: false,
            meta: Default::default(),
            contracts: Vec::new(),
        });
        let mut long_node = long_diamond.add_node(Node::SchemaTable {
            fields: Default::default(),
            closed: false,
            meta: Default::default(),
            contracts: vec![crate::ir::Contract {
                schema: long_contract,
                span: None,
            }],
        });
        for _ in 0..15 {
            let mut fields = indexmap::IndexMap::new();
            fields.insert(long_key_l.clone(), long_node);
            fields.insert(long_key_r.clone(), long_node);
            long_node = long_diamond.add_node(Node::SchemaTable {
                fields,
                closed: false,
                meta: Default::default(),
                contracts: Vec::new(),
            });
        }
        let long_schema_root = long_diamond.schema.expect("schema");
        if let Some(Node::SchemaTable { fields, .. }) = long_diamond.get_mut(long_schema_root) {
            fields.insert("dag".to_string(), long_node);
        }
        let mut long_work = StaticMatchWork::new(None, 0);
        long_work.tick_limit = 20_000;
        let error = crate::eval::demand::contract_owning_paths_budgeted(
            &long_diamond,
            65_536,
            |node, amount| long_work.charge_work(&long_diamond, node, amount),
        )
        .expect_err("long-key diamond owner walk must trip byte cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 20_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut long_expired = StaticMatchWork::new(Some(std::time::Instant::now()), 0);
        let error = crate::eval::demand::contract_owning_paths_budgeted(
            &long_diamond,
            65_536,
            |node, amount| long_expired.charge_work(&long_diamond, node, amount),
        )
        .expect_err("long-key diamond owner walk must observe expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-16 high: demand-cone owner walk is skipped with no check
        // rules and budgeted with checks; low cap/expired deadline and
        // evaluate_demanded fail closed promptly.
        let no_check_module = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "no-check-cone",
        )
        .expect("parse");
        let no_check_cone =
            crate::eval::demand::cone_closure_budgeted(&no_check_module, "state", None, 0, 50_000)
                .expect("no-check cone resolves")
                .expect("state cone");
        assert!(no_check_cone.contains(no_check_module.root.expect("root")));
        let error =
            crate::eval::demand::cone_closure_budgeted(&long_diamond, "state", None, 0, 20_000)
                .expect_err("long diamond cone must trip low tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 20_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = crate::eval::demand::cone_closure_budgeted(
            &long_diamond,
            "state",
            Some(std::time::Instant::now()),
            0,
            1_000_000,
        )
        .expect_err("long diamond cone must observe expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut cone_engine = crate::Engine::hermetic();
        cone_engine.budget.max_wall_ms = 1;
        let error = cone_engine
            .evaluate_demanded(&long_diamond, &crate::Demand::Cone("state".to_string()))
            .expect_err("evaluate_demanded long diamond must fail closed");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes | crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        let plain_cone = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "plain-cone",
        )
        .expect("parse");
        let outcome = crate::Engine::hermetic()
            .evaluate_demanded(&plain_cone, &crate::Demand::Cone("state".to_string()))
            .expect("plain cone evaluates");
        assert!(matches!(
            &outcome.value,
            Value::Table(map) if map.contains_key("state")
        ));

        // Round-16 medium: Ref arms to a non-path binding use the
        // one-time inverse binding map; 5k bindings x 5k arms fail a
        // low cap rather than scanning bindings unticketed per arm.
        let mut binding_arms = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => true } } }\nstate = \"idle\"\nprofile \"p\" { unrelated = 1 }\n",
            "binding-arm-fanout",
        )
        .expect("parse");
        let binding_match = find_match(&binding_arms);
        let binding_target = binding_arms.add_node(Node::Literal(Value::Bool(true)));
        for index in 0..5_000usize {
            binding_arms
                .bindings
                .insert(format!("b{index:05}"), binding_target);
        }
        let binding_ref = binding_arms.add_node(Node::Ref(binding_target));
        if let Some(Node::Match { arms, .. }) = binding_arms.get_mut(binding_match) {
            *arms = vec![
                MatchArm {
                    member: Some("idle".to_string()),
                    body: binding_ref,
                    span: None,
                };
                5_000
            ];
        }
        let binding_profile = SecretProfile::analyze(&binding_arms);
        let error = check_matches_with_cap(&binding_arms, &binding_profile, None, 0, Some(22_000))
            .expect_err("binding-arm fan-out must trip the cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 22_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = check_matches_with_cap_and_ticks(
            &binding_arms,
            &binding_profile,
            Some(std::time::Instant::now()),
            0,
            None,
        )
        .expect_err("binding-arm fan-out must observe expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-16 low: plan-less nested OneOf Secret is recognized.
        let mut nested_oneof = crate::parse(
            "schema = { state = Enum(\"a\") }\nstate = \"a\"\n",
            "nested-oneof-secret",
        )
        .expect("parse");
        let enum_a = nested_oneof.add_node(Node::SchemaField {
            field: crate::ir::SchemaField::bare(ActiveType::Enum(vec!["a".to_string()]), None),
        });
        let secret_branch = nested_oneof.add_node(Node::SchemaField {
            field: crate::ir::SchemaField::bare(ActiveType::Secret, None),
        });
        let mut inner_field = crate::ir::SchemaField::bare(ActiveType::OneOf, None);
        inner_field.one_of = vec![enum_a, secret_branch];
        let inner = nested_oneof.add_node(Node::SchemaField { field: inner_field });
        let mut outer_field = crate::ir::SchemaField::bare(ActiveType::OneOf, None);
        outer_field.one_of = vec![inner];
        let outer = nested_oneof.add_node(Node::SchemaField { field: outer_field });
        let nested_schema = nested_oneof.schema.expect("schema");
        if let Some(Node::SchemaTable { fields, .. }) = nested_oneof.get_mut(nested_schema) {
            fields.insert("state".to_string(), outer);
        }
        let nested_profile = SecretProfile::analyze(&nested_oneof);
        assert!(
            scrutinee_is_secret(
                &nested_profile,
                &nested_oneof,
                None,
                nested_oneof.root,
                nested_oneof.schema,
                &["state".to_string()],
                "state",
                Some(&Value::String("a".to_string())),
            ),
            "nested OneOf Secret branch must be recognized plan-less"
        );

        // Round-16 low: doc profile with many Match result paths uses
        // the prefix-set boundary lookup (allocation-free for dotted
        // paths), not a linear scan per path query.
        let mut many_results = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\na = secret(\"hunter2\")\n",
            "many-match-result-paths",
        )
        .expect("parse");
        let result_root = many_results.root.expect("root");
        let result_body =
            many_results.add_node(Node::Literal(Value::String("hunter2".to_string())));
        let result_scrutinee = many_results.add_node(Node::Ref(result_root));
        for index in 0..5_000usize {
            let node = many_results.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: result_scrutinee,
                arms: vec![MatchArm {
                    member: Some("idle".to_string()),
                    body: result_body,
                    span: None,
                }],
            });
            if let Some(Node::Table { fields }) = many_results.get_mut(result_root) {
                fields.insert(format!("m{index}"), node);
            }
        }
        let mut result_profile = SecretProfile::analyze(&many_results);
        result_profile.mark_match_results_conservative(&many_results);
        let long_dotted = (0..4_000).map(|_| "segment").collect::<Vec<_>>().join(".");
        assert!(!result_profile.path_is_secret(&long_dotted));
        assert!(result_profile.path_is_secret("m0"));
        assert!(result_profile.path_is_secret("m4999.child"));
    }

    #[test]
    fn round17_hardening_unit() {
        let find_match = |module: &Module| -> NodeId {
            module
                .arena
                .iter()
                .enumerate()
                .find_map(|(index, node)| {
                    matches!(node, Node::Match { .. }).then_some(NodeId(index as u32))
                })
                .expect("match node")
        };

        // Round-17 high: cone closure meters include_schema_inputs and
        // all path copies; no-check long-key diamond low cap/expired
        // deadline fail closed without huge allocations.
        let long_l = "l".repeat(1024);
        let long_r = "r".repeat(1024);
        let build_long_diamond = |with_check: bool, levels: usize| -> Module {
            let source = if with_check {
                "schema = { state = Enum(\"idle\"), check { c = true } }\nstate = \"idle\"\n"
            } else {
                "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n"
            };
            let mut module = crate::parse(source, "cone-long-diamond").expect("parse");
            let contract_schema = module.add_node(Node::SchemaTable {
                fields: Default::default(),
                closed: false,
                meta: Default::default(),
                contracts: Vec::new(),
            });
            let mut node = module.add_node(Node::SchemaTable {
                fields: Default::default(),
                closed: false,
                meta: Default::default(),
                contracts: vec![crate::ir::Contract {
                    schema: contract_schema,
                    span: None,
                }],
            });
            for _ in 0..levels {
                let mut fields = indexmap::IndexMap::new();
                fields.insert(long_l.clone(), node);
                fields.insert(long_r.clone(), node);
                node = module.add_node(Node::SchemaTable {
                    fields,
                    closed: false,
                    meta: Default::default(),
                    contracts: Vec::new(),
                });
            }
            let schema_root = module.schema.expect("schema");
            if let Some(Node::SchemaTable { fields, .. }) = module.get_mut(schema_root) {
                fields.insert("dag".to_string(), node);
            }
            module
        };
        let no_check_long = build_long_diamond(false, 15);
        let error =
            crate::eval::demand::cone_closure_budgeted(&no_check_long, "state", None, 0, 20_000)
                .expect_err("no-check long diamond cone must trip byte/tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 20_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = crate::eval::demand::cone_closure_budgeted(
            &no_check_long,
            "state",
            Some(std::time::Instant::now()),
            0,
            1_000_000,
        )
        .expect_err("no-check long diamond cone must observe expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        let byte_cap_diamond = build_long_diamond(false, 10);
        let error = crate::eval::demand::cone_closure_budgeted(
            &byte_cap_diamond,
            "state",
            None,
            0,
            1_000_000_000,
        )
        .expect_err("long diamond cone must fail closed at the path byte cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    ..
                }
            ),
            "{error:?}"
        );

        // Cyclic schema walk fails closed.
        let mut cyclic_schema = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "cyclic-schema-cone",
        )
        .expect("parse");
        let cyclic_schema_root = cyclic_schema.schema.expect("schema");
        if let Some(Node::SchemaTable { fields, .. }) = cyclic_schema.get_mut(cyclic_schema_root) {
            fields.insert("loop".to_string(), cyclic_schema_root);
        }
        let error =
            crate::eval::demand::cone_closure_budgeted(&cyclic_schema, "state", None, 0, 50_000)
                .expect_err("cyclic schema closure must fail closed");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 50_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut cyclic_engine = crate::Engine::hermetic();
        cyclic_engine.budget.max_wall_ms = 50;
        let error = cyclic_engine
            .evaluate(&cyclic_schema)
            .expect_err("cyclic schema evaluation must fail closed instead of looping");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    ..
                }
            ),
            "{error:?}"
        );

        // Many rules sharing a large predicate DAG charge footprint work.
        let mut many_rules = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = true } }\nstate = \"idle\"\n",
            "cone-many-rules-dag",
        )
        .expect("parse");
        let rule_template = many_rules
            .schema_checks
            .values()
            .next()
            .and_then(|rules| rules.first())
            .cloned()
            .expect("template rule");
        let leaf_rhs = many_rules.add_node(Node::Literal(Value::Int(1)));
        let mut chain = leaf_rhs;
        for _ in 0..3_000 {
            chain = many_rules.add_node(Node::Binary {
                op: crate::ir::BinOp::Eq,
                lhs: chain,
                rhs: leaf_rhs,
            });
        }
        let mut rule = rule_template;
        rule.expr = chain;
        let many_schema = many_rules.schema.expect("schema");
        many_rules
            .schema_checks
            .insert(many_schema, vec![rule; 500]);
        let error =
            crate::eval::demand::cone_closure_budgeted(&many_rules, "state", None, 0, 2_000)
                .expect_err("many-rule shared predicate DAG must trip low cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 2_000,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-17 high: validation shares cached paths/profile/redactor
        // per shared contract over many owner tables.
        let mut shared_contract = crate::parse(
            "schema = { seed = Table { tls = Bool, contract = Table { tls = Bool, check { c = tls } } } }\nseed = { tls = true }\n",
            "shared-contract-owners",
        )
        .expect("parse");
        let shared_schema_root = shared_contract.schema.expect("schema");
        let seed_schema = match shared_contract.get(shared_schema_root) {
            Some(Node::SchemaTable { fields, .. }) => fields["seed"],
            _ => panic!("schema root"),
        };
        let contract_schema = match shared_contract.get(seed_schema) {
            Some(Node::SchemaTable { contracts, .. }) => contracts[0].schema,
            _ => panic!("seed schema"),
        };
        let bool_field = shared_contract.add_node(Node::SchemaField {
            field: crate::ir::SchemaField::bare(ActiveType::Bool, None),
        });
        let owner_schema = shared_contract.add_node(Node::SchemaTable {
            fields: indexmap::IndexMap::from_iter([("tls".to_string(), bool_field)]),
            closed: false,
            meta: Default::default(),
            contracts: vec![crate::ir::Contract {
                schema: contract_schema,
                span: None,
            }],
        });
        let true_lit = shared_contract.add_node(Node::Literal(Value::Bool(true)));
        let owner_value = shared_contract.add_node(Node::Table {
            fields: indexmap::IndexMap::from_iter([("tls".to_string(), true_lit)]),
        });
        let shared_root_value = shared_contract.root.expect("root");
        shared_contract.add_edge(owner_value, shared_root_value);
        let owner_count = 10_000usize;
        for index in 0..owner_count {
            let key = format!("o{index}");
            if let Some(Node::SchemaTable { fields, .. }) =
                shared_contract.get_mut(shared_schema_root)
            {
                fields.insert(key.clone(), owner_schema);
            }
            if let Some(Node::Table { fields }) = shared_contract.get_mut(shared_root_value) {
                fields.insert(key, owner_value);
            }
        }
        let mut owner_engine = crate::Engine::hermetic();
        owner_engine.budget.max_wall_ms = 1;
        owner_engine.budget.max_value_size = 100_000_000;
        owner_engine.budget.max_total_value_size = 1_000_000_000;
        owner_engine.budget.max_keys = 1_000_000;
        owner_engine.budget.max_nodes = 1_000_000;
        let error = owner_engine
            .evaluate(&shared_contract)
            .expect_err("shared contract over many owners must hit wall budget");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-17 high: long shared table DAG in the document walk is
        // byte-charged and capped in walk_paths; cyclic tables truncate
        // or fail closed instead of allocating GBs.
        let base_doc = "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n";
        let mut walk_doc = crate::parse(base_doc, "long-table-dag").expect("parse");
        let walk_profile = SecretProfile::analyze(&walk_doc);
        let walk_root = walk_doc.root.expect("root");
        let dag_leaf = walk_doc.add_node(Node::Literal(Value::Int(1)));
        let dag_key_l = "l".repeat(1024);
        let dag_key_r = "r".repeat(1024);
        let mut table_node = dag_leaf;
        for _ in 0..15 {
            let mut fields = indexmap::IndexMap::new();
            fields.insert(dag_key_l.clone(), table_node);
            fields.insert(dag_key_r.clone(), table_node);
            table_node = walk_doc.add_node(Node::Table { fields });
        }
        if let Some(Node::Table { fields }) = walk_doc.get_mut(walk_root) {
            fields.insert("dag".to_string(), table_node);
        }
        let mut walk_work = StaticMatchWork::new(None, 0);
        walk_work.tick_limit = 20_000;
        let error =
            transform_root_paths(&walk_doc, &walk_work, crate::secret::WalkLimits::default())
                .expect_err("long table DAG walk must trip byte/tick cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 20_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut high_walk_work = StaticMatchWork::new(None, 0);
        high_walk_work.tick_limit = 1_000_000_000;
        let truncated = transform_root_paths(
            &walk_doc,
            &high_walk_work,
            crate::secret::WalkLimits::default(),
        )
        .expect("byte cap truncates conservatively");
        assert!(
            truncated.is_none(),
            "long table DAG walk must not produce a path map past the byte cap"
        );
        let expired_work = StaticMatchWork::new(Some(std::time::Instant::now()), 0);
        let error = transform_root_paths(
            &walk_doc,
            &expired_work,
            crate::secret::WalkLimits::default(),
        )
        .expect_err("long table DAG walk must observe an expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = check_matches_with_cap_and_ticks(
            &walk_doc,
            &walk_profile,
            Some(std::time::Instant::now()),
            0,
            None,
        )
        .expect_err("long table DAG check must observe an expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = check_matches_with_cap(&walk_doc, &walk_profile, None, 0, Some(20_000))
            .expect_err("long table DAG check must fail closed");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 20_000,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut cyclic_table = crate::parse(base_doc, "long-cyclic-table").expect("parse");
        let cyclic_profile = SecretProfile::analyze(&cyclic_table);
        let cyclic_table_root = cyclic_table.root.expect("root");
        if let Some(Node::Table { fields }) = cyclic_table.get_mut(cyclic_table_root) {
            fields.insert("self".to_string(), cyclic_table_root);
        }
        let error = check_matches_with_cap(&cyclic_table, &cyclic_profile, None, 0, Some(500))
            .expect_err("cyclic table check must fail closed");
        assert!(
            error.code() == "E055" || error.code() == "X001",
            "{error:?}"
        );

        // Round-17 medium: all document paths are retained for shared
        // aliases; both Cone("a") and Cone("b") include the shared table
        // and leaf. Cyclic root paths fail closed.
        let mut aliased = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "cone-shared-aliases",
        )
        .expect("parse");
        let aliased_root = aliased.root.expect("root");
        let aliased_leaf = aliased.add_node(Node::Literal(Value::Int(7)));
        let shared_table = aliased.add_node(Node::Table {
            fields: indexmap::IndexMap::from_iter([("x".to_string(), aliased_leaf)]),
        });
        aliased.add_edge(aliased_leaf, shared_table);
        aliased.add_edge(shared_table, aliased_root);
        if let Some(Node::Table { fields }) = aliased.get_mut(aliased_root) {
            fields.insert("a".to_string(), shared_table);
            fields.insert("b".to_string(), shared_table);
        }
        for alias in ["a", "b"] {
            let closure =
                crate::eval::demand::cone_closure_budgeted(&aliased, alias, None, 0, 100_000)
                    .expect("alias cone")
                    .expect("cone exists");
            assert!(closure.contains(shared_table), "{alias}: shared table");
            assert!(closure.contains(aliased_leaf), "{alias}: shared leaf");
            let outcome = crate::Engine::hermetic()
                .evaluate_demanded(&aliased, &crate::Demand::Cone(alias.to_string()))
                .expect("alias cone evaluates");
            match &outcome.value {
                Value::Table(map) => match map.get(alias) {
                    Some(Value::Table(inner)) => match inner.get("x") {
                        Some(Value::Int(7)) => {}
                        other => panic!("{alias}: unexpected x value: {other:?}"),
                    },
                    other => panic!("{alias}: missing projected alias table: {other:?}"),
                },
                other => panic!("{alias}: root is not a table: {other:?}"),
            }
        }
        let mut cyclic_cone = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "cone-cyclic-root",
        )
        .expect("parse");
        let cyclic_cone_root = cyclic_cone.root.expect("root");
        if let Some(Node::Table { fields }) = cyclic_cone.get_mut(cyclic_cone_root) {
            fields.insert("self".to_string(), cyclic_cone_root);
        }
        let error =
            crate::eval::demand::cone_closure_budgeted(&cyclic_cone, "state", None, 0, 50_000)
                .expect_err("cyclic root cone must fail closed");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 50_000,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-17 medium: structural secret checks are iterative and
        // the Match runtime guard skips composites (message 12).
        let mut deep = Value::Null;
        for _ in 0..20_000 {
            deep = Value::Array(vec![deep]);
        }
        assert!(!crate::eval::value_has_secret(&deep));
        std::mem::forget(deep);
        let mut huge_composite = indexmap::IndexMap::new();
        for index in 0..50_000 {
            huge_composite.insert(format!("k{index}"), Value::Int(1));
        }
        huge_composite.insert(
            "secret".to_string(),
            Value::Secret(zeroize::Zeroizing::new("hidden".to_string())),
        );
        let huge_value = Value::Table(huge_composite);
        assert!(!runtime_secret_value(&huge_value));

        // Round-17 low: failing cone cost model is an explicit failure,
        // never a silent All model.
        let long_checked = build_long_diamond(true, 15);
        let cost_profile = SecretProfile::analyze(&long_checked);
        let cost_model = crate::eval::cost::cost_model(
            &long_checked,
            &crate::eval::Budget::default(),
            &crate::Demand::Cone("state".to_string()),
            &cost_profile,
        );
        assert_eq!(cost_model.demand.as_deref(), Some("state"));
        assert!(
            cost_model.fallback_reason.is_some(),
            "cone budget failure must be explicit"
        );
        assert_eq!(cost_model.scope_nodes, 0);

        // Round-17 low: inverse binding map is charged before sorting /
        // comparisons; an expired deadline fails on the first binding.
        let mut binding_names = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => true } } }\nstate = \"idle\"\n",
            "long-binding-names",
        )
        .expect("parse");
        let binding_match = find_match(&binding_names);
        let binding_target = binding_names.add_node(Node::Literal(Value::Bool(true)));
        let long_name = "b".repeat(500);
        for index in 0..2_000 {
            binding_names
                .bindings
                .insert(format!("{long_name}{index:05}"), binding_target);
        }
        let binding_ref = binding_names.add_node(Node::Ref(binding_target));
        if let Some(Node::Match { arms, .. }) = binding_names.get_mut(binding_match) {
            *arms = vec![
                MatchArm {
                    member: Some("idle".to_string()),
                    body: binding_ref,
                    span: None,
                };
                2_000
            ];
        }
        let mut binding_work = StaticMatchWork::new(Some(std::time::Instant::now()), 0);
        let mut binding_indexes = StaticMatchIndexes::new();
        let mut binding_only_work = StaticMatchWork::new(Some(std::time::Instant::now()), 0);
        let mut binding_only_indexes = StaticMatchIndexes::new();
        let error = binding_only_indexes
            .ensure_binding_targets(&binding_names, &mut binding_only_work)
            .expect_err("binding target map must observe expired deadline before scanning");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        let empty_keys = HashSet::new();
        let error = check_footprint(
            &binding_names,
            binding_match,
            &["state".to_string()],
            &FootprintCtx {
                owner: None,
                contract_keys: &empty_keys,
            },
            &mut binding_indexes,
            &mut binding_work,
        )
        .expect_err("long-name binding map must observe expired deadline promptly");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-17 low: host-built long Match path segments are bounded
        // and byte-charged before any join/redaction/lookup.
        let mut long_path = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "long-match-path",
        )
        .expect("parse");
        let long_match = find_match(&long_path);
        let long_segment = "x".repeat(500_000);
        if let Some(Node::Match { path, .. }) = long_path.get_mut(long_match) {
            *path = vec![long_segment];
        }
        let long_path_profile = SecretProfile::analyze(&long_path);
        let error = check_matches_with_cap(&long_path, &long_path_profile, None, 0, Some(500))
            .expect_err("long Match path must trip low cap before cloning");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 500,
                    ..
                }
            ),
            "{error:?}"
        );
        let error = check_matches_with_cap_and_ticks(
            &long_path,
            &long_path_profile,
            Some(std::time::Instant::now()),
            0,
            None,
        )
        .expect_err("long Match path must observe expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut over_cap_path = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
            "over-cap-match-path",
        )
        .expect("parse");
        let over_match = find_match(&over_cap_path);
        let huge_segment = "y".repeat(1_100_000);
        if let Some(Node::Match { path, .. }) = over_cap_path.get_mut(over_match) {
            *path = vec![huge_segment];
        }
        let over_profile = SecretProfile::analyze(&over_cap_path);
        let error = check_matches_with_cap(&over_cap_path, &over_profile, None, 0, None)
            .expect_err("over-cap Match path must be refused closed");
        assert_eq!(error.code(), "E055", "{error:?}");
        assert!(error.to_string().contains("does not resolve"), "{error}");

        // A host-built long `requires` chain is followed iteratively and
        // stays inside the cone work ceiling instead of recursing.
        let mut requires_chain = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "deep-requires-chain",
        )
        .expect("parse");
        let chain_schema = requires_chain.schema.expect("schema");
        let chain_steps = 20_000usize;
        let first_target = requires_chain.add_node(Node::Literal(Value::String("f0".to_string())));
        if let Some(Node::SchemaTable { fields, .. }) = requires_chain.get_mut(chain_schema) {
            if let Some(&state_field) = fields.get("state") {
                if let Some(Node::SchemaField { field }) = requires_chain.get_mut(state_field) {
                    field.requires = Some(first_target);
                }
            }
        }
        for step in 0..chain_steps {
            let target =
                requires_chain.add_node(Node::Literal(Value::String(format!("f{}", step + 1))));
            let mut field = crate::ir::SchemaField::bare(ActiveType::Bool, None);
            field.requires = Some(target);
            let field_id = requires_chain.add_node(Node::SchemaField { field });
            if let Some(Node::SchemaTable { fields, .. }) = requires_chain.get_mut(chain_schema) {
                fields.insert(format!("f{step}"), field_id);
            }
        }
        let chain_closure = crate::eval::demand::cone_closure_budgeted(
            &requires_chain,
            "state",
            None,
            0,
            1_000_000,
        )
        .expect("deep requires chain stays within the budget")
        .expect("cone exists");
        assert!(chain_closure.member_count().unwrap_or(0) > 0);

        // Contract read-path derivation polls the deadline per node.
        let mut contract_poll = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "contract-check-path-poll",
        )
        .expect("parse");
        let poll_leaf = contract_poll.add_node(Node::Literal(Value::Bool(true)));
        let mut poll_expr = poll_leaf;
        for _ in 0..1_000 {
            poll_expr = contract_poll.add_node(Node::Binary {
                op: crate::ir::BinOp::Eq,
                lhs: poll_expr,
                rhs: poll_leaf,
            });
        }
        let poll_paths = contract_poll.value_paths();
        let mut poll_budget = crate::eval::demand::ContractPathBudget::new(
            Some(std::time::Instant::now()),
            1,
            32_000_000,
        );
        let error = crate::eval::demand::contract_check_paths(
            &contract_poll,
            poll_expr,
            "state",
            &poll_paths,
            &mut poll_budget,
        )
        .expect_err("contract read-path walk must observe expired deadline");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-17 medium: a check predicate with many bindings and many
        // Ref arms resolves each Ref through the cached inverse map and
        // observes an expired deadline at the visit sampling point.
        let mut ref_arm_module = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => true } } }\nstate = \"idle\"\n",
            "ref-arm-bindings",
        )
        .expect("parse");
        let ref_arm_match = find_match(&ref_arm_module);
        let arm_target = ref_arm_module.add_node(Node::Literal(Value::Bool(true)));
        let ref_body = ref_arm_module.add_node(Node::Ref(arm_target));
        ref_arm_module
            .bindings
            .insert("target".to_string(), arm_target);
        let arm_name = "b".repeat(64);
        for index in 0..5_000 {
            let bound = ref_arm_module.add_node(Node::Literal(Value::Bool(true)));
            ref_arm_module
                .bindings
                .insert(format!("{arm_name}{index:05}"), bound);
        }
        if let Some(Node::Match { arms, .. }) = ref_arm_module.get_mut(ref_arm_match) {
            *arms = (0..5_000)
                .map(|_| MatchArm {
                    member: Some("idle".to_string()),
                    body: ref_body,
                    span: None,
                })
                .collect();
        }
        let mut diagnostics = Vec::new();
        let mut account = crate::eval::Accountant::new_for_tests();
        let result_value = Value::Table(indexmap::IndexMap::from_iter([(
            "state".to_string(),
            Value::String("idle".to_string()),
        )]));
        let values = HashMap::new();
        let match_plans = MatchPlans::new();
        let started = std::time::Instant::now();
        let error = crate::Engine::hermetic()
            .validate_checks(
                &ref_arm_module,
                &values,
                &result_value,
                &mut diagnostics,
                Some(std::time::Instant::now()),
                1,
                &crate::eval::demand::Closure::all(),
                &mut account,
                &HashMap::new(),
                &match_plans,
                &[],
                None,
                None,
            )
            .expect_err("expired deadline must stop the Ref-arm predicate");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "Ref-arm check must observe the expired deadline promptly"
        );

        // Round-17 hardening: a host-built cyclic root table is finite for
        // Module::value_paths (no loop or OOM) and keeps a deterministic
        // first-wins binding name.
        let cyclic_paths = cyclic_cone.value_paths();
        assert!(cyclic_paths.contains_key(&cyclic_cone_root));
        let mut aliased_paths = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "binding-path-order",
        )
        .expect("parse");
        let binding_node = aliased_paths.add_node(Node::Literal(Value::Int(1)));
        aliased_paths
            .bindings
            .insert("zeta".to_string(), binding_node);
        aliased_paths
            .bindings
            .insert("alpha".to_string(), binding_node);
        assert_eq!(
            aliased_paths.value_paths().get(&binding_node),
            Some(&"alpha".to_string())
        );

        // The static Match path map carries a byte ceiling as well as the
        // entry/depth caps, so a long-key shared DAG truncates before
        // allocating unbounded path text even under a huge tick cap.
        let error = check_matches_with_cap(&walk_doc, &walk_profile, None, 0, Some(1_000_000_000))
            .expect_err("long table DAG static paths must fail closed at the byte cap");
        assert!(
            error.code() == "E055" || error.code() == "X001",
            "{error:?}"
        );

        // Clean up the long match-string values without recursive drops.
        drop(long_path);
        drop(over_cap_path);
    }

    #[test]
    fn round18_hardening_unit() {
        let find_match = |module: &Module| -> NodeId {
            module
                .arena
                .iter()
                .enumerate()
                .find_map(|(index, node)| {
                    matches!(node, Node::Match { .. }).then_some(NodeId(index as u32))
                })
                .expect("match node")
        };
        let schema_field = |module: &Module, name: &str| -> NodeId {
            let root = module.schema.expect("schema");
            match module.get(root) {
                Some(Node::SchemaTable { fields, .. }) => *fields.get(name).expect("field"),
                _ => panic!("schema root"),
            }
        };

        // Round-18 high: a deep host-built composite containing a Secret
        // is walked iteratively by profile analysis, collection, and
        // evaluation instead of overflowing the recursive collector.
        let mut deep_secret = Value::Secret(zeroize::Zeroizing::new("hidden".to_string()));
        for _ in 0..20_000 {
            deep_secret = Value::Array(vec![deep_secret]);
        }
        let mut texts = Vec::new();
        crate::secret::collect_value_secret_texts(&deep_secret, &mut texts);
        assert!(texts.iter().any(|text| text == "hidden"));
        let mut deep_module = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "deep-secret-literal",
        )
        .expect("parse");
        let deep_node = deep_module.add_node(Node::Literal(deep_secret));
        let deep_root = deep_module.root.expect("root");
        deep_module.add_edge(deep_node, deep_root);
        if let Some(Node::Table { fields }) = deep_module.get_mut(deep_root) {
            fields.insert("deep".to_string(), deep_node);
        }
        let deep_profile = SecretProfile::analyze(&deep_module);
        assert!(
            deep_profile.node_is_secret(deep_node),
            "deep literal secret is structural material"
        );
        std::mem::forget(deep_module);
        // The runtime seeding path is exercised through evaluation with a
        // depth the owned-value clone/drop itself can carry; the 20k-deep
        // static case above pins the collector's own iteration.
        let mut eval_secret = Value::Null;
        for _ in 0..1_000 {
            eval_secret = Value::Array(vec![eval_secret]);
        }
        let mut eval_table = indexmap::IndexMap::new();
        eval_table.insert("deep".to_string(), eval_secret);
        eval_table.insert(
            "leaf".to_string(),
            Value::Secret(zeroize::Zeroizing::new("runtime-hidden".to_string())),
        );
        eval_secret = Value::Table(eval_table);
        let mut eval_module = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "runtime-deep-secret",
        )
        .expect("parse");
        let eval_node = eval_module.add_node(Node::Literal(eval_secret));
        let eval_root = eval_module.root.expect("root");
        eval_module.add_edge(eval_node, eval_root);
        if let Some(Node::Table { fields }) = eval_module.get_mut(eval_root) {
            fields.insert("deep".to_string(), eval_node);
        }
        let mut eval_engine = crate::Engine::hermetic();
        eval_engine.budget.max_wall_ms = 60_000;
        let (eval_value, eval_diags) = eval_engine
            .evaluate(&eval_module)
            .expect("runtime deep secret evaluates");
        assert!(eval_diags.is_empty(), "{eval_diags:?}");
        std::mem::forget(eval_module);
        std::mem::forget(eval_value);

        // Round-18 high: a check predicate with 5k Ref arms over a long
        // binding name fails closed on path bytes even with an unlimited
        // clock, and an expired deadline refuses before the map is built.
        let mut long_ref = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => true } } }\nstate = \"idle\"\n",
            "long-ref-arms",
        )
        .expect("parse");
        let long_ref_match = find_match(&long_ref);
        let state_field = schema_field(&long_ref, "state");
        if let Some(Node::SchemaField { field }) = long_ref.get_mut(state_field) {
            field.typ = ActiveType::Enum((0..5_000).map(|index| format!("m{index}")).collect());
        }
        let long_target = long_ref.add_node(Node::Literal(Value::Bool(true)));
        let long_body = long_ref.add_node(Node::Ref(long_target));
        let long_name = "b".repeat(1_100_000);
        long_ref.bindings.insert(long_name.clone(), long_target);
        if let Some(Node::Match { arms, .. }) = long_ref.get_mut(long_ref_match) {
            *arms = (0..5_000)
                .map(|index| MatchArm {
                    member: Some(format!("m{index}")),
                    body: long_body,
                    span: None,
                })
                .collect();
        }
        let mut unlimited = crate::Engine::hermetic();
        unlimited.budget = crate::eval::Budget::unlimited();
        let error = unlimited
            .evaluate(&long_ref)
            .expect_err("long Ref arm paths must fail the byte cap");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    ..
                }
            ),
            "{error:?}"
        );
        let result_value = Value::Table(indexmap::IndexMap::from_iter([(
            "state".to_string(),
            Value::String("m0".to_string()),
        )]));
        let mut diagnostics = Vec::new();
        let mut account = crate::eval::Accountant::new_for_tests();
        let error = crate::Engine::hermetic()
            .validate_checks(
                &long_ref,
                &HashMap::new(),
                &result_value,
                &mut diagnostics,
                Some(std::time::Instant::now()),
                1,
                &crate::eval::demand::Closure::all(),
                &mut account,
                &HashMap::new(),
                &MatchPlans::new(),
                &[],
                None,
                None,
            )
            .expect_err("expired deadline must refuse before building the binding map");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-18 high: a shared contract over many owner tables with a
        // large rule DAG fails closed under a cone even with an unlimited
        // clock (aggregate path budget, never a per-owner reset).
        let mut shared_dag = crate::parse(
            "schema = { seed = Table { tls = Bool, contract = Table { tls = Bool, check { c = tls } } } }\nseed = { tls = true }\n",
            "shared-contract-dag",
        )
        .expect("parse");
        let shared_schema_root = shared_dag.schema.expect("schema");
        let seed_schema = match shared_dag.get(shared_schema_root) {
            Some(Node::SchemaTable { fields, .. }) => fields["seed"],
            _ => panic!("schema root"),
        };
        let contract_schema = match shared_dag.get(seed_schema) {
            Some(Node::SchemaTable { contracts, .. }) => contracts[0].schema,
            _ => panic!("seed schema"),
        };
        let rule_template = shared_dag
            .schema_checks
            .get(&contract_schema)
            .and_then(|rules| rules.first())
            .cloned()
            .expect("template rule");
        let dag_leaf = shared_dag.add_node(Node::Literal(Value::Bool(true)));
        let mut dag_expr = dag_leaf;
        for _ in 0..3_000 {
            dag_expr = shared_dag.add_node(Node::Binary {
                op: crate::ir::BinOp::Eq,
                lhs: dag_expr,
                rhs: dag_leaf,
            });
        }
        let mut dag_rule = rule_template;
        dag_rule.expr = dag_expr;
        shared_dag
            .schema_checks
            .insert(contract_schema, vec![dag_rule]);
        let bool_field = shared_dag.add_node(Node::SchemaField {
            field: crate::ir::SchemaField::bare(ActiveType::Bool, None),
        });
        let owner_schema = shared_dag.add_node(Node::SchemaTable {
            fields: indexmap::IndexMap::from_iter([("tls".to_string(), bool_field)]),
            closed: false,
            meta: Default::default(),
            contracts: vec![crate::ir::Contract {
                schema: contract_schema,
                span: None,
            }],
        });
        let true_lit = shared_dag.add_node(Node::Literal(Value::Bool(true)));
        let owner_value = shared_dag.add_node(Node::Table {
            fields: indexmap::IndexMap::from_iter([("tls".to_string(), true_lit)]),
        });
        let shared_root_value = shared_dag.root.expect("root");
        shared_dag.add_edge(owner_value, shared_root_value);
        for index in 0..10_000 {
            let key = format!("o{index}");
            if let Some(Node::SchemaTable { fields, .. }) = shared_dag.get_mut(shared_schema_root) {
                fields.insert(key.clone(), owner_schema);
            }
            if let Some(Node::Table { fields }) = shared_dag.get_mut(shared_root_value) {
                fields.insert(key, owner_value);
            }
        }
        let mut cone_engine = crate::Engine::hermetic();
        cone_engine.budget = crate::eval::Budget::unlimited();
        let error = cone_engine
            .evaluate_demanded(&shared_dag, &crate::Demand::Cone("seed".to_string()))
            .expect_err("shared-contract owner fan-out must fail the aggregate budget");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-18 high: a shared Match with a long authored path inside a
        // check expression DAG pays for every join and fails a short wall
        // budget promptly.
        let mut long_path_check = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => true } } }\nstate = \"idle\"\n",
            "long-match-check-path",
        )
        .expect("parse");
        let long_path_match = find_match(&long_path_check);
        let long_key = "x".repeat(900_000);
        let state_value = match long_path_check.root {
            Some(root) => match long_path_check.get(root) {
                Some(Node::Table { fields }) => *fields.get("state").expect("state"),
                _ => panic!("root"),
            },
            None => panic!("root"),
        };
        let long_schema_field = long_path_check.add_node(Node::SchemaField {
            field: crate::ir::SchemaField::bare(ActiveType::Enum(vec!["idle".to_string()]), None),
        });
        let schema_root = long_path_check.schema.expect("schema");
        if let Some(Node::SchemaTable { fields, .. }) = long_path_check.get_mut(schema_root) {
            fields.insert(long_key.clone(), long_schema_field);
        }
        let value_root = long_path_check.root.expect("root");
        if let Some(Node::Table { fields }) = long_path_check.get_mut(value_root) {
            fields.insert(long_key.clone(), state_value);
        }
        let long_scrutinee = long_path_check.add_node(Node::Ref(state_value));
        let long_arm_body = long_path_check.add_node(Node::Literal(Value::Bool(true)));
        for id in [long_path_match, long_arm_body, long_scrutinee] {
            long_path_check.check_nodes.insert(id);
        }
        long_path_check.add_edge(state_value, long_path_match);
        if let Some(Node::Match {
            path,
            scrutinee,
            arms,
        }) = long_path_check.get_mut(long_path_match)
        {
            *path = vec![long_key];
            *scrutinee = long_scrutinee;
            *arms = vec![MatchArm {
                member: Some("idle".to_string()),
                body: long_arm_body,
                span: None,
            }];
        }
        let mut check_expr = long_path_match;
        for _ in 0..100 {
            let node = long_path_check.add_node(Node::Binary {
                op: crate::ir::BinOp::Or,
                lhs: long_path_match,
                rhs: check_expr,
            });
            long_path_check.check_nodes.insert(node);
            check_expr = node;
        }
        let check_schema_root = long_path_check.schema.expect("schema");
        if let Some(rules) = long_path_check.schema_checks.get_mut(&check_schema_root) {
            if let Some(rule) = rules.first_mut() {
                rule.expr = check_expr;
            }
        }
        let mut short_wall = crate::Engine::hermetic();
        short_wall.budget = crate::eval::Budget::unlimited();
        short_wall.budget.max_total_value_size = 10_000_000;
        let started = std::time::Instant::now();
        let error = short_wall
            .evaluate(&long_path_check)
            .expect_err("long Match check path must fail a low account budget");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::TotalSize,
                    ..
                }
            ),
            "{error:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "long Match check path must fail promptly"
        );

        // Round-18 medium: a long-key document with many Matches trips the
        // retained static path/index byte cap under a raised tick cap.
        let mut many_long_matches = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\nprofile \"p\" { unrelated = 1 }\n",
            "many-long-matches",
        )
        .expect("parse");
        let template_match = find_match(&many_long_matches);
        let match_body = match many_long_matches.get(template_match) {
            Some(Node::Match { arms, .. }) => arms[0].body,
            _ => panic!("match"),
        };
        let match_scrutinee = match many_long_matches.get(template_match) {
            Some(Node::Match { scrutinee, .. }) => *scrutinee,
            _ => panic!("match"),
        };
        let many_root = many_long_matches.root.expect("root");
        let long_prefix = "k".repeat(1024);
        for index in 0..10_000u32 {
            let node = many_long_matches.add_node(Node::Match {
                path: vec!["state".to_string()],
                scrutinee: match_scrutinee,
                arms: vec![MatchArm {
                    member: Some("idle".to_string()),
                    body: match_body,
                    span: None,
                }],
            });
            many_long_matches.add_edge(match_body, node);
            many_long_matches.add_edge(match_scrutinee, node);
            many_long_matches.add_edge(node, many_root);
            if let Some(Node::Table { fields }) = many_long_matches.get_mut(many_root) {
                fields.insert(format!("{long_prefix}{index:05}"), node);
            }
        }
        let mut profile_fields = indexmap::IndexMap::new();
        for index in 0..10_000u32 {
            let literal = many_long_matches.add_node(Node::Literal(Value::Int(1)));
            profile_fields.insert(format!("{long_prefix}p{index:05}"), literal);
        }
        let profile_table = many_long_matches.add_node(Node::Table {
            fields: profile_fields,
        });
        many_long_matches
            .profiles
            .insert("p".to_string(), profile_table);
        let many_profile = SecretProfile::analyze(&many_long_matches);
        let error = check_matches_with_cap(
            &many_long_matches,
            &many_profile,
            None,
            0,
            Some(1_000_000_000),
        )
        .expect_err("many long-key Matches must fail the retained byte cap");
        assert!(
            error.code() == "E055" || error.code() == "X001",
            "{error:?}"
        );
        // Direct index cap checks: reverse/direct path buckets refuse to
        // retain past 16 MB even with an effectively unlimited tick cap.
        let index_module = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "index-byte-cap",
        )
        .expect("parse");
        let node_zero = NodeId(0);
        let mut reverse_inputs: HashMap<String, NodeId> = HashMap::new();
        for index in 0..17_000u32 {
            reverse_inputs.insert(format!("{long_prefix}{index:05}"), node_zero);
        }
        let mut reverse_work = StaticMatchWork::new(None, 0);
        reverse_work.tick_limit = 1_000_000_000;
        let mut indexes = StaticMatchIndexes::new();
        let error = indexes
            .ensure_reverse_paths(&reverse_inputs, &mut reverse_work, &index_module)
            .expect_err("reverse index must cap retained path bytes");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut touched: HashMap<NodeId, std::collections::BTreeSet<String>> = HashMap::new();
        let entry = touched.entry(node_zero).or_default();
        for index in 0..17_000u32 {
            entry.insert(format!("{long_prefix}{index:05}"));
        }
        let mut direct_work = StaticMatchWork::new(None, 0);
        direct_work.tick_limit = 1_000_000_000;
        let mut direct_indexes = StaticMatchIndexes::new();
        let error = direct_indexes
            .ensure_direct_paths(&touched, &mut direct_work, &index_module)
            .expect_err("direct index must cap retained path bytes");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    ..
                }
            ),
            "{error:?}"
        );

        // Round-18 medium: pending stacks are capped before a wide schema
        // or contract table can push past the entry ceiling.
        let mut wide_schema = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "wide-schema-cone",
        )
        .expect("parse");
        let wide_schema_root = wide_schema.schema.expect("schema");
        for index in 0..70_000u32 {
            let field = wide_schema.add_node(Node::SchemaField {
                field: crate::ir::SchemaField::bare(ActiveType::Bool, None),
            });
            if let Some(Node::SchemaTable { fields, .. }) = wide_schema.get_mut(wide_schema_root) {
                fields.insert(format!("f{index:05}"), field);
            }
        }
        let error = crate::eval::demand::cone_closure_budgeted(
            &wide_schema,
            "state",
            None,
            0,
            1_000_000_000,
        )
        .expect_err("wide schema cone must cap the pending stack");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 65_536,
                    ..
                }
            ),
            "{error:?}"
        );
        let mut wide_contract = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = true } }\nstate = \"idle\"\n",
            "wide-contract-cone",
        )
        .expect("parse");
        let wide_contract_schema = wide_contract.add_node(Node::SchemaTable {
            fields: Default::default(),
            closed: false,
            meta: Default::default(),
            contracts: Vec::new(),
        });
        for index in 0..70_000u32 {
            let field = wide_contract.add_node(Node::SchemaField {
                field: crate::ir::SchemaField::bare(ActiveType::Bool, None),
            });
            if let Some(Node::SchemaTable { fields, .. }) =
                wide_contract.get_mut(wide_contract_schema)
            {
                fields.insert(format!("f{index:05}"), field);
            }
        }
        let contract_table = wide_contract.add_node(Node::SchemaTable {
            fields: Default::default(),
            closed: false,
            meta: Default::default(),
            contracts: vec![crate::ir::Contract {
                schema: wide_contract_schema,
                span: None,
            }],
        });
        let contract_root = wide_contract.schema.expect("schema");
        if let Some(Node::SchemaTable { fields, .. }) = wide_contract.get_mut(contract_root) {
            fields.insert("ct".to_string(), contract_table);
        }
        let error = crate::eval::demand::cone_closure_budgeted(
            &wide_contract,
            "state",
            None,
            0,
            1_000_000_000,
        )
        .expect_err("wide contract cone must cap the pending stack");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    ..
                }
            ),
            "{error:?}"
        );
    }
}
