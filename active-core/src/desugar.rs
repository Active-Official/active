//! L-P12 desugar pass: array comprehensions `[ E for x in S ]`
//! (spec/grammar.md §2.6) expand into a materialised array literal.
//!
//! The parser emits a comprehension as the sole element of its enclosing
//! array, so the authored form survives to the formatter, the language
//! server, doc-gen, and viz. Evaluation replaces it after parse and before
//! the budget preflight (spec/budgets.md §1c): for each element `sᵢ` of the
//! statically-known source array `S`, one fresh copy of the element
//! expression `E` is emitted with every free occurrence of the binder `x`
//! substituted by a fresh copy of `sᵢ`.
//!
//! Three properties the pass must hold:
//!
//! * **Determinism.** The expansion is a pure function of the parsed
//!   document; node order and `content_hash` are fixed.
//! * **Charging.** Every emitted node is charged against the parse node cap
//!   (`ParseOptions::max_nodes`, the cap the author typed the document
//!   under), so a comprehension is billed for the tree it becomes. The pass
//!   fails closed: a trip discards the partial arena and returns E029.
//! * **Attribution.** Each emitted node records the comprehension it came
//!   from ([`Origin::Comprehension`]) so a diagnostic names the construct the
//!   author wrote, never one of the `N` copies it became.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::time::Instant;

use crate::diag::Span;
use crate::eval::{Budget, BudgetKind, EvalError};
use crate::ir::{InterpPart, Module, Node, NodeId, Origin, Value};
use crate::secret;

/// Sample the wall clock once per this many emitted nodes (L-P40 §4.4). The
/// node cap is the load-independent ceiling; the clock is a host-dependent
/// backstop, sampled rather than read per node so a large expansion stays
/// linear on a fast host.
const CLOCK_SAMPLE_EVERY: u64 = 64;

/// True when the module still carries an authored comprehension. Every
/// evaluation surface calls this once first: a document without a
/// comprehension pays a single linear scan and never clones its module.
pub fn has_comprehension(module: &Module) -> bool {
    module
        .arena
        .iter()
        .any(|node| matches!(node, Node::Comprehension { .. }))
}

/// Expand every comprehension in `module`, or borrow it unchanged.
///
/// Returns `Cow::Borrowed` for a document with no comprehension (the common
/// case: zero clones), otherwise a `Cow::Owned` clone with the comprehensions
/// materialised. The clone runs on the caller's behalf at the head of the
/// evaluation pipeline, so the authored `Module` the caller holds is never
/// mutated and every other consumer (formatter, LSP, doc-gen, viz) keeps
/// seeing the authored form.
pub fn expand_if_needed<'a>(
    module: &'a Module,
    budget: &Budget,
    deadline: Option<Instant>,
) -> Result<Cow<'a, Module>, EvalError> {
    if !has_comprehension(module) {
        return Ok(Cow::Borrowed(module));
    }
    run_recursion_check(
        module,
        None,
        recursion_state_cap(module),
        deadline,
        budget.max_wall_ms,
    )?;
    let mut work = module.clone();
    expand_all(&mut work, budget, deadline)?;
    Ok(Cow::Owned(work))
}

/// L-P15: refuse comprehension recursion before expansion and evaluation.
///
/// Runs once per [`expand_if_needed`] call on the authored module, before
/// any copy is emitted. Every authored comprehension is checked in arena
/// order; a dead check predicate is skipped (the same set [`expand_all`]
/// neutralises). The owner search is a bounded breadth-first walk over a
/// parent map built from the value edges plus the module-level edges
/// [`secret::node_children`] deliberately omits. Each refusal is E061,
/// except a work-bound trip, which is X001 with no gas charge.
pub fn check_no_comprehension_recursion(module: &Module) -> Result<(), EvalError> {
    check_no_comprehension_recursion_with_cap(module, recursion_state_cap(module))
}

/// The cap-parameterised entry the desugar unit sub-case drives. Production
/// always passes [`recursion_state_cap`]; no public API accepts a cap.
pub(crate) fn check_no_comprehension_recursion_with_cap(
    module: &Module,
    cap: u64,
) -> Result<(), EvalError> {
    run_recursion_check(module, None, cap, None, 0)
}

/// The checked-set instrumentation: every comprehension the owner search
/// examined, in arena order. Production never consults it; a crate-private
/// unit test asserts reachability, so a missed subtree cannot hide behind a
/// clean verdict.
#[cfg(test)]
pub(crate) fn checked_comprehensions(module: &Module) -> Vec<NodeId> {
    let mut checked = Vec::new();
    let _ = run_recursion_check(
        module,
        Some(&mut checked),
        recursion_state_cap(module),
        None,
        0,
    );
    checked
}

/// Work bound for the owner search: 64 states per arena node plus a fixed
/// allowance. States are (node, binder-set) pairs for both the upward walk
/// and every reference scan; the bound is deterministic, load-independent,
/// and never a gas charge.
fn recursion_state_cap(module: &Module) -> u64 {
    RECURSION_STATES_PER_NODE * module.arena.len() as u64 + RECURSION_STATES_BASE
}

const RECURSION_STATES_PER_NODE: u64 = 64;
const RECURSION_STATES_BASE: u64 = 1024;
/// Sample the wall clock once per this many check states. The state cap is the
/// load-independent bound; this is the host-dependent backstop the desugar pass
/// shares with expansion.
const CHECK_CLOCK_SAMPLE_EVERY: u64 = 1024;

/// Which work bound tripped the static check. The state cap is X001; the clock
/// is the desugar pass's X002 backstop.
#[derive(Clone, Copy)]
enum CheckTrip {
    StateCap,
    Clock,
}

/// The synthetic root is a terminal BFS node: not an arena node, never an
/// owner, never expanded, and its edge never counts toward a distance.
const SYNTHETIC_ROOT: u32 = u32::MAX;

/// How a child sits under its parent. Only `Element` crosses a binder into
/// the upward walk; `Source` deliberately does not, because a source is
/// read in the enclosing scope.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum EdgeKind {
    Element,
    Source,
    Arm,
    Other,
    Binding(String),
    Annotation(u32),
}

fn add_parent(
    parents: &mut [Vec<(NodeId, EdgeKind)>],
    parent: NodeId,
    child: NodeId,
    kind: EdgeKind,
) {
    // Host-built modules can key module-level collections by an id outside
    // the arena; such an edge is not a parent path and must never index.
    if (parent.0 as usize) >= parents.len() {
        return;
    }
    if let Some(list) = parents.get_mut(child.0 as usize) {
        list.push((parent, kind));
    }
}

/// Schema constraint slots and disjunction branches are value edges the
/// ordinary child walk cannot see.
fn schema_field_edges(field: &crate::ir::SchemaField) -> Vec<(NodeId, bool)> {
    let mut out = Vec::new();
    for child in [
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
    .into_iter()
    .flatten()
    {
        out.push((child, false));
    }
    for branch in &field.one_of {
        out.push((*branch, true));
    }
    out
}

/// Build the multi-parent map once per check invocation. Edges are
/// `child -> (parent, kind)`; every list is sorted and deduplicated so the
/// walk order is deterministic regardless of map iteration order.
fn build_parent_map(module: &Module) -> (Vec<Vec<(NodeId, EdgeKind)>>, HashSet<NodeId>) {
    let len = module.arena.len();
    let mut parents: Vec<Vec<(NodeId, EdgeKind)>> = vec![Vec::new(); len];
    let mut root_edges: Vec<(NodeId, EdgeKind)> = Vec::new();
    for index in 0..len {
        let id = NodeId(index as u32);
        let Some(node) = module.get(id) else {
            continue;
        };
        match node {
            Node::Comprehension {
                element, source, ..
            } => {
                add_parent(&mut parents, id, *element, EdgeKind::Element);
                add_parent(&mut parents, id, *source, EdgeKind::Source);
            }
            Node::SchemaTable { fields, .. } => {
                for child in fields.values() {
                    add_parent(&mut parents, id, *child, EdgeKind::Other);
                }
            }
            Node::SchemaArray { element } => {
                add_parent(&mut parents, id, *element, EdgeKind::Other);
            }
            Node::SchemaField { field } => {
                for (child, arm) in schema_field_edges(field) {
                    add_parent(
                        &mut parents,
                        id,
                        child,
                        if arm { EdgeKind::Arm } else { EdgeKind::Other },
                    );
                }
            }
            Node::PatchDirective {
                op: crate::ir::PatchOp::Set { value, .. },
            } => {
                add_parent(&mut parents, id, *value, EdgeKind::Other);
            }
            _ => {
                for child in secret::node_children(node) {
                    add_parent(&mut parents, id, child, EdgeKind::Other);
                }
            }
        }
    }
    // Module-level collections: the synthetic root reaches everything the
    // root table cannot, and repeated/merge/body/annotation edges keep the
    // owner paths through their owning table.
    for (name, value) in &module.bindings {
        root_edges.push((*value, EdgeKind::Binding(name.clone())));
    }
    if let Some(root) = module.root {
        root_edges.push((root, EdgeKind::Other));
    }
    if let Some(schema) = module.schema {
        root_edges.push((schema, EdgeKind::Other));
    }
    for value in module.schemas.values() {
        root_edges.push((*value, EdgeKind::Other));
    }
    for rules in module.schema_checks.values() {
        for rule in rules {
            root_edges.push((rule.expr, EdgeKind::Other));
        }
    }
    for body in module.profiles.values() {
        root_edges.push((*body, EdgeKind::Other));
        if let Some(Node::Table { fields }) = module.get(*body) {
            for child in fields.values() {
                add_parent(&mut parents, *body, *child, EdgeKind::Other);
            }
        }
    }
    for patch in &module.patches {
        root_edges.push((*patch, EdgeKind::Other));
    }
    for (key, bodies) in &module.repeated_tables {
        for body in bodies {
            root_edges.push((*body, EdgeKind::Other));
            add_parent(&mut parents, *key, *body, EdgeKind::Other);
        }
    }
    for (key, fields) in &module.body_fields {
        for value in fields.values() {
            root_edges.push((*value, EdgeKind::Other));
            add_parent(&mut parents, *key, *value, EdgeKind::Other);
        }
    }
    for (key, merges) in &module.merge_pending {
        for merge in merges {
            for candidate in &merge.candidates {
                root_edges.push((candidate.node, EdgeKind::Other));
                add_parent(&mut parents, *key, candidate.node, EdgeKind::Other);
            }
        }
    }
    for (annotated, annotations) in &module.annotations {
        for annotation in annotations {
            if let crate::ir::AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                // A constraint predicate is a CONSUMER of the annotated value
                // (spec/annotations.md), never part of its definition, so the
                // annotated node is not a parent/owner of the expression. The
                // labelled root edge keeps the expression reachable and the
                // comprehension checked, with no owner path.
                root_edges.push((*expr, EdgeKind::Annotation(annotated.0)));
            }
        }
    }
    for list in &mut parents {
        list.sort_by(|left, right| {
            left.0
                 .0
                .cmp(&right.0 .0)
                .then_with(|| left.1.cmp(&right.1))
        });
        list.dedup();
    }
    root_edges.sort_by(|left, right| {
        left.0
             .0
            .cmp(&right.0 .0)
            .then_with(|| left.1.cmp(&right.1))
    });
    root_edges.dedup();
    let root_children: HashSet<NodeId> = root_edges
        .into_iter()
        .filter(|(child, _)| (child.0 as usize) < len)
        .map(|(child, _)| child)
        .collect();
    (parents, root_children)
}

/// One scan step, extracted before any mutable borrow so the walk can call
/// back into the closure memo without holding a node reference.
enum ScanStep {
    Target(NodeId),
    Name(String),
    Comprehension {
        element: NodeId,
        source: NodeId,
        binder: String,
    },
    Children(Vec<NodeId>),
    None,
}

struct RecursionCheck<'a> {
    module: &'a Module,
    parents: Vec<Vec<(NodeId, EdgeKind)>>,
    root_children: HashSet<NodeId>,
    /// Binding value node -> sorted binding names (tie-break input).
    reverse_bindings: HashMap<NodeId, Vec<String>>,
    /// Root/nested value-table field value -> sorted (key, path) pairs.
    field_owners: HashMap<NodeId, Vec<(String, String)>>,
    sets: Vec<BTreeSet<String>>,
    set_ids: HashMap<BTreeSet<String>, usize>,
    states: u64,
    cap: u64,
    deadline: Option<Instant>,
    wall_limit: u64,
    /// Binding name -> resolved target arena indices (NodeId.0). NodeId
    /// itself has no `Ord`, so the set is keyed by its arena index.
    memo: HashMap<String, BTreeSet<u32>>,
    visiting: HashSet<String>,
    cycle_seen: bool,
}

impl<'a> RecursionCheck<'a> {
    fn new(module: &'a Module, cap: u64, deadline: Option<Instant>, wall_limit: u64) -> Self {
        let (parents, root_children) = build_parent_map(module);
        let mut reverse_bindings: HashMap<NodeId, Vec<String>> = HashMap::new();
        for (name, value) in &module.bindings {
            reverse_bindings
                .entry(*value)
                .or_default()
                .push(name.clone());
        }
        for names in reverse_bindings.values_mut() {
            names.sort();
        }
        let mut field_owners: HashMap<NodeId, Vec<(String, String)>> = HashMap::new();
        if let Some(root) = module.root {
            let mut stack = vec![(root, String::new())];
            let mut seen = HashSet::new();
            while let Some((id, path)) = stack.pop() {
                if !seen.insert(id) {
                    continue;
                }
                if let Some(Node::Table { fields }) = module.get(id) {
                    for (key, child) in fields {
                        let child_path = if path.is_empty() {
                            key.clone()
                        } else {
                            format!("{path}.{key}")
                        };
                        field_owners
                            .entry(*child)
                            .or_default()
                            .push((key.clone(), child_path.clone()));
                        stack.push((*child, child_path));
                    }
                }
            }
        }
        for list in field_owners.values_mut() {
            list.sort();
            list.dedup();
        }
        Self {
            module,
            parents,
            root_children,
            reverse_bindings,
            field_owners,
            sets: Vec::new(),
            set_ids: HashMap::new(),
            states: 0,
            cap,
            deadline,
            wall_limit,
            memo: HashMap::new(),
            visiting: HashSet::new(),
            cycle_seen: false,
        }
    }

    fn intern(&mut self, set: BTreeSet<String>) -> usize {
        if let Some(id) = self.set_ids.get(&set) {
            return *id;
        }
        let id = self.sets.len();
        self.sets.push(set.clone());
        self.set_ids.insert(set, id);
        id
    }

    fn charge(&mut self) -> Result<(), CheckTrip> {
        self.states += 1;
        if self.states > self.cap {
            return Err(CheckTrip::StateCap);
        }
        if self.states.is_multiple_of(CHECK_CLOCK_SAMPLE_EVERY) {
            if let Some(deadline) = self.deadline {
                if Instant::now() >= deadline {
                    return Err(CheckTrip::Clock);
                }
            }
        }
        Ok(())
    }

    /// Resolved target nodes of every free reference reachable from `root`,
    /// scanned with `seed` binders in scope. Ref targets are inserted but
    /// never traversed; let definitions are followed through the memo.
    fn scan_targets(
        &mut self,
        root: NodeId,
        seed: &BTreeSet<String>,
    ) -> Result<BTreeSet<u32>, CheckTrip> {
        let seed_id = self.intern(seed.clone());
        let mut out = BTreeSet::new();
        let mut visited: HashSet<(u32, usize)> = HashSet::new();
        let mut work = vec![(root, seed_id)];
        while let Some((id, set_id)) = work.pop() {
            if !visited.insert((id.0, set_id)) {
                continue;
            }
            self.charge()?;
            let step = match self.module.get(id) {
                Some(Node::Ref(target)) => ScanStep::Target(*target),
                Some(Node::Ident(name)) => ScanStep::Name(name.clone()),
                Some(Node::Comprehension {
                    element,
                    source,
                    binder,
                }) => ScanStep::Comprehension {
                    element: *element,
                    source: *source,
                    binder: binder.clone(),
                },
                Some(node) => ScanStep::Children(secret::node_children(node)),
                None => ScanStep::None,
            };
            match step {
                ScanStep::Target(target) => self.resolve_target(target, &mut out)?,
                ScanStep::Name(name) => {
                    let binders = self.sets[set_id].clone();
                    let head = name.split('.').next().unwrap_or(name.as_str());
                    if !binders.contains(head) && !binders.contains(name.as_str()) {
                        self.resolve_name(&name, &mut out)?;
                    }
                }
                ScanStep::Comprehension {
                    element,
                    source,
                    binder,
                } => {
                    let mut element_binders = self.sets[set_id].clone();
                    element_binders.insert(binder);
                    let element_set = self.intern(element_binders);
                    work.push((element, element_set));
                    work.push((source, set_id));
                }
                ScanStep::Children(children) => {
                    for child in children {
                        work.push((child, set_id));
                    }
                }
                ScanStep::None => {}
            }
        }
        Ok(out)
    }

    fn resolve_target(&mut self, target: NodeId, out: &mut BTreeSet<u32>) -> Result<(), CheckTrip> {
        out.insert(target.0);
        let names = self
            .reverse_bindings
            .get(&target)
            .cloned()
            .unwrap_or_default();
        for name in names {
            out.extend(self.let_closure(&name)?);
        }
        Ok(())
    }

    fn resolve_name(&mut self, name: &str, out: &mut BTreeSet<u32>) -> Result<(), CheckTrip> {
        let Some(target) = self.module.bindings.get(name).copied() else {
            return Ok(());
        };
        out.insert(target.0);
        out.extend(self.let_closure(name)?);
        Ok(())
    }

    /// Transitive targets of a let binding's definition, scanned from an
    /// empty binder stack. Only a completed closure is memoised; a visit
    /// that meets an in-progress binding is never stored as final.
    fn let_closure(&mut self, name: &str) -> Result<BTreeSet<u32>, CheckTrip> {
        if let Some(closure) = self.memo.get(name) {
            return Ok(closure.clone());
        }
        let Some(root) = self.module.bindings.get(name).copied() else {
            return Ok(BTreeSet::new());
        };
        if !self.visiting.insert(name.to_string()) {
            self.cycle_seen = true;
            return Ok(BTreeSet::new());
        }
        let cycle_before = self.cycle_seen;
        let result = self.scan_targets(root, &BTreeSet::new());
        self.visiting.remove(name);
        let closure = result?;
        if self.cycle_seen == cycle_before {
            self.memo.insert(name.to_string(), closure.clone());
        }
        Ok(closure)
    }

    fn owner_names(&self, node: NodeId) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(list) = self.reverse_bindings.get(&node) {
            names.extend(list.iter().cloned());
        }
        if let Some(list) = self.field_owners.get(&node) {
            names.extend(list.iter().map(|(key, _)| key.clone()));
        }
        names.sort();
        names.dedup();
        names
    }

    /// One comprehension's owner search. Returns the nearest matching owner
    /// with the tie-break applied, or `None` when no enclosing owner is
    /// referenced. `Err` is the state-cap or wall-clock trip.
    fn check_comprehension(
        &mut self,
        comp: NodeId,
    ) -> Result<Option<(u32, NodeId, String)>, CheckTrip> {
        let (element, source, binder) = match self.module.get(comp) {
            Some(Node::Comprehension {
                element,
                source,
                binder,
            }) => (*element, *source, binder.clone()),
            _ => return Ok(None),
        };
        let mut best: Option<(u32, NodeId, String)> = None;
        // The element/source scans depend only on the binder-set state, not on
        // the owner node being visited. Many aliases share one set, so cache
        // per state and keep the work bound a distinct-state measure.
        let mut scan_cache: HashMap<usize, (BTreeSet<u32>, BTreeSet<u32>)> = HashMap::new();
        let start = self.intern(BTreeSet::new());
        let mut visited: HashSet<(u32, usize)> = HashSet::new();
        let mut queue: VecDeque<(NodeId, usize, u32)> = VecDeque::new();
        queue.push_back((comp, start, 0));
        while let Some((node, set_id, distance)) = queue.pop_front() {
            if let Some(found) = &best {
                if distance > found.0 {
                    break;
                }
            }
            if !visited.insert((node.0, set_id)) {
                continue;
            }
            self.charge()?;
            if node.0 != SYNTHETIC_ROOT {
                let names = self.owner_names(node);
                if !names.is_empty() {
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        scan_cache.entry(set_id)
                    {
                        let binders = self.sets[set_id].clone();
                        let mut element_binders = binders.clone();
                        element_binders.insert(binder.clone());
                        let element_targets = self.scan_targets(element, &element_binders)?;
                        let source_targets = self.scan_targets(source, &binders)?;
                        entry.insert((element_targets, source_targets));
                    }
                    let (element_targets, source_targets) =
                        scan_cache.get(&set_id).expect("inserted above");
                    if element_targets.contains(&node.0) || source_targets.contains(&node.0) {
                        for name in names {
                            let better = match &best {
                                None => true,
                                Some(found) => {
                                    distance < found.0
                                        || (distance == found.0
                                            && (node.0 < found.1 .0
                                                || (node.0 == found.1 .0
                                                    && name.as_bytes() < found.2.as_bytes())))
                                }
                            };
                            if better {
                                best = Some((distance, node, name));
                            }
                        }
                    }
                }
                let parent_count = self
                    .parents
                    .get(node.0 as usize)
                    .map(|list| list.len())
                    .unwrap_or(0);
                for index in 0..parent_count {
                    let (parent, kind) = self.parents[node.0 as usize][index].clone();
                    if (parent.0 as usize) >= self.parents.len() {
                        continue;
                    }
                    let mut next = self.sets[set_id].clone();
                    if kind == EdgeKind::Element {
                        if let Some(Node::Comprehension { binder, .. }) = self.module.get(parent) {
                            next.insert(binder.clone());
                        }
                    }
                    let next_id = self.intern(next);
                    queue.push_back((parent, next_id, distance + 1));
                }
                if self.root_children.contains(&node) {
                    queue.push_back((NodeId(SYNTHETIC_ROOT), set_id, distance));
                }
            }
        }
        Ok(best)
    }
}

fn run_recursion_check(
    module: &Module,
    mut checked: Option<&mut Vec<NodeId>>,
    cap: u64,
    deadline: Option<Instant>,
    wall_limit: u64,
) -> Result<(), EvalError> {
    let dead: HashSet<NodeId> = dead_check_comprehension_ids(module).into_iter().collect();
    let mut check = RecursionCheck::new(module, cap, deadline, wall_limit);
    for index in 0..module.arena.len() {
        let id = NodeId(index as u32);
        if !matches!(module.get(id), Some(Node::Comprehension { .. })) || dead.contains(&id) {
            continue;
        }
        if let Some(seen) = checked.as_deref_mut() {
            seen.push(id);
        }
        match check.check_comprehension(id) {
            Err(CheckTrip::StateCap) => {
                return Err(EvalError::expansion_refused(
                    "X001",
                    format!(
                        "comprehension recursion check exceeded the state limit ({} states)",
                        check.cap
                    ),
                    module,
                    id,
                ));
            }
            Err(CheckTrip::Clock) => {
                return Err(EvalError::BudgetExceeded {
                    kind: BudgetKind::WallClock,
                    limit: check.wall_limit,
                    warnings: Vec::new(),
                    span: module.node_spans.get(&id).cloned(),
                    file: module.node_files.get(&id).cloned(),
                });
            }
            Ok(Some((_, _, name))) => {
                let name = safe_owner_name(module, &name);
                return Err(EvalError::expansion_refused(
                    "E061",
                    format!("comprehension recursion through binding '{name}' is forbidden (E061)"),
                    module,
                    id,
                ));
            }
            Ok(None) => {}
        }
    }
    Ok(())
}

/// The refusal names the nearest authored owner, unless static literal
/// material, a truncated profile, or an untrusted secret node makes any
/// part of the name potentially material; then the whole name is replaced.
fn safe_owner_name(module: &Module, name: &str) -> String {
    let profile = secret::SecretProfile::analyze(module);
    let unsafe_name = profile.redact_authored_text(name).is_some()
        || profile.truncated()
        || module
            .arena
            .iter()
            .any(|node| matches!(node, Node::Secret { .. }));
    if unsafe_name {
        "***SECRET***".to_string()
    } else {
        name.to_string()
    }
}

/// The dead check-predicate comprehensions, in `comprehension_parents`
/// order. One computation is shared by `expand_all`'s neutralisation and the
/// recursion check's skip set; neither site re-derives it.
pub(crate) fn dead_check_comprehension_ids(module: &Module) -> Vec<NodeId> {
    let live = live_check_nodes(module);
    comprehension_parents(module)
        .into_iter()
        .map(|(comp_id, _)| comp_id)
        .filter(|comp_id| module.check_nodes.contains(comp_id) && !live.contains(comp_id))
        .collect()
}

/// Mutable state shared by every expansion in one pass. The clock counter is
/// pass-global, not per-comprehension, so a document of many small
/// comprehensions still samples the clock.
struct Pass {
    /// The parse node cap; `0` means no cap.
    cap: usize,
    deadline: Option<Instant>,
    /// The resolved wall-clock ceiling, for the X002 message.
    wall_limit: u64,
    emitted: u64,
}

impl Pass {
    /// Read the wall clock and refuse past the ceiling.
    ///
    /// Called once per round, once per hop of a source alias chain, and once
    /// per source item — not only every [`CLOCK_SAMPLE_EVERY`] emitted nodes.
    /// An expansion that emits little (an empty source, an alias chain five
    /// thousand links long) would otherwise keep the pass busy without ever
    /// reaching a sample, so a tiny budget could be outrun by a document that
    /// costs no nodes. The node cap stays the deterministic ceiling; this is
    /// the host-dependent backstop, and it is checked where the pass can
    /// spend real time without emitting.
    fn sample(&self, clause: Option<&Clause>) -> Result<(), EvalError> {
        let Some(deadline) = self.deadline else {
            return Ok(());
        };
        if Instant::now() >= deadline {
            return Err(EvalError::BudgetExceeded {
                kind: BudgetKind::WallClock,
                limit: self.wall_limit,
                warnings: Vec::new(),
                span: clause.and_then(|clause| clause.span.clone()),
                file: clause.and_then(|clause| clause.file.clone()),
            });
        }
        Ok(())
    }
}

/// Where the comprehension under expansion was authored, for diagnostics
/// about the comprehension itself (never about one of its copies).
struct Clause {
    span: Option<Span>,
    file: Option<String>,
}

/// Expand comprehensions to a fixed point, in rounds. A comprehension is
/// ready only when both its element and its source subtree are free of
/// comprehensions, so a nested source (`[ x for x in [ y for y in S ] ]`)
/// sees its inner source materialised first. When a round finds no ready
/// comprehension while comprehensions remain, no ordering can make progress:
/// the sources are cyclic and the pass refuses (E051), never loops.
fn expand_all(
    work: &mut Module,
    budget: &Budget,
    deadline: Option<Instant>,
) -> Result<(), EvalError> {
    let mut pass = Pass {
        cap: work.parse_node_cap,
        deadline,
        wall_limit: budget.max_wall_ms,
        emitted: 0,
    };
    // L-P12: a schema `check` predicate is skipped by the main walk and
    // evaluated separately (its expression errors are T009). A comprehension
    // under a predicate the parser rejected is dead code: neutralise it
    // before the fixed point, so its source is never resolved (E050/E051)
    // and the round cannot stall on it. Its nodes are already in
    // `check_nodes`, so the walk skips whatever remains.
    for comp_id in dead_check_comprehension_ids(work) {
        if let Some(slot) = work.get_mut(comp_id) {
            *slot = Node::Literal(Value::Null);
        }
    }
    loop {
        // A round can do real work (scan subtrees, follow alias chains)
        // without emitting a node, so the clock is read here too.
        pass.sample(None)?;
        let mut ready: Vec<(NodeId, NodeId)> = Vec::new();
        for (comp_id, parent) in comprehension_parents(work) {
            let (element, source) = match work.get(comp_id) {
                Some(Node::Comprehension {
                    element, source, ..
                }) => (*element, *source),
                _ => continue,
            };
            let mut visited = HashSet::new();
            if !subtree_has_comprehension(work, element, &mut visited)
                && !subtree_has_comprehension(work, source, &mut visited)
            {
                ready.push((comp_id, parent));
            }
        }
        if ready.is_empty() {
            if let Some(comp_id) = first_comprehension(work) {
                return Err(EvalError::expansion_refused(
                    "E051",
                    "array comprehension source resolves through a cycle",
                    work,
                    comp_id,
                ));
            }
            return Ok(());
        }
        for (comp_id, parent) in ready {
            // A live check-owned comprehension expands like any other, but
            // the main walk must keep skipping what it emits: the check
            // phase owns the predicate. Record every emitted node, so the
            // predicate cannot fail the walk before the check reports it.
            let check_owned = work.check_nodes.contains(&comp_id);
            let before = work.arena.len();
            expand_one(work, comp_id, parent, &mut pass)?;
            if check_owned {
                let after = work.arena.len();
                work.check_nodes
                    .extend((before..after).map(|index| NodeId(index as u32)));
            }
        }
    }
}

/// Nodes reachable by value from every stored check predicate (L-P12): a
/// comprehension inside one is owned by the check phase, not the walk.
/// `Ref` targets are not followed — they name shared document values, not
/// part of the predicate.
fn live_check_nodes(module: &Module) -> HashSet<NodeId> {
    let mut out = HashSet::new();
    let mut stack: Vec<NodeId> = module
        .schema_checks
        .values()
        .flatten()
        .map(|rule| rule.expr)
        .collect();
    while let Some(id) = stack.pop() {
        if !out.insert(id) {
            continue;
        }
        if let Some(node) = module.get(id) {
            if !matches!(node, Node::Ref(_)) {
                stack.extend(secret::node_children(node));
            }
        }
    }
    out
}

/// Every live comprehension and the array it is the sole element of. Runs one
/// pass to build the sole-element → parent map, then collects the
/// comprehensions that own one.
fn comprehension_parents(module: &Module) -> Vec<(NodeId, NodeId)> {
    let mut sole_parent: HashMap<NodeId, NodeId> = HashMap::new();
    for (i, node) in module.arena.iter().enumerate() {
        if let Node::Array { elements } = node {
            if let [only] = elements.as_slice() {
                sole_parent.insert(*only, NodeId(i as u32));
            }
        }
    }
    let mut out = Vec::new();
    for (i, node) in module.arena.iter().enumerate() {
        if matches!(node, Node::Comprehension { .. }) {
            let id = NodeId(i as u32);
            if let Some(&parent) = sole_parent.get(&id) {
                out.push((id, parent));
            }
        }
    }
    out
}

/// Depth-first search over value children for any comprehension reachable
/// from `root`. An explicit stack and a visited set keep a malformed or
/// cyclic graph from recursing without bound.
fn subtree_has_comprehension(module: &Module, root: NodeId, visited: &mut HashSet<NodeId>) -> bool {
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        match module.get(id) {
            Some(Node::Comprehension { .. }) => return true,
            Some(node) => stack.extend(secret::node_children(node)),
            None => {}
        }
    }
    false
}

/// The lowest-id live comprehension, for the stalled-round diagnostic.
fn first_comprehension(module: &Module) -> Option<NodeId> {
    module.arena.iter().enumerate().find_map(|(i, node)| {
        matches!(node, Node::Comprehension { .. }).then_some(NodeId(i as u32))
    })
}

/// True when `id` is a free occurrence of the binder `binder` in an element
/// expression. The parser leaves a binder name as `Ident(binder)` unless a
/// `let` of the same name exists, in which case the name was rewritten to
/// `Ref(let_target)`; a binder shadows such a `let`, so `Ref` to the `let`'s
/// value is an occurrence too.
fn is_binder_occurrence(module: &Module, id: NodeId, binder: &str) -> bool {
    match module.get(id) {
        Some(Node::Ident(name)) => name == binder,
        Some(Node::Ref(target)) => module.bindings.get(binder) == Some(target),
        _ => false,
    }
}

/// True when every value under `root` is a literal shape; false on the first
/// refusal.
///
/// A comprehension source is read at expansion time, before evaluation, so it
/// must be closed. A `Ref` or an `Ident` is refused rather than followed: an
/// array that reads the document around it is not a literal, and resolving it
/// here would evaluate a second time what the walk evaluates anyway (with a
/// different, unreported budget). The refused name is never echoed: an
/// authored identifier can be a copy of secret material, and expansion
/// failures return before the evaluator's redaction pass (L-P12 review).
fn is_closed_literal(module: &Module, root: NodeId) -> bool {
    let mut seen = HashSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match module.get(id) {
            // Literal shapes. Any children they carry (array elements, table
            // values, a quantity's value, unary and binary operands) are part
            // of the source and are checked the same way.
            Some(
                node @ (Node::Literal(_)
                | Node::Array { .. }
                | Node::Table { .. }
                | Node::Quantity { .. }
                | Node::Unary { .. }
                | Node::Binary { .. }),
            ) => stack.extend(secret::node_children(node)),
            // Fail closed: a name, a reference, and every other shape.
            Some(_) | None => return false,
        }
    }
    true
}

/// Resolve the source `S` to the node ids of a statically-known, reference-
/// closed array literal. `S` must be a literal `[ ... ]` or an acyclic `let`
/// alias chain ending at one whose values are all literal shapes; a non-array
/// or an array that reads the document around it is refused (E050), and a
/// chain that revisits a node is a cycle (E051).
fn resolve_source(
    module: &Module,
    source: NodeId,
    comp_id: NodeId,
    clause: &Clause,
    pass: &Pass,
) -> Result<Vec<NodeId>, EvalError> {
    let let_targets: HashSet<NodeId> = module.bindings.values().copied().collect();
    let mut visited = HashSet::new();
    let mut cur = source;
    loop {
        // A hop is a document lookup, not a node emit, so the clock is read
        // here too: a long alias chain expands nothing at all.
        pass.sample(Some(clause))?;
        if !visited.insert(cur) {
            return Err(EvalError::expansion_refused(
                "E051",
                "array comprehension source resolves through a cycle",
                module,
                comp_id,
            ));
        }
        match module.get(cur) {
            Some(Node::Array { elements }) => {
                if !is_closed_literal(module, cur) {
                    return Err(EvalError::expansion_refused(
                        "E050",
                        "array comprehension source must be reference-closed: it contains a value that is not a literal",
                        module,
                        comp_id,
                    ));
                }
                return Ok(elements.clone());
            }
            Some(Node::Ref(target)) if let_targets.contains(target) => cur = *target,
            _ => {
                return Err(EvalError::expansion_refused(
                    "E050",
                    "array comprehension source must be a statically-known array literal",
                    module,
                    comp_id,
                ));
            }
        }
    }
}

/// Materialise one comprehension: replace its parent array's single element
/// with one copy of the element expression per source item, then neutralise
/// the comprehension node in place so the authored arena stays well formed.
fn expand_one(
    work: &mut Module,
    comp_id: NodeId,
    parent: NodeId,
    pass: &mut Pass,
) -> Result<(), EvalError> {
    let (element, binder, source) = match work.get(comp_id) {
        Some(Node::Comprehension {
            element,
            binder,
            source,
        }) => (*element, binder.clone(), *source),
        _ => return Ok(()),
    };
    let clause = Clause {
        span: work.node_spans.get(&comp_id).cloned(),
        file: work.node_files.get(&comp_id).cloned(),
    };
    let elements = resolve_source(work, source, comp_id, &clause, pass)?;
    let mut ctx = CopyCtx {
        subtree: element_subtree(work, element),
        map: HashMap::new(),
        reserved: Vec::new(),
        occurrences: Vec::new(),
        next_space: 1,
    };
    let mut new_ids = Vec::with_capacity(elements.len());
    for item in elements {
        // One clock read per item, whatever the item's element costs to
        // expand, so a source of many small items is bounded by the clock
        // and not only by the every-`CLOCK_SAMPLE_EVERY` sample in `emit`.
        pass.sample(Some(&clause))?;
        // A fresh memo per item: node sharing inside the element is copied
        // once per copy, and no copy may reuse another item's nodes.
        ctx.map.clear();
        ctx.reserved.clear();
        ctx.occurrences.clear();
        ctx.next_space = 1;
        new_ids.push(copy_element(
            work, element, &binder, item, pass, &clause, &mut ctx,
        )?);
    }
    if let Some(Node::Array { elements }) = work.get_mut(parent) {
        *elements = new_ids.clone();
    }
    for &id in &new_ids {
        work.add_edge(id, parent);
    }
    // The element expression has been copied out; its nodes are now
    // unreachable from any live value, but the walk still visits every node
    // in the graph, so make them inert before neutralising the comprehension
    // itself. Order matters: the copies above read the element subtree.
    neutralise_element(work, element);
    if let Some(slot) = work.get_mut(comp_id) {
        *slot = Node::Literal(Value::Null);
    }
    Ok(())
}

/// Node ids reachable from `root` by value edges, never through a `Ref`.
///
/// This is the element expression's own arena: the `let`s and sibling keys
/// its references point at are shared with the rest of the document and are
/// not part of it.
fn element_subtree(work: &Module, root: NodeId) -> HashSet<NodeId> {
    let mut out = HashSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !out.insert(id) {
            continue;
        }
        if let Some(node) = work.get(id) {
            if !matches!(node, Node::Ref(_)) {
                stack.extend(secret::node_children(node));
            }
        }
    }
    out
}

/// Replace the subtree rooted at `root` with inert `Literal(Null)` nodes.
///
/// The parser gives the element expression exactly one structural owner (the
/// comprehension's `element` edge), so after expansion nothing live reads it.
/// A `Ref` is replaced too, but its target is never followed: a non-binder
/// reference points at a shared `let` that the rest of the document still
/// uses, and following it would clobber that `let`.
fn neutralise_element(work: &mut Module, root: NodeId) {
    for id in element_subtree(work, root) {
        if let Some(slot) = work.get_mut(id) {
            *slot = Node::Literal(Value::Null);
        }
    }
}

/// One refusable complaint about a comprehension, attributed to the clause
/// the author wrote (design §7.2) rather than to a copy or to a node the
/// pass is walking when it notices.
fn clause_refused(code: &'static str, message: impl Into<String>, clause: &Clause) -> EvalError {
    EvalError::ExpansionRefused {
        code,
        message: message.into(),
        span: clause.span.clone(),
        file: clause.file.clone(),
    }
}

/// Identity of one reserved copy: a node of the authored element (or of a
/// source item), in a copy space. Space 0 is the element's own tree; every
/// binder occurrence opens a fresh space for the item substituted there, so
/// two occurrences of a binder never share one copy of an item and the arena
/// holds exactly the nodes the value is made of.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CopyKey {
    space: u32,
    node: NodeId,
}

/// State for one element copy: which nodes belong to the element, the copy
/// reserved for each of them, and the aliases and reservations still to be
/// filled in.
struct CopyCtx {
    /// Every node of the element expression (`element_subtree`).
    subtree: HashSet<NodeId>,
    /// Authored node in a copy space → its copy. A `Ref` between two nodes of
    /// the element must read the copy of its target, and a binder occurrence
    /// reads the copy of the item substituted for it, which lives in its own
    /// space.
    map: HashMap<CopyKey, NodeId>,
    /// `(copy key, copy)` in the order the copies were reserved. Read in
    /// reverse, every node is filled after the nodes it refers to.
    reserved: Vec<(CopyKey, NodeId)>,
    /// `(space, binder occurrence, fresh space)` in reservation order. An
    /// occurrence has no node of its own: its copy is the root of the fresh
    /// space opened for it.
    occurrences: Vec<(u32, NodeId, u32)>,
    /// The next unused copy space.
    next_space: u32,
}

/// Copy one element expression for one source item, and return the id of the
/// copy that stands for the element.
///
/// Two iterative passes, because the element is a document: the parser caps
/// expression nesting at 64 (E004, `parser::MAX_EXPR_DEPTH`), but one copy
/// also follows every alias, and a `Ref` chain or a deep item adds as many
/// levels as the document has nodes, not as the parser has nesting. Recursion
/// would refuse documents the parser accepted, and it would spend stack on
/// element size, which is the producer's to choose.
///
/// The walk below reserves a placeholder for every node the copy needs, in
/// the order a recursive copy would emit them, so node ids, charges, and
/// `Origin` records are fixed; `fill` computes each copy in reverse, so a node
/// is built from copies that already exist.
fn copy_element(
    work: &mut Module,
    element: NodeId,
    binder: &str,
    item: NodeId,
    pass: &mut Pass,
    clause: &Clause,
    ctx: &mut CopyCtx,
) -> Result<NodeId, EvalError> {
    let mut stack = vec![(element, 0u32, true)];
    while let Some((src, space, bind)) = stack.pop() {
        let key = CopyKey { space, node: src };
        if ctx.map.contains_key(&key) {
            continue;
        }
        let Some(node) = work.get(src) else {
            return Err(clause_refused(
                "E050",
                "array comprehension element references a missing node",
                clause,
            ));
        };
        let node = node.clone();
        if bind && is_binder_occurrence(work, src, binder) {
            // The occurrence is a fresh copy of the source item, which is
            // outside the binder's scope. Each occurrence opens its own space,
            // so two occurrences never share one copy of an item and the
            // arena holds exactly the nodes the value is made of. No node is
            // emitted for the occurrence itself.
            let fresh = ctx.next_space;
            ctx.next_space += 1;
            ctx.occurrences.push((space, src, fresh));
            stack.push((item, fresh, false));
            continue;
        }
        let id = emit(work, Node::Literal(Value::Null), src, binder, pass, clause)?;
        ctx.map.insert(key, id);
        ctx.reserved.push((key, id));
        match node {
            // A reference between two nodes of the element reads the copy of
            // its target, never the authored node the pass neutralises.
            Node::Ref(target) if ctx.subtree.contains(&target) => stack.push((target, space, bind)),
            // A reference out of the element keeps pointing at the same
            // target: only value children are copied.
            Node::Ref(_) => {}
            Node::Comprehension { .. }
            | Node::PatchDirective { .. }
            | Node::SchemaField { .. }
            | Node::SchemaTable { .. }
            | Node::SchemaArray { .. } => {
                return Err(clause_refused(
                    "E050",
                    "array comprehension element contains an unsupported construct",
                    clause,
                ));
            }
            node => {
                // Pushed in reverse so they are visited in source order.
                for child in secret::node_children(&node).into_iter().rev() {
                    stack.push((child, space, bind));
                }
            }
        }
    }

    // An occurrence's copy is the root of the fresh space opened for it, and
    // that space is reserved by now: every copy that refers to the occurrence
    // can be filled.
    for (space, occurrence, fresh) in &ctx.occurrences {
        let item_root = CopyKey {
            space: *fresh,
            node: item,
        };
        if let Some(&id) = ctx.map.get(&item_root) {
            ctx.map.insert(
                CopyKey {
                    space: *space,
                    node: *occurrence,
                },
                id,
            );
        }
    }
    // A copy is reserved before its children, and its children are always
    // visited, so the element has one unless the element itself is an
    // occurrence — which the occurrence map covers.
    let root = ctx
        .map
        .get(&CopyKey {
            space: 0,
            node: element,
        })
        .copied()
        .ok_or_else(|| {
            clause_refused(
                "E050",
                "array comprehension element references a missing node",
                clause,
            )
        })?;
    fill(work, ctx, clause)?;
    Ok(root)
}

/// Compute every reserved copy, from the innermost outwards.
///
/// The reservation order is a pre-order: a node is copied before the nodes it
/// refers to. Reversed, it visits every child before the node that reads it,
/// so each copy is built from copies that already exist and no recursion is
/// needed to assemble them.
fn fill(work: &mut Module, ctx: &mut CopyCtx, clause: &Clause) -> Result<(), EvalError> {
    for (key, id) in ctx.reserved.iter().rev().copied().collect::<Vec<_>>() {
        let rebuilt = rebuild(work, key, ctx, clause)?;
        if let Some(slot) = work.get_mut(id) {
            *slot = rebuilt.clone();
        }
        for child in secret::node_children(&rebuilt) {
            work.add_edge(child, id);
        }
    }
    Ok(())
}

/// The copy of one authored node, with every child read from `ctx.map` in the
/// node's own copy space.
///
/// A child that is not in the map is not part of the element or the item, and
/// keeps pointing at the authored node: a `Ref` out of the element reads a
/// shared `let` or an outer key, which the pass never neutralises.
fn rebuild(work: &Module, key: CopyKey, ctx: &CopyCtx, clause: &Clause) -> Result<Node, EvalError> {
    let copy_of = |id: NodeId| {
        ctx.map
            .get(&CopyKey {
                space: key.space,
                node: id,
            })
            .copied()
            .unwrap_or(id)
    };
    let Some(node) = work.get(key.node) else {
        return Err(clause_refused(
            "E050",
            "array comprehension element references a missing node",
            clause,
        ));
    };
    let rebuilt = match node {
        Node::Literal(value) => Node::Literal(value.clone()),
        Node::Ident(name) => Node::Ident(name.clone()),
        Node::Env { name, default } => Node::Env {
            name: name.clone(),
            default: default.map(copy_of),
        },
        Node::Secret { locator } => Node::Secret {
            locator: copy_of(*locator),
        },
        Node::ContentAddressed { media_type, data } => Node::ContentAddressed {
            media_type: copy_of(*media_type),
            data: copy_of(*data),
        },
        Node::Ref(target) => Node::Ref(if ctx.subtree.contains(target) {
            copy_of(*target)
        } else {
            *target
        }),
        Node::Interpolate { parts } => Node::Interpolate {
            parts: parts
                .iter()
                .map(|part| match part {
                    InterpPart::Expr(id) => InterpPart::Expr(copy_of(*id)),
                    InterpPart::Literal(text) => InterpPart::Literal(text.clone()),
                })
                .collect(),
        },
        Node::Binary { op, lhs, rhs } => Node::Binary {
            op: *op,
            lhs: copy_of(*lhs),
            rhs: copy_of(*rhs),
        },
        Node::Unary { op, expr } => Node::Unary {
            op: *op,
            expr: copy_of(*expr),
        },
        Node::Array { elements } => Node::Array {
            elements: elements.iter().map(|id| copy_of(*id)).collect(),
        },
        Node::Table { fields } => Node::Table {
            fields: fields
                .iter()
                .map(|(key, value)| (key.clone(), copy_of(*value)))
                .collect(),
        },
        Node::Quantity { value, unit } => Node::Quantity {
            value: copy_of(*value),
            unit: unit.clone(),
        },
        Node::ApplyConstraint { target, constraint } => Node::ApplyConstraint {
            target: copy_of(*target),
            constraint: constraint.clone(),
        },
        Node::Semantic { tag, inner } => Node::Semantic {
            tag: *tag,
            inner: copy_of(*inner),
        },
        // A valid element expression never holds one of these: a nested
        // comprehension was excluded by the readiness check, schemas and
        // patch directives are statement-level, not expressions. Refuse
        // rather than copy an unknown shape.
        Node::Comprehension { .. }
        | Node::PatchDirective { .. }
        | Node::SchemaField { .. }
        | Node::SchemaTable { .. }
        | Node::SchemaArray { .. } => {
            return Err(clause_refused(
                "E050",
                "array comprehension element contains an unsupported construct",
                clause,
            ));
        }
    };
    Ok(rebuilt)
}

/// Append one emitted node, charging it against the parse node cap, sampling
/// the wall clock, and recording its span/file and comprehension origin.
fn emit(
    work: &mut Module,
    node: Node,
    src: NodeId,
    binder: &str,
    pass: &mut Pass,
    clause: &Clause,
) -> Result<NodeId, EvalError> {
    if pass.cap != 0 && work.arena.len() >= pass.cap {
        return Err(clause_refused(
            "E029",
            format!(
                "parse budget exceeded: node limit {} reached while expanding an array comprehension",
                pass.cap
            ),
            clause,
        ));
    }
    pass.emitted = pass.emitted.wrapping_add(1);
    if pass.emitted.is_multiple_of(CLOCK_SAMPLE_EVERY) {
        pass.sample(Some(clause))?;
    }
    let id = work.add_node(node);
    if let Some(span) = work.node_spans.get(&src).cloned() {
        work.node_spans.insert(id, span);
    }
    if let Some(file) = work.node_files.get(&src).cloned() {
        work.node_files.insert(id, file);
    }
    work.origins.insert(
        id,
        Origin::Comprehension {
            clause_span: clause.span.clone(),
            binder: binder.to_string(),
        },
    );
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The copy is iterative, so a module that nests far past any document
    /// the parser accepts still expands: the pass spends no stack frame per
    /// level, and refusing a shape it can charge for would be a false
    /// refusal. The chain below is two orders of magnitude deeper than
    /// `parser::MAX_EXPR_DEPTH`, and one item copy is enough to build it.
    #[test]
    fn a_chain_far_deeper_than_the_parser_accepts_still_expands() {
        const CHAIN: usize = 4096;

        let mut module = crate::parse("out = [ x for x in [1] ]\n", "comp").expect("parses");
        let comp_id = first_comprehension(&module).expect("one comprehension");
        let parent = comprehension_parents(&module)
            .into_iter()
            .find(|(id, _)| *id == comp_id)
            .map(|(_, parent)| parent)
            .expect("the comprehension owns a parent array");
        let element = match module.get(comp_id) {
            Some(Node::Comprehension { element, .. }) => *element,
            _ => unreachable!("first_comprehension returns a comprehension"),
        };

        // Wrap the element in nested single-item arrays: one value-edge hop
        // per level, far deeper than any stack could hold.
        let mut chain = element;
        for _ in 0..CHAIN {
            chain = module.add_node(Node::Array {
                elements: vec![chain],
            });
        }
        match module.get_mut(comp_id) {
            Some(Node::Comprehension { element, .. }) => *element = chain,
            _ => unreachable!("first_comprehension returns a comprehension"),
        }

        expand_all(&mut module, &Budget::default(), None).expect("expands without recursion");
        assert!(!has_comprehension(&module));

        let copied = match module.get(parent) {
            Some(Node::Array { elements }) if elements.len() == 1 => elements[0],
            _ => unreachable!("the parent array holds one copy per source item"),
        };
        let mut depth = 0usize;
        let mut cursor = copied;
        while let Some(Node::Array { elements }) = module.get(cursor) {
            assert_eq!(elements.len(), 1, "one element per level");
            depth += 1;
            cursor = elements[0];
        }
        assert_eq!(depth, CHAIN, "the copy keeps the authored nesting");
        assert!(
            matches!(module.get(cursor), Some(Node::Literal(Value::Int(1)))),
            "the binder occurrence at the bottom became the item"
        );
    }

    /// A cycle inside the element of a programmatically built module must
    /// stop the pass rather than recurse forever: the copy is reserved
    /// before its children, so the second visit finds a stable id.
    #[test]
    fn a_cyclic_element_terminates() {
        let mut module = crate::parse("out = [ x for x in [1] ]\n", "comp").expect("parses");
        let comp_id = first_comprehension(&module).expect("one comprehension");
        let a = module.add_node(Node::Array {
            elements: Vec::new(),
        });
        let b = module.add_node(Node::Array { elements: vec![a] });
        match module.get_mut(a) {
            Some(Node::Array { elements }) => *elements = vec![b],
            _ => unreachable!("just added"),
        }
        match module.get_mut(comp_id) {
            Some(Node::Comprehension { element, .. }) => *element = a,
            _ => unreachable!("first_comprehension returns a comprehension"),
        }

        expand_all(&mut module, &Budget::default(), None).expect("terminates");
        assert!(!has_comprehension(&module));
    }

    fn hand(nodes: Vec<Node>, bindings: &[(&str, u32)], root: Option<u32>) -> Module {
        let mut module = crate::parse("out = 1\n", "hand").expect("parses");
        module.arena.clear();
        module.graph.clear();
        module.node_to_graph.clear();
        for node in nodes {
            module.add_node(node);
        }
        module.bindings = bindings
            .iter()
            .map(|(name, id)| ((*name).to_string(), NodeId(*id)))
            .collect();
        module.root = root.map(NodeId);
        module.node_spans.clear();
        module.node_files.clear();
        module
    }

    fn set_comp(module: &mut Module, comp: NodeId, element: NodeId, source: NodeId) {
        match module.get_mut(comp) {
            Some(Node::Comprehension {
                element: slot_element,
                source: slot_source,
                ..
            }) => {
                *slot_element = element;
                *slot_source = source;
            }
            _ => unreachable!("set_comp on a comprehension"),
        }
    }

    #[test]
    fn recursion_check_host_built_refs_cycles_and_edges() {
        // Host-built Ref to the owner let inside the element is a free
        // reference (never a binder occurrence) and refuses E061.
        let mut module = hand(Vec::new(), &[], None);
        let literal = module.add_node(Node::Literal(Value::Int(1)));
        let source = module.add_node(Node::Array {
            elements: vec![literal],
        });
        let comp = module.add_node(Node::Comprehension {
            element: NodeId(0),
            binder: "x".to_string(),
            source: NodeId(0),
        });
        let owner = module.add_node(Node::Array {
            elements: vec![comp],
        });
        let reference = module.add_node(Node::Ref(owner));
        set_comp(&mut module, comp, reference, source);
        module.bindings.insert("x".to_string(), owner);
        let error = check_no_comprehension_recursion(&module)
            .expect_err("a host-built Ref to the owner let is free");
        assert_eq!(error.code(), "E061");

        // A host-built Ref to a non-owner let is judged indirect: y's
        // definition reaches the owner x.
        let mut module = hand(Vec::new(), &[], None);
        let literal = module.add_node(Node::Literal(Value::Int(1)));
        let source = module.add_node(Node::Array {
            elements: vec![literal],
        });
        let comp = module.add_node(Node::Comprehension {
            element: NodeId(0),
            binder: "q".to_string(),
            source: NodeId(0),
        });
        let owner = module.add_node(Node::Array {
            elements: vec![comp],
        });
        let y_definition = module.add_node(Node::Array {
            elements: Vec::new(),
        });
        let reaches_owner = module.add_node(Node::Ref(owner));
        let reference_y = module.add_node(Node::Ref(y_definition));
        set_comp(&mut module, comp, reference_y, source);
        if let Some(Node::Array { elements }) = module.get_mut(y_definition) {
            elements.push(reaches_owner);
        }
        module.bindings.insert("x".to_string(), owner);
        module.bindings.insert("y".to_string(), y_definition);
        let error = check_no_comprehension_recursion(&module)
            .expect_err("the non-owner let reaches the owner indirectly");
        assert_eq!(error.code(), "E061");

        // A host-built parent cycle terminates; the nearest MATCHING owner
        // wins (field a at distance 1 does not match, binding b at 2 does).
        let mut module = hand(Vec::new(), &[], Some(0));
        let table = module.add_node(Node::Table {
            fields: Default::default(),
        });
        let array = module.add_node(Node::Array {
            elements: Vec::new(),
        });
        let literal = module.add_node(Node::Literal(Value::Int(1)));
        let source = module.add_node(Node::Array {
            elements: vec![literal],
        });
        let comp = module.add_node(Node::Comprehension {
            element: NodeId(0),
            binder: "q".to_string(),
            source: NodeId(0),
        });
        let reaches_table = module.add_node(Node::Ref(table));
        set_comp(&mut module, comp, reaches_table, source);
        if let Some(Node::Array { elements }) = module.get_mut(array) {
            *elements = vec![table, comp];
        }
        if let Some(Node::Table { fields }) = module.get_mut(table) {
            fields.insert("a".to_string(), array);
        }
        module.root = Some(table);
        module.bindings.insert("b".to_string(), table);
        let error = check_no_comprehension_recursion(&module)
            .expect_err("the cycle terminates and finds the matching owner");
        assert_eq!(error.code(), "E061");

        // The annotation Constraint edge reaches an owner: the comprehension
        // is in the constraint expression, annotated on a field of the let.
        let mut module = hand(Vec::new(), &[], Some(0));
        let table = module.add_node(Node::Table {
            fields: Default::default(),
        });
        let field_value = module.add_node(Node::Literal(Value::Int(1)));
        let source = module.add_node(Node::Array {
            elements: vec![field_value],
        });
        let comp = module.add_node(Node::Comprehension {
            element: NodeId(0),
            binder: "q".to_string(),
            source: NodeId(0),
        });
        let reaches_table = module.add_node(Node::Ref(table));
        set_comp(&mut module, comp, reaches_table, source);
        if let Some(Node::Table { fields }) = module.get_mut(table) {
            fields.insert("v".to_string(), field_value);
        }
        module.annotations.insert(
            field_value,
            vec![crate::ir::Annotation {
                kind: crate::ir::AnnotationKind::Constraint {
                    source: "value >= 0".to_string(),
                    expr: comp,
                },
                path: "v".to_string(),
                span: crate::diag::Span {
                    line: 1,
                    column: 1,
                    end_line: 1,
                    end_column: 1,
                },
            }],
        );
        module.bindings.insert("x".to_string(), table);
        // The annotation predicate is a consumer: the comprehension is checked
        // but has no owner path, so it must not refuse.
        assert!(checked_comprehensions(&module).contains(&comp));
        check_no_comprehension_recursion(&module)
            .expect("an annotation predicate is a consumer, not an owner");

        // The repeated-body, body_fields and merge-candidate edges reach the
        // surviving table (and through it the binding owner).
        for edge in ["repeated", "body_fields", "merge"] {
            let mut module = hand(Vec::new(), &[], None);
            let table = module.add_node(Node::Table {
                fields: Default::default(),
            });
            let literal = module.add_node(Node::Literal(Value::Int(1)));
            let source = module.add_node(Node::Array {
                elements: vec![literal],
            });
            let comp = module.add_node(Node::Comprehension {
                element: NodeId(0),
                binder: "q".to_string(),
                source: NodeId(0),
            });
            let reaches_table = module.add_node(Node::Ref(table));
            set_comp(&mut module, comp, reaches_table, source);
            match edge {
                "repeated" => {
                    let body = module.add_node(Node::Table {
                        fields: Default::default(),
                    });
                    if let Some(Node::Table { fields }) = module.get_mut(body) {
                        fields.insert("a".to_string(), comp);
                    }
                    module.repeated_tables.insert(table, vec![body]);
                }
                "body_fields" => {
                    let mut fields = indexmap::IndexMap::new();
                    fields.insert("a".to_string(), comp);
                    module.body_fields.insert(table, fields);
                }
                "merge" => {
                    module.merge_pending.insert(
                        table,
                        vec![crate::unify::PendingMerge {
                            path: "a".to_string(),
                            local: "a".to_string(),
                            candidates: vec![crate::unify::MergeCandidate {
                                node: comp,
                                source: crate::unify::MergeSource::new(
                                    crate::unify::MergePriority::Local,
                                    None,
                                    1,
                                    "hand",
                                ),
                            }],
                        }],
                    );
                }
                _ => unreachable!(),
            }
            module.bindings.insert("x".to_string(), table);
            let error = match check_no_comprehension_recursion(&module) {
                Ok(()) => panic!("{edge} edge missed"),
                Err(error) => error,
            };
            assert_eq!(error.code(), "E061", "{edge}");
        }
    }

    #[test]
    fn recursion_check_checked_set_covers_module_collections() {
        for source in [
            "profile \"p\" { v = [1 for q in [1]] }\n",
            "@patch(\"x\", [1 for q in [1]])\nx = 0\n",
            "schema { check { ok = [1 for q in [1]] == [1] } }\n",
            "# @constraint: value >= 1\nlet a = 1\nt = { v = [a for q in [1]] }\n",
            "schema { t = Table { v = Int(default = [1 for q in [1]]) } }\n",
            "schema { named = Table { v = Int(default = [1 for q in [1]]) } }\n",
            "schema { t = OneOf(Table { v = Int(default = [1 for q in [1]]) }, Int) }\n",
            "t { a = [1 for q in [1]] }\nt { a = 2 }\n",
        ] {
            let module = crate::parse(source, "checked").expect("parses");
            let comps: Vec<NodeId> = module
                .arena
                .iter()
                .enumerate()
                .filter(|(_, node)| matches!(node, Node::Comprehension { .. }))
                .map(|(index, _)| NodeId(index as u32))
                .collect();
            assert!(!comps.is_empty(), "{source:?}");
            let checked = checked_comprehensions(&module);
            for comp in comps {
                assert!(checked.contains(&comp), "{source:?} missed {comp:?}");
            }
        }
    }

    #[test]
    fn recursion_check_large_target_set_is_linear() {
        // 32,000 distinct element targets and 3,000 aliases: membership is
        // tested against the borrowed cache sets, never a per-owner
        // clone/union (which would copy ~96M target entries).
        let mut module = hand(Vec::new(), &[], None);
        let mut references = Vec::new();
        for index in 0..32_000 {
            let target = module.add_node(Node::Literal(Value::Int(index)));
            references.push(module.add_node(Node::Ref(target)));
        }
        let element = module.add_node(Node::Array {
            elements: references,
        });
        let literal = module.add_node(Node::Literal(Value::Int(0)));
        let source = module.add_node(Node::Array {
            elements: vec![literal],
        });
        let comp = module.add_node(Node::Comprehension {
            element,
            binder: "q".to_string(),
            source,
        });
        let owner = module.add_node(Node::Array {
            elements: vec![comp],
        });
        module.bindings.insert("x".to_string(), owner);
        for index in 0..3_000 {
            let alias = module.add_node(Node::Ref(owner));
            module.bindings.insert(format!("b{index}"), alias);
        }
        let started = std::time::Instant::now();
        check_no_comprehension_recursion(&module).expect("targets and aliases are not recursion");
        assert!(
            started.elapsed().as_secs() < 10,
            "the check stayed linear: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn recursion_check_samples_the_wall_clock() {
        // A deadline already in the past trips the shared X002 backstop once
        // the state sample crosses CHECK_CLOCK_SAMPLE_EVERY.
        let mut module = hand(Vec::new(), &[], None);
        let mut references = Vec::new();
        for index in 0..2_000 {
            let target = module.add_node(Node::Literal(Value::Int(index)));
            references.push(module.add_node(Node::Ref(target)));
        }
        let element = module.add_node(Node::Array {
            elements: references,
        });
        let literal = module.add_node(Node::Literal(Value::Int(0)));
        let source = module.add_node(Node::Array {
            elements: vec![literal],
        });
        let comp = module.add_node(Node::Comprehension {
            element,
            binder: "q".to_string(),
            source,
        });
        let owner = module.add_node(Node::Array {
            elements: vec![comp],
        });
        module.bindings.insert("x".to_string(), owner);
        let error = run_recursion_check(
            &module,
            None,
            recursion_state_cap(&module),
            Some(Instant::now()),
            1,
        )
        .expect_err("the clock samples");
        assert_eq!(error.code(), "X002");
        assert!(matches!(
            error,
            EvalError::BudgetExceeded {
                kind: BudgetKind::WallClock,
                limit: 1,
                ..
            }
        ));
    }

    #[test]
    fn recursion_check_out_of_range_parent_ids_do_not_panic() {
        let module = crate::parse("out = [1 for q in [1]]\n", "range").expect("parses");
        let comp = first_comprehension(&module).expect("one comprehension");
        let mut module = module;
        module.repeated_tables.insert(NodeId(999), vec![comp]);
        module.body_fields.insert(NodeId(998), Default::default());
        module.profiles.insert("p".to_string(), NodeId(996));
        module.merge_pending.insert(
            NodeId(997),
            vec![crate::unify::PendingMerge {
                path: "a".to_string(),
                local: "a".to_string(),
                candidates: vec![crate::unify::MergeCandidate {
                    node: comp,
                    source: crate::unify::MergeSource::new(
                        crate::unify::MergePriority::Local,
                        None,
                        1,
                        "hand",
                    ),
                }],
            }],
        );
        assert!(checked_comprehensions(&module).contains(&comp));
        check_no_comprehension_recursion(&module)
            .expect("out-of-range collection keys are not parent paths");
    }

    #[test]
    fn recursion_check_alias_heavy_legal_document_stays_under_cap() {
        // 300 aliases make 300 owner states that share one binder set; the
        // element scan must be cached per state, or the legal document trips
        // the state cap (the round-1 High finding).
        let ones = (0..100).map(|_| "1").collect::<Vec<_>>().join(", ");
        let mut source = format!("base = [ [{ones}] for x in [1] ]\n");
        for index in 0..300 {
            source.push_str(&format!("let b{index} = base\n"));
        }
        let module = crate::parse(&source, "aliases").expect("parses");
        let comp = first_comprehension(&module).expect("one comprehension");
        assert!(checked_comprehensions(&module).contains(&comp));
        check_no_comprehension_recursion(&module).expect("aliases are not comprehension recursion");
    }

    #[test]
    fn recursion_check_state_cap_is_x001() {
        let module = crate::parse("let xs = [xs for x in [1]]\n", "cap").expect("parses");
        let comp = first_comprehension(&module).expect("one comprehension");
        let error =
            check_no_comprehension_recursion_with_cap(&module, 1).expect_err("the small cap trips");
        assert_eq!(error.code(), "X001");
        assert_eq!(
            error.to_string(),
            "comprehension recursion check exceeded the state limit (1 states)"
        );
        let span = error.span().expect("the trip carries a span");
        let want = module.node_spans.get(&comp).expect("the clause has a span");
        assert_eq!(
            (span.line, span.column, span.end_line, span.end_column),
            (want.line, want.column, want.end_line, want.end_column),
            "the trip names the comprehension clause being checked"
        );
        assert_ne!(error.code(), "E061", "the cap never proves recursion");
    }
}
