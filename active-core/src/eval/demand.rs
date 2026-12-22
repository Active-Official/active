//! L-P40 — demand-driven evaluation: the closure of one value path.
//!
//! `Demand` is an explicit, deterministic input to the evaluator. `All`
//! is today's whole-document walk; `Cone(P)` materialises only the nodes
//! that shape `P` and everything `P` depends on, so an undemanded
//! pathological subtree cannot deny service to the demanded cone
//! (LANG-C-013). The whole-document static phase and every safety gate
//! run before any demand walk, so a cone never hides a budget trip
//! (see `spec/budgets.md` §2).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::diag::Diagnostic;
use crate::ir::{AnnotationKind, Module, Node, NodeId, PatchOp, Value};
use crate::secret::{node_children, SecretRedactor};

use super::EvalError;

/// What an evaluation is asked to materialise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Demand {
    /// Every arena node the full walk reaches today. The default for
    /// every existing entry point; output stays byte-identical.
    All,
    /// The closure of one value path (or top-level `let` binding name):
    /// the node at the path, its value dependencies, the ancestor
    /// containers that shape it, and the transform inputs that write
    /// into the closure.
    Cone(String),
}

/// The materialised node set for one demand: an arena-indexed bit set
/// for `Cone`, or "everything" for `All`.
#[derive(Debug, Clone)]
pub enum Closure {
    All,
    Cone {
        path: String,
        members: Vec<bool>,
        count: usize,
        /// Extra demanded paths a §2.2.5 check reads that no value node
        /// carries yet — an absent root key a schema default would fill.
        /// Validation of such a field must still run so the check sees
        /// the value the full run sees. Sorted and deduped.
        paths: Vec<String>,
    },
    /// L-P33 overlay apply: the whole evaluated document (root, selected
    /// profile, patches, schema inputs) without inactive profile bodies
    /// or undemanded bindings. Post-walk transforms and validation run
    /// over the whole tree, like `All`.
    Set {
        members: Vec<bool>,
        count: usize,
    },
}

impl Closure {
    /// Every arena node (the default demand).
    pub fn all() -> Self {
        Closure::All
    }

    /// Whether `id` is materialised under this closure.
    pub fn contains(&self, id: NodeId) -> bool {
        match self {
            Closure::All => true,
            Closure::Cone { members, .. } | Closure::Set { members, .. } => {
                members.get(id.0 as usize).copied().unwrap_or(false)
            }
        }
    }

    /// The demanded path, or `None` for `All` and a root closure.
    pub fn path(&self) -> Option<&str> {
        match self {
            Closure::All | Closure::Set { .. } => None,
            Closure::Cone { path, .. } => Some(path.as_str()),
        }
    }

    /// Whether `path` is an extra demanded path (`§2.2.5`): a check in
    /// the closure reads it but no value node carries it, so the field
    /// must be validated anyway (a schema default fill can then supply
    /// the operand the check needs). `All` and a root closure demand
    /// every path.
    pub fn demands_path(&self, path: &str) -> bool {
        match self {
            Closure::All | Closure::Set { .. } => true,
            Closure::Cone { paths, .. } => paths.binary_search_by(|p| p.as_str().cmp(path)).is_ok(),
        }
    }

    /// The number of materialised nodes, or `None` for `All`.
    pub fn member_count(&self) -> Option<usize> {
        match self {
            Closure::All => None,
            Closure::Cone { count, .. } | Closure::Set { count, .. } => Some(*count),
        }
    }
}

/// True when `path` is the cone root `cone`, an ancestor of it, or a
/// descendant of it — the paths a cone materialises (`§2.2`). Comparing
/// on segment boundaries (`.`, `[`, end of string) keeps `a.b` from
/// matching the unrelated key `a.bc`, and lets an array element `a[0]`
/// sit inside the cone `a`.
pub fn path_in_cone(path: &str, cone: &str) -> bool {
    path == cone || starts_with_segment(path, cone) || starts_with_segment(cone, path)
}

/// True when `long` begins with `short` at a segment boundary: the byte
/// after `short` is `.`, `[`, or the end of the string.
fn starts_with_segment(long: &str, short: &str) -> bool {
    long.len() > short.len()
        && long.as_bytes().starts_with(short.as_bytes())
        && matches!(long.as_bytes().get(short.len()), Some(b'.' | b'['))
}

/// Compute the closure of `path` over `module` (`§2.2`). Returns `None`
/// when `path` is not a dotted path through the document root (a binding
/// name or an indexed path): the caller then keeps its existing
/// projection fallback, so those spellings behave as they always have.
///
/// Membership is the set of nodes whose value path lies in the cone set
/// (the demanded subtree, its ancestors, and every value under it), plus
/// the document root, plus the transform and structural inputs the
/// demanded paths read (`§2.2.3`-`§2.2.4`), closed over the value
/// dependencies (`node_children` and a `PatchOp::Set` value). A table
/// reached as a value — an array element, an alias target, a profile
/// body — has no rooted paths, so its whole content is brought in; a
/// table on the demanded spine contributes only its path members, which
/// keeps an undemanded sibling's value out.
/// Local deadline/work counter for the demand-cone closure walk.
struct DemandTicks {
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    ticks: u64,
    limit: u64,
}

impl DemandTicks {
    fn new(deadline: Option<std::time::Instant>, wall_limit: u64, limit: u64) -> Self {
        Self {
            deadline,
            wall_limit,
            ticks: 0,
            limit,
        }
    }

    fn tick(&mut self, module: &Module, node: NodeId, amount: u64) -> Result<(), EvalError> {
        let before = self.ticks;
        self.ticks = self.ticks.saturating_add(amount.max(1));
        if self.ticks > self.limit {
            return Err(EvalError::budget_exceeded(
                crate::eval::BudgetKind::Nodes,
                self.limit,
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

    fn nodes_error(&self, module: &Module, node: NodeId) -> EvalError {
        EvalError::budget_exceeded(
            crate::eval::BudgetKind::Nodes,
            self.limit,
            module,
            Some(node),
        )
    }

    fn pending_error(&self, module: &Module, node: NodeId) -> EvalError {
        EvalError::budget_exceeded(
            crate::eval::BudgetKind::Nodes,
            MAX_CONE_PATH_ENTRIES as u64,
            module,
            Some(node),
        )
    }

    fn charge_path_bytes(
        &mut self,
        module: &Module,
        node: NodeId,
        bytes: usize,
    ) -> Result<(), EvalError> {
        if bytes > 0 {
            self.tick(module, node, (bytes as u64 / 64).max(1))?;
        }
        Ok(())
    }
}

const MAX_CONE_PATH_DEPTH: usize = 256;
const MAX_CONE_PATH_ENTRIES: usize = 65_536;
const MAX_CONE_PATH_BYTES: usize = 16_000_000;

/// All document paths per node for the demand cone, with the same
/// cycle/depth/entry bounds and byte-aware metering as the static path
/// map. A shared node keeps every alias path so a cone through one alias
/// still sees the whole demanded subtree.
fn cone_value_paths(
    module: &Module,
    work: &mut DemandTicks,
) -> Result<HashMap<NodeId, Vec<String>>, EvalError> {
    enum PathStep {
        Enter {
            id: NodeId,
            path: String,
            depth: usize,
        },
        Exit(NodeId),
    }
    let Some(root) = module.root else {
        return Ok(HashMap::new());
    };
    let root_id = root;
    let mut paths: HashMap<NodeId, Vec<String>> = HashMap::new();
    let mut active: HashSet<NodeId> = HashSet::new();
    let mut stack = vec![PathStep::Enter {
        id: root,
        path: String::new(),
        depth: 0,
    }];
    let mut entries = 0usize;
    let mut total_bytes = 0usize;
    while let Some(step) = stack.pop() {
        match step {
            PathStep::Exit(id) => {
                active.remove(&id);
            }
            PathStep::Enter { id, path, depth } => {
                work.tick(module, id, 1)?;
                if depth > MAX_CONE_PATH_DEPTH || entries >= MAX_CONE_PATH_ENTRIES {
                    return Err(work.nodes_error(module, id));
                }
                if !active.insert(id) {
                    return Err(work.nodes_error(module, id));
                }
                stack.push(PathStep::Exit(id));
                match module.get(id) {
                    Some(Node::Table { fields }) => {
                        for (key, child) in fields {
                            work.tick(module, *child, 1)?;
                            let bytes = path.len().saturating_add(key.len()).saturating_add(1);
                            work.charge_path_bytes(module, *child, bytes)?;
                            if entries >= MAX_CONE_PATH_ENTRIES
                                || depth >= MAX_CONE_PATH_DEPTH
                                || total_bytes.saturating_add(bytes) > MAX_CONE_PATH_BYTES
                            {
                                return Err(work.nodes_error(module, *child));
                            }
                            entries += 1;
                            total_bytes = total_bytes.saturating_add(bytes);
                            let child_path = if path.is_empty() {
                                key.clone()
                            } else {
                                format!("{path}.{key}")
                            };
                            // The map entry retains its own copy beside the
                            // path string on the traversal stack.
                            work.charge_path_bytes(module, *child, child_path.len())?;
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
                            work.tick(module, *child, 1)?;
                            let index_text = index.to_string();
                            let bytes = path
                                .len()
                                .saturating_add(index_text.len())
                                .saturating_add(2);
                            work.charge_path_bytes(module, *child, bytes)?;
                            if entries >= MAX_CONE_PATH_ENTRIES
                                || depth >= MAX_CONE_PATH_DEPTH
                                || total_bytes.saturating_add(bytes) > MAX_CONE_PATH_BYTES
                            {
                                return Err(work.nodes_error(module, *child));
                            }
                            entries += 1;
                            total_bytes = total_bytes.saturating_add(bytes);
                            let child_path = format!("{path}[{index}]");
                            work.charge_path_bytes(module, *child, child_path.len())?;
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
    for values in paths.values_mut() {
        let bytes: usize = values.iter().map(String::len).sum();
        work.tick(module, root_id, values.len() as u64)?;
        work.charge_path_bytes(module, root_id, bytes)?;
        values.sort();
        values.dedup();
    }
    Ok(paths)
}

/// Deterministic path -> node index over every retained cone alias path,
/// metered before building and sorting.
fn build_cone_path_index<'a>(
    module: &Module,
    node: NodeId,
    paths: &'a HashMap<NodeId, Vec<String>>,
    work: &mut DemandTicks,
) -> Result<HashMap<&'a str, NodeId>, EvalError> {
    let mut entries: Vec<(&'a str, NodeId)> = Vec::new();
    for (id, node_paths) in paths {
        work.tick(module, *id, 1)?;
        for path in node_paths {
            work.charge_path_bytes(module, *id, path.len())?;
            entries.push((path.as_str(), *id));
        }
    }
    work.tick(module, node, entries.len() as u64)?;
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0).then(left.1 .0.cmp(&right.1 .0)));
    Ok(entries.into_iter().collect())
}

pub(crate) fn cone_closure_budgeted(
    module: &Module,
    path: &str,
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    tick_limit: u64,
) -> Result<Option<Closure>, EvalError> {
    let mut work = DemandTicks::new(deadline, wall_limit, tick_limit);
    let Some(root) = module.root else {
        return Ok(None);
    };
    // Resolve through the root table only: a cone is a document subtree.
    work.charge_path_bytes(module, root, path.len())?;
    {
        let mut id = root;
        for segment in path.split('.') {
            work.tick(module, id, 1)?;
            let Some(Node::Table { fields }) = module.get(id) else {
                return Ok(None);
            };
            let Some(next) = fields.get(segment) else {
                return Ok(None);
            };
            id = *next;
        }
    }
    let n = module.arena.len();
    work.tick(module, root, (n as u64 / 256).max(1))?;
    let paths = cone_value_paths(module, &mut work)?;
    let mut members = vec![false; n];
    // Subtree expansion is tracked apart from membership so a subtree whose
    // root is already a path member still has every child walked (§2.2.3).
    let mut expanded = vec![false; n];
    let mut stack: Vec<NodeId> = Vec::new();
    // The root shapes every cone and carries no value path of its own.
    mark(root, &mut members, &mut stack);
    // Path members: the demanded subtree, its ancestors, and every value
    // under it. A sibling's path is not in the cone set, so it stays out.
    for (id, node_paths) in &paths {
        for p in node_paths {
            work.tick(module, *id, 1)?;
            if path_in_cone(p, path) {
                mark(*id, &mut members, &mut stack);
                break;
            }
        }
    }
    // Structural and transform inputs the demanded paths read regardless
    // of their own paths: the envelope the post-walk verification reads,
    // the profile selector and bodies the merge reads, a patch whose
    // target is in the cone, and the candidates of an in-cone merge.
    if let Some(envelope) = crate::envelope::envelope_root(module) {
        include_subtree(
            module,
            envelope,
            &mut members,
            &mut expanded,
            &mut stack,
            &mut work,
        )?;
    }
    // Document-level selector keys are always demanded. They are a handful
    // of tiny nodes a whole-document diagnostic or the envelope gate reads
    // (`active_profile` drives W002, and `effective_profile` is derived
    // from the evaluated `active_profile`), so dropping them under a cone
    // lost `W002` and left the gate seeing no profile.
    if let Some(Node::Table { fields }) = module.get(root) {
        for key in ["active_mode", "active_capabilities", "active_profile"] {
            if let Some(&selector) = fields.get(key) {
                include_subtree(
                    module,
                    selector,
                    &mut members,
                    &mut expanded,
                    &mut stack,
                    &mut work,
                )?;
            }
        }
    }
    // The profile bodies are the merge inputs; a selector with no bodies
    // still reports W002 above, so this loop is empty in that case.
    for &body in module.profiles.values() {
        work.tick(module, body, 1)?;
        include_subtree(
            module,
            body,
            &mut members,
            &mut expanded,
            &mut stack,
            &mut work,
        )?;
    }
    // §2.2.6: the runtime secret seeds are material on every demand. The
    // seed text is computed by a `secret(...)` locator expression, so the
    // locator's whole subtree is a closure member whatever the demanded
    // path; otherwise the demand-scoped walk never evaluates an undemanded
    // locator and `SecretProfile::for_engine` never learns its text, so a
    // demanded value that copies that text exports in the clear
    // (`cone_value(P) != project(full_value, P)`). The set is a subset of
    // the full walk's, so the cone can never refuse where the full run
    // succeeds. One linear scan of the arena, the same order the closure
    // already pays for `value_paths`.
    for index in 0..n {
        let id = NodeId(index as u32);
        work.tick(module, id, 1)?;
        if matches!(module.get(id), Some(Node::Secret { .. })) {
            include_subtree(
                module,
                id,
                &mut members,
                &mut expanded,
                &mut stack,
                &mut work,
            )?;
        }
    }
    let mut alias_index: Option<HashMap<&str, NodeId>> = None;
    for &patch in &module.patches {
        work.tick(module, patch, 1)?;
        let Some(Node::PatchDirective { op }) = module.get(patch) else {
            continue;
        };
        work.charge_path_bytes(module, patch, op_path_bytes(op))?;
        // A rename writes its destination as well as its source, so it is
        // a member when either path lies in the cone; when only the
        // destination does, the source subtree comes along so the moved
        // value materialises (§2.2.3). Any other directive is a member
        // only when its target is in the cone. A directive that writes the
        // envelope is always a member: the envelope subtree is always part
        // of the cone (it gates E035), so a write into it must run, or the
        // post-transform gate would read an unpatched envelope (§2.2.4).
        let demanded = match op {
            PatchOp::Set { path: target, .. } | PatchOp::Remove { path: target } => {
                path_in_cone(target, path) || crate::envelope::is_envelope_path(target)
            }
            PatchOp::Rename { from, to } => {
                let dest = crate::ir::rename_destination(from, to);
                if path_in_cone(from, path) {
                    true
                } else if path_in_cone(&dest, path)
                    || crate::envelope::is_envelope_path(from)
                    || crate::envelope::is_envelope_path(&dest)
                {
                    if alias_index.is_none() {
                        alias_index =
                            Some(build_cone_path_index(module, patch, &paths, &mut work)?);
                    }
                    if let Some(source) = alias_index
                        .as_ref()
                        .and_then(|index| index.get(from.as_str()).copied())
                    {
                        include_subtree(
                            module,
                            source,
                            &mut members,
                            &mut expanded,
                            &mut stack,
                            &mut work,
                        )?;
                    }
                    true
                } else {
                    false
                }
            }
        };
        if demanded {
            mark(patch, &mut members, &mut stack);
        }
    }
    for (scope, pending) in &module.merge_pending {
        work.tick(module, *scope, 1)?;
        for entry in pending {
            work.tick(module, *scope, 1)?;
            work.charge_path_bytes(module, *scope, entry.path.len())?;
            // The cone names a document path, so membership is tested
            // against `path`, not the scope-relative `local`. A merge into
            // the envelope is always a member for the same reason a patch
            // that writes it is (§2.2.4).
            if path_in_cone(&entry.path, path) || crate::envelope::is_envelope_path(&entry.path) {
                mark(*scope, &mut members, &mut stack);
                for candidate in &entry.candidates {
                    work.tick(module, candidate.node, 1)?;
                    include_subtree(
                        module,
                        candidate.node,
                        &mut members,
                        &mut expanded,
                        &mut stack,
                        &mut work,
                    )?;
                }
            }
        }
    }
    // Schema-side validation inputs (§2.2.3): a field whose document
    // path lies in the cone is validated, and `validate_*` reads its
    // constraint arguments from the evaluated node map (`default`,
    // `requires`, the bounds, `pattern`, `format`, `enum_descriptions`,
    // and the blob constraints). An argument outside the cone reads as
    // absent — a lost default fill, or a spurious `T004`/`T003` — so
    // every in-cone field's arguments are materialised.
    if let Some(schema) = module.schema {
        // §2.2.3: every in-cone field's arguments are materialised. The
        // envelope subtree is always a member (it gates E035), so its
        // schema arguments are materialised too: a default under the
        // envelope must fill under a cone exactly as in the full run, or
        // the gate would read an unfilled payload and miss the E035 (§2.2.4).
        for cone in [path, "envelope"] {
            include_schema_inputs(
                module,
                schema,
                "",
                cone,
                &mut members,
                &mut expanded,
                &mut stack,
                &mut work,
            )?;
        }
    }
    // An annotation predicate on an in-cone key is validated against the
    // cone tree and reads its operands through the evaluated node map
    // (`predicate_value`). The predicate names its operands through `Ref`
    // nodes — `build_graph` resolves every binding `Ident` to a `Ref` —
    // so an operand outside the cone would read `None` and drop an
    // in-cone `T006` the full run emits.
    let mut binding_nodes: std::collections::HashSet<NodeId> = std::collections::HashSet::new();
    for (name, binding) in &module.bindings {
        work.tick(module, *binding, 1)?;
        work.charge_path_bytes(module, *binding, name.len())?;
        binding_nodes.insert(*binding);
    }
    for (node_id, anns) in &module.annotations {
        work.tick(module, *node_id, 1)?;
        for ann in anns {
            work.tick(module, *node_id, 1)?;
            work.charge_path_bytes(module, *node_id, ann.path.len())?;
            let AnnotationKind::Constraint { expr, .. } = &ann.kind else {
                continue;
            };
            // The gate `validate_annotations` applies through the result
            // tree: a `let`-binding annotation runs only when its node was
            // materialised; a key annotation when its path is in the cone.
            let demanded = if binding_nodes.contains(node_id) {
                members.get(node_id.0 as usize).copied().unwrap_or(false)
            } else {
                path_in_cone(&ann.path, path)
            };
            if !demanded {
                continue;
            }
            // `build_graph` rewrites every `Ident` that names a binding to
            // a `Ref` (and `value` to the annotated node), so the operand
            // subgraph reached from `expr` carries every `Ref` target the
            // predicate reads.
            include_subtree(
                module,
                *expr,
                &mut members,
                &mut expanded,
                &mut stack,
                &mut work,
            )?;
        }
    }
    // L-P22 contract checks: a check whose mapped read paths intersect
    // the cone (or a path another check demanded) runs, and its read
    // values enter the closure. Empty/unresolvable footprints always run.
    let contract_owners = if module.schema_checks.is_empty() {
        HashMap::new()
    } else {
        let (owners, truncated) =
            contract_owning_paths_budgeted(module, 65_536, |node, amount| {
                work.tick(module, node, amount)
            })?;
        if truncated {
            return Err(EvalError::budget_exceeded(
                crate::eval::BudgetKind::Nodes,
                tick_limit,
                module,
                None,
            ));
        }
        owners
    };
    // `demanded` is the check-driven path set the closure exposes; the
    // cone path itself is tracked separately so it is not reported as a
    // check-demanded name.
    let mut demanded: BTreeSet<String> = BTreeSet::new();
    let mut path_scope: BTreeSet<String> = BTreeSet::new();
    path_scope.insert(path.to_string());
    if !contract_owners.is_empty() {
        if alias_index.is_none() {
            alias_index = Some(build_cone_path_index(module, root, &paths, &mut work)?);
        }
        let path_index = alias_index.as_ref().expect("alias index built");
        let mut included: HashSet<(u32, usize)> = HashSet::new();
        loop {
            let mut changed = false;
            for (contract, owners) in &contract_owners {
                work.tick(module, *contract, 1)?;
                let Some(rules) = module.schema_checks.get(contract) else {
                    continue;
                };
                for (index, rule) in rules.iter().enumerate() {
                    work.tick(module, rule.expr, 1)?;
                    if crate::convert::schema_extract::is_decoded_check_sentinel(rule) {
                        continue;
                    }
                    if included.contains(&(contract.0, index)) {
                        continue;
                    }
                    let mut include = false;
                    let mut read_paths: Vec<String> = Vec::new();
                    for owner in owners {
                        work.tick(module, rule.expr, 1)?;
                        work.charge_path_bytes(module, rule.expr, owner.len())?;
                        match contract_check_paths_all(module, rule.expr, owner, &paths, &mut work)?
                        {
                            None => {
                                include = true;
                                break;
                            }
                            Some(candidates) => {
                                let mut scope_hit = false;
                                'candidates: for candidate in &candidates {
                                    for wanted in &path_scope {
                                        work.tick(module, rule.expr, 1)?;
                                        let compared = candidate.len().min(wanted.len()).max(1);
                                        work.charge_path_bytes(module, rule.expr, compared)?;
                                        if crate::eval::demand::path_in_cone(candidate, wanted) {
                                            scope_hit = true;
                                            break 'candidates;
                                        }
                                    }
                                }
                                if scope_hit {
                                    include = true;
                                    read_paths.extend(candidates);
                                }
                            }
                        }
                    }
                    if !include {
                        continue;
                    }
                    included.insert((contract.0, index));
                    changed = true;
                    mark(rule.expr, &mut members, &mut stack);
                    // The owning table is validated when its check runs,
                    // even when the table itself lies outside the cone.
                    for owner in owners {
                        work.charge_path_bytes(module, rule.expr, owner.len())?;
                        demanded.insert(owner.clone());
                        work.charge_path_bytes(module, rule.expr, owner.len())?;
                        path_scope.insert(owner.clone());
                        // Mark the owning table node only: marking its
                        // subtree would drag every undemanded contract key
                        // into validation.
                        if let Some(node) = path_index.get(owner.as_str()).copied() {
                            mark(node, &mut members, &mut stack);
                        }
                    }
                    for read in read_paths {
                        work.charge_path_bytes(module, rule.expr, read.len())?;
                        demanded.insert(read.clone());
                        work.charge_path_bytes(module, rule.expr, read.len())?;
                        path_scope.insert(read.clone());
                        let prefix_budget = read
                            .len()
                            .saturating_mul(read.bytes().filter(|byte| *byte == b'.').count() + 1);
                        work.charge_path_bytes(module, rule.expr, prefix_budget)?;
                        for prefix in path_prefixes(&read) {
                            work.tick(module, rule.expr, 1)?;
                            work.charge_path_bytes(module, rule.expr, prefix.len())?;
                            if let Some(node) = path_index.get(prefix.as_str()).copied() {
                                include_subtree(
                                    module,
                                    node,
                                    &mut members,
                                    &mut expanded,
                                    &mut stack,
                                    &mut work,
                                )?;
                            }
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    // §2.2.5: a check whose predicate reads a materialised value must be
    // evaluated for the cone; its `T009` belongs to the cone's report,
    // and §5 forbids fetching around a check, so bring in the check node
    // and its dependencies. One check's operand can be another check's
    // subject, so inclusion iterates to a fixpoint. The driver is a
    // worklist keyed on the two events that can pull a check in: a node
    // becoming a member, and a name becoming demanded. Every node is
    // pushed on `stack` once when it is first marked, so draining the
    // stack visits each new member once, and a check already in the
    // closure is skipped: each footprint edge is examined a bounded
    // number of times, linear in the closure edges (design §2.2), rather
    // than O(passes x arena). Every value dependency of a new member (a
    // `Ref` target, an inline expression part, an array element) is
    // expanded as it drains, so the result stays a pure function of the
    // module and the path.
    let mut footprint_cache: HashMap<NodeId, CheckFootprint> = HashMap::new();
    let mut footprints: Vec<(NodeId, CheckFootprint)> = Vec::new();
    for rule in module.schema_checks.values().flatten() {
        work.tick(module, rule.expr, 1)?;
        let shared = if let Some(shared) = footprint_cache.get(&rule.expr) {
            shared.clone()
        } else {
            let (ids, names) = check_footprint(module, rule.expr, &mut work)?;
            let shared = Arc::new((ids, names));
            footprint_cache.insert(rule.expr, shared.clone());
            shared
        };
        footprints.push((rule.expr, shared));
    }
    // Reverse indexes: a node id, or a demanded name, to the checks that
    // read it. Built once from the footprints, so an event reaches only
    // the checks it can actually pull in.
    let mut node_readers: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut name_readers: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, (_, shared)) in footprints.iter().enumerate() {
        work.tick(module, footprints[index].0, 1)?;
        for id in &shared.0 {
            work.tick(module, *id, 1)?;
            node_readers.entry(id.0).or_default().push(index);
        }
        for name in &shared.1 {
            work.charge_path_bytes(module, footprints[index].0, name.len())?;
            name_readers.entry(name.clone()).or_default().push(index);
        }
    }
    let n_checks = footprints.len();
    let mut state = CheckDemand {
        footprints,
        included: vec![false; n_checks],
        demanded,
        name_queue: Vec::new(),
    };
    while !stack.is_empty() || !state.name_queue.is_empty() {
        // A new member: expand its value dependencies and pull in every
        // check whose predicate ranges over it.
        while let Some(id) = stack.pop() {
            work.tick(module, id, 1)?;
            expand_node(
                module,
                &paths,
                id,
                &mut members,
                &mut expanded,
                &mut stack,
                &mut work,
            )?;
            if let Some(readers) = node_readers.get(&id.0) {
                for &index in readers {
                    work.tick(module, id, 1)?;
                    include_check(
                        &mut state,
                        index,
                        &mut members,
                        &mut stack,
                        module,
                        &mut work,
                    )?;
                }
            }
        }
        // A newly demanded name: carry its schema default and pull in
        // every check whose predicate reads it.
        while let Some(name) = state.name_queue.pop() {
            work.charge_path_bytes(module, root, name.len())?;
            include_demanded_default(
                module,
                &name,
                &mut members,
                &mut expanded,
                &mut stack,
                &mut work,
            )?;
            if let Some(readers) = name_readers.get(name.as_str()) {
                for &index in readers {
                    work.tick(module, root, 1)?;
                    include_check(
                        &mut state,
                        index,
                        &mut members,
                        &mut stack,
                        module,
                        &mut work,
                    )?;
                }
            }
        }
    }
    let count = members.iter().filter(|member| **member).count();
    Ok(Some(Closure::Cone {
        path: path.to_string(),
        members,
        count,
        paths: state.demanded.into_iter().collect(),
    }))
}

/// Include the schema subtree and every constraint/default/requires
/// argument node (schema nodes have no `node_children`).
fn include_schema_subtree(
    module: &Module,
    id: NodeId,
    members: &mut [bool],
    expanded: &mut [bool],
    stack: &mut Vec<NodeId>,
    work: &mut DemandTicks,
) -> Result<(), EvalError> {
    let mut pending = vec![id];
    while let Some(current) = pending.pop() {
        work.tick(module, current, 1)?;
        mark(current, members, stack);
        let Some(node) = module.get(current) else {
            continue;
        };
        match node {
            Node::SchemaTable { fields, .. } => {
                for child in fields.values() {
                    pending.push(*child);
                }
            }
            Node::SchemaArray { element } => pending.push(*element),
            Node::SchemaField { field } => {
                let args = [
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
                ];
                for arg in args.into_iter().flatten() {
                    include_subtree(module, arg, members, expanded, stack, work)?;
                }
                for branch in &field.one_of {
                    pending.push(*branch);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// L-P33 overlay-apply base closure: the whole evaluated document (root
/// subtree, selected profile, patches, schema inputs, check and
/// annotation operands) with inactive profile bodies and undemanded
/// bindings left out, so a secret locator only there is unreached.
pub(crate) fn overlay_root_closure_budgeted(
    module: &Module,
    profile_override: Option<&str>,
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    tick_limit: u64,
) -> Result<Closure, EvalError> {
    let mut work = DemandTicks::new(deadline, wall_limit, tick_limit);
    let n = module.arena.len();
    let mut members = vec![false; n];
    let mut expanded = vec![false; n];
    let mut stack: Vec<NodeId> = Vec::new();
    let Some(root) = module.root else {
        return Ok(Closure::Set { members, count: 0 });
    };
    include_subtree(
        module,
        root,
        &mut members,
        &mut expanded,
        &mut stack,
        &mut work,
    )?;
    // Selected profile: override, else a literal active_profile root key,
    // else (dynamic selector) every profile body conservatively.
    if !module.profiles.is_empty() {
        let selector_field = match module.get(root) {
            Some(Node::Table { fields }) => fields.get("active_profile").copied(),
            _ => None,
        };
        let literal_selected: Option<String> = match selector_field {
            Some(id) => match module.get(id) {
                Some(Node::Literal(Value::String(name))) => Some(name.clone()),
                _ => None,
            },
            None => None,
        };
        match (profile_override, selector_field.is_some(), literal_selected) {
            (Some(name), _, _) => {
                if let Some(&body) = module.profiles.get(name) {
                    include_subtree(
                        module,
                        body,
                        &mut members,
                        &mut expanded,
                        &mut stack,
                        &mut work,
                    )?;
                }
            }
            (None, _, Some(name)) => {
                if let Some(&body) = module.profiles.get(&name) {
                    include_subtree(
                        module,
                        body,
                        &mut members,
                        &mut expanded,
                        &mut stack,
                        &mut work,
                    )?;
                }
            }
            (None, true, None) => {
                for &body in module.profiles.values() {
                    include_subtree(
                        module,
                        body,
                        &mut members,
                        &mut expanded,
                        &mut stack,
                        &mut work,
                    )?;
                }
            }
            (None, false, _) => {}
        }
    }
    // Patches always apply; include every directive and its Set value.
    for &patch in &module.patches {
        work.tick(module, patch, 1)?;
        mark(patch, &mut members, &mut stack);
        if let Some(Node::PatchDirective {
            op: PatchOp::Set { value, .. },
        }) = module.get(patch)
        {
            include_subtree(
                module,
                *value,
                &mut members,
                &mut expanded,
                &mut stack,
                &mut work,
            )?;
        }
    }
    // Deferred include merges on member scopes.
    for (scope, pending) in &module.merge_pending {
        if members.get(scope.0 as usize).copied().unwrap_or(false) {
            for entry in pending {
                for candidate in &entry.candidates {
                    include_subtree(
                        module,
                        candidate.node,
                        &mut members,
                        &mut expanded,
                        &mut stack,
                        &mut work,
                    )?;
                }
            }
        }
    }
    // Post-apply validation inputs: schema arguments, check predicates,
    // annotation constraint operands.
    if let Some(schema) = module.schema {
        include_schema_subtree(
            module,
            schema,
            &mut members,
            &mut expanded,
            &mut stack,
            &mut work,
        )?;
    }
    for rules in module.schema_checks.values() {
        for rule in rules {
            if crate::convert::schema_extract::is_decoded_check_sentinel(rule) {
                continue;
            }
            include_subtree(
                module,
                rule.expr,
                &mut members,
                &mut expanded,
                &mut stack,
                &mut work,
            )?;
        }
    }
    for annotations in module.annotations.values() {
        for annotation in annotations {
            if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                include_subtree(
                    module,
                    *expr,
                    &mut members,
                    &mut expanded,
                    &mut stack,
                    &mut work,
                )?;
            }
        }
    }
    let count = members.iter().filter(|member| **member).count();
    Ok(Closure::Set { members, count })
}

/// Compute the closure of `path` over `module` (`§2.2`) with a finite
/// linear work ceiling. Direct callers that do not supply a clock use
/// this wrapper; `evaluate_demanded` routes through the budgeted form.
pub fn cone_closure(module: &Module, path: &str) -> Option<Closure> {
    let tick_limit = (module.arena.len() as u64)
        .saturating_mul(128)
        .max(1_000_000);
    cone_closure_budgeted(module, path, None, 0, tick_limit)
        .ok()
        .flatten()
}
/// Mark `id` a member (idempotent) and queue it for dependency expansion.
fn mark(id: NodeId, members: &mut [bool], stack: &mut Vec<NodeId>) {
    let index = id.0 as usize;
    if index < members.len() && !members[index] {
        members[index] = true;
        stack.push(id);
    }
}

/// Mark `root` and every node `node_children` reaches from it as members,
/// pushing each newly marked node onto `stack` so the caller's dependency
/// closure expands them too. Used for a whole subtree whose value paths
/// must not gate membership (the envelope and profile selector inputs, and
/// any table reached as a value).
///
/// Expansion is tracked by `expanded`, separately from membership: a node
/// already a member (an ancestor on the demanded spine) still needs its
/// whole subtree walked, or a value table whose root is a path member would
/// be marked alone and its named children dropped, so `Demand::Cone` would
/// disagree with the full run. `expanded` is set once per node, so the
/// whole closure is built in linear time.
fn include_subtree(
    module: &Module,
    root: NodeId,
    members: &mut [bool],
    expanded: &mut [bool],
    stack: &mut Vec<NodeId>,
    work: &mut DemandTicks,
) -> Result<(), EvalError> {
    let mut pending = vec![root];
    while let Some(id) = pending.pop() {
        work.tick(module, id, 1)?;
        let index = id.0 as usize;
        if index >= members.len() || expanded[index] {
            continue;
        }
        expanded[index] = true;
        mark(id, members, stack);
        if let Some(node) = module.get(id) {
            for child in node_children(node) {
                work.tick(module, child, 1)?;
                pending.push(child);
            }
        }
    }
    Ok(())
}

/// Mark the schema default value node of one `§2.2.5`-demanded name that
/// names a top-level schema field with a default. An absent key a check
/// reads is filled from its default (`§2.3`), and that fill needs the
/// default node evaluated, so the cone must carry it; otherwise the cone
/// would report `T004`/`T009` the full run never emits. A name that
/// matches no top-level field, or a field with no default, marks nothing.
fn include_demanded_default(
    module: &Module,
    name: &str,
    members: &mut [bool],
    expanded: &mut [bool],
    stack: &mut Vec<NodeId>,
    work: &mut DemandTicks,
) -> Result<(), EvalError> {
    let Some(schema_id) = module.schema else {
        return Ok(());
    };
    let Some(Node::SchemaTable { fields, .. }) = module.get(schema_id) else {
        return Ok(());
    };
    let Some(&field_id) = fields.get(name) else {
        return Ok(());
    };
    if let Some(Node::SchemaField { field }) = module.get(field_id) {
        if let Some(default_id) = field.default {
            include_subtree(module, default_id, members, expanded, stack, work)?;
        }
    }
    Ok(())
}

/// The `§2.2.5` check-inclusion fixpoint state: each check's static read
/// footprint (the node ids and `Ident` names its predicate ranges over),
/// the per-check "already in the closure" flags, the demanded names, and
/// the queue of newly demanded names still to process.
type CheckFootprint = Arc<(Vec<NodeId>, Vec<String>)>;

struct CheckDemand {
    footprints: Vec<(NodeId, CheckFootprint)>,
    included: Vec<bool>,
    demanded: BTreeSet<String>,
    name_queue: Vec<String>,
}

/// Include the schema check at `index` in the closure (`§2.2.5`): mark
/// its expression a member (queueing its dependencies) and record the
/// names it reads, queueing each newly demanded name. Idempotent, so the
/// worklist driver examines each check at most once and the closure stays
/// a pure function of the module and the path.
fn include_check(
    state: &mut CheckDemand,
    index: usize,
    members: &mut [bool],
    stack: &mut Vec<NodeId>,
    module: &Module,
    work: &mut DemandTicks,
) -> Result<(), EvalError> {
    if state.included[index] {
        return Ok(());
    }
    state.included[index] = true;
    let (expr, names) = {
        let (expr, shared) = &state.footprints[index];
        let bytes: usize = shared
            .1
            .iter()
            .map(|name| name.len().saturating_add(1))
            .sum();
        work.charge_path_bytes(module, *expr, bytes)?;
        (*expr, shared.1.clone())
    };
    for name in names {
        work.tick(module, expr, 1)?;
        work.charge_path_bytes(module, expr, name.len())?;
        if state.demanded.insert(name.clone()) {
            state.name_queue.push(name);
        }
    }
    mark(expr, members, stack);
    Ok(())
}

/// Mark the constraint-argument nodes of every schema field whose
/// document path lies in the cone `cone` (§2.2.3). Mirrors
/// `secret::collect_default_paths`: the schema tree is walked in parallel
/// with the document path, where a `SchemaArray` element contributes a
/// `[]` wildcard. A `one_of` branch shares its field's path, so it is
/// visited with the same prefix and contributes its own arguments.
#[allow(clippy::too_many_arguments)]
fn include_schema_inputs(
    module: &Module,
    root: NodeId,
    root_prefix: &str,
    cone: &str,
    members: &mut [bool],
    expanded: &mut [bool],
    stack: &mut Vec<NodeId>,
    work: &mut DemandTicks,
) -> Result<(), EvalError> {
    enum SchemaStep {
        Enter {
            id: NodeId,
            prefix: String,
            depth: usize,
        },
        Exit(NodeId),
    }
    let mut active: HashSet<NodeId> = HashSet::new();
    let mut visited: HashSet<(u32, String)> = HashSet::new();
    let mut entries = 0usize;
    let mut total_bytes = 0usize;
    let mut pending = vec![SchemaStep::Enter {
        id: root,
        prefix: root_prefix.to_string(),
        depth: 0,
    }];
    while let Some(step) = pending.pop() {
        match step {
            SchemaStep::Exit(id) => {
                active.remove(&id);
            }
            SchemaStep::Enter { id, prefix, depth } => {
                work.tick(module, id, 1)?;
                if depth > MAX_CONE_PATH_DEPTH
                    || entries >= MAX_CONE_PATH_ENTRIES
                    || total_bytes > MAX_CONE_PATH_BYTES
                {
                    return Err(work.nodes_error(module, id));
                }
                if !active.insert(id) {
                    // A schema cycle cannot be materialised as a finite cone.
                    return Err(work.nodes_error(module, id));
                }
                work.charge_path_bytes(module, id, prefix.len())?;
                if !visited.insert((id.0, prefix.clone())) {
                    active.remove(&id);
                    continue;
                }
                entries += 1;
                pending.push(SchemaStep::Exit(id));
                match module.get(id) {
                    Some(Node::SchemaTable {
                        fields, contracts, ..
                    }) => {
                        for (key, child) in fields {
                            work.tick(module, *child, 1)?;
                            let bytes = prefix.len().saturating_add(key.len()).saturating_add(1);
                            work.charge_path_bytes(module, *child, bytes)?;
                            if pending.len() >= MAX_CONE_PATH_ENTRIES {
                                return Err(work.pending_error(module, *child));
                            }
                            if entries >= MAX_CONE_PATH_ENTRIES
                                || depth >= MAX_CONE_PATH_DEPTH
                                || total_bytes.saturating_add(bytes) > MAX_CONE_PATH_BYTES
                            {
                                return Err(work.nodes_error(module, *child));
                            }
                            total_bytes = total_bytes.saturating_add(bytes);
                            let child_path = if prefix.is_empty() {
                                key.clone()
                            } else {
                                format!("{prefix}.{key}")
                            };
                            pending.push(SchemaStep::Enter {
                                id: *child,
                                prefix: child_path,
                                depth: depth + 1,
                            });
                        }
                        for contract in contracts {
                            work.tick(module, contract.schema, 1)?;
                            work.charge_path_bytes(module, contract.schema, prefix.len())?;
                            if pending.len() >= MAX_CONE_PATH_ENTRIES {
                                return Err(work.pending_error(module, contract.schema));
                            }
                            if entries >= MAX_CONE_PATH_ENTRIES
                                || depth >= MAX_CONE_PATH_DEPTH
                                || total_bytes.saturating_add(prefix.len()) > MAX_CONE_PATH_BYTES
                            {
                                return Err(work.nodes_error(module, contract.schema));
                            }
                            total_bytes = total_bytes.saturating_add(prefix.len());
                            pending.push(SchemaStep::Enter {
                                id: contract.schema,
                                prefix: prefix.clone(),
                                depth: depth + 1,
                            });
                        }
                    }
                    Some(Node::SchemaField { field }) => {
                        if path_in_cone(&prefix, cone) {
                            if let Some(requires) = field.requires {
                                if let Some(target) = literal_requires_target(module, requires) {
                                    if let Some(schema_root) = module.schema {
                                        RequiresChain {
                                            module,
                                            schema: schema_root,
                                            members,
                                            expanded,
                                            stack,
                                            work,
                                            visited: BTreeSet::new(),
                                        }
                                        .include(&prefix, target)?;
                                    }
                                }
                            }
                            for arg in [
                                field.min,
                                field.max,
                                field.min_len,
                                field.max_len,
                                field.pattern,
                                field.format,
                                field.enum_descriptions,
                                field.requires,
                                field.default,
                                field.blob_media_type,
                                field.blob_max_size,
                            ]
                            .into_iter()
                            .flatten()
                            {
                                work.tick(module, arg, 1)?;
                                include_subtree(module, arg, members, expanded, stack, work)?;
                            }
                        }
                        for branch in &field.one_of {
                            work.tick(module, *branch, 1)?;
                            work.charge_path_bytes(module, *branch, prefix.len())?;
                            if pending.len() >= MAX_CONE_PATH_ENTRIES {
                                return Err(work.pending_error(module, *branch));
                            }
                            if entries >= MAX_CONE_PATH_ENTRIES
                                || depth >= MAX_CONE_PATH_DEPTH
                                || total_bytes.saturating_add(prefix.len()) > MAX_CONE_PATH_BYTES
                            {
                                return Err(work.nodes_error(module, *branch));
                            }
                            total_bytes = total_bytes.saturating_add(prefix.len());
                            pending.push(SchemaStep::Enter {
                                id: *branch,
                                prefix: prefix.clone(),
                                depth: depth + 1,
                            });
                        }
                    }
                    Some(Node::SchemaArray { element }) => {
                        work.tick(module, *element, 1)?;
                        let element_prefix = if prefix.is_empty() {
                            "[]".to_string()
                        } else {
                            format!("{prefix}[]")
                        };
                        work.charge_path_bytes(module, *element, element_prefix.len())?;
                        if pending.len() >= MAX_CONE_PATH_ENTRIES {
                            return Err(work.pending_error(module, *element));
                        }
                        if entries >= MAX_CONE_PATH_ENTRIES
                            || depth >= MAX_CONE_PATH_DEPTH
                            || total_bytes.saturating_add(element_prefix.len())
                                > MAX_CONE_PATH_BYTES
                        {
                            return Err(work.nodes_error(module, *element));
                        }
                        total_bytes = total_bytes.saturating_add(element_prefix.len());
                        pending.push(SchemaStep::Enter {
                            id: *element,
                            prefix: element_prefix,
                            depth: depth + 1,
                        });
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// The literal `requires` target, or a `let`-bound literal target.
/// A computed target (`requires = env("T")`) is only known at run time,
/// so it cannot seed the static cone; validation still reads it from
/// the argument node, which `include_schema_inputs` materialises.
fn literal_requires_target(module: &Module, id: NodeId) -> Option<&str> {
    match module.get(id)? {
        Node::Literal(Value::String(text)) => Some(text.as_str()),
        Node::Ref(to) => match module.get(*to)? {
            Node::Literal(Value::String(text)) => Some(text.as_str()),
            _ => None,
        },
        _ => None,
    }
}

/// Resolve a dotted document path through root tables only. Unlike
/// [`Module::resolve_value_path`], there is no `let`-binding fallback:
/// validation reads the trigger from the evaluated root table, so a
/// binding of the same name is not the field the check needs.
fn resolve_document_path(module: &Module, path: &str) -> Option<NodeId> {
    let mut id = module.root?;
    for segment in path.split('.') {
        let Node::Table { fields } = module.get(id)? else {
            return None;
        };
        id = *fields.get(segment)?;
    }
    Some(id)
}

/// The schema node at a dotted document path (a nested table's fields or
/// an array's element), used to follow a chained `requires`.
fn schema_node_at(module: &Module, schema: NodeId, path: &str) -> Option<NodeId> {
    let mut id = schema;
    for segment in path.split('.') {
        id = match module.get(id)? {
            Node::SchemaTable { fields, .. } => *fields.get(segment)?,
            Node::SchemaArray { element } => *element,
            _ => return None,
        };
    }
    Some(id)
}

/// Include the document field a literal `requires` target names and
/// follow that field's own `requires` chain (SOLID-005).
///
/// Validation resolves the target sibling-first, then document-root
/// absolute. Both candidates are included so the cone holds whichever
/// one the presence-first rule reads (a present sibling is
/// authoritative, even when disabled; the root is the fallback when the
/// sibling is absent). `visited` breaks A-requires-B, B-requires-A
/// cycles.
struct RequiresChain<'a> {
    module: &'a Module,
    schema: NodeId,
    members: &'a mut [bool],
    expanded: &'a mut [bool],
    stack: &'a mut Vec<NodeId>,
    work: &'a mut DemandTicks,
    visited: BTreeSet<String>,
}

impl RequiresChain<'_> {
    fn include(&mut self, field_path: &str, target: &str) -> Result<(), EvalError> {
        // Iterative so a host-built long `requires` chain cannot recurse
        // past the thread stack; `visited` breaks cycles.
        let mut pending: Vec<(String, String)> = vec![(field_path.to_string(), target.to_string())];
        while let Some((field_path, target)) = pending.pop() {
            let mut candidates: Vec<String> = Vec::new();
            // A field under an array wildcard has no single static sibling
            // table; the root spelling can still resolve.
            if !field_path.contains("[]") {
                if let Some((parent, _)) = field_path.rsplit_once('.') {
                    if !parent.is_empty() {
                        let bytes = parent.len().saturating_add(target.len()).saturating_add(1);
                        self.work.tick(self.module, self.schema, 1)?;
                        self.work
                            .charge_path_bytes(self.module, self.schema, bytes)?;
                        candidates.push(format!("{parent}.{target}"));
                    }
                }
            }
            self.work.tick(self.module, self.schema, 1)?;
            self.work
                .charge_path_bytes(self.module, self.schema, target.len())?;
            candidates.push(target);
            for candidate in candidates {
                self.work.tick(self.module, self.schema, 1)?;
                self.work
                    .charge_path_bytes(self.module, self.schema, candidate.len())?;
                if !self.visited.insert(candidate.clone()) {
                    continue;
                }
                self.work.tick(
                    self.module,
                    self.schema,
                    candidate.matches('.').count() as u64 + 1,
                )?;
                if let Some(value) = resolve_document_path(self.module, &candidate) {
                    include_subtree(
                        self.module,
                        value,
                        self.members,
                        self.expanded,
                        self.stack,
                        self.work,
                    )?;
                }
                let Some(schema_id) = schema_node_at(self.module, self.schema, &candidate) else {
                    continue;
                };
                let Some(Node::SchemaField { field }) = self.module.get(schema_id) else {
                    continue;
                };
                let Some(next) = field
                    .requires
                    .and_then(|id| literal_requires_target(self.module, id))
                else {
                    continue;
                };
                self.work.tick(self.module, self.schema, 1)?;
                self.work
                    .charge_path_bytes(self.module, self.schema, next.len())?;
                pending.push((candidate, next.to_string()));
            }
        }
        Ok(())
    }
}

/// Expand one member node's value dependencies (`§2.2`): a `Ref` to a
/// table outside the cone, an inline expression part, an array element,
/// or the value child of a `PatchOp::Set`. A value dependency is included
/// whole (its own subtree too); a spine ancestor keeps only its path
/// members, so an undemanded sibling of the demanded path stays out.
fn expand_node(
    module: &Module,
    paths: &HashMap<NodeId, Vec<String>>,
    id: NodeId,
    members: &mut [bool],
    expanded: &mut [bool],
    stack: &mut Vec<NodeId>,
    work: &mut DemandTicks,
) -> Result<(), EvalError> {
    let Some(node) = module.get(id) else {
        return Ok(());
    };
    work.tick(module, id, 1)?;
    match node {
        Node::Table { fields } => {
            // A table member that is a spine ancestor keeps only its
            // path members (marked by the cone-set loop); a table
            // reached as a value has no rooted paths, so its whole
            // content comes in.
            for child in fields.values() {
                work.tick(module, *child, 1)?;
                if !paths.contains_key(child) {
                    include_subtree(module, *child, members, expanded, stack, work)?;
                }
            }
        }
        _ => {
            // A value dependency is needed in full: a `Ref` target,
            // an array element, or an expression operand materialises
            // whole, so its own subtree comes in too. A named table
            // reached this way has rooted paths, but they lie outside
            // the cone, so `mark` alone would leave its fields
            // unmaterialised.
            for child in node_children(node) {
                work.tick(module, child, 1)?;
                include_subtree(module, child, members, expanded, stack, work)?;
            }
        }
    }
    if let Node::PatchDirective {
        op: PatchOp::Set { value, .. },
    } = node
    {
        work.tick(module, *value, 1)?;
        include_subtree(module, *value, members, expanded, stack, work)?;
    }
    Ok(())
}

/// The static read footprint of one check predicate: every node in its
/// expression subgraph (so the fixpoint can ask whether any of them is a
/// closure member) and every `Ident` name it reads (so an absent key a
/// default fills counts as demanded, `§2.2.5`). Pure in the module, so
/// the check fixpoint computes it once per rule instead of re-walking the
/// expression on every pass.
/// The projected value paths a contract check predicate reads, or `None`
/// when the predicate has no resolvable read (an empty or unresolvable
/// footprint always runs). A bare identifier (a single-segment value
/// path) is relative to the owning table; a dotted or indexed path is
/// root-anchored and maps to itself (L-P22 demand-cone ruling).
fn contract_check_paths_inner<F, P>(
    module: &Module,
    expr: NodeId,
    owning_path: &str,
    mut for_each_path: F,
    mut poll: P,
) -> Result<Option<Vec<String>>, EvalError>
where
    F: FnMut(
        NodeId,
        &mut Vec<String>,
        &mut dyn FnMut(usize) -> Result<(), EvalError>,
    ) -> Result<bool, EvalError>,
    P: FnMut(usize) -> Result<(), EvalError>,
{
    let mut reads: Vec<String> = Vec::new();
    let mut stack = vec![expr];
    let mut seen = std::collections::HashSet::new();
    let mut resolvable = true;
    while let Some(id) = stack.pop() {
        poll(0)?;
        if !seen.insert(id) {
            continue;
        }
        match module.get(id) {
            Some(Node::Ident(name)) => {
                poll(
                    name.len()
                        .saturating_add(owning_path.len())
                        .saturating_add(1),
                )?;
                reads.push(join_owned_path(owning_path, name));
            }
            Some(Node::Ref(target)) => {
                if !for_each_path(*target, &mut reads, &mut poll)? {
                    resolvable = false;
                }
            }
            Some(Node::Binary { lhs, rhs, .. }) => {
                stack.push(*lhs);
                stack.push(*rhs);
            }
            Some(Node::Unary { expr, .. }) => stack.push(*expr),
            Some(Node::Interpolate { parts }) => {
                for part in parts {
                    if let crate::ir::InterpPart::Expr(inner) = part {
                        stack.push(*inner);
                    }
                }
            }
            Some(Node::Quantity { value, .. }) => stack.push(*value),
            Some(Node::Env { default, .. }) => {
                if let Some(child) = default {
                    stack.push(*child);
                }
            }
            Some(Node::Match {
                scrutinee, arms, ..
            }) => {
                stack.push(*scrutinee);
                stack.extend(arms.iter().map(|arm| arm.body));
            }
            Some(Node::Literal(_)) => {}
            // Any other expression kind does not resolve to a value path;
            // the footprint is unresolvable and the check runs.
            Some(_) => resolvable = false,
            None => resolvable = false,
        }
    }
    if !resolvable || reads.is_empty() {
        return Ok(None);
    }
    for read in &reads {
        poll(read.len())?;
    }
    reads.sort();
    for read in &reads {
        poll(read.len())?;
    }
    reads.dedup();
    Ok(Some(reads))
}

/// Cumulative byte/work budget for contract predicate read-path derivation.
/// One budget lives for the whole validation pass so a shared contract
/// mounted on many owner tables cannot reset its allowance per owner.
pub(crate) struct ContractPathBudget {
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    spent: u64,
    limit: u64,
}

impl ContractPathBudget {
    pub(crate) fn new(deadline: Option<std::time::Instant>, wall_limit: u64, limit: u64) -> Self {
        Self {
            deadline,
            wall_limit,
            spent: 0,
            limit,
        }
    }

    fn poll(&mut self, module: &Module, node: NodeId, bytes: usize) -> Result<(), EvalError> {
        let before = self.spent;
        self.spent = self.spent.saturating_add(bytes as u64);
        // Every polled node/edge costs at least one unit even when it
        // contributes no path bytes.
        self.spent = self.spent.saturating_add(1);
        if self.spent > self.limit {
            return Err(EvalError::budget_exceeded(
                crate::eval::BudgetKind::Nodes,
                self.limit,
                module,
                Some(node),
            ));
        }
        if before == 0 || before / 256 != self.spent / 256 {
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

pub(crate) fn contract_check_paths(
    module: &Module,
    expr: NodeId,
    owning_path: &str,
    paths: &HashMap<NodeId, String>,
    budget: &mut ContractPathBudget,
) -> Result<Option<Vec<String>>, EvalError> {
    contract_check_paths_inner(
        module,
        expr,
        owning_path,
        |target, reads, poll: &mut dyn FnMut(usize) -> Result<(), EvalError>| {
            let Some(path) = paths.get(&target) else {
                return Ok(false);
            };
            poll(
                path.len()
                    .saturating_add(owning_path.len())
                    .saturating_add(1),
            )?;
            if path.contains('.') || path.contains('[') {
                reads.push(path.clone());
            } else {
                reads.push(join_owned_path(owning_path, path));
            }
            Ok(true)
        },
        |bytes: usize| budget.poll(module, expr, bytes),
    )
}

fn contract_check_paths_all(
    module: &Module,
    expr: NodeId,
    owning_path: &str,
    paths: &HashMap<NodeId, Vec<String>>,
    work: &mut DemandTicks,
) -> Result<Option<Vec<String>>, EvalError> {
    contract_check_paths_inner(
        module,
        expr,
        owning_path,
        |target, reads, poll: &mut dyn FnMut(usize) -> Result<(), EvalError>| {
            let Some(node_paths) = paths.get(&target) else {
                return Ok(false);
            };
            for path in node_paths {
                poll(
                    path.len()
                        .saturating_add(owning_path.len())
                        .saturating_add(1),
                )?;
                if path.contains('.') || path.contains('[') {
                    reads.push(path.clone());
                } else {
                    reads.push(join_owned_path(owning_path, path));
                }
            }
            Ok(true)
        },
        |bytes: usize| -> Result<(), EvalError> {
            work.tick(module, expr, 1)?;
            work.charge_path_bytes(module, expr, bytes)
        },
    )
}
/// Every owning table path for each contract in the schema tree (a shared
/// contract node can sit on more than one table). A shared schema DAG has
/// exponentially many `(node, path)` pairs; callers that can be reached
/// from host-built modules pass a tick callback, a path bound, and handle
/// the truncated flag as fail-closed.
pub(crate) fn contract_owning_paths_budgeted<F>(
    module: &Module,
    max_entries: usize,
    mut tick: F,
) -> Result<(HashMap<NodeId, Vec<String>>, bool), EvalError>
where
    F: FnMut(NodeId, u64) -> Result<(), EvalError>,
{
    fn charge_copy<F>(tick: &mut F, node: NodeId, bytes: usize) -> Result<(), EvalError>
    where
        F: FnMut(NodeId, u64) -> Result<(), EvalError>,
    {
        if bytes > 0 {
            tick(node, (bytes as u64 / 64).max(1))?;
        }
        Ok(())
    }
    const MAX_DEPTH: usize = 256;
    let Some(root) = module.schema else {
        return Ok((HashMap::new(), false));
    };
    let mut map: HashMap<NodeId, Vec<String>> = HashMap::new();
    let mut owner_sets: HashMap<NodeId, HashSet<String>> = HashMap::new();
    let mut stack = vec![(root, String::new(), 0usize)];
    let mut seen: HashSet<(u32, String)> = HashSet::new();
    let mut owner_entries = 0usize;
    let mut truncated = false;
    while let Some((id, path, depth)) = stack.pop() {
        tick(id, 1)?;
        if depth > MAX_DEPTH || seen.len() >= max_entries || owner_entries >= max_entries {
            truncated = true;
            break;
        }
        charge_copy(&mut tick, id, path.len())?;
        if !seen.insert((id.0, path.clone())) {
            continue;
        }
        match module.get(id) {
            Some(Node::SchemaTable {
                fields, contracts, ..
            }) => {
                for contract in contracts {
                    tick(contract.schema, 1)?;
                    if owner_entries >= max_entries || stack.len() >= max_entries {
                        truncated = true;
                        break;
                    }
                    // O(1) membership: a shared contract reachable at many
                    // owner paths must not pay a linear Vec scan per path.
                    tick(contract.schema, 1)?;
                    charge_copy(&mut tick, contract.schema, path.len())?;
                    let inserted = owner_sets
                        .entry(contract.schema)
                        .or_default()
                        .insert(path.clone());
                    if inserted {
                        tick(contract.schema, 1)?;
                        charge_copy(&mut tick, contract.schema, path.len())?;
                        map.entry(contract.schema).or_default().push(path.clone());
                        owner_entries += 1;
                    }
                    tick(contract.schema, 1)?;
                    charge_copy(&mut tick, contract.schema, path.len())?;
                    stack.push((contract.schema, path.clone(), depth + 1));
                }
                if truncated {
                    break;
                }
                for (name, child) in fields {
                    tick(*child, 1)?;
                    if seen.len() >= max_entries || stack.len() >= max_entries || depth >= MAX_DEPTH
                    {
                        truncated = true;
                        break;
                    }
                    charge_copy(
                        &mut tick,
                        *child,
                        path.len().saturating_add(name.len()).saturating_add(1),
                    )?;
                    let child_path = if path.is_empty() {
                        name.clone()
                    } else {
                        format!("{path}.{name}")
                    };
                    stack.push((*child, child_path, depth + 1));
                }
                if truncated {
                    break;
                }
            }
            Some(Node::SchemaField { field }) => {
                for branch in &field.one_of {
                    tick(*branch, 1)?;
                    if seen.len() >= max_entries || stack.len() >= max_entries || depth >= MAX_DEPTH
                    {
                        truncated = true;
                        break;
                    }
                    charge_copy(&mut tick, *branch, path.len())?;
                    stack.push((*branch, path.clone(), depth + 1));
                }
                if truncated {
                    break;
                }
            }
            Some(Node::SchemaArray { element }) => {
                tick(*element, 1)?;
                if seen.len() >= max_entries || stack.len() >= max_entries || depth >= MAX_DEPTH {
                    truncated = true;
                    break;
                }
                charge_copy(&mut tick, *element, path.len())?;
                stack.push((*element, path.clone(), depth + 1));
            }
            _ => {}
        }
    }
    Ok((map, truncated))
}

/// Every owning table path for each contract in the schema tree (a shared
/// contract node can sit on more than one table). Test-only compatibility
/// wrapper; production callers use the budgeted walk.
#[cfg(test)]
pub(crate) fn contract_owning_paths(module: &Module) -> HashMap<NodeId, Vec<String>> {
    contract_owning_paths_budgeted(module, usize::MAX, |_, _| Ok(()))
        .map(|(map, _)| map)
        .unwrap_or_default()
}

/// A path and every dotted ancestor prefix (array indices stay with their
/// segment).
fn op_path_bytes(op: &PatchOp) -> usize {
    match op {
        PatchOp::Set { path, .. } | PatchOp::Remove { path } => path.len(),
        PatchOp::Rename { from, to } => from.len().saturating_add(to.len()),
    }
}

fn path_prefixes(path: &str) -> Vec<String> {
    let segments: Vec<&str> = path.split('.').collect();
    (1..=segments.len())
        .rev()
        .map(|end| segments[..end].join("."))
        .collect()
}

/// Prepend the owning table's projected path to a relative contract read.
pub(crate) fn join_owned_path(owning_path: &str, read: &str) -> String {
    if owning_path.is_empty() {
        read.to_string()
    } else {
        format!("{owning_path}.{read}")
    }
}

fn check_footprint(
    module: &Module,
    expr: NodeId,
    work: &mut DemandTicks,
) -> Result<(Vec<NodeId>, Vec<String>), EvalError> {
    let mut ids: Vec<NodeId> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut pending = vec![expr];
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = pending.pop() {
        work.tick(module, id, 1)?;
        if !seen.insert(id) {
            continue;
        }
        ids.push(id);
        if let Some(node) = module.get(id) {
            if let Node::Ident(name) = node {
                work.charge_path_bytes(module, id, name.len())?;
                names.push(name.clone());
            }
            for child in node_children(node) {
                work.tick(module, child, 1)?;
                pending.push(child);
            }
            if let Node::PatchDirective {
                op: PatchOp::Set { value, .. },
            } = node
            {
                work.tick(module, *value, 1)?;
                pending.push(*value);
            }
        }
    }
    Ok((ids, names))
}

/// What one evaluation cost, in the DP units `spec/budgets.md` already
/// defines (`§3.4`). `total` is the seed for the demand (the closure's
/// DP total for a cone, the whole graph's for `All`) plus the measured
/// dynamic growth the walk charged; `limit` is the effective
/// `max_total_value_size` ceiling (`Budget::UNLIMITED` when disabled).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeReport {
    pub total: u64,
    pub limit: u64,
}

/// One demand-driven evaluation: the value tree (cone-shaped or whole),
/// its diagnostics, the runtime secret seeds, and the charge report.
#[derive(Debug, Clone)]
pub struct DemandOutcome {
    pub value: Value,
    pub diagnostics: Vec<Diagnostic>,
    pub seeds: SecretRedactor,
    pub charge: ChargeReport,
    /// L-P12: the module the walk actually evaluated, when it differs from
    /// the authored one. A document with an array comprehension is expanded
    /// into a clone before the walk (spec/budgets.md §1c), so its node count
    /// and DP units belong to this module, not the shorthand. Reporting
    /// surfaces (`viz::budget_data_*`) use it; the formatter, graph, doc, and
    /// language-server surfaces keep the authored module. `None` means the
    /// authored module was evaluated unchanged.
    pub expanded: Option<Module>,
    /// The demand the run actually used. A `Cone` that cannot be shaped
    /// (a path that is not a document subtree) and any demand over a
    /// comprehension document run as `All`; reporting surfaces must pass
    /// this, not the requested demand, or the cost model describes a scope
    /// the charge did not come from (L-P12).
    pub effective_demand: Demand,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    fn module(source: &str) -> Module {
        parser::parse(source, "test.active").expect("parse")
    }

    fn member_paths(module: &Module, cone: &str) -> Vec<String> {
        let closure = cone_closure(module, cone).expect("closure");
        let paths = module.value_paths();
        let mut out: Vec<String> = (0..module.arena.len())
            .filter_map(|index| {
                let id = NodeId(index as u32);
                if closure.contains(id) {
                    paths.get(&id).cloned()
                } else {
                    None
                }
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn cone_includes_spine_and_subtree_but_not_siblings() {
        let m = module("a:\n  b:\n    c: 1\n  sib: 9\nother: 7\n");
        let got = member_paths(&m, "a.b.c");
        // The spine a, a.b and the demanded leaf a.b.c are in; the
        // sibling a.sib and the unrelated root key other are out.
        assert!(got.contains(&"a".to_string()), "{got:?}");
        assert!(got.contains(&"a.b".to_string()), "{got:?}");
        assert!(got.contains(&"a.b.c".to_string()), "{got:?}");
        assert!(!got.contains(&"a.sib".to_string()), "{got:?}");
        assert!(!got.contains(&"other".to_string()), "{got:?}");
    }

    #[test]
    fn cone_pulls_in_referenced_binding() {
        // `c` references the top-level `let base`; the cone of a.c must
        // materialise `base` even though its path is outside the cone
        // set, because it is a value dependency.
        let m = module("let base = 5\na:\n  c: base\nother: 7\n");
        let closure = cone_closure(&m, "a.c").expect("closure");
        let target = m.resolve_value_path("a.c").unwrap();
        let base = m.bindings.get("base").copied().unwrap();
        assert!(closure.contains(target));
        assert!(closure.contains(base));
        let other = m.resolve_value_path("other").unwrap();
        assert!(!closure.contains(other));
    }

    #[test]
    fn cone_carries_both_requires_trigger_spellings() {
        // SOLID-005: validation reads the sibling spelling first and the
        // root spelling when the sibling is absent, so both
        // must be materialised; an unrelated sibling stays out.
        let m = module(
            "schema = {\n  mode = Bool,\n  a = Table { mode = Bool, x = Int(requires = \"mode\") },\n}\nmode = false\na = { mode = false, x = 1 }\n",
        );
        let got = member_paths(&m, "a.x");
        assert!(got.contains(&"a.mode".to_string()), "{got:?}");
        assert!(got.contains(&"mode".to_string()), "{got:?}");
        assert!(got.contains(&"a.x".to_string()), "{got:?}");
    }

    #[test]
    fn cone_carries_a_root_requires_trigger() {
        let m = module(
            "schema = {\n  gate = Bool,\n  a = Table { x = Int(requires = \"gate\") },\n}\ngate = false\na = { x = 1 }\n",
        );
        let got = member_paths(&m, "a.x");
        assert!(got.contains(&"gate".to_string()), "{got:?}");
    }

    #[test]
    fn cone_carries_a_chained_requires_trigger() {
        // x requires first, first requires second, second requires gate:
        // the whole chain joins the cone (sibling spellings, then root).
        let m = module(
            "schema = {\n  gate = Bool,\n  a = Table { first = Bool(requires = \"second\"), second = Bool(requires = \"gate\"), x = Int(requires = \"first\") },\n}\ngate = false\na = { first = false, second = false, x = 1 }\n",
        );
        let got = member_paths(&m, "a.x");
        assert!(got.contains(&"a.first".to_string()), "{got:?}");
        assert!(got.contains(&"a.second".to_string()), "{got:?}");
        assert!(got.contains(&"gate".to_string()), "{got:?}");
    }

    #[test]
    fn cone_keeps_an_already_demanded_trigger_once() {
        // The trigger is inside the demanded subtree: inclusion is
        // idempotent and the sibling of the cone root stays out.
        let m = module(
            "schema = {\n  a = Table { gate = Bool, x = Int(requires = \"gate\"), sib = Int },\n}\na = { gate = true, x = 1, sib = 2 }\n",
        );
        let got = member_paths(&m, "a.x");
        assert!(got.contains(&"a.gate".to_string()), "{got:?}");
        assert!(!got.contains(&"a.sib".to_string()), "{got:?}");
    }

    #[test]
    fn cone_tolerates_a_nonexistent_requires_target() {
        // Validation reports the dangling target (T003); the cone has no
        // value to include and must still shape.
        let m = module(
            "schema = {\n  a = Table { x = Int(requires = \"ghost\") },\n}\na = { x = 1 }\n",
        );
        let closure = cone_closure(&m, "a.x").expect("closure");
        let path = m.resolve_value_path("a.x").unwrap();
        assert!(closure.contains(path));
    }

    #[test]
    fn cone_carries_secret_locator_subtree() {
        // Negative control (§2.2.6): the demanded path never references
        // `s`, so without the secret-locator rule the closure would drop
        // the locator and the demand walk would not seed the runtime text
        // `secret(env.TOK)` computes. The locator subtree is therefore a
        // member of every cone, and an unrelated root key stays out.
        let m = module("let s = secret(env.TOK)\na:\n  keep: 1\nother: 7\n");
        let closure = cone_closure(&m, "a.keep").expect("closure");
        let secret = (0..m.arena.len() as u32)
            .map(NodeId)
            .find(|id| matches!(m.get(*id), Some(Node::Secret { .. })))
            .expect("secret node");
        assert!(closure.contains(secret), "secret node is not a member");
        for child in node_children(m.get(secret).unwrap()) {
            assert!(
                closure.contains(child),
                "locator child {} is not a member",
                child.0
            );
        }
        let other = m.resolve_value_path("other").unwrap();
        assert!(!closure.contains(other), "undemanded sibling leaked in");
    }

    #[test]
    fn cone_of_missing_path_is_none() {
        let m = module("a:\n  b: 1\n");
        assert!(cone_closure(&m, "a.missing").is_none());
    }

    #[test]
    fn path_in_cone_respects_segment_boundaries() {
        assert!(path_in_cone("a.b", "a"));
        assert!(path_in_cone("a", "a.b"));
        assert!(path_in_cone("a.b", "a.b"));
        assert!(!path_in_cone("a.bc", "a.b"));
        assert!(!path_in_cone("a.b", "a.bc"));
        // An array element sits inside its array's cone.
        assert!(path_in_cone("a[0]", "a"));
        assert!(path_in_cone("a", "a[0]"));
        assert!(!path_in_cone("a[0]", "a[1]"));
    }

    #[test]
    fn cone_of_value_table_includes_its_fields() {
        // An array element is a value container with no rooted paths, so
        // the whole element and its fields must be materialised.
        let m = module("arr: [{ a = 1, b = 2 }]\nother: 7\n");
        let arr = m.resolve_value_path("arr").unwrap();
        let element = match m.get(arr) {
            Some(Node::Array { elements }) => elements[0],
            _ => panic!("arr is not an array"),
        };
        let field_a = match m.get(element) {
            Some(Node::Table { fields }) => fields["a"],
            _ => panic!("element is not a table"),
        };
        let closure = cone_closure(&m, "arr").expect("closure");
        assert!(closure.contains(element), "element table missing");
        assert!(closure.contains(field_a), "element field missing");
        assert!(!closure.contains(m.resolve_value_path("other").unwrap()));
    }

    #[test]
    fn cone_of_named_table_via_ref_includes_its_fields() {
        // Review-F1: `t` is a reference to the named table `a`, which has
        // rooted paths of its own (`a.x`, `a.y`) lying outside the cone.
        // A spine walk that keeps only a member's rooted path members
        // would leave those fields unmaterialised, so the projection of
        // `t` came back empty. The value dependency must bring the whole
        // referenced table in.
        let m = module("a:\n  x: 1\n  y: 2\nt: a\n");
        let got = member_paths(&m, "t");
        assert_eq!(
            got,
            vec![
                "a".to_string(),
                "a.x".to_string(),
                "a.y".to_string(),
                "t".to_string(),
            ],
            "{got:?}"
        );
    }

    #[test]
    fn cone_excludes_undemanded_array_and_its_elements() {
        // A sibling array is not on the demanded spine; neither it nor its
        // elements may be materialised.
        let m = module("a:\n  b: 1\n  big: [9, 9, 9, 9]\nother: 7\n");
        let big = m.resolve_value_path("a.big").unwrap();
        let element = match m.get(big) {
            Some(Node::Array { elements }) => elements[0],
            _ => panic!("a.big is not an array"),
        };
        let closure = cone_closure(&m, "a.b").expect("closure");
        assert!(!closure.contains(big), "undemanded array is a member");
        assert!(!closure.contains(element), "undemanded element is a member");
        assert!(closure.contains(m.resolve_value_path("a.b").unwrap()));
    }

    #[test]
    fn cone_carries_envelope_subtree() {
        let m = module("envelope:\n  version: 1\n  sender: \"peer\"\nx:\n  y: 1\n");
        let env = m.resolve_value_path("envelope").unwrap();
        let closure = cone_closure(&m, "x.y").expect("closure");
        assert!(closure.contains(env), "envelope subtree missing");
    }

    #[test]
    fn cone_carries_every_envelope_child_when_the_cone_is_inside_it() {
        // Review-C1: when the cone path lies under the envelope, the
        // envelope root is already a member (a demanded spine ancestor), so a
        // subtree walk that stopped at the first member marked only the root
        // and dropped `version`/`sender`. The post-walk gate then read a
        // partial envelope and fabricated E033/E035 the full run never emits.
        // Every envelope child must be materialised.
        let m = module(
            "envelope:\n  version: 1\n  sender: \"peer\"\n  payload:\n    ok: true\nx:\n  y: 1\n",
        );
        let got = member_paths(&m, "envelope.payload");
        for want in [
            "envelope",
            "envelope.version",
            "envelope.sender",
            "envelope.payload",
            "envelope.payload.ok",
        ] {
            assert!(got.contains(&want.to_string()), "missing {want}: {got:?}");
        }
    }

    #[test]
    fn cone_materialises_a_container_patch_value_that_is_a_spine_ancestor() {
        // Review-C1: the `@patch` Set value is the whole table `a`, which is
        // also the demanded path's spine ancestor. The value dependency must
        // bring `a`'s other fields into the closure, or the cone's `a.b`
        // copy is truncated and `cone_value != project(full_value)`.
        let m = module("a:\n  x: 1\n  y: 2\n  b: 0\n@patch(\"a.b\", a)\nkeep: 5\n");
        let got = member_paths(&m, "a.b");
        for want in ["a", "a.b", "a.x", "a.y"] {
            assert!(got.contains(&want.to_string()), "missing {want}: {got:?}");
        }
    }

    #[test]
    fn cone_carries_profile_body() {
        let m = module("active_profile = \"p\"\nprofile \"p\" {\n  a = 2\n}\nx:\n  y: 1\n");
        let closure = cone_closure(&m, "x.y").expect("closure");
        assert!(!m.profiles.is_empty(), "profiles parsed");
        for &body in m.profiles.values() {
            assert!(closure.contains(body), "profile body missing");
        }
    }

    /// Review-F8: a selector that names no profile (`active_profile =
    /// "missing"`) yields W002 in the full run. With no profile bodies the
    /// old cone skipped every root selector, so the cone reported no W002
    /// and the envelope gate saw no profile at all. The document-level
    /// selector keys are always demanded.
    #[test]
    fn cone_carries_root_selectors_without_profile_bodies() {
        let m = module("active_profile = \"missing\"\nx:\n  y: 1\n");
        assert!(m.profiles.is_empty(), "no profile bodies parsed");
        let closure = cone_closure(&m, "x.y").expect("closure");
        let selector = match m.get(m.root.expect("root")) {
            Some(Node::Table { fields }) => fields["active_profile"],
            _ => panic!("root is not a table"),
        };
        assert!(closure.contains(selector), "root selector missing");
    }

    /// The default node of a field a `§2.2.5` check demands is carried in
    /// the cone, so the resilient fill can apply it and the cone reports
    /// the same diagnostics the full run does.
    #[test]
    fn cone_carries_default_of_demanded_check_operand() {
        let m = module(
            "schema {\n  a = Int,\n  b = Int(default = 1),\n  check {\n    both = a == b\n  }\n}\na = 1\n",
        );
        let closure = cone_closure(&m, "a").expect("closure");
        let probe = schema_probe(&m, &closure);
        assert_eq!(probe.demanded, vec!["b".to_string()], "demanded operand");
        assert_eq!(probe.field_defaults.len(), 1, "one defaulted field");
        assert!(
            closure.contains(probe.field_defaults[0]),
            "the demanded field's default node must be a member"
        );
    }

    #[test]
    fn cone_of_a_table_demands_no_sibling_default() {
        // Cone `a.b` pulls in no check, so the sibling `c` default stays out.
        let m = module(
            "schema {\n  a = Table { b = Int, c = Int(default = 1) },\n  check {\n    c_is_one = a.c == 1\n  }\n}\na = { b = 1 }\n",
        );
        let closure = cone_closure(&m, "a.b").expect("closure");
        let probe = schema_probe(&m, &closure);
        assert!(probe.demanded.is_empty(), "no check reads a.b");
        for default_id in probe.field_defaults {
            assert!(
                !closure.contains(default_id),
                "an undemanded default must stay out"
            );
        }
    }

    struct SchemaProbe {
        field_defaults: Vec<NodeId>,
        demanded: Vec<String>,
    }

    /// Every schema field's default node, and the closure's demanded set.
    fn schema_probe(m: &Module, closure: &Closure) -> SchemaProbe {
        let mut field_defaults = Vec::new();
        for index in 0..m.arena.len() {
            let id = NodeId(index as u32);
            if let Some(Node::SchemaField { field }) = m.get(id) {
                if let Some(default_id) = field.default {
                    field_defaults.push(default_id);
                }
            }
        }
        let demanded = match closure {
            Closure::Cone { paths, .. } => paths.clone(),
            Closure::All | Closure::Set { .. } => Vec::new(),
        };
        SchemaProbe {
            field_defaults,
            demanded,
        }
    }

    #[test]
    fn indexed_and_binding_paths_have_no_cone() {
        let m = module("arr: [1, 2]\nlet base = 5\n");
        assert!(cone_closure(&m, "arr[0]").is_none());
        assert!(cone_closure(&m, "base").is_none());
        assert!(cone_closure(&m, "missing").is_none());
        assert!(cone_closure(&m, "arr").is_some());
    }

    /// Review-M8: a rename writes its destination as well as its source.
    /// A cone that names the destination must carry the directive, so the
    /// cone emits the same patch result the full run does — an `E019`
    /// for a colliding target, or the moved value. The branch also pulls
    /// the source subtree in so the moved value materialises.
    #[test]
    fn cone_carries_rename_when_destination_is_demanded() {
        let m = module("a:\n  x: 1\n  y: 2\n@rename(\"a.x\", \"y\")\n");
        assert_eq!(m.patches.len(), 1, "one patch directive");
        let patch = m.patches[0];
        // The source `a.x` is in the cone, so the directive is a member.
        assert!(cone_closure(&m, "a.x").unwrap().contains(patch));
        // The destination `a.y` is written by the rename, so a demand
        // that names it must carry the directive.
        let dest = cone_closure(&m, "a.y").unwrap();
        assert!(dest.contains(patch), "destination cone drops the rename");
        // ... and the source value subtree comes along.
        let got = member_paths(&m, "a.y");
        assert!(
            got.contains(&"a.x".to_string()),
            "source not pulled: {got:?}"
        );
        assert!(got.contains(&"a.y".to_string()), "{got:?}");
    }

    /// A cone whose path is neither a rename's source nor a rename's
    /// destination leaves the directive out, so an unrelated demand is
    /// not charged for it.
    #[test]
    fn cone_of_unrelated_path_drops_rename() {
        let m = module("a:\n  x: 1\nz: 3\n@rename(\"a.x\", \"y\")\n");
        let patch = m.patches[0];
        let closure = cone_closure(&m, "z").unwrap();
        assert!(
            !closure.contains(patch),
            "an unrelated cone must drop the rename"
        );
    }

    /// Review-L10: the check-inclusion fixpoint is a worklist, so a long
    /// chain of checks that each pull in the next resolves in one linear
    /// sweep. Each check reads the next field's name, so including one
    /// demands the name that pulls in the next; listing the checks in
    /// reverse exercises what was O(passes x arena) as O(edges).
    #[test]
    fn cone_resolves_a_long_reverse_ordered_check_chain() {
        const N: usize = 24;
        let mut source = String::from("schema {\n");
        for i in 0..=N {
            source.push_str(&format!("  f{i} = Int(default = {i}),\n"));
        }
        source.push_str("  check {\n");
        for k in (0..N).rev() {
            source.push_str(&format!("    k{k} = f{k} == f{}\n", k + 1));
        }
        source.push_str("  }\n}\nf0 = 1\n");
        let m = module(&source);
        let closure = cone_closure(&m, "f0").expect("closure");
        // Every check is pulled in through the chain that starts at `f0`.
        let mut checks = 0;
        for rule in m.schema_checks.values().flatten() {
            assert!(closure.contains(rule.expr), "check {} missing", rule.name);
            checks += 1;
        }
        assert_eq!(checks, N, "every check is in scope");
        // ... and every defaulted field follows the demanded name.
        let mut defaults = 0;
        for index in 0..m.arena.len() {
            let id = NodeId(index as u32);
            if let Some(Node::SchemaField { field }) = m.get(id) {
                if let Some(default_id) = field.default {
                    assert!(closure.contains(default_id), "default node missing");
                    defaults += 1;
                }
            }
        }
        assert_eq!(defaults, N + 1, "each field carries a default");
    }
}
