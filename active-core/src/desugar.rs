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
use std::collections::{HashMap, HashSet};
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
    let mut work = module.clone();
    expand_all(&mut work, budget, deadline)?;
    Ok(Cow::Owned(work))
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
    let live = live_check_nodes(work);
    let dead: Vec<NodeId> = comprehension_parents(work)
        .into_iter()
        .map(|(comp_id, _)| comp_id)
        .filter(|comp_id| work.check_nodes.contains(comp_id) && !live.contains(comp_id))
        .collect();
    for comp_id in dead {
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
}
