//! L-P40 §3 — the three-class cost model.
//!
//! One class per node, computed statically from the same topological
//! pass the budget bounds already use: `literal` (0), `alias` (1), and
//! `computed` (2). A node's *effective* class is the maximum of its own
//! class and its dependency children's, so a container is classed by its
//! most expensive part. There are no source annotations and no weights:
//! exactly three classes plus the DP units `spec/budgets.md` §2 already
//! defines. The report exists to explain a run's charge — which class
//! spends the units, and which nodes spend the most — and to name the
//! demand it describes (`all` or a cone path).

use crate::ir::{Module, Node, NodeId, PatchOp, Value};
use crate::secret::node_children;
use crate::Budget;

use super::demand::{Closure, Demand};

/// The three fixed classes of §3.1, in cost order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CostClass {
    /// `Literal`, `Quantity`, unresolved `Ident`: 1 DP unit.
    Literal = 0,
    /// `Ref`, `Table`, `Array`, `Schema*`: 1 + max(child) units; a `Ref`
    /// also counts one per hop in its chain.
    Alias = 1,
    /// `Env`, `Secret`, `ContentAddressed`, `Interpolate`, `Binary`,
    /// `Unary`, `ApplyConstraint`, `Semantic`, patch writes: measured
    /// bytes plus child units, charged through the accountant.
    Computed = 2,
}

impl CostClass {
    /// The three classes in cost order, for deterministic iteration.
    pub const ALL: [CostClass; 3] = [CostClass::Literal, CostClass::Alias, CostClass::Computed];

    /// Class index (0, 1, 2) for the report arrays.
    pub fn index(self) -> usize {
        self as usize
    }

    /// Fixed class name for the dashboard.
    pub fn name(self) -> &'static str {
        match self {
            CostClass::Literal => "literal",
            CostClass::Alias => "alias",
            CostClass::Computed => "computed",
        }
    }
}

/// One ranked node of the report (§3.2.1). `class` is the effective
/// class (own or a child's), `reason` names the node's OWN kind, and
/// `charged_units` is the node's DP bound in the units the budget
/// charges.
#[derive(Debug, Clone)]
pub struct CostNode {
    pub node: u32,
    pub path: Option<String>,
    pub class: CostClass,
    pub depth: u64,
    pub charged_units: u64,
    pub reason: String,
}

/// The cost report for one demand: class counts and charged units, and
/// the bounded, deterministic node ranking.
#[derive(Debug, Clone)]
pub struct CostModel {
    /// `None` is the whole-document demand; `Some(path)` is a cone.
    pub demand: Option<String>,
    /// Arena nodes this demand materialises: the whole arena for `All`,
    /// the closure's member count for a cone. The demand-scoped sibling
    /// of the dashboard's `usage.nodes`, which is the whole-document
    /// arena length (the X001 observation).
    pub scope_nodes: u64,
    /// Graph edges with both endpoints in the demand scope. L-P64's
    /// resolve cost is one unit per such edge.
    pub scope_edges: u64,
    /// Nodes per class, indexed by class (0, 1, 2).
    pub class_counts: [u64; 3],
    /// Sum of charged units per class, same indexing.
    pub class_units: [u64; 3],
    /// True when more than [`TOP_NODES`] nodes were ranked.
    pub truncated: bool,
    /// The top nodes by `(charged_units desc, path asc, node asc)`.
    pub top: Vec<CostNode>,
    /// Set when a cone's budgeted closure could not be built (X001/X002);
    /// the model is then an explicit empty-cone failure, never a silent
    /// whole-document model.
    pub fallback_reason: Option<String>,
}

/// Hard cap on the ranked node list (§3.2.1), so the report is bounded.
pub const TOP_NODES: usize = 256;

/// Build the cost report for a demand. `Demand::All` ranks every arena
/// node; a resolved `Cone(P)` ranks only its closure, and a cone path
/// that is not a document subtree falls back to the whole document, the
/// same total-function rule as [`Engine::evaluate_demanded`].
///
/// `profile` redacts the report: a node whose own content is material
/// (a secret, a whole-value copy of one, or a value under a secret
/// locator) is sized at the redacted marker and its parents aggregate
/// that clamped child, so `charged_units` never reveals material length
/// (LANG-C-010). The report carries no material of its own.
pub fn try_cost_model(
    module: &Module,
    budget: &Budget,
    demand: &Demand,
    profile: &crate::secret::SecretProfile,
) -> Result<CostModel, crate::eval::EvalError> {
    let budget = budget.resolve();
    let closure = match demand {
        Demand::All => Closure::all(),
        Demand::Cone(path) => {
            let deadline = budget.wall_deadline();
            let wall_limit = if budget.max_wall_ms == 0 {
                Budget::default().max_wall_ms
            } else {
                budget.max_wall_ms
            };
            let tick_limit = (module.arena.len() as u64)
                .saturating_mul(128)
                .max(1_000_000);
            match crate::eval::demand::cone_closure_budgeted(
                module, path, deadline, wall_limit, tick_limit,
            )? {
                Some(closure) => closure,
                None => Closure::all(),
            }
        }
    };
    Ok(cost_model_for(module, &budget, &closure, profile))
}

pub fn cost_model(
    module: &Module,
    budget: &Budget,
    demand: &Demand,
    profile: &crate::secret::SecretProfile,
) -> CostModel {
    // A zero field means the shipped default on every surface
    // (`Budget::resolve`). Resolve here so a direct library caller that
    // passes an all-zero budget gets real DP units instead of the
    // disabled-ceiling placeholder bounds.
    match try_cost_model(module, budget, demand, profile) {
        Ok(model) => model,
        Err(error) => CostModel {
            demand: match demand {
                Demand::All => None,
                Demand::Cone(path) => Some(path.clone()),
            },
            scope_nodes: 0,
            scope_edges: 0,
            class_counts: [0; 3],
            class_units: [0; 3],
            truncated: true,
            top: Vec::new(),
            fallback_reason: Some(error.code().to_string()),
        },
    }
}

fn cost_model_for(
    module: &Module,
    budget: &Budget,
    closure: &Closure,
    profile: &crate::secret::SecretProfile,
) -> CostModel {
    let demand = match closure {
        Closure::All | Closure::Set { .. } => None,
        Closure::Cone { path, .. } => Some(path.clone()),
    };
    let n = module.arena.len();
    // `member_count` is `None` for the whole document, so the whole
    // arena is the scope; for a cone it is the closure size.
    let scope_nodes = closure.member_count().unwrap_or(n) as u64;
    let scope_edges = match closure {
        Closure::All => module.graph.edge_count() as u64,
        Closure::Cone { members, .. } | Closure::Set { members, .. } => module
            .graph
            .edge_indices()
            .filter(|edge| {
                let Some((a, b)) = module.graph.edge_endpoints(*edge) else {
                    return false;
                };
                let a = module.graph[a].0 as usize;
                let b = module.graph[b].0 as usize;
                members.get(a).copied().unwrap_or(false) && members.get(b).copied().unwrap_or(false)
            })
            .count() as u64,
    };
    let empty = |demand: Option<String>| CostModel {
        demand,
        scope_nodes,
        scope_edges,
        class_counts: [0; 3],
        class_units: [0; 3],
        truncated: false,
        top: Vec::new(),
        fallback_reason: None,
    };

    // Recompute the shared DP bounds without enforcement: this report
    // explains a run that already cleared the whole static phase, so
    // this pass is total. (A toposort failure is the only structural
    // error, and the enforcing pass would have failed the run first.)
    let order = match petgraph::algo::toposort(&module.graph, None) {
        Ok(order) => order,
        Err(_) => return empty(demand),
    };
    // The report's units are the demand's own DP bounds: a cone counts
    // only its closure members, the same scope the accountant seeds from
    // (`DpScope::Closure`), so the class totals explain the charge the
    // run paid and never inherit an undemanded sibling's weight (§4.2).
    // `All` counts the whole arena.
    let dp_scope = match closure {
        Closure::All => super::DpScope::WholeReport,
        Closure::Cone { members, .. } | Closure::Set { members, .. } => {
            super::DpScope::Closure(members.as_slice())
        }
    };
    // Material nodes are sized at the redacted marker, and each parent
    // aggregates the clamped child, so no reported unit derives from
    // material length.
    let material = material_flags(module, profile);
    let (size, depth) = match super::materialization_bounds(
        module,
        &order,
        budget,
        dp_scope,
        Some(material.as_slice()),
    ) {
        Ok(bounds) => (bounds.size, bounds.depth),
        Err(_) => return empty(demand),
    };

    // Effective class and, for a `Ref`, its hop count. Children precede
    // parents in the topological order, so a child's entry is final
    // before its dependent reads it.
    let mut own = vec![CostClass::Literal; n];
    let mut hops = vec![0u64; n];
    let mut effective = vec![CostClass::Literal; n];
    for node_idx in &order {
        let id = module.graph[*node_idx];
        let i = id.0 as usize;
        if i >= n {
            continue;
        }
        let Some(node) = module.get(id) else {
            continue;
        };
        let this_own = own_class(node);
        own[i] = this_own;
        if let Node::Ref(target) = node {
            hops[i] = hops.get(target.0 as usize).copied().unwrap_or(0) + 1;
        }
        let mut eff = this_own;
        for child in node_children(node) {
            eff = eff.max(
                effective
                    .get(child.0 as usize)
                    .copied()
                    .unwrap_or(CostClass::Literal),
            );
        }
        if let Node::PatchDirective {
            op: PatchOp::Set { value, .. },
        } = node
        {
            eff = eff.max(
                effective
                    .get(value.0 as usize)
                    .copied()
                    .unwrap_or(CostClass::Literal),
            );
        }
        effective[i] = eff;
    }

    let paths = module.value_paths();
    let mut class_counts = [0u64; 3];
    let mut class_units = [0u64; 3];
    let mut top: Vec<CostNode> = Vec::new();
    for i in 0..n {
        let id = NodeId(i as u32);
        if !closure.contains(id) {
            continue;
        }
        let class = effective[i];
        class_counts[class.index()] += 1;
        class_units[class.index()] = class_units[class.index()].saturating_add(size[i]);
        top.push(CostNode {
            node: i as u32,
            path: paths.get(&id).cloned(),
            class,
            depth: depth.get(i).copied().unwrap_or(0),
            charged_units: size.get(i).copied().unwrap_or(0),
            reason: reason_for(own[i], module.get(id), hops[i]),
        });
    }
    let truncated = top.len() > TOP_NODES;
    top.sort_by(|a, b| {
        b.charged_units
            .cmp(&a.charged_units)
            .then_with(|| {
                a.path
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.path.as_deref().unwrap_or(""))
            })
            .then_with(|| a.node.cmp(&b.node))
    });
    top.truncate(TOP_NODES);

    CostModel {
        demand,
        scope_nodes,
        scope_edges,
        class_counts,
        class_units,
        truncated,
        top,
        fallback_reason: None,
    }
}

/// L-P64's gas reading of the shipped cost model. The unit is the DP
/// unit; parse is one per authored source byte, resolve one per scoped
/// graph edge, and materialise is the run's DP seed plus measured
/// dynamic growth (`ChargeReport::total`, or the static DP total when a
/// caller ran no accountant). The node bill is the cost model's
/// bounded top-256 ranking; `other_units` carries the ranked-out static
/// units so the bill always sums to `total` in the unclamped, unsaturated regime.
#[derive(Debug, Clone)]
pub struct GasModel {
    pub unit: &'static str,
    pub parse_units: u64,
    pub resolve_units: u64,
    pub materialise_units: u64,
    pub total: u64,
    pub limit: u64,
    pub nodes: Vec<CostNode>,
    pub other_units: u64,
    pub dynamic_units: u64,
    pub truncated: bool,
    /// The static DP total before the index/echo terms; never serialised.
    pub(crate) static_units: u64,
}

/// Build the gas reading for a demand. Deterministic by construction:
/// every term comes from the module, the budget, or the accountant -
/// never from a clock.
pub fn gas_model(
    module: &Module,
    budget: &Budget,
    demand: &Demand,
    profile: &crate::secret::SecretProfile,
    charge: Option<super::ChargeReport>,
) -> GasModel {
    let cost = cost_model(module, budget, demand, profile);
    let parse_units = module.source_text.len() as u64;
    let resolve_units = cost.scope_edges;
    let static_units: u64 = cost.class_units.iter().sum();
    // L-P42: the path index is priced in the materialise class, once per
    // profile/gas reading. The constructor stays infallible; a gas total
    // above its finite limit is reported as-is, never refused here.
    let index_units = profile.path_index().accounted_bytes() as u64;
    let materialise_units = charge
        .as_ref()
        .map(|charge| charge.total)
        .unwrap_or(static_units)
        .saturating_add(index_units);
    let dynamic_units = materialise_units.saturating_sub(static_units);
    let ranked_units: u64 = cost.top.iter().map(|node| node.charged_units).sum();
    let other_units = static_units.saturating_sub(ranked_units);
    let total = parse_units
        .saturating_add(resolve_units)
        .saturating_add(materialise_units);
    let limit = charge
        .map(|charge| charge.limit)
        .unwrap_or_else(|| budget.resolve().max_total_value_size);
    GasModel {
        unit: "dp-unit",
        parse_units,
        resolve_units,
        materialise_units,
        total,
        limit,
        nodes: cost.top,
        other_units,
        dynamic_units,
        truncated: cost.truncated,
        static_units,
    }
}

/// Arena-indexed material flags for the cost report and the report-side
/// charge bounds. A node is material when its own value is secret or a
/// whole-value copy of one, or when it lives at a path the profile marks
/// material (a secret locator subtree, a `secret(...)` selection, a patch
/// target). The report sizes such a node at the redacted marker and lets
/// every parent aggregate it, so no reported unit derives from material
/// length.
pub(crate) fn material_flags(module: &Module, profile: &crate::secret::SecretProfile) -> Vec<bool> {
    let paths = module.value_paths();
    let mut flags = vec![false; module.arena.len()];
    for (i, flag) in flags.iter_mut().enumerate() {
        let id = NodeId(i as u32);
        let by_path = paths
            .get(&id)
            .is_some_and(|path| profile.path_is_secret(path));
        *flag = by_path || node_is_material(module.get(id), profile);
    }
    flags
}

/// Whether a node's own value is material by kind: a `Secret`, or a
/// literal the profile redacts (an exact copy of a secret, at any
/// length).
fn node_is_material(node: Option<&Node>, profile: &crate::secret::SecretProfile) -> bool {
    match node {
        Some(Node::Secret { .. }) => true,
        Some(Node::Literal(Value::Secret(_))) => true,
        Some(Node::Literal(Value::String(text))) => profile.redact_text(text).is_some(),
        _ => false,
    }
}

/// The node's OWN class, before the child maximum (§3.1).
fn own_class(node: &Node) -> CostClass {
    match node {
        Node::Literal(_) | Node::Quantity { .. } | Node::Ident(_) | Node::Clock => {
            CostClass::Literal
        }
        Node::Ref(_)
        | Node::Table { .. }
        | Node::Array { .. }
        // L-P12: a comprehension is a container shape (it becomes an
        // array before the walk, so only a pre-desugar cost report can
        // see one).
        | Node::Comprehension { .. }
        | Node::SchemaTable { .. }
        | Node::SchemaArray { .. }
        | Node::SchemaField { .. } => CostClass::Alias,
        Node::Env { .. }
        | Node::Secret { .. }
        | Node::ContentAddressed { .. }
        | Node::Interpolate { .. }
        | Node::Binary { .. }
        | Node::Unary { .. }
        | Node::ApplyConstraint { .. }
        | Node::Semantic { .. }
        | Node::PatchDirective { .. }
        | Node::Match { .. } => CostClass::Computed,
    }
}

/// Fixed explanation string for a node's own kind (§3.2.1).
fn reason_for(own: CostClass, node: Option<&Node>, hops: u64) -> String {
    match (own, node) {
        (CostClass::Literal, _) => "literal".to_string(),
        (CostClass::Alias, Some(Node::Ref(_))) => format!("alias chain depth {hops}"),
        (
            CostClass::Alias,
            Some(Node::SchemaField { .. } | Node::SchemaTable { .. } | Node::SchemaArray { .. }),
        ) => "schema shape".to_string(),
        (CostClass::Alias, _) => "container shape".to_string(),
        (CostClass::Computed, Some(Node::Env { .. })) => "computed: env".to_string(),
        (CostClass::Computed, Some(Node::Secret { .. })) => "computed: secret".to_string(),
        (CostClass::Computed, Some(Node::ContentAddressed { .. })) => "computed: blob".to_string(),
        (CostClass::Computed, Some(Node::Interpolate { .. })) => {
            "computed: interpolate".to_string()
        }
        (CostClass::Computed, Some(Node::Match { .. })) => "computed: match".to_string(),
        (CostClass::Computed, Some(Node::Binary { .. })) => "computed: binary".to_string(),
        (CostClass::Computed, Some(Node::Unary { .. })) => "computed: unary".to_string(),
        (CostClass::Computed, Some(Node::ApplyConstraint { .. })) => {
            "computed: constraint".to_string()
        }
        (CostClass::Computed, Some(Node::Semantic { .. })) => "computed: semantic".to_string(),
        (CostClass::Computed, Some(Node::PatchDirective { .. })) => "computed: patch".to_string(),
        (CostClass::Computed, _) => "computed".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::UNLIMITED;

    fn module(source: &str) -> Module {
        crate::parse(source, "cost").expect("parse")
    }

    fn profile(module: &Module) -> crate::secret::SecretProfile {
        crate::secret::SecretProfile::analyze_with_profile(module, None)
    }

    fn all_zero_budget() -> Budget {
        Budget {
            max_nodes: 0,
            max_depth: 0,
            max_array_len: 0,
            max_keys: 0,
            max_wall_ms: 0,
            max_value_size: 0,
            max_total_value_size: 0,
        }
    }

    fn node_at<'a>(model: &'a CostModel, path: &str) -> &'a CostNode {
        model
            .top
            .iter()
            .find(|node| node.path.as_deref() == Some(path))
            .unwrap_or_else(|| panic!("no node at {path}"))
    }

    #[test]
    fn an_all_zero_budget_resolves_to_the_shipped_defaults() {
        // SOLID-121: a zero field is "shipped default", never "disabled".
        // The raw all-zero budget used to hit the placeholder DP bounds
        // (every node size 1, depth 0), so the report understated cost.
        let m = module("app = { host = \"example\" }\n");
        let p = profile(&m);
        let model = cost_model(&m, &all_zero_budget(), &Demand::All, &p);
        let resolved = cost_model(&m, &Budget::default(), &Demand::All, &p);
        assert_eq!(
            node_at(&model, "app.host").charged_units,
            1 + "example".len() as u64,
            "a zero size limit must resolve to the shipped default"
        );
        assert_eq!(
            node_at(&model, "app").depth,
            1,
            "a zero depth limit must resolve to the shipped default"
        );
        assert_eq!(
            model.class_units, resolved.class_units,
            "an all-zero direct budget reports the same units as the default"
        );
        assert_eq!(
            node_at(&model, "app").depth,
            node_at(&resolved, "app").depth
        );
    }

    #[test]
    fn a_partly_zero_budget_mixes_defaults_with_set_fields() {
        let m = module("app = { host = \"example\" }\n");
        let p = profile(&m);
        let budget = Budget {
            max_value_size: 2,
            ..all_zero_budget()
        };
        let model = cost_model(&m, &budget, &Demand::All, &p);
        assert_eq!(
            node_at(&model, "app.host").charged_units,
            3,
            "a set ceiling still applies (limit + 1 saturation)"
        );
        assert_eq!(
            node_at(&model, "app").depth,
            1,
            "the zero depth field resolves to the default"
        );
    }

    #[test]
    fn unlimited_budgets_keep_exact_units() {
        let m = module("app = { host = \"example\" }\n");
        let p = profile(&m);
        let unlimited = cost_model(&m, &Budget::unlimited(), &Demand::All, &p);
        assert_eq!(
            node_at(&unlimited, "app.host").charged_units,
            1 + "example".len() as u64,
            "UNLIMITED computes exact units, never the placeholder"
        );
        assert_eq!(node_at(&unlimited, "app").depth, 1);

        let sentinel = Budget {
            max_value_size: UNLIMITED,
            ..all_zero_budget()
        };
        let model = cost_model(&m, &sentinel, &Demand::All, &p);
        assert_eq!(
            node_at(&model, "app.host").charged_units,
            1 + "example".len() as u64,
            "an explicit UNLIMITED size computes exact units while other zeros take defaults"
        );
    }

    #[test]
    fn gas_reading_sums_to_its_total_and_is_deterministic() {
        let m = module("port = 8080\nhost = \"example\"\n");
        let p = profile(&m);
        let budget = Budget::default();
        let first = gas_model(&m, &budget, &Demand::All, &p, None);
        let second = gas_model(&m, &budget, &Demand::All, &p, None);
        assert_eq!(first.total, second.total, "gas is machine-independent");
        assert_eq!(
            first.total,
            first
                .parse_units
                .saturating_add(first.resolve_units)
                .saturating_add(first.materialise_units)
        );
        let ranked: u64 = first.nodes.iter().map(|node| node.charged_units).sum();
        assert_eq!(
            first.total,
            ranked
                .saturating_add(first.other_units)
                .saturating_add(first.parse_units)
                .saturating_add(first.resolve_units)
                .saturating_add(first.dynamic_units),
            "the bill sums to the total"
        );
        assert_eq!(first.unit, "dp-unit");
        assert_eq!(first.parse_units, m.source_text.len() as u64);
        assert_eq!(first.resolve_units, m.graph.edge_count() as u64);
    }

    #[test]
    fn classes_are_the_max_of_own_and_children() {
        // `keep` is a table (alias) whose interpolation child is
        // computed, so `keep` is classed computed; its sibling `n` is a
        // literal.
        let m = module("name: \"x\"\nkeep:\n  n: 1\n  s: \"${name}\"\n");
        let model = cost_model(&m, &Budget::default(), &Demand::All, &profile(&m));
        let by_path = |p: &str| -> &CostNode {
            model
                .top
                .iter()
                .find(|n| n.path.as_deref() == Some(p))
                .unwrap_or_else(|| panic!("no node at {p}"))
        };
        assert_eq!(by_path("keep.n").class, CostClass::Literal);
        assert_eq!(by_path("keep.s").class, CostClass::Computed);
        assert_eq!(by_path("keep").class, CostClass::Computed);
        assert_eq!(by_path("keep.n").reason, "literal");
        assert_eq!(by_path("keep.s").reason, "computed: interpolate");
    }

    #[test]
    fn ref_reason_names_the_chain_depth() {
        // base -> b -> c is a three-hop alias chain ending at `c`.
        let m = module("let base = 1\nb: base\nc: b\n");
        let model = cost_model(&m, &Budget::default(), &Demand::All, &profile(&m));
        let c = model
            .top
            .iter()
            .find(|n| n.path.as_deref() == Some("c"))
            .expect("c is ranked");
        assert_eq!(c.class, CostClass::Alias, "a `Ref` is class alias");
        assert_eq!(c.reason, "alias chain depth 2", "b is 1 hop from base");
    }

    #[test]
    fn a_cone_ranks_only_its_closure() {
        let m = module("keep:\n  n: 1\nother:\n  m: 2\n");
        let model = cost_model(
            &m,
            &Budget::default(),
            &Demand::Cone("keep".to_string()),
            &profile(&m),
        );
        assert_eq!(model.demand.as_deref(), Some("keep"));
        assert!(
            model.top.iter().all(|n| n
                .path
                .as_deref()
                .is_none_or(|p| p == "keep" || p.starts_with("keep."))),
            "the cone must not rank an undemanded sibling: {:?}",
            model.top.iter().map(|n| &n.path).collect::<Vec<_>>()
        );
        let all = cost_model(&m, &Budget::default(), &Demand::All, &profile(&m));
        assert!(all.demand.is_none());
        assert!(all.top.len() > model.top.len());
    }

    #[test]
    fn a_cone_counts_only_its_closure_units() {
        // A cone's units are the demand's own DP bounds (L-P40 §4.2), so
        // a heavy undemanded sibling must not inflate them. The document
        // root is a closure member whose undemanded child is a
        // non-member, so the root must not absorb the sibling's weight
        // (M7): otherwise the report explains a cost the run never paid.
        let m = module("keep:\n  n: 1\nside:\n  big: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n");
        let all = cost_model(&m, &Budget::default(), &Demand::All, &profile(&m));
        let cone = cost_model(
            &m,
            &Budget::default(),
            &Demand::Cone("keep".to_string()),
            &profile(&m),
        );
        assert!(
            cone.scope_nodes < all.scope_nodes,
            "the closure is a subset"
        );
        assert!(
            all.top.iter().any(|n| n.charged_units >= 33),
            "the whole-document report carries the 32-byte sibling string"
        );
        let max_units = cone.top.iter().map(|n| n.charged_units).max().unwrap();
        assert!(
            max_units < 33,
            "no cone node may absorb the undemanded sibling: {max_units}"
        );
    }

    #[test]
    fn ranking_is_bounded_and_deterministic() {
        let mut source = String::new();
        for i in 0..(TOP_NODES + 40) {
            source.push_str(&format!("k{i}: {i}\n"));
        }
        let m = module(&source);
        let first = cost_model(&m, &Budget::default(), &Demand::All, &profile(&m));
        let second = cost_model(&m, &Budget::default(), &Demand::All, &profile(&m));
        assert!(first.truncated, "more than the cap ranks as truncated");
        assert_eq!(first.top.len(), TOP_NODES);
        let ids = |model: &CostModel| model.top.iter().map(|n| n.node).collect::<Vec<_>>();
        assert_eq!(ids(&first), ids(&second), "ranking must be deterministic");
        // Every literal is 1 unit, so the tie-break is path then node.
        let paths = first
            .top
            .iter()
            .map(|n| n.path.clone().unwrap_or_default())
            .collect::<Vec<_>>();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted, "equal units break ties by path ascending");
    }

    #[test]
    fn a_material_node_is_sized_at_the_marker_regardless_of_length() {
        // Two documents that differ only in the secret's length. The
        // report must not reveal that length: a material node is sized
        // at the redacted marker, so no charged unit derives from it
        // (LANG-C-010).
        let short = module(
            "let tok = secret(\"secretshort1\")\ncopy = \"secretshort1\"\ntbl = { secretshort1 = 1 }\n",
        );
        let long = module(
            "let tok = secret(\"secretmuchlongervalue1\")\ncopy = \"secretmuchlongervalue1\"\ntbl = { secretmuchlongervalue1 = 1 }\n",
        );
        let a = cost_model(&short, &Budget::default(), &Demand::All, &profile(&short));
        let b = cost_model(&long, &Budget::default(), &Demand::All, &profile(&long));
        assert_eq!(
            a.class_units, b.class_units,
            "the secret's length must not change any charged unit"
        );
        assert_eq!(a.class_counts, b.class_counts);
        let tok = a
            .top
            .iter()
            .find(|n| n.path.as_deref() == Some("tok"))
            .expect("tok is ranked");
        assert_eq!(
            tok.charged_units,
            crate::secret::MARKER_SIZE,
            "a secret node is sized at the marker"
        );
        // Path redaction is a serialization concern, asserted end to end
        // in `active-core/tests/viz.rs` on the dashboard's `cost_model`.
    }
}
