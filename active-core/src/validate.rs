//! Schema validation after evaluation (C-031, spec/validation.md).
//!
//! Walks the fully evaluated value tree (post-profile, post-patch)
//! against the schema tree and reports every violation. Validation never
//! echoes evaluated values into messages: kinds and schema-authored
//! literals only, so secrets cannot leak. Strict mode never mutates the
//! tree; resilient mode applies schema-driven repairs after the walk —
//! default fills (W005), key renames (H005), string coercions (H007) —
//! and revalidates each repaired subtree like a written one.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use crate::diag::{thresholds, Diagnostic, Repair, RepairKind, Severity, Span};
use crate::eval::{
    eval_binary, eval_unary, measure_value, value_kind_name, Accountant, BudgetCx, BudgetKind,
    Closure, Engine, EvalError,
};
use crate::heal::{best_key_match, coerce_string_to, normalized_levenshtein, sentinel_meaning};
use crate::ir::{AnnotationKind, Module, Node, NodeId, SchemaField, Value};
use crate::parser::PathSeg;
use crate::types::ActiveType;

/// Runtime inputs an annotation pass shares with the walk: the clock bound and
/// the accountant that charges a predicate merge (L-P12 review).
pub(crate) struct AnnotationRuntime<'a> {
    pub deadline: Option<std::time::Instant>,
    pub wall_limit: u64,
    pub account: &'a mut Accountant,
    /// Resolved per-value ceiling for a predicate union.
    pub max_value_size: u64,
    /// Per-node static DP bounds (the seed already counted them).
    pub dp_bounds: &'a [u64],
    /// The one static Match plan set, shared by annotation predicates.
    pub match_plans: &'a crate::match_check::MatchPlans,
    /// The walk's combined env view: the engine snapshot plus any value it
    /// pinned from a lazy fallback for a material name.
    pub env: &'a HashMap<String, String>,
    /// Whether the engine has a lazy host fallback. When it does not, an
    /// absent read is genuinely its authored default or null.
    pub fallback_present: bool,
    /// Runtime seeds (including selected Match arms) from the walk.
    pub seeds: Option<&'a crate::secret::SecretRedactor>,
}

impl Engine {
    /// Validate the evaluated result against the document schema.
    /// Runs only when the document declares one; otherwise a no-op.
    /// Strict mode collects every violation and fails; resilient mode
    /// appends them to `diagnostics` and succeeds with the tree as-is.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validate_schema(
        &self,
        module: &Module,
        values: &HashMap<NodeId, Value>,
        result: &mut Value,
        diagnostics: &mut Vec<Diagnostic>,
        cx: BudgetCx<'_>,
        demand: &Closure,
        value_paths: Option<&Arc<HashMap<NodeId, String>>>,
    ) -> Result<(), EvalError> {
        let Some(schema_id) = module.schema else {
            return Ok(());
        };
        // SOLID-007: patches rewrite `result`, not `values`. The root a
        // `requires` fallback reads must be the evaluated tree after
        // those edits. Without patches the map entry is exact, so the
        // borrow keeps today's cost at zero.
        let null = Value::Null;
        let root = if module.patches.is_empty() {
            std::borrow::Cow::Borrowed(module.root.and_then(|id| values.get(&id)).unwrap_or(&null))
        } else {
            std::borrow::Cow::Owned(result.clone())
        };
        // Contract checks compare material through this profile, so it
        // must carry the walk's selected Match arms. Other validator
        // paths already use the structural profile they were given.
        let selected_material = cx.seeds.map(|_| {
            post_transform_profile_with_seeds(
                module,
                self.profile_override.as_deref(),
                cx.env,
                values,
                self.env_fallback.is_some(),
                cx.seeds,
            )
        });
        let shared_paths = value_paths
            .cloned()
            .unwrap_or_else(|| Arc::new(module.value_paths()));
        let binding_targets =
            binding_target_set(module, cx.deadline, cx.wall_limit, &mut *cx.account)?;
        let mut validator = Validator {
            module,
            value_paths: shared_paths,
            binding_targets,
            material_state_cache: RefCell::new(None),
            contract_context_cache: RefCell::new(HashMap::new()),
            contract_identity_cache: RefCell::new(HashMap::new()),
            contract_table_cache: RefCell::new(HashMap::new()),
            contract_list_cache: RefCell::new(HashMap::new()),
            contract_path_budget: RefCell::new(crate::eval::demand::ContractPathBudget::new(
                cx.deadline,
                cx.wall_limit,
                32_000_000,
            )),
            values,
            root,
            demand,
            diagnostics: Vec::new(),
            regexes: HashMap::new(),
            schema_bugs: std::collections::HashSet::new(),
            resilient: self.resilient,
            fills: Vec::new(),
            renames: Vec::new(),
            coercions: Vec::new(),
            contract_active: false,
            contract_failed: false,
            match_plans: cx.match_plans,
            dp_bounds: cx.dp_bounds,
            deadline: cx.deadline,
            wall_limit: cx.wall_limit,
            ticks: 0,
            account: cx.account,
            material_guard: None,
            material: selected_material.as_ref().or(cx.material),
            env: cx.env,
            env_reads: self.env_read_log.as_ref(),
        };
        validator.contract_identity_pre_pass(schema_id)?;
        validator.validate_node(schema_id, module.root, result, &mut Vec::new())?;
        if self.resilient {
            // Fixpoint: renames expose nested typos, coercions, and
            // missing keys; fills insert values that need validating;
            // coercions replace values that need re-checking. Each
            // repair strictly reduces outstanding work, so the queues
            // drain (wall-clock ticks inside revalidation bound
            // pathological shapes first). The counter is a backstop:
            // leftovers degrade to explicit diagnostics below, never
            // silence.
            for _ in 0..1024 {
                if validator.renames.is_empty()
                    && validator.coercions.is_empty()
                    && validator.fills.is_empty()
                {
                    break;
                }
                // Renames are the only repair that moves a value to a
                // new path. Build the structural map once, on demand,
                // and refuse to move material values.
                if validator.material_guard.is_none() && !validator.renames.is_empty() {
                    validator.material_guard =
                        Some(crate::secret::SecretProfile::analyze_with_profile(
                            module,
                            self.profile_override.as_deref(),
                        ));
                }
                validator.apply_renames(result)?;
                validator.apply_coercions(result)?;
                validator.apply_fills(result)?;
                // A repair can move or add a root key; refresh the
                // patched snapshot so a later revalidation reads the
                // root the document now has (SOLID-007).
                if matches!(&validator.root, std::borrow::Cow::Owned(_)) {
                    validator.root = std::borrow::Cow::Owned(result.clone());
                }
            }
            for req in std::mem::take(&mut validator.renames) {
                validator.rename_fallback(&req);
            }
            for req in std::mem::take(&mut validator.coercions) {
                validator.coercion_fallback(&req);
            }
            for fill in std::mem::take(&mut validator.fills) {
                let path = render_path(&fill.segments);
                validator.push(
                    "T004",
                    format!(
                        "schema violation at '{}': missing required key (schema default could not be applied)",
                        display_path(&path)
                    ),
                    &path,
                    (fill.span, fill.file),
                );
            }
        }
        // L-P12 review: one terminal refusal owns strict mode. Every phase
        // appends its Error diagnostics to the shared vector (the walk's
        // E046 among them) and the evaluator refuses once, after the whole
        // set is redacted; an early phase-local refusal would drop the
        // diagnostics earlier phases collected.
        if !validator.diagnostics.is_empty() {
            // An expired deadline takes precedence over collected
            // violations: the budget error must not be masked by
            // validation output produced past the limit.
            if let Some(end) = cx.deadline {
                if std::time::Instant::now() >= end {
                    return Err(EvalError::budget_exceeded(
                        BudgetKind::WallClock,
                        cx.wall_limit,
                        module,
                        None,
                    ));
                }
            }
        }
        diagnostics.extend(validator.diagnostics);
        Ok(())
    }

    /// Enforce `@constraint` annotations after schema validation
    /// (spec/annotations.md §3, C-034). Each predicate is checked
    /// against the final tree value at its path — `let` bindings fall
    /// back to their evaluated node value (they never export) — in
    /// path order with node-id tie-breaks (HashMap iteration is
    /// random, so ordering is made explicit for determinism). The
    /// predicate itself is re-evaluated against post-transform values
    /// (spec §3): graph results predate patches, profiles, and fills.
    /// Strict fails with everything collected; resilient collects
    /// alongside the tree.
    pub(crate) fn validate_annotations(
        &self,
        module: &Module,
        values: &HashMap<NodeId, Value>,
        result: &Value,
        diagnostics: &mut Vec<Diagnostic>,
        runtime: AnnotationRuntime<'_>,
    ) -> Result<(), EvalError> {
        let AnnotationRuntime {
            deadline,
            wall_limit,
            account,
            max_value_size,
            dp_bounds,
            match_plans,
            env,
            fallback_present,
            seeds,
        } = runtime;
        let mut items: Vec<(NodeId, &crate::ir::Annotation)> = module
            .annotations
            .iter()
            .flat_map(|(id, anns)| anns.iter().map(|a| (*id, a)))
            .collect();
        items.sort_by(|a, b| a.1.path.cmp(&b.1.path).then_with(|| a.0 .0.cmp(&b.0 .0)));
        // `let` bindings never export: only their node values can feed
        // constraints. Key constraints with no final-tree value are
        // skipped (removed keys must not fail on stale values).
        let bindings: std::collections::HashSet<NodeId> =
            module.bindings.values().copied().collect();
        // Post-transform overlay: base values overwritten by walking
        // the final tree alongside the arena (Table by key, Array by
        // index while lengths line up). Predicates evaluate against
        // this, never against pre-patch graph results.
        let mut overlay = values.clone();
        if let Some(root) = module.root {
            overlay_values(module, root, result, &mut overlay);
        }
        let mut local: Vec<Diagnostic> = Vec::new();
        // Material is only needed when a constraint actually fails, so
        // the analysis is lazy (the common case pays nothing).
        let mut material: Option<(crate::secret::SecretProfile, crate::secret::SecretRedactor)> =
            None;
        // A constraint that merges tables (`+`) or compares (`==`/`!=`)
        // needs the material profile (material is never compared), the
        // document paths (leaf-level classification), and the engine's
        // resolved merge limits; all three exist only when such a predicate
        // does.
        let needs_merge = items.iter().any(|(_, ann)| match &ann.kind {
            AnnotationKind::Constraint { expr, .. } => {
                subtree_needs_material_profile(module, *expr) || subtree_has_match(module, *expr)
            }
            _ => false,
        });
        let merge_profile: Option<crate::secret::SecretProfile> = needs_merge.then(|| {
            post_transform_profile_with_seeds(
                module,
                self.profile_override.as_deref(),
                env,
                values,
                fallback_present,
                seeds,
            )
        });
        let merge_paths: Option<HashMap<NodeId, String>> =
            needs_merge.then(|| module.value_paths());
        let resolved_budget = self.budget.resolve();
        let merge_limits = crate::eval::merge_limits_for(&resolved_budget);
        let predicate_ctx = PredicateCtx {
            module,
            overlay: &overlay,
            base: values,
            profile: merge_profile.as_ref(),
            paths: merge_paths.as_ref(),
            limits: &merge_limits,
            max_value_size,
            dp_bounds,
            match_plans,
            deadline,
            wall_limit,
        };
        for (node_id, ann) in items {
            // Wall-clock sampling for long annotation lists.
            if let Some(end) = deadline {
                if std::time::Instant::now() >= end {
                    return Err(EvalError::budget_exceeded(
                        BudgetKind::WallClock,
                        wall_limit,
                        module,
                        Some(node_id),
                    ));
                }
            }
            let AnnotationKind::Constraint { source, expr } = &ann.kind else {
                continue;
            };
            let value = lookup_result_path(result, &ann.path).or_else(|| {
                bindings
                    .contains(&node_id)
                    .then(|| values.get(&node_id))
                    .flatten()
            });
            let Some(value) = value else {
                continue;
            };
            let span = module
                .node_spans
                .get(&node_id)
                .cloned()
                .or(Some(ann.span.clone()));
            let file = module.node_files.get(&node_id).cloned();
            let shown_source = render_source(module, source, *expr);
            let mut conflicts: Vec<Diagnostic> = Vec::new();
            let outcome = predicate_value(&predicate_ctx, *expr, account, &mut conflicts)?;
            // Predicate-scope diagnostics are appended to the same set as the
            // walk's, skipping one the walk already reported for the same
            // code/path/span (E046 conflicts and arm-local W001 warnings).
            for diagnostic in conflicts {
                let already = diagnostics.iter().chain(local.iter()).any(|d| {
                    d.code == diagnostic.code
                        && d.path == diagnostic.path
                        && match (&d.span, &diagnostic.span) {
                            (Some(a), Some(b)) => a.line == b.line && a.column == b.column,
                            (None, None) => true,
                            _ => false,
                        }
                });
                if !already {
                    local.push(diagnostic);
                }
            }
            // A passing predicate needs no material analysis; every
            // failing arm (boolean false, non-boolean, or a host-value
            // error path) shares the same redaction.
            if outcome.is_some() && !matches!(outcome, Some(Value::Bool(true))) {
                let (profile, redactor) = material.get_or_insert_with(|| {
                    let profile = crate::secret::SecretProfile::analyze_with_profile(
                        module,
                        self.profile_override.as_deref(),
                    );
                    let redactor = runtime_secret_redactor(values, &profile);
                    (profile, redactor)
                });
                // Redact the full source first, then truncate: cutting
                // before redaction would leak the prefix of a secret
                // that straddles the limit.
                let shown_source = profile
                    .redact_authored_text(&shown_source)
                    .unwrap_or(shown_source);
                // Host values and computed secrets are not module
                // literals; sweep them too.
                let shown_source = redactor
                    .redact_every_occurrence(&shown_source)
                    .unwrap_or(shown_source);
                let shown_source = truncate_120(&shown_source);
                match outcome {
                    Some(Value::Bool(false)) => {
                        // A material actual of any kind renders the
                        // marker; a string that merely contains a known
                        // secret is redacted in place.
                        let actual = if profile.node_is_secret(node_id)
                            || profile.path_is_secret(&ann.path)
                        {
                            crate::secret::MARKER.to_string()
                        } else {
                            render_constrained(value, redactor, profile)
                        };
                        local.push(Diagnostic {
                            severity: Severity::Error,
                            code: "T006".into(),
                            message: format!(
                                "constraint violation at '{}': {shown_source} does not hold (actual: {actual})",
                                display_path(&ann.path),
                            ),
                            path: Some(ann.path.clone()),
                            span,
                            repair: None,
                            confidence: 1.0,
                            file,
                        });
                    }
                    Some(other) => local.push(Diagnostic {
                        severity: Severity::Error,
                        code: "T006".into(),
                        message: format!(
                            "constraint violation at '{}': {shown_source} must evaluate to a boolean, got {}",
                            display_path(&ann.path),
                            value_kind_name(&other),
                        ),
                        path: Some(ann.path.clone()),
                        span,
                        repair: None,
                        confidence: 1.0,
                        file,
                    }),
                    None => {}
                }
            }
        }
        // A terminal deadline sample; the evaluator performs the single
        // strict refusal after every phase has appended its diagnostics
        // (L-P12 review).
        if !local.is_empty() {
            if let Some(end) = deadline {
                if std::time::Instant::now() >= end {
                    return Err(EvalError::budget_exceeded(
                        BudgetKind::WallClock,
                        wall_limit,
                        module,
                        None,
                    ));
                }
            }
        }
        diagnostics.extend(local);
        Ok(())
    }

    /// Enforce root-schema `check` invariants (L-P19,
    /// spec/validation.md section 11). The predicate is evaluated against
    /// the FINAL tree (profile, patches, resilient fills) with the
    /// document's material model consulted on every value: a plain copy
    /// of a secret is incomparable exactly like a `secret(...)` node, so
    /// a check can never become an equality oracle. Strict fails with
    /// every violation; resilient collects. The message names the rule
    /// only and is redacted with the same material model.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validate_checks(
        &self,
        module: &Module,
        values: &HashMap<NodeId, Value>,
        result: &Value,
        diagnostics: &mut Vec<Diagnostic>,
        deadline: Option<std::time::Instant>,
        wall_limit: u64,
        demand: &Closure,
        account: &mut Accountant,
        env: &HashMap<String, String>,
        match_plans: &crate::match_check::MatchPlans,
        dp_bounds: &[u64],
        seeds: Option<&crate::secret::SecretRedactor>,
        value_paths: Option<&Arc<HashMap<NodeId, String>>>,
    ) -> Result<(), EvalError> {
        const MAX_CHECK_DIAGNOSTICS: usize = 1024;
        let Some(schema_id) = module.schema else {
            return Ok(());
        };
        let Some(rules) = module.schema_checks.get(&schema_id) else {
            return Ok(());
        };
        if rules.is_empty() {
            return Ok(());
        }
        let shared_paths = value_paths
            .cloned()
            .unwrap_or_else(|| Arc::new(module.value_paths()));
        let binding_targets = binding_target_set(module, deadline, wall_limit, account)?;
        let paths = shared_paths.as_ref();
        let profile = post_transform_profile_with_seeds(
            module,
            self.profile_override.as_deref(),
            env,
            values,
            self.env_fallback.is_some(),
            seeds,
        );
        let redactor = runtime_secret_redactor(values, &profile);
        let mut local: Vec<Diagnostic> = Vec::new();
        for rule in rules {
            // Each rule is an independent predicate. A shared DAG is
            // intentionally re-walked per rule; the visit cap bounds one
            // rule, not the document's rule count.
            let mut visited = 0u64;
            // A decoded check entry is a structural placeholder (zero
            // expression, zero span): it carries identity and description
            // only, never a predicate. Evaluating node 0 as a rule would
            // report a type T009.
            if crate::convert::schema_extract::is_decoded_check_sentinel(rule) {
                continue;
            }
            // L-P40 (§2.4): under a cone, a check outside the demanded
            // closure is not evaluated — reporting its `T009` would be an
            // artifact of the cone. §2.2.5 already forces every check
            // whose predicate reads a demanded value into the closure
            // (with its operand dependencies), so this skip cannot hide a
            // check that would fail on materialised data.
            if !demand.contains(rule.expr) {
                continue;
            }
            if let Some(end) = deadline {
                if std::time::Instant::now() >= end {
                    return Err(EvalError::budget_exceeded(
                        BudgetKind::WallClock,
                        wall_limit,
                        module,
                        Some(rule.expr),
                    ));
                }
            }
            account.charge(module, Some(rule.expr), rule.source.len() as u64)?;
            let cx = CheckEval {
                module,
                paths,
                binding_targets: &binding_targets,
                dp_bounds,
                match_plans,
                match_arm_depth: 0,
                result,
                scope: None,
                env,
                env_reads: self.env_read_log.as_ref(),
                fallback: self.env_fallback.as_ref(),
                profile: &profile,
                redactor: &redactor,
                deadline,
                wall_limit,
            };
            let mut warnings = Vec::new();
            let outcome =
                check_value_inner(&cx, &mut visited, account, rule.expr, 0, &mut warnings)?;
            append_predicate_warnings(&mut local, warnings);
            if matches!(outcome, Some(Value::Bool(true))) {
                continue;
            }
            if local.len() >= MAX_CHECK_DIAGNOSTICS {
                local.push(Diagnostic {
                    severity: Severity::Warning,
                    code: "W019".into(),
                    message: format!("check diagnostics truncated at {MAX_CHECK_DIAGNOSTICS}"),
                    path: None,
                    span: Some(rule.span.clone()),
                    repair: None,
                    confidence: 1.0,
                    file: module.node_files.get(&rule.expr).cloned(),
                });
                break;
            }
            let shown_name = profile
                .redact_authored_text(&rule.name)
                .unwrap_or_else(|| rule.name.clone());
            let shown_name = redactor
                .redact_every_occurrence(&shown_name)
                .unwrap_or(shown_name);
            let shown_name = truncate_120(&shown_name);
            let message = match outcome {
                Some(Value::Bool(false)) => format!("check '{shown_name}' failed"),
                Some(other) => format!(
                    "check '{shown_name}' must evaluate to a boolean, got {}",
                    value_kind_name(&other)
                ),
                None => format!(
                    "check '{shown_name}' could not be evaluated (an operand is missing, material, or not comparable)"
                ),
            };
            local.push(Diagnostic {
                severity: Severity::Error,
                code: "T009".into(),
                message,
                path: None,
                span: Some(rule.span.clone()),
                repair: None,
                confidence: 1.0,
                file: module.node_files.get(&rule.expr).cloned(),
            });
        }
        // Strict refusal is the evaluator's terminal gate (L-P12 review).
        diagnostics.extend(local);
        Ok(())
    }
}

/// True when a string is structural material for this document: an exact
/// secret literal, a substring the redactor matches, or a profile/alias
/// value. Checks never compare material strings.
fn check_material_text(
    profile: &crate::secret::SecretProfile,
    redactor: &crate::secret::SecretRedactor,
    text: &str,
) -> bool {
    profile.is_material_text(text)
        || profile.redact_text(text).is_some()
        || redactor.redact_every_occurrence(text).is_some()
}

/// Charge and gate one produced check value.
#[allow(clippy::too_many_arguments)]
fn rate_check_value(
    module: &Module,
    profile: &crate::secret::SecretProfile,
    redactor: &crate::secret::SecretRedactor,
    account: &mut Accountant,
    expr: NodeId,
    value: Value,
) -> Result<Option<Value>, EvalError> {
    if let Value::String(text) = &value {
        if check_material_text(profile, redactor, text) {
            return Ok(None);
        }
    }
    account.charge(module, Some(expr), measure_value(&value))?;
    Ok(Some(value))
}

/// Evaluate a check predicate against the final tree (L-P19).
///
/// Identifiers are root keys; references resolve through their authored
/// value path, so profile/patch/fill results are seen. Material is
/// incomparable in every form (secret node, plain copy, env alias,
/// material path); `==`/`!=` on a secret or composite is T009. Any type
/// or arithmetic error is `None`. Budgets and the wall clock are charged
/// inside the recursion.
#[allow(clippy::too_many_arguments)]
/// A contract check's relative scope: bare identifiers resolve in the
/// projected table, never in the document root.
struct CheckScope<'a> {
    value: &'a Value,
    /// The contract's declared keys. A projection is the value restricted
    /// to its declared keys (`v|C`), so a bare read of an uncontracted key
    /// is unresolvable rather than satisfied by the outer table.
    declared: &'a std::collections::HashSet<String>,
}

/// Everything a check predicate evaluation reads, grouped below the
/// argument ceiling. `Copy` so the recursive calls can share it.
#[derive(Clone, Copy)]
struct CheckEval<'a> {
    module: &'a Module,
    paths: &'a HashMap<NodeId, String>,
    /// Inverse binding target -> smallest binding name, built once per
    /// validation pass so Ref resolution never scans `module.bindings`.
    binding_targets: &'a HashSet<NodeId>,
    /// Per-node DP bounds for the invocation's clone charge. The selected
    /// arm body reads its own bound; an absent slot falls back to 1, the
    /// same live-predicate parity the empty table had.
    dp_bounds: &'a [u64],
    /// The one static Match plan set.
    match_plans: &'a crate::match_check::MatchPlans,
    /// Nonzero while evaluating a Match arm in predicate scope. Arm-local
    /// unresolved-name warnings are attached only here, never at the top
    /// level of a check.
    match_arm_depth: usize,
    result: &'a Value,
    scope: Option<&'a CheckScope<'a>>,
    env: &'a HashMap<String, String>,
    /// L-P17 read-set collector: a check-predicate environment lookup
    /// that validation actually performs records its canonical name.
    env_reads: Option<&'a crate::eval::EnvReads>,
    fallback: Option<&'a crate::eval::EnvLookup>,
    profile: &'a crate::secret::SecretProfile,
    redactor: &'a crate::secret::SecretRedactor,
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
}

/// Append predicate-scope warning diagnostics, deduped exactly like the
/// walker's own warnings (same code/path/span tuple).
fn append_predicate_warnings(into: &mut Vec<Diagnostic>, warnings: Vec<Diagnostic>) {
    for warning in warnings {
        append_predicate_warning(into, warning);
    }
}

/// One warning, deduped by the same code/path/span tuple.
fn append_predicate_warning(into: &mut Vec<Diagnostic>, warning: Diagnostic) {
    let duplicate = into.iter().any(|existing| {
        existing.code == warning.code
            && existing.path == warning.path
            && match (&existing.span, &warning.span) {
                (Some(a), Some(b)) => a.line == b.line && a.column == b.column,
                (None, None) => true,
                _ => false,
            }
    });
    if !duplicate {
        into.push(warning);
    }
}

/// Resolve a Ref target to the authored document path. A let-binding
/// target node is mapped to its binding label by `value_paths()`, so
/// unwrap the binding first: prefer the binding node's `resolved_spellings`
/// (its authored RHS spelling), then the inner Ref target's root path.
/// Non-binding targets use their ordinary value path.
fn binding_target_set(
    module: &Module,
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    account: &mut Accountant,
) -> Result<HashSet<NodeId>, EvalError> {
    let mut targets: HashSet<NodeId> = HashSet::new();
    let mut sampled = 0u64;
    for (name, id) in &module.bindings {
        sampled = sampled.saturating_add(1);
        // The map holds ids only (no name clones); the charge covers the
        // hash/insert work and the deadline is sampled independently of
        // the accountant's byte-driven clock.
        let name_charge = name.len() as u64 / 64;
        if name_charge > 0 {
            account.charge(module, Some(*id), name_charge)?;
        }
        if sampled == 1 || sampled.is_multiple_of(256) || name.len() > 1024 {
            if let Some(end) = deadline {
                if std::time::Instant::now() >= end {
                    return Err(EvalError::budget_exceeded(
                        BudgetKind::WallClock,
                        wall_limit,
                        module,
                        Some(*id),
                    ));
                }
            }
        }
        targets.insert(*id);
    }
    Ok(targets)
}

fn resolve_ref_target_paths<'a>(
    module: &'a Module,
    paths: &'a HashMap<NodeId, String>,
    binding_targets: &HashSet<NodeId>,
    target: NodeId,
) -> (Vec<&'a str>, u64) {
    fn push_unique<'a>(
        candidates: &mut Vec<&'a str>,
        seen: &mut HashSet<&'a str>,
        path: Option<&'a str>,
    ) {
        if let Some(path) = path {
            if !path.is_empty() && seen.insert(path) {
                candidates.push(path);
            }
        }
    }
    let mut candidates: Vec<&'a str> = Vec::new();
    let mut seen: HashSet<&'a str> = HashSet::new();
    if !binding_targets.contains(&target) {
        push_unique(
            &mut candidates,
            &mut seen,
            paths.get(&target).map(String::as_str),
        );
        return (candidates, 1);
    }
    // A let chain's unwrapped inner document path is the authoritative
    // path (a nested let inside `server` resolves `chosen = tls` to
    // `server.tls`, never to an unrelated same-named root `tls`). Keep
    // authored relative spellings only as a fallback when no document
    // path exists.
    let mut qualified: Vec<&'a str> = Vec::new();
    let mut fallback: Vec<&'a str> = Vec::new();
    let mut current = target;
    let mut visited = std::collections::HashSet::new();
    let mut hops = 0u64;
    for _ in 0..=256 {
        hops = hops.saturating_add(1);
        if !visited.insert(current) {
            break;
        }
        push_unique(
            &mut fallback,
            &mut seen,
            module.resolved_spellings.get(&current).map(String::as_str),
        );
        match module.get(current) {
            Some(Node::Ref(inner)) => {
                let inner_is_binding = binding_targets.contains(inner);
                if !inner_is_binding {
                    push_unique(
                        &mut qualified,
                        &mut seen,
                        paths.get(inner).map(String::as_str),
                    );
                    push_unique(
                        &mut fallback,
                        &mut seen,
                        module.resolved_spellings.get(inner).map(String::as_str),
                    );
                    break;
                }
                current = *inner;
            }
            // A non-Ref binding (a let literal/expression) keeps the old
            // binding-label path: a root check still reads the final root
            // key of that name (which a profile may supply), and a check
            // with no such key remains T009.
            _ => break,
        }
    }
    if !qualified.is_empty() {
        return (qualified, hops);
    }
    if !fallback.is_empty() {
        return (fallback, hops);
    }
    push_unique(
        &mut candidates,
        &mut seen,
        paths.get(&target).map(String::as_str),
    );
    (candidates, hops)
}

/// Record an unresolved name used by a Match arm. The arm's scope decides
/// resolution exactly as it does for an ordinary check value: a contract
/// arm reads its projected table; any other arm reads the final root tree
/// through the same path lookup as a `Ref`. A selected arm that resolves
/// therefore never warns. The warning is emitted once per arm node and
/// deduped across arms by the same code/path/span tuple as the evaluator.
fn arm_unresolved_warning(
    cx: &CheckEval<'_>,
    expr: NodeId,
    name: &str,
    warnings: &mut Vec<Diagnostic>,
) {
    let shown = cx
        .profile
        .redact_authored_text(name)
        .unwrap_or_else(|| name.to_string());
    append_predicate_warning(
        warnings,
        Diagnostic {
            severity: Severity::Warning,
            code: "W001".into(),
            message: format!("unresolved identifier '{shown}'"),
            path: Some(name.to_string()),
            span: cx.module.node_spans.get(&expr).cloned(),
            repair: None,
            confidence: 1.0,
            file: cx.module.node_files.get(&expr).cloned(),
        },
    );
}

/// The mutable per-walk state a predicate Match adapter needs. Grouping
/// it keeps the recursive adapter below clippy's argument ceiling
/// without a suppression.
struct PredicateMatchState<'a> {
    visited: &'a mut u64,
    warnings: &'a mut Vec<Diagnostic>,
    account: &'a mut Accountant,
    depth: usize,
}

/// Evaluate a Match inside a check/annotation predicate. The helper is
/// the one selection implementation; this adapter supplies the predicate
/// evaluation/charging semantics.
fn check_match_value(
    cx: &CheckEval<'_>,
    state: PredicateMatchState<'_>,
    expr: NodeId,
    path: &[String],
    arms: &[crate::ir::MatchArm],
) -> Result<Option<Value>, EvalError> {
    let PredicateMatchState {
        visited,
        warnings,
        account,
        depth,
    } = state;
    let (span, file) = (
        cx.module.node_spans.get(&expr).cloned(),
        cx.module.node_files.get(&expr).cloned(),
    );
    // The authored join is charged before it is built: a host-built long
    // Match path repeated through a shared check DAG pays for its bytes
    // every visit instead of allocating them outside the accountant.
    let path_bytes = path
        .iter()
        .map(String::len)
        .fold(0usize, |acc, len| acc.saturating_add(len))
        .saturating_add(path.len().saturating_sub(1));
    account.charge(cx.module, Some(expr), path_bytes as u64)?;
    let authored = path.join(".");
    let scrutinee = lookup_result_path(cx.result, &authored);
    let plan = crate::match_check::plan_for(cx.match_plans, expr);
    let scrutinee_secret = crate::match_check::scrutinee_is_secret(
        cx.profile,
        cx.module,
        plan,
        cx.module.root,
        cx.module.schema,
        path,
        &authored,
        scrutinee,
    );
    let context = crate::match_check::MatchEvalContext {
        match_id: expr,
        authored_path: &authored,
        span,
        file,
        scrutinee_secret,
        predicate_scope: true,
    };
    let evaluation = crate::match_check::evaluate_match_selection(
        &context,
        scrutinee,
        arms,
        cx.profile,
        account,
        |body, account| {
            let mut arm_cx = *cx;
            arm_cx.match_arm_depth = arm_cx.match_arm_depth.saturating_add(1);
            let value = check_value_inner(&arm_cx, visited, account, body, depth + 1, warnings)?;
            if let Some(value) = value.as_ref() {
                let bytes = crate::eval::measure_value(value);
                // Eager predicate arms are retained together; charge each
                // materialisation before it enters the arm list (report 1,
                // so a material arm never leaks its length).
                account.charge_scoped(cx.module, Some(body), bytes, 1)?;
            }
            Ok(value.map(std::borrow::Cow::Owned))
        },
    )?;
    let Some(selected_value) = evaluation else {
        return Ok(None);
    };
    let selected_body = match scrutinee {
        Some(Value::String(text)) => {
            crate::match_check::selected_arm_index(cx.match_plans.get(&expr), arms, text)
                .and_then(|index| arms.get(index))
                .map(|arm| arm.body)
                .unwrap_or(expr)
        }
        _ => expr,
    };
    let actual = crate::eval::measure_value(selected_value.as_ref());
    let bound = cx
        .dp_bounds
        .get(selected_body.0 as usize)
        .copied()
        .unwrap_or(1);
    let mut charge = crate::match_check::CloneCharge {
        module: cx.module,
        account,
        actual,
        dp_bound: bound,
        report: actual.saturating_sub(bound),
        taint_probe: false,
        clone_node: expr,
    };
    let charged = match selected_value {
        std::borrow::Cow::Borrowed(value) => {
            crate::match_check::clone_ref_with_charge(&mut charge, value)?
        }
        std::borrow::Cow::Owned(value) => {
            crate::match_check::clone_value_with_charge(charge, value)?
        }
    };
    // The outer predicate must see material from the SELECTED arm, not
    // the Match wrapper. Redact with the selected body's own node/path
    // identity; an unselected arm contributes nothing here.
    let redacted = crate::eval::redact_operand(
        cx.module,
        &charged,
        selected_body,
        cx.profile,
        Some(cx.paths),
    )
    .value;
    Ok(Some(redacted))
}

fn check_value_inner(
    cx: &CheckEval<'_>,
    visited: &mut u64,
    account: &mut Accountant,
    expr: NodeId,
    depth: usize,
    warnings: &mut Vec<Diagnostic>,
) -> Result<Option<Value>, EvalError> {
    let CheckEval {
        module,
        paths,
        binding_targets,
        result,
        scope,
        env,
        fallback,
        profile,
        redactor,
        deadline,
        wall_limit,
        match_arm_depth,
        ..
    } = *cx;
    const MAX_DEPTH: usize = 256;
    if depth > MAX_DEPTH {
        return Ok(None);
    }
    *visited = visited.saturating_add(1);
    if *visited > 1_000_000 {
        return Ok(None);
    }
    if visited.is_multiple_of(256) {
        if let Some(end) = deadline {
            if std::time::Instant::now() >= end {
                return Err(EvalError::budget_exceeded(
                    BudgetKind::WallClock,
                    wall_limit,
                    module,
                    Some(expr),
                ));
            }
        }
    }
    let node = match module.get(expr) {
        Some(node) => node,
        None => return Ok(None),
    };
    if let Node::Match { path, arms, .. } = node {
        return check_match_value(
            cx,
            PredicateMatchState {
                visited,
                warnings,
                account,
                depth,
            },
            expr,
            path,
            arms,
        );
    }
    match node {
        Node::Literal(value) => Ok(Some(value.clone())),
        Node::Ident(name) => {
            // Checks are document-level: only the final root table
            // resolves an identifier. A let or a removed key is T009. A
            // contract check is scoped: a bare identifier resolves in the
            // projected table and never falls back to the root.
            if profile.path_is_secret(name) {
                return Ok(None);
            }
            // L-P23: a Match arm can carry an unresolved name. The
            // arm's own scope decides whether it resolves, exactly as
            // it does for an ordinary check value: a contract arm reads
            // its projected table, every other arm reads the final root
            // tree through the ordinary dotted-path lookup (a bare root
            // key and a `server.tls` path both count). A selected arm
            // that resolves never warns.
            if match_arm_depth > 0 {
                if let Some(scope) = scope {
                    if !scope.declared.contains(name.as_str()) {
                        arm_unresolved_warning(cx, expr, name, warnings);
                        return Ok(None);
                    }
                    return match scope.value {
                        Value::Table(map) => match map.get(name).cloned() {
                            Some(value) => {
                                rate_check_value(module, profile, redactor, account, expr, value)
                            }
                            None => {
                                arm_unresolved_warning(cx, expr, name, warnings);
                                Ok(None)
                            }
                        },
                        _ => {
                            arm_unresolved_warning(cx, expr, name, warnings);
                            Ok(None)
                        }
                    };
                }
                if let Some(value) = lookup_result_path(result, name).cloned() {
                    return rate_check_value(module, profile, redactor, account, expr, value);
                }
                // Keep the authored spelling in the warning, as the
                // evaluator's own W001 does.
                arm_unresolved_warning(cx, expr, name, warnings);
                return Ok(None);
            }
            if let Some(scope) = scope {
                if !scope.declared.contains(name.as_str()) {
                    return Ok(None);
                }
                return match scope.value {
                    Value::Table(map) => match map.get(name).cloned() {
                        Some(value) => {
                            rate_check_value(module, profile, redactor, account, expr, value)
                        }
                        None => Ok(None),
                    },
                    _ => Ok(None),
                };
            }
            match result {
                Value::Table(map) => match map.get(name).cloned() {
                    Some(value) => {
                        rate_check_value(module, profile, redactor, account, expr, value)
                    }
                    None => Ok(None),
                },
                _ => Ok(None),
            }
        }
        Node::Ref(target) => {
            // Ordinary checks suppress material references entirely. A
            // Match arm instead resolves the final value and redacts it
            // through the selected body's identity, so a material arm
            // cannot become an equality oracle and a benign arm stays
            // usable by the predicate.
            let in_match_arm = match_arm_depth > 0;
            if profile.node_is_secret(*target) && !in_match_arm {
                return Ok(None);
            }
            // L-P23: the parser preserves the authored spelling of a
            // Ref. A profile/fill can serve that path with a different
            // node than the static target, so resolve through the final
            // tree first, exactly as an ordinary Ref does.
            let (mut arm_paths, ref_hops) =
                resolve_ref_target_paths(module, paths, binding_targets, *target);
            *visited = visited.saturating_add(ref_hops);
            if in_match_arm {
                // The resolved document path wins; an authored relative
                // spelling is only a fallback, never ahead of a binding's
                // qualified path (a nested let must not read a same-named
                // root key first).
                if let Some(spelled) = module.resolved_spellings.get(&expr) {
                    if !spelled.is_empty() && !arm_paths.contains(&spelled.as_str()) {
                        arm_paths.push(spelled.as_str());
                    }
                }
            }
            // Path text is borrowed, but every later lookup, comparison,
            // and warning pays for its bytes; one arm cannot carry an
            // unbounded path and the accountant bounds the cumulative
            // total across arms.
            const MAX_REF_ARM_PATH_BYTES: usize = 1_000_000;
            let arm_bytes: usize = arm_paths.iter().map(|path| path.len()).sum();
            if arm_bytes > MAX_REF_ARM_PATH_BYTES {
                return Err(EvalError::budget_exceeded(
                    BudgetKind::Nodes,
                    MAX_REF_ARM_PATH_BYTES as u64,
                    module,
                    Some(expr),
                ));
            }
            account.charge(module, Some(expr), arm_bytes as u64)?;
            *visited = visited.saturating_add(arm_paths.len() as u64);
            if *visited > 1_000_000 {
                return Ok(None);
            }
            if !arm_paths.is_empty() {
                let mut resolved_value: Option<Value> = None;
                for path in &arm_paths {
                    if !in_match_arm && profile.path_is_secret(path) {
                        return Ok(None);
                    }
                    let scoped_value = if let Some(scope) = scope {
                        if !path.contains('.') && !path.contains('[') {
                            if !scope.declared.contains(*path) {
                                None
                            } else {
                                match scope.value {
                                    Value::Table(map) => map.get(*path).cloned(),
                                    _ => None,
                                }
                            }
                        } else {
                            lookup_result_path(result, path).cloned()
                        }
                    } else {
                        lookup_result_path(result, path).cloned()
                    };
                    if let Some(value) = scoped_value {
                        resolved_value = Some(value);
                        break;
                    }
                }
                if let Some(value) = resolved_value {
                    if in_match_arm {
                        let redacted = crate::eval::redact_operand(
                            module,
                            &value,
                            *target,
                            profile,
                            Some(paths),
                        )
                        .value;
                        return rate_check_value(
                            module, profile, redactor, account, expr, redacted,
                        );
                    }
                    return rate_check_value(module, profile, redactor, account, expr, value);
                }
                if in_match_arm {
                    // A secret arm resolves (it is never an unresolved
                    // name) but has no ordinary value in the projected
                    // table; suppress it silently, matching the ordinary
                    // check path.
                    if profile.node_is_secret(*target)
                        || arm_paths.iter().any(|path| profile.path_is_secret(path))
                    {
                        return Ok(None);
                    }
                    arm_unresolved_warning(cx, expr, arm_paths[0], warnings);
                    return Ok(None);
                }
            }
            // A reference with no authored value path is a let or an
            // expression node; checks are document-level, so it is
            // not resolvable (T009).
            Ok(None)
        }
        Node::Env { name, default } => {
            let key = crate::eval::canonical_env_name(name);
            if profile.env_is_material(&key) {
                return Ok(None);
            }
            if let Some(reads) = cx.env_reads {
                reads.record(key.clone());
            }
            // The walk's pinned answers come first when the snapshot has
            // no value: a pinned hit is that text, and a pinned miss means
            // the host refused, so the authored default applies. Never
            // call the host callback again for a pinned name (round-19).
            let resolved = match env.get(&key) {
                Some(value) => Some(value.clone()),
                None => match crate::eval::pinned_env_value(&key) {
                    Some(pinned) => pinned,
                    None => fallback.and_then(|lookup| lookup(&key)),
                },
            };
            if let Some(value) = resolved {
                return rate_check_value(
                    module,
                    profile,
                    redactor,
                    account,
                    expr,
                    Value::String(value),
                );
            }
            match default {
                Some(default) => {
                    check_value_inner(cx, visited, account, *default, depth + 1, warnings)
                }
                // Evaluation maps a missing env to null; a check sees the
                // same value.
                None => Ok(Some(Value::Null)),
            }
        }
        Node::Interpolate { parts } => {
            let mut out = String::new();
            for part in parts {
                match part {
                    crate::ir::InterpPart::Literal(text) => out.push_str(text),
                    crate::ir::InterpPart::Expr(id) => {
                        let value =
                            check_value_inner(cx, visited, account, *id, depth + 1, warnings)?;
                        match value {
                            Some(Value::String(text)) => {
                                if check_material_text(profile, redactor, &text) {
                                    return Ok(None);
                                }
                                out.push_str(&text);
                            }
                            Some(Value::Int(number)) => out.push_str(&number.to_string()),
                            Some(Value::Float(number)) => out.push_str(&number.to_string()),
                            Some(Value::Bool(flag)) => out.push_str(&flag.to_string()),
                            Some(Value::DurationMs(ms)) => out.push_str(&format!("{ms}ms")),
                            Some(Value::Instant(epoch)) => {
                                out.push_str(&crate::types::format_instant_rfc3339(epoch))
                            }
                            Some(Value::Quantity(number, unit)) => {
                                out.push_str(&unit.format_amount(number))
                            }
                            Some(Value::Null) => out.push_str("null"),
                            Some(Value::Secret(_))
                            | Some(Value::Array(_))
                            | Some(Value::Table(_))
                            | Some(Value::Blob { .. }) => return Ok(None),
                            None => return Ok(None),
                        }
                    }
                }
            }
            if check_material_text(profile, redactor, &out) {
                return Ok(None);
            }
            account.charge(module, Some(expr), out.len() as u64)?;
            Ok(Some(Value::String(out)))
        }
        Node::Binary { op, lhs, rhs } => {
            let left = check_value_inner(cx, visited, account, *lhs, depth + 1, warnings)?;
            let right = check_value_inner(cx, visited, account, *rhs, depth + 1, warnings)?;
            let (Some(left), Some(right)) = (left, right) else {
                return Ok(None);
            };
            if matches!(op, crate::ir::BinOp::Eq | crate::ir::BinOp::Ne)
                && (matches!(left, Value::Secret(_))
                    || matches!(right, Value::Secret(_))
                    || matches!(left, Value::Array(_) | Value::Table(_))
                    || matches!(right, Value::Array(_) | Value::Table(_)))
            {
                return Ok(None);
            }
            Ok(eval_binary(*op, &left, &right).ok())
        }
        Node::Unary { op, expr } => {
            let value = check_value_inner(cx, visited, account, *expr, depth + 1, warnings)?;
            match value {
                Some(value) => Ok(eval_unary(*op, &value).ok()),
                None => Ok(None),
            }
        }
        Node::Secret { .. } => Ok(None),
        Node::Quantity { value, unit } => {
            let amount = check_value_inner(cx, visited, account, *value, depth + 1, warnings)?;
            match amount {
                Some(Value::Int(number)) => Ok(Some(Value::Quantity(number as f64, unit.clone()))),
                Some(Value::Float(number)) => Ok(Some(Value::Quantity(number, unit.clone()))),
                _ => Ok(None),
            }
        }
        _ => match paths.get(&expr) {
            Some(path) if !profile.path_is_secret(path) => {
                match lookup_result_path(result, path).cloned() {
                    Some(value) => {
                        rate_check_value(module, profile, redactor, account, expr, value)
                    }
                    None => Ok(None),
                }
            }
            _ => Ok(None),
        },
    }
}

/// One resilient default insertion: the structured path of the missing
/// key (table keys and array indices — array elements can hold
/// defaulted fields too), the field that declares it, and the
/// evaluated default expression plus its span for W005.
struct FillRequest {
    segments: Vec<PathSeg>,
    field_id: NodeId,
    default_id: NodeId,
    span: Option<Span>,
    file: Option<String>,
}

/// One resilient key rename: an unexpected closed-table key whose
/// similarity to a schema field clears the auto-apply band, whose
/// value type-checks against that field, and whose target is absent.
/// Applied after the walk (spec/validation.md §10); the renamed
/// subtree is then validated like a written one.
struct RenameRequest {
    segments: Vec<PathSeg>,
    from: String,
    to: String,
    field_id: NodeId,
    value_id: Option<NodeId>,
    span: Option<Span>,
    file: Option<String>,
    confidence: f64,
}

/// One resilient string coercion: a T002 mismatch where the string
/// parses as the target type. Applied after the walk; the coerced
/// value is then constraint-checked like a written one.
struct CoerceRequest {
    segments: Vec<PathSeg>,
    field_id: NodeId,
    value_id: Option<NodeId>,
    coerced: Value,
    span: Option<Span>,
    file: Option<String>,
}

struct ContractCheckContext {
    rules: Vec<crate::ir::CheckRule>,
    declared: Arc<std::collections::HashSet<String>>,
}

type ContractTableFields = (indexmap::IndexMap<String, NodeId>, bool);

struct Validator<'a> {
    module: &'a Module,
    /// Shared across the whole validation pass so contract demand checks
    /// and check evaluation never rebuild `module.value_paths()`.
    value_paths: Arc<HashMap<NodeId, String>>,
    /// Inverse binding target -> smallest binding name, built once.
    binding_targets: HashSet<NodeId>,
    /// Material profile and runtime redactor shared by every contract
    /// check invocation (built lazily once).
    material_state_cache: RefCell<
        Option<(
            Rc<crate::secret::SecretProfile>,
            Rc<crate::secret::SecretRedactor>,
        )>,
    >,
    /// Rules/declared keys shared per contract schema (shared contracts
    /// over many owner tables clone once).
    contract_context_cache: RefCell<HashMap<NodeId, Arc<ContractCheckContext>>>,
    /// Identity key per contract schema node: a shared contract hashed
    /// once instead of once per owning table.
    contract_identity_cache: RefCell<HashMap<NodeId, Result<String, &'static str>>>,
    /// Contract field maps shared per contract schema node.
    contract_table_cache: RefCell<HashMap<NodeId, Option<Arc<ContractTableFields>>>>,
    /// Contract lists shared per owner schema node.
    contract_list_cache: RefCell<HashMap<NodeId, Arc<Vec<crate::ir::Contract>>>>,
    /// Cumulative contract read-path budget for the whole validation pass;
    /// per-owner calls share one allowance instead of resetting it.
    contract_path_budget: RefCell<crate::eval::demand::ContractPathBudget>,
    values: &'a HashMap<NodeId, Value>,
    /// The evaluated root, with any patch edits applied. The per-node
    /// `values` map is pre-patch (patches rewrite the result tree, not
    /// the arena map), so a `requires` root fallback read from it would
    /// decide T004/T010 on stale data (SOLID-007). Borrowed from
    /// `values` when no patch ran; owned from the patched tree otherwise
    /// (refreshed after a repair pass changes the root).
    root: std::borrow::Cow<'a, Value>,
    /// The demanded closure (§2.4): validation diagnostics are reported
    /// for it only. `All` validates the whole tree.
    demand: &'a Closure,
    diagnostics: Vec<Diagnostic>,
    /// Compiled patterns by pattern-argument node: `None` means invalid
    /// (reported once at insert). Avoids recompiling per element and
    /// repeating schema-bug diagnostics across array elements.
    regexes: HashMap<NodeId, Option<regex::Regex>>,
    /// Schema-bug diagnostics already reported, keyed by (field node,
    /// argument): incomparable bounds report once per field even when
    /// array elements re-trigger them (spec/validation.md §4).
    schema_bugs: std::collections::HashSet<(NodeId, String)>,
    resilient: bool,
    /// Resilient default insertions collected during the walk, applied
    /// after it (spec/validation.md §9).
    fills: Vec<FillRequest>,
    /// Resilient key renames and string coercions collected during
    /// the walk (and during rename revalidation), applied after it
    /// (spec/validation.md §10). Strict mode records none: it only
    /// attaches suggestions to the violations it reports.
    renames: Vec<RenameRequest>,
    coercions: Vec<CoerceRequest>,
    /// Contract projection mode (L-P22): while set, diagnostics are
    /// captured as the projection's single T011 (a nested-closed T005
    /// stays T005) and later failures are dropped.
    contract_active: bool,
    contract_failed: bool,
    /// Evaluation deadline for the wall-clock backstop (spec/budgets.md
    /// §2); sampled every 64 validated nodes. `wall_limit` is the
    /// configured milliseconds, carried for the error message.
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
    ticks: u64,
    /// Cumulative materialization account: each default fill charges
    /// its measured size before insertion (many filled defaults of one
    /// large value trip like many aliases do).
    account: &'a mut Accountant,
    /// Structural material map, computed lazily when a rename is
    /// pending: a rename may not move a material value to a target
    /// path the taint walk cannot follow.
    material_guard: Option<crate::secret::SecretProfile>,
    /// L-P23: the per-arena-index plans produced by the one static
    /// `check_matches` pass. The runtime uses them; it never re-derives
    /// the enum from the arm list.
    match_plans: &'a crate::match_check::MatchPlans,
    /// Per-node static DP bounds for this invocation. Predicate clone
    /// charges read the selected arm body's bound from here.
    dp_bounds: &'a [u64],
    /// Runtime-aware secret analysis and the engine's environment
    /// snapshot. A filled schema default is charged for enforcement at
    /// its real size and for the report at its redaction-safe size, so
    /// a default that copies a secret never varies the printed
    /// `charge.total` with the secret's length (L-P40 §3.4, C2).
    material: Option<&'a crate::secret::SecretProfile>,
    env: &'a HashMap<String, String>,
    /// L-P17 read-set collector for contract check predicates.
    env_reads: Option<&'a crate::eval::EnvReads>,
}

impl<'a> Validator<'a> {
    /// Whether a field at `segments` — with arena node `value_id` when
    /// the result tree still lines up with it — is inside the demanded
    /// closure. `All` validates everything; a cone validates a field
    /// when its value node is a member (which includes the check-driven
    /// §2.2.5 inclusions) or its rendered path lies under the cone path.
    fn in_demand(&self, segments: &[PathSeg], value_id: Option<NodeId>) -> bool {
        let cone = match self.demand {
            Closure::All | Closure::Set { .. } => return true,
            Closure::Cone { path, .. } => path,
        };
        if let Some(id) = value_id {
            if self.demand.contains(id) {
                return true;
            }
        }
        let path = render_path(segments);
        // The envelope subtree is always a member of the cone (it gates
        // E035), so its fields are validated and a missing key is filled
        // exactly as in the full run. A present envelope field already
        // passes the membership check above; this admits a missing one,
        // whose arena child id is `None`.
        crate::envelope::is_envelope_path(&path)
            || self.demand.demands_path(&path)
            || crate::eval::demand::path_in_cone(&path, cone)
    }

    /// Whether the `requires` trigger `target` names is materialised in
    /// this run. `All` materialises every value; under a cone the
    /// trigger may lie outside the demand, so its absence from the
    /// evaluated table is an artifact of the cone, not a disabled
    /// trigger (L-P40 §2.4). The target is resolved sibling-relative
    /// first, then document-root absolute — the order
    /// [`Self::requires_enabled`] reads — so the caller decides the
    /// present-while-disabled rule only on a value this run actually
    /// evaluated.
    fn requires_target_materialised(
        &self,
        field_id: NodeId,
        segments: &[PathSeg],
        table: &indexmap::IndexMap<String, Value>,
        target: &str,
    ) -> bool {
        if matches!(self.demand, Closure::All | Closure::Set { .. }) {
            return true;
        }
        // `requires_enabled` reads the trigger sibling-first, then the
        // document root. Resolve the same way: checking every candidate
        // with `.any()` let an in-cone root spelling stand in for an
        // authoritative sibling the cone had not evaluated, so the cone
        // read a disabled trigger and emitted a false T010 (SOLID-138).
        // When the sibling spelling cannot be decided from this run, the
        // caller must skip the conditional rather than guess.
        let key_segments: Vec<PathSeg> = target
            .split('.')
            .map(|key| PathSeg::Key(key.to_string()))
            .collect();
        let sibling = if segments.len() >= 2 {
            let mut path: Vec<PathSeg> = segments[..segments.len() - 1].to_vec();
            path.extend(key_segments.iter().cloned());
            path
        } else {
            key_segments.clone()
        };
        if table_lookup(table, target).is_some() {
            // The sibling is present in the evaluated table (enabled or
            // not), so `requires_enabled` resolves there without a root
            // fallback and the answer is known.
            return true;
        }
        let sibling_id = self.module.resolve_value_path(&render_path(&sibling));
        let sibling_known = self.in_demand(&sibling, sibling_id);
        if crate::convert::requires_target_exists_relative(self.module, field_id, target)
            && !sibling_known
        {
            // The schema declares the sibling, but this run did not
            // evaluate it: its absence is an artifact of the cone.
            return false;
        }
        // The sibling is absent, so enablement falls back to the
        // document-root spelling; that answer is trustworthy only when
        // the root path is in the cone too.
        let root_id = self.module.resolve_value_path(&render_path(&key_segments));
        self.in_demand(&key_segments, root_id)
    }

    /// Validate one value against one schema node. `value_id` is the
    /// arena node for the value when the result tree still lines up
    /// with it (always true except under profile merges and patches);
    /// it feeds span attribution only, never semantics. `segments` is
    /// the structured path (table keys and array indices) used for
    /// messages, diagnostic paths, and default fill locations.
    fn validate_node(
        &mut self,
        schema_id: NodeId,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &mut Vec<PathSeg>,
    ) -> Result<(), EvalError> {
        self.tick(schema_id)?;
        match self.module.get(schema_id).cloned() {
            Some(Node::SchemaField { field }) => {
                self.validate_field(schema_id, &field, value_id, value, segments)?;
            }
            Some(Node::SchemaTable { fields, closed, .. }) => {
                self.validate_table(schema_id, &fields, closed, value_id, value, segments)?;
            }
            Some(Node::SchemaArray { element }) => {
                self.validate_array(schema_id, element, value_id, value, segments)?;
            }
            // A non-schema node is not a contract: nothing to check.
            _ => {}
        }
        Ok(())
    }

    /// Wall-clock sampling hook (spec/budgets.md §2): every 64th
    /// validated node compares against the evaluation deadline.
    fn tick(&mut self, node: NodeId) -> Result<(), EvalError> {
        self.ticks += 1;
        if !self.ticks.is_multiple_of(64) {
            return Ok(());
        }
        if let Some(end) = self.deadline {
            if std::time::Instant::now() >= end {
                return Err(EvalError::budget_exceeded(
                    BudgetKind::WallClock,
                    self.wall_limit,
                    self.module,
                    Some(node),
                ));
            }
        }
        Ok(())
    }

    /// Whether a `requires` target is enabled from this table: the
    /// sibling-relative spelling first (B-001), then the document-root
    /// absolute path (B-002). `table_has` owns the enablement rule
    /// (absent/false/empty/zero/null are disabled; secrets count).
    fn requires_enabled(&self, table: &indexmap::IndexMap<String, Value>, target: &str) -> bool {
        // Presence-first: a sibling spelling the containing table carries
        // is authoritative even when its value disables the trigger. The
        // document root is the fallback only when the sibling is absent
        // (spec/schema-extensions.md §4), so the two spellings cannot
        // disagree about which one was read (SOLID-138).
        if let Some(value) = table_lookup(table, target) {
            return value_enabled(value);
        }
        match self.root.as_ref() {
            Value::Table(root) => table_lookup(root, target).is_some_and(value_enabled),
            _ => false,
        }
    }

    /// A literal `requires` target that names no schema path is a schema
    /// typo; report it once per field (T003) instead of silently
    /// disabling the conditional.
    fn report_dangling_requires(&mut self, field_id: NodeId, target: &str, segments: &[PathSeg]) {
        if self
            .schema_bugs
            .insert((field_id, "requires-target".to_string()))
        {
            let path = render_path(segments);
            self.push(
                "T003",
                format!(
                    "schema violation at '{}': requires target '{}' does not name a \
                     schema path",
                    display_path(&path),
                    target
                ),
                &path,
                self.spans(None, field_id),
            );
        }
    }

    fn validate_table(
        &mut self,
        schema_id: NodeId,
        fields: &indexmap::IndexMap<String, NodeId>,
        closed: bool,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &mut Vec<PathSeg>,
    ) -> Result<(), EvalError> {
        let Value::Table(map) = value else {
            let path = render_path(segments);
            self.push(
                "T002",
                format!(
                    "schema violation at '{}': expected Table, got {}",
                    display_path(&path),
                    value_kind_name(value)
                ),
                &path,
                self.spans(value_id, schema_id),
            );
            // A contract projects onto a table; a non-table value still
            // fails the projection (the matrix's array-element case).
            if !self.contract_active {
                self.validate_contracts(schema_id, value_id, value, segments)?;
            }
            return Ok(());
        };
        // The arena child ids behind this value table, for spans. Any
        // key the arena does not know (patched or merged in) validates
        // normally with a schema-side span.
        let arena_children = match value_id.and_then(|id| self.module.get(id)) {
            Some(Node::Table { fields }) => Some(fields.clone()),
            _ => None,
        };
        for (name, field_id) in fields {
            segments.push(PathSeg::Key(name.clone()));
            let child_id = arena_children
                .as_ref()
                .and_then(|children| children.get(name).copied());
            // L-P40 (§2.4): under a cone, a field outside the demanded
            // closure is not validated. Its value tree is absent by
            // construction, so a missing-key (T004) or any other field
            // diagnostic there is an artifact of the cone, not of the
            // document; the full run reports it, so the cone's records
            // stay an ordered subsequence of the full run's.
            if !self.in_demand(segments, child_id) {
                segments.pop();
                continue;
            }
            // L-P10: a schema default is the weakest disjunct, and it
            // must satisfy a branch. Check it eagerly and once per field
            // even when array elements re-walk the same node. When the
            // key is missing under resilient mode, the fill's own
            // validation reports a bad default, so skipping the eager
            // check there keeps one diagnostic per defect.
            let root_metadata = segments.len() == 1
                && matches!(&segments[0], PathSeg::Key(key) if crate::eval::is_document_metadata(key));
            let will_fill = self.resilient && !map.contains_key(name) && !root_metadata;
            // A field whose `requires` trigger is disabled is excused
            // entirely (L-P10 row 3): its never-used default is not a
            // defect the document should fail on. Under a cone a trigger
            // outside the demand is not evaluated, so its absence cannot
            // be read as "disabled": excusing the field there keeps the
            // cone's records a subsequence of the full run's (L-P40 §2.4).
            let excused = match self.module.get(*field_id) {
                Some(Node::SchemaField { field }) => {
                    field
                        .requires
                        .is_some_and(|requires_id| match self.values.get(&requires_id) {
                            Some(Value::String(target))
                                if crate::convert::requires_target_exists(
                                    self.module,
                                    *field_id,
                                    target,
                                ) =>
                            {
                                !self.requires_target_materialised(*field_id, segments, map, target)
                                    || !self.requires_enabled(map, target)
                            }
                            _ => false,
                        })
                }
                _ => false,
            };
            let disjunction = match self.module.get(*field_id) {
                Some(Node::SchemaField { field })
                    if !field.one_of.is_empty() && !will_fill && !excused =>
                {
                    Some((field.clone(), field.type_label(self.module)))
                }
                _ => None,
            };
            if let Some((field, label)) = disjunction {
                if let Some((default_id, default_value)) = field
                    .default
                    .and_then(|id| self.values.get(&id).cloned().map(|value| (id, value)))
                {
                    let first_check = self
                        .schema_bugs
                        .insert((*field_id, "oneof-default".to_string()));
                    if first_check
                        && !self.branches_accept(
                            &field,
                            Some(default_id),
                            &default_value,
                            segments,
                        )?
                    {
                        let path = render_path(segments);
                        self.push(
                            "T002",
                            format!(
                                "schema violation at '{}': schema default does not \
                                 satisfy any branch of {}; fix the default or a branch",
                                display_path(&path),
                                label
                            ),
                            &path,
                            self.spans(Some(default_id), *field_id),
                        );
                    }
                }
            }
            match map.get(name) {
                None => self.check_missing(*field_id, segments, map, schema_id),
                Some(v) => {
                    // LANG-F-008: a field whose `removed_in` version is at
                    // or below the document schema's own version must not
                    // still be on the wire. Strict fails with T008; the
                    // resilient tree keeps the diagnostic alongside.
                    if let Some(Node::SchemaField { field }) = self.module.get(*field_id) {
                        if let Some(removed) = field.removed_in.as_deref() {
                            let document_version = Self::document_schema_version(self.module);
                            let expired = document_version
                                .as_deref()
                                .is_some_and(|v| crate::eval::version_at_least(v, removed));
                            if expired {
                                // `segments` already ends with this field
                                // (pushed at the top of the loop), so the
                                // diagnostic path is the field path itself.
                                let path = render_path(segments);
                                let span = self.module.node_spans.get(field_id).cloned();
                                self.push(
                                    "T008",
                                    format!(
                                        "field '{path}' was removed in schema {removed} and is \
                                         still present"
                                    ),
                                    &path,
                                    (span, None),
                                );
                            }
                        }
                        // L-P10: `requires` is a biconditional. A present
                        // field whose trigger is absent/disabled is the
                        // reverse direction of the T004 rule (B-001).
                        if let Some(requires_id) = field.requires {
                            // The target is the *evaluated* requires
                            // argument (T004 uses the same source), so a
                            // computed target (`requires = env("T")`)
                            // enforces this direction too.
                            let resolved = match self.values.get(&requires_id) {
                                Some(Value::String(text)) => Some(text.clone()),
                                _ => match self.module.get(requires_id) {
                                    Some(Node::Literal(Value::String(text))) => Some(text.clone()),
                                    Some(Node::Ref(to)) => match self.module.get(*to) {
                                        Some(Node::Literal(Value::String(text))) => {
                                            Some(text.clone())
                                        }
                                        _ => None,
                                    },
                                    _ => None,
                                },
                            };
                            if let Some(target) = resolved {
                                let display = match self.module.get(requires_id) {
                                    Some(Node::Literal(Value::String(text))) => Some(text.clone()),
                                    Some(Node::Ref(to)) => match self.module.get(*to) {
                                        Some(Node::Literal(Value::String(text))) => {
                                            Some(text.clone())
                                        }
                                        _ => None,
                                    },
                                    _ => None,
                                };
                                let named = crate::convert::requires_target_exists(
                                    self.module,
                                    *field_id,
                                    &target,
                                ) || self.contract_schema_has_path(schema_id, &target)
                                    || self.module.schema.is_some_and(|root| {
                                        self.contract_schema_has_path(root, &target)
                                    });
                                if !named {
                                    // A literal target that names no
                                    // path is a schema typo (once per
                                    // field); a computed unknown target
                                    // is assumed enabled (fail closed:
                                    // absence is still T004).
                                    if let Some(text) = &display {
                                        let text = text.clone();
                                        self.report_dangling_requires(*field_id, &text, segments);
                                    }
                                } else if self
                                    .requires_target_materialised(*field_id, segments, map, &target)
                                    && !self.requires_enabled(map, &target)
                                {
                                    let path = render_path(segments);
                                    // Only authored text is echoed: an
                                    // evaluated target can be arbitrary
                                    // host content (the same rule T004
                                    // follows).
                                    let message = match display {
                                        Some(text) => format!(
                                            "schema violation at '{}': field is present but \
                                             its requires trigger '{}' is disabled (absent, \
                                             false, empty, or zero); remove the field or enable \
                                             the trigger",
                                            display_path(&path),
                                            text
                                        ),
                                        None => format!(
                                            "schema violation at '{}': field is present but \
                                             its computed requires trigger is disabled (absent, \
                                             false, empty, or zero); remove the field or enable \
                                             the trigger",
                                            display_path(&path)
                                        ),
                                    };
                                    self.push(
                                        "T010",
                                        message,
                                        &path,
                                        self.spans(child_id, *field_id),
                                    );
                                }
                            }
                        }
                    }
                    self.validate_node(*field_id, child_id, v, segments)?;
                }
            }
            segments.pop();
        }
        // Extra value keys are ignored in open tables; closed tables
        // reject them (spec/validation.md §10), with phase-2 key
        // repair (C-016): the typo is matched against the schema
        // field names, and under resilient mode a confident,
        // type-checking, collision-free match renames the key instead
        // of failing. Iteration follows value order, so diagnostics
        // stay deterministic.
        if closed {
            let legal: Vec<String> = fields.keys().cloned().collect();
            for (key, value) in map {
                if fields.contains_key(key) {
                    continue;
                }
                // The mode, capability, and profile selectors are
                // metadata, not data (Phase M / CAP / C-027): at the
                // document root they never count as unexpected keys.
                // Nested tables keep the strict rule — a nested marker is
                // an ordinary key. G23: `active_profile` is the third
                // root metadata key; omitting it made a closed-root
                // document reject its own profile selection.
                if segments.is_empty()
                    && matches!(
                        key.as_str(),
                        "active_mode" | "active_capabilities" | "active_profile"
                    )
                {
                    continue;
                }
                segments.push(PathSeg::Key(key.clone()));
                let key_path = render_path(segments);
                let key_id = arena_children
                    .as_ref()
                    .and_then(|children| children.get(key).copied());
                let spans = self.spans(key_id, schema_id);
                // Suggestions clear the medium band in both modes
                // (informational only); renames additionally require
                // the high band (C-016 item threshold), checked
                // explicitly below.
                let suggestion = best_key_match(key, &legal, thresholds::MEDIUM);
                // Resilient auto-rename guards (C-016 confidence
                // policy): the match must clear the high band, the
                // target must be absent (never clobber a written key),
                // and the value must already type-check against the
                // suggested field — applied renames are revalidated
                // for constraints afterwards. Shared borrows end here;
                // the push below needs `&mut self`.
                let candidate: Option<(NodeId, bool)> = match &suggestion {
                    // Auto-rename is irreversible, so it uses the
                    // SAME bar as the `safe` repair flag: the edit
                    // similarity must clear AUTO_APPLY (0.95). The
                    // composite score (keyboard/phonetic) keeps
                    // ranking suggestions, but `pert`/`pory`/`gost`
                    // are plausible distinct keys and must never be
                    // silently moved (LANG-B-010).
                    Some((suggested, score))
                        if *score >= thresholds::HIGH
                            && normalized_levenshtein(key, suggested) >= thresholds::AUTO_APPLY
                            && map.get(suggested).is_none() =>
                    {
                        match fields.get(suggested) {
                            Some(field_id) => match self.module.get(*field_id) {
                                // Every schema-node kind participates:
                                // fields check their declared type,
                                // tables/arrays check the value shape
                                // (constraints re-run post-rename).
                                Some(Node::SchemaField { field }) => {
                                    Some((*field_id, type_accepts(&field.typ, value)))
                                }
                                Some(Node::SchemaTable { .. }) => {
                                    Some((*field_id, matches!(value, Value::Table(_))))
                                }
                                Some(Node::SchemaArray { .. }) => {
                                    Some((*field_id, matches!(value, Value::Array(_))))
                                }
                                _ => None,
                            },
                            None => None,
                        }
                    }
                    _ => None,
                };
                let mut renamed = false;
                // Never auto-rename into (or out of) root metadata.
                let metadata_key = segments.len() == 1
                    && (crate::eval::is_document_metadata(key)
                        || suggestion.as_ref().is_some_and(|(suggested, _)| {
                            crate::eval::is_document_metadata(suggested)
                        }));
                if self.resilient && !metadata_key {
                    if let (Some((field_id, true)), Some((suggested, score))) =
                        (candidate, &suggestion)
                    {
                        self.renames.push(RenameRequest {
                            segments: segments.clone(),
                            from: key.clone(),
                            to: suggested.clone(),
                            field_id,
                            value_id: key_id,
                            span: spans.0.clone(),
                            file: spans.1.clone(),
                            confidence: *score,
                        });
                        renamed = true;
                    }
                }
                if !renamed {
                    let mut message = format!(
                        "schema violation at '{}': unexpected key '{key}' in closed table",
                        display_path(&key_path)
                    );
                    let mut repair = None;
                    // Suggest-only confidence is the match score, never
                    // 1.0: tooling auto-applies on confidence, and a
                    // 0.70 suggestion must not look certain.
                    let mut confidence = 1.0;
                    if let Some((suggested, score)) = &suggestion {
                        message.push_str(&format!("; did you mean '{suggested}'?"));
                        // Canonical safe signal (heal.rs): near-identical
                        // edit distance, not the composite score.
                        repair = Some(Repair {
                            original: key.clone(),
                            suggested: suggested.clone(),
                            kind: RepairKind::KeyTypo,
                            safe: normalized_levenshtein(key, suggested) >= thresholds::AUTO_APPLY,
                            side_effects: vec![key.clone(), suggested.clone()],
                            goal: None,
                            steps: Vec::new(),
                        });
                        confidence = *score;
                    }
                    self.push_diag(
                        "T005",
                        message,
                        &key_path,
                        spans,
                        DiagMeta {
                            severity: Severity::Error,
                            repair,
                            confidence,
                        },
                    );
                }
                segments.pop();
            }
        }
        if self.contract_active && self.contract_failed {
            return Ok(());
        }
        self.validate_contracts(schema_id, value_id, value, segments)?;
        Ok(())
    }

    fn validate_array(
        &mut self,
        schema_id: NodeId,
        element: NodeId,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &mut Vec<PathSeg>,
    ) -> Result<(), EvalError> {
        let Value::Array(elements) = value else {
            let path = render_path(segments);
            self.push(
                "T002",
                format!(
                    "schema violation at '{}': expected Array, got {}",
                    display_path(&path),
                    value_kind_name(value)
                ),
                &path,
                self.spans(value_id, schema_id),
            );
            return Ok(());
        };
        let arena_elements: Option<Vec<NodeId>> = match value_id.and_then(|id| self.module.get(id))
        {
            // Positional mapping is only valid while the lengths line
            // up: a patch that adds or removes elements breaks the
            // correspondence, so the whole array falls back to schema
            // spans (spec/validation.md §8).
            Some(Node::Array { elements: arena }) if arena.len() == elements.len() => {
                Some(arena.clone())
            }
            _ => None,
        };
        for (i, v) in elements.iter().enumerate() {
            // Positional resolution against the arena array: nested
            // arrays and tables attribute to their own level while the
            // lengths line up; patched length changes fall back to
            // schema spans (spec/validation.md §8).
            let elem_id = arena_elements.as_ref().and_then(|els| els.get(i).copied());
            segments.push(PathSeg::Index(i));
            self.validate_node(element, elem_id, v, segments)?;
            segments.pop();
        }
        Ok(())
    }

    fn validate_field(
        &mut self,
        schema_id: NodeId,
        field: &SchemaField,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &mut Vec<PathSeg>,
    ) -> Result<(), EvalError> {
        let path = render_path(segments);
        // A disjunction is validated branch by branch (L-P10); the
        // entry-level type is the marker, not a type to compare against.
        if !field.one_of.is_empty() {
            self.validate_one_of(schema_id, field, value_id, value, segments)?;
            return Ok(());
        }
        if !type_accepts(&field.typ, value) {
            // Phase-3 wiring (C-016): a string that parses as the
            // target type is coercible. Strict reports the mismatch
            // with the coercion noted; resilient applies it and
            // constraint-checks the coerced value like a written one.
            // Sentinel words are recognized but never mapped: no
            // schema syntax designates their values, so guessing
            // would invent data (spec/validation.md §10).
            if let Value::String(text) = value {
                if let Some(coerced) = coerce_string_to(text, &field.typ) {
                    let spans = self.spans(value_id, schema_id);
                    if self.resilient {
                        self.coercions.push(CoerceRequest {
                            segments: segments.to_vec(),
                            field_id: schema_id,
                            value_id,
                            coerced,
                            span: spans.0,
                            file: spans.1,
                        });
                    } else if self.contract_active {
                        // A contract never coerces: its detail is the
                        // plain type mismatch, never a --resilient hint.
                        self.push(
                            "T002",
                            format!(
                                "schema violation at '{}': expected {}, got {}",
                                display_path(&path),
                                field.typ.name(),
                                value_kind_name(value)
                            ),
                            &path,
                            spans,
                        );
                    } else {
                        self.push(
                            "T002",
                            format!(
                                "schema violation at '{}': expected {}, got {} (coercible under --resilient)",
                                display_path(&path),
                                field.typ.name(),
                                value_kind_name(value)
                            ),
                            &path,
                            spans,
                        );
                    }
                    return Ok(());
                }
                if let Some(intent) = sentinel_meaning(text) {
                    // Echoing the word is safe: `sentinel_meaning`
                    // matched, so the lowercase form is one of a
                    // dozen fixed dictionary words — never user data.
                    self.push(
                        "T002",
                        format!(
                            "schema violation at '{}': expected {}, got {} (sentinel '{}' signals {} but the schema designates no value — set an explicit value or a schema default)",
                            display_path(&path),
                            field.typ.name(),
                            value_kind_name(value),
                            text.to_lowercase(),
                            intent,
                        ),
                        &path,
                        self.spans(value_id, schema_id),
                    );
                    return Ok(());
                }
            }
            self.push(
                "T002",
                format!(
                    "schema violation at '{}': expected {}, got {}",
                    display_path(&path),
                    field.typ.name(),
                    value_kind_name(value)
                ),
                &path,
                self.spans(value_id, schema_id),
            );
            return Ok(());
        }
        self.check_constraints(schema_id, field, value, &path, value_id);
        Ok(())
    }

    /// Validate a value against a schema disjunction (L-P10). A value is
    /// accepted when **any** branch accepts it; every branch is tried
    /// and a branch trial is transactional (diagnostics, default fills,
    /// renames, and coercion requests are rolled back on failure).
    ///
    /// Wins are classified: a "direct" win needs no side effect and takes
    /// precedence, so a value a plain branch accepts is never coerced or
    /// filled by another branch. A branch that would only accept through
    /// a side effect (a resilient coercion or a default fill) wins only
    /// when it is the sole such branch; two are ambiguous and reported as
    /// T002, never resolved by branch order.
    fn validate_one_of(
        &mut self,
        schema_id: NodeId,
        field: &SchemaField,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &mut Vec<PathSeg>,
    ) -> Result<(), EvalError> {
        let path = render_path(segments);
        let mut direct: Option<NodeId> = None;
        let mut indirect: Vec<NodeId> = Vec::new();
        // At most four reasons are shown; the count still drives the
        // "(+N more branches)" suffix, so a wide disjunction cannot grow
        // the message (or the collected strings) without bound.
        let mut reasons: Vec<String> = Vec::with_capacity(4);
        let mut failures = 0usize;
        for branch in &field.one_of {
            // Each trial is real work; charge the node budget like any
            // other validation step.
            self.tick(*branch)?;
            let (accepts, side_effects, reason) =
                self.trial_branch(*branch, value_id, value, segments)?;
            if accepts {
                if side_effects {
                    indirect.push(*branch);
                } else {
                    direct = Some(*branch);
                    break;
                }
            } else {
                failures += 1;
                if reasons.len() < 4 {
                    if let Some(reason) = reason {
                        reasons.push(reason);
                    }
                }
            }
        }
        let winner = direct.or_else(|| {
            if indirect.len() == 1 {
                indirect.first().copied()
            } else {
                None
            }
        });
        if let Some(branch) = winner {
            self.validate_node(branch, value_id, value, segments)?;
            return Ok(());
        }
        let detail = if indirect.len() > 1 {
            let labels: Vec<String> = indirect
                .iter()
                .map(|branch| crate::ir::schema_node_label(self.module, *branch))
                .collect();
            format!(
                "more than one branch would apply a repair ({})",
                labels.join(", ")
            )
        } else {
            let shown: Vec<String> = reasons
                .iter()
                .enumerate()
                .map(|(index, reason)| format!("branch {}: {reason}", index + 1))
                .collect();
            let more = if failures > shown.len() {
                format!(" (+{} more branches)", failures - shown.len())
            } else {
                String::new()
            };
            format!("{}{more}", shown.join("; "))
        };
        self.push(
            "T002",
            format!(
                "schema violation at '{}': value does not satisfy any branch of {} ({detail})",
                display_path(&path),
                field.type_label(self.module)
            ),
            &path,
            self.spans(value_id, schema_id),
        );
        Ok(())
    }

    /// Run one disjunction branch, then roll every side effect back.
    /// Returns `(accepted, needed_a_side_effect, first_reason)`.
    fn trial_branch(
        &mut self,
        branch: NodeId,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &mut Vec<PathSeg>,
    ) -> Result<(bool, bool, Option<String>), EvalError> {
        let diagnostics = self.diagnostics.len();
        let fills = self.fills.len();
        let renames = self.renames.len();
        let coercions = self.coercions.len();
        // `schema_bugs` is a "report once" set: a losing branch's bug must
        // not poison the winner's report (or the winner's replay), so the
        // set is restored with the rest of the state. `regexes` is a pure
        // compile cache and stays.
        let schema_bugs = self.schema_bugs.clone();
        // A contract projection's first-failure latch is presentation
        // state too: a losing branch must not leave it set, or the next
        // trial's diagnostic would be suppressed and the branch would look
        // accepted (L-P22 OneOf rollback).
        let contract_failed = self.contract_failed;
        let result = self.validate_node(branch, value_id, value, segments);
        let accepted = result.is_ok() && self.diagnostics.len() == diagnostics;
        let side_effects = self.fills.len() > fills
            || self.renames.len() > renames
            || self.coercions.len() > coercions;
        let reason = if accepted {
            None
        } else {
            self.diagnostics
                .get(diagnostics)
                .map(|diagnostic| branch_reason(&diagnostic.message))
        };
        self.diagnostics.truncate(diagnostics);
        self.fills.truncate(fills);
        self.renames.truncate(renames);
        self.coercions.truncate(coercions);
        self.schema_bugs = schema_bugs;
        self.contract_failed = contract_failed;
        match result {
            Ok(()) => Ok((accepted, side_effects, reason)),
            Err(error) => Err(error),
        }
    }

    /// Does a disjunction accept `value` for the eager default check?
    /// Mirrors `validate_one_of`: a side-effect-free branch wins; a
    /// side-effect win counts only when it is unique (two would be
    /// ambiguous, and a default must not pick one by branch order).
    fn branches_accept(
        &mut self,
        field: &SchemaField,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &mut Vec<PathSeg>,
    ) -> Result<bool, EvalError> {
        let mut indirect = 0usize;
        for branch in &field.one_of {
            let (accepts, side_effects, _) =
                self.trial_branch(*branch, value_id, value, segments)?;
            if accepts {
                if side_effects {
                    indirect += 1;
                } else {
                    return Ok(true);
                }
            }
        }
        Ok(indirect == 1)
    }

    /// The `version` metadata of the document's root schema, when declared
    /// (LANG-F-008). Used to decide whether a field's removal schedule has
    /// expired; a schema without a version never expires a field.
    fn document_schema_version(module: &crate::ir::Module) -> Option<String> {
        let schema = module.schema?;
        match module.get(schema) {
            Some(crate::ir::Node::SchemaTable { meta, .. }) => meta.version.clone(),
            _ => None,
        }
    }

    /// A schema field with no value (spec/validation.md section 5 and 9,
    /// spec/schema-extensions.md section 4).
    /// A declared default fills under resilient mode (recorded for
    /// later insertion) but is T004 under strict mode (explicitness) —
    /// the default takes precedence over the Null-absence rule so
    /// `Null(default = …)` behaves like every other defaulted field.
    /// A `requires` target that is present forces T004 naming both paths
    /// unless a resilient default fill satisfies presence.
    /// Anything else is T004, except Null-typed absence (quiet).
    fn check_missing(
        &mut self,
        field_id: NodeId,
        segments: &[PathSeg],
        table: &indexmap::IndexMap<String, Value>,
        table_schema: NodeId,
    ) {
        let (default_arg, is_null, field_span, requires_arg, is_deprecated) =
            match self.module.get(field_id) {
                Some(Node::SchemaField { field }) => (
                    field.default,
                    matches!(field.typ, ActiveType::Null),
                    field.span.clone(),
                    field.requires,
                    field.deprecated.is_some(),
                ),
                _ => (None, false, None, None, false),
            };
        let path = render_path(segments);
        // A resilient fill or auto-rename must never fabricate root
        // metadata the host did not resolve.
        let root_metadata = segments.len() == 1
            && matches!(&segments[0], PathSeg::Key(key) if crate::eval::is_document_metadata(key));
        let (span, file) =
            match field_span.or_else(|| self.module.node_spans.get(&field_id).cloned()) {
                Some(s) => (Some(s), self.module.node_files.get(&field_id).cloned()),
                None => (None, None),
            };
        if let Some(requires_id) = requires_arg {
            let target: Option<String> = match self.values.get(&requires_id) {
                Some(Value::String(t)) => Some(t.clone()),
                _ => None,
            };
            if let Some(target) = target {
                // Only authored text is echoed; a computed target is
                // arbitrary host content.
                let display = match self.module.get(requires_id) {
                    Some(Node::Literal(Value::String(text))) => Some(text.clone()),
                    Some(Node::Ref(to)) => match self.module.get(*to) {
                        Some(Node::Literal(Value::String(text))) => Some(text.clone()),
                        _ => None,
                    },
                    _ => None,
                };
                let named = crate::convert::requires_target_exists(self.module, field_id, &target)
                    || self.contract_schema_has_path(table_schema, &target)
                    || self
                        .module
                        .schema
                        .is_some_and(|root| self.contract_schema_has_path(root, &target));
                let enabled = if named {
                    self.requires_enabled(table, &target)
                } else if display.is_none() {
                    // A computed target that resolves to no known path:
                    // fail closed (treat it as enabled), so absence is
                    // still required rather than silently excused.
                    true
                } else {
                    // A literal target that names no path is a schema
                    // typo; report it once and stop treating the field
                    // as conditional.
                    if let Some(text) = &display {
                        let text = text.clone();
                        self.report_dangling_requires(field_id, &text, segments);
                    }
                    false
                };
                if !enabled {
                    // Row 3 of the biconditional (L-P10): the trigger is
                    // disabled, so the field must stay absent. A default
                    // must not fill it: inserting a value here would
                    // create the row-4 violation (present while
                    // disabled) without ever being checked. B-001's
                    // "excused" verdict is unchanged; the fill is not.
                    return;
                }
                let filled = default_arg.is_some() && self.resilient;
                if !filled {
                    let message = match (&display, named) {
                        (Some(text), true) => format!(
                            "schema violation at '{}': missing required key (required by present '{}')",
                            display_path(&path),
                            text,
                        ),
                        _ => format!(
                            "schema violation at '{}': missing required key (required by a computed requires target)",
                            display_path(&path),
                        )
                    };
                    self.push("T004", message, &path, (span, file));
                    return;
                }
            }
        }
        if let Some(default_id) = default_arg {
            if self.resilient && !root_metadata {
                self.fills.push(FillRequest {
                    segments: segments.to_vec(),
                    field_id,
                    default_id,
                    span,
                    file,
                });
                return;
            }
            // Deprecated fields are exempt from strict explicitness:
            // omitting a deprecated key is the migration path, so it is
            // not a violation (resilient still fills the default with
            // W005; explicit use still warns via L005). All other
            // defaulted fields stay strict-explicit (spec/validation.md
            // §9): every value in the tree is written by someone.
            if !is_deprecated || root_metadata {
                self.push(
                    "T004",
                    format!(
                        "schema violation at '{}': missing required key (strict mode requires explicit values despite a schema default)",
                        display_path(&path)
                    ),
                    &path,
                    (span, file),
                );
            }
            return;
        }
        if is_null {
            return;
        }
        self.push(
            "T004",
            format!(
                "schema violation at '{}': missing required key (no default)",
                display_path(&path)
            ),
            &path,
            (span, file),
        );
    }

    /// Apply resilient default insertions collected during the walk
    /// (spec/validation.md §9): insert the evaluated default, record
    /// W005, then validate the filled value like a written one so a
    /// mistyped default surfaces as T002/T003 instead of corrupting
    /// the tree silently. Requests run in schema (walk) order. The
    /// filled value attributes to the default expression's span, which
    /// is more actionable than the schema field span.
    fn apply_fills(&mut self, result: &mut Value) -> Result<(), EvalError> {
        let fills = std::mem::take(&mut self.fills);
        for mut fill in fills {
            // A rename may have healed this path after the walk queued
            // the fill (or a renamed subtree may already carry the
            // key): present keys are never overwritten by defaults.
            if value_at(result, &fill.segments).is_some() {
                continue;
            }
            // Both skips are defensive (the walk verified the parents
            // and evaluation fills the node map), but a missing key
            // must never go silent: report T004 when the default
            // cannot be applied.
            let Some(default_value) = self.values.get(&fill.default_id).cloned() else {
                self.push(
                    "T004",
                    format!(
                        "schema violation at '{}': missing required key (schema default could not be applied)",
                        display_path(&render_path(&fill.segments))
                    ),
                    &render_path(&fill.segments),
                    (fill.span.clone(), fill.file.clone()),
                );
                continue;
            };
            // Charge the clone before inserting: many fills of one
            // large default must trip like many aliases do. Enforcement
            // pays the real bytes; the report pays the redaction-safe
            // size, so a default that copies a secret never varies
            // `ChargeReport.total` with the secret's length (L-P40
            // §3.4, C2).
            let fill_size = measure_value(&default_value);
            let report_size = match self.material {
                Some(profile) => {
                    crate::eval::measure_report_value(&default_value, profile, self.env)
                }
                None => fill_size,
            };
            self.account
                .charge_scoped(self.module, None, fill_size, report_size)?;
            if !insert_at(result, &fill.segments, default_value.clone()) {
                self.push(
                    "T004",
                    format!(
                        "schema violation at '{}': missing required key (schema default could not be applied)",
                        display_path(&render_path(&fill.segments))
                    ),
                    &render_path(&fill.segments),
                    (fill.span.clone(), fill.file.clone()),
                );
                continue;
            };
            let path = render_path(&fill.segments);
            self.diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                code: "W005".into(),
                message: format!(
                    "filled missing key '{}' from schema default",
                    display_path(&path)
                ),
                path: Some(path),
                span: fill.span,
                repair: None,
                confidence: 1.0,
                file: fill.file,
            });
            self.validate_node(
                fill.field_id,
                Some(fill.default_id),
                &default_value,
                &mut fill.segments,
            )?;
        }
        Ok(())
    }

    /// Apply resilient key renames collected during the walk
    /// (spec/validation.md §10): move each typo'd value onto its
    /// schema field, record H005, and revalidate the renamed subtree
    /// like a written one so constraints still bite. Revalidation can
    /// discover nested typos (a renamed table's own unexpected keys),
    /// which queue further renames; every pass eliminates one
    /// unexpected key and only schema-known targets are introduced,
    /// so the queue drains. The pass counter is a backstop against
    /// pathological shapes, not expected to fire: on overflow,
    /// pending renames degrade to suggest-only T005s so nothing goes
    /// silent.
    fn apply_renames(&mut self, result: &mut Value) -> Result<(), EvalError> {
        let mut passes = 0u32;
        while !self.renames.is_empty() {
            passes += 1;
            if passes > 1024 {
                let pending = std::mem::take(&mut self.renames);
                for req in pending {
                    let RenameRequest {
                        segments,
                        from,
                        to,
                        span,
                        file,
                        confidence,
                        ..
                    } = req;
                    let path = render_path(&segments);
                    let safe = normalized_levenshtein(&from, &to) >= thresholds::AUTO_APPLY;
                    self.push_diag(
                        "T005",
                        format!(
                            "schema violation at '{}': unexpected key '{}' in closed table; did you mean '{}'?",
                            display_path(&path),
                            from,
                            to
                        ),
                        &path,
                        (span, file),
                        DiagMeta {
                            severity: Severity::Error,
                            repair: Some(Repair {
                                original: from.clone(),
                                suggested: to.clone(),
                                kind: RepairKind::KeyTypo,
                                safe,
                                side_effects: vec![from, to],
                                goal: None,
                                steps: Vec::new(),
                            }),
                            confidence,
                        },
                    );
                }
                break;
            }
            let pending = std::mem::take(&mut self.renames);
            for req in pending {
                let Some((last, parent_segs)) = req.segments.split_last() else {
                    continue;
                };
                if !matches!(last, PathSeg::Key(key) if key == &req.from) {
                    continue;
                }
                let Some(table) = value_at_mut(result, parent_segs) else {
                    self.rename_fallback(&req);
                    continue;
                };
                let Value::Table(map) = table else {
                    self.rename_fallback(&req);
                    continue;
                };
                // Apply-time bar (LANG-B-010): auto-rename is
                // irreversible, so it needs the same edit similarity
                // the `safe` flag uses (AUTO_APPLY, 0.95). Below it,
                // the request degrades to a suggestion. Enforced here
                // as well as at queue time so no request source can
                // bypass the bar.
                if normalized_levenshtein(&req.from, &req.to) < thresholds::AUTO_APPLY {
                    self.rename_fallback(&req);
                    continue;
                }
                // Recheck at apply time: a sibling rename may have
                // taken the target since the walk (two typos, one
                // field) — first wins, the other degrades.
                if map.contains_key(&req.to) {
                    self.rename_fallback(&req);
                    continue;
                }
                // A material value stays at its source path: the taint
                // map follows that path, and moving the value to a new
                // key would publish it unredacted. Degrade to the
                // suggestion-only T005 instead.
                let material = self
                    .material_guard
                    .as_ref()
                    .is_some_and(|guard| guard.path_is_secret(&render_path(&req.segments)));
                if material {
                    self.rename_fallback(&req);
                    continue;
                }
                let Some(moved) = map.shift_remove(&req.from) else {
                    self.rename_fallback(&req);
                    continue;
                };
                map.insert(req.to.clone(), moved);
                let mut fixed: Vec<PathSeg> = parent_segs
                    .iter()
                    .cloned()
                    .chain(std::iter::once(PathSeg::Key(req.to.clone())))
                    .collect();
                let fixed_path = render_path(&fixed);
                // The rename satisfies the absence the walk already
                // reported: retract the stale missing-key T004 for
                // this exact path, and cancel any queued default fill
                // for it — the healed value wins over the default
                // (C1: fills applied afterwards must not clobber
                // renames). Other paths are untouched.
                self.diagnostics.retain(|d| {
                    !(d.code == "T004" && d.path.as_deref() == Some(fixed_path.as_str()))
                });
                self.fills
                    .retain(|f| render_path(&f.segments) != fixed_path);
                self.push_diag(
                    "H005",
                    format!(
                        "renamed key '{}' to '{}' (confidence {:.2})",
                        req.from, req.to, req.confidence
                    ),
                    &fixed_path,
                    (req.span.clone(), req.file.clone()),
                    DiagMeta {
                        severity: Severity::Warning,
                        repair: Some(Repair {
                            original: req.from.clone(),
                            suggested: req.to.clone(),
                            kind: RepairKind::KeyTypo,
                            safe: normalized_levenshtein(&req.from, &req.to)
                                >= thresholds::AUTO_APPLY,
                            side_effects: vec![req.from.clone(), req.to.clone()],
                            goal: None,
                            steps: Vec::new(),
                        }),
                        confidence: req.confidence,
                    },
                );
                if let Some(current) = value_at(result, &fixed).cloned() {
                    self.validate_node(req.field_id, req.value_id, &current, &mut fixed)?;
                }
            }
        }
        Ok(())
    }

    /// Suggest-only T005 for a rename that cannot apply (target taken
    /// or subtree vanished): the violation must still be reported,
    /// carrying the original match confidence.
    fn rename_fallback(&mut self, req: &RenameRequest) {
        let path = render_path(&req.segments);
        self.push_diag(
            "T005",
            format!(
                "schema violation at '{}': unexpected key '{}' in closed table; did you mean '{}'?",
                display_path(&path),
                req.from,
                req.to
            ),
            &path,
            (req.span.clone(), req.file.clone()),
            DiagMeta {
                severity: Severity::Error,
                repair: Some(Repair {
                    original: req.from.clone(),
                    suggested: req.to.clone(),
                    kind: RepairKind::KeyTypo,
                    safe: normalized_levenshtein(&req.from, &req.to) >= thresholds::AUTO_APPLY,
                    side_effects: vec![req.from.clone(), req.to.clone()],
                    goal: None,
                    steps: Vec::new(),
                }),
                confidence: req.confidence,
            },
        );
    }

    /// Suggest-only T002 for a coercion that cannot apply (the
    /// subtree vanished): the violation must still be reported.
    fn coercion_fallback(&mut self, req: &CoerceRequest) {
        let path = render_path(&req.segments);
        let expected = match self.module.get(req.field_id) {
            Some(Node::SchemaField { field }) => field.typ.name().to_string(),
            _ => "schema type".to_string(),
        };
        self.push(
            "T002",
            format!(
                "schema violation at '{}': expected {}, got string (coercion could not be applied)",
                display_path(&path),
                expected
            ),
            &path,
            (req.span.clone(), req.file.clone()),
        );
    }

    /// Apply resilient string coercions collected during the walk:
    /// swap in the parsed value, record H007 (value-free, per the
    /// no-echo policy), and revalidate constraints on the coerced
    /// value like a written one. Coerced values are scalars, so no
    /// materialization charge is needed (unlike default fills).
    fn apply_coercions(&mut self, result: &mut Value) -> Result<(), EvalError> {
        let pending = std::mem::take(&mut self.coercions);
        for req in pending {
            if !insert_at(result, &req.segments, req.coerced.clone()) {
                // Defensive (the walk verified the path): re-report
                // as a plain T002 so nothing goes silent.
                self.coercion_fallback(&req);
                continue;
            }
            let path = render_path(&req.segments);
            self.push_diag(
                "H007",
                format!(
                    "resilient: coerced value at '{}' from string to {}",
                    display_path(&path),
                    value_kind_name(&req.coerced)
                ),
                &path,
                (req.span.clone(), req.file.clone()),
                DiagMeta {
                    severity: Severity::Warning,
                    repair: None,
                    confidence: 0.90,
                },
            );
            if let Some(current) = value_at(result, &req.segments).cloned() {
                let mut segs = req.segments.clone();
                self.validate_node(req.field_id, req.value_id, &current, &mut segs)?;
            }
        }
        Ok(())
    }

    fn check_constraints(
        &mut self,
        schema_id: NodeId,
        field: &SchemaField,
        value: &Value,
        path: &str,
        value_id: Option<NodeId>,
    ) {
        let spans = self.spans(value_id, schema_id);
        if let ActiveType::Enum(members) = &field.typ {
            self.check_enum_descriptions(field, schema_id, members, path, spans.clone());
        }
        // L-P63: a directly constructed Value::Instant outside the admitted
        // window is refused at schema validation (T003 invalid pattern in
        // schema), and Instant field bounds are validated independently of
        // the value's kind.
        if let Value::Instant(epoch) = value {
            if !crate::types::instant_in_window(*epoch) && self.bug_once(schema_id, "instant-range")
            {
                self.violation(path, "invalid pattern in schema", spans.clone());
            }
        }
        if matches!(field.typ, ActiveType::Instant) {
            let epoch = match value {
                Value::Instant(epoch) => Some(*epoch),
                _ => None,
            };
            self.check_instant_bounds(field, schema_id, epoch, path, spans.clone());
        }
        match (&field.typ, value) {
            (ActiveType::Int, Value::Int(n)) => {
                self.check_int_bounds(field, schema_id, *n, path, spans, true);
            }
            (ActiveType::Float, Value::Float(f)) => {
                self.check_float_bounds(field, schema_id, *f, path, spans);
            }
            (ActiveType::Float, Value::Int(n)) => {
                self.check_float_bounds(field, schema_id, *n as f64, path, spans);
            }
            (ActiveType::Duration, Value::DurationMs(ms)) => {
                self.check_duration_bounds(field, schema_id, *ms, path, spans);
            }
            // Bytes normalize to integers at evaluation (known
            // limitation: plain integers are indistinguishable from
            // byte counts, spec/validation.md §3). Unlike Int fields,
            // Bytes bounds are integers only (spec §4).
            (ActiveType::Bytes, Value::Int(n)) => {
                self.check_int_bounds(field, schema_id, *n, path, spans, false);
            }
            (ActiveType::String, Value::String(s)) => {
                self.check_string_bounds(field, schema_id, s, path, spans);
            }
            (ActiveType::Enum(members), Value::String(s)) if !members.iter().any(|m| m == s) => {
                let quoted: Vec<String> = members.iter().map(|m| format!("\"{m}\"")).collect();
                self.push(
                    "T003",
                    format!(
                        "schema violation at '{}': not a member of Enum({})",
                        display_path(path),
                        quoted.join(", ")
                    ),
                    path,
                    spans,
                );
            }
            (
                ActiveType::Blob,
                Value::Blob {
                    size,
                    media_type,
                    tainted,
                    ..
                },
            ) => {
                self.check_blob_bounds(field, schema_id, *size, *tainted, media_type, path, spans);
            }
            _ => {}
        }
    }

    /// Blob constraints (spec/blob.md §4, §8): `max_size` breach is
    /// B002, `media_type` mismatch is B004. The payload size is
    /// metadata; a schema bound or media expectation may be an
    /// expression, so each is echoed only when spelled as a literal.
    #[allow(clippy::too_many_arguments)]
    fn check_blob_bounds(
        &mut self,
        field: &SchemaField,
        schema_id: NodeId,
        size: u64,
        tainted: bool,
        media_type: &str,
        path: &str,
        spans: (Option<Span>, Option<String>),
    ) {
        if let Some(max_id) = field.blob_max_size {
            match self.values.get(&max_id) {
                Some(Value::Int(max)) if *max >= 0 => {
                    if size > *max as u64 {
                        // Echo the bound only when the schema spells a
                        // literal (a computed bound may be material).
                        let message = if matches!(
                            self.module.get(max_id),
                            Some(Node::Literal(Value::Int(_)))
                        ) {
                            // A tainted blob's payload size is itself
                            // material (it narrows the secret's entropy):
                            // report the breach, never the number
                            // (LANG-C-010).
                            if tainted {
                                format!(
                                    "schema violation at '{}': blob exceeds max_size {}",
                                    display_path(path),
                                    max,
                                )
                            } else {
                                format!(
                                    "schema violation at '{}': blob size {} exceeds max_size {}",
                                    display_path(path),
                                    size,
                                    max,
                                )
                            }
                        } else if tainted {
                            format!(
                                "schema violation at '{}': blob exceeds the schema max_size",
                                display_path(path),
                            )
                        } else {
                            format!(
                                "schema violation at '{}': blob size {} exceeds the schema max_size",
                                display_path(path),
                                size,
                            )
                        };
                        self.push(crate::blob::code::TOO_LARGE, message, path, spans.clone());
                    }
                }
                // Schema bug, reported once per field like a bad
                // pattern: max_size must be a non-negative integer.
                _ if self.bug_once(schema_id, "blob_max_size") => {
                    self.violation(path, "invalid max_size in schema", spans.clone());
                }
                _ => {}
            }
        }
        if let Some(media_id) = field.blob_media_type {
            // The expectation itself can be an expression (grammar
            // allows it), so echo it only when the schema spells a
            // literal; a computed value may be material.
            let expected_is_literal = matches!(
                self.module.get(media_id),
                Some(Node::Literal(Value::String(_)))
            );
            match self.values.get(&media_id) {
                Some(Value::String(expected)) => {
                    if media_type != expected {
                        let message = if expected_is_literal {
                            format!(
                                "schema violation at '{}': blob media type does not match expected '{}'",
                                display_path(path),
                                expected,
                            )
                        } else {
                            format!(
                                "schema violation at '{}': blob media type does not match the schema's computed media_type",
                                display_path(path),
                            )
                        };
                        self.push(crate::blob::code::MEDIA_MISMATCH, message, path, spans);
                    }
                }
                // Schema bug, reported once per field: media_type must
                // be a string.
                _ if self.bug_once(schema_id, "blob_media_type") => {
                    self.violation(path, "invalid media_type in schema", spans);
                }
                _ => {}
            }
        }
    }

    /// Enum member descriptions (spec/schema-extensions.md §3): a parallel
    /// string list whose length must equal the member count. Length or
    /// element mismatch is a schema bug reported once per field;
    /// descriptions never affect membership.
    fn check_enum_descriptions(
        &mut self,
        field: &SchemaField,
        field_id: NodeId,
        members: &[String],
        path: &str,
        spans: (Option<Span>, Option<String>),
    ) {
        let Some(desc_id) = field.enum_descriptions else {
            return;
        };
        let ok = match self.values.get(&desc_id) {
            Some(Value::Array(items)) => {
                items.len() == members.len() && items.iter().all(|v| matches!(v, Value::String(_)))
            }
            _ => false,
        };
        if !ok && self.bug_once(field_id, "descriptions") {
            self.violation(
                path,
                &format!(
                    "descriptions length ({}) must match Enum members ({})",
                    match self.values.get(&desc_id) {
                        Some(Value::Array(items)) => items.len().to_string(),
                        _ => "not a string list".to_string(),
                    },
                    members.len()
                ),
                spans,
            );
        }
    }

    fn check_int_bounds(
        &mut self,
        field: &SchemaField,
        field_id: NodeId,
        n: i64,
        path: &str,
        spans: (Option<Span>, Option<String>),
        allow_float_bounds: bool,
    ) {
        for (arg, name) in [(field.min, "min"), (field.max, "max")] {
            let Some(arg_id) = arg else { continue };
            let Some(bound) = self.values.get(&arg_id) else {
                continue;
            };
            let (numerically_less, numerically_greater) = match bound {
                Value::Int(b) => (n < *b, n > *b),
                // Exact comparison, not `n as f64`: beyond 2^53 the
                // cast rounds, so `max = 9007199254740993.0` could
                // accept an out-of-range integer (or reject a legal
                // one). A NaN bound is incomparable and reports once
                // (LANG-B-006).
                Value::Float(b) if allow_float_bounds => match crate::eval::cmp_int_float(n, *b) {
                    Some(ord) => (
                        ord == std::cmp::Ordering::Less,
                        ord == std::cmp::Ordering::Greater,
                    ),
                    None => {
                        if self.bug_once(field_id, name) {
                            self.violation(
                                path,
                                &format!(
                                    "incomparable {name} bound for {} fields",
                                    field.typ.name()
                                ),
                                spans.clone(),
                            );
                        }
                        continue;
                    }
                },
                _ => {
                    // A broken bound reports once per field even when
                    // array elements re-trigger it (spec §4).
                    if self.bug_once(field_id, name) {
                        self.violation(
                            path,
                            &format!("incomparable {name} bound for {} fields", field.typ.name()),
                            spans.clone(),
                        );
                    }
                    continue;
                }
            };
            if (name == "min" && numerically_less) || (name == "max" && numerically_greater) {
                self.violation(
                    path,
                    if name == "min" {
                        "below minimum"
                    } else {
                        "above maximum"
                    },
                    spans.clone(),
                );
            }
        }
    }

    /// Schema-bug diagnostics report once per (field, argument): the walk
    /// may reach the same broken constraint through many array elements.
    /// Returns true on first occurrence (caller reports), false after.
    fn bug_once(&mut self, field_id: NodeId, arg: &str) -> bool {
        self.schema_bugs.insert((field_id, arg.to_string()))
    }

    fn check_float_bounds(
        &mut self,
        field: &SchemaField,
        field_id: NodeId,
        f: f64,
        path: &str,
        spans: (Option<Span>, Option<String>),
    ) {
        for (arg, name) in [(field.min, "min"), (field.max, "max")] {
            let Some(arg_id) = arg else { continue };
            let Some(bound) = self.values.get(&arg_id) else {
                continue;
            };
            let bound = match bound {
                Value::Int(n) => *n as f64,
                Value::Float(x) => *x,
                _ => {
                    if self.bug_once(field_id, name) {
                        self.violation(
                            path,
                            &format!("incomparable {name} bound for Float fields"),
                            spans.clone(),
                        );
                    }
                    continue;
                }
            };
            if (name == "min" && f < bound) || (name == "max" && f > bound) {
                self.violation(
                    path,
                    if name == "min" {
                        "below minimum"
                    } else {
                        "above maximum"
                    },
                    spans.clone(),
                );
            }
        }
    }

    fn check_duration_bounds(
        &mut self,
        field: &SchemaField,
        field_id: NodeId,
        ms: u64,
        path: &str,
        spans: (Option<Span>, Option<String>),
    ) {
        for (arg, name) in [(field.min, "min"), (field.max, "max")] {
            let Some(arg_id) = arg else { continue };
            let Some(bound) = self.values.get(&arg_id) else {
                continue;
            };
            let bound = match bound {
                Value::DurationMs(b) => *b,
                // Plain integers read as milliseconds.
                Value::Int(b) if *b >= 0 => *b as u64,
                _ => {
                    if self.bug_once(field_id, name) {
                        self.violation(
                            path,
                            &format!("incomparable {name} bound for Duration fields"),
                            spans.clone(),
                        );
                    }
                    continue;
                }
            };
            if (name == "min" && ms < bound) || (name == "max" && ms > bound) {
                self.violation(
                    path,
                    if name == "min" {
                        "below minimum"
                    } else {
                        "above maximum"
                    },
                    spans.clone(),
                );
            }
        }
    }

    /// L-P63 Instant constraints: bounds are epoch-second integer
    /// arguments. A bound outside the admitted window, a non-integer
    /// bound, or `min > max` is `invalid pattern in schema` (T003); a
    /// value outside `[min, max]` is below-minimum / above-maximum.
    fn check_instant_bounds(
        &mut self,
        field: &SchemaField,
        field_id: NodeId,
        epoch: Option<i64>,
        path: &str,
        spans: (Option<Span>, Option<String>),
    ) {
        let mut lo: Option<i64> = None;
        let mut hi: Option<i64> = None;
        for (arg, name) in [(field.min, "min"), (field.max, "max")] {
            let Some(arg_id) = arg else { continue };
            let bound = match self.values.get(&arg_id) {
                Some(Value::Int(b)) if crate::types::instant_in_window(*b) => Some(*b),
                Some(Value::Int(_)) => None,
                Some(_) => None,
                None => continue,
            };
            match bound {
                Some(b) => {
                    if name == "min" {
                        lo = Some(b);
                    } else {
                        hi = Some(b);
                    }
                }
                None => {
                    if self.bug_once(field_id, name) {
                        self.violation(path, "invalid pattern in schema", spans.clone());
                    }
                }
            }
        }
        if let (Some(min), Some(max)) = (lo, hi) {
            if min > max && self.bug_once(field_id, "range") {
                self.violation(path, "invalid pattern in schema", spans.clone());
                return;
            }
        }
        let Some(epoch) = epoch else { return };
        // An out-of-window value already reported invalid pattern; never
        // also report below/above for it.
        if !crate::types::instant_in_window(epoch) {
            return;
        }
        if let Some(min) = lo {
            if epoch < min {
                self.violation(path, "below minimum", spans.clone());
            }
        }
        if let Some(max) = hi {
            if epoch > max {
                self.violation(path, "above maximum", spans.clone());
            }
        }
    }

    fn check_string_bounds(
        &mut self,
        field: &SchemaField,
        field_id: NodeId,
        s: &str,
        path: &str,
        spans: (Option<Span>, Option<String>),
    ) {
        let len = s.chars().count();
        for (arg, name, detail) in [
            (field.min_len, "min_len", "too short"),
            (field.max_len, "max_len", "too long"),
        ] {
            let Some(arg_id) = arg else { continue };
            let Some(bound) = self.values.get(&arg_id) else {
                continue;
            };
            match bound {
                Value::Int(n) => {
                    // A negative limit is a nonsense schema, not a
                    // violation: clamp it so every string passes.
                    let limit = (*n).max(0) as usize;
                    if (name == "min_len" && len < limit) || (name == "max_len" && len > limit) {
                        self.violation(path, detail, spans.clone());
                    }
                }
                _ => {
                    if self.bug_once(field_id, name) {
                        self.violation(
                            path,
                            &format!("incomparable {name} bound for String fields"),
                            spans.clone(),
                        );
                    }
                }
            }
        }
        if let Some(pattern_id) = field.pattern {
            let owned_pattern: Option<String> = match self.values.get(&pattern_id) {
                Some(Value::String(pattern)) => Some(pattern.clone()),
                Some(_) => {
                    if self.bug_once(field_id, "pattern") {
                        self.violation(
                            path,
                            "incomparable pattern bound for String fields",
                            spans.clone(),
                        );
                    }
                    None
                }
                None => None,
            };
            if let Some(pattern) = owned_pattern {
                // Compile once per pattern node: array elements share
                // the result, and an invalid pattern reports once.
                let cached = self.regexes.get(&pattern_id).cloned();
                let compiled = match cached {
                    Some(result) => result,
                    None => {
                        let result = regex::Regex::new(&pattern).ok();
                        if result.is_none() && self.bug_once(field_id, "pattern") {
                            self.violation(path, "invalid pattern in schema", spans.clone());
                        }
                        self.regexes.insert(pattern_id, result.clone());
                        result
                    }
                };
                if let Some(re) = compiled {
                    if !re.is_match(s) {
                        self.violation(path, "does not match pattern", spans.clone());
                    }
                }
            }
        }
        if let Some(format_id) = field.format {
            self.check_format(field, field_id, format_id, s, path, spans);
        }
    }

    /// Format validators (spec/schema-extensions.md section 1): anchored
    /// full matches for a closed registry of names. Unknown names and
    /// non-string arguments are schema bugs reported once per field.
    fn check_format(
        &mut self,
        field: &SchemaField,
        field_id: NodeId,
        format_id: NodeId,
        s: &str,
        path: &str,
        spans: (Option<Span>, Option<String>),
    ) {
        let _ = field;
        static FORMATS: std::sync::OnceLock<Vec<(String, regex::Regex)>> =
            std::sync::OnceLock::new();
        let formats = FORMATS.get_or_init(|| {
            [
                // RFC-3986-shaped, not browser-shaped (LANG-B-013):
                // a single-label domain (`user@localhost`) and a
                // one-letter label (`a@b.c`) are valid addresses;
                // `mailto:`/`urn:` are valid URIs.
                ("email", r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$"),
                ("uri", r"^[a-zA-Z][a-zA-Z0-9+.-]*:[^\s]+$"),
                (
                    "uuid",
                    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
                ),
                (
                    "semver",
                    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$",
                ),
            ]
            .into_iter()
            .map(|(name, pattern)| {
                (
                    name.to_string(),
                    regex::Regex::new(pattern).expect("fixed format"),
                )
            })
            .collect()
        });
        let name: Option<String> = match self.values.get(&format_id) {
            Some(Value::String(name)) => Some(name.clone()),
            _ => None,
        };
        let Some(name) = name else {
            if self.bug_once(field_id, "format") {
                self.violation(path, "incomparable format bound for String fields", spans);
            }
            return;
        };
        match formats.iter().find(|(known, _)| known == &name) {
            None => {
                if self.bug_once(field_id, "format") {
                    // A computed format string may be material; echo
                    // only an authored literal.
                    let message = if matches!(
                        self.module.get(format_id),
                        Some(Node::Literal(Value::String(_)))
                    ) {
                        format!("unknown format '{name}' in schema")
                    } else {
                        "unknown format in schema".to_string()
                    };
                    self.violation(path, &message, spans);
                }
            }
            Some((_, re)) => {
                if !re.is_match(s) {
                    self.violation(path, &format!("does not match format '{name}'"), spans);
                }
            }
        }
    }

    /// Value span when the result tree still lines up with the arena
    /// (the common case), else the schema span, else none — each with
    /// its file (spec/validation.md §8).
    fn spans(&self, value_id: Option<NodeId>, schema_id: NodeId) -> (Option<Span>, Option<String>) {
        if let Some(id) = value_id {
            if let Some(span) = self.module.node_spans.get(&id).cloned() {
                return (Some(span), self.module.node_files.get(&id).cloned());
            }
        }
        (
            self.module.node_spans.get(&schema_id).cloned(),
            self.module.node_files.get(&schema_id).cloned(),
        )
    }

    fn violation(&mut self, path: &str, detail: &str, spans: (Option<Span>, Option<String>)) {
        self.push(
            "T003",
            format!("schema violation at '{}': {detail}", display_path(path)),
            path,
            spans,
        );
    }

    fn push(
        &mut self,
        code: &str,
        message: String,
        path: &str,
        spans: (Option<Span>, Option<String>),
    ) {
        self.push_diag(
            code,
            message,
            path,
            spans,
            DiagMeta {
                severity: Severity::Error,
                repair: None,
                confidence: 1.0,
            },
        );
    }

    /// Full-shape diagnostic push: healing codes (H005/H007) and
    /// T005 suggestions carry repairs with confidence scores and
    /// non-error severities; plain violations stay errors without
    /// repairs. The severity/repair/confidence triple travels as one
    /// struct to keep the arity lint-clean.
    fn push_diag(
        &mut self,
        code: &str,
        message: String,
        path: &str,
        spans: (Option<Span>, Option<String>),
        meta: DiagMeta,
    ) {
        let (span, file) = spans;
        if self.contract_active {
            // One projection emits exactly one diagnostic: the first
            // error-severity failure. Suggest-only repairs and warnings
            // never consume the slot.
            if self.contract_failed || meta.severity != Severity::Error {
                return;
            }
            self.contract_failed = true;
            let (code, message) = if code == "T005" {
                (code.to_string(), message)
            } else {
                (
                    "T011".to_string(),
                    format!(
                        "contract violation at '{}': {}",
                        display_path(path),
                        contract_detail(&message)
                    ),
                )
            };
            self.diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code,
                message,
                path: Some(path.to_string()),
                span,
                repair: None,
                confidence: 1.0,
                file,
            });
            return;
        }
        self.diagnostics.push(Diagnostic {
            severity: meta.severity,
            code: code.into(),
            message,
            path: Some(path.to_string()),
            span,
            repair: meta.repair,
            confidence: meta.confidence,
            file,
        });
    }
    /// L-P22 identity pre-pass. Runs before any validation diagnostic:
    /// every demanded contract's identity is computed once, charged by its
    /// binary byte length, and a refusal is the whole validation verdict.
    fn contract_identity_pre_pass(&mut self, schema_id: NodeId) -> Result<(), EvalError> {
        // Host-built schema graphs can contain cycles or shared DAGs with
        // exponentially many paths; the pre-pass is depth/entry/byte
        // bounded and observes the deadline at every node.
        const MAX_PREPASS_DEPTH: usize = 256;
        const MAX_PREPASS_ENTRIES: usize = 1_000_000;
        const MAX_PREPASS_BYTES: usize = 16_000_000;
        let mut computed = std::collections::HashSet::new();
        let mut visited: std::collections::HashSet<(NodeId, String)> =
            std::collections::HashSet::new();
        let mut stack: Vec<(NodeId, String, usize)> = vec![(schema_id, String::new(), 0)];
        let mut entries = 0usize;
        let mut total_bytes = 0usize;
        let mut pending = 1usize;
        while let Some((id, path, depth)) = stack.pop() {
            pending = pending.saturating_sub(1);
            self.tick(id)?;
            if depth > MAX_PREPASS_DEPTH || entries >= MAX_PREPASS_ENTRIES {
                return Err(EvalError::budget_exceeded(
                    BudgetKind::Nodes,
                    MAX_PREPASS_ENTRIES as u64,
                    self.module,
                    Some(id),
                ));
            }
            entries += 1;
            if !visited.insert((id, path.clone())) {
                continue;
            }
            let Some(node) = self.module.get(id) else {
                continue;
            };
            let mut children: Vec<(NodeId, String)> = Vec::new();
            match node {
                Node::SchemaTable {
                    fields, contracts, ..
                } => {
                    // Demand is per table path (path_in_cone already treats
                    // ancestors as in-cone); a child table outside the cone
                    // does not inherit its parent's demand.
                    let table_demanded = self.contract_path_demanded(&path);
                    for contract in contracts {
                        if !table_demanded && !self.contract_checks_demand(contract, &path)? {
                            continue;
                        }
                        if !computed.insert(contract.schema) {
                            continue;
                        }
                        let key = match self.contract_identity(contract.schema) {
                            Ok(key) => key,
                            Err(message) => {
                                return Err(self.contract_identity_refusal(message, contract));
                            }
                        };
                        self.account.charge(
                            self.module,
                            Some(contract.schema),
                            (key.len() / 2) as u64,
                        )?;
                    }
                    if children.len().saturating_add(fields.len()) > MAX_PREPASS_ENTRIES
                        || depth >= MAX_PREPASS_DEPTH
                    {
                        return Err(EvalError::budget_exceeded(
                            BudgetKind::Nodes,
                            MAX_PREPASS_ENTRIES as u64,
                            self.module,
                            Some(id),
                        ));
                    }
                    for (name, child) in fields {
                        let bytes = path.len().saturating_add(name.len()).saturating_add(1);
                        total_bytes = total_bytes.saturating_add(bytes);
                        if total_bytes > MAX_PREPASS_BYTES {
                            return Err(EvalError::budget_exceeded(
                                BudgetKind::Nodes,
                                MAX_PREPASS_BYTES as u64,
                                self.module,
                                Some(*child),
                            ));
                        }
                        children.push((*child, join_schema_path(&path, name)));
                    }
                    for contract in contracts {
                        total_bytes = total_bytes.saturating_add(path.len());
                        if total_bytes > MAX_PREPASS_BYTES {
                            return Err(EvalError::budget_exceeded(
                                BudgetKind::Nodes,
                                MAX_PREPASS_BYTES as u64,
                                self.module,
                                Some(contract.schema),
                            ));
                        }
                        children.push((contract.schema, path.clone()));
                    }
                }
                Node::SchemaField { field } => {
                    if children.len().saturating_add(field.one_of.len()) > MAX_PREPASS_ENTRIES
                        || depth >= MAX_PREPASS_DEPTH
                    {
                        return Err(EvalError::budget_exceeded(
                            BudgetKind::Nodes,
                            MAX_PREPASS_ENTRIES as u64,
                            self.module,
                            Some(id),
                        ));
                    }
                    for branch in &field.one_of {
                        total_bytes = total_bytes.saturating_add(path.len());
                        if total_bytes > MAX_PREPASS_BYTES {
                            return Err(EvalError::budget_exceeded(
                                BudgetKind::Nodes,
                                MAX_PREPASS_BYTES as u64,
                                self.module,
                                Some(*branch),
                            ));
                        }
                        children.push((*branch, path.clone()));
                    }
                }
                Node::SchemaArray { element } => {
                    if depth >= MAX_PREPASS_DEPTH {
                        return Err(EvalError::budget_exceeded(
                            BudgetKind::Nodes,
                            MAX_PREPASS_ENTRIES as u64,
                            self.module,
                            Some(id),
                        ));
                    }
                    total_bytes = total_bytes.saturating_add(path.len());
                    if total_bytes > MAX_PREPASS_BYTES {
                        return Err(EvalError::budget_exceeded(
                            BudgetKind::Nodes,
                            MAX_PREPASS_BYTES as u64,
                            self.module,
                            Some(*element),
                        ));
                    }
                    children.push((*element, path.clone()));
                }
                _ => {}
            }
            if pending.saturating_add(children.len()) > MAX_PREPASS_ENTRIES {
                return Err(EvalError::budget_exceeded(
                    BudgetKind::Nodes,
                    MAX_PREPASS_ENTRIES as u64,
                    self.module,
                    Some(id),
                ));
            }
            pending = pending.saturating_add(children.len());
            for child in children.into_iter().rev() {
                stack.push((child.0, child.1, depth + 1));
            }
        }
        Ok(())
    }

    fn contract_material_state(
        &self,
    ) -> (
        Rc<crate::secret::SecretProfile>,
        Rc<crate::secret::SecretRedactor>,
    ) {
        if let Some((profile, redactor)) = self.material_state_cache.borrow().as_ref() {
            return (profile.clone(), redactor.clone());
        }
        let profile = match self.material {
            Some(profile) => Rc::new(profile.clone()),
            None => Rc::new(crate::secret::SecretProfile::analyze(self.module)),
        };
        let redactor = Rc::new(runtime_secret_redactor(self.values, &profile));
        *self.material_state_cache.borrow_mut() = Some((profile.clone(), redactor.clone()));
        (profile, redactor)
    }

    fn contract_context(&self, schema: NodeId) -> Option<Arc<ContractCheckContext>> {
        if let Some(context) = self.contract_context_cache.borrow().get(&schema) {
            return Some(context.clone());
        }
        let rules = self.module.schema_checks.get(&schema)?.clone();
        if rules.is_empty() {
            return None;
        }
        let declared = match self.module.get(schema) {
            Some(Node::SchemaTable { fields, .. }) => Arc::new(fields.keys().cloned().collect()),
            _ => Arc::new(std::collections::HashSet::new()),
        };
        let context = Arc::new(ContractCheckContext { rules, declared });
        self.contract_context_cache
            .borrow_mut()
            .insert(schema, context.clone());
        Some(context)
    }

    /// Identity key of one contract schema node, cached across owners.
    fn contract_identity(&self, schema: NodeId) -> Result<String, &'static str> {
        if let Some(cached) = self.contract_identity_cache.borrow().get(&schema) {
            return cached.clone();
        }
        let contract = crate::ir::Contract { schema, span: None };
        let key = crate::ir::contract_identity_key(self.module, &contract);
        self.contract_identity_cache
            .borrow_mut()
            .insert(schema, key.clone());
        key
    }

    /// Contract field map and closed flag shared per contract schema.
    fn contract_table(&self, schema: NodeId) -> Option<Arc<ContractTableFields>> {
        if let Some(cached) = self.contract_table_cache.borrow().get(&schema) {
            return cached.clone();
        }
        let table = match self.module.get(schema) {
            Some(Node::SchemaTable { fields, closed, .. }) => {
                Some(Arc::new((fields.clone(), *closed)))
            }
            _ => None,
        };
        self.contract_table_cache
            .borrow_mut()
            .insert(schema, table.clone());
        table
    }

    /// Contract list shared per owner schema node.
    fn contract_list(&self, schema: NodeId) -> Arc<Vec<crate::ir::Contract>> {
        if let Some(cached) = self.contract_list_cache.borrow().get(&schema) {
            return cached.clone();
        }
        let list = match self.module.get(schema) {
            Some(Node::SchemaTable { contracts, .. }) => contracts.clone(),
            _ => Vec::new(),
        };
        let shared = Arc::new(list);
        self.contract_list_cache
            .borrow_mut()
            .insert(schema, shared.clone());
        shared
    }

    /// Whether a schema-table path lies in the demanded cone.
    fn contract_path_demanded(&self, path: &str) -> bool {
        match self.demand {
            Closure::All | Closure::Set { .. } => true,
            Closure::Cone { path: cone, .. } => {
                path.is_empty() || crate::eval::demand::path_in_cone(path, cone)
            }
        }
    }

    /// Whether any of a contract's check rules can demand it under a cone.
    fn contract_checks_demand(
        &self,
        contract: &crate::ir::Contract,
        owning_path: &str,
    ) -> Result<bool, EvalError> {
        match self.demand {
            Closure::All | Closure::Set { .. } => Ok(true),
            Closure::Cone { path: cone, .. } => {
                let Some(rules) = self.module.schema_checks.get(&contract.schema) else {
                    return Ok(false);
                };
                for rule in rules {
                    if crate::convert::schema_extract::is_decoded_check_sentinel(rule) {
                        continue;
                    }
                    match crate::eval::demand::contract_check_paths(
                        self.module,
                        rule.expr,
                        owning_path,
                        self.value_paths.as_ref(),
                        &mut self.contract_path_budget.borrow_mut(),
                    )? {
                        Some(paths) if !paths.is_empty() => {
                            if paths
                                .iter()
                                .any(|read| crate::eval::demand::path_in_cone(read, cone))
                            {
                                return Ok(true);
                            }
                        }
                        // Empty or unresolvable footprints always run.
                        _ => return Ok(true),
                    }
                }
                Ok(false)
            }
        }
    }

    /// The single E020 refusal a failed contract identity produces.
    fn contract_identity_refusal(
        &self,
        message: &'static str,
        contract: &crate::ir::Contract,
    ) -> EvalError {
        let span = contract
            .span
            .clone()
            .or_else(|| self.module.node_spans.get(&contract.schema).cloned());
        let file = self.module.node_files.get(&contract.schema).cloned();
        EvalError::ValidationFailed {
            diagnostics: vec![Diagnostic {
                severity: Severity::Error,
                code: "E020".into(),
                message: message.to_string(),
                path: None,
                span,
                repair: None,
                confidence: 1.0,
                file,
            }],
        }
    }

    /// Whether one contract check rule runs under the current demand: its
    /// mapped read paths must intersect the cone (or a path the cone
    /// closure demanded); an empty/unresolvable footprint always runs.
    fn contract_rule_demanded(
        &self,
        rule: &crate::ir::CheckRule,
        owning_path: &str,
    ) -> Result<bool, EvalError> {
        match self.demand {
            Closure::All | Closure::Set { .. } => Ok(true),
            Closure::Cone { path: cone, .. } => {
                match crate::eval::demand::contract_check_paths(
                    self.module,
                    rule.expr,
                    owning_path,
                    self.value_paths.as_ref(),
                    &mut self.contract_path_budget.borrow_mut(),
                )? {
                    None => Ok(true),
                    Some(paths) => Ok(paths.iter().any(|read| {
                        crate::eval::demand::path_in_cone(read, cone)
                            || self.demand.demands_path(read)
                    })),
                }
            }
        }
    }

    /// Whether a dotted path names a schema node when contract fields are
    /// traversed at their projected path (L-P22): the live outer-field
    /// walk does not see a key declared only inside a contract.
    fn contract_schema_has_path(&self, table: NodeId, path: &str) -> bool {
        let mut id = table;
        for segment in path.split('.') {
            let Some(Node::SchemaTable {
                fields, contracts, ..
            }) = self.module.get(id)
            else {
                return false;
            };
            let next = fields.get(segment).copied().or_else(|| {
                contracts
                    .iter()
                    .find_map(|contract| match self.module.get(contract.schema) {
                        Some(Node::SchemaTable {
                            fields: contract_fields,
                            ..
                        }) => contract_fields.get(segment).copied(),
                        _ => None,
                    })
            });
            let Some(next) = next else {
                return false;
            };
            id = next;
        }
        matches!(
            self.module.get(id),
            Some(Node::SchemaField { .. } | Node::SchemaTable { .. } | Node::SchemaArray { .. })
        )
    }

    /// Apply the contracts conjoined on one table, in identity order, as
    /// projections: repairs are disabled, the first failure is the table's
    /// one contract diagnostic, and a failure stops later contracts here.
    fn validate_contracts(
        &mut self,
        schema_id: NodeId,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &mut Vec<PathSeg>,
    ) -> Result<(), EvalError> {
        let contracts = self.contract_list(schema_id);
        if contracts.is_empty() {
            return Ok(());
        }
        let mut ordered: Vec<(String, &crate::ir::Contract)> = Vec::new();
        let nested_projection = self.contract_active;
        let owning_path = render_path(segments);
        let demanded_table = self.contract_path_demanded(&owning_path);
        for contract in contracts.iter() {
            if !demanded_table && !self.contract_checks_demand(contract, &owning_path)? {
                continue;
            }
            let key = match self.contract_identity(contract.schema) {
                Ok(key) => key,
                Err(message) => return Err(self.contract_identity_refusal(message, contract)),
            };
            ordered.push((key, contract));
        }
        ordered.sort_by(|left, right| left.0.cmp(&right.0));
        for (_, contract) in ordered {
            let Some(table) = self.contract_table(contract.schema) else {
                continue;
            };
            let (fields, closed) = table.as_ref();
            let closed = *closed;
            let saved_resilient = self.resilient;
            let saved_fills = std::mem::take(&mut self.fills);
            let saved_renames = std::mem::take(&mut self.renames);
            let saved_coercions = std::mem::take(&mut self.coercions);
            let saved_bugs = std::mem::take(&mut self.schema_bugs);
            if !nested_projection {
                self.resilient = false;
                self.contract_active = true;
                self.contract_failed = false;
            }
            let result =
                self.validate_table(contract.schema, fields, closed, value_id, value, segments);
            let failed = self.contract_failed;
            if !nested_projection {
                self.contract_active = false;
                self.resilient = saved_resilient;
            }
            self.fills = saved_fills;
            self.renames = saved_renames;
            self.coercions = saved_coercions;
            self.schema_bugs = saved_bugs;
            result?;
            if failed {
                return Ok(());
            }
            self.validate_contract_checks(contract, value_id, value, segments)?;
            if self.contract_failed {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Evaluate one contract's check rules against the projected table
    /// value. Bare identifiers are relative to the projection; dotted
    /// reads are root-anchored. The first failing rule is the projection's
    /// single T011.
    fn validate_contract_checks(
        &mut self,
        contract: &crate::ir::Contract,
        value_id: Option<NodeId>,
        value: &Value,
        segments: &[PathSeg],
    ) -> Result<(), EvalError> {
        let Some(context) = self.contract_context(contract.schema) else {
            return Ok(());
        };
        if context.rules.is_empty() {
            return Ok(());
        }
        let path = render_path(segments);
        if !self.contract_path_demanded(&path) && !self.contract_checks_demand(contract, &path)? {
            return Ok(());
        }
        let (profile, redactor) = self.contract_material_state();
        let paths = Arc::clone(&self.value_paths);
        for rule in &context.rules {
            if crate::convert::schema_extract::is_decoded_check_sentinel(rule) {
                continue;
            }
            // Each rule is an independent predicate; a shared DAG is
            // re-walked per rule under its own visit budget.
            let mut visited = 0u64;
            if let Some(end) = self.deadline {
                if std::time::Instant::now() >= end {
                    return Err(EvalError::budget_exceeded(
                        BudgetKind::WallClock,
                        self.wall_limit,
                        self.module,
                        Some(rule.expr),
                    ));
                }
            }
            if !self.contract_rule_demanded(rule, &path)? {
                continue;
            }
            self.account
                .charge(self.module, Some(rule.expr), rule.source.len() as u64)?;
            let scope = CheckScope {
                value,
                declared: context.declared.as_ref(),
            };
            let cx = CheckEval {
                module: self.module,
                paths: paths.as_ref(),
                binding_targets: &self.binding_targets,
                dp_bounds: self.dp_bounds,
                match_plans: self.match_plans,
                match_arm_depth: 0,
                result: self.root.as_ref(),
                scope: Some(&scope),
                env: self.env,
                env_reads: self.env_reads,
                fallback: None,
                profile: profile.as_ref(),
                redactor: redactor.as_ref(),
                deadline: self.deadline,
                wall_limit: self.wall_limit,
            };
            let mut warnings = Vec::new();
            let outcome =
                check_value_inner(&cx, &mut visited, self.account, rule.expr, 0, &mut warnings)?;
            append_predicate_warnings(&mut self.diagnostics, warnings);
            if matches!(outcome, Some(Value::Bool(true))) {
                continue;
            }
            let shown_name = profile
                .redact_authored_text(&rule.name)
                .unwrap_or_else(|| rule.name.clone());
            let shown_name = redactor
                .redact_every_occurrence(&shown_name)
                .unwrap_or(shown_name);
            let message = match &outcome {
                        Some(Value::Bool(false)) => format!("check '{shown_name}' failed"),
                        Some(other) => format!(
                            "check '{shown_name}' must evaluate to a boolean, got {}",
                            value_kind_name(other)
                        ),
                        None => format!(
                            "check '{shown_name}' could not be evaluated (an operand is missing, material, or not comparable)"
                        ),
                    };
            let already_active = self.contract_active;
            if !already_active {
                self.contract_active = true;
                self.contract_failed = false;
            }
            self.push(
                "T009",
                message,
                &path,
                // T011 SPAN ruling: the failing projected path's value node
                // when it exists, else the contract schema node. The rule's
                // own span points inside the contract declaration (or an
                // include file), which is not where the value failed.
                self.spans(value_id, contract.schema),
            );
            let failed = self.contract_failed;
            if !already_active {
                self.contract_active = false;
            }
            if failed {
                return Ok(());
            }
        }
        Ok(())
    }
}

/// The detail half of a schema violation message: T011 copies what the
/// underlying T002/T003/T004 would have said at the projected path.
fn contract_detail(message: &str) -> String {
    if let Some(rest) = message.strip_prefix("schema violation at '") {
        if let Some(index) = rest.find("': ") {
            return rest[index + 3..].to_string();
        }
    }
    message.to_string()
}

/// A schema path with one field name appended.
fn join_schema_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

/// Severity + repair + confidence for repair-carrying diagnostics.
struct DiagMeta {
    severity: Severity,
    repair: Option<Repair>,
    confidence: f64,
}

/// Root-level violations would render as `at ''`; name the root instead.
fn display_path(path: &str) -> &str {
    if path.is_empty() {
        "<root>"
    } else {
        path
    }
}

/// Look up a dotted annotation path in the final tree. Keys are
/// identifiers by construction, so splitting is exact. Returns None
/// for removed keys, `let` bindings, and profile-scoped paths (the
/// caller falls back to the annotated node's value).
fn lookup_result_path<'v>(result: &'v Value, path: &str) -> Option<&'v Value> {
    let mut cursor = result;
    for segment in path.split('.') {
        let (key, indices) = match segment.find('[') {
            Some(bracket) => (&segment[..bracket], &segment[bracket..]),
            None => (segment, ""),
        };
        cursor = match cursor {
            Value::Table(map) => map.get(key)?,
            _ => return None,
        };
        let mut rest = indices;
        while let Some(start) = rest.find('[') {
            let end = rest.find(']')?;
            let index: usize = rest[start + 1..end].parse().ok()?;
            cursor = match cursor {
                Value::Array(items) => items.get(index)?,
                _ => return None,
            };
            rest = &rest[end + 1..];
        }
    }
    Some(cursor)
}

/// Overwrite `overlay` with final-tree values by walking the arena
/// alongside the result (Table by key, Array by index while lengths
/// line up). Keys absent from the final tree (patched away) lose
/// their whole subtree so predicates cannot read stale descendants;
/// length-changed arrays lose theirs for the same reason (positions
/// no longer correspond). `let` bindings keep their evaluated values
/// (they never transform).
fn overlay_values(
    module: &Module,
    node_id: NodeId,
    value: &Value,
    overlay: &mut HashMap<NodeId, Value>,
) {
    overlay.insert(node_id, value.clone());
    match (module.get(node_id), value) {
        (Some(Node::Table { fields }), Value::Table(map)) => {
            for (key, child_id) in fields {
                match map.get(key) {
                    Some(child_value) => overlay_values(module, *child_id, child_value, overlay),
                    None => {
                        remove_subtree(module, *child_id, overlay);
                    }
                }
            }
        }
        (Some(Node::Array { elements }), Value::Array(values))
            if elements.len() == values.len() =>
        {
            for (child_id, child_value) in elements.iter().zip(values.iter()) {
                overlay_values(module, *child_id, child_value, overlay);
            }
        }
        (Some(Node::Array { .. }), Value::Array(_)) => {
            remove_subtree(module, node_id, overlay);
            overlay.insert(node_id, value.clone());
        }
        _ => {}
    }
}

/// Remove a node and every composite descendant from the overlay, so
/// no predicate can observe pre-transform values through a removed
/// (or reshaped) subtree. Expression nodes hold no independent state
/// beyond their children, so Table/Array descent suffices.
fn remove_subtree(module: &Module, node_id: NodeId, overlay: &mut HashMap<NodeId, Value>) {
    overlay.remove(&node_id);
    match module.get(node_id) {
        Some(Node::Table { fields }) => {
            for child_id in fields.values() {
                remove_subtree(module, *child_id, overlay);
            }
        }
        Some(Node::Array { elements }) => {
            for child_id in elements {
                remove_subtree(module, *child_id, overlay);
            }
        }
        _ => {}
    }
}

/// Evaluation context for one annotation predicate: the module, the
/// post-transform overlay, the material profile (built only when a predicate
/// merges tables), and the engine's resolved merge limits.
struct PredicateCtx<'a> {
    module: &'a Module,
    overlay: &'a HashMap<NodeId, Value>,
    base: &'a HashMap<NodeId, Value>,
    profile: Option<&'a crate::secret::SecretProfile>,
    paths: Option<&'a HashMap<NodeId, String>>,
    limits: &'a crate::unify::MergeLimits,
    /// The resolved per-value ceiling, enforced on a predicate union the
    /// static DP bounds cannot see (its operands are post-transform values).
    max_value_size: u64,
    /// Per-node static DP bounds; a union charges only its growth beyond the
    /// bound the seed already counted, exactly as the walk does.
    dp_bounds: &'a [u64],
    /// The one static Match plan set, shared with the runtime walk.
    match_plans: &'a crate::match_check::MatchPlans,
    /// Shared evaluation deadline for deep predicate walks.
    deadline: Option<std::time::Instant>,
    wall_limit: u64,
}

/// Evaluate a constraint predicate against the post-transform overlay
/// (spec/annotations.md §3). Literals evaluate directly; references read the
/// overlay (final values); operators reuse the main evaluator's pure
/// functions. Anything exotic (interpolation, tables, secrets-as-values)
/// falls back to its graph result via the overlay entry, which the walk above
/// already finalized.
struct PredicateEvalState {
    visited: u64,
    depth: usize,
}

/// Parsed predicates already stop at the parser's expression limit of 64.
/// Host-built annotation graphs get the same depth ceiling, plus a shared
/// visit budget, so a deep or cyclic chain fails closed as unevaluable
/// instead of exhausting the host thread stack.
const MAX_PREDICATE_DEPTH: usize = 64;
const MAX_PREDICATE_VISITS: u64 = 1_000_000;

fn predicate_value(
    ctx: &PredicateCtx<'_>,
    expr: NodeId,
    account: &mut Accountant,
    conflicts: &mut Vec<Diagnostic>,
) -> Result<Option<Value>, EvalError> {
    let mut state = PredicateEvalState {
        visited: 0,
        depth: 0,
    };
    predicate_value_at(ctx, expr, account, conflicts, &mut state)
}

fn predicate_value_at(
    ctx: &PredicateCtx<'_>,
    expr: NodeId,
    account: &mut Accountant,
    conflicts: &mut Vec<Diagnostic>,
    state: &mut PredicateEvalState,
) -> Result<Option<Value>, EvalError> {
    if state.depth > MAX_PREDICATE_DEPTH {
        return Ok(None);
    }
    state.visited = state.visited.saturating_add(1);
    if state.visited > MAX_PREDICATE_VISITS {
        return Ok(None);
    }
    if state.visited.is_multiple_of(256) {
        if let Some(end) = ctx.deadline {
            if std::time::Instant::now() >= end {
                return Err(EvalError::budget_exceeded(
                    BudgetKind::WallClock,
                    ctx.wall_limit,
                    ctx.module,
                    Some(expr),
                ));
            }
        }
    }
    if let Some(Node::Match { path, arms, .. }) = ctx.module.get(expr) {
        let profile = ctx
            .profile
            .expect("Match in an annotation predicate forces a material profile");
        // Charge the authored join before building it, exactly as the
        // check-predicate adapter does.
        let path_bytes = path
            .iter()
            .map(String::len)
            .fold(0usize, |acc, len| acc.saturating_add(len))
            .saturating_add(path.len().saturating_sub(1));
        account.charge(ctx.module, Some(expr), path_bytes as u64)?;
        let authored = path.join(".");
        let plan = crate::match_check::plan_for(ctx.match_plans, expr);
        let terminal_value = plan.map(|plan| plan.terminal_value).or_else(|| {
            ctx.module.root.and_then(|root| {
                crate::match_check::resolve_terminal_ids_public(
                    ctx.module,
                    root,
                    ctx.module.schema,
                    path,
                )
                .map(|(value_id, _)| value_id)
            })
        });
        let scrutinee = terminal_value
            .and_then(|value_id| ctx.overlay.get(&value_id))
            .or_else(|| terminal_value.and_then(|value_id| ctx.base.get(&value_id)));
        let scrutinee_secret = crate::match_check::scrutinee_is_secret(
            profile,
            ctx.module,
            plan,
            ctx.module.root,
            ctx.module.schema,
            path,
            &authored,
            scrutinee,
        );
        let eval_ctx = crate::match_check::MatchEvalContext {
            match_id: expr,
            authored_path: &authored,
            span: ctx.module.node_spans.get(&expr).cloned(),
            file: ctx.module.node_files.get(&expr).cloned(),
            scrutinee_secret,
            predicate_scope: true,
        };
        let mut warnings = Vec::new();
        let selected = crate::match_check::evaluate_match_selection(
            &eval_ctx,
            scrutinee,
            arms,
            profile,
            account,
            |body, account| {
                state.depth += 1;
                let value = predicate_value_at(ctx, body, account, &mut warnings, state);
                state.depth -= 1;
                let value = value?;
                if let Some(value) = value.as_ref() {
                    let bytes = measure_value(value);
                    account.charge_scoped(ctx.module, Some(body), bytes, 1)?;
                }
                Ok(value.map(std::borrow::Cow::Owned))
            },
        )?;
        append_predicate_warnings(conflicts, warnings);
        let Some(selected) = selected else {
            return Ok(None);
        };
        let selected_body = match scrutinee {
            Some(Value::String(text)) => {
                crate::match_check::selected_arm_index(ctx.match_plans.get(&expr), arms, text)
                    .and_then(|index| arms.get(index))
                    .map(|arm| arm.body)
                    .unwrap_or(expr)
            }
            _ => expr,
        };
        let actual = measure_value(selected.as_ref());
        let bound = ctx
            .dp_bounds
            .get(selected_body.0 as usize)
            .copied()
            .unwrap_or(1);
        let mut charge = crate::match_check::CloneCharge {
            module: ctx.module,
            account,
            actual,
            dp_bound: bound,
            report: actual.saturating_sub(bound),
            taint_probe: false,
            clone_node: expr,
        };
        let charged = match selected {
            std::borrow::Cow::Borrowed(value) => {
                crate::match_check::clone_ref_with_charge(&mut charge, value)?
            }
            std::borrow::Cow::Owned(value) => {
                crate::match_check::clone_value_with_charge(charge, value)?
            }
        };
        // Match itself is not the provenance boundary: the selected arm
        // is. Redact through that body's node/path identity so a material
        // arm cannot become an equality oracle, while an unselected arm
        // stays out of the result.
        let redacted =
            crate::eval::redact_operand(ctx.module, &charged, selected_body, profile, ctx.paths)
                .value;
        return Ok(Some(redacted));
    }
    match ctx.module.get(expr) {
        Some(Node::Literal(v)) => Ok(Some(v.clone())),
        Some(Node::Ref(target)) => match ctx.overlay.get(target) {
            Some(value) => {
                let actual = measure_value(value);
                let bound = ctx.dp_bounds.get(target.0 as usize).copied().unwrap_or(1);
                let mut charge = crate::match_check::CloneCharge {
                    module: ctx.module,
                    account: &mut *account,
                    actual,
                    dp_bound: bound,
                    report: actual.saturating_sub(bound),
                    taint_probe: false,
                    clone_node: expr,
                };
                Ok(Some(crate::match_check::clone_ref_with_charge(
                    &mut charge,
                    value,
                )?))
            }
            None => Ok(None),
        },
        Some(Node::Ident(name)) => {
            let resolved = ctx
                .module
                .bindings
                .get(name)
                .and_then(|target| ctx.overlay.get(target).map(|value| (*target, value)));
            match resolved {
                Some((target, value)) => {
                    let actual = measure_value(value);
                    let bound = ctx.dp_bounds.get(target.0 as usize).copied().unwrap_or(1);
                    let mut charge = crate::match_check::CloneCharge {
                        module: ctx.module,
                        account: &mut *account,
                        actual,
                        dp_bound: bound,
                        report: actual.saturating_sub(bound),
                        taint_probe: false,
                        clone_node: expr,
                    };
                    Ok(Some(crate::match_check::clone_ref_with_charge(
                        &mut charge,
                        value,
                    )?))
                }
                None => Ok(None),
            }
        }
        Some(Node::Binary { op, lhs, rhs }) => {
            state.depth += 1;
            let left = predicate_value_at(ctx, *lhs, account, conflicts, state);
            state.depth -= 1;
            let Some(left) = left? else {
                return Ok(None);
            };
            state.depth += 1;
            let right = predicate_value_at(ctx, *rhs, account, conflicts, state);
            state.depth -= 1;
            let Some(right) = right? else {
                return Ok(None);
            };
            // `+` on two tables is the L-P09 merge, not arithmetic: the
            // predicate re-evaluator shares the main walk's semantics, or a
            // false `==` against a union is silently skipped (L-P12 review).
            // Material is redacted for the comparison, the union's size is
            // charged like any other materialisation, and a merge-budget trip
            // is fatal exactly as it is in the walk.
            if *op == crate::ir::BinOp::Add {
                if let (Value::Table(_), Value::Table(_)) = (&left, &right) {
                    let (redacted_left, redacted_right) = match ctx.profile {
                        Some(profile) => (
                            crate::eval::redact_operand(
                                ctx.module, &left, *lhs, profile, ctx.paths,
                            )
                            .value,
                            crate::eval::redact_operand(
                                ctx.module, &right, *rhs, profile, ctx.paths,
                            )
                            .value,
                        ),
                        None => (left, right),
                    };
                    let source = crate::unify::MergeSource::new(
                        crate::unify::MergePriority::Local,
                        None,
                        0,
                        "",
                    );
                    let mut provenance = crate::unify::MergeProvenance::new();
                    let (merged, conflict) = crate::unify::unify_resilient_with_limits(
                        &redacted_left,
                        &source,
                        &redacted_right,
                        &source,
                        "",
                        &mut provenance,
                        ctx.limits,
                    )
                    .map_err(|budget| crate::eval::merge_budget_error(ctx.module, expr, budget))?;
                    // A conflict created by a patch exists only here; the
                    // walk never saw it. Report it like any table-`+`
                    // conflict (deduplicated against a walk-emitted one).
                    if let Some(conflict) = conflict {
                        conflicts.push(crate::eval::merge_conflict_diagnostic(
                            ctx.module, expr, conflict,
                        ));
                    }
                    let size = measure_value(&merged);
                    if ctx.max_value_size != 0 && size > ctx.max_value_size {
                        return Err(EvalError::budget_exceeded(
                            BudgetKind::ValueSize,
                            ctx.max_value_size,
                            ctx.module,
                            Some(expr),
                        ));
                    }
                    // Charge the union's growth over the expression's static
                    // bound: the DP seed already counted that bound.
                    let bound = ctx.dp_bounds.get(expr.0 as usize).copied().unwrap_or(1);
                    account.charge(ctx.module, Some(expr), size.saturating_sub(bound))?;
                    return Ok(Some(merged));
                }
            }
            if matches!(*op, crate::ir::BinOp::Eq | crate::ir::BinOp::Ne) {
                // Same material model as the walk: a constraint over a
                // material operand must not confirm a guessed plaintext
                // copy (SOLID-049 review; spec/secrets.md §2).
                if let Some(profile) = ctx.profile {
                    // A comparison inside a secret locator computes the
                    // secret's own text and must still evaluate.
                    if !profile.node_is_secret(expr) {
                        let left_material = crate::eval::redact_operand(
                            ctx.module, &left, *lhs, profile, ctx.paths,
                        )
                        .changed;
                        let right_material = crate::eval::redact_operand(
                            ctx.module, &right, *rhs, profile, ctx.paths,
                        )
                        .changed;
                        if left_material || right_material {
                            return Ok(Some(Value::Bool(matches!(*op, crate::ir::BinOp::Ne))));
                        }
                    }
                }
            }
            Ok(eval_binary(*op, &left, &right).ok())
        }
        Some(Node::Unary { op, expr }) => {
            state.depth += 1;
            let value = predicate_value_at(ctx, *expr, account, conflicts, state);
            state.depth -= 1;
            let Some(value) = value? else {
                return Ok(None);
            };
            Ok(eval_unary(*op, &value).ok())
        }
        // Composite or opaque nodes: their overlay entry already holds
        // the finalized value (walked above for reachable nodes).
        _ => Ok(ctx
            .overlay
            .get(&expr)
            .cloned()
            .or_else(|| ctx.base.get(&expr).cloned())),
    }
}

/// True when a Match occurs inside this annotation predicate. A Match
/// needs the material profile even with no merge/comparison, because its
/// runtime secret guard uses the same scoped profile.
fn subtree_has_match(module: &Module, root: NodeId) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match module.get(id) {
            Some(Node::Match { .. }) => return true,
            Some(Node::Ref(_)) => {}
            Some(node) => stack.extend(crate::secret::node_children(node)),
            None => {}
        }
    }
    false
}

/// True when `root` reaches an `Add` by value. A `Ref` target is not
/// followed: it names a shared document value whose own merge already ran.
fn subtree_needs_material_profile(module: &Module, root: NodeId) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match module.get(id) {
            Some(Node::Binary {
                op: crate::ir::BinOp::Add | crate::ir::BinOp::Eq | crate::ir::BinOp::Ne,
                ..
            }) => return true,
            Some(Node::Ref(_)) => {}
            Some(node) => stack.extend(crate::secret::node_children(node)),
            None => {}
        }
    }
    false
}

/// Render a constraint source for T006: secret-bearing predicates
/// render generic so no locator or literal can leak; every source
/// truncates to 120 characters total. A predicate counts as
/// secret-bearing when a `Secret` node is reachable — following
/// references and `let` bindings, so indirection cannot smuggle
/// secret material into a message either.
fn render_source(module: &Module, source: &str, expr: NodeId) -> String {
    if subtree_has_secret(module, expr) {
        return "constraint".to_string();
    }
    // Redaction runs before truncation at the call site, so a secret
    // straddling the limit cannot leak its prefix.
    source.to_string()
}

/// True when a `Secret` node is reachable from `expr`, following
/// references and `let` bindings as well as composite children
/// (cycle-free DAG walk with a visited set for determinism).
fn subtree_has_secret(module: &Module, expr: NodeId) -> bool {
    let mut stack = vec![expr];
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match module.get(id) {
            None => {}
            Some(Node::Secret { .. }) => return true,
            Some(Node::Ref(target)) => stack.push(*target),
            Some(Node::Ident(name)) => {
                if let Some(target) = module.bindings.get(name) {
                    stack.push(*target);
                }
            }
            Some(Node::Binary { lhs, rhs, .. }) => stack.extend([*lhs, *rhs]),
            Some(Node::Unary { expr, .. }) => stack.push(*expr),
            Some(Node::Array { elements }) => stack.extend(elements.iter().copied()),
            Some(Node::Table { fields }) => stack.extend(fields.values().copied()),
            Some(Node::Interpolate { parts }) => {
                for part in parts {
                    if let crate::ir::InterpPart::Expr(e) = part {
                        stack.push(*e);
                    }
                }
            }
            Some(Node::Semantic { inner, .. }) => stack.push(*inner),
            Some(Node::Match {
                scrutinee, arms, ..
            }) => {
                stack.push(*scrutinee);
                stack.extend(arms.iter().map(|arm| arm.body));
            }
            Some(Node::Env {
                default: Some(def), ..
            }) => stack.push(*def),
            Some(Node::ContentAddressed { media_type, data }) => {
                stack.push(*media_type);
                stack.push(*data);
            }
            _ => {}
        }
    }
    false
}

/// Runtime material for T006: authored literals inside secret locators
/// plus the evaluated text of every structurally sensitive node (an
/// environment lookup is not visible in the module, so its value must
/// come from the walk).
pub(crate) fn runtime_secret_redactor(
    values: &HashMap<NodeId, Value>,
    profile: &crate::secret::SecretProfile,
) -> crate::secret::SecretRedactor {
    let mut redactor = profile.literals().clone();
    for (id, value) in values {
        if profile.node_is_secret(*id) {
            if let Value::String(text) = value {
                redactor.insert(text.clone());
            }
        }
    }
    redactor
}

/// The material profile every post-transform comparison uses: the
/// structural analysis, the engine's environment, the evaluated text of
/// each material env read (a lazy host fallback is not in the snapshot),
/// and the runtime secret text. One helper so predicates and checks share
/// the walk's classification — a literal copying a material value must be
/// incomparable wherever it is compared (L-P12 review).
pub(crate) fn post_transform_profile(
    module: &Module,
    override_profile: Option<&str>,
    env: &HashMap<String, String>,
    values: &HashMap<NodeId, Value>,
    fallback_present: bool,
) -> crate::secret::SecretProfile {
    post_transform_profile_with_seeds(
        module,
        override_profile,
        env,
        values,
        fallback_present,
        None,
    )
}

/// Seed-aware post-transform profile. When the walk supplied its runtime
/// seed channel, the analysis module is rebuilt with each Match replaced
/// by the arm actually selected; the ordinary structural walk then sees
/// the selected value at the result path, without any edge from an
/// unselected arm. `post_transform_profile` keeps the original-module
/// form for callers that only have the static analysis.
pub(crate) fn post_transform_profile_with_seeds(
    module: &Module,
    override_profile: Option<&str>,
    env: &HashMap<String, String>,
    values: &HashMap<NodeId, Value>,
    fallback_present: bool,
    seeds: Option<&crate::secret::SecretRedactor>,
) -> crate::secret::SecretProfile {
    let selections = seeds
        .map(|seeds| seeds.sorted_match_selections())
        .unwrap_or_default();
    let selected_module = crate::secret::module_with_match_selections(module, &selections);
    let module = selected_module.as_ref().unwrap_or(module);
    let mut profile = crate::secret::SecretProfile::analyze_with_profile(module, override_profile);
    profile.absorb_environment(env);
    // Each material env read contributes the text evaluation actually
    // produced for that node (host value or authored default). Absorbing
    // per read, not per name, keeps two reads with different defaults
    // from being conflated (round-18 review).
    for (index, node) in module.arena.iter().enumerate() {
        if let Node::Env { name, .. } = node {
            let key = crate::eval::canonical_env_name(name);
            if profile.env_is_material(&key) {
                if let Some(Value::String(text)) = values.get(&NodeId(index as u32)) {
                    profile.absorb_value_text(text);
                }
            }
        }
    }
    // Fold text with the walk's per-node values: an environment read folds
    // to the value evaluation produced for that node. Authored defaults do
    // not enter the name-level snapshot; a pinned host answer (hit or
    // refusal) does, so the fold can resolve a fallback miss the walk
    // already observed (round-19 review).
    let pins = crate::eval::env_pins_cloned().unwrap_or_default();
    profile.absorb_static_text_from_values(module, env, values, &pins, fallback_present);
    let seeds = runtime_secret_redactor(values, &profile);
    profile.absorb_secrets(&seeds);
    profile
}

/// Render an actual value for T006 (spec/annotations.md §6): secrets
/// as `secret`, strings debug-quoted and material-redacted, scalars
/// plain, containers by kind — truncated to 120 characters. Secret
/// material can never reach a message through here.
fn render_constrained(
    value: &Value,
    redactor: &crate::secret::SecretRedactor,
    profile: &crate::secret::SecretProfile,
) -> String {
    let text = match value {
        Value::Secret(_) => "secret".to_string(),
        // A whole value identical to a material value is a copy, at any
        // length.
        Value::String(s) if profile.is_material_text(s) => {
            format!("{:?}", crate::secret::MARKER)
        }
        Value::String(s) => match redactor.redact_text(s) {
            Some(redacted) => format!("{redacted:?}"),
            None => format!("{s:?}"),
        },
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        Value::DurationMs(ms) => format!("{ms}ms"),
        Value::Instant(epoch) => crate::types::format_instant_rfc3339(*epoch),
        Value::Quantity(n, unit) => unit.format_amount(*n),
        Value::Array(_) => "array".to_string(),
        Value::Table(_) => "table".to_string(),
        // Identity only: hashes are metadata, never secret material.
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
    };
    truncate_120(&text)
}

/// Truncate rendered diagnostic text to 120 characters total
/// (119 content characters plus the ellipsis marker).
fn truncate_120(text: &str) -> String {
    const LIMIT: usize = 120;
    if text.chars().count() > LIMIT {
        format!("{}…", text.chars().take(LIMIT - 1).collect::<String>())
    } else {
        text.to_string()
    }
}

/// One branch's first failure for a disjunction message: the diagnostic
/// text without its path prefix, trimmed and capped at 120 characters.
fn branch_reason(message: &str) -> String {
    let text = message
        .split_once(": ")
        .map(|(_, rest)| rest)
        .unwrap_or(message)
        .trim();
    truncate_120(text)
}

/// Presence-plus-enablement test for `requires` targets
/// (spec/schema-extensions.md section 4): walk dotted segments through
/// nested tables, then apply truthiness. Present-but-disabled
/// (`false`, `""`, `0`, empty table/array, null) does not trigger;
/// a provided secret always counts as enabled.
pub(crate) fn table_has(table: &indexmap::IndexMap<String, Value>, dotted: &str) -> bool {
    table_lookup(table, dotted).is_some_and(value_enabled)
}

/// The value at a dotted path, including `null`. Presence is distinct
/// from enablement: a present-but-disabled sibling spelling is still the
/// authoritative `requires` trigger, so the root fallback applies only
/// when this returns `None` (spec/schema-extensions.md §4).
fn table_lookup<'v>(
    table: &'v indexmap::IndexMap<String, Value>,
    dotted: &str,
) -> Option<&'v Value> {
    let mut current = table;
    let mut parts = dotted.split('.');
    let mut last = parts.next()?;
    for part in parts {
        match current.get(last) {
            Some(Value::Table(nested)) => {
                current = nested;
                last = part;
            }
            _ => return None,
        }
    }
    current.get(last)
}

/// The `requires` enablement rule: `true`, non-empty, non-zero, a
/// provided secret, or a present blob; `false`, `""`, `0`, `null`, and
/// empty composites do not trigger.
fn value_enabled(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Int(n) => *n != 0,
        Value::Float(f) => *f != 0.0,
        Value::DurationMs(ms) => *ms != 0,
        Value::Instant(epoch) => crate::types::instant_in_window(*epoch),
        Value::Quantity(v, _) => *v != 0.0,
        Value::Array(items) => !items.is_empty(),
        Value::Table(fields) => !fields.is_empty(),
        Value::Secret(_) => true,
        // A present blob always counts as enabled (identity present).
        Value::Blob { .. } => true,
    }
}

/// Render structured walk segments in patch-path format (`a.b[0].c`),
/// the same shape everywhere: messages, diagnostic paths, and fills.
pub(crate) fn render_path(segments: &[PathSeg]) -> String {
    let mut out = String::new();
    for segment in segments {
        match segment {
            PathSeg::Key(key) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(key);
            }
            PathSeg::Index(i) => {
                out.push_str(&format!("[{i}]"));
            }
        }
    }
    out
}

/// Read a value at a structured path (the immutable twin of
/// `insert_at` below): used to revalidate renamed and coerced
/// subtrees after resilient repairs move them.
fn value_at<'v>(result: &'v Value, segments: &[PathSeg]) -> Option<&'v Value> {
    let mut cursor = result;
    for segment in segments {
        match (segment, cursor) {
            (PathSeg::Key(key), Value::Table(map)) => cursor = map.get(key)?,
            (PathSeg::Index(i), Value::Array(elements)) => cursor = elements.get(*i)?,
            _ => return None,
        }
    }
    Some(cursor)
}

/// Mutable twin of `value_at`: navigates to a parent container so
/// resilient renames can move keys within it.
fn value_at_mut<'v>(result: &'v mut Value, segments: &[PathSeg]) -> Option<&'v mut Value> {
    let mut cursor = result;
    for segment in segments {
        match (segment, cursor) {
            (PathSeg::Key(key), Value::Table(map)) => cursor = map.get_mut(key)?,
            (PathSeg::Index(i), Value::Array(elements)) => cursor = elements.get_mut(*i)?,
            _ => return None,
        }
    }
    Some(cursor)
}

/// Insert a filled default at a structured path, descending tables by
/// key and arrays by index. Only existing containers are traversed:
/// the walk verified every parent, so a miss is defensive (patches
/// share no guarantees). The final segment is always a table key —
/// array slots are positional, never "missing" — anything else fails.
fn insert_at(result: &mut Value, segments: &[PathSeg], value: Value) -> bool {
    let Some((first, rest)) = segments.split_first() else {
        return false;
    };
    if rest.is_empty() {
        if let (PathSeg::Key(key), Value::Table(map)) = (first, result) {
            map.insert(key.clone(), value);
            return true;
        }
        return false;
    }
    match (first, result) {
        (PathSeg::Key(key), Value::Table(map)) => match map.get_mut(key) {
            Some(next) => insert_at(next, rest, value),
            None => false,
        },
        (PathSeg::Index(i), Value::Array(elements)) => match elements.get_mut(*i) {
            Some(next) => insert_at(next, rest, value),
            None => false,
        },
        _ => false,
    }
}

/// The type side of T002 acceptance (spec/validation.md §3). `Int`
/// widens to `Float`; every other pair is exact. Bytes arrive as
/// integers (evaluation erases byte-ness); non-string Enums fail here
/// while wrong-member strings fail as T003.
pub(crate) fn type_accepts(typ: &ActiveType, value: &Value) -> bool {
    use ActiveType::*;
    use Value::Table as Tab;
    matches!(
        (typ, value),
        (Null, Value::Null)
            | (Bool, Value::Bool(_))
            | (Int, Value::Int(_))
            | (Float, Value::Float(_))
            | (Float, Value::Int(_))
            | (String, Value::String(_))
            | (Duration, Value::DurationMs(_))
            | (Instant, Value::Instant(_))
            | (Bytes, Value::Int(_))
            | (Secret, Value::Secret(_))
            | (Blob, Value::Blob { .. })
            | (Any, _)
            | (Table { .. }, Tab(_))
            | (Enum(_), Value::String(_))
    )
}

#[cfg(test)]
mod round17_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn ref_arm_predicate_samples_deadline_between_arms() {
        let mut module = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => true } } }\nstate = \"idle\"\n",
            "validate-ref-arm-deadline",
        )
        .expect("parse");
        let match_node = module
            .arena
            .iter()
            .enumerate()
            .find_map(|(index, node)| {
                matches!(node, crate::ir::Node::Match { .. })
                    .then_some(crate::ir::NodeId(index as u32))
            })
            .expect("match node");
        let target = module.add_node(crate::ir::Node::Literal(Value::Bool(true)));
        let body = module.add_node(crate::ir::Node::Ref(target));
        module.bindings.insert("target".to_string(), target);
        for index in 0..5_000 {
            let bound = module.add_node(crate::ir::Node::Literal(Value::Bool(true)));
            module.bindings.insert(format!("binding{index:05}"), bound);
        }
        if let Some(crate::ir::Node::Match { arms, .. }) = module.get_mut(match_node) {
            *arms = (0..5_000)
                .map(|_| crate::ir::MatchArm {
                    member: Some("idle".to_string()),
                    body,
                    span: None,
                })
                .collect();
        }
        let paths = module.value_paths();
        let mut account = crate::eval::Accountant::new_for_tests();
        let binding_targets =
            binding_target_set(&module, None, 0, &mut account).expect("binding target set");
        let profile = crate::secret::SecretProfile::analyze(&module);
        let values = HashMap::new();
        let redactor = runtime_secret_redactor(&values, &profile);
        let result_value = Value::Table(indexmap::IndexMap::from_iter([(
            "state".to_string(),
            Value::String("idle".to_string()),
        )]));
        let env = HashMap::new();
        let match_plans = crate::match_check::MatchPlans::new();
        let cx = CheckEval {
            module: &module,
            paths: &paths,
            binding_targets: &binding_targets,
            dp_bounds: &[],
            match_plans: &match_plans,
            match_arm_depth: 0,
            result: &result_value,
            scope: None,
            env: &env,
            env_reads: None,
            fallback: None,
            profile: &profile,
            redactor: &redactor,
            deadline: Some(std::time::Instant::now()),
            wall_limit: 1,
        };
        let mut visited = 0u64;
        let mut warnings = Vec::new();
        let error = check_value_inner(
            &cx,
            &mut visited,
            &mut account,
            match_node,
            0,
            &mut warnings,
        )
        .expect_err("expired deadline must stop Ref arms at the visit sample");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn contract_path_budget_aggregates_across_owners() {
        let mut module = crate::parse(
            "schema = { state = Enum(\"idle\"), check { c = true } }\nstate = \"idle\"\n",
            "contract-path-budget",
        )
        .expect("parse");
        let template = module
            .schema_checks
            .values()
            .next()
            .and_then(|rules| rules.first())
            .cloned()
            .expect("template check rule");
        let schema_root = module.schema.expect("schema");
        let bool_field = module.add_node(crate::ir::Node::SchemaField {
            field: crate::ir::SchemaField::bare(ActiveType::Bool, None),
        });
        let contract_schema = module.add_node(crate::ir::Node::SchemaTable {
            fields: indexmap::IndexMap::from_iter([("tls".to_string(), bool_field)]),
            closed: false,
            meta: Default::default(),
            contracts: Vec::new(),
        });
        let seed_schema = module.add_node(crate::ir::Node::SchemaTable {
            fields: indexmap::IndexMap::from_iter([("tls".to_string(), bool_field)]),
            closed: false,
            meta: Default::default(),
            contracts: Vec::new(),
        });
        let owner_schema = module.add_node(crate::ir::Node::SchemaTable {
            fields: indexmap::IndexMap::from_iter([("tls".to_string(), bool_field)]),
            closed: false,
            meta: Default::default(),
            contracts: vec![crate::ir::Contract {
                schema: contract_schema,
                span: None,
            }],
        });
        let dag_leaf = module.add_node(crate::ir::Node::Literal(Value::Bool(true)));
        let mut dag_expr = dag_leaf;
        for _ in 0..12_000 {
            dag_expr = module.add_node(crate::ir::Node::Binary {
                op: crate::ir::BinOp::Eq,
                lhs: dag_expr,
                rhs: dag_leaf,
            });
        }
        let mut rule = template;
        rule.expr = dag_expr;
        module.schema_checks.insert(contract_schema, vec![rule]);
        let true_lit = module.add_node(crate::ir::Node::Literal(Value::Bool(true)));
        let owner_value_node = module.add_node(crate::ir::Node::Table {
            fields: indexmap::IndexMap::from_iter([("tls".to_string(), true_lit)]),
        });
        let root = module.root.expect("root");
        if let Some(crate::ir::Node::SchemaTable { fields, .. }) = module.get_mut(schema_root) {
            fields.insert("seed".to_string(), seed_schema);
            for index in 0..3_000 {
                fields.insert(format!("o{index}"), owner_schema);
            }
        }
        if let Some(crate::ir::Node::Table { fields }) = module.get_mut(root) {
            fields.insert("seed".to_string(), owner_value_node);
            for index in 0..3_000 {
                fields.insert(format!("o{index}"), owner_value_node);
            }
        }
        let owner_table = Value::Table(indexmap::IndexMap::from_iter([(
            "tls".to_string(),
            Value::Bool(true),
        )]));
        let mut result = Value::Table(indexmap::IndexMap::from_iter([(
            "state".to_string(),
            Value::String("idle".to_string()),
        )]));
        if let Value::Table(map) = &mut result {
            map.insert("seed".to_string(), owner_table.clone());
        }
        let mut values = HashMap::new();
        values.insert(root, result.clone());
        values.insert(owner_value_node, owner_table);
        let demand = Closure::Cone {
            path: "seed".to_string(),
            members: vec![true; module.arena.len()],
            count: module.arena.len(),
            paths: Vec::new(),
        };
        let env = HashMap::new();
        let match_plans = crate::match_check::MatchPlans::new();
        let mut account = crate::eval::Accountant::new_for_tests();
        let mut diagnostics = Vec::new();
        let cx = crate::eval::BudgetCx {
            deadline: None,
            wall_limit: 0,
            account: &mut account,
            material: None,
            env: &env,
            seeds: None,
            match_plans: &match_plans,
            dp_bounds: &[],
        };
        let error = crate::Engine::hermetic()
            .validate_schema(
                &module,
                &values,
                &mut result,
                &mut diagnostics,
                cx,
                &demand,
                None,
            )
            .expect_err("shared contract owner fan-out must fail the aggregate path budget");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: BudgetKind::Nodes,
                    limit: 32_000_000,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn binding_target_set_observes_expired_deadline() {
        let mut module = crate::parse(
            "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
            "binding-target-deadline",
        )
        .expect("parse");
        let target = module.add_node(crate::ir::Node::Literal(Value::Bool(true)));
        module.bindings.insert("b".repeat(2_000), target);
        let mut account = crate::eval::Accountant::new_for_tests();
        let error = binding_target_set(&module, Some(std::time::Instant::now()), 1, &mut account)
            .expect_err("expired deadline must fail the binding target map");
        assert!(
            matches!(
                error,
                EvalError::BudgetExceeded {
                    kind: BudgetKind::WallClock,
                    ..
                }
            ),
            "{error:?}"
        );
    }
}
