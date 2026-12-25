//! Visualizer data exporters (TOOLING §6): taint flow, budget
//! dashboard, schema view, and repair plan. Every emitter returns
//! redacted data only — labels are paths and kinds, values render
//! through the canonical redactor.

use serde_json::{json, Value as JsonValue};
use std::collections::HashSet;

use crate::eval::cost::{cost_model, gas_model, GasModel};
use crate::eval::{ChargeReport, CostClass, CostModel, Demand};
use crate::ir::{Module, Value};
use crate::Budget;

/// Taint flow: secret sources, the containment edges that carry taint,
/// and the paths that would export it (all redacted on emission).
///
/// Structural view only: a copy of a `let`-bound or computed secret has
/// no path taint. Callers that evaluated the document use
/// [`taint_data_with_seeds`] so runtime copies are reported.
pub fn taint_data(module: &Module, value: &Value) -> JsonValue {
    taint_data_with_profile(module, value, None)
}

/// Taint flow with an explicit profile override, so a caller that
/// evaluated under `--profile` gets the matching material set.
///
/// Structural view only; see [`taint_data_with_seeds`] for runtime
/// copies.
pub fn taint_data_with_profile(
    module: &Module,
    value: &Value,
    override_profile: Option<&str>,
) -> JsonValue {
    // A plain value used as a secret locator is material even without
    // a `Value::Secret` marker; the same profile backs inspect/hover.
    let profile = crate::secret::SecretProfile::analyze_with_profile(module, override_profile);
    taint_data_from_profile(module, value, &profile)
}

/// Taint flow seeded with the evaluator's runtime secrets, so a copy of
/// a `let`-bound or computed secret is reported as tainted instead of
/// only the authored paths. `env` is the same snapshot evaluation used
/// (material values seed the redactor); `seeds` comes from
/// `Engine::evaluate_with_seeds`.
pub fn taint_data_with_seeds(
    module: &Module,
    value: &Value,
    override_profile: Option<&str>,
    env: Option<&std::collections::HashMap<String, String>>,
    seeds: Option<&crate::secret::SecretRedactor>,
) -> JsonValue {
    let profile = crate::secret::SecretProfile::with_context(module, override_profile, env, seeds);
    taint_data_from_profile(module, value, &profile)
}

fn taint_data_from_profile(
    module: &Module,
    value: &Value,
    profile: &crate::secret::SecretProfile,
) -> JsonValue {
    let mut nodes: Vec<JsonValue> = Vec::new();
    let mut edges: Vec<JsonValue> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    let mut export_points: Vec<String> = Vec::new();
    let _ = module;
    let mut emitted: HashSet<String> = HashSet::new();
    let mut payload_cache: std::collections::HashMap<[u8; 32], bool> =
        std::collections::HashMap::new();
    walk_taint(value, "", None, &mut |path, node_value, parent| {
        let structural = profile.path_is_secret(path);
        // A copy of a runtime secret is not structurally material; its
        // text gives it away.
        let literal = match node_value {
            Value::String(text) => profile.redact_text(text).is_some(),
            Value::Blob {
                media_type,
                payload,
                ..
            } => {
                let payload_material = payload.as_ref().is_some_and(|bytes| {
                    // Never trust the claimed hash as a cache key: a
                    // host-built value can assign two payloads the same
                    // hash and hide a secret behind a benign scan.
                    let key = crate::convert::payload_scan_key(bytes);
                    if let Some(known) = payload_cache.get(&key) {
                        return *known;
                    }
                    let material = crate::convert::blob_payload_is_material(
                        profile.literals(),
                        profile,
                        Some(bytes),
                    );
                    payload_cache.insert(key, material);
                    material
                });
                profile.blob_identity_is_material(media_type) || payload_material
            }
            _ => false,
        };
        if contains_secret(node_value) || structural || literal {
            let leaf = matches!(node_value, Value::Secret(_))
                || matches!(node_value, Value::Blob { tainted: true, .. })
                || literal
                || (structural && !matches!(node_value, Value::Array(_) | Value::Table(_)));
            // Paths are display text built from authored keys; each key
            // segment is redacted like any other whole-value copy.
            let shown = profile.redact_path(path);
            nodes.push(json!({
                "id": shown,
                "label": if path.is_empty() { "(root)".to_string() } else { shown.clone() },
                "kind": kind_name(node_value),
                "secret": leaf,
            }));
            emitted.insert(path.to_string());
            if leaf {
                sources.push(shown.clone());
                export_points.push(shown.clone());
            }
            // Edges run between emitted nodes only: a transform can
            // materialize `out.a` while `out` itself is harmless.
            if let Some(parent) = parent {
                if emitted.contains(parent) {
                    let from = profile.redact_path(parent);
                    edges.push(json!({"from": from, "to": shown}));
                }
            }
        }
    });
    json!({
        "version": 1,
        "nodes": nodes,
        "edges": edges,
        "sources": sources,
        "export_points": export_points,
    })
}

/// Budget dashboard: every limit, the static usage proxy the evaluator
/// can observe without a second walk, headroom, and the progressive
/// warnings recorded for this run (W013).
///
/// Structural view only: a copy of a runtime secret reports its raw
/// length. Prefer [`budget_data_with_seeds`] when the document was
/// evaluated.
pub fn budget_data(
    module: &Module,
    value: &Value,
    budget: &Budget,
    diagnostics: &[crate::Diagnostic],
) -> JsonValue {
    budget_data_with_profile(module, value, budget, diagnostics, None)
}

/// Budget dashboard. `profile_override` must be the same
/// selector the evaluation used (`Engine::profile_override`), so the
/// reported sizes describe the tree the caller actually received. An
/// embedder that evaluated under an override and then called the
/// unprofiled form would leak material length through `usage.value_size`.
///
/// Structural view only: a copy of a `let`-bound or computed secret
/// reports its raw length. Callers that evaluated the document use
/// [`budget_data_with_seeds`].
pub fn budget_data_with_profile(
    module: &Module,
    value: &Value,
    budget: &Budget,
    diagnostics: &[crate::Diagnostic],
    profile_override: Option<&str>,
) -> JsonValue {
    let profile = crate::secret::SecretProfile::analyze_with_profile(module, profile_override);
    budget_data_with_redactor(
        module,
        value,
        budget,
        diagnostics,
        &profile,
        &Demand::All,
        None,
    )
}

/// The redaction context a dashboard is seeded from: the profile
/// selector and the environment/runtime secrets that produced the tree.
/// Grouped so the demand-aware dashboard form stays within the argument
/// bound.
#[derive(Clone, Copy, Default)]
pub struct SeedContext<'a> {
    pub profile_override: Option<&'a str>,
    pub env: Option<&'a std::collections::HashMap<String, String>>,
    pub seeds: Option<&'a crate::secret::SecretRedactor>,
}

/// Budget dashboard seeded with the environment and runtime secrets
/// that produced the tree, so `usage.value_size` describes the redacted
/// export (a copy of a `let`-bound secret reports marker length).
pub fn budget_data_with_seeds(
    module: &Module,
    value: &Value,
    budget: &Budget,
    diagnostics: &[crate::Diagnostic],
    profile_override: Option<&str>,
    env: Option<&std::collections::HashMap<String, String>>,
    seeds: Option<&crate::secret::SecretRedactor>,
) -> JsonValue {
    budget_data_with_seeds_demand(
        module,
        value,
        budget,
        diagnostics,
        SeedContext {
            profile_override,
            env,
            seeds,
        },
        &Demand::All,
        None,
    )
}

/// Budget dashboard seeded with the environment and runtime secrets, and
/// scoped to a demand (L-P40 §3.2): the `cost_model` object describes the
/// run that produced `value` — the whole document for [`Demand::All`], or
/// a cone for `Cone(P)` — and `charge` reports what that run spent
/// (`§3.4`). The demand and the charge must be the ones the evaluation
/// used, so the report and the charge it explains agree. `charge` is
/// `None` for a structural caller that never ran the accountant, and the
/// dashboard then reports a `null` charge.
///
/// `module` must be the module the run evaluated. A document with an array
/// comprehension is expanded into a clone before the walk (L-P12,
/// spec/budgets.md §1c); [`crate::eval::DemandOutcome::expanded`] carries
/// that clone. Passing the authored shorthand would report node counts and
/// DP units for a tree the run never walked. The formatter, graph, and doc
/// surfaces keep the authored module.
pub fn budget_data_with_seeds_demand(
    module: &Module,
    value: &Value,
    budget: &Budget,
    diagnostics: &[crate::Diagnostic],
    context: SeedContext<'_>,
    demand: &Demand,
    charge: Option<ChargeReport>,
) -> JsonValue {
    let profile = crate::secret::SecretProfile::with_context(
        module,
        context.profile_override,
        context.env,
        context.seeds,
    );
    budget_data_with_redactor(module, value, budget, diagnostics, &profile, demand, charge)
}

fn budget_data_with_redactor(
    module: &Module,
    value: &Value,
    budget: &Budget,
    diagnostics: &[crate::Diagnostic],
    profile: &crate::secret::SecretProfile,
    demand: &Demand,
    charge: Option<ChargeReport>,
) -> JsonValue {
    // LANG-C-015: a zero field means "shipped default" at every consumer,
    // so the report resolves the budget like the receipts and the audit
    // do. A library embedder that hands `viz` a zeroed `Budget` would
    // otherwise read `limits.nodes = 0` and a zero headroom. (The cost
    // model resolves its own budget; this pass resolves because the
    // limits and headroom are computed here.)
    let budget = budget.resolve();
    // `usage.nodes` is the whole-document arena length, not the demanded
    // node count: `limits.nodes` (X001) bounds the arena, so this is the
    // X001 observation and its `headroom` for `All` and any cone alike.
    // The arena is the one the run evaluated (`module` is passed as the
    // comprehension-expanded clone when one exists). The number of nodes
    // the demand materialises is `cost_model.scope_nodes` (L-P40 §3.2).
    let nodes = module.arena.len() as u64;
    let mut keys = 0u64;
    let mut max_array = 0u64;
    let mut depth = 0u64;
    let mut max_value_size = 0u64;
    // One post-order pass: each node's estimated serialized size is
    // computed from its children, so a large document stays O(n)
    // instead of re-serializing every subtree.
    // Sizes describe the redacted export: a material string reports
    // the marker length, not the material's length. One pass budget.
    profile.begin_redaction_pass();
    let total_size = shape_size(
        profile,
        "",
        value,
        1,
        &mut keys,
        &mut max_array,
        &mut depth,
        &mut max_value_size,
    );
    let headroom = |used: u64, limit: u64| {
        // Disabled is the `UNLIMITED` sentinel, matching `charge.limit`
        // and every other surface. A zero field means "shipped default"
        // under `Budget::resolve`, so it is never the disabled signal.
        if Budget::is_unlimited(limit) {
            JsonValue::Null
        } else {
            json!(limit.saturating_sub(used))
        }
    };
    let warnings: Vec<&str> = diagnostics
        .iter()
        .filter(|d| d.code == "W013")
        .map(|d| d.code.as_str())
        .collect();
    // L-P40 §3.2: the cost report for the demand that produced this run.
    let cost = cost_model(module, &budget, demand, profile);
    // L-P64: one gas unit, one table, one bill - a reading of the same
    // cost model and accountant, never a second budget.
    let gas = gas_model(module, &budget, demand, profile, charge);
    json!({
        "version": 1,
        "mode": match module.mode {
            crate::ir::Mode::Data => "data",
            crate::ir::Mode::Config => "config",
        },
        "limits": {
            "nodes": budget.max_nodes,
            "depth": budget.max_depth,
            "array_len": budget.max_array_len,
            "keys": budget.max_keys,
            "wall_ms": budget.max_wall_ms,
            "value_size": budget.max_value_size,
            "total_size": budget.max_total_value_size,
        },
        "usage": {
            "nodes": nodes,
            "depth": depth,
            "array_len": max_array,
            "keys": keys,
            "value_size": max_value_size,
            "total_size": total_size,
        },
        "headroom": {
            "nodes": headroom(nodes, budget.max_nodes),
            "depth": headroom(depth, budget.max_depth),
            "array_len": headroom(max_array, budget.max_array_len),
            "keys": headroom(keys, budget.max_keys),
            "value_size": headroom(max_value_size, budget.max_value_size),
            "total_size": headroom(total_size, budget.max_total_value_size),
        },
        "warnings": warnings,
        "cost_model": cost_model_json(&cost, profile),
        "gas": gas_json(&gas, profile),
        // L-P40 §3.4: what the run that produced `value` spent. `total`
        // is the demand's DP seed plus the measured dynamic growth the
        // walk charged; `limit` is the effective `max_total_value_size`
        // ceiling (`Budget::UNLIMITED` when disabled, matching
        // `limits.total_size`).
        // `null` for a structural view that never ran the accountant.
        "charge": match charge {
            Some(c) => json!({ "total": c.total, "limit": c.limit }),
            None => JsonValue::Null,
        },
    })
}

/// Serialize a [`CostModel`] to the dashboard's `cost_model` object
/// (L-P40 §3.2): per-class counts and charged units in class order, the
/// bounded node ranking, whether it truncated, and the demand it
/// describes (`"all"` or the cone path).
///
/// Every path is a claimed value of the report: an authored key can be
/// secret text (a key named after a secret), so each segment is redacted
/// through `profile` like any other whole-value copy. `charged_units`
/// arrives already clamped (see `cost::material_flags`), so no number
/// derives from material length.
fn cost_model_json(model: &CostModel, profile: &crate::secret::SecretProfile) -> JsonValue {
    let classes: Vec<JsonValue> = CostClass::ALL
        .iter()
        .map(|class| {
            let index = class.index();
            json!({
                "class": class.name(),
                "nodes": model.class_counts[index],
                "charged_units": model.class_units[index],
            })
        })
        .collect();
    let nodes = cost_nodes_json(&model.top, profile);
    json!({
        "demand": JsonValue::String(match &model.demand {
            Some(path) => profile.redact_path(path),
            None => "all".to_string(),
        }),
        "scope_nodes": model.scope_nodes,
        "classes": classes,
        "nodes": nodes,
        "truncated": model.truncated,
    })
}

/// Redacted JSON for a bounded node ranking, shared by the cost model
/// and the gas bill so the two views print the same rows.
fn cost_nodes_json(
    nodes: &[crate::eval::cost::CostNode],
    profile: &crate::secret::SecretProfile,
) -> Vec<JsonValue> {
    nodes
        .iter()
        .map(|node| {
            json!({
                "path": node
                    .path
                    .as_deref()
                    .map(|path| profile.redact_path(path)),
                "node": node.node,
                "class": node.class.name(),
                "depth": node.depth,
                "charged_units": node.charged_units,
                "reason": node.reason,
            })
        })
        .collect()
}

/// L-P64 gas view. Every number is deterministic: parse bytes, scoped
/// graph edges, and the accountant's DP/dynamic total. The bill's rows
/// plus `parse`, `resolve`, `dynamic`, and `other` sum to `total` in the
/// unclamped, unsaturated regime.
pub fn gas_json(gas: &GasModel, profile: &crate::secret::SecretProfile) -> JsonValue {
    json!({
        "unit": gas.unit,
        "table": {
            "parse": "per_byte",
            "resolve": "per_edge",
            "materialise": "per_value",
        },
        "parse": gas.parse_units,
        "resolve": gas.resolve_units,
        "materialise": gas.materialise_units,
        "total": gas.total,
        "limit": if Budget::is_unlimited(gas.limit) {
            JsonValue::Null
        } else {
            json!(gas.limit)
        },
        "bill": {
            "nodes": cost_nodes_json(&gas.nodes, profile),
            "parse": gas.parse_units,
            "resolve": gas.resolve_units,
            "dynamic": gas.dynamic_units,
            "other": gas.other_units,
            "total": gas.total,
            "truncated": gas.truncated,
        },
    })
}

/// Schema view: the versioned introspection document plus mode,
/// compatibility guarantees, and migration hints.
///
/// The introspection document already carries the field tree with
/// constraints, `deprecated`, and `removed_in`. This view adds the two
/// things a migration UI needs at a glance: the declared reader/writer
/// guarantees (compatibility) and the actionable migration list
/// (deprecated fields with their authored hint, plus scheduled
/// removals). Paths and schema prose only: no evaluated values.
pub fn schema_data(module: &Module) -> Result<JsonValue, String> {
    let mut inspected = crate::convert::schema_inspect(module)?;
    inspected["mode"] = json!(match module.mode {
        crate::ir::Mode::Data => "data",
        crate::ir::Mode::Config => "config",
    });
    inspected["compatibility"] = compatibility_data(module);
    Ok(inspected)
}

/// Compatibility guarantees plus the migration list derived from the
/// schema tree. Sorted by field path so the view is deterministic.
fn compatibility_data(module: &Module) -> JsonValue {
    let mut deprecated: Vec<JsonValue> = Vec::new();
    let mut removals: Vec<JsonValue> = Vec::new();
    let mut version = JsonValue::Null;
    let mut min_reader = JsonValue::Null;
    let mut min_writer = JsonValue::Null;
    if let Some(root) = module.schema {
        if let Some(crate::ir::Node::SchemaTable { meta, .. }) = module.get(root) {
            version = meta
                .version
                .clone()
                .map(JsonValue::from)
                .unwrap_or(JsonValue::Null);
            min_reader = meta
                .min_reader
                .clone()
                .map(JsonValue::from)
                .unwrap_or(JsonValue::Null);
            min_writer = meta
                .min_writer
                .clone()
                .map(JsonValue::from)
                .unwrap_or(JsonValue::Null);
        }
        let mut stack = vec![(root, String::new())];
        let mut seen = std::collections::HashSet::new();
        while let Some((id, prefix)) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            match module.get(id) {
                Some(crate::ir::Node::SchemaTable { fields, .. }) => {
                    for (name, child) in fields {
                        let path = if prefix.is_empty() {
                            name.clone()
                        } else {
                            format!("{prefix}.{name}")
                        };
                        stack.push((*child, path));
                    }
                }
                Some(crate::ir::Node::SchemaArray { element }) => stack.push((*element, prefix)),
                Some(crate::ir::Node::SchemaField { field }) => {
                    if let Some(hint) = &field.deprecated {
                        deprecated.push(json!({
                            "path": prefix,
                            "hint": if hint.is_empty() {
                                JsonValue::from("deprecated")
                            } else {
                                JsonValue::from(hint.clone())
                            },
                        }));
                    }
                    if let Some(removed) = &field.removed_in {
                        removals.push(json!({
                            "path": prefix,
                            "removed_in": removed,
                            "hint": format!("migrate before {removed}"),
                        }));
                    }
                }
                _ => {}
            }
        }
    }
    deprecated.sort_by(|a, b| {
        a["path"]
            .as_str()
            .unwrap_or_default()
            .cmp(b["path"].as_str().unwrap_or_default())
    });
    removals.sort_by(|a, b| {
        a["path"]
            .as_str()
            .unwrap_or_default()
            .cmp(b["path"].as_str().unwrap_or_default())
    });
    json!({
        "schema_version": version,
        "min_reader": min_reader,
        "min_writer": min_writer,
        "deprecated": deprecated,
        "removals": removals,
    })
}

/// Repair plan view: the shipped multi-step planner's outcome without
/// `repaired_source` (source text can contain authored secrets).
pub fn repair_data(
    source: &str,
    goal: crate::diag::RepairGoal,
    preserve: &[String],
    max_steps: usize,
) -> JsonValue {
    let outcome = crate::convert::repair_document(source, goal, preserve, max_steps);
    let mut data =
        serde_json::to_value(outcome).unwrap_or_else(|_| json!({"error": "unserializable plan"}));
    // Only the source is stripped: planning already withholds a fill
    // that would copy material, and a redacted path would stop the
    // directive from applying.
    if let Some(object) = data.as_object_mut() {
        object.remove("repaired_source");
    }
    data
}

// ------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------

fn contains_secret(value: &Value) -> bool {
    match value {
        Value::Secret(_) => true,
        Value::Blob { tainted, .. } => *tainted,
        Value::Array(items) => items.iter().any(contains_secret),
        Value::Table(map) => map.values().any(contains_secret),
        _ => false,
    }
}

fn kind_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "Null",
        Value::Bool(_) => "Bool",
        Value::Int(_) => "Int",
        Value::Float(_) => "Float",
        Value::String(_) => "String",
        Value::DurationMs(_) => "Duration",
        Value::Quantity(_, _) => "Quantity",
        Value::Array(_) => "Array",
        Value::Table(_) => "Table",
        Value::Secret(_) => "Secret",
        Value::Blob { .. } => "Blob",
        Value::Instant(_) => "Instant",
    }
}

/// Depth-first walk carrying the dotted path; `visit` receives the node
/// and its parent path. The parent is the container we descended from,
/// never re-derived from the child path: `a[0]` is contained in `a`.
fn walk_taint<'a>(
    value: &'a Value,
    path: &str,
    parent: Option<&str>,
    visit: &mut dyn FnMut(&str, &'a Value, Option<&str>),
) {
    visit(path, value, parent);
    // The document root has no path, so its children have no parent
    // edge to a named node.
    let child_parent = if path.is_empty() { None } else { Some(path) };
    match value {
        Value::Table(map) => {
            for (key, child) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                walk_taint(child, &child_path, child_parent, visit);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                let child_path = format!("{path}[{index}]");
                walk_taint(child, &child_path, child_parent, visit);
            }
        }
        _ => {}
    }
}

/// Post-order size/shape walk. Returns the estimated serialized byte
/// size of this subtree (keys, separators, and scalar widths), while
/// recording global maxima. O(nodes) with saturating arithmetic.
#[allow(clippy::too_many_arguments)]
fn shape_size(
    profile: &crate::secret::SecretProfile,
    path: &str,
    value: &Value,
    level: u64,
    keys: &mut u64,
    max_array: &mut u64,
    depth: &mut u64,
    max_value_size: &mut u64,
) -> u64 {
    *depth = (*depth).max(level);
    let material = profile.path_is_secret(path);
    let marker = crate::secret::MARKER_SIZE;
    let size = match value {
        Value::Array(items) => {
            *max_array = (*max_array).max(items.len() as u64);
            let mut total = 2u64;
            for (index, child) in items.iter().enumerate() {
                total = total.saturating_add(
                    shape_size(
                        profile,
                        &format!("{path}[{index}]"),
                        child,
                        level + 1,
                        keys,
                        max_array,
                        depth,
                        max_value_size,
                    )
                    .saturating_add(2),
                );
            }
            total
        }
        Value::Table(map) => {
            *keys = keys.saturating_add(map.len() as u64);
            let mut total = 2u64;
            for (key, child) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                total = total
                    .saturating_add(key.len() as u64 + 4)
                    .saturating_add(shape_size(
                        profile,
                        &child_path,
                        child,
                        level + 1,
                        keys,
                        max_array,
                        depth,
                        max_value_size,
                    ))
                    .saturating_add(1);
            }
            total
        }
        _ if material => marker,
        Value::String(text) => match profile.redact_text(text) {
            Some(redacted) => redacted.len() as u64 + 2,
            None => text.len() as u64 + 2,
        },
        Value::Null => 4,
        Value::Bool(_) => 5,
        Value::Int(_) | Value::Float(_) | Value::DurationMs(_) | Value::Instant(_) => 8,
        Value::Quantity(_, _) => 16,
        Value::Secret(_) => marker,
        Value::Blob { .. } => 96,
    };
    *max_value_size = (*max_value_size).max(size);
    size
}
