//! L-P12: array comprehensions (`[ E for x in S ]`, spec/grammar.md §2.6)
//! and the `+` table merge (spec/specification.md).
//!
//! The parser emits a comprehension as the sole element of its array; the
//! desugar pass replaces it after parse and before the budget preflight
//! (spec/budgets.md §1c). A comprehension is charged for the tree it
//! becomes against the parse node cap, so the tests below drive the real
//! entry point (`Engine::evaluate`) and, where the internal arena is the
//! assertion target, the pass itself.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use active_core::{
    parse, parse_with, Budget, BudgetKind, Demand, Diagnostic, Engine, EvalError, Module, Node,
    Origin, ParseOptions, Severity, Style, Value,
};

fn value_json(src: &str) -> serde_json::Value {
    let module = parse(src, "comp").unwrap_or_else(|d| panic!("parse failed: {d:?}"));
    // The shipped 100 ms wall budget is a load-dependent backstop; these
    // assertions are structural (copy bound, nesting, merge shape), so lift
    // the clock rather than race it on a loaded runner. The budget-specific
    // tests below set their own engines.
    let mut engine = Engine::new();
    engine.budget.max_wall_ms = 60_000;
    let (value, diags) = engine
        .evaluate(&module)
        .unwrap_or_else(|e| panic!("evaluation failed: {e}"));
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    let json = active_core::convert::value_to_pretty_json(&value);
    serde_json::from_str(&json).expect("valid json")
}

/// The diagnostic codes of the whole evaluation, read through the real
/// entry point: a resilient run returns its diagnostics, a fatal run its
/// one error code.
fn codes(src: &str) -> Vec<String> {
    match parse(src, "comp") {
        Ok(module) => match Engine::new().evaluate(&module) {
            Ok((_, diags)) => diags.into_iter().map(|d| d.code).collect(),
            Err(e) => vec![e.code().to_string()],
        },
        Err(diags) => diags.into_iter().map(|d| d.code).collect(),
    }
}

/// The `content_hash` of a document's redacted root value.
fn content_hash(src: &str) -> String {
    let module = parse(src, "comp").unwrap_or_else(|d| panic!("parse failed: {d:?}"));
    let (value, diags) = Engine::new()
        .evaluate(&module)
        .unwrap_or_else(|e| panic!("evaluation failed: {e}"));
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    active_core::provenance::content_hash(&value)
}

/// The redacted root value of a resilient run, whose diagnostics are the
/// point of the test rather than a failure.
fn value_json_resilient(src: &str) -> serde_json::Value {
    let module = parse(src, "comp").unwrap_or_else(|d| panic!("parse failed: {d:?}"));
    let (value, _) = Engine::new()
        .evaluate(&module)
        .unwrap_or_else(|e| panic!("evaluation failed: {e}"));
    serde_json::from_str(&active_core::convert::value_to_pretty_json(&value)).expect("valid json")
}

/// Codes and paths of a resilient evaluation's diagnostics, in order.
fn diag_codes_and_paths(src: &str) -> Vec<(String, Option<String>)> {
    let module = parse(src, "comp").unwrap_or_else(|d| panic!("parse failed: {d:?}"));
    let (_, diags) = Engine::new()
        .evaluate(&module)
        .unwrap_or_else(|e| panic!("evaluation failed: {e}"));
    diags.into_iter().map(|d| (d.code, d.path)).collect()
}

#[test]
fn comprehension_expands_over_a_let_literal() {
    let v = value_json("let nums = [10, 20, 30]\nout = [ x + 1 for x in nums ]\n");
    assert_eq!(v["out"], serde_json::json!([11, 21, 31]));
}

#[test]
fn comprehension_expands_over_an_inline_array_literal() {
    let v = value_json("out = [ x * 2 for x in [1, 2, 3] ]\n");
    assert_eq!(v["out"], serde_json::json!([2, 4, 6]));
}

#[test]
fn binder_shadows_a_let_of_the_same_name() {
    // The element `x` names the binder, never the outer `let x = 100`.
    let v = value_json("let x = 100\nout = [ x for x in [1, 2] ]\n");
    assert_eq!(v["out"], serde_json::json!([1, 2]));
}

#[test]
fn a_binder_read_never_binds_to_a_same_named_let() {
    // The parser leaves a binder read as an `Ident`; the graph builder used
    // to bind it to a same-named `let` afterwards, so the element read the
    // let instead of the item (and, when that `let` owns the comprehension,
    // the false self-reference failed the expansion as E051). The binder
    // must stay free through graph construction.
    for (src, want) in [
        (
            "let x = [ x for x in [1] ]\nout = x\n",
            serde_json::json!([1]),
        ),
        (
            "let xs = [10]\nlet x = [ x for x in xs ]\nout = x\n",
            serde_json::json!([10]),
        ),
        (
            "let x = [ [ x for x in [1] ] ]\nout = x\n",
            serde_json::json!([[1]]),
        ),
        (
            "let x = 5\nout = [ x for x in [1, 2] ]\n",
            serde_json::json!([1, 2]),
        ),
    ] {
        assert_eq!(value_json(src)["out"], want, "{src:?}");
    }
}

#[test]
fn element_may_reference_a_let_defined_outside_the_comprehension() {
    // The binder is `x`; the element's `k` is a `Ref` to a top-level `let`
    // outside the comprehension. Only a binder occurrence is substituted, so
    // the outer `let` is copied verbatim and stays resolvable.
    let v = value_json("let k = 10\nout = [ x + k for x in [1, 2] ]\n");
    assert_eq!(v["out"], serde_json::json!([11, 12]));
}

#[test]
fn nested_comprehensions_expand_inner_first() {
    // The inner comprehension is inside the outer element, so the outer is
    // not ready until the inner has materialised. The outer binder never
    // appears in its element; each outer item yields a fresh `[1, 2]`.
    let v = value_json("out = [ [ y for y in [1, 2] ] for x in [7, 8] ]\n");
    assert_eq!(v["out"], serde_json::json!([[1, 2], [1, 2]]));
}

#[test]
fn comprehension_expands_inside_a_table_field() {
    // The enclosing array is a table field's value, so the pass must rewrite
    // the array in place without disturbing the table that owns it.
    let v = value_json("out = { a = [ x for x in [1, 2] ] }\n");
    assert_eq!(v["out"], serde_json::json!({ "a": [1, 2] }));
}

#[test]
fn element_is_copied_freshly_per_item() {
    // A multi-node element is copied once per source item; each copy holds
    // that item, so the copies never share a value.
    let v = value_json("out = [ { v = x, d = x * 2 } for x in [1, 2] ]\n");
    assert_eq!(
        v["out"],
        serde_json::json!([{ "v": 1, "d": 2 }, { "v": 2, "d": 4 }])
    );
}

#[test]
fn source_that_is_not_a_static_array_literal_is_e050() {
    // A scalar source cannot be enumerated.
    assert_eq!(codes("out = [ x for x in 5 ]\n"), vec!["E050"]);
    // A sibling-key source (a table field, not a `let`) is refused in R1.
    assert_eq!(
        codes("nums = [1, 2]\nout = [ x for x in nums ]\n"),
        vec!["E050"]
    );
}

#[test]
fn source_through_a_cycle_is_e051() {
    assert_eq!(codes("let a = a\nout = [ x for x in a ]\n"), vec!["E051"]);
}

#[test]
fn comprehension_is_charged_for_the_tree_it_becomes() {
    // A three-line document whose comprehension materialises 10,000
    // entries. The authored arena holds the source array; the pass emits
    // 10,000 fresh copies, so the arena grows by ~10,000 — never by the
    // three nodes of the clause.
    let mut src = String::from("let base = [");
    for i in 0..10_000 {
        if i > 0 {
            src.push_str(", ");
        }
        src.push('0');
    }
    src.push_str("]\nout = [ x for x in base ]\n");

    let module = parse(&src, "comp").expect("parses");
    let authored = module.arena.len();
    let expanded =
        active_core::desugar::expand_if_needed(&module, &Budget::default(), None).expect("expands");
    assert!(
        expanded.arena.len() >= authored + 10_000,
        "arena grew {} → {}: a comprehension must be charged for the tree it becomes",
        authored,
        expanded.arena.len()
    );

    // The shipped 100 ms wall budget is a load-dependent backstop for a
    // document this size; the node cap is the ceiling under test, so lift
    // the clock to read the materialised array through the real entry point.
    let mut engine = Engine::new();
    engine.budget.max_wall_ms = 60_000;
    let (value, diags) = engine.evaluate(&module).expect("evaluates");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    let json = active_core::convert::value_to_pretty_json(&value);
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(v["out"].as_array().expect("array").len(), 10_000);
}

#[test]
fn expansion_over_the_parse_node_cap_is_refused_e029() {
    // The parse fits under `cap`, but the materialised tree does not: the
    // desugar pass fails closed with E029 before evaluation.
    let mut src = String::from("let base = [");
    for i in 0..2_000 {
        if i > 0 {
            src.push_str(", ");
        }
        src.push('0');
    }
    src.push_str("]\nout = [ x for x in base ]\n");

    let authored = parse(&src, "comp").expect("parses").arena.len();
    let options = ParseOptions {
        max_nodes: authored + 100,
        ..ParseOptions::default()
    };
    let module = parse_with(&src, "comp", options).expect("parse fits under the cap");
    let err = Engine::new()
        .evaluate(&module)
        .expect_err("expansion over the node cap is refused");
    assert_eq!(err.code(), "E029");
    // The refusal is attributed to the clause the author typed, never to a
    // copy the pass was building: the `for` sits on line 2, column 11.
    let span = err.span().expect("the refusal carries the clause span");
    assert_eq!((span.line, span.column), (2, 11));
}

#[test]
fn table_add_unions_disjoint_keys() {
    let v = value_json("let a = { x = 1 }\nlet b = { y = 2 }\nout = a + b\n");
    assert_eq!(v["out"], serde_json::json!({ "x": 1, "y": 2 }));
}

#[test]
fn table_add_conflict_is_e046_and_keeps_the_left() {
    let src = "let a = { x = 1 }\nlet b = { x = 2 }\nout = a + b\n";
    assert_eq!(codes(src), vec!["E046"]);
    // The core stays resilient: the left value is kept.
    let module = parse(src, "comp").expect("parses");
    let (value, _) = Engine::new().evaluate(&module).expect("resilient");
    let json = active_core::convert::value_to_pretty_json(&value);
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(v["out"], serde_json::json!({ "x": 1 }));
}

#[test]
fn table_add_agrees_on_content_hash_regardless_of_order() {
    let ab = content_hash("let a = { x = 1, p = 2 }\nlet b = { y = 3 }\nout = a + b\n");
    let ba = content_hash("let a = { x = 1, p = 2 }\nlet b = { y = 3 }\nout = b + a\n");
    assert_eq!(ab, ba, "a + b and b + a must agree on content_hash");
}

#[test]
fn table_add_provenance_records_both_operands() {
    // L-P12 design §8: the `+` merge records which operand won and which it
    // overrode. A disagreement records both, labelled as the `+` operands; an
    // agreement records the winner and no loser (agreement is not a defeat).
    let engine = Engine::new();
    let conflict = parse(
        "let a = { x = 1 }\nlet b = { x = 2 }\nout = a + b\n",
        "comp",
    )
    .expect("parses");
    let (_, diags, provenance) = engine
        .evaluate_with_merges(&conflict)
        .expect("resilient merge evaluates");
    assert_eq!(diags.len(), 1, "one E046: {diags:?}");
    let record = provenance
        .get("out.x")
        .expect("the contested path is recorded under the expression path");
    assert_eq!(record.winner.label, "left operand of `+`");
    assert_eq!(record.losers.len(), 1);
    assert_eq!(record.losers[0].label, "right operand of `+`");

    let agreed = parse(
        "let a = { x = 1 }\nlet b = { x = 1 }\nout = a + b\n",
        "comp",
    )
    .expect("parses");
    let (_, diags, provenance) = engine
        .evaluate_with_merges(&agreed)
        .expect("agreement evaluates");
    assert!(diags.is_empty(), "{diags:?}");
    let record = provenance
        .get("out.x")
        .expect("the agreed path is recorded under the expression path");
    assert_eq!(record.winner.label, "left operand of `+`");
    assert!(
        record.losers.is_empty(),
        "agreement must not record a loser"
    );
}

#[test]
fn table_add_provenance_is_rebased_under_the_expression_path() {
    // Two agreeing `+` expressions used to collide in one path-relative
    // map: both recorded at `x`, so neither `one.x` nor `two.x` had a
    // record and inspection could not find its merge (L-P12 review).
    let src = "let a = { x = 1 }\nlet b = { x = 1 }\n\
               let c = { x = 2 }\nlet d = { x = 2 }\n\
               one = a + b\ntwo = c + d\n";
    let engine = Engine::new();
    let module = parse(src, "comp").expect("parses");
    let (_, diags, provenance) = engine.evaluate_with_merges(&module).expect("evaluates");
    assert!(diags.is_empty(), "{diags:?}");
    for path in ["one", "one.x", "two", "two.x"] {
        assert!(provenance.get(path).is_some(), "missing record at {path}");
    }
    assert!(
        provenance.get("x").is_none(),
        "records must not collide at the bare relative key"
    );
}

#[test]
fn a_table_merge_never_compares_material() {
    // Material is never compared (spec/secrets.md): a plaintext alias of a
    // secret conflicts like any other material value, so E046 presence can
    // never answer whether two secrets are equal (L-P12 review).
    let equal = "let pw = \"hunter2\"\nlet k = secret(pw)\n\
                 let a = { x = pw }\nlet b = { x = pw }\nout = a + b\n";
    let module = parse(equal, "comp").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().any(|d| d.code == "E046"),
        "equal locator aliases must still conflict: {diags:?}"
    );
    // Disjoint keys still merge: only comparisons are refused.
    let disjoint = "let pw = \"hunter2\"\nlet k = secret(pw)\n\
                    let a = { x = pw }\nlet b = { y = 1 }\nout = a + b\n";
    let module = parse(disjoint, "comp").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    assert!(
        !diags.iter().any(|d| d.code == "E046"),
        "disjoint non-material keys still merge: {diags:?}"
    );
}

#[test]
fn a_derived_scalar_never_answers_a_guess() {
    // A Bool derived from a secret is material: the merge must not compare
    // it, so E046 is present for a correct AND a wrong guess, and the answer
    // does not depend on whether provenance recording is enabled.
    let correct = "let pw = \"hunter2\"\nlet k = secret(pw)\n\
                   let guess = pw == \"hunter2\"\nlet a = { x = guess }\n\
                   let b = { x = false }\nout = a + b\n";
    let wrong = correct.replace("pw == \"hunter2\"", "pw == \"wrong\"");
    for src in [correct, wrong.as_str()] {
        let module = parse(src, "comp").expect("parses");
        let engine = Engine::new();
        let (_, diags) = engine.evaluate(&module).expect("resilient");
        let plain: Vec<_> = diags
            .iter()
            .filter(|d| d.code == "E046")
            .map(|d| d.path.clone())
            .collect();
        assert!(!plain.is_empty(), "E046 expected: {diags:?}");
        let (_, recorded_diags, provenance) =
            engine.evaluate_with_merges(&module).expect("resilient");
        let recorded: Vec<_> = recorded_diags
            .iter()
            .filter(|d| d.code == "E046")
            .map(|d| d.path.clone())
            .collect();
        assert_eq!(
            plain, recorded,
            "diagnostics must not depend on provenance recording"
        );
        assert!(
            provenance.get("out.x").is_some(),
            "recorded provenance: {provenance:?}"
        );
    }
}

#[test]
fn a_computed_secret_text_is_never_compared_raw() {
    // A locator assembled by interpolation is folded statically into the
    // material text set, so a plain copy of the computed secret conflicts
    // like an authored one (round-14 review).
    let correct = "let t = secret(\"pre${1}\")\nlet a = { x = \"pre1\" }\n\
                   let b = { x = \"pre1\" }\nout = a + b\n";
    let wrong = "let t = secret(\"pre${1}\")\nlet a = { x = \"pre2\" }\n\
                 let b = { x = \"pre2\" }\nout = a + b\n";
    let module = parse(correct, "comp").expect("parses");
    let (value, diags) = Engine::new().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().any(|d| d.code == "E046"),
        "the computed copy must conflict: {diags:?}"
    );
    let json = active_core::convert::value_to_pretty_json(&value);
    assert!(json.contains("***SECRET***"), "{json}");
    let module = parse(wrong, "comp").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().all(|d| d.code != "E046"),
        "a wrong guess is plain data: {diags:?}"
    );
}

#[test]
fn a_quantity_locator_text_is_folded() {
    // A quantity literal is its own node kind; the static fold normalizes
    // it exactly as evaluation does, so a copy of the interpolated secret
    // conflicts (round-15 review).
    let src = "let t = secret(\"p${5.0MiB}\")\nlet a = { x = \"p5242880\" }\n\
               let b = { x = \"p5242880\" }\nout = a + b\n";
    let module = parse(src, "comp").expect("parses");
    let (value, diags) = Engine::new().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().any(|d| d.code == "E046"),
        "the quantity copy must conflict: {diags:?}"
    );
    let json = active_core::convert::value_to_pretty_json(&value);
    assert!(json.contains("***SECRET***"), "{json}");
}

#[test]
fn a_constant_expression_locator_text_is_folded() {
    // Interpolation can embed an expression; the fold renders it exactly as
    // evaluation does, so a copy of the computed secret conflicts
    // (round-15 review).
    for (src, copy) in [
        (
            "let t = secret(\"x${2 + 3}\")\nlet a = { x = \"x5\" }\n\
             let b = { x = \"x5\" }\nout = a + b\n",
            "x5",
        ),
        (
            "let t = secret(\"y${-5}\")\nlet a = { x = \"y-5\" }\n\
             let b = { x = \"y-5\" }\nout = a + b\n",
            "y-5",
        ),
    ] {
        let module = parse(src, "comp").expect("parses");
        let (value, diags) = Engine::new().evaluate(&module).expect("resilient");
        assert!(
            diags.iter().any(|d| d.code == "E046"),
            "the copy {copy} must conflict: {diags:?}"
        );
        assert!(active_core::convert::value_to_pretty_json(&value).contains("***SECRET***"));
    }
}

#[test]
fn an_environment_comparison_secret_is_never_compared_raw() {
    // The locator is an interpolation over a comparison with an env read:
    // its material text is "true", known only once the environment is in
    // hand. Plain copies in a union must conflict (round-15 review).
    let src = "choice = env.CHOICE\ntoken = secret(\"${choice == \\\"foo\\\"}\")\n\
               a = { x = \"true\" }\nb = { x = \"true\" }\nout = a + b\n";
    let module = parse(src, "comp").expect("parses");
    let engine =
        Engine::hermetic().with_env(HashMap::from([("CHOICE".to_string(), "foo".to_string())]));
    let (value, diags) = engine.evaluate(&module).expect("resilient");
    assert!(
        diags.iter().any(|d| d.code == "E046"),
        "the comparison text must conflict: {diags:?}"
    );
    assert!(active_core::convert::value_to_pretty_json(&value).contains("***SECRET***"));
}

#[test]
fn a_half_millisecond_locator_text_is_folded() {
    // Static quantities round half away from zero (0.5ms is 1ms), exactly
    // as evaluation does; a copy of that text conflicts (round-15 review).
    let src = "let t = secret(\"d${0.5ms}\")\nlet a = { x = \"d1ms\" }\n\
               let b = { x = \"d1ms\" }\nout = a + b\n";
    let module = parse(src, "comp").expect("parses");
    let (value, diags) = Engine::new().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().any(|d| d.code == "E046"),
        "the rounded copy must conflict: {diags:?}"
    );
    assert!(active_core::convert::value_to_pretty_json(&value).contains("***SECRET***"));
}

#[test]
fn an_environment_fold_is_the_same_in_a_cone_and_a_full_run() {
    // Material text is path-independent: a secret outside the demanded
    // cone still classifies a demanded merge, so a cone must report the
    // conflict a full run reports (round-16 review).
    let src = "let a = \"${env.A == \\\"x\\\"}\"\nloud = secret(a)\n\
               keep = { x = \"true\" } + { x = \"true\" }\n";
    let module = parse(src, "comp").expect("parses");
    let engine = Engine::hermetic().with_env_fallback(std::sync::Arc::new(|name: &str| {
        (name == "A").then(|| "x".to_string())
    }));
    let (_, full) = engine.evaluate(&module).expect("full");
    assert!(full.iter().any(|d| d.code == "E046"), "{full:?}");
    let cone = engine
        .evaluate_demanded(&module, &active_core::Demand::Cone("keep".to_string()))
        .expect("cone");
    assert!(
        cone.diagnostics.iter().any(|d| d.code == "E046"),
        "the cone lost the conflict: {:?}",
        cone.diagnostics
    );
}

#[test]
fn an_unrelated_key_does_not_redact_a_legitimate_value() {
    // The secret's computed text is "true"; a legitimate "false" under a
    // non-material key is not material (round-16 control).
    let src = "loud = secret(\"${env.A == \\\"x\\\"}\")\n\
               a = { k = \"false\" }\nb = { k = \"false\" }\nout = a + b\n";
    let module = parse(src, "comp").expect("parses");
    let engine = Engine::hermetic().with_env(HashMap::from([("A".to_string(), "x".to_string())]));
    let (value, diags) = engine.evaluate(&module).expect("resilient");
    assert!(
        diags.iter().all(|d| d.code != "E046"),
        "a legitimate value must not conflict: {diags:?}"
    );
    let json = active_core::convert::value_to_pretty_json(&value);
    assert!(json.contains("\"k\": \"false\""), "{json}");
}

#[test]
fn an_absent_env_read_does_not_invent_material_text() {
    // The eager snapshot lacks A, but the lazy fallback supplies "x", so
    // the secret is "true". An unresolved read must stay unknown while the
    // profile is built; folding it as null would make the word "false"
    // material (round-16 review).
    let src = "loud = secret(\"${env.A == \\\"x\\\"}\")\nlabel = \"false\"\n";
    let module = parse(src, "comp").expect("parses");
    let engine = Engine::hermetic().with_env_fallback(std::sync::Arc::new(|name: &str| {
        (name == "A").then(|| "x".to_string())
    }));
    let (value, _, seeds) = engine.evaluate_with_seeds(&module).expect("eval");
    let profile = active_core::secret::SecretProfile::for_engine(&module, &engine, &seeds);
    let json = active_core::convert::value_to_pretty_json_with(&profile, &value);
    assert!(json.contains("\"label\": \"false\""), "{json}");
}

#[test]
fn an_unset_env_default_is_folded_as_the_value() {
    // With no host fallback, an absent read's authored default is the
    // actual value (round-18 review). Both a correct and a wrong copy must
    // conflict, and the predicate path must not misread two different
    // defaults as one host value.
    let correct = "fallback = \"x\"\n\
                   token = secret(\"${(env.ACTIVE_REVIEW_UNSET ?: fallback) == fallback}\")\n\
                   a = { k = \"true\" }\nb = { k = \"true\" }\nout = a + b\n";
    let wrong = "fallback = \"x\"\n\
                 token = secret(\"${(env.ACTIVE_REVIEW_UNSET ?: fallback) == fallback}\")\n\
                 a = { k = \"true\" }\nb = { k = \"false\" }\nout = a + b\n";
    for src in [correct, wrong] {
        let module = parse(src, "comp").expect("parses");
        let (_, diags) = Engine::hermetic().evaluate(&module).expect("resilient");
        assert!(
            diags.iter().any(|d| d.code == "E046"),
            "the default-derived text must conflict: {diags:?}"
        );
    }

    let predicate = "left = \"left\"\nright = \"right\"\n\
                     token = secret(\"${(env.ACTIVE_REVIEW_UNSET ?: left) == \
                     (env.ACTIVE_REVIEW_UNSET ?: right)}\")\n\
                     holder = { x = { k = \"true\" }, y = { k = \"true\" } }\n\
                     # @constraint: holder.x + holder.y != null\nout = 1\n";
    let module = parse(predicate, "comp").expect("parses");
    let (_, diags) = Engine::hermetic().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().all(|d| d.code != "E046"),
        "two authored defaults must not conflate: {diags:?}"
    );
}

#[test]
fn an_unresolved_identifier_folds_to_null_text() {
    // A leftover identifier evaluates to null (W001); a copy of the
    // interpolated text must conflict (round-18 review).
    let src = "output = secret(\"prefix${missing}\")\n\
               a = { k = \"prefixnull\" }\nb = { k = \"prefixnull\" }\nout = a + b\n";
    let module = parse(src, "comp").expect("parses");
    let (_, diags) = Engine::hermetic().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().any(|d| d.code == "E046"),
        "the null-derived text must conflict: {diags:?}"
    );
}

#[test]
fn a_pinned_fallback_miss_keeps_full_and_cone_results_equal() {
    // The host fallback answers None for X; the authored default is then
    // the value. Material text is path-independent, so a demanded merge
    // must conflict in a cone exactly as in a full run, and the check
    // evaluator must not call the fallback again (round-19 review).
    let src = "f = \"x\"\nlet a = \"${(env.X ?: f) == f}\"\n\
               loud = secret(a)\nkeep = { x = \"true\" } + { x = \"true\" }\n";
    let module = parse(src, "comp").expect("parses");
    let engine = Engine::hermetic().with_env_fallback(std::sync::Arc::new(|_name: &str| None));
    let (_, full) = engine.evaluate(&module).expect("full");
    assert!(full.iter().any(|d| d.code == "E046"), "{full:?}");
    let cone = engine
        .evaluate_demanded(&module, &active_core::Demand::Cone("keep".to_string()))
        .expect("cone");
    assert!(
        cone.diagnostics.iter().any(|d| d.code == "E046"),
        "the cone lost the conflict: {:?}",
        cone.diagnostics
    );
}

#[test]
fn a_bare_number_locator_does_not_redact_its_digits() {
    // Only text-producing contexts seed text: a numeric locator has no
    // string form to copy, so the string "7" elsewhere stays readable
    // (round-15 over-redaction control).
    let src = "let s = secret(7)\nlabel = \"7\"\n";
    let module = parse(src, "comp").expect("parses");
    let (value, _) = Engine::new().evaluate(&module).expect("resilient");
    let json = active_core::convert::value_to_pretty_json(&value);
    assert!(json.contains("\"label\": \"7\""), "{json}");
}

#[test]
fn a_material_env_copy_is_never_compared_raw() {
    // A plain literal that reproduces a material env value is a copy of
    // material: two such copies must conflict like a secret would, and the
    // answer must not depend on whether the host supplied the value eagerly
    // or through the lazy fallback (L-P12 review).
    let correct = "token = secret(env.PW)\na = { x = \"hunter2\" }\n\
                   b = { x = \"hunter2\" }\nout = a + b\n";
    let wrong = "token = secret(env.PW)\na = { x = \"hunter3\" }\n\
                 b = { x = \"hunter3\" }\nout = a + b\n";
    let eager = Engine::hermetic().with_env(HashMap::from([("PW".into(), "hunter2".into())]));
    let lazy = Engine::hermetic().with_env_fallback(Arc::new(|name: &str| {
        (name == "PW").then(|| "hunter2".to_string())
    }));
    for (label, engine) in [("eager", eager), ("lazy", lazy)] {
        let module = parse(correct, "comp").expect("parses");
        let (_, diags) = engine.evaluate(&module).expect("resilient");
        assert!(
            diags.iter().any(|d| d.code == "E046"),
            "{label}: a copy of material must not agree with itself: {diags:?}"
        );
        let module = parse(wrong, "comp").expect("parses");
        let (value, diags) = engine.evaluate(&module).expect("resilient");
        assert!(
            diags.iter().all(|d| d.code != "E046"),
            "{label}: a wrong guess is plain authored data: {diags:?}"
        );
        let json = active_core::convert::value_to_pretty_json(&value);
        assert!(json.contains("hunter3"), "{label}: {json}");
    }
}

#[test]
fn a_material_table_key_is_never_compared() {
    // Keys decide collisions, so a table holding a material key collapses for
    // the comparison: a matching and a different guessed key both report
    // E046 instead of distinguishing them.
    for key in ["hunter2", "guess"] {
        let src = format!(
            "let pw = \"hunter2\"\nlet k = secret(pw)\n\
             let a = {{ hunter2 = 1 }}\nlet b = {{ {key} = 2 }}\nout = a + b\n"
        );
        let module = parse(&src, "comp").expect("parses");
        let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
        assert!(
            diags.iter().any(|d| d.code == "E046"),
            "{key}: material keys must not be compared: {diags:?}"
        );
    }
}

#[test]
fn a_material_key_guess_cannot_be_confirmed_by_the_result() {
    // The union of a table holding a material key collapses to one opaque
    // material value for the result too, so a correct and a wrong key guess
    // export the same tree: an E046-only difference would still confirm the
    // guess through the output.
    let correct = "let pw = \"hunter2\"\nlet k = secret(pw)\n\
                   let a = { hunter2 = 1 }\nlet b = { hunter2 = 2 }\nout = a + b\n";
    let wrong = correct.replace("let b = { hunter2 = 2 }", "let b = { guess = 2 }");
    let correct_json = value_json_resilient(correct);
    let wrong_json = value_json_resilient(&wrong);
    assert_eq!(
        correct_json, wrong_json,
        "the result must not confirm the key guess"
    );
    assert_eq!(correct_json["out"], "***SECRET***", "{correct_json}");
}

#[test]
fn a_merged_material_leaf_exports_the_marker() {
    // A derived scalar in the merged result is material: the export renders
    // the marker, never the plain value (the merge result carries no
    // document paths for the export to redact).
    let src = "let pw = \"hunter2\"\nlet k = secret(pw)\n\
               let guess = pw == \"hunter2\"\nlet a = { x = guess }\n\
               let b = { x = guess }\nout = a + b\n";
    let v = value_json_resilient(src);
    assert_eq!(v["out"]["x"], "***SECRET***", "{v}");
}

#[test]
fn table_add_keeps_each_side_at_its_own_path() {
    // A disagreement is per path, not per table (spec/specification.md):
    // the right operand's non-colliding keys still contribute, and the left
    // value stays at the path that disagrees.
    let src = "let a = { x = 1, left_only = 2 }\n\
               let b = { x = 9, right_only = 3 }\n\
               out = a + b\n";
    let v = value_json_resilient(src);
    assert_eq!(
        v["out"],
        serde_json::json!({ "x": 1, "left_only": 2, "right_only": 3 })
    );
    assert_eq!(
        diag_codes_and_paths(src),
        vec![("E046".to_string(), Some("x".to_string()))]
    );
}

#[test]
fn table_add_names_the_nested_conflicting_path() {
    // The path in the diagnostic is the merged path, not the path of the
    // enclosing table, and the surviving keys of the losing subtree stay.
    let src = "let a = { t = { p = 1, keep = 7 }, top = 5 }\n\
               let b = { t = { p = 9 }, extra = 6 }\n\
               out = a + b\n";
    let v = value_json_resilient(src);
    assert_eq!(
        v["out"],
        serde_json::json!({ "t": { "p": 1, "keep": 7 }, "top": 5, "extra": 6 })
    );
    assert_eq!(
        diag_codes_and_paths(src),
        vec![("E046".to_string(), Some("t.p".to_string()))]
    );
}

#[test]
fn table_add_reports_the_same_path_for_both_orders() {
    // Two disagreements: the merge reports the one at the smallest path, so
    // the diagnostic does not depend on the order the operands were authored.
    let ab =
        diag_codes_and_paths("let a = { b = 1, a = 1 }\nlet b = { b = 2, a = 2 }\nout = a + b\n");
    let ba =
        diag_codes_and_paths("let a = { b = 1, a = 1 }\nlet b = { b = 2, a = 2 }\nout = b + a\n");
    assert_eq!(ab, ba, "the report must not depend on operand order");
    assert_eq!(ab, vec![("E046".to_string(), Some("a".to_string()))]);
}

#[test]
fn a_table_merge_cannot_outrun_the_budget_it_was_given() {
    // One `let` referenced twice: the arena stays small while the pair being
    // merged is twice an operand, so the merge's own node walk is the first
    // thing to cross the engine's node ceiling. Before the merge limits came
    // from the resolved budget, `+` merged under the fixed maxima and the
    // ceiling was never consulted.
    let mut src = String::from("let big = {");
    for i in 1..=20 {
        src.push_str(&format!(" k{i} = 1,"));
    }
    src.push_str(" }\nout = big + big\n");

    let module = parse(&src, "comp").expect("parses");
    let arena = module.arena.len() as u64;
    let mut engine = Engine::new();
    engine.budget.max_nodes = arena + 5;

    let err = engine
        .evaluate(&module)
        .expect_err("the merge walk crosses the engine's node ceiling");
    assert_eq!(err.code(), "X001", "{err}");
    assert_eq!(
        err.to_string(),
        format!(
            "evaluation budget exceeded: node budget (limit {})",
            arena + 5
        )
    );
}

#[test]
fn table_add_value_is_the_union_when_the_operands_agree() {
    // With no disagreement the merge is the union of both tables, and the
    // hash depends on the values rather than on how they were written.
    let ab = "let a = { x = 1, y = 2 }\nlet b = { z = 3, x = 1 }\nout = a + b\n";
    let ba = "let a = { x = 1, y = 2 }\nlet b = { z = 3, x = 1 }\nout = b + a\n";
    assert_eq!(
        value_json_resilient(ab)["out"],
        serde_json::json!({ "x": 1, "y": 2, "z": 3 })
    );
    assert_eq!(diag_codes_and_paths(ab), Vec::new());
    assert_eq!(content_hash(ab), content_hash(ba));
    assert_eq!(
        content_hash(ab),
        content_hash("out = { x = 1, y = 2, z = 3 }\n")
    );
}

#[test]
fn expanded_value_equals_the_hand_written_array() {
    // A comprehension is sugar: the document that materialises it must
    // evaluate to the bytes the author would have written by hand.
    let expanded = "let base = [1, 2, 3]\nout = [ x * 2 for x in base ]\n";
    let hand_written = "let base = [1, 2, 3]\nout = [2, 4, 6]\n";
    assert_eq!(value_json(expanded)["out"], value_json(hand_written)["out"]);
    assert_eq!(content_hash(expanded), content_hash(hand_written));
}

#[test]
fn a_secret_inside_an_element_stays_material_in_every_copy() {
    // Secrets are structural (Agents.md): the pass materialises one fresh
    // copy of the element per item, and every copy must stay as material as
    // the authored `secret(...)` node. Asserted on the evaluated tree (the
    // copies are secret values, not plain strings), on the export, and on
    // the content hash.
    let expanded = "out = [ secret(\"hunter2-in-element\") for x in [1, 2] ]\n";
    let hand_written = "out = [ secret(\"hunter2-in-element\"), secret(\"hunter2-in-element\") ]\n";
    let other = "out = [ secret(\"another-literal\") for x in [1, 2] ]\n";

    let module = parse(expanded, "comp").expect("parses");
    let (value, diags) = Engine::new().evaluate(&module).expect("evaluates");
    assert!(diags.is_empty(), "{diags:?}");
    let out = match &value {
        Value::Table(map) => map.get("out").expect("out"),
        other => panic!("root table expected: {other:?}"),
    };
    match out {
        Value::Array(items) => {
            assert_eq!(items.len(), 2, "one copy per item");
            for item in items {
                assert!(
                    matches!(item, Value::Secret(_)),
                    "a copy must stay a secret value: {item:?}"
                );
            }
        }
        other => panic!("array expected: {other:?}"),
    }

    let json = value_json(expanded);
    assert_eq!(
        json["out"],
        serde_json::json!(["***SECRET***", "***SECRET***"]),
        "every copy renders the marker"
    );
    let rendered = json.to_string();
    assert!(
        !rendered.contains("hunter2"),
        "a copy leaked its bytes: {rendered}"
    );

    assert_eq!(content_hash(expanded), content_hash(hand_written));
    assert_eq!(
        content_hash(expanded),
        content_hash(other),
        "the hash is blind to a secret's bytes, whichever element produced the copies"
    );
}

#[test]
fn element_reads_its_own_copy_of_a_sibling_key() {
    // `next = y` points at the element table's own `y`, so every item reads
    // the copy made for that item and never another item's copy.
    let v = value_json("out = [ { y = x, next = y } for x in [1, 2] ]\n");
    assert_eq!(
        v["out"],
        serde_json::json!([{ "y": 1, "next": 1 }, { "y": 2, "next": 2 }])
    );
}

#[test]
fn element_sibling_shadows_an_outer_let_of_the_same_name() {
    // The element's own `y` wins over the document's `let y = 100`, in every
    // copy.
    let v = value_json("let y = 100\nout = [ { y = x, next = y } for x in [1, 2] ]\n");
    assert_eq!(
        v["out"],
        serde_json::json!([{ "y": 1, "next": 1 }, { "y": 2, "next": 2 }])
    );
}

#[test]
fn element_read_of_a_shadowed_sibling_key_is_the_binder() {
    // The element's own `x` is a sibling key, and the binder is also `x`.
    // The binder is the innermost binding, so `got = x` names the binder,
    // never the sibling key's 100. The parser resolves the sibling read
    // before it sees the `for` clause, so this is the case that must be
    // undone rather than merely left unresolved.
    let v = value_json("out = [ { x = 100, got = x } for x in [1, 2] ]\n");
    assert_eq!(
        v["out"],
        serde_json::json!([{ "x": 100, "got": 1 }, { "x": 100, "got": 2 }])
    );
}

#[test]
fn nested_table_read_of_a_shadowed_sibling_key_is_the_binder() {
    // The shadowed sibling key sits in a table nested inside the element.
    // The binder shadows it there too, and the nested table's own keys are
    // still copied per item.
    let v = value_json("out = [ { inner = { x = 5, got = x } } for x in [1, 2] ]\n");
    assert_eq!(
        v["out"],
        serde_json::json!([
            { "inner": { "x": 5, "got": 1 } },
            { "inner": { "x": 5, "got": 2 } }
        ])
    );
}

#[test]
fn dotted_names_in_an_element_are_not_binder_occurrences() {
    // `a.x` is a dotted name whose last segment matches the binder. The
    // binder shadows names, not table members, so the read stays `a.x`
    // (spec/grammar.md §2.6; the parser keeps the authored spelling while
    // resolving) and never becomes the bare binder.
    let src = "out = [ { a = { x = 100 }, got = a.x } for x in [1] ]\n";
    assert_eq!(
        value_json(src)["out"],
        serde_json::json!([{ "a": { "x": 100 }, "got": 100 }])
    );
    let module = active_core::parse(src, "comp").expect("parses");
    let text = active_core::fmt::format(&module, Style::Brace);
    // The formatter inlines a member read when its path does not resolve
    // back from the element's scope (its documented rule), but it must never
    // rewrite it to the bare binder, which changed the value.
    assert!(
        !text.contains("got = x"),
        "the clause capture leaked: {text}"
    );
    assert_eq!(
        value_json(&text)["out"],
        serde_json::json!([{ "a": { "x": 100 }, "got": 100 }]),
        "{text}"
    );

    // A dotted name whose head is the binder would need a field of the
    // current item, which R1 does not support (L-P12 design §3.4): it stays
    // unresolved instead of silently reading a same-named `let` or sibling.
    let module = active_core::parse(
        "let x = { a = 7 }\nout = [ x.a for x in [ { a = 1 } ] ]\n",
        "comp",
    )
    .expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("evaluates");
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert_eq!(diags[0].code, "W001");
    assert!(
        diags[0].message.contains("x.a"),
        "the diagnostic names the authored dotted name: {:?}",
        diags[0]
    );
}

#[test]
fn a_shadowed_sibling_key_still_reads_its_own_copy() {
    // Two levels of the same name: the element key `x` and a nested key `x`.
    // Both reads of `x` name the binder; the nested key's own value is a
    // per-item copy, not shared across items.
    let v = value_json("out = [ { x = 7, sub = { x = 9, got = x } } for x in [1, 2] ]\n");
    assert_eq!(
        v["out"],
        serde_json::json!([
            { "x": 7, "sub": { "x": 9, "got": 1 } },
            { "x": 7, "sub": { "x": 9, "got": 2 } }
        ])
    );
}

#[test]
fn a_self_named_key_reads_the_binder() {
    // `x = x` excludes its own key as a sibling (spec §2.6), so the value
    // is the binder; a later read of that key is the binder as well.
    let v = value_json("out = [ { x = x, got = x } for x in [1, 2] ]\n");
    assert_eq!(
        v["out"],
        serde_json::json!([{ "x": 1, "got": 1 }, { "x": 2, "got": 2 }])
    );
}

#[test]
fn malformed_clause_is_e002() {
    // A clause the grammar does not accept is an ordinary parse error.
    assert!(codes("out = [ x for x in ]\n").contains(&"E002".to_string()));
    assert!(codes("out = [ x for x1 [1] ]\n").contains(&"E002".to_string()));
    assert!(codes("out = [ x, y for z in [1] ]\n").contains(&"E002".to_string()));
    // A comprehension clause is the whole array body, so it takes no
    // trailing comma (spec/grammar.md §2.6) even though a plain element
    // list tolerates one.
    assert!(codes("out = [ x for x in [1], ]\n").contains(&"E002".to_string()));
    assert_eq!(
        value_json_resilient("out = [1, 2,]\n")["out"],
        serde_json::json!([1, 2])
    );
}

#[test]
fn a_clause_may_span_lines() {
    // L-P12 design §3.1: the array body and the clause may break lines
    // freely around `for`, `in`, and the source. Every spelling evaluates
    // to the same array.
    for src in [
        "out = [ y for y in [1, 2] ]\n",
        "out = [ y\n  for y in [1, 2] ]\n",
        "out = [ y for\n  y in [1, 2] ]\n",
        "out = [ y for y\n  in [1, 2] ]\n",
        "out = [ y for y in\n  [1, 2] ]\n",
        "out = [ y for\n  y\n  in\n  [1, 2] ]\n",
        // A binder literally named `in` may break lines around both `in`s.
        "out = [ in for in\nin [1, 2] ]\n",
        "out = [ in for\nin\nin [1, 2] ]\n",
    ] {
        assert_eq!(
            value_json(src)["out"],
            serde_json::json!([1, 2]),
            "clause must accept newlines: {src:?}"
        );
    }
}

/// The one hard error of a parse that `parse` reports only as a list.
///
/// `parse` drops the recovered module on any error, so a test that also reads
/// the recovered arena goes through `parse_recovering`.
fn hard_error(src: &str) -> (Module, Diagnostic) {
    let (module, errors) = active_core::parse_recovering(src, "comp", ParseOptions::default());
    let mut hard = errors.into_iter().filter(|d| d.severity == Severity::Error);
    let first = hard
        .next()
        .unwrap_or_else(|| panic!("expected one hard error in {src:?}"));
    assert!(
        hard.next().is_none(),
        "expected exactly one hard error in {src:?}"
    );
    (module, first)
}

#[test]
fn a_comprehension_missing_its_for_is_one_e002_at_the_in() {
    // `in` is a contextual identifier, so `[ x in [1] ]` used to read as a
    // three-element array: two missing-comma heals and two unresolved
    // identifiers, describing an array the author never wrote. The clause is
    // the shape error (spec/grammar.md §2.6), reported once, at the `in`.
    let (module, diag) = hard_error("out = [ x in [1] ]\n");
    assert_eq!(diag.code, "E002");
    assert_eq!(
        diag.message,
        "expected `for` in the comprehension clause: `[ E for x in S ]`"
    );
    let span = diag.span.expect("the `in` token carries a span");
    assert_eq!(
        (span.line, span.column),
        (1, 11),
        "the `in` is at column 11"
    );

    // The discarded clause leaves no live node: the element `x` is gone and
    // the source `[1]` is inert, so the recovered document holds exactly one
    // array — the field's own — with its single inert element slot.
    assert!(
        !module
            .arena
            .iter()
            .any(|node| matches!(node, Node::Ident(name) if name == "x")),
        "the discarded element is not left as an identifier"
    );
    let arrays: Vec<usize> = module
        .arena
        .iter()
        .filter_map(|node| match node {
            Node::Array { elements } => Some(elements.len()),
            _ => None,
        })
        .collect();
    assert_eq!(arrays, vec![1], "one array, one inert element slot");
}

#[test]
fn a_missing_binder_is_reported_at_the_clause_keyword() {
    // `[ x for in [1] ]` used to consume `in` as the binder and blame the
    // source's `[` for the missing keyword: the defect is the missing
    // binder, at the first `in` (L-P12 review).
    let (_, diag) = hard_error("out = [ x for in [1] ]\n");
    assert_eq!(diag.code, "E002");
    assert_eq!(diag.message, "expected a binder identifier after `for`");
    let span = diag.span.expect("the `in` token carries a span");
    assert_eq!(
        (span.line, span.column),
        (1, 15),
        "the first `in` is at column 15"
    );

    // A binder literally named `in` is still accepted when the keyword
    // follows it.
    assert_eq!(
        value_json("out = [ in for in in [1, 2] ]\n")["out"],
        serde_json::json!([1, 2])
    );
}

#[test]
fn a_missing_for_is_reported_once_whatever_the_element() {
    // The element's own shape does not change the report: one E002 for the
    // clause, no complaint about the element or the source.
    for src in [
        "out = [ 1 in [2] ]\n",
        "out = [ [ 1, 2 ] in [3] ]\n",
        "out = [ { a = 1 } in [3] ]\n",
        "out = [ secret(\"K\") in [3] ]\n",
    ] {
        let (_, diag) = hard_error(src);
        assert_eq!(diag.code, "E002", "{src:?}");
        assert!(
            diag.message.contains("expected `for`"),
            "{src:?}: {}",
            diag.message
        );
    }
}

#[test]
fn expansion_overflow_names_the_cap_it_hit() {
    // The refusal reports the cap the document was parsed under, so a reader
    // knows which limit to raise.
    let mut src = String::from("let base = [");
    for i in 0..2_000 {
        if i > 0 {
            src.push_str(", ");
        }
        src.push('0');
    }
    src.push_str("]\nout = [ x for x in base ]\n");

    let authored = parse(&src, "comp").expect("parses").arena.len();
    let cap = authored + 100;
    let options = ParseOptions {
        max_nodes: cap,
        ..ParseOptions::default()
    };
    let module = parse_with(&src, "comp", options).expect("parse fits under the cap");
    let err = Engine::new()
        .evaluate(&module)
        .expect_err("expansion over the node cap is refused");
    assert_eq!(err.code(), "E029");
    assert_eq!(
        err.to_string(),
        format!(
            "parse budget exceeded: node limit {cap} reached while expanding an array comprehension"
        )
    );
}

#[test]
fn a_zero_node_cap_means_uncapped() {
    // `ParseOptions::max_nodes = 0` is the documented "no cap", so the same
    // document that E029 refuses under a small cap expands under it.
    let mut src = String::from("let base = [");
    for i in 0..500 {
        if i > 0 {
            src.push_str(", ");
        }
        src.push('1');
    }
    src.push_str("]\nout = [ x for x in base ]\n");

    let options = ParseOptions {
        max_nodes: 0,
        ..ParseOptions::default()
    };
    let module = parse_with(&src, "comp", options).expect("parses");
    let mut engine = Engine::new();
    // The node cap is the ceiling under test; lift the clock so a slow host
    // does not turn this into a wall-clock assertion.
    engine.budget.max_wall_ms = 60_000;
    let (value, diags) = engine.evaluate(&module).expect("uncapped expansion");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    let json = active_core::convert::value_to_pretty_json(&value);
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(v["out"].as_array().expect("array").len(), 500);
}

#[test]
fn expansion_over_the_wall_clock_is_x002() {
    // The node cap is the load-independent ceiling; the clock is the
    // backstop. A one-millisecond budget cannot cover a 100,000-item
    // expansion, so the pass fails closed with the budget code.
    let mut src = String::from("let base = [");
    for i in 0..100_000 {
        if i > 0 {
            src.push_str(", ");
        }
        src.push('1');
    }
    src.push_str("]\nout = [ x for x in base ]\n");

    let module = parse(&src, "comp").expect("parses");
    let mut engine = Engine::new();
    engine.budget.max_wall_ms = 1;
    let err = engine
        .evaluate(&module)
        .expect_err("a one-millisecond expansion budget must trip");
    assert_eq!(err.code(), "X002");
    assert_eq!(
        err.to_string(),
        "evaluation budget exceeded: time budget (limit 1)"
    );
}

#[test]
fn a_document_without_a_comprehension_is_borrowed_unchanged() {
    // The common case pays one linear scan and no clone: every other
    // consumer keeps seeing the authored module it already holds.
    let module = parse("out = [1, 2]\n", "comp").expect("parses");
    assert!(!active_core::desugar::has_comprehension(&module));
    let expanded =
        active_core::desugar::expand_if_needed(&module, &Budget::default(), None).expect("borrows");
    assert!(
        matches!(expanded, Cow::Borrowed(_)),
        "a document without a comprehension must not be cloned"
    );
    assert_eq!(expanded.arena.len(), module.arena.len());
}

#[test]
fn the_deepest_element_the_parser_accepts_still_expands() {
    // The copy bound never refuses a document the parser accepted. The
    // parser caps expression nesting at 64 including the enclosing array,
    // so the deepest element it admits is 63 nested arrays, and copying
    // one item of it needs 63 frames below the array that holds it.
    let mut src = String::from("out = [");
    src.push_str(&"[".repeat(63));
    src.push('1');
    src.push_str(&"]".repeat(63));
    src.push_str(" for x in [1] ]\n");

    let v = value_json(&src);
    let mut nesting = 0usize;
    let mut cursor = &v["out"][0];
    while let Some(next) = cursor.as_array().and_then(|items| items.first()) {
        nesting += 1;
        cursor = next;
    }
    assert_eq!(v["out"].as_array().expect("one item").len(), 1);
    assert_eq!(nesting, 63, "the element keeps its authored nesting");
    assert_eq!(cursor, &serde_json::json!(1));
}

#[test]
fn one_nesting_level_deeper_than_the_element_bound_is_e004() {
    // The other end of the same claim: the parser refuses 64, so the bound
    // sits exactly at the ceiling it mirrors.
    let mut src = String::from("out = [");
    src.push_str(&"[".repeat(64));
    src.push('1');
    src.push_str(&"]".repeat(64));
    src.push_str(" for x in [1] ]\n");
    assert_eq!(codes(&src), vec!["E004"]);
}

#[test]
fn a_long_sibling_reference_chain_inside_an_element_expands() {
    // A forward chain (`k1 = k2`, `k2 = k3`, …, `k200 = 1`) names a node
    // further down the element, so copying it walks a chain far longer than
    // the copy bound. The element is a document the parser accepted, so the
    // expansion must copy it rather than refuse it.
    let mut src = String::from("out = [ {");
    for i in 1..=199 {
        src.push_str(&format!(" k{i} = k{},", i + 1));
    }
    src.push_str(" k200 = 1 } for x in [1] ]\n");

    let v = value_json(&src);
    let item = &v["out"][0];
    assert_eq!(item["k1"], serde_json::json!(1));
    assert_eq!(item["k200"], serde_json::json!(1));
}

#[test]
fn expansion_is_deterministic_and_leaves_the_authored_module_alone() {
    let src = "let base = [1, 2, 3]\nout = [ { v = x, d = x * 2 } for x in base ]\n";
    let module = parse(src, "comp").expect("parses");
    let authored = module.arena.len();

    let first =
        active_core::desugar::expand_if_needed(&module, &Budget::default(), None).expect("expands");
    let second =
        active_core::desugar::expand_if_needed(&module, &Budget::default(), None).expect("expands");
    assert!(matches!(first, Cow::Owned(_)));
    assert_eq!(first.arena.len(), second.arena.len());
    assert!(
        !active_core::desugar::has_comprehension(&first),
        "no comprehension survives the pass"
    );
    assert!(
        active_core::desugar::has_comprehension(&module),
        "the authored module keeps its comprehension"
    );
    assert_eq!(
        module.arena.len(),
        authored,
        "expansion runs on a clone, never on the caller's module"
    );
}

/// The one hard error of a failed evaluation, read through the real entry
/// point, with its message and clause span.
fn refusal(src: &str) -> (String, String, Option<(u32, u32)>) {
    let module = parse(src, "comp").unwrap_or_else(|d| panic!("parse failed: {d:?}"));
    let err = Engine::new()
        .evaluate(&module)
        .expect_err("the document denotes no value");
    let span = err.span().map(|s| (s.line, s.column));
    (err.code().to_string(), err.to_string(), span)
}

#[test]
fn a_source_that_reads_the_document_is_refused_as_reference_closed() {
    // `S` must be a literal `[ … ]` or an acyclic `let` chain ending at one
    // whose values are all literal shapes. An array holding a name the
    // document binds (or leaves free) reads the surrounding document, so it
    // is refused with the specific message and the clause span.
    let (code, message, span) = refusal("let k = 1\nout = [ x for x in [ k ] ]\n");
    assert_eq!(code, "E050");
    assert_eq!(
        message,
        "array comprehension source must be reference-closed: it contains a value that is not a literal"
    );
    assert_eq!(span, Some((2, 11)), "the `for` is at 2:11");

    // A free name inside the source array is refused the same way. The
    // message never echoes the name: an authored identifier can be a copy of
    // secret material, and expansion failures return before redaction.
    let (code, message, span) = refusal("out = [ x for x in [ y ] ]\n");
    assert_eq!(code, "E050");
    assert_eq!(
        message,
        "array comprehension source must be reference-closed: it contains a value that is not a literal"
    );
    assert_eq!(span, Some((1, 11)));
}

#[test]
fn a_refused_source_never_echoes_its_identifier() {
    // An identifier equal to secret material must not appear in the
    // diagnostic, in either resilient or strict evaluation.
    let source = "let pw = \"hunter2\"\nlet k = secret(pw)\nout = [ x for x in [ hunter2 ] ]\n";
    let module = parse(source, "comp").expect("parse");
    let err = Engine::new()
        .evaluate(&module)
        .expect_err("the source is not literal");
    assert_eq!(err.code(), "E050");
    assert!(!err.to_string().contains("hunter2"), "{err}");
    let strict = Engine::strict()
        .evaluate(&module)
        .expect_err("strict refuses");
    assert!(!strict.to_string().contains("hunter2"), "{strict}");
}

#[test]
fn a_nested_source_that_reads_the_enclosing_binder_is_refused() {
    // The inner source `[ x ]` reads the outer binder. Expansion runs inner
    // first, so at that moment `x` is still a free name, not a value: the
    // nested source is refused rather than resolved against an outer item.
    let (code, message, span) = refusal("out = [ [ y for y in [x] ] for x in [1, 2] ]\n");
    assert_eq!(code, "E050");
    assert_eq!(
        message,
        "array comprehension source must be reference-closed: it contains a value that is not a literal"
    );
    assert_eq!(span, Some((1, 13)), "the inner `for` is at 1:13");
}

#[test]
fn a_non_array_source_keeps_the_generic_refusal() {
    // Anything that does not resolve to an array literal gets the general
    // message, whether it is a scalar or a name the chain never reaches.
    let (code, message, span) = refusal("out = [ x for x in 5 ]\n");
    assert_eq!(code, "E050");
    assert_eq!(
        message,
        "array comprehension source must be a statically-known array literal"
    );
    assert_eq!(span, Some((1, 11)));

    // A `let` chain ending at a non-array is the same refusal.
    assert_eq!(
        refusal("let n = 5\nout = [ x for x in n ]\n").1,
        "array comprehension source must be a statically-known array literal"
    );
}

#[test]
fn each_binder_occurrence_copies_the_item_afresh() {
    // An element that reads the binder twice builds two independent copies
    // of the item; sharing one copy between the two occurrences would make
    // the expansion cheaper than the tree it denotes.
    let twice = "out = [ [ x, x ] for x in [7] ]\n";
    let module = parse(twice, "comp").expect("parses");
    let expanded =
        active_core::desugar::expand_if_needed(&module, &Budget::default(), None).expect("expands");
    let sevens = expanded
        .arena
        .iter()
        .filter(|node| matches!(node, Node::Literal(active_core::Value::Int(7))))
        .count();
    assert_eq!(
        sevens, 3,
        "the source item plus one fresh copy per binder occurrence"
    );
    assert_eq!(value_json(twice)["out"], serde_json::json!([[7, 7]]));
}

#[test]
fn the_expansion_grows_with_each_binder_occurrence() {
    // The same fact at the arena level: a second occurrence of the binder
    // adds exactly one more copy of the item's node, so the growth above
    // the authored arena is one node larger for `[ x, x ]` than for `[ x ]`.
    let budget = Budget::default();
    let growth = |src: &str| {
        let authored = parse(src, "comp").expect("parses");
        let grown =
            active_core::desugar::expand_if_needed(&authored, &budget, None).expect("expands");
        grown.arena.len() - authored.arena.len()
    };
    assert_eq!(
        growth("out = [ [ x, x ] for x in [7] ]\n") - growth("out = [ [ x ] for x in [7] ]\n"),
        1,
        "the second occurrence must copy the item's node again"
    );
}

#[test]
fn every_emitted_node_records_the_comprehension_it_came_from() {
    // L-P12 attribution: each copied item records the `for` clause that
    // produced it, so a diagnostic surface can name the construct the author
    // wrote rather than one of its copies.
    let src = "out = [ x for x in [1, 2] ]\n";
    let module = parse(src, "comp").expect("parses");
    let expanded =
        active_core::desugar::expand_if_needed(&module, &Budget::default(), None).expect("expands");
    let mut seen = 0;
    for (id, origin) in &expanded.origins {
        let Origin::Comprehension {
            clause_span,
            binder,
        } = origin;
        assert_eq!(binder, "x");
        let span = clause_span.as_ref().expect("the clause carries a span");
        assert_eq!((span.line, span.column), (1, 11), "the `for` is at 1:11");
        assert!(
            expanded.get(*id).is_some(),
            "the recorded node is live arena content"
        );
        seen += 1;
    }
    assert_eq!(seen, 2, "one origin per materialised item");
}

#[test]
fn the_formatter_re_emits_the_authored_comprehension() {
    // The pass runs only inside evaluation, so every other consumer keeps
    // seeing the authored `[ E for x in S ]`. The formatter re-emits exactly
    // that, and the re-emitted text evaluates to the same value.
    let src = "out = [ x for x in base ]\nlet base = [1, 2]\n";
    let module = parse(src, "comp").expect("parses");
    let expected = value_json(src)["out"].clone();
    for style in [Style::Brace, Style::Indent, Style::Preserve] {
        let text = active_core::fmt::format(&module, style);
        assert!(
            text.contains("x for x in base"),
            "{style:?} lost the clause: {text}"
        );
        let again = parse(&text, "comp").expect("the formatted text parses");
        assert!(
            active_core::desugar::has_comprehension(&again),
            "{style:?}: the re-emitted text must still hold a comprehension"
        );
        let (value, diags) = Engine::new().evaluate(&again).expect("evaluates");
        assert!(diags.is_empty(), "{style:?}: {diags:?}");
        let round_tripped: serde_json::Value =
            serde_json::from_str(&active_core::convert::value_to_pretty_json(&value))
                .expect("valid json");
        assert_eq!(round_tripped["out"], expected, "{style:?}");
    }
}

#[test]
fn an_expired_deadline_is_refused_before_any_node_is_emitted() {
    // The pass reads the clock at the head of its first round, so a deadline
    // already in the past refuses at once: a comprehension can never outrun
    // a wall budget even when the budget is spent before the pass begins.
    use std::time::{Duration, Instant};
    let module = parse("out = [ x for x in [1, 2] ]\n", "comp").expect("parses");
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .expect("one millisecond ago exists");
    let err = active_core::desugar::expand_if_needed(&module, &Budget::default(), Some(expired))
        .expect_err("an expired deadline refuses");
    assert_eq!(err.code(), "X002");
    assert_eq!(
        err.to_string(),
        "evaluation budget exceeded: time budget (limit 100)"
    );
}

#[test]
fn a_table_merge_costs_more_than_reading_one_table() {
    // The `+` merge materialises the union, and the charge adds the measured
    // growth over the static bound. An operand whose evaluated table exceeds
    // its static bound -- `env.PAD`'s byte count is unknown until the run --
    // makes that growth exactly the materialised bytes, so the dynamic
    // charge can be isolated from the static AST difference (the extra `+`
    // node, operand, and reference).
    use std::collections::HashMap;

    let engine = |len: usize| {
        Engine::hermetic().with_env(HashMap::from([("PAD".to_string(), "x".repeat(len))]))
    };
    let union_src = "out = { x = env.PAD } + { y = 2 }\n";
    let plain_src = "out = { x = env.PAD, y = 2 }\n";
    let charge = |engine: &Engine, src: &str| {
        let module = parse(src, "comp").expect("parses");
        let outcome = engine
            .evaluate_demanded(&module, &Demand::All)
            .expect("evaluates");
        assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
        outcome.charge.total
    };

    // Writing the same value without `+` keeps the static shape difference
    // constant at every length, so the union-minus-plain difference grows by
    // exactly the length difference: the growth is the measured bytes.
    let short = engine(2);
    let long = engine(41);
    let short_delta = charge(&short, union_src) - charge(&short, plain_src);
    let long_delta = charge(&long, union_src) - charge(&long, plain_src);
    assert_eq!(
        long_delta - short_delta,
        41 - 2,
        "the union must charge exactly the materialised bytes"
    );

    // A ceiling one unit under the merge's own total sits above the static
    // seed (the total without the growth the `+` charged) and below
    // seed-plus-growth: it refuses the merge and admits the same value
    // written without `+`. Removing the `add_union` charge arm would leave
    // the run under the ceiling, so this is the design's mutation control.
    let total = charge(&long, union_src);
    let ceiling = Budget {
        max_total_value_size: total - 1,
        ..Budget::unlimited()
    };
    let mut refusing = engine(41);
    refusing.budget = ceiling;
    let err = refusing
        .evaluate(&parse(union_src, "comp").expect("parses"))
        .expect_err("the union crosses the ceiling the plain value fits under");
    assert_eq!(err.code(), "X006", "{err}");

    let mut admitting = engine(41);
    admitting.budget = ceiling;
    admitting
        .evaluate(&parse(plain_src, "comp").expect("parses"))
        .expect("the merge-free value fits under the same ceiling");

    // The union still yields the expected value (evaluated under the same
    // controlled environment, never the process ambient).
    let module = parse(union_src, "comp").expect("parses");
    let (value, _) = long.evaluate(&module).expect("evaluates");
    let rendered = active_core::convert::value_to_pretty_json(&value);
    let json: serde_json::Value = serde_json::from_str(&rendered).expect("valid json");
    assert_eq!(
        json["out"],
        serde_json::json!({ "x": "x".repeat(41), "y": 2 })
    );
}

// ---------------------------------------------------------------------------
// L-P15: bounded iteration (spec/grammar.md §2.6, spec/budgets.md §1c)
// ---------------------------------------------------------------------------

fn nested_hundred_source() -> String {
    let nums = (0..100)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!("let nums = [{nums}]\nout = [ [x + y for y in nums] for x in nums ]\n")
}

fn redacted_json(src: &str) -> serde_json::Value {
    let module = parse(src, "comp").unwrap_or_else(|d| panic!("parse failed: {d:?}"));
    let (value, diags) = Engine::hermetic()
        .evaluate(&module)
        .unwrap_or_else(|e| panic!("evaluation failed: {e}"));
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    active_core::convert::value_to_json(&value)
}

#[test]
fn comprehension_output_capped_by_budget() {
    let source = nested_hundred_source();
    let module = parse(&source, "0175").expect("parse");

    // The shipped 100 ms wall budget is a host-dependent backstop; lift it so
    // only the node cap can decide this fixture (ONE CODE ruling).
    let mut engine = Engine::hermetic();
    engine.budget.max_nodes = 1_000;
    engine.budget.max_wall_ms = 60_000;
    let error = engine
        .evaluate(&module)
        .expect_err("the 100x100 expansion exceeds 1000 nodes");
    assert_eq!(error.code(), "X001");
    match &error {
        EvalError::BudgetExceeded { kind, limit, .. } => {
            assert_eq!(*kind, BudgetKind::Nodes);
            assert_eq!(*limit, 1_000);
        }
        other => panic!("expected the node budget, got {other}"),
    }
    let text = error.to_string();
    assert!(
        text.contains("1000"),
        "the diagnostic names the limit: {text}"
    );

    // Materialised size: the authored arena is small; the expansion is what
    // the budget sees. Measured: 111 authored nodes, 30,511 expanded nodes.
    let expanded = active_core::desugar::expand_if_needed(&module, &Budget::default(), None)
        .expect("the default parse cap admits the expansion");
    assert_eq!(expanded.arena.len(), 30_511);

    // The same fixture under a generous budget yields the 100x100 value, so
    // the refusal above is the cap and not a malformed shape.
    let mut generous = Engine::hermetic();
    generous.budget.max_wall_ms = 60_000;
    let (value, diags) = generous.evaluate(&module).expect("generous evaluation");
    assert!(diags.is_empty(), "{diags:?}");
    let json = active_core::convert::value_to_json(&value);
    let out = json["out"].as_array().expect("out is an array");
    assert_eq!(out.len(), 100);
    assert!(out
        .iter()
        .all(|row| row.as_array().is_some_and(|r| r.len() == 100)));
}

#[test]
fn comprehension_small_output_passes() {
    let nums = (0..10)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let source = format!("let nums = [{nums}]\nout = [ [x + y for y in nums] for x in nums ]\n");
    let module = parse(&source, "0175-small").expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_nodes = 1_000;
    engine.budget.max_wall_ms = 60_000;
    let (value, diags) = engine.evaluate(&module).expect("small output passes");
    assert!(diags.is_empty(), "{diags:?}");
    let expected: Vec<Vec<i64>> = (0..10)
        .map(|x| (0..10).map(|y| i64::from(x + y)).collect())
        .collect();
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({ "out": expected })
    );
}

#[test]
fn comprehension_direct_recursion_refuses_statically() {
    let source = "let xs = [xs for x in [1]]\n";
    let module = parse(source, "direct").expect("parse");
    let authored = module.arena.len();

    // The static check refuses before expansion and names the owner.
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("direct recursion refuses");
    assert_eq!(error.code(), "E061");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'xs' is forbidden (E061)"
    );
    assert_eq!(
        module.arena.len(),
        authored,
        "the authored arena is untouched"
    );

    // `expand_if_needed` refuses identically, so no expanded module exists.
    let error = active_core::desugar::expand_if_needed(&module, &Budget::default(), None)
        .expect_err("expansion refuses");
    assert_eq!(error.code(), "E061");
    assert_eq!(module.arena.len(), authored);

    // No value and no charge report: the evaluation seam refuses before the
    // walk, so it returns no expanded module either.
    let error = Engine::hermetic()
        .evaluate(&module)
        .expect_err("evaluation refuses");
    assert_eq!(error.code(), "E061");
    assert!(
        Engine::hermetic()
            .evaluate_seeded_expanded(&module, &Demand::All)
            .is_err(),
        "a refused comprehension produces no expanded module and no charge report"
    );
}

#[test]
fn comprehension_indirect_recursion_refuses_statically() {
    let source = "let ys = xs\nlet xs = [ys for x in [1]]\n";
    let module = parse(source, "indirect").expect("parse");
    let authored = module.arena.len();
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("indirect recursion refuses");
    assert_eq!(error.code(), "E061");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'xs' is forbidden (E061)"
    );
    assert_eq!(module.arena.len(), authored);
    let error = Engine::hermetic()
        .evaluate(&module)
        .expect_err("evaluation refuses");
    assert_eq!(error.code(), "E061");
    assert!(Engine::hermetic()
        .evaluate_seeded_expanded(&module, &Demand::All)
        .is_err());
}

#[test]
fn comprehension_nested_without_recursion_passes() {
    // Spec example (4): the inner element reads the outer binder.
    let value = redacted_json("out = [[x + y for y in [10]] for x in [1, 2]]\n");
    assert_eq!(value["out"], serde_json::json!([[11], [12]]));

    // Nested-binder seeding: the outer binder is in scope in the inner
    // element, and the inner source is read in the enclosing scope.
    let value = redacted_json("let x = [[x + y for y in [10]] for x in [1]]\nout = x\n");
    assert_eq!(value["out"], serde_json::json!([[11]]));
}

#[test]
fn comprehension_budget_charge_is_materialised_not_source() {
    use active_core::eval::cost::gas_model;
    use active_core::secret::SecretProfile;

    let source = nested_hundred_source();
    let module = parse(&source, "0175-gas").expect("parse");
    let budget = Budget::default();
    let expanded = active_core::desugar::expand_if_needed(&module, &budget, None)
        .expect("the default parse cap admits the expansion");
    let gas = gas_model(
        &expanded,
        &budget,
        &Demand::All,
        &SecretProfile::default(),
        None,
    );
    // Computed from the fixture: 30,511 expanded arena nodes; parse 448
    // (source bytes), resolve 30,511, materialise 141,012, total 171,971.
    assert_eq!(expanded.arena.len(), 30_511);
    assert_eq!(gas.parse_units, 448);
    assert_eq!(gas.resolve_units, 30_511);
    assert_eq!(gas.materialise_units, 141_012);
    assert_eq!(gas.total, 171_971);

    // Leg (b), the NC-F1a control: the same fixture at max_nodes=1000 with
    // the wall clock lifted refuses exactly X001.
    let mut engine = Engine::hermetic();
    engine.budget.max_nodes = 1_000;
    engine.budget.max_wall_ms = 60_000;
    let error = engine.evaluate(&module).expect_err("over the node cap");
    assert_eq!(error.code(), "X001");
    assert!(matches!(
        error,
        EvalError::BudgetExceeded {
            kind: BudgetKind::Nodes,
            ..
        }
    ));
}

#[test]
fn comprehension_recursion_diagnostic_names_the_binding() {
    // Clean-name branch: the module carries no material and no Node::Secret,
    // the profile is not truncated, and `xs` is not material.
    let source = "let xs = [xs for x in [1]]\n";
    let module = parse(source, "name").expect("parse");
    let profile = active_core::secret::SecretProfile::analyze(&module);
    assert!(!profile.truncated());
    assert!(profile.redact_authored_text("xs").is_none());
    assert!(
        !module
            .arena
            .iter()
            .any(|node| matches!(node, Node::Secret { .. })),
        "the clean-name main case carries no Node::Secret"
    );
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("direct recursion refuses");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'xs' is forbidden (E061)"
    );

    // The Node::Secret sibling sub-case is the only T-F7 shape carrying a
    // secret node; the whole name is replaced fail-closed.
    let source = "let xs = [xs for x in [1]]\nsibling = secret(\"abc\")\n";
    let module = parse(source, "name-secret").expect("parse");
    assert!(
        module
            .arena
            .iter()
            .any(|node| matches!(node, Node::Secret { .. })),
        "the sub-case carries one Node::Secret"
    );
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("direct recursion refuses");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding '***SECRET***' is forbidden (E061)"
    );

    // Literal-redaction isolation at profile level (Bud's authorized
    // construction, 2026-12-15): a secret("abc") sibling makes analyze
    // collect "abc" as structural literal material, so the containment
    // clause alone redacts an exact copy and a copy embedded in a name,
    // separately from the Node::Secret clause. No construction can yield
    // analyze literal material WITHOUT a Node::Secret node: analyze seeds
    // literals only from Node::Secret locator subtrees (secret.rs:2534-2537,
    // :2611-2621), and schema-default, selected/unselected-profile,
    // Secret-typed-default, blob and benign-literal probes all yield zero
    // literals with zero Node::Secret. The STOP-ITEM was accepted as a
    // prompt defect; secret.rs and SecretProfile::analyze are unchanged.
    let source = "let xs = [xs for x in [1]]\nsibling = secret(\"abc\")\n";
    let module = parse(source, "name-literal").expect("parse");
    let profile = active_core::secret::SecretProfile::analyze(&module);
    assert!(
        profile.redact_authored_text("abc").is_some(),
        "the exact literal is material"
    );
    assert!(
        profile.redact_authored_text("xabc").is_some(),
        "a name embedding the literal is material"
    );
}

#[test]
fn comprehension_e061_precedes_e051_and_s001() {
    // E051 shape: the source let chain cycles, while the element directly
    // recurses. The static E061 check runs first.
    let source = "let loop = loop\nlet xs = [xs for x in loop]\n";
    let module = parse(source, "precedence-e051").expect("parse");
    let error = Engine::hermetic().evaluate(&module).expect_err("E061 wins");
    assert_eq!(error.code(), "E061");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'xs' is forbidden (E061)"
    );

    // S001 shape: an unrelated dependency cycle plus direct recursion.
    let source = "let a = b\nlet b = a\nlet xs = [xs for x in [1]]\nout = xs\n";
    let module = parse(source, "precedence-s001").expect("parse");
    let error = Engine::hermetic().evaluate(&module).expect_err("E061 wins");
    assert_eq!(error.code(), "E061");
    assert!(!error
        .to_string()
        .contains("cycle detected in dependency graph"));
}

#[test]
fn comprehension_dead_check_predicate_not_refused() {
    // A rejected nested check leaves its predicate nodes in the arena but
    // out of the walk. The desugar dead set skips them, so the non-static
    // source is not resolved as E050 and no E061 is invented.
    let dead = "server { schema { check { bad = [ x for x in missing ] } } }\n";
    let (module, errors) = active_core::parse_recovering(dead, "dead", ParseOptions::default());
    assert!(errors.iter().any(|d| d.code == "E020"), "{errors:?}");
    active_core::desugar::check_no_comprehension_recursion(&module)
        .expect("the dead predicate is skipped");
    let (_, diagnostics) = Engine::hermetic()
        .evaluate(&module)
        .expect("resilient evaluation");
    assert!(
        !diagnostics
            .iter()
            .any(|d| d.code == "E050" || d.code == "E051" || d.code == "E061"),
        "{diagnostics:?}"
    );

    // A live check predicate is checked and expands normally: no owner means
    // no E061, and the predicate evaluates.
    let live = "schema { check { ok = [1 for q in [1]] == [1] } }\n";
    let module = parse(live, "live").expect("parse");
    active_core::desugar::check_no_comprehension_recursion(&module)
        .expect("a live check predicate has no enclosing owner");
    let (value, diagnostics) = Engine::hermetic()
        .evaluate(&module)
        .expect("the live predicate evaluates");
    // The live predicate reaches the check phase (its array comparison is
    // T009), and the comprehension is not refused E061/E050/E051.
    assert!(
        diagnostics.iter().any(|d| d.code == "T009"),
        "{diagnostics:?}"
    );
    assert!(
        !diagnostics
            .iter()
            .any(|d| d.code == "E050" || d.code == "E051" || d.code == "E061"),
        "{diagnostics:?}"
    );
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({})
    );
}

#[test]
fn comprehension_source_reading_outer_binder_is_e050() {
    for source in [
        "let x = [[y for y in x] for x in [1]]\n",
        "let x = [[y for y in x.a] for x in [1]]\n",
    ] {
        let module = parse(source, "outer-binder").expect("parse");
        active_core::desugar::check_no_comprehension_recursion(&module)
            .expect("the E061 check does not claim an outer-binder source read");
        let error = Engine::hermetic()
            .evaluate(&module)
            .expect_err("the source rule refuses");
        assert_eq!(error.code(), "E050", "{source:?}");
        assert_ne!(error.code(), "E061");
    }
}

#[test]
fn comprehension_owner_all_enclosing_bindings() {
    // An outer let past an inner field is still an owner.
    let source = "let x = { inner = [x for q in [1]] }\n";
    let module = parse(source, "outer-past-field").expect("parse");
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("the outer let is an owner");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'x' is forbidden (E061)"
    );

    // A field's own spelling is not a resolution: the bare name is W001 and
    // never E061. The inner field alone is a legal shape.
    let source = "t = { inner = [inner for q in [1]] }\n";
    let module = parse(source, "field-spelling").expect("parse");
    active_core::desugar::check_no_comprehension_recursion(&module)
        .expect("field spelling alone is not an owner");
    let value = value_json_resilient(source);
    assert_eq!(value["t"]["inner"], serde_json::json!([null]));

    // A dotted reference resolves to the field's value node; that is an
    // owner and E061 names the field.
    let source = "t = { inner = [t.inner for q in [1]] }\n";
    let module = parse(source, "dotted-field").expect("parse");
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("the dotted field reference is an owner");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'inner' is forbidden (E061)"
    );

    // Nested source reads the outer result: E061 names the outer let.
    let source = "let xs = [[y for y in xs] for x in [1]]\n";
    let module = parse(source, "nested-source").expect("parse");
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("the nested source reads the outer result");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'xs' is forbidden (E061)"
    );

    // Indirect through a let whose inner binder shadows the owner name is
    // legal; its inner source reading the owner refuses.
    let legal = "let xs = [ys for x in [1]]\nlet ys = [xs for xs in [1]]\nout = xs\n";
    let module = parse(legal, "indirect-shadow").expect("parse");
    active_core::desugar::check_no_comprehension_recursion(&module)
        .expect("the inner binder shadows the owner name");
    let value = redacted_json(legal);
    assert_eq!(value["out"], serde_json::json!([[1]]));

    let refusing = "let xs = [ys for x in [1]]\nlet ys = [xs for xs in xs]\n";
    let module = parse(refusing, "indirect-source").expect("parse");
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("the inner source reads the owner");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'xs' is forbidden (E061)"
    );

    // No-owner contexts: profile, patch, live check, annotation, schema
    // slot, named schema and repeated body. A let cycle reached from the
    // comprehension is E051/S001 territory, never E061.
    for source in [
        "let a = b\nlet b = a\nprofile \"p\" { v = [a for q in [1]] }\n",
        "let a = 1\n@patch(\"x\", [a for q in [1]])\nx = 0\n",
        "schema { check { ok = [1 for q in [1]] == [1] } }\n",
        "# @constraint: value >= 1\nlet a = 1\nt = { v = [a for q in [1]] }\n",
        "# @constraint: [value for q in [1]] == [1]\nt = 1\n",
        "schema { t = Table { v = Int(default = [1 for q in [1]]) } }\n",
        "schema { named = Table { v = Int(default = [1 for q in [1]]) } }\n",
        "t { a = [1 for q in [1]] }\nt { a = 2 }\n",
    ] {
        let module = parse(source, "no-owner").expect("parse");
        active_core::desugar::check_no_comprehension_recursion(&module)
            .unwrap_or_else(|error| panic!("no owner must not refuse: {source:?}: {error}"));
    }

    // The comprehension inside the let's definition refuses with the let as
    // its owner.
    let source = "let a = [a for q in [1]]\n";
    let module = parse(source, "let-owner").expect("parse");
    let error = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("the let is the owner");
    assert_eq!(
        error.to_string(),
        "comprehension recursion through binding 'a' is forbidden (E061)"
    );

    // L-P23: Match is transparent for owner search. A Match's arms inherit
    // the binder stack at the Match's position; the scrutinee is
    // root-anchored and never binder-bound.
    let cases = [
        // A comprehension in a Match arm that reads an enclosing let owner
        // refuses E061 naming the let.
        (
            "match-arm-owner",
            "let x = [match state { \"a\" => [x for q in [1]], _ => [0] } for y in [1]]\nstate = \"a\"\n",
            Some("x"),
        ),
        // Binder shadowing inside the arm is legal.
        (
            "match-arm-binder-shadow",
            "let x = 1\nstate = \"a\"\nout = [match state { \"a\" => [x for x in [1]], _ => [0] } for y in [1]]\n",
            None,
        ),
        // A Match in the element whose arm uses the element binder is legal.
        (
            "match-element-binder",
            "state = \"a\"\nout = [match state { \"a\" => x, _ => 0 } for x in [1]]\n",
            None,
        ),
        // A Match in a comprehension source whose scrutinee names the
        // enclosing let is free in source scope: E061.
        (
            "match-source-free",
            "let x = [[y for y in match x { \"a\" => [1], _ => [2] }] for q in [1]]\n",
            Some("x"),
        ),
        // A Match scrutinee Ident whose head names the enclosing let is
        // free even though it sits inside the element.
        (
            "match-scrutinee-let-head",
            "let x = { inner = \"a\", out = [match x.inner { \"a\" => 1, _ => 0 } for q in [1]] }\n",
            Some("x"),
        ),
        // A scrutinee path to a sibling leaf reads only that leaf; the
        // containing table is not an input to the comprehension.
        (
            "match-scrutinee-field-descendant",
            "state = { inner = \"a\", out = [match state.inner { \"a\" => 1, _ => 0 } for q in [1]] }\n",
            None,
        ),
        // A scrutinee naming the whole containing table does read the
        // comprehension result and remains E061.
        (
            "match-scrutinee-field-owner",
            "state = { inner = \"a\", out = [match state { \"a\" => 1, _ => 0 } for q in [1]] }\n",
            Some("state"),
        ),
        // An unrelated scrutinee inside the comprehension is legal.
        (
            "match-scrutinee-unrelated",
            "state = \"a\"\nout = [match state { \"a\" => 1, _ => 0 } for q in [1]]\n",
            None,
        ),
    ];
    for (name, source, owner) in cases {
        let module = parse(source, name).expect("parse");
        let result = active_core::desugar::check_no_comprehension_recursion(&module);
        match owner {
            Some(owner) => {
                let error = result
                    .err()
                    .unwrap_or_else(|| panic!("{name}: expected E061"));
                assert_eq!(error.code(), "E061", "{name}");
                assert!(
                    error.to_string().contains(&format!("'{owner}'")),
                    "{name}: {error}"
                );
            }
            None => {
                assert!(
                    result.is_ok(),
                    "{name}: {}",
                    result
                        .err()
                        .map(|error| error.to_string())
                        .unwrap_or_default()
                );
            }
        }
    }
}

fn hand_module(nodes: Vec<Node>, bindings: &[(&str, u32)], root: Option<u32>) -> Module {
    let mut module = parse("out = 1\n", "hand").expect("parse");
    module.arena.clear();
    module.graph.clear();
    module.node_to_graph.clear();
    for node in nodes {
        module.add_node(node);
    }
    module.bindings = bindings
        .iter()
        .map(|(name, id)| ((*name).to_string(), active_core::NodeId(*id)))
        .collect();
    module.root = root.map(active_core::NodeId);
    module.node_spans.clear();
    module.node_files.clear();
    module
}

#[test]
fn comprehension_shared_node_tie_break() {
    // One array is the value of two fields and two lets. Every name is an
    // owner at distance 1; the tie-break is name byte order, so 'a' wins
    // (fields and bindings are both considered on the shared node).
    let table = Node::Table {
        fields: Default::default(),
    };
    let comp = Node::Comprehension {
        element: active_core::NodeId(0),
        binder: "q".to_string(),
        source: active_core::NodeId(0),
    };
    let array = Node::Array {
        elements: vec![active_core::NodeId(1)],
    };
    let literal = Node::Literal(Value::Int(1));
    let reference = Node::Ref(active_core::NodeId(2));
    let mut module = hand_module(
        vec![table, comp, array, literal, reference],
        &[("x", 2), ("y", 2)],
        Some(0),
    );
    // Root table fields a and b both point at node 2.
    if let Some(Node::Table { fields }) = module.get_mut(active_core::NodeId(0)) {
        fields.insert("a".to_string(), active_core::NodeId(2));
        fields.insert("b".to_string(), active_core::NodeId(2));
    }
    // Comprehension element -> Ref(2); source -> Array(literal).
    if let Some(Node::Comprehension {
        element, source, ..
    }) = module.get_mut(active_core::NodeId(1))
    {
        *element = active_core::NodeId(4);
        *source = active_core::NodeId(5);
    }
    // Node 5 is a static source array; append it after the five nodes.
    module.add_node(Node::Array {
        elements: vec![active_core::NodeId(3)],
    });
    let first = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("shared-node recursion refuses")
        .to_string();
    assert_eq!(
        first,
        "comprehension recursion through binding 'a' is forbidden (E061)"
    );
    let second = active_core::desugar::check_no_comprehension_recursion(&module)
        .expect_err("shared-node recursion refuses")
        .to_string();
    assert_eq!(
        first, second,
        "the named owner is byte-identical across runs"
    );
}

#[test]
fn comprehension_expansion_over_parse_cap_refuses_e029() {
    use std::time::Instant;

    // n = floor(sqrt(10,000)) + 1 = 101, so 101x101 element copies exceed
    // the explicit 10,000-node parse cap. The authored arena stays far
    // below it. No committed fixture: the test generates the document.
    let nums = (0..101)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let source = format!("let nums = [{nums}]\nout = [ [x + y for y in nums] for x in nums ]\n");
    let options = ParseOptions {
        max_nodes: 10_000,
        ..ParseOptions::default()
    };
    let module = parse_with(&source, "nc-f1b", options).expect("the authored arena fits");
    assert!(
        module.arena.len() < 10_000,
        "authored arena {}",
        module.arena.len()
    );
    let started = Instant::now();
    let error = active_core::desugar::expand_if_needed(&module, &Budget::default(), None)
        .expect_err("the expansion crosses the parse cap");
    let elapsed = started.elapsed();
    assert_eq!(error.code(), "E029");
    assert_ne!(error.code(), "X001");
    assert!(
        elapsed.as_secs() < 60,
        "the bounded break run finished in {elapsed:?}"
    );
}
