//! Incremental evaluation tests (C-055, spec/performance.md §4).
//!
//! Drives the real shipped path (`parse` → `evaluate_incremental`)
//! and asserts the testing contract: a 10k-node document evaluates
//! correctly with spot-checked values; a leaf edit recomputes
//! O(chain depth) nodes instead of N; env/secret/interpolation
//! edits invalidate exactly the affected cone; profile and budget
//! switches clear the memo; a steady-state re-evaluation serves
//! everything from the memo with zero recomputes.

use active_core::{parse, Budget, Demand, Engine, IncrementalMemo, Value};
use std::collections::HashMap;

/// 50 tables × 200 chained keys, mirroring `benches/eval.rs` so the
/// contract test and the tracked benchmark measure the same shape.
fn doc_10k() -> String {
    let mut out = String::new();
    for t in 0..50 {
        out.push_str(&format!("[t{t}]\n"));
        out.push_str(&format!("k0 = {t}\n"));
        for k in 1..200 {
            out.push_str(&format!("k{k} = k{} + 1\n", k - 1));
        }
    }
    out
}

#[test]
fn memo_invalidates_when_a_blob_media_type_becomes_material() {
    // The media-material bit rides the ContentAddressed fingerprint:
    // adding `secret(m)` elsewhere must not serve a memoized untainted
    // blob (the LSP reuses this memo across edits).
    let mut env = HashMap::new();
    env.insert("R13MEMO".to_string(), "ENVSECRET-media".to_string());
    let engine = Engine::hermetic().with_env(env);
    let first = parse("m = env.R13MEMO\nf = blob(m, \"data\")\n", "memo-blob").expect("parse");
    let mut memo = IncrementalMemo::default();
    let (before, _) = engine
        .evaluate_incremental(&first, &mut memo)
        .expect("evaluate");
    let before_json = active_core::convert::value_to_json(&before);
    assert_eq!(
        before_json["f"]["$active.blob"]["tainted"], false,
        "{before_json}"
    );

    let second = parse(
        "m = env.R13MEMO\nf = blob(m, \"data\")\nk = secret(m)\n",
        "memo-blob-tainted",
    )
    .expect("parse");
    let (after, _) = engine
        .evaluate_incremental(&second, &mut memo)
        .expect("evaluate");
    let after_json = active_core::convert::value_to_json(&after);
    assert_eq!(
        after_json["f"]["$active.blob"]["tainted"], true,
        "stale memo served an untainted blob: {after_json}"
    );
    assert_eq!(
        after_json["f"]["$active.blob"]["media_type"], "***SECRET***",
        "{after_json}"
    );
}

fn nested<'v>(value: &'v Value, table: &str, key: &str) -> &'v Value {
    match value {
        Value::Table(map) => match map.get(table) {
            Some(Value::Table(inner)) => inner
                .get(key)
                .unwrap_or_else(|| panic!("{table}.{key} missing")),
            other => panic!("table {table} missing: {other:?}"),
        },
        other => panic!("root table expected: {other:?}"),
    }
}

fn int(value: &Value) -> i64 {
    match value {
        Value::Int(n) => *n,
        other => panic!("int expected: {other:?}"),
    }
}

fn json(value: &Value) -> String {
    active_core::convert::value_to_pretty_json(value)
}

fn engine_10k() -> Engine {
    // Debug-profile test builds evaluate ~10× slower than the
    // optimized profile criterion measures; the wall clock is a
    // production backstop, not what these tests assert (counts and
    // values), so the 10k tests lift it. Node/depth/size budgets
    // stay at their shipped defaults.
    let mut engine = Engine::new();
    engine.budget.max_wall_ms = active_core::eval::UNLIMITED;
    engine
}

#[test]
fn incremental_matches_full_evaluation_on_10k() {
    let src = doc_10k();
    let module = parse(&src, "incremental").expect("must parse");
    let engine = engine_10k();

    let (full, _) = engine.evaluate(&module).expect("must evaluate");
    let mut memo = IncrementalMemo::default();
    let (incr, _) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    // Same input, same value tree — byte for byte.
    assert_eq!(json(&incr), json(&full));
    // Spot-check first, middle, and last chains.
    assert_eq!(int(nested(&incr, "t0", "k199")), 199);
    assert_eq!(int(nested(&incr, "t25", "k199")), 25 + 199);
    assert_eq!(int(nested(&incr, "t49", "k199")), 49 + 199);
    // A node-keyed store never shares an entry between two nodes, so a
    // first call serves nothing: every node is evaluated and minted
    // under its own identity (L-P30).
    assert_eq!(memo.last_memo_hits, 0);
    assert!(memo.last_eval_count >= 10_000, "{}", memo.last_eval_count);
}

#[test]
fn leaf_edit_recomputes_only_the_affected_chain() {
    let src = doc_10k();
    let module = parse(&src, "incremental").expect("must parse");
    let engine = engine_10k();
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    let full_count = memo.last_eval_count;
    let first_hits = memo.last_memo_hits;

    // Edit to a value no other chain holds: the whole edited
    // chain's fingerprints are novel, so invalidation must travel
    // its full depth (a small edit like 0→1 would alias t1's
    // identical chain and prove nothing about propagation).
    let edited = src.replacen("k0 = 0\n", "k0 = 100000\n", 1);
    assert_ne!(edited, src, "fixture must contain the leaf");
    let module2 = parse(&edited, "incremental").expect("must parse");
    let (value, _) = engine
        .evaluate_incremental(&module2, &mut memo)
        .expect("must evaluate");

    // The edited chain moved by exactly the delta; others did not.
    assert_eq!(int(nested(&value, "t0", "k199")), 100_199);
    assert_eq!(int(nested(&value, "t1", "k199")), 1 + 199);
    assert_eq!(int(nested(&value, "t49", "k199")), 49 + 199);
    // Sub-linear: one 200-deep chain re-evaluates out of 10k nodes.
    assert!(
        memo.last_eval_count * 15 < full_count,
        "recomputed {} of {full_count}",
        memo.last_eval_count
    );
    // Exact coverage: every walked node either hits or evaluates,
    // so the two calls account for the same walk.
    assert_eq!(
        memo.last_memo_hits + memo.last_eval_count,
        full_count + first_hits,
    );
}

#[test]
fn edit_aliasing_an_existing_value_reevaluates_only_its_chain() {
    // Companion to the propagation test above: editing t0's leaf from 0
    // to 1 makes its chain structurally identical to t1's (1..200). A
    // node-keyed store serves by identity, so t1's entries are never
    // consulted for t0: only t0's chain re-evaluates, and every value is
    // still exact (L-P30).
    let src = doc_10k();
    let module = parse(&src, "incremental").expect("must parse");
    let engine = engine_10k();
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");

    let edited = src.replacen("k0 = 0\n", "k0 = 1\n", 1);
    let module2 = parse(&edited, "incremental").expect("must parse");
    let (value, _) = engine
        .evaluate_incremental(&module2, &mut memo)
        .expect("must evaluate");
    assert_eq!(int(nested(&value, "t0", "k199")), 200);
    assert_eq!(int(nested(&value, "t1", "k199")), 200);
    // The chain's keys, their reference nodes (`t0.kN/#0`, dependents of
    // the edited key), and the root: reachability, not the whole document.
    assert!(
        memo.last_eval_count <= 410,
        "only the edited chain may re-evaluate: {}",
        memo.last_eval_count
    );
}

#[test]
fn steady_state_reevaluation_serves_everything_from_memo() {
    let src = "a = 1\nb = a + 1\n[c]\nd = \"${b}!\"\n";
    let module = parse(src, "incremental").expect("must parse");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert!(memo.last_eval_count > 0);
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(
        memo.last_eval_count, 0,
        "nothing changed, nothing recomputes"
    );
    assert!(memo.last_memo_hits > 0);
}

#[test]
fn env_change_invalidates_only_readers() {
    let src = "a = env.ACTIVE_INC_A ?: \"x\"\nb = a\nc = 1\nd = c\n";
    let module = parse(src, "incremental").expect("must parse");
    let mut memo = IncrementalMemo::default();
    let empty: HashMap<String, String> = HashMap::new();
    let (first, _) = Engine::new()
        .with_env(empty)
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    let full_count = memo.last_eval_count;
    assert!(json(&first).contains("\"x\""), "{}", json(&first));

    let changed = HashMap::from([("ACTIVE_INC_A".to_string(), "y".to_string())]);
    let (second, _) = Engine::new()
        .with_env(changed)
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    let rendered = json(&second);
    assert!(rendered.contains("\"y\""), "{rendered}");
    assert!(!rendered.contains("\"x\""), "{rendered}");
    // The env node and its dependent re-evaluate; the `c`/`d`
    // cone keeps its memoized values.
    assert!(
        memo.last_eval_count < full_count,
        "recomputed {} of {full_count}",
        memo.last_eval_count
    );
}

#[test]
fn interpolation_edit_propagates_through_dependents_only() {
    let src = "name = \"a\"\ngreeting = \"hi ${name}\"\nother = 1\n";
    let module = parse(src, "incremental").expect("must parse");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    let full_count = memo.last_eval_count;

    let edited = src.replace("name = \"a\"", "name = \"b\"");
    let module2 = parse(&edited, "incremental").expect("must parse");
    let (value, _) = engine
        .evaluate_incremental(&module2, &mut memo)
        .expect("must evaluate");
    let rendered = json(&value);
    assert!(rendered.contains("hi b"), "{rendered}");
    assert!(memo.last_eval_count < full_count);
    assert!(memo.last_memo_hits > 0, "untouched nodes must hit");
}

#[test]
fn secret_edit_propagates_and_stays_redacted() {
    let src = "pw = \"s3cr3t-1\"\ntoken = secret(pw)\nplain = 1\n";
    let module = parse(src, "incremental").expect("must parse");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");

    let edited = src.replace("s3cr3t-1", "s3cr3t-2");
    let module2 = parse(&edited, "incremental").expect("must parse");
    let (value, _) = engine
        .evaluate_incremental(&module2, &mut memo)
        .expect("must evaluate");
    let rendered = json(&value);
    // The tainted copy stays redacted on every export path; the
    // operator's own plain-text locator still exports under its own
    // key by design, so the test pins redaction to `token`, not to
    // the whole document.
    assert!(
        rendered.contains("\"token\": \"***SECRET***\""),
        "{rendered}"
    );
    match &value {
        Value::Table(map) => match map.get("token") {
            Some(Value::Secret(s)) => assert_eq!(s.as_str(), "s3cr3t-2"),
            other => panic!("secret expected: {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}

#[test]
fn profile_switch_clears_the_memo() {
    let src = "active_profile = \"dev\"\nbase = 1\nprofile \"dev\" {\nbase = 2\n}\n";
    let module = parse(src, "incremental").expect("must parse");
    let mut memo = IncrementalMemo::default();
    let mut dev = Engine::new();
    dev.profile_override = Some("dev".to_string());
    let (first, _) = dev
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    let full_count = memo.last_eval_count;
    assert!(full_count > 0);

    // Same profile: steady state, zero recomputes.
    dev.evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(memo.last_eval_count, 0);

    // Different profile: config token changes, the store clears,
    // and the walk evaluates everything again.
    let mut prod = Engine::new();
    prod.profile_override = Some("other".to_string());
    let (second, _) = prod
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(memo.last_eval_count, full_count);
    assert_ne!(json(&first), json(&second));
}

#[test]
fn budget_and_resilient_changes_clear_the_memo() {
    // The config token is (resilient, profile, budget) compared by
    // value: touching any of them re-evaluates everything, so a
    // tightened budget or a strictness flip can never serve values
    // vetted under looser rules.
    let src = "a = 1\nb = a\n";
    let module = parse(src, "incremental").expect("must parse");
    let mut memo = IncrementalMemo::default();
    let mut engine = Engine::new();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    let full_count = memo.last_eval_count;
    assert!(full_count > 0);
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(memo.last_eval_count, 0);

    engine.budget.max_wall_ms = 30_000;
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(memo.last_eval_count, full_count);

    engine.resilient = false;
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(memo.last_eval_count, full_count);
}

#[test]
fn moved_ident_serves_the_current_span() {
    // Regression test for the W001 stale-span bug: an unresolved
    // identifier moved across lines must report its CURRENT line
    // under incremental evaluation, exactly as a full evaluation
    // does. Memoized diagnostics carry positions from an earlier
    // parse; the hit path re-anchors them (eval/mod.rs).
    let first = "x = nosuch\n";
    let module = parse(first, "incremental").expect("must parse");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    let (_, diags1) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(diags1.iter().filter(|d| d.code == "W001").count(), 1);
    assert_eq!(diags1[0].span.as_ref().map(|s| s.line), Some(1));

    let moved = "\n\nx = nosuch\n";
    let module2 = parse(moved, "incremental").expect("must parse");
    let (_, diags2) = engine
        .evaluate_incremental(&module2, &mut memo)
        .expect("must evaluate");
    let (_, fresh) = engine.evaluate(&module2).expect("must evaluate");
    assert_eq!(diags2.len(), fresh.len(), "{diags2:?} vs {fresh:?}");
    for (served, expected) in diags2.iter().zip(fresh.iter()) {
        assert_eq!(served.code, expected.code);
        assert_eq!(
            served.span.as_ref().map(|s| (s.line, s.column)),
            expected.span.as_ref().map(|s| (s.line, s.column)),
            "stale span served: {served:?}"
        );
    }
    assert_eq!(
        diags2[0].span.as_ref().map(|s| s.line),
        Some(3),
        "{diags2:?}"
    );
}

#[test]
fn moved_table_merge_serves_the_current_locations() {
    // L-P12: a table `+` conflict is anchored to the `+` node and its
    // message names both operand positions (unify::describe_source).
    // Memoized diagnostics carry positions from an earlier parse, so a
    // pure line shift must re-derive the span AND the message — the
    // W001 stale-span bug's merge-side twin.
    let first = "a = { k = 1 }\nb = { k = 2 }\nc = a + b\n";
    let module = parse(first, "incremental").expect("must parse");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    let (_, diags1) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    let conflict1 = diags1
        .iter()
        .find(|d| d.code == "E046")
        .expect("a conflict is reported");
    assert_eq!(
        conflict1.span.as_ref().map(|s| s.line),
        Some(3),
        "{conflict1:?}"
    );
    assert!(conflict1.message.contains("line 3"), "{conflict1:?}");

    let shifted = "\n\na = { k = 1 }\nb = { k = 2 }\nc = a + b\n";
    let module2 = parse(shifted, "incremental").expect("must parse");
    let (_, diags2) = engine
        .evaluate_incremental(&module2, &mut memo)
        .expect("must evaluate");
    assert!(
        memo.last_memo_hits > 0,
        "a line shift must still serve the untouched operands from the memo"
    );
    // Positions are not fingerprinted, so a pure shift recomputes nothing —
    // which is what forces the hit path to re-render the conflict message
    // rather than serve the cached one.
    assert_eq!(
        memo.last_eval_count, 0,
        "a pure line shift must be a memo no-op"
    );
    let (_, fresh) = engine.evaluate(&module2).expect("must evaluate");
    let conflict2 = diags2
        .iter()
        .find(|d| d.code == "E046")
        .expect("a conflict is reported");
    let expected = fresh
        .iter()
        .find(|d| d.code == "E046")
        .expect("a conflict is reported");
    assert_eq!(
        conflict2.span.as_ref().map(|s| (s.line, s.column)),
        expected.span.as_ref().map(|s| (s.line, s.column)),
        "stale merge span served: {conflict2:?}"
    );
    assert_eq!(
        conflict2.message, expected.message,
        "stale merge message served"
    );
    assert_eq!(
        conflict2.span.as_ref().map(|s| s.line),
        Some(5),
        "{conflict2:?}"
    );
    assert!(conflict2.message.contains("line 5"), "{conflict2:?}");
}

#[test]
fn errors_match_between_full_and_incremental() {
    // Hard failures abort before any memo write, but pin it: a
    // cyclic document fails identically on both paths, and the
    // memo stays empty so the next good document populates cleanly.
    let src = "a = b\nb = a\n";
    let module = parse(src, "incremental").expect("must parse");
    let engine = Engine::new();
    let full = engine.evaluate(&module).expect_err("cycle must fail");
    let mut memo = IncrementalMemo::default();
    let incr = engine
        .evaluate_incremental(&module, &mut memo)
        .expect_err("cycle must fail");
    assert_eq!(full.to_string(), incr.to_string());
    assert_eq!(memo.last_eval_count, 0);
    assert_eq!(memo.last_memo_hits, 0);
}

#[test]
fn schema_doc_evaluates_identically_under_incremental() {
    // Schema nodes have no stable fingerprint and re-evaluate every
    // call — steady state never reaches zero here — but the VALUES
    // must still match a full evaluation exactly, diagnostics
    // included. (Validation itself re-runs post-walk either way.)
    let src = "schema = { port = Int }\nport = 8080\n";
    let module = parse(src, "incremental").expect("must parse");
    let engine = Engine::new();
    let (full, full_diags) = engine.evaluate(&module).expect("must evaluate");
    let mut memo = IncrementalMemo::default();
    let (incr, incr_diags) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(json(&incr), json(&full));
    assert_eq!(incr_diags.len(), full_diags.len());
    let (again, _) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    assert_eq!(json(&again), json(&full));
}

#[test]
fn memo_debug_reports_shape_not_content() {
    // The memo holds evaluated values (including plaintext
    // intermediates — unavoidable and same-process, like the
    // evaluator's own value map), so its `Debug` impl must never
    // dump document content into logs: shape only.
    let src = "pw = \"s3cr3t-debug\"\ntoken = secret(pw)\n";
    let module = parse(src, "incremental").expect("must parse");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    let rendered = format!("{memo:?}");
    assert!(!rendered.contains("s3cr3t-debug"), "{rendered}");
    assert!(!rendered.contains("Secret"), "{rendered}");
    assert!(rendered.contains("entries"), "{rendered}");
}

#[test]
fn store_eviction_keeps_a_working_set_under_version_churn() {
    // LANG-K-006: the memo is capped at `max(1024, 4 x arena nodes)`
    // entries. Past the cap it drops about half instead of clearing, so a
    // long edit history cannot grow it without bound while a repeat call
    // still finds most of its fingerprints. Churn guarantees the trip;
    // values stay exact throughout.
    // Key names churn with the version: node identities accumulate, so
    // the LRU cap is exercised even though the document's shape is fixed
    // (L-P30 per-node store). Values stay exact throughout.
    fn version(v: i64) -> String {
        (0..600)
            .map(|k| format!("v{v}_k{k} = {}\n", v * 1000 + k as i64))
            .collect()
    }
    // Structural eviction assertion: lift the load-dependent clock.
    let mut engine = Engine::new();
    engine.budget.max_wall_ms = 60_000;
    let mut memo = IncrementalMemo::default();
    let mut evicted = None;

    for v in 0..30 {
        let src = version(v);
        let module = parse(&src, "incremental").expect("must parse");
        let (first, _) = engine
            .evaluate_incremental(&module, &mut memo)
            .expect("must evaluate");
        let full_count = memo.last_eval_count;
        assert!(full_count > 500, "{full_count}");
        let last = format!("v{v}_k599");
        match &first {
            Value::Table(map) => assert_eq!(
                int(map.get(&last).expect("k599 present")),
                v * 1000 + 599,
                "wrong values at v{v}"
            ),
            other => panic!("table expected: {other:?}"),
        }
        // The cap is applied at the end of the call, so a shrink between
        // versions is the eviction.
        // LRU evicts to the cap, so the length can plateau at the cap
        // between versions; the call's own counter is the signal.
        let dropped = memo.last_evicted > 0;

        let (second, _) = engine
            .evaluate_incremental(&module, &mut memo)
            .expect("must evaluate");
        assert_eq!(json(&second), json(&first), "repeat diverged at v{v}");
        if dropped {
            // Per-node LRU evicts the oldest identities; the version just
            // evaluated was touched last, so the repeat still serves every
            // current node. The working set never collapses.
            assert_eq!(
                memo.last_eval_count, 0,
                "the current version must stay resident at v{v}"
            );
            evicted = Some(v);
            break;
        }
        assert_eq!(memo.last_eval_count, 0, "no eviction yet at v{v}");
    }
    let v = evicted.expect("the cap must trip within 30 novel versions");
    // The store still answers correctly and stays within the cap.
    let module = parse(&version(v), "incremental").expect("must parse");
    let (value, _) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("must evaluate");
    match &value {
        Value::Table(map) => assert_eq!(
            int(map.get(&format!("v{v}_k0")).expect("k0 present")),
            v * 1000,
            "values stay exact after eviction"
        ),
        other => panic!("table expected: {other:?}"),
    }
    let cap = module.arena.len().saturating_mul(4).max(1024);
    assert!(
        memo.len() <= cap,
        "{} entries past the cap {cap}",
        memo.len()
    );
}

#[test]
fn memo_does_not_serve_a_lazy_env_fallback_across_engines() {
    // A fallback value cannot be hashed; the memo must not serve one
    // engine's answer to another (or to an engine without a fallback).
    use std::sync::Arc;
    let module = parse("x = env.MEMO_FALLBACK_MISSING\n", "memo-fallback").expect("parse");
    let mut memo = IncrementalMemo::default();
    let x_of = |value: &Value| match value {
        Value::Table(map) => map.get("x").cloned().expect("x"),
        other => panic!("expected table, got {other:?}"),
    };
    let first = Engine::hermetic()
        .with_env_fallback(Arc::new(|name: &str| {
            (name == "MEMO_FALLBACK_MISSING").then(|| "FIRST".to_string())
        }))
        .evaluate_incremental(&module, &mut memo)
        .expect("first")
        .0;
    assert!(matches!(x_of(&first), Value::String(s) if s == "FIRST"));
    let second = Engine::hermetic()
        .with_env_fallback(Arc::new(|name: &str| {
            (name == "MEMO_FALLBACK_MISSING").then(|| "SECOND".to_string())
        }))
        .evaluate_incremental(&module, &mut memo)
        .expect("second")
        .0;
    assert!(matches!(x_of(&second), Value::String(s) if s == "SECOND"));
    let none = Engine::hermetic()
        .evaluate_incremental(&module, &mut memo)
        .expect("none")
        .0;
    assert!(matches!(x_of(&none), Value::Null));
}

#[test]
fn memo_eviction_keeps_a_working_set_instead_of_clearing() {
    // LANG-K-006: past the cap the store used to clear entirely, so a
    // long-lived memo alternated between full hits and zero. Eviction now
    // drops about half; a few hundred distinct small documents must leave
    // a substantial working set behind, not a handful of fresh entries.
    let engine = Engine::new();
    let mut memo = active_core::IncrementalMemo::default();

    let mut evictions = 0;
    for i in 0..400 {
        // Fresh key names every document: identities accumulate, so the
        // per-node LRU cap is reached without relying on fingerprint
        // deduplication (L-P30).
        let src = format!("a{i} = {i}\nb{i} = a{i} + 1\nc{i} = b{i} + 1\n");
        let module = parse(&src, "memo-evict").expect("parse");
        engine
            .evaluate_incremental(&module, &mut memo)
            .expect("evaluate");
        let len = memo.len();
        if memo.last_evicted > 0 {
            // An eviction just happened. Partial eviction leaves roughly
            // half the store; clear-all would leave only this call's
            // fresh entries.
            evictions += 1;
            assert!(
                len > 100,
                "eviction dropped to {len} entries (a clear-all cliff)"
            );
        }
    }
    assert!(evictions >= 1, "the cap was never reached");
    assert!(
        memo.len() <= 1024 + 8,
        "{} entries past the cap",
        memo.len()
    );
}

#[test]
fn a_memo_hit_replays_the_union_growth_charge() {
    // L-P12 review: two structurally identical `+` nodes share one memo
    // entry. The accountant is a walk side effect, so a hit must replay the
    // charge the minting evaluation paid; otherwise the second union is free
    // and an incremental run accepts a document a fresh run refuses (X006).
    let src = "let a = { x = env.PAD }\nlet b = { y = 2 }\nout1 = a + b\nout2 = a + b\n";
    let module = parse(src, "inc").expect("parses");
    let env = HashMap::from([("PAD".to_string(), "x".repeat(41))]);
    let engine = Engine::hermetic().with_env(env.clone());
    let total = engine
        .evaluate_demanded(&module, &Demand::All)
        .expect("evaluates")
        .charge
        .total;
    // The ceiling admits one union's growth but not both.
    let mut tight = Engine::hermetic().with_env(env);
    tight.budget = Budget {
        max_total_value_size: total - 1,
        ..Budget::unlimited()
    };
    assert_eq!(
        tight
            .evaluate(&module)
            .expect_err("a fresh run pays both unions")
            .code(),
        "X006"
    );
    let mut memo = IncrementalMemo::default();
    assert_eq!(
        tight
            .evaluate_incremental(&module, &mut memo)
            .expect_err("the second union is a memo hit, not a free pass")
            .code(),
        "X006"
    );
}

#[test]
fn a_capped_merge_diagnostic_is_not_memoized_away() {
    // The 1024 global E046 cap suppresses the last conflict in traversal
    // order. That node must not be memoized with an empty diagnostic slice:
    // after an edit frees one slot, a warm run must report the same 1024
    // conflicts a fresh run does.
    let mut src = String::new();
    for i in 0..1025 {
        src.push_str(&format!("out{i} = {{ k{i} = 1 }} + {{ k{i} = 2 }}\n"));
    }
    let module = parse(&src, "inc").expect("parses");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let mut memo = IncrementalMemo::default();
    let (_, first) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("resilient evaluation");
    let reported: std::collections::HashSet<String> = first
        .iter()
        .filter(|d| d.code == "E046")
        .filter_map(|d| d.path.clone())
        .collect();
    assert_eq!(reported.len(), 1024, "the cap fills");
    let suppressed = (0..1025)
        .map(|i| format!("k{i}"))
        .find(|key| !reported.contains(key))
        .expect("one conflict is suppressed");
    // Make a different conflict agree, freeing the slot the suppressed node
    // needs without touching that node's structure.
    let edited_key = (0..1025)
        .map(|i| format!("k{i}"))
        .find(|key| *key != suppressed && reported.contains(key))
        .expect("another conflict");
    let index: usize = edited_key[1..].parse().expect("index");
    let edited = src.replace(
        &format!("{{ k{index} = 2 }}"),
        &format!("{{ k{index} = 1 }}"),
    );
    let edited_module = parse(&edited, "inc").expect("parses");
    let (_, fresh) = engine.evaluate(&edited_module).expect("resilient");
    let fresh_conflicts = fresh.iter().filter(|d| d.code == "E046").count();
    let (_, warm) = engine
        .evaluate_incremental(&edited_module, &mut memo)
        .expect("resilient");
    let warm_conflicts = warm.iter().filter(|d| d.code == "E046").count();
    assert_eq!(fresh_conflicts, 1024, "one slot was freed");
    assert_eq!(
        warm_conflicts, fresh_conflicts,
        "a capped diagnostic must not be memoized away"
    );
}

#[test]
fn a_moved_material_key_conflict_keeps_a_stable_diagnostic() {
    // A collapsed table conflict sits at the union root, which has no stable
    // document path. A memo hit on a moved expression must serve the same
    // path and message a fresh run produces (L-P12 review).
    let src = "let pw = \"hunter2\"\nlet k = secret(pw)\n\
               let a = { hunter2 = 1 }\nlet b = { hunter2 = 2 }\nout = a + b\n";
    let moved = src.replace("out = a + b", "other = a + b");
    let module = parse(src, "inc").expect("parses");
    let moved_module = parse(&moved, "inc").expect("parses");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    let (_, cold) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("resilient");
    let (_, warm) = engine
        .evaluate_incremental(&moved_module, &mut memo)
        .expect("resilient");
    let cold_conflict = cold.iter().find(|d| d.code == "E046").expect("cold E046");
    let warm_conflict = warm.iter().find(|d| d.code == "E046").expect("warm E046");
    assert_eq!(
        warm_conflict.path, cold_conflict.path,
        "a moved expression must not serve a stale path"
    );
    assert_eq!(
        warm_conflict.message, cold_conflict.message,
        "a moved expression must not serve a stale message"
    );
}

#[test]
fn a_material_env_edit_invalidates_a_redacted_merge() {
    // Merge redaction consults every material env value, but no node
    // fingerprint covers a value the expression does not read. A warm hit
    // must not serve the previous env's tree (L-P12 review).
    let src = "token = secret(env.PW)\na = { x = \"hunter2\" }\n\
               b = { x = \"hunter2\" }\nout = a + b\n";
    let module = parse(src, "inc").expect("parses");
    let mut memo = IncrementalMemo::default();
    let warm_engine =
        Engine::hermetic().with_env(HashMap::from([("PW".to_string(), "hunter2".to_string())]));
    let (_, warm) = warm_engine
        .evaluate_incremental(&module, &mut memo)
        .expect("warm");
    assert!(
        warm.iter().any(|d| d.code == "E046"),
        "the copies are material under the first env: {warm:?}"
    );
    let changed =
        Engine::hermetic().with_env(HashMap::from([("PW".to_string(), "other".to_string())]));
    let (value, diags) = changed
        .evaluate_incremental(&module, &mut memo)
        .expect("incremental under the new env");
    let (cold_value, cold_diags) = changed.evaluate(&module).expect("cold");
    assert_eq!(
        json(&value),
        json(&cold_value),
        "a warm hit must match a cold run after the env edit"
    );
    assert_eq!(
        diags.len(),
        cold_diags.len(),
        "diagnostics must match the cold run: {diags:?}"
    );
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn a_changed_lazy_material_value_invalidates_the_memo() {
    // The same contract for a value the lazy host fallback supplies: the
    // walk pins it for the profile, so a new fallback value is a new
    // redaction input even though no node reads it (L-P12 review).
    let src = "token = secret(env.PW)\na = { x = \"hunter2\" }\n\
               b = { x = \"hunter2\" }\nout = a + b\n";
    let module = parse(src, "inc").expect("parses");
    let mut memo = IncrementalMemo::default();
    let with_fallback = |value: &'static str| {
        Engine::hermetic().with_env_fallback(std::sync::Arc::new(move |name: &str| {
            (name == "PW").then(|| value.to_string())
        }))
    };
    let (_, warm) = with_fallback("hunter2")
        .evaluate_incremental(&module, &mut memo)
        .expect("warm");
    assert!(warm.iter().any(|d| d.code == "E046"), "{warm:?}");
    let changed = with_fallback("other");
    let (value, diags) = changed
        .evaluate_incremental(&module, &mut memo)
        .expect("incremental");
    let (cold_value, cold_diags) = changed.evaluate(&module).expect("cold");
    assert_eq!(json(&value), json(&cold_value), "warm must match cold");
    assert_eq!(diags.len(), cold_diags.len(), "{diags:?}");
}

#[test]
fn a_distant_secret_edit_invalidates_a_redacted_merge() {
    // Merge redaction absorbs material text from anywhere in the document.
    // Editing only the secret changes no operand fingerprint, so the memo
    // must key on the material text set, not only env values (round-13
    // review).
    let src = "let pw = \"hunter2\"\nlet k = secret(pw)\n\
               let a = { x = \"hunter2\" }\nlet b = { x = \"hunter2\" }\nout = a + b\n";
    let edited = src.replace("let pw = \"hunter2\"", "let pw = \"other\"");
    let module = parse(src, "inc").expect("parses");
    let edited_module = parse(&edited, "inc").expect("parses");
    let engine = Engine::hermetic();
    let mut memo = IncrementalMemo::default();
    let (_, warm) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("warm");
    assert!(
        warm.iter().any(|d| d.code == "E046"),
        "the copies are material under the first secret: {warm:?}"
    );
    let (value, diags) = engine
        .evaluate_incremental(&edited_module, &mut memo)
        .expect("incremental after the distant edit");
    let (cold_value, cold_diags) = engine.evaluate(&edited_module).expect("cold");
    assert_eq!(
        json(&value),
        json(&cold_value),
        "a warm hit must match a cold run after a distant secret edit"
    );
    assert_eq!(diags.len(), cold_diags.len(), "{diags:?}");
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn a_blob_salt_change_clears_the_memo() {
    // A tainted blob's identity is salted by the host override or a
    // document digest. Neither enters a node fingerprint, so the memo
    // configuration must carry the effective salt or a warm hit serves an
    // identity from the previous salt.
    let src = "s = secret(\"payload\")\nb = blob(\"text/plain\", \"payload\")\n";
    let module = parse(src, "inc").expect("parses");
    let mut memo = IncrementalMemo::default();
    let mut first = Engine::hermetic();
    first.blob_salt = Some([1u8; 32]);
    let (warm, _) = first
        .evaluate_incremental(&module, &mut memo)
        .expect("warm");
    let mut second = Engine::hermetic();
    second.blob_salt = Some([2u8; 32]);
    let (value, _) = second
        .evaluate_incremental(&module, &mut memo)
        .expect("warm under the new salt");
    let (fresh, _) = second.evaluate(&module).expect("fresh");
    assert_eq!(
        json(&value),
        json(&fresh),
        "a salt change must not serve an old blob identity"
    );
    assert_ne!(
        json(&warm),
        json(&value),
        "the identity must actually depend on the salt"
    );
}

#[test]
fn an_edit_that_changes_the_document_salt_refreshes_a_tainted_blob() {
    // Without a host override the salt digests the document; an edit
    // elsewhere changes it. The blob's own fingerprint cannot see that,
    // so the configuration carries the effective salt too.
    let src = "s = secret(\"payload\")\nb = blob(\"text/plain\", \"payload\")\nother = 1\n";
    let edited = src.replace("other = 1", "other = 2");
    let module = parse(src, "inc").expect("parses");
    let edited_module = parse(&edited, "inc").expect("parses");
    let engine = Engine::hermetic();
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("warm");
    let (value, _) = engine
        .evaluate_incremental(&edited_module, &mut memo)
        .expect("warm after the edit");
    let (fresh, _) = engine.evaluate(&edited_module).expect("fresh");
    assert_eq!(
        json(&value),
        json(&fresh),
        "the blob identity must match a cold run after an edit"
    );
}

#[test]
fn a_warm_memo_hit_replays_table_merge_provenance() {
    // `+` records provenance as an evaluation side effect. While a recorder
    // is active a memo hit is bypassed, so a warm audit sees the same
    // winner/loser record a cold one does (L-P12 review).
    let src = "let a = { x = 1 }\nlet b = { x = 2 }\nout = a + b\n";
    let module = parse(src, "inc").expect("parses");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    let record = |memo: &mut IncrementalMemo| {
        let owner = active_core::unify::begin_recording_owner();
        let _ = engine
            .evaluate_incremental(&module, memo)
            .expect("resilient");
        owner.finish()
    };
    let cold = record(&mut memo);
    assert!(cold.get("out.x").is_some(), "cold: {cold:?}");
    let warm = record(&mut memo);
    assert!(memo.last_memo_hits > 0, "the warm run must hit the memo");
    assert!(
        warm.get("out.x").is_some(),
        "warm lost the record: {warm:?}"
    );
}

#[test]
fn a_comprehension_expansion_cannot_outgrow_the_memo_cap() {
    // The memo cap must be measured against the arena the entries came
    // from: a comprehension expands into a clone, and removing only half the
    // store could leave it over the authored-arena cap (L-P12 review).
    let mut element = String::from("x");
    for _ in 0..50 {
        element.push_str(" + 1");
    }
    let mut source = String::from("[");
    for i in 0..500 {
        if i > 0 {
            source.push_str(", ");
        }
        source.push_str(&i.to_string());
    }
    source.push(']');
    let src = format!("out = [ {element} for x in {source} ]\n");
    let module = parse(&src, "inc").expect("parses");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&module, &mut memo)
        .expect("evaluates");
    let expanded = active_core::desugar::expand_if_needed(&module, &engine.budget.resolve(), None)
        .expect("expands");
    let cap = expanded.arena.len().saturating_mul(4).max(1024);
    assert!(
        memo.len() <= cap,
        "memo holds {} entries against cap {cap}",
        memo.len()
    );
    assert_eq!(
        memo.last_evicted, 0,
        "a store that fits the cap must not evict at all"
    );
}

#[test]
fn a_failed_incremental_walk_still_bounds_the_memo() {
    // Eviction on the success path is skipped by any `?` after a node was
    // memoized. A late type error over a large comprehension must not let
    // repeated failing edits grow the store past the authored cap (L-P12
    // review).
    let mut element = String::from("x");
    for _ in 0..50 {
        element.push_str(" + 1");
    }
    let mut source = String::from("[");
    for i in 0..500 {
        if i > 0 {
            source.push_str(", ");
        }
        source.push_str(&i.to_string());
    }
    source.push(']');
    let src = format!("out = [ {element} for x in {source} ]\nbad = out + 1\n");
    let module = parse(&src, "inc").expect("parses");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let mut memo = IncrementalMemo::default();
    let err = engine
        .evaluate_incremental(&module, &mut memo)
        .expect_err("array + number is a type error");
    assert_eq!(err.code(), "T001");
    let cap = module.arena.len().saturating_mul(4).max(1024);
    assert!(
        memo.len() <= cap,
        "a failed walk left {} entries against cap {cap}",
        memo.len()
    );
    assert!(
        memo.last_evicted > 0,
        "the failure path must still evict past the cap"
    );
}

#[test]
fn a_memo_hit_restores_the_size_bookkeeping_for_new_dependents() {
    // Warm `base = env.PAD`, then add `out = base`. The new `Ref` charges the
    // clone growth it reads from the target's measured size; a hit must
    // restore that size (and its dynamic override), or the warm run
    // under-charges and accepts a document a fresh run refuses (X006).
    let warm_src = "base = env.PAD\n";
    let edited_src = "base = env.PAD\nout = base\n";
    let env = HashMap::from([("PAD".to_string(), "x".repeat(200))]);
    let warm_module = parse(warm_src, "inc").expect("parses");
    let edited_module = parse(edited_src, "inc").expect("parses");
    let unlimited = Engine::hermetic().with_env(env.clone());
    let total = unlimited
        .evaluate_demanded(&edited_module, &Demand::All)
        .expect("evaluates")
        .charge
        .total;
    let mut tight = Engine::hermetic().with_env(env);
    tight.budget = Budget {
        max_total_value_size: total - 1,
        ..Budget::unlimited()
    };
    let mut memo = IncrementalMemo::default();
    // The plain read fits under the ceiling and warms the node.
    tight
        .evaluate_incremental(&warm_module, &mut memo)
        .expect("the plain read fits");
    assert_eq!(
        tight
            .evaluate(&edited_module)
            .expect_err("fresh evaluation pays the clone growth")
            .code(),
        "X006"
    );
    assert_eq!(
        tight
            .evaluate_incremental(&edited_module, &mut memo)
            .expect_err("the hit must restore the target's measured size")
            .code(),
        "X006"
    );
}

#[test]
fn a_warm_memo_run_keeps_deferred_include_provenance() {
    // Deferred include merges record provenance in the `Table` arm, which a
    // memo hit skips. While a recorder is active those nodes re-evaluate, so
    // a warm run carries the same records a cold one does (round-21 review).
    use active_core::parser::{parse_with, IncludeLoader, ParseOptions};
    use std::sync::Arc;
    let loader: IncludeLoader = Arc::new(|path: &str| {
        if path.ends_with("a.active") {
            Ok("[server]\nport = 100\n".to_string())
        } else if path.ends_with("b.active") {
            Ok("[server]\nport = 200\n".to_string())
        } else {
            Err(format!("unexpected include {path}"))
        }
    });
    let options = ParseOptions {
        enable_includes: true,
        include_loader: Some(loader),
        ..ParseOptions::default()
    };
    let module = parse_with(
        "include \"a.active\"\ninclude \"b.active\"\n",
        "warm-merge",
        options,
    )
    .expect("parses");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    let record = |memo: &mut IncrementalMemo| {
        let owner = active_core::unify::begin_recording_owner();
        let _ = engine
            .evaluate_incremental(&module, memo)
            .expect("resilient");
        owner.finish()
    };
    let cold = record(&mut memo);
    assert!(cold.get("server.port").is_some(), "cold: {cold:?}");
    let warm = record(&mut memo);
    assert!(memo.last_memo_hits > 0, "the warm run must hit the memo");
    assert!(
        warm.get("server.port").is_some(),
        "warm lost the deferred merge record: {warm:?}"
    );
}

#[test]
fn a_warm_replay_keeps_the_cold_diagnostic_order() {
    // Served diagnostics must interleave at their topological position:
    // a separate serve pass would emit every unaffected node's findings
    // before the affected node's, so a partial edit would reorder the
    // report against a cold run (L-P30 review). One failing field per
    // table keeps the order assertion simple and deterministic.
    let src = "schema = { a = Int, b = Int, c = Int }\na = \"x\"\nb = \"y\"\nc = \"z\"\n";
    let first = parse(src, "diag-order").expect("parses");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    let (_, cold) = engine
        .evaluate_incremental(&first, &mut memo)
        .expect("cold");
    assert!(
        cold.iter().any(|d| d.path.as_deref() == Some("a"))
            && cold.iter().any(|d| d.path.as_deref() == Some("b")),
        "fixture must report both fields: {cold:?}"
    );
    let edited_src = "schema = { a = Int, b = Int, c = Int }\na = \"x\"\nb = \"yy\"\nc = \"z\"\n";
    let edited = parse(edited_src, "diag-order").expect("parses");
    let (_, warm) = engine
        .evaluate_incremental(&edited, &mut memo)
        .expect("warm");
    let (_, full) = engine.evaluate(&edited).expect("full");
    let shape = |diagnostics: &[active_core::Diagnostic]| {
        diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        shape(&warm),
        shape(&full),
        "a warm replay must report in the cold order"
    );
}

#[test]
fn a_warm_replay_matches_the_cold_diagnostic_order() {
    // Missing identifiers on two statements; edit only the second. Warm
    // and cold must report the same order (L-P30 review: a separate serve
    // pass emitted the unaffected node first).
    let old = parse("a = missing_a\nb = missing_b\n", "order-mix").expect("parses");
    let engine = Engine::new();
    let mut memo = IncrementalMemo::default();
    engine
        .evaluate_incremental(&old, &mut memo)
        .expect("warm baseline");
    let new = parse("a = missing_a\nb = changed_b\n", "order-mix").expect("parses");
    let (_, warm) = engine
        .evaluate_incremental(&new, &mut memo)
        .expect("incremental");
    let (_, cold) = engine.evaluate(&new).expect("full");
    let shape = |diagnostics: &[active_core::Diagnostic]| {
        diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&warm), shape(&cold), "warm and cold must agree");
}

#[test]
fn the_global_conflict_cap_keeps_the_cold_conflicts() {
    // 1,024 equal-priority conflicts fill the global diagnostic cap. A
    // warm run must not let cached later nodes consume the cap before
    // earlier new conflicts: the surviving set must match a cold run
    // (L-P30 review).
    let old = (0..1024)
        .map(|i| format!("out{i} = {{ k{i} = 1 }} + {{ k{i} = 2 }}\n"))
        .collect::<String>();
    let new =
        format!("{old}new0 = {{ n0 = 1 }} + {{ n0 = 2 }}\nnew1 = {{ n1 = 1 }} + {{ n1 = 2 }}\n");
    // Structural cap assertion on a 6k-node document: lift the clock.
    let mut engine = Engine::new();
    engine.budget.max_wall_ms = 60_000;
    let mut memo = IncrementalMemo::default();
    let first = parse(&old, "cap-order").expect("parses");
    engine
        .evaluate_incremental(&first, &mut memo)
        .expect("warm baseline");
    let edited = parse(&new, "cap-order").expect("parses");
    let (_, warm) = engine
        .evaluate_incremental(&edited, &mut memo)
        .expect("incremental");
    let (_, cold) = engine.evaluate(&edited).expect("full");
    let paths = |diagnostics: &[active_core::Diagnostic]| {
        diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "E046")
            .map(|diagnostic| diagnostic.path.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(paths(&warm).len(), paths(&cold).len(), "same cap");
    assert_eq!(paths(&warm), paths(&cold), "the same conflicts survive");
}
