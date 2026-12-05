//! L-P21: a contract failure at a merged path names the overlay that
//! introduced the value (blame). The machine-readable form is `inspect`'s
//! merge record; this file pins the diagnostic side and the two surfaces'
//! agreement on the winning source.

use std::sync::Arc;

use active_core::parser::{parse_with, IncludeLoader, ParseOptions};
use active_core::{parse, Engine, EvalError};

fn t002(diagnostics: &[active_core::Diagnostic]) -> &active_core::Diagnostic {
    diagnostics
        .iter()
        .find(|d| d.code == "T002" && d.path.as_deref() == Some("port"))
        .expect("T002 at port")
}

#[test]
fn a_profile_contract_failure_names_the_profile() {
    let src = "schema = { port = Int }\n\
               profile \"prod\" { port = \"nope\" }\n\
               active_profile = \"prod\"\nport = 8080\n";
    let module = parse(src, "blame").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    let failure = t002(&diags);
    assert!(
        failure.message.contains("introduced by profile 'prod'"),
        "{}",
        failure.message
    );

    // A failure the base document wrote itself carries no attribution.
    let base = parse("schema = { port = Int }\nport = \"nope\"\n", "blame").expect("parses");
    let (_, diags) = Engine::new().evaluate(&base).expect("resilient");
    assert!(!t002(&diags).message.contains("introduced by"));

    // Strict mode refuses with the same attributed message.
    let err = Engine::strict()
        .evaluate(&module)
        .expect_err("strict refuses");
    match err {
        EvalError::ValidationFailed { diagnostics } => assert!(
            diagnostics
                .iter()
                .any(|d| d.message.contains("profile 'prod'")),
            "{diagnostics:?}"
        ),
        other => panic!("expected a validation refusal: {other:?}"),
    }
}

#[test]
fn an_include_contract_failure_names_the_include() {
    let loader: IncludeLoader = Arc::new(|_path: &str| Ok("port = \"nope\"\n".to_string()));
    let options = ParseOptions {
        enable_includes: true,
        include_loader: Some(loader),
        ..ParseOptions::default()
    };
    let module = parse_with(
        "include \"lib.active\"\nschema = { port = Int }\n",
        "blame-main",
        options,
    )
    .expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    let failure = t002(&diags);
    assert!(
        failure.message.contains("introduced by include"),
        "{}",
        failure.message
    );
    assert!(
        failure.message.contains("lib.active"),
        "{}",
        failure.message
    );
}

#[test]
fn a_reentrant_evaluation_does_not_share_attribution() {
    // A host env callback evaluates another document on the same thread.
    // Its merge records must not enter this document's attribution
    // (round-20 review).
    let inner_src = "schema = { port = Int }\n\
                     profile \"inner\" { port = \"nope\" }\n\
                     active_profile = \"inner\"\nport = 8080\n";
    let outer_src = "schema = { port = Int }\n\
                     profile \"prod\" { port = \"nope\" }\n\
                     active_profile = \"prod\"\nport = 8080\nprobe = env.R20\n";
    let module = parse(outer_src, "outer").expect("parses");
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let inner = inner_src.to_string();
    let fired_cb = fired.clone();
    let mut engine = Engine::hermetic().with_env_fallback(Arc::new(move |name: &str| {
        if name == "R20" && !fired_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let inner_module = parse(&inner, "inner").expect("inner parses");
            let _ = Engine::new().evaluate(&inner_module);
        }
        None
    }));
    // Structural attribution assertion: lift the load-dependent clock.
    engine.budget.max_wall_ms = 60_000;
    let (_, diags) = engine.evaluate(&module).expect("resilient");
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    let failure = t002(&diags);
    assert!(
        failure.message.contains("profile 'prod'"),
        "{}",
        failure.message
    );
    assert!(
        !failure.message.contains("profile 'inner'"),
        "a reentrant evaluation contaminated the attribution: {}",
        failure.message
    );
}

#[test]
fn inspect_reports_the_include_that_filled_a_value() {
    // The diagnostic and the inspector must name the same source
    // (round-20 review): a plain include fill has no runtime merge
    // record, so inspect reads the parser's include map.
    let loader: IncludeLoader = Arc::new(|_path: &str| Ok("port = \"nope\"\n".to_string()));
    let options = ParseOptions {
        enable_includes: true,
        include_loader: Some(loader),
        ..ParseOptions::default()
    };
    let module = parse_with(
        "include \"lib.active\"\nschema = { port = Int }\n",
        "inspect-main",
        options,
    )
    .expect("parses");
    let engine = Engine::new();
    let (value, _, layers, merges, _seeds) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("evaluates");
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "port",
        None,
        None,
        None,
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    let winner = report["merge"]["winner"]["label"]
        .as_str()
        .unwrap_or_default();
    assert!(
        winner.contains("lib.active"),
        "the inspector must name the include: {report}"
    );
}

#[test]
fn an_agreeing_merge_is_never_blamed() {
    // Both sides carry the same invalid value: the profile introduced
    // nothing, so the failure is not attributed to it (round-20 review).
    let src = "schema = { port = Int }\n\
               profile \"prod\" { port = \"nope\" }\n\
               active_profile = \"prod\"\nport = \"nope\"\n";
    let module = parse(src, "blame").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    let failure = t002(&diags);
    assert!(
        !failure.message.contains("introduced by"),
        "an agreeing merge must not blame: {}",
        failure.message
    );
}

// ---------------------------------------------------------------------
// Round-21 regressions: provenance production, isolation, and consumption.

#[test]
fn a_material_profile_name_is_redacted_in_the_layer_report() {
    // A profile name is authored text. When the same literal is a secret,
    // the layer string must be redacted like every other label
    // (round-21 review, Critical).
    let src = "active_profile = \"hunter2-layer\"\n\
               profile \"hunter2-layer\" { port = 2 }\n\
               port = 1\n\
               k = secret(\"hunter2-layer\")\n";
    let module = parse(src, "layer-secret").expect("parses");
    let (value, _diags, layers, merges, seeds) = Engine::new()
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("evaluates");
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "port",
        None,
        None,
        Some(&seeds),
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    let text = report.to_string();
    assert!(
        !text.contains("hunter2-layer"),
        "the layer leaked secret material: {text}"
    );
    assert!(
        report["layer"]
            .as_str()
            .unwrap_or_default()
            .contains(active_core::secret::MARKER),
        "the layer must carry the marker: {report}"
    );
}

#[test]
fn an_environment_backed_profile_name_is_redacted_in_the_layer_report() {
    // The same leak through a runtime value: the profile is named after an
    // environment secret, so the environment context must redact it.
    let mut env = std::collections::HashMap::new();
    env.insert("LAYER_NAME".to_string(), "prod-profile".to_string());
    let env_for_engine = env.clone();
    let engine = Engine::new().with_env_fallback(Arc::new(move |name: &str| {
        env_for_engine.get(name).cloned()
    }));
    let src = "active_profile = \"prod-profile\"\n\
               profile \"prod-profile\" { port = 2 }\n\
               port = 1\n\
               k = secret(env.LAYER_NAME)\n";
    let module = parse(src, "layer-env").expect("parses");
    let (value, _diags, layers, merges, seeds) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("evaluates");
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "port",
        None,
        Some(&env),
        Some(&seeds),
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    let text = report.to_string();
    assert!(
        !text.contains("prod-profile"),
        "the layer leaked the environment value: {text}"
    );
    assert!(
        report["layer"]
            .as_str()
            .unwrap_or_default()
            .contains(active_core::secret::MARKER),
        "the layer must carry the marker: {report}"
    );
}

#[test]
fn a_reentrant_table_plus_stays_out_of_the_outer_map() {
    // A `+`-only inner document must not write into an outer recorder that
    // has no local merge sources (round-21 review).
    let inner_src = "let a = { x = 1 }\nlet b = { x = 2 }\ninner_out = a + b\n";
    let outer_module = parse("probe = env.R20_PLUS\n", "outer-plus").expect("parses");
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let inner = inner_src.to_string();
    let fired_cb = fired.clone();
    let engine = Engine::hermetic().with_env_fallback(Arc::new(move |name: &str| {
        if name == "R20_PLUS" && !fired_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let inner_module = parse(&inner, "inner-plus").expect("inner parses");
            let _ = Engine::new().evaluate(&inner_module);
        }
        None
    }));
    let (_, _, merges) = engine
        .evaluate_with_merges(&outer_module)
        .expect("resilient");
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
        merges.get("inner_out").is_none() && merges.get("inner_out.x").is_none(),
        "a reentrant `+` contaminated the outer map: {merges:?}"
    );
}

#[test]
fn a_caught_panic_leaves_no_recorder_frame() {
    assert_eq!(active_core::unify::recording_depth(), 0);
    let module = parse("x = env.R20_PANIC\n", "panic").expect("parses");
    let engine = Engine::hermetic().with_env_fallback(Arc::new(|_| panic!("probe")));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = engine.evaluate_with_merges(&module);
    }));
    assert!(caught.is_err());
    assert_eq!(
        active_core::unify::recording_depth(),
        0,
        "a caught panic left an owner frame"
    );

    // A panic caught inside a host callback removes the inner owner while
    // the outer evaluation keeps its own frame.
    let inner = parse("y = env.R20_INNER_PANIC\n", "inner-panic").expect("parses");
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_cb = fired.clone();
    let outer = parse("z = env.R20_CATCH\n", "outer-catch").expect("parses");
    let engine = Engine::hermetic().with_env_fallback(Arc::new(move |name: &str| {
        if name == "R20_CATCH" && !fired_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let inner_engine = Engine::hermetic().with_env_fallback(Arc::new(|_| panic!("inner")));
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = inner_engine.evaluate_with_layers_merges_and_seeds(&inner);
            }));
            assert!(caught.is_err());
            return Some("caught".to_string());
        }
        None
    }));
    let (_, _, layers, merges, _) = engine
        .evaluate_with_layers_merges_and_seeds(&outer)
        .expect("the outer evaluation continues");
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(active_core::unify::recording_depth(), 0);
    assert!(
        !layers.contains_key("y"),
        "the inner layers leaked into the outer map: {layers:?}"
    );
    assert!(
        merges.is_empty(),
        "the outer map gained records: {merges:?}"
    );
}

#[test]
fn a_patch_rewritten_value_is_not_blamed_on_the_profile() {
    let src = "schema = { port = Int }\n\
               profile \"prod\" { port = 9090 }\n\
               active_profile = \"prod\"\n\
               port = 8080\n\
               @patch(\"port\", \"nope\")\n";
    let module = parse(src, "patch-blame").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    let failure = t002(&diags);
    assert!(
        !failure.message.contains("introduced by"),
        "the patch value must not be blamed on the profile: {}",
        failure.message
    );

    // The same patch over an include fill.
    let loader: IncludeLoader = Arc::new(|_path: &str| Ok("port = 8080\n".to_string()));
    let options = ParseOptions {
        enable_includes: true,
        include_loader: Some(loader),
        ..ParseOptions::default()
    };
    let module = parse_with(
        "include \"lib.active\"\nschema = { port = Int }\n@patch(\"port\", \"nope\")\n",
        "patch-include-main",
        options,
    )
    .expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    let failure = t002(&diags);
    assert!(
        !failure.message.contains("introduced by"),
        "the patch value must not be blamed on the include: {}",
        failure.message
    );
}

#[test]
fn inspect_reports_a_patch_value_without_a_merge_author() {
    let src = "schema = { port = Int }\n\
               profile \"prod\" { port = 9090 }\n\
               active_profile = \"prod\"\n\
               port = 8080\n\
               @patch(\"port\", \"nope\")\n";
    let module = parse(src, "patch-inspect").expect("parses");
    let engine = Engine::new();
    let (value, _, layers, merges, _) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("evaluates");
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "port",
        None,
        None,
        None,
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    assert!(
        report.get("merge").is_none(),
        "a patch value has no merge author: {report}"
    );
    assert_eq!(
        report["layer"].as_str().unwrap_or_default(),
        "patch:set",
        "{report}"
    );
}

#[test]
fn an_unrelated_profile_keeps_the_include_attribution() {
    // The profile touches `other`; `port` is inherited from the include.
    // The profile union must not re-record it as a synthetic local value
    // (round-21 review).
    let loader: IncludeLoader = Arc::new(|_path: &str| Ok("port = \"nope\"\n".to_string()));
    let options = ParseOptions {
        enable_includes: true,
        include_loader: Some(loader),
        ..ParseOptions::default()
    };
    let module = parse_with(
        "include \"lib.active\"\nschema = { port = Int }\n\
         profile \"prod\" { other = 2 }\n\
         active_profile = \"prod\"\nother = 1\n",
        "include-profile-main",
        options,
    )
    .expect("parses");
    let engine = Engine::new();
    let (value, diags, layers, merges, _) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("resilient");
    let failure = t002(&diags);
    assert!(
        failure.message.contains("introduced by include"),
        "the include attribution was erased: {}",
        failure.message
    );
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "port",
        None,
        None,
        None,
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    let winner = report["merge"]["winner"]["label"]
        .as_str()
        .unwrap_or_default();
    assert!(
        winner.contains("lib.active"),
        "the inspector must name the include, not the synthetic base: {report}"
    );
}

#[test]
fn inspect_resolves_an_array_container_record() {
    let src = "profile \"prod\" { arr = [[1, 2], [3, 4]] }\n\
               active_profile = \"prod\"\n\
               arr = [[0, 0], [0, 0]]\n";
    let module = parse(src, "array-inspect").expect("parses");
    let engine = Engine::new();
    let (value, _, layers, merges, _) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("resilient");
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "arr[1][0]",
        None,
        None,
        None,
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    let winner = report["merge"]["winner"]["label"]
        .as_str()
        .unwrap_or_default();
    assert!(
        winner.contains("profile 'prod'"),
        "the array container record disappeared: {report}"
    );
}

#[test]
fn an_agreeing_profile_array_is_not_reported_as_the_include() {
    let loader: IncludeLoader = Arc::new(|_path: &str| Ok("arr = [[1, 2]]\n".to_string()));
    let options = ParseOptions {
        enable_includes: true,
        include_loader: Some(loader),
        ..ParseOptions::default()
    };
    let module = parse_with(
        "include \"lib.active\"\n\
         profile \"prod\" { arr = [[1, 2]] }\n\
         active_profile = \"prod\"\n",
        "array-agree-main",
        options,
    )
    .expect("parses");
    let engine = Engine::new();
    let (value, _, layers, merges, _) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("resilient");
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "arr[0]",
        None,
        None,
        None,
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    let winner = report["merge"]["winner"]["label"]
        .as_str()
        .unwrap_or_default();
    assert!(
        winner.contains("profile 'prod'"),
        "an agreeing profile array was misreported as the include: {report}"
    );
}

#[test]
fn inspect_without_a_runtime_map_does_not_guess_an_include() {
    let loader: IncludeLoader = Arc::new(|_path: &str| Ok("port = 1\n".to_string()));
    let options = ParseOptions {
        enable_includes: true,
        include_loader: Some(loader),
        ..ParseOptions::default()
    };
    let module = parse_with(
        "include \"lib.active\"\n\
         active_profile = \"prod\"\n\
         profile \"prod\" { port = 2 }\n",
        "no-map-main",
        options,
    )
    .expect("parses");
    let engine = Engine::new();
    let (value, _, layers, merges, _) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("resilient");
    let with_map = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "port",
        None,
        None,
        None,
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    assert!(
        with_map["merge"]["winner"]["label"]
            .as_str()
            .unwrap_or_default()
            .contains("profile 'prod'"),
        "{with_map}"
    );
    let without_map = active_core::convert::inspect_path_with_layers_and_merges(
        &module, &value, "port", None, None, None, &layers, None,
    )
    .expect("inspects");
    assert!(
        without_map.get("merge").is_none(),
        "an absent runtime map cannot prove the include wrote the value: {without_map}"
    );
}

#[test]
fn a_table_container_change_names_the_profile() {
    let src = "let expected = { port = 5 }\n\
               # @constraint: value == expected\n\
               server = { port = 5 }\n\
               profile \"prod\" { server = { port = 99 } }\n\
               active_profile = \"prod\"\n";
    let module = parse(src, "table-agreement").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    let failure = diags
        .iter()
        .find(|d| d.code == "T006" && d.path.as_deref() == Some("server"))
        .unwrap_or_else(|| panic!("T006 at server: {diags:?}"));
    assert!(
        failure.message.contains("profile 'prod'"),
        "a table-level failure from a profile child change must name the profile: {}",
        failure.message
    );
}

#[test]
fn an_agreeing_table_container_is_never_blamed() {
    // The profile repeats the base table exactly, so it introduced
    // nothing. The expectation differs from that table, so the
    // structural comparison still fails and exercises blame: the failure
    // names no profile.
    let src = "let expected = { port = 6 }\n\
               # @constraint: value == expected\n\
               server = { port = 5 }\n\
               profile \"prod\" { server = { port = 5 } }\n\
               active_profile = \"prod\"\n";
    let module = parse(src, "table-agree").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    let failure = diags
        .iter()
        .find(|d| d.code == "T006" && d.path.as_deref() == Some("server"))
        .unwrap_or_else(|| panic!("T006 at server: {diags:?}"));
    assert!(
        !failure.message.contains("introduced by"),
        "an equal table introduced nothing: {}",
        failure.message
    );
}

#[test]
fn inspect_never_guesses_from_a_truncated_map() {
    // A retained record cannot prove precedence over a deeper record the
    // cap dropped: inspect reports no merge, matching diagnostics
    // (round-22 review).
    use active_core::unify::{MergePriority, MergeProvenance, MergeSource};
    let module = parse("arr = [0]\n", "trunc-inspect").expect("parses");
    let engine = Engine::new();
    let (value, _, layers, _, _) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("evaluates");
    let mut provenance = MergeProvenance::with_limit(1);
    provenance.record_for_test(
        "arr",
        MergeSource::new(MergePriority::Include, None, 1, "include"),
    );
    provenance.record_for_test(
        "arr[0]",
        MergeSource::new(MergePriority::Profile, None, 2, "profile"),
    );
    assert!(provenance.truncated(), "the deeper record must be dropped");
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "arr[0]",
        None,
        None,
        None,
        &layers,
        Some(&provenance),
    )
    .expect("inspects");
    assert_eq!(report["merge_truncated"].as_bool(), Some(true), "{report}");
    assert!(
        report.get("merge").is_none(),
        "a truncated map must not emit a winner: {report}"
    );
}

#[test]
fn a_renamed_value_reports_the_patch_layer() {
    let module = parse("a = 1\n@rename(\"a\", \"b\")\n", "rename-layer").expect("parses");
    let engine = Engine::new();
    let (value, _, layers, merges, _) = engine
        .evaluate_with_layers_merges_and_seeds(&module)
        .expect("evaluates");
    let report = active_core::convert::inspect_path_with_layers_and_merges(
        &module,
        &value,
        "b",
        None,
        None,
        None,
        &layers,
        Some(&merges),
    )
    .expect("inspects");
    assert_eq!(
        report["layer"].as_str(),
        Some("patch:rename"),
        "the rename destination must carry its patch layer: {report}"
    );
    assert!(
        report.get("merge").is_none(),
        "a renamed value has no merge author: {report}"
    );
}
