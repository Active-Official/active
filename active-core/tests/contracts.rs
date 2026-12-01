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
    let engine = Engine::hermetic().with_env_fallback(Arc::new(move |name: &str| {
        if name == "R20" && !fired_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let inner_module = parse(&inner, "inner").expect("inner parses");
            let _ = Engine::new().evaluate(&inner_module);
        }
        None
    }));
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
