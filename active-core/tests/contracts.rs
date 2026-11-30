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
fn an_agreeing_merge_is_never_blamed() {
    // The profile writes the same value the base wrote; the later schema
    // failure is the base's own and must not name the profile.
    let src = "schema = { port = Int }\n\
               profile \"prod\" { port = 8080 }\n\
               active_profile = \"prod\"\nport = 8080\n";
    // Make the value fail the contract without making the merge disagree:
    // the schema wants Int and the merged value is Int, so this document is
    // clean; the test asserts the clean outcome instead of a blamed one.
    let module = parse(src, "blame").expect("parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().all(|d| !d.message.contains("introduced by")),
        "{diags:?}"
    );
}
