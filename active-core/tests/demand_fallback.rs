//! A demand the cone resolver cannot shape is announced (SOLID-044).
//!
//! The whole-document fallback stays: the projected value is identical
//! either way. What changes is that the caller is told which spellings are
//! cone-resolvable instead of silently receiving a whole-document run.

use active_core::{parse, Demand, DemandOutcome, Engine, Severity};

fn run(src: &str, path: &str) -> DemandOutcome {
    let module = parse(src, "demand-fallback").expect("parse");
    Engine::new()
        .evaluate_demanded(&module, &Demand::Cone(path.to_string()))
        .expect("evaluate")
}

fn warning(outcome: &DemandOutcome) -> Option<&active_core::Diagnostic> {
    outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "W020")
}

#[test]
fn an_indexed_path_announces_the_whole_document_fallback() {
    let outcome = run("arr = [1, 2, 3]\n", "arr[0]");
    let warning = warning(&outcome).expect("W020 for an indexed demand path");
    assert_eq!(
        warning.severity,
        Severity::Info,
        "the notice must not fail a valid projection"
    );
    assert!(warning.message.contains("arr[0]"), "{warning:?}");
    assert!(warning.message.contains("indexed"), "{warning:?}");
    assert!(
        matches!(outcome.effective_demand, Demand::All),
        "the run really is whole-document"
    );
}

#[test]
fn a_nested_indexed_path_announces_the_fallback() {
    let outcome = run("a = { b = [1, 2] }\n", "a.b[1]");
    let warning = warning(&outcome).expect("W020 for a nested indexed path");
    assert!(warning.message.contains("a.b[1]"), "{warning:?}");
    assert!(warning.message.contains("indexed"), "{warning:?}");
}

#[test]
fn a_binding_name_announces_the_fallback() {
    let outcome = run("let x = 1\ny = 2\n", "x");
    let warning = warning(&outcome).expect("W020 for a binding name");
    assert!(warning.message.contains("binding"), "{warning:?}");
    assert!(warning.message.contains("'x'"), "{warning:?}");
}

#[test]
fn a_malformed_path_says_it_is_malformed() {
    let outcome = run("a = { b = 1 }\n", "a..b");
    let warning = warning(&outcome).expect("W020 for a malformed path");
    assert!(warning.message.contains("malformed"), "{warning:?}");
}

#[test]
fn a_missing_key_says_it_names_no_document_key() {
    let outcome = run("a = 1\n", "nope");
    let warning = warning(&outcome).expect("W020 for a missing key");
    assert!(
        warning.message.contains("names no document key"),
        "{warning:?}"
    );
}

#[test]
fn a_plain_dotted_path_stays_a_cone_without_a_warning() {
    let outcome = run("a = { b = 1 }\n", "a.b");
    assert!(warning(&outcome).is_none(), "{:?}", outcome.diagnostics);
    assert!(
        matches!(outcome.effective_demand, Demand::Cone(_)),
        "a document subtree keeps its cone"
    );
}
