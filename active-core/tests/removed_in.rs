//! `removed_in` on the evaluation path (LANG-F-008, SOLID-053).
//!
//! The DOCUMENT schema version governs the schedule, actual presence
//! triggers the refusal, and the diagnostic names the field path.

use active_core::{parse, Engine, Severity};

fn eval(src: &str) -> Vec<active_core::Diagnostic> {
    let module = parse(src, "removed-in").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    diags
}

fn t008_paths(diags: &[active_core::Diagnostic]) -> Vec<String> {
    diags
        .iter()
        .filter(|d| d.code == "T008")
        .map(|d| d.path.clone().unwrap_or_default())
        .collect()
}

#[test]
fn a_present_field_at_or_below_the_document_version_is_t008() {
    let diags = eval(
        "schema {\nversion = \"1.2.0\"\nold = String(removed_in = \"1.1.0\")\n}\nold = \"x\"\n",
    );
    assert_eq!(t008_paths(&diags), ["old"]);
    let hit = diags.iter().find(|d| d.code == "T008").expect("T008");
    assert_eq!(hit.severity, Severity::Error);
    assert!(hit.message.contains("removed in schema 1.1.0"), "{hit:?}");
    assert!(hit.message.contains("still present"), "{hit:?}");
}

#[test]
fn a_removal_version_above_the_document_version_stays_valid() {
    let diags = eval(
        "schema {\nversion = \"1.0.0\"\nfuture = String(removed_in = \"2.0.0\")\n}\nfuture = \"x\"\n",
    );
    assert!(t008_paths(&diags).is_empty(), "{diags:?}");
}

#[test]
fn a_document_without_a_version_has_no_removal_schedule() {
    let diags = eval("schema {\nold = String(removed_in = \"1.0.0\")\n}\nold = \"x\"\n");
    assert!(t008_paths(&diags).is_empty(), "{diags:?}");
}

#[test]
fn an_absent_field_cannot_be_removed_from_the_wire() {
    let src = "schema {\nversion = \"2.0.0\"\nold = Int(default = 1, deprecated = true, removed_in = \"1.0.0\")\nkeep = Int\n}\nkeep = 1\n";
    let diags = eval(src);
    assert!(t008_paths(&diags).is_empty(), "{diags:?}");
}

#[test]
fn nested_and_array_fields_report_their_own_paths() {
    let src = "schema {\nversion = \"2.0.0\"\nt = Table { a = Int(removed_in = \"1.0.0\") }\narr = Array<Table { a = Int(removed_in = \"1.0.0\") }>\n}\nt = { a = 1 }\narr = [{ a = 2 }]\n";
    let diags = eval(src);
    assert_eq!(t008_paths(&diags), ["t.a", "arr[0].a"]);
}

#[test]
fn a_patch_that_inserts_a_removed_field_is_refused() {
    // Validation walks the post-patch tree, so an inserted old field is
    // judged exactly like an authored one.
    let src =
        "schema {\nversion = \"2.0.0\"\nold = Int(removed_in = \"1.0.0\")\n}\n@patch(\"old\", 1)\n";
    let diags = eval(src);
    assert_eq!(t008_paths(&diags), ["old"], "{diags:?}");
}
