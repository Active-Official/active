//! Schema compatibility reports (PROPOSAL §2.4, CHECKLIST SC.006–SC.007).
//!
//! Drives `convert::compare_schemas` on parsed document pairs and
//! asserts the documented C04x/E040 outcomes — the SC.010 vector
//! layer for evolution, compatibility, and the new diagnostic family.

use active_core::convert::compat::{code, compare};
use active_core::parse;

fn compare_docs(old_src: &str, new_src: &str) -> Vec<active_core::convert::CompatFinding> {
    let old = parse(old_src, "compat-old").expect("old must parse");
    let new = parse(new_src, "compat-new").expect("new must parse");
    compare(&old, &new).expect("compare must run")
}

fn codes(findings: &[active_core::convert::CompatFinding]) -> Vec<(&str, &str)> {
    findings
        .iter()
        .map(|f| (f.code.as_str(), f.severity.as_str()))
        .collect()
}

#[test]
fn identical_schemas_are_compatible() {
    let src = "schema = { host = String, port = Int }\nhost = \"x\"\nport = 1\n";
    let findings = compare_docs(src, src);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn array_fields_are_compared() {
    // Removal of a required array field is C041, not "no changes".
    let old = "schema = { tags = Array<String>, n = Int }\ntags = []\nn = 1\n";
    let new = "schema = { n = Int }\nn = 1\n";
    let findings = compare_docs(old, new);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::REMOVED_FIELD && f.path == "tags" && f.is_breaking()),
        "{findings:?}"
    );
    // Addition of a required array field is C040.
    let findings = compare_docs(new, old);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::ADDED_REQUIRED && f.path == "tags"),
        "{findings:?}"
    );
    // Element type change is C042.
    let changed = "schema = { tags = Array<Int>, n = Int }\ntags = []\nn = 1\n";
    let findings = compare_docs(old, changed);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.path == "tags"),
        "{findings:?}"
    );
}

#[test]
fn nested_table_fields_are_compared() {
    let old = "schema = { server = Table { host = String, port = Int } }\nserver = { host = \"h\", port = 1 }\n";
    // A removed nested field is C041 at its dotted path.
    let removed = "schema = { server = Table { host = String } }\nserver = { host = \"h\" }\n";
    let findings = compare_docs(old, removed);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::REMOVED_FIELD && f.path == "server.port"),
        "{findings:?}"
    );
    // An added required nested field is C040.
    let added = "schema = { server = Table { host = String, port = Int, tls = Bool } }\nserver = { host = \"h\", port = 1, tls = true }\n";
    let findings = compare_docs(old, added);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::ADDED_REQUIRED && f.path == "server.tls"),
        "{findings:?}"
    );
    // A nested type change is C042.
    let changed =
        "schema = { server = Table { host = Int, port = Int } }\nserver = { host = 1, port = 1 }\n";
    let findings = compare_docs(old, changed);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.path == "server.host"),
        "{findings:?}"
    );
}

#[test]
fn array_table_element_fields_are_compared() {
    let old = "schema = { servers = Array<Table { host = String, port = Int }> }\nservers = []\n";
    let removed = "schema = { servers = Array<Table { host = String }> }\nservers = []\n";
    let findings = compare_docs(old, removed);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::REMOVED_FIELD && f.path == "servers[].port"),
        "{findings:?}"
    );
    let changed = "schema = { servers = Array<Table { host = Int, port = Int }> }\nservers = []\n";
    let findings = compare_docs(old, changed);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.path == "servers[].host"),
        "{findings:?}"
    );
    let added =
        "schema = { servers = Array<Table { host = String, port = Int, tls = Bool }> }\nservers = []\n";
    let findings = compare_docs(old, added);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::ADDED_REQUIRED && f.path == "servers[].tls"),
        "{findings:?}"
    );
}

#[test]
fn added_required_field_is_breaking_c040() {
    let old = "schema = { host = String }\nhost = \"x\"\n";
    let new = "schema = { host = String, port = Int }\nhost = \"x\"\nport = 1\n";
    let findings = compare_docs(old, new);
    assert_eq!(codes(&findings), vec![(code::ADDED_REQUIRED, "error")]);
}

#[test]
fn added_defaulted_field_is_info() {
    let old = "schema = { host = String }\nhost = \"x\"\n";
    let new = "schema = { host = String, port = Int(default = 8080) }\nhost = \"x\"\n";
    let findings = compare_docs(old, new);
    assert_eq!(codes(&findings), vec![(code::ADDED_REQUIRED, "info")]);
}

#[test]
fn removed_field_is_breaking_c041_unless_scheduled() {
    let old = "schema = { host = String, port = Int }\nhost = \"x\"\nport = 1\n";
    let bare_new = "schema = { host = String }\nhost = \"x\"\n";
    let findings = compare_docs(old, bare_new);
    assert_eq!(codes(&findings), vec![(code::REMOVED_FIELD, "error")]);

    // Scheduled removal: old marks removed_in, new version reaches it.
    let old_sched = "schema = { version = \"1.0.0\", host = String, port = Int(removed_in = \"1.1.0\") }\nhost = \"x\"\nport = 1\n";
    let new_sched = "schema = { version = \"1.1.0\", host = String }\nhost = \"x\"\n";
    let findings = compare_docs(old_sched, new_sched);
    assert_eq!(codes(&findings), vec![(code::REMOVED_FIELD, "info")]);
}

#[test]
fn type_change_is_breaking_c042() {
    let old = "schema = { port = Int }\nport = 1\n";
    let new = "schema = { port = String }\nport = \"1\"\n";
    let findings = compare_docs(old, new);
    assert_eq!(codes(&findings), vec![(code::TYPE_CHANGED, "error")]);
    assert!(
        findings[0].message.contains("Int to String"),
        "{findings:?}"
    );
}

#[test]
fn blob_tightening_is_breaking_c042() {
    let old = "schema = { f = Blob(max_size = 100) }\nf = blob(\"text/plain\", \"hello\")\n";
    let tightened = "schema = { f = Blob(max_size = 2) }\nf = blob(\"text/plain\", \"hello\")\n";
    let findings = compare_docs(old, tightened);
    assert_eq!(codes(&findings), vec![(code::TYPE_CHANGED, "error")]);
    assert!(findings[0].message.contains("max_size"), "{findings:?}");

    let remedia = "schema = { f = Blob(max_size = 100, media_type = \"image/png\") }\nf = blob(\"text/plain\", \"hello\")\n";
    let findings = compare_docs(old, remedia);
    assert_eq!(codes(&findings), vec![(code::TYPE_CHANGED, "error")]);
    assert!(findings[0].message.contains("media type"), "{findings:?}");
}

#[test]
fn version_regression_and_reader_floor_are_breaking() {
    let old = "schema = { version = \"1.2.0\", host = String }\nhost = \"x\"\n";
    let regressed = "schema = { version = \"1.1.0\", host = String }\nhost = \"x\"\n";
    let findings = compare_docs(old, regressed);
    assert_eq!(codes(&findings), vec![(code::VERSION_REGRESSED, "error")]);

    let raised =
        "schema = { version = \"1.2.0\", min_reader = \"1.3.0\", host = String }\nhost = \"x\"\n";
    let findings = compare_docs(old, raised);
    assert_eq!(codes(&findings), vec![(code::READER_FLOOR_RAISED, "error")]);

    let raised_w =
        "schema = { version = \"1.2.0\", min_writer = \"1.3.0\", host = String }\nhost = \"x\"\n";
    let findings = compare_docs(old, raised_w);
    assert_eq!(codes(&findings), vec![(code::READER_FLOOR_RAISED, "error")]);
    assert_eq!(findings[0].path, "schema.min_writer");
}

#[test]
fn breaking_findings_gate_the_cli_with_e040() {
    // The CLI contract: any error-severity finding fails closed.
    let old = "schema = { host = String }\nhost = \"x\"\n";
    let new = "schema = { host = String, port = Int }\nhost = \"x\"\nport = 1\n";
    let findings = compare_docs(old, new);
    assert!(findings.iter().any(|f| f.is_breaking()));
    // E040 is the summary code the CLI reports with the failure.
    assert_eq!(code::BREAKING_SUMMARY, "E040");
}

#[test]
fn malformed_versions_are_schema_bugs_not_silent() {
    let (_, errors) = active_core::parse_recovering(
        "schema = { version = \"nope\", host = String }\nhost = \"x\"\n",
        "compat",
        active_core::ParseOptions::strict(),
    );
    assert!(errors.iter().any(|d| d.code == "E020"), "{errors:?}");
    let (_, errors) = active_core::parse_recovering(
        "schema = { port = Int(removed_in = \"soon\") }\nport = 1\n",
        "compat",
        active_core::ParseOptions::strict(),
    );
    assert!(errors.iter().any(|d| d.code == "E020"), "{errors:?}");
}

#[test]
fn optional_to_required_is_breaking() {
    // F9 (round 22): removing a default changes required-ness without
    // changing the type signature; old documents that omitted the key
    // now fail.
    let old = "schema = { x = Int(default = 1) }\nx = 1\n";
    let new = "schema = { x = Int }\nx = 1\n";
    let findings = compare_docs(old, new);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.path == "x" && f.is_breaking()),
        "{findings:?}"
    );
    // The same change inside an array element table.
    let old = "schema = { xs = Array<Table { a = Int(default = 1) }> }\nxs = []\n";
    let new = "schema = { xs = Array<Table { a = Int }> }\nxs = []\n";
    let findings = compare_docs(old, new);
    assert!(
        findings
            .iter()
            .any(|f| f.path == "xs[].a" && f.is_breaking()),
        "{findings:?}"
    );
}

#[test]
fn array_element_blob_bounds_and_media_are_compared() {
    // F10 (round 22): the element row must carry blob constraints, so
    // Array<Blob> tightening and media changes are visible.
    let old = "schema = { files = Array<Blob(max_size = 1000)> }\nfiles = []\n";
    let new = "schema = { files = Array<Blob(max_size = 10)> }\nfiles = []\n";
    let findings = compare_docs(old, new);
    assert!(
        findings
            .iter()
            .any(|f| f.path == "files[]" && f.is_breaking()),
        "{findings:?}"
    );

    let new_media = "schema = { files = Array<Blob(max_size = 1000, media_type = \"text/plain\")> }\nfiles = []\n";
    let findings = compare_docs(old, new_media);
    assert!(
        findings
            .iter()
            .any(|f| f.path == "files[]" && f.is_breaking()),
        "{findings:?}"
    );

    // Newly pinning a bound is a tightening.
    let unpinned = "schema = { payload = Blob }\npayload = blob(\"text/plain\", \"x\")\n";
    let pinned =
        "schema = { payload = Blob(max_size = 1) }\npayload = blob(\"text/plain\", \"x\")\n";
    let findings = compare_docs(unpinned, pinned);
    assert!(
        findings
            .iter()
            .any(|f| f.path == "payload" && f.is_breaking()),
        "{findings:?}"
    );

    // Nested arrays recurse to `path[][]`.
    let outer_old = "schema = { groups = Array<Array<Blob(max_size = 100)>> }\ngroups = []\n";
    let outer_new = "schema = { groups = Array<Array<Blob(max_size = 1)>> }\ngroups = []\n";
    let findings = compare_docs(outer_old, outer_new);
    assert!(
        findings
            .iter()
            .any(|f| f.path == "groups[][]" && f.is_breaking()),
        "{findings:?}"
    );
}

#[test]
fn large_schema_comparison_is_linear() {
    // Review 39: 20k rows compare without quadratic scans.
    let mut src = String::from("schema = {");
    for i in 0..20_000 {
        if i > 0 {
            src.push(',');
        }
        src.push_str(&format!("f{i} = Int"));
    }
    src.push_str("}\n");
    let findings = compare_docs(&src, &src);
    assert!(findings.is_empty(), "{}", findings.len());
}
#[test]
fn constraint_tightening_is_breaking_c042() {
    // LANG-B-004: a type-only signature reported every one of these as
    // "no schema changes" while the old document genuinely fails the new
    // schema.
    let cases: [(&str, &str, &str); 3] = [
        (
            "min tighten",
            "schema = { n = Int(min = 0) }\nn = 1\n",
            "schema = { n = Int(min = 10) }\nn = 1\n",
        ),
        (
            "pattern add",
            "schema = { s = String }\ns = \"abc\"\n",
            "schema = { s = String(pattern = \"^[a-z]+$\") }\ns = \"abc\"\n",
        ),
        (
            "format change",
            "schema = { s = String(format = \"email\") }\ns = \"a@b.co\"\n",
            "schema = { s = String(format = \"uuid\") }\ns = \"a@b.co\"\n",
        ),
    ];
    for (what, old, new) in cases {
        let findings = compare_docs(old, new);
        assert!(
            findings
                .iter()
                .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
            "{what}: tightening must be C042: {findings:?}"
        );
    }
}

#[test]
fn closing_an_open_table_is_breaking_c046() {
    // L-P11: closing is first-class, not a generic constraint change. The
    // B-004 "closed add" case moves here so its regression coverage (the
    // change is reported at error severity) survives the code change.
    let findings = compare_docs(
        "schema = { t = Table { a = Int } }\nt = { a = 1 }\n",
        "schema = { t = Table { closed = true, a = Int } }\nt = { a = 1 }\n",
    );
    let finding = findings
        .iter()
        .find(|f| f.code == code::CLOSED_CHANGED)
        .expect("closing must be C046");
    assert_eq!(finding.severity, "error");
    assert_eq!(finding.path, "t");
    assert!(
        finding.message.contains("closed (was open)"),
        "{}",
        finding.message
    );
    assert!(
        findings.iter().all(|f| f.code != code::TYPE_CHANGED),
        "closing is C046, not a generic tightening: {findings:?}"
    );
}

#[test]
fn opening_a_closed_table_is_breaking_not_a_loosening() {
    // The trap L-P11 records: opening grows the accepted value set but
    // withdraws the promise readers rely on, so it is breaking.
    let findings = compare_docs(
        "schema = { t = Table { closed = true, a = Int } }\nt = { a = 1 }\n",
        "schema = { t = Table { a = Int } }\nt = { a = 1 }\n",
    );
    let finding = findings
        .iter()
        .find(|f| f.code == code::CLOSED_CHANGED)
        .expect("opening must be C046");
    assert_eq!(finding.severity, "error");
    assert_eq!(finding.path, "t");
    assert!(
        finding.message.contains("opened (was closed)"),
        "{}",
        finding.message
    );
}

#[test]
fn the_root_table_close_and_open_are_breaking_c046() {
    let open = "schema = { a = Int }\na = 1\n";
    let closed = "schema = { closed = true, a = Int }\na = 1\n";
    for (old, new) in [(open, closed), (closed, open)] {
        let findings = compare_docs(old, new);
        let finding = findings
            .iter()
            .find(|f| f.code == code::CLOSED_CHANGED)
            .unwrap_or_else(|| panic!("root close/open must be C046: {findings:?}"));
        assert_eq!(finding.severity, "error");
        assert_eq!(finding.path, "<root>");
    }
}

#[test]
fn disjunction_branch_close_and_open_are_breaking_c046() {
    let open = "schema = { v = OneOf(Table { a = Int }, String) }\nv = { a = 1 }\n";
    let closed =
        "schema = { v = OneOf(Table { closed = true, a = Int }, String) }\nv = { a = 1 }\n";
    for (old, new, needle) in [
        (open, closed, "closed (was open)"),
        (closed, open, "opened (was closed)"),
    ] {
        let findings = compare_docs(old, new);
        let finding = findings
            .iter()
            .find(|f| f.code == code::CLOSED_CHANGED)
            .unwrap_or_else(|| panic!("branch close/open must be C046: {findings:?}"));
        assert_eq!(finding.severity, "error");
        assert_eq!(finding.path, "v");
        assert!(finding.message.contains(needle), "{}", finding.message);
        assert!(
            finding.message.contains("disjunction branch Table{")
                && finding.message.contains("at 'v'"),
            "the finding names the branch by type: {}",
            finding.message
        );
        assert!(
            findings.iter().all(|f| f.code != code::TYPE_CHANGED),
            "a close/open pair is one C046, not a removed branch: {findings:?}"
        );
    }
}

#[test]
fn array_element_table_close_and_open_are_breaking_c046() {
    // Review round 1: an array element's own table row was never
    // collected, so closing or opening it was invisible.
    let open = "schema = { items = Array<Table { a = Int }> }\nitems = [{ a = 1 }]\n";
    let closed =
        "schema = { items = Array<Table { closed = true, a = Int }> }\nitems = [{ a = 1 }]\n";
    for (old, new) in [(open, closed), (closed, open)] {
        let findings = compare_docs(old, new);
        let finding = findings
            .iter()
            .find(|f| f.code == code::CLOSED_CHANGED)
            .unwrap_or_else(|| panic!("element close/open must be C046: {findings:?}"));
        assert_eq!(finding.severity, "error");
        assert_eq!(finding.path, "items[]");
    }
}

#[test]
fn a_widening_replacement_still_needs_equal_closed_flags() {
    // The removed branch is structurally wider in its bounds, but the
    // closed promise changed, so the widening exception does not apply
    // (spec/schema-evolution.md: equal closed flags are required). Both
    // the promise change and the branch removal are breaking.
    let findings = compare_docs(
        "schema = { v = OneOf(Table { a = Int(min = 0) }, String) }\nv = { a = 1 }\n",
        "schema = { v = OneOf(Table { closed = true, a = Int }, String) }\nv = { a = 1 }\n",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::CLOSED_CHANGED && f.severity == "error"),
        "the close is C046: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "different closed flags defeat the widening exception: {findings:?}"
    );

    // Equal flags and a looser bound is the exception: no finding at all.
    let findings = compare_docs(
        "schema = { v = OneOf(Table { closed = true, a = Int(min = 0) }, String) }\nv = { a = 1 }\n",
        "schema = { v = OneOf(Table { closed = true, a = Int }, String) }\nv = { a = 1 }\n",
    );
    assert!(
        findings.is_empty(),
        "equal closed flags permit the widening: {findings:?}"
    );
}

#[test]
fn a_branch_that_closes_and_tightens_reports_both_codes() {
    // Review round 1: pairing by the open key (which includes bounds)
    // missed C046 when the same edit also tightened a constraint.
    let findings = compare_docs(
        "schema = { v = OneOf(Table { a = Int(min = 0) }, String) }\nv = { a = 1 }\n",
        "schema = { v = OneOf(Table { closed = true, a = Int(min = 10) }, String) }\nv = { a = 1 }\n",
    );
    let closed = findings
        .iter()
        .find(|f| f.code == code::CLOSED_CHANGED)
        .unwrap_or_else(|| panic!("the promise change is C046 too: {findings:?}"));
    assert_eq!(closed.severity, "error");
    assert!(
        closed.message.contains("disjunction branch Table{") && closed.message.contains("at 'v'"),
        "{}",
        closed.message
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "the simultaneous tightening stays C042: {findings:?}"
    );
}

#[test]
fn a_nested_disjunction_table_close_is_c046() {
    // Review round 2: a closed table inside a disjunction branch's nested
    // OneOf is still a table promise; its open key normalizes the nested
    // flag, so the branch is paired and the change is C046 (not C042).
    let findings = compare_docs(
        "schema = { t = OneOf(Table { v = OneOf(Table { closed = true, a = Int }, String) }, Bool) }\nt = { v = { a = 1 } }\n",
        "schema = { t = OneOf(Table { v = OneOf(Table { a = Int }, String) }, Bool) }\nt = { v = { a = 1 } }\n",
    );
    let finding = findings
        .iter()
        .find(|f| f.code == code::CLOSED_CHANGED)
        .unwrap_or_else(|| panic!("a nested table close is C046: {findings:?}"));
    assert_eq!(finding.severity, "error");
    assert!(
        finding.message.contains("opened (was closed)"),
        "{}",
        finding.message
    );
    assert!(
        finding.message.contains("OneOf("),
        "the descriptor names the nested alternatives: {}",
        finding.message
    );
    assert!(
        findings.iter().all(|f| f.code != code::TYPE_CHANGED),
        "a pure nested close/open is not a branch removal: {findings:?}"
    );
}

#[test]
fn a_branch_descriptor_is_order_independent() {
    // Review round 2: the descriptor must not depend on field or member
    // order (branch order is not a change).
    let findings = compare_docs(
        "schema = { v = OneOf(Table { a = Int, b = String }, Bool) }\nv = { a = 1, b = \"x\" }\n",
        "schema = { v = OneOf(Table { closed = true, b = String, a = Int }, Bool) }\nv = { a = 1, b = \"x\" }\n",
    );
    let finding = findings
        .iter()
        .find(|f| f.code == code::CLOSED_CHANGED)
        .expect("closing is C046");
    assert!(
        finding
            .message
            .contains("Table{closed=true, a:Int, b:String}"),
        "the descriptor sorts fields: {}",
        finding.message
    );
}

#[test]
fn loosening_a_constraint_is_not_reported() {
    // Removing a bound widens the accepted set: old documents still pass.
    let findings = compare_docs(
        "schema = { n = Int(min = 10) }\nn = 1\n",
        "schema = { n = Int }\nn = 1\n",
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn a_defaulted_addition_qualifies_the_strict_mode_caveat() {
    // LANG-B-016: the report must not claim plain "old documents still
    // validate" - strict mode still requires the value (T004).
    let findings = compare_docs(
        "schema = { host = String }\nhost = \"x\"\n",
        "schema = { host = String, replicas = Int(default = 1) }\nhost = \"x\"\n",
    );
    let added = findings
        .iter()
        .find(|f| f.code == code::ADDED_REQUIRED && f.path == "replicas")
        .expect("addition reported");
    assert_eq!(added.severity, "info");
    assert!(
        added.message.contains("resilient mode") && added.message.contains("strict mode"),
        "{}",
        added.message
    );
}

#[test]
fn simultaneous_required_and_blob_tightening_report_both() {
    // LANG-B-029: the old else-if chain reported only the first change, so
    // a field that both lost its default and tightened its bound reported
    // the requiredness change alone. A *static* default is used here: a
    // call-form default (e.g. `blob(...)`) is dynamic and counts as
    // required on every surface (L-P10 unification), so it would not
    // report a requiredness change at all.
    let old = "schema = { f = String(max_len = 100, default = \"x\") }\nf = \"hi\"\n";
    let new = "schema = { f = String(max_len = 2) }\nf = \"hi\"\n";
    let findings = compare_docs(old, new);
    let messages: Vec<&str> = findings.iter().map(|f| f.message.as_str()).collect();
    assert_eq!(findings.len(), 2, "{messages:?}");
    assert!(
        findings
            .iter()
            .any(|f| f.message.contains("became required")),
        "{messages:?}"
    );
    assert!(
        findings.iter().any(|f| f.message.contains("max_len")),
        "{messages:?}"
    );
}

#[test]
fn computed_blob_bounds_are_reported_as_incomparable() {
    let old = "schema = { f = Blob(max_size = 100) }\nf = blob(\"text/plain\", \"hi\")\n";
    let new = "schema = { f = Blob(max_size = 2) }\nf = blob(\"text/plain\", \"hi\")\n";
    let findings = compare_docs(old, new);
    assert!(!findings.is_empty(), "{findings:?}");

    // A non-literal bound cannot be compared: an info finding says so.
    let dynamic_old = "schema = { f = Blob(max_size = 100) }\nf = blob(\"text/plain\", \"hi\")\n";
    let dynamic_new = "schema = { f = Blob(max_size = 1 + 1) }\nf = blob(\"text/plain\", \"hi\")\n";
    let findings = compare_docs(dynamic_old, dynamic_new);
    assert!(
        findings
            .iter()
            .any(|f| f.severity == "info" && f.message.contains("computed")),
        "{findings:?}"
    );
}

#[test]
fn enum_narrowing_is_breaking_and_widening_is_compatible() {
    // LANG-B-004: the member check ran the wrong way, flagging widening as
    // breaking and missing a removed member (a false all-clear).
    let old = "schema = { e = Enum(\"a\", \"b\") }\ne = \"a\"\n";
    let narrowed = "schema = { e = Enum(\"a\") }\ne = \"a\"\n";
    let findings = compare_docs(old, narrowed);
    assert!(
        findings.iter().any(|f| f.path == "e" && f.is_breaking()),
        "removing an enum member must be breaking: {findings:?}"
    );

    let widened = "schema = { e = Enum(\"a\", \"b\", \"c\") }\ne = \"a\"\n";
    let findings = compare_docs(old, widened);
    assert!(
        !findings.iter().any(|f| f.path == "e" && f.is_breaking()),
        "adding an enum member only widens the set: {findings:?}"
    );
}

#[test]
fn integer_bounds_above_two_to_the_53_compare_exactly() {
    // LANG-B-004: comparing bounds through f64 collapsed adjacent integers
    // above 2^53, so raising a minimum by one was reported as no change.
    let old = "schema = { n = Int(min = 9007199254740992) }\nn = 0\n";
    let tightened = "schema = { n = Int(min = 9007199254740993) }\nn = 0\n";
    let findings = compare_docs(old, tightened);
    assert!(
        findings.iter().any(|f| f.path == "n" && f.is_breaking()),
        "a raised integer minimum must be breaking: {findings:?}"
    );
    let widened = compare_docs(tightened, old);
    assert!(
        !widened.iter().any(|f| f.path == "n" && f.is_breaking()),
        "lowering it again is widening: {widened:?}"
    );
}

#[test]
fn disjunction_branch_removal_is_breaking_c042() {
    // Removing a branch narrows the accepted set: an old document using
    // it fails the new schema. Adding a branch only widens.
    let findings = compare_docs(
        "schema = { v = OneOf(Int, String, Bool) }\nv = true\n",
        "schema = { v = OneOf(Int, String) }\nv = true\n",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "removing a branch is C042: {findings:?}"
    );
    let findings = compare_docs(
        "schema = { v = OneOf(Int, String) }\nv = 1\n",
        "schema = { v = OneOf(Int, String, Bool) }\nv = 1\n",
    );
    assert!(
        findings.iter().all(|f| f.code != code::TYPE_CHANGED),
        "adding a branch widens: {findings:?}"
    );
}

#[test]
fn disjunction_default_change_is_breaking_c042() {
    let findings = compare_docs(
        "schema = { v = OneOf(Int, String, default = 1) }\nv = 1\n",
        "schema = { v = OneOf(Int, String, default = 2) }\nv = 1\n",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "changing a disjunction default is C042: {findings:?}"
    );
}

#[test]
fn disjunction_branch_order_is_not_a_change() {
    let findings = compare_docs(
        "schema = { v = OneOf(Int, String) }\nv = 1\n",
        "schema = { v = OneOf(String, Int) }\nv = 1\n",
    );
    assert!(
        findings.is_empty(),
        "branch order is not a change: {findings:?}"
    );
}

#[test]
fn disjunction_table_branch_removal_is_breaking_c042() {
    // Round-2 high: structural branches must be compared by content, not
    // by the "Table" label.
    let findings = compare_docs(
        "schema = { v = OneOf(Table { a = Int }, Table { b = Int }) }\nv = { b = 1 }\n",
        "schema = { v = OneOf(Table { a = Int }, String) }\nv = { b = 1 }\n",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "removing a table branch is C042: {findings:?}"
    );
}

#[test]
fn disjunction_branch_relaxation_is_not_breaking() {
    // Round-2 medium: a branch whose constraints only loosen remains
    // compatible (the removed narrow signature is widened by the new one).
    let findings = compare_docs(
        "schema = { v = OneOf(Int(min = 0), String) }\nv = 1\n",
        "schema = { v = OneOf(Int, String) }\nv = 1\n",
    );
    assert!(
        findings.iter().all(|f| f.code != code::TYPE_CHANGED),
        "loosening a branch widens: {findings:?}"
    );
    // The reverse direction is a real narrowing.
    let findings = compare_docs(
        "schema = { v = OneOf(Int, String) }\nv = 1\n",
        "schema = { v = OneOf(Int(min = 0), String) }\nv = 1\n",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "adding a bound to a branch is C042: {findings:?}"
    );
}

#[test]
fn computed_or_duration_branch_tightening_is_c042() {
    // Round-3 medium: a computed bound cannot be proven to widen, and a
    // Duration bound is a real numeric bound.
    let findings = compare_docs(
        "schema = { v = OneOf(Int(min = env.A), String) }\nv = 1\n",
        "schema = { v = OneOf(Int(min = env.B), String) }\nv = 1\n",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "computed branch change is C042: {findings:?}"
    );
    let findings = compare_docs(
        "schema = { v = OneOf(Duration(min = 1s), String) }\nv = 1s\n",
        "schema = { v = OneOf(Duration(min = 2s), String) }\nv = 1s\n",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "Duration branch tightening is C042: {findings:?}"
    );
}

#[test]
fn a_table_branch_relaxation_is_not_breaking() {
    // Round-3 medium: structural widening recurses into fields (and keeps
    // the closed promise; the close/open directions are covered by
    // `disjunction_branch_close_and_open_are_breaking_c046`).
    let findings = compare_docs(
        "schema = { v = OneOf(Table { a = Int(min = 0) }, String) }\nv = { a = 1 }\n",
        "schema = { v = OneOf(Table { a = Int }, String) }\nv = { a = 1 }\n",
    );
    assert!(
        findings.is_empty(),
        "an interior relaxation widens: {findings:?}"
    );
}

#[test]
fn duration_bounds_compare_by_value() {
    // SOLID-022: both sides used to be "computed", so a changed duration
    // bound compared equal and evaded C042.
    let cases = [
        ("tighten min", "min = 5s", "min = 10s", true),
        ("loosen min", "min = 10s", "min = 5s", false),
        ("same min", "min = 5s", "min = 5s", false),
        (
            "same value other spelling",
            "min = 5s",
            "min = 5000ms",
            false,
        ),
        ("tighten max", "max = 10s", "max = 5s", true),
        ("loosen max", "max = 5s", "max = 10s", false),
        ("literal vs duration same", "min = 5000", "min = 5s", false),
        (
            "literal vs duration tighter",
            "min = 5000",
            "min = 6s",
            true,
        ),
    ];
    for (what, old_bound, new_bound, breaking) in cases {
        let old = format!("schema = {{ t = Duration({old_bound}) }}\nt = 5s\n");
        let new = format!("schema = {{ t = Duration({new_bound}) }}\nt = 5s\n");
        let findings = compare_docs(&old, &new);
        let got = findings.iter().any(|f| f.code == code::TYPE_CHANGED);
        assert_eq!(got, breaking, "{what}: {findings:?}");
    }
}

#[test]
fn requires_changes_have_direction_aware_findings() {
    // SOLID-023: adding or retargeting a `requires` narrows applicability;
    // removing it widens.
    let cases = [
        (
            "add",
            "schema = { m = Bool, x = Int }\nm = true\nx = 1\n",
            "schema = { m = Bool, x = Int(requires = \"m\") }\nm = true\nx = 1\n",
            true,
        ),
        (
            "retarget",
            "schema = { m = Bool, g = Bool, x = Int(requires = \"m\") }\nm = true\ng = true\nx = 1\n",
            "schema = { m = Bool, g = Bool, x = Int(requires = \"g\") }\nm = true\ng = true\nx = 1\n",
            true,
        ),
        (
            "remove",
            "schema = { m = Bool, x = Int(requires = \"m\") }\nm = true\nx = 1\n",
            "schema = { m = Bool, x = Int }\nm = true\nx = 1\n",
            false,
        ),
        (
            "same",
            "schema = { m = Bool, x = Int(requires = \"m\") }\nm = true\nx = 1\n",
            "schema = { m = Bool, x = Int(requires = \"m\") }\nm = true\nx = 1\n",
            false,
        ),
    ];
    for (what, old, new, breaking) in cases {
        let findings = compare_docs(old, new);
        let got = findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.is_breaking());
        assert_eq!(got, breaking, "{what}: {findings:?}");
    }
}

#[test]
fn deprecation_changes_are_informational() {
    let plain = "schema = { x = Int }\nx = 1\n";
    let deprecated = "schema = { x = Int(deprecated = true) }\nx = 1\n";
    let reworded = "schema = { x = Int(deprecated = \"use y\") }\nx = 1\n";

    for (what, old, new) in [
        ("add", plain, deprecated),
        ("remove", deprecated, plain),
        ("reword", deprecated, reworded),
    ] {
        let findings = compare_docs(old, new);
        let finding = findings
            .iter()
            .find(|f| f.code == code::DEPRECATION_CHANGED)
            .unwrap_or_else(|| panic!("{what}: missing C047: {findings:?}"));
        assert_eq!(finding.severity, "info", "{what}: {finding:?}");
        assert!(!finding.is_breaking(), "{what}: {finding:?}");
    }
}

#[test]
fn secret_material_never_reaches_compatibility_messages_or_paths() {
    // SOLID-023 / C047 check: a schema that names secret material in a
    // default, a pattern, an enum, a field name, and a requires target must
    // never echo that material in a finding's message or path.
    let old = r#"schema = {
  token = String(default = secret("C47CANARY"))
  a = String(pattern = "C47CANARY.*")
  b = Enum("C47CANARY", "x")
  C47CANARY = String
  m = Bool
  c = String(requires = "m")
}
"#;
    let new = r#"schema = {
  token = String(default = secret("C47CANARY"))
  a = String(pattern = "C47CANARYX.*")
  b = Enum("C47CANARYX", "x")
  C47CANARY = Int
  m = Bool
  c = String(requires = "C47CANARY")
}
"#;
    let findings = compare_docs(old, new);
    assert!(findings.len() >= 3, "{findings:?}");
    for finding in &findings {
        assert!(
            !finding.message.contains("C47CANARY"),
            "message leaked the canary: {finding:?}"
        );
        assert!(
            !finding.path.contains("C47CANARY"),
            "path leaked the canary: {finding:?}"
        );
    }
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.severity == "error"),
        "{findings:?}"
    );
}

#[test]
fn c047_never_echoes_the_deprecation_note_in_any_direction() {
    // The note is schema prose; adding, removing, or rewording it is
    // informational and must never copy the note (or material in it) into
    // the finding.
    let plain = "schema = { token = String(default = secret(\"C47CANARY\")), x = Int }\n";
    let deprecated =
        "schema = { token = String(default = secret(\"C47CANARY\")), x = Int(deprecated = \"C47CANARY note\") }\n";
    let reworded = "schema = { token = String(default = secret(\"C47CANARY\")), x = Int(deprecated = \"C47CANARY rewritten\") }\n";
    for (what, old, new) in [
        ("add", plain, deprecated),
        ("remove", deprecated, plain),
        ("reword", deprecated, reworded),
    ] {
        let findings = compare_docs(old, new);
        let c047: Vec<_> = findings
            .iter()
            .filter(|finding| finding.code == code::DEPRECATION_CHANGED)
            .collect();
        assert_eq!(c047.len(), 1, "{what}: {findings:?}");
        assert_eq!(c047[0].severity, "info", "{what}: {c047:?}");
        for finding in &findings {
            assert!(
                !finding.message.contains("C47CANARY"),
                "{what}: message leaked the note: {finding:?}"
            );
            assert!(
                !finding.path.contains("C47CANARY"),
                "{what}: path leaked the note: {finding:?}"
            );
        }
    }
}

#[test]
fn a_secret_default_or_requires_target_does_not_echo() {
    let old = r#"schema = {
  token = String(default = secret("C47CANARY"))
  m = Bool
  c = String(requires = "m")
}
"#;
    let new = r#"schema = {
  token = String(default = secret("C47CANARY"))
  m = Bool
  c = String(requires = secret("C47CANARY"))
}
"#;
    let findings = compare_docs(old, new);
    assert!(!findings.is_empty(), "the requires change is reported");
    for finding in &findings {
        assert!(
            !finding.message.contains("C47CANARY"),
            "message leaked secret material: {finding:?}"
        );
        assert!(
            !finding.path.contains("C47CANARY"),
            "path leaked secret material: {finding:?}"
        );
    }
}

#[test]
fn a_field_can_gain_requires_and_deprecation_at_once() {
    let old = "schema = { m = Bool, x = Int }\nm = true\nx = 1\n";
    let new =
        "schema = { m = Bool, x = Int(requires = \"m\", deprecated = true) }\nm = true\nx = 1\n";
    let findings = compare_docs(old, new);
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::TYPE_CHANGED && f.is_breaking()),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == code::DEPRECATION_CHANGED && f.severity == "info"),
        "{findings:?}"
    );
}

#[test]
fn schema_presence_transitions_have_stable_documented_codes() {
    let appeared = active_core::convert::compat::schema_appeared();
    assert_eq!(appeared.code, code::SCHEMA_APPEARED);
    assert_eq!(appeared.severity, "info");
    assert!(!appeared.is_breaking());

    let removed = active_core::convert::compat::schema_removed();
    assert_eq!(removed.code, code::SCHEMA_REMOVED);
    assert_eq!(removed.severity, "error");
    assert!(removed.is_breaking());
}
