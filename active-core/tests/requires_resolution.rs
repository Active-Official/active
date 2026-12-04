//! `requires` resolution agreement across surfaces (LANG-B-001, B-002).
//!
//! One rule: a `requires` target is sibling-relative (its containing
//! table), falling back to root-absolute. Validation enforces it, lint
//! does not flag it, and codegen emits `dependentRequired` in the right
//! table.

use active_core::{lint, parse, Engine};

const SRC: &str = "schema = {\n  tls = Bool,\n  server = Table { cert = String(requires = \"tls\"), tls = Bool },\n}\n";

#[test]
fn lint_accepts_a_sibling_requires_target() {
    let module = parse(SRC, "requires").expect("parse");
    let findings = lint::lint_with(&module, &lint::LintOptions::default());
    assert!(
        !findings.iter().any(|d| d.code == "L011"),
        "nested requires must not be flagged: {findings:?}"
    );
}

#[test]
fn lint_still_flags_a_dangling_target() {
    let src = "schema = { a = String(requires = \"ghost\") }\n";
    let module = parse(src, "requires").expect("parse");
    let findings = lint::lint_with(&module, &lint::LintOptions::default());
    assert!(findings.iter().any(|d| d.code == "L011"), "{findings:?}");
}

#[test]
fn codegen_emits_the_requires_biconditional_in_the_right_table() {
    let module = parse(SRC, "requires").expect("parse");
    let json = active_core::convert::gen::schema_to_json_schema(&module).expect("generate");
    let server = &json["properties"]["server"];
    let all_of = server["allOf"].as_array().expect("requires conditionals");
    assert_eq!(all_of.len(), 2, "{json}");
    // Forward: trigger enabled -> cert required.
    assert_eq!(all_of[0]["then"]["required"][0], "cert", "{json}");
    // Reverse (T010): cert present -> the trigger must be present/enabled.
    assert_eq!(all_of[1]["if"]["required"][0], "cert", "{json}");
    assert!(server.get("dependentRequired").is_none(), "{json}");
    assert!(
        json["allOf"].is_null(),
        "the dependency belongs to the nested table, not the root: {json}"
    );
}

#[test]
fn validation_enforces_the_sibling_target() {
    // cert present + nested tls true -> an enabled trigger requires cert's
    // peer? Here `cert requires tls`: cert present, tls absent -> T004.
    let src = "schema = {\n  server = Table { cert = String(requires = \"tls\"), tls = Bool },\n}\nserver = { cert = \"c\" }\n";
    let module = parse(src, "requires").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        diags
            .iter()
            .any(|d| d.code == "T004" && d.message.contains("'server.tls'")),
        "nested sibling target must be enforced: {diags:?}"
    );
}

#[test]
fn a_let_bound_target_names_the_literal() {
    // `let t = "mode"` + `requires = t` must name the target, not fall
    // back to the generic wording (LANG-B-025).
    let src = "let t = \"mode\"\nschema = { mode = String, replicas = Int(requires = t) }\nmode = \"prod\"\n";
    let module = parse(src, "requires").expect("parse");
    let (_v, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        diags
            .iter()
            .any(|d| d.code == "T004" && d.message.contains("'mode'")),
        "{diags:?}"
    );
}

#[test]
fn a_cone_pulls_an_out_of_cone_sibling_trigger_into_validation() {
    // SOLID-005: `a.x` requires the sibling `a.mode`, then root `mode`;
    // both are false, so the full run emits T010. A cone that omits the
    // trigger values skips T010 and disagrees with the full run.
    let src = "schema = {\n  mode = Bool,\n  a = Table { mode = Bool, x = Int(requires = \"mode\") },\n}\nmode = false\na = { mode = false, x = 1 }\n";
    let module = parse(src, "cone-requires").expect("parse");
    let engine = Engine::new();
    let (_value, full) = engine.evaluate(&module).expect("full evaluate");
    assert!(
        full.iter().any(|d| d.code == "T010"),
        "the full run must refuse the present field: {full:?}"
    );
    let cone = engine
        .evaluate_demanded(&module, &active_core::Demand::Cone("a.x".into()))
        .expect("cone evaluate");
    assert!(
        cone.diagnostics.iter().any(|d| d.code == "T010"),
        "the cone must emit the same T010: {:?}",
        cone.diagnostics
    );
}

#[test]
fn a_cone_pulls_an_out_of_cone_root_trigger_into_validation() {
    // The sibling spelling is absent, so validation falls back to the
    // root `gate`; the cone must materialise that root field too.
    let src = "schema = {\n  gate = Bool,\n  a = Table { x = Int(requires = \"gate\") },\n}\ngate = false\na = { x = 1 }\n";
    let module = parse(src, "cone-root-requires").expect("parse");
    let engine = Engine::new();
    let (_value, full) = engine.evaluate(&module).expect("full evaluate");
    assert!(
        full.iter().any(|d| d.code == "T010"),
        "the full run must refuse the present field: {full:?}"
    );
    let cone = engine
        .evaluate_demanded(&module, &active_core::Demand::Cone("a.x".into()))
        .expect("cone evaluate");
    assert!(
        cone.diagnostics.iter().any(|d| d.code == "T010"),
        "the cone must emit the same T010: {:?}",
        cone.diagnostics
    );
}
