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

#[test]
fn a_cone_uses_the_authoritative_element_sibling_not_a_materialised_root() {
    // SOLID-138: the demanded element path omits its sibling `tls`; the
    // root `tls=false` is in the cone. An `.any()` materialised check
    // passed on the root and the cone could emit a false T010, while the
    // full run reads the element's true sibling and is clean.
    let src = "schema = {\n  tls = Bool,\n  items = Array<Table { tls = Bool, x = Int(requires = \"tls\") }>,\n}\ntls = false\nitems = [{ tls = true, x = 1 }]\n";
    let module = parse(src, "cone-array-requires").expect("parse");
    let engine = Engine::new();
    let (_value, full) = engine.evaluate(&module).expect("full evaluate");
    assert!(
        !full.iter().any(|d| d.code == "T010"),
        "the full run is clean: {full:?}"
    );
    let cone = engine
        .evaluate_demanded(&module, &active_core::Demand::Cone("items[0].x".into()))
        .expect("cone evaluate");
    assert!(
        !cone.diagnostics.iter().any(|d| d.code == "T010"),
        "the cone must not invent a disabled sibling: {:?}",
        cone.diagnostics
    );
}

#[test]
fn a_present_sibling_trigger_is_authoritative_over_an_enabled_root() {
    // SOLID-138: presence-first. The sibling `server.tls=false` is the
    // trigger; the enabled root `tls=true` must not override it, and the
    // cone must reach the same verdict as the full run.
    let src = "schema = {\n  tls = Bool,\n  server = Table { tls = Bool, x = Int(requires = \"tls\") },\n}\ntls = true\nserver = { tls = false, x = 1 }\n";
    let module = parse(src, "sibling-authoritative").expect("parse");
    let engine = Engine::new();
    let (_value, full) = engine.evaluate(&module).expect("full evaluate");
    assert!(
        full.iter().any(|d| d.code == "T010"),
        "the disabled sibling wins over the root: {full:?}"
    );
    let cone = engine
        .evaluate_demanded(&module, &active_core::Demand::Cone("server.x".into()))
        .expect("cone evaluate");
    assert!(
        cone.diagnostics.iter().any(|d| d.code == "T010"),
        "the cone agrees with the full run: {:?}",
        cone.diagnostics
    );
}

#[test]
fn an_enabled_sibling_trigger_beats_a_disabled_root() {
    // The mirror: the present-and-enabled sibling is authoritative, so
    // the disabled root spelling cannot turn the field into a T010.
    let src = "schema = {\n  tls = Bool,\n  server = Table { tls = Bool, x = Int(requires = \"tls\") },\n}\ntls = false\nserver = { tls = true, x = 1 }\n";
    let module = parse(src, "sibling-enabled").expect("parse");
    let engine = Engine::new();
    let (_value, full) = engine.evaluate(&module).expect("full evaluate");
    assert!(
        !full.iter().any(|d| d.code == "T010"),
        "the enabled sibling clears T010: {full:?}"
    );
    let cone = engine
        .evaluate_demanded(&module, &active_core::Demand::Cone("server.x".into()))
        .expect("cone evaluate");
    assert!(
        !cone.diagnostics.iter().any(|d| d.code == "T010"),
        "the cone agrees with the full run: {:?}",
        cone.diagnostics
    );
}

#[test]
fn an_absent_sibling_trigger_falls_back_to_the_root() {
    // No sibling field exists, so the root spelling is the trigger.
    let src = "schema = {\n  tls = Bool,\n  server = Table { x = Int(requires = \"tls\") },\n}\ntls = false\nserver = { x = 1 }\n";
    let module = parse(src, "root-fallback").expect("parse");
    let engine = Engine::new();
    let (_value, full) = engine.evaluate(&module).expect("full evaluate");
    assert!(
        full.iter().any(|d| d.code == "T010"),
        "the root fallback disables the trigger: {full:?}"
    );
    let cone = engine
        .evaluate_demanded(&module, &active_core::Demand::Cone("server.x".into()))
        .expect("cone evaluate");
    assert!(
        cone.diagnostics.iter().any(|d| d.code == "T010"),
        "the cone agrees with the full run: {:?}",
        cone.diagnostics
    );
}

#[test]
fn a_patch_that_disables_a_root_trigger_trips_t010() {
    // SOLID-007: `mode` is enabled before the patch, so the pre-patch
    // root would clear the reverse check. The patched root disables it,
    // so the present `a.x` must trip T010 like the full post-patch tree.
    let src = "schema = {\n  mode = Bool,\n  a = Table { x = Int(requires = \"mode\") },\n}\nmode = true\na = { x = 1 }\n@patch(\"mode\", false)\n";
    let module = parse(src, "patched-root-disable").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        diags.iter().any(|d| d.code == "T010"),
        "the patched root must drive T010: {diags:?}"
    );
}

#[test]
fn a_patch_that_enables_a_root_trigger_clears_t010() {
    // The mirror: the pre-patch root is disabled, the patch enables it,
    // so the post-patch document has no T010 to report.
    let src = "schema = {\n  mode = Bool,\n  a = Table { x = Int(requires = \"mode\") },\n}\nmode = false\na = { x = 1 }\n@patch(\"mode\", true)\n";
    let module = parse(src, "patched-root-enable").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        !diags.iter().any(|d| d.code == "T010"),
        "the enabled patched root must clear T010: {diags:?}"
    );
}

#[test]
fn a_patch_inside_a_nested_table_drives_the_sibling_trigger() {
    // The sibling spelling already reads the patched table; the patch
    // disables it and the present field trips T010.
    let src = "schema = {\n  a = Table { mode = Bool, x = Int(requires = \"mode\") },\n}\na = { mode = true, x = 1 }\n@patch(\"a.mode\", false)\n";
    let module = parse(src, "patched-nested-trigger").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        diags.iter().any(|d| d.code == "T010"),
        "the patched sibling must drive T010: {diags:?}"
    );
}

#[test]
fn a_patch_that_adds_a_field_is_validated_after_the_edit() {
    // Validation walks the patched tree, so a value a patch inserts is
    // type-checked like an authored one.
    let src = "schema = {\n  a = Table { extra = Int },\n}\na = { }\n@patch(\"a.extra\", \"not-an-int\")\n";
    let module = parse(src, "patched-added-field").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        diags.iter().any(|d| d.code == "T002"),
        "the patched-in value must be validated: {diags:?}"
    );
}
