//! Debugger tests (TOOLING DEBUG.001-006): step traces redact secret
//! material, breakpoints select deterministically, replay compares
//! hashes and traces, and reduction preserves the target diagnostic.

use active_core::debug;
use active_core::{parse, Engine};

fn emits(src: &str, code: &str) -> bool {
    let (module, parse_diags) =
        active_core::parse_recovering(src, "target-check", active_core::ParseOptions::default());
    if parse_diags.iter().any(|d| d.code == code) {
        return true;
    }
    match active_core::Engine::new().evaluate(&module) {
        Ok((_, diagnostics)) => diagnostics.iter().any(|d| d.code == code),
        Err(error) => error.code() == code,
    }
}

fn module(src: &str) -> active_core::Module {
    parse(src, "debug").expect("parse")
}

/// Minimal case with a real file context. Malformed-secret fixtures do
/// not parse strictly, so the independent target only exists on the
/// recovering path (`minimal_case` with `file_ctx`).
fn minimal_with_file(src: &str, code: &str) -> serde_json::Value {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "active-debug-r13-{}-{}.active",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, src).expect("write debug fixture");
    let report = debug::minimal_case_with(src, code, 300, Some(&path));
    let _ = std::fs::remove_file(&path);
    report
}

#[test]
fn steps_redact_secret_locator_literals() {
    let src = "token = secret(\"hunter2-step\")\nport = 8080\n";
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("hunter2"),
        "raw secret in steps: {rendered}"
    );
    assert!(steps.iter().any(|s| s.tainted), "taint recorded");
    assert!(steps.iter().any(|s| s.path.as_deref() == Some("token")));
}

#[test]
fn breakpoints_select_by_taint_path_and_code() {
    let src = "let base = 1\nport = base\nsecret_value = secret(\"x\")\n";
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let taint = debug::breakpoint_index(&steps, "taint").expect("taint breakpoint");
    assert!(steps[taint].tainted);
    let by_path = debug::breakpoint_index(&steps, "path:port").expect("path breakpoint");
    assert_eq!(steps[by_path].path.as_deref(), Some("port"));
    let by_node = debug::breakpoint_index(&steps, "node:0").expect("node breakpoint");
    assert_eq!(by_node, 0);
    assert!(debug::breakpoint_index(&steps, "path:nope").is_none());
    assert!(debug::breakpoint_index(&steps, "bogus").is_none());
}

#[test]
fn replay_is_deterministic_and_honors_expected_hash() {
    let src = "port = 8080\nname = \"svc\"\n";
    let module = module(src);
    let report = debug::replay(&module, None, None).expect("replay");
    assert_eq!(report["ok"], true);
    assert_eq!(report["steps_match"], true);
    let hash = report["hash"].as_str().expect("hash").to_string();
    let expected = debug::replay(&module, Some(&hash), None).expect("replay");
    assert_eq!(expected["expected_match"], true);
    let mismatch = debug::replay(&module, Some("sha256:00"), None).expect("replay");
    assert_eq!(mismatch["ok"], false);
    assert_eq!(mismatch["expected_match"], false);
}

#[test]
fn reduction_keeps_the_target_diagnostic_and_shrinks() {
    let src = "schema = { port = Int(max = 10) }\nport = 999\nunrelated = 1\n# comment\n";
    let (reduced, attempts) = debug::reduce(src, "T003", 100);
    assert!(attempts > 0);
    assert!(reduced.len() < src.len(), "reduced: {reduced:?}");
    assert!(
        reduced.contains("port = 999"),
        "target line kept: {reduced:?}"
    );
    assert!(!reduced.contains("unrelated"), "noise removed: {reduced:?}");
    let (_, diagnostics) = Engine::new()
        .evaluate(&parse(&reduced, "reduced").expect("reduced parses"))
        .expect("reduced evaluates");
    assert!(
        diagnostics.iter().any(|d| d.code == "T003"),
        "target survives: {diagnostics:?}"
    );
}

#[test]
fn minimal_case_reports_sizes_and_keeps_source_shape() {
    let src = "schema = { port = Int(max = 10) }\nport = 999\nunrelated = 1\n";
    let report = debug::minimal_case(src, "T003", 100);
    assert_eq!(report["target_code"], "T003");
    assert!(report["reduced_bytes"].as_u64().unwrap() < report["original_bytes"].as_u64().unwrap());
    assert!(report["reduced"].as_str().unwrap().contains("port = 999"));
}

#[test]
fn step_trace_redacts_locators_through_bindings_and_env() {
    use std::collections::HashMap;
    let mut env = HashMap::new();
    env.insert("SUPER_PASS".to_string(), "ENVSECRET-xyz789".to_string());
    let module = parse("p = env.SUPER_PASS\nk = secret(p)\n", "debug-env").expect("parse");
    let (_, _, steps) = Engine::hermetic()
        .with_env(env)
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("ENVSECRET"),
        "secret through a binding leaked: {rendered}"
    );
    assert!(
        steps.iter().any(|s| s.kind == "table" && s.tainted),
        "container step must be tainted: {steps:?}"
    );
}

#[test]
fn step_trace_redacts_literal_locator_behind_a_binding() {
    let module = parse("loc = \"hunter2-via-let\"\nk = secret(loc)\n", "debug-ref").expect("parse");
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(!rendered.contains("hunter2"), "{rendered}");
}

#[test]
fn taint_breakpoint_matches_a_tainted_blob() {
    let module = parse("f = blob(\"text/plain\", secret(\"x\"))\n", "debug-blob").expect("parse");
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let index = debug::breakpoint_index(&steps, "taint").expect("taint breakpoint");
    assert!(steps[index].tainted);
    assert!(
        steps.iter().any(|s| s.kind == "blob" && s.tainted),
        "tainted blob step missing: {steps:?}"
    );
}

#[test]
fn step_trace_drops_a_materialised_payload_carrying_a_secret_literal() {
    // Review 44: base64 payload bytes cannot be matched by a literal
    // sweep, so a materialised blob step must drop the payload.
    let raw = "hunter2-debug-probe";
    let src =
        format!("m = \"{raw}\"\nk = secret(m)\nf = blob(\"text/plain\", \"pre {raw} post\")\n");
    let module = parse(&src, "debug-blob-payload").expect("parse");
    let mut engine = Engine::new();
    engine.materialise_blobs = true;
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(!rendered.contains("payload_b64"), "{rendered}");
    assert!(!rendered.contains(raw), "{rendered}");
    let text = debug::render_steps(&steps);
    assert!(!text.contains("payload_b64"), "{text}");
    assert!(!text.contains(raw), "{text}");
    // Review 45: the redacted identity must make the step tainted, or
    // `--break taint` misses it.
    assert!(
        steps.iter().any(|step| step.kind == "blob" && step.tainted),
        "redacted blob step must be tainted: {steps:?}"
    );
    assert!(
        steps
            .iter()
            .any(|step| step.kind == "table" && step.tainted),
        "container step with a redacted blob must be tainted: {steps:?}"
    );
}

#[test]
fn step_trace_redacts_copies_of_a_runtime_secret() {
    // Review 45: the sensitive set must be complete before rendering,
    // so a copy evaluated before (or after) the secret still redacts.
    use std::collections::HashMap;
    let raw = "sd-token-order-r45";
    let src = format!(
        "copy = \"pre {raw} post\"\nf = blob(\"text/plain\", \"pre {raw} post\")\nm = env.TOKEN\nk = secret(m)\n"
    );
    let module = parse(&src, "debug-runtime-order").expect("parse");
    let mut env = HashMap::new();
    env.insert("TOKEN".to_string(), raw.to_string());
    let mut engine = Engine::hermetic().with_env(env);
    engine.materialise_blobs = true;
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(!rendered.contains(raw), "{rendered}");
    assert!(!rendered.contains("payload_b64"), "{rendered}");
}

#[test]
fn minimal_case_redacts_authored_secret_literals() {
    let src = "schema = { token = Int }\ntoken = secret(\"hunter2-min\")\nnoise = 1\n";
    let report = debug::minimal_case(src, "T002", 100);
    let rendered = report.to_string();
    assert!(!rendered.contains("hunter2"), "{rendered}");
    assert!(
        report["reduced"]
            .as_str()
            .unwrap()
            .contains("secret(\"***SECRET***\")"),
        "{}",
        report["reduced"]
    );
}

#[test]
fn minimal_case_redacts_every_secret_spelling_without_duplication() {
    let cases = [
        (
            "schema = { token = Int }\ntoken = secret (\"hunter2-a\")\nnoise = 1\n",
            "T002",
        ),
        (
            "schema = { token = Int }\ntoken = secret((\"hunter2-b\"))\nnoise = 1\n",
            "T002",
        ),
        (
            "schema = { token = Int }\ntoken = secret(\"\"\"hunter2-c\"\"\")\nnoise = 1\n",
            "T002",
        ),
        (
            "schema = { token = Int }\nlet p = \"hunter2-d\"\ntoken = secret(p)\nnoise = 1\n",
            "T002",
        ),
        (
            "schema = { token = Int }\ntoken = secret(\"hunter2-e\nnoise = 1\n",
            "E001",
        ),
    ];
    for (src, code) in cases {
        assert!(emits(src, code), "input does not emit {code}: {src:?}");
        let report = debug::minimal_case(src, code, 100);
        let reduced = report["reduced"].as_str().expect("reduced");
        assert!(!reduced.contains("hunter2"), "leak for {src:?}: {reduced}");
        assert_eq!(
            reduced.matches("token = secret").count(),
            1,
            "expected exactly one secret call for {src:?}: {reduced}"
        );
    }
}

#[test]
fn minimal_case_redacts_interpolated_and_malformed_secret_calls() {
    let cases = [
        (
            "schema = { token = Int }\ntoken = secret(\"hunter2-a-${'x'}-hunter3-b\")\nnoise = 1\n",
            "T002",
        ),
        (
            "schema = { token = Int }\ntoken = secret(\"hunter2-${'aaaaaaaaaa'}-é\")\nnoise = 1\n",
            "T002",
        ),
        (
            "schema = { token = Int }\ntoken = secret(\"hunter2-a\", \"hunter2-b\")\nnoise = 1\n",
            "E002",
        ),
        (
            "schema = { token = Int }\ntoken = secret\n(\"hunter2-nl\")\nnoise = 1\n",
            "E002",
        ),
    ];
    for (src, code) in cases {
        assert!(emits(src, code), "input does not emit {code}: {src:?}");
        let report = debug::minimal_case(src, code, 100);
        let rendered = report.to_string();
        assert!(
            !rendered.contains("hunter2"),
            "leak for {src:?}: {rendered}"
        );
        assert!(
            !rendered.contains("hunter3"),
            "leak for {src:?}: {rendered}"
        );
        assert!(
            report["reduced_bytes"].as_u64().unwrap() <= report["original_bytes"].as_u64().unwrap(),
            "reduced size must not be measured after redaction: {report}"
        );
    }
}

#[test]
fn minimal_case_handles_a_bom_prefixed_first_line() {
    let src = "\u{feff}token = secret(\"hunter2-bom\")\nschema = { token = Int }\nnoise = 1\n";
    let report = debug::minimal_case(src, "T002", 100);
    let rendered = report.to_string();
    assert!(!rendered.contains("hunter2"), "{rendered}");
    assert!(
        report["reduced"]
            .as_str()
            .unwrap()
            .contains("secret(\"***SECRET***\")"),
        "{}",
        report["reduced"]
    );
}

#[test]
fn minimal_case_does_not_redact_env_names_or_unrelated_strings() {
    let env_src = "schema = { token = Int }\ntoken = secret.env(\"HUNTER2_ENV_NAME\")\nnoise = 1\n";
    let report = debug::minimal_case(env_src, "T002", 100);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        reduced.contains("HUNTER2_ENV_NAME"),
        "env names are metadata, not material: {reduced}"
    );
    let malformed = "schema = { token = Int }\ntoken = secret + (\"NOT_A_SECRET\")\nnoise = 1\n";
    let report = debug::minimal_case(malformed, "E002", 100);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        reduced.contains("NOT_A_SECRET"),
        "a string outside a secret call is not material: {reduced}"
    );
}

#[test]
fn reduced_bytes_matches_the_delivered_text() {
    let long = "A".repeat(200);
    let src = format!("token = secret(\"{long}\")\n");
    let report = debug::minimal_case(&src, "T999", 10);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert_eq!(
        report["reduced_bytes"].as_u64().unwrap() as usize,
        reduced.len(),
        "the reported size describes the delivered text: {report}"
    );
    assert!(
        reduced.len() < report["original_bytes"].as_u64().unwrap() as usize,
        "redaction must shrink a long locator: {report}"
    );
}

#[test]
fn minimal_case_redacts_newline_split_calls_with_nonliteral_locators() {
    let cases = [
        (
            "loc = \"hunter2-r1\"\ntoken = secret\n(loc)\nnoise = 1\n",
            "E002",
        ),
        (
            "t = { a = \"hunter2-t\" }\ntoken = secret\n(t.a)\nnoise = 1\n",
            "E002",
        ),
        (
            "schema = { token = Int }\ntoken = secret\n\n\n(\"hunter2-3nl\")\nnoise = 1\n",
            "E002",
        ),
    ];
    for (src, code) in cases {
        let report = debug::minimal_case(src, code, 100);
        let reduced = report["reduced"].as_str().expect("reduced");
        assert!(!reduced.contains("hunter2"), "leak for {src:?}: {reduced}");
    }
}

#[test]
fn reduction_never_strands_a_secret_literal() {
    let src = "schema = { token = Int, loc = Int }\ntoken = secret(loc)\nloc = \"hunter2-ref\"\nnoise = 1\n";
    let report = debug::minimal_case(src, "T002", 100);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        !reduced.contains("hunter2"),
        "stranded literal leaked: {reduced}"
    );
    assert!(
        reduced.contains("secret"),
        "secret use was deleted: {reduced}"
    );
}

#[test]
fn env_extra_arguments_are_redacted_but_the_name_is_not() {
    let src = "token = secret.env(\"HUNTER2_ENV_NAME\", default = \"hunter2-def\")\nnoise = 1\n";
    let report = debug::minimal_case(src, "E001", 100);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        reduced.contains("HUNTER2_ENV_NAME"),
        "env name must survive: {reduced}"
    );
    assert!(!reduced.contains("hunter2"), "default leaked: {reduced}");
}

#[test]
fn comments_inside_secret_calls_do_not_hide_material() {
    let array_src = "schema = { token = Int }\ntoken = secret([\n  # note secret\n  (\"hunter2-ARR3\")\n])\nnoise = 1\n";
    let report = debug::minimal_case(array_src, "T002", 100);
    let rendered = report.to_string();
    assert!(!rendered.contains("hunter2"), "{rendered}");

    let gap_src = "loc = \"hunter2-CMT\"\ntoken = secret # note\n(loc)\nnoise = 1\n";
    let report = debug::minimal_case(gap_src, "E002", 100);
    let rendered = report.to_string();
    assert!(!rendered.contains("hunter2"), "{rendered}");
}

#[test]
fn reduction_protects_indented_secret_calls_with_file_context() {
    let src = "schema = { loc = Int }\nloc = \"hunter2-STRAND-SCHEMA\"\ntoken = secret\n  (loc)\n";
    let report = debug::minimal_case_with(
        src,
        "T002",
        100,
        Some(std::path::Path::new("strand.active")),
    );
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        !reduced.contains("hunter2"),
        "stranded literal leaked: {reduced}"
    );
    assert!(
        reduced.contains("secret"),
        "secret use was deleted: {reduced}"
    );
}

#[test]
fn env_default_with_nonliteral_name_is_redacted() {
    let src = "token = secret.env(NAME, default = \"hunter2-ENVREF\")\nnoise = 1\n";
    let report = debug::minimal_case(src, "E001", 100);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        !reduced.contains("hunter2"),
        "env default leaked: {reduced}"
    );

    let multiline = "token = secret.env\n(\"NAME\", default = \"hunter2-ML\")\nnoise = 1\n";
    let report = debug::minimal_case(multiline, "E002", 100);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        !reduced.contains("hunter2"),
        "multiline env default leaked: {reduced}"
    );
    assert!(reduced.contains("NAME"), "env name must survive: {reduced}");
}

#[test]
fn env_exemption_is_positionally_strict_and_dot_layout_is_handled() {
    let cases = [
        "token = secret.env(default = \"hunter2-NAMED\", \"NAME\")\nnoise = 1\n",
        "token = secret.env(f(\"hunter2-NESTED\"))\nnoise = 1\n",
        "loc = \"hunter2-ENVDEF\"\ntoken = secret.env(\"ENVNAME\", default = loc)\nnoise = 1\n",
        "token = secret\n.\nenv(\"NAME\", default = \"hunter2-DOT\")\nnoise = 1\n",
    ];
    for src in cases {
        let code = first_code(src).unwrap_or_else(|| "E001".to_string());
        assert!(emits(src, &code), "target {code} missing for {src:?}");
        let report = debug::minimal_case(src, &code, 200);
        let rendered = report.to_string();
        assert!(
            !rendered.contains("hunter2"),
            "leak for {src:?}: {rendered}"
        );
    }
}

fn first_code(src: &str) -> Option<String> {
    let (module, parse_diags) =
        active_core::parse_recovering(src, "first-code", active_core::ParseOptions::default());
    if let Some(diagnostic) = parse_diags.first() {
        return Some(diagnostic.code.clone());
    }
    match active_core::Engine::new().evaluate(&module) {
        Ok((_, diagnostics)) => diagnostics.first().map(|d| d.code.clone()),
        Err(error) => Some(error.code().to_string()),
    }
}

#[test]
fn container_steps_mark_non_string_material_leaves() {
    // A number used as a secret locator is material. Containers keep
    // their shape but the material leaf is marked by path, not by the
    // runtime string sweep (which only sees strings).
    let module =
        parse("let x = 42\nk = secret(x)\nt = { a = x }\n", "debug-number").expect("parse");
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let table = steps
        .iter()
        .find(|step| step.path.as_deref() == Some("t"))
        .expect("t step");
    assert_eq!(table.value["a"], "***SECRET***", "{:?}", table.value);
    let root = steps.last().expect("root step");
    assert_eq!(root.value["t"]["a"], "***SECRET***", "{:?}", root.value);
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("42"),
        "non-string material leaked into a step: {rendered}"
    );
}

#[test]
fn step_trace_redacts_interpolated_secret_sources() {
    // A plain string used as a locator stays material through an
    // interpolation: the step must render the marker and report taint,
    // not the composed text.
    let module = parse(
        "x = \"hunter2-interp\"\nmsg = \"prefix ${x}\"\nk = secret(x)\n",
        "debug-interp",
    )
    .expect("parse");
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("hunter2"),
        "interpolation leaked: {rendered}"
    );
    let msg = steps
        .iter()
        .find(|step| step.path.as_deref() == Some("msg"))
        .expect("msg step");
    assert_eq!(msg.value, "***SECRET***", "msg must render the marker");
    assert!(msg.tainted, "msg step must be tainted");
    let root = steps.last().expect("root step");
    assert!(root.tainted, "container holding material is tainted");
}

#[test]
fn step_trace_redacts_env_interpolation_and_substrings() {
    use std::collections::HashMap;
    let mut env = HashMap::new();
    env.insert("INTERP_PASS".to_string(), "ENVSECRET-interp".to_string());
    let module = parse(
        "p = env.INTERP_PASS\nmsg = \"pre-${p}-post\"\nk = secret(p)\nname = \"svc\"\n",
        "debug-interp-env",
    )
    .expect("parse");
    let (_, _, steps) = Engine::hermetic()
        .with_env(env)
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("ENVSECRET"),
        "env interpolation leaked: {rendered}"
    );
    let msg = steps
        .iter()
        .find(|step| step.path.as_deref() == Some("msg"))
        .expect("msg step");
    assert_eq!(msg.value, "***SECRET***");
    assert!(msg.tainted);
    // Benign neighbours keep their value in the container render.
    let root = steps.last().expect("root step");
    assert_eq!(root.value["name"], "svc", "over-redacted: {:?}", root.value);
}

#[test]
fn reduction_fails_closed_for_dotted_and_malformed_env_calls() {
    // Shapes a reader still treats as a secret call but the canonical
    // grammar does not: dot runs beside `env`, `secret env(`, and
    // extra env arguments with or without a comma. The exported
    // minimal case must never carry the binding literal.
    let cases = [
        "loc = \"hunter2-BIND\"\ntoken = secret.env.(loc)\nnoise = 1\n",
        "loc = \"hunter2-BIND\"\ntoken = secret.env..(loc)\nnoise = 1\n",
        "loc = \"hunter2-BIND\"\ntoken = secret..(loc)\nnoise = 1\n",
        "loc = \"hunter2-BIND\"\ntoken = secret env(loc)\nnoise = 1\n",
        "loc = \"hunter2-BIND\"\ntoken = secret..env(\"NAME\", default = loc)\nnoise = 1\n",
        "loc = \"hunter2-BIND\"\ntoken = secret.env(\"NAME\" default = loc)\nnoise = 1\n",
        "token = secret.env.(\"hunter2-A\")\nnoise = 1\n",
        "token = secret..(\"hunter2-A\")\nnoise = 1\n",
    ];
    for src in cases {
        let code = first_code(src).unwrap_or_else(|| "E001".to_string());
        let report = debug::minimal_case(src, &code, 250);
        let rendered = report.to_string();
        assert!(
            !rendered.contains("hunter2"),
            "leak for {src:?}: {rendered}"
        );
    }
}

#[test]
fn reduction_never_deletes_a_malformed_secret_call() {
    // The target lives on an independent line, so removing the call
    // line would not break the target by itself — only the protected
    // line set keeps the call (and its fail-closed redaction) present.
    for src in [
        "loc = \"hunter2-KEEP\"\ntoken = secret.env.(loc)\nbad = 1 + true\n",
        "loc = \"hunter2-KEEP\"\ntoken = secret..(loc)\nbad = 1 + true\n",
        "loc = \"hunter2-KEEP\"\ntoken = secret env(loc)\nbad = 1 + true\n",
        "loc = \"hunter2-KEEP\"\ntoken = secret.env(\"NAME\" default = loc)\nbad = 1 + true\n",
    ] {
        let report = minimal_with_file(src, "T001");
        let reduced = report["reduced"].as_str().unwrap_or("");
        assert!(
            reduced.contains("secret"),
            "secret call was deleted for {src:?}: {reduced:?}"
        );
        assert!(
            !report.to_string().contains("hunter2"),
            "leak for {src:?}: {report}"
        );
    }
}

#[test]
fn reduction_is_case_insensitive_and_protects_dotted_calls() {
    for (src, code) in [
        ("token = Secret(\"hunter2-CAP\")\nbad = 1 + true\n", "E002"),
        (
            "loc = \"hunter2-STR\" extra\ntoken = secret.Env(loc)\nbad = 1 + true\n",
            "E003",
        ),
        (
            "loc = \"hunter2-MIX\" extra\ntoken = Secret.Env(loc)\nbad = 1 + true\n",
            "E002",
        ),
    ] {
        let report = debug::minimal_case(src, code, 250);
        let rendered = report.to_string();
        assert!(
            !rendered.contains("hunter2"),
            "leak for {src:?}: {rendered}"
        );
        let reduced = report["reduced"].as_str().unwrap_or("");
        assert!(
            reduced.to_ascii_lowercase().contains("secret"),
            "secret call was deleted for {src:?}: {reduced:?}"
        );
    }
}

#[test]
fn step_trace_marks_material_leaves_in_let_containers() {
    let module = parse(
        "let p = 42\nlet t = { a = p, b = 7 }\nk = secret(p)\n",
        "debug-let",
    )
    .expect("parse");
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let table = steps
        .iter()
        .find(|step| step.path.as_deref() == Some("t"))
        .expect("t step");
    assert_eq!(table.value["a"], "***SECRET***", "{:?}", table.value);
    assert_eq!(table.value["b"], 7, "{:?}", table.value);
    assert!(table.tainted);
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("42"),
        "let-container material leaked: {rendered}"
    );
}

#[test]
fn step_trace_marks_every_read_of_a_secret_bound_env_var() {
    use std::collections::HashMap;
    let mut env = HashMap::new();
    env.insert("R13SAME".to_string(), "ENVSECRET-same".to_string());
    let module = parse(
        "s = env.R13SAME\ny = env.R13SAME\nk = secret(s)\n",
        "debug-env-alias",
    )
    .expect("parse");
    let (_, _, steps) = Engine::hermetic()
        .with_env(env)
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("ENVSECRET"),
        "an aliased env read leaked: {rendered}"
    );
    for path in ["s", "y"] {
        let step = steps
            .iter()
            .find(|step| step.path.as_deref() == Some(path))
            .unwrap_or_else(|| panic!("{path} step"));
        assert_eq!(step.value, "***SECRET***", "{path}: {step:?}");
        assert!(step.tainted, "{path} must be tainted");
    }
}

#[test]
fn reduction_fails_closed_for_bare_case_variants_and_env_calls() {
    for src in [
        "loc = \"hunter2-CASE\" + 1\ntoken = Secret(loc)\nbad = 1 + true\n",
        "loc = \"hunter2-UP\" + 1\ntoken = SECRET(loc)\nbad = 1 + true\n",
        "loc = \"hunter2-SELF4\" + 1\ntoken = secret.env(f(loc))\nbad = 1 + true\n",
    ] {
        let report = minimal_with_file(src, "T001");
        let rendered = report.to_string();
        assert!(
            !rendered.contains("hunter2"),
            "leak for {src:?}: {rendered}"
        );
        let reduced = report["reduced"].as_str().unwrap_or("");
        assert!(
            reduced.to_ascii_lowercase().contains("secret"),
            "call line was deleted for {src:?}: {reduced:?}"
        );
    }
}

#[test]
fn reduction_fails_closed_when_the_literal_line_must_survive() {
    // The schema violation lives on the literal line, so the reducer
    // must keep it; only the fail-closed sweep can protect the value.
    for src in [
        "schema = { loc = Int }\nloc = \"hunter2-X\"\ntoken = SECRET(loc)\n",
        "schema = { loc = Int }\nloc = \"hunter2-Y\"\ntoken = secret.env(loc)\n",
    ] {
        let report = minimal_with_file(src, "T002");
        let rendered = report.to_string();
        assert!(
            !rendered.contains("hunter2"),
            "leak for {src:?}: {rendered}"
        );
        let reduced = report["reduced"].as_str().unwrap_or("");
        assert!(
            reduced.contains("loc"),
            "the target line must survive: {reduced:?}"
        );
    }
}

#[test]
fn malformed_secret_punctuation_still_redacts() {
    let cases = [
        "token = secret..env(\"NAME\", default = \"hunter2-A\")\nnoise = 1\n",
        "token = secret..(\"hunter2-D\")\nnoise = 1\n",
        "token = secret env(\"hunter2-E\")\nnoise = 1\n",
    ];
    for src in cases {
        let code = first_code(src).unwrap_or_else(|| "E001".to_string());
        assert!(emits(src, &code), "target {code} missing for {src:?}");
        let report = debug::minimal_case(src, &code, 100);
        let rendered = report.to_string();
        assert!(
            !rendered.contains("hunter2"),
            "leak for {src:?}: {rendered}"
        );
    }
}

#[test]
fn steps_redact_a_profile_selected_env_read() {
    // A profile may place a binding's env read at a material path. The
    // step at that path (and the internal profile containers) redact
    // it even though the shared node is not globally marked.
    let src = "let e = env.R29_TRACE_LIVE\nlet p = env.R29_TRACE_SRC\nk = secret(p)\nn = p\nactive_profile = \"p\"\nprofile \"p\" { n = e }\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R29_TRACE_LIVE".to_string(), "trace-live-r29".to_string());
    env.insert("R29_TRACE_SRC".to_string(), "trace-source-r29".to_string());
    let (_, _, steps) = Engine::new()
        .with_env(env)
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("trace-live-r29"),
        "profile env leaked: {rendered}"
    );
    assert!(
        steps
            .iter()
            .any(|step| step.path.as_deref() == Some("n") && step.tainted),
        "material step marked: {rendered}"
    );
}

#[test]
fn steps_keep_a_shared_benign_data_node_visible() {
    // The same node used as a benign data value stays visible in its
    // own step; only the material profile path redacts.
    let src = "let s = env.R29_TRACE_SRC2\nk = secret(s)\nn = s\ny = \"BENIGN-DATA\"\nactive_profile = \"p\"\nprofile \"p\" { n = y }\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R29_TRACE_SRC2".to_string(), "trace-source-r29".to_string());
    let (_, _, steps) = Engine::new()
        .with_env(env)
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        rendered.contains("BENIGN-DATA"),
        "benign data hidden: {rendered}"
    );
    assert!(
        !rendered.contains("trace-source-r29"),
        "source leaked: {rendered}"
    );
}

#[test]
fn steps_follow_a_renamed_material_path() {
    // F4 (review 30): the trace path overlay follows Set/Remove/Rename;
    // a renamed material profile path is labeled with its new name.
    let src = "let p = env.R30_TRACE\nk = secret(p)\nn = p\nactive_profile = \"p\"\nprofile \"p\" { n = \"BENIGN-PROFILE\" }\n@rename(\"n\", \"m\")\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R30_TRACE".to_string(), "trace-source-r30".to_string());
    let (_, _, steps) = Engine::new()
        .with_env(env)
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("trace-source-r30"),
        "source leaked: {rendered}"
    );
    assert!(
        steps.iter().any(|step| step.path.as_deref() == Some("m")),
        "renamed path missing from steps: {rendered}"
    );
    // Steps are evaluation-order events; the pre-transform path for a\n    // node evaluated before the patch is expected, and the overlay for\n    // the renamed material path is m.\n
}

#[test]
fn steps_mark_a_material_path_as_tainted() {
    // N3 (review 31): a step whose own path is material reports the
    // marker AND tainted=true, so `--break taint` still selects it.
    let src = "let p = env.R31_TRACE\nk = secret(p)\nn = p\nactive_profile = \"p\"\nprofile \"p\" { n = \"BENIGN-PROFILE\" }\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R31_TRACE".to_string(), "trace-source-r31".to_string());
    let (_, _, steps) = Engine::new()
        .with_env(env)
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let step = steps
        .iter()
        .find(|step| step.path.as_deref() == Some("n"))
        .expect("material step");
    assert_eq!(step.value, serde_json::json!("***SECRET***"), "{step:?}");
    assert!(step.tainted, "material path must be a taint hit: {step:?}");
}

#[test]
fn steps_follow_a_nested_rename() {
    // N2 (review 31): the trace overlay renames within the same parent.
    let src = "let p = env.R31_NEST\nk = secret(p)\nactive_profile = \"p\"\nprofile \"p\" { a = { x = p } }\n@rename(\"a.x\", \"zz\")\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R31_NEST".to_string(), "nested-trace-r31".to_string());
    let (_, _, steps) = Engine::new()
        .with_env(env)
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("nested-trace-r31"),
        "source leaked: {rendered}"
    );
    assert!(
        steps
            .iter()
            .any(|step| step.path.as_deref() == Some("a.zz")),
        "same-parent path missing: {rendered}"
    );
    assert!(
        !steps.iter().any(|step| step.path.as_deref() == Some("zz")),
        "bare destination fabricated: {rendered}"
    );
}

#[test]
fn steps_flag_a_profile_override_of_a_base_path_as_tainted() {
    // N3 residual (review 32): a profile overrides a base data path
    // with a material value; the natural data path wins, and the step
    // must still report tainted=true.
    let src = "k = secret(\"S3\")\nm = \"benign-base\"\nactive_profile = \"p\"\nprofile \"p\" { m = secret(\"S3\") }\n";
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let step = steps
        .iter()
        .find(|step| step.path.as_deref() == Some("m"))
        .expect("base path step");
    assert_eq!(step.value, serde_json::json!("***SECRET***"), "{step:?}");
    assert!(step.tainted, "marker step must be a taint hit: {step:?}");
}

#[test]
fn steps_follow_a_nested_computed_profile_rename() {
    // N2a residual (review 32): the fail-closed computed branch also
    // updates the trace overlay to the same-parent destination.
    let src = "let p = env.R32_NEST\nk = secret(p)\nsel = env.R32_SEL\nactive_profile = sel\nprofile \"b\" { a = { b = { x = p } } }\n@rename(\"a.b.x\", \"q\")\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R32_NEST".to_string(), "nested-trace-r32".to_string());
    env.insert("R32_SEL".to_string(), "b".to_string());
    let (_, _, steps) = Engine::new()
        .with_env(env)
        .evaluate_with_steps(&module(src))
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("nested-trace-r32"),
        "source leaked: {rendered}"
    );
    assert!(
        steps
            .iter()
            .any(|step| step.path.as_deref() == Some("a.b.q")),
        "same-parent destination missing: {rendered}"
    );
}

#[test]
fn steps_do_not_fabricate_an_array_element_rename() {
    // N2b residual (review 32): renaming an array element is a W004
    // no-op; the overlay must not move it to `arr.zz`.
    let src =
        "let p = env.R32_ARR\nk = secret(p)\narr = [{ x = p }]\n@rename(\"arr[0]\", \"zz\")\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R32_ARR".to_string(), "array-trace-r32".to_string());
    let (_, _, steps) = Engine::new()
        .with_env(env)
        .evaluate_with_steps(&module(src))
        .expect("resilient evaluate");
    assert!(
        !steps.iter().any(
            |step| step.path.as_deref() == Some("arr.zz") || step.path.as_deref() == Some("zz")
        ),
        "array-element rename fabricated a path: {steps:?}"
    );
}

#[test]
fn steps_shift_material_paths_after_an_array_remove() {
    // N2c residual (review 32): removing an element shifts later
    // indices; the trace overlay follows.
    let src = "let p = env.R32_SHIFT\nk = secret(p)\narr = [{ x = \"A\" }, { y = \"B\" }]\nactive_profile = \"p\"\nprofile \"p\" { arr = [{ x = \"A\" }, { y = p }] }\n@remove(\"arr[0]\")\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R32_SHIFT".to_string(), "shift-trace-r32".to_string());
    let (_, _, steps) = Engine::new()
        .with_env(env)
        .evaluate_with_steps(&module(src))
        .expect("resilient evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(
        !rendered.contains("shift-trace-r32"),
        "source leaked: {rendered}"
    );
    assert!(
        steps
            .iter()
            .any(|step| step.path.as_deref() == Some("arr[0].y")),
        "shifted material path missing: {rendered}"
    );
    assert!(
        !steps
            .iter()
            .any(|step| step.path.as_deref() == Some("arr[1].y")),
        "stale index kept: {rendered}"
    );
}

#[test]
fn steps_are_deterministic_for_a_node_material_at_two_paths() {
    // F4 (review 33): the overlay picks the smallest path, so replay
    // and trace labels do not depend on map iteration order.
    let src = "let p = env.R33_SHARED\nk = secret(p)\nactive_profile = \"p\"\nprofile \"p\" { x = p, y = p }\n";
    let mut env = std::collections::HashMap::new();
    env.insert("R33_SHARED".to_string(), "shared-trace-r33".to_string());
    let run = || {
        let (_, _, steps) = Engine::new()
            .with_env(env.clone())
            .evaluate_with_steps(&module(src))
            .expect("evaluate");
        serde_json::to_string(&steps).expect("json")
    };
    let first = run();
    for _ in 0..5 {
        assert_eq!(first, run(), "trace must be byte-stable");
    }
    assert!(
        first.contains("\"path\":\"x\""),
        "smallest path wins: {first}"
    );
    assert!(
        !first.contains("shared-trace-r33"),
        "source leaked: {first}"
    );
}

#[test]
fn replay_respects_a_caller_budget() {
    // Review 51: replay is an input-bounded evaluation, not a trusted
    // pass; a budget that rejects the document rejects replay too.
    let module = parse("x = 1\ny = 2\n", "replay-budget").expect("parse");
    let budget = active_core::Budget {
        max_nodes: 1,
        ..Default::default()
    };
    let error = debug::replay_with_budget(&module, None, None, &budget, false)
        .expect_err("node budget must bind replay");
    assert!(error.contains("node"), "{error}");
}

#[test]
fn step_events_never_carry_blob_payloads() {
    // Review 51: a materialised tree feeds the taint check, but a step
    // is identity-only, so payload bytes never enter a trace.
    let payload = "B".repeat(64);
    let src = format!("b = blob(\"text/plain\", \"{payload}\")\nc = b\n");
    let module = parse(&src, "step-payload").expect("parse");
    let mut engine = Engine::hermetic();
    engine.materialise_blobs = true;
    engine.taint_probe = true;
    let (value, _, steps, _) = engine
        .evaluate_with_steps_and_seeds(&module)
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(!rendered.contains("payload_b64"), "{rendered}");
    let blob_steps: Vec<_> = steps.iter().filter(|step| step.kind == "blob").collect();
    assert_eq!(blob_steps.len(), 2, "{rendered}");
    for step in blob_steps {
        assert!(step.value.to_string().contains("\"size\":64"), "{rendered}");
        assert!(!step.value.to_string().contains("payload"), "{rendered}");
    }
    assert!(matches!(value, active_core::Value::Table(_)));
}

#[test]
fn minimize_redacts_duplicate_values_beyond_plain_tokens() {
    // Review 55: comments, interpolation, multi-line dedent, escaped
    // dollars, and base64 encodings of a known secret must not survive
    // in a reduction bundle.
    let cases = [
        "schema = { t = Int }\nt = secret(\"hunter2-COMMENT\") # rotate hunter2-COMMENT\n",
        "schema = { t = Int }\nt = secret(\"abc-${'resolved'}\")\ndup = \"abc-resolved\"\n",
        "schema = { t = Int }\nt = secret(\"\"\"\n    hunter2-ML\n\"\"\")\ndup = \"hunter2-ML\"\n",
        "schema = { t = Int }\nt = secret(\"pa\\$\\$word\")\ndup = \"pa$$word\"\n",
        "schema = { t = Int }\nt = secret(\"hunter2-b64\")\ndup = \"aHVudGVyMi1iNjQ=\"\n",
        "schema = { t = Int }\nt = secret(\"hunter2-b64\")\ndup = \"aHVudGVyMi1iNjQ\"\n",
        "schema = { t = Int }\nt = secret(\"hunter2-b64\")\ndup = \"aHVudGVyMi1iNjQ\" # unpadded\n",
    ];
    let raw_values = [
        "hunter2-COMMENT",
        "abc-resolved",
        "hunter2-ML",
        "pa$$word",
        "hunter2-b64",
        "aHVudGVyMi1iNjQ=",
        "aHVudGVyMi1iNjQ",
    ];
    for source in cases {
        let report = debug::minimal_case(source, "T002", 0);
        let reduced = report["reduced"].as_str().expect("reduced");
        for raw in raw_values {
            assert!(!reduced.contains(raw), "{raw} survived: {reduced}");
        }
    }
}

#[test]
fn minimize_keeps_env_names_and_unrelated_strings() {
    // Review 55: canonical env names are not material, and a short
    // secret must not rewrite unrelated longer strings.
    let source = "schema = { t = Int }\nt = secret(\"HUNTER2_ENVNAME\")\nother = secret.env(\"HUNTER2_ENVNAME\")\nname = \"banana\"\nshort = secret(\"a\")\n";
    let report = debug::minimal_case(source, "T002", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        reduced.contains("secret.env(\"HUNTER2_ENVNAME\")"),
        "{reduced}"
    );
    assert!(reduced.contains("\"banana\""), "{reduced}");
}

#[test]
fn minimize_is_hermetic_without_a_file_context() {
    // Review 55: string reduction must not resolve includes from the
    // process working directory.
    let report = debug::minimal_case("include \"probe_inc.active\"\nx = 1\n", "E015", 20);
    assert_eq!(report["target_present"], true, "{report}");
}

#[test]
fn strict_minimize_does_not_evaluate_parse_broken_modules() {
    // Review 55: the strict CLI never evaluates a module with parse
    // errors, so a runtime code cannot be "present".
    let source = "schema = { x = Int }\nx = 1 + \"s\"\ny = [1, 2}\n";
    let report = debug::minimal_case(source, "T001", 50);
    assert_eq!(report["target_present"], false, "{report}");
}

#[test]
fn minimize_never_evaluates_parse_errors_in_any_mode() {
    // Review 56: the shipped CLI aborts on parse errors in both modes.
    let source = "x = 1 + \"s\"\n$bad = 2\n";
    let strict =
        debug::minimal_case_with_options(source, "T001", 0, None, debug::DebugOptions::default());
    assert_eq!(strict["target_present"], false, "{strict}");
    let resilient = debug::minimal_case_with_options(
        source,
        "T001",
        0,
        None,
        debug::DebugOptions {
            resilient: true,
            ..Default::default()
        },
    );
    assert_eq!(resilient["target_present"], false, "{resilient}");
}

#[test]
fn minimize_does_not_exempt_a_string_literal_named_secret() {
    // Review 56: only the keyword may open an env call.
    let source = "t = secret(\"hunter2\")\nx = \"secret\".env(\"hunter2\")\n";
    let report = debug::minimal_case(source, "T002", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2"), "{reduced}");
}

#[test]
fn minimize_keeps_a_grouped_env_name() {
    // Review 56: grouping parentheses are canonical.
    let source = "schema = { t = Int }\nt = secret(\"HUNTER2_ENVNAME\")\nother = secret.env((\"HUNTER2_ENVNAME\"))\n";
    let report = debug::minimal_case(source, "T002", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(
        reduced.contains("secret.env((\"HUNTER2_ENVNAME\"))"),
        "{reduced}"
    );
}

#[test]
fn minimize_covers_interpolation_mlsingle_and_dotted_env_tricks() {
    // Review 57 edge cases: nested interpolation, triple-single-quoted
    // dedent, a dotted member named secret, and a genuine U+E000.
    let cases = [
        "schema = { t = Int }\nt = secret(\"hunter2-nested\")\ndup = \"prefix ${ \\\"hunter2-nested\\\" } suffix\"\n",
        "schema = { t = Int }\nt = secret(\"hunter2-mls\")\ndup = '''\n  hunter2-mls'''\n",
        "schema = { t = Int }\na = { secret = 1 }\nt = secret(\"hunter2-dot\")\ndup = a.secret.env(\"hunter2-dot\")\n",
    ];
    let raws = ["hunter2-nested", "hunter2-mls", "hunter2-dot"];
    for (source, raw) in cases.iter().zip(raws) {
        let report = debug::minimal_case(source, "T002", 0);
        let reduced = report["reduced"].as_str().expect("reduced");
        assert!(!reduced.contains(raw), "{raw} survived: {reduced}");
    }
}

#[test]
fn minimize_keeps_a_genuine_sentinel_character() {
    // Review 57: a literal U+E000 is user data, not an escaped dollar.
    let source =
        "schema = { t = Int }\nt = secret(\"pa\\u{E000}word\")\ndup = \"pa\\u{E000}word\"\n";
    let report = debug::minimal_case(source, "T002", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("pa$word"), "{reduced}");
}

#[test]
fn minimize_redacts_a_comment_after_a_secret_gap() {
    // Review 57: comment offsets use the source line index, not the
    // normalized one.
    let source = "t = secret(\"hunter2-one\")\ng = secret\n(\"hunter2-two\")\n# note hunter2-one leaked here\n";
    let report = debug::minimal_case(source, "T002", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-one"), "{reduced}");
}

#[test]
fn minimize_collects_seeds_on_a_hard_error() {
    // Review 57: a type error after the secret node still leaves its
    // text available for duplicate redaction.
    let source = "t = secret(\"abc-${1}\")\ndup = \"abc-1\"\nbad = 1 + \"s\"\n";
    let report = debug::minimal_case(source, "T001", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("abc-1"), "{reduced}");
}

#[test]
fn minimize_redacts_escaped_dollar_forms_and_noncanonical_env_names() {
    // Both `"""` and `"..."` unmark `\$`. The source spelling is the
    // assertion: an unredacted token still reads `pa\$word`.
    for dup in ["\"pa\\$word\"", "\"\"\"pa\\$word\"\"\""] {
        let source = format!("schema = {{ t = Int }}\nt = secret(\"pa$word\")\ndup = {dup}\n");
        let report = debug::minimal_case(&source, "T002", 0);
        let reduced = report["reduced"].as_str().expect("reduced");
        assert!(!reduced.contains("pa\\$word"), "{dup} survived: {reduced}");
        assert!(!reduced.contains("pa$word"), "{dup} survived: {reduced}");
    }

    // Fail-closed sweep: a canonical env name stays readable so the
    // bundle can reproduce the lookup, while a non-identifier name is
    // not trusted and is redacted.
    let malformed = "t = secret(\"hunter2-x\")\nok = secret.env(\"ACTIVE_R59_OK\")\nbad = secret.env(\"canary-1\")\nboom = 1 + \"s\"\n";
    let report = debug::minimal_case(malformed, "T001", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(reduced.contains("ACTIVE_R59_OK"), "{reduced}");
    assert!(!reduced.contains("canary-1"), "{reduced}");
}

#[test]
fn minimize_redacts_a_secret_embedded_in_a_plain_duplicate() {
    // Review 59: a plain token went through exact matching only, so a
    // secret inside surrounding text survived. Substring matches apply
    // at four bytes and up.
    let source = "schema = { t = Int }\nt = secret(\"pa$word\")\ndup = \"pre pa$word post\"\nshort = \"pre x post\"\n";
    let report = debug::minimal_case(source, "T002", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("pa$word"), "{reduced}");
    assert!(reduced.contains("pre x post"), "{reduced}");
}

#[test]
fn minimize_keeps_include_profile_and_patch_structure_on_a_hard_error() {
    // Review 58/59: a fail-closed sweep must not replace the literals
    // that resolve an include, select a profile, or apply a patch.
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "active-debug-r59-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create dir");
    std::fs::write(dir.join("inc.active"), "included = 1\n").expect("write include");
    let main = dir.join("main.active");
    let source = "include \"inc.active\"\nt = secret(\"hunter2-inc\")\nactive_profile = \"prod\"\nprofile \"prod\" { level = \"debug\" }\n@patch(\"level\", \"info\")\nkeep = \"benign-value\"\nboom = 1 + \"s\"\n";
    std::fs::write(&main, source).expect("write main");
    let report = debug::minimal_case_with(source, "T001", 0, Some(&main));
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(reduced.contains("include \"inc.active\""), "{reduced}");
    assert!(reduced.contains("active_profile = \"prod\""), "{reduced}");
    assert!(reduced.contains("profile \"prod\""), "{reduced}");
    // Only the patch path is structure; its value is data.
    assert!(reduced.contains("@patch(\"level\""), "{reduced}");
    assert!(!reduced.contains("\"info\""), "{reduced}");
    assert!(!reduced.contains("hunter2-inc"), "{reduced}");
    assert!(!reduced.contains("benign-value"), "{reduced}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn minimize_redacts_a_patch_value() {
    // Review 60: the second `@patch` argument is a value, not a path.
    let source = "t = secret(\"hunter2-patch\")\n@patch(\"t\", \"hunter2-patch\" + 1)\n";
    let report = debug::minimal_case(source, "T001", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-patch"), "{reduced}");
    assert!(reduced.contains("@patch(\"t\""), "{reduced}");
}

#[test]
fn minimize_redacts_extra_directive_arguments() {
    // Review 61: only path arguments are structural. A second string on
    // `@remove` is data even though the directive accepts one path.
    let source = "s = secret(\"hunter2-x\")\n@remove(\"a\", \"hunter2-x\")\n";
    let report = debug::minimal_case(source, "E019", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(reduced.contains("@remove(\"a\""), "{reduced}");
    assert!(!reduced.contains("hunter2-x"), "{reduced}");
}

#[test]
fn minimize_keeps_a_patch_path_before_a_parenthesis_value() {
    // Review 61: a value that spells `(` is a string token, not nesting.
    let source = "s = secret(\"hunter2-x\")\nx = 1 + \"a\"\n@patch(\"a\", \"(\")\n";
    let report = debug::minimal_case(source, "T001", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(reduced.contains("@patch(\"a\""), "{reduced}");
}

#[test]
fn minimize_does_not_exempt_a_string_inside_a_directive_path_expression() {
    // Review 62: a path argument must be one bare string; a call
    // expression is data.
    let source = "s = secret(\"hunter2-x\")\nt = 1\n@remove(f(\"hunter2-x\"))\n";
    let report = debug::minimal_case(source, "E019", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-x"), "{reduced}");
}

#[test]
fn minimize_does_not_exempt_a_nested_active_profile_field() {
    // Review 62: the selector keyword is only structural at depth zero.
    let source = "s = secret(\"hunter2-x\")\nt = {\n  active_profile = \"hunter2-x\"\n}\n";
    let report = debug::minimal_case(source, "T999", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-x"), "{reduced}");
}

#[test]
fn minimize_does_not_exempt_fields_after_a_table_header() {
    // Review 63: a `[meta]` header scopes following keys under it, so
    // `active_profile` there is a field, not the selector.
    let source = "s = secret(\"hunter2-x\")\nt = 1\n[meta]\nactive_profile = \"hunter2-x\"\n";
    let report = debug::minimal_case(source, "T999", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-x"), "{reduced}");
}

#[test]
fn steps_redact_a_short_path_material_value() {
    // Review 63: the step trace is its own rendering path; a short
    // path-material value can appear only through a reference step.
    let source = "active_profile = \"p\"\na = secret(\"hunter2-a\")\nlet m = \"XYZ\"\nprofile \"p\" { a = m }\n";
    let module = module(source);
    let (_, _, steps) = Engine::new()
        .evaluate_with_steps(&module)
        .expect("evaluate");
    let rendered = serde_json::to_string(&steps).expect("json");
    assert!(!rendered.contains("XYZ"), "{rendered}");
}

#[test]
fn minimize_does_not_exempt_a_header_after_a_dedent() {
    // Review 64: the Dedent token shares the header line, so the header
    // must still be recognized and scope the following field.
    let source =
        "s = secret(\"hunter2-x\")\nmeta:\n  x = 1\n[other]\nactive_profile = \"hunter2-x\"\n";
    let report = debug::minimal_case(source, "T999", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-x"), "{reduced}");
}

#[test]
fn minimize_keeps_a_root_selector_after_a_header_body() {
    // Review 64: a root `let` ends a header body, so the selector that
    // follows is structural again.
    let source = "s = secret(\"hunter2-x\")\n[meta]\nx = 1\nlet y = 1\nactive_profile = \"prod\"\nprofile \"prod\" { z = 1 }\n";
    let report = debug::minimal_case(source, "T999", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(reduced.contains("active_profile = \"prod\""), "{reduced}");
}

#[test]
fn minimize_does_not_exempt_an_interpolated_directive_path() {
    // Review 64: `${…}` is never a static path; the token is data.
    let source = "s = secret(\"hunter2-x\")\n@patch(\"a.${\"hunter2-x\"}\", 1)\n";
    let report = debug::minimal_case(source, "E019", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-x"), "{reduced}");
}

#[test]
fn minimize_does_not_exempt_a_field_named_include() {
    // Review 65: `include = 1` is an ordinary key, not a statement, so
    // it does not end a header body.
    let source = "s = secret(\"hunter2-x\")\n[meta]\ninclude = 1\nactive_profile = \"hunter2-x\"\n";
    let report = debug::minimal_case(source, "T999", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-x"), "{reduced}");
}

#[test]
fn minimize_does_not_exempt_an_indented_selector() {
    // Review 65: a YAML-style block nests the key under `meta`, so it
    // is not the document selector.
    let source = "s = secret(\"hunter2-x\")\nmeta:\n  active_profile = \"hunter2-x\"\n";
    let report = debug::minimal_case(source, "T999", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-x"), "{reduced}");
}

#[test]
fn minimize_redacts_a_bare_identifier_matching_a_secret() {
    // Review 69: a secret copied as a bare identifier is still a copy.
    // The whole token run becomes a quoted marker; the call structure
    // is preserved.
    let source = "port = secret(\"port\")\nvalue = 1\n";
    let report = debug::minimal_case(source, "T002", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("port"), "{reduced}");
    assert!(reduced.contains("= secret("), "{reduced}");
}

#[test]
fn minimize_does_not_spread_a_short_secret_through_a_comment() {
    // Review 65: the exact set is not a substring set; `x` must not
    // rewrite an unrelated comment.
    let source = "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = \"x\" }\n# index note\nb = 1\n";
    let report = debug::minimal_case(source, "T999", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(reduced.contains("# index note"), "{reduced}");
}

#[test]
fn minimize_redacts_a_nested_quote_interpolation() {
    // Review 66: the lexer splits `"x${"secret"}y"` into string and
    // identifier tokens; the whole slice must be redacted.
    let source = "s = secret(\"hunter2-ABCD\")\nt = \"x${\"hunter2-ABCD\"}y\"\n";
    let report = debug::minimal_case(source, "T006", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-ABCD"), "{reduced}");
}

#[test]
fn minimize_redacts_a_secret_straddling_the_truncation_limit() {
    // Review 66: redaction runs before truncation, so a long secret
    // cannot leak its tail.
    let secret = format!("{}TAILSECRET", "B".repeat(120));
    let source = format!(
        "token = secret(\"{secret}\")\n# @constraint: 1 == 2 && \"{secret}\" != \"\"\nname = \"x\"\n"
    );
    let report = debug::minimal_case(&source, "T006", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("TAILSECRET"), "{reduced}");
}

#[test]
fn minimize_redacts_a_nested_quote_without_interpolation() {
    // Review 67: a healed quote splits into string and identifier
    // tokens; the literal island must redact.
    let source = "s = secret(\"hunter2-ABCD\")\nt = \"x\"hunter2-ABCD\"y\"\n";
    let report = debug::minimal_case(source, "T006", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-ABCD"), "{reduced}");
}

#[test]
fn minimize_redacts_a_secret_split_across_an_interpolation() {
    // Review 67: the literal parts around `${…}` reconstruct the copy.
    let source = "s = secret(\"hunter2-ABCD\")\nt = \"AAAhunter2-${1 + 1}ABCDZZZ\"\n";
    let report = debug::minimal_case(source, "T006", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-ABCD"), "{reduced}");
}

#[test]
fn minimize_reports_the_delivered_reduced_size() {
    // Review 67: `reduced_bytes` describes the text after redaction.
    let source = "s = secret(\"hunter2-ABCD\")\nt = \"x\"hunter2-ABCD\"y\"\n";
    let report = debug::minimal_case(source, "T006", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert_eq!(
        report["reduced_bytes"].as_u64().unwrap() as usize,
        reduced.len()
    );
}

#[test]
fn minimize_redacts_a_secret_split_across_a_healed_quote() {
    // Review 68: the literal parts on either side of a healed quote
    // reconstruct the original text, including across a line break.
    for source in [
        "s = secret(\"hunter2-ABCD\")\nt = \"hunter2-\"x\"ABCD\"\n",
        "s = secret(\"hunter2-ABCD\")\nt = \"hunter2-\"x\n\"ABCD\"\n",
    ] {
        let report = debug::minimal_case(source, "T006", 0);
        let reduced = report["reduced"].as_str().expect("reduced");
        assert!(!reduced.contains("hunter2-ABCD"), "{reduced}");
    }
}

#[test]
fn minimize_redacts_a_bare_identifier_run() {
    // Review 69: a secret copied as an unquoted identifier is a copy.
    let source = "s = secret(\"sk_live_abcdef123456\")\ntoken = sk_live_abcdef123456\n";
    let report = debug::minimal_case(source, "E010", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("sk_live_abcdef123456"), "{reduced}");
}

#[test]
fn minimize_joins_a_run_of_literal_islands() {
    // Review 69: three or more literal fragments reconstruct the text.
    let source = "s = secret(\"hunter2-ABCD\")\nt = \"hunt\"x\"er2-ABCD\"\n";
    let report = debug::minimal_case(source, "T006", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(!reduced.contains("hunter2-ABCD"), "{reduced}");
}

#[test]
fn minimize_does_not_join_across_a_colon() {
    // Review 69: a key/value colon separates literals; no false join.
    let source = "s = secret(\"abcd\")\nt = { \"ab\": \"cd\" }\n";
    let report = debug::minimal_case(source, "T006", 0);
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(reduced.contains("\"ab\": \"cd\""), "{reduced}");
}

// ------------------------------------------------------------------
// DEBUG.003 budget breakpoints and DEBUG.005 reproduction inputs.
// ------------------------------------------------------------------

#[test]
fn budget_breakpoints_match_on_count_and_percent() {
    use active_core::debug::breakpoint_index_with_budget;
    use active_core::StepEvent;

    let step = |node: u32, path: &str| StepEvent {
        node,
        path: Some(path.to_string()),
        kind: "literal".into(),
        tainted: false,
        value: serde_json::json!(node),
        codes: Vec::new(),
    };
    let steps = vec![step(0, "a"), step(1, "b"), step(2, "c"), step(3, "d")];

    // `budget:nodes:<n>` is 1-based and independent of the limit.
    assert_eq!(
        breakpoint_index_with_budget(&steps, "budget:nodes:1", 100),
        Some(0)
    );
    assert_eq!(
        breakpoint_index_with_budget(&steps, "budget:nodes:3", 100),
        Some(2)
    );
    assert_eq!(
        breakpoint_index_with_budget(&steps, "budget:nodes:0", 100),
        None
    );
    assert_eq!(
        breakpoint_index_with_budget(&steps, "budget:nodes:5", 100),
        None
    );

    // Percentages resolve against the configured node limit.
    assert_eq!(
        breakpoint_index_with_budget(&steps, "budget:50", 4),
        Some(1)
    );
    assert_eq!(
        breakpoint_index_with_budget(&steps, "budget:100", 4),
        Some(3)
    );
    // Documented range is 1-100: 0 is not a threshold and never matches.
    assert_eq!(breakpoint_index_with_budget(&steps, "budget:0", 4), None);
    // A document far under the limit never trips a percentage breakpoint.
    assert_eq!(
        breakpoint_index_with_budget(&steps, "budget:50", 100_000),
        None
    );
    // Unlimited budgets have no threshold.
    assert_eq!(breakpoint_index_with_budget(&steps, "budget:50", 0), None);
    assert_eq!(breakpoint_index_with_budget(&steps, "budget:101", 4), None);
    // Existing selectors keep working through the budget-aware entry.
    assert_eq!(breakpoint_index_with_budget(&steps, "path:b", 4), Some(1));
    assert_eq!(breakpoint_index_with_budget(&steps, "node:2", 4), Some(2));
}

#[test]
fn minimal_case_exports_env_names_and_the_effective_budget() {
    let source =
        "schema = { port = Int }\nport = \"x\"\nprobe = env.ACTIVE_TEST_PORT ?: \"fallback\"\n";
    let report = active_core::debug::minimal_case(source, "T002", 40);
    assert_eq!(
        report["env"],
        serde_json::json!(["ACTIVE_TEST_PORT"]),
        "{report}"
    );
    assert_eq!(report["budget"]["max_nodes"], 100_000);
    assert_eq!(report["budget"]["max_depth"], 256);
    // LANG-C-008: candidates run under the finite canonical wall budget, and
    // the report names the limit the reducer actually enforced.
    assert_eq!(
        report["budget"]["max_wall_ms"],
        active_core::eval::CANONICAL_WALL_MS
    );
}

#[test]
fn minimize_redacts_a_short_secret_in_a_comment() {
    // Comments are display prose: every occurrence counts, at any
    // length. Document data keeps the 4-byte substring floor.
    let source = "k = secret(\"ab\")\nschema = { port = Int }\nport = \"x\" # ab\n";
    let report = active_core::debug::minimal_case(source, "T002", 80);
    let reduced = report["reduced"].as_str().expect("reduced text");
    assert!(!reduced.contains("# ab"), "{reduced}");
}

// L-P51: recorded traces (DEBUG.006). The trace wraps the shipped
// steps; queries read the record and never re-evaluate.

fn record(src: &str) -> (active_core::Module, active_core::debug::Trace) {
    let module = module(src);
    let engine = Engine::new();
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("steps");
    let trace = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &steps,
        debug::TraceLimit::default(),
    )
    .expect("record trace");
    (module, trace)
}

#[test]
fn trace_records_identities_and_the_taint_moment() {
    let (_, trace) = record("token = secret(\"hunter2-trace\")\ncopy = token\nport = 8080\n");
    assert!(!trace.steps.is_empty());
    assert!(
        trace
            .steps
            .iter()
            .all(|entry| !entry.identity.is_empty() || entry.step.path.as_deref() == Some("")),
        "every non-root entry must carry an identity: {:?}",
        trace.steps
    );
    assert!(trace.source_sha256.starts_with("sha256:"));
    assert_eq!(trace.source_sha256.len(), "sha256:".len() + 64);
    assert_eq!(trace.mode, "config");
    // The path-scoped taint query names the moment the path became
    // tainted, and the tainted flag agrees with the redacted value.
    let index = debug::trace_selector_index(&trace, "taint:copy", trace.budget.max_nodes)
        .expect("copy becomes tainted");
    let entry = &trace.steps[index];
    assert_eq!(entry.step.path.as_deref(), Some("copy"));
    assert!(entry.step.tainted);
    assert_eq!(entry.step.value, serde_json::json!("***SECRET***"));
    assert_eq!(entry.identity, "copy");
    let world = trace.world(index);
    assert_eq!(
        world.len(),
        index + 1,
        "world is the prefix through the step"
    );
    assert!(world.iter().any(|entry| entry.identity == "copy"));
    assert!(
        !serde_json::to_string(&trace)
            .expect("json")
            .contains("hunter2"),
        "a trace never carries secret material"
    );
}

#[test]
fn trace_world_is_exact_and_repeatable() {
    let (_, trace) = record("a = 1\nb = a\nc = [b, 2]\nd = { c = c }\n");
    for index in 0..trace.steps.len() {
        let world = trace.world(index);
        assert_eq!(world.len(), index + 1);
        if index > 0 {
            assert_eq!(&world[..index], trace.world(index - 1));
        }
        // Repeated reads are byte-identical: world(i) is a read of the
        // record, never a reconstruction.
        assert_eq!(
            serde_json::to_vec(world).expect("json"),
            serde_json::to_vec(trace.world(index)).expect("json")
        );
    }
}

#[test]
fn trace_records_exactly_the_steps_it_is_given() {
    // A structural guard against re-evaluation: if recording re-ran the
    // evaluator, an injected step could not survive. (Negative control:
    // let record_trace re-evaluate and this test fails.)
    let module = module("a = 1\nb = a\n");
    let engine = Engine::new();
    let (_, _, mut steps) = engine.evaluate_with_steps(&module).expect("steps");
    steps[0].kind = "injected".to_string();
    let trace = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &steps,
        debug::TraceLimit::default(),
    )
    .expect("record");
    assert_eq!(trace.steps[0].step.kind, "injected");
}

#[test]
fn trace_hash_is_stable_and_a_tampered_payload_is_refused() {
    let src = "token = secret(\"hunter2-trace\")\ncopy = token\n";
    let (_, first) = record(src);
    let (_, second) = record(src);
    let hash = first.hash().expect("hash");
    assert_eq!(hash, second.hash().expect("hash"));
    let payload = serde_json::to_value(&first).expect("payload");
    let (loaded, loaded_hash) = debug::verify_trace_payload(&payload, Some(&hash)).expect("verify");
    assert_eq!(loaded, first);
    assert_eq!(loaded_hash, hash);

    let mut with_extra = payload.clone();
    with_extra["unexpected"] = serde_json::json!(true);
    assert!(
        debug::verify_trace_payload(&with_extra, Some(&hash)).is_err(),
        "the address must cover the received payload exactly (unknown fields cannot hide)"
    );

    let mut edited = payload.clone();
    edited["steps"][0]["kind"] = serde_json::json!("edited");
    // The edited payload has its own address; it must not verify against
    // the original address it claims.
    let (edited_trace, edited_hash) =
        debug::verify_trace_payload(&edited, None).expect("self-address");
    assert_ne!(edited_hash, hash);
    assert_ne!(edited_trace, first);
    assert!(
        debug::verify_trace_payload(&edited, Some(&hash)).is_err(),
        "an edited payload must not verify against the original address"
    );
    assert!(
        debug::verify_trace_payload(
            &payload,
            Some("sha256:0000000000000000000000000000000000000000000000000000000000000000")
        )
        .is_err(),
        "a wrong pin must be refused"
    );
}

#[test]
fn trace_records_schema_and_include_artifacts() {
    use std::collections::HashSet;
    // Schema tables and their type/field nodes are evaluated but are not
    // value paths; a trace still needs a stable identity for each.
    let module = module(
        "schema = { port = Int, host = String(default = \"h\") }\nport = 8080\nhost = \"x\"\n",
    );
    let engine = Engine::new();
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("schema steps");
    let trace = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &steps,
        debug::TraceLimit::default(),
    )
    .expect("schema trace");
    let unique: HashSet<&String> = trace.steps.iter().map(|entry| &entry.identity).collect();
    assert_eq!(unique.len(), trace.steps.len(), "identities must be unique");
    assert!(
        trace.steps.len() > 4,
        "the walk includes schema artifacts: {:?}",
        trace
            .steps
            .iter()
            .map(|entry| (&entry.identity, entry.step.path.clone()))
            .collect::<Vec<_>>()
    );

    // A bare include contributes a detached root and table nodes.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/includes/main_basic.active");
    let module = active_core::parse_file(&path, active_core::ParseOptions::default())
        .expect("include parse");
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("include steps");
    let trace = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &steps,
        debug::TraceLimit::default(),
    )
    .expect("include trace");
    let unique: HashSet<&String> = trace.steps.iter().map(|entry| &entry.identity).collect();
    assert_eq!(unique.len(), trace.steps.len(), "identities must be unique");
    assert!(
        trace.steps.len() > 4,
        "the walk includes the included bindings and root: {:?}",
        trace
            .steps
            .iter()
            .map(|entry| (&entry.identity, entry.step.path.clone()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn trace_identities_redact_a_secret_used_as_a_key() {
    // The key text equals the secret value: the step path is redacted,
    // and the identity must be too.
    let (_, trace) = record("hunter2KEY = 1\ntoken = secret(\"hunter2KEY\")\n");
    assert!(
        trace
            .steps
            .iter()
            .all(|entry| !entry.identity.contains("hunter2KEY")),
        "identity leaked a secret key: {:?}",
        trace
            .steps
            .iter()
            .map(|entry| &entry.identity)
            .collect::<Vec<_>>()
    );
}

#[test]
fn trace_identities_redact_a_runtime_secret_used_as_a_key() {
    use std::collections::HashMap;
    let mut env = HashMap::new();
    env.insert("P".to_string(), "runtimeKEY".to_string());
    let module = parse(
        "runtimeKEY = 1\np = env.P\nk = secret(p)\n",
        "trace-runtime-key",
    )
    .expect("parse");
    let engine = Engine::hermetic().with_env(env);
    let trace = debug::record_trace_canonical(&module, &engine, None, debug::TraceLimit::default())
        .expect("record");
    assert!(
        trace
            .steps
            .iter()
            .all(|entry| !entry.identity.contains("runtimeKEY")),
        "identity leaked a runtime secret key: {:?}",
        trace
            .steps
            .iter()
            .map(|entry| &entry.identity)
            .collect::<Vec<_>>()
    );
}

#[test]
fn trace_identity_redacts_a_secret_spanning_a_separator() {
    let (_, trace) = record("a = { b = 1 }\ns = secret(\"a.b\")\n");
    assert!(
        trace
            .steps
            .iter()
            .all(|entry| !entry.identity.contains("a.b")),
        "identity leaked a separator-spanning secret: {:?}",
        trace
            .steps
            .iter()
            .map(|entry| &entry.identity)
            .collect::<Vec<_>>()
    );
}

#[test]
fn trace_identity_redacts_a_runtime_secret_spanning_a_slot() {
    use std::collections::HashMap;
    let mut env = HashMap::new();
    env.insert("P".to_string(), "s/#0".to_string());
    let module = parse("s = [secret(env.P)]\n", "trace-spanning").expect("parse");
    let engine = Engine::hermetic().with_env(env);
    let trace = debug::record_trace_canonical(&module, &engine, None, debug::TraceLimit::default())
        .expect("record");
    assert!(
        trace
            .steps
            .iter()
            .all(|entry| !entry.identity.contains("s/#0")),
        "identity leaked a runtime secret spanning a slot: {:?}",
        trace
            .steps
            .iter()
            .map(|entry| &entry.identity)
            .collect::<Vec<_>>()
    );
}

#[test]
fn trace_identity_redacts_a_short_secret_key() {
    // Substring redaction has a four-byte floor; a whole key segment
    // equal to a two-byte secret is still matched exactly.
    let (_, trace) = record("ab = [1]\ns = secret(\"ab\")\n");
    assert!(
        trace
            .steps
            .iter()
            .all(|entry| !entry.identity.contains("ab")),
        "identity leaked a short secret key: {:?}",
        trace
            .steps
            .iter()
            .map(|entry| &entry.identity)
            .collect::<Vec<_>>()
    );
}

#[test]
fn trace_detached_labels_are_value_free() {
    // Constraint arguments (lengths, patterns) are literals; a detached
    // root label keeps only the type kind.
    let (_, trace) = record(
        "schema = { host = String(min_len = 987654, pattern = \"hunter2-pattern\") }\nhost = \"x\"\n",
    );
    let identities: Vec<&String> = trace.steps.iter().map(|entry| &entry.identity).collect();
    assert!(
        identities
            .iter()
            .all(|identity| !identity.contains("987654") && !identity.contains("hunter2")),
        "detached label leaked a constraint literal: {identities:?}"
    );
}

#[test]
fn trace_artifact_namespace_does_not_collide_with_a_value_key() {
    // `schema` is a legal data key; the artifact root lives in `@schema`
    // so the two namespaces cannot collide.
    let (_, trace) = record("schema = 1\nsub = { schema = 2 }\n");
    assert!(trace.steps.iter().any(|entry| entry.identity == "schema"));
    let (_, artifact) = record("schema = { a = Int }\na = 1\n");
    assert!(
        artifact
            .steps
            .iter()
            .any(|entry| entry.identity.starts_with('@')),
        "artifact roots use the @ namespace: {:?}",
        artifact
            .steps
            .iter()
            .map(|entry| &entry.identity)
            .collect::<Vec<_>>()
    );
}

#[test]
fn trace_refuses_a_value_deeper_than_the_reader_cap() {
    // Building and dropping a >2048-deep serde_json value is recursive;
    // give the fixture a large stack so the test measures the refusal,
    // not the test thread's stack.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let module = module("a = 1\n");
            let engine = Engine::new();
            let (_, _, mut steps) = engine.evaluate_with_steps(&module).expect("steps");
            let mut value = serde_json::json!(1);
            for _ in 0..(debug::MAX_TRACE_VALUE_DEPTH + 1) {
                value = serde_json::json!([value]);
            }
            steps[0].value = value;
            let error = debug::record_trace(
                &module,
                &engine.budget,
                None,
                &steps,
                debug::TraceLimit::default(),
            )
            .expect_err("a value past the reader cap must be refused");
            assert!(matches!(
                error,
                debug::TraceError::TooDeep {
                    limit: debug::MAX_TRACE_VALUE_DEPTH,
                    ..
                }
            ));
            // A value at the trusted maximum (evaluator depth 2048,
            // JSON depth 2049) is legal.
            let mut legal = serde_json::json!(1);
            for _ in 0..debug::MAX_TRACE_VALUE_DEPTH {
                legal = serde_json::json!([legal]);
            }
            steps[0].value = legal;
            debug::record_trace(
                &module,
                &engine.budget,
                None,
                &steps,
                debug::TraceLimit::default(),
            )
            .expect("the trusted maximum is traceable");
        })
        .expect("spawn")
        .join()
        .expect("deep fixture");
}

#[test]
fn text_rendering_escapes_control_characters() {
    let step = active_core::eval::StepEvent {
        node: 0,
        path: Some("port\u{1b}[2J\n#0 [forged]\u{202e}\u{2028}".to_string()),
        kind: "string\u{7}".to_string(),
        value: serde_json::json!("a\u{202e}b"),
        tainted: false,
        codes: Vec::new(),
    };
    let rendered = debug::render_steps(std::slice::from_ref(&step));
    assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
    assert!(!rendered.contains('\u{7}'), "{rendered:?}");
    assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
    assert!(!rendered.contains('\u{2028}'), "{rendered:?}");
    assert!(!rendered.lines().any(|line| line.starts_with("#0 [forged]")));
    let trace_step = debug::TraceStep {
        step,
        identity: "id\u{1b}[31m\n#0 [forged]".to_string(),
    };
    let rendered = debug::render_trace_steps(&[trace_step]);
    assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
    assert!(!rendered.lines().any(|line| line.starts_with("#0 [forged]")));
}

#[test]
fn trace_identities_never_embed_a_schema_literal() {
    // A schema default may be sensitive source data. Identities are
    // value-free, so the trace cannot carry it.
    let (_, trace) = record(
        "schema = { password = String(default = \"hunter2-default\") }\npassword = \"hunter2-default\"\n",
    );
    assert!(
        trace
            .steps
            .iter()
            .all(|entry| !entry.identity.contains("hunter2-default")),
        "a trace identity leaked a schema literal: {:?}",
        trace
            .steps
            .iter()
            .map(|entry| &entry.identity)
            .collect::<Vec<_>>()
    );
}

#[test]
fn trace_empty_steps_still_charge_the_bound() {
    let module = module("a = 1\n");
    let engine = Engine::new();
    let error = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &[],
        debug::TraceLimit { max_trace_bytes: 1 },
    )
    .expect_err("an empty array is still two bytes");
    assert!(matches!(error, debug::TraceError::Budget { limit: 1 }));
}

#[test]
fn trace_refuses_ambiguous_node_identities() {
    // A flat key whose text equals a nested path (a host-built or future
    // parsed module) gives two different nodes one canonical identity.
    // The trace must refuse rather than key an entry by an unstable
    // arena index.
    let mut module = module("x = { y = 1 }\n");
    let root = module.root.expect("root");
    let literal = active_core::ir::NodeId(module.arena.len() as u32);
    module
        .arena
        .push(active_core::ir::Node::Literal(active_core::Value::Int(2)));
    let active_core::ir::Node::Table { fields } = module.get_mut(root).expect("root") else {
        panic!("root must be a table");
    };
    fields.insert("x.y".to_string(), literal);
    let engine = Engine::new();
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("steps");
    let result = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &steps,
        debug::TraceLimit::default(),
    );
    assert!(
        matches!(result, Err(debug::TraceError::AmbiguousIdentity)),
        "ambiguous identities must be refused: {result:?}"
    );
}

#[test]
fn trace_size_budget_fails_closed_with_x007() {
    let module = module("token = secret(\"hunter2-trace\")\ncopy = token\n");
    let engine = Engine::new();
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("steps");
    let error = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &steps,
        debug::TraceLimit { max_trace_bytes: 8 },
    )
    .expect_err("an 8-byte bound cannot hold a trace");
    assert_eq!(error.code(), Some("X007"));
    assert!(matches!(error, debug::TraceError::Budget { limit: 8 }));
    assert!(error.to_string().starts_with("X007"));
}

#[test]
fn canonical_trace_passes_use_the_canonical_wall_bound() {
    // Recording mirrors replay: a caller's tight or unbounded clock is
    // replaced by the finite canonical wall bound, and the trace records
    // the limits the passes actually ran under.
    let module = module("a = 1\nb = a\n");
    let mut engine = Engine::new();
    engine.budget.max_wall_ms = 1;
    let trace = debug::record_trace_canonical(&module, &engine, None, debug::TraceLimit::default())
        .expect("record");
    assert_eq!(
        trace.budget.max_wall_ms,
        active_core::eval::CANONICAL_WALL_MS
    );
}

#[test]
fn trace_receiver_bound_is_x007_with_the_receiver_message() {
    let (_, trace) = record("a = 1\n");
    let error = trace
        .check_limit(debug::TraceLimit { max_trace_bytes: 1 })
        .expect_err("the record is larger than one byte");
    assert_eq!(error.code(), Some("X007"));
    assert!(
        error.to_string().contains("receiver"),
        "a receive refusal must not claim the trace was not emitted: {error}"
    );
    assert!(matches!(
        error,
        debug::TraceError::ReceiverBound { limit: 1 }
    ));
}

#[test]
fn trace_records_environment_names_not_values() {
    use std::collections::HashMap;
    let mut env = HashMap::new();
    env.insert("SUPER_PASS".to_string(), "ENVSECRET-xyz789".to_string());
    let module = parse("p = env.SUPER_PASS\nk = secret(p)\n", "trace-env").expect("parse");
    let engine = Engine::hermetic().with_env(env);
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("steps");
    let trace = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &steps,
        debug::TraceLimit::default(),
    )
    .expect("record");
    assert_eq!(trace.env, vec!["SUPER_PASS".to_string()]);
    let rendered = serde_json::to_string(&trace).expect("json");
    assert!(!rendered.contains("ENVSECRET"), "{rendered}");
}

#[test]
fn trace_query_reads_the_record_after_the_module_is_gone() {
    // `trace_cursor` and `Trace::world` have no Engine or Module input:
    // a query structurally cannot re-evaluate.
    let trace = {
        let module = module("token = secret(\"hunter2-trace\")\ncopy = token\n");
        let engine = Engine::new();
        let (_, _, steps) = engine.evaluate_with_steps(&module).expect("steps");
        debug::record_trace(
            &module,
            &engine.budget,
            None,
            &steps,
            debug::TraceLimit::default(),
        )
        .expect("record")
    };
    let cursor = debug::trace_cursor(
        &trace,
        Some("taint:copy"),
        None,
        None,
        trace.budget.max_nodes,
    )
    .expect("cursor");
    assert_eq!(
        trace
            .world(cursor)
            .last()
            .expect("step")
            .step
            .path
            .as_deref(),
        Some("copy")
    );
    let back = debug::trace_cursor(&trace, None, Some(2), None, trace.budget.max_nodes)
        .expect("back cursor");
    assert_eq!(back, trace.steps.len() - 3);
    let forward = debug::trace_cursor(&trace, None, None, Some(1), trace.budget.max_nodes)
        .expect("forward cursor");
    assert_eq!(forward, 1);
}

#[test]
fn trace_cost_artifact_stays_within_the_default_bound() {
    // The acceptance artifact for design §6.4: a 10k-node document's
    // recorded trace sits well inside the shipped bound. The document is
    // a single array so the walk is wide, not deep.
    let values: Vec<String> = (0..10_000).map(|n| n.to_string()).collect();
    let source = format!("xs = [{}]\n", values.join(", "));
    let module = module(&source);
    let mut engine = Engine::new();
    engine.budget = active_core::Budget::interactive();
    let (_, _, steps) = engine.evaluate_with_steps(&module).expect("steps");
    let trace = debug::record_trace(
        &module,
        &engine.budget,
        None,
        &steps,
        debug::TraceLimit::default(),
    )
    .expect("record 10k trace");
    let compact = serde_json::to_vec(&trace.steps).expect("json").len() as u64;
    let limit = debug::TraceLimit::default().max_trace_bytes;
    eprintln!(
        "trace cost artifact: {} steps, {} compact bytes (limit {})",
        trace.steps.len(),
        compact,
        limit
    );
    assert!(trace.steps.len() >= 10_000);
    assert!(
        compact < limit,
        "a 10k-node trace must fit the shipped bound: {compact} >= {limit}"
    );
}
