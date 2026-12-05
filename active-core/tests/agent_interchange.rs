//! Agent interchange + tool-result envelope conformance
//! (spec/agent-interchange-profile.md, spec/tool-result-envelope.md).

use std::path::Path;

use active_core::{parse, parse_file, parse_with, Engine, ParseOptions};

/// Fixture parses are not wall-budget tests; a loaded runner can exceed
/// the 100 ms default (E029). Structural budget; shipped default unchanged.
fn parse_opts() -> ParseOptions {
    ParseOptions {
        max_wall_ms: 60_000,
        ..Default::default()
    }
}

fn example() -> active_core::Module {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../examples/agent-interchange/tool-result.active");
    parse_file(&path, parse_opts()).expect("example parses")
}

#[test]
fn example_envelope_is_valid_and_capabilities_are_offered() {
    let module = example();
    assert_eq!(module.mode, active_core::Mode::Data);
    let (value, diagnostics) = Engine::new().evaluate(&module).expect("evaluates");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let envelope = match &value {
        active_core::Value::Table(map) => map.get("envelope").cloned().expect("envelope"),
        other => panic!("root must be a table, got {other:?}"),
    };
    let active_core::Value::Table(fields) = envelope else {
        panic!("envelope must be a table");
    };
    assert_eq!(
        fields.get("version").and_then(|v| v.as_str()),
        Some("1.0.0")
    );
    assert_eq!(
        fields.get("capability").and_then(|v| v.as_str()),
        Some("agent")
    );
    assert!(matches!(
        fields.get("tainted"),
        Some(active_core::Value::Bool(false))
    ));
    assert!(fields.contains_key("payload"));
    assert!(fields.contains_key("budget"));

    // Handshake: the agent profile offers every declared capability.
    let profile = active_core::convert::sandbox_profile("agent").expect("profile");
    let refused = active_core::convert::refused_capabilities(&module.capabilities, profile.tools);
    assert!(refused.is_empty(), "refused: {refused:?}");
}

#[test]
fn secret_bearing_envelope_redacts_on_export() {
    let src = "active_mode = \"data\"\nenvelope = { version = \"1.0.0\", tainted = true, payload = { token = secret(\"hunter2-envelope\") } }\n";
    let module = parse(src, "envelope").expect("parse");
    let (value, _) = Engine::new().evaluate(&module).expect("evaluate");
    let json = active_core::convert::value_to_pretty_json(&value);
    assert!(json.contains("***SECRET***"), "{json}");
    assert!(
        !json.contains("hunter2"),
        "raw secret in envelope export: {json}"
    );
}

#[test]
fn config_mode_data_constructs_trip_the_marker_rule() {
    // The profile requires an explicit Data Mode marker; lint L010 is
    // the sender-side gate for Data constructs without one.
    let src = "id = blob(\"text/plain\", \"hi\")\n";
    let module = parse(src, "config").expect("parse");
    assert_eq!(module.mode, active_core::Mode::Config);
    let codes: Vec<String> = active_core::lint(&module)
        .into_iter()
        .map(|d| d.code)
        .collect();
    assert!(codes.iter().any(|c| c == "L010"), "{codes:?}");
}

#[test]
fn every_shipped_example_envelope_is_valid_and_handshaken() {
    // §2.1 asks for example envelopes (plural) and vectors. The
    // directory is the vector set: each file must parse, evaluate
    // cleanly in Data Mode, carry the required envelope fields, and
    // pass the capability handshake for the profile it names.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/agent-interchange");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("example dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|e| e == "active"))
        .collect();
    files.sort();
    assert!(
        files.len() >= 3,
        "expected the full envelope set: {files:?}"
    );
    for path in files {
        let module =
            parse_file(&path, parse_opts()).unwrap_or_else(|d| panic!("{}: {d:?}", path.display()));
        assert_eq!(
            module.mode,
            active_core::Mode::Data,
            "{}: interchange envelopes are Data Mode",
            path.display()
        );
        let (value, diagnostics) = Engine::new()
            .evaluate(&module)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            diagnostics.is_empty(),
            "{}: {diagnostics:?}",
            path.display()
        );
        let active_core::Value::Table(root) = &value else {
            panic!("{}: root must be a table", path.display());
        };
        let Some(active_core::Value::Table(envelope)) = root.get("envelope") else {
            panic!("{}: missing envelope table", path.display());
        };
        assert!(
            envelope
                .get("version")
                .and_then(|v| v.as_str())
                .is_some_and(|v| v.split('.').count() == 3),
            "{}: envelope needs a versioned major.minor.patch",
            path.display()
        );
        let profile_name = envelope
            .get("capability")
            .and_then(|v| v.as_str())
            .unwrap_or("agent");
        let profile = active_core::convert::sandbox_profile(profile_name)
            .unwrap_or_else(|| panic!("{}: unknown profile {profile_name}", path.display()));
        let refused =
            active_core::convert::refused_capabilities(&module.capabilities, profile.tools);
        assert!(
            refused.is_empty(),
            "{}: refused capabilities {refused:?}",
            path.display()
        );
        let json = active_core::convert::value_to_pretty_json(&value);
        assert!(
            !json.contains("hunter2"),
            "{}: raw secret in an envelope",
            path.display()
        );
    }
}

#[test]
fn every_shipped_envelope_carries_a_real_payload_hash() {
    // LANG-F-015: `result` is the content_hash of the redacted PAYLOAD tree
    // (spec/tool-result-envelope.md section 1). The shipped examples are
    // what implementers copy, so a placeholder hash teaches a placeholder
    // contract. Each example states which hash it carries in its header;
    // this test computes it and refuses a stale one.
    use active_core::provenance::content_hash;
    use active_core::{Engine, Value};
    for name in [
        "plan-envelope.active",
        "tool-result.active",
        "world-model-envelope.active",
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("examples")
            .join("agent-interchange")
            .join(name);
        let src = std::fs::read_to_string(&path).expect("read example");
        assert!(
            src.contains("content_hash of the redacted PAYLOAD tree"),
            "{name}: the header states which hash `result` carries"
        );
        let module = parse_with(&src, name, parse_opts()).expect("parse example");
        let (value, diags) = Engine::hermetic()
            .evaluate(&module)
            .expect("example evaluates");
        assert!(diags.is_empty(), "{name}: {diags:?}");
        let Value::Table(map) = value else {
            panic!("{name}: root is a table")
        };
        let Some(Value::Table(envelope)) = map.get("envelope") else {
            panic!("{name}: envelope table")
        };
        let Some(payload) = envelope.get("payload") else {
            panic!("{name}: payload")
        };
        let expected = content_hash(payload);
        let Some(Value::String(claimed)) = envelope.get("result") else {
            panic!("{name}: result string")
        };
        assert_eq!(
            claimed, &expected,
            "{name}: `result` must equal content_hash(payload) = {expected}; update the fixture"
        );
    }
}

#[test]
fn the_v2_example_carries_a_real_bound_hash() {
    // LANG-F-009: a v2 `result` binds payload + schema version + profile +
    // resolved budget + mode + capability, not the payload alone. The
    // shipped example must carry that computed hash in both places so an
    // implementer cannot copy a placeholder.
    use active_core::envelope::bound_content_hash;
    use active_core::{Budget, Engine, Value};
    let name = "tool-result-v2.active";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("examples")
        .join("agent-interchange")
        .join(name);
    let src = std::fs::read_to_string(&path).expect("read example");
    assert!(
        src.contains("v2 bound hash"),
        "{name}: the header states which hash `result` carries"
    );
    let module = parse_with(&src, name, parse_opts()).expect("parse example");
    let (value, diags) = Engine::hermetic()
        .evaluate(&module)
        .expect("example evaluates");
    assert!(diags.is_empty(), "{name}: {diags:?}");
    let Value::Table(map) = value else {
        panic!("{name}: root is a table")
    };
    let Some(Value::Table(envelope)) = map.get("envelope") else {
        panic!("{name}: envelope table")
    };
    let Some(payload) = envelope.get("payload") else {
        panic!("{name}: payload")
    };
    let Some(Value::Table(receipt)) = envelope.get("receipt") else {
        panic!("{name}: receipt table")
    };
    fn text(value: Option<&Value>) -> Option<&str> {
        match value {
            Some(Value::String(text)) => Some(text.as_str()),
            _ => None,
        }
    }
    let schema_version = text(receipt.get("schema_version"));
    let profile = text(receipt.get("profile"));
    // v2 writes the budget profile as `profile`; the legacy `capability`
    // spelling is still accepted by the engine but must not be the shape a
    // shipped v2 example teaches.
    let capability = text(envelope.get("profile"));
    assert!(
        capability.is_some() && envelope.get("capability").is_none(),
        "{name}: a v2 example writes `profile`, not the legacy `capability` alias"
    );
    let Some(Value::Array(diagnostics)) = receipt.get("diagnostics") else {
        panic!("{name}: a clean receipt carries its diagnostics array")
    };
    assert!(
        diagnostics.is_empty(),
        "{name}: a clean receipt has no diagnostics"
    );
    let Some(Value::Bool(tainted)) = envelope.get("tainted") else {
        panic!("{name}: tainted claim")
    };
    let Some(Value::Table(limits)) = receipt.get("budget") else {
        panic!("{name}: receipt budget")
    };
    let limit = |key: &str| match limits.get(key) {
        Some(Value::Int(value)) if *value > 0 => *value as u64,
        other => panic!("{name}: budget.{key} must be a positive Int, got {other:?}"),
    };
    let budget = Budget {
        max_nodes: limit("nodes"),
        max_depth: limit("depth"),
        max_array_len: limit("array_len"),
        max_keys: limit("keys"),
        max_wall_ms: limit("wall_ms"),
        max_value_size: limit("value_size"),
        max_total_value_size: limit("total_size"),
    };
    let expected = bound_content_hash(
        payload,
        schema_version,
        profile,
        &budget,
        module.mode,
        capability,
        *tainted,
    );
    let Some(Value::String(claimed)) = envelope.get("result") else {
        panic!("{name}: result string")
    };
    let Some(Value::String(receipt_claimed)) = receipt.get("result") else {
        panic!("{name}: receipt.result string")
    };
    assert_eq!(
        claimed, &expected,
        "{name}: envelope.result must equal the bound hash {expected}; update the fixture"
    );
    assert_eq!(
        receipt_claimed, &expected,
        "{name}: receipt.result must equal the bound hash {expected}; update the fixture"
    );
}
