//! Content-addressed values + Blob (PROPOSAL §1.1, spec/blob.md,
//! CHECKLIST Phase CA): identity, materialisation, taint, budgets,
//! B00x diagnostics — all through the real parse/evaluate paths.

use active_core::convert::{require_materialised, value_to_json};
use active_core::{parse, Engine, EvalError, Value};

const HELLO_DIGEST: &str = "ef8a8525ffd1d32141916f461ccb49c92ee84d57279145268364fb7c1c179eea";

fn evaluated(src: &str) -> (Value, Vec<active_core::Diagnostic>) {
    let module = parse(src, "blob").expect("must parse");
    Engine::new()
        .evaluate(&module)
        .unwrap_or_else(|e| panic!("must evaluate: {e:?}"))
}

fn evaluated_strict(src: &str) -> Result<Value, EvalError> {
    let module = parse(src, "blob").expect("must parse");
    let mut engine = Engine::new();
    engine.resilient = false;
    engine.evaluate(&module).map(|(v, _)| v)
}

fn blob_of(value: &Value) -> (&[u8; 32], u64, bool, &str, &Option<Vec<u8>>) {
    match value {
        Value::Table(map) => match map.get("f").expect("field f") {
            Value::Blob {
                hash,
                size,
                tainted,
                media_type,
                payload,
            } => (hash, *size, *tainted, media_type, payload),
            other => panic!("expected blob, got {other:?}"),
        },
        other => panic!("expected table, got {other:?}"),
    }
}

#[test]
fn identity_matches_pinned_digest() {
    // spec/blob.md §2: the canonical digest for ("text/plain", "hello").
    let (value, _) = evaluated("f = blob(\"text/plain\", \"hello\")\n");
    let (hash, size, tainted, media, payload) = blob_of(&value);
    assert_eq!(active_core::blob::hash_hex(hash), HELLO_DIGEST);
    assert_eq!(size, 5);
    assert!(!tainted);
    assert_eq!(media, "text/plain");
    // Identity only: no payload without explicit materialisation.
    assert!(payload.is_none(), "payload must not be retained by default");
    let json = value_to_json(&value);
    assert_eq!(
        json["f"]["$active.blob"]["hash"],
        format!("blake3:{HELLO_DIGEST}")
    );
    assert_eq!(json["f"]["$active.blob"]["size"], 5);
    assert!(json["f"]["$active.blob"].get("payload_b64").is_none());
}

#[test]
fn materialised_flag_embeds_payload() {
    let module = parse("f = blob(\"text/plain\", \"hello\")\n", "blob").expect("must parse");
    let mut engine = Engine::new();
    engine.materialise_blobs = true;
    let (value, _) = engine.evaluate(&module).expect("must evaluate");
    require_materialised(&value).expect("demand must succeed");
    // Generic renderers are identity-only; materialisation is explicit.
    assert!(value_to_json(&value)["f"]["$active.blob"]
        .get("payload_b64")
        .is_none());
    let profile = active_core::secret::SecretProfile::analyze(&module);
    let sealed = active_core::convert::redact_value(&profile, &value);
    let json = active_core::convert::value_to_json_materialised(&sealed);
    assert_eq!(json["f"]["$active.blob"]["payload_b64"], "aGVsbG8=");
    // The other two sealed materialised exporters take the same sealed
    // value and emit the payload; without them the door is JSON-only in
    // the test (L-P36 review, finding 5b).
    let yaml = active_core::convert::value_to_yaml_string_materialised(&sealed).expect("yaml");
    assert!(yaml.contains("payload_b64"), "{yaml}");
    assert!(yaml.contains("aGVsbG8="), "{yaml}");
    let (toml, _) = active_core::convert::value_to_toml_string_materialised(&sealed)
        .expect("toml materialised");
    assert!(toml.contains("payload_b64"), "{toml}");
    assert!(toml.contains("aGVsbG8="), "{toml}");
}

#[test]
fn demand_without_flag_fails_closed_b005() {
    // Evaluated identity-only, then materialisation demanded after
    // the fact: B005 instead of a silent identity emission.
    let (value, _) = evaluated("f = blob(\"text/plain\", \"hello\")\n");
    let err = require_materialised(&value).expect_err("must refuse");
    assert_eq!(err.code(), "B005");
}

#[test]
fn secret_derived_blob_is_tainted_and_never_materialises() {
    let module =
        parse("f = blob(\"text/plain\", secret(\"s3cr3t\"))\n", "blob").expect("must parse");
    let mut engine = Engine::new();
    engine.materialise_blobs = true;
    let (value, _) = engine.evaluate(&module).expect("must evaluate");
    let (_, _, tainted, _, payload) = blob_of(&value);
    assert!(tainted, "secret-derived blob must be tainted");
    assert!(payload.is_none(), "tainted blobs never retain payloads");
    let err = require_materialised(&value).expect_err("must refuse");
    assert_eq!(err.code(), "B003");
    // No secret material anywhere on the export path.
    let json = value_to_json(&value);
    let text = serde_json::to_string(&json).expect("valid json");
    assert!(!text.contains("s3cr3t"), "raw secret leaked: {text}");
    assert_eq!(json["f"]["$active.blob"]["tainted"], true);
    let debug = format!("{value:?}");
    assert!(!debug.contains("s3cr3t"), "debug leaked: {debug}");
}

#[test]
fn malformed_blob_call_is_b001() {
    let (_, errors) = active_core::parse_recovering(
        "f = blob(42, \"hello\")\n",
        "blob",
        active_core::ParseOptions::strict(),
    );
    assert!(
        errors.iter().any(|d| d.code == "B001"),
        "expected B001, got {errors:?}"
    );
}

#[test]
fn max_size_breach_is_b002_and_media_mismatch_is_b004() {
    let module = parse(
        "schema = { a = Blob(max_size = 2), b = Blob(media_type = \"image/png\") }\na = blob(\"text/plain\", \"hello\")\nb = blob(\"text/plain\", \"hello\")\n",
        "blob",
    )
    .expect("must parse");
    let mut engine = Engine::new();
    engine.resilient = false;
    let err = engine.evaluate(&module).expect_err("must fail validation");
    let diags = match err {
        EvalError::ValidationFailed { diagnostics } => diagnostics,
        other => panic!("expected validation failure, got {other:?}"),
    };
    let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"B002"), "expected B002, got {codes:?}");
    assert!(codes.contains(&"B004"), "expected B004, got {codes:?}");
    for d in &diags {
        assert!(!d.message.contains("hello"), "payload in message: {d:?}");
    }
}

#[test]
fn blob_field_rejects_non_blob_with_t002() {
    let err = evaluated_strict("schema = { f = Blob }\nf = 42\n").expect_err("must fail");
    assert_eq!(err.code(), "T002");
}

#[test]
fn blob_materialisation_is_charged_to_size_budget() {
    // 5 payload bytes against a 2-byte materialised-size budget.
    let module = parse("f = blob(\"text/plain\", \"hello\")\n", "blob").expect("must parse");
    let mut engine = Engine::new();
    engine.materialise_blobs = true;
    engine.budget = active_core::Budget {
        max_value_size: 2,
        ..active_core::Budget::default()
    };
    let err = engine.evaluate(&module).expect_err("must trip X006");
    assert_eq!(err.code(), "X006");
}

#[test]
fn blob_source_round_trips_through_fmt() {
    let src = "f = blob(\"text/plain\", \"hello\")\n";
    let module = parse(src, "blob").expect("must parse");
    let out = active_core::fmt::format(&module, active_core::Style::Brace);
    assert!(out.contains("blob(\"text/plain\", \"hello\")"), "{out}");
}

#[test]
fn blob_aliases_are_charged_per_clone() {
    // N aliases of a materialised blob must charge N payloads:
    // the 1MB-payload-times-1000-aliases class dies here, not in OOM.
    // The budget is chosen so the SAME payload fits alone (and with
    // five aliases at twice the limit) while ten aliases trip: only
    // cumulative per-clone charging can explain the difference.
    fn evaluate(aliases: usize, limit: u64) -> Result<(), String> {
        let mut src = String::from(
            "f = blob(\"text/plain\", \"0123456789012345678901234567890123456789\
012345678901234567890123456789012345678901234567890123456789\")\n",
        );
        for i in 0..aliases {
            src.push_str(&format!("a{i} = f\n"));
        }
        let module = parse(&src, "blob").expect("must parse");
        let mut engine = Engine::new();
        engine.materialise_blobs = true;
        engine.budget = active_core::Budget {
            max_total_value_size: limit,
            ..active_core::Budget::default()
        };
        engine
            .evaluate(&module)
            .map(|_| ())
            .map_err(|e| e.code().to_string())
    }
    assert!(evaluate(0, 1600).is_ok(), "one blob must fit");
    assert_eq!(
        evaluate(5, 1600),
        Err("X006".to_string()),
        "five clones trip"
    );
    assert!(
        evaluate(5, 3200).is_ok(),
        "five clones fit at twice the limit"
    );
    assert_eq!(
        evaluate(10, 3200),
        Err("X006".to_string()),
        "ten clones trip"
    );
}

#[test]
fn blob_data_or_media_from_a_secret_source_is_tainted() {
    use std::collections::HashMap;
    fn engine(env_name: &str, value: &str) -> Engine {
        let mut env = HashMap::new();
        env.insert(env_name.to_string(), value.to_string());
        Engine::hermetic().with_env(env)
    }
    // Data material: public media type, secret-derived bytes.
    let data_src = "p = env.BLOB_DATA\nk = secret(p)\nf = blob(\"text/plain\", p)\n";
    let module = parse(data_src, "blob-data").expect("must parse");
    let (value, _) = engine("BLOB_DATA", "ENVSECRET-data")
        .evaluate(&module)
        .expect("must evaluate");
    let json = value_to_json(&value);
    assert_eq!(json["f"]["$active.blob"]["tainted"], true, "{json}");
    assert!(
        json["f"]["$active.blob"].get("payload_b64").is_none(),
        "tainted blob kept a payload: {json}"
    );
    assert_eq!(
        json["f"]["$active.blob"]["media_type"], "***SECRET***",
        "a tainted identity redacts its media type: {json}"
    );
    let mut demanding = engine("BLOB_DATA", "ENVSECRET-data");
    demanding.materialise_blobs = true;
    let (value, _) = demanding.evaluate(&module).expect("evaluate");
    assert_eq!(
        require_materialised(&value)
            .expect_err("tainted demand")
            .code(),
        "B003"
    );

    // Media material: public data, secret-derived media type.
    let media_src = "m = env.BLOB_MEDIA\nk = secret(m)\nf = blob(m, \"data\")\n";
    let module = parse(media_src, "blob-media").expect("must parse");
    let (value, _) = engine("BLOB_MEDIA", "ENVSECRET-media")
        .evaluate(&module)
        .expect("must evaluate");
    let json = value_to_json(&value);
    assert_eq!(json["f"]["$active.blob"]["tainted"], true, "{json}");
    assert_eq!(
        json["f"]["$active.blob"]["media_type"], "***SECRET***",
        "a material media type must be redacted: {json}"
    );
    assert!(
        !json["f"].to_string().contains("ENVSECRET"),
        "the blob identity leaked its media type: {json}"
    );
    let mut demanding = engine("BLOB_MEDIA", "ENVSECRET-media");
    demanding.materialise_blobs = true;
    let (value, _) = demanding.evaluate(&module).expect("evaluate");
    assert_eq!(
        require_materialised(&value)
            .expect_err("tainted demand")
            .code(),
        "B003"
    );
}

#[test]
fn blob_toml_and_yaml_carry_identity_shape() {
    let (value, _) = evaluated("f = blob(\"text/plain\", \"hello\")\n");
    let (toml, _) = active_core::convert::value_to_toml_string(&value).expect("toml");
    assert!(toml.contains("$active.blob"), "{toml}");
    assert!(
        toml.contains("blake3:ef8a8525ffd1d32141916f461ccb49c92ee84d57279145268364fb7c1c179eea"),
        "{toml}"
    );
    assert!(
        !toml.contains("payload_b64"),
        "identity only without the flag: {toml}"
    );
    let yaml = active_core::convert::value_to_yaml_string(&value).expect("yaml");
    assert!(yaml.contains("$active.blob"), "{yaml}");
    // The TOML output must parse and carry the SAME nested wrapper;
    // a flat `"$active.blob" = "blake3:…"` would pass the substring
    // checks above but not this structural one.
    let parsed: toml::Value = toml::from_str(&toml).expect("TOML parses");
    let blob = &parsed["f"]["$active.blob"];
    assert_eq!(
        blob["hash"].as_str(),
        Some("blake3:ef8a8525ffd1d32141916f461ccb49c92ee84d57279145268364fb7c1c179eea"),
        "{toml}"
    );
    assert_eq!(blob["size"].as_integer(), Some(5), "{toml}");
    assert_eq!(blob["media_type"].as_str(), Some("text/plain"), "{toml}");
    assert_eq!(blob["tainted"].as_bool(), Some(false), "{toml}");
}

#[test]
fn blob_let_bound_variables_pass_b001_and_evaluate() {
    // Valid taint-via-alias must not false-positive B001 at parse.
    let (value, diags) = evaluated("let m = \"text/plain\"\nlet s = \"hello\"\nf = blob(m, s)\n");
    assert!(diags.iter().all(|d| d.code != "B001"), "{diags:?}");
    let (hash, _, _, _, _) = blob_of(&value);
    assert_eq!(active_core::blob::hash_hex(hash), HELLO_DIGEST);
}

#[test]
fn blob_arity_errors_are_b001_not_generic() {
    // The primary arity code is blob-specific (B001). Recovery may add
    // companion diagnostics (the codebase norm — cf. secret() arity),
    // but B001 leads and evaluation still reports instead of panicking.
    for src in [
        "f = blob(\"text/plain\")\n",
        "f = blob(\"a\", \"b\", \"c\")\n",
        "f = blob\n",
    ] {
        let (_, errors) =
            active_core::parse_recovering(src, "blob", active_core::ParseOptions::strict());
        let codes: Vec<&str> = errors.iter().map(|d| d.code.as_str()).collect();
        assert!(!codes.is_empty(), "{src} must error");
        assert_eq!(codes[0], "B001", "{src} must lead with B001, got {codes:?}");
    }
}

#[test]
fn blob_negative_or_wrong_typed_max_size_is_schema_bug() {
    let module = parse(
        "schema = { f = Blob(max_size = -1), g = Blob(media_type = 42) }\nf = blob(\"text/plain\", \"hello\")\ng = blob(\"text/plain\", \"hello\")\n",
        "blob",
    )
    .expect("must parse");
    let mut engine = Engine::new();
    engine.resilient = false;
    let err = engine.evaluate(&module).expect_err("schema bugs must fail");
    let diags = match err {
        EvalError::ValidationFailed { diagnostics } => diagnostics,
        other => panic!("expected validation failure, got {other:?}"),
    };
    assert!(
        diags.iter().any(|d| d.message.contains("invalid max_size")),
        "{diags:?}"
    );
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("invalid media_type")),
        "{diags:?}"
    );
}

#[test]
fn materialise_flag_flip_clears_incremental_memo() {
    // The memo token includes the materialise flag: flipping it can
    // never serve a stale identity-only tree as materialised.
    let module = parse("f = blob(\"text/plain\", \"hello\")\n", "blob").expect("must parse");
    let mut memo = active_core::IncrementalMemo::default();
    let mut engine = Engine::new();
    let (v1, _) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("first eval");
    assert!(!active_core::convert::value_to_json(&v1)
        .to_string()
        .contains("payload_b64"));
    engine.materialise_blobs = true;
    let (v2, _) = engine
        .evaluate_incremental(&module, &mut memo)
        .expect("second eval");
    let profile = active_core::secret::SecretProfile::analyze(&module);
    let sealed = active_core::convert::redact_value(&profile, &v2);
    assert!(active_core::convert::value_to_json_materialised(&sealed)
        .to_string()
        .contains("payload_b64"));
}

#[test]
fn generic_renderers_are_identity_only_even_for_host_payloads() {
    // Review EF/G-r20: a hand-built untainted blob with retained bytes
    // must not leak through a profile-unaware renderer.
    let blob = active_core::Value::Blob {
        hash: [3u8; 32],
        size: 12,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(b"secret bytes".to_vec()),
    };
    let json = active_core::convert::value_to_json(&blob);
    assert!(json["$active.blob"].get("payload_b64").is_none(), "{json}");
    let doc = parse("", "doc").expect("must parse");
    let profile = active_core::secret::SecretProfile::analyze(&doc);
    let sealed = active_core::convert::redact_value(&profile, &blob);
    let serde = serde_json::to_string(&sealed).expect("serialize");
    assert!(!serde.contains("payload_b64"), "{serde}");
    assert!(!serde.contains("c2VjcmV0"), "{serde}");
    // The explicit materialisation form still emits it.
    let materialised = active_core::convert::value_to_json_materialised(&sealed);
    assert!(
        materialised["$active.blob"].get("payload_b64").is_some(),
        "{materialised}"
    );
}

#[test]
fn content_hash_verifies_a_retained_payload_identity() {
    // Two payloads with the same forged hash must not share an identity.
    let make = |bytes: &[u8]| active_core::Value::Blob {
        hash: [7u8; 32],
        size: bytes.len() as u64,
        tainted: false,
        media_type: "text/plain".to_string(),
        payload: Some(bytes.to_vec()),
    };
    let one = active_core::provenance::content_hash(&make(b"one"));
    let two = active_core::provenance::content_hash(&make(b"two"));
    assert_ne!(one, two, "the retained payload must verify the identity");
    // The renderers verify it too: distinct retained values cannot share
    // a wire form even with the same claimed hash.
    assert_ne!(
        active_core::convert::value_to_json(&make(b"one")),
        active_core::convert::value_to_json(&make(b"two"))
    );
    let doc = parse("", "doc").expect("must parse");
    let profile = active_core::secret::SecretProfile::analyze(&doc);
    let sealed_one = active_core::convert::redact_value(&profile, &make(b"one"));
    let sealed_two = active_core::convert::redact_value(&profile, &make(b"two"));
    assert_ne!(
        serde_json::to_string(&sealed_one).expect("serde"),
        serde_json::to_string(&sealed_two).expect("serde")
    );
    // Alternate identity renderers verify too: the size query and Debug.
    let one_query = active_core::graph::blobs_above_size(&make(b"one"), 1);
    let two_query = active_core::graph::blobs_above_size(&make(b"two"), 1);
    assert_ne!(one_query, two_query, "the size query must verify");
    assert_ne!(format!("{:?}", make(b"one")), format!("{:?}", make(b"two")));
    // Materialisation does not change the identity: stripping the
    // payload leaves the same verified hash.
    let stripped = active_core::convert::strip_blob_payloads(&make(b"one"));
    assert_eq!(one, active_core::provenance::content_hash(&stripped));
}

#[test]
fn tainted_blob_payload_never_serializes() {
    // Review 39: the public Value enum must honor the wire invariant
    // even when an embedder constructs a tainted blob with a payload.
    use active_core::Value;
    let blob = Value::Blob {
        hash: [7u8; 32],
        size: 6,
        tainted: true,
        media_type: "text/plain".to_string(),
        payload: Some(b"secret".to_vec()),
    };
    let json = active_core::convert::value_to_json(&blob);
    assert!(json.get("payload_b64").is_none(), "{json}");
    let pretty = active_core::convert::value_to_pretty_json(&blob);
    assert!(!pretty.contains("payload_b64"), "{pretty}");
    let toml = active_core::convert::value_to_toml_string(&blob)
        .expect("toml")
        .0;
    assert!(!toml.contains("payload_b64"), "{toml}");
    let doc = parse("", "doc").expect("must parse");
    let profile = active_core::secret::SecretProfile::analyze(&doc);
    let sealed = active_core::convert::redact_value(&profile, &blob);
    let serde = serde_json::to_string(&sealed).expect("serialize");
    assert!(!serde.contains("payload_b64"), "{serde}");
}

#[test]
fn a_quantity_locator_text_taints_a_blob() {
    // The static fold normalizes a quantity literal exactly as evaluation
    // does, so a payload embedding the computed secret is tainted
    // (round-15 review).
    let src = "token = secret(\"p${5.0MiB}\")\nb = blob(\"text/plain\", \"xxp5242880yy\")\n";
    let module = parse(src, "blob").expect("must parse");
    let (value, diags) = Engine::new().evaluate(&module).expect("must evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    match &value {
        Value::Table(map) => match map.get("b") {
            Some(Value::Blob { tainted, .. }) => {
                assert!(*tainted, "a quantity-computed secret must taint")
            }
            other => panic!("blob expected: {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}

#[test]
fn a_constant_expression_locator_text_taints_a_blob() {
    // A payload embedding the computed text of an interpolated expression
    // (`2 + 3`) is tainted (round-15 review).
    let src = "token = secret(\"x${2 + 3}\")\nb = blob(\"text/plain\", \"aax5bb\")\n";
    let module = parse(src, "blob").expect("must parse");
    let (value, diags) = Engine::new().evaluate(&module).expect("must evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    match &value {
        Value::Table(map) => match map.get("b") {
            Some(Value::Blob { tainted, .. }) => {
                assert!(*tainted, "a constant-expression secret must taint")
            }
            other => panic!("blob expected: {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}

#[test]
fn an_environment_comparison_secret_taints_a_blob() {
    // The locator's computed text ("true") is material once the
    // environment is known: a payload embedding it and a media type equal
    // to it both taint the blob (round-15 review).
    let src = "choice = env.CHOICE\ntoken = secret(\"${choice == \\\"foo\\\"}\")\n\
               b = blob(\"xxtrueyy\", \"true\")\n";
    let module = parse(src, "blob").expect("must parse");
    let engine = Engine::hermetic().with_env(std::collections::HashMap::from([(
        "CHOICE".to_string(),
        "foo".to_string(),
    )]));
    let (value, diags) = engine.evaluate(&module).expect("must evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    match &value {
        Value::Table(map) => match map.get("b") {
            Some(Value::Blob { tainted, .. }) => {
                assert!(*tainted, "computed env comparison text must taint")
            }
            other => panic!("blob expected: {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}

#[test]
fn an_unset_env_default_taints_a_blob_under_every_api() {
    // The authored default is the real value when the host has no
    // fallback, so the computed secret text taints the blob; the eager and
    // seed-collecting entry points must agree (round-18 review).
    let src = "b = blob(\"bbb\", \"true\")\nfallback = \"x\"\n\
               token = secret(\"${(env.ACTIVE_REVIEW_UNSET ?: fallback) == fallback}\")\n";
    let module = parse(src, "blob").expect("must parse");
    let (eager, _) = Engine::hermetic().evaluate(&module).expect("evaluate");
    let (seeded, _, _) = Engine::hermetic()
        .evaluate_with_seeds(&module)
        .expect("evaluate_with_seeds");
    let eager_json = active_core::convert::value_to_pretty_json(&eager);
    assert_eq!(
        eager_json,
        active_core::convert::value_to_pretty_json(&seeded),
        "the two entry points must agree"
    );
    assert!(eager_json.contains("\"tainted\": true"), "{eager_json}");
}

#[test]
fn an_indirect_blob_identity_fails_the_seeding_closed() {
    // A secret interpolating a blob *reference* cannot fold the salted
    // identity, so the seeding fails closed: plain copies become material
    // and conflict rather than leaving an identity-copy oracle
    // (round-19 review).
    let src = "b = blob(\"bbb\", \"true\")\ntoken = secret(\"prefix${b}\")\n\
               a = { k = \"zzz\" }\nb2 = { k = \"zzz\" }\nout = a + b2\n";
    let module = parse(src, "blob").expect("must parse");
    let (value, diags) = Engine::new().evaluate(&module).expect("resilient");
    assert!(
        diags.iter().any(|d| d.code == "E046"),
        "the indirect identity must fail closed: {diags:?}"
    );
    let json = active_core::convert::value_to_pretty_json(&value);
    assert!(json.contains("***SECRET***"), "{json}");
}

#[test]
fn a_short_authored_secret_taints_a_blob() {
    // The constructor's any-length rule covers an authored secret: a
    // one-byte secret embedded in a payload taints it (round-14 review).
    let src = "token = secret(\"Q\")\nb = blob(\"text/plain\", \"prefixQsuffix\")\n";
    let module = parse(src, "blob").expect("must parse");
    let (value, diags) = Engine::new().evaluate(&module).expect("must evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    match &value {
        Value::Table(map) => match map.get("b") {
            Some(Value::Blob { tainted, .. }) => {
                assert!(*tainted, "a short authored secret must taint")
            }
            other => panic!("blob expected: {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}

#[test]
fn a_computed_secret_text_taints_a_blob() {
    // A locator assembled by interpolation is material at any length; the
    // static fold seeds its text, so a payload embedding it is tainted
    // (round-14 review).
    let src = "token = secret(\"p${1234}\")\nb = blob(\"text/plain\", \"xxp1234yy\")\n";
    let module = parse(src, "blob").expect("must parse");
    let (value, diags) = Engine::new().evaluate(&module).expect("must evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    match &value {
        Value::Table(map) => match map.get("b") {
            Some(Value::Blob { tainted, .. }) => {
                assert!(*tainted, "a computed secret must taint")
            }
            other => panic!("blob expected: {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}

#[test]
fn a_short_material_fallback_value_taints_a_blob_like_eager_env() {
    // The payload taint check accepts a material env value at any length
    // (spec/blob.md §3), so a one-byte secret embedded in a payload taints
    // it. A lazy host fallback supplies the same value; the check must read
    // the pinned value, not only the eager snapshot (round-13 review).
    let src = "token = secret(env.PW)\nb = blob(\"plain\", \"prefixQsuffix\")\n";
    let eager = Engine::hermetic().with_env(std::collections::HashMap::from([(
        "PW".to_string(),
        "Q".to_string(),
    )]));
    let lazy = Engine::hermetic().with_env_fallback(std::sync::Arc::new(|name: &str| {
        (name == "PW").then(|| "Q".to_string())
    }));
    let tainted_blob = |engine: Engine| {
        let module = parse(src, "blob-fallback").expect("must parse");
        let (value, diags) = engine.evaluate(&module).expect("must evaluate");
        assert!(diags.is_empty(), "{diags:?}");
        match value {
            Value::Table(map) => match map.get("b") {
                Some(Value::Blob { tainted, .. }) => *tainted,
                other => panic!("blob expected: {other:?}"),
            },
            other => panic!("table expected: {other:?}"),
        }
    };
    assert!(tainted_blob(eager), "an eager short secret must taint");
    assert!(
        tainted_blob(lazy),
        "a pinned fallback short secret must taint the same payload"
    );
}

#[test]
fn an_unrelated_fallback_value_does_not_taint_a_blob() {
    // Negative control for the short-value rule: the payload is tainted
    // only by a material value, not by every fallback answer.
    let src = "token = secret(env.PW)\nb = blob(\"plain\", \"prefixQsuffix\")\n";
    let module = parse(src, "blob-fallback").expect("must parse");
    let (value, diags) = Engine::hermetic()
        .with_env_fallback(std::sync::Arc::new(|name: &str| {
            (name == "PW").then(|| "otherwise".to_string())
        }))
        .evaluate(&module)
        .expect("must evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    match &value {
        Value::Table(map) => match map.get("b") {
            Some(Value::Blob { tainted, .. }) => {
                assert!(!tainted, "an unrelated value must not taint")
            }
            other => panic!("blob expected: {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}
