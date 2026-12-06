//! Converter suite tests (C-046, spec/converters.md).
//!
//! Export shapes for every value kind in all three formats,
//! validity of TOML/YAML output (re-parsed, not string-matched),
//! uniform secret redaction, reverse-direction fixtures with every
//! lossy corner and its code, and the JSON round-trip fixed point.

use active_core::convert::{
    json_text_to_active, json_value_to_active, jsonschema_to_active, toml_text_to_active,
    value_to_pretty_json, value_to_toml_string, value_to_yaml_string, yaml_text_to_active,
};
use active_core::{parse, Engine};

fn eval(src: &str) -> active_core::Value {
    let module = parse(src, "convert").expect("must parse");
    Engine::new().evaluate(&module).expect("must evaluate").0
}

fn eval_json(src: &str) -> serde_json::Value {
    let json: serde_json::Value =
        serde_json::from_str(&value_to_pretty_json(&eval(src))).expect("valid json");
    json
}

fn codes(diags: &[active_core::Diagnostic]) -> Vec<&str> {
    diags.iter().map(|d| d.code.as_str()).collect()
}

// ------------------------------------------------------------------
// Export.
// ------------------------------------------------------------------

#[test]
fn export_shapes_cover_every_value_kind() {
    let value = eval(
        "port = 8080\nratio = 0.5\nname = \"svc\"\nflag = true\nnothing = null\nwait = 5s\nsize = 5MiB\n[server]\nhost = \"h\"\n",
    );
    let json = eval_json("port = 1\n");
    let _ = json;
    let pretty = value_to_pretty_json(&value);
    assert!(pretty.contains("\"port\": 8080"), "{pretty}");
    assert!(pretty.contains("\"ms\": 5000"), "{pretty}");
    // Byte quantities normalize to integer bytes at evaluation
    // (like everywhere else in the toolchain).
    assert!(pretty.contains("\"size\": 5242880"), "{pretty}");
    assert!(pretty.contains("\"host\": \"h\""), "{pretty}");

    let yaml = value_to_yaml_string(&value).expect("yaml");
    assert!(yaml.contains("port: 8080"), "{yaml}");
    assert!(yaml.contains("ms: 5000"), "{yaml}");
    assert!(yaml.contains("size: 5242880"), "{yaml}");
    assert!(!yaml.contains("s3cr3t"), "{yaml}");
    // YAML re-parses to the same model.
    let back: serde_json::Value =
        serde_json::to_value(serde_yaml::from_str::<serde_yaml::Value>(&yaml).expect("reparse"))
            .expect("to json");
    let canonical: serde_json::Value = serde_json::from_str(&pretty).expect("canonical");
    assert_eq!(back, canonical);

    let (toml, diags) = value_to_toml_string(&value).expect("toml");
    assert!(diags.iter().any(|d| d.code == "W006"), "{diags:?}");
    assert!(!toml.contains("nothing"), "{toml}");
    // LANG-B-018: durations travel as the reserved typed wrapper, not a
    // magnitude string, so TOML import can restore the type.
    assert!(toml.contains("$active.duration"), "{toml}");
    assert!(toml.contains("ms = 5000"), "{toml}");
    assert!(toml.contains("size = 5242880"), "{toml}");
    // TOML re-parses as a document.
    let reparsed: toml::Value = toml::from_str(&toml).expect("valid toml");
    assert!(reparsed.get("server").is_some(), "{reparsed:?}");
}

#[test]
fn export_redacts_secrets_uniformly() {
    let value = eval("token = secret(\"s3cr3t-convert\")\nport = 1\n");
    let json = value_to_pretty_json(&value);
    assert!(!json.contains("s3cr3t-convert"), "{json}");
    assert!(json.contains("***SECRET***"), "{json}");
    let yaml = value_to_yaml_string(&value).expect("yaml");
    assert!(!yaml.contains("s3cr3t-convert"), "{yaml}");
    assert!(yaml.contains("***SECRET***"), "{yaml}");
    let (toml, _) = value_to_toml_string(&value).expect("toml");
    assert!(!toml.contains("s3cr3t-convert"), "{toml}");
    assert!(toml.contains("***SECRET***"), "{toml}");
}

#[test]
fn toml_arrays_of_tables_emit_double_brackets() {
    let value = eval("items = [{ name = \"a\" }, { name = \"b\" }]\n");
    let (toml, diags) = value_to_toml_string(&value).expect("toml");
    assert!(diags.is_empty(), "{diags:?}");
    assert!(toml.contains("[[items]]"), "{toml}");
    let reparsed: toml::Value = toml::from_str(&toml).expect("valid toml");
    assert_eq!(reparsed["items"].as_array().expect("array").len(), 2);
}

#[test]
fn quantity_values_emit_typed_wrappers() {
    // Quantities rarely survive evaluation (bytes normalize to Int), but the
    // mapping is total and now type-preserving: the JSON-style reserved
    // wrapper, so export -> import -> evaluate is a fixed point
    // (LANG-B-018/B-019).
    let qty =
        active_core::Value::Quantity(5.0, active_core::Unit::from_suffix("MiB").expect("unit"));
    let table = active_core::Value::Table([("size".to_string(), qty)].into_iter().collect());
    let (toml, diags) = value_to_toml_string(&table).expect("toml");
    assert!(diags.is_empty(), "{diags:?}");
    assert!(toml.contains("$active.quantity"), "{toml}");
    assert!(toml.contains("unit = \"MiB\""), "{toml}");
    assert!(toml.contains("value = 5.0"), "{toml}");
    // And it comes back as a quantity, not a table or a string.
    let (source, _) = active_core::convert::toml_text_to_active(&toml).expect("import");
    assert!(source.contains("5.0MiB"), "{source}");
}

// ------------------------------------------------------------------
// Reverse: JSON.
// ------------------------------------------------------------------

#[test]
fn json_import_emits_parsing_active() {
    let (source, diags) = json_text_to_active(
        r#"{"server": {"host": "h", "port": 8080}, "flags": [true, false], "ratio": 0.5, "nothing": null}"#,
    )
    .expect("import");
    assert!(diags.is_empty(), "{diags:?}");
    let value = eval(&source);
    let json = value_to_pretty_json(&value);
    assert!(json.contains("\"host\": \"h\""), "{json}\n{source}");
    assert!(json.contains("\"port\": 8080"), "{json}\n{source}");
    assert!(json.contains("true"), "{json}\n{source}");
}

#[test]
fn json_top_level_scalars_wrap_with_w009() {
    for (input, kind) in [("[1, 2]", "array"), ("42", "number"), ("\"s\"", "string")] {
        let (source, diags) = json_text_to_active(input).expect("import");
        assert!(source.starts_with("value = "), "{source:?}");
        assert!(codes(&diags).contains(&"W009"), "{diags:?} for {kind}");
        // The wrapped document parses.
        parse(&source, "convert").expect("must parse");
    }
}

#[test]
fn json_bad_keys_sanitize_with_w007() {
    let (source, diags) = json_text_to_active(r#"{"a-b": 1, "123": 2}"#).expect("import");
    assert!(codes(&diags).contains(&"W007"), "{diags:?}");
    assert!(source.contains("a_b = 1"), "{source:?}");
    assert!(source.contains("_123 = 2"), "{source:?}");
    parse(&source, "convert").expect("must parse");
}

#[test]
fn toml_mixed_arrays_are_hard_errors_with_paths() {
    let value = eval("items = [1, \"x\"]\n");
    let err = value_to_toml_string(&value).expect_err("mixed arrays must fail");
    assert!(err.contains("items"), "{err}");
    // Nulls omit rather than mixing: homogeneous after omission.
    let value = eval("items = [1, null]\nport = 1\n");
    let (toml, diags) = value_to_toml_string(&value).expect("toml");
    assert!(diags.iter().any(|d| d.code == "W006"), "{diags:?}");
    assert!(toml.contains("items = [1]"), "{toml}");
}

#[test]
fn json_huge_integers_note_w010() {
    let big = serde_json::json!({"n": 18446744073709551615u64});
    let (source, diags) = json_value_to_active(&big);
    assert!(codes(&diags).contains(&"W010"), "{diags:?}");
    // Display form with `.0`: parses as Float, never scientific.
    assert!(source.contains("n = 18446744073709552000.0"), "{source:?}");
    parse(&source, "convert").expect("must parse");
}

#[test]
fn json_syntax_errors_are_hard() {
    assert!(json_text_to_active("{bad").is_err());
}

#[test]
fn import_hard_errors_withhold_source_excerpts() {
    // Threat model §3.2/§4: broken imports report location only. A
    // secret sitting in malformed input must not surface in the error.
    let cases = [
        (
            json_text_to_active("{\"token\": \"s3cr3t-j1\"").expect_err("must fail"),
            "s3cr3t-j1",
        ),
        (
            yaml_text_to_active("token: \"s3cr3t-y1\"\n  bad indent: [\n").expect_err("must fail"),
            "s3cr3t-y1",
        ),
        (
            toml_text_to_active("[server\ntoken = \"s3cr3t-t1\"\n").expect_err("must fail"),
            "s3cr3t-t1",
        ),
    ];
    for (err, raw) in cases {
        assert!(!err.contains(raw), "excerpt leaked: {err}");
        assert!(
            err.contains("source excerpt withheld"),
            "withholding marker missing: {err}"
        );
    }
}

// ------------------------------------------------------------------
// Reverse: YAML and TOML.
// ------------------------------------------------------------------

#[test]
fn yaml_import_handles_mappings_sequences_and_scalars() {
    let (source, diags) =
        yaml_text_to_active("server:\n  host: h\n  port: 8080\nflags: [true]\n").expect("import");
    assert!(diags.is_empty(), "{diags:?}");
    let value = eval(&source);
    let json = value_to_pretty_json(&value);
    assert!(json.contains("\"host\": \"h\""), "{json}\n{source}");
}

#[test]
fn yaml_non_string_keys_stringify_with_w007() {
    let (source, diags) = yaml_text_to_active("123: a\ntrue: b\n").expect("import");
    assert!(codes(&diags).contains(&"W007"), "{diags:?}");
    let value = eval(&source);
    let json = value_to_pretty_json(&value);
    assert!(json.contains("\"_123\": \"a\""), "{json}\n{source}");
    // `true` is a reserved spelling: stringified, then suffixed.
    assert!(json.contains("\"true_\": \"b\""), "{json}\n{source}");
}

#[test]
fn yaml_syntax_errors_are_hard() {
    assert!(yaml_text_to_active("[unclosed\n").is_err());
}

#[test]
fn toml_import_maps_tables_arrays_and_scalars() {
    let (source, diags) =
        toml_text_to_active("[server]\nhost = \"h\"\nport = 8080\n").expect("import");
    assert!(diags.is_empty(), "{diags:?}");
    let value = eval(&source);
    let json = value_to_pretty_json(&value);
    assert!(json.contains("\"host\": \"h\""), "{json}\n{source}");
}

#[test]
fn toml_datetimes_stringify_with_w008() {
    let (source, diags) = toml_text_to_active("when = 2026-10-16T10:00:00Z\n").expect("import");
    assert!(codes(&diags).contains(&"W008"), "{diags:?}");
    assert!(source.contains("when = \"2026-10-16"), "{source:?}");
    parse(&source, "convert").expect("must parse");
}

#[test]
fn toml_syntax_errors_are_hard() {
    assert!(toml_text_to_active("[unclosed\n").is_err());
}

#[test]
fn exponent_floats_emit_parseable_plain_decimals() {
    // Bug (found via toml-test spec float-0): `{f:?}` Debug formatting
    // emitted `5e22`, which Active cannot parse (the grammar has no
    // exponents) — violating the importer's always-parses contract.
    // Display emits plain decimals that round-trip; integer-valued
    // floats keep their `.0` so they still lex as Float.
    for (input, want) in [
        ("v = 5e+22\n", "5e+22"),
        ("v = 1e06\n", "1000000.0"),
        ("v = -2E-2\n", "-0.02"),
        ("v = 6.626e-34\n", "6.626e-34"),
        ("v = 300.0\n", "300.0"),
    ] {
        let (source, _) = toml_text_to_active(input).expect("import");
        let value = eval(&source);
        let json = value_to_pretty_json(&value);
        assert!(json.contains(want), "{input} -> {json}\n{source}");
    }
    // Same contract through the JSON importer (expects f64 equality,
    // not string matching).
    let (source, _) = json_text_to_active(r#"{"v": 5e22}"#).expect("import");
    let value = eval(&source);
    match &value {
        active_core::Value::Table(map) => match map.get("v") {
            Some(active_core::Value::Float(f)) => assert_eq!(*f, 5e22),
            other => panic!("expected Float(5e22), got {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}

// ------------------------------------------------------------------
// Round trips and one-way markers.
// ------------------------------------------------------------------

#[test]
fn json_round_trip_is_fixed_point() {
    let input = r#"{"a": 1, "b": "x", "c": true, "d": null, "e": [1, "s"], "f": {"g": 2.5}, "h": {}, "i": []}"#;
    let (source, _) = json_text_to_active(input).expect("import");
    let value = eval(&source);
    let out: serde_json::Value = serde_json::from_str(&value_to_pretty_json(&value)).expect("json");
    let expected: serde_json::Value = serde_json::from_str(input).expect("fixture");
    assert_eq!(out, expected);
}

#[test]
fn secret_markers_import_as_plain_strings() {
    // A redacted export must never resurrect into a live secret.
    let (source, diags) = json_text_to_active(r#"{"token": "***SECRET***"}"#).expect("import");
    assert!(diags.is_empty(), "{diags:?}");
    let value = eval(&source);
    let json = value_to_pretty_json(&value);
    assert!(json.contains("***SECRET***"), "{json}");
    match &value {
        active_core::Value::Table(map) => match map.get("token") {
            Some(active_core::Value::String(_)) => {}
            other => panic!("must stay a plain string: {other:?}"),
        },
        other => panic!("table expected: {other:?}"),
    }
}

// ------------------------------------------------------------------
// Review hardening: secrets in errors, special keys, non-finite
// floats, inline notes.
// ------------------------------------------------------------------

#[test]
fn malformed_inputs_never_echo_secrets() {
    // Parser errors echo the offending line: the secret must not
    // survive into the hard error string on any format.
    for (name, result) in [
        (
            "toml",
            toml_text_to_active("password = \"s3cr3t-import-err\"\n[unclosed\n"),
        ),
        (
            "yaml",
            yaml_text_to_active("password: \"s3cr3t-import-err\"\n: bad: [\n"),
        ),
        (
            "json",
            json_text_to_active("{\"password\": \"s3cr3t-import-err\""),
        ),
    ] {
        let err = result.expect_err("{name} must fail hard");
        assert!(!err.contains("s3cr3t-import-err"), "{name}: {err}");
    }
}

#[test]
fn parser_special_keys_rename_only_where_meaning_changes() {
    // A `schema` object would fail as E020; a `depends_on` array
    // would vanish as metadata. Both rename with notes.
    let (source, diags) =
        json_text_to_active(r#"{"schema": {"port": 1}, "depends_on": ["a"]}"#).expect("import");
    assert!(codes(&diags).contains(&"W007"), "{diags:?}");
    assert!(source.contains("schema_ {"), "{source:?}");
    assert!(source.contains("depends_on_ = "), "{source:?}");
    let value = eval(&source);
    let json = value_to_pretty_json(&value);
    assert!(json.contains("\"schema_\""), "{json}\n{source}");
    assert!(json.contains("\"depends_on_\""), "{json}\n{source}");
    // Every other shape under contextual names stays untouched:
    // scalars, blocks, and non-array depends_on parse as data.
    let (source, diags) =
        json_text_to_active(r#"{"include": 1, "profile": {"a": 1}, "depends_on": 1, "as": 2}"#)
            .expect("import");
    assert!(diags.is_empty(), "{diags:?}");
    assert!(source.contains("include = 1"), "{source:?}");
    assert!(source.contains("profile {"), "{source:?}");
    assert!(source.contains("depends_on = 1"), "{source:?}");
    assert!(source.contains("as = 2"), "{source:?}");
    eval(&source);
}

#[test]
fn non_finite_floats_convert_to_null_with_w010() {
    let (source, diags) = yaml_text_to_active("x: .nan\ny: .inf\n").expect("import");
    assert!(codes(&diags).contains(&"W010"), "{diags:?}");
    assert!(source.contains("x = null"), "{source:?}");
    let (source, diags) = toml_text_to_active("x = nan\n").expect("import");
    assert!(codes(&diags).contains(&"W010"), "{diags:?}");
    assert!(source.contains("x = null"), "{source:?}");
    parse(&source, "convert").expect("must parse");
}

#[test]
fn inline_objects_report_key_notes() {
    let (source, diags) = json_text_to_active(r#"{"items": [{"a-b": 1}]}"#).expect("import");
    assert!(codes(&diags).contains(&"W007"), "{diags:?}");
    assert!(source.contains("a_b = 1"), "{source:?}");
    parse(&source, "convert").expect("must parse");
}

// ------------------------------------------------------------------
// JSON Schema import (L-021, spec/converters.md §4).
// ------------------------------------------------------------------

const SERVICE_SCHEMA: &str = r##"{
  "title": "Service config",
  "type": "object",
  "properties": {
    "host": { "type": "string" },
    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
    "timeout": { "type": "string", "pattern": "^[0-9]+(ms|s|m)$" },
    "mode": { "type": "string", "enum": ["dev", "prod"], "default": "dev" },
    "ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
    "debug": { "type": "boolean" },
    "nested": {
      "type": "object",
      "properties": { "x": { "type": "integer" } },
      "required": ["x"],
      "additionalProperties": false
    },
    "tags": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
    "weird-key": { "type": "integer" },
    "anything": {},
    "combo": { "allOf": [{ "type": "string" }] },
    "refed": { "$ref": "#/$defs/x" },
    "count": { "type": "integer", "multipleOf": 5 },
    "when": { "type": "string", "const": "now" }
  },
  "required": ["host", "port"],
  "additionalProperties": false
}"##;

#[test]
fn jsonschema_maps_types_ranges_and_closed_tables() {
    let (source, diags) = jsonschema_to_active(SERVICE_SCHEMA).expect("import");
    for fragment in [
        "host = String",
        "port = Int(min = 1, max = 65535)",
        "ratio = Float(min = 0, max = 1)",
        "debug = Bool",
        "nested = Table { x = Int, closed = true }",
        "tags = Array<String>",
        "weird_key = Int",
        "anything = Any",
        "combo = Any",
        "refed = Any",
        "count = Int",
        "when = String",
        "closed = true",
    ] {
        assert!(
            source.contains(fragment),
            "{fragment} missing in:\n{source}"
        );
    }
    // Unmappable constructs are loud W012, key renames stay W007.
    assert!(codes(&diags).contains(&"W012"), "{diags:?}");
    assert!(codes(&diags).contains(&"W007"), "{diags:?}");
    // The emitted source is itself valid Active: it parses, and evaluating
    // the bare schema yields only T004 missing-value diagnostics (values
    // absent by construction), never malformed-schema E-codes.
    let module = parse(&source, "convert").expect("must parse");
    match Engine::new().evaluate(&module) {
        Ok((_, diags)) => assert!(
            // T004: values absent by construction. W005: a resilient fill of
            // a default the importer now preserves (Enum defaults included,
            // LANG-B-030). Anything else is a malformed schema.
            diags.iter().all(|d| d.code == "T004" || d.code == "W005"),
            "only missing-value T004s and default fills allowed: {diags:?}"
        ),
        Err(e) => panic!("bare schema must not hard-fail: {}", e.code()),
    }
}

#[test]
fn jsonschema_pattern_keeps_regex_anchors_byte_identical() {
    // L-021 probe find: blanket `\$` escaping corrupted `^[0-9]+$` into
    // `^[0-9]+\$` (literal dollar instead of end anchor). Bare `$` is
    // already literal in Active strings; only `${` needs the escape.
    let (source, _) = jsonschema_to_active(
        r#"{"type": "object", "properties": {"t": {"type": "string", "pattern": "^[0-9]+$"}}}"#,
    )
    .expect("import");
    assert!(source.contains(r#"pattern = "^[0-9]+$""#), "{source}");
    assert!(!source.contains(r"\$"), "{source}");
}

#[test]
fn jsonschema_imported_schema_constrains_values() {
    // Round-trip proof: the imported schema accepts good values and
    // refuses bad ones with schema codes.
    let (source, _) = jsonschema_to_active(SERVICE_SCHEMA).expect("import");
    let good = format!(
        "{source}\nhost = \"h\"\nport = 1\nmode = \"dev\"\nratio = 0.5\ndebug = false\nnested = {{ x = 1 }}\ntags = [\"a\"]\nweird_key = 2\nanything = 1\ncombo = \"s\"\nrefed = 1\ncount = 10\nwhen = \"w\"\ntimeout = \"30s\"\n"
    );
    let module = parse(&good, "convert").expect("good doc parses");
    let (_, diags) = Engine::new().evaluate(&module).expect("good doc evaluates");
    assert!(diags.is_empty(), "{diags:?}");
    let bad = format!("{source}\nhost = \"h\"\nport = 0\n");
    let module = parse(&bad, "convert").expect("bad doc parses");
    match Engine::new().evaluate(&module) {
        Ok((_, diags)) => assert!(
            codes(&diags).iter().any(|c| c.starts_with('T')),
            "bad doc must carry schema codes: {diags:?}"
        ),
        Err(e) => assert!(
            e.code().starts_with('T'),
            "bad doc must fail with schema code: {}",
            e.code()
        ),
    }
}

#[test]
fn a_non_finite_quantity_is_tagged_not_null() {
    // SOLID-095: serde maps inf/-inf/NaN to null, which would be
    // indistinguishable from a real null. The wire carries the same tag a
    // non-finite float uses.
    use active_core::types::Unit;
    for (value, tag) in [
        (f64::INFINITY, "inf"),
        (f64::NEG_INFINITY, "-inf"),
        (f64::NAN, "nan"),
    ] {
        let quantity = active_core::Value::Quantity(value, Unit::Seconds);
        let json = active_core::convert::value_to_json(&quantity);
        assert_eq!(
            json["$active.quantity"]["value"]["$active.float"], tag,
            "{json}"
        );
        assert!(
            !json["$active.quantity"]["value"].is_null(),
            "a non-finite quantity must never serialise as null: {json}"
        );
    }
    let finite = active_core::Value::Quantity(1.5, Unit::Seconds);
    let json = active_core::convert::value_to_json(&finite);
    assert_eq!(json["$active.quantity"]["value"], 1.5, "{json}");
    let null = active_core::convert::value_to_json(&active_core::Value::Null);
    assert!(null.is_null(), "{null}");
}

#[test]
fn jsonschema_boolean_and_garbage_shapes() {
    let (open, _) = jsonschema_to_active("true").expect("true imports");
    assert!(open.contains("schema = {}"), "{open}");
    // `false` accepts nothing; Active has no empty type, so the import
    // refuses rather than widening to Any (SOLID-021).
    let error = jsonschema_to_active("false").expect_err("false is refused");
    assert!(error.contains("rejects every value"), "{error}");
    assert!(jsonschema_to_active("{oops").is_err(), "garbage must fail");
}

#[test]
fn jsonschema_false_nested_in_a_property_is_refused() {
    let src = r#"{"type":"object","properties":{"v":false}}"#;
    let error = jsonschema_to_active(src).expect_err("nested false is refused");
    assert!(error.contains("'v'"), "{error}");
    assert!(error.contains("rejects every value"), "{error}");
}

#[test]
fn jsonschema_type_arrays_become_unions() {
    let src = r#"{"type":"object","properties":{"v":{"type":["string","null"]}}}"#;
    let (out, diags) = jsonschema_to_active(src).expect("type array imports");
    assert!(out.contains("OneOf(String, Null)"), "{out}");
    // Only the documented optional-property note may appear; the type
    // array itself must not be skipped or widened.
    assert!(
        diags
            .iter()
            .all(|d| d.code == "W012" && d.message.contains("optional property")),
        "{diags:?}"
    );
    parse(&out, "union").expect("generated source parses");
    let engine = Engine::new();
    for good in ["v = \"x\"\n", "v = null\n"] {
        let doc = parse(&format!("{out}\n{good}"), "union-doc").expect("parse");
        let (_value, diags) = engine.evaluate(&doc).expect("evaluate");
        assert!(!diags.iter().any(|d| d.code == "T002"), "{good}: {diags:?}");
    }
    let bad = parse(&format!("{out}\nv = 1\n"), "union-bad").expect("parse");
    let (_value, diags) = engine.evaluate(&bad).expect("evaluate");
    assert!(diags.iter().any(|d| d.code == "T002"), "{diags:?}");
}

#[test]
fn jsonschema_composite_defaults_warn_they_were_dropped() {
    // SOLID-090: Table and Array type nodes have no default argument in
    // Active, so a composite default cannot be carried. It must be
    // reported, not silently dropped while the optional-property warning
    // is suppressed because a default "existed".
    let src = r#"{"type":"object","properties":{
        "o":{"type":"object","properties":{"x":{"type":"string"}},"default":{"x":"y"}},
        "a":{"type":"array","items":{"type":"string"},"default":["x"]},
        "s":{"type":"string","default":"ok"}
    }}"#;
    let (out, diags) = jsonschema_to_active(src).expect("imports");
    assert!(out.contains("s = String(default = \"ok\")"), "{out}");
    for child in ["o", "a"] {
        assert!(
            diags.iter().any(|d| d.code == "W012"
                && d.message.contains(&format!("'{child}'"))
                && d.message.contains("default was dropped")),
            "missing dropped-default note for {child}: {diags:?}\n{out}"
        );
        assert!(
            out.contains(&format!("{child} = ")),
            "missing {child}: {out}"
        );
    }
    assert!(
        !diags
            .iter()
            .any(|d| d.message.contains("'s'") && d.message.contains("dropped")),
        "a scalar default is emitted, not dropped: {diags:?}"
    );
    parse(&out, "defaults").expect("generated source parses");
}

#[test]
fn jsonschema_single_member_type_array_is_the_member() {
    let src = r#"{"type":"object","properties":{"v":{"type":["string"]}}}"#;
    let (out, _) = jsonschema_to_active(src).expect("single member imports");
    assert!(out.contains("v = String"), "{out}");
    assert!(!out.contains("OneOf"), "{out}");
}

#[test]
fn jsonschema_type_array_skips_an_unknown_member_loudly() {
    let src = r#"{"type":"object","properties":{"v":{"type":["string","widget"]}}}"#;
    let (out, diags) = jsonschema_to_active(src).expect("array imports");
    assert!(out.contains("v = String"), "{out}");
    assert!(codes(&diags).contains(&"W012"), "{diags:?}");
    assert!(
        diags.iter().any(|d| d.message.contains("widget")),
        "{diags:?}"
    );
}

#[test]
fn jsonschema_empty_or_malformed_type_is_refused() {
    for src in [r#"{"type":[]}"#, r#"{"type":42}"#, r#"{"type":{"a":1}}"#] {
        let error = jsonschema_to_active(src).expect_err("must refuse");
        assert!(!error.is_empty(), "{src}: {error}");
    }
}

#[test]
fn jsonschema_true_property_is_any() {
    let src = r#"{"type":"object","properties":{"v":true}}"#;
    let (out, _) = jsonschema_to_active(src).expect("true property imports");
    assert!(out.contains("v = Any"), "{out}");
}
