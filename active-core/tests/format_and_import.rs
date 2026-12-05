//! Import round-trip and format-validator boundaries (LANG-B-007, B-013).

use active_core::{parse, Engine};

fn format_ok(kind: &str, value: &str) -> bool {
    let src = format!("schema = {{ v = String(format = \"{kind}\") }}\nv = \"{value}\"\n");
    let module = parse(&src, "fmt").expect("parse");
    let (_v, diags) = Engine::new().evaluate(&module).expect("evaluate");
    !diags.iter().any(|d| d.code == "T003")
}

#[test]
fn email_accepts_single_label_domains_and_short_labels() {
    for v in ["user@localhost", "a@b.c", "first.last@example.com"] {
        assert!(format_ok("email", v), "{v} must be a valid email");
    }
    for v in ["no-at-sign", "@example.com", "user@", "user@@x"] {
        assert!(!format_ok("email", v), "{v} must be rejected");
    }
}

#[test]
fn uri_accepts_any_scheme_form() {
    for v in [
        "https://example.com/x",
        "mailto:a@b.co",
        "urn:isbn:1234567890",
        "file:/tmp/x",
    ] {
        assert!(format_ok("uri", v), "{v} must be a valid uri");
    }
    for v in ["://missing-scheme", "1nvalid:scheme", "no-colon"] {
        assert!(!format_ok("uri", v), "{v} must be rejected");
    }
}

#[test]
fn i64_min_round_trips_through_import() {
    // The importer must emit source the language can parse: the plain
    // digits are E023 because the literal does not fit i64.
    let doc = serde_json::json!({ "a": i64::MIN, "b": i64::MAX });
    let (text, _notes) = active_core::convert::import::json_value_to_active(&doc);
    assert!(text.contains("-9223372036854775807 - 1"), "{text}");
    let module = parse(&text, "roundtrip").expect("imported source must parse");
    let (value, _diags) = Engine::new().evaluate(&module).expect("evaluate");
    let json: serde_json::Value =
        serde_json::from_str(&active_core::convert::value_to_pretty_json(&value)).expect("json");
    assert_eq!(json["a"], i64::MIN, "{json}");
    assert_eq!(json["b"], i64::MAX, "{json}");
}

#[test]
fn sanitized_key_collisions_keep_every_value() {
    // `café` and `caf_` both sanitize to `caf_`; the importer must not
    // drop one value. The second is suffixed and announced (LANG-B-008).
    let doc = serde_json::json!({ "café": 1, "caf_": 2 });
    let (text, notes) = active_core::convert::import::json_value_to_active(&doc);
    assert_eq!(text.matches("caf_").count(), 2, "{text}");
    assert!(text.contains("caf__2 = 2"), "{text}");
    assert!(
        notes
            .iter()
            .any(|d| d.code == "W007" && d.message.contains("collided")),
        "{notes:?}"
    );
    // Both values survive the round trip.
    let module = parse(&text, "collision").expect("parse");
    let (value, _d) = Engine::new().evaluate(&module).expect("evaluate");
    let json: serde_json::Value =
        serde_json::from_str(&active_core::convert::value_to_pretty_json(&value)).expect("json");
    assert_eq!(json["caf_"], 1, "{json}");
    assert_eq!(json["caf__2"], 2, "{json}");
}

#[test]
fn schema_field_collisions_are_disambiguated() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": { "café": {"type": "string"}, "caf_": {"type": "string"} }
    });
    let (text, notes) =
        active_core::convert::import::jsonschema_to_active(&schema.to_string()).expect("import");
    assert!(text.contains("caf__2"), "{text}");
    assert!(
        notes
            .iter()
            .any(|d| d.code == "W007" && d.message.contains("collided")),
        "{notes:?}"
    );
}

#[test]
fn a_schema_property_collides_with_schema_after_the_rename() {
    // SOLID-104: `schema` (a table) is renamed; a property already named
    // `schema_` keeps its name, and the renamed one is suffixed.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "schema": {"type": "object", "properties": {"a": {"type": "string"}}},
            "schema_": {"type": "string"}
        }
    });
    let (text, _notes) =
        active_core::convert::import::jsonschema_to_active(&schema.to_string()).expect("import");
    assert!(text.contains("schema__1"), "{text}");
    let module = parse(&text, "schema-collision").expect("imported source parses");
    let schema_id = module.schema.expect("schema");
    let active_core::ir::Node::SchemaTable { fields, .. } =
        module.get(schema_id).expect("schema table")
    else {
        panic!("root is a schema table")
    };
    assert!(fields.contains_key("schema_"), "{text}");
    assert!(
        fields.keys().any(|name| name.starts_with("schema__")),
        "{text}"
    );
}

#[test]
fn yaml_numeric_and_string_keys_with_the_same_text_both_survive() {
    // SOLID-105: numeric 1 and string "1" stringify to `1`; the second
    // must be suffixed, not overwrite the first.
    let (text, notes) =
        active_core::convert::import::yaml_text_to_active("1: a\n\"1\": b\n").expect("import");
    assert!(
        notes
            .iter()
            .any(|d| d.code == "W007" && d.message.contains("collided")),
        "{notes:?}"
    );
    let module = parse(&text, "yaml-collision").expect("parse");
    let (value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    let json: serde_json::Value =
        serde_json::from_str(&active_core::convert::value_to_pretty_json(&value)).expect("json");
    // Both keys survive; the identifier rule prefixes the digit-led names.
    assert_eq!(json["_1"], "a", "{json}");
    assert_eq!(json["_1_2"], "b", "{json}");
}

#[test]
fn duplicate_keys_follow_one_documented_policy_per_format() {
    // YAML rejects duplicates (the YAML spec makes them an error) and the
    // message names the JSON difference; JSON keeps the last value because
    // its document model cannot see duplicates (LANG-B-012).
    let err = active_core::convert::import::yaml_text_to_active("a: 1\na: 2\n")
        .expect_err("YAML duplicates must fail");
    assert!(err.contains("duplicate mapping keys"), "{err}");
    assert!(err.contains("JSON import keeps the last value"), "{err}");

    let (text, _notes) =
        active_core::convert::import::json_text_to_active("{\"a\": 1, \"a\": 2}").expect("json");
    assert_eq!(text.trim(), "a = 2", "{text}");
}

#[test]
fn quantities_round_trip_through_the_json_wrapper() {
    // LANG-B-019: `{"%": n}` was table-shaped and `%` is not an
    // identifier, so the unit was mangled on import. The reserved wrapper
    // is a fixed point for every quantity kind.
    for src in [
        "p = 25%\n",
        "r = 100req/s\n",
        "t = 500tok/s\n",
        "f = 2kHz\n",
        "pr = 2Pa\n",
    ] {
        let module = parse(src, "qty").expect("parse");
        let (value, _d) = Engine::new().evaluate(&module).expect("evaluate");
        let json = active_core::convert::value_to_pretty_json(&value);
        let (imported, _notes) =
            active_core::convert::import::json_text_to_active(&json).expect("import");
        let back = parse(&imported, "qty-back").expect("imported source parses");
        let (value2, _d2) = Engine::new().evaluate(&back).expect("evaluate");
        let json2 = active_core::convert::value_to_pretty_json(&value2);
        assert_eq!(json, json2, "round trip for {src:?}");
    }
}

#[test]
fn extreme_floats_round_trip_exactly_through_import() {
    // LANG-B-028: exponent-free output for a subnormal is necessarily ~320
    // digits (Active has no exponent notation). What matters is exactness:
    // the emitted literal must parse back to the identical f64.
    let doc = serde_json::json!({
        "c": f64::from_bits(1),            // 5e-324, the smallest subnormal
        "big": f64::MAX,
    });
    let (text, _notes) = active_core::convert::import::json_value_to_active(&doc);
    let module = parse(&text, "floats").expect("imported source parses");
    let (value, _d) = Engine::new().evaluate(&module).expect("evaluate");
    let out: serde_json::Value =
        serde_json::from_str(&active_core::convert::value_to_pretty_json(&value)).expect("json");
    assert_eq!(
        out["c"].as_f64().unwrap().to_bits(),
        f64::from_bits(1).to_bits()
    );
    assert_eq!(out["big"].as_f64().unwrap().to_bits(), f64::MAX.to_bits());
}

#[test]
fn ordinary_floats_import_compactly() {
    let doc = serde_json::json!({ "x": 1.5, "y": 0.25, "z": -3.75 });
    let (text, _n) = active_core::convert::import::json_value_to_active(&doc);
    assert!(text.contains("1.5"), "{text}");
    assert!(
        !text.contains("0000"),
        "no zero padding for ordinary values: {text}"
    );
}

fn quantity_doc(unit: &str) -> serde_json::Value {
    serde_json::json!({
        "ok": 1,
        "q": {"$active.quantity": {"unit": unit, "value": 1.0}}
    })
}

fn quantity_unit(json: &serde_json::Value) -> Option<String> {
    json.pointer("/q/$active.quantity/unit")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

#[test]
fn import_refuses_a_quantity_unit_outside_the_admitted_table() {
    // SOLID-020: the unit is untrusted text concatenated into source.
    for unit in [
        "s\nb = 1",
        "s\rb = 1",
        "s b",
        "s;b",
        "s = 1",
        "",
        "s junk",
        "Pа", // Cyrillic `а`, not ASCII `a`
        "Pa\u{200b}",
    ] {
        let (source, notes) =
            active_core::convert::import::json_value_to_active(&quantity_doc(unit));
        assert!(
            notes
                .iter()
                .any(|d| d.code == "E054" && d.severity == active_core::Severity::Error),
            "{unit:?}: {notes:?}"
        );
        assert!(!source.contains("b = 1"), "{unit:?}: {source}");
        assert!(
            !source.contains("q ="),
            "{unit:?}: the refused key must not emit: {source}"
        );
        parse(&source, "import-refused").expect("the remaining source parses");
    }
}

#[test]
fn a_nested_invalid_unit_becomes_null_without_injection() {
    let doc = serde_json::json!({
        "ok": 1,
        "arr": [{"$active.quantity": {"unit": "s\nb = 1", "value": 1.0}}]
    });
    let (source, notes) = active_core::convert::import::json_value_to_active(&doc);
    assert!(!source.contains("b = 1"), "{source}");
    assert!(source.contains("arr = [null]"), "{source}");
    assert!(notes.iter().any(|d| d.code == "E054"), "{notes:?}");
    parse(&source, "import-nested").expect("source parses");
}

#[test]
fn every_admitted_unit_imports_with_its_canonical_suffix() {
    for &suffix in active_core::types::ADMITTED_UNIT_SUFFIXES {
        let unit = active_core::types::unit_from_admitted(suffix)
            .unwrap_or_else(|| panic!("admitted suffix {suffix:?} must parse"));
        let canonical = unit.suffix();
        let (source, notes) =
            active_core::convert::import::json_value_to_active(&quantity_doc(suffix));
        assert!(
            notes.iter().all(|d| d.code != "E054"),
            "{suffix:?}: {notes:?}"
        );
        assert!(source.contains(&canonical), "{suffix:?} -> {source}");
        let module = parse(&source, "unit-roundtrip").expect("parse");
        let (value, diags) = Engine::new().evaluate(&module).expect("evaluate");
        assert!(diags.is_empty(), "{suffix:?}: {diags:?}");
        let json: serde_json::Value =
            serde_json::from_str(&active_core::convert::value_to_pretty_json(&value))
                .expect("json");
        // Time units evaluate to a duration (`$active.duration`) and byte
        // units to an integer; both are the documented lossy-but-valid
        // export. Every other unit stays a quantity with the canonical
        // suffix.
        let time = matches!(
            unit,
            active_core::types::Unit::Nanoseconds
                | active_core::types::Unit::Microseconds
                | active_core::types::Unit::Milliseconds
                | active_core::types::Unit::Seconds
                | active_core::types::Unit::Minutes
                | active_core::types::Unit::Hours
                | active_core::types::Unit::Days
                | active_core::types::Unit::Weeks
        );
        let bytes = matches!(
            unit,
            active_core::types::Unit::Bytes
                | active_core::types::Unit::Kibibytes
                | active_core::types::Unit::Mebibytes
                | active_core::types::Unit::Gibibytes
                | active_core::types::Unit::Tebibytes
                | active_core::types::Unit::Pebibytes
                | active_core::types::Unit::Exbibytes
                | active_core::types::Unit::Kilobytes
                | active_core::types::Unit::Megabytes
                | active_core::types::Unit::Gigabytes
                | active_core::types::Unit::Terabytes
        );
        if time {
            assert!(
                json.pointer("/q/$active.duration").is_some(),
                "{suffix:?}: {json}"
            );
        } else if bytes {
            assert!(json["q"].is_number(), "{suffix:?}: {json}");
        } else {
            assert_eq!(
                quantity_unit(&json).as_deref(),
                Some(canonical.as_str()),
                "{suffix:?}: {json}"
            );
        }
    }
}

#[test]
fn a_unitless_value_imports_unchanged() {
    let doc = serde_json::json!({"ok": 1, "q": 5});
    let (source, notes) = active_core::convert::import::json_value_to_active(&doc);
    assert_eq!(source.trim(), "ok = 1\nq = 5");
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn the_text_importer_reports_e054_for_a_newline_unit() {
    let text = r#"{"ok":1,"q":{"$active.quantity":{"unit":"s\nb = 1","value":1.0}}}"#;
    let (source, notes) = active_core::convert::json_text_to_active(text).expect("json parses");
    assert!(!source.contains("b = 1"), "{source}");
    assert!(
        notes
            .iter()
            .any(|d| d.code == "E054" && d.severity == active_core::Severity::Error),
        "{notes:?}"
    );
}
