//! L-P43 row types: the schema merge, validation and value-unification
//! layers agree on open/closed tables (spec/row-types.md §6.4/§6.5).
//!
//! T-E5 uses the core APIs directly (`parse_file`, `Engine::hermetic`,
//! `evaluate`) per the T-E5 CORE APIS ruling; no shell-out to the CLI.

use std::path::{Path, PathBuf};

use active_core::convert::value_to_json;
use active_core::{parse_file, Diagnostic, Engine, EvalError, Module, ParseOptions, Value};

fn cases_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance/cases")
}

fn fixture(id: &str) -> PathBuf {
    cases_dir().join(format!("{id}.active"))
}

fn parse_fixture(id: &str) -> Module {
    parse_file(&fixture(id), ParseOptions::default())
        .unwrap_or_else(|diagnostics| panic!("{id} parse: {diagnostics:?}"))
}

fn code_set(diagnostics: &[Diagnostic]) -> Vec<String> {
    let mut codes: Vec<String> = diagnostics.iter().map(|d| d.code.clone()).collect();
    codes.sort();
    codes.dedup();
    codes
}

fn json(value: &Value) -> serde_json::Value {
    value_to_json(value)
}

/// Resilient evaluation: value plus the diagnostic code set.
fn resilient(module: &Module) -> (serde_json::Value, Vec<String>) {
    let engine = Engine::hermetic();
    let (value, diagnostics) = engine
        .evaluate(module)
        .unwrap_or_else(|error| panic!("resilient evaluation: {error}"));
    (json(&value), code_set(&diagnostics))
}

/// Strict evaluation: `Ok` value/codes or the `Err` code set.
fn strict(module: &Module) -> Result<(serde_json::Value, Vec<String>), Vec<String>> {
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    match engine.evaluate(module) {
        Ok((value, diagnostics)) => Ok((json(&value), code_set(&diagnostics))),
        Err(error) => {
            let mut codes = vec![error.code().to_string()];
            if let EvalError::ValidationFailed { diagnostics } = &error {
                codes.extend(diagnostics.iter().map(|diagnostic| diagnostic.code.clone()));
            }
            codes.sort();
            codes.dedup();
            Err(codes)
        }
    }
}

#[test]
fn row_merge_two_open_tables_unifies_remainders() {
    let module = parse_fixture("0133-row-merge-two-open");
    let (value, resilient_codes) = resilient(&module);
    assert_eq!(value, serde_json::json!({"t": {"a": 1, "b": 2, "c": 3}}));
    assert!(resilient_codes.is_empty(), "{resilient_codes:?}");
    let (strict_value, strict_codes) = strict(&module).expect("0133 is accepted");
    assert_eq!(strict_value, value);
    assert!(strict_codes.is_empty(), "{strict_codes:?}");
}

#[test]
fn row_close_table_forbids_extension() {
    let module = parse_fixture("0134-row-close-forbids-extension");
    let (value, resilient_codes) = resilient(&module);
    assert_eq!(value, serde_json::json!({"t": {"a": 1, "b": 2}}));
    assert_eq!(resilient_codes, vec!["T005"]);
    assert_eq!(strict(&module).expect_err("0134 is refused"), vec!["T005"]);
}

#[test]
fn row_merge_open_with_closed_flag_follows_winner() {
    // Open include + closed local stays closed (T005 on the extra key).
    let closed_local = parse_fixture("0135-row-open-include-closed-local");
    let (value, resilient_codes) = resilient(&closed_local);
    assert_eq!(value, serde_json::json!({"t": {"a": 1, "b": 2}}));
    assert_eq!(resilient_codes, vec!["T005"]);
    assert_eq!(
        strict(&closed_local).expect_err("0135 is refused"),
        vec!["T005"]
    );

    // Closed include + open local stays open (the extra key is allowed).
    let open_local = parse_fixture("0136-row-closed-include-open-local");
    let (value, resilient_codes) = resilient(&open_local);
    assert_eq!(value, serde_json::json!({"t": {"a": 1, "b": 2}}));
    assert!(resilient_codes.is_empty(), "{resilient_codes:?}");
    let (strict_value, strict_codes) = strict(&open_local).expect("0136 is accepted");
    assert_eq!(strict_value, value);
    assert!(strict_codes.is_empty(), "{strict_codes:?}");
}

#[test]
fn row_key_collision_equal_priority_is_e046() {
    let module = parse_fixture("0137-row-key-collision-equal-priority");
    let (value, resilient_codes) = resilient(&module);
    assert_eq!(value, serde_json::json!({"k": 1}));
    assert_eq!(resilient_codes, vec!["E046"]);
    assert_eq!(strict(&module).expect_err("0137 is refused"), vec!["E046"]);
}

#[test]
fn row_check_agrees_with_unification() {
    let dir = std::env::temp_dir().join(format!("active-row-types-{}", std::process::id()));
    let write = |name: &str, text: &str| {
        std::fs::write(dir.join(name), text).expect("corpus fixture");
    };
    std::fs::create_dir_all(&dir).expect("corpus dir");
    write(
        "a-lib-a.active",
        "schema = { t = Table { a = Int } }\nt = { a = 1 }\n",
    );
    write(
        "a-lib-b.active",
        "schema = { t = Table { b = Int } }\nt = { b = 2 }\n",
    );
    write(
        "a-main.active",
        "include \"a-lib-a.active\"\ninclude \"a-lib-b.active\"\n",
    );
    write(
        "b-lib-a.active",
        "schema = { t = Table { a = Int } }\nt = { a = 1 }\n",
    );
    write(
        "b-lib-b.active",
        "schema = { t = Table { a = Int } }\nt = { a = 1 }\n",
    );
    write(
        "b-main.active",
        "include \"b-lib-a.active\"\ninclude \"b-lib-b.active\"\n",
    );
    write(
        "c-lib-a.active",
        "schema = { t = Table { a = Int } }\nt = { a = 1 }\n",
    );
    write(
        "c-lib-b.active",
        "schema = { t = Table { a = Int } }\nt = { a = 2 }\n",
    );
    write(
        "c-main.active",
        "include \"c-lib-a.active\"\ninclude \"c-lib-b.active\"\n",
    );
    write(
        "d-lib.active",
        "schema = { t = Table { a = Int } }\nt = { a = 1 }\n",
    );
    write("d-main.active", "include \"d-lib.active\"\nt = { a = 2 }\n");
    write(
        "e-main.active",
        "schema = { t = Table { a = Int, closed = true } }\nt = { a = 1, b = 2 }\n",
    );
    write(
        "f-lib-a.active",
        "schema = { t = Table { a = Int, closed = true } }\nt = { a = 1, b = 2 }\n",
    );
    write("f-lib-b.active", "t = { a = 1, b = 3 }\n");
    write(
        "f-main.active",
        "include \"f-lib-a.active\"\ninclude \"f-lib-b.active\"\n",
    );

    let probe = |name: &str| {
        let path = dir.join(name);
        let module = parse_file(&path, ParseOptions::default())
            .unwrap_or_else(|diagnostics| panic!("{name} parse: {diagnostics:?}"));
        (resilient(&module), strict(&module))
    };

    let ((a_value, a_codes), a_strict) = probe("a-main.active");
    let (a_strict_value, a_strict_codes) = a_strict.expect("A is accepted");
    assert_eq!(a_value, serde_json::json!({"t": {"a": 1, "b": 2}}));
    assert!(a_codes.is_empty(), "{a_codes:?}");
    assert_eq!(a_strict_value, a_value);
    assert!(a_strict_codes.is_empty(), "{a_strict_codes:?}");
    let ((b_value, b_codes), b_strict) = probe("b-main.active");
    let (b_strict_value, b_strict_codes) = b_strict.expect("B is accepted");
    assert_eq!(b_value, serde_json::json!({"t": {"a": 1}}));
    assert!(b_codes.is_empty(), "{b_codes:?}");
    assert_eq!(b_strict_value, b_value);
    assert!(b_strict_codes.is_empty(), "{b_strict_codes:?}");

    let (c_value, c_resilient) = probe("c-main.active").0;
    assert_eq!(c_value, serde_json::json!({"t": {"a": 1}}));
    assert_eq!(c_resilient, vec!["E046"]);
    assert_eq!(
        probe("c-main.active").1.expect_err("C is refused"),
        vec!["E046"]
    );

    let ((d_value, d_codes), d_strict) = probe("d-main.active");
    let (d_strict_value, d_strict_codes) = d_strict.expect("D is accepted");
    assert_eq!(d_value, serde_json::json!({"t": {"a": 2}}));
    assert!(d_codes.is_empty(), "{d_codes:?}");
    assert_eq!(d_strict_value, d_value);
    assert!(d_strict_codes.is_empty(), "{d_strict_codes:?}");

    let (e_value, e_resilient) = probe("e-main.active").0;
    assert_eq!(e_value, serde_json::json!({"t": {"a": 1, "b": 2}}));
    assert_eq!(e_resilient, vec!["T005"]);
    assert_eq!(
        probe("e-main.active").1.expect_err("E is refused"),
        vec!["T005"]
    );

    let (f_value, f_resilient) = probe("f-main.active").0;
    assert_eq!(f_value, serde_json::json!({"t": {"a": 1, "b": 2}}));
    assert_eq!(f_resilient, vec!["E046", "T005"]);
    // L-P22 extension: fifteen contract fixtures with declared
    // (contract_verdict, unify_verdict) pairs. Unification stays clean
    // because A and B agree on every supplied key; the contract can still
    // reject. Each layer is observed independently.
    let fixtures: [(&str, &str, &str, &str, &str); 15] = [
        (
            "f1",
            "contract = Table { a = Int }",
            "a = 1",
            "accept",
            "clean",
        ),
        (
            "f2",
            "contract = Table { a = Int }",
            "a = 1\nb = 2",
            "accept",
            "clean",
        ),
        (
            "f3",
            "contract = Table { a = Int }",
            "",
            "reject-T011",
            "clean",
        ),
        (
            "f4",
            "contract = Table { a = Int }",
            "a = \"x\"",
            "reject-T011",
            "clean",
        ),
        (
            "f5",
            "t = Table { contract = Table { a = Int } }",
            "t = { a = 1 }",
            "accept",
            "clean",
        ),
        (
            "f6",
            "t = Table { contract = Table { a = Int } }",
            "t = {}",
            "reject-T011",
            "clean",
        ),
        (
            "f7",
            "t = Table { contract = Table { inner = Table { a = Int, closed = true } } }",
            "t = { inner = { a = 1, b = 2 } }",
            "reject-T005",
            "clean",
        ),
        (
            "f8",
            "xs = Array<Table { contract = Table { a = Int } }>",
            "xs = [{ a = 1 }]",
            "accept",
            "clean",
        ),
        (
            "f9",
            "xs = Array<Table { contract = Table { a = Int } }>",
            "xs = [1]",
            "reject-T011",
            "clean",
        ),
        (
            "f10",
            "contract = Table { f = OneOf(Int, String) }",
            "f = 1",
            "accept",
            "clean",
        ),
        (
            "f11",
            "contract = Table { f = OneOf(Int, String) }",
            "f = true",
            "reject-T011",
            "clean",
        ),
        (
            "f12",
            "contract = Table { f = Enum(\"red\", \"green\") }",
            "f = \"red\"",
            "accept",
            "clean",
        ),
        (
            "f13",
            "contract = Table { f = Enum(\"red\", \"green\") }",
            "f = \"blue\"",
            "reject-T011",
            "clean",
        ),
        (
            "f14",
            "contract = Table { a = Int(min = 0) }",
            "a = 1",
            "accept",
            "clean",
        ),
        (
            "f15",
            "contract = Table { a = Int(min = 0) }",
            "a = -1",
            "reject-T011",
            "clean",
        ),
    ];
    for (index, (name, schema, value, contract_want, unify_want)) in fixtures.iter().enumerate() {
        let source = if value.is_empty() {
            format!("schema = {{ {schema} }}\n")
        } else {
            format!("schema = {{ {schema} }}\n{value}\n")
        };
        let file = format!("c{index}-{name}.active");
        write(&file, &source);
        let module = parse_file(&dir.join(&file), ParseOptions::default())
            .unwrap_or_else(|diagnostics| panic!("{name} parse: {diagnostics:?}"));
        let (_, codes) = resilient(&module);
        let observed_contract = if codes.iter().any(|code| code == "T005") {
            "reject-T005"
        } else if codes.iter().any(|code| code == "T011") {
            "reject-T011"
        } else {
            "accept"
        };
        assert_eq!(
            observed_contract, *contract_want,
            "{name}: contract verdict {codes:?}"
        );
        // Unify: A and B each supply exactly the stated value.
        write(&format!("u{index}-a.active"), value);
        write(&format!("u{index}-b.active"), value);
        write(
            &format!("u{index}-main.active"),
            &format!("include \"u{index}-a.active\"\ninclude \"u{index}-b.active\"\n"),
        );
        let module = parse_file(
            &dir.join(format!("u{index}-main.active")),
            ParseOptions::default(),
        )
        .unwrap_or_else(|diagnostics| panic!("{name} unify parse: {diagnostics:?}"));
        let (_, codes) = resilient(&module);
        let observed_unify = if codes.iter().any(|code| code == "E046") {
            "conflict"
        } else {
            "clean"
        };
        assert_eq!(
            observed_unify, *unify_want,
            "{name}: unify verdict {codes:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn row_types_do_not_change_evaluated_values() {
    let module = parse_fixture("0139-row-value-unchanged");
    let (value, resilient_codes) = resilient(&module);
    assert_eq!(value, serde_json::json!({"t": {"a": 1, "extra": "x"}}));
    assert!(resilient_codes.is_empty(), "{resilient_codes:?}");
    let (strict_value, strict_codes) = strict(&module).expect("0139 is accepted");
    assert_eq!(strict_value, value);
    assert!(strict_codes.is_empty(), "{strict_codes:?}");
}

#[test]
fn row_close_is_idempotent() {
    let module = parse_fixture("0140-row-close-idempotent");
    let (value, resilient_codes) = resilient(&module);
    assert_eq!(value, serde_json::json!({"t": {"a": 1}}));
    assert!(resilient_codes.is_empty(), "{resilient_codes:?}");
    let (strict_value, strict_codes) = strict(&module).expect("0140 is accepted");
    assert_eq!(strict_value, value);
    assert!(strict_codes.is_empty(), "{strict_codes:?}");
}
