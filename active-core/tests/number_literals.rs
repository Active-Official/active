//! Number-literal normalisation pins (LANG-A-008).
//!
//! The decision is to BLESS and document the grammar's existing rules:
//! underscores are stripped anywhere and leading zeros are stripped, so
//! `010` is ten (never octal). These tests make the decision executable
//! so a future tightening cannot land silently.

use active_core::{parse, Engine, Value};

fn int_of(src: &str) -> i64 {
    let module = parse(src, "nums").expect("parse");
    let (value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    match value {
        Value::Table(t) => match t.get("a") {
            Some(Value::Int(n)) => *n,
            other => panic!("unexpected value: {other:?}"),
        },
        other => panic!("unexpected root: {other:?}"),
    }
}

#[test]
fn underscores_are_stripped_anywhere() {
    assert_eq!(int_of("a = 1_000\n"), 1000);
    assert_eq!(int_of("a = 1_\n"), 1);
    assert_eq!(int_of("a = 1__000\n"), 1000);
}

#[test]
fn underscores_are_refused_in_the_fractional_part() {
    // spec/grammar.md §1.5: `float = integer "." digit { digit }`; the
    // separators live in the integer part only (SOLID-070).
    for src in ["a = 1.2_3\n", "a = 1_2.3_4\n"] {
        let diags = parse(src, "nums").expect_err("the fractional separator is refused");
        assert!(diags.iter().any(|d| d.code == "E002"), "{src:?}: {diags:?}");
    }
    // `1._3` is not a fraction (the dot is the operator), so the document
    // is still refused, just not by the separator rule.
    assert!(parse("a = 1._3\n", "nums").is_err());
    // Integer separators keep working, including around the fraction.
    assert!(parse("a = 1_2.34\n", "nums").is_ok());
    assert_eq!(int_of("a = 1__000\n"), 1000);
}

#[test]
fn leading_zeros_are_decimal_never_octal() {
    assert_eq!(int_of("a = 010\n"), 10);
    assert_eq!(int_of("a = 007\n"), 7);
    assert_eq!(int_of("a = 0\n"), 0);
}
