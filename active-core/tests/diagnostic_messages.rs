//! Diagnostic-message near-miss tests (LANG-A-007).
//!
//! Codes are unchanged; only the text names the real cause. Each case is
//! driven through the shipped parser so a message regression fails here.

use active_core::parse;

fn first(src: &str) -> (String, String) {
    let diags = parse(src, "msg").expect_err("must fail");
    (diags[0].code.clone(), diags[0].message.clone())
}

#[test]
fn exponent_looking_literals_name_exponent_notation() {
    let (code, msg) = first("a = 1e5\n");
    assert_eq!(code, "E002");
    assert!(msg.contains("exponent notation"), "{msg}");
}

#[test]
fn hex_looking_literals_name_hex() {
    let (code, msg) = first("a = 0x10\n");
    assert_eq!(code, "E002");
    assert!(msg.contains("hex literals"), "{msg}");
}

#[test]
fn detached_units_name_attachment() {
    let (code, msg) = first("a = 25 %\n");
    assert_eq!(code, "E005");
    assert!(msg.contains("attach directly"), "{msg}");
    let (code, msg) = first("a = 5S\n");
    assert_eq!(code, "E002");
    assert!(msg.contains("unknown unit suffix `S`"), "{msg}");
}

#[test]
fn division_by_zero_names_itself() {
    // Integer, float, and mixed division all reach the same message; the
    // code stays T001 (no renumbering).
    for src in ["a = 1 / 0\n", "a = 1.0 / 0.0\n", "a = 1 / 0.0\n"] {
        let module = parse(src, "msg").expect("parse");
        let err = active_core::Engine::new()
            .evaluate(&module)
            .expect_err("must fail");
        let text = format!("{err}");
        assert!(text.contains("division by zero"), "{src}: {text}");
        assert_eq!(err.code(), "T001");
    }
}

#[test]
fn parse_messages_redact_a_secret_profile_name() {
    // SOLID-012: the duplicate-profile message interpolates the name; a
    // secret literal used as the name must not reach the diagnostic.
    let src = "s = secret(\"ab\")\nprofile \"ab\" { x = 1 }\nprofile \"ab\" { y = 2 }\n";
    let diags = parse(src, "secret-profile").expect_err("duplicate profile");
    let joined = format!("{diags:?}");
    assert!(
        !joined.contains("ab"),
        "secret profile name leaked: {joined}"
    );
    assert!(joined.contains("***SECRET***"), "{joined}");
    assert!(diags.iter().any(|d| d.code == "E018"), "{diags:?}");
}

#[test]
fn parse_messages_redact_a_secret_declared_after_the_error() {
    // The literal is collected from the whole recovered arena, not only
    // from text before the error.
    let src = "profile \"ab\" { x = 1 }\nprofile \"ab\" { y = 2 }\ns = secret(\"ab\")\n";
    let diags = parse(src, "secret-after").expect_err("duplicate profile");
    let joined = format!("{diags:?}");
    assert!(
        !joined.contains("ab"),
        "secret profile name leaked: {joined}"
    );
    assert!(joined.contains("***SECRET***"), "{joined}");
}

#[test]
fn parse_messages_redact_a_secret_check_name() {
    let src = "s = secret(\"ab\")\nschema { check { ab = true, ab = port > 0 } }\nport = 1\n";
    let diags = parse(src, "secret-check").expect_err("duplicate check");
    let joined = format!("{diags:?}");
    assert!(!joined.contains("ab"), "secret check name leaked: {joined}");
    assert!(joined.contains("***SECRET***"), "{joined}");
}

#[test]
fn parse_messages_redact_a_secret_schema_type() {
    let src = "s = secret(\"Abc\")\nschema = { x = Abc }\nx = 1\n";
    let diags = parse(src, "secret-type").expect_err("unknown schema type");
    let joined = format!("{diags:?}");
    assert!(
        !joined.contains("Abc"),
        "secret schema type leaked: {joined}"
    );
    assert!(joined.contains("***SECRET***"), "{joined}");
}

#[test]
fn parse_messages_keep_a_benign_identifier() {
    let src = "profile \"p\" { x = 1 }\nprofile \"p\" { y = 2 }\n";
    let diags = parse(src, "benign-profile").expect_err("duplicate profile");
    let joined = format!("{diags:?}");
    assert!(
        joined.contains('p'),
        "benign name must stay diagnosable: {joined}"
    );
    assert!(!joined.contains("***SECRET***"), "{joined}");
}

#[test]
fn parse_messages_redact_a_secret_embedded_in_an_identifier() {
    // A longer material value inside the name redacts in place.
    let src = "s = secret(\"abcd\")\nprofile \"xabcdx\" { a = 1 }\nprofile \"xabcdx\" { b = 2 }\n";
    let diags = parse(src, "substring-profile").expect_err("duplicate profile");
    let joined = format!("{diags:?}");
    assert!(!joined.contains("abcd"), "embedded secret leaked: {joined}");
    assert!(joined.contains("***SECRET***"), "{joined}");
}

#[test]
fn parse_messages_redact_a_secret_tag_name() {
    let src = "s = secret(\"ab\")\n@ab x = 1\n";
    let diags = parse(src, "secret-tag").expect_err("unknown tag");
    let joined = format!("{diags:?}");
    assert!(!joined.contains("`@ab`"), "secret tag leaked: {joined}");
    assert!(joined.contains("***SECRET***"), "{joined}");
}
