//! Redacting `Debug` for the IR (SOLID-013).
//!
//! A derived `Module` dump printed `secret(...)` locator literals, binding
//! names, and the authored source verbatim into logs and panic messages.
//! These tests drive the shipped parser and formatter (`{:?}`) only.

use active_core::{parse, Engine};

#[test]
fn module_debug_redacts_a_secret_literal_everywhere() {
    let src = "s = secret(\"super-secret-literal\")\na = { nested = [\"super-secret-literal\", \"public-value\"] }\nb = \"super-secret-literal\"\n";
    let module = parse(src, "debug-secret").expect("parse");
    let text = format!("{module:?}");
    assert!(!text.contains("super-secret-literal"), "{text}");
    assert!(text.contains("***SECRET***"), "{text}");
    // A non-material literal still prints, so the dump stays useful.
    assert!(text.contains("public-value"), "{text}");
}

#[test]
fn module_debug_redacts_the_authored_source_text() {
    let src = "s = secret(\"source-secret\")\npublic = 1\n";
    let module = parse(src, "debug-source").expect("parse");
    let text = format!("{module:?}");
    assert!(!text.contains("source-secret"), "{text}");
    assert!(text.contains("***SECRET***"), "{text}");
}

#[test]
fn module_debug_redacts_a_short_secret_identifier() {
    // The literal is not a substring risk, but a 2-byte value used as a
    // binding/profile name must still be hidden in every field.
    let src = "let q7 = 1\ns = secret(\"q7\")\nprofile \"q7\" { p = q7 }\n";
    let module = parse(src, "debug-short").expect("parse");
    let text = format!("{module:?}");
    assert!(!text.contains("q7"), "{text}");
    assert!(text.contains("***SECRET***"), "{text}");
}

#[test]
fn module_debug_keeps_a_document_without_secrets() {
    let src = "a = { nested = [1, \"public-value\"] }\n";
    let module = parse(src, "debug-clean").expect("parse");
    let text = format!("{module:?}");
    assert!(text.contains("public-value"), "{text}");
    assert!(!text.contains("***SECRET***"), "{text}");
}

#[test]
fn value_debug_redacts_secret_material() {
    let module = parse("s = secret(\"top-secret-value\")\n", "debug-value").expect("parse");
    let (value, _) = Engine::new().evaluate(&module).expect("evaluate");
    let text = format!("{value:?}");
    assert!(!text.contains("top-secret-value"), "{text}");
    assert!(text.contains("Secret(***)"), "{text}");
}
