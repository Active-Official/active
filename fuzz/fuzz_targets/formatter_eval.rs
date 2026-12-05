//! libFuzzer target: formatting is meaning-preserving (LANG-I-003).
//! Formatting a parsed document, re-parsing it, and evaluating both must
//! yield the same JSON value; neither pass may panic.
//!
//! The comparison is on the JSON *value*, not its pretty text: a format
//! pass legitimately reorders table keys (formatting is allowed to
//! choose key order), so text equality would reject a meaning-preserving
//! transformation. `serde_json::Value` equality compares maps by
//! content.

#![no_main]

use active_core::{fmt, parse, Engine, Style};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let src = String::from_utf8_lossy(data);
    let Ok(module) = parse(&src, "fuzz-fmt-eval") else {
        return;
    };
    // The writing contract refuses healed input (spec/formatter.md §2,
    // SOLID-069); the display form is not required to preserve meaning
    // for a document the formatter would never write.
    if !module.healing.is_empty() {
        return;
    }
    let formatted = fmt::format(&module, Style::Indent);
    let Ok(reparsed) = parse(&formatted, "fuzz-fmt-eval") else {
        panic!("formatted output must re-parse:\n{formatted}");
    };
    let mut engine = Engine::hermetic();
    engine.budget = active_core::Budget::trusted();
    engine.budget.max_wall_ms = active_core::eval::UNLIMITED;
    let before = engine.evaluate(&module);
    let after = engine.evaluate(&reparsed);
    match (before, after) {
        (Ok((before, _)), Ok((after, _))) => {
            assert_eq!(
                active_core::convert::value_to_json(&before),
                active_core::convert::value_to_json(&after),
                "formatting changed the evaluated value"
            );
        }
        // A formatter that turns a valid document into one that does not
        // evaluate (or the reverse) changed its meaning. Silence here
        // would let exactly that breakage pass (SOLID-071).
        (Ok(_), Err(error)) => {
            panic!("formatting broke evaluation of {formatted:?}: {error}")
        }
        (Err(_), Ok(_)) => {
            panic!("formatting made an unevaluable document evaluate: {formatted:?}")
        }
        (Err(_), Err(_)) => {}
    }
});
