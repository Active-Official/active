//! Deterministic random search for formatter failures.
//!
//! Mirrors the libFuzzer target exactly - arbitrary bytes, lossy UTF-8,
//! parse, format in both styles, re-parse, idempotence - but runs from a
//! fixed seed so a failure is reproducible without the sanitizer runtime.
//! The libFuzzer job in CI remains the authority; this is the local
//! convergence loop, and a bounded run is part of the normal suite so the
//! invariant is exercised on every test run.
//!
//! `FMT_SEARCH_ITERS` raises the bounded run (for example
//! `FMT_SEARCH_ITERS=10000000 cargo test --release -p active-core --test
//! fmt_fuzz_search`). `FMT_SEARCH_SEED` selects another seed.
//!
//! Replaying one input lives outside the test target:
//! `FMT_SEARCH_INPUT='...' cargo run -p active-core --example fmt_replay`.

use active_core::{fmt, parse, Style};

fn check(src: &str) -> Result<(), String> {
    let Ok(module) = parse(src, "search") else {
        return Ok(());
    };
    if !module.healing.is_empty() {
        // The writing contract refuses healed input; the display form is
        // not meaning-preserving for a document it would never write.
        return Ok(());
    }
    for style in [Style::Brace, Style::Indent] {
        let once = fmt::format(&module, style);
        let Ok(reparsed) = parse(&once, "search") else {
            return Err(format!(
                "{style:?} output does not re-parse: {once:?} from {src:?}"
            ));
        };
        let twice = fmt::format(&reparsed, style);
        if once != twice {
            return Err(format!(
                "{style:?} not idempotent: once={once:?} twice={twice:?} from {src:?}"
            ));
        }
        // The fuzz target's meaning check (SOLID-071): an evaluation that
        // succeeds on one side and fails on the other is breakage, never a
        // silent skip.
        let mut engine = active_core::Engine::hermetic();
        engine.budget = active_core::Budget::trusted();
        engine.budget.max_wall_ms = active_core::eval::UNLIMITED;
        match (engine.evaluate(&module), engine.evaluate(&reparsed)) {
            (Ok((before, _)), Ok((after, _))) => {
                if active_core::convert::value_to_json(&before)
                    != active_core::convert::value_to_json(&after)
                {
                    return Err(format!(
                        "{style:?} changed the evaluated value: {once:?} from {src:?}"
                    ));
                }
            }
            (Ok(_), Err(error)) => {
                return Err(format!(
                    "{style:?} broke evaluation: {once:?} from {src:?}: {error}"
                ));
            }
            (Err(_), Ok(_)) => {
                return Err(format!(
                    "{style:?} made an unevaluable document evaluate: {once:?} from {src:?}"
                ));
            }
            (Err(_), Err(_)) => {}
        }
    }
    Ok(())
}

/// A small grammar-aware generator plus byte mutations: pure random bytes
/// are almost all rejected by the parser, so the useful cases come from
/// tokens the formatter must place (headers, blocks, comments, aliases).
fn generate(seed: &mut u64) -> String {
    fn next(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    }
    const PIECES: &[&str] = &[
        "a",
        "b",
        "x",
        "y",
        "ye",
        "k",
        "=",
        " = ",
        "[",
        "]",
        "{",
        "}",
        "#",
        "# c",
        "\n",
        "\n\n",
        " ",
        "  ",
        ", ",
        ":",
        "\"s\"",
        "1",
        "+",
        "schema",
        "t",
        "let ",
        "@patch(\"a\")\n",
        "@remove(\"a\")\n",
        "profile \"p\"\n",
        "include \"i\"\n",
        "env.E",
        "secret(\"s\")",
        "blob(\"text/plain\", \"hi\")",
        "Array",
        "Int",
        "Int(min = 1)",
        "Table",
        "depends_on = [\"a\"]",
        "active_mode = \"data\"\n",
    ];
    let mut out = String::new();
    let count = 1 + next(seed) % 14;
    for _ in 0..count {
        let piece = PIECES[(next(seed) as usize) % PIECES.len()];
        out.push_str(piece);
    }
    out
}

fn deep_host_module(depth: usize) -> active_core::Module {
    let mut module = active_core::Module::new("host-deep");
    let mut node = module.add_node(active_core::ir::Node::Literal(active_core::Value::Int(1)));
    for _ in 0..depth {
        node = module.add_node(active_core::ir::Node::Array {
            elements: vec![node],
        });
    }
    let root = module.add_node(active_core::ir::Node::Table {
        fields: [("deep".to_string(), node)].into_iter().collect(),
    });
    module.root = Some(root);
    module
}

#[test]
fn a_host_built_value_past_the_render_depth_is_refused() {
    // SOLID-101: the parser bounds its own input; a host-built arena has
    // no such bound, so the formatter's render guard refuses it.
    let module = deep_host_module(300);
    assert_eq!(
        fmt::try_format(&module, Style::Indent),
        Err(fmt::FormatError::UnrenderableReference)
    );
}

#[test]
fn a_host_built_value_within_the_parser_depth_renders() {
    // A host-built value deeper than the parser's expression ceiling
    // (64) is refused by the reparse check even though the render guard
    // is higher; within the ceiling it formats normally.
    let module = deep_host_module(50);
    assert!(fmt::try_format(&module, Style::Indent).is_ok());
}

#[test]
fn a_literal_interpolation_opener_in_a_schema_string_is_escaped() {
    // SOLID-099: `${` in a schema string is literal text, so the formatter
    // must emit `\${`; otherwise a reparse turns it into interpolation.
    // Schema metadata requires a literal string; the single-quoted form
    // is the only spelling that survives a double-quote reparse.
    let src =
        "schema {\n  x = Int(deprecated = 'a${b}')\n  e = Enum('c${d}')\n}\nx = 1\ne = 'c${d}'\n";
    let module = parse(src, "fmt-dollar").expect("parse");
    let once = fmt::format(&module, Style::Indent);
    assert!(once.contains("'a${b}'"), "{once}");
    assert!(once.contains("'c${d}'"), "{once}");
    let reparsed = parse(&once, "fmt-dollar").expect("escaped output re-parses");
    let schema = reparsed.schema.expect("schema");
    let active_core::ir::Node::SchemaTable { fields, .. } =
        reparsed.get(schema).expect("schema table")
    else {
        panic!("root is a schema table")
    };
    let active_core::ir::Node::SchemaField { field } = reparsed.get(fields["x"]).expect("field")
    else {
        panic!("x is a field")
    };
    assert_eq!(field.deprecated.as_deref(), Some("a${b}"));
    let twice = fmt::format(&reparsed, Style::Indent);
    assert_eq!(once, twice, "the escaped form is a fixed point");
}

#[test]
fn try_format_refuses_input_that_needed_a_repair() {
    // SOLID-069: every writing surface shares the "never heal" gate
    // through `try_format`, not just the CLI's own pre-check.
    let module =
        parse("x = 1 2\n", "fmt-heal").expect("the parser recovers with a healing warning");
    assert!(!module.healing.is_empty(), "{:?}", module.healing);
    assert_eq!(
        fmt::try_format(&module, Style::Indent),
        Err(fmt::FormatError::HealingRequired)
    );
    let clean = parse("x = 1\n", "fmt-clean").expect("clean parse");
    assert!(fmt::try_format(&clean, Style::Indent).is_ok());
}

#[test]
fn an_expression_at_the_nesting_bound_still_formats_parseably() {
    // libFuzzer found a 63-`!` chain over `env.DB_USER ?: "app"`: the
    // authored form parses at the nesting bound, but the formatter's
    // grouping adds one level and its canonical text would not re-parse
    // (E004). The display form must fall back to the authored bytes
    // instead of returning invalid source; writing surfaces keep
    // refusing so the invalid text is never persisted.
    let src = format!("user = {} env.DB_USER ?: \"app\"\n", "!".repeat(63));
    let module = parse(&src, "fmt-bound").expect("the authored form parses");
    for style in [Style::Brace, Style::Indent] {
        let out = fmt::format(&module, style);
        parse(&out, "fmt-bound")
            .unwrap_or_else(|diags| panic!("{style:?} output must re-parse: {out:?} ({diags:?})"));
        assert_eq!(out, src, "{style:?} falls back to the authored text");
        assert_eq!(
            fmt::try_format(&module, style),
            Err(fmt::FormatError::OutputDoesNotParse),
            "{style:?}: a writing surface must refuse rather than persist invalid text"
        );
    }
}

/// A bounded random search in the normal suite; the same code path the
/// manual long run uses. Two thousand cases keep the test fast while
/// covering every generator family on every run.
#[test]
fn formatter_random_search_is_idempotent() {
    let iterations: u64 = std::env::var("FMT_SEARCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let mut seed = std::env::var("FMT_SEARCH_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5eed_1234_abcd_0001u64);
    let mut failures = 0usize;
    for i in 0..iterations {
        let src = generate(&mut seed);
        if let Err(problem) = check(&src) {
            println!("FAIL at {i}: {problem}");
            failures += 1;
            if failures >= 10 {
                panic!("stopping after {failures} failures");
            }
        }
    }
    assert_eq!(failures, 0, "formatter failures found");
}
