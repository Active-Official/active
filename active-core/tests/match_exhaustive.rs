//! L-P23 exhaustive-match executable tests: the 36 named tests pinned by
//! the Item 9 ruling, each exercising the real parser/evaluator/validate
//! entry point. All fixtures are inline; no new public API is used.

use active_core::convert::schema_extract::{extract_schema_form, module_from_schema_form};
use active_core::ir::{MatchArm, Node, Value};
use active_core::secret::SecretProfile;
use active_core::{parse, Demand, Diagnostic, Engine, EvalError};

fn exported(source: &str) -> serde_json::Value {
    let m = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (value, _, seeds) = engine.evaluate_with_seeds(&m).expect("evaluate");
    let profile = SecretProfile::for_engine(&m, &engine, &seeds);
    serde_json::from_str(&active_core::convert::value_to_pretty_json_with(
        &profile, &value,
    ))
    .expect("json")
}

fn exported_with_absorbed_seeds(source: &str) -> serde_json::Value {
    let m = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (value, _, seeds) = engine.evaluate_with_seeds(&m).expect("evaluate");
    let mut profile = SecretProfile::analyze(&m);
    profile.absorb_secrets(&seeds);
    serde_json::from_str(&active_core::convert::value_to_pretty_json_with(
        &profile, &value,
    ))
    .expect("json")
}

fn module(source: &str) -> active_core::Module {
    parse(source, "match-test").unwrap_or_else(|diagnostics| panic!("parse: {diagnostics:?}"))
}

fn evaluate(source: &str) -> (Value, Vec<Diagnostic>) {
    let module = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine
        .evaluate(&module)
        .unwrap_or_else(|error| panic!("evaluate failed: {error}"))
}

fn eval_codes(source: &str) -> Vec<String> {
    let module = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    match engine.evaluate(&module) {
        Ok((_, diagnostics)) => diagnostics
            .into_iter()
            .map(|diagnostic| diagnostic.code)
            .collect(),
        Err(EvalError::ValidationFailed { diagnostics }) => diagnostics
            .into_iter()
            .map(|diagnostic| diagnostic.code)
            .collect(),
        Err(error) => vec![error.code().to_string()],
    }
}

fn error_message(source: &str) -> String {
    let module = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    match engine.evaluate(&module) {
        Err(EvalError::Match { message, .. }) => message,
        Err(EvalError::ValidationFailed { diagnostics }) => {
            let found = diagnostics
                .iter()
                .find(|diagnostic| diagnostic.code == "E055")
                .map(|diagnostic| diagnostic.message.clone());
            found.unwrap_or_else(|| panic!("no E055: {diagnostics:?}"))
        }
        Ok((_, diagnostics)) => {
            let found = diagnostics
                .iter()
                .find(|diagnostic| diagnostic.code == "E055")
                .map(|diagnostic| diagnostic.message.clone());
            found.unwrap_or_else(|| panic!("no E055: {diagnostics:?}"))
        }
        Err(error) => panic!("unexpected error: {error:?}"),
    }
}

fn form(source: &str) -> (active_core::Module, Vec<u8>) {
    let module = module(source);
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("schema present");
    (module, bytes)
}

fn form_version(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[19], bytes[20], bytes[21], bytes[22]])
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn read_text(bytes: &[u8], at: usize) -> Option<(String, usize)> {
    let len = read_u32(bytes, at)? as usize;
    let start = at.checked_add(4)?;
    let end = start.checked_add(len)?;
    let text = std::str::from_utf8(bytes.get(start..end)?)
        .ok()?
        .to_string();
    Some((text, end))
}

#[derive(Debug, Clone)]
struct EncodedMatch {
    start: usize,
    end: usize,
}

/// Locate the one Match node carrying `marker` in its path and parse its
/// byte layout. The form's indices are relative to the node count, so
/// replacing just this node's bytes is enough to exercise decoder
/// structural validation.
fn find_encoded_match(bytes: &[u8], marker: &str) -> EncodedMatch {
    let mut found = Vec::new();
    for start in 27..bytes.len() {
        if bytes[start] != 20 {
            continue;
        }
        let mut at = start + 1;
        let Some(path_count) = read_u32(bytes, at).map(|n| n as usize) else {
            continue;
        };
        if path_count == 0 || path_count > 64 {
            continue;
        }
        at += 4;
        let mut path = Vec::new();
        let mut ok = true;
        for _ in 0..path_count {
            let Some((segment, end)) = read_text(bytes, at) else {
                ok = false;
                break;
            };
            path.push(segment);
            at = end;
        }
        if !ok || !path.iter().any(|segment| segment == marker) {
            continue;
        }
        let Some(_scrutinee) = read_u32(bytes, at) else {
            continue;
        };
        at += 4;
        let Some(arm_count) = read_u32(bytes, at).map(|n| n as usize) else {
            continue;
        };
        if arm_count > 64 {
            continue;
        }
        at += 4;
        for _ in 0..arm_count {
            let Some(presence) = bytes.get(at).copied() else {
                ok = false;
                break;
            };
            at += 1;
            if presence == 1 {
                let Some((_member, end)) = read_text(bytes, at) else {
                    ok = false;
                    break;
                };
                at = end;
            } else if presence != 0 {
                ok = false;
                break;
            }
            let Some(_body) = read_u32(bytes, at) else {
                ok = false;
                break;
            };
            at += 4;
        }
        if ok {
            found.push(EncodedMatch { start, end: at });
        }
    }
    assert_eq!(
        found.len(),
        1,
        "exactly one Match with path marker {marker}"
    );
    found.pop().expect("one")
}

/// Skip one encoded node and return the next byte offset. The test only
/// needs node boundaries, so this mirrors the decoder's fixed widths.
fn skip_node(bytes: &[u8], start: usize) -> Option<usize> {
    let tag = *bytes.get(start)?;
    let mut at = start.checked_add(1)?;
    let skip_u32 = |at: &mut usize| -> Option<()> {
        *at = at.checked_add(4)?;
        Some(())
    };
    let skip_text = |at: &mut usize| -> Option<()> {
        let len = read_u32(bytes, *at)? as usize;
        *at = at.checked_add(4)?.checked_add(len)?;
        Some(())
    };
    match tag {
        0 => {
            at = skip_value(bytes, at)?;
        }
        1 => {
            skip_text(&mut at)?;
            let present = *bytes.get(at)?;
            at += 1;
            if present == 1 {
                skip_u32(&mut at)?;
            }
        }
        2 => {
            let len = read_u32(bytes, at)? as usize;
            at = at.checked_add(4 + len)?;
        }
        3 => {
            skip_u32(&mut at)?;
            skip_u32(&mut at)?;
        }
        4 | 5 => {
            if tag == 4 {
                skip_u32(&mut at)?;
            } else {
                skip_text(&mut at)?;
            }
        }
        6 => {
            let count = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..count {
                let part = *bytes.get(at)?;
                at += 1;
                if part == 0 {
                    skip_text(&mut at)?;
                } else {
                    skip_u32(&mut at)?;
                }
            }
        }
        7 => {
            at += 1;
            skip_u32(&mut at)?;
            skip_u32(&mut at)?;
        }
        8 => {
            at += 1;
            skip_u32(&mut at)?;
        }
        9 => {
            let count = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..count {
                skip_u32(&mut at)?;
            }
        }
        10 => {
            skip_u32(&mut at)?;
            skip_text(&mut at)?;
            skip_u32(&mut at)?;
        }
        11 => {
            let count = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..count {
                skip_text(&mut at)?;
                skip_u32(&mut at)?;
            }
        }
        12 => {
            skip_u32(&mut at)?;
            skip_text(&mut at)?;
        }
        13 => {
            skip_u32(&mut at)?;
            // constraint tag
            let constraint = *bytes.get(at)?;
            at += 1;
            match constraint {
                0 => {
                    let min = *bytes.get(at)?;
                    at += 1;
                    if min == 1 {
                        at = at.checked_add(8)?;
                    }
                    let max = *bytes.get(at)?;
                    at += 1;
                    if max == 1 {
                        at = at.checked_add(8)?;
                    }
                }
                1 => {
                    let count = read_u32(bytes, at)? as usize;
                    at += 4;
                    for _ in 0..count {
                        skip_text(&mut at)?;
                    }
                }
                2 | 4 => skip_text(&mut at)?,
                3 => {}
                _ => return None,
            }
        }
        14 => {
            let op = *bytes.get(at)?;
            at += 1;
            match op {
                0 => {
                    skip_text(&mut at)?;
                    skip_u32(&mut at)?;
                }
                1 => skip_text(&mut at)?,
                2 => {
                    skip_text(&mut at)?;
                    skip_text(&mut at)?;
                }
                _ => return None,
            }
        }
        15 => {
            // type encoding: one tag + payload
            let typ = *bytes.get(at)?;
            at += 1;
            match typ {
                7 => at += 1,
                8 => {
                    let count = read_u32(bytes, at)? as usize;
                    at += 4;
                    for _ in 0..count {
                        skip_text(&mut at)?;
                    }
                }
                _ => {}
            }
            for _ in 0..12 {
                let present = *bytes.get(at)?;
                at += 1;
                if present == 1 {
                    skip_u32(&mut at)?;
                }
            }
            let removed = *bytes.get(at)?;
            at += 1;
            if removed == 1 {
                skip_text(&mut at)?;
            }
            let deprecated = *bytes.get(at)?;
            at += 1;
            if deprecated == 1 {
                skip_text(&mut at)?;
            }
            let branches = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..branches {
                skip_u32(&mut at)?;
            }
        }
        16 => {
            let fields = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..fields {
                skip_text(&mut at)?;
                skip_u32(&mut at)?;
            }
            at += 1; // closed
            for _ in 0..3 {
                let present = *bytes.get(at)?;
                at += 1;
                if present == 1 {
                    skip_text(&mut at)?;
                }
            }
            let contracts = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..contracts {
                skip_u32(&mut at)?;
            }
        }
        17 => skip_u32(&mut at)?,
        18 => {
            at += 1;
            skip_u32(&mut at)?;
        }
        19 => {}
        20 => {
            let path_count = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..path_count {
                skip_text(&mut at)?;
            }
            skip_u32(&mut at)?;
            let arm_count = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..arm_count {
                let presence = *bytes.get(at)?;
                at += 1;
                if presence == 1 {
                    skip_text(&mut at)?;
                } else if presence != 0 {
                    return None;
                }
                skip_u32(&mut at)?;
            }
        }
        21 => return None,
        _ => return None,
    }
    Some(at)
}

fn skip_value(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    let tag = *bytes.get(at)?;
    at += 1;
    match tag {
        0 => {}
        1 => at = at.checked_add(1)?,
        2 | 3 | 5 => at = at.checked_add(8)?,
        4 => {
            let len = read_u32(bytes, at)? as usize;
            at = at.checked_add(4 + len)?;
        }
        6 => {
            at = at.checked_add(8)?;
            let len = read_u32(bytes, at)? as usize;
            at = at.checked_add(4 + len)?;
        }
        7 => {
            let count = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..count {
                at = skip_value(bytes, at)?;
            }
        }
        8 => {
            let count = read_u32(bytes, at)? as usize;
            at += 4;
            for _ in 0..count {
                let len = read_u32(bytes, at)? as usize;
                at = at.checked_add(4 + len)?;
                at = skip_value(bytes, at)?;
            }
        }
        9 => {
            at = at.checked_add(32)?;
            at = at.checked_add(8)?;
            let len = read_u32(bytes, at)? as usize;
            at = at.checked_add(4 + len)?;
            let present = *bytes.get(at)?;
            at += 1;
            if present == 1 {
                let len = read_u32(bytes, at)? as usize;
                at = at.checked_add(4 + len)?;
            } else if present != 0 {
                return None;
            }
        }
        10 => {}
        _ => return None,
    }
    Some(at)
}

fn node_index_at(bytes: &[u8], target: usize) -> u32 {
    let mut at = 27usize;
    let mut index = 0u32;
    while at < target {
        at = skip_node(bytes, at).expect("node boundary");
        index += 1;
    }
    assert_eq!(at, target, "target is a node boundary");
    index
}

fn schema_node_index(bytes: &[u8]) -> u32 {
    let mut at = 27usize;
    let mut index = 0u32;
    while at < bytes.len() {
        if bytes[at] == 15 || bytes[at] == 16 || bytes[at] == 17 {
            return index;
        }
        at = skip_node(bytes, at).expect("node boundary");
        index += 1;
    }
    panic!("schema node not found")
}

fn encode_match_node(path: &[&str], scrutinee: u32, arms: &[(u8, Option<&str>, u32)]) -> Vec<u8> {
    let mut out = vec![20u8];
    out.extend((path.len() as u32).to_le_bytes());
    for segment in path {
        out.extend((segment.len() as u32).to_le_bytes());
        out.extend(segment.as_bytes());
    }
    out.extend(scrutinee.to_le_bytes());
    out.extend((arms.len() as u32).to_le_bytes());
    for (presence, member, body) in arms {
        out.push(*presence);
        if *presence == 1 {
            let member = member.expect("member text");
            out.extend((member.len() as u32).to_le_bytes());
            out.extend(member.as_bytes());
        }
        out.extend(body.to_le_bytes());
    }
    out
}

fn replace_match(bytes: &[u8], encoded: &EncodedMatch, replacement: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(bytes.len() - (encoded.end - encoded.start) + replacement.len());
    out.extend_from_slice(&bytes[..encoded.start]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&bytes[encoded.end..]);
    out
}

// ---------------------------------------------------------------------------
// Parser and resolution
// ---------------------------------------------------------------------------

#[test]
fn match_parse_preserves_key_forms() {
    let source = "a = { match = 1 }
x = { match = { y = 1 } }
b = x.match.y
let match = 2
c = match + 1
";
    let (value, diagnostics) = evaluate(source);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({"a": {"match": 1}, "x": {"match": {"y": 1}}, "b": 1, "c": 3})
    );
    // The key spelling itself stays valid even beside a let of the same
    // name (the key never enters the expression lookahead).
    let (value, _) = evaluate("match = 1\nlet match = 2\n");
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({"match": 1})
    );
}

#[test]
fn match_parse_preserves_identifier_forms() {
    for source in ["a = match\n", "a = match.foo\n"] {
        let diagnostics = eval_codes(source);
        assert_eq!(diagnostics, vec!["W001"], "{source}");
    }
    // The bare identifier is still an ordinary unresolved name, not a
    // match primary.
    assert_eq!(eval_codes("a = match + 1\n"), vec!["T001"]);
    // A comprehension's contextual `for` clause is not a Match path.
    let (value, diagnostics) = evaluate("let match = 2\nout = [match for x in [1]]\n");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({"out": [2]})
    );
    // Round-8 low: `match b` without an arm block is not a Match primary;
    // the complete path must be followed by `{`.
    let diagnostics = match parse("a = match b\n", "match-lookahead") {
        Ok(_) => panic!("match b without a block must fail as ordinary syntax"),
        Err(diagnostics) => diagnostics,
    };
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == "E002" && d.message.contains("unexpected token after identifier")),
        "{diagnostics:?}"
    );
}

#[test]
fn match_rejects_non_path_scrutinee() {
    for source in [
        "x = match \"a\" { \"a\" => 1 }\n",
        "x = match arr[0] { \"a\" => 1 }\n",
        "x = match foo() { \"a\" => 1 }\n",
        "x = match a + 1 { \"a\" => 1 }\n",
    ] {
        let module = parse(source, "match-test");
        let diagnostics = match module {
            Ok(_) => panic!("{source}: non-path scrutinee parsed"),
            Err(diagnostics) => diagnostics,
        };
        assert!(
            diagnostics.iter().any(|d| d.code == "E002"),
            "{source}: {diagnostics:?}"
        );
    }
    // The parser enforces the same 256-segment cap as the schema-form
    // encoder/decoder, so a host-independent source cannot exceed it.
    let mut deep = String::from("x = match ");
    for index in 0..257 {
        if index > 0 {
            deep.push('.');
        }
        deep.push_str(&format!("s{index}"));
    }
    deep.push_str(" { \"a\" => 1 }\n");
    let diagnostics = match parse(&deep, "match-test") {
        Ok(_) => panic!("257-segment match path parsed"),
        Err(diagnostics) => diagnostics,
    };
    assert!(
        diagnostics.iter().any(|d| d.code == "E011"),
        "{diagnostics:?}"
    );
    // Round-16 low: an interpolated double-quoted pattern is not a
    // static string literal and is refused as E002 rather than being
    // accepted with raw `${...}` text.
    let interp = "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"${x}\" => 1 }\n";
    let diagnostics = match parse(interp, "match-test") {
        Ok(_) => panic!("interpolated match arm pattern parsed"),
        Err(diagnostics) => diagnostics,
    };
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == "E002" && d.message.contains("string literal")),
        "{diagnostics:?}"
    );
}

#[test]
fn match_exhaustive_passes() {
    let (value, diagnostics) = evaluate(
        "schema = { state = Enum(\"idle\", \"running\", \"done\") }\nstate = \"running\"\ncode = match state { \"idle\" => 0, \"running\" => 1, \"done\" => 2 }\n",
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({"code": 1, "state": "running"})
    );
}

#[test]
fn match_missing_arm_names_the_member() {
    let source = "schema = { state = Enum(\"idle\", \"running\", \"done\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n";
    let message = error_message(source);
    assert_eq!(
        message,
        "match scrutinee 'state' is missing members 'running', 'done'"
    );
    // The whole match node, `match` through `}`, carries E055's span.
    let module = module(source);
    let engine = Engine::hermetic();
    let error = engine.evaluate(&module).expect_err("E055");
    let span = match error {
        EvalError::Match { span, .. } => span,
        EvalError::ValidationFailed { diagnostics } => diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "E055")
            .and_then(|diagnostic| diagnostic.span.clone()),
        other => panic!("unexpected error: {other:?}"),
    }
    .expect("match span");
    assert_eq!((span.line, span.column), (3, 8), "{span:?}");
    assert_eq!((span.end_line, span.end_column), (3, 35), "{span:?}");
    let one = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
    );
    assert_eq!(one, "match scrutinee 'state' is missing member 'running'");
    // Nine missing members: eight named plus the (+N more) suffix.
    let mut source = String::from("schema = { state = Enum(");
    for index in 0..12 {
        if index > 0 {
            source.push_str(", ");
        }
        source.push_str(&format!("\"m{index}\""));
    }
    source.push_str(") }\nstate = \"m0\"\ncode = match state { \"m0\" => 0 }\n");
    let many = error_message(&source);
    assert!(
        many.starts_with("match scrutinee 'state' is missing members "),
        "{many}"
    );
    assert!(many.contains("(+3 more)"), "{many}");
}

#[test]
fn match_non_taken_arm_is_evaluated() {
    let codes = eval_codes(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 + \"bad\" }\n",
    );
    assert_eq!(codes, vec!["T001"]);
    // Main-evaluator semantics: an arm with no value is S003 for every arm,
    // even a non-selected one.
    let module = module(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 + true }\n",
    );
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    assert!(matches!(
        engine.evaluate(&module),
        Err(EvalError::ValidationFailed { .. } | EvalError::TypeError { .. })
    ));
}

#[test]
fn match_trace_contains_all_arms() {
    let trace_module = module(
        "schema = { state = Enum(\"idle\", \"running\", \"done\") }\nstate = \"running\"\ncode = match state { \"idle\" => 10, \"running\" => 11, \"done\" => 12 }\n",
    );
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, _, steps) = engine.evaluate_with_steps(&trace_module).expect("evaluate");
    let values: Vec<String> = steps
        .iter()
        .filter_map(|step| step.value.as_i64().map(|value| value.to_string()))
        .collect();
    for expected in ["10", "11", "12"] {
        assert!(
            values.iter().any(|value| value == expected),
            "missing arm value {expected}: {values:?}"
        );
    }

    // The trace uses the completed selection replay: a selected
    // structural arm redacts at the Match result, while an unselected
    // secret arm leaves a benign numeric result untouched.
    let m = module(
        "a = { x = secret(\"hunter2\"), y = \"benign\" }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => a }\n",
    );
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, _, steps, _) = engine
        .evaluate_with_steps_and_seeds(&m)
        .expect("evaluate with steps");
    let code = steps
        .iter()
        .find(|step| step.path.as_deref() == Some("code"))
        .expect("code step");
    assert_eq!(
        code.value,
        serde_json::json!({"x": "***SECRET***", "y": "benign"})
    );
    assert!(code.tainted);

    let m = module(
        "a = secret(\"hunter2\")\nschema = { state = Enum(\"idle\", \"running\") }\nstate = \"running\"\ncode = match state { \"idle\" => a, \"running\" => 0 }\n",
    );
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, _, steps, _) = engine
        .evaluate_with_steps_and_seeds(&m)
        .expect("evaluate with steps");
    let code = steps
        .iter()
        .find(|step| step.path.as_deref() == Some("code"))
        .expect("code step");
    assert_eq!(code.value, serde_json::json!(0));
    assert!(!code.tainted);

    // A host-built literal `Value::Secret` is material by kind even when
    // no `secret(...)` node exists. It must be ordered before the Match
    // and seed the runtime guard immediately.
    let mut host = module(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    let root = host.root.expect("root");
    let state_id = match host.get(root) {
        Some(Node::Table { fields }) => *fields.get("state").expect("state"),
        _ => panic!("root"),
    };
    let secret_literal = host.add_node(Node::Literal(Value::Secret(zeroize::Zeroizing::new(
        "xabc".to_string(),
    ))));
    let mut guard = host.clone();
    if let Some(Node::Table { fields }) = guard.get_mut(root) {
        fields.insert("hidden".to_string(), secret_literal);
    }
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, _, steps) = engine.evaluate_with_steps(&guard).expect("evaluate");
    let match_id = guard
        .arena
        .iter()
        .position(|node| matches!(node, Node::Match { .. }))
        .map(|index| active_core::NodeId(index as u32))
        .expect("match");
    let match_at = steps
        .iter()
        .position(|step| step.node == match_id.0)
        .expect("match step");
    let secret_at = steps
        .iter()
        .position(|step| step.node == secret_literal.0)
        .expect("secret step");
    assert!(secret_at < match_at, "secret must precede match: {steps:?}");

    // Once that literal's text is the scrutinee, the immediate seed makes
    // the runtime guard refuse E055 instead of comparing the member.
    if let Some(Node::Literal(value)) = host.get_mut(state_id) {
        *value = Value::Secret(zeroize::Zeroizing::new("xabc".to_string()));
    }
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let error = engine
        .evaluate(&host)
        .expect_err("literal secret scrutinee");
    assert_eq!(error.code(), "E055");
    assert_eq!(
        error.to_string(),
        "cannot match on a secret value: the member would be an oracle"
    );
    assert!(!error.to_string().contains("xabc"), "{error}");
}

#[test]
fn match_secret_in_non_taken_arm_refuses_without_read_secrets() {
    let source = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ns = secret(\"abc\")\ncode = match state { \"idle\" => 0, \"running\" => s }\n";
    let module = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine
        .capabilities
        .remove(active_core::Capability::ReadSecrets);
    match engine.evaluate(&module) {
        Err(error) => assert_eq!(error.code(), "E049"),
        Ok(_) => panic!("read-secrets missing but evaluated"),
    }

    // Structural composite selected through Match: only the selected
    // arm's material leaves are hidden, and the result path keeps the
    // Match's own identity for path-based redaction.
    let selected = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"running\"\na = { x = secret(\"hunter2\"), y = \"benign\" }\ncode = match state { \"idle\" => 0, \"running\" => a }\n";
    for json in [exported(selected), exported_with_absorbed_seeds(selected)] {
        assert_eq!(json["a"]["x"], "***SECRET***", "{json}");
        assert_eq!(json["a"]["y"], "benign", "{json}");
        assert_eq!(json["code"]["x"], "***SECRET***", "{json}");
        assert_eq!(json["code"]["y"], "benign", "{json}");
    }

    // The same arm unselected leaves the result benign. The eager
    // secret arm still redacts at its own document path.
    let unselected = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\na = { x = secret(\"hunter2\"), y = \"benign\" }\ncode = match state { \"idle\" => 0, \"running\" => a }\n";
    for json in [
        exported(unselected),
        exported_with_absorbed_seeds(unselected),
    ] {
        assert_eq!(json["a"]["x"], "***SECRET***", "{json}");
        assert_eq!(json["code"], 0, "{json}");
    }

    // Nested Matches and let aliases replay in dependency order.
    let nested = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"running\"\na = { x = secret(\"hunter2\") }\ninner = match state { \"idle\" => 0, \"running\" => a }\nalias = inner\ncode = match state { \"idle\" => 0, \"running\" => alias }\n";
    for json in [exported(nested), exported_with_absorbed_seeds(nested)] {
        assert_eq!(json["code"]["x"], "***SECRET***", "{json}");
        assert_eq!(json["alias"]["x"], "***SECRET***", "{json}");
    }
    let nested_benign = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"running\"\na = { x = secret(\"hunter2\") }\ninner = match state { \"idle\" => a, \"running\" => 0 }\ncode = match state { \"idle\" => 1, \"running\" => inner }\n";
    for json in [
        exported(nested_benign),
        exported_with_absorbed_seeds(nested_benign),
    ] {
        assert_eq!(json["inner"], 0, "{json}");
        assert_eq!(json["code"], 0, "{json}");
    }

    // A short path-material value redacts whole-value copies at any
    // length but does not become a substring in unrelated text.
    let short = "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = \"ABC\" }\nlet b = \"ABC\"\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => b }\nregion = \"ABC-east-1\"\n";
    for json in [exported(short), exported_with_absorbed_seeds(short)] {
        assert_eq!(json["code"], "***SECRET***", "{json}");
        assert_eq!(json["region"], "ABC-east-1", "{json}");
    }

    // A shared node exported benignly stays visible; the Match result
    // follows the same rule as the equivalent direct alias.
    let shared = "active_profile = \"p\"\na = secret(\"base\")\nlet m = \"ABC\"\nprofile \"p\" { a = m }\nbenign = m\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => m }\n";
    for json in [exported(shared), exported_with_absorbed_seeds(shared)] {
        assert_eq!(json["a"], "***SECRET***", "{json}");
        assert_eq!(json["benign"], "ABC", "{json}");
        assert_eq!(json["code"], "ABC", "{json}");
    }
}

#[test]
fn match_secret_scrutinee_refused() {
    // Static structural secret.
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = secret(\"abc\")\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    assert_eq!(
        message,
        "cannot match on a secret value: the member would be an oracle"
    );
    // A plain string that merely contains secret text is not itself a
    // secret scrutinee: comparing attacker-known data against enum
    // members never touches the secret. Refusing on text equality would
    // turn the diagnostic into an equality oracle.
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\ns = secret(\"abc\")\nstate = \"xabc\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    assert_eq!(message, "match scrutinee 'state' evaluated to a non-member");
    assert!(!message.contains("abc"));
    // Oracle regression: for a fixed guess, the outcome must be the same
    // whichever text the unrelated secret holds (equal or unequal).
    let oracle = |secret: &str, guess: &str| -> Result<serde_json::Value, String> {
        let source = format!(
            "schema = {{ state = Enum(\"idle\", \"running\") }}\ns = secret(\"{secret}\")\nstate = env.GUESS\ncode = match state {{ \"idle\" => 0, \"running\" => 1 }}\n"
        );
        let module = parse(&source, "match-oracle").expect("parse");
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine.env.insert("GUESS".to_string(), guess.to_string());
        match engine.evaluate(&module) {
            Ok((value, diagnostics)) => {
                assert!(diagnostics.is_empty(), "{diagnostics:?}");
                Ok(active_core::convert::value_to_json(&value)["code"].clone())
            }
            Err(error) => Err(error.to_string()),
        }
    };
    for guess in ["idle", "running", "other"] {
        assert_eq!(
            oracle("idle", guess),
            oracle("running", guess),
            "guess {guess}"
        );
        assert_eq!(
            oracle("idle", guess),
            oracle("unrelated-secret", guess),
            "guess {guess}"
        );
    }
    assert_eq!(oracle("idle", "idle"), Ok(serde_json::json!(0)));
    assert_eq!(oracle("idle", "running"), Ok(serde_json::json!(1)));
    assert_eq!(
        oracle("idle", "other"),
        Err("match scrutinee 'state' evaluated to a non-member".to_string())
    );
    // Env-material copy is caught statically through evaluation AND active
    // check (the same evaluate_walk path).
    let source = "schema = { state = Enum(\"idle\", \"running\") }\ns = secret.env(\"SECRET_STATE\")\nstate = env.SECRET_STATE\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n";
    let env_module = parse(source, "match-test").expect("parse");
    let mut engine = Engine::hermetic();
    engine
        .env
        .insert("SECRET_STATE".to_string(), "idle".to_string());
    engine.budget.max_wall_ms = 60_000;
    assert_eq!(
        engine
            .evaluate(&env_module)
            .expect_err("static env secret")
            .code(),
        "E055"
    );
    // Predicate scope uses the same structural guard: a plain string
    // equal to a secret text is accepted, while a Secret node refuses.
    let predicate = parse(
        "schema = { state = Enum(\"idle\", \"running\"), check { c = match state { \"idle\" => true, \"running\" => false } } }\ns = secret(\"idle\")\nstate = \"idle\"\n",
        "predicate-non-oracle",
    )
    .expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, diagnostics) = engine
        .evaluate(&predicate)
        .expect("predicate plain string is not a secret scrutinee");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let predicate_secret = error_message(
        "schema = { state = Enum(\"idle\", \"running\"), check { c = match state { \"idle\" => true, \"running\" => false } } }\ns = secret(\"abc\")\nstate = secret(\"abc\")\n",
    );
    assert_eq!(
        predicate_secret,
        "cannot match on a secret value: the member would be an oracle"
    );
    // Computed secret that the scrutinee does not use is irrelevant.
    let source = "schema = { state = Enum(\"idle\", \"running\") }\ns = secret(\"a${'bc'}\")\nstate = \"idle\"\ncode = match state { \"idle\" => 1, \"running\" => 0 }\n";
    let runtime_module = parse(source, "match-test").expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (value, diagnostics) = engine
        .evaluate(&runtime_module)
        .expect("unrelated computed secret does not refuse the match");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(active_core::convert::value_to_json(&value)["code"], 1);
    // Predicate scope uses the same structural predicate and does not
    // inspect unrelated secret text.
    let predicate_late = parse(
        "schema = { state = Enum(\"idle\", \"running\"), check { c = match state { \"idle\" => true, \"running\" => false } } }\ns = secret(\"a${'bc'}\")\nstate = \"idle\"\n",
        "predicate-late",
    )
    .expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, diagnostics) = engine
        .evaluate(&predicate_late)
        .expect("predicate does not refuse on unrelated secret text");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    // A lazy host fallback supplies both an unrelated secret and the
    // scrutinee: the outcome must depend on GUESS, never on REAL.
    use std::sync::Arc;
    let source = "schema = { state = Enum(\"idle\", \"running\") }\nstate = env.GUESS\nok = match state { \"idle\" => 1, \"running\" => 0 }\ns = secret.env(\"REAL\")\n";
    let module = parse(source, "match-test").expect("parse");
    let run_fallback = |guess: &str, real: &str| -> Result<serde_json::Value, String> {
        let guess = guess.to_string();
        let real = real.to_string();
        let engine = Engine::hermetic().with_env_fallback(Arc::new(move |name: &str| match name {
            "GUESS" => Some(guess.clone()),
            "REAL" => Some(real.clone()),
            _ => None,
        }));
        match engine.evaluate(&module) {
            Ok((value, diagnostics)) => {
                assert!(diagnostics.is_empty(), "{diagnostics:?}");
                Ok(active_core::convert::value_to_json(&value)["ok"].clone())
            }
            Err(error) => Err(error.to_string()),
        }
    };
    for guess in ["idle", "running", "other"] {
        assert_eq!(
            run_fallback(guess, "idle"),
            run_fallback(guess, "other-real-secret"),
            "fallback guess {guess}"
        );
    }
    assert_eq!(run_fallback("idle", "idle"), Ok(serde_json::json!(1)));
    assert_eq!(run_fallback("running", "idle"), Ok(serde_json::json!(0)));
    // A computed secret that IS the scrutinee refuses even when declared
    // after the match in the arena.
    let late = "schema = { state = Enum(\"idle\", \"running\") }\nstate = env.LATE\ncode = match state { \"idle\" => 1, \"running\" => 0 }\ns = secret.env(\"LATE\")\n";
    let module = parse(late, "late-secret").expect("parse");
    let engine = Engine::hermetic().with_env_fallback(Arc::new(|name: &str| match name {
        "LATE" => Some("idle".to_string()),
        _ => None,
    }));
    let error = engine
        .evaluate(&module)
        .expect_err("late env-material secret scrutinee must guard");
    assert_eq!(error.code(), "E055");
    assert_eq!(
        error.to_string(),
        "cannot match on a secret value: the member would be an oracle"
    );

    // Round-10 high: env names are case-insensitive in evaluation and in
    // the secret identity. Mixed-case secret.env/env spellings must guard
    // in both directions, including interpolation, profile selection,
    // fallback, and predicate scopes.
    let message3 = "cannot match on a secret value: the member would be an oracle";
    for (secret_name, env_name) in [("TOKEN", "token"), ("token", "TOKEN")] {
        let source = format!(
            "schema = {{ state = Enum(\"idle\", \"running\") }}\ns = secret.env(\"{secret_name}\")\nstate = env.{env_name}\ncode = match state {{ \"idle\" => 0, \"running\" => 1 }}\n"
        );
        let module = parse(&source, "env-case").expect("parse");
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine.env.insert("TOKEN".to_string(), "idle".to_string());
        let error = engine
            .evaluate(&module)
            .expect_err("mixed-case env secret scrutinee");
        assert_eq!(error.code(), "E055", "{secret_name}/{env_name}");
        assert_eq!(error.to_string(), message3, "{secret_name}/{env_name}");
    }
    let interpolated = parse(
        "schema = { state = Enum(\"idle\", \"running\") }\ns = secret.env(\"TOKEN\")\nstate = \"${env.token}\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
        "env-interp",
    )
    .expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine.env.insert("TOKEN".to_string(), "idle".to_string());
    assert_eq!(
        engine
            .evaluate(&interpolated)
            .expect_err("mixed-case interpolated env secret")
            .to_string(),
        message3
    );
    let profiled = parse(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nactive_profile = \"p\"\ns = secret.env(\"TOKEN\")\nprofile \"p\" { state = env.token }\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
        "env-profile-case",
    )
    .expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine.env.insert("TOKEN".to_string(), "idle".to_string());
    assert_eq!(
        engine
            .evaluate(&profiled)
            .expect_err("lowercase profile env secret")
            .to_string(),
        message3
    );
    let fallback_source = "schema = { state = Enum(\"idle\", \"running\") }\ns = secret.env(\"TOKEN\")\nstate = env.token ?: \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n";
    let fallback_module = parse(fallback_source, "env-fallback-case").expect("parse");
    let engine = Engine::hermetic().with_env_fallback(std::sync::Arc::new(|name: &str| {
        (name.eq_ignore_ascii_case("TOKEN")).then(|| "idle".to_string())
    }));
    assert_eq!(
        engine
            .evaluate(&fallback_module)
            .expect_err("fallback mixed-case env secret")
            .to_string(),
        message3
    );
    let check_case = parse(
        "schema = { state = Enum(\"idle\", \"running\"), check { c = match state { \"idle\" => true, \"running\" => false } } }\ns = secret.env(\"TOKEN\")\nstate = env.token\n",
        "env-check-case",
    )
    .expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine.env.insert("TOKEN".to_string(), "idle".to_string());
    assert_eq!(
        engine
            .evaluate(&check_case)
            .expect_err("check predicate mixed-case env secret")
            .to_string(),
        message3
    );
    let annotation_case = parse(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = env.token\ns = secret.env(\"TOKEN\")\n# @constraint: match state { \"idle\" => true, \"running\" => false }\ny = true\n",
        "env-annotation-case",
    )
    .expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine.env.insert("TOKEN".to_string(), "idle".to_string());
    assert_eq!(
        engine
            .evaluate(&annotation_case)
            .expect_err("annotation predicate mixed-case env secret")
            .to_string(),
        message3
    );
}

#[test]
fn match_nested_scope_resolves() {
    let (value, diagnostics) = evaluate(
        "schema = { server = Table { state = Enum(\"idle\", \"running\") } }\nserver = { state = \"idle\" }\ncode = match server.state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({"code": 0, "server": {"state": "idle"}})
    );
    // Schema/document path mismatch is message 13.
    let message = error_message(
        "schema = { server = Table { state = Enum(\"idle\", \"running\") } }\nserver = { state = \"idle\" }\ncode = match server.other { \"idle\" => 0, \"running\" => 1 }\n",
    );
    assert_eq!(
        message,
        "match scrutinee 'server.other' names no schema path"
    );
}

#[test]
fn match_one_of_enum_branches_unions_members() {
    let (value, diagnostics) = evaluate(
        "schema = { state = OneOf(Enum(\"idle\", \"running\"), Enum(\"running\", \"done\")) }\nstate = \"done\"\ncode = match state { \"idle\" => 0, \"running\" => 1, \"done\" => 2 }\n",
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({"code": 2, "state": "done"})
    );
    // Branch traversal preserves schema source order for three or more
    // branches too; a stack-reversed traversal reports e,c,d,b here.
    let ordered = error_message(
        "schema = { state = OneOf(Enum(\"a\", \"b\"), Enum(\"c\", \"d\"), Enum(\"e\")) }\nstate = \"a\"\ncode = match state { \"a\" => 0 }\n",
    );
    assert_eq!(
        ordered,
        "match scrutinee 'state' is missing members 'b', 'c', 'd', 'e'"
    );
    // A Secret branch is message 3 in every branch position, while a
    // mixed non-enum branch is message 2 in every position.
    for source in [
        "schema = { state = OneOf(Enum(\"a\"), Secret, Null) }\nstate = \"a\"\ncode = match state { \"a\" => 0, _ => 1 }\n",
        "schema = { state = OneOf(Enum(\"a\"), Null, Secret) }\nstate = \"a\"\ncode = match state { \"a\" => 0, _ => 1 }\n",
    ] {
        assert_eq!(
            error_message(source),
            "cannot match on a secret value: the member would be an oracle"
        );
    }
    for source in [
        "schema = { state = OneOf(Enum(\"a\"), Null, String) }\nstate = \"a\"\ncode = match state { \"a\" => 0, _ => 1 }\n",
        "schema = { state = OneOf(Enum(\"a\"), String, Null) }\nstate = \"a\"\ncode = match state { \"a\" => 0, _ => 1 }\n",
    ] {
        assert_eq!(
            error_message(source),
            "match scrutinee 'state' has no enum type (it is OneOf)"
        );
    }
    // Malformed OneOf shapes (duplicate or dangling branch indices) are
    // message 3 when a Secret branch appears anywhere in the list, and
    // message 2 otherwise. Host-built graphs exercise the ordering that
    // the parser cannot author.
    fn one_of_message(branch_kinds: &[&str]) -> String {
        let mut module = module(
            "schema = { state = Int }\nstate = 1\ncode = match state { \"a\" => 0, _ => 1 }\n",
        );
        let root = module.schema.expect("root");
        let mut ids = Vec::new();
        for kind in branch_kinds {
            let field = match *kind {
                "secret" => {
                    active_core::ir::SchemaField::bare(active_core::types::ActiveType::Secret, None)
                }
                "enum" => active_core::ir::SchemaField::bare(
                    active_core::types::ActiveType::Enum(vec!["a".to_string()]),
                    None,
                ),
                _ => active_core::ir::SchemaField::bare(active_core::types::ActiveType::Int, None),
            };
            ids.push(module.add_node(Node::SchemaField { field }));
        }
        if branch_kinds.contains(&"duplicate") {
            ids.push(ids[0]);
        }
        if branch_kinds.contains(&"dangling") {
            ids.push(active_core::NodeId(u32::MAX));
        }
        let field = active_core::ir::SchemaField {
            typ: active_core::types::ActiveType::OneOf,
            one_of: ids,
            ..active_core::ir::SchemaField::bare(active_core::types::ActiveType::OneOf, None)
        };
        let id = module.add_node(Node::SchemaField { field });
        if let Some(Node::SchemaTable { fields, .. }) = module.get_mut(root) {
            fields.insert("state".to_string(), id);
        }
        let err = active_core::Engine::hermetic()
            .evaluate(&module)
            .expect_err("malformed OneOf");
        match err {
            EvalError::Match { message, .. } => message,
            other => other.to_string(),
        }
    }
    assert_eq!(
        one_of_message(&["enum", "secret", "duplicate"]),
        "cannot match on a secret value: the member would be an oracle"
    );
    assert_eq!(
        one_of_message(&["enum", "duplicate"]),
        "match scrutinee 'state' has no enum type (it is OneOf)"
    );
    assert_eq!(
        one_of_message(&["secret", "dangling"]),
        "cannot match on a secret value: the member would be an oracle"
    );
    // A nested empty OneOf branch is a malformed shape (message 2).
    let mut module =
        module("schema = { state = Int }\nstate = 1\ncode = match state { \"a\" => 0, _ => 1 }\n");
    let root = module.schema.expect("root");
    let empty_one_of = module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField {
            typ: active_core::types::ActiveType::OneOf,
            one_of: Vec::new(),
            ..active_core::ir::SchemaField::bare(active_core::types::ActiveType::OneOf, None)
        },
    });
    let enum_branch = module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField::bare(
            active_core::types::ActiveType::Enum(vec!["a".to_string()]),
            None,
        ),
    });
    let outer = module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField {
            typ: active_core::types::ActiveType::OneOf,
            one_of: vec![empty_one_of, enum_branch],
            ..active_core::ir::SchemaField::bare(active_core::types::ActiveType::OneOf, None)
        },
    });
    if let Some(Node::SchemaTable { fields, .. }) = module.get_mut(root) {
        fields.insert("state".to_string(), outer);
    }
    let engine = Engine::hermetic();
    let error = engine.evaluate(&module).expect_err("nested empty OneOf");
    let message = match error {
        EvalError::Match { message, .. } => message,
        other => other.to_string(),
    };
    assert_eq!(
        message,
        "match scrutinee 'state' has no enum type (it is OneOf)"
    );

    // Round-8 low: a Secret branch nested inside a OneOf branch is still
    // message 3, not an empty plan and not message 5.
    let mut nested_module = parse(
        "schema = { state = Int }\nstate = \"a\"\ncode = match state { _ => 0 }\n",
        "nested-secret",
    )
    .expect("parse");
    let root = nested_module.schema.expect("root");
    let secret_branch = nested_module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField::bare(active_core::types::ActiveType::Secret, None),
    });
    let enum_a = nested_module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField::bare(
            active_core::types::ActiveType::Enum(vec!["a".to_string()]),
            None,
        ),
    });
    let enum_b = nested_module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField::bare(
            active_core::types::ActiveType::Enum(vec!["b".to_string()]),
            None,
        ),
    });
    let nested = nested_module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField {
            typ: active_core::types::ActiveType::OneOf,
            one_of: vec![secret_branch, enum_b],
            ..active_core::ir::SchemaField::bare(active_core::types::ActiveType::OneOf, None)
        },
    });
    let outer = nested_module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField {
            typ: active_core::types::ActiveType::OneOf,
            one_of: vec![enum_a, nested],
            ..active_core::ir::SchemaField::bare(active_core::types::ActiveType::OneOf, None)
        },
    });
    if let Some(Node::SchemaTable { fields, .. }) = nested_module.get_mut(root) {
        fields.insert("state".to_string(), outer);
    }
    let error = Engine::hermetic()
        .evaluate(&nested_module)
        .expect_err("nested secret branch");
    assert_eq!(
        error.to_string(),
        "cannot match on a secret value: the member would be an oracle"
    );

    // Round-8 low: a secret equal to the whole dotted path must not be
    // echoed through the E055 path text.
    let dotted = "schema = { db = Table { password = Enum(\"a\", \"b\") } }\ndb = { password = \"a\" }\nleak = secret(\"db.password\")\ncode = match db.password { \"a\" => 1 }\n";
    let dotted = parse(dotted, "match-dotted-secret").expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let error = engine
        .evaluate(&dotted)
        .expect_err("missing member for the dotted path");
    let text = error.to_string();
    assert!(!text.contains("db.password"), "path leaked: {text}");
    assert!(text.contains("***SECRET***"), "marker missing: {text}");
    assert!(text.contains("missing member 'b'"), "{text}");
}

#[test]
fn match_enum_members_deduplicate() {
    let (value, diagnostics) = evaluate(
        "schema = { state = Enum(\"idle\", \"idle\", \"running\") }\nstate = \"running\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(
        active_core::convert::value_to_json(&value),
        serde_json::json!({"code": 1, "state": "running"})
    );
    // The duplicate member is one member for exhaustiveness, and the
    // missing member is the distinct second member.
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
    );
    assert_eq!(
        message,
        "match scrutinee 'state' is missing member 'running'"
    );
}

#[test]
fn match_mixed_oneof_no_enum_type() {
    let message = error_message(
        "schema = { state = OneOf(Enum(\"idle\", \"running\"), String) }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    assert_eq!(
        message,
        "match scrutinee 'state' has no enum type (it is OneOf)"
    );
    // Terminal table and terminal array each use their own label.
    let table = error_message(
        "schema = { cfg = Table { state = Enum(\"idle\") } }\ncfg = { state = \"idle\" }\ncode = match cfg { _ => 0 }\n",
    );
    assert_eq!(
        table,
        "match scrutinee 'cfg' has no enum type (it is Table)"
    );
    let array = error_message(
        "schema = { cfg = Array<Enum(\"idle\")> }\ncfg = [\"idle\"]\ncode = match cfg { _ => 0 }\n",
    );
    assert_eq!(
        array,
        "match scrutinee 'cfg' has no enum type (it is Array)"
    );
}

#[test]
fn match_lockstep_path_mismatch() {
    let message = error_message(
        "schema = { server = Table { state = Enum(\"idle\", \"running\") } }\nserver = { state = \"idle\" }\ncode = match server.missing { _ => 0 }\n",
    );
    assert_eq!(
        message,
        "match scrutinee 'server.missing' names no schema path"
    );
    // Document path missing: message 13.
    let message = error_message(
        "schema = { server = Table { state = Enum(\"idle\", \"running\") } }\nserver = { other = 1 }\ncode = match server.state { _ => 0 }\n",
    );
    assert_eq!(
        message,
        "match scrutinee 'server.state' does not resolve to the same document and schema path"
    );
}
// ---------------------------------------------------------------------------
// Transform stability
// ---------------------------------------------------------------------------

#[test]
fn match_profile_rewrite_refused() {
    // A profile that rewrites the scrutinee is msg9 even when unselected.
    for source in [
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nprofile \"p\" { state = \"running\" }\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nprofile \"p\" { state = \"idle\" }\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    ] {
        let message = error_message(source);
        assert_eq!(
            message,
            "match on 'state' cannot prove its input and result are stable under a profile or patch"
        );
    }
    // A profile-body match is not root-registered: any profile refuses.
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nx = 1\nprofile \"p\" { x = match state { \"idle\" => 0, \"running\" => 1 } }\n",
    );
    assert_eq!(
        message,
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
    // An annotation-predicate match is not covered by the check-predicate
    // exception: an unrelated profile write refuses.
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nother = \"v\"\nprofile \"p\" { other = \"w\" }\n# @constraint: match state { \"idle\" => true, \"running\" => true }\nx = 1\n",
    );
    assert_eq!(
        message,
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
    // The same annotation predicate with no profile/patch passes.
    let (_, diagnostics) = evaluate(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nother = \"v\"\n# @constraint: match state { \"idle\" => true, \"running\" => true }\nx = 1\n",
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    // A shared node's losing path is still in the footprint.
    let alias_loser = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\na = match state { \"idle\" => 0, \"running\" => 1 }\nb = a\nprofile \"p\" { b = 2 }\n";
    assert_eq!(
        error_message(alias_loser),
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
    // Host-built deep profile wrappers must fail closed as unprovable.
    let mut module = module(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\nprofile \"p\" { state = \"running\" }\n",
    );
    let profile_id = *module.profiles.get("p").expect("profile");
    let mut target = match module.get(profile_id) {
        Some(Node::Table { fields }) => *fields.get("state").expect("state write"),
        _ => panic!("profile table"),
    };
    for _ in 0..300 {
        target = module.add_node(Node::Ref(target));
    }
    if let Some(Node::Table { fields }) = module.get_mut(profile_id) {
        fields.insert("state".to_string(), target);
    }
    let engine = Engine::hermetic();
    let error = engine
        .evaluate(&module)
        .expect_err("deep write is unprovable");
    assert_eq!(error.code(), "E055");
    assert!(error.to_string().contains("cannot prove"), "{error}");
}

#[test]
fn match_patch_rewrite_refused() {
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n@patch(\"state\", \"running\")\n",
    );
    assert_eq!(
        message,
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
    // A patch Set value containing a match is non-root-registered.
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\n@patch(\"other\", match state { \"idle\" => 0, \"running\" => 1 })\n",
    );
    assert_eq!(
        message,
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
    // Round-9 high: non-canonical patch paths and rename sources are
    // canonicalized before the overlap join; otherwise `code[01]` would
    // miss the footprint `code[1]` and replace the Match result.
    for patch in ["@patch(\"code[01]\", 99)", "@patch(\"code[+1]\", 99)"] {
        let source = format!(
            "schema = {{ state = Enum(\"idle\", \"running\") }}\nstate = \"idle\"\ncode = [0, match state {{ \"idle\" => 1, \"running\" => 2 }}]\n{patch}\n"
        );
        assert_eq!(
            error_message(&source),
            "match on 'state' cannot prove its input and result are stable under a profile or patch",
            "{patch}"
        );
    }
    let rename = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = [0, match state { \"idle\" => 1, \"running\" => 2 }]\n@rename(\"code[01]\", \"renamed\")\n";
    assert_eq!(
        error_message(rename),
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
    // Round-10 low: destination-only overlap (source unrelated, target
    // lands on the Match result) must also refuse.
    let rename_destination = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nunrelated = 1\ncode = match state { \"idle\" => 1, \"running\" => 2 }\n@rename(\"unrelated\", \"code\")\n";
    assert_eq!(
        error_message(rename_destination),
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
}

#[test]
fn match_unrelated_profile_allowed() {
    for profile in [None, Some("p")] {
        let source = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nother = 1\nprofile \"p\" { other = 2 }\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n";
        let module = module(source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        if let Some(profile) = profile {
            engine.profile_override = Some(profile.to_string());
        }
        let (_, diagnostics) = engine.evaluate(&module).expect("evaluate");
        assert!(diagnostics.is_empty(), "{profile:?}: {diagnostics:?}");
    }

    // Round-6 M2: a table-to-table profile merge descends only to its
    // leaves. Editing a nested sibling must not overlap the match's
    // scrutinee path.
    let (_, diagnostics) = evaluate(
        "schema = { server = Table { mode = Enum(\"idle\", \"running\"), port = Int } }\nserver = { mode = \"idle\", port = 1 }\ncode = match server.mode { \"idle\" => 0, \"running\" => 1 }\nprofile \"p\" { server = { port = 2 } }\n",
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // A scalar-to-table replacement is a real write at the parent path:
    // descending would hide the overlap, so it must still refuse.
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\nprofile \"p\" { state = { nested = 1 } }\n",
    );
    assert_eq!(
        message,
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );

    // Round-7 H1a: an empty profile table is a replacement, not a
    // table-to-table merge. The Match result's parent path must be
    // written, so stability refuses instead of silently replacing the
    // selected scalar.
    for _ in 0..16 {
        assert_eq!(
            error_message(
                "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\nm = match state { \"idle\" => 0 }\nprofile \"p\" { m = {} }\n",
            ),
            "match on 'state' cannot prove its input and result are stable under a profile or patch"
        );
    }

    // Round-7 H1b: a let target and a same-named root field must not
    // make the base-path classifier depend on HashMap iteration order.
    let collision = "let m = { t = 1 }\nactive_profile = \"p\"\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\nm = match state { \"idle\" => 0 }\nprofile \"p\" { m = {} }\n";
    for _ in 0..32 {
        assert_eq!(
            error_message(collision),
            "match on 'state' cannot prove its input and result are stable under a profile or patch"
        );
    }

    // Round-8 low: a non-empty profile table reaches the base classifier
    // (unlike `m = {}`), so repeating it pins that the base Match result
    // is not treated as a table merge and the verdict is deterministic.
    let collision_table = "let m = { t = 1 }\nactive_profile = \"p\"\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\nm = match state { \"idle\" => 0 }\nprofile \"p\" { m = { t = 2 } }\n";
    for _ in 0..32 {
        assert_eq!(
            error_message(collision_table),
            "match on 'state' cannot prove its input and result are stable under a profile or patch"
        );
    }

    // Round-7 H1c: an Env base may evaluate to a scalar at runtime even
    // though its default is a table. A table-shaped profile write must
    // record the parent path instead of claiming a table merge.
    let env_module = module(
        "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\nout = { m = match state { \"idle\" => 0 } }\nprofile \"p\" { out = env.I9_ROUND7_OUT ?: {} }\n",
    );
    let mut engine = Engine::hermetic();
    engine
        .env
        .insert("I9_ROUND7_OUT".to_string(), "scalar".to_string());
    let error = engine.evaluate(&env_module).expect_err("env scalar base");
    assert_eq!(error.code(), "E055");
    assert!(error.to_string().contains("cannot prove"), "{error}");
}

// ---------------------------------------------------------------------------
// Runtime selection
// ---------------------------------------------------------------------------

#[test]
fn match_runtime_nonmember_wildcard() {
    let (_, diagnostics) = evaluate(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"other\"\ncode = match state { \"idle\" => 0, _ => 9 }\n",
    );
    // The match selects the wildcard and still validates the bad enum
    // value (T003) after the walk.
    assert!(
        diagnostics.iter().any(|d| d.code == "T003"),
        "{diagnostics:?}"
    );
}

#[test]
fn match_runtime_nonmember_no_wildcard() {
    let message = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"other\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    assert_eq!(message, "match scrutinee 'state' evaluated to a non-member");
}

#[test]
fn match_runtime_null_and_kind() {
    let null = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = null\ncode = match state { \"idle\" => 0, _ => 9 }\n",
    );
    assert_eq!(null, "match scrutinee 'state' is null or missing");
    let kind = error_message(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = 7\ncode = match state { \"idle\" => 0, _ => 9 }\n",
    );
    assert_eq!(kind, "match scrutinee 'state' did not evaluate to a string");
}

#[test]
fn match_e055_order_is_total() {
    // Pairwise boundaries pinned in the design.
    assert_eq!(
        error_message("schema = { s = Table { state = Enum(\"idle\") } }\ns = { other = 1 }\ncode = match s.state { _ => 0 }\n"),
        "match scrutinee 's.state' does not resolve to the same document and schema path"
    );
    assert_eq!(
        error_message("schema = { state = Enum(\"idle\") }\nstate = secret(\"x\")\ncode = match state { _ => 0 }\n"),
        "cannot match on a secret value: the member would be an oracle"
    );
    assert_eq!(
        error_message("schema = { state = Int }\nstate = 1\ncode = match state { _ => 0 }\n"),
        "match scrutinee 'state' has no enum type (it is Int)"
    );
    assert_eq!(
        error_message("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\nprofile \"p\" { state = \"x\" }\ncode = match state { \"bogus\" => 0, _ => 1 }\n"),
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
    assert_eq!(
        error_message("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { _ => 0, _ => 1 }\n"),
        "duplicate wildcard arm"
    );
    assert_eq!(
        error_message("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { _ => 0, \"idle\" => 1 }\n"),
        "wildcard arm must be last"
    );
    assert_eq!(
        error_message("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"bogus\" => 0, \"bogus\" => 1 }\n"),
        "match arm 'bogus' is not a member of the enum"
    );
    assert_eq!(
        error_message("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"idle\" => 1 }\n"),
        "duplicate arm for member 'idle'"
    );
    assert_eq!(
        error_message("schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n"),
        "match scrutinee 'state' is missing member 'running'"
    );

    // The closed 13-message fixture set, one name per message, so the
    // checkpoint can cite each message by its exact fixture.
    let fixtures = [
        ("msg1", "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match missing { _ => 0 }\n", "match scrutinee 'missing' names no schema path"),
        ("msg2", "schema = { state = Int }\nstate = 1\ncode = match state { _ => 0 }\n", "match scrutinee 'state' has no enum type (it is Int)"),
        ("msg3", "schema = { state = Enum(\"idle\") }\nstate = secret(\"x\")\ncode = match state { _ => 0 }\n", "cannot match on a secret value: the member would be an oracle"),
        ("msg4", "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n", "match scrutinee 'state' is missing member 'running'"),
        ("msg5", "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"bogus\" => 0 }\n", "match arm 'bogus' is not a member of the enum"),
        ("msg6", "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"idle\" => 1 }\n", "duplicate arm for member 'idle'"),
        ("msg7", "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { _ => 0, \"idle\" => 1 }\n", "wildcard arm must be last"),
        ("msg8", "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { _ => 0, _ => 1 }\n", "duplicate wildcard arm"),
        ("msg9", "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\nprofile \"p\" { state = \"x\" }\ncode = match state { _ => 0 }\n", "match on 'state' cannot prove its input and result are stable under a profile or patch"),
        ("msg10", "schema = { state = Enum(\"idle\") }\nstate = \"other\"\ncode = match state { \"idle\" => 0 }\n", "match scrutinee 'state' evaluated to a non-member"),
        ("msg11", "schema = { state = Enum(\"idle\") }\nstate = null\ncode = match state { _ => 0 }\n", "match scrutinee 'state' is null or missing"),
        ("msg12", "schema = { state = Enum(\"idle\") }\nstate = 1\ncode = match state { _ => 0 }\n", "match scrutinee 'state' did not evaluate to a string"),
        ("msg13", "schema = { server = Table { state = Enum(\"idle\") } }\nserver = { other = 1 }\ncode = match server.state { _ => 0 }\n", "match scrutinee 'server.state' does not resolve to the same document and schema path"),
    ];
    for (name, source, expected) in fixtures {
        assert_eq!(error_message(source), expected, "{name}");
    }

    // Round-5 L1: the runtime compares `scrutinee`, so the static plan
    // must describe that same terminal. Host-built IR cannot pair an
    // innocent public path with a different value to bypass the guard.
    let mut host = module(
        "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
    );
    let root = host.root.expect("root");
    let match_id = match host.get(root) {
        Some(Node::Table { fields }) => *fields.get("code").expect("code"),
        _ => panic!("root"),
    };
    let decoy = host.add_node(Node::Literal(Value::String("idle".to_string())));
    if let Some(Node::Match { scrutinee, .. }) = host.get_mut(match_id) {
        *scrutinee = decoy;
    }
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let error = engine.evaluate(&host).expect_err("decoupled scrutinee");
    assert_eq!(error.code(), "E055");
    assert_eq!(
        error.to_string(),
        "match scrutinee 'state' does not resolve to the same document and schema path"
    );

    // Round-5 L2: an unprovable profile-write set is a stability
    // failure only after resolution and classification. A bad path must
    // still report msg1 even when a host-built profile is too deep to
    // prove.
    let mut host = module(
        "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match missing { _ => 0 }\n",
    );
    let leaf = host.add_node(Node::Literal(Value::Int(1)));
    let mut profile = leaf;
    for index in 0..258 {
        let mut fields = indexmap::IndexMap::new();
        fields.insert(format!("k{index}"), profile);
        profile = host.add_node(Node::Table { fields });
    }
    host.profiles.insert("deep".to_string(), profile);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let error = engine.evaluate(&host).expect_err("deep profile");
    assert_eq!(error.code(), "E055");
    assert_eq!(
        error.to_string(),
        "match scrutinee 'missing' names no schema path"
    );

    // Round-6 M3: twelve independent checks over one shared 90k-node
    // expression DAG. Each rule has its own visit budget; the twelfth
    // rule must not inherit earlier rules' work as a false T009.
    let mut wide =
        module("schema = { state = Enum(\"idle\"), check { c = true } }\nstate = \"idle\"\n");
    let schema = wide.schema.expect("schema");
    let template = wide
        .schema_checks
        .get(&schema)
        .and_then(|rules| rules.first())
        .cloned()
        .expect("check rule");
    let mut layer: Vec<_> = (0..45_000u32)
        .map(|_| wide.add_node(Node::Literal(Value::Bool(true))))
        .collect();
    while layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let rhs = wide.add_node(Node::Literal(Value::Bool(true)));
            let next = wide.add_node(Node::Binary {
                op: active_core::BinOp::And,
                lhs: pair[0],
                rhs: if pair.len() == 2 { pair[1] } else { rhs },
            });
            wide.add_edge(pair[0], next);
            if pair.len() == 2 {
                wide.add_edge(pair[1], next);
            } else {
                wide.add_edge(rhs, next);
            }
            next_layer.push(next);
        }
        layer = next_layer;
    }
    let tip = layer[0];
    let mut rule = template.clone();
    rule.expr = tip;
    wide.schema_checks.insert(schema, vec![rule; 12]);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    // The 90k-node shared chain is deliberately above the default
    // 100k-node budget once expression nodes are counted; this test
    // exercises the rule-local visit budget, not the node ceiling.
    engine.budget.max_nodes = 500_000;
    engine.budget.max_total_value_size = active_core::eval::UNLIMITED;
    let (_, diagnostics) = engine.evaluate(&wide).expect("12 shared-DAG checks");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // Round-7 M3: the same per-rule budget applies to contract-projected
    // checks, not only root checks.
    let mut contract_wide = module(
        "schema = { server = Table { mode = Enum(\"idle\"), contract = Table { ok = Bool, check { c = true } } } }\nserver = { mode = \"idle\", ok = true }\n",
    );
    let contract_root = contract_wide.schema.expect("schema");
    let contract_schema = match contract_wide.get(contract_root) {
        Some(Node::SchemaTable { fields, .. }) => *fields.get("server").expect("server"),
        _ => panic!("root"),
    };
    let contract_schema = match contract_wide.get(contract_schema) {
        Some(Node::SchemaTable { contracts, .. }) => contracts.first().expect("contract").schema,
        _ => panic!("server"),
    };
    let contract_template = contract_wide
        .schema_checks
        .get(&contract_schema)
        .and_then(|rules| rules.first())
        .cloned()
        .expect("contract rule");
    let mut layer: Vec<_> = (0..45_000u32)
        .map(|_| contract_wide.add_node(Node::Literal(Value::Bool(true))))
        .collect();
    while layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let rhs = contract_wide.add_node(Node::Literal(Value::Bool(true)));
            let next = contract_wide.add_node(Node::Binary {
                op: active_core::BinOp::And,
                lhs: pair[0],
                rhs: if pair.len() == 2 { pair[1] } else { rhs },
            });
            contract_wide.add_edge(pair[0], next);
            if pair.len() == 2 {
                contract_wide.add_edge(pair[1], next);
            } else {
                contract_wide.add_edge(rhs, next);
            }
            next_layer.push(next);
        }
        layer = next_layer;
    }
    let tip = layer[0];
    let mut rule = contract_template.clone();
    rule.expr = tip;
    contract_wide
        .schema_checks
        .insert(contract_schema, vec![rule; 12]);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine.budget.max_nodes = 500_000;
    engine.budget.max_total_value_size = active_core::eval::UNLIMITED;
    let (_, diagnostics) = engine
        .evaluate(&contract_wide)
        .expect("12 shared-DAG contract checks");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // The diagnostics row exists exactly once and the explainer exact
    // string is stable; the CLI surfaces it through `explain --from`
    // (there is deliberately no `active explain E055` command).
    let diagnostics_doc = include_str!("../../docs/diagnostics.md");
    assert_eq!(diagnostics_doc.matches("| E055 |").count(), 1);
    let expected = "An exhaustive match refused its scrutinee, arms, or stability. The match path must resolve in lockstep through the document and schema to a closed enum type (or an all-enum OneOf), every member must have an arm unless a wildcard is present, no arm may repeat a member or wildcard or follow the wildcard, and a secret scrutinee is refused. A profile or patch overlapping the match's inputs/result is refused because the selection must remain explained by the final tree. Fix the path, add the missing arm, or remove the overlapping transform; E055 is static, while E002 is the grammar shape and T003 the post-walk value check.";
    assert_eq!(active_core::convert::explain_code("E055"), expected);
    let explained = active_core::convert::explain_all(&[(
        "E055".to_string(),
        Some("state".to_string()),
        Some("3:8-3:13".to_string()),
    )]);
    assert_eq!(explained.len(), 1);
    assert!(
        explained[0].starts_with("E055 state 3:8-3:13: "),
        "{}",
        explained[0]
    );
    assert!(explained[0].contains(expected), "{}", explained[0]);
}

// ---------------------------------------------------------------------------
// Formatter
// ---------------------------------------------------------------------------

#[test]
fn match_fmt_round_trip() {
    let source = "schema = { state = Enum(\"idle\", \"running\", \"done\") }\nstate = \"running\"\ncode = match state { \"idle\" => 0, \"running\" => 1, \"done\" => 2 }\n";
    let module = module(source);
    let formatted =
        active_core::fmt::try_format(&module, active_core::Style::Brace).expect("format");
    assert!(formatted.contains("match state { \"idle\" => 0, \"running\" => 1, \"done\" => 2 }"));
    parse(&formatted, "match-test").expect("reparse");
    let (_, diagnostics) = evaluate(&formatted);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert!(active_core::convert::schema_extract::extract_schema_form(
        &module,
        &SecretProfile::analyze(&module)
    )
    .expect("extract")
    .is_some());
}

// ---------------------------------------------------------------------------
// Schema form
// ---------------------------------------------------------------------------

#[test]
fn match_schema_form_v4_round_trip() {
    let source = "schema = { state = Enum(\"idle\", \"running\"), allowed = String(default = match state { \"idle\" => \"x\", _ => \"y\" }) }\nstate = \"idle\"\nallowed = \"x\"\n";
    let (_m, bytes) = form(source);
    assert_eq!(form_version(&bytes), 4);
    let decoded = module_from_schema_form(&bytes).expect("decode");
    let reencoded = extract_schema_form(&decoded, &SecretProfile::analyze(&decoded))
        .expect("extract")
        .expect("form");
    let decoded_again = module_from_schema_form(&reencoded).expect("decode again");
    assert_eq!(decoded_again.arena.len(), decoded.arena.len());
    // A form-4 Match tag is refused when the version gate is lowered.
    let mut downgraded = bytes.clone();
    downgraded[19..23].copy_from_slice(&3u32.to_le_bytes());
    assert!(module_from_schema_form(&downgraded).is_err());
    // A Match in a contract slot raises form 4 (the contract table is
    // encoded); the decoded form keeps the contract.
    let contract = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), contract = Table { tls = Bool(requires = match server.mode { \"idle\" => \"tls\", _ => \"tls\" }) } } }\nserver = { mode = \"idle\", tls = true }\n";
    let (_, bytes) = form(contract);
    assert_eq!(form_version(&bytes), 4);
    let decoded = module_from_schema_form(&bytes).expect("contract decode");
    let root = decoded.schema.expect("root");
    let server = match decoded.get(root) {
        Some(Node::SchemaTable { fields, .. }) => *fields.get("server").expect("server"),
        _ => panic!("root"),
    };
    assert!(matches!(
        decoded.get(server),
        Some(Node::SchemaTable { contracts, .. }) if !contracts.is_empty()
    ));
    // Identity of the Match inside a schema slot: the scrutinee is
    // path-only, so a different resolved target structure does not change
    // it; a different arm body or path does. The slot field's identity
    // (schema_node_key) is the container that E-encodes the Match.
    fn slot_key(source: &str) -> String {
        let m = module(source);
        let root = m.schema.expect("root");
        let field = match m.get(root) {
            Some(Node::SchemaTable { fields, .. }) => *fields.get("allowed").expect("allowed"),
            _ => panic!("root"),
        };
        active_core::ir::schema_node_key(&m, field).expect("key")
    }
    let a = slot_key(
        "schema = { state = Enum(\"idle\", \"running\"), allowed = String(default = match state { \"idle\" => \"x\", _ => \"y\" }) }\nstate = \"idle\"\nallowed = \"x\"\n",
    );
    let b = slot_key(
        "schema = { state = Int, allowed = String(default = match state { \"idle\" => \"x\", _ => \"y\" }) }\nstate = 1\nallowed = \"x\"\n",
    );
    assert_eq!(a, b, "same-path scrutinee is path-only identity");
    let c = slot_key(
        "schema = { state = Enum(\"idle\", \"running\"), allowed = String(default = match state { \"idle\" => \"z\", _ => \"y\" }) }\nstate = \"idle\"\nallowed = \"z\"\n",
    );
    assert_ne!(a, c, "an arm body difference changes identity");
    let d = slot_key(
        "schema = { state = Enum(\"idle\", \"running\"), other = Enum(\"idle\"), allowed = String(default = match other { \"idle\" => \"x\" }) }\nstate = \"idle\"\nallowed = \"x\"\n",
    );
    assert_ne!(a, d, "a scrutinee path difference changes identity");

    // Round-7 low: a match-free schema form must not pay for the
    // Match-cycle SCC pass. Build a large arena with no Match and
    // extract successfully; the fast path returns before allocation.
    let mut large = module("schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n");
    for index in 0..50_000u32 {
        large.add_node(Node::Literal(Value::Int(index as i64)));
    }
    let profile = SecretProfile::analyze(&large);
    let bytes = extract_schema_form(&large, &profile)
        .expect("match-free extraction")
        .expect("schema present");
    assert_eq!(form_version(&bytes), 2, "feature-free form remains v2");

    // A form-4 document with only plain tables carries contract count 0
    // in every encoded SchemaTable (the Item 8 analogue).
    let plain_contract_free = "schema = { state = Enum(\"idle\", \"running\"), allowed = String(default = match state { \"idle\" => \"x\", _ => \"y\" }) }\nstate = \"idle\"\nallowed = \"x\"\n";
    let (plain, plain_bytes) = form(plain_contract_free);
    let _ = &plain;
    assert_eq!(form_version(&plain_bytes), 4);
    let decoded = module_from_schema_form(&plain_bytes).expect("form-4 plain decode");
    for node in &decoded.arena {
        if let Node::SchemaTable { contracts, .. } = node {
            assert!(contracts.is_empty(), "form-4 plain table count 0");
        }
    }

    // DECODER STRUCTURAL REFUSALS: patch one Match field at a time into a
    // valid form and require ExtractError.
    let base_source = "schema = { state = Enum(\"idle\", \"running\"), allowed = String(default = match state { \"idle\" => \"x\", _ => \"y\" }) }\nstate = \"idle\"\nallowed = \"x\"\n";
    let (_, base) = form(base_source);
    let encoded = find_encoded_match(&base, "state");
    let match_index = node_index_at(&base, encoded.start);
    let schema_index = schema_node_index(&base);
    let valid_arms = [(1u8, Some("idle"), 0u32), (0, None, 0)];
    // The arm bodies are rewritten to the scrutinee index below; these
    // helpers only need a valid index into the same form.
    let scrutinee_index = {
        let mut at = encoded.start + 1;
        let path_count = read_u32(&base, at).expect("path count") as usize;
        at += 4;
        for _ in 0..path_count {
            let (_, end) = read_text(&base, at).expect("path segment");
            at = end;
        }
        read_u32(&base, at).expect("scrutinee")
    };
    let body_index = {
        let mut at = encoded.start + 1;
        let path_count = read_u32(&base, at).expect("path count") as usize;
        at += 4;
        for _ in 0..path_count {
            let (_, end) = read_text(&base, at).expect("path segment");
            at = end;
        }
        let _ = read_u32(&base, at).expect("scrutinee");
        at += 4;
        let arm_count = read_u32(&base, at).expect("arm count") as usize;
        at += 4;
        let mut body = None;
        for _ in 0..arm_count {
            let presence = base[at];
            at += 1;
            if presence == 1 {
                let (_, end) = read_text(&base, at).expect("member");
                at = end;
            }
            let index = read_u32(&base, at).expect("body");
            at += 4;
            if body.is_none() {
                body = Some(index);
            }
        }
        let _ = scrutinee_index;
        body.expect("one body")
    };
    let arms = [
        (valid_arms[0].0, valid_arms[0].1, body_index),
        (valid_arms[1].0, valid_arms[1].1, body_index),
    ];
    let oversize_segment = "x".repeat(1_100_000);
    let wide_segment = "y".repeat(800_000);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty path", encode_match_node(&[], scrutinee_index, &arms)),
        (
            "empty segment",
            encode_match_node(&[""], scrutinee_index, &arms),
        ),
        (
            "dotted segment",
            encode_match_node(&["a.b"], scrutinee_index, &arms),
        ),
        (
            "NUL path segment",
            encode_match_node(&["a\0b"], scrutinee_index, &arms),
        ),
        (
            "overlong path",
            encode_match_node(&vec!["s"; 257], scrutinee_index, &arms),
        ),
        (
            "oversize segment",
            encode_match_node(&[oversize_segment.as_str()], scrutinee_index, &arms),
        ),
        (
            "oversize total path",
            encode_match_node(
                &[
                    wide_segment.as_str(),
                    wide_segment.as_str(),
                    wide_segment.as_str(),
                ],
                scrutinee_index,
                &arms,
            ),
        ),
        (
            "schema-node scrutinee",
            encode_match_node(&["state"], schema_index, &arms),
        ),
        (
            "duplicate member",
            encode_match_node(
                &["state"],
                scrutinee_index,
                &[(1, Some("idle"), body_index), (1, Some("idle"), body_index)],
            ),
        ),
        (
            "duplicate wildcard",
            encode_match_node(
                &["state"],
                scrutinee_index,
                &[(0, None, body_index), (0, None, body_index)],
            ),
        ),
        (
            "wildcard not last",
            encode_match_node(
                &["state"],
                scrutinee_index,
                &[(0, None, body_index), (1, Some("idle"), body_index)],
            ),
        ),
        (
            "bad presence byte",
            encode_match_node(&["state"], scrutinee_index, &[(2, None, body_index)]),
        ),
        (
            "NUL member",
            encode_match_node(
                &["state"],
                scrutinee_index,
                &[(1, Some("a\0b"), body_index), (0, None, body_index)],
            ),
        ),
        (
            "empty member is legal",
            encode_match_node(
                &["state"],
                scrutinee_index,
                &[(1, Some(""), body_index), (0, None, body_index)],
            ),
        ),
        (
            "arm body cycle",
            encode_match_node(
                &["state"],
                scrutinee_index,
                &[(1, Some("idle"), match_index), (0, None, body_index)],
            ),
        ),
        (
            "scrutinee cycle",
            encode_match_node(&["state"], match_index, &arms),
        ),
    ];
    for (name, node) in &cases {
        let patched = replace_match(&base, &encoded, node);
        let decoded = module_from_schema_form(&patched);
        if *name == "empty member is legal" {
            assert!(decoded.is_ok(), "{name}: {decoded:?}");
        } else {
            assert!(decoded.is_err(), "{name}: {decoded:?}");
        }
    }
    // Encoder pre-validation: host-built invalid Match shapes refuse
    // extraction rather than emitting a form the decoder rejects.
    let mut host = module(
        "schema = { state = Enum(\"idle\", \"running\"), allowed = String(default = \"x\") }\nstate = \"idle\"\nallowed = \"x\"\n",
    );
    let root = host.schema.expect("root");
    let field = match host.get(root) {
        Some(Node::SchemaTable { fields, .. }) => *fields.get("allowed").expect("allowed"),
        _ => panic!("root"),
    };
    let default_slot = match host.get(field) {
        Some(Node::SchemaField { field }) => field.default,
        _ => panic!("field"),
    };
    let body = default_slot.expect("default");
    let scrutinee = host.add_node(Node::Ident("state".to_string()));
    let bad_match = host.add_node(Node::Match {
        path: vec!["a.b".to_string()],
        scrutinee,
        arms: vec![MatchArm {
            member: Some("idle".to_string()),
            body,
            span: None,
        }],
    });
    if let Some(Node::SchemaField { field }) = host.get_mut(field) {
        field.default = Some(bad_match);
    }
    let profile = SecretProfile::analyze(&host);
    assert!(extract_schema_form(&host, &profile).is_err(), "bad path");
    // The encoder and decoder share the 256-segment ceiling.
    let long_path: Vec<String> = (0..=256).map(|i| format!("s{i}")).collect();
    let scrutinee = host.add_node(Node::Ident("state".to_string()));
    let long_match = host.add_node(Node::Match {
        path: long_path,
        scrutinee,
        arms: vec![MatchArm {
            member: Some("idle".to_string()),
            body,
            span: None,
        }],
    });
    if let Some(Node::SchemaField { field }) = host.get_mut(field) {
        field.default = Some(long_match);
    }
    let profile = SecretProfile::analyze(&host);
    assert!(
        extract_schema_form(&host, &profile).is_err(),
        "257-segment encoder path"
    );
    // Round-18 low: the codec enforces the same segment/total byte caps
    // as the live Match shape check, at encode time as well as decode.
    if let Some(Node::SchemaField { field }) = host.get_mut(field) {
        field.default = Some(body);
    }
    let oversize_match = host.add_node(Node::Match {
        path: vec![oversize_segment.clone()],
        scrutinee,
        arms: vec![MatchArm {
            member: Some("idle".to_string()),
            body,
            span: None,
        }],
    });
    if let Some(Node::SchemaField { field }) = host.get_mut(field) {
        field.default = Some(oversize_match);
    }
    let profile = SecretProfile::analyze(&host);
    assert!(
        extract_schema_form(&host, &profile).is_err(),
        "oversize encoder segment"
    );
    if let Some(Node::SchemaField { field }) = host.get_mut(field) {
        field.default = Some(body);
    }
    let wide_match = host.add_node(Node::Match {
        path: vec![
            wide_segment.clone(),
            wide_segment.clone(),
            wide_segment.clone(),
        ],
        scrutinee,
        arms: vec![MatchArm {
            member: Some("idle".to_string()),
            body,
            span: None,
        }],
    });
    if let Some(Node::SchemaField { field }) = host.get_mut(field) {
        field.default = Some(wide_match);
    }
    let profile = SecretProfile::analyze(&host);
    assert!(
        extract_schema_form(&host, &profile).is_err(),
        "oversize encoder total path"
    );

    // Swept duplicate members: two distinct authored members that redact
    // to the same text must be refused before any byte is written.
    let mut swept_host = module(
        "s = secret(\"abc\")\nschema = { state = Enum(\"xabc\", \"x***SECRET***\"), allowed = String(default = \"x\") }\nstate = \"xabc\"\nallowed = \"x\"\n",
    );
    let root = swept_host.schema.expect("root");
    let field = match swept_host.get(root) {
        Some(Node::SchemaTable { fields, .. }) => *fields.get("allowed").expect("allowed"),
        _ => panic!("root"),
    };
    let body = match swept_host.get(field) {
        Some(Node::SchemaField { field }) => field.default,
        _ => panic!("field"),
    }
    .expect("default");
    let scrutinee = swept_host.add_node(Node::Ident("state".to_string()));
    let swept_match = swept_host.add_node(Node::Match {
        path: vec!["state".to_string()],
        scrutinee,
        arms: vec![
            MatchArm {
                member: Some("xabc".to_string()),
                body,
                span: None,
            },
            MatchArm {
                member: Some("x***SECRET***".to_string()),
                body,
                span: None,
            },
        ],
    });
    if let Some(Node::SchemaField { field }) = swept_host.get_mut(field) {
        field.default = Some(swept_match);
    }
    let profile = SecretProfile::analyze(&swept_host);
    assert!(
        extract_schema_form(&swept_host, &profile).is_err(),
        "swept duplicate members"
    );
}

#[test]
fn match_schema_form_feature_free_unchanged() {
    // Feature-free schema stays at form 2 byte-identically.
    let (_, bytes) = form("schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\n");
    assert_eq!(form_version(&bytes), 2);
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        hex,
        "6163746976652d6c6976652d736368656d61000200000002000000100100000005000000737461746501000000000000000f08020000000400000069646c650700000072756e6e696e6700000000000000000000000000000000000001000000000000000000000000",
        "the feature-free form is byte-identical"
    );
    // A Match in a check predicate is source-only and does not raise it.
    let (_, bytes) = form(
        "schema = { state = Enum(\"idle\", \"running\"), check { c = match state { \"idle\" => true, \"running\" => false } } }\nstate = \"idle\"\n",
    );
    assert_eq!(form_version(&bytes), 2);
    // A Match redacted to T_REDACTED does not raise the version.
    let source =
        "s = secret(\"abc\")\nschema = { state = String(default = \"x\") }\nstate = \"x\"\n";
    let mut m = module(source);
    let root = m.schema.expect("root");
    let field = match m.get(root) {
        Some(Node::SchemaTable { fields, .. }) => *fields.get("state").expect("state"),
        _ => panic!("root"),
    };
    let arm = m.add_node(Node::Literal(Value::Bool(true)));
    let locator = m.add_node(Node::Literal(Value::String("abc".to_string())));
    let secret_arm = m.add_node(Node::Secret { locator });
    let scrutinee = m.add_node(Node::Ident("state".to_string()));
    let match_id = m.add_node(Node::Match {
        path: vec!["state".to_string()],
        scrutinee,
        arms: vec![
            MatchArm {
                member: Some("idle".to_string()),
                body: secret_arm,
                span: None,
            },
            MatchArm {
                member: None,
                body: arm,
                span: None,
            },
        ],
    });
    // The default slot is a Secret node whose locator is the Match: the
    // slot itself is structural material, so collect/encode substitute
    // T_REDACTED and the Match is never visited (its own version is not
    // raised). A Match only outside the closure also leaves the version.
    let secret = m.add_node(Node::Secret { locator: match_id });
    if let Some(Node::SchemaField { field }) = m.get_mut(field) {
        field.default = Some(secret);
    }
    let profile = SecretProfile::analyze(&m);
    let bytes = extract_schema_form(&m, &profile)
        .expect("extract")
        .expect("form");
    assert_eq!(form_version(&bytes), 2, "redacted Match does not raise");
    module_from_schema_form(&bytes).expect("decode");

    // A Match that lives only in the value tree is outside the schema
    // closure and leaves the version at 2.
    let (_, bytes) = form(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    assert_eq!(form_version(&bytes), 2, "outside-closure Match");
    module_from_schema_form(&bytes).expect("decode");
}

// ---------------------------------------------------------------------------
// Demand cone
// ---------------------------------------------------------------------------

#[test]
fn match_cone_includes_every_arm() {
    let source = "schema = { state = Enum(\"idle\", \"running\", \"done\") }\nstate = \"running\"\nother = { a = 1 }\ncode = match state { \"idle\" => 10, \"running\" => 11, \"done\" => 12 }\n";
    let m = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let outcome = engine
        .evaluate_demanded(&m, &Demand::Cone("code".to_string()))
        .expect("cone");
    assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
    let json = active_core::convert::value_to_pretty_json(&outcome.value);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(parsed["code"], 11);
    // An undemanded match still fails E055 statically.
    let source = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nother = { a = 1 }\ncode = match state { \"idle\" => 1 }\n";
    let m = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let error = engine
        .evaluate_demanded(&m, &Demand::Cone("other".to_string()))
        .expect_err("undemanded match is still checked");
    assert_eq!(error.code(), "E055");
}
// ---------------------------------------------------------------------------
// Resolver wrappers and terminal shapes
// ---------------------------------------------------------------------------

#[test]
fn match_through_ref_table() {
    // Root wrappers resolve the authored path; a root wrapper cycle is
    // msg13; a shared root/nested table resolves the authored path.
    let source = "schema = { outer = Table { state = Enum(\"idle\", \"running\") } }\nouter = { state = \"idle\" }\ncode = match outer.state { \"idle\" => 1, \"running\" => 2 }\n";
    let (_, diagnostics) = evaluate(source);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // A wrapper on the root table itself: the resolver dereferences it for
    // the authored path (and the parser-side resolver would too). The
    // edge makes the wrapper evaluate to the wrapped table.
    let mut m = module(
        "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
    );
    let root = m.root.expect("root");
    let wrapper = m.add_node(Node::Semantic {
        tag: active_core::ir::SemanticTag::Prompt,
        inner: root,
    });
    m.add_edge(root, wrapper);
    m.root = Some(wrapper);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, diagnostics) = engine.evaluate(&m).expect("evaluate");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // Root itself wrapped in a cycle is msg13.
    let mut m = module(
        "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
    );
    let root = m.root.expect("root");
    let cyc = m.add_node(Node::Ref(root));
    if let Some(Node::Ref(target)) = m.get_mut(cyc) {
        *target = cyc;
    }
    m.root = Some(cyc);
    let _ = root;
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let error = engine.evaluate(&m).expect_err("root cycle");
    assert_eq!(error.code(), "E055");
    assert!(
        error
            .to_string()
            .contains("does not resolve to the same document and schema path"),
        "{error}"
    );

    // Shared root/nested table resolves by authored path.
    let shared = "schema = { state = Enum(\"idle\", \"running\") }\nnested = { state = \"idle\" }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n";
    let (_, diagnostics) = evaluate(shared);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
}

#[test]
fn match_through_semantic_and_apply_constraint_wrappers() {
    for wrapper in ["semantic", "constraint"] {
        let source = match wrapper {
            "semantic" => "schema = { state = Enum(\"idle\", \"running\") }\nstate = @prompt \"\"\"\nidle\n\"\"\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
            _ => "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0, \"running\" => 1 }\n",
        };
        let (_, diagnostics) = evaluate(source);
        assert!(diagnostics.is_empty(), "{wrapper}: {diagnostics:?}");
    }
}

#[test]
fn match_ref_cycle_is_msg13() {
    // A host-built Ref cycle at the scrutinee is msg13.
    let mut module = module(
        "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
    );
    let root = module.root.expect("root");
    let a = module.add_node(Node::Ref(active_core::NodeId(0)));
    let b = module.add_node(Node::Ref(a));
    if let Some(Node::Ref(target)) = module.get_mut(a) {
        *target = b;
    }
    if let Some(Node::Table { fields }) = module.get_mut(root) {
        fields.insert("state".to_string(), a);
    }
    let match_id = match module.get(root) {
        Some(Node::Table { fields }) => *fields.get("code").expect("code"),
        _ => panic!("root"),
    };
    if let Some(Node::Match { scrutinee, .. }) = module.get_mut(match_id) {
        *scrutinee = a;
    }
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let error = engine.evaluate(&module).expect_err("cycle");
    assert_eq!(error.code(), "E055");
    assert!(
        error
            .to_string()
            .contains("does not resolve to the same document and schema path"),
        "{error}"
    );

    // Round-13 low: host-built Match paths must satisfy the parser and
    // schema-form shape limits (non-empty, no empty/dotted segment, at
    // most 256 segments); each invalid shape is the closed E055 msg13.
    let bad_paths = [
        Vec::<String>::new(),
        vec![String::new()],
        vec!["state".to_string(), String::new()],
        vec!["state.inner".to_string()],
        vec!["s".to_string(); 257],
    ];
    for bad_path in bad_paths {
        if let Some(Node::Match { path, .. }) = module.get_mut(match_id) {
            *path = bad_path.clone();
        }
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        let error = engine
            .evaluate(&module)
            .expect_err("invalid host-built match path");
        assert_eq!(error.code(), "E055", "{bad_path:?}");
        assert!(
            error
                .to_string()
                .contains("does not resolve to the same document and schema path"),
            "{bad_path:?}: {error}"
        );
    }
}

#[test]
fn match_contract_only_field_is_msg1() {
    let message = error_message(
        "schema = { server = Table { contract = Table { tls = Bool } } }\nserver = { tls = true }\ncode = match server.tls { _ => 0 }\n",
    );
    assert_eq!(message, "match scrutinee 'server.tls' names no schema path");
}

#[test]
fn match_bare_table_field_descent_is_msg13() {
    let message = error_message(
        "schema = { server = Table, state = Enum(\"idle\") }\nserver = { state = \"idle\" }\ncode = match server.state { _ => 0 }\n",
    );
    assert_eq!(
        message,
        "match scrutinee 'server.state' does not resolve to the same document and schema path"
    );
}

// ---------------------------------------------------------------------------
// Dead predicates and cone
// ---------------------------------------------------------------------------

#[test]
fn match_dead_check_predicate_still_checked() {
    // A Match in a dead check predicate still refuses E055, through both
    // active check and evaluation.
    let source = "schema = { state = Enum(\"idle\", \"running\"), other = Enum(\"a\"), check { c = other == \"b\" && match state { \"idle\" => true } } }\nstate = \"idle\"\nother = \"a\"\n";
    // Direct engine assertions: CLI check and eval both route through
    // evaluate_walk, so the same static verdict is inherited by both.
    assert_eq!(
        eval_codes(source),
        vec!["E055"],
        "dead check predicate still E055"
    );
    // Combined-invalid: a recursive comprehension + an invalid match ->
    // E061 only, on both surfaces.
    let combined = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nlet xs = [xs for x in [1]]\ncode = match state { \"idle\" => 0 }\n";
    assert_eq!(eval_codes(combined), vec!["E061"]);
    // Contract-check sub-case: the scrutinee reads the final root tree,
    // arms resolve against the projected table, and a failing rule is the
    // single T011.
    let contract = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => tls } } } } }\nserver = { mode = \"idle\", tls = false }\n";
    let codes = eval_codes(contract);
    assert!(codes.contains(&"T011".to_string()), "{codes:?}");
    let clean_contract = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => true, \"running\" => false } } } } }\nserver = { mode = \"idle\", tls = false }\n";
    assert!(eval_codes(clean_contract).is_empty(), "clean contract");
    // A projected field read through a let is still an arm dependency at
    // the contract's owner path; the stability guard must see it.
    // A direct projected-field read overlaps the owner-qualified path.
    let projected_overlap = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => false } } } } }\nserver = { mode = \"idle\", tls = false }\nprofile \"p\" { server = { tls = true } }\n";
    assert_eq!(
        error_message(projected_overlap),
        "match on 'server.mode' cannot prove its input and result are stable under a profile or patch"
    );
    // A let alias inside the arm is resolved in its definition scope and
    // still maps back to the contract owner's projected path.
    let let_overlap = "let chosen = server.tls\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } } } }\nserver = { mode = \"idle\", tls = false }\nprofile \"p\" { server = { tls = true } }\n";
    assert_eq!(
        error_message(let_overlap),
        "match on 'server.mode' cannot prove its input and result are stable under a profile or patch"
    );
    // The canonical owner join handles a root-level contract without
    // inventing a leading dot in the projected path.
    let root_contract = "schema = { state = Enum(\"idle\", \"running\"), contract = Table { tls = Bool, check { c = match state { \"idle\" => tls, \"running\" => false } } } }\nstate = \"idle\"\ntls = false\nprofile \"p\" { tls = true }\n";
    assert_eq!(
        error_message(root_contract),
        "match on 'state' cannot prove its input and result are stable under a profile or patch"
    );
    // A control that rewrites an unrelated path remains clean.
    let unrelated = "schema = { state = Enum(\"idle\", \"running\"), other = Int, contract = Table { tls = Bool, check { c = match state { \"idle\" => tls, \"running\" => false } } } }\nstate = \"idle\"\ntls = true\nother = 1\nprofile \"p\" { other = 2 }\n";
    let unrelated_codes = eval_codes(unrelated);
    assert!(
        unrelated_codes.is_empty(),
        "unrelated profile write: {unrelated_codes:?}"
    );

    // L-P23 arm diagnostics: a non-selected arm's unresolved name is not
    // silently dropped. It surfaces once, and the selected arm still
    // decides the rule.
    let warning = "schema = { state = Enum(\"idle\", \"running\"), check { c = match state { \"idle\" => true, \"running\" => missing } } }\nstate = \"idle\"\n";
    let codes = eval_codes(warning);
    assert_eq!(
        codes.iter().filter(|code| *code == "W001").count(),
        1,
        "one arm warning: {codes:?}"
    );
    assert!(!codes.iter().any(|code| code == "T009"), "{codes:?}");

    // Arm-local resolution is the ordinary check resolution, not a bare
    // root-key existence test: authored Ref paths resolve through the
    // final tree, so a selected dotted name never false-positives.
    let selected_dotted = "schema = { state = Enum(\"idle\", \"running\"), server = Table { tls = Bool }, check { c = match state { \"idle\" => server.tls, \"running\" => false } } }\nstate = \"idle\"\nserver = { tls = true }\n";
    assert!(eval_codes(selected_dotted).is_empty(), "selected Ref path");
    let nonselected_dotted = "schema = { state = Enum(\"idle\", \"running\"), server = Table { tls = Bool }, check { c = match state { \"idle\" => true, \"running\" => server.tls } } }\nstate = \"idle\"\nserver = { tls = true }\n";
    assert!(
        eval_codes(nonselected_dotted).is_empty(),
        "non-selected Ref path"
    );
    // A bare root key resolves in either arm position.
    let selected_bare = "schema = { state = Enum(\"idle\", \"running\"), check { c = match state { \"idle\" => other, \"running\" => false } } }\nstate = \"idle\"\nother = true\n";
    assert!(eval_codes(selected_bare).is_empty(), "selected root key");
    let nonselected_bare = "schema = { state = Enum(\"idle\", \"running\"), check { c = match state { \"idle\" => true, \"running\" => other } } }\nstate = \"idle\"\nother = true\n";
    assert!(
        eval_codes(nonselected_bare).is_empty(),
        "non-selected root key"
    );

    // Contract arms resolve against the projected table first; a
    // resolvable projected name never warns, selected or not.
    let contract_nonselected_tls = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => true, \"running\" => tls } } } } }\nserver = { mode = \"idle\", tls = true }\n";
    assert!(
        eval_codes(contract_nonselected_tls).is_empty(),
        "non-selected projected name"
    );
    let contract_selected_tls = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => false } } } } }\nserver = { mode = \"idle\", tls = false }\n";
    let codes = eval_codes(contract_selected_tls);
    assert!(!codes.iter().any(|code| code == "W001"), "{codes:?}");
    assert!(codes.contains(&"T011".to_string()), "{codes:?}");

    // Round-7 low: a selected arm that cannot be evaluated in predicate
    // scope is an ordinary unevaluable predicate (T009), not a fatal
    // S003. The main walk keeps S003 for its own missing arm values.
    let missing_arm = "schema = { state = Enum(\"idle\"), check { c = match state { \"idle\" => missing } } }\nstate = \"idle\"\n";
    let check_module = module(missing_arm);
    let (_, diagnostics) = Engine::hermetic()
        .evaluate(&check_module)
        .expect("unevaluable check is not fatal");
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "T009"),
        "{diagnostics:?}"
    );
    assert!(
        !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "S003"),
        "{diagnostics:?}"
    );

    // The same selected-arm rule in an annotation predicate is
    // unevaluable (no T006 false/violation), not fatal.
    let annotation = "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\n# @constraint: match state { \"idle\" => missing }\ny = true\n";
    let annotation_module = module(annotation);
    let (_, diagnostics) = Engine::hermetic()
        .evaluate(&annotation_module)
        .expect("unevaluable annotation is not fatal");
    assert!(
        !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "S003"),
        "{diagnostics:?}"
    );

    // An unresolvable name in a non-selected contract arm still warns once.
    let contract_warning = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => true, \"running\" => missing } } } } }\nserver = { mode = \"idle\", tls = false }\n";
    let codes = eval_codes(contract_warning);
    assert_eq!(
        codes.iter().filter(|code| *code == "W001").count(),
        1,
        "one contract arm warning: {codes:?}"
    );

    // A check comparison sees material only through the selected arm.
    // A selected material value is incomparable (T009), exactly like a
    // direct material reference; an unselected secret arm does not make
    // the comparison fail.
    let material = "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = \"ABC\" }\nx = \"ABC\"\nschema = { state = Enum(\"idle\"), check { c = (match state { \"idle\" => x }) == \"ABC\" } }\nstate = \"idle\"\n";
    assert_eq!(eval_codes(material), vec!["T009"], "selected material arm");
    let unselected_material = "a = secret(\"hunter2\")\nx = \"ok\"\nschema = { state = Enum(\"idle\", \"running\"), check { c = (match state { \"idle\" => x, \"running\" => a }) == \"ok\" } }\nstate = \"idle\"\n";
    assert!(
        eval_codes(unselected_material).is_empty(),
        "unselected secret arm stays out of the comparison"
    );
    let composite = "a = { x = secret(\"hunter2\") }\nschema = { state = Enum(\"idle\"), check { c = (match state { \"idle\" => a }) == a } }\nstate = \"idle\"\n";
    assert_eq!(
        eval_codes(composite),
        vec!["T009"],
        "selected composite arm"
    );

    // Contract scope uses the same rule: projected-field arms decide
    // the rule, and a failing selected arm yields the single T011.
    let contract = "schema = { server = Table { mode = Enum(\"idle\"), tls = Bool, contract = Table { tls = Bool, check { c = (match server.mode { \"idle\" => tls }) == true } } } }\nserver = { mode = \"idle\", tls = false }\n";
    assert_eq!(
        eval_codes(contract),
        vec!["T011"],
        "contract selected arm decides"
    );
    let contract_unselected = "a = secret(\"hunter2\")\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = (match server.mode { \"idle\" => tls, \"running\" => a }) == true } } } }\nserver = { mode = \"idle\", tls = true }\n";
    assert!(
        eval_codes(contract_unselected).is_empty(),
        "contract unselected secret"
    );

    // Annotation constraints use the same selected-arm boundary.
    let annotation = "a = { x = secret(\"hunter2\") }\nschema = { state = Enum(\"idle\") }\n# @constraint: (match state { \"idle\" => a }) == a\ny = 1\nstate = \"idle\"\n";
    let m = module(annotation);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, diagnostics) = engine.evaluate(&m).expect("evaluate");
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "T006"),
        "{diagnostics:?}"
    );

    // Round-5 M4: annotation predicates are host-extensible IR. A 10k
    // unary chain and a cyclic unary expression must both terminate on
    // the default test-thread stack; the shared depth bound returns an
    // unevaluable predicate without aborting the process. These nodes
    // are predicate-only, so they stay out of the ordinary value walk.
    let deep_annotation = |cyclic: bool| {
        let mut m = module(
            "schema = { state = Enum(\"idle\") }\n# @constraint: true\ny = true\nstate = \"idle\"\n",
        );
        let ann_id = *m.annotations.keys().next().expect("annotation");
        let mut target = m.add_node(Node::Literal(Value::Bool(true)));
        if cyclic {
            let node = m.add_node(Node::Unary {
                op: active_core::UnOp::Not,
                expr: target,
            });
            if let Some(Node::Unary { expr, .. }) = m.get_mut(node) {
                *expr = node;
            }
            m.check_nodes.insert(node);
            target = node;
        } else {
            for _ in 0..10_000 {
                let next = m.add_node(Node::Unary {
                    op: active_core::UnOp::Not,
                    expr: target,
                });
                m.add_edge(target, next);
                m.check_nodes.insert(next);
                target = next;
            }
        }
        for annotation in m.annotations.get_mut(&ann_id).expect("annotation") {
            if let active_core::AnnotationKind::Constraint { expr, .. } = &mut annotation.kind {
                *expr = target;
            }
        }
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        let (value, diagnostics) = engine
            .evaluate(&m)
            .expect("host-built annotation must terminate");
        assert_eq!(
            active_core::convert::value_to_json(&value)["y"],
            serde_json::json!(true)
        );
        assert!(
            !diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "T006"),
            "the over-depth predicate is unevaluable, not a false constraint: {diagnostics:?}"
        );
    };
    deep_annotation(false);
    deep_annotation(true);

    // Round-11 medium: a contract check arm that reads a let alias of a
    // projected field resolves through the binding to `server.tls`; no
    // spurious W001/T009, clean when true and T011 when false.
    let contract_let_clean = "let chosen = server.tls\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } } } }\nserver = { mode = \"idle\", tls = true }\n";
    let codes = eval_codes(contract_let_clean);
    assert!(codes.is_empty(), "let-alias contract clean: {codes:?}");
    let contract_let_fail = "let chosen = server.tls\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } } } }\nserver = { mode = \"idle\", tls = false }\n";
    let codes = eval_codes(contract_let_fail);
    assert!(
        codes.contains(&"T011".to_string()),
        "let-alias contract T011: {codes:?}"
    );
    assert!(!codes.iter().any(|code| code == "W001"), "{codes:?}");
    assert!(!codes.iter().any(|code| code == "T009"), "{codes:?}");
    let root_let_clean = "let chosen = server.tls\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool }, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } }\nserver = { mode = \"idle\", tls = true }\n";
    let codes = eval_codes(root_let_clean);
    assert!(codes.is_empty(), "let-alias root check clean: {codes:?}");

    // Round-12 high: a contract arm that is a single-segment Ref to a
    // root key with the same name still reads the projected table field
    // (`server.tls`), so a profile write to that field must be refused;
    // without the profile the projected field decides the rule.
    let projected_ref_overlap = "schema = { tls = Bool, server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => false } } } } }\ntls = true\nserver = { mode = \"idle\", tls = false }\nprofile \"p\" { server = { tls = true } }\n";
    assert_eq!(
        error_message(projected_ref_overlap),
        "match on 'server.mode' cannot prove its input and result are stable under a profile or patch"
    );
    let projected_ref_clean = "schema = { tls = Bool, server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => false } } } } }\ntls = true\nserver = { mode = \"idle\", tls = true }\n";
    let codes = eval_codes(projected_ref_clean);
    assert!(
        codes.is_empty(),
        "projected single-segment Ref clean: {codes:?}"
    );
    let projected_ref_fail = "schema = { tls = Bool, server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => false } } } } }\ntls = true\nserver = { mode = \"idle\", tls = false }\n";
    let codes = eval_codes(projected_ref_fail);
    assert_eq!(
        codes,
        vec!["T011"],
        "projected single-segment Ref uses server.tls, not root tls"
    );
    let projected_alias_overlap = "schema = { tls = Bool, server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } } } }\ntls = true\nlet chosen = tls\nserver = { mode = \"idle\", tls = false }\nprofile \"p\" { server = { tls = true } }\n";
    assert_eq!(
        error_message(projected_alias_overlap),
        "match on 'server.mode' cannot prove its input and result are stable under a profile or patch"
    );

    // Round-12 low: a nested let in a brace table keeps a relative
    // authored spelling; a root check arm naming it resolves through
    // the inner Ref to the root path (`server.tls`) without spurious
    // W001/T009.
    let nested_let_clean = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool }, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } }\nserver {\n  mode = \"idle\"\n  tls = true\n  let chosen = tls\n}\n";
    let codes = eval_codes(nested_let_clean);
    assert!(codes.is_empty(), "nested-let alias clean: {codes:?}");
    let nested_let_fail = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool }, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } }\nserver {\n  mode = \"idle\"\n  tls = false\n  let chosen = tls\n}\n";
    let nested_let_module = module(nested_let_fail);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let nested_diags = match engine.evaluate(&nested_let_module) {
        Ok((_, diagnostics)) => diagnostics,
        Err(EvalError::ValidationFailed { diagnostics }) => diagnostics,
        Err(error) => panic!("nested-let root check failed unexpectedly: {error:?}"),
    };
    assert!(
        nested_diags
            .iter()
            .any(|diagnostic| diagnostic.code == "T009"
                && diagnostic.message == "check 'c' failed"),
        "nested-let alias evaluates to false: {nested_diags:?}"
    );
    assert!(
        !nested_diags
            .iter()
            .any(|diagnostic| diagnostic.code == "W001"),
        "nested-let alias must not warn: {nested_diags:?}"
    );
    assert!(
        !nested_diags
            .iter()
            .any(|diagnostic| diagnostic.message.contains("could not be evaluated")),
        "nested-let alias must be evaluable: {nested_diags:?}"
    );
    // Contract-scope variant: clean when true, T011 when false, never W001.
    let nested_contract_clean = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } } } }\nserver {\n  mode = \"idle\"\n  tls = true\n  let chosen = tls\n}\n";
    let codes = eval_codes(nested_contract_clean);
    assert!(codes.is_empty(), "nested-let contract clean: {codes:?}");
    let nested_contract_fail = "schema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } } } }\nserver {\n  mode = \"idle\"\n  tls = false\n  let chosen = tls\n}\n";
    let codes = eval_codes(nested_contract_fail);
    assert_eq!(codes, vec!["T011"], "nested-let contract T011: {codes:?}");

    // Round-13 high: a root field that is itself a Ref alias (`tls =
    // other`) still occupies the document path `tls`; a contract arm
    // reading `tls` must record the projected `server.tls` path, not the
    // alias target `other`.
    let projected_alias_target_overlap = "other = true\ntls = other\nschema = { tls = Bool, server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => false } } } } }\nactive_profile = \"p\"\nserver = { mode = \"idle\", tls = false }\nprofile \"p\" { server = { tls = true } }\n";
    assert_eq!(
        error_message(projected_alias_target_overlap),
        "match on 'server.mode' cannot prove its input and result are stable under a profile or patch"
    );
    let projected_alias_target_fail = "other = true\ntls = other\nschema = { tls = Bool, server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => false } } } } }\nserver = { mode = \"idle\", tls = false }\n";
    let codes = eval_codes(projected_alias_target_fail);
    assert_eq!(
        codes,
        vec!["T011"],
        "contract arm reads server.tls, not the root alias target"
    );
    let projected_alias_target_clean = "other = true\ntls = other\nschema = { tls = Bool, server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool, contract = Table { tls = Bool, check { c = match server.mode { \"idle\" => tls, \"running\" => false } } } } }\nserver = { mode = \"idle\", tls = true }\n";
    let codes = eval_codes(projected_alias_target_clean);
    assert!(
        codes.is_empty(),
        "projected alias-target contract clean: {codes:?}"
    );

    // Round-13 high: a nested let keeps its real qualified path
    // (`server.tls`) even when a same-named root key exists. The root
    // key must not satisfy the arm or bypass material redaction.
    let nested_let_collision_fail = "tls = true\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool }, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } }\nserver {\n  mode = \"idle\"\n  tls = false\n  let chosen = tls\n}\n";
    let collision_module = module(nested_let_collision_fail);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let collision_diags = match engine.evaluate(&collision_module) {
        Ok((_, diagnostics)) => diagnostics,
        Err(EvalError::ValidationFailed { diagnostics }) => diagnostics,
        Err(error) => panic!("nested-let collision failed unexpectedly: {error:?}"),
    };
    assert!(
        collision_diags
            .iter()
            .any(|diagnostic| diagnostic.code == "T009"
                && diagnostic.message == "check 'c' failed"),
        "nested let reads server.tls, not same-named root tls: {collision_diags:?}"
    );
    assert!(
        !collision_diags
            .iter()
            .any(|diagnostic| diagnostic.code == "W001"
                || diagnostic.message.contains("could not be evaluated")),
        "nested-let collision must stay evaluable: {collision_diags:?}"
    );
    let nested_let_collision_clean = "tls = false\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool }, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } }\nserver {\n  mode = \"idle\"\n  tls = true\n  let chosen = tls\n}\n";
    let codes = eval_codes(nested_let_collision_clean);
    assert!(
        codes.is_empty(),
        "nested-let collision clean reads server.tls=true: {codes:?}"
    );
    let nested_let_material = "tls = true\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool }, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } }\nserver {\n  mode = \"idle\"\n  tls = secret(\"hunter2\")\n  let chosen = tls\n}\n";
    let material_module = module(nested_let_material);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let material_diags = match engine.evaluate(&material_module) {
        Ok((_, diagnostics)) => diagnostics,
        Err(EvalError::ValidationFailed { diagnostics }) => diagnostics,
        Err(error) => panic!("nested-let material failed unexpectedly: {error:?}"),
    };
    assert!(
        material_diags.iter().any(
            |diagnostic| diagnostic.code == "T009" && diagnostic.message.contains("got secret")
        ),
        "nested-let material arm must be unevaluable: {material_diags:?}"
    );
    assert!(
        material_diags
            .iter()
            .all(|diagnostic| !diagnostic.message.contains("hunter2")),
        "nested-let material must not leak: {material_diags:?}"
    );
    let nested_let_profile_root = "tls = true\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool }, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } }\nserver {\n  mode = \"idle\"\n  tls = false\n  let chosen = tls\n}\nactive_profile = \"p\"\nprofile \"p\" { tls = true }\n";
    let codes = eval_codes(nested_let_profile_root);
    assert_eq!(
        codes,
        vec!["T009"],
        "root tls write must not become the nested let's dependency"
    );
    let nested_let_profile_server = "tls = true\nschema = { server = Table { mode = Enum(\"idle\", \"running\"), tls = Bool }, check { c = match server.mode { \"idle\" => chosen, \"running\" => false } } }\nserver {\n  mode = \"idle\"\n  tls = false\n  let chosen = tls\n}\nactive_profile = \"p\"\nprofile \"p\" { server = { tls = true } }\n";
    assert_eq!(
        error_message(nested_let_profile_server),
        "match on 'server.mode' cannot prove its input and result are stable under a profile or patch"
    );

    // Round-15 low: a shared-node alias in a check predicate must cover
    // every document alias path, so a profile write to either `alias` or
    // `other` overlaps and is refused msg9.
    let shared_base = "schema = { state = Enum(\"idle\", \"running\"), alias = Bool, other = Bool, check { c = match state { \"idle\" => alias, \"running\" => false } } }\nstate = \"idle\"\nalias = true\nother = true\n";
    let share_alias = |m: &mut active_core::Module| {
        let root = m.root.expect("root");
        if let Some(Node::Table { fields }) = m.get_mut(root) {
            let alias_node = *fields.get("alias").expect("alias");
            fields.insert("other".to_string(), alias_node);
        }
    };
    let mut shared_clean = module(shared_base);
    share_alias(&mut shared_clean);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, diagnostics) = engine
        .evaluate(&shared_clean)
        .expect("shared alias clean check");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    for (profile_line, label) in [
        ("profile \"p\" { alias = false }\n", "alias"),
        ("profile \"q\" { other = false }\n", "other"),
    ] {
        let source = format!("{shared_base}{profile_line}");
        let mut m = module(&source);
        share_alias(&mut m);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        let error = engine
            .evaluate(&m)
            .expect_err("profile write to a shared alias must be refused");
        assert_eq!(error.code(), "E055", "{label}");
        assert_eq!(
            error.to_string(),
            "match on 'state' cannot prove its input and result are stable under a profile or patch",
            "{label}"
        );
    }
}

#[test]
fn match_undemanded_cone_still_checked() {
    // The static check is whole-arena: an invalid match outside the cone
    // still refuses E055, while a valid one does not force evaluation.
    let source = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nother = { a = 1 }\ncode = match state { \"idle\" => 1 }\n";
    let m = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let error = engine
        .evaluate_demanded(&m, &Demand::Cone("other".to_string()))
        .expect_err("undemanded match is still checked");
    assert_eq!(error.code(), "E055");
    let source = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nother = { a = 1 }\ncode = match state { \"idle\" => 1, \"running\" => 2 }\n";
    let m = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let outcome = engine
        .evaluate_demanded(&m, &Demand::Cone("other".to_string()))
        .expect("clean");
    assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
}

// ---------------------------------------------------------------------------
// Clone charge
// ---------------------------------------------------------------------------

#[test]
fn match_clone_charge_exact_spent_delta() {
    // Clone charge = actual - DP bound, charged when the selected arm is
    // cloned; non-selected arms charge evaluation only, never a clone.
    let charge_for = |selected: &str| {
        let source = format!(
            "schema = {{ state = Enum(\"idle\", \"running\") }}\nstate = \"idle\"\ncode = match state {{ \"idle\" => \"{selected}\", \"running\" => \"x\" }}\n"
        );
        let m = module(&source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    let long = charge_for("abcdefghij");
    let short = charge_for("a");
    // The differing literal lengths also change the DP seed, so compare
    // same-module arms. Switching the selected literal between two
    // static arms leaves the total unchanged: each clone is exactly its
    // DP bound (zero delta).
    assert_eq!(
        long - short,
        27,
        "DP seed tracks the selected literal bound"
    );
    let static_charge = |state: &str| {
        let source = format!(
            "schema = {{ state = Enum(\"aa\", \"bb\") }}\nstate = \"{state}\"\ncode = match state {{ \"aa\" => \"short\", \"bb\" => \"a much longer literal\" }}\n"
        );
        let m = module(&source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    assert_eq!(
        static_charge("aa"),
        static_charge("bb"),
        "static-arm clone charge is actual - dp_bounds[body] = 0"
    );
    // Same-module dynamic switch: the interpolation arm's DP bound is
    // 1 + 10 (literal) + 1 (env) = 12 while its actual size is
    // 1 + 10 + 20 = 31, so its clone charges exactly 31 - 12 = 19. The
    // equal-length literal arm's bound equals its actual, so zero.
    let dynamic_charge = |state: &str| {
        let source = format!(
            "schema = {{ state = Enum(\"aa\", \"bb\") }}\nstate = \"{state}\"\ncode = match state {{ \"aa\" => \"abcdefghij${{env.PAD}}\", \"bb\" => \"abcdefghij12345678901234567890\" }}\n"
        );
        let m = module(&source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine
            .env
            .insert("PAD".to_string(), "12345678901234567890".to_string());
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    assert_eq!(
        dynamic_charge("aa") - dynamic_charge("bb"),
        19,
        "main clone charge is actual - dp_bounds[body]"
    );

    // Round-7 low: the scrutinee is borrowed through guard/selection;
    // a large string scrutinee must not be cloned per Match. Compare
    // the charge against the same document with a tiny scrutinee. The
    // enum member itself is fixed by the schema, so only the runtime
    // string length differs.
    let scrutinee_charge = |member: &str, value: &str| {
        let source = format!(
            "schema = {{ state = Enum(\"{member}\") }}\nstate = \"{value}\"\ncode = match state {{ \"{member}\" => 1 }}\n"
        );
        let m = module(&source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    let small = scrutinee_charge("idle", "idle");
    let large = scrutinee_charge(&"x".repeat(20_000), &"x".repeat(20_000));
    // The exact delta is three copies of the member/state length change
    // (schema enum member, state literal, and the schema/value seed).
    // Any charged per-Match scrutinee clone would add a fourth copy.
    assert_eq!(
        large - small,
        3 * (20_000 - 4),
        "large scrutinee is borrowed and charged only through normal evaluation"
    );

    // Predicate clone charge uses the invocation's dp_bounds[body]. Both
    // arms evaluate eagerly, so their evaluation charges are identical;
    // only the clone differs. The dynamic arm's bound is
    // 1 + len("abcdefghij") + 1 (env) = 12, its actual is 1 + 10 + 20 =
    // 31, so its clone charges exactly 19. The same-length literal arm's
    // bound is its actual (31), so it charges zero.
    let predicate_charge = |state: &str| {
        let source = format!(
            "schema = {{ state = Enum(\"aa\", \"bb\"), check {{ c = match state {{ \"aa\" => \"abcdefghij${{env.PAD}}\", \"bb\" => \"abcdefghij12345678901234567890\" }} }} }}\nstate = \"{state}\"\n"
        );
        let m = module(&source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine
            .env
            .insert("PAD".to_string(), "12345678901234567890".to_string());
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    let dynamic_selected = predicate_charge("aa");
    let literal_selected = predicate_charge("bb");
    // Observed totals on the shipped fixture: 245 - 226 = 19.
    assert_eq!(
        dynamic_selected - literal_selected,
        19,
        "predicate clone charge is actual - dp_bounds[body]"
    );

    // The Validator's contract-check path receives the same invocation
    // bounds, so its predicate clone delta is the same 19.
    let contract_charge = |mode: &str| {
        let source = format!(
            "schema = {{ server = Table {{ mode = Enum(\"aa\", \"bb\"), contract = Table {{ tls = Bool, check {{ c = match server.mode {{ \"aa\" => \"abcdefghij${{env.PAD}}\", \"bb\" => \"abcdefghij12345678901234567890\" }} }} }} }} }}\nserver = {{ mode = \"{mode}\", tls = false }}\n"
        );
        let m = module(&source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine
            .env
            .insert("PAD".to_string(), "12345678901234567890".to_string());
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    // Observed totals on the shipped fixture: 429 - 410 = 19.
    assert_eq!(
        contract_charge("aa") - contract_charge("bb"),
        19,
        "contract predicate clone charge uses Validator dp_bounds"
    );

    let multi_check = |member: &str| {
        let clauses: Vec<String> = (0..32)
            .map(|_| format!("match state {{ \"{member}\" => true }}"))
            .collect();
        let source = format!(
            "schema = {{ state = Enum(\"{member}\"), check {{ c = {} }} }}\nstate = \"{member}\"\n",
            clauses.join(" && ")
        );
        let m = module(&source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    let multi_annotation = |member: &str| {
        let clauses: Vec<String> = (0..32)
            .map(|_| format!("match state {{ \"{member}\" => true }}"))
            .collect();
        let source = format!(
            "schema = {{ state = Enum(\"{member}\") }}\nstate = \"{member}\"\n# @constraint: {}\ny = true\n",
            clauses.join(" && ")
        );
        let m = module(&source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    let large_member = "x".repeat(20_000);
    // 32 arm patterns + 32 check-source copies + enum member + state
    // literal = 66 copies of the length change. A per-Match charged
    // scrutinee clone would add 32 more.
    assert_eq!(
        multi_check(&large_member) - multi_check("idle"),
        66 * (20_000 - 4),
        "check predicates borrow the scrutinee per Match"
    );
    // 32 arm patterns + enum member + state literal = 34 copies.
    assert_eq!(
        multi_annotation(&large_member) - multi_annotation("idle"),
        34 * (20_000 - 4),
        "annotation predicates borrow the scrutinee per Match"
    );
    let annotation_ref_charge = |pad_len: usize| {
        let pad = "p".repeat(pad_len);
        let source = "schema = { state = Enum(\"on\", \"off\") }\nstate = \"on\"\nlet pad = env.PAD\n# @constraint: match state { \"on\" => pad == pad, \"off\" => true }\ny = true\n";
        let m = module(source);
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine.env.insert("PAD".to_string(), pad);
        engine
            .evaluate_demanded(&m, &Demand::All)
            .expect("evaluate")
            .charge
            .total
    };
    // Two pad Ref evaluations in the selected arm each charge
    // actual - dp_bound (the env-derived string's bound is tiny), on top
    // of the ordinary env/state evaluation copies: 5 length copies.
    assert_eq!(
        annotation_ref_charge(20_000) - annotation_ref_charge(1),
        5 * (20_000 - 1),
        "annotation Ref arm clones are charged before cloning"
    );

    // Round-10 medium: a host-built exhaustive Match with many arms all
    // sharing one large literal body must charge each eager predicate arm
    // materialization; otherwise 100 arms bypass max_total_value_size.
    for annotation in [false, true] {
        let members: Vec<String> = (0..100).map(|index| format!("m{index}")).collect();
        let enum_list = members
            .iter()
            .map(|member| format!("\"{member}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let big = "B".repeat(4_000);
        let source = if annotation {
            format!(
                "schema = {{ state = Enum({enum_list}) }}\nstate = \"m0\"\nbig = \"{big}\"\n# @constraint: (match state {{ \"m0\" => big }}) == big\ny = true\n"
            )
        } else {
            format!(
                "schema = {{ state = Enum({enum_list}), check {{ c = (match state {{ \"m0\" => big }}) == big }} }}\nstate = \"m0\"\nbig = \"{big}\"\n"
            )
        };
        let mut host = parse(&source, "predicate-arm-charge").expect("parse");
        let root = host.root.expect("root");
        let big_id = match host.get(root) {
            Some(Node::Table { fields }) => *fields.get("big").expect("big"),
            _ => panic!("root"),
        };
        let match_id = host
            .arena
            .iter()
            .position(|node| matches!(node, Node::Match { .. }))
            .map(|index| active_core::NodeId(index as u32))
            .expect("match");
        let arms: Vec<MatchArm> = members
            .iter()
            .map(|member| MatchArm {
                member: Some(member.clone()),
                body: big_id,
                span: None,
            })
            .collect();
        if let Some(Node::Match {
            arms: node_arms, ..
        }) = host.get_mut(match_id)
        {
            *node_arms = arms;
        }
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        engine.budget.max_total_value_size = 30_000;
        let error = engine
            .evaluate_demanded(&host, &Demand::All)
            .expect_err("eager predicate arms must be charged");
        assert_eq!(error.code(), "X006", "annotation={annotation}: {error}");
    }
}

#[test]
fn match_nested_blob_clone_not_charged() {
    // Live-parity deviation: a blob nested inside a selected table is not
    // charged as a top-level blob payload. Build a table arm and assert it
    // evaluates cleanly under a tight cap that a top-level charge would
    // have tripped.
    let source = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nlet b = blob(\"text/plain\", \"abc\")\ncode = match state { \"idle\" => { inner = b }, \"running\" => { inner = b } }\n";
    let module = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine.budget.max_total_value_size = 200;
    let outcome = engine.evaluate_demanded(&module, &Demand::All);
    assert!(outcome.is_ok(), "nested blob is not top-level charged");
}

#[test]
fn match_top_level_blob_clone_charged() {
    let source = "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\nlet b = blob(\"text/plain\", \"abcdefghij\")\ncode = match state { \"idle\" => b, \"running\" => b }\n";
    let module = module(source);
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine.budget.max_total_value_size = 1;
    let error = engine
        .evaluate_demanded(&module, &Demand::All)
        .expect_err("top-level blob clone charged");
    assert_eq!(error.code(), "X006");
}
