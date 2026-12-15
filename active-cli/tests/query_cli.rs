//! L-P58 query CLI conformance. The core runner executes all seven
//! bundles; this runner spawns the real binary for exactly the 0124
//! subset, validates request/expected through the same seam, and proves
//! the fresh-CLI materialise claim.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
        .join("query")
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_active")
}

fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).unwrap());
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap()),
    }
}

fn decode_json_string(bytes: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return Ok((out, index + 1)),
            b'\\' => {
                index += 1;
                let Some(byte) = bytes.get(index) else {
                    return Err("unterminated escape".into());
                };
                match byte {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'u' => {
                        if index + 4 >= bytes.len() {
                            return Err("short escape".into());
                        }
                        let hex = std::str::from_utf8(&bytes[index + 1..index + 5])
                            .map_err(|_| "bad escape".to_string())?;
                        let code =
                            u32::from_str_radix(hex, 16).map_err(|_| "bad escape".to_string())?;
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        index += 4;
                    }
                    _ => return Err("bad escape".into()),
                }
            }
            _ => {
                let rest = std::str::from_utf8(&bytes[index..])
                    .map_err(|_| "invalid utf-8".to_string())?;
                let ch = rest.chars().next().ok_or_else(|| "empty".to_string())?;
                out.push(ch);
                if ch.len_utf8() > 1 {
                    index += ch.len_utf8() - 1;
                }
            }
        }
        index += 1;
    }
    Err("unterminated string".into())
}

fn scan_duplicates(bytes: &[u8]) -> Result<(), String> {
    enum Frame {
        Object(HashSet<String>),
        Array,
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut index = 0;
    let mut last: Option<u8> = None;
    while index < bytes.len() {
        match bytes[index] {
            b'{' => {
                stack.push(Frame::Object(HashSet::new()));
                if stack.len() > 64 {
                    return Err("nesting".into());
                }
                last = Some(b'{');
                index += 1;
            }
            b'[' => {
                stack.push(Frame::Array);
                if stack.len() > 64 {
                    return Err("nesting".into());
                }
                last = Some(b'[');
                index += 1;
            }
            b'}' | b']' => {
                stack.pop().ok_or_else(|| "unbalanced".to_string())?;
                last = Some(b'}');
                index += 1;
            }
            b'"' => {
                let (decoded, next) = decode_json_string(bytes, index)?;
                let mut look = next;
                while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                    look += 1;
                }
                let is_key = matches!(stack.last(), Some(Frame::Object(_)))
                    && matches!(last, Some(b'{') | Some(b','))
                    && look < bytes.len()
                    && bytes[look] == b':';
                if is_key {
                    if let Some(Frame::Object(keys)) = stack.last_mut() {
                        if !keys.insert(decoded) {
                            return Err("duplicate key".into());
                        }
                    }
                }
                last = Some(b'"');
                index = next;
            }
            b' ' | b'\t' | b'\r' | b'\n' => index += 1,
            byte => {
                last = Some(byte);
                index += 1;
            }
        }
    }
    if stack.is_empty() {
        Ok(())
    } else {
        Err("unbalanced".into())
    }
}

fn view_ident(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    let mut after_hyphen = false;
    for ch in chars {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            after_hyphen = false;
        } else if ch == '-' && !after_hyphen {
            after_hyphen = true;
        } else {
            return false;
        }
    }
    !after_hyphen
}

fn validate_bundle(request: &[u8], expected: &[u8]) -> Result<(Value, Value), String> {
    scan_duplicates(request)?;
    scan_duplicates(expected)?;
    let request: Value = serde_json::from_slice(request).map_err(|e| e.to_string())?;
    let expected: Value = serde_json::from_slice(expected).map_err(|e| e.to_string())?;
    let object = request.as_object().ok_or("request not object")?;
    let keys: HashSet<&str> = object.keys().map(String::as_str).collect();
    let wanted: HashSet<&str> = [
        "budget_profile",
        "format",
        "limit",
        "materialise",
        "max_nodes",
        "profile",
        "query",
        "query_work_limit",
        "views",
    ]
    .into_iter()
    .collect();
    if keys != wanted {
        return Err("request keys mismatch".into());
    }
    let format = object["format"].as_str().ok_or("format not string")?;
    if !matches!(format, "json" | "text") {
        return Err("format".into());
    }
    let limit = match &object["limit"] {
        Value::Null => None,
        Value::Number(number) => {
            let value = number.as_u64().ok_or("limit")?;
            if !(1..=10000).contains(&value) {
                return Err("limit".into());
            }
            Some(value)
        }
        _ => return Err("limit".into()),
    };
    let _ = limit;
    let budget_profile = match &object["budget_profile"] {
        Value::Null => None,
        Value::String(name) if matches!(name.as_str(), "strict" | "interactive" | "trusted") => {
            Some(name.clone())
        }
        _ => return Err("budget_profile".into()),
    };
    let _ = budget_profile;
    match &object["max_nodes"] {
        Value::Null => {}
        Value::Number(number) => {
            if number.as_u64().unwrap_or(0) == 0 {
                return Err("max_nodes".into());
            }
        }
        _ => return Err("max_nodes".into()),
    }
    match &object["query_work_limit"] {
        Value::Null => {}
        Value::Number(number) => {
            let value = number.as_u64().ok_or("query_work_limit")?;
            if value == 0 || value > 10_000_000 {
                return Err("query_work_limit".into());
            }
        }
        _ => return Err("query_work_limit".into()),
    }
    match &object["profile"] {
        Value::Null => {}
        Value::String(name) if !name.is_empty() => {}
        _ => return Err("profile".into()),
    }
    let query = match &object["query"] {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        _ => return Err("query".into()),
    };
    let materialise = match &object["materialise"] {
        Value::Null => None,
        Value::String(name) if view_ident(name) => Some(name.clone()),
        _ => return Err("materialise".into()),
    };
    let views = match &object["views"] {
        Value::Null => None,
        Value::String(name) => Some(name.clone()),
        _ => return Err("views".into()),
    };
    if query.is_some() == materialise.is_some() {
        return Err("query/materialise".into());
    }
    if materialise.is_some() != views.is_some() {
        return Err("views".into());
    }
    let expected = expected.as_object().ok_or("expected not object")?.clone();
    let keys: HashSet<&str> = expected.keys().map(String::as_str).collect();
    let wanted: HashSet<&str> = ["exit", "report", "stderr_codes", "stderr_receipt"]
        .into_iter()
        .collect();
    if keys != wanted {
        return Err("expected keys mismatch".into());
    }
    if !matches!(expected["exit"].as_i64(), Some(0 | 1)) {
        return Err("exit".into());
    }
    if expected["exit"].as_i64() == Some(0) && expected["report"].is_null() {
        return Err("success report".into());
    }
    if expected["exit"].as_i64() == Some(1) && !expected["report"].is_null() {
        return Err("refusal report".into());
    }
    Ok((request, Value::Object(expected)))
}

struct ExtractedStderr {
    codes: Vec<String>,
    receipt: Value,
}

/// The Item 2 STDERR GRAMMAR, anchored exactly as pinned. stderr is zero
/// or more diagnostic lines, then at most one final line, then at most
/// one receipt line; every line is LF-terminated with no blank line.
fn diagnostic_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        regex::Regex::new(
            r"^(?:.+:[0-9]+:[0-9]+: )?\[(Error|Warning|Info|Hint)\] ([A-Z][0-9]{3}): (.*)$",
        )
        .expect("diagnostic pattern")
    })
}

fn coded_final_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        regex::Regex::new(r"^Error: ([A-Z][0-9]{3}): (.*)$").expect("coded final pattern")
    })
}

fn ordinary_final_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        regex::Regex::new(r"^(?:.+:[0-9]+:[0-9]+: )?\[Error\] ([A-Z][0-9]{3}): .*$")
            .expect("ordinary final pattern")
    })
}

fn allowed_uncoded(line: &str) -> bool {
    matches!(
        line,
        "Error: simulation document is invalid"
            | "Error: document is invalid under simulation"
            | "Error: views sidecar is invalid"
            | "Error: document is invalid"
            | "Error: unknown view"
    ) || [
        "Error: simulation schema: ",
        "Error: views sidecar: ",
        "Error: invalid simulate request: ",
        "Error: invalid query request: ",
        "Error: query parse error at byte ",
        "Error: query comparison error at ",
        "Error: query secret operand at ",
        "Error: cannot read ",
        "Error: cannot write ",
        "Error: invalid --capability: ",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix))
}

fn stderr_lines(text: &str) -> Result<Vec<&str>, String> {
    let mut lines = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let Some(index) = rest.find('\n') else {
            return Err("stderr line is not LF-terminated".into());
        };
        let line = &rest[..index];
        if line.is_empty() {
            return Err("blank stderr line".into());
        }
        if line.contains('\r') {
            return Err("carriage return in stderr".into());
        }
        lines.push(line);
        rest = &rest[index + 1..];
    }
    Ok(lines)
}

fn push_unique(codes: &mut Vec<String>, code: &str) {
    if !codes.iter().any(|existing| existing == code) {
        codes.push(code.to_string());
    }
}

fn extract_stderr(text: &str, exit: i32) -> Result<ExtractedStderr, String> {
    let mut lines = stderr_lines(text)?;
    let mut receipt = Value::Null;
    if let Some(last) = lines.last() {
        if let Some(payload) = last.strip_prefix("receipt: ") {
            lines.pop();
            let parsed: Value =
                serde_json::from_str(payload).map_err(|_| "receipt payload is not JSON")?;
            if canonical(&parsed) != payload {
                return Err("receipt payload is not canonical JSON".into());
            }
            receipt = parsed;
        }
    }
    if exit == 0 {
        if !receipt.is_null() {
            return Err("exit 0 carries a receipt line".into());
        }
        let mut codes = Vec::new();
        for line in &lines {
            let captures = diagnostic_pattern()
                .captures(line)
                .ok_or_else(|| format!("exit 0 line is not a diagnostic: {line}"))?;
            push_unique(&mut codes, &captures[2]);
        }
        return Ok(ExtractedStderr { codes, receipt });
    }
    if exit != 1 {
        return Err(format!("unexpected exit {exit}"));
    }
    let final_line = *lines
        .last()
        .ok_or_else(|| "exit 1 stderr has no final line".to_string())?;
    let mut diagnostics: Vec<(String, String)> = Vec::new();
    for line in &lines[..lines.len() - 1] {
        let captures = diagnostic_pattern()
            .captures(line)
            .ok_or_else(|| format!("stderr line before the final is not a diagnostic: {line}"))?;
        diagnostics.push((captures[2].to_string(), captures[3].to_string()));
    }
    let mut codes = Vec::new();
    for (code, _) in &diagnostics {
        push_unique(&mut codes, code);
    }
    let mut receipt_allowed = false;
    if ordinary_final_pattern().is_match(final_line) {
        // Ordinary-Evaluation final-line-only shape: counted as a
        // diagnostic-shaped line for codes, never as a coded final.
        let captures = diagnostic_pattern()
            .captures(final_line)
            .expect("ordinary final is diagnostic-shaped");
        push_unique(&mut codes, &captures[2]);
    } else if allowed_uncoded(final_line) {
        // An uncoded final adds no code.
    } else if let Some(captures) = coded_final_pattern().captures(final_line) {
        let code = captures[1].to_string();
        let message = captures[2].to_string();
        let repeated = diagnostics
            .iter()
            .any(|(existing, text)| existing == &code && text == &message);
        if !repeated {
            codes.push(code.clone());
        }
        receipt_allowed = code == "X001";
    } else {
        return Err(format!("unrecognised final line: {final_line}"));
    }
    if !receipt.is_null() && !receipt_allowed {
        return Err("receipt line follows a non-budget final".into());
    }
    Ok(ExtractedStderr { codes, receipt })
}

fn run_bundle(directory: &Path, request: &Value, expected: &Value) {
    let query = request["query"].as_str().expect("query");
    let format = request["format"].as_str().expect("format");
    let mut command = Command::new(binary());
    command.current_dir(directory).env_clear();
    command.arg("query").arg(query).arg("document.active");
    command.arg("--format").arg(format);
    if let Some(limit) = request["limit"].as_u64() {
        command.arg("--limit").arg(limit.to_string());
    }
    if let Some(profile) = request["budget_profile"].as_str() {
        command.arg("--budget-profile").arg(profile);
    }
    let output = command.output().expect("spawn active query");
    assert_eq!(output.status.code(), Some(0), "exit");
    let wanted = match &expected["report"] {
        Value::Object(object) => {
            let mut text = canonical(&Value::Object(object.clone()));
            text.push('\n');
            text
        }
        Value::String(text) => text.clone(),
        _ => panic!("0124 expected report"),
    };
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        wanted,
        "stdout bytes"
    );
    let exit = output.status.code().expect("exit code");
    let extracted = extract_stderr(&String::from_utf8_lossy(&output.stderr), exit)
        .unwrap_or_else(|error| panic!("stderr grammar: {error}"));
    let wanted_codes: Vec<String> = expected["stderr_codes"]
        .as_array()
        .expect("codes")
        .iter()
        .filter_map(|code| code.as_str().map(str::to_string))
        .collect();
    assert_eq!(extracted.codes, wanted_codes, "stderr codes");
    assert_eq!(
        extracted.receipt, expected["stderr_receipt"],
        "stderr receipt"
    );
}

#[test]
fn query_cli_bundle_0124_exactly_one() {
    let directory = root().join("0124-secret-path");
    let request = std::fs::read(directory.join("request.json")).expect("request");
    let expected = std::fs::read(directory.join("expected.json")).expect("expected");
    let (request, expected) = validate_bundle(&request, &expected).expect("bundle validates");
    run_bundle(&directory, &request, &expected);
    let rendered = {
        let output = Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .args([
                "query",
                "services.db.password",
                "document.active",
                "--format",
                "json",
                "--budget-profile",
                "interactive",
            ])
            .output()
            .expect("spawn");
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert!(
        !rendered.contains("hunter2"),
        "secret literal must not appear"
    );
    assert!(!rendered.contains("8080"), "no cone selector in demand");
}

#[test]
fn query_view_fresh_cli_always_recomputes() {
    let directory = root().join("0123-stale-view");
    let run = || {
        let output = Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .args([
                "query",
                "--materialise",
                "short_services",
                "document.active",
                "--views",
                "views.active",
                "--format",
                "json",
            ])
            .output()
            .expect("spawn");
        assert_eq!(output.status.code(), Some(0));
        output.stdout
    };
    let first = run();
    let second = run();
    assert_eq!(first, second, "the CLI recomputes the view inline");
    let expected = std::fs::read(directory.join("expected.json")).expect("expected");
    let expected: Value = serde_json::from_slice(&expected).expect("expected json");
    let wanted = match &expected["report"] {
        Value::Object(object) => {
            let mut text = canonical(&Value::Object(object.clone()));
            text.push('\n');
            text
        }
        _ => panic!("0123 report object"),
    };
    assert_eq!(String::from_utf8_lossy(&first), wanted);
}

#[test]
fn query_cli_materialise_shape_and_interspersing() {
    let directory = root().join("0123-stale-view");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .args(args)
            .output()
            .expect("spawn")
    };
    let ok = run(&[
        "query",
        "--format",
        "json",
        "--materialise",
        "short_services",
        "document.active",
        "--views",
        "views.active",
    ]);
    assert_eq!(ok.status.code(), Some(0));
    let repeat = run(&[
        "query",
        "--materialise",
        "short_services",
        "document.active",
        "--views",
        "views.active",
        "--format",
        "json",
        "--format",
        "json",
    ]);
    assert_eq!(repeat.status.code(), Some(2));
    let three = run(&["query", "a", "b", "c"]);
    assert_eq!(three.status.code(), Some(2));
    let two = run(&[
        "query",
        "--materialise",
        "short_services",
        "document.active",
        "extra.active",
        "--views",
        "views.active",
    ]);
    assert_eq!(two.status.code(), Some(2));
    let before = run(&["--format", "json", "query", "a", "document.active"]);
    assert_eq!(before.status.code(), Some(2));
}

#[test]
fn query_cli_double_dash_positionals() {
    let directory = std::env::temp_dir().join(format!("active-query-dash-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temp dir");
    std::fs::write(directory.join("--weird.active"), "a = 1\n").expect("fixture");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .args(args)
            .output()
            .expect("spawn")
    };
    let parse_error = run(&["query", "--", "--materialise", "document.active"]);
    assert_eq!(parse_error.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&parse_error.stderr).contains("query parse error"));
    let file_after_dash = run(&["query", "--", "a", "--weird.active"]);
    assert_eq!(file_after_dash.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn query_capability_cli_home_and_order() {
    let directory = root().join("0124-secret-path");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .args(args)
            .output()
            .expect("spawn")
    };
    let query = [
        "query",
        "services.db.password",
        "document.active",
        "--format",
        "json",
    ];
    let inspect_only = {
        let mut args = vec!["--capability", "inspect"];
        args.extend(query);
        run(&args)
    };
    assert_eq!(inspect_only.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&inspect_only.stderr)
        .contains("capability 'evaluate' is not granted"));
    assert!(inspect_only.stdout.is_empty());

    let evaluate_only = {
        let mut args = vec!["--capability", "evaluate"];
        args.extend(query);
        run(&args)
    };
    assert_eq!(evaluate_only.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&evaluate_only.stderr)
        .contains("capability 'inspect' is not granted"));

    let both = {
        let mut args = vec![
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
            "--capability",
            "read-secrets",
        ];
        args.extend(query);
        run(&args)
    };
    assert_eq!(both.status.code(), Some(0));

    let unknown = run(&["--capability", "nope", "query", "a", "document.active"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("invalid --capability"));
    let duplicate = run(&[
        "--capability",
        "evaluate",
        "--capability",
        "evaluate",
        "query",
        "a",
        "document.active",
    ]);
    assert_eq!(duplicate.status.code(), Some(1));

    // Usage beats an invalid capability.
    let usage = run(&[
        "query",
        "--format",
        "xml",
        "services.db.password",
        "document.active",
        "--capability",
        "nope",
    ]);
    assert_eq!(usage.status.code(), Some(2));

    // A capability refusal never reads the file.
    let missing = run(&[
        "--capability",
        "inspect",
        "query",
        "a",
        "does-not-exist.active",
    ]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("capability 'evaluate' is not granted")
    );
}

#[test]
fn query_validation_order_parse_before_document() {
    let directory = std::env::temp_dir().join(format!("active-query-order-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temp dir");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .args(args)
            .output()
            .expect("spawn")
    };
    let malformed = run(&["query", "a where", "does-not-exist.active"]);
    assert_eq!(malformed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("query parse error"));
    let materialise = run(&[
        "query",
        "--materialise",
        "v",
        "does-not-exist.active",
        "--views",
        "no-views.active",
    ]);
    assert_eq!(materialise.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&materialise.stderr).contains("cannot read"));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn query_base_name_precedence_and_non_utf8() {
    let directory =
        std::env::temp_dir().join(format!("active-query-basename-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temp dir");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .args(args)
            .output()
            .expect("spawn")
    };
    // A control-bearing final component refuses at the base-name stage,
    // before any file read.
    let positional = run(&["query", "a", "bad\nname.active"]);
    assert_eq!(positional.status.code(), Some(1));
    let text = String::from_utf8_lossy(&positional.stderr);
    assert!(text.contains("cannot read"), "{text}");
    assert!(text.contains("\\u000a"), "{text}");
    let materialise_document = run(&[
        "query",
        "--materialise",
        "v",
        "bad\nname.active",
        "--views",
        "missing.active",
    ]);
    assert_eq!(materialise_document.status.code(), Some(1));
    let text = String::from_utf8_lossy(&materialise_document.stderr);
    assert!(text.contains("\\u000a"), "{text}");
    assert!(!text.contains("cannot read missing"), "{text}");
    let materialise_views = run(&[
        "query",
        "--materialise",
        "v",
        "missing.active",
        "--views",
        "views\nname.active",
    ]);
    assert_eq!(materialise_views.status.code(), Some(1));
    let text = String::from_utf8_lossy(&materialise_views.stderr);
    assert!(text.contains("\\u000a"), "{text}");
    assert!(!text.contains("cannot read missing"), "{text}");

    // A materialise form with two positionals is a usage error.
    let two = run(&[
        "query",
        "--materialise",
        "v",
        "a.active",
        "b.active",
        "--views",
        "views.active",
    ]);
    assert_eq!(two.status.code(), Some(2));

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![b'b', b'a', b'd', 0x80]);
        let output = Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .arg("query")
            .arg("a")
            .arg(&bad)
            .output()
            .expect("spawn");
        assert_eq!(output.status.code(), Some(1), "non-UTF-8 base name");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("cannot read"), "{text}");
        assert!(text.contains('\u{FFFD}'), "lossy echo: {text}");
        assert!(!output.stderr.contains(&0x80), "no raw byte in stderr");
    }
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn query_long_material_selector_absent_from_stderr() {
    let directory =
        std::env::temp_dir().join(format!("active-query-long-sel-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temp dir");
    let long = "p".repeat(130);
    let document = format!(
        "active_profile = \"{long}\"\nprofile \"{long}\" {{ a = 1 }}\ns = secret(\"{long}\")\n"
    );
    std::fs::write(directory.join("document.active"), document).expect("document");
    let output = Command::new(binary())
        .current_dir(&directory)
        .env_clear()
        .args(["query", "a", "document.active", "--profile", &long])
        .output()
        .expect("spawn");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("E027"), "{stderr}");
    assert!(!stderr.contains(&long), "selector echoed: {stderr}");
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn query_sidecar_fatal_evaluation_uses_views_name() {
    let directory =
        std::env::temp_dir().join(format!("active-query-sidecar-eval-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temp dir");
    std::fs::write(directory.join("document.active"), "a = 1\n").expect("document");
    std::fs::write(
        directory.join("views.active"),
        "let bad = 1 + \"x\"\nviews = { v = \"a\" }\n",
    )
    .expect("views");
    let output = Command::new(binary())
        .current_dir(&directory)
        .env_clear()
        .args([
            "query",
            "--materialise",
            "v",
            "document.active",
            "--views",
            "views.active",
            "--format",
            "json",
        ])
        .output()
        .expect("spawn");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let last = stderr.lines().last().unwrap_or_default();
    assert!(
        last.starts_with("views.active:"),
        "sidecar final line uses the views name: {stderr}"
    );
    assert!(last.contains("[Error]"), "{stderr}");
    assert!(!stderr.contains("document:"), "no document word: {stderr}");
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn query_global_flags_sandbox_closure_refused() {
    let directory = root().join("0124-secret-path");
    let manifest = std::env::temp_dir().join("active-query-closure.toml");
    std::fs::write(&manifest, "").expect("manifest");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .args(args)
            .output()
            .expect("spawn")
    };
    let plain = run(&[
        "--sandbox-closure",
        manifest.to_str().unwrap(),
        "query",
        "services.db.password",
        "document.active",
    ]);
    assert_eq!(plain.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&plain.stderr).contains("not closure-wired"));
    let profile = run(&[
        "--sandbox-closure",
        manifest.to_str().unwrap(),
        "query",
        "services.db.password",
        "document.active",
        "--profile",
        "prod",
    ]);
    assert_eq!(profile.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&profile.stderr).contains("does not silently drop `--profile`"));
    let _ = std::fs::remove_file(&manifest);
}

#[test]
fn query_sandbox_scan_parsed_flags_only() {
    let directory =
        std::env::temp_dir().join(format!("active-query-sandbox-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temp dir");
    std::fs::write(directory.join("--budget-profile"), "a = 1\n").expect("file");
    let manifest = directory.join("closure.toml");
    std::fs::write(&manifest, "").expect("manifest");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .args(args)
            .output()
            .expect("spawn")
    };
    let query_text = run(&[
        "--sandbox-closure",
        manifest.to_str().unwrap(),
        "query",
        "--",
        "--profile",
        "a",
    ]);
    assert_eq!(query_text.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&query_text.stderr).contains("not closure-wired"));
    let file_name = run(&[
        "--sandbox-closure",
        manifest.to_str().unwrap(),
        "query",
        "a",
        "--",
        "--budget-profile",
    ]);
    assert_eq!(file_name.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&file_name.stderr).contains("not closure-wired"));
    let profile_value = run(&[
        "--sandbox-closure",
        manifest.to_str().unwrap(),
        "query",
        "a",
        "document.active",
        "--profile=--pure",
    ]);
    assert_eq!(profile_value.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&profile_value.stderr)
        .contains("does not silently drop `--profile`"));
    let budget = run(&[
        "--sandbox-closure",
        manifest.to_str().unwrap(),
        "query",
        "a",
        "document.active",
        "--budget-profile=strict",
    ]);
    assert_eq!(budget.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&budget.stderr)
        .contains("does not silently drop `--budget-profile`"));
    let views_value = run(&[
        "--sandbox-closure",
        manifest.to_str().unwrap(),
        "query",
        "--materialise",
        "v",
        "document.active",
        "--views=--profile",
    ]);
    assert_eq!(views_value.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&views_value.stderr).contains("not closure-wired"));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn query_parse_limits() {
    let directory = root().join("0124-secret-path");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .args(args)
            .output()
            .expect("spawn")
    };
    let tiny = run(&[
        "--max-input-bytes",
        "8",
        "query",
        "services.db.password",
        "document.active",
    ]);
    assert_eq!(tiny.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&tiny.stderr).contains("E029"));
    let unlimited = run(&[
        "--max-input-bytes",
        "0",
        "query",
        "services.db.password",
        "document.active",
    ]);
    assert_eq!(unlimited.status.code(), Some(0));
    for value in ["0", "100000"] {
        let wall = run(&[
            "--parse-wall-ms",
            value,
            "query",
            "services.db.password",
            "document.active",
        ]);
        assert_eq!(
            wall.status.code(),
            Some(0),
            "--parse-wall-ms {value}: {}",
            String::from_utf8_lossy(&wall.stderr)
        );
    }
}

#[test]
fn query_bounded_metadata_reads() {
    let directory =
        std::env::temp_dir().join(format!("active-query-bounded-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temp dir");
    let write = |name: &str, bytes: &[u8]| {
        std::fs::write(directory.join(name), bytes).expect("fixture");
    };
    write("document.active", b"a = 1\n");
    write("views.active", b"views = { v = \"a\" }\n");
    let run = |args: &[&str]| {
        Command::new(binary())
            .current_dir(&directory)
            .env_clear()
            .args(args)
            .output()
            .expect("spawn")
    };

    // A views sidecar over the cap refuses by metadata before the reader
    // touches it: the missing document is never read.
    write("big-views.active", &[b'a'; 200]);
    let views_oversize = run(&[
        "--max-input-bytes",
        "64",
        "query",
        "--materialise",
        "v",
        "missing.active",
        "--views",
        "big-views.active",
    ]);
    assert_eq!(views_oversize.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&views_oversize.stderr);
    assert!(
        stderr.contains("E029: parse budget exceeded: input is 200 bytes; the limit is 64"),
        "{stderr}"
    );
    assert!(!stderr.contains("cannot read missing"), "{stderr}");

    // A document over the cap refuses the same way.
    write("big-document.active", &[b'a'; 200]);
    let document_oversize = run(&[
        "--max-input-bytes",
        "64",
        "query",
        "a",
        "big-document.active",
    ]);
    assert_eq!(document_oversize.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&document_oversize.stderr)
            .contains("E029: parse budget exceeded: input is 200 bytes; the limit is 64"),
        "{}",
        String::from_utf8_lossy(&document_oversize.stderr)
    );

    // A directory is not a regular file for either root.
    std::fs::create_dir_all(directory.join("views-dir")).expect("dir");
    let views_directory = run(&[
        "query",
        "--materialise",
        "v",
        "document.active",
        "--views",
        "views-dir",
    ]);
    assert_eq!(views_directory.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&views_directory.stderr).contains("not a regular file"),
        "{}",
        String::from_utf8_lossy(&views_directory.stderr)
    );
    let document_directory = run(&["query", "a", "views-dir"]);
    assert_eq!(document_directory.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&document_directory.stderr).contains("not a regular file"),
        "{}",
        String::from_utf8_lossy(&document_directory.stderr)
    );

    // Invalid UTF-8 refuses; oversize outranks it.
    write("bad-views.active", &[0xFF, 0xFE, 0xFD]);
    let invalid = run(&[
        "query",
        "--materialise",
        "v",
        "document.active",
        "--views",
        "bad-views.active",
    ]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("not valid UTF-8"),
        "{}",
        String::from_utf8_lossy(&invalid.stderr)
    );
    write("bad-big-views.active", &[0xFF; 200]);
    let outranked = run(&[
        "--max-input-bytes",
        "64",
        "query",
        "--materialise",
        "v",
        "document.active",
        "--views",
        "bad-big-views.active",
    ]);
    assert_eq!(outranked.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&outranked.stderr).contains("E029"),
        "oversize outranks UTF-8: {}",
        String::from_utf8_lossy(&outranked.stderr)
    );

    // Each root is under the cap while their sum is over it: the limit is
    // per root, never aggregate.
    let accepted = run(&[
        "--max-input-bytes",
        "21",
        "query",
        "--materialise",
        "v",
        "document.active",
        "--views",
        "views.active",
    ]);
    assert_eq!(
        accepted.status.code(),
        Some(0),
        "each-under-cap accepted: {}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn query_budget_overrun_receipt_on_stderr() {
    let directory =
        std::env::temp_dir().join(format!("active-query-budget-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temp dir");
    let mut source = String::from("let a0 = [0]\n");
    for index in 1..=300 {
        source.push_str(&format!("let a{index} = [a{}]\n", index - 1));
    }
    source.push_str("big = a300\n");
    std::fs::write(directory.join("document.active"), source).expect("fixture");
    let output = Command::new(binary())
        .current_dir(&directory)
        .env_clear()
        .args(["query", "big", "document.active", "--format", "json"])
        .output()
        .expect("spawn");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("X003"), "{stderr}");
    assert!(stderr.contains("receipt:"), "{stderr}");
    assert!(stderr.contains("\"limit_field\":\"depth\""), "{stderr}");
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn query_bundle_validation_refuses_invalid() {
    let valid_request = br#"{"budget_profile":null,"format":"json","limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":"a","query_work_limit":null,"views":null}"#;
    let valid_expected = br#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#;
    assert!(validate_bundle(valid_request, valid_expected).is_ok());
    let invalid: Vec<(&str, &str, &str)> = vec![
        (
            "unknown key",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":"a","query_work_limit":null,"views":null,"x":1}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "missing key",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":"a","query_work_limit":null}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "duplicate key",
            r#"{"format":"json","format":"text","budget_profile":null,"limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":"a","query_work_limit":null,"views":null}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "both query and materialise",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":"v","max_nodes":null,"profile":null,"query":"a","query_work_limit":null,"views":"views.active"}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "neither",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":null,"query_work_limit":null,"views":null}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "views mismatch",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":"v","max_nodes":null,"profile":null,"query":null,"query_work_limit":null,"views":null}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "empty profile",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":null,"max_nodes":null,"profile":"","query":"a","query_work_limit":null,"views":null}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "invalid view ident",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":"a--b","max_nodes":null,"profile":null,"query":null,"query_work_limit":null,"views":"views.active"}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "query work over cap",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":"a","query_work_limit":10000001,"views":null}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "wrong type",
            r#"{"budget_profile":null,"format":7,"limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":"a","query_work_limit":null,"views":null}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
        (
            "expected wrong keys",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":"a","query_work_limit":null,"views":null}"#,
            r#"{"exit":0,"report":{},"stderr_codes":[]}"#,
        ),
        (
            "refusal with report",
            r#"{"budget_profile":null,"format":"json","limit":null,"materialise":null,"max_nodes":null,"profile":null,"query":"a","query_work_limit":null,"views":null}"#,
            r#"{"exit":1,"report":{},"stderr_codes":[],"stderr_receipt":null}"#,
        ),
    ];
    for (name, request, expected) in invalid {
        assert!(
            validate_bundle(request.as_bytes(), expected.as_bytes()).is_err(),
            "{name} must be refused"
        );
    }
    let _ = valid_expected;
}

/// The shared STDERR GRAMMAR is anchored: a stray, blank, CR-bearing or
/// non-LF-terminated line, a misplaced or repeated receipt, or a final
/// line in the wrong position fails the bundle.
#[test]
fn query_stderr_grammar_is_anchored() {
    let accepted = [
        (0, "", vec![], Value::Null),
        (
            0,
            "document:1:1: [Info] H001: healed\nviews:2:3: [Hint] H003: hint\n",
            vec!["H001", "H003"],
            Value::Null,
        ),
        (
            0,
            "[Warning] W002: unknown profile\n",
            vec!["W002"],
            Value::Null,
        ),
        (
            1,
            "[Info] H001: healed\nError: X001: over budget\n",
            vec!["H001", "X001"],
            Value::Null,
        ),
        (
            1,
            "[Error] E048: boom\nError: E048: boom\n",
            vec!["E048"],
            Value::Null,
        ),
        (
            1,
            "[Info] H001: healed\n[Error] T001: type error: bad\n",
            vec!["H001", "T001"],
            Value::Null,
        ),
        (
            1,
            "Error: invalid query request: format: bad\n",
            vec![],
            Value::Null,
        ),
        (
            1,
            "Error: query parse error at byte 4: expected end\n",
            vec![],
            Value::Null,
        ),
        (
            1,
            "Error: query comparison error at a.b: c compared with number\n",
            vec![],
            Value::Null,
        ),
        (
            1,
            "Error: cannot read missing.active: not found\n",
            vec![],
            Value::Null,
        ),
        (
            1,
            "Error: X001: budget exceeded\nreceipt: {\"a\":1}\n",
            vec!["X001"],
            serde_json::json!({"a": 1}),
        ),
    ];
    for (exit, text, codes, receipt) in accepted {
        let extracted =
            extract_stderr(text, exit).unwrap_or_else(|error| panic!("{text:?}: {error}"));
        assert_eq!(extracted.codes, codes, "{text:?}: codes");
        assert_eq!(extracted.receipt, receipt, "{text:?}: receipt");
    }

    let refused = [
        (0, "stray\n"),
        (1, "Error: E049: denied\nstray\n"),
        (
            1,
            "[Error] T001: type error: bad\n[Info] H001: after the final\n",
        ),
        (1, "Error: E049: denied\n\n"),
        (1, "Error: E049: denied"),
        (1, "Error: E049: denied\r\n"),
        (
            1,
            "Error: X001: budget\nreceipt: {\"a\":1}\nreceipt: {\"a\":1}\n",
        ),
        (1, "Error: E049: denied\nreceipt: {\"a\":1}\n"),
        (1, "receipt: {\"a\":1}\nError: X001: budget\n"),
        (1, "Error: X001: budget\nreceipt: {\"a\": 1}\n"),
        (1, "[Info] H001: healed\n"),
        (0, "Error: E049: denied\n"),
        (0, "receipt: {\"a\":1}\n"),
    ];
    for (exit, text) in refused {
        assert!(
            extract_stderr(text, exit).is_err(),
            "{text:?} at exit {exit} must be refused"
        );
    }
}
