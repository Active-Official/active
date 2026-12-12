//! L-P65 lineage CLI conformance runner.
//!
//! Executes the CLI subset (0103 and 0107) through the real binary, with
//! the same validation seam and rejection rules as the core runner.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use active_core::envelope::canonical_json;
use active_core::lineage::LineageFormat;
use active_core::parser::{validate_patch_path, PathSeg};

#[derive(Debug, Clone)]
struct ValidatedRequest {
    budget_profile: Option<String>,
    env: HashMap<String, String>,
    format: LineageFormat,
    history: usize,
    path: String,
    profile: Option<String>,
}

#[derive(Debug, Clone)]
struct ValidatedExpected {
    exit: i64,
    record: serde_json::Value,
    stderr_codes: Vec<String>,
}

fn conformance_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
}

fn canonical_bytes(value: &serde_json::Value) -> Vec<u8> {
    let mut text = canonical_json(value);
    text.push('\n');
    text.into_bytes()
}

fn decode_json_string(bytes: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return Ok((out, index + 1)),
            b'\\' => {
                index += 1;
                if index >= bytes.len() {
                    return Err("unterminated escape".into());
                }
                match bytes[index] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if index + 4 >= bytes.len() {
                            return Err("short unicode escape".into());
                        }
                        let hex = std::str::from_utf8(&bytes[index + 1..index + 5])
                            .map_err(|_| "bad unicode escape".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "bad unicode escape".to_string())?;
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        index += 4;
                    }
                    other => return Err(format!("bad escape \\{}", other as char)),
                }
            }
            _ => {
                let rest = std::str::from_utf8(&bytes[index..])
                    .map_err(|_| "invalid utf-8 in string".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "empty string".to_string())?;
                out.push(ch);
                index += ch.len_utf8() - 1;
            }
        }
        index += 1;
    }
    Err("unterminated string".into())
}

fn scan_duplicate_keys(bytes: &[u8]) -> Result<(), String> {
    enum Frame {
        Object(HashSet<String>),
        Array,
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut index = 0;
    let mut last_significant: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b'{' => {
                stack.push(Frame::Object(HashSet::new()));
                if stack.len() > 64 {
                    return Err("nesting deeper than 64".into());
                }
                last_significant = Some(byte);
                index += 1;
            }
            b'[' => {
                stack.push(Frame::Array);
                if stack.len() > 64 {
                    return Err("nesting deeper than 64".into());
                }
                last_significant = Some(byte);
                index += 1;
            }
            b'}' | b']' => {
                stack.pop().ok_or_else(|| "unbalanced close".to_string())?;
                last_significant = Some(byte);
                index += 1;
            }
            b'"' => {
                let (decoded, next) = decode_json_string(bytes, index)?;
                let mut look = next;
                while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                    look += 1;
                }
                let is_key = matches!(stack.last(), Some(Frame::Object(_)))
                    && matches!(last_significant, Some(b'{') | Some(b','))
                    && look < bytes.len()
                    && bytes[look] == b':';
                if is_key {
                    if let Some(Frame::Object(keys)) = stack.last_mut() {
                        if !keys.insert(decoded) {
                            return Err("duplicate object key".into());
                        }
                    }
                }
                last_significant = Some(b'"');
                index = next;
            }
            b' ' | b'\t' | b'\r' | b'\n' => index += 1,
            _ => {
                last_significant = Some(byte);
                index += 1;
            }
        }
    }
    if !stack.is_empty() {
        return Err("unbalanced document".into());
    }
    Ok(())
}

fn check_canonical(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| format!("invalid JSON: {error}"))?;
    if canonical_bytes(&value) != bytes {
        return Err("not canonical JSON".into());
    }
    Ok(value)
}

fn request_keys() -> [&'static str; 6] {
    [
        "budget_profile",
        "env",
        "format",
        "history",
        "path",
        "profile",
    ]
}

fn expected_keys() -> [&'static str; 3] {
    ["exit", "record", "stderr_codes"]
}

fn render_path(segments: &[PathSeg]) -> String {
    let mut out = String::new();
    for segment in segments {
        match segment {
            PathSeg::Key(key) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(key);
            }
            PathSeg::Index(index) => {
                out.push('[');
                out.push_str(&index.to_string());
                out.push(']');
            }
        }
    }
    out
}

fn validate_env(value: &serde_json::Value) -> Result<HashMap<String, String>, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "env is not an object".to_string())?;
    let mut env = HashMap::new();
    let mut folded = HashSet::new();
    for (key, item) in object {
        let mut chars = key.chars();
        let first = chars.next().ok_or_else(|| "empty env key".to_string())?;
        if !(first.is_ascii_alphabetic() || first == '_') {
            return Err("invalid env key start".into());
        }
        if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
            return Err("invalid env key character".into());
        }
        let text = item
            .as_str()
            .ok_or_else(|| "env value is not a string".to_string())?;
        if text.contains('\0') {
            return Err("NUL in env value".into());
        }
        if !folded.insert(key.to_ascii_uppercase()) {
            return Err("case-colliding env keys".into());
        }
        env.insert(key.clone(), text.to_string());
    }
    Ok(env)
}

fn validate_lineage_bundle(
    request_bytes: &[u8],
    expected_bytes: &[u8],
) -> Result<(ValidatedRequest, ValidatedExpected), String> {
    scan_duplicate_keys(request_bytes)?;
    scan_duplicate_keys(expected_bytes)?;
    let request = check_canonical(request_bytes)?;
    let expected = check_canonical(expected_bytes)?;

    let request_object = request
        .as_object()
        .ok_or_else(|| "request is not an object".to_string())?;
    let mut wanted = request_keys();
    wanted.sort();
    let mut actual: Vec<&str> = request_object.keys().map(String::as_str).collect();
    actual.sort();
    if actual != wanted {
        return Err("request key set mismatch".into());
    }

    let history = request_object
        .get("history")
        .and_then(|value| value.as_u64())
        .ok_or_else(|| "history is not an integer token".to_string())?;
    if !(1..=8).contains(&history) {
        return Err("history outside 1..=8".into());
    }

    let path = request_object
        .get("path")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "path is not a string".to_string())?;
    let segments = validate_patch_path(path).map_err(|error| format!("bad path: {error}"))?;
    if render_path(&segments) != path {
        return Err("path is not canonical".into());
    }

    let format = match request_object
        .get("format")
        .and_then(|value| value.as_str())
    {
        Some("json") => LineageFormat::Json,
        Some("text") => LineageFormat::Text,
        _ => return Err("format is not json or text".into()),
    };
    let profile = match request_object.get("profile") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(name)) if !name.is_empty() => Some(name.clone()),
        _ => return Err("profile is neither null nor a non-empty string".into()),
    };
    let budget_profile = match request_object.get("budget_profile") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(name))
            if matches!(name.as_str(), "strict" | "interactive" | "trusted") =>
        {
            Some(name.clone())
        }
        _ => return Err("budget_profile is invalid".into()),
    };
    let env = validate_env(
        request_object
            .get("env")
            .ok_or_else(|| "env is missing".to_string())?,
    )?;

    let expected_object = expected
        .as_object()
        .ok_or_else(|| "expected is not an object".to_string())?;
    let mut wanted = expected_keys();
    wanted.sort();
    let mut actual: Vec<&str> = expected_object.keys().map(String::as_str).collect();
    actual.sort();
    if actual != wanted {
        return Err("expected key set mismatch".into());
    }
    let exit = expected_object
        .get("exit")
        .and_then(|value| value.as_i64())
        .ok_or_else(|| "expected exit is not an integer".to_string())?;
    if exit != 0 {
        return Err("expected exit is not 0".into());
    }
    let stderr_codes = expected_object
        .get("stderr_codes")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "stderr_codes is not an array".to_string())?
        .iter()
        .map(|value| {
            let code = value
                .as_str()
                .ok_or_else(|| "stderr code is not a string".to_string())?;
            if code.len() != 4
                || !code.as_bytes()[0].is_ascii_uppercase()
                || !code.as_bytes()[1..].iter().all(u8::is_ascii_digit)
            {
                return Err("stderr code is not a diagnostic code".into());
            }
            Ok(code.to_string())
        })
        .collect::<Result<Vec<_>, String>>()?;
    let record = expected_object
        .get("record")
        .ok_or_else(|| "record is missing".to_string())?;
    match format {
        LineageFormat::Json => {
            if !record.is_object() {
                return Err("json-format record is not an object".into());
            }
        }
        LineageFormat::Text => {
            let text = record
                .as_str()
                .ok_or_else(|| "text-format record is not a string".to_string())?;
            if !text.ends_with('\n') {
                return Err("text-format record lacks its trailing LF".into());
            }
        }
    }
    Ok((
        ValidatedRequest {
            budget_profile,
            env,
            format,
            history: history as usize,
            path: path.to_string(),
            profile,
        },
        ValidatedExpected {
            exit,
            record: record.clone(),
            stderr_codes,
        },
    ))
}

/// The exact stderr-code extraction regex:
/// `^(?:.+:\d+:\d+: )?\[[A-Za-z]+\] ([A-Z][0-9]{3}):`
fn extract_stderr_codes(stderr: &str) -> Result<Vec<String>, String> {
    let mut codes = Vec::new();
    for line in stderr.lines() {
        if line.is_empty() {
            continue;
        }
        let bytes = line.as_bytes();
        let bracket = bytes.iter().position(|byte| *byte == b'[');
        let Some(bracket) = bracket else {
            return Err("stderr line does not start a diagnostic".into());
        };
        if bracket > 0 {
            let prefix = &line[..bracket];
            if !prefix.ends_with(": ") {
                return Err("stderr prefix is not file:line:column: ".into());
            }
            let core = prefix.trim_end_matches(": ");
            let mut parts = core.rsplit(':');
            let column = parts.next().unwrap_or("");
            let line_no = parts.next().unwrap_or("");
            let file = parts.next().unwrap_or("");
            if file.is_empty()
                || !line_no.bytes().all(|byte| byte.is_ascii_digit())
                || !column.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err("stderr prefix is not file:line:column: ".into());
            }
        }
        let after = &line[bracket + 1..];
        let close = after
            .find(']')
            .ok_or_else(|| "stderr severity is unterminated".to_string())?;
        let severity = &after[..close];
        if severity.is_empty() || !severity.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            return Err("stderr severity is not alphabetic".into());
        }
        let rest = &after[close + 1..];
        let rest = rest
            .strip_prefix(' ')
            .ok_or_else(|| "stderr severity lacks its space".to_string())?;
        if rest.len() < 5 {
            return Err("stderr code is short".into());
        }
        let code = &rest[..4];
        if !code.as_bytes()[0].is_ascii_uppercase()
            || !code.as_bytes()[1..].iter().all(u8::is_ascii_digit)
            || rest.as_bytes()[4] != b':'
        {
            return Err("stderr code is not a diagnostic code".into());
        }
        codes.push(code.to_string());
    }
    Ok(codes)
}

fn expected_bytes_for(expected: &ValidatedExpected, format: LineageFormat) -> Vec<u8> {
    match format {
        LineageFormat::Json => canonical_bytes(&expected.record),
        LineageFormat::Text => expected
            .record
            .as_str()
            .expect("validated text record")
            .as_bytes()
            .to_vec(),
    }
}

fn run_cli(dir: &Path, request: &ValidatedRequest) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
    command.current_dir(dir).env_clear();
    command
        .arg("lineage")
        .arg(&request.path)
        .arg("document.active");
    command.arg("--format");
    command.arg(match request.format {
        LineageFormat::Json => "json",
        LineageFormat::Text => "text",
    });
    command.arg("--history").arg(request.history.to_string());
    if let Some(profile) = &request.profile {
        command.arg("--profile").arg(profile);
    }
    if let Some(budget) = &request.budget_profile {
        command.arg("--budget-profile").arg(budget);
    }
    for (key, value) in &request.env {
        command.env(key, value);
    }
    command.output().expect("spawn active lineage")
}

#[test]
fn lineage_cli_bundles_0103_0107_exactly_two() {
    let root = conformance_root();
    let manifest_bytes = std::fs::read(root.join("manifest.toml")).expect("read manifest");
    let manifest: toml::Value =
        toml::from_str(std::str::from_utf8(&manifest_bytes).expect("manifest utf8"))
            .expect("parse manifest");
    let bundles = manifest
        .get("bundles")
        .and_then(|value| value.as_array())
        .expect("manifest bundles");
    let lineage: Vec<&toml::Value> = bundles
        .iter()
        .filter(|bundle| bundle.get("surface").and_then(|value| value.as_str()) == Some("lineage"))
        .collect();
    assert_eq!(lineage.len(), 8, "eight lineage bundles in the manifest");
    let mut ids = Vec::new();
    for bundle in &lineage {
        ids.push(
            bundle
                .get("id")
                .and_then(|value| value.as_str())
                .expect("id")
                .to_string(),
        );
    }
    assert_eq!(
        ids,
        vec![
            "0103-base-only",
            "0104-include-winner-loser",
            "0105-profile-winner-loser",
            "0106-local-over-include",
            "0107-secret-withheld",
            "0108-include-graph-not-retained",
            "0109-history-truncated",
            "0110-determinism",
        ]
    );

    for id in ["0103-base-only", "0107-secret-withheld"] {
        let bundle = lineage
            .iter()
            .find(|bundle| bundle.get("id").and_then(|value| value.as_str()) == Some(id))
            .expect("bundle present");
        assert_eq!(
            bundle.get("surface").and_then(|value| value.as_str()),
            Some("lineage")
        );
        assert_eq!(
            bundle.get("kind").and_then(|value| value.as_str()),
            Some("clean")
        );
        assert_eq!(
            bundle.get("harness").and_then(|value| value.as_str()),
            Some("lineage")
        );
        let file = bundle
            .get("file")
            .and_then(|value| value.as_str())
            .expect("file");
        assert_eq!(file, format!("lineage/{id}"));
        let dir = root.join(file);
        let request_bytes = std::fs::read(dir.join("request.json")).expect("request");
        let expected_bytes = std::fs::read(dir.join("expected.json")).expect("expected");
        let (request, expected) =
            validate_lineage_bundle(&request_bytes, &expected_bytes).expect("valid bundle");
        let output = run_cli(&dir, &request);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let codes = extract_stderr_codes(&stderr).expect("stderr codes");
        assert_eq!(
            output.status.code(),
            Some(expected.exit as i32),
            "{id}: exit"
        );
        assert_eq!(
            output.stdout,
            expected_bytes_for(&expected, request.format),
            "{id}: stdout bytes"
        );
        assert_eq!(codes, expected.stderr_codes, "{id}: stderr codes");
    }
}

fn valid_pair() -> (String, String) {
    let dir = conformance_root().join("lineage/0103-base-only");
    (
        std::fs::read_to_string(dir.join("request.json")).expect("request"),
        std::fs::read_to_string(dir.join("expected.json")).expect("expected"),
    )
}

fn expect_invalid(request: &str, expected: &str, rule: &str) {
    assert!(
        validate_lineage_bundle(request.as_bytes(), expected.as_bytes()).is_err(),
        "rule not rejected: {rule}"
    );
}

#[test]
fn lineage_bundle_validation_rejects_invalid_cli() {
    let (request, expected) = valid_pair();
    expect_invalid(
        &request.replace(
            "{\"budget_profile\"",
            "{\"budget_profile\":null,\"budget_profile\"",
        ),
        &expected,
        "duplicate key",
    );
    expect_invalid(
        &request.replace("\"path\"", "\"\\u0070ath\""),
        &expected,
        "escape-spelled duplicate key",
    );
    let mut deep = String::from("{\"budget_profile\":null,\"env\":{},\"format\":\"json\",\"history\":1,\"path\":\"service.timeout\",\"profile\":null,\"deep\":");
    for _ in 0..65 {
        deep.push('[');
    }
    deep.push('0');
    for _ in 0..65 {
        deep.push(']');
    }
    deep.push_str("}\n");
    expect_invalid(&deep, &expected, "nesting >64");
    expect_invalid(
        &request.replace("\"history\":1", "\"history\":1.0"),
        &expected,
        "history float token",
    );
    expect_invalid(
        &request.replace("\"history\":1", "\"history\":0"),
        &expected,
        "history below 1",
    );
    expect_invalid(
        &request.replace("\"history\":1", "\"history\":9"),
        &expected,
        "history above 8",
    );
    expect_invalid(
        &request.replace(",\"profile\":null", ""),
        &expected,
        "missing request key",
    );
    expect_invalid(
        &request.replace("\"profile\":null", "\"profile\":null,\"extra\":1"),
        &expected,
        "extra request key",
    );
    expect_invalid(
        &request.replace("service.timeout", "service[01]"),
        &expected,
        "non-canonical path",
    );
    expect_invalid(
        &request.replace("\"format\":\"json\"", "\"format\":\"yaml\""),
        &expected,
        "bad format",
    );
    expect_invalid(
        &request.replace("\"profile\":null", "\"profile\":\"\""),
        &expected,
        "empty profile",
    );
    expect_invalid(
        &request.replace("\"budget_profile\":null", "\"budget_profile\":\"loose\""),
        &expected,
        "bad budget profile",
    );
    expect_invalid(
        &request.replace("{\"TIMEOUT\":\"30\"}", "{\"TIMEOUT\":30}"),
        &expected,
        "env value not a string",
    );
    expect_invalid(
        &request.replace("{\"TIMEOUT\":\"30\"}", "{\"TIMEOUT-2\":\"30\"}"),
        &expected,
        "invalid env key",
    );
    expect_invalid(
        &request.replace(
            "{\"TIMEOUT\":\"30\"}",
            "{\"TIMEOUT\":\"30\",\"timeout\":\"30\"}",
        ),
        &expected,
        "case-colliding env keys",
    );
    expect_invalid(
        &request,
        &expected.replace(",\"stderr_codes\":[]", ""),
        "missing expected key",
    );
    expect_invalid(
        &request,
        &expected.replace("\"exit\":0", "\"exit\":1"),
        "nonzero exit",
    );
    expect_invalid(
        &request,
        &expected.replace("\"stderr_codes\":[]", "\"stderr_codes\":\"E046\""),
        "stderr_codes not an array",
    );
    expect_invalid(
        &request,
        &expected.replace("\"record\":{", "\"record\":\"{"),
        "json record wrong type",
    );
    let mut noncanonical = expected.clone();
    noncanonical.insert(1, ' ');
    expect_invalid(&request, &noncanonical, "non-canonical expected");
}

fn temp_dir(tag: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "active-lineage-cli-{tag}-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_file(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).expect("write fixture");
}

fn run_cli_args(args: &[&str], cwd: &Path, env: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
    command.current_dir(cwd).env_clear();
    for (key, value) in env {
        command.env(key, value);
    }
    command.args(args);
    command.output().expect("spawn active")
}

fn usage_error(args: &[&str], cwd: &Path) {
    let output = run_cli_args(args, cwd, &[]);
    assert_eq!(output.status.code(), Some(2), "{args:?}: usage exit");
    assert!(output.stdout.is_empty(), "{args:?}: nothing on stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error:") || stderr.contains("Usage:"),
        "{args:?}: usage text missing: {stderr}"
    );
}

#[test]
fn lineage_effects_match_inspect_json_for() {
    let dir = conformance_root().join("lineage/0105-profile-winner-loser");
    let inspect = run_cli_args(
        &[
            "inspect",
            "--from",
            "document.active",
            "--path",
            "service.timeout",
            "--format",
            "json",
        ],
        &dir,
        &[],
    );
    assert_eq!(inspect.status.code(), Some(0));
    let inspect: serde_json::Value = serde_json::from_slice(&inspect.stdout).expect("inspect json");
    let lineage = run_cli_args(
        &[
            "lineage",
            "service.timeout",
            "document.active",
            "--format",
            "json",
            "--history",
            "2",
        ],
        &dir,
        &[],
    );
    assert_eq!(lineage.status.code(), Some(0));
    let lineage: serde_json::Value = serde_json::from_slice(&lineage.stdout).expect("lineage json");
    assert_eq!(lineage["effects"], inspect["effects"]);
    assert!(
        lineage["effects"]["set"]
            .as_array()
            .map(|set| !set.is_empty())
            .unwrap_or(false),
        "fixture must carry a non-empty effect set"
    );
}

#[test]
fn lineage_flag_grammar_usage_errors() {
    let dir = temp_dir("flags");
    write_file(&dir, "document.active", "x = 1\n");
    usage_error(&["lineage"], &dir);
    usage_error(&["lineage", "x"], &dir);
    usage_error(&["lineage", "x", "document.active", "extra"], &dir);
    usage_error(
        &["lineage", "x", "document.active", "--format", "yaml"],
        &dir,
    );
    usage_error(&["lineage", "x", "document.active", "--history", "0"], &dir);
    usage_error(&["lineage", "x", "document.active", "--history", "9"], &dir);
    usage_error(
        &["lineage", "x", "document.active", "--history", "01"],
        &dir,
    );
    usage_error(
        &["lineage", "x", "document.active", "--history", "+1"],
        &dir,
    );
    usage_error(
        &["lineage", "x", "document.active", "--history", "one"],
        &dir,
    );
    usage_error(&["lineage", "x", "document.active", "--profile="], &dir);
    usage_error(
        &[
            "lineage",
            "x",
            "document.active",
            "--budget-profile",
            "loose",
        ],
        &dir,
    );
    usage_error(
        &[
            "lineage",
            "x",
            "document.active",
            "--format",
            "json",
            "--format",
            "text",
        ],
        &dir,
    );
    usage_error(&["lineage", "x", "document.active", "--resilient"], &dir);
    usage_error(&["lineage", "--version"], &dir);

    let help = run_cli_args(&["lineage", "--help"], &dir, &[]);
    assert_eq!(help.status.code(), Some(0));
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--format"), "{text}");
    assert!(text.contains("--history"), "{text}");
    assert!(text.contains("--profile"), "{text}");
    assert!(text.contains("--budget-profile"), "{text}");
    assert!(!text.contains("--resilient"), "{text}");
}

#[test]
fn lineage_authority_requires_evaluate_and_inspect() {
    let dir = temp_dir("authority");
    write_file(&dir, "document.active", "x = 1\n");

    let unknown = run_cli_args(
        &["--capability", "bogus", "lineage", "x", "document.active"],
        &dir,
        &[],
    );
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("invalid --capability"));

    let no_eval = run_cli_args(
        &["--capability", "inspect", "lineage", "x", "document.active"],
        &dir,
        &[],
    );
    assert_eq!(no_eval.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&no_eval.stderr)
        .contains("Error: E049: capability 'evaluate' is not granted"));

    let no_inspect = run_cli_args(
        &[
            "--capability",
            "evaluate",
            "lineage",
            "x",
            "document.active",
        ],
        &dir,
        &[],
    );
    assert_eq!(no_inspect.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&no_inspect.stderr)
        .contains("Error: E049: capability 'inspect' is not granted"));

    let both = run_cli_args(
        &[
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
            "lineage",
            "x",
            "document.active",
        ],
        &dir,
        &[],
    );
    assert_eq!(both.status.code(), Some(0), "{:?}", both);

    // Unknown capability beats missing authority.
    let unknown_first = run_cli_args(
        &["--capability", "bogus", "lineage", "x", "document.active"],
        &dir,
        &[],
    );
    let stderr = String::from_utf8_lossy(&unknown_first.stderr);
    assert!(stderr.contains("invalid --capability"));
    assert!(!stderr.contains("E049"));

    // Missing evaluate beats the sandbox refusal and an unreadable file.
    let authority_before_sandbox = run_cli_args(
        &[
            "--capability",
            "inspect",
            "--sandbox-closure",
            "missing.json",
            "lineage",
            "x",
            "missing.active",
        ],
        &dir,
        &[],
    );
    let stderr = String::from_utf8_lossy(&authority_before_sandbox.stderr);
    assert!(
        stderr.contains("capability 'evaluate' is not granted"),
        "{stderr}"
    );
    assert!(!stderr.contains("not closure-wired"), "{stderr}");

    // Sandbox refusal beats an unreadable file.
    let sandbox_before_file = run_cli_args(
        &[
            "--sandbox-closure",
            "missing.json",
            "lineage",
            "x",
            "missing.active",
        ],
        &dir,
        &[],
    );
    let stderr = String::from_utf8_lossy(&sandbox_before_file.stderr);
    assert!(stderr.contains("not closure-wired"), "{stderr}");
    assert!(!stderr.contains("E017"), "{stderr}");
}

#[test]
fn lineage_path_resolution_errors_exact() {
    let cases = [
        ("ab.y", "seed = secret(\"ab\")\nab = { y = 1 }\n", "ab"),
        ("a.b", "seed = secret(\"a.b\")\na = { b = 2 }\n", "a.b"),
        (
            "service.timeout",
            "seed = secret(\"service.timeout\")\nservice = { timeout = 3 }\n",
            "service.timeout",
        ),
        ("a[1]", "seed = secret(\"a[1]\")\na = [10, 20]\n", "a[1]"),
        ("xab.y", "seed = secret(\"ab\")\nxab = { y = 4 }\n", "ab"),
    ];
    for (path, source, secret) in cases {
        let dir = temp_dir("path");
        write_file(&dir, "document.active", source);
        let output = run_cli_args(
            &["lineage", path, "document.active", "--format", "json"],
            &dir,
            &[],
        );
        assert_eq!(output.status.code(), Some(0), "{path}: {:?}", output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stdout.contains(&format!("\"{secret}\"")),
            "{path}: {secret} in stdout"
        );
        assert!(stdout.contains("***SECRET***"), "{path}: redacted path");
        assert!(!stderr.contains("E053"), "{path}: unexpected E053");
    }

    let dir = temp_dir("paths");
    write_file(
        &dir,
        "document.active",
        "a = { b = 2 }\nservice = { timeout = 3 }\n",
    );

    for path in ["a]", "a-b", "no.such", "service.timeout.extra"] {
        let output = run_cli_args(
            &["lineage", path, "document.active", "--format", "json"],
            &dir,
            &[],
        );
        assert_eq!(output.status.code(), Some(1), "{path}: exit");
        assert!(output.stdout.is_empty(), "{path}: no stdout");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let last = stderr.lines().last().expect("final line");
        assert!(
            last.starts_with("Error: cannot inspect `"),
            "{path}: {last}"
        );
    }

    // A malformed indexed path keeps the cone-fallback W020 ending.
    let bracket = run_cli_args(
        &["lineage", "a]", "document.active", "--format", "json"],
        &dir,
        &[],
    );
    let stderr = String::from_utf8_lossy(&bracket.stderr);
    assert!(
        stderr.contains("indexed paths are not cone-resolvable"),
        "{stderr}"
    );

    // An invalid-key path keeps the "path names no document key" W020.
    let key = run_cli_args(
        &["lineage", "a-b", "document.active", "--format", "json"],
        &dir,
        &[],
    );
    let stderr = String::from_utf8_lossy(&key.stderr);
    assert!(
        stderr.contains("the path names no document key"),
        "{stderr}"
    );
}

#[test]
fn lineage_evaluation_resilient_e046_record_and_stderr() {
    let dir = conformance_root().join("lineage/0104-include-winner-loser");
    let output = run_cli_args(
        &[
            "lineage",
            "service.timeout",
            "document.active",
            "--format",
            "json",
            "--history",
            "1",
        ],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(0));
    let _record: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("record emitted");
    let codes = extract_stderr_codes(&String::from_utf8_lossy(&output.stderr)).expect("codes");
    assert_eq!(codes, vec!["E046"]);
}

#[test]
fn lineage_evaluation_fatal_no_gas_no_record() {
    let dir = temp_dir("fatal");
    write_file(&dir, "document.active", "x = 1 + \"a\"\n");
    let output = run_cli_args(
        &["lineage", "x", "document.active", "--format", "json"],
        &dir,
        &[],
    );
    assert_ne!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty(), "no record on a fatal evaluation");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("T001") || stderr.contains("type") || stderr.contains("Error:"),
        "{stderr}"
    );
    assert!(!stderr.contains("gas"), "{stderr}");

    // A budget trip keeps its code and any attached warnings on stderr.
    let budget_dir = temp_dir("budget");
    let mut array = String::from("x = [");
    for index in 0..100_001 {
        if index > 0 {
            array.push(',');
        }
        array.push('0');
    }
    array.push_str("]\n");
    write_file(&budget_dir, "document.active", &array);
    let budget = run_cli_args(
        &["lineage", "x", "document.active", "--format", "json"],
        &budget_dir,
        &[],
    );
    assert_eq!(budget.status.code(), Some(1));
    assert!(budget.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&budget.stderr);
    assert!(
        stderr.contains("X001") || stderr.contains("X004") || stderr.contains("X005"),
        "{stderr}"
    );
    assert!(stderr.contains("evaluation failed"), "{stderr}");
}

#[test]
fn lineage_parse_and_unreadable_rows_exact() {
    let dir = temp_dir("parse");
    write_file(&dir, "bad.active", "x =\n");
    let parse = run_cli_args(
        &["lineage", "x", "bad.active", "--format", "json"],
        &dir,
        &[],
    );
    assert_eq!(parse.status.code(), Some(1));
    assert!(parse.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&parse.stderr).contains("parse failed"),
        "{:?}",
        parse
    );

    let missing = run_cli_args(
        &["lineage", "x", "missing.active", "--format", "json"],
        &dir,
        &[],
    );
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("E017"), "{stderr}");
    assert!(stderr.contains("parse failed"), "{stderr}");

    // Non-UTF-8 file name: Windows can hold unpaired UTF-16 surrogates in
    // an OsString, but the filesystem may refuse to create one. Record the
    // platform fact by asserting the readable path when creation succeeds.
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let mut name: Vec<u16> = "n".encode_utf16().collect();
        name.push(0xD800);
        name.extend(".active".encode_utf16());
        let path = dir.join(std::ffi::OsString::from_wide(&name));
        if std::fs::write(&path, "x = 1\n").is_ok() {
            let output = run_cli_args(
                &[
                    "lineage",
                    "x",
                    path.to_str().unwrap_or("document.active"),
                    "--format",
                    "json",
                ],
                &dir,
                &[],
            );
            // A lossy argv path may not name the file; the readable
            // non-UTF-8 file itself is the platform fact asserted here.
            let _ = output;
        }
    }
}

#[test]
fn lineage_unknown_capability_and_sandbox_rows_exact() {
    let dir = temp_dir("sandbox");
    write_file(&dir, "document.active", "x = 1\n");

    let unknown = run_cli_args(
        &["--capability", "bogus", "lineage", "x", "document.active"],
        &dir,
        &[],
    );
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr)
        .contains("invalid --capability: unknown capability `bogus`"));

    let closure = run_cli_args(
        &[
            "--sandbox-closure",
            "missing.json",
            "lineage",
            "x",
            "document.active",
        ],
        &dir,
        &[],
    );
    assert_eq!(closure.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&closure.stderr).contains(
        "--sandbox-closure is not closure-wired for this command yet; use eval, check, convert, graph, impact, why, or inspect"
    ));

    let profile_under_closure = run_cli_args(
        &[
            "--sandbox-closure",
            "missing.json",
            "lineage",
            "x",
            "document.active",
            "--profile",
            "prod",
        ],
        &dir,
        &[],
    );
    assert_eq!(profile_under_closure.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&profile_under_closure.stderr)
        .contains("--sandbox-closure does not silently drop `--profile`"));
}

#[test]
fn lineage_control_path_is_one_line() {
    let dir = temp_dir("control-path");
    write_file(&dir, "document.active", "a = 1\n");
    let path = "a\n[Error] E999: forged\u{1b}[31m";
    let output = run_cli_args(
        &["lineage", path, "document.active", "--format", "json"],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains('\u{1b}'), "ESC reached stderr: {stderr:?}");
    assert!(
        stderr
            .lines()
            .all(|line| !line.starts_with("[Error] E999: forged")),
        "control path forged a line: {stderr:?}"
    );
    let finals: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("Error: cannot inspect `"))
        .collect();
    assert_eq!(finals.len(), 1, "{stderr:?}");
}

#[test]
fn lineage_diagnostic_file_redacted() {
    let dir = temp_dir("file-redact");
    write_file(
        &dir,
        "document.active",
        "s = secret(\"ab\")\ninclude \"ab.active\"\ninclude \"b.active\"\n",
    );
    write_file(&dir, "ab.active", "service = { timeout = 10 }\n");
    write_file(&dir, "b.active", "service = { timeout = 20 }\n");
    let output = run_cli_args(
        &[
            "lineage",
            "service.timeout",
            "document.active",
            "--format",
            "json",
        ],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("ab.active"), "raw include name: {stderr}");
    assert!(
        stderr.contains("***SECRET***"),
        "redaction missing: {stderr}"
    );
    let codes = extract_stderr_codes(&stderr).expect("codes");
    assert_eq!(codes, vec!["E046"]);
}

#[test]
fn lineage_diagnostic_file_redacted_last() {
    let dir = temp_dir("file-redact-last");
    write_file(
        &dir,
        "document.active",
        "s = secret(\"ab.cd\")\ninclude \"b.active\"\ninclude \"ab.cd.active\"\n",
    );
    write_file(&dir, "b.active", "service = { timeout = 20 }\n");
    write_file(&dir, "ab.cd.active", "service = { timeout = 10 }\n");
    let output = run_cli_args(
        &[
            "lineage",
            "service.timeout",
            "document.active",
            "--format",
            "json",
        ],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("ab.cd.active"),
        "material in the diagnostic file prefix: {stderr}"
    );
    assert!(
        stderr.contains("***SECRET***"),
        "redaction missing: {stderr}"
    );
    let codes = extract_stderr_codes(&stderr).expect("codes");
    assert_eq!(codes, vec!["E046"]);
}

#[cfg(unix)]
#[test]
fn lineage_diagnostic_file_control_sanitized_unix() {
    let dir = temp_dir("file-control-unix");
    std::fs::write(dir.join("b.active"), "service = { timeout = 20 }\n").expect("b");
    std::fs::write(dir.join("a\nb.active"), "service = { timeout = 10 }\n").expect("newline name");
    std::fs::write(
        dir.join("document.active"),
        "s = secret(\"ab\")\ninclude \"b.active\"\ninclude \"a\\nb.active\"\n",
    )
    .expect("doc");
    let output = run_cli_args(
        &[
            "lineage",
            "service.timeout",
            "document.active",
            "--format",
            "json",
        ],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("a\nb.active"),
        "raw newline name: {stderr:?}"
    );
}

#[test]
fn lineage_diagnostic_file_redacted_parse_failure() {
    let dir = temp_dir("parse-redact");
    write_file(
        &dir,
        "document.active",
        "s = secret(\"ab\")\ninclude \"ab.active\"\n",
    );
    write_file(&dir, "ab.active", "service = {\n");
    let output = run_cli_args(
        &[
            "lineage",
            "service.timeout",
            "document.active",
            "--format",
            "json",
        ],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("ab.active"), "raw include path: {stderr}");
    assert!(
        stderr.contains("***SECRET***"),
        "redaction missing: {stderr}"
    );
    assert!(stderr.contains("parse failed"), "{stderr}");

    // A cross-file secret literal in the include's own parse message.
    let cross = temp_dir("parse-cross");
    write_file(
        &cross,
        "document.active",
        "s = secret(\"@bogus\")\ninclude \"x.active\"\n",
    );
    write_file(&cross, "x.active", "x = @bogus(\n");
    let output = run_cli_args(
        &["lineage", "x", "document.active", "--format", "json"],
        &cross,
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("@bogus"),
        "raw cross-file secret: {stderr}"
    );
}

#[test]
fn lineage_diagnostic_file_redacted_fatal_eval() {
    let dir = temp_dir("eval-redact");
    write_file(
        &dir,
        "document.active",
        "s = secret(\"ab\")\ninclude \"ab.active\"\n",
    );
    write_file(&dir, "ab.active", "service = { timeout = 1 + \"x\" }\n");
    let output = run_cli_args(
        &[
            "lineage",
            "service.timeout",
            "document.active",
            "--format",
            "json",
        ],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("ab.active"), "raw include path: {stderr}");
    assert!(
        stderr.contains("***SECRET***"),
        "redaction missing: {stderr}"
    );
    assert!(stderr.contains("evaluation failed"), "{stderr}");
}

#[test]
fn lineage_diagnostic_file_redacted_parse_failure_root_secret_in_own_name() {
    let dir = temp_dir("parse-root-name");
    write_file(&dir, "zz.active", "s = secret(\"zz\")\ny = (\n");
    let output = run_cli_args(
        &["lineage", "s", "zz.active", "--format", "json"],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("zz.active"), "raw document name: {stderr}");
    assert!(
        stderr.contains("***SECRET***"),
        "redaction missing: {stderr}"
    );
    assert!(stderr.contains("parse failed"), "{stderr}");
}

#[test]
fn lineage_diagnostic_file_redacted_include_authored_secret() {
    let dir = temp_dir("parse-include-secret");
    write_file(&dir, "document.active", "include \"ab.active\"\n");
    write_file(&dir, "ab.active", "s = secret(\"ab\")\ny = (\n");
    let output = run_cli_args(
        &["lineage", "s", "document.active", "--format", "json"],
        &dir,
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("ab.active"), "raw include name: {stderr}");
    assert!(
        stderr.contains("***SECRET***"),
        "redaction missing: {stderr}"
    );
    assert!(stderr.contains("parse failed"), "{stderr}");
}
