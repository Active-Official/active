//! L-P65 lineage conformance runner.
//!
//! Discovers the eight lineage bundles from `conformance/manifest.toml`,
//! validates each request/expected pair through one callable seam, executes
//! the bundle in-process, and compares the rendered record and diagnostic
//! codes. The negative-control test drives the seam with one synthetic
//! invalid bundle per rejection rule.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use active_core::envelope::canonical_json;
use active_core::lineage::{prepare_lineage, LineageFormat};
use active_core::parser::{validate_patch_path, ParseOptions, PathSeg};
use active_core::{Budget, Demand, Engine};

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

/// Decode one JSON string starting at `start` (the opening quote). Returns
/// the decoded value, the index after the closing quote, and whether the
/// escapes were valid.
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
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        } else {
                            out.push('\u{FFFD}');
                        }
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

/// Iterative duplicate-key scan over a JSON document. Object scopes are
/// tracked with a stack of sets; keys are judged on their DECODED string.
fn scan_duplicate_keys(bytes: &[u8]) -> Result<(), String> {
    #[derive(Clone)]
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
        if key.is_empty() {
            return Err("empty env key".into());
        }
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
        let folded_key = key.to_ascii_uppercase();
        if !folded.insert(folded_key) {
            return Err("case-colliding env keys".into());
        }
        env.insert(key.clone(), text.to_string());
    }
    Ok(env)
}

/// The one validation seam both runners call. Every rejection rule is
/// implemented here before any evaluation or spawn.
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
    let history = history as usize;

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
            history,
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

fn bundle_tuples() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    vec![
        (
            "0103-base-only",
            "lineage/0103-base-only",
            "clean",
            "lineage",
        ),
        (
            "0104-include-winner-loser",
            "lineage/0104-include-winner-loser",
            "clean",
            "lineage",
        ),
        (
            "0105-profile-winner-loser",
            "lineage/0105-profile-winner-loser",
            "clean",
            "lineage",
        ),
        (
            "0106-local-over-include",
            "lineage/0106-local-over-include",
            "clean",
            "lineage",
        ),
        (
            "0107-secret-withheld",
            "lineage/0107-secret-withheld",
            "clean",
            "lineage",
        ),
        (
            "0108-include-graph-not-retained",
            "lineage/0108-include-graph-not-retained",
            "clean",
            "lineage",
        ),
        (
            "0109-history-truncated",
            "lineage/0109-history-truncated",
            "clean",
            "lineage",
        ),
        (
            "0110-determinism",
            "lineage/0110-determinism",
            "clean",
            "lineage",
        ),
    ]
}

struct Rendered {
    bytes: Vec<u8>,
    codes: Vec<String>,
}

fn run_bundle(dir: &Path, request: &ValidatedRequest, history: usize) -> Rendered {
    let document = dir.join("document.active");
    let module = active_core::parse_file(
        &document,
        ParseOptions {
            resilient: false,
            allow_parent_escapes: false,
            ..Default::default()
        },
    )
    .expect("parse bundle document");

    let mut engine = Engine::hermetic().with_env(request.env.clone());
    engine.resilient = true;
    engine.profile_override = request.profile.clone();
    engine.budget = match request.budget_profile.as_deref() {
        None | Some("strict") => Budget::strict(),
        Some("interactive") => Budget::interactive(),
        Some("trusted") => Budget::trusted(),
        Some(other) => panic!("unknown budget profile {other}"),
    };

    let (value, diagnostics, layers, merges, seeds) = engine
        .evaluate_with_layers_merges_and_seeds_demanded(
            &module,
            &Demand::Cone(request.path.clone()),
        )
        .expect("evaluate bundle");
    let root = dir.to_string_lossy().replace('\\', "/");
    let outcome = prepare_lineage(
        &module,
        &engine,
        &value,
        &layers,
        &merges,
        &seeds,
        &request.path,
        None,
        &root,
        "document.active",
        history,
        request.format,
    );
    let bytes = match outcome {
        active_core::lineage::LineageOutcome::Rendered { rendered, .. } => rendered.into_bytes(),
        other => panic!("bundle outcome is not Rendered: {other:?}"),
    };
    let codes = diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect();
    Rendered { bytes, codes }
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

fn expected_bundle_files(id: &str) -> Vec<&'static str> {
    let mut files = vec!["document.active", "request.json", "expected.json"];
    match id {
        "0104-include-winner-loser" | "0108-include-graph-not-retained" | "0110-determinism" => {
            files.push("a.active");
            files.push("b.active");
        }
        "0105-profile-winner-loser" | "0106-local-over-include" | "0109-history-truncated" => {
            files.push("lib.active");
        }
        _ => {}
    }
    files.sort();
    files
}

fn assert_bundle_contents(dir: &Path, id: &str) {
    fn walk(root: &Path, current: &Path, id: &str, out: &mut Vec<String>) {
        let mut entries: Vec<_> = std::fs::read_dir(current)
            .expect("bundle directory")
            .map(|entry| entry.expect("bundle entry"))
            .collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).expect("bundle metadata");
            assert!(!meta.file_type().is_symlink(), "{id}: symlink in bundle");
            if meta.is_dir() {
                assert!(
                    std::fs::read_dir(&path)
                        .expect("bundle subdirectory")
                        .next()
                        .is_some(),
                    "{id}: empty directory in bundle"
                );
                walk(root, &path, id, out);
            } else {
                assert!(meta.is_file(), "{id}: non-regular file in bundle");
                out.push(
                    path.strip_prefix(root)
                        .expect("bundle relative")
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }

    let mut actual = Vec::new();
    walk(dir, dir, id, &mut actual);
    actual.sort();
    let expected = expected_bundle_files(id);
    assert_eq!(actual, expected, "{id}: exact bundle contents");
}

#[test]
fn lineage_bundles_execute_exactly_eight() {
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
    assert_eq!(lineage.len(), 8, "exactly eight lineage bundles");

    let mut seen = HashSet::new();
    let tuples = bundle_tuples();
    for bundle in &lineage {
        let id = bundle
            .get("id")
            .and_then(|value| value.as_str())
            .expect("id");
        let surface = bundle
            .get("surface")
            .and_then(|value| value.as_str())
            .expect("surface");
        let file = bundle
            .get("file")
            .and_then(|value| value.as_str())
            .expect("file");
        let kind = bundle
            .get("kind")
            .and_then(|value| value.as_str())
            .expect("kind");
        let harness = bundle
            .get("harness")
            .and_then(|value| value.as_str())
            .expect("harness");
        assert_eq!(surface, "lineage", "{id}: surface");
        assert_eq!(kind, "clean", "{id}: kind");
        assert_eq!(harness, "lineage", "{id}: harness");
        assert!(seen.insert(id.to_string()), "{id}: duplicate");
        assert!(
            tuples.iter().any(|tuple| tuple.0 == id
                && tuple.1 == file
                && tuple.2 == kind
                && tuple.3 == harness),
            "{id}: tuple mismatch"
        );
    }
    for tuple in &tuples {
        assert!(seen.contains(tuple.0), "{}: missing", tuple.0);
    }

    let mut determinism: Option<(Vec<u8>, Vec<String>)> = None;
    for tuple in &tuples {
        let id = tuple.0;
        let dir = root.join(tuple.1);
        assert_bundle_contents(&dir, id);
        let request_bytes = std::fs::read(dir.join("request.json")).expect("request");
        let expected_bytes = std::fs::read(dir.join("expected.json")).expect("expected");
        let (request, expected) =
            validate_lineage_bundle(&request_bytes, &expected_bytes).expect("valid bundle");
        let rendered = run_bundle(&dir, &request, request.history);
        let wanted = expected_bytes_for(&expected, request.format);
        assert_eq!(rendered.bytes, wanted, "{id}: record bytes");
        assert_eq!(rendered.codes, expected.stderr_codes, "{id}: stderr codes");
        assert_eq!(expected.exit, 0, "{id}: exit");

        if id == "0109-history-truncated" {
            let two = run_bundle(&dir, &request, 2);
            let parsed: serde_json::Value = serde_json::from_slice(&two.bytes).expect("0109 json");
            assert_eq!(
                parsed["replaced"].as_array().map(Vec::len),
                Some(2),
                "0109: history 2 retains both"
            );
            assert_eq!(
                parsed["replaced_truncated"].as_bool(),
                Some(false),
                "0109: history 2 not truncated"
            );
        }
        if id == "0110-determinism" {
            let again = run_bundle(&dir, &request, request.history);
            assert_eq!(rendered.bytes, again.bytes, "0110: byte-identical stdout");
            assert_eq!(rendered.codes, again.codes, "0110: identical codes");
            determinism = Some((rendered.bytes.clone(), rendered.codes.clone()));
        }
    }
    assert!(determinism.is_some(), "0110 determinism bundle ran");
}

#[test]
fn lineage_determinism_bundles_twice_byte_identical() {
    for tuple in bundle_tuples() {
        let id = tuple.0;
        let dir = conformance_root().join(tuple.1);
        let request_bytes = std::fs::read(dir.join("request.json")).expect("request");
        let expected_bytes = std::fs::read(dir.join("expected.json")).expect("expected");
        let (request, _expected) =
            validate_lineage_bundle(&request_bytes, &expected_bytes).expect("valid bundle");
        let first = run_bundle(&dir, &request, request.history);
        let second = run_bundle(&dir, &request, request.history);
        assert_eq!(first.bytes, second.bytes, "{id}: record bytes");
        assert_eq!(first.codes, second.codes, "{id}: stderr codes");
        let hash = active_core::provenance::sha256_hex(&first.bytes);
        assert_eq!(hash.len(), 64, "{id}: sha256 over record bytes");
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
fn lineage_bundle_validation_rejects_invalid_core() {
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
