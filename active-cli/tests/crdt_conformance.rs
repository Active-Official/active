//! L-P33 CRDT conformance bundles 0151-0155: the sole executor of the
//! `crdt` harness path. Discovers `[[bundles]] surface = "crdt"` from the
//! manifest, copies payloads to a fresh temp directory, runs the real
//! `active` binary with relative argv, and never signs.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use regex::Regex;

const EXPECTED_IDS: [&str; 5] = [
    "0151-merge-three",
    "0152-add-wins",
    "0153-lww-loser",
    "0154-convergent-schema-violation",
    "0155-unsigned-cross-agent",
];

struct TempDir {
    path: PathBuf,
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fresh_temp() -> TempDir {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "active-crdt-{}-{}-{}",
        std::process::id(),
        id,
        nanos
    ));
    fs::create_dir_all(&path).expect("create temp dir");
    TempDir { path }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn conformance_dir() -> PathBuf {
    workspace_root().join("conformance")
}

fn crdt_dir() -> PathBuf {
    conformance_dir().join("crdt")
}

fn sha256_hex(bytes: &[u8]) -> String {
    active_core::provenance::sha256_hex(bytes)
}

fn run_cli(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_active"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("run active binary")
}

fn stderr_codes(stderr: &[u8]) -> BTreeSet<String> {
    let text = String::from_utf8_lossy(stderr);
    let re = Regex::new(r"(?m)^(?:.*:[0-9]+:[0-9]+: )?\[Error\] ([A-Z][0-9]{3}): ")
        .expect("anchored error pattern");
    re.captures_iter(&text)
        .map(|capture| capture[1].to_string())
        .collect()
}

fn validate_payload_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.contains('\\') || path.starts_with('/') {
        return Err(format!("bad payload path '{path}'"));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(format!("drive-prefixed payload path '{path}'"));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!("bad payload path component in '{path}'"));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Case {
    operation: String,
    left: String,
    right: Option<String>,
    document: Option<String>,
    keys: Option<String>,
    expected_file: Option<String>,
    report_file: Option<String>,
    expect_exit: i64,
    expect_codes: Option<Vec<String>>,
}

fn parse_case(path: &Path) -> Result<Case, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("read case: {error}"))?;
    let doc: toml::Value = toml::from_str(&text).map_err(|error| format!("case TOML: {error}"))?;
    let table = doc
        .as_table()
        .ok_or_else(|| "case must be a TOML table".to_string())?;
    let operation = table
        .get("operation")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "case needs string `operation`".to_string())?
        .to_string();
    if operation != "merge" && operation != "apply" {
        return Err(format!("bad operation '{operation}'"));
    }
    let allowed: HashSet<&str> = if operation == "merge" {
        [
            "operation",
            "left",
            "right",
            "keys",
            "expected_file",
            "expect_codes",
            "expect_exit",
        ]
        .into_iter()
        .collect()
    } else {
        [
            "operation",
            "left",
            "document",
            "keys",
            "expected_file",
            "report_file",
            "expect_codes",
            "expect_exit",
        ]
        .into_iter()
        .collect()
    };
    for key in table.keys() {
        if !allowed.contains(key.as_str()) {
            return Err(format!("unknown case field '{key}'"));
        }
    }
    let string_field = |key: &str| -> Result<String, String> {
        let value = table
            .get(key)
            .ok_or_else(|| format!("missing case field '{key}'"))?;
        let text = value
            .as_str()
            .ok_or_else(|| format!("case field '{key}' must be a string"))?;
        validate_payload_path(text)?;
        Ok(text.to_string())
    };
    let expect_exit = match table.get("expect_exit") {
        Some(toml::Value::Integer(n)) if *n == 0 || *n == 1 => *n,
        _ => return Err("case `expect_exit` must be integer 0 or 1".to_string()),
    };
    let expected_file = match (table.get("expected_file"), expect_exit) {
        (Some(value), 0) => {
            let text = value
                .as_str()
                .ok_or_else(|| "expected_file must be a string".to_string())?;
            validate_payload_path(text)?;
            Some(text.to_string())
        }
        (Some(_), _) => return Err("expected_file is forbidden when expect_exit = 1".to_string()),
        (None, 0) => return Err("expected_file is required when expect_exit = 0".to_string()),
        (None, _) => None,
    };
    let expect_codes = match (table.get("expect_codes"), expect_exit) {
        (Some(value), 1) => {
            let array = value
                .as_array()
                .ok_or_else(|| "expect_codes must be an array".to_string())?;
            if array.is_empty() {
                return Err("expect_codes must be non-empty when expect_exit = 1".to_string());
            }
            let mut codes = Vec::with_capacity(array.len());
            for entry in array {
                let code = entry
                    .as_str()
                    .ok_or_else(|| "expect_codes entries must be strings".to_string())?;
                if code.is_empty() {
                    return Err("expect_codes entries must be non-empty".to_string());
                }
                codes.push(code.to_string());
            }
            Some(codes)
        }
        (Some(_), _) => return Err("expect_codes is forbidden when expect_exit = 0".to_string()),
        (None, 1) => return Err("expect_codes is required when expect_exit = 1".to_string()),
        (None, _) => None,
    };
    let left = string_field("left")?;
    if operation == "merge" {
        let right = string_field("right")?;
        let keys = table
            .get("keys")
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| "keys must be a string".to_string())
                    .and_then(|text| {
                        validate_payload_path(text)?;
                        Ok(text.to_string())
                    })
            })
            .transpose()?;
        Ok(Case {
            operation,
            left,
            right: Some(right),
            document: None,
            keys,
            expected_file,
            report_file: None,
            expect_exit,
            expect_codes,
        })
    } else {
        let document = string_field("document")?;
        let keys = string_field("keys")?;
        let report_file = match (table.get("report_file"), expect_exit) {
            (Some(value), 0) => {
                let text = value
                    .as_str()
                    .ok_or_else(|| "report_file must be a string".to_string())?;
                validate_payload_path(text)?;
                Some(text.to_string())
            }
            (Some(_), _) => return Err("report_file is forbidden when expect_exit = 1".to_string()),
            (None, _) => None,
        };
        Ok(Case {
            operation,
            left,
            right: None,
            document: Some(document),
            keys: Some(keys),
            expected_file,
            report_file,
            expect_exit,
            expect_codes,
        })
    }
}

fn require_regular_file(path: &Path, what: &str) -> Result<Vec<u8>, String> {
    let metadata =
        fs::metadata(path).map_err(|error| format!("{what}: missing or unreadable: {error}"))?;
    if !metadata.is_file() {
        return Err(format!("{what}: not a regular file"));
    }
    fs::read(path).map_err(|error| format!("{what}: unreadable: {error}"))
}

fn lower_components(path: &str) -> Vec<String> {
    path.split('/').map(|part| part.to_lowercase()).collect()
}

fn check_copied_path_collisions(
    copied: &BTreeMap<String, PathBuf>,
    known_sidecars: &BTreeSet<String>,
    owned_sidecars: &BTreeSet<String>,
) -> Result<(), String> {
    let generated: BTreeSet<String> = ["out.active", "out.json", "report.json"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let entries: Vec<(&String, Vec<String>)> = copied
        .keys()
        .map(|path| (path, lower_components(path)))
        .collect();
    for (path, components) in &entries {
        let lower = components.join("/");
        if generated.contains(&lower) {
            return Err(format!(
                "copied payload collides with runner output '{path}'"
            ));
        }
        let sidecar_hit = known_sidecars.iter().any(|sidecar| {
            lower_components(sidecar).join("/") == lower && !owned_sidecars.contains(sidecar)
        });
        if sidecar_hit {
            return Err(format!(
                "copied payload collides with a sidecar it does not own: '{path}'"
            ));
        }
    }
    for (index, (left_path, left_components)) in entries.iter().enumerate() {
        for (right_path, right_components) in entries.iter().skip(index + 1) {
            if left_path == right_path {
                continue;
            }
            if left_components == right_components {
                return Err(format!(
                    "copied paths collide case-insensitively: '{left_path}' and '{right_path}'"
                ));
            }
            let left_prefix = left_components.len() < right_components.len()
                && right_components.starts_with(left_components);
            let right_prefix = right_components.len() < left_components.len()
                && left_components.starts_with(right_components);
            if left_prefix || right_prefix {
                return Err(format!(
                    "copied paths conflict as file and directory: '{left_path}' and '{right_path}'"
                ));
            }
        }
    }
    Ok(())
}

fn copy_payloads(
    bundle_id: &str,
    case: &Case,
    temp: &Path,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let crdt = crdt_dir();
    let mut to_copy: Vec<(String, PathBuf)> = Vec::new();
    let mut add = |rel: &str| -> Result<(), String> {
        validate_payload_path(rel)?;
        to_copy.push((rel.to_string(), crdt.join(rel)));
        Ok(())
    };
    add(&case.left)?;
    if let Some(right) = &case.right {
        add(right)?;
    }
    if let Some(document) = &case.document {
        add(document)?;
    }
    let mut known_sidecars: BTreeSet<String> = BTreeSet::new();
    let mut owned_sidecars: BTreeSet<String> = BTreeSet::new();
    if let Some(keys) = &case.keys {
        add(keys)?;
        let left_sig = format!("{}.sig", case.left);
        known_sidecars.insert(left_sig.clone());
        owned_sidecars.insert(left_sig.clone());
        add(&left_sig)?;
        if let Some(right) = &case.right {
            let right_sig = format!("{right}.sig");
            known_sidecars.insert(right_sig.clone());
            owned_sidecars.insert(right_sig.clone());
            add(&right_sig)?;
        }
    }
    if bundle_id == "0151-merge-three" {
        for extra in [
            "0151-ab.active",
            "0151-ab.active.sig",
            "0151-c.active",
            "0151-c.active.sig",
        ] {
            if extra.ends_with(".sig") {
                known_sidecars.insert(extra.to_string());
                owned_sidecars.insert(extra.to_string());
            }
            add(extra)?;
        }
    }
    // Expected and report files are read in place, never copied, but must
    // exist as readable regular files before anything runs.
    if let Some(expected) = &case.expected_file {
        require_regular_file(&crdt.join(expected), "expected_file")?;
    }
    if let Some(report) = &case.report_file {
        require_regular_file(&crdt.join(report), "report_file")?;
    }
    let mut copied: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (rel, source) in to_copy {
        copied.entry(rel).or_insert(source);
    }
    check_copied_path_collisions(&copied, &known_sidecars, &owned_sidecars)?;
    let mut payloads: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (rel, source) in &copied {
        let bytes = require_regular_file(source, &format!("payload {rel}"))?;
        let target = temp.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|error| format!("create payload dir: {error}"))?;
        }
        fs::write(&target, &bytes).map_err(|error| format!("copy payload {rel}: {error}"))?;
        payloads.insert(rel.clone(), bytes);
    }
    Ok(payloads)
}

fn assert_codes(stderr: &[u8], expected: &[String], context: &str) {
    let got = stderr_codes(stderr);
    let want: BTreeSet<String> = expected.iter().cloned().collect();
    assert_eq!(
        got,
        want,
        "{context}: code set mismatch; stderr={}",
        String::from_utf8_lossy(stderr)
    );
}

fn execute_bundle(bundle_id: &str, case_path: &Path) -> Result<(), String> {
    let case = parse_case(case_path)?;
    let temp = fresh_temp();
    let payloads = copy_payloads(bundle_id, &case, &temp.path)?;
    let crdt = crdt_dir();
    let keys = case.keys.as_deref();
    match case.operation.as_str() {
        "merge" => {
            if bundle_id == "0151-merge-three" {
                let committed_bytes = payloads
                    .get("0151-ab.active")
                    .ok_or_else(|| "missing committed 0151-ab.active payload".to_string())?
                    .clone();
                let committed_sig = payloads
                    .get("0151-ab.active.sig")
                    .ok_or_else(|| "missing committed 0151-ab.active.sig payload".to_string())?
                    .clone();
                let retained_hash = sha256_hex(&committed_bytes);
                let keys_name = keys.ok_or_else(|| "0151 needs keys".to_string())?;
                let verify = run_cli(
                    &temp.path,
                    &["verify", "--trust-keys", keys_name, "0151-ab.active"],
                );
                if !verify.status.success() || !verify.stderr.is_empty() {
                    return Err(format!(
                        "0151 committed intermediate sidecar verification failed: {}",
                        String::from_utf8_lossy(&verify.stderr)
                    ));
                }
                let first = run_cli(
                    &temp.path,
                    &[
                        "overlay",
                        "merge",
                        &case.left,
                        case.right.as_deref().unwrap_or(""),
                        "--trust-keys",
                        keys_name,
                        "--out",
                        "0151-ab.active",
                    ],
                );
                if !first.status.success() || !first.stdout.is_empty() || !first.stderr.is_empty() {
                    return Err(format!(
                        "0151 first merge streams/exit wrong: status={:?} stdout={:?} stderr={:?}",
                        first.status,
                        String::from_utf8_lossy(&first.stdout),
                        String::from_utf8_lossy(&first.stderr)
                    ));
                }
                let merged_bytes = fs::read(temp.path.join("0151-ab.active"))
                    .map_err(|error| format!("read first merge output: {error}"))?;
                if sha256_hex(&merged_bytes) != retained_hash {
                    return Err(
                        "0151 first merge output differs from committed intermediate".to_string(),
                    );
                }
                let sidecar_after = fs::read(temp.path.join("0151-ab.active.sig"))
                    .map_err(|error| format!("read intermediate sidecar: {error}"))?;
                if sidecar_after != committed_sig {
                    return Err("0151 intermediate sidecar changed during first merge".to_string());
                }
                let verify_after = run_cli(
                    &temp.path,
                    &["verify", "--trust-keys", keys_name, "0151-ab.active"],
                );
                if !verify_after.status.success() || !verify_after.stderr.is_empty() {
                    return Err(format!(
                        "0151 retained sidecar failed against first merge output: {}",
                        String::from_utf8_lossy(&verify_after.stderr)
                    ));
                }
                let second = run_cli(
                    &temp.path,
                    &[
                        "overlay",
                        "merge",
                        "0151-ab.active",
                        "0151-c.active",
                        "--trust-keys",
                        keys_name,
                        "--out",
                        "out.active",
                    ],
                );
                if !second.status.success()
                    || !second.stdout.is_empty()
                    || !second.stderr.is_empty()
                {
                    return Err(format!(
                        "0151 second merge streams/exit wrong: status={:?} stdout={:?} stderr={:?}",
                        second.status,
                        String::from_utf8_lossy(&second.stdout),
                        String::from_utf8_lossy(&second.stderr)
                    ));
                }
                let expected = fs::read(crdt.join(case.expected_file.as_deref().unwrap()))
                    .map_err(|error| format!("read expected: {error}"))?;
                let actual = fs::read(temp.path.join("out.active"))
                    .map_err(|error| format!("read out.active: {error}"))?;
                if actual != expected {
                    return Err(format!(
                        "0151 merged bytes mismatch: got {}",
                        String::from_utf8_lossy(&actual)
                    ));
                }
                return Ok(());
            }
            let mut args: Vec<&str> = vec!["overlay", "merge", &case.left];
            if let Some(right) = &case.right {
                args.push(right);
            }
            if let Some(keys_name) = keys {
                args.push("--trust-keys");
                args.push(keys_name);
            }
            args.push("--out");
            args.push("out.active");
            let output = run_cli(&temp.path, &args);
            if case.expect_exit == 0 {
                if !output.status.success()
                    || !output.stdout.is_empty()
                    || !output.stderr.is_empty()
                {
                    return Err(format!(
                        "{bundle_id}: merge success streams wrong: status={:?} stdout={:?} stderr={:?}",
                        output.status,
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
                let expected = fs::read(crdt.join(case.expected_file.as_deref().unwrap()))
                    .map_err(|error| format!("read expected: {error}"))?;
                let actual = fs::read(temp.path.join("out.active"))
                    .map_err(|error| format!("read out.active: {error}"))?;
                if actual != expected {
                    return Err(format!("{bundle_id}: merged bytes mismatch"));
                }
            } else {
                if output.status.code() != Some(1) || !output.stdout.is_empty() {
                    return Err(format!(
                        "{bundle_id}: refusal status/stdout wrong: status={:?} stdout={:?}",
                        output.status,
                        String::from_utf8_lossy(&output.stdout)
                    ));
                }
                if temp.path.join("out.active").exists() {
                    return Err(format!("{bundle_id}: refusal created out.active"));
                }
                assert_codes(
                    &output.stderr,
                    case.expect_codes.as_deref().unwrap_or(&[]),
                    bundle_id,
                );
                if String::from_utf8_lossy(&output.stderr).contains("{\"conflicts\"") {
                    return Err(format!("{bundle_id}: refusal emitted report bytes"));
                }
            }
        }
        "apply" => {
            let keys_name = keys.ok_or_else(|| "apply needs keys".to_string())?;
            let document = case
                .document
                .as_deref()
                .ok_or_else(|| "apply needs document".to_string())?;
            let mut args: Vec<&str> = vec![
                "overlay",
                "apply",
                &case.left,
                document,
                "--trust-keys",
                keys_name,
                "--out",
                "out.json",
            ];
            if case.report_file.is_some() {
                args.push("--report");
                args.push("report.json");
            }
            let output = run_cli(&temp.path, &args);
            if case.expect_exit == 0 {
                if !output.status.success() || !output.stdout.is_empty() {
                    return Err(format!(
                        "{bundle_id}: apply success status/stdout wrong: status={:?} stdout={:?} stderr={:?}",
                        output.status,
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
                let expected = fs::read(crdt.join(case.expected_file.as_deref().unwrap()))
                    .map_err(|error| format!("read expected: {error}"))?;
                let actual = fs::read(temp.path.join("out.json"))
                    .map_err(|error| format!("read out.json: {error}"))?;
                if actual != expected {
                    return Err(format!(
                        "{bundle_id}: result bytes mismatch: got {}",
                        String::from_utf8_lossy(&actual)
                    ));
                }
                if let Some(report_file) = &case.report_file {
                    if !output.stderr.is_empty() {
                        return Err(format!(
                            "{bundle_id}: stderr must be empty with --report: {:?}",
                            String::from_utf8_lossy(&output.stderr)
                        ));
                    }
                    let expected_report = fs::read(crdt.join(report_file))
                        .map_err(|error| format!("read expected report: {error}"))?;
                    let actual_report = fs::read(temp.path.join("report.json"))
                        .map_err(|error| format!("read report.json: {error}"))?;
                    if actual_report != expected_report {
                        return Err(format!(
                            "{bundle_id}: report bytes mismatch: got {}",
                            String::from_utf8_lossy(&actual_report)
                        ));
                    }
                } else {
                    if output.stderr != b"{\"conflicts\":[]}\n" {
                        return Err(format!(
                            "{bundle_id}: stderr report must be exactly the empty report: {:?}",
                            String::from_utf8_lossy(&output.stderr)
                        ));
                    }
                    if temp.path.join("report.json").exists() {
                        return Err(format!("{bundle_id}: report.json unexpectedly created"));
                    }
                }
            } else {
                if output.status.code() != Some(1) || !output.stdout.is_empty() {
                    return Err(format!(
                        "{bundle_id}: refusal status/stdout wrong: status={:?} stdout={:?}",
                        output.status,
                        String::from_utf8_lossy(&output.stdout)
                    ));
                }
                if temp.path.join("out.json").exists() || temp.path.join("report.json").exists() {
                    return Err(format!("{bundle_id}: refusal created an output file"));
                }
                assert_codes(
                    &output.stderr,
                    case.expect_codes.as_deref().unwrap_or(&[]),
                    bundle_id,
                );
                if String::from_utf8_lossy(&output.stderr).contains("{\"conflicts\"") {
                    return Err(format!("{bundle_id}: refusal emitted report bytes"));
                }
            }
        }
        other => return Err(format!("unexpected operation {other}")),
    }
    Ok(())
}

#[test]
fn crdt_bundles_execute_exactly_five() {
    let manifest_path = conformance_dir().join("manifest.toml");
    let manifest_text = fs::read_to_string(&manifest_path).expect("read manifest");
    let manifest: toml::Value = toml::from_str(&manifest_text).expect("manifest TOML");
    let bundles = manifest
        .get("bundles")
        .and_then(|value| value.as_array())
        .expect("manifest bundles");
    let mut crdt_bundles: Vec<(String, String)> = Vec::new();
    for bundle in bundles {
        let table = bundle.as_table().expect("bundle table");
        if table.get("surface").and_then(|value| value.as_str()) != Some("crdt") {
            continue;
        }
        let id = table
            .get("id")
            .and_then(|value| value.as_str())
            .expect("bundle id")
            .to_string();
        let file = table
            .get("file")
            .and_then(|value| value.as_str())
            .expect("bundle file")
            .to_string();
        crdt_bundles.push((id, file));
    }
    let ids: BTreeSet<String> = crdt_bundles.iter().map(|(id, _)| id.clone()).collect();
    let expected: BTreeSet<String> = EXPECTED_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(crdt_bundles.len(), 5, "crdt bundle count must be exactly 5");
    assert_eq!(ids, expected, "crdt bundle ids must be exactly 0151-0155");
    for (id, file) in &crdt_bundles {
        let path = conformance_dir().join(file);
        execute_bundle(id, &path).unwrap_or_else(|error| panic!("bundle {id} failed: {error}"));
    }
}
