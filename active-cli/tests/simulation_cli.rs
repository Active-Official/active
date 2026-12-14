//! L-P61 simulation CLI conformance runner: the real binary on the
//! 0111/0112/0115 subset, with the same validation seam as the core runner.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use active_core::envelope::canonical_json;
use active_core::simulate::validate_today;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
}

fn scan_duplicates(bytes: &[u8]) -> Result<(), String> {
    // The compact duplicate-key scanner: a stack of object key sets, keys
    // judged on their decoded spelling.
    fn decode(bytes: &[u8], start: usize) -> Result<(String, usize), String> {
        let mut out = String::new();
        let mut index = start + 1;
        while index < bytes.len() {
            match bytes[index] {
                b'"' => return Ok((out, index + 1)),
                b'\\' => {
                    index += 1;
                    let Some(byte) = bytes.get(index) else {
                        return Err("bad escape".into());
                    };
                    match byte {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if index + 4 >= bytes.len() {
                                return Err("bad unicode".into());
                            }
                            let hex = std::str::from_utf8(&bytes[index + 1..index + 5])
                                .map_err(|_| "bad unicode".to_string())?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "bad unicode".to_string())?;
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                            index += 4;
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                _ => {
                    let rest =
                        std::str::from_utf8(&bytes[index..]).map_err(|_| "bad utf8".to_string())?;
                    let ch = rest.chars().next().ok_or_else(|| "empty".to_string())?;
                    out.push(ch);
                    index += ch.len_utf8() - 1;
                }
            }
            index += 1;
        }
        Err("unterminated".into())
    }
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
                let (decoded, next) = decode(bytes, index)?;
                let mut look = next;
                while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                    look += 1;
                }
                if matches!(stack.last(), Some(Frame::Object(_)))
                    && matches!(last, Some(b'{') | Some(b','))
                    && look < bytes.len()
                    && bytes[look] == b':'
                {
                    if let Some(Frame::Object(keys)) = stack.last_mut() {
                        if !keys.insert(decoded) {
                            return Err("duplicate key".into());
                        }
                    }
                }
                last = Some(b'"');
                index = next;
            }
            byte if byte.is_ascii_whitespace() => index += 1,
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

fn canonical(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| format!("json: {error}"))?;
    let mut text = canonical_json(&value);
    text.push('\n');
    if text.as_bytes() != bytes {
        return Err("not canonical".into());
    }
    Ok(value)
}

fn validate(request: &[u8], expected: &[u8]) -> Result<serde_json::Value, String> {
    scan_duplicates(request)?;
    scan_duplicates(expected)?;
    let request = canonical(request)?;
    let expected = canonical(expected)?;
    let object = request
        .as_object()
        .ok_or_else(|| "request not object".to_string())?;
    let keys: HashSet<&str> = object.keys().map(String::as_str).collect();
    let wanted: HashSet<&str> = ["ambient_env", "budget_profile", "format", "out", "today"]
        .into_iter()
        .collect();
    if keys != wanted {
        return Err("request keys".into());
    }
    let ambient = object
        .get("ambient_env")
        .and_then(|value| value.as_object())
        .ok_or_else(|| "ambient not object".to_string())?;
    for (name, value) in ambient {
        if name.is_empty()
            || name
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '=')
            || !value.is_string()
        {
            return Err("invalid ambient".into());
        }
    }
    match object.get("budget_profile") {
        Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(name))
            if matches!(name.as_str(), "strict" | "interactive" | "trusted") => {}
        _ => return Err("budget".into()),
    }
    match object.get("format").and_then(|value| value.as_str()) {
        Some("json" | "text") => {}
        _ => return Err("format".into()),
    }
    match object.get("out") {
        Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(name))
            if !name.is_empty() && !name.contains('/') && !name.contains('\\') && name != ".." => {}
        _ => return Err("out".into()),
    }
    let today = object
        .get("today")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "today".to_string())?;
    if !validate_today(today) {
        return Err("today".into());
    }
    let expected_object = expected
        .as_object()
        .ok_or_else(|| "expected not object".to_string())?;
    let keys: HashSet<&str> = expected_object.keys().map(String::as_str).collect();
    let wanted: HashSet<&str> = ["exit", "report", "stderr_codes", "stderr_receipt"]
        .into_iter()
        .collect();
    if keys != wanted {
        return Err("expected keys".into());
    }
    let exit = match expected_object.get("exit").and_then(|value| value.as_i64()) {
        Some(0 | 1) => expected_object
            .get("exit")
            .and_then(|value| value.as_i64())
            .expect("exit"),
        _ => return Err("exit".into()),
    };
    let format = object
        .get("format")
        .and_then(|value| value.as_str())
        .expect("format");
    let report = expected_object.get("report").cloned().unwrap_or_default();
    let shape_ok = match (exit, format) {
        (0, "json") => report.is_object(),
        (0, "text") => report.is_string(),
        (1, _) => report.is_null(),
        _ => false,
    };
    if !shape_ok {
        return Err("report shape".into());
    }
    let codes = expected_object
        .get("stderr_codes")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "codes".to_string())?;
    if !codes.iter().all(|value| value.is_string()) {
        return Err("codes must be strings".into());
    }
    match expected_object.get("stderr_receipt") {
        Some(serde_json::Value::Null) | Some(serde_json::Value::Object(_)) => {}
        _ => return Err("stderr_receipt must be object or null".into()),
    }
    Ok(expected)
}

struct CaseFile {
    name: String,
    document: String,
    simulation: String,
    request: serde_json::Value,
    expected: serde_json::Value,
}

fn relative_name(value: &serde_json::Value, field: &str) -> Result<String, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{field} not string"))?;
    if text.is_empty() || text.contains('/') || text.contains('\\') || text.contains("..") {
        return Err(format!("{field} is not a bundle-relative filename"));
    }
    Ok(text.to_string())
}

fn validate_cases(bytes: &[u8]) -> Result<Vec<CaseFile>, String> {
    scan_duplicates(bytes)?;
    let value = canonical(bytes)?;
    let array = value
        .as_array()
        .ok_or_else(|| "cases not array".to_string())?;
    if array.is_empty() {
        return Err("cases empty".into());
    }
    let mut names = HashSet::new();
    let mut cases = Vec::with_capacity(array.len());
    for item in array {
        let object = item
            .as_object()
            .ok_or_else(|| "case not object".to_string())?;
        let keys: HashSet<&str> = object.keys().map(String::as_str).collect();
        let wanted: HashSet<&str> = ["document", "expected", "name", "request", "simulation"]
            .into_iter()
            .collect();
        if keys != wanted {
            return Err("case keys mismatch".into());
        }
        let name = object
            .get("name")
            .and_then(|value| value.as_str())
            .ok_or_else(|| "case name".to_string())?;
        if name.is_empty() || !names.insert(name.to_string()) {
            return Err("case name empty or duplicate".into());
        }
        let document = relative_name(object.get("document").expect("key"), "document")?;
        let simulation = relative_name(object.get("simulation").expect("key"), "simulation")?;
        let request = object.get("request").expect("request").clone();
        let expected = object.get("expected").expect("expected").clone();
        if request.get("out") != Some(&serde_json::Value::Null) {
            return Err("subcase out must be null".into());
        }
        let mut request_text = canonical_json(&request);
        request_text.push('\n');
        let mut expected_text = canonical_json(&expected);
        expected_text.push('\n');
        validate(request_text.as_bytes(), expected_text.as_bytes())?;
        cases.push(CaseFile {
            name: name.to_string(),
            document,
            simulation,
            request,
            expected,
        });
    }
    Ok(cases)
}

fn copy_dir(source: &Path, target: &Path) {
    std::fs::create_dir_all(target).expect("temp dir");
    for entry in std::fs::read_dir(source).expect("bundle dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        let dest = target.join(entry.file_name());
        if path.is_dir() {
            copy_dir(&path, &dest);
        } else {
            std::fs::copy(&path, &dest).expect("copy");
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "active-sim-cli-{tag}-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp");
    dir
}

fn extract_codes(stderr: &str) -> Vec<String> {
    let mut codes = Vec::new();
    for line in stderr.lines() {
        if line.contains("] ") && line.contains(": ") {
            if let Some(index) = line.find("] ") {
                let rest = &line[index + 2..];
                if rest.len() >= 5
                    && rest.as_bytes()[0].is_ascii_uppercase()
                    && rest.as_bytes()[1..4].iter().all(u8::is_ascii_digit)
                    && rest.as_bytes()[4] == b':'
                {
                    codes.push(rest[..4].to_string());
                }
            }
        }
        if let Some(rest) = line.strip_prefix("Error: ") {
            if rest.len() >= 5
                && rest.as_bytes()[0].is_ascii_uppercase()
                && rest.as_bytes()[1..4].iter().all(u8::is_ascii_digit)
                && rest.as_bytes()[4] == b':'
            {
                codes.push(rest[..4].to_string());
            }
        }
    }
    codes
}

#[test]
fn simulate_cli_bundles_0111_0112_0115_exactly_three() {
    let root = root();
    let manifest: toml::Value =
        toml::from_str(&std::fs::read_to_string(root.join("manifest.toml")).expect("manifest"))
            .expect("toml");
    let bundles: Vec<&toml::Value> = manifest
        .get("bundles")
        .and_then(|value| value.as_array())
        .expect("bundles")
        .iter()
        .filter(|bundle| bundle.get("surface").and_then(|v| v.as_str()) == Some("simulation"))
        .collect();
    assert_eq!(bundles.len(), 7);
    for id in [
        "0112-ambient-env",
        "0113-mock-include",
        "0114-ambient-include",
        "0117-stale-simulation",
    ] {
        let source = root.join("simulation").join(id);
        let cases = validate_cases(&std::fs::read(source.join("cases.json")).expect("cases"))
            .expect("valid cases");
        for case in &cases {
            assert!(!case.name.is_empty(), "{id}: case name");
            assert!(source.join(&case.document).is_file(), "{id}: document");
            assert!(source.join(&case.simulation).is_file(), "{id}: simulation");
            assert!(case.request.is_object(), "{id}: request");
            assert!(case.expected.is_object(), "{id}: expected");
        }
    }
    for id in ["0111-mock-env", "0112-ambient-env", "0115-mock-secret"] {
        let source = root.join("simulation").join(id);
        let dir = temp_dir(id);
        copy_dir(&source, &dir);
        let request_bytes = std::fs::read(dir.join("request.json")).expect("request");
        let expected_bytes = std::fs::read(dir.join("expected.json")).expect("expected");
        let expected = validate(&request_bytes, &expected_bytes).expect("valid");
        let request: serde_json::Value =
            serde_json::from_slice(&request_bytes).expect("request json");
        if id == "0111-mock-env" {
            assert_eq!(
                request.get("out").and_then(|value| value.as_str()),
                Some("report.json"),
                "0111 pins --out"
            );
        } else {
            assert_eq!(
                request.get("out"),
                Some(&serde_json::Value::Null),
                "{id}: out null"
            );
        }
        let ambient: BTreeMap<String, String> = request
            .get("ambient_env")
            .and_then(|value| value.as_object())
            .expect("ambient")
            .iter()
            .map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string()))
            .collect();
        let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
        command
            .current_dir(&dir)
            .env_clear()
            .arg("simulate")
            .arg("simulation.active")
            .arg("document.active")
            .arg("--format")
            .arg(
                request
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("text"),
            )
            .arg("--today")
            .arg(
                request
                    .get("today")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2027-02-15"),
            );
        if let Some(profile) = request.get("budget_profile").and_then(|v| v.as_str()) {
            command.arg("--budget-profile").arg(profile);
        }
        if let Some(out) = request.get("out").and_then(|v| v.as_str()) {
            command.arg("--out").arg(out);
        }
        for (key, value) in &ambient {
            command.env(key, value);
        }
        let output = command.output().expect("spawn");
        let exit = expected.get("exit").and_then(|v| v.as_i64()).unwrap_or(0);
        assert_eq!(output.status.code(), Some(exit as i32), "{id}: exit");
        let report = expected.get("report").cloned().unwrap_or_default();
        let wanted = if report.is_string() {
            report.as_str().unwrap_or_default().as_bytes().to_vec()
        } else if report.is_null() {
            Vec::new()
        } else {
            let mut text = canonical_json(&report);
            text.push('\n');
            text.into_bytes()
        };
        if let Some(out) = request.get("out").and_then(|v| v.as_str()) {
            let bytes = std::fs::read(dir.join(out)).expect("out file");
            assert_eq!(bytes, wanted, "{id}: --out bytes");
            assert!(output.stdout.is_empty(), "{id}: stdout empty with --out");
        } else {
            assert_eq!(output.stdout, wanted, "{id}: stdout bytes");
        }
        let codes = extract_codes(&String::from_utf8_lossy(&output.stderr));
        let expected_codes: Vec<String> = expected
            .get("stderr_codes")
            .and_then(|value| value.as_array())
            .map(|values| {
                values
                    .iter()
                    .filter_map(|value| value.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(codes, expected_codes, "{id}: codes");
        for value in ambient.values() {
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains(value)
                    && !String::from_utf8_lossy(&output.stderr).contains(value),
                "{id}: planted ambient leaked"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn simulate_bundle_validation_refuses_invalid() {
    let dir = root().join("simulation/0111-mock-env");
    let request = std::fs::read_to_string(dir.join("request.json")).expect("request");
    let expected = std::fs::read_to_string(dir.join("expected.json")).expect("expected");
    assert!(validate(request.as_bytes(), expected.as_bytes()).is_ok());
    for mutated in [
        request.replace("\"format\":\"json\"", "\"format\":\"yaml\""),
        request.replace("\"today\":\"2027-02-15\"", "\"today\":\"2027-02-30\""),
        request.replace("\"ambient_env\":{}", "\"ambient_env\":[]"),
        request.replace("\"budget_profile\":null", "\"budget_profile\":\"loose\""),
        request.replace("\"ambient_env\":{}", "\"ambient_env\":{},\"extra\":1"),
        request.replace(
            "\"format\":\"json\"",
            "\"format\":\"json\",\"format\":\"text\"",
        ),
    ] {
        assert!(validate(mutated.as_bytes(), expected.as_bytes()).is_err());
    }
    let mut wrong_codes: serde_json::Value = serde_json::from_str(&expected).expect("expected");
    wrong_codes["stderr_codes"] = serde_json::json!([123]);
    let mut text = canonical_json(&wrong_codes);
    text.push('\n');
    assert!(
        validate(request.as_bytes(), text.as_bytes()).is_err(),
        "numeric stderr code refuses"
    );
    let mut wrong_receipt: serde_json::Value = serde_json::from_str(&expected).expect("expected");
    wrong_receipt["stderr_receipt"] = serde_json::json!(5);
    let mut text = canonical_json(&wrong_receipt);
    text.push('\n');
    assert!(
        validate(request.as_bytes(), text.as_bytes()).is_err(),
        "scalar stderr receipt refuses"
    );
    let mut wrong: serde_json::Value = serde_json::from_str(&expected).expect("expected");
    wrong["report"] = serde_json::json!("string");
    let mut text = canonical_json(&wrong);
    text.push('\n');
    assert!(
        validate(request.as_bytes(), text.as_bytes()).is_err(),
        "json report as string refuses"
    );
    for id in ["0116-determinism", "0112-ambient-env"] {
        let dir = root().join("simulation").join(id);
        let request = std::fs::read_to_string(dir.join("request.json")).expect("request");
        let expected = std::fs::read_to_string(dir.join("expected.json")).expect("expected");
        let mut wrong: serde_json::Value = serde_json::from_str(&expected).expect("expected");
        wrong["report"] = serde_json::json!({"x": 1});
        let mut text = canonical_json(&wrong);
        text.push('\n');
        assert!(
            validate(request.as_bytes(), text.as_bytes()).is_err(),
            "{id}: wrong report shape refuses"
        );
    }

    // Subcase shapes share the seam; each invalid shape is refused.
    let cases_dir = root().join("simulation/0112-ambient-env");
    let cases = std::fs::read_to_string(cases_dir.join("cases.json")).expect("cases");
    assert!(validate_cases(cases.as_bytes()).is_ok(), "valid cases");
    for mutated in [
        cases.replace("\"name\":\"ambient-declared-absent\"", "\"name\":\"\""),
        cases.replace(
            "\"document\":\"document-declared-absent.active\"",
            "\"document\":\"../document.active\"",
        ),
        cases.replace(
            "\"ambient_env\":{\"SECRET_AMBIENT\":\"ambient-synthetic-value-0112\"}",
            "\"ambient_env\":[]",
        ),
        cases.replace("\"out\":null", "\"out\":\"report.json\""),
        cases.replace(
            "\"document\":\"document-declared-absent.active\"",
            "\"document\":\"document-declared-absent.active\",\"extra\":1",
        ),
        cases.replace(
            "\"name\":\"ambient-declared-absent\"",
            "\"name\":\"ambient-declared-absent\",\"name\":\"ambient-declared-absent\"",
        ),
    ] {
        assert!(
            validate_cases(mutated.as_bytes()).is_err(),
            "invalid cases accepted: {}",
            &mutated[..mutated.len().min(80)]
        );
    }
    let _ = (validate_cases(cases.as_bytes()).expect("valid cases"),);
}

fn run_cli(dir: &Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
    command.current_dir(dir).env_clear().args(args);
    command.output().expect("spawn")
}

fn write(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write fixture");
}

fn names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("dir")
        .map(|entry| entry.expect("entry").file_name().to_string_lossy().into())
        .collect()
}

fn assert_no_temp(dir: &Path, out_name: &str) {
    let prefix = format!(".{out_name}.tmp-");
    for name in names(dir) {
        assert!(
            !name.starts_with(&prefix),
            "temporary file left behind: {name}"
        );
    }
}

fn assert_identity_refusal(
    dir: &Path,
    out_arg: &str,
    simulation: &str,
    document: &str,
    reason: &str,
    before: &[(&str, Vec<u8>)],
) {
    let output = run_cli(
        dir,
        &[
            "simulate",
            simulation,
            document,
            "--today",
            "2027-02-15",
            "--out",
            out_arg,
        ],
    );
    assert_eq!(output.status.code(), Some(1), "identity exit");
    assert!(output.stdout.is_empty(), "identity stdout empty");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!("Error: cannot write {out_arg}: {reason}\n"),
        "identity line"
    );
    for (name, bytes) in before {
        assert_eq!(
            &std::fs::read(dir.join(name)).expect("bytes"),
            bytes,
            "{name} untouched"
        );
    }
    assert_no_temp(dir, "sentinel.json");
    assert_no_temp(dir, out_arg.trim_start_matches("./"));
}

#[cfg(unix)]
fn make_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn make_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

#[test]
fn simulate_out_untouched_on_refusal() {
    let dir = temp_dir("out-refusal");
    let simulation = b"environment = {}\n";
    let document = b"x = 1\n";
    let stale = b"stale_after = \"2027-02-14\"\n";
    let profile = b"profile = \"nope\"\n";
    let sentinel = b"sentinel-0123456789\n";
    write(&dir.join("simulation.active"), simulation);
    write(&dir.join("document.active"), document);
    write(&dir.join("stale.active"), stale);
    write(&dir.join("profile.active"), profile);
    write(&dir.join("sentinel.json"), sentinel);
    let zeros = vec!["0"; 100_001].join(",");
    write(
        &dir.join("huge.active"),
        format!("a = [{zeros}]\n").as_bytes(),
    );

    // E060, E048 and X001 all leave the sentinel byte-identical.
    for (name, extra) in [
        ("E060", vec!["stale.active", "document.active"]),
        ("E048", vec!["profile.active", "document.active"]),
        ("X001", vec!["simulation.active", "huge.active"]),
    ] {
        let mut args = vec!["simulate"];
        args.extend(extra);
        args.extend(["--today", "2027-02-15", "--out", "sentinel.json"]);
        let output = run_cli(&dir, &args);
        assert_eq!(output.status.code(), Some(1), "{name}: exit");
        assert!(output.stdout.is_empty(), "{name}: stdout");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(name),
            "{name}: stderr names the refusal: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read(dir.join("sentinel.json")).expect("sentinel"),
            sentinel,
            "{name}: sentinel untouched"
        );
        assert_no_temp(&dir, "sentinel.json");
    }

    let before = [
        ("simulation.active", simulation.to_vec()),
        ("document.active", document.to_vec()),
        ("sentinel.json", sentinel.to_vec()),
    ];

    // Same path, spelling variants, hardlinks: identity decides.
    assert_identity_refusal(
        &dir,
        "simulation.active",
        "simulation.active",
        "document.active",
        "--out is the same file as the simulation input",
        &before,
    );
    assert_identity_refusal(
        &dir,
        "./document.active",
        "simulation.active",
        "document.active",
        "--out is the same file as the document input",
        &before,
    );
    let absolute = dir.join("simulation.active");
    let absolute_text = absolute.to_string_lossy().into_owned();
    assert_identity_refusal(
        &dir,
        &absolute_text,
        "simulation.active",
        "document.active",
        "--out is the same file as the simulation input",
        &before,
    );
    std::fs::hard_link(dir.join("simulation.active"), dir.join("link-sim")).expect("hardlink");
    assert_identity_refusal(
        &dir,
        "link-sim",
        "simulation.active",
        "document.active",
        "--out is the same file as the simulation input",
        &before,
    );
    std::fs::hard_link(dir.join("document.active"), dir.join("link-doc")).expect("hardlink");
    assert_identity_refusal(
        &dir,
        "link-doc",
        "simulation.active",
        "document.active",
        "--out is the same file as the document input",
        &before,
    );
    let permissions = std::fs::metadata(dir.join("simulation.active"))
        .expect("meta")
        .permissions();
    let mut readonly = permissions.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(dir.join("simulation.active"), readonly).expect("readonly");
    std::fs::hard_link(dir.join("simulation.active"), dir.join("ro-link")).expect("hardlink");
    assert_identity_refusal(
        &dir,
        "ro-link",
        "simulation.active",
        "document.active",
        "--out is the same file as the simulation input",
        &before,
    );
    assert_eq!(
        std::fs::read(dir.join("simulation.active")).expect("bytes"),
        simulation,
        "readonly-hardlink simulation bytes"
    );
    assert!(
        std::fs::metadata(dir.join("simulation.active"))
            .expect("meta")
            .permissions()
            .readonly(),
        "readonly-hardlink simulation stays readonly"
    );
    assert!(
        std::fs::metadata(dir.join("ro-link"))
            .expect("meta")
            .permissions()
            .readonly(),
        "readonly-hardlink out stays readonly"
    );
    std::fs::set_permissions(dir.join("simulation.active"), permissions.clone()).expect("restore");
    std::fs::set_permissions(dir.join("ro-link"), permissions).expect("restore");

    // Precedence: usage, capability, authority and sandbox beat identity.
    let usage = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-30",
            "--out",
            "simulation.active",
        ],
    );
    assert_eq!(usage.status.code(), Some(2), "bad --today exit 2");
    assert!(
        !String::from_utf8_lossy(&usage.stderr).contains("cannot write"),
        "usage beats identity"
    );
    let capability = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--capability",
            "bogus",
            "--out",
            "simulation.active",
        ],
    );
    assert_eq!(
        capability.status.code(),
        Some(1),
        "unknown capability exit 1"
    );
    assert!(
        String::from_utf8_lossy(&capability.stderr).contains("unknown capability `bogus`"),
        "capability name error: {}",
        String::from_utf8_lossy(&capability.stderr)
    );
    let authority = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
            "--out",
            "simulation.active",
        ],
    );
    assert_eq!(authority.status.code(), Some(1), "missing apply exit 1");
    assert!(
        String::from_utf8_lossy(&authority.stderr)
            .contains("E049: capability 'apply' is not granted"),
        "missing apply line: {}",
        String::from_utf8_lossy(&authority.stderr)
    );
    let sandbox = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--sandbox-closure",
            "closure.json",
            "--out",
            "simulation.active",
        ],
    );
    assert_eq!(sandbox.status.code(), Some(1), "sandbox exit 1");
    assert!(
        String::from_utf8_lossy(&sandbox.stderr)
            .contains("--sandbox-closure does not silently drop `--out`"),
        "sandbox drop line: {}",
        String::from_utf8_lossy(&sandbox.stderr)
    );
    let basename = run_cli(
        &dir,
        &[
            "simulate",
            ".",
            "document.active",
            "--out",
            "document.active",
        ],
    );
    assert_eq!(basename.status.code(), Some(1), "base-name exit 1");
    assert!(
        !String::from_utf8_lossy(&basename.stderr).contains("cannot write"),
        "base-name beats identity: {}",
        String::from_utf8_lossy(&basename.stderr)
    );

    // Identity beats a stale simulation and a missing document.
    let identity_stale = run_cli(
        &dir,
        &[
            "simulate",
            "stale.active",
            "document.active",
            "--today",
            "2027-02-15",
            "--out",
            "stale.active",
        ],
    );
    assert_eq!(identity_stale.status.code(), Some(1), "identity stale exit");
    let stale_stderr = String::from_utf8_lossy(&identity_stale.stderr);
    assert!(
        stale_stderr.contains("--out is the same file as the simulation input"),
        "{stale_stderr}"
    );
    assert!(
        !stale_stderr.contains("E060"),
        "no stale refusal before identity"
    );
    let identity_missing = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "missing.active",
            "--today",
            "2027-02-15",
            "--out",
            "simulation.active",
        ],
    );
    assert_eq!(
        identity_missing.status.code(),
        Some(1),
        "identity missing exit"
    );
    let missing_stderr = String::from_utf8_lossy(&identity_missing.stderr);
    assert!(
        missing_stderr.contains("--out is the same file as the simulation input"),
        "{missing_stderr}"
    );
    assert!(
        !missing_stderr.contains("cannot read"),
        "no read before identity"
    );

    // Positive controls: a distinct existing --out is overwritten and an
    // absent --out is created, both exit 0 with an empty stdout.
    write(&dir.join("existing.json"), b"old\n");
    let overwritten = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-15",
            "--format",
            "json",
            "--out",
            "existing.json",
        ],
    );
    assert_eq!(
        overwritten.status.code(),
        Some(0),
        "overwrite exit: {}",
        String::from_utf8_lossy(&overwritten.stderr)
    );
    assert!(overwritten.stdout.is_empty(), "overwrite stdout");
    let report = std::fs::read(dir.join("existing.json")).expect("report");
    assert!(
        report.starts_with(b"{\"document\":"),
        "overwrite report bytes"
    );
    assert_no_temp(&dir, "existing.json");
    let created = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-15",
            "--format",
            "json",
            "--out",
            "fresh.json",
        ],
    );
    assert_eq!(
        created.status.code(),
        Some(0),
        "create exit: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert!(created.stdout.is_empty(), "create stdout");
    assert!(dir.join("fresh.json").is_file(), "absent --out created");
    assert_no_temp(&dir, "fresh.json");

    // Symlink-target reason where the platform can create a symlink. The
    // symlink points at a THIRD file, so identity allows and the write
    // stage sees the symlink and refuses it.
    let symlink_target = dir.join("symlink-target.json");
    write(&symlink_target, b"symlink-target-bytes\n");
    let symlink = make_symlink(Path::new("symlink-target.json"), &dir.join("symlink.json"));
    match symlink {
        Ok(()) => {
            let before_symlink = std::fs::read(&symlink_target).expect("target");
            let output = run_cli(
                &dir,
                &[
                    "simulate",
                    "simulation.active",
                    "document.active",
                    "--today",
                    "2027-02-15",
                    "--format",
                    "json",
                    "--out",
                    "symlink.json",
                ],
            );
            assert_eq!(output.status.code(), Some(1), "symlink exit");
            assert!(output.stdout.is_empty(), "symlink stdout");
            assert_eq!(
                String::from_utf8_lossy(&output.stderr),
                "Error: cannot write symlink.json: refusing to replace a symlink\n",
                "symlink reason"
            );
            assert_eq!(
                std::fs::read(&symlink_target).expect("target"),
                before_symlink,
                "symlink target untouched"
            );
        }
        Err(error) => {
            eprintln!("simulate_out_untouched_on_refusal: symlink case n/a on this host: {error}");
        }
    }
    eprintln!(
        "simulate_out_untouched_on_refusal: permission-restore rows n/a: a permission-restore failure cannot be forced portably"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_flag_global_pinning() {
    let dir = temp_dir("flag-pinning");
    write(&dir.join("simulation.active"), b"environment = {}\n");
    write(&dir.join("document.active"), b"x = 1\n");
    write(&dir.join("stale.active"), b"stale_after = \"2027-02-14\"\n");

    // Globals before, after and interspersed with command-local flags.
    for args in [
        vec![
            "--max-input-bytes",
            "1000000",
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-15",
            "--format",
            "json",
        ],
        vec![
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-15",
            "--max-input-bytes",
            "1000000",
            "--format",
            "json",
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
        ],
        vec![
            "--max-input-bytes",
            "1000000",
            "simulate",
            "--today",
            "2027-02-15",
            "--capability",
            "evaluate",
            "simulation.active",
            "--format",
            "json",
            "document.active",
            "--capability",
            "inspect",
        ],
    ] {
        let output = run_cli(&dir, &args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "globals accepted: {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.starts_with(b"{\"document\":"), "report bytes");
    }

    // A command-local flag before the subcommand is a clap usage error.
    let local_first = run_cli(
        &dir,
        &[
            "--format",
            "json",
            "simulate",
            "simulation.active",
            "document.active",
        ],
    );
    assert_eq!(
        local_first.status.code(),
        Some(2),
        "local flag before subcommand"
    );
    // --parse-wall-ms keeps its global meaning (0 = unlimited sentinel).
    for value in ["5000", "0"] {
        let output = run_cli(
            &dir,
            &[
                "simulate",
                "simulation.active",
                "document.active",
                "--today",
                "2027-02-15",
                "--parse-wall-ms",
                value,
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "--parse-wall-ms {value}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // A repeated single global is a usage error.
    let repeated = run_cli(
        &dir,
        &[
            "--max-input-bytes",
            "10",
            "--max-input-bytes",
            "20",
            "simulate",
            "simulation.active",
            "document.active",
        ],
    );
    assert_eq!(repeated.status.code(), Some(2), "repeated global");
    // Repeated --capability with distinct names is accepted.
    let distinct = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-15",
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
        ],
    );
    assert_eq!(
        distinct.status.code(),
        Some(0),
        "distinct capabilities accepted: {}",
        String::from_utf8_lossy(&distinct.stderr)
    );
    // Unknown and duplicate names exit 1, first failing name wins.
    for (args, needle) in [
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--capability",
                "bogus",
                "--capability",
                "evaluate",
            ],
            "unknown capability `bogus`",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--capability",
                "evaluate",
                "--capability",
                "evaluate",
            ],
            "duplicate capability `evaluate`",
        ),
    ] {
        let output = run_cli(&dir, &args);
        assert_eq!(output.status.code(), Some(1), "capability refusal");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(needle),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("cannot read"),
            "no file read"
        );
    }
    // Usage beats the capability-name parse.
    let usage_first = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-30",
            "--capability",
            "bogus",
        ],
    );
    assert_eq!(usage_first.status.code(), Some(2), "usage beats capability");

    // `--` makes flag spellings positional; the final line is a read refusal.
    let positional_flags = run_cli(&dir, &["simulate", "--", "--format", "--out"]);
    assert_eq!(positional_flags.status.code(), Some(1), "positional flags");
    assert!(
        String::from_utf8_lossy(&positional_flags.stderr).contains("cannot read --format"),
        "flag spelling stays a positional: {}",
        String::from_utf8_lossy(&positional_flags.stderr)
    );

    // The parsed sandbox scan names each droppable flag in order.
    for (args, flag) in [
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--sandbox-closure",
                "closure.json",
                "--budget-profile",
                "strict",
                "--today",
                "2027-02-15",
                "--format",
                "json",
                "--out",
                "report.json",
            ],
            "--budget-profile",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--sandbox-closure",
                "closure.json",
                "--today",
                "2027-02-15",
                "--format",
                "json",
                "--out",
                "report.json",
            ],
            "--today",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--sandbox-closure",
                "closure.json",
                "--format",
                "json",
                "--out",
                "report.json",
            ],
            "--format",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--sandbox-closure",
                "closure.json",
                "--out",
                "report.json",
            ],
            "--out",
        ),
    ] {
        let output = run_cli(&dir, &args);
        assert_eq!(output.status.code(), Some(1), "sandbox drop exit");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!(
                "Error: --sandbox-closure does not silently drop `{flag}`; configure it in the closure/engine or remove it\n"
            ),
            "sandbox drop order"
        );
    }
    let not_wired = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--sandbox-closure",
            "closure.json",
        ],
    );
    assert_eq!(not_wired.status.code(), Some(1), "not closure wired");
    assert!(
        String::from_utf8_lossy(&not_wired.stderr)
            .contains("--sandbox-closure is not closure-wired for this command yet"),
        "{}",
        String::from_utf8_lossy(&not_wired.stderr)
    );

    // Help at every placement, no file read; --version is top-level only.
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["simulate", "--help"],
        vec!["simulate", "-h"],
        vec!["simulate", "missing.active", "missing.active", "--help"],
        vec!["help", "simulate"],
    ] {
        let output = run_cli(&dir, &args);
        assert_eq!(output.status.code(), Some(0), "help exit: {args:?}");
        assert!(output.stderr.is_empty(), "help stderr: {args:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("Usage:"), "help usage: {args:?}");
        assert!(
            !text.contains("cannot read"),
            "help reads no file: {args:?}"
        );
    }
    let version = run_cli(&dir, &["--version"]);
    assert_eq!(version.status.code(), Some(0), "top-level version");
    assert!(
        String::from_utf8_lossy(&version.stdout).starts_with("active "),
        "version text"
    );
    let subcommand_version = run_cli(&dir, &["simulate", "--version"]);
    assert_eq!(
        subcommand_version.status.code(),
        Some(2),
        "subcommand version is usage"
    );

    // Base-name refusal precedes the stale check and the document read.
    let bad_simulation = run_cli(
        &dir,
        &[
            "simulate",
            "bad\nname.active",
            "missing.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(
        bad_simulation.status.code(),
        Some(1),
        "base-name simulation"
    );
    let bad_text = String::from_utf8_lossy(&bad_simulation.stderr);
    assert!(
        bad_text.contains("cannot read"),
        "base-name line: {bad_text}"
    );
    assert!(!bad_text.contains("E060"), "base-name beats stale");
    let bad_document = run_cli(
        &dir,
        &[
            "simulate",
            "stale.active",
            "bad\nname.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(bad_document.status.code(), Some(1), "base-name document");
    assert!(
        !String::from_utf8_lossy(&bad_document.stderr).contains("E060"),
        "document base-name beats stale"
    );
    // ... and loses to usage, capability, authority and sandbox.
    let bad_usage = run_cli(
        &dir,
        &[
            "simulate",
            "bad\nname.active",
            "missing.active",
            "--today",
            "2027-02-30",
        ],
    );
    assert_eq!(bad_usage.status.code(), Some(2), "usage beats base-name");
    let bad_capability = run_cli(
        &dir,
        &[
            "simulate",
            "bad\nname.active",
            "missing.active",
            "--capability",
            "bogus",
        ],
    );
    assert_eq!(
        bad_capability.status.code(),
        Some(1),
        "capability beats base-name"
    );
    assert!(String::from_utf8_lossy(&bad_capability.stderr).contains("unknown capability `bogus`"));
    let bad_authority = run_cli(
        &dir,
        &[
            "simulate",
            "bad\nname.active",
            "missing.active",
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
            "--out",
            "report.json",
        ],
    );
    assert_eq!(
        bad_authority.status.code(),
        Some(1),
        "authority beats base-name"
    );
    assert!(String::from_utf8_lossy(&bad_authority.stderr).contains("E049: capability 'apply'"));
    let bad_sandbox = run_cli(
        &dir,
        &[
            "simulate",
            "bad\nname.active",
            "missing.active",
            "--sandbox-closure",
            "closure.json",
            "--out",
            "report.json",
        ],
    );
    assert_eq!(
        bad_sandbox.status.code(),
        Some(1),
        "sandbox beats base-name"
    );
    assert!(String::from_utf8_lossy(&bad_sandbox.stderr).contains("does not silently drop `--out`"));

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![b'b', b'a', b'd', 0x80]);
        let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
        command
            .current_dir(&dir)
            .env_clear()
            .arg("simulate")
            .arg(&bad)
            .arg("document.active")
            .arg("--today")
            .arg("2027-02-15");
        let output = command.output().expect("spawn");
        assert_eq!(
            output.status.code(),
            Some(1),
            "non-UTF-8 base name is exit 1"
        );
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("cannot read"), "{text}");
        assert!(text.contains('\u{FFFD}'), "lossy echo: {text}");

        let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
        command
            .current_dir(&dir)
            .env_clear()
            .arg("simulate")
            .arg("simulation.active")
            .arg("document.active")
            .arg("--format")
            .arg(&bad);
        let output = command.output().expect("spawn");
        assert_eq!(output.status.code(), Some(2), "non-UTF-8 --format is usage");

        let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
        command
            .current_dir(&dir)
            .env_clear()
            .arg("simulate")
            .arg("simulation.active")
            .arg("document.active")
            .arg("--today")
            .arg(&bad);
        let output = command.output().expect("spawn");
        assert_eq!(output.status.code(), Some(2), "non-UTF-8 --today is usage");

        // A non-UTF-8 earlier component stays a path; the final component
        // is valid, so the read refusal echoes it lossily.
        let mut path = dir.clone().into_os_string();
        path.push(std::path::MAIN_SEPARATOR.to_string());
        path.push(bad.clone());
        path.push(std::path::MAIN_SEPARATOR.to_string());
        path.push("simulation.active");
        let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
        command
            .current_dir(&dir)
            .env_clear()
            .arg("simulate")
            .arg(&path)
            .arg("document.active");
        let output = command.output().expect("spawn");
        assert_eq!(
            output.status.code(),
            Some(1),
            "non-UTF-8 component read refusal"
        );
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains('\u{FFFD}'), "lossy component echo: {text}");
        assert!(!output.stderr.contains(&0x80), "no raw byte in stderr");

        // A non-UTF-8 --out path is accepted as a path; a missing parent
        // makes the cannot-write echo lossy and raw-byte-free.
        let mut out = dir.clone().into_os_string();
        out.push(std::path::MAIN_SEPARATOR.to_string());
        out.push(bad.clone());
        out.push(std::path::MAIN_SEPARATOR.to_string());
        out.push("report.json");
        let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
        command
            .current_dir(&dir)
            .env_clear()
            .arg("simulate")
            .arg("simulation.active")
            .arg("document.active")
            .arg("--today")
            .arg("2027-02-15")
            .arg("--out")
            .arg(&out);
        let output = command.output().expect("spawn");
        assert_eq!(output.status.code(), Some(1), "non-UTF-8 out failure");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("cannot write"), "{text}");
        assert!(text.contains('\u{FFFD}'), "lossy out echo: {text}");
        assert!(!output.stderr.contains(&0x80), "no raw byte in stderr");

        // Backslash in a final component is a base-name refusal on Unix.
        let backslash = OsString::from("bad\\name.active");
        let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
        command
            .current_dir(&dir)
            .env_clear()
            .arg("simulate")
            .arg(&backslash)
            .arg("document.active");
        let output = command.output().expect("spawn");
        assert_eq!(output.status.code(), Some(1), "backslash base name");
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot read"));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn stdout_text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn utc_date() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let days = (seconds / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[test]
fn simulate_validation_order_usage_before_files() {
    let dir = temp_dir("usage-order");
    for args in [
        vec![
            "simulate",
            "missing.active",
            "missing-doc.active",
            "--today",
            "2027-02-30",
        ],
        vec![
            "simulate",
            "missing.active",
            "missing-doc.active",
            "--format",
            "yaml",
        ],
        vec![
            "simulate",
            "missing.active",
            "missing-doc.active",
            "--budget-profile",
            "loose",
        ],
        vec![
            "simulate",
            "missing.active",
            "missing-doc.active",
            "--out",
            "",
        ],
    ] {
        let output = run_cli(&dir, &args);
        assert_eq!(output.status.code(), Some(2), "usage exit: {args:?}");
        assert!(output.stdout.is_empty(), "usage stdout: {args:?}");
        assert!(
            !stderr_text(&output).contains("cannot read"),
            "no file read: {args:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_validation_order_stale_before_document_cli() {
    let dir = temp_dir("stale-order");
    write(&dir.join("stale.active"), b"stale_after = \"2027-02-14\"\n");
    let output = run_cli(
        &dir,
        &[
            "simulate",
            "stale.active",
            "missing/unreadable.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(output.status.code(), Some(1), "stale exit");
    assert!(output.stdout.is_empty(), "stale stdout");
    let text = stderr_text(&output);
    assert!(text.contains("Error: E060:"), "stale line: {text}");
    assert!(!text.contains("cannot read"), "document never read: {text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_system_date_source_when_today_absent() {
    let dir = temp_dir("system-date");
    write(
        &dir.join("simulation.active"),
        b"environment = {}\nstale_after = \"2999-12-31\"\n",
    );
    write(&dir.join("document.active"), b"x = 1\n");
    let before = utc_date();
    let output = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--format",
            "json",
        ],
    );
    let after = utc_date();
    assert_eq!(
        output.status.code(),
        Some(0),
        "system-date exit: {}",
        stderr_text(&output)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report json");
    let simulation = report.get("simulation").expect("simulation meta");
    assert_eq!(
        simulation
            .get("today_source")
            .and_then(|value| value.as_str()),
        Some("system-date"),
        "today_source"
    );
    let today = simulation
        .get("today")
        .and_then(|value| value.as_str())
        .expect("today");
    assert!(
        today == before || today == after,
        "today {today} in [{before}, {after}]"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_authority_requires_evaluate_inspect_apply() {
    let dir = temp_dir("authority");
    write(&dir.join("simulation.active"), b"environment = {}\n");
    write(&dir.join("document.active"), b"x = 1\n");
    for (args, needle) in [
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--capability",
                "evaluate",
            ],
            "E049: capability 'inspect' is not granted",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--capability",
                "inspect",
            ],
            "E049: capability 'evaluate' is not granted",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--capability",
                "evaluate",
                "--capability",
                "inspect",
                "--out",
                "report.json",
            ],
            "E049: capability 'apply' is not granted",
        ),
    ] {
        let output = run_cli(&dir, &args);
        assert_eq!(output.status.code(), Some(1), "authority exit: {args:?}");
        assert!(output.stdout.is_empty(), "authority stdout: {args:?}");
        assert_eq!(
            stderr_text(&output),
            format!("Error: {needle}\n"),
            "authority line: {args:?}"
        );
    }
    // Authority precedes the file reads.
    let missing = run_cli(
        &dir,
        &[
            "simulate",
            "missing.active",
            "missing-doc.active",
            "--capability",
            "inspect",
        ],
    );
    assert_eq!(missing.status.code(), Some(1), "authority before files");
    assert!(
        !stderr_text(&missing).contains("cannot read"),
        "no read before authority"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_global_flags_sandbox_closure_refused() {
    let dir = temp_dir("sandbox-closure");
    write(&dir.join("simulation.active"), b"environment = {}\n");
    write(&dir.join("document.active"), b"x = 1\n");
    for (args, flag) in [
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--sandbox-closure",
                "closure.json",
                "--budget-profile",
                "strict",
                "--today",
                "2027-02-15",
                "--format",
                "json",
                "--out",
                "report.json",
            ],
            "--budget-profile",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--sandbox-closure",
                "closure.json",
                "--today",
                "2027-02-15",
                "--format",
                "json",
                "--out",
                "report.json",
            ],
            "--today",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--sandbox-closure",
                "closure.json",
                "--format",
                "json",
                "--out",
                "report.json",
            ],
            "--format",
        ),
        (
            vec![
                "simulate",
                "simulation.active",
                "document.active",
                "--sandbox-closure",
                "closure.json",
                "--out",
                "report.json",
            ],
            "--out",
        ),
    ] {
        let output = run_cli(&dir, &args);
        assert_eq!(output.status.code(), Some(1), "sandbox drop exit");
        assert_eq!(
            stderr_text(&output),
            format!(
                "Error: --sandbox-closure does not silently drop `{flag}`; configure it in the closure/engine or remove it\n"
            ),
            "sandbox drop order"
        );
        assert!(
            !stderr_text(&output).contains("cannot read"),
            "no file read"
        );
    }
    // Values and positionals spelling droppable flags are exempt.
    let exempt = run_cli(
        &dir,
        &[
            "simulate",
            "--sandbox-closure",
            "closure.json",
            "--",
            "--out",
            "--format",
        ],
    );
    assert_eq!(exempt.status.code(), Some(1), "exempt positional exit");
    assert!(
        stderr_text(&exempt)
            .contains("--sandbox-closure is not closure-wired for this command yet"),
        "{}",
        stderr_text(&exempt)
    );
    assert!(
        !stderr_text(&exempt).contains("does not silently drop"),
        "exempt values"
    );
    let not_wired = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--sandbox-closure",
            "closure.json",
        ],
    );
    assert_eq!(not_wired.status.code(), Some(1), "not wired exit");
    assert!(stderr_text(&not_wired).contains("is not closure-wired for this command yet"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_budget_overrun_receipt_on_stderr() {
    let dir = temp_dir("budget-receipt");
    let zeros = vec!["0"; 100_001].join(",");
    write(
        &dir.join("document.active"),
        format!("a = [{zeros}]\n").as_bytes(),
    );
    write(&dir.join("simulation.active"), b"environment = {}\n");
    write(&dir.join("sentinel.json"), b"sentinel-budget\n");
    let output = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-15",
            "--format",
            "json",
            "--out",
            "sentinel.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1), "budget exit");
    assert!(output.stdout.is_empty(), "budget stdout");
    assert_eq!(
        std::fs::read(dir.join("sentinel.json")).expect("sentinel"),
        b"sentinel-budget\n",
        "--out untouched on budget overrun"
    );
    let text = stderr_text(&output);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("receipt: "))
            .count(),
        1,
        "exactly one receipt line: {text}"
    );
    let last = lines.last().expect("last line");
    let receipt_text = last.strip_prefix("receipt: ").expect("receipt second line");
    assert!(
        lines[lines.len() - 2]
            .starts_with("Error: X001: evaluation budget exceeded: node budget (limit 100000)"),
        "X001 line: {text}"
    );
    let receipt: serde_json::Value = serde_json::from_str(receipt_text).expect("receipt json");
    let keys: Vec<&str> = receipt
        .as_object()
        .expect("receipt object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "budget",
            "capability",
            "effects",
            "gas",
            "mode",
            "profile",
            "result",
            "schema_version"
        ],
        "receipt field set"
    );
    assert!(receipt["result"].is_null(), "result null");
    assert_eq!(
        receipt["effects"],
        serde_json::json!("unknown"),
        "effects unknown"
    );
    assert!(receipt["profile"].is_null(), "profile null");
    assert!(receipt["schema_version"].is_null(), "schema_version null");
    assert_eq!(
        receipt["capability"],
        serde_json::json!("strict"),
        "capability"
    );
    assert_eq!(receipt["mode"], serde_json::json!("config"), "mode");
    assert_eq!(
        receipt["budget"]["nodes"],
        serde_json::json!(100_000),
        "budget nodes"
    );
    assert_eq!(
        receipt["gas"]["bill"],
        serde_json::json!("unknown"),
        "bill unknown"
    );
    assert_eq!(
        receipt["gas"]["materialise_static"],
        serde_json::json!(true),
        "materialise_static"
    );
    assert_eq!(
        receipt["gas"]["overrun"],
        serde_json::json!(true),
        "overrun"
    );
    assert_eq!(
        receipt["gas"]["limit_field"],
        serde_json::json!("nodes"),
        "limit_field"
    );
    assert_eq!(receipt["gas"]["limit"], serde_json::json!(100_000), "limit");

    // The simulation-document arm: a simulation overrun carries the same
    // shape, and both selectors are null even when the simulation names a
    // selector containing a mock env value.
    let mut pairs = Vec::with_capacity(99_999);
    pairs.push("P = \"sk_mock_selector\"".to_string());
    for index in 0..99_998 {
        pairs.push(format!("E{index:05} = null"));
    }
    write(
        &dir.join("huge-simulation.active"),
        format!(
            "environment = {{ {} }}\nprofile = \"sk_mock_selector_extra\"\nmodels = \"sk_mock_selector\"\n",
            pairs.join(", ")
        )
        .as_bytes(),
    );
    write(&dir.join("small-document.active"), b"x = 1\n");
    let output = run_cli(
        &dir,
        &[
            "simulate",
            "huge-simulation.active",
            "small-document.active",
            "--today",
            "2027-02-15",
            "--format",
            "json",
        ],
    );
    assert_eq!(output.status.code(), Some(1), "simulation budget exit");
    assert!(output.stdout.is_empty(), "simulation budget stdout");
    let text = stderr_text(&output);
    assert!(
        text.contains("Error: X001: evaluation budget exceeded: node budget"),
        "{text}"
    );
    let receipt_text = text
        .lines()
        .find_map(|line| line.strip_prefix("receipt: "))
        .expect("simulation-arm receipt");
    let receipt: serde_json::Value = serde_json::from_str(receipt_text).expect("receipt json");
    assert!(receipt["profile"].is_null(), "simulation-arm profile null");
    assert!(
        receipt["schema_version"].is_null(),
        "simulation-arm schema_version null"
    );
    assert_eq!(
        receipt["gas"]["bill"],
        serde_json::json!("unknown"),
        "simulation-arm bill unknown"
    );
    assert!(
        !text.contains("sk_mock_selector"),
        "mock selector absent from stderr"
    );

    // No other refusal carries a receipt line.
    write(&dir.join("stale.active"), b"stale_after = \"2027-02-14\"\n");
    let stale = run_cli(
        &dir,
        &[
            "simulate",
            "stale.active",
            "small-document.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(stale.status.code(), Some(1), "stale exit");
    assert!(
        !stderr_text(&stale).contains("receipt: "),
        "E060 carries no receipt"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn run_cli_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
    command.current_dir(dir).env_clear().args(args);
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().expect("spawn")
}

#[test]
fn simulate_ambient_env_cli_child_never_read() {
    let dir = temp_dir("ambient-cli");
    let planted = "ambient-sentinel-0112";
    let cases = [
        (
            "undeclared",
            "environment = {}\n",
            "secret_value = env.SECRET_AMBIENT\n",
            vec!["SECRET_AMBIENT"],
            Some("E048"),
        ),
        (
            "declared-null",
            "environment = { ABSENT = null }\n",
            "value = env.ABSENT ?: \"none\"\n",
            vec!["ABSENT"],
            None,
        ),
        (
            "declared-mock",
            "environment = { PORT = \"8080\" }\n",
            "port = env.PORT\n",
            vec!["PORT"],
            None,
        ),
        (
            "mock-secret",
            "environment = { STRIPE_KEY = \"sk_test_mock\" }\n",
            "stripe_key = secret(env.STRIPE_KEY)\n",
            vec!["STRIPE_KEY"],
            None,
        ),
    ];
    for (name, simulation, document, declared, code) in cases {
        write(&dir.join("simulation.active"), simulation.as_bytes());
        write(&dir.join("document.active"), document.as_bytes());
        let mut ambient: Vec<(&str, &str)> = Vec::new();
        for declared_name in &declared {
            ambient.push((*declared_name, planted));
        }
        let output = run_cli_env(
            &dir,
            &[
                "simulate",
                "simulation.active",
                "document.active",
                "--today",
                "2027-02-15",
                "--format",
                "json",
            ],
            &ambient,
        );
        match code {
            Some(code) => {
                assert_eq!(output.status.code(), Some(1), "{name}: refusal exit");
                let codes = extract_codes(&stderr_text(&output));
                assert_eq!(codes, vec![code.to_string()], "{name}: codes");
            }
            None => {
                assert_eq!(
                    output.status.code(),
                    Some(0),
                    "{name}: success: {}",
                    stderr_text(&output)
                );
                let report: serde_json::Value =
                    serde_json::from_slice(&output.stdout).expect("report");
                assert_eq!(report["version"], serde_json::json!(1), "{name}: version");
            }
        }
        assert!(
            !stdout_text(&output).contains(planted),
            "{name}: planted value in stdout"
        );
        assert!(
            !stderr_text(&output).contains(planted),
            "{name}: planted value in stderr"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_bounded_reads_exact() {
    let dir = temp_dir("bounded");
    write(&dir.join("simulation.active"), b"environment = {}\n");
    write(&dir.join("document.active"), b"x = 1\n");
    // Oversized refused by metadata before read; the document is never read.
    let big = vec![b'a'; 200];
    write(&dir.join("big.active"), &big);
    let oversize = run_cli(
        &dir,
        &[
            "simulate",
            "big.active",
            "missing.active",
            "--max-input-bytes",
            "64",
        ],
    );
    assert_eq!(oversize.status.code(), Some(1), "oversize exit");
    assert!(
        stderr_text(&oversize)
            .contains("Error: E029: parse budget exceeded: input is 200 bytes; the limit is 64"),
        "{}",
        stderr_text(&oversize)
    );
    assert!(
        !stderr_text(&oversize).contains("cannot read missing"),
        "document never read"
    );

    // A directory is not a regular file.
    std::fs::create_dir_all(dir.join("dir.active")).expect("dir");
    let directory = run_cli(&dir, &["simulate", "dir.active", "document.active"]);
    assert_eq!(directory.status.code(), Some(1), "directory exit");
    assert!(
        stderr_text(&directory).contains("not a regular file"),
        "{}",
        stderr_text(&directory)
    );

    // Invalid UTF-8 refuses; oversize outranks it.
    write(&dir.join("bad-utf8.active"), &[0xFF, 0xFE, 0xFD]);
    let utf8 = run_cli(&dir, &["simulate", "bad-utf8.active", "document.active"]);
    assert_eq!(utf8.status.code(), Some(1), "utf8 exit");
    assert!(
        stderr_text(&utf8).contains("not valid UTF-8"),
        "{}",
        stderr_text(&utf8)
    );
    let invalid_big = vec![0xFF; 200];
    write(&dir.join("bad-utf8-big.active"), &invalid_big);
    let outranked = run_cli(
        &dir,
        &[
            "simulate",
            "bad-utf8-big.active",
            "document.active",
            "--max-input-bytes",
            "64",
        ],
    );
    assert_eq!(outranked.status.code(), Some(1), "outranked exit");
    assert!(
        stderr_text(&outranked).contains("E029"),
        "oversize outranks UTF-8: {}",
        stderr_text(&outranked)
    );

    // Each file under the cap, the sum over it, is accepted.
    write(
        &dir.join("under-simulation.active"),
        b"environment = {}\n# padding padding padding\n",
    );
    write(
        &dir.join("under-document.active"),
        b"x = 1\n# padding padding padding padding\n",
    );
    let under = run_cli(
        &dir,
        &[
            "simulate",
            "under-simulation.active",
            "under-document.active",
            "--today",
            "2027-02-15",
            "--max-input-bytes",
            "80",
        ],
    );
    assert_eq!(
        under.status.code(),
        Some(0),
        "each-under-cap accepted: {}",
        stderr_text(&under)
    );

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        // A non-UTF-8 document base name with a stale simulation refuses at
        // the base-name stage: no E060 and no Info/Hint.
        write(&dir.join("stale.active"), b"stale_after = \"2027-02-14\"\n");
        let bad = OsString::from_vec(vec![b'd', b'o', b'c', 0x80]);
        let mut command = Command::new(env!("CARGO_BIN_EXE_active"));
        command
            .current_dir(&dir)
            .env_clear()
            .arg("simulate")
            .arg("stale.active")
            .arg(&bad)
            .arg("--today")
            .arg("2027-02-15");
        let output = command.output().expect("spawn");
        assert_eq!(output.status.code(), Some(1), "non-UTF-8 base-name exit");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(!text.contains("E060"), "no stale check: {text}");
        assert!(
            !text.contains("Info") && !text.contains("Hint"),
            "no Info/Hint: {text}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_prior_diagnostics_on_refusal() {
    let dir = temp_dir("prior-diagnostics");
    write(&dir.join("info-simulation.active"), b"models = \"abc");
    write(&dir.join("document.active"), b"x = 1\n");
    write(&dir.join("bad-document.active"), b"x = [1, 2\n");
    let zeros = vec!["0"; 100_001].join(",");
    write(
        &dir.join("huge.active"),
        format!("a = [{zeros}]\n").as_bytes(),
    );
    write(
        &dir.join("bad-simulation.active"),
        b"x = [1\nmodels = \"abc\n",
    );

    // Document read failure after prepare: prepared.diagnostics() exactly
    // once, then the cannot-read final line.
    let read = run_cli(
        &dir,
        &[
            "simulate",
            "info-simulation.active",
            "missing.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(read.status.code(), Some(1), "read exit");
    let text = stderr_text(&read);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.iter().filter(|line| line.contains("H001")).count(),
        1,
        "prepared Info printed once: {text}"
    );
    assert!(lines[0].contains("H001"), "Info first: {text}");
    assert!(
        lines[0].starts_with("simulation:"),
        "simulation diagnostics use the fixed fallback word: {text}"
    );
    assert!(
        lines
            .last()
            .expect("last")
            .starts_with("Error: cannot read"),
        "read final: {text}"
    );

    // Document parse error: simulation Info first, document Error second.
    let document = run_cli(
        &dir,
        &[
            "simulate",
            "info-simulation.active",
            "bad-document.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(document.status.code(), Some(1), "document exit");
    let text = stderr_text(&document);
    let lines: Vec<&str> = text.lines().collect();
    let info = lines
        .iter()
        .position(|line| line.contains("H001"))
        .expect("Info");
    let error = lines
        .iter()
        .position(|line| line.contains("E001"))
        .expect("Error");
    assert!(info < error, "wrapper then variant: {text}");
    assert!(
        lines
            .last()
            .expect("last")
            .starts_with("Error: document is invalid under simulation"),
        "document final: {text}"
    );
    assert_eq!(
        extract_codes(&text),
        vec!["H001", "E001"],
        "code concatenation"
    );
    assert!(
        lines
            .iter()
            .filter(|line| line.contains("diagnostic suppressed: document profile unavailable"))
            .count()
            == 2,
        "both pre-document: {text}"
    );

    // Budget refusal: wrapper Info, X001 line, one receipt line last.
    let budget = run_cli(
        &dir,
        &[
            "simulate",
            "info-simulation.active",
            "huge.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(budget.status.code(), Some(1), "budget exit");
    let text = stderr_text(&budget);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].contains("H001"), "budget wrapper first: {text}");
    assert!(
        lines[lines.len() - 2].starts_with("Error: X001:"),
        "budget X001: {text}"
    );
    assert!(
        lines.last().expect("last").starts_with("receipt: "),
        "receipt last: {text}"
    );
    assert_eq!(extract_codes(&text), vec!["H001", "X001"], "budget codes");

    // Simulation parse refusal: wrapper Info then the Error variant, each
    // exactly once, then the final line.
    let simulation = run_cli(
        &dir,
        &[
            "simulate",
            "bad-simulation.active",
            "document.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(simulation.status.code(), Some(1), "simulation exit");
    let text = stderr_text(&simulation);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.iter().filter(|line| line.contains("H001")).count(),
        1,
        "H001 once: {text}"
    );
    assert_eq!(
        lines.iter().filter(|line| line.contains("H001")).count(),
        1,
        "H001 once: {text}"
    );
    assert!(
        lines
            .last()
            .expect("last")
            .starts_with("Error: simulation document is invalid"),
        "simulation final: {text}"
    );
    let codes = extract_codes(&text);
    assert_eq!(
        codes.first().map(String::as_str),
        Some("H001"),
        "wrapper first"
    );
    assert!(
        codes.iter().any(|code| code.starts_with('E')),
        "variant codes: {codes:?}"
    );

    // Success-path diagnostics never fall back to a raw base name.
    write(&dir.join("MOCK_LEAK_7.active"), b"x = 1\n");
    write(
        &dir.join("healed.active"),
        b"environment = { PORT = \"MOCK_LEAK_7\", }\n",
    );
    let success = run_cli(
        &dir,
        &[
            "simulate",
            "healed.active",
            "MOCK_LEAK_7.active",
            "--today",
            "2027-02-15",
            "--format",
            "json",
        ],
    );
    assert_eq!(
        success.status.code(),
        Some(0),
        "healed success: {}",
        stderr_text(&success)
    );
    assert!(
        !stderr_text(&success).contains("MOCK_LEAK_7"),
        "success diagnostics never print the raw base name: {}",
        stderr_text(&success)
    );
    for line in stderr_text(&success).lines() {
        if line.contains("[Info]") || line.contains("[Hint]") {
            assert!(
                line.starts_with("document:") || line.starts_with("simulation:"),
                "file-less diagnostic uses the fixed stage word: {line}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulate_error_display_table() {
    let dir = temp_dir("display-table");
    write(&dir.join("simulation.active"), b"environment = {}\n");
    write(&dir.join("document.active"), b"x = 1\n");
    write(&dir.join("malformed.active"), b"stale_after = \"nope\"\n");
    write(&dir.join("schema.active"), b"bogus = 1\n");
    write(&dir.join("stale.active"), b"stale_after = \"2027-02-14\"\n");
    write(&dir.join("profile.active"), b"profile = \"nope\"\n");
    write(
        &dir.join("selector.active"),
        b"environment = { P = \"abc\" }\nprofile = \"abcx\"\n",
    );
    write(
        &dir.join("profile-document.active"),
        b"profile \"abcx\" { x = 1 }\n",
    );
    for (args, expected) in [
        (
            vec!["simulate", "malformed.active", "document.active", "--today", "2027-02-15"],
            "Error: E060: simulation field `stale_after` is not a valid ISO date (want YYYY-MM-DD)",
        ),
        (
            vec!["simulate", "schema.active", "document.active", "--today", "2027-02-15"],
            "Error: simulation schema: unknown field in simulation document",
        ),
        (
            vec!["simulate", "stale.active", "document.active", "--today", "2027-02-15"],
            "Error: E060: simulation is stale: today 2027-02-15 (--today) is after stale_after 2027-02-14; re-date the simulation or pass --today",
        ),
        (
            vec!["simulate", "profile.active", "document.active", "--today", "2027-02-15"],
            "Error: document is invalid under simulation",
        ),
        (
            vec!["simulate", "selector.active", "profile-document.active", "--today", "2027-02-15"],
            "Error: E027: profile or schema selector is material; refusing to emit the report",
        ),
    ] {
        let output = run_cli(&dir, &args);
        assert_eq!(output.status.code(), Some(1), "exit: {args:?}");
        assert!(output.stdout.is_empty(), "stdout: {args:?}");
        assert_eq!(
            stderr_text(&output).lines().last(),
            Some(expected),
            "final line: {args:?}: {}",
            stderr_text(&output)
        );
    }

    // Ordinary fatal evaluation uses the ERROR TABLE final-line-only
    // shape, never `Error: ` + Display.
    write(&dir.join("type-error.active"), b"x = 1 + \"a\"\n");
    let evaluation = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "type-error.active",
            "--today",
            "2027-02-15",
        ],
    );
    assert_eq!(evaluation.status.code(), Some(1), "evaluation exit");
    assert!(evaluation.stdout.is_empty(), "evaluation stdout");
    let last = stderr_text(&evaluation)
        .lines()
        .last()
        .unwrap_or_default()
        .to_string();
    assert!(
        last.contains("[Error] T001: type error:"),
        "evaluation final line shape: {last}"
    );
    assert!(
        !last.starts_with("Error: T001:"),
        "never Error: plus Display for ordinary evaluation: {last}"
    );

    // A control-bearing --capability name echoes escaped on exactly one
    // line; the name is never printed raw.
    let control = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--capability",
            "eval\nuate",
        ],
    );
    assert_eq!(control.status.code(), Some(1), "control capability exit");
    assert!(control.stdout.is_empty(), "control capability stdout");
    let text = stderr_text(&control);
    assert_eq!(text.lines().count(), 1, "exactly one final line: {text}");
    assert!(text.contains("\\u000a"), "escaped LF: {text}");
    assert!(!text.contains("eval\nuate"), "raw LF never echoes");
    let duplicate = run_cli(
        &dir,
        &[
            "simulate",
            "simulation.active",
            "document.active",
            "--capability",
            "evaluate",
            "--capability",
            "evaluate\t",
        ],
    );
    assert_eq!(duplicate.status.code(), Some(1), "control duplicate exit");
    let text = stderr_text(&duplicate);
    assert_eq!(text.lines().count(), 1, "duplicate one line: {text}");
    assert!(text.contains("\\u0009"), "escaped TAB: {text}");

    // A control-bearing operator path echoes escaped in the base-name
    // refusal, never forging a line.
    let path = run_cli(&dir, &["simulate", "bad\nname.active", "document.active"]);
    assert_eq!(path.status.code(), Some(1), "control path exit");
    let text = stderr_text(&path);
    assert_eq!(text.lines().count(), 1, "control path one line: {text}");
    assert!(text.contains("\\u000a"), "escaped path LF: {text}");

    let _ = std::fs::remove_dir_all(&dir);
}
