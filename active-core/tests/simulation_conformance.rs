//! L-P61 simulation conformance runner. Discovers the seven simulation
//! bundles from the manifest, validates request/expected through one
//! callable seam, executes them in-process, and compares exit, report
//! bytes, stderr codes and the failure receipt.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use active_core::envelope::canonical_json;
use active_core::simulate::{canonical_env_name, validate_today, ParseLimits};
use active_core::{simulate, SimulateError, SimulateFailure, SimulateRequest, TodaySource};

#[derive(Debug, Clone)]
struct Request {
    ambient_env: BTreeMap<String, String>,
    budget_profile: String,
    format: String,
    out: Option<String>,
    today: String,
}

#[derive(Debug, Clone)]
struct Expected {
    exit: i64,
    report: serde_json::Value,
    stderr_codes: Vec<String>,
    stderr_receipt: serde_json::Value,
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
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
                            return Err("short unicode escape".into());
                        }
                        let hex = std::str::from_utf8(&bytes[index + 1..index + 5])
                            .map_err(|_| "bad unicode escape".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "bad unicode escape".to_string())?;
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        index += 4;
                    }
                    _ => return Err("bad escape".into()),
                }
            }
            byte => {
                let rest = std::str::from_utf8(&bytes[index..])
                    .map_err(|_| "invalid utf-8".to_string())?;
                let ch = rest.chars().next().ok_or_else(|| "empty".to_string())?;
                out.push(ch);
                if ch.len_utf8() > 1 {
                    index += ch.len_utf8() - 1;
                }
                let _ = byte;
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
                    return Err("nesting >64".into());
                }
                last = Some(b'{');
                index += 1;
            }
            b'[' => {
                stack.push(Frame::Array);
                if stack.len() > 64 {
                    return Err("nesting >64".into());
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
            _ => {
                last = Some(bytes[index]);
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
        serde_json::from_slice(bytes).map_err(|error| format!("invalid JSON: {error}"))?;
    let mut text = canonical_json(&value);
    text.push('\n');
    if text.as_bytes() != bytes {
        return Err(format!(
            "not canonical\nwant={text}\ngot={}",
            String::from_utf8_lossy(bytes)
        ));
    }
    Ok(value)
}

fn validate_bundle(request: &[u8], expected: &[u8]) -> Result<(Request, Expected), String> {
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
        return Err("request keys mismatch".into());
    }
    let ambient_env = object
        .get("ambient_env")
        .and_then(|value| value.as_object())
        .ok_or_else(|| "ambient_env not object".to_string())?
        .iter()
        .map(|(key, value)| {
            let value = value
                .as_str()
                .ok_or_else(|| "ambient_env value not string".to_string())?;
            if key.is_empty()
                || key
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '=')
            {
                return Err("invalid ambient name".into());
            }
            Ok((key.clone(), value.to_string()))
        })
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    let budget_profile = match object.get("budget_profile") {
        Some(serde_json::Value::Null) => "strict".to_string(),
        Some(serde_json::Value::String(name))
            if matches!(name.as_str(), "strict" | "interactive" | "trusted") =>
        {
            name.clone()
        }
        _ => return Err("invalid budget_profile".into()),
    };
    let format = match object.get("format").and_then(|value| value.as_str()) {
        Some(value @ ("json" | "text")) => value.to_string(),
        _ => return Err("invalid format".into()),
    };
    let out = match object.get("out") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(name))
            if !name.is_empty() && !name.contains('/') && !name.contains('\\') && name != ".." =>
        {
            Some(name.clone())
        }
        _ => return Err("invalid out".into()),
    };
    let today = object
        .get("today")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "today not string".to_string())?;
    if !validate_today(today) {
        return Err("malformed today".into());
    }
    let expected_object = expected
        .as_object()
        .ok_or_else(|| "expected not object".to_string())?;
    let keys: HashSet<&str> = expected_object.keys().map(String::as_str).collect();
    let wanted: HashSet<&str> = ["exit", "report", "stderr_codes", "stderr_receipt"]
        .into_iter()
        .collect();
    if keys != wanted {
        return Err("expected keys mismatch".into());
    }
    let exit = expected_object
        .get("exit")
        .and_then(|value| value.as_i64())
        .ok_or_else(|| "exit not integer".to_string())?;
    if exit != 0 && exit != 1 {
        return Err("exit must be 0 or 1".into());
    }
    let report = expected_object.get("report").cloned().unwrap_or_default();
    let shape_ok = match (exit, format.as_str()) {
        (0, "json") => report.is_object(),
        (0, "text") => report.is_string(),
        (1, _) => report.is_null(),
        _ => false,
    };
    if !shape_ok {
        return Err("report shape does not match format/exit".into());
    }
    let stderr_codes = expected_object
        .get("stderr_codes")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "codes not array".to_string())?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "code not string".to_string())
        })
        .collect::<Result<Vec<_>, String>>()?;
    match expected_object.get("stderr_receipt") {
        Some(serde_json::Value::Null) | Some(serde_json::Value::Object(_)) => {}
        _ => return Err("stderr_receipt must be object or null".into()),
    }
    Ok((
        Request {
            ambient_env,
            budget_profile,
            format,
            out,
            today: today.to_string(),
        },
        Expected {
            exit,
            report: expected_object.get("report").cloned().unwrap_or_default(),
            stderr_codes,
            stderr_receipt: expected_object
                .get("stderr_receipt")
                .cloned()
                .unwrap_or_default(),
        },
    ))
}

#[derive(Debug, Clone)]
struct Case {
    name: String,
    document: String,
    simulation: String,
    request: Request,
    expected: Expected,
}

fn relative_name(value: &serde_json::Value, field: &str) -> Result<String, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{field} not string"))?;
    if text.is_empty()
        || text.contains('/')
        || text.contains('\\')
        || text == ".."
        || text.contains("..")
    {
        return Err(format!("{field} is not a bundle-relative filename"));
    }
    Ok(text.to_string())
}

fn validate_cases(bytes: &[u8]) -> Result<Vec<Case>, String> {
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
        let request_value = object.get("request").expect("request");
        if request_value.get("out") != Some(&serde_json::Value::Null) {
            return Err("subcase out must be null".into());
        }
        let mut request_text = canonical_json(request_value);
        request_text.push('\n');
        let mut expected_text = canonical_json(object.get("expected").expect("expected"));
        expected_text.push('\n');
        let (request, expected) =
            validate_bundle(request_text.as_bytes(), expected_text.as_bytes())?;
        cases.push(Case {
            name: name.to_string(),
            document,
            simulation,
            request,
            expected,
        });
    }
    Ok(cases)
}

const IDS: &[&str] = &[
    "0111-mock-env",
    "0112-ambient-env",
    "0113-mock-include",
    "0114-ambient-include",
    "0115-mock-secret",
    "0116-determinism",
    "0117-stale-simulation",
];

fn code_of(error: &SimulateError) -> Option<String> {
    match error {
        SimulateError::Evaluation(error) | SimulateError::Budget { error, .. } => {
            Some(error.code().to_string())
        }
        SimulateError::Stale { .. } | SimulateError::MalformedStaleAfter => {
            Some("E060".to_string())
        }
        SimulateError::Authority { .. } => Some("E049".to_string()),
        SimulateError::SimulationDiagnostics(diagnostics)
        | SimulateError::DocumentDiagnostics(diagnostics) => diagnostics.iter().find_map(|d| {
            if d.severity == active_core::diag::Severity::Error {
                Some(d.code.clone())
            } else {
                None
            }
        }),
        _ => None,
    }
}

fn failure_codes(failure: &SimulateFailure) -> Vec<String> {
    let mut codes: Vec<String> = failure
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect();
    if let SimulateError::SimulationDiagnostics(diagnostics)
    | SimulateError::DocumentDiagnostics(diagnostics) = &failure.error
    {
        codes.extend(diagnostics.iter().map(|diagnostic| diagnostic.code.clone()));
    }
    if let Some(code) = code_of(&failure.error) {
        if !codes.iter().any(|existing| existing == &code) {
            codes.push(code.to_string());
        }
    }
    codes
}

fn execute_files(
    dir: &Path,
    simulation_file: &str,
    document_file: &str,
    request: &Request,
) -> (i64, Vec<u8>, Vec<String>, serde_json::Value) {
    let simulation_source =
        std::fs::read_to_string(dir.join(simulation_file)).expect("simulation source");
    let document_source =
        std::fs::read_to_string(dir.join(document_file)).expect("document source");
    let profile = match request.budget_profile.as_str() {
        "interactive" => active_core::BudgetProfileName::Interactive,
        "trusted" => active_core::BudgetProfileName::Trusted,
        _ => active_core::BudgetProfileName::Strict,
    };
    let sim_request = SimulateRequest {
        simulation_source,
        simulation_name: simulation_file.to_string(),
        document_source,
        document_name: document_file.to_string(),
        today: request.today.clone(),
        today_source: TodaySource::Flag,
        budget_profile: profile,
        capabilities: active_core::CapabilitySet::all(),
        parse_limits: ParseLimits::default(),
        ambient_env: request.ambient_env.clone(),
    };
    match simulate(&sim_request) {
        Ok(report) => {
            let bytes = if request.format == "text" {
                report.render_text().into_bytes()
            } else {
                report.render_json().into_bytes()
            };
            let codes = report
                .diagnostics()
                .iter()
                .map(|d| d.code.clone())
                .collect();
            (0, bytes, codes, serde_json::Value::Null)
        }
        Err(failure) => {
            let codes = failure_codes(&failure);
            let receipt = match &failure.error {
                SimulateError::Budget { receipt, .. } => receipt.to_json(),
                _ => serde_json::Value::Null,
            };
            (1, Vec::new(), codes, receipt)
        }
    }
}

fn execute(dir: &Path) -> (i64, Vec<u8>, Vec<String>, serde_json::Value) {
    let request_bytes = std::fs::read(dir.join("request.json")).expect("request");
    let expected_bytes = std::fs::read(dir.join("expected.json")).expect("expected");
    let (request, _expected) = validate_bundle(&request_bytes, &expected_bytes).expect("valid");
    execute_files(dir, "simulation.active", "document.active", &request)
}

fn report_bytes(expected: &Expected) -> Vec<u8> {
    if expected.report.is_string() {
        expected.report.as_str().expect("text").as_bytes().to_vec()
    } else {
        let mut text = canonical_json(&expected.report);
        text.push('\n');
        text.into_bytes()
    }
}

fn assert_case(
    dir: &Path,
    label: &str,
    simulation_file: &str,
    document_file: &str,
    request: &Request,
    expected: &Expected,
) {
    let (exit, bytes, codes, receipt) = execute_files(dir, simulation_file, document_file, request);
    assert_eq!(exit, expected.exit, "{label}: exit");
    assert_eq!(codes, expected.stderr_codes, "{label}: codes");
    if exit == 0 {
        assert_eq!(bytes, report_bytes(expected), "{label}: report bytes");
    } else {
        assert!(bytes.is_empty(), "{label}: no report on refusal");
    }
    if !expected.stderr_receipt.is_null() {
        assert_eq!(receipt, expected.stderr_receipt, "{label}: receipt");
    }
}

#[test]
fn simulate_bundles_execute_exactly_seven() {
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
    assert_eq!(bundles.len(), 7, "exactly seven simulation bundles");
    let mut seen = HashSet::new();
    for bundle in &bundles {
        let id = bundle
            .get("id")
            .and_then(|v| v.as_str())
            .expect("id")
            .to_string();
        assert!(IDS.contains(&id.as_str()), "{id} not in the pinned set");
        assert!(seen.insert(id.clone()), "{id} duplicate");
        assert_eq!(
            bundle.get("surface").and_then(|v| v.as_str()),
            Some("simulation")
        );
        assert_eq!(
            bundle.get("harness").and_then(|v| v.as_str()),
            Some("simulate")
        );
        let expected_file = format!("simulation/{id}");
        assert_eq!(
            bundle.get("file").and_then(|v| v.as_str()),
            Some(expected_file.as_str())
        );
    }
    assert_eq!(seen.len(), IDS.len(), "all seven ids present");
    for id in IDS {
        let dir = root.join("simulation").join(id);
        let request_bytes = std::fs::read(dir.join("request.json")).expect("request");
        let expected_bytes = std::fs::read(dir.join("expected.json")).expect("expected");
        let (request, _) = validate_bundle(&request_bytes, &expected_bytes).expect("valid");
        if *id == "0111-mock-env" {
            assert_eq!(
                request.out.as_deref(),
                Some("report.json"),
                "0111 pins --out"
            );
        } else {
            assert_eq!(request.out, None, "{id} has out null");
        }
    }

    for id in IDS {
        let dir = root.join("simulation").join(id);
        let (exit, bytes, codes, receipt) = execute(&dir);
        let expected_bytes = std::fs::read(dir.join("expected.json")).expect("expected");
        let (_, expected) = validate_bundle(
            &std::fs::read(dir.join("request.json")).expect("request"),
            &expected_bytes,
        )
        .expect("valid");
        assert_eq!(exit, expected.exit, "{id}: exit");
        assert_eq!(codes, expected.stderr_codes, "{id}: codes");
        if exit == 0 {
            let wanted = if expected.report.is_string() {
                expected.report.as_str().expect("text").as_bytes().to_vec()
            } else {
                let mut text = canonical_json(&expected.report);
                text.push('\n');
                text.into_bytes()
            };
            assert_eq!(bytes, wanted, "{id}: report bytes");
        } else {
            assert!(bytes.is_empty(), "{id}: no report on refusal");
        }
        if !expected.stderr_receipt.is_null() {
            assert_eq!(receipt, expected.stderr_receipt, "{id}: receipt");
        }
        let cases_path = dir.join("cases.json");
        if cases_path.exists() {
            let cases =
                validate_cases(&std::fs::read(&cases_path).expect("cases")).expect("valid cases");
            for case in &cases {
                assert_case(
                    &dir,
                    &format!("{id}/{}", case.name),
                    &case.simulation,
                    &case.document,
                    &case.request,
                    &case.expected,
                );
            }
        }
    }

    // 0116 determinism: a second in-process execution is byte-identical.
    let dir = root.join("simulation/0116-determinism");
    let first = execute(&dir);
    let second = execute(&dir);
    assert_eq!(first.1, second.1, "0116: determinism");
    assert_eq!(first.2, second.2, "0116: determinism codes");
}

#[test]
fn simulate_bundle_validation_refuses_invalid() {
    let dir = root().join("simulation/0111-mock-env");
    let request = std::fs::read_to_string(dir.join("request.json")).expect("request");
    let expected = std::fs::read_to_string(dir.join("expected.json")).expect("expected");
    let valid = validate_bundle(request.as_bytes(), expected.as_bytes());
    assert!(valid.is_ok(), "{:?}", valid.err());
    let cases = [
        request.replace("\"format\":\"json\"", "\"format\":\"yaml\""),
        request.replace("\"today\":\"2027-02-15\"", "\"today\":\"2027-02-30\""),
        request.replace("\"ambient_env\":{}", "\"ambient_env\":[]"),
        request.replace("\"budget_profile\":null", "\"budget_profile\":\"loose\""),
        request.replace("\"ambient_env\":{}", "\"ambient_env\":{},\"extra\":1"),
        request.replace(
            "\"format\":\"json\"",
            "\"format\":\"json\",\"format\":\"text\"",
        ),
    ];
    for (index, mutated) in cases.iter().enumerate() {
        assert!(
            validate_bundle(mutated.as_bytes(), expected.as_bytes()).is_err(),
            "invalid request case {index} accepted"
        );
    }
    let bad_expected = expected.replace("\"exit\":0", "\"exit\":9");
    assert!(validate_bundle(request.as_bytes(), bad_expected.as_bytes()).is_err());
    let mut wrong_codes: serde_json::Value = serde_json::from_str(&expected).expect("expected");
    wrong_codes["stderr_codes"] = serde_json::json!([123]);
    let mut text = canonical_json(&wrong_codes);
    text.push('\n');
    assert!(
        validate_bundle(request.as_bytes(), text.as_bytes()).is_err(),
        "numeric stderr code refuses"
    );
    let mut wrong_receipt: serde_json::Value = serde_json::from_str(&expected).expect("expected");
    wrong_receipt["stderr_receipt"] = serde_json::json!(5);
    let mut text = canonical_json(&wrong_receipt);
    text.push('\n');
    assert!(
        validate_bundle(request.as_bytes(), text.as_bytes()).is_err(),
        "scalar stderr receipt refuses"
    );
    let mut wrong: serde_json::Value = serde_json::from_str(&expected).expect("expected");
    wrong["report"] = serde_json::json!("string");
    let mut text = canonical_json(&wrong);
    text.push('\n');
    assert!(
        validate_bundle(request.as_bytes(), text.as_bytes()).is_err(),
        "json report as string refuses"
    );
    let text_dir = root().join("simulation/0116-determinism");
    let text_request = std::fs::read_to_string(text_dir.join("request.json")).expect("request");
    let text_expected = std::fs::read_to_string(text_dir.join("expected.json")).expect("expected");
    let mut wrong: serde_json::Value = serde_json::from_str(&text_expected).expect("expected");
    wrong["report"] = serde_json::json!({"x": 1});
    let mut text = canonical_json(&wrong);
    text.push('\n');
    assert!(
        validate_bundle(text_request.as_bytes(), text.as_bytes()).is_err(),
        "text report as object refuses"
    );
    let refused_dir = root().join("simulation/0112-ambient-env");
    let refused_request =
        std::fs::read_to_string(refused_dir.join("request.json")).expect("request");
    let refused_expected =
        std::fs::read_to_string(refused_dir.join("expected.json")).expect("expected");
    let mut wrong: serde_json::Value = serde_json::from_str(&refused_expected).expect("expected");
    wrong["report"] = serde_json::json!({"x": 1});
    let mut text = canonical_json(&wrong);
    text.push('\n');
    assert!(
        validate_bundle(refused_request.as_bytes(), text.as_bytes()).is_err(),
        "refusal with a report refuses"
    );

    let cases = std::fs::read_to_string(root().join("simulation/0112-ambient-env/cases.json"))
        .expect("cases");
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
    let _ = canonical_env_name;
}

mod ambient_honesty {
    use super::*;
    use active_core::{BudgetProfileName, CapabilitySet};
    use proptest::prelude::*;

    const ENV_POOL: [&str; 8] = [
        "SIM_A", "SIM_B", "SIM_C", "SIM_D", "SIM_E", "SIM_F", "SIM_G", "SIM_H",
    ];
    const INCLUDE_POOL: [&str; 4] = [
        "lib/a.active",
        "lib/b.active",
        "lib/c.active",
        "lib/d.active",
    ];

    #[derive(Debug, Clone)]
    struct Case {
        env: Vec<(String, Option<String>)>,
        includes: Vec<(String, String)>,
    }

    fn arb_value() -> impl Strategy<Value = Option<String>> {
        prop_oneof![Just(None), "[a-z0-9-]{1,16}".prop_map(Some),]
    }

    fn arb_case() -> impl Strategy<Value = Case> {
        let environment = (0usize..=8).prop_flat_map(|count| {
            proptest::sample::subsequence(ENV_POOL.to_vec(), count).prop_flat_map(|names| {
                let values = proptest::collection::vec(arb_value(), names.len());
                (Just(names), values)
            })
        });
        let includes = (0usize..=4).prop_flat_map(|count| {
            proptest::sample::subsequence(INCLUDE_POOL.to_vec(), count).prop_flat_map(|keys| {
                let numbers = proptest::collection::vec(0u8..=9, keys.len());
                numbers.prop_map(move |numbers| {
                    keys.iter()
                        .zip(numbers)
                        .enumerate()
                        .map(|(index, (key, number))| {
                            (key.to_string(), format!("v_{index} = {number}"))
                        })
                        .collect::<Vec<_>>()
                })
            })
        });
        (environment, includes).prop_map(|(names, includes)| Case {
            env: names
                .0
                .into_iter()
                .zip(names.1)
                .map(|(name, value)| (name.to_string(), value))
                .collect(),
            includes,
        })
    }

    fn sources(case: &Case) -> (String, String) {
        let mut simulation = String::from("environment = {");
        for (index, (name, value)) in case.env.iter().enumerate() {
            if index > 0 {
                simulation.push(',');
            }
            match value {
                Some(value) => simulation.push_str(&format!(" {name} = \"{value}\"")),
                None => simulation.push_str(&format!(" {name} = null")),
            }
        }
        simulation.push_str(" }\n");
        if !case.includes.is_empty() {
            simulation.push_str("includes = [");
            for (index, (key, text)) in case.includes.iter().enumerate() {
                if index > 0 {
                    simulation.push(',');
                }
                simulation.push_str(&format!(" {{ path = \"{key}\", text = \"{text}\" }}"));
            }
            simulation.push_str(" ]\n");
        }
        let mut document = String::new();
        for (key, _) in &case.includes {
            document.push_str(&format!("include \"{key}\"\n"));
        }
        for (name, value) in &case.env {
            if value.is_some() {
                document.push_str(&format!("r_{name} = env.{name}\n"));
            } else {
                document.push_str(&format!("r_{name} = env.{name} ?: \"default\"\n"));
            }
        }
        (simulation, document)
    }

    fn run(case: &Case, ambient: BTreeMap<String, String>) -> String {
        let (simulation, document) = sources(case);
        assert!(simulation.len() < 2048, "generated simulation under 2 KiB");
        assert!(document.len() < 2048, "generated document under 2 KiB");
        let request = SimulateRequest {
            simulation_source: simulation,
            simulation_name: "simulation.active".into(),
            document_source: document,
            document_name: "document.active".into(),
            today: "2027-02-15".into(),
            today_source: TodaySource::Flag,
            budget_profile: BudgetProfileName::Trusted,
            capabilities: CapabilitySet::all(),
            parse_limits: ParseLimits::default(),
            ambient_env: ambient,
        };
        let report = simulate(&request).expect("an in-domain generated case must succeed");
        format!(
            "{}\n{}\n{:?}\n{:?}\n{:?}",
            report.render_json(),
            report.render_text(),
            report,
            report.receipt(),
            report.diagnostics()
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x4C503631),
            .. ProptestConfig::default()
        })]
        #[test]
        fn simulate_ambient_env_planted_never_read(case in arb_case()) {
            let empty = run(&case, BTreeMap::new());
            let mut planted = BTreeMap::new();
            for (name, _) in &case.env {
                let folded = canonical_env_name(name);
                planted.insert(folded.clone(), format!("ambient-sentinel-{folded}"));
            }
            let with_ambient = run(&case, planted);
            prop_assert_eq!(&empty, &with_ambient, "the ambient map never changes the report");
            for (name, _) in &case.env {
                let folded = canonical_env_name(name);
                let sentinel = format!("ambient-sentinel-{folded}");
                prop_assert!(!empty.contains(&sentinel), "the planted sentinel never echoes");
            }
        }
    }
}
