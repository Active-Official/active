//! L-P58 query conformance runner. Discovers the seven query bundles from
//! the manifest, validates request/expected through one callable seam,
//! executes them in-process, and compares exit, report bytes, stderr codes
//! and the failure receipt.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use active_core::envelope::canonical_json;
use active_core::{
    run_query, run_query_cached, BudgetProfileName, CapabilitySet, Engine, ParseLimits, Query,
    QueryError, QueryFailure, QueryReport, QueryRequest, ViewCache,
};
use serde_json::Value;

#[derive(Debug, Clone)]
struct Request {
    budget_profile: Option<String>,
    format: String,
    limit: Option<u64>,
    materialise: Option<String>,
    max_nodes: Option<u64>,
    profile: Option<String>,
    query: Option<String>,
    query_work_limit: Option<u64>,
    views: Option<String>,
}

#[derive(Debug, Clone)]
struct Expected {
    exit: i64,
    report: Option<Value>,
    stderr_codes: Vec<String>,
    stderr_receipt: Option<Value>,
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

fn canonical(bytes: &[u8]) -> Result<Value, String> {
    let value: Value =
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

fn query_view_ident(text: &str) -> bool {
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
            continue;
        }
        if ch == '-' && !after_hyphen {
            after_hyphen = true;
            continue;
        }
        return false;
    }
    !after_hyphen
}

fn validate_bundle(request: &[u8], expected: &[u8]) -> Result<(Request, Expected), String> {
    scan_duplicates(request)?;
    scan_duplicates(expected)?;
    let request = canonical(request)?;
    let expected = canonical(expected)?;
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
        return Err("format must be json|text".into());
    }
    let limit = match &object["limit"] {
        Value::Null => None,
        Value::Number(number) => {
            let value = number.as_u64().ok_or("limit not integer")?;
            if !(1..=10000).contains(&value) {
                return Err("limit outside 1..=10000".into());
            }
            Some(value)
        }
        _ => return Err("limit not integer|null".into()),
    };
    let budget_profile = match &object["budget_profile"] {
        Value::Null => None,
        Value::String(name) => {
            if !matches!(name.as_str(), "strict" | "interactive" | "trusted") {
                return Err("budget_profile invalid".into());
            }
            Some(name.clone())
        }
        _ => return Err("budget_profile not string|null".into()),
    };
    let max_nodes = match &object["max_nodes"] {
        Value::Null => None,
        Value::Number(number) => {
            let value = number.as_u64().ok_or("max_nodes not integer")?;
            if value == 0 {
                return Err("max_nodes zero".into());
            }
            Some(value)
        }
        _ => return Err("max_nodes not integer|null".into()),
    };
    let query_work_limit = match &object["query_work_limit"] {
        Value::Null => None,
        Value::Number(number) => {
            let value = number.as_u64().ok_or("query_work_limit not integer")?;
            if value == 0 || value > 10_000_000 {
                return Err("query_work_limit outside range".into());
            }
            Some(value)
        }
        _ => return Err("query_work_limit not integer|null".into()),
    };
    let profile = match &object["profile"] {
        Value::Null => None,
        Value::String(name) if !name.is_empty() => Some(name.clone()),
        Value::String(_) => return Err("profile empty".into()),
        _ => return Err("profile not string|null".into()),
    };
    let query = match &object["query"] {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        _ => return Err("query not string|null".into()),
    };
    let materialise = match &object["materialise"] {
        Value::Null => None,
        Value::String(name) => {
            if !query_view_ident(name) {
                return Err("materialise not a view ident".into());
            }
            Some(name.clone())
        }
        _ => return Err("materialise not string|null".into()),
    };
    let views = match &object["views"] {
        Value::Null => None,
        Value::String(name) => Some(name.clone()),
        _ => return Err("views not string|null".into()),
    };
    if query.is_some() == materialise.is_some() {
        return Err("exactly one of query/materialise".into());
    }
    if materialise.is_some() != views.is_some() {
        return Err("views mismatch".into());
    }

    let expected_object = expected.as_object().ok_or("expected not object")?;
    let keys: HashSet<&str> = expected_object.keys().map(String::as_str).collect();
    let wanted: HashSet<&str> = ["exit", "report", "stderr_codes", "stderr_receipt"]
        .into_iter()
        .collect();
    if keys != wanted {
        return Err("expected keys mismatch".into());
    }
    let exit = expected_object["exit"].as_i64().ok_or("exit not integer")?;
    if !matches!(exit, 0 | 1) {
        return Err("exit not 0|1".into());
    }
    let report = match &expected_object["report"] {
        Value::Null => None,
        Value::Object(_) | Value::String(_) => Some(expected_object["report"].clone()),
        _ => return Err("report not object|string|null".into()),
    };
    if exit == 0 && report.is_none() {
        return Err("success needs a report".into());
    }
    if exit == 1 && report.is_some() {
        return Err("refusal needs a null report".into());
    }
    let stderr_codes = expected_object["stderr_codes"]
        .as_array()
        .ok_or("stderr_codes not array")?
        .iter()
        .map(|code| {
            code.as_str()
                .map(str::to_string)
                .ok_or_else(|| "stderr code not string".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let stderr_receipt = match &expected_object["stderr_receipt"] {
        Value::Null => None,
        Value::Object(_) => Some(expected_object["stderr_receipt"].clone()),
        _ => return Err("stderr_receipt not object|null".into()),
    };
    Ok((
        Request {
            budget_profile,
            format: format.to_string(),
            limit,
            materialise,
            max_nodes,
            profile,
            query,
            query_work_limit,
            views,
        },
        Expected {
            exit,
            report,
            stderr_codes,
            stderr_receipt,
        },
    ))
}

fn budget_profile(value: Option<&str>) -> BudgetProfileName {
    match value {
        Some("interactive") => BudgetProfileName::Interactive,
        Some("trusted") => BudgetProfileName::Trusted,
        _ => BudgetProfileName::Strict,
    }
}

fn load_request(bundle: &Path, request: &Request, document_source: String) -> QueryRequest {
    let document_path = bundle.join("document.active");
    let views_source = request
        .views
        .as_ref()
        .map(|name| std::fs::read_to_string(bundle.join(name)).expect("views sidecar"));
    let views_name = request.views.as_ref().map(|name| {
        Path::new(name)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    });
    QueryRequest {
        query: request
            .query
            .as_deref()
            .map(|text| Query::parse(text).expect("query parses")),
        view_name: request.materialise.clone(),
        views_source,
        views_name,
        document_source,
        document_name: "document.active".to_string(),
        document_path: Some(document_path),
        include_loader: None,
        parse_limits: ParseLimits::default(),
        capabilities: CapabilitySet::all(),
        profile: request.profile.clone(),
        budget_profile: budget_profile(request.budget_profile.as_deref()),
        max_nodes: request.max_nodes,
        query_work_limit: request.query_work_limit,
        limit: request.limit.unwrap_or(100) as usize,
        env: if bundle.ends_with("0127-determinism") {
            [("PORT".to_string(), "8080".to_string())]
                .into_iter()
                .collect()
        } else {
            std::collections::BTreeMap::new()
        },
    }
}

fn push_unique(codes: &mut Vec<String>, code: &str) {
    if !codes.iter().any(|existing| existing == code) {
        codes.push(code.to_string());
    }
}

/// A coded final appends its code once unless an already-printed
/// diagnostic has the same code and the same message text.
fn push_coded_final(
    codes: &mut Vec<String>,
    printed: &[(String, String)],
    code: &str,
    message: &str,
) {
    if !printed
        .iter()
        .any(|(existing, text)| existing == code && text == message)
    {
        codes.push(code.to_string());
    }
}

fn evaluation_is_coded_final(error: &active_core::EvalError) -> bool {
    (error.code() == "E048"
        && error.to_string() == "secret analysis truncated; refusing to emit the report")
        || (error.code() == "E027"
            && error.to_string()
                == "profile or schema selector is material; refusing to emit the report")
}

fn failure_codes(failure: &QueryFailure) -> Vec<String> {
    let mut codes: Vec<String> = Vec::new();
    let mut printed: Vec<(String, String)> = Vec::new();
    let mut record = |diagnostic: &active_core::Diagnostic| {
        push_unique(&mut codes, &diagnostic.code);
        printed.push((diagnostic.code.clone(), diagnostic.message.clone()));
    };
    for diagnostic in &failure.diagnostics {
        record(diagnostic);
    }
    match &failure.error {
        QueryError::SidecarDiagnostics(diagnostics)
        | QueryError::DocumentDiagnostics(diagnostics) => {
            for diagnostic in diagnostics {
                record(diagnostic);
            }
        }
        QueryError::Evaluation(error) => {
            if evaluation_is_coded_final(error) {
                push_coded_final(&mut codes, &printed, error.code(), &error.to_string());
            } else {
                // The ordinary fatal evaluation prints the
                // final-line-only diagnostic shape.
                push_unique(&mut codes, error.code());
            }
        }
        QueryError::PlannerRefusal {
            estimate,
            query_work_limit,
            query_resolve,
            query_materialise,
            ..
        } => push_coded_final(
            &mut codes,
            &printed,
            "X001",
            &format!(
                "query planner estimate {estimate} exceeds query_work_limit {query_work_limit} (resolve {query_resolve} + materialise {query_materialise})"
            ),
        ),
        QueryError::Budget { error, .. } => {
            push_coded_final(&mut codes, &printed, error.code(), &error.to_string());
        }
        QueryError::Authority { capability } => push_coded_final(
            &mut codes,
            &printed,
            "E049",
            &format!("capability '{}' is not granted", capability.as_str()),
        ),
        QueryError::Comparison { .. } | QueryError::SecretOperand { .. } => {}
        QueryError::Parse { .. }
        | QueryError::InvalidRequest { .. }
        | QueryError::Sidecar { .. }
        | QueryError::UnknownView => {}
    }
    codes
}

fn compare(bundle: &Path, request: &Request, expected: &Expected) -> Result<QueryReport, String> {
    let document_source = std::fs::read_to_string(bundle.join("document.active"))
        .map_err(|error| error.to_string())?;
    let built = load_request(bundle, request, document_source);
    match run_query(&built) {
        Ok(report) => {
            if expected.exit != 0 {
                return Err(format!("expected refusal, got report {report:?}"));
            }
            match (&expected.report, request.format.as_str()) {
                (Some(Value::Object(object)), "json") => {
                    let mut bytes = canonical_json(&Value::Object(object.clone()));
                    bytes.push('\n');
                    if bytes != report.render_json() {
                        return Err(format!(
                            "report bytes mismatch\nwant={bytes}\ngot={}",
                            report.render_json()
                        ));
                    }
                }
                (Some(Value::String(text)), "text") => {
                    if text != &report.render_text() {
                        return Err(format!(
                            "text report mismatch\nwant={text:?}\ngot={:?}",
                            report.render_text()
                        ));
                    }
                }
                _ => return Err("report shape does not match format".into()),
            }
            let codes: Vec<String> = report
                .diagnostics()
                .iter()
                .map(|diagnostic| diagnostic.code.clone())
                .collect();
            if codes != expected.stderr_codes {
                return Err(format!(
                    "stderr codes mismatch: want {:?} got {:?}",
                    expected.stderr_codes, codes
                ));
            }
            if expected.stderr_receipt.is_some() {
                return Err("success carries a stderr receipt".into());
            }
            Ok(report)
        }
        Err(failure) => {
            if expected.exit != 1 {
                return Err(format!("expected report, got failure {failure:?}"));
            }
            let codes = failure_codes(&failure);
            if codes != expected.stderr_codes {
                return Err(format!(
                    "stderr codes mismatch: want {:?} got {:?}",
                    expected.stderr_codes, codes
                ));
            }
            match (&failure.error, &expected.stderr_receipt) {
                (
                    QueryError::PlannerRefusal { receipt, .. } | QueryError::Budget { receipt, .. },
                    Some(wanted),
                ) => {
                    if &receipt.to_json() != wanted {
                        return Err(format!(
                            "receipt mismatch: want {wanted} got {}",
                            receipt.to_json()
                        ));
                    }
                }
                (_, None) => {}
                _ => return Err("receipt shape mismatch".into()),
            }
            Err(String::new())
        }
    }
}

#[test]
fn query_bundles_execute_exactly_seven() {
    let manifest: toml::Value =
        toml::from_str(&std::fs::read_to_string(root().join("manifest.toml")).expect("manifest"))
            .expect("toml");
    let bundles: Vec<&toml::Value> = manifest
        .get("bundles")
        .and_then(|bundles| bundles.as_array())
        .expect("bundles")
        .iter()
        .filter(|bundle| bundle.get("surface").and_then(|value| value.as_str()) == Some("query"))
        .collect();
    let ids: Vec<String> = bundles
        .iter()
        .map(|bundle| bundle["id"].as_str().expect("id").to_string())
        .collect();
    assert_eq!(
        ids,
        vec![
            "0121-services-secret",
            "0122-index-differential",
            "0123-stale-view",
            "0124-secret-path",
            "0125-unbounded-refusal",
            "0126-sorted-order",
            "0127-determinism"
        ]
    );
    assert_eq!(bundles.len(), 7);
    for bundle in bundles {
        let id = bundle["id"].as_str().expect("id");
        let directory = root().join("query").join(id);
        let request_bytes = std::fs::read(directory.join("request.json")).expect("request");
        let expected_bytes = std::fs::read(directory.join("expected.json")).expect("expected");
        let (request, expected) =
            validate_bundle(&request_bytes, &expected_bytes).expect("bundle validates");
        if id == "0123-stale-view" {
            stale_view_case(&directory, &request, &expected).expect("stale view");
            continue;
        }
        let outcome = std::panic::catch_unwind(|| compare(&directory, &request, &expected));
        match outcome {
            Ok(Ok(_)) => {}
            Ok(Err(message)) => {
                assert!(message.is_empty(), "{id}: {message}");
            }
            Err(_) => panic!("{id}: runner panicked"),
        }
        if id == "0127-determinism" {
            let document =
                std::fs::read_to_string(directory.join("document.active")).expect("document");
            let first = run_query(&load_request(&directory, &request, document.clone()))
                .expect("first 0127 run");
            let second =
                run_query(&load_request(&directory, &request, document)).expect("second 0127 run");
            assert_eq!(first.render_json(), second.render_json());
        }
        if id == "0125-unbounded-refusal" {
            planner_boundary(&directory, &request, &expected);
        }
        if id == "0122-index-differential" {
            index_differential_premise(&directory);
        }
    }
}

fn stale_view_case(bundle: &Path, request: &Request, expected: &Expected) -> Result<(), String> {
    let second =
        std::fs::read_to_string(bundle.join("document.active")).map_err(|e| e.to_string())?;
    let before = "timeout = 4s";
    let after = "timeout = 8s";
    if second.matches(before).count() != 1 {
        return Err("stale-view pre-change spelling must appear exactly once".into());
    }
    if second.matches(after).count() != 1 {
        return Err("stale-view post-change spelling must appear exactly once".into());
    }
    let first = second.replacen(before, after, 1);
    let mut cache = ViewCache::new();
    let first_request = load_request(bundle, request, first);
    let first_report = run_query_cached(&first_request, &mut cache).map_err(|e| format!("{e}"))?;
    assert_eq!(first_report.results().len(), 1);
    assert_eq!(first_report.results()[0].path(), "services.web");
    let second_request = load_request(bundle, request, second.clone());
    let second_report =
        run_query_cached(&second_request, &mut cache).map_err(|e| format!("{e}"))?;
    let paths: Vec<&str> = second_report
        .results()
        .iter()
        .map(|row| row.path())
        .collect();
    if paths != vec!["services.api", "services.web"] {
        return Err(format!("stale view served {paths:?}"));
    }
    let len = cache.len();
    let accounted = cache.accounted_bytes();
    let repeat = run_query_cached(&second_request, &mut cache).map_err(|e| format!("{e}"))?;
    if repeat.render_json() != second_report.render_json() {
        return Err("memo hit changed the report".into());
    }
    if cache.len() != len || cache.accounted_bytes() != accounted {
        return Err("memo hit changed the cache".into());
    }
    let wanted = expected.report.as_ref().and_then(|value| value.as_object());
    let Some(wanted) = wanted else {
        return Err("0123 expected report is not an object".into());
    };
    let mut bytes = canonical_json(&Value::Object(wanted.clone()));
    bytes.push('\n');
    if bytes != second_report.render_json() {
        return Err(format!(
            "0123 report bytes mismatch\nwant={bytes}\ngot={}",
            second_report.render_json()
        ));
    }
    Ok(())
}

fn planner_boundary(bundle: &Path, request: &Request, expected: &Expected) {
    let document = std::fs::read_to_string(bundle.join("document.active")).expect("document");
    let base = load_request(bundle, request, document);
    let QueryError::PlannerRefusal {
        estimate,
        query_work_limit,
        query_resolve,
        query_materialise,
        ..
    } = run_query(&base).expect_err("refused").error
    else {
        panic!("expected a planner refusal");
    };
    assert_eq!(estimate, query_work_limit + 1);
    assert_eq!(estimate, query_resolve + query_materialise);
    assert_eq!(
        expected
            .stderr_receipt
            .as_ref()
            .and_then(|receipt| receipt["gas"]["limit"].as_u64()),
        Some(query_work_limit)
    );
    let mut with_limit_one = load_request(
        bundle,
        request,
        std::fs::read_to_string(bundle.join("document.active")).unwrap(),
    );
    with_limit_one.limit = 1;
    assert!(matches!(
        run_query(&with_limit_one).expect_err("refused").error,
        QueryError::PlannerRefusal { .. }
    ));
    let mut at_estimate = load_request(
        bundle,
        request,
        std::fs::read_to_string(bundle.join("document.active")).unwrap(),
    );
    at_estimate.query_work_limit = Some(estimate);
    assert!(run_query(&at_estimate).is_ok());
    let mut varied_nodes = load_request(
        bundle,
        request,
        std::fs::read_to_string(bundle.join("document.active")).unwrap(),
    );
    varied_nodes.max_nodes = Some(10_000_000);
    assert!(matches!(
        run_query(&varied_nodes).expect_err("refused").error,
        QueryError::PlannerRefusal { .. }
    ));
}

fn index_differential_premise(bundle: &Path) {
    let source = std::fs::read_to_string(bundle.join("document.active")).expect("document");
    let (module, diagnostics) = active_core::parser::parse_recovering(
        &source,
        "document.active",
        active_core::ParseOptions {
            enable_includes: false,
            resolve_includes: false,
            ..active_core::ParseOptions::default()
        }
        .resolve(),
    );
    assert!(
        diagnostics
            .iter()
            .chain(module.healing.iter())
            .all(
                |diagnostic| diagnostic.severity != active_core::Severity::Error
                    && diagnostic.severity != active_core::Severity::Warning
            ),
        "0122 fixture must parse cleanly"
    );
    let mut engine = Engine::hermetic();
    engine.materialise_blobs = true;
    let (value, _) = engine.evaluate(&module).expect("0122 evaluates");
    let profile = active_core::secret::SecretProfile::analyze(&module);
    let index = profile.path_index();
    let visible = profile.query_visible_paths(&value);
    let computed = [
        active_core::secret::PathSegment::Key("services".into()),
        active_core::secret::PathSegment::Key("web".into()),
    ];
    assert!(
        visible
            .iter()
            .any(|row| row.segments() == computed.as_slice()),
        "0122 computed row must be query-visible"
    );
    assert!(
        index.lookup("services.web").is_none(),
        "0122 computed row must have no index entry"
    );
    assert!(
        index.lookup("services.added").is_some(),
        "0122 needs an index-admitted sibling"
    );
    let array = [
        active_core::secret::PathSegment::Key("services".into()),
        active_core::secret::PathSegment::Key("arr".into()),
    ];
    assert!(
        visible.iter().any(|row| row.segments() == array.as_slice()),
        "0122 array row must be query-visible"
    );
    assert!(
        index
            .iter()
            .any(|(path, _)| !visible.iter().any(|row| row.path() == path)),
        "0122 needs a non-visible entry"
    );
}

#[test]
fn query_bundle_validation_refuses_invalid() {
    let valid_request = b"{\"budget_profile\":null,\"format\":\"json\",\"limit\":null,\"materialise\":null,\"max_nodes\":null,\"profile\":null,\"query\":\"a\",\"query_work_limit\":null,\"views\":null}\n";
    let valid_expected =
        b"{\"exit\":0,\"report\":{},\"stderr_codes\":[],\"stderr_receipt\":null}\n";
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
}
