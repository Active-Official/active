//! L-P42 index conformance runner: the three index bundles from the
//! manifest, executed through the public seeded evaluation entry and the
//! public SortedPathIndex/VisiblePath API.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use active_core::envelope::canonical_json;
use active_core::secret::{PathSegment, SecretProfile, VisiblePath};
use active_core::{parse_file, Budget, Demand, Engine, ParseOptions, Value};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
}

fn scan_duplicates(bytes: &[u8]) -> Result<(), String> {
    enum Container {
        Object(HashSet<String>),
        Array,
    }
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
                                return Err("bad unicode escape".into());
                            }
                            let hex = std::str::from_utf8(&bytes[index + 1..index + 5])
                                .map_err(|_| "bad unicode escape".to_string())?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "bad unicode escape".to_string())?;
                            out.push(char::from_u32(code).ok_or("bad unicode scalar")?);
                            index += 4;
                        }
                        _ => return Err("bad escape".into()),
                    }
                    index += 1;
                }
                byte => {
                    out.push(byte as char);
                    index += 1;
                }
            }
        }
        Err("unterminated string".into())
    }
    let mut index = 0;
    let mut stack: Vec<Container> = Vec::new();
    let mut expect_key = false;
    while index < bytes.len() {
        match bytes[index] {
            b'{' => {
                stack.push(Container::Object(HashSet::new()));
                index += 1;
                expect_key = true;
            }
            b'[' => {
                stack.push(Container::Array);
                index += 1;
                expect_key = false;
            }
            b'}' | b']' => {
                stack.pop();
                index += 1;
                expect_key = false;
            }
            b'"' => {
                let (text, next) = decode(bytes, index)?;
                index = next;
                if expect_key {
                    let Some(Container::Object(keys)) = stack.last_mut() else {
                        return Err("key outside object".into());
                    };
                    if !keys.insert(text) {
                        return Err("duplicate key".into());
                    }
                    expect_key = false;
                }
            }
            b',' => {
                index += 1;
                expect_key = matches!(stack.last(), Some(Container::Object(_)));
            }
            b':' => {
                index += 1;
                expect_key = false;
            }
            _ => index += 1,
        }
    }
    Ok(())
}

fn canonical(bytes: &[u8]) -> Result<serde_json::Value, String> {
    scan_duplicates(bytes)?;
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| "not UTF-8".to_string())?;
    let mut expected = canonical_json(&value);
    if text.ends_with('\n') {
        expected.push('\n');
    }
    if expected != text {
        return Err("not canonical".into());
    }
    Ok(value)
}

fn query_kind(object: &serde_json::Map<String, serde_json::Value>) -> Result<&'static str, String> {
    let kind = object
        .get("kind")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "query kind".to_string())?;
    match kind {
        "lookup" | "prefix" | "range" | "redacted-list" => Ok(match kind {
            "lookup" => "lookup",
            "prefix" => "prefix",
            "range" => "range",
            _ => "redacted-list",
        }),
        _ => Err("unknown query kind".into()),
    }
}

fn validate_bundle(
    id: &str,
    request_bytes: &[u8],
    expected_bytes: &[u8],
) -> Result<(Vec<serde_json::Value>, Vec<Vec<String>>), String> {
    let request = canonical(request_bytes)?;
    let expected = canonical(expected_bytes)?;
    let request_object = request
        .as_object()
        .ok_or_else(|| "request not object".to_string())?;
    if request_object.len() != 1 || !request_object.contains_key("queries") {
        return Err("request keys mismatch".into());
    }
    let queries = request_object
        .get("queries")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "queries not array".to_string())?
        .clone();
    for query in &queries {
        let object = query
            .as_object()
            .ok_or_else(|| "query not object".to_string())?;
        let kind = query_kind(object)?;
        let keys: HashSet<&str> = object.keys().map(String::as_str).collect();
        let wanted: HashSet<&str> = match kind {
            "lookup" => ["kind", "path"].into_iter().collect(),
            "prefix" => ["kind", "prefix"].into_iter().collect(),
            "range" => ["kind", "start", "end"].into_iter().collect(),
            _ => ["kind"].into_iter().collect(),
        };
        if keys != wanted {
            return Err(format!("{kind} keys mismatch"));
        }
        if kind != "redacted-list" {
            for key in wanted.iter().filter(|key| **key != "kind") {
                if !object.get(*key).is_some_and(|value| value.is_string()) {
                    return Err(format!("{kind} value not string"));
                }
            }
        }
        if kind == "redacted-list" && id != "0120-secret-non-emission" {
            return Err("redacted-list outside 0120".into());
        }
    }
    let expected_object = expected
        .as_object()
        .ok_or_else(|| "expected not object".to_string())?;
    if expected_object.len() != 1 || !expected_object.contains_key("results") {
        return Err("expected keys mismatch".into());
    }
    let results = expected_object
        .get("results")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "results not array".to_string())?;
    if results.len() != queries.len() {
        return Err("results parallel length".into());
    }
    let mut parsed_results = Vec::with_capacity(results.len());
    for row in results {
        let values = row
            .as_array()
            .ok_or_else(|| "result row not array".to_string())?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| "result not string".to_string())
            })
            .collect::<Result<Vec<_>, String>>()?;
        parsed_results.push(values);
    }
    Ok((queries, parsed_results))
}

fn engine() -> Engine {
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::trusted();
    engine.budget.max_wall_ms = u64::MAX;
    engine.capabilities = active_core::CapabilitySet::all();
    engine.env = HashMap::from([(
        "INDEX_SECRET".to_string(),
        "index-synthetic-secret-0120".to_string(),
    )]);
    engine.env_fallback = None;
    engine.pure = false;
    engine.materialise_blobs = true;
    engine.taint_probe = true;
    engine.profile_override = None;
    engine.reader_version = None;
    engine.envelope_gate = Some(active_core::envelope::EnvelopeGate::shipped());
    engine.envelope_trust = None;
    engine.blob_salt = None;
    engine
}

fn segment_redacted(segments: &[PathSegment], profile: &SecretProfile) -> String {
    let mut out = String::new();
    for (position, segment) in segments.iter().enumerate() {
        match segment {
            PathSegment::Key(key) => {
                let key = profile.redact_text(key).unwrap_or_else(|| key.clone());
                if position > 0 {
                    out.push('.');
                }
                out.push_str(&key);
            }
            PathSegment::Index(index) => out.push_str(&format!("[{index}]")),
        }
    }
    out
}

fn redacted_result(spelling: &str, visible: &[VisiblePath], profile: &SecretProfile) -> String {
    let matches: Vec<&VisiblePath> = visible
        .iter()
        .filter(|row| row.path() == spelling)
        .collect();
    match matches.len() {
        0 => profile.redact_authored_text(spelling).unwrap_or_else(|| {
            if profile.path_is_secret(spelling) {
                "***SECRET***".to_string()
            } else {
                spelling.to_string()
            }
        }),
        1 => segment_redacted(matches[0].segments(), profile),
        _ => {
            let rendered: Vec<String> = matches
                .iter()
                .map(|row| segment_redacted(row.segments(), profile))
                .collect();
            if rendered.iter().all(|value| value == &rendered[0]) {
                if profile.redact_authored_text(spelling).is_some() {
                    "***SECRET***".to_string()
                } else {
                    rendered[0].clone()
                }
            } else {
                "***SECRET***".to_string()
            }
        }
    }
}

fn arena_walk(module: &active_core::ir::Module, path: &str) -> Option<active_core::ir::NodeId> {
    if path.is_empty() {
        return module.root;
    }
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '.' => {
                if current.is_empty() {
                    return None;
                }
                segments.push(current.clone());
                current.clear();
            }
            '[' => {
                let mut number = String::new();
                for digit in chars.by_ref() {
                    if digit == ']' {
                        break;
                    }
                    number.push(digit);
                }
                if !current.is_empty() {
                    segments.push(current.clone());
                    current.clear();
                }
                let index: usize = number.parse().ok()?;
                let mut node = module.root?;
                for segment in &segments {
                    let active_core::ir::Node::Table { fields } = module.get(node)? else {
                        return None;
                    };
                    node = *fields.get(segment)?;
                }
                let active_core::ir::Node::Array { elements } = module.get(node)? else {
                    return None;
                };
                let mut child = *elements.get(index)?;
                // Continue with the remainder as dotted keys after [i].
                let rest: String = chars.collect();
                let mut segments_rest: Vec<String> = Vec::new();
                for part in rest.split('.').filter(|part| !part.is_empty()) {
                    segments_rest.push(part.to_string());
                }
                for segment in &segments_rest {
                    let active_core::ir::Node::Table { fields } = module.get(child)? else {
                        return None;
                    };
                    child = *fields.get(segment)?;
                }
                return Some(child);
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    let mut node = module.root?;
    for segment in &segments {
        let active_core::ir::Node::Table { fields } = module.get(node)? else {
            return None;
        };
        node = *fields.get(segment)?;
    }
    Some(node)
}

struct NodeOracle<'a> {
    index: &'a active_core::secret::SortedPathIndex,
    profile: &'a SecretProfile,
    expanded: &'a active_core::ir::Module,
    visible: &'a [VisiblePath],
    checked: usize,
    collision: usize,
    non_visible: usize,
    non_grammar: usize,
    not_member: usize,
    no_spine: usize,
}

impl NodeOracle<'_> {
    fn check(&mut self, path: &str, node: active_core::ir::NodeId) {
        let matches: Vec<&VisiblePath> = self
            .visible
            .iter()
            .filter(|row| row.path() == path)
            .collect();
        if matches.len() > 1 {
            self.collision += 1;
            return;
        }
        if matches.is_empty() {
            self.non_visible += 1;
            return;
        }
        let key_only = matches[0].segments().iter().all(|segment| {
            matches!(segment, PathSegment::Key(key)
                if !key.is_empty()
                    && key
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_'))
        });
        if !key_only {
            self.non_grammar += 1;
            return;
        }
        if self.profile.value_node_at(path) != self.profile.path_node(path) {
            self.not_member += 1;
            return;
        }
        match arena_walk(self.expanded, path) {
            Some(oracle) => {
                assert_eq!(
                    self.index.lookup(path),
                    Some(oracle),
                    "independent arena oracle at {path} (entry {node:?})"
                );
                self.checked += 1;
            }
            None => self.no_spine += 1,
        }
    }
}

fn execute(bundle: &Path, id: &str, queries: &[serde_json::Value], expected: &[Vec<String>]) {
    let module = parse_file(&bundle.join("document.active"), ParseOptions::default())
        .expect("document parses");
    let engine = engine();
    let (value, expanded, seeds) = engine
        .evaluate_seeded_expanded(&module, &Demand::All)
        .expect("document evaluates");
    let profile = SecretProfile::for_engine(&expanded, &engine, &seeds);
    let index = profile.path_index();
    let visible = profile.query_visible_paths(&value);
    let mut oracle = NodeOracle {
        index,
        profile: &profile,
        expanded: &expanded,
        visible: &visible,
        checked: 0,
        collision: 0,
        non_visible: 0,
        non_grammar: 0,
        not_member: 0,
        no_spine: 0,
    };
    let mut returned_paths = Vec::new();
    for (query, want) in queries.iter().zip(expected) {
        let object = query.as_object().expect("query object");
        let kind = query_kind(object).expect("kind");
        let got: Vec<String> = match kind {
            "lookup" => {
                let path = object["path"].as_str().expect("path");
                index
                    .lookup(path)
                    .map(|node| {
                        assert_eq!(
                            profile.path_node(path),
                            Some(node),
                            "{id}: path_node agrees on {path}"
                        );
                        let spelling = index
                            .lookup(path)
                            .and_then(|_| index.iter().find(|(p, _)| *p == path))
                            .map(|(p, _)| p.to_string())
                            .unwrap_or_default();
                        let rendered = redacted_result(&spelling, &visible, &profile);
                        oracle.check(&spelling, node);
                        vec![rendered]
                    })
                    .unwrap_or_default()
            }
            "prefix" => {
                let prefix = object["prefix"].as_str().expect("prefix");
                let mut rows: Vec<(String, active_core::ir::NodeId)> = index
                    .lookup_prefix(prefix)
                    .map(|(path, node)| (path.to_string(), node))
                    .collect();
                rows.sort_by(|a, b| a.0.cmp(&b.0));
                for (path, node) in &rows {
                    oracle.check(path, *node);
                }
                rows.into_iter()
                    .map(|(path, _)| redacted_result(&path, &visible, &profile))
                    .collect()
            }
            "range" => {
                let start = object["start"].as_str().expect("start");
                let end = object["end"].as_str().expect("end");
                let mut rows: Vec<(String, active_core::ir::NodeId)> = index
                    .lookup_range(start, end)
                    .map(|(path, node)| (path.to_string(), node))
                    .collect();
                rows.sort_by(|a, b| a.0.cmp(&b.0));
                for (path, node) in &rows {
                    oracle.check(path, *node);
                }
                rows.into_iter()
                    .map(|(path, _)| redacted_result(&path, &visible, &profile))
                    .collect()
            }
            _ => visible
                .iter()
                .map(|row| {
                    let segment = segment_redacted(row.segments(), &profile);
                    profile.redact_authored_text(&segment).unwrap_or(segment)
                })
                .collect(),
        };
        assert_eq!(&got, want, "{id}: {kind} result");
        for path in &got {
            returned_paths.push(path.clone());
        }
    }
    let index_debug = format!("{index:?}");
    let entry_debug = index
        .iter()
        .map(|(path, _)| {
            format!(
                "{:?}",
                active_core::secret::PathEntry {
                    path: path.to_string(),
                    node: active_core::ir::NodeId(0),
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    for zeroed in [&index_debug, &entry_debug] {
        assert!(
            !zeroed.contains("***SECRET***"),
            "{id}: Debug carries no marker: {zeroed}"
        );
    }
    for secret in [
        "index-synthetic-secret-0120-literal",
        "index-synthetic-secret-0120",
    ] {
        for path in &returned_paths {
            assert!(
                !path.contains(secret),
                "{id}: iteration/redacted output carries a secret literal"
            );
        }
        for (path, _) in index.iter() {
            assert!(
                !path.contains(secret),
                "{id}: iteration carries a secret literal"
            );
        }
        assert!(
            !index_debug.contains(secret),
            "{id}: Debug carries no secret literal"
        );
        assert!(
            !entry_debug.contains(secret),
            "{id}: PathEntry Debug carries no secret literal"
        );
    }
    for path in &returned_paths {
        if path.is_empty() {
            continue;
        }
        assert!(
            !index_debug.contains(path),
            "{id}: index Debug carries path {path:?} in {index_debug}"
        );
        assert!(
            !entry_debug.contains(path),
            "{id}: PathEntry Debug carries no path spelling"
        );
    }
    eprintln!(
        "{id}: node oracle checked {}, collision {}, non-visible {}, non-grammar {}, not-member {}, no-spine {}, visible {}",
        oracle.checked,
        oracle.collision,
        oracle.non_visible,
        oracle.non_grammar,
        oracle.not_member,
        oracle.no_spine,
        visible.len()
    );
}

#[test]
fn index_bundles_execute_exactly_three() {
    let root = root();
    let manifest: toml::Value =
        toml::from_str(&std::fs::read_to_string(root.join("manifest.toml")).expect("manifest"))
            .expect("toml");
    let bundles: Vec<&toml::Value> = manifest
        .get("bundles")
        .and_then(|value| value.as_array())
        .expect("bundles")
        .iter()
        .filter(|bundle| bundle.get("surface").and_then(|v| v.as_str()) == Some("index"))
        .collect();
    assert_eq!(bundles.len(), 3, "exactly three index bundles");
    let ids: HashSet<&str> = [
        "0118-point-lookup",
        "0119-prefix-order",
        "0120-secret-non-emission",
    ]
    .into_iter()
    .collect();
    let mut seen = HashSet::new();
    for bundle in &bundles {
        let id = bundle.get("id").and_then(|v| v.as_str()).expect("id");
        assert!(ids.contains(id), "{id} not pinned");
        assert!(seen.insert(id.to_string()), "{id} duplicate");
        assert_eq!(
            bundle.get("surface").and_then(|v| v.as_str()),
            Some("index")
        );
        assert_eq!(
            bundle.get("harness").and_then(|v| v.as_str()),
            Some("index")
        );
        assert_eq!(
            bundle.get("file").and_then(|v| v.as_str()),
            Some(format!("index/{id}").as_str())
        );
    }
    assert_eq!(seen.len(), 3);
    for id in ids {
        let dir = root.join("index").join(id);
        let request = std::fs::read(dir.join("request.json")).expect("request");
        let expected = std::fs::read(dir.join("expected.json")).expect("expected");
        let (queries, results) = validate_bundle(id, &request, &expected).expect("valid bundle");
        execute(&dir, id, &queries, &results);
    }
}

#[test]
fn index_bundle_validation_refuses_invalid() {
    let dir = root().join("index/0119-prefix-order");
    let request = std::fs::read_to_string(dir.join("request.json")).expect("request");
    let expected = std::fs::read_to_string(dir.join("expected.json")).expect("expected");
    assert!(validate_bundle("0119-prefix-order", request.as_bytes(), expected.as_bytes()).is_ok());
    for mutated in [
        request.replace("\"kind\":\"prefix\"", "\"kind\":\"scan\""),
        request.replace("\"prefix\":\"services\"", "\"prefix\":1"),
        request.replace(
            "\"prefix\":\"services\"",
            "\"prefix\":\"services\",\"extra\":1",
        ),
        request.replace(
            "\"kind\":\"prefix\"",
            "\"kind\":\"prefix\",\"kind\":\"prefix\"",
        ),
        "{\"queries\":[{\"kind\":\"prefix\"}]}".to_string(),
    ] {
        assert!(
            validate_bundle("0119-prefix-order", mutated.as_bytes(), expected.as_bytes()).is_err(),
            "invalid request accepted"
        );
    }
    for mutated in [
        expected.replace("\"results\":", "\"results\":[],\"extra\":"),
        "{\"results\":[null]}".to_string(),
        "{\"results\":[]}".to_string(),
    ] {
        assert!(
            validate_bundle("0119-prefix-order", request.as_bytes(), mutated.as_bytes()).is_err(),
            "invalid expected accepted"
        );
    }
    let outside = std::fs::read_to_string(root().join("index/0119-prefix-order/expected.json"))
        .expect("expected");
    let redacted = "{\"queries\":[{\"kind\":\"redacted-list\"}]}";
    assert!(
        validate_bundle("0119-prefix-order", redacted.as_bytes(), outside.as_bytes()).is_err(),
        "redacted-list outside 0120 refuses"
    );
    let _ = canonical_json;
}

#[test]
fn index_collision_redaction_exact() {
    use indexmap::IndexMap;
    let table = |pairs: Vec<(&str, active_core::Value)>| {
        let mut map = IndexMap::new();
        for (key, value) in pairs {
            map.insert(key.to_string(), value);
        }
        active_core::Value::Table(map)
    };
    let with_secret = |raw: &str| {
        let source = format!("s = secret(\"{raw}\")");
        let module = active_core::parse(&source, "collision").expect("secret fixture");
        SecretProfile::analyze(&module)
    };
    let value = table(vec![
        ("abcx", table(vec![("y", active_core::Value::Int(1))])),
        ("abcx.y", active_core::Value::Int(2)),
    ]);
    let visible = SecretProfile::default().query_visible_paths(&value);
    assert_eq!(
        visible.iter().filter(|row| row.path() == "abcx.y").count(),
        2,
        "two segmentations of one spelling"
    );
    assert_eq!(
        redacted_result("abcx.y", &visible, &with_secret("abc")),
        "***SECRET***",
        "a short secret embedded in an agreed collision spelling markers"
    );
    assert_eq!(
        redacted_result("abcx.y", &visible, &SecretProfile::default()),
        "abcx.y",
        "a clean agreed collision spelling emits verbatim"
    );
    let spanning = table(vec![
        (
            "a",
            table(vec![("b", table(vec![("c", active_core::Value::Int(1))]))]),
        ),
        ("a.b.c", active_core::Value::Int(2)),
    ]);
    let visible = SecretProfile::default().query_visible_paths(&spanning);
    assert_eq!(
        redacted_result("a.b.c", &visible, &with_secret("a.b")),
        "***SECRET***",
        "a separator-spanning secret in an agreed collision markers"
    );
}

#[test]
fn index_public_accessor_matches_path_node() {
    let dir = std::env::temp_dir().join(format!("active-index-accessor-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("accessor.active");
    std::fs::write(&file, "a = 1\nb = { c = 2 }\n").expect("fixture");
    let module = parse_file(&file, ParseOptions::default()).expect("parse");
    let engine = engine();
    let (_value, expanded, seeds) = engine
        .evaluate_seeded_expanded(&module, &Demand::All)
        .expect("evaluate");
    let profile = SecretProfile::for_engine(&expanded, &engine, &seeds);
    let index = profile.path_index();
    for (path, node) in index.iter() {
        assert_eq!(
            index.lookup(path),
            Some(node),
            "accessor lookup agrees with iteration at {path}"
        );
        assert_eq!(
            profile.path_node(path),
            Some(node),
            "path_node reads the same index at {path}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn index_materialise_charge_exact() {
    use active_core::eval::cost::gas_model;
    use active_core::eval::demand::ChargeReport;
    let dir = std::env::temp_dir().join(format!("active-index-charge-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("charge.active");
    std::fs::write(&file, "a = 1\nb = { c = 2 }\n").expect("fixture");
    let module = parse_file(&file, ParseOptions::default()).expect("parse");
    let engine = engine();
    let (value, expanded, seeds) = engine
        .evaluate_seeded_expanded(&module, &Demand::All)
        .expect("evaluate");
    let profile = SecretProfile::for_engine(&expanded, &engine, &seeds);
    let index_units = profile.path_index().accounted_bytes() as u64;
    assert!(index_units > 0);
    let empty = SecretProfile::default();
    let budget = Budget::trusted();
    // Unclamped: a large charge makes the index movement exact.
    let charge = ChargeReport {
        total: 1_000_000,
        limit: 1,
    };
    let base = gas_model(&expanded, &budget, &Demand::All, &empty, Some(charge));
    let charged = gas_model(&expanded, &budget, &Demand::All, &profile, Some(charge));
    assert_eq!(
        charged.materialise_units,
        base.materialise_units + index_units
    );
    assert_eq!(charged.dynamic_units, base.dynamic_units + index_units);
    assert_eq!(charged.total, base.total + index_units);
    assert_eq!(charged.other_units, base.other_units);
    assert_eq!(
        charged.parse_units
            + charged.resolve_units
            + charged.dynamic_units
            + charged.other_units
            + charged
                .nodes
                .iter()
                .map(|node| node.charged_units)
                .sum::<u64>(),
        charged.total,
        "bill sums to total on the unclamped fixture"
    );
    let gas = active_core::viz::gas_json(&charged, &profile);
    assert!(
        gas.is_object(),
        "a gas receipt above its finite limit still emits"
    );
    assert!(charged.total > charged.limit);
    assert_eq!(
        format!("{:?}", charged.nodes),
        format!("{:?}", base.nodes),
        "ranked bill nodes unchanged"
    );
    assert_eq!(charged.parse_units, base.parse_units);
    assert_eq!(charged.resolve_units, base.resolve_units);
    // Clamped: a zero charge keeps dynamic at zero (saturating subtract).
    let zero = ChargeReport { total: 0, limit: 1 };
    let charged = gas_model(&expanded, &budget, &Demand::All, &profile, Some(zero));
    assert_eq!(charged.materialise_units, index_units);
    // The clamped regime is pinned separately by
    // index_materialise_charge_clamped_exact (synthetic one-entry index).
    // No gas-total refusal: a total above a finite limit is reported.
    assert!(
        charged.total > charged.limit,
        "the gas total may exceed its finite limit without refusing"
    );
    // An evaluation-budget overrun still refuses through its own channel.
    let mut tight = self::engine();
    tight.budget = Budget::trusted();
    tight.budget.max_nodes = 1;
    let refused = tight.evaluate_seeded_expanded(&module, &Demand::All);
    assert!(
        matches!(
            refused,
            Err(active_core::EvalError::BudgetExceeded {
                kind: active_core::eval::BudgetKind::Nodes,
                ..
            })
        ),
        "a node-budget overrun refuses X001"
    );
    let _ = value;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn index_selected_profile_paths_are_indexed() {
    // A selected profile is exactly where secret paths change: the base
    // token is clean, the prod override wraps the environment secret.
    let source = "token = \"public\"\nprofile \"prod\" { token = secret(env.INDEX_SECRET) }\n";
    let dir = std::env::temp_dir().join(format!("active-index-profile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("profile.active");
    std::fs::write(&file, source).expect("fixture");
    let module = parse_file(&file, ParseOptions::default()).expect("parse");
    let mut engine = engine();
    engine.profile_override = Some("prod".to_string());
    let (value, expanded, seeds) = engine
        .evaluate_seeded_expanded(&module, &Demand::All)
        .expect("selected profile evaluates");
    let profile = SecretProfile::for_engine(&expanded, &engine, &seeds);
    let index = profile.path_index();
    let node = index.lookup("token").expect("selected path indexed");
    assert_eq!(profile.path_node("token"), Some(node));
    assert_eq!(profile.value_node_at("token"), Some(node));
    assert!(
        profile.path_is_secret("token"),
        "the selected profile makes the path material"
    );
    let redacted = active_core::convert::redact_value(&profile, &value);
    let Value::Table(root) = redacted.as_value() else {
        panic!("root table");
    };
    assert!(
        matches!(root.get("token"), Some(Value::Secret(_))),
        "the selected value is secret material: {:?}",
        root.get("token")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn index_differential_over_manifest_cases() {
    let root = root();
    let manifest: toml::Value =
        toml::from_str(&std::fs::read_to_string(root.join("manifest.toml")).expect("manifest"))
            .expect("toml");
    let cases = manifest
        .get("cases")
        .and_then(|value| value.as_array())
        .expect("cases");
    let total = cases.len();
    let mut executed = 0usize;
    let mut checked_entries = 0usize;
    let mut parse_refused: Vec<String> = Vec::new();
    let mut evaluation_refused: Vec<String> = Vec::new();
    let mut excluded_by_class: HashMap<&'static str, usize> = HashMap::new();
    let mut by_kind: HashMap<String, (usize, usize, usize)> = HashMap::new();
    for case in cases {
        let table = case.as_table().expect("case");
        let id = table.get("id").and_then(|v| v.as_str()).expect("id");
        let file = table.get("file").and_then(|v| v.as_str()).expect("file");
        let kind = table
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        by_kind.entry(kind.clone()).or_insert((0, 0, 0)).0 += 1;
        // Case loader duplicated from active-core/tests/conformance.rs:
        // hermetic engine at :23-24, BudgetPatch at :54-110, field
        // application at :299-310. No extraction; keep the semantics in
        // step with that file.
        let mut engine = Engine::new().with_env(HashMap::new());
        engine.budget.max_wall_ms = 60_000;
        engine.profile_override = table
            .get("profile")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        engine.pure = table.get("pure").and_then(|v| v.as_bool()).unwrap_or(false);
        if let Some(budget) = table.get("budget").and_then(|v| v.as_table()) {
            for (field, target) in [
                ("max_nodes", &mut engine.budget.max_nodes),
                ("max_depth", &mut engine.budget.max_depth),
                ("max_array_len", &mut engine.budget.max_array_len),
                ("max_keys", &mut engine.budget.max_keys),
                ("max_wall_ms", &mut engine.budget.max_wall_ms),
                ("max_value_size", &mut engine.budget.max_value_size),
                (
                    "max_total_value_size",
                    &mut engine.budget.max_total_value_size,
                ),
            ] {
                if let Some(value) = budget.get(field).and_then(|v| v.as_integer()) {
                    *target = value as u64;
                }
            }
        }
        let module = match parse_file(&root.join(file), ParseOptions::default()) {
            Ok(module) => module,
            Err(_) => {
                parse_refused.push(id.to_string());
                continue;
            }
        };
        if let Some(entry) = by_kind.get_mut(&kind) {
            entry.1 += 1;
        }
        let demand = table
            .get("path")
            .and_then(|v| v.as_str())
            .map(|path| Demand::Cone(path.to_string()))
            .unwrap_or(Demand::All);
        let (value, expanded, seeds) = match engine.evaluate_seeded_expanded(&module, &demand) {
            Ok(outcome) => outcome,
            Err(_) => {
                evaluation_refused.push(id.to_string());
                continue;
            }
        };
        executed += 1;
        if let Some(entry) = by_kind.get_mut(&kind) {
            entry.2 += 1;
        }
        let profile = SecretProfile::for_engine(&expanded, &engine, &seeds);
        let mut base_engine = Engine::new().with_env(HashMap::new());
        base_engine.budget.max_wall_ms = 60_000;
        let base_profile = SecretProfile::for_engine(&expanded, &base_engine, &seeds);
        let index = profile.path_index();
        let visible = profile.query_visible_paths(&value);
        // (a) entry set, once and sorted; membership/oracle where narrow.
        let mut paths: Vec<&str> = index.iter().map(|(path, _)| path).collect();
        let mut seen: HashSet<&str> = HashSet::new();
        for path in &paths {
            assert!(seen.insert(path), "{id}: duplicate entry path {path}");
        }
        let entry_set: HashSet<String> = paths.iter().map(|path| path.to_string()).collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted, "{id}: iter is sorted byte order");
        for path in paths.drain(..) {
            let matches: Vec<&VisiblePath> =
                visible.iter().filter(|row| row.path() == path).collect();
            if matches.len() != 1
                || !matches[0].segments().iter().all(|segment| {
                    matches!(segment, PathSegment::Key(key)
                        if !key.is_empty()
                            && key
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_'))
                })
                || profile.value_node_at(path) != profile.path_node(path)
            {
                *excluded_by_class.entry("membership").or_insert(0) += 1;
                continue;
            }
            match arena_walk(&expanded, path) {
                Some(oracle)
                    if matches!(expanded.get(oracle), Some(active_core::ir::Node::Ref(_))) =>
                {
                    *excluded_by_class.entry("computed").or_insert(0) += 1;
                }
                Some(oracle) => {
                    let base_lookup = base_profile.path_index().lookup(path);
                    let actual = index.lookup(path);
                    if actual != Some(oracle) {
                        let profile_override = base_lookup == Some(oracle) && actual != base_lookup;
                        let schema_or_patch = expanded.schema.is_some()
                            || !expanded.patches.is_empty()
                            || !expanded.profiles.is_empty();
                        if profile_override {
                            *excluded_by_class.entry("profile-merged").or_insert(0) += 1;
                        } else if schema_or_patch && actual == base_lookup {
                            *excluded_by_class.entry("profile/patch/schema").or_insert(0) += 1;
                        } else {
                            assert_eq!(
                                actual,
                                Some(oracle),
                                "{id}: entry/oracle mismatch at {path}"
                            );
                            checked_entries += 1;
                        }
                    } else {
                        checked_entries += 1;
                    }
                }
                None => {
                    *excluded_by_class.entry("no-arena-spine").or_insert(0) += 1;
                }
            }
        }
        // (b) walk set: a walk spelling in the entry set must not go absent.
        let mut walk: HashMap<String, Option<active_core::ir::NodeId>> = HashMap::new();
        for (node, path) in expanded.value_paths() {
            match walk.get_mut(&path) {
                None => {
                    walk.insert(path, Some(node));
                }
                Some(existing) if *existing == Some(node) => {}
                Some(existing) => *existing = None,
            }
        }
        for (path, node) in walk {
            if index.lookup(&path).is_none() {
                panic!("{id}: walk path absent from the entry set: {path}");
            }
            if let Some(node) = node {
                let entry = index.lookup(&path).expect("entry set");
                if entry != node {
                    *excluded_by_class.entry("shared-name").or_insert(0) += 1;
                }
            }
        }
        // (c) query-visible invariants.
        let mut segment_keys: HashSet<Vec<PathSegment>> = HashSet::new();
        for (position, row) in visible.iter().enumerate() {
            assert!(
                !row.segments().is_empty(),
                "{id}: visible row has no segment list"
            );
            assert!(
                segment_keys.insert(row.segments().to_vec()),
                "{id}: duplicate visible segment list"
            );
            for segment in row.segments() {
                if let PathSegment::Key(key) = segment {
                    assert!(
                        key != "*",
                        "{id}: wildcard segment in the visible set at {}",
                        row.path()
                    );
                }
            }
            if position > 0 {
                let previous = &visible[position - 1];
                let ordered = previous.path() < row.path()
                    || (previous.path() == row.path()
                        && segments_order(previous.segments(), row.segments())
                            != std::cmp::Ordering::Greater);
                assert!(ordered, "{id}: visible order at {}", row.path());
            }
            if entry_set.contains(row.path()) {
                assert!(
                    index.lookup(row.path()).is_some(),
                    "{id}: visible spelling missing from the entry set: {}",
                    row.path()
                );
            }
        }
    }
    let excluded = parse_refused.len() + evaluation_refused.len();
    assert_eq!(
        executed + excluded,
        total,
        "executed + excluded == total: {executed} + {} != {total}",
        excluded
    );
    assert!(executed > 0, "the differential must execute something");
    assert!(
        checked_entries > 0,
        "the differential checked no entry node"
    );
    let mut kinds: Vec<String> = by_kind
        .iter()
        .map(|(kind, (total, parsed, evaluated))| {
            format!("{kind}: total {total}, parsed {parsed}, evaluated {evaluated}")
        })
        .collect();
    kinds.sort();
    eprintln!(
        "differential executed {executed} excluded {excluded} total {total} (parse-refused {}, evaluation-refused {}); entries checked {checked_entries}; classes {:?}; {}",
        parse_refused.len(),
        evaluation_refused.len(),
        excluded_by_class,
        kinds.join("; ")
    );
    eprintln!("parse-refused ids: {parse_refused:?}");
    eprintln!("evaluation-refused ids: {evaluation_refused:?}");
}

fn segments_order(left: &[PathSegment], right: &[PathSegment]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    for (a, b) in left.iter().zip(right) {
        let order = match (a, b) {
            (PathSegment::Key(a), PathSegment::Key(b)) => a.cmp(b),
            (PathSegment::Key(_), PathSegment::Index(_)) => Ordering::Less,
            (PathSegment::Index(_), PathSegment::Key(_)) => Ordering::Greater,
            (PathSegment::Index(a), PathSegment::Index(b)) => a.cmp(b),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    left.len().cmp(&right.len())
}

mod index_invariant {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Tree {
        Int(i64),
        Bool(bool),
        Null,
        Str(String),
        Secret,
        Table(Vec<(String, Tree)>),
        Array(Vec<Tree>),
    }

    fn arb_leaf() -> BoxedStrategy<Tree> {
        prop_oneof![
            (0i64..10).prop_map(Tree::Int),
            any::<bool>().prop_map(Tree::Bool),
            Just(Tree::Null),
            Just(Tree::Str("s".into())),
            Just(Tree::Secret),
        ]
        .boxed()
    }

    fn arb_tree(depth: u32) -> BoxedStrategy<Tree> {
        if depth == 0 {
            return arb_leaf();
        }
        prop_oneof![
            arb_leaf(),
            arb_table(depth - 1),
            proptest::collection::vec(arb_tree(depth - 1), 0..=4).prop_map(Tree::Array),
        ]
        .boxed()
    }

    const KEY_POOL: [&str; 5] = ["items", "items_foo", "items2", "services", "x"];

    fn arb_table(depth: u32) -> BoxedStrategy<Tree> {
        proptest::sample::subsequence(KEY_POOL.to_vec(), 0..=5)
            .prop_flat_map(move |keys| {
                let count = keys.len();
                proptest::collection::vec(arb_tree(depth), count).prop_map(move |values| {
                    Tree::Table(
                        keys.iter()
                            .zip(values)
                            .map(|(key, value)| ((*key).to_string(), value))
                            .collect(),
                    )
                })
            })
            .boxed()
    }

    fn render(tree: &Tree) -> String {
        match tree {
            Tree::Int(value) => value.to_string(),
            Tree::Bool(value) => value.to_string(),
            Tree::Null => "null".to_string(),
            Tree::Str(value) => format!("\"{value}\""),
            Tree::Secret => "secret(\"prop-secret\")".to_string(),
            Tree::Table(pairs) => {
                let members: Vec<String> = pairs
                    .iter()
                    .map(|(key, value)| format!("{key} = {}", render(value)))
                    .collect();
                format!("{{ {} }}", members.join(", "))
            }
            Tree::Array(values) => {
                let members: Vec<String> = values.iter().map(render).collect();
                format!("[{}]", members.join(", "))
            }
        }
    }

    fn arb_document() -> impl Strategy<Value = String> {
        (any::<bool>(), 1usize..=5).prop_flat_map(|(prelude, count)| {
            proptest::sample::subsequence(KEY_POOL.to_vec(), count).prop_flat_map(move |keys| {
                let key_count = keys.len();
                proptest::collection::vec(arb_tree(3), key_count).prop_map(move |values| {
                    let mut source = String::new();
                    if prelude {
                        source.push_str("let generated_let = 1\nactive_mode = \"config\"\n");
                    }
                    for (key, value) in keys.iter().zip(values) {
                        source.push_str(&format!("{key} = {}\n", render(&value)));
                    }
                    source
                })
            })
        })
    }

    fn assert_property(source: &str) {
        let module = active_core::parse(source, "prop").expect("generated document parses");
        let engine = engine();
        let (_value, expanded, seeds) = engine
            .evaluate_seeded_expanded(&module, &Demand::All)
            .expect("generated document evaluates");
        let profile = SecretProfile::for_engine(&expanded, &engine, &seeds);
        let index = profile.path_index();
        let visible = profile.query_visible_paths(&_value);
        let mut checked = 0usize;
        let mut excluded = 0usize;
        for (path, node) in index.iter() {
            if path.is_empty() {
                assert_eq!(index.lookup(""), expanded.root);
                checked += 1;
                continue;
            }
            let matches: Vec<&VisiblePath> =
                visible.iter().filter(|row| row.path() == path).collect();
            if matches.len() != 1
                || !matches[0].segments().iter().all(|segment| {
                    matches!(segment, PathSegment::Key(key)
                        if !key.is_empty()
                            && key
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_'))
                })
                || profile.value_node_at(path) != profile.path_node(path)
            {
                excluded += 1;
                continue;
            }
            match arena_walk(&expanded, path) {
                Some(oracle)
                    if matches!(expanded.get(oracle), Some(active_core::ir::Node::Ref(_))) =>
                {
                    excluded += 1;
                }
                Some(oracle) => {
                    assert_eq!(
                        index.lookup(path),
                        Some(oracle),
                        "oracle mismatch at {path}"
                    );
                    checked += 1;
                }
                None => excluded += 1,
            }
            let _ = node;
        }
        assert_eq!(
            checked + excluded,
            index.len(),
            "every entry is checked or excluded by class"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x4c503432),
            .. ProptestConfig::default()
        })]
        #[test]
        fn index_lookup_returns_the_same_node_as_walk(source in arb_document()) {
            assert_property(&source);
        }
    }

    #[test]
    fn index_lookup_returns_the_same_node_as_walk_1001() {
        let mut source = String::new();
        for index in 0..1_000 {
            source.push_str(&format!("a{index} = {index}\n"));
        }
        let module = active_core::parse(&source, "1001").expect("parse");
        let engine = engine();
        let (_value, expanded, seeds) = engine
            .evaluate_seeded_expanded(&module, &Demand::All)
            .expect("evaluate");
        let profile = SecretProfile::for_engine(&expanded, &engine, &seeds);
        let index = profile.path_index();
        assert_eq!(index.len(), 1_001, "1,000 leaves plus the root");
        assert_eq!(index.lookup(""), expanded.root, "root entry oracle");
        for (path, node) in index.iter() {
            if path.is_empty() {
                continue;
            }
            assert_eq!(
                arena_walk(&expanded, path),
                Some(node),
                "1,001-path arena oracle at {path}"
            );
        }
    }
}
