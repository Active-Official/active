//! L-P22 contracts conformance runner: the five contract cases from the
//! manifest, executed through the public parse/evaluate/validate path with
//! includes resolved relative to each case file.

use std::path::PathBuf;

use active_core::{parse_file, Engine, ParseOptions};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
}

struct Case {
    id: String,
    file: String,
    kind: String,
}

fn load_cases() -> Vec<Case> {
    let text = std::fs::read_to_string(root().join("manifest.toml")).expect("manifest readable");
    let manifest: toml::Value = text.parse().expect("manifest parses");
    manifest
        .get("cases")
        .and_then(|cases| cases.as_array())
        .expect("cases array")
        .iter()
        .filter_map(|case| {
            let table = case.as_table().expect("case table");
            let id = table.get("id")?.as_str()?.to_string();
            if !matches!(
                id.as_str(),
                "0141-contract-opt-in"
                    | "0142-contract-violation"
                    | "0143-contract-projection-extra"
                    | "0144-contract-nested-closed"
                    | "0145-contract-merge-conjoin"
            ) {
                return None;
            }
            Some(Case {
                id,
                file: table.get("file")?.as_str()?.to_string(),
                kind: table.get("kind")?.as_str()?.to_string(),
            })
        })
        .collect()
}

fn expected_json(id: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(root().join("expected").join(format!("{id}.json")))
        .unwrap_or_else(|error| panic!("{id}: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{id}: {error}"))
}

fn expected_codes(id: &str) -> Vec<String> {
    let text = std::fs::read_to_string(root().join("errors").join(format!("{id}.json")))
        .unwrap_or_else(|error| panic!("{id}: {error}"));
    let value: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|error| panic!("{id}: {error}"));
    let mut codes: Vec<String> = value
        .get("codes")
        .and_then(|codes| codes.as_array())
        .expect("codes array")
        .iter()
        .map(|code| code.as_str().expect("code string").to_string())
        .collect();
    codes.sort();
    codes.dedup();
    codes
}

#[test]
fn contracts_cases_execute_exactly_five() {
    let cases = load_cases();
    let ids: Vec<&str> = cases.iter().map(|case| case.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "0141-contract-opt-in",
            "0142-contract-violation",
            "0143-contract-projection-extra",
            "0144-contract-nested-closed",
            "0145-contract-merge-conjoin",
        ],
        "contract vector id set"
    );
    assert_eq!(cases.len(), 5, "exactly five contract cases");
    for case in &cases {
        let path = root().join(&case.file);
        let module = parse_file(&path, ParseOptions::default())
            .unwrap_or_else(|diagnostics| panic!("{}: parse refused {diagnostics:?}", case.id));
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        let (value, diagnostics) = engine
            .evaluate(&module)
            .unwrap_or_else(|error| panic!("{}: evaluate failed {error}", case.id));
        let mut codes: Vec<String> = diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.clone())
            .collect();
        codes.sort();
        codes.dedup();
        let json = active_core::convert::value_to_pretty_json(&value);
        let got: serde_json::Value =
            serde_json::from_str(&json).unwrap_or_else(|error| panic!("{}: {error}", case.id));
        if case.kind == "refused" {
            assert_eq!(codes, expected_codes(&case.id), "{}: codes", case.id);
            assert_eq!(got, expected_json(&case.id), "{}: value", case.id);
        } else {
            assert!(codes.is_empty(), "{}: clean codes {codes:?}", case.id);
            assert_eq!(got, expected_json(&case.id), "{}: value", case.id);
        }
    }
}

use active_core::convert::compat;
use active_core::convert::gen;
use active_core::convert::schema_extract::{extract_schema_form, module_from_schema_form};
use active_core::secret::SecretProfile;
use active_core::{parse, Diagnostic, Node, Value};

fn evaluate(source: &str) -> (Value, Vec<Diagnostic>) {
    let module = parse(source, "contracts")
        .unwrap_or_else(|diagnostics| panic!("parse refused: {diagnostics:?}"));
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    engine
        .evaluate(&module)
        .unwrap_or_else(|error| panic!("evaluate failed: {error}"))
}

fn json_of(value: &Value) -> serde_json::Value {
    serde_json::from_str(&active_core::convert::value_to_pretty_json(value)).expect("json")
}

fn codes(diagnostics: &[Diagnostic]) -> Vec<String> {
    let mut codes: Vec<String> = diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect();
    codes.sort();
    codes.dedup();
    codes
}

fn parse_codes(source: &str) -> Vec<String> {
    let diagnostics = match parse(source, "contracts") {
        Ok(module) => module.diagnostics,
        Err(diagnostics) => diagnostics,
    };
    codes(&diagnostics)
}

fn form(source: &str) -> (Vec<u8>, u32) {
    let module = parse(source, "form")
        .unwrap_or_else(|diagnostics| panic!("parse refused: {diagnostics:?}"));
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("schema form");
    let version = u32::from_le_bytes([bytes[19], bytes[20], bytes[21], bytes[22]]);
    (bytes, version)
}

fn compat_findings(old: &str, new: &str) -> Vec<compat::CompatFinding> {
    let old = parse(old, "old").expect("old parse");
    let new = parse(new, "new").expect("new parse");
    compat::compare(&old, &new).expect("compat")
}

fn finding<'a>(
    findings: &'a [compat::CompatFinding],
    code: &str,
    path: &str,
) -> Option<&'a compat::CompatFinding> {
    findings
        .iter()
        .find(|finding| finding.code == code && finding.path == path)
}

#[test]
fn contract_per_table_migration_path() {
    // A legacy document is untyped; a contract is added one table at a time.
    let legacy = "server = { host = \"h\", tls = true }\nother = { x = 1 }\n";
    let (legacy_value, legacy_codes) = evaluate(legacy);
    assert!(legacy_codes.is_empty(), "{legacy_codes:?}");
    let only_server = "schema = {\n  server = Table { contract = Table { tls = Bool } }\n}\nserver = { host = \"h\", tls = true }\nother = { x = 1 }\n";
    let (server_value, server_codes) = evaluate(only_server);
    assert!(server_codes.is_empty(), "{server_codes:?}");
    assert_eq!(json_of(&server_value), json_of(&legacy_value));
    // The uncontracted table stays untyped: a value the contract would
    // reject is clean there.
    let untyped_sibling = "schema = {\n  server = Table { contract = Table { tls = Bool } }\n}\nserver = { host = \"h\", tls = true }\nother = { x = \"free\" }\n";
    let (_, sibling_diagnostics) = evaluate(untyped_sibling);
    assert!(
        codes(&sibling_diagnostics).is_empty(),
        "{sibling_diagnostics:?}"
    );
    // A second table gains its own contract later.
    let two_tables = "schema = {\n  server = Table { contract = Table { tls = Bool } },\n  other = Table { contract = Table { x = Int } }\n}\nserver = { host = \"h\", tls = true }\nother = { x = 1 }\n";
    let (_, two_diagnostics) = evaluate(two_tables);
    assert!(codes(&two_diagnostics).is_empty(), "{two_diagnostics:?}");
    let other_violates = "schema = {\n  server = Table { contract = Table { tls = Bool } },\n  other = Table { contract = Table { x = Int } }\n}\nserver = { host = \"h\", tls = true }\nother = { x = \"no\" }\n";
    let (_, other_diagnostics) = evaluate(other_violates);
    assert_eq!(codes(&other_diagnostics), vec!["T011"]);
    // An ordinary field's Env-default slot is part of the schema
    // identity: presence is marked and the authored fallback text changes
    // the key (M4). Contracts cannot declare defaults, so the slot is
    // exercised on the ordinary root schema.
    fn schema_key(source: &str) -> String {
        let module = parse(source, "env-default").expect("parse");
        active_core::ir::schema_node_key(&module, module.schema.expect("root")).expect("key")
    }
    let env_one = "schema = { port = Int(default = env.PORT ?: \"1\") }\nport = 1\n";
    let env_two = "schema = { port = Int(default = env.PORT ?: \"2\") }\nport = 1\n";
    let no_default = "schema = { port = Int }\nport = 1\n";
    assert_eq!(schema_key(env_one), schema_key(env_one));
    assert_ne!(
        schema_key(env_one),
        schema_key(no_default),
        "the Env-default presence byte is part of the key"
    );
    assert_ne!(
        schema_key(env_one),
        schema_key(env_two),
        "the authored fallback text is part of the key"
    );
    // Two migration contracts that differ only in kind (a check vs
    // metadata) both survive the merge, in either include order, and the
    // check-differing contract's rule still runs (M4).
    let dir = std::env::temp_dir().join(format!("active-conjoin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("check.active"),
        "schema = { s = Table { contract = Table { tls = Bool, check { on = tls } } } }\n",
    )
    .expect("check");
    std::fs::write(
        dir.join("meta.active"),
        "schema = { s = Table { contract = Table { version = \"2.0.0\", tls = Bool } } }\n",
    )
    .expect("meta");
    for (name, body) in [
        (
            "ab",
            "include \"check.active\"\ninclude \"meta.active\"\ns = { tls = false }\n",
        ),
        (
            "ba",
            "include \"meta.active\"\ninclude \"check.active\"\ns = { tls = false }\n",
        ),
    ] {
        let main = dir.join(format!("{name}.active"));
        std::fs::write(&main, body).expect("main");
        let module = parse_file(&main, ParseOptions::default()).expect("parse");
        let root = module.schema.expect("root");
        let s = match module.get(root) {
            Some(Node::SchemaTable { fields, .. }) => *fields.get("s").expect("s"),
            _ => panic!("root"),
        };
        let count = match module.get(s) {
            Some(Node::SchemaTable { contracts, .. }) => contracts.len(),
            _ => panic!("s"),
        };
        assert_eq!(count, 2, "both conjoined contracts survive ({name})");
        let mut engine = Engine::hermetic();
        engine.budget.max_wall_ms = 60_000;
        let (_, diagnostics) = engine.evaluate(&module).expect("evaluate");
        assert_eq!(
            codes(&diagnostics),
            vec!["T011"],
            "the check contract's rule runs ({name})"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn contract_failure_is_a_named_diagnostic() {
    let source = "schema = {\n  server = Table {\n    host = String,\n    contract = Table { tls = Bool }\n  }\n}\nserver = { host = \"h\", tls = \"no\" }\n";
    let (_, diagnostics) = evaluate(source);
    assert_eq!(codes(&diagnostics), vec!["T011"]);
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "T011")
        .expect("T011");
    assert_eq!(diagnostic.path.as_deref(), Some("server.tls"));
    assert_eq!(
        diagnostic.message,
        "contract violation at 'server.tls': expected Bool, got string"
    );
    // Contracts are unnamed: no contract-name field or invented name.
    assert!(!diagnostic.message.contains("contract '"));
    // The value node's span, not a zero sentinel and not the declaration.
    let span = diagnostic.span.as_ref().expect("value span");
    assert_eq!(span.line, 7, "the value line");
    // A missing key reports the contract field node's span.
    let missing = "schema = {\n  server = Table {\n    host = String,\n    contract = Table { tls = Bool }\n  }\n}\nserver = { host = \"h\" }\n";
    let (_, diagnostics) = evaluate(missing);
    assert_eq!(codes(&diagnostics), vec!["T011"]);
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "T011")
        .expect("T011");
    assert_eq!(diagnostic.path.as_deref(), Some("server.tls"));
    assert_eq!(
        diagnostic.message,
        "contract violation at 'server.tls': missing required key (no default)"
    );
    let span = diagnostic.span.as_ref().expect("contract field span");
    assert_eq!(
        (span.line, span.column),
        (4, 30),
        "the contract field node's schema span, not a zero sentinel"
    );
    // A contract check failure reports the owning table's value span in
    // the main document, not the rule span inside an included
    // declaration (M1).
    let dir = std::env::temp_dir().join(format!("active-check-span-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("decl.active"),
        "schema = { server = Table { contract = Table { tls = Bool, check { on = tls } } } }\n",
    )
    .expect("decl");
    let main_path = dir.join("main.active");
    std::fs::write(
        &main_path,
        "include \"decl.active\"\nschema = { server = Table { host = String } }\nserver = { host = \"h\", tls = false }\n",
    )
    .expect("main");
    let module = parse_file(&main_path, ParseOptions::default()).expect("parse");
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, diagnostics) = engine.evaluate(&module).expect("evaluate");
    assert_eq!(codes(&diagnostics), vec!["T011"]);
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "T011")
        .expect("T011");
    assert_eq!(diagnostic.path.as_deref(), Some("server"));
    assert!(
        diagnostic.message.contains("check 'on' failed"),
        "{}",
        diagnostic.message
    );
    let span = diagnostic.span.as_ref().expect("value span");
    assert_eq!(
        span.line, 3,
        "the main value line, not the included declaration"
    );
    assert_eq!(
        diagnostic.file.as_deref(),
        main_path.to_str(),
        "the main document, not the include file"
    );
}

#[test]
fn contract_does_not_change_uncontracted_tables() {
    let source = "schema = {\n  server = Table { host = String, contract = Table { tls = Bool } },\n  sibling = Table { tls = String }\n}\nserver = { host = \"h\", tls = true }\nsibling = { tls = \"free\" }\nother = { tls = \"not-bool\", extra = 99 }\n";
    let (value, diagnostics) = evaluate(source);
    assert!(codes(&diagnostics).is_empty(), "{diagnostics:?}");
    assert_eq!(
        json_of(&value),
        serde_json::json!({
            "server": {"host": "h", "tls": true},
            "sibling": {"tls": "free"},
            "other": {"tls": "not-bool", "extra": 99},
        })
    );
    // Applying the contract to siblings would make this T011; it stays clean.
    let sibling_wrong = "schema = {\n  server = Table { host = String, contract = Table { tls = Bool } },\n  sibling = Table { tls = String }\n}\nserver = { host = \"h\", tls = true }\nsibling = { tls = \"free\" }\n";
    let (_, diagnostics) = evaluate(sibling_wrong);
    assert!(codes(&diagnostics).is_empty());
}

#[test]
fn contract_never_mutates_a_passing_value() {
    let without =
        "schema = { server = Table { host = String } }\nserver = { host = \"h\", tls = true }\n";
    let with = "schema = { server = Table { host = String, contract = Table { tls = Bool } } }\nserver = { host = \"h\", tls = true }\n";
    let (without_value, without_codes) = evaluate(without);
    let (with_value, with_codes) = evaluate(with);
    assert!(without_codes.is_empty());
    assert!(with_codes.is_empty());
    assert_eq!(json_of(&without_value), json_of(&with_value));
    assert_eq!(
        active_core::convert::value_to_pretty_json(&without_value),
        active_core::convert::value_to_pretty_json(&with_value)
    );
    // A nested closed table inside a passing contract is also inert.
    let nested = "schema = {\n  server = Table {\n    host = String,\n    contract = Table { net = Table { host = String, closed = true } }\n  }\n}\nserver = { host = \"h\", net = { host = \"a\" } }\n";
    let plain = "schema = {\n  server = Table { host = String }\n}\nserver = { host = \"h\", net = { host = \"a\" } }\n";
    let (nested_value, nested_codes) = evaluate(nested);
    let (plain_value, _) = evaluate(plain);
    assert!(nested_codes.is_empty(), "{nested_codes:?}");
    assert_eq!(json_of(&nested_value), json_of(&plain_value));
}

#[test]
fn contract_nested_leaf_default_is_e020() {
    fn refused(source: &str) -> bool {
        parse_codes(source).iter().any(|code| code == "E020")
    }
    let admitted_and_refused: [(&str, bool, &str); 23] = [
        ("schema = { contract = Table { a = Int(description = \"d\", requires = \"b\", deprecated = true, removed_in = \"2.0.0\") } }\na = 1\nb = 1\n", false, "Int description/requires/deprecated/removed_in"),
        ("schema = { contract = Table { a = String(requires = \"b\"), b = Int } }\na = \"x\"\nb = 1\n", false, "String requires"),
        ("schema = { contract = Table { a = Blob(deprecated = true) } }\na = 1\n", false, "Blob deprecated"),
        ("schema = { contract = Table { a = Bytes(min = 1, max = 2) } }\na = 1\n", false, "Bytes min/max"),
        ("schema = { contract = Table { a = String(min = 1) } }\na = \"x\"\n", true, "String min"),
        ("schema = { contract = Table { a = Int(min_len = 1) } }\na = 1\n", true, "Int min_len"),
        ("schema = { contract = Table { a = Blob(media_type = \"a/b\", max_size = 3) } }\na = 1\n", false, "Blob media_type/max_size"),
        ("schema = { contract = Table { a = Blob(pattern = \"x\") } }\na = 1\n", true, "Blob pattern"),
        ("schema = { contract = Table { a = Enum(\"x\", \"y\", descriptions = [\"x\", \"y\"], description = \"d\", requires = \"b\", deprecated = true), b = Int } }\na = \"x\"\nb = 1\n", false, "Enum descriptions/description/requires/deprecated"),
        ("schema = { contract = Table { a = Enum(\"x\", removed_in = \"2.0.0\") } }\na = \"x\"\n", true, "Enum removed_in"),
        ("schema = { contract = Table { a = Enum(\"x\", default = \"x\") } }\na = \"x\"\n", true, "Enum default"),
        ("schema = { contract = Table { a = OneOf(Int, String, description = \"d\", requires = \"b\", deprecated = true, removed_in = \"2.0.0\"), b = Int } }\na = 1\nb = 1\n", false, "OneOf entry args"),
        ("schema = { contract = Table { a = OneOf(Int, String, descriptions = [\"x\"]) } }\na = 1\n", true, "OneOf entry descriptions"),
        ("schema = { contract = Table { a = OneOf(Int, String, default = 1) } }\na = 1\n", true, "OneOf entry default"),
        ("schema = { contract = Table { a = OneOf(Int(default = 1), String) } }\na = 1\n", true, "OneOf branch default"),
        ("schema = { contract = Table { a = OneOf(Int(requires = \"b\"), String), b = Int } }\na = 1\nb = 1\n", true, "OneOf branch requires"),
        ("schema = { contract = Table { a = Array<Int(default = 1)> } }\na = [1]\n", true, "Array element default"),
        ("schema = { contract = Table { a = Array<Int(min = 1, description = \"d\")> } }\na = [1]\n", false, "Array element args"),
        ("schema = { contract = Table { a = Table } }\na = {}\n", false, "bare Table"),
        ("schema = { contract = Table { a = Table(description = \"d\") } }\na = {}\n", true, "Table call args"),
        ("schema = { contract = Table { closed = true, a = Int } }\na = 1\n", true, "top-level closed in a contract"),
        ("schema = { contract = Table { port = Int(default = 8080) } }\nport = 1\n", true, "root leaf default"),
        ("profile \"dev\" { schema = { contract = Table { tls = Bool } } }\n", true, "contract inside a profile"),
    ];
    for (source, refused_expected, label) in admitted_and_refused {
        assert_eq!(refused(source), refused_expected, "{label}: {source}");
    }
}

#[test]
fn contract_requires_trigger_and_dangling_target() {
    // A sibling trigger inside the contract resolves; absence when disabled
    // is valid.
    let satisfied = "schema = { server = Table { contract = Table { tls = Bool(requires = \"cert\"), cert = String } } }\nserver = { tls = true, cert = \"c\" }\n";
    let (_, diagnostics) = evaluate(satisfied);
    assert!(codes(&diagnostics).is_empty(), "{diagnostics:?}");
    let disabled = "schema = { server = Table { contract = Table { tls = Bool(requires = \"cert\"), cert = Null } } }\nserver = {}\n";
    let (_, diagnostics) = evaluate(disabled);
    assert!(codes(&diagnostics).is_empty(), "{diagnostics:?}");
    // A trigger declared only inside a contract resolves for an outer field.
    let outer = "schema = { server = Table { host = String(requires = \"tls\"), contract = Table { tls = Bool } } }\nserver = { host = \"h\", tls = true }\n";
    let (_, diagnostics) = evaluate(outer);
    assert!(codes(&diagnostics).is_empty(), "{diagnostics:?}");
    // A dangling contract target is exactly one T011 with the live T003
    // wording, never T003 beside it.
    let dangling = "schema = { server = Table { contract = Table { tls = Bool(requires = \"nope\") } } }\nserver = { tls = true }\n";
    let (_, diagnostics) = evaluate(dangling);
    assert_eq!(codes(&diagnostics), vec!["T011"]);
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "T011")
        .expect("T011");
    assert!(
        diagnostic
            .message
            .contains("requires target 'nope' does not name a schema path"),
        "{}",
        diagnostic.message
    );
}

#[test]
fn contract_root_clean_and_violation() {
    let clean = "schema = { contract = Table { tls = Bool } }\ntls = true\n";
    let (_, diagnostics) = evaluate(clean);
    assert!(codes(&diagnostics).is_empty(), "{diagnostics:?}");
    let violation = "schema = { contract = Table { tls = Bool } }\ntls = \"no\"\n";
    let (_, diagnostics) = evaluate(violation);
    assert_eq!(codes(&diagnostics), vec!["T011"]);
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "T011")
        .expect("T011");
    assert_eq!(diagnostic.path.as_deref(), Some("tls"));
    assert_eq!(
        diagnostic.message,
        "contract violation at 'tls': expected Bool, got string"
    );
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(first >> 2) as usize] as char);
        out.push(ALPHABET[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(third & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Assert a material text does not survive in `bytes` as raw UTF-8, as
/// lowercase hex, or in any common base64 spelling (standard and URL-safe,
/// padded and unpadded) — the Item 7 BYTES_B64 leak variants.
fn assert_no_material(bytes: &[u8], secret: &str) {
    assert!(
        !bytes
            .windows(secret.len())
            .any(|window| window == secret.as_bytes()),
        "raw material survived: {secret}"
    );
    let hex: String = secret.bytes().map(|byte| format!("{byte:02x}")).collect();
    assert!(
        !bytes
            .windows(hex.len())
            .any(|window| window == hex.as_bytes()),
        "hex material survived: {hex}"
    );
    let padded = base64(secret.as_bytes());
    let trimmed = padded.trim_end_matches('=').to_string();
    let url = trimmed.replace('+', "-").replace('/', "_");
    for encoded in [padded, trimmed, url] {
        assert!(
            !bytes
                .windows(encoded.len())
                .any(|window| window == encoded.as_bytes()),
            "base64 material survived: {encoded}"
        );
    }
}

fn table_node(fields: &[(&str, u32)], closed: bool, contracts: &[u32]) -> Vec<u8> {
    let mut out = vec![16u8];
    out.extend((fields.len() as u32).to_le_bytes());
    for (name, index) in fields {
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(name.as_bytes());
        out.extend(index.to_le_bytes());
    }
    out.push(u8::from(closed));
    out.extend([0u8, 0u8, 0u8]);
    out.extend((contracts.len() as u32).to_le_bytes());
    for contract in contracts {
        out.extend(contract.to_le_bytes());
    }
    out
}

fn form_bytes(
    nodes: &[Vec<u8>],
    root: u32,
    named: &[(&str, u32)],
    root_checks: &[(&str, &str)],
    table_checks: &[(u32, &[(&str, &str)])],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(b"active-live-schema\0");
    out.extend(3u32.to_le_bytes());
    out.extend((nodes.len() as u32).to_le_bytes());
    for node in nodes {
        out.extend(node);
    }
    out.push(1);
    out.extend(root.to_le_bytes());
    out.extend((named.len() as u32).to_le_bytes());
    for (name, index) in named {
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(name.as_bytes());
        out.extend(index.to_le_bytes());
    }
    out.extend((root_checks.len() as u32).to_le_bytes());
    for (name, source) in root_checks {
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(name.as_bytes());
        out.extend((source.len() as u32).to_le_bytes());
        out.extend(source.as_bytes());
    }
    out.extend((table_checks.len() as u32).to_le_bytes());
    for (index, rules) in table_checks {
        out.extend(index.to_le_bytes());
        out.extend((rules.len() as u32).to_le_bytes());
        for (name, source) in *rules {
            out.extend((name.len() as u32).to_le_bytes());
            out.extend(name.as_bytes());
            out.extend((source.len() as u32).to_le_bytes());
            out.extend(source.as_bytes());
        }
    }
    out
}

#[test]
fn schema_form_feature_free_golden_unchanged() {
    let source = "schema = { a = Int, b = Table { c = String } }\na = 1\nb = { c = \"x\" }\n";
    let (bytes, version) = form(source);
    assert_eq!(version, 2, "a feature-free form stays at version 2");
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        hex,
        "6163746976652d6c6976652d736368656d610002000000040000001002000000010000006101000000010000006202000000000000000f020000000000000000000000000000000000001001000000010000006303000000000000000f0400000000000000000000000000000000000001000000000000000000000000",
        "the pre-Item-8 v2 golden, byte-identical"
    );
}

#[test]
fn schema_form_contract_round_trip_extract_rebuild() {
    let source = "schema = {\n  server = Table {\n    host = String,\n    contract = Table { version = \"1.0.0\", tls = Bool, check { on = tls } }\n  }\n}\nserver = { host = \"h\", tls = true }\n";
    let module = parse(source, "round").expect("parse");
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("form");
    let version = u32::from_le_bytes([bytes[19], bytes[20], bytes[21], bytes[22]]);
    assert_eq!(version, 3);
    let decoded = module_from_schema_form(&bytes).expect("decode");
    // The root identity includes the contract subtree, metadata and check.
    let original_key =
        active_core::ir::schema_node_key(&module, module.schema.expect("root")).expect("key");
    let decoded_key =
        active_core::ir::schema_node_key(&decoded, decoded.schema.expect("root")).expect("key");
    assert_eq!(original_key, decoded_key, "semantically equal closure");
    let root = decoded.schema.expect("root");
    let server = match decoded.get(root) {
        Some(Node::SchemaTable { fields, .. }) => *fields.get("server").expect("server"),
        _ => panic!("root table"),
    };
    let contracts = match decoded.get(server) {
        Some(Node::SchemaTable { contracts, .. }) => contracts.clone(),
        _ => panic!("server table"),
    };
    assert_eq!(contracts.len(), 1);
    let contract_id = contracts[0].schema;
    assert!(contracts[0].span.is_none(), "decoded span is None");
    let meta = match decoded.get(contract_id) {
        Some(Node::SchemaTable { meta, .. }) => meta.clone(),
        _ => panic!("contract table"),
    };
    assert_eq!(meta.version.as_deref(), Some("1.0.0"));
    let rules = decoded
        .schema_checks
        .get(&contract_id)
        .expect("per-table checks rebuilt");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "on");
    assert_eq!(rules[0].expr, active_core::NodeId(0), "zero sentinel");
    assert_eq!(rules[0].span.line, 0, "zero sentinel span");
    // Decoded modules evaluate identity-only checks: no diagnostic from the
    // dummy expression.
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let _ = engine.evaluate(&decoded);
    // A placeholder check entry never evaluates, even when node 0 is a real
    // arena node and the demand is `All` (L1). The parsed rule is rewritten
    // to the exact decoded-sentinel shape.
    let mut sentinel = parse(
        "schema = { n = Int, check { c = n > 0 } }\nn = 1\n",
        "sentinel",
    )
    .expect("parse");
    let root = sentinel.schema.expect("root");
    let rules = sentinel.schema_checks.get_mut(&root).expect("rules");
    rules[0].expr = active_core::NodeId(0);
    rules[0].span = active_core::diag::Span {
        line: 0,
        column: 0,
        end_line: 0,
        end_column: 0,
    };
    let mut engine = Engine::hermetic();
    engine.budget.max_wall_ms = 60_000;
    let (_, diagnostics) = engine.evaluate(&sentinel).expect("evaluate");
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code != "T009"),
        "a zero-sentinel check must not run: {diagnostics:?}"
    );
    // Hand-built decoder shapes: each refused structure and a shared DAG.
    assert_decoder_refuses_hand_built_structures();
}

#[test]
fn schema_form_version_patched_down_contract_fixture_refuses() {
    let source = "schema = { server = Table { contract = Table { tls = Bool } } }\nserver = { tls = true }\n";
    let (mut bytes, version) = form(source);
    assert_eq!(version, 3);
    bytes[19..23].copy_from_slice(&2u32.to_le_bytes());
    assert!(
        module_from_schema_form(&bytes).is_err(),
        "a contract-bearing form patched down to v2 refuses"
    );
}

#[test]
fn schema_form_version_patched_down_check_fixture_refuses() {
    let source = "schema = { server = Table { contract = Table { tls = Bool, check { on = tls } } } }\nserver = { tls = true }\n";
    let (mut bytes, version) = form(source);
    assert_eq!(version, 3, "a per-table check raises form 3");
    bytes[19..23].copy_from_slice(&2u32.to_le_bytes());
    assert!(
        module_from_schema_form(&bytes).is_err(),
        "a per-table-check form patched down to v2 refuses"
    );
}

#[test]
fn schema_form_gated_tag_in_lower_form_refuses() {
    let source = "schema = { a = Int }\na = 1\n";
    let (mut bytes, version) = form(source);
    assert_eq!(version, 2);
    // The first node's tag byte follows magic(19) + version(4) + count(4).
    bytes[27] = 20; // T_MATCH, gated to form >= 4
    assert!(module_from_schema_form(&bytes).is_err());
    let (mut bytes, _) = form(source);
    bytes[27] = 21; // T_CLOCK, gated to form >= 5
    assert!(module_from_schema_form(&bytes).is_err());
}

#[test]
fn schema_form_contract_free_table_form3_count_zero() {
    let source = "schema = {\n  plain = Table { x = Int },\n  contracted = Table { contract = Table { t = Bool } }\n}\nplain = { x = 1 }\ncontracted = { t = true }\n";
    let (bytes, version) = form(source);
    assert_eq!(version, 3);
    let decoded = module_from_schema_form(&bytes).expect("decode");
    let root = decoded.schema.expect("root");
    let fields = match decoded.get(root) {
        Some(Node::SchemaTable { fields, .. }) => fields.clone(),
        _ => panic!("root"),
    };
    let plain = fields.get("plain").copied().expect("plain");
    let contracted = fields.get("contracted").copied().expect("contracted");
    match decoded.get(plain) {
        Some(Node::SchemaTable { contracts, .. }) => {
            assert!(contracts.is_empty(), "contract-free table count 0")
        }
        _ => panic!("plain table"),
    }
    match decoded.get(contracted) {
        Some(Node::SchemaTable { contracts, .. }) => assert_eq!(contracts.len(), 1),
        _ => panic!("contracted table"),
    }
}

#[test]
fn schema_form_outside_closure_leaves_version_two() {
    let mut module = parse("schema = { a = Int }\na = 1\n", "outside").expect("parse");
    let unreachable = module.add_node(Node::SchemaTable {
        fields: indexmap::IndexMap::new(),
        closed: false,
        meta: active_core::ir::SchemaMeta::default(),
        contracts: Vec::new(),
    });
    module.schema_checks.insert(
        unreachable,
        vec![active_core::ir::CheckRule {
            name: "dead".to_string(),
            source: "true".to_string(),
            expr: active_core::NodeId(0),
            span: active_core::diag::Span {
                line: 1,
                column: 1,
                end_line: 1,
                end_column: 2,
            },
        }],
    );
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("form");
    let version = u32::from_le_bytes([bytes[19], bytes[20], bytes[21], bytes[22]]);
    assert_eq!(version, 2, "outside-closure checks do not raise the form");
    module_from_schema_form(&bytes).expect("decode");
}

#[test]
fn schema_form_collect_order_named_root_contract_check() {
    let source = "schema = {\n  host = String,\n  contract = Table { tls = Bool, check { on = tls } }\n}\nhost = \"h\"\ntls = true\n";
    let mut module = parse(source, "order").expect("parse");
    let named_id = module.add_node(Node::SchemaTable {
        fields: indexmap::IndexMap::new(),
        closed: false,
        meta: active_core::ir::SchemaMeta::default(),
        contracts: Vec::new(),
    });
    module.schemas.insert("named".to_string(), named_id);
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("form");
    let decoded = module_from_schema_form(&bytes).expect("decode");
    let root = decoded.schema.expect("root");
    let named = *decoded.schemas.get("named").expect("named schema");
    assert!(named.0 < root.0, "named schemas collect before the root");
    let contracts = match decoded.get(root) {
        Some(Node::SchemaTable { contracts, .. }) => contracts.clone(),
        _ => panic!("root"),
    };
    assert_eq!(contracts.len(), 1);
    assert!(
        root.0 < contracts[0].schema.0,
        "contract schema nodes collect after their owning table"
    );
    assert!(
        decoded
            .schema_checks
            .get(&contracts[0].schema)
            .is_some_and(|rules| rules.len() == 1),
        "the contract check rides the per-table section"
    );
}

#[test]
fn schema_form_form2_only_decoder_hand_capped_refuses_contract() {
    let source = "schema = { s = Table { contract = Table { t = Bool } } }\ns = { t = true }\n";
    let (bytes, version) = form(source);
    assert_eq!(version, 3, "the contract raises the feature floor");
    // A decoder one generation behind the encoder's ceiling has that
    // lower ceiling. Emulate its version gate: the live decoder runs the
    // same ceiling check, so a version above the live ceiling must refuse.
    // (FORM_VERSION is 5 after Item 12; a v6 form is above this test's
    // emulated ceiling and below no live check.)
    let mut future = bytes.clone();
    future[19..23].copy_from_slice(&6u32.to_le_bytes());
    assert!(
        module_from_schema_form(&future).is_err(),
        "a decoder refuses a form version above its ceiling"
    );
    // The real form patched down to 2 is the shape such a writer would
    // have produced; the decoder refuses its contract bytes.
    let mut patched = bytes;
    patched[19..23].copy_from_slice(&2u32.to_le_bytes());
    assert!(
        module_from_schema_form(&patched).is_err(),
        "a form-2-shaped contract form refuses"
    );
}

fn assert_decoder_refuses_hand_built_structures() {
    // A valid two-node form: a root table with one contract pointing at an
    // empty table.
    let valid = form_bytes(
        &[table_node(&[], false, &[1]), table_node(&[], false, &[])],
        0,
        &[],
        &[],
        &[],
    );
    assert!(
        module_from_schema_form(&valid).is_ok(),
        "valid form decodes"
    );
    // Duplicate contract index within one table.
    let duplicate = form_bytes(
        &[table_node(&[], false, &[1, 1]), table_node(&[], false, &[])],
        0,
        &[],
        &[],
        &[],
    );
    assert!(module_from_schema_form(&duplicate).is_err());
    // Closed contract root.
    let closed = form_bytes(
        &[table_node(&[], false, &[1]), table_node(&[], true, &[])],
        0,
        &[],
        &[],
        &[],
    );
    assert!(module_from_schema_form(&closed).is_err());
    // Contract-in-contract: the target carries a contract.
    let nested = form_bytes(
        &[table_node(&[], false, &[1]), table_node(&[], false, &[1])],
        0,
        &[],
        &[],
        &[],
    );
    assert!(module_from_schema_form(&nested).is_err());
    // Out-of-range contract index.
    let out_of_range = form_bytes(
        &[table_node(&[], false, &[2]), table_node(&[], false, &[])],
        0,
        &[],
        &[],
        &[],
    );
    assert!(module_from_schema_form(&out_of_range).is_err());
    // A shared DAG (two field names pointing at one node) decodes.
    let shared = form_bytes(
        &[
            table_node(&[("a", 1), ("b", 1)], false, &[]),
            table_node(&[], false, &[]),
        ],
        0,
        &[],
        &[],
        &[],
    );
    let decoded = module_from_schema_form(&shared).expect("shared DAG decodes");
    let root = decoded.schema.expect("root");
    let fields = match decoded.get(root) {
        Some(Node::SchemaTable { fields, .. }) => fields.clone(),
        _ => panic!("root"),
    };
    assert_eq!(fields.get("a"), fields.get("b"), "one shared node");
}

#[test]
fn contract_secret_slot_extracts_without_material_leak() {
    let source = "s = secret(\"abc\")\nschema = { contract = Table { tls = Bool(description = \"xabc\") } }\ntls = true\n";
    let module = parse(source, "secret-slot").expect("parse");
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("form");
    assert_no_material(&bytes, "abc");
    let decoded = module_from_schema_form(&bytes).expect("decode");
    let root = decoded.schema.expect("root");
    let contracts = match decoded.get(root) {
        Some(Node::SchemaTable { contracts, .. }) => contracts.clone(),
        _ => panic!("root"),
    };
    assert_eq!(
        contracts.len(),
        1,
        "the contract count survives the round trip"
    );
    let contract = contracts.first().expect("contract");
    let fields = match decoded.get(contract.schema) {
        Some(Node::SchemaTable { fields, .. }) => fields.clone(),
        _ => panic!("contract"),
    };
    let tls = *fields.get("tls").expect("tls");
    let description = match decoded.get(tls) {
        Some(Node::SchemaField { field }) => field.description,
        _ => panic!("tls"),
    };
    let description_id = description.expect("description slot");
    match decoded.get(description_id) {
        Some(Node::Literal(Value::String(text))) => {
            assert_eq!(text, "x***SECRET***", "the any-length swept text")
        }
        other => panic!("swept description literal: {other:?}"),
    }
    // A plain literal default outside a contract sweeps to V_STRING.
    let default_source =
        "s = secret(\"abc\")\nschema = { x = String(default = \"xabc\") }\nx = \"v\"\n";
    let module = parse(default_source, "default").expect("parse");
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("form");
    assert_no_material(&bytes, "abc");
    // Host-built material units refuse extraction.
    let unit_source =
        "s = secret(\"abc\")\nschema = { contract = Table { port = Int(min = 1s) } }\nport = 1\n";
    let mut module = parse(unit_source, "unit").expect("parse");
    let mut quantity = None;
    for index in 0..module.arena.len() {
        if let Some(Node::Quantity { .. }) = module.get(active_core::NodeId(index as u32)) {
            quantity = Some(active_core::NodeId(index as u32));
            break;
        }
    }
    let quantity = quantity.expect("quantity node");
    if let Some(Node::Quantity { unit, .. }) = module.get_mut(quantity) {
        *unit = active_core::types::Unit::Custom("xabc".to_string());
    }
    let profile = SecretProfile::analyze(&module);
    assert!(
        extract_schema_form(&module, &profile).is_err(),
        "a swept custom unit refuses extraction"
    );
    // Swept field-name collision: two distinct authored names sweep to
    // one name.
    let field_source = "s = secret(\"abc\")\nschema = { contract = Table { xabc = Bool } }\n";
    let mut module = parse(field_source, "field-collision").expect("parse");
    let root = module.schema.expect("root");
    let contract = match module.get(root) {
        Some(Node::SchemaTable { contracts, .. }) => contracts[0].schema,
        _ => panic!("root"),
    };
    let extra = module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField::bare(active_core::types::ActiveType::Bool, None),
    });
    if let Some(Node::SchemaTable { fields, .. }) = module.get_mut(contract) {
        fields.insert("x***SECRET***".to_string(), extra);
    }
    let profile = SecretProfile::analyze(&module);
    assert!(
        extract_schema_form(&module, &profile).is_err(),
        "a swept field-name collision refuses extraction"
    );
    // Swept contract-identity collision: two contracts differing only in
    // material check text.
    let mut module = parse(
        "s = secret(\"abc\")\nschema = {}\nx = 1\n",
        "contract-collision",
    )
    .expect("parse");
    let int_a = module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField::bare(active_core::types::ActiveType::Int, None),
    });
    let int_b = module.add_node(Node::SchemaField {
        field: active_core::ir::SchemaField::bare(active_core::types::ActiveType::Int, None),
    });
    let contract_a = module.add_node(Node::SchemaTable {
        fields: indexmap::IndexMap::from([("a".to_string(), int_a)]),
        closed: false,
        meta: active_core::ir::SchemaMeta::default(),
        contracts: Vec::new(),
    });
    let contract_b = module.add_node(Node::SchemaTable {
        fields: indexmap::IndexMap::from([("a".to_string(), int_b)]),
        closed: false,
        meta: active_core::ir::SchemaMeta::default(),
        contracts: Vec::new(),
    });
    let rule = |source: &str| active_core::ir::CheckRule {
        name: "c".to_string(),
        source: source.to_string(),
        expr: active_core::NodeId(0),
        span: active_core::diag::Span {
            line: 1,
            column: 1,
            end_line: 1,
            end_column: 2,
        },
    };
    module
        .schema_checks
        .insert(contract_a, vec![rule("\"abc\"")]);
    module
        .schema_checks
        .insert(contract_b, vec![rule("\"***SECRET***\"")]);
    let root = module.schema.expect("root");
    if let Some(Node::SchemaTable { contracts, .. }) = module.get_mut(root) {
        *contracts = vec![
            active_core::ir::Contract {
                schema: contract_a,
                span: None,
            },
            active_core::ir::Contract {
                schema: contract_b,
                span: None,
            },
        ];
    }
    let profile = SecretProfile::analyze(&module);
    assert!(
        extract_schema_form(&module, &profile).is_err(),
        "a swept contract-identity collision refuses extraction"
    );
    // Value::Quantity default with a material custom unit refuses too.
    let value_source = "s = secret(\"abc\")\nschema = { q = Int(default = 1) }\nq = 1\n";
    let mut module = parse(value_source, "value-unit").expect("parse");
    let root = module.schema.expect("root");
    let q = match module.get(root) {
        Some(Node::SchemaTable { fields, .. }) => *fields.get("q").expect("q"),
        _ => panic!("root"),
    };
    let default_node = match module.get(q) {
        Some(Node::SchemaField { field }) => field.default.expect("default slot"),
        _ => panic!("q field"),
    };
    if let Some(Node::Literal(value)) = module.get_mut(default_node) {
        *value =
            active_core::Value::Quantity(1.0, active_core::types::Unit::Custom("xabc".to_string()));
    }
    let profile = SecretProfile::analyze(&module);
    assert!(
        extract_schema_form(&module, &profile).is_err(),
        "a swept literal unit refuses extraction"
    );
    // Two named schemas whose swept names collide refuse extraction: the
    // form would carry one name for two tables.
    let mut module = parse(
        "s = secret(\"abc\")\nschema = {}\nx = 1\n",
        "named-collision",
    )
    .expect("parse");
    let named_a = module.add_node(Node::SchemaTable {
        fields: indexmap::IndexMap::new(),
        closed: false,
        meta: active_core::ir::SchemaMeta::default(),
        contracts: Vec::new(),
    });
    let named_b = module.add_node(Node::SchemaTable {
        fields: indexmap::IndexMap::new(),
        closed: false,
        meta: active_core::ir::SchemaMeta::default(),
        contracts: Vec::new(),
    });
    module.schemas.insert("xabc".to_string(), named_a);
    module.schemas.insert("x***SECRET***".to_string(), named_b);
    let profile = SecretProfile::analyze(&module);
    assert!(
        extract_schema_form(&module, &profile).is_err(),
        "a swept named-schema collision refuses extraction"
    );
}

#[test]
fn contract_check_source_swept_round_trip() {
    let source = "s = secret(\"abc\")\nschema = { contract = Table { tls = Bool, check { on = tls && \"abc\" == \"xabc\" } } }\ntls = true\n";
    let module = parse(source, "check-sweep").expect("parse");
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("form");
    assert!(
        !bytes.windows(3).any(|window| window == b"abc"),
        "the check source is swept"
    );
    let decoded = module_from_schema_form(&bytes).expect("decode");
    let root = decoded.schema.expect("root");
    let contracts = match decoded.get(root) {
        Some(Node::SchemaTable { contracts, .. }) => contracts.clone(),
        _ => panic!("root"),
    };
    let rules = decoded
        .schema_checks
        .get(&contracts[0].schema)
        .expect("per-table checks");
    assert!(
        rules[0].source.contains("***SECRET***"),
        "swept source: {}",
        rules[0].source
    );
    // A clean source round-trips exactly.
    let clean =
        "schema = { contract = Table { tls = Bool, check { on = tls == true } } }\ntls = true\n";
    let module = parse(clean, "check-clean").expect("parse");
    let profile = SecretProfile::analyze(&module);
    let bytes = extract_schema_form(&module, &profile)
        .expect("extract")
        .expect("form");
    let decoded = module_from_schema_form(&bytes).expect("decode");
    let root = decoded.schema.expect("root");
    let contracts = match decoded.get(root) {
        Some(Node::SchemaTable { contracts, .. }) => contracts.clone(),
        _ => panic!("root"),
    };
    let rules = decoded
        .schema_checks
        .get(&contracts[0].schema)
        .expect("checks");
    assert_eq!(rules[0].source, "tls == true");
}

fn contract_pair(old_contract: &str, new_contract: &str) -> Vec<compat::CompatFinding> {
    let old = format!("schema = {{ s = Table {{ contract = Table {{ {old_contract} }} }} }}\n");
    let new = format!("schema = {{ s = Table {{ contract = Table {{ {new_contract} }} }} }}\n");
    compat_findings(&old, &new)
}

fn assert_finding(findings: &[compat::CompatFinding], code: &str, severity: &str, path: &str) {
    let Some(found) = finding(findings, code, path) else {
        panic!("missing {code} at {path}: {findings:?}");
    };
    assert_eq!(found.severity, severity, "{code} severity at {path}");
}

#[test]
fn contract_compat_gen_field_metadata_table() {
    // Added optional field: C040 info.
    assert_finding(
        &contract_pair("a = Int", "a = Int, b = Null"),
        "C040",
        "info",
        "s.b",
    );
    // Added required field: C040 error.
    assert_finding(
        &contract_pair("a = Int", "a = Int, b = Int"),
        "C040",
        "error",
        "s.b",
    );
    // Field removed: C050 info.
    assert_finding(
        &contract_pair("a = Int, b = Int", "a = Int"),
        "C050",
        "info",
        "s.b",
    );
    // Type changed: C042 error.
    assert_finding(
        &contract_pair("a = Int", "a = String"),
        "C042",
        "error",
        "s.a",
    );
    // Constraint tightened and loosened.
    assert_finding(
        &contract_pair("a = Int(min = 0)", "a = Int(min = 1)"),
        "C042",
        "error",
        "s.a",
    );
    assert_finding(
        &contract_pair("a = Int(min = 1)", "a = Int(min = 0)"),
        "C050",
        "info",
        "s.a",
    );
    // Requires added and removed.
    assert_finding(
        &contract_pair("a = Int", "a = Int(requires = \"b\"), b = Int"),
        "C042",
        "error",
        "s.a",
    );
    assert_finding(
        &contract_pair("a = Int(requires = \"b\"), b = Int", "a = Int, b = Int"),
        "C050",
        "info",
        "s.a",
    );
    // Requiredness changes.
    assert_finding(
        &contract_pair("a = Null", "a = Int"),
        "C042",
        "error",
        "s.a",
    );
    assert_finding(&contract_pair("a = Int", "a = Null"), "C050", "info", "s.a");
    // Enum widened and narrowed.
    assert_finding(
        &contract_pair("a = Enum(\"x\")", "a = Enum(\"x\", \"y\")"),
        "C050",
        "info",
        "s.a",
    );
    assert_finding(
        &contract_pair("a = Enum(\"x\", \"y\")", "a = Enum(\"x\")"),
        "C042",
        "error",
        "s.a",
    );
    // OneOf branch removed and added.
    assert_finding(
        &contract_pair("a = OneOf(Int, String, Bool)", "a = OneOf(Int, String)"),
        "C042",
        "error",
        "s.a",
    );
    assert_finding(
        &contract_pair("a = OneOf(Int, String)", "a = OneOf(Int, String, Bool)"),
        "C050",
        "info",
        "s.a",
    );
    // Nested closed added and removed.
    assert_finding(
        &contract_pair(
            "n = Table { a = Int }",
            "n = Table { a = Int, closed = true }",
        ),
        "C046",
        "error",
        "s.n",
    );
    assert_finding(
        &contract_pair(
            "n = Table { a = Int, closed = true }",
            "n = Table { a = Int }",
        ),
        "C050",
        "info",
        "s.n",
    );
    // Checks: changed, added, removed, renamed, reordered.
    assert_finding(
        &contract_pair(
            "a = Int, check { c = a > 0 }",
            "a = Int, check { c = a > 1 }",
        ),
        "C045",
        "error",
        "s",
    );
    assert_finding(
        &contract_pair("a = Int", "a = Int, check { c = a > 0 }"),
        "C045",
        "error",
        "s",
    );
    assert_finding(
        &contract_pair("a = Int, check { c = a > 0 }", "a = Int"),
        "C050",
        "info",
        "s",
    );
    let renamed = contract_pair(
        "a = Int, check { c = a > 0 }",
        "a = Int, check { d = a > 0 }",
    );
    assert_finding(&renamed, "C050", "info", "s");
    assert_finding(&renamed, "C045", "error", "s");
    let reordered = contract_pair(
        "a = Int, check { c = a > 0, d = a < 9 }",
        "a = Int, check { d = a < 9, c = a > 0 }",
    );
    assert!(
        reordered.is_empty(),
        "a reorder alone is no verdict: {reordered:?}"
    );
    // Deprecation: added, removed, reworded; the reason is never echoed.
    let deprecated = contract_pair("a = Int", "a = Int(deprecated = \"move to b\")");
    assert_finding(&deprecated, "C047", "info", "s.a");
    assert!(
        deprecated
            .iter()
            .all(|finding| !finding.message.contains("move to b")),
        "the reason is never echoed"
    );
    assert_finding(
        &contract_pair("a = Int(deprecated = true)", "a = Int"),
        "C047",
        "info",
        "s.a",
    );
    let reworded = contract_pair(
        "a = Int(deprecated = \"first\")",
        "a = Int(deprecated = \"second\")",
    );
    assert_finding(&reworded, "C047", "info", "s.a");
    assert!(reworded
        .iter()
        .all(|finding| !finding.message.contains("second")));
    // removed_in and description alone: no verdict.
    assert!(contract_pair("a = Int", "a = Int(removed_in = \"2.0.0\")").is_empty());
    assert!(contract_pair("a = Int", "a = Int(description = \"prose\")").is_empty());
    // Contract metadata: regression, floor, removal, paths.
    assert_finding(
        &contract_pair(
            "version = \"2.0.0\", a = Int",
            "version = \"1.0.0\", a = Int",
        ),
        "C043",
        "error",
        "s.contract.version",
    );
    assert_finding(
        &contract_pair(
            "version = \"1.0.0\", a = Int",
            "min_reader = \"2.0.0\", a = Int",
        ),
        "C044",
        "error",
        "s.contract.min_reader",
    );
    assert_finding(
        &contract_pair("version = \"1.0.0\", a = Int", "a = Int"),
        "C050",
        "info",
        "s",
    );
    // Whole-contract removal: one C050 at the owning table path.
    let removed = compat_findings(
        "schema = { s = Table { contract = Table { a = Int } } }\n",
        "schema = { s = Table { a = Int } }\n",
    );
    assert_eq!(
        removed
            .iter()
            .filter(|finding| finding.code == "C050")
            .count(),
        1,
        "{removed:?}"
    );
    // Appearance composition.
    let optional_only = compat_findings(
        "schema = { s = Table { a = Int } }\n",
        "schema = { s = Table { a = Int, contract = Table { b = Null } } }\n",
    );
    assert_finding(&optional_only, "C048", "info", "s");
    let check_only = compat_findings(
        "schema = { s = Table { a = Int } }\n",
        "schema = { s = Table { a = Int, contract = Table { check { c = a > 0 } } } }\n",
    );
    assert_finding(&check_only, "C045", "error", "s");
    assert!(
        check_only.iter().all(|finding| finding.code != "C048"),
        "{check_only:?}"
    );
    let metadata_only = compat_findings(
        "schema = { s = Table { a = Int } }\n",
        "schema = { s = Table { a = Int, contract = Table { version = \"1.0.0\" } } }\n",
    );
    assert!(metadata_only.is_empty(), "{metadata_only:?}");
    // The mandatory appearance rows: a deprecated optional key, an
    // optional key with a `requires` trigger, and a required nested key
    // each carry a specific verdict, which suppresses C048.
    let deprecated_optional = compat_findings(
        "schema = { s = Table { a = Int } }\n",
        "schema = { s = Table { a = Int, contract = Table { b = Int(deprecated = true) } } }\n",
    );
    assert_finding(&deprecated_optional, "C047", "info", "s.b");
    assert!(
        deprecated_optional
            .iter()
            .all(|finding| finding.code != "C048"),
        "{deprecated_optional:?}"
    );
    let optional_requires = compat_findings(
        "schema = { s = Table { a = Int } }\n",
        "schema = { s = Table { a = Int, contract = Table { b = Null(requires = \"c\"), c = Null } } }\n",
    );
    assert_finding(&optional_requires, "C042", "error", "s.b");
    assert!(
        optional_requires
            .iter()
            .all(|finding| finding.code != "C048"),
        "{optional_requires:?}"
    );
    let required_nested = compat_findings(
        "schema = { s = Table { a = Int } }\n",
        "schema = { s = Table { a = Int, contract = Table { n = Table { x = Int } } } }\n",
    );
    assert_finding(&required_nested, "C040", "error", "s.n.x");
    assert!(
        required_nested.iter().all(|finding| finding.code != "C048"),
        "{required_nested:?}"
    );
    // Whole-field redaction of a material field name in paths/messages.
    let old = "s = secret(\"abc\")\nschema = { s = Table { contract = Table { xabc = Int } } }\n";
    let new =
        "s = secret(\"abc\")\nschema = { s = Table { contract = Table { xabc = String } } }\n";
    let redacted = compat_findings(old, new);
    assert!(
        redacted
            .iter()
            .any(|finding| finding.path == "s.x***SECRET***"),
        "{redacted:?}"
    );
    assert!(
        redacted
            .iter()
            .all(|finding| !finding.message.contains("xabc")),
        "no raw material field name in a message"
    );
    // Diagnostics rows and explainer strings (mandatory sub-case).
    let diagnostics = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("docs")
            .join("diagnostics.md"),
    )
    .expect("diagnostics docs");
    let rows: Vec<&str> = diagnostics
        .lines()
        .filter(|line| line.starts_with("| T0") || line.starts_with("| C0"))
        .collect();
    let t010 = rows
        .iter()
        .position(|row| row.starts_with("| T010 |"))
        .expect("T010 row");
    assert!(rows
        .get(t010 + 1)
        .is_some_and(|row| row.starts_with("| T011 |")));
    let c049 = rows
        .iter()
        .position(|row| row.starts_with("| C049 |"))
        .expect("C049 row");
    assert!(rows
        .get(c049 + 1)
        .is_some_and(|row| row.starts_with("| C050 |")));
    let t011_explain = "A value does not satisfy the contract declared for it: the contract element named in the diagnostic is violated at the reported path. Fix the value to meet the contract, or amend the contract if the promise itself changed; this is a contract violation, not a schema type error.";
    let c050_explain = "Compatibility: a contract promise was withdrawn or loosened - a contract or required key was removed, a check was removed, a constraint was loosened, a nested closed flag was removed, or contract metadata was removed. This is informational: old documents still validate, but consumers relying on the promise must be told, so version the schema deliberately.";
    assert_eq!(active_core::convert::explain_code("T011"), t011_explain);
    assert_eq!(active_core::convert::explain_code("C050"), c050_explain);
    assert_ne!(
        active_core::convert::explain_code("T011"),
        "No canned guidance for this code: the code and span are the contract \u{2014} read the message, fix the span it names, and re-run check."
    );
    let items = vec![(
        "T011".to_string(),
        Some("server.tls".to_string()),
        Some("contract violation at 'server.tls': expected Bool, got string".to_string()),
    )];
    let explained = active_core::convert::explain_all(&items);
    assert!(
        explained
            .iter()
            .any(|line| line.contains("contract violation, not a schema type error")),
        "{explained:?}"
    );
    // Determinism: two compares of the same pair emit identical ordered
    // findings in declared field order. A `HashMap` field map made the
    // C047 row order depend on the per-process hash seed.
    let old =
        "schema = { s = Table { contract = Table { a = Int, b = Int, c = Int, d = Int } } }\n";
    let new = "schema = { s = Table { contract = Table { a = Int(deprecated = true), b = Int(deprecated = true), c = Int(deprecated = true), d = Int(deprecated = true) } } }\n";
    let first = compat_findings(old, new);
    let second = compat_findings(old, new);
    assert_eq!(first, second, "same inputs, same ordered findings");
    let deprecations: Vec<&str> = first
        .iter()
        .filter(|finding| finding.code == "C047")
        .map(|finding| finding.path.as_str())
        .collect();
    assert_eq!(deprecations, vec!["s.a", "s.b", "s.c", "s.d"]);
}

#[test]
fn contract_empty_absent_no_verdict_gen_identical() {
    let absent = compat_findings(
        "schema = { s = Table { a = Int } }\n",
        "schema = { s = Table { a = Int } }\n",
    );
    assert!(absent.is_empty());
    let empty = compat_findings(
        "schema = { s = Table { a = Int } }\n",
        "schema = { s = Table { a = Int, contract = Table {} } }\n",
    );
    assert!(empty.is_empty(), "{empty:?}");
    let no_contract = "schema = { s = Table { a = Int } }\n";
    let empty_contract = "schema = { s = Table { a = Int, contract = Table {} } }\n";
    let metadata_only = "schema = { s = Table { a = Int, contract = Table { version = \"1.0.0\", min_reader = \"1.0.0\" } } }\n";
    let generate = |source: &str| {
        let module = parse(source, "gen").expect("parse");
        gen::schema_to_json_schema(&module).expect("json")
    };
    assert_eq!(
        generate(no_contract),
        generate(empty_contract),
        "an empty contract is no contract"
    );
    assert_eq!(
        generate(no_contract),
        generate(metadata_only),
        "metadata-only gen bytes are identical"
    );
}

fn generated_json(source: &str) -> serde_json::Value {
    let module = parse(source, "gen").expect("parse");
    gen::schema_to_json_schema(&module).expect("json")
}

fn contract_branch<'a>(json: &'a serde_json::Value, table: &str) -> &'a serde_json::Value {
    let all = json["properties"][table]["allOf"]
        .as_array()
        .unwrap_or_else(|| panic!("allOf for {table}: {json}"));
    all.iter()
        .find(|branch| {
            branch.get("additionalProperties") == Some(&serde_json::json!(true))
                || branch.get("not").is_some()
        })
        .unwrap_or_else(|| panic!("contract branch for {table}: {json}"))
}

#[test]
fn contract_gen_check_description_at_most_once() {
    let source = "schema = { s = Table { a = Int, contract = Table { check { c = a > 0 } }, contract = Table { check { d = a < 9 } } } }\n";
    // Two contracts in one block is E020; host-build the two contracts on
    // one table instead.
    let mut module =
        parse("schema = { s = Table { a = Int } }\na = 1\n", "two-checks").expect("parse");
    let root = module.schema.expect("root");
    let s = match module.get(root) {
        Some(Node::SchemaTable { fields, .. }) => *fields.get("s").expect("s"),
        _ => panic!("root"),
    };
    let mut contract_ids = Vec::new();
    for name in ["c", "d"] {
        let id = module.add_node(Node::SchemaTable {
            fields: indexmap::IndexMap::new(),
            closed: false,
            meta: active_core::ir::SchemaMeta::default(),
            contracts: Vec::new(),
        });
        module.schema_checks.insert(
            id,
            vec![active_core::ir::CheckRule {
                name: name.to_string(),
                source: "true".to_string(),
                expr: active_core::NodeId(0),
                span: active_core::diag::Span {
                    line: 1,
                    column: 1,
                    end_line: 1,
                    end_column: 2,
                },
            }],
        );
        contract_ids.push(id);
    }
    if let Some(Node::SchemaTable { contracts, .. }) = module.get_mut(s) {
        *contracts = contract_ids
            .into_iter()
            .map(|schema| active_core::ir::Contract { schema, span: None })
            .collect();
    }
    let text = gen::schema_to_json_schema(&module)
        .expect("json")
        .to_string();
    assert_eq!(
        text.matches("contract check rules are not represented in JSON Schema")
            .count(),
        1,
        "one sentence for two check-bearing contracts: {text}"
    );
    let _ = source;
}

#[test]
fn contract_check_only_c045_no_branch_description() {
    let old = "schema = { s = Table { a = Int } }\n";
    let new = "schema = { s = Table { a = Int, contract = Table { check { c = a > 0 } } } }\n";
    let findings = compat_findings(old, new);
    assert_finding(&findings, "C045", "error", "s");
    assert!(findings.iter().all(|finding| finding.code != "C048"));
    let json = generated_json(new);
    let s = &json["properties"]["s"];
    assert!(
        s.get("allOf").is_none(),
        "a check-only contract adds no allOf branch: {s}"
    );
    assert!(
        s["description"].as_str().is_some_and(
            |text| text.contains("contract check rules are not represented in JSON Schema")
        ),
        "{s}"
    );
}

#[test]
fn contract_allof_branch_bytes_0141() {
    let source = "schema = { server = Table { host = String, contract = Table { tls = Bool } } }\nserver = { host = \"h\", tls = true }\n";
    let json = generated_json(source);
    let branch = contract_branch(&json, "server");
    assert_eq!(
        serde_json::to_string(branch).expect("branch"),
        "{\"type\":\"object\",\"properties\":{\"tls\":{\"type\":\"boolean\"}},\"required\":[\"tls\"],\"additionalProperties\":true}"
    );
    // Sibling trigger inside the branch: live forward/reverse conditionals.
    let sibling = "schema = { s = Table { contract = Table { tls = Bool(requires = \"cert\"), cert = Bool } } }\n";
    let json = generated_json(sibling);
    let branch = contract_branch(&json, "s");
    let all = branch["allOf"].as_array().expect("branch conditionals");
    assert!(
        all.iter()
            .any(|conditional| conditional.get("if").is_some()),
        "sibling conditionals: {branch}"
    );
    // Outer trigger: an annotation, never a conditional in the branch.
    let outer =
        "schema = { s = Table { x = Bool, contract = Table { tls = Bool(requires = \"x\") } } }\n";
    let json = generated_json(outer);
    let branch = contract_branch(&json, "s");
    assert_eq!(
        branch["x-active-requires"],
        serde_json::json!({"tls": "x"}),
        "{branch}"
    );
    // Computed trigger: the computed annotation.
    let computed =
        "schema = { s = Table { contract = Table { tls = Bool(requires = \"x\" + \"\") } } }\n";
    let json = generated_json(computed);
    let branch = contract_branch(&json, "s");
    assert_eq!(
        branch["x-active-requires-computed"],
        serde_json::json!(["tls"]),
        "{branch}"
    );
    // Null trigger: the live Never conditional.
    let null_trigger =
        "schema = { s = Table { contract = Table { x = Null, tls = Bool(requires = \"x\") } } }\n";
    let json = generated_json(null_trigger);
    let branch = contract_branch(&json, "s");
    let all = branch["allOf"].as_array().expect("conditionals");
    assert!(
        all.iter()
            .any(|conditional| conditional["then"] == serde_json::json!(false)),
        "Never conditional: {branch}"
    );
}

#[test]
fn contract_missing_auxiliary_is_input_error() {
    let dir = std::env::temp_dir().join(format!("active-contracts-aux-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let main = dir.join("main.active");
    std::fs::write(
        &main,
        "include \"a.active\"\ninclude \"b.active\"\nschema = { server = Table { host = String } }\nserver = { host = \"h\" }\n",
    )
    .expect("main");
    std::fs::write(
        dir.join("a.active"),
        "schema = { server = Table { contract = Table { tls = Bool, cert = String } } }\nserver = { tls = true }\n",
    )
    .expect("a");
    let diagnostics = match parse_file(&main, ParseOptions::default()) {
        Ok(module) => module.diagnostics,
        Err(diagnostics) => diagnostics,
    };
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E017"),
        "a missing auxiliary include is E017: {diagnostics:?}"
    );
    std::fs::write(
        dir.join("b.active"),
        "schema = { server = Table { contract = Table { tls = Bool, cert = String } } }\nserver = { cert = \"c\" }\n",
    )
    .expect("b");
    parse_file(&main, ParseOptions::default()).expect("both auxiliaries parse");
    let _ = std::fs::remove_dir_all(&dir);
}
