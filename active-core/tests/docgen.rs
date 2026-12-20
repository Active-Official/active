//! Documentation generator tests (C-048, spec/docgen.md).
//!
//! Golden probes per format over a fixture with nesting, intents,
//! comments, constraints, defaults, deprecations, and a secret —
//! plus comment attachment, redaction, and schemaless generation.

use active_core::convert::{collect_items, doc_to_html, doc_to_man, doc_to_markdown};
use active_core::{parse, Engine};

const DOC: &str = r#"# Service configuration
# @intent: "Public HTTP port"
# @constraint: value >= 1
port = 8080
flags = [true, false]
token = secret("s3cr3t-doc")
old = "x"

schema = {
  port = Int(min = 1, max = 65535),
  flags = Array<Bool>,
  database = Table { host = String, port = Int },
}

# Database host name.
[database]
host = "db.internal" # primary, do not change
port = 5432
"#;

fn items() -> Vec<active_core::convert::DocItem> {
    let module = parse(DOC, "doc").expect("must parse");
    let (value, _) = Engine::new().evaluate(&module).expect("must evaluate");
    collect_items(&module, &value)
}

#[test]
fn doc_items_redact_material_keys_and_blob_identities() {
    use active_core::convert::collect_items_with_profile;
    use active_core::secret::SecretProfile;
    let src = "token_key = secret(\"token_key\")\n\
               payload = { token_key = true }\n\
               locator = secret(\"x-private-type\")\n\
               asset = blob(\"x-private-type\", \"public\")\n";
    let module = parse(src, "doc-keys").expect("parse");
    let engine = Engine::hermetic();
    let (value, diags, seeds) = engine.evaluate_with_seeds(&module).expect("evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    let profile = SecretProfile::for_engine(&module, &engine, &seeds);
    let items = collect_items_with_profile(&module, &value, &profile);
    assert!(
        items.iter().all(|item| !item.path.contains("token_key")),
        "a material key survived: {:?}",
        items.iter().map(|item| &item.path).collect::<Vec<_>>()
    );
    let asset = items
        .iter()
        .find(|item| item.path == "asset")
        .expect("asset item");
    assert_eq!(
        asset.value_text, "***SECRET***",
        "a material blob identity must render the marker"
    );
}

#[test]
fn doc_section_headings_redact_material_root_keys() {
    use active_core::convert::collect_items_with_profile;
    use active_core::secret::SecretProfile;
    let src = "marker = secret(\"token\")\n[token]\nok = true\n";
    let module = parse(src, "doc-section").expect("parse");
    let engine = Engine::hermetic();
    let (value, diags, seeds) = engine.evaluate_with_seeds(&module).expect("evaluate");
    assert!(diags.is_empty(), "{diags:?}");
    let profile = SecretProfile::for_engine(&module, &engine, &seeds);
    let items = collect_items_with_profile(&module, &value, &profile);
    assert!(
        items.iter().all(|item| item.section != "token"),
        "{:?}",
        items.iter().map(|item| &item.section).collect::<Vec<_>>()
    );
    let items = collect_items_with_profile(&module, &value, &profile);
    let md = doc_to_markdown("Doc", &items);
    assert!(!md.contains("## token"), "{md}");
    let html = doc_to_html("Doc", &items);
    assert!(!html.contains("<h2>token</h2>"), "{html}");
}

#[test]
fn analyze_only_doc_redacts_profile_material_match_result() {
    // The convenience API has no seed channel. Its conservative Match
    // result marker must still hide a kind-based profile-material value.
    let src = "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => a }\n";
    let module = parse(src, "doc-match-material").expect("parse");
    let mut value = indexmap::IndexMap::new();
    value.insert(
        "active_profile".to_string(),
        active_core::Value::String("p".to_string()),
    );
    value.insert("a".to_string(), active_core::Value::Int(5));
    value.insert(
        "state".to_string(),
        active_core::Value::String("idle".to_string()),
    );
    value.insert(
        "other".to_string(),
        active_core::Value::String("visible".to_string()),
    );
    value.insert("code".to_string(), active_core::Value::Int(5));
    let value = active_core::Value::Table(value);
    let items = collect_items(&module, &value);
    let code = items
        .iter()
        .find(|item| item.path == "code")
        .expect("code item");
    assert_eq!(code.value_text, "***SECRET***", "{code:?}");
    // Round-11 medium: a benign sibling must remain visible; the Match
    // result path covers its own subtree, not the whole document.
    let other = items
        .iter()
        .find(|item| item.path == "other")
        .expect("other item");
    assert_eq!(other.value_text, "visible", "{other:?}");
    let md = doc_to_markdown("Doc", &items);
    assert!(!md.contains("`5`"), "{md}");
    assert!(md.contains("visible"), "{md}");

    // Round-9 high: a Match inside an array and a Match reached through a
    // Ref/let alias must also be marked conservatively by the seed-less
    // collect_items API.
    let values = |code: active_core::Value| {
        let mut map = indexmap::IndexMap::new();
        map.insert(
            "active_profile".to_string(),
            active_core::Value::String("p".to_string()),
        );
        map.insert("a".to_string(), active_core::Value::Int(5));
        map.insert(
            "state".to_string(),
            active_core::Value::String("idle".to_string()),
        );
        map.insert(
            "other".to_string(),
            active_core::Value::String("visible".to_string()),
        );
        map.insert("code".to_string(), code);
        active_core::Value::Table(map)
    };
    let array_module = parse(
        "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = [match state { \"idle\" => a }]\n",
        "doc-match-array",
    )
    .expect("parse");
    let array_items = collect_items(
        &array_module,
        &values(active_core::Value::Array(vec![active_core::Value::Int(5)])),
    );
    let element = array_items
        .iter()
        .find(|item| item.path == "code[0]")
        .expect("array element item");
    assert_eq!(element.value_text, "***SECRET***", "{element:?}");
    let array_md = doc_to_markdown("Doc", &array_items);
    assert!(!array_md.contains("`5`"), "{array_md}");

    let alias_module = parse(
        "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\nlet cm = match state { \"idle\" => a }\ncode = cm\n",
        "doc-match-alias",
    )
    .expect("parse");
    let alias_items = collect_items(&alias_module, &values(active_core::Value::Int(5)));
    let alias_code = alias_items
        .iter()
        .find(|item| item.path == "code")
        .expect("alias code item");
    assert_eq!(alias_code.value_text, "***SECRET***", "{alias_code:?}");
    let alias_md = doc_to_markdown("Doc", &alias_items);
    assert!(!alias_md.contains("`5`"), "{alias_md}");

    // Round-10 medium: every expression that value-depends on a Match
    // (Binary, interpolation, Env fallback, comprehension) must mark the
    // mapped result path conservatively.
    let expression_cases: [(&str, &str, active_core::Value); 4] = [
        (
            "doc-match-binary",
            "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = (match state { \"idle\" => a }) + 0\n",
            active_core::Value::Int(5),
        ),
        (
            "doc-match-interp",
            "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\nlet val = match state { \"idle\" => a }\ncode = \"${val}\"\n",
            active_core::Value::String("5".to_string()),
        ),
        (
            "doc-match-env-fallback",
            "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = env.DOC_FALLBACK ?: match state { \"idle\" => a }\n",
            active_core::Value::Int(5),
        ),
        (
            "doc-match-comprehension",
            "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = [match state { \"idle\" => a } for x in [1]]\n",
            active_core::Value::Array(vec![active_core::Value::Int(5)]),
        ),
    ];
    for (name, source, code_value) in expression_cases {
        let module = parse(source, name).expect("parse");
        let items = collect_items(&module, &values(code_value));
        let wanted = if name == "doc-match-comprehension" {
            "code[0]"
        } else {
            "code"
        };
        let code = items
            .iter()
            .find(|item| item.path == wanted)
            .unwrap_or_else(|| panic!("{name}: missing {wanted} item: {items:?}"));
        assert_eq!(code.value_text, "***SECRET***", "{name}: {code:?}");
    }

    // Root Match: an empty fallback path covers every descendant path.
    let mut root_match = parse(
        "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\n",
        "doc-match-root",
    )
    .expect("parse");
    let state_node = root_match.root.expect("root");
    let state_id = match root_match.get(state_node) {
        Some(active_core::Node::Table { fields }) => *fields.get("state").expect("state"),
        _ => panic!("root"),
    };
    let arm_a = match root_match.get(state_node) {
        Some(active_core::Node::Table { fields }) => *fields.get("a").expect("a"),
        _ => panic!("root"),
    };
    let root_match_id = root_match.add_node(active_core::Node::Match {
        path: vec!["state".to_string()],
        scrutinee: state_id,
        arms: vec![active_core::ir::MatchArm {
            member: Some("idle".to_string()),
            body: arm_a,
            span: None,
        }],
    });
    root_match.root = Some(root_match_id);
    let mut root_value = indexmap::IndexMap::new();
    root_value.insert("x".to_string(), active_core::Value::Int(5));
    let root_items = collect_items(&root_match, &active_core::Value::Table(root_value));
    let root_x = root_items
        .iter()
        .find(|item| item.path == "x")
        .expect("root child item");
    assert_eq!(root_x.value_text, "***SECRET***", "{root_x:?}");

    // Round-11 medium: descendants of a Match-returning table/array are
    // redacted while a benign sibling stays visible.
    let table_module = parse(
        "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => { x = a, y = \"benign\" } }\n",
        "doc-match-return-table",
    )
    .expect("parse");
    let mut table_value = indexmap::IndexMap::new();
    let mut code_map = indexmap::IndexMap::new();
    code_map.insert("x".to_string(), active_core::Value::Int(5));
    code_map.insert(
        "y".to_string(),
        active_core::Value::String("benign".to_string()),
    );
    table_value.insert("code".to_string(), active_core::Value::Table(code_map));
    table_value.insert(
        "other".to_string(),
        active_core::Value::String("visible".to_string()),
    );
    let table_items = collect_items(&table_module, &active_core::Value::Table(table_value));
    for path in ["code.x", "code.y"] {
        let item = table_items
            .iter()
            .find(|item| item.path == path)
            .unwrap_or_else(|| panic!("{path} item: {table_items:?}"));
        assert_eq!(item.value_text, "***SECRET***", "{path}: {item:?}");
    }
    let table_other = table_items
        .iter()
        .find(|item| item.path == "other")
        .expect("table sibling");
    assert_eq!(table_other.value_text, "visible", "{table_other:?}");

    let array_module = parse(
        "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = match state { \"idle\" => [a, 1] }\n",
        "doc-match-return-array",
    )
    .expect("parse");
    let mut array_value = indexmap::IndexMap::new();
    array_value.insert(
        "code".to_string(),
        active_core::Value::Array(vec![active_core::Value::Int(5), active_core::Value::Int(1)]),
    );
    array_value.insert(
        "other".to_string(),
        active_core::Value::String("visible".to_string()),
    );
    let array_items = collect_items(&array_module, &active_core::Value::Table(array_value));
    for path in ["code[0]", "code[1]"] {
        let item = array_items
            .iter()
            .find(|item| item.path == path)
            .unwrap_or_else(|| panic!("{path} item: {array_items:?}"));
        assert_eq!(item.value_text, "***SECRET***", "{path}: {item:?}");
    }
    let array_other = array_items
        .iter()
        .find(|item| item.path == "other")
        .expect("array sibling");
    assert_eq!(array_other.value_text, "visible", "{array_other:?}");

    // Round-12 low: an alias Ref around a table containing a Match is
    // also a container wrapper; only the Match result path is marked,
    // so the benign sibling stays visible through both the table and
    // its alias while the Match field redacts everywhere.
    let wrapper_module = parse(
        "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = 5 }\nschema = { state = Enum(\"idle\") }\nstate = \"idle\"\ncode = { m = match state { \"idle\" => a }, other = \"visible\" }\nalias = code\n",
        "doc-match-container-alias",
    )
    .expect("parse");
    let mut inner = indexmap::IndexMap::new();
    inner.insert("m".to_string(), active_core::Value::Int(5));
    inner.insert(
        "other".to_string(),
        active_core::Value::String("visible".to_string()),
    );
    let inner = active_core::Value::Table(inner);
    let mut wrapper_value = indexmap::IndexMap::new();
    wrapper_value.insert(
        "active_profile".to_string(),
        active_core::Value::String("p".to_string()),
    );
    wrapper_value.insert("a".to_string(), active_core::Value::Int(5));
    wrapper_value.insert(
        "state".to_string(),
        active_core::Value::String("idle".to_string()),
    );
    wrapper_value.insert("code".to_string(), inner.clone());
    wrapper_value.insert("alias".to_string(), inner);
    let wrapper_items = collect_items(&wrapper_module, &active_core::Value::Table(wrapper_value));
    for path in ["code.m", "alias.m"] {
        let item = wrapper_items
            .iter()
            .find(|item| item.path == path)
            .unwrap_or_else(|| panic!("{path} item: {wrapper_items:?}"));
        assert_eq!(item.value_text, "***SECRET***", "{path}: {item:?}");
    }
    for path in ["code.other", "alias.other"] {
        let item = wrapper_items
            .iter()
            .find(|item| item.path == path)
            .unwrap_or_else(|| panic!("{path} item: {wrapper_items:?}"));
        assert_eq!(item.value_text, "visible", "{path}: {item:?}");
    }
}

#[test]
fn markdown_renders_types_values_and_prose() {
    let md = doc_to_markdown("Service", &items());
    for probe in [
        "# Service",
        "## General",
        "### port",
        "**Type:** Int",
        "`8080`",
        "Public HTTP port",
        "value >= 1",
        "min 1",
        "max 65535",
        "## database",
        "### database.host",
        "primary, do not change",
        "Database host name.",
        "Array<Bool>",
        "array[2]",
    ] {
        assert!(md.contains(probe), "missing {probe}:\n{md}");
    }
    // Array elements resolve to the element type, not the array.
    assert!(md.contains("### flags[0]"), "{md}");
    let items = items();
    let element = items
        .iter()
        .find(|item| item.path == "flags[0]")
        .expect("element");
    assert_eq!(element.type_text, "Bool", "{element:?}");
    // Annotation payloads render once, parsed — never echoed raw.
    assert!(!md.contains("@intent:"), "{md}");
    assert!(!md.contains("@constraint:"), "{md}");
}

#[test]
fn html_is_searchable_and_escaped() {
    let html = doc_to_html("Service", &items());
    for probe in [
        "id=\"q\"",
        "class=\"field\"",
        "querySelectorAll('.field')",
        "Public HTTP port",
        "<h2>database</h2>",
    ] {
        assert!(html.contains(probe), "missing {probe}:\n{html}");
    }
    // No raw markup leaks through content (see html_escapes_content).
}

#[test]
fn html_escapes_content() {
    let module = parse("x = \"<b>&\\\"\" \n", "doc").expect("must parse");
    let (value, _) = Engine::new().evaluate(&module).expect("must evaluate");
    let items = collect_items(&module, &value);
    let html = doc_to_html("T", &items);
    assert!(!html.contains("<b>&"), "{html}");
    assert!(html.contains("&lt;b&gt;&amp;"), "{html}");
}

#[test]
fn man_pages_use_requests_and_escape() {
    let man = doc_to_man("service", &items());
    for probe in [
        ".TH \"SERVICE\" 5",
        ".SH NAME",
        ".SH FIELDS",
        ".TP",
        "database.host",
    ] {
        assert!(man.contains(probe), "missing {probe}:\n{man}");
    }
}

#[test]
fn secrets_redact_in_every_format() {
    let items = items();
    let md = doc_to_markdown("T", &items);
    let html = doc_to_html("T", &items);
    let man = doc_to_man("T", &items);
    for output in [&md, &html, &man] {
        assert!(!output.contains("s3cr3t-doc"), "{output}");
        assert!(output.contains("***SECRET***"), "{output}");
    }
}

#[test]
fn schemaless_documents_still_generate() {
    let module = parse("port = 1\n[server]\nhost = \"h\"\n", "doc").expect("must parse");
    let (value, _) = Engine::new().evaluate(&module).expect("must evaluate");
    let items = collect_items(&module, &value);
    let md = doc_to_markdown("Plain", &items);
    assert!(md.contains("**Type:** Int"), "{md}");
    assert!(md.contains("## server"), "{md}");
}

#[test]
fn items_cover_nested_and_array_paths() {
    let module = parse(
        "servers = [{ host = \"a\" }, { host = \"b\" }]\n[db]\nport = 1\n",
        "doc",
    )
    .expect("must parse");
    let (value, _) = Engine::new().evaluate(&module).expect("must evaluate");
    let items = collect_items(&module, &value);
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    for expected in ["servers", "servers[0]", "servers[0].host", "db", "db.port"] {
        assert!(paths.contains(&expected), "{paths:?}");
    }
}

#[test]
fn markdown_surfaces_schema_description_and_deprecated() {
    // spec/schema-extensions.md §2: description metadata and the
    // standardized deprecated message must render in docgen output.
    let module = parse(
        "schema = {\n  host = String(description = \"DNS name.\", deprecated = \"use fqdn\"),\n}\nhost = \"x\"\n",
        "doc",
    )
    .expect("must parse");
    let (value, _) = Engine::new().evaluate(&module).expect("must evaluate");
    let md = doc_to_markdown("Net", &collect_items(&module, &value));
    assert!(md.contains("DNS name."), "{md}");
    assert!(md.contains("use fqdn"), "{md}");
    // Same DocItem feeds every format: pin HTML and man too.
    let items = collect_items(&module, &value);
    let html = doc_to_html("Net", &items);
    assert!(html.contains("DNS name."), "{html}");
    assert!(html.contains("use fqdn"), "{html}");
    let man = doc_to_man("Net", &items);
    assert!(man.contains("DNS name."), "{man}");
    assert!(man.contains("use fqdn"), "{man}");
}

#[test]
fn doc_redacts_secret_text_quoted_in_an_intent() {
    // Review 64: annotation and comment prose renders through docgen,
    // so a quoted locator must redact there too.
    let src =
        "token = secret(\"s3cr3t-doc\")\n# @intent: \"the token is s3cr3t-doc\"\nname = \"x\"\n";
    let module = parse(src, "doc").expect("parse");
    let (value, _) = Engine::new().evaluate(&module).expect("evaluate");
    let items = collect_items(&module, &value);
    let md = doc_to_markdown("Service", &items);
    assert!(!md.contains("s3cr3t-doc"), "{md}");
}

#[test]
fn doc_redacts_schema_prose_that_quotes_a_secret() {
    // Review 65: deprecated reasons, patterns, and defaults are
    // authored text too.
    let src = "token = secret(\"s3cr3t-doc\")\nschema = { host = String(deprecated = \"use s3cr3t-doc instead\") }\nhost = \"x\"\n";
    let module = parse(src, "doc").expect("parse");
    let (value, _) = Engine::new().evaluate(&module).expect("evaluate");
    let raw = active_core::convert::value_to_pretty_json(&value);
    let items = collect_items(&module, &value);
    let md = doc_to_markdown("Service", &items);
    assert!(!md.contains("s3cr3t-doc"), "{md} / {raw}");
}

#[test]
fn docgen_stays_linear_with_many_secrets_and_fields() {
    // Regression for the quadratic docgen path: `redact_every_occurrence`
    // rebuilt a full redactor (and its automata) per prose field. The old
    // implementation took ~22 s on a 800-secret/310 KB probe; this
    // 200-secret/3000-field probe must stay well under 10 s.
    let mut src = String::new();
    for i in 0..300 {
        src.push_str(&format!("let s{i} = secret(\"secret-value-{i:04}\")\n"));
    }
    src.push_str("schema = {\n");
    for i in 0..3000 {
        src.push_str(&format!(
            "  f{i} = String(description = \"prose field {i}\") \n"
        ));
    }
    src.push_str("}\n");
    for i in 0..3000 {
        src.push_str(&format!("f{i} = \"value {i}\"\n"));
    }
    let module = parse(&src, "doc-perf").expect("perf document parses");
    let mut engine = Engine::new();
    // Setup only: the shipped 100 ms wall limit is the wrong guard for a
    // 3000-field fixture on a loaded runner, and this test measures the
    // docgen walk below, not evaluation latency.
    engine.budget.max_wall_ms = 10_000;
    let (value, _) = engine.evaluate(&module).expect("perf document evaluates");
    let profile = active_core::secret::SecretProfile::analyze(&module);
    let started = std::time::Instant::now();
    let items = active_core::convert::collect_items_with_profile(&module, &value, &profile);
    let elapsed = started.elapsed();
    assert!(items.len() >= 3000, "items: {}", items.len());
    assert!(
        // The pre-fix implementation took ~22 s; the comment above targets
        // "well under 10 s", and a loaded CI runner must not flake a
        // regression guard whose signal is a magnitude apart.
        elapsed < std::time::Duration::from_secs(10),
        "docgen is not linear: {elapsed:?} for 300 secrets / 3000 fields"
    );
}
