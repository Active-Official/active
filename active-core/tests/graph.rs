//! Dependency-graph query tests (C-049, spec/graph.md).
//!
//! Impact/why traversals on chains, diamonds, and isolated keys;
//! unknown-key errors; format snapshots and re-parse validity;
//! byte determinism across runs.

use active_core::{graph, parse};

const GRAPH_DOC: &str = "let base = 1\n[a]\nx = base\ny = x\nw = x\n[b]\nq = 1\nsolo = 1\n";

fn module() -> active_core::Module {
    parse(GRAPH_DOC, "graph").expect("must parse")
}

#[test]
fn impact_follows_transitive_dependents() {
    let module = module();
    let base = graph::resolve_key(&module, "base").expect("base");
    let paths = graph::impact_paths(&module, base);
    // Exact: containers (tables, root) are excluded by design.
    assert_eq!(paths, ["a.w", "a.x", "a.y"]);
    let x = graph::resolve_key(&module, "a.x").expect("a.x");
    assert_eq!(graph::impact_paths(&module, x), ["a.w", "a.y"]);
}

#[test]
fn an_empty_impact_records_the_container_exclusion() {
    // LANG-G-016: `paths` stays the consumer list, but the walk records
    // that tables were excluded, so an empty answer is distinguishable
    // from "nothing depends on this".
    let module = module();
    let solo = graph::resolve_key(&module, "b.solo").expect("b.solo");
    let impact = graph::impact_paths_detailed(&module, solo);
    assert!(impact.paths.is_empty());
    assert!(impact.table_dependents_excluded);
    let base = graph::resolve_key(&module, "base").expect("base");
    let impact = graph::impact_paths_detailed(&module, base);
    assert_eq!(impact.paths, ["a.w", "a.x", "a.y"]);
    assert!(impact.table_dependents_excluded);
    assert_eq!(graph::impact_paths(&module, base), impact.paths);
}

#[test]
fn why_follows_transitive_dependencies() {
    let module = module();
    let y = graph::resolve_key(&module, "a.y").expect("a.y");
    assert_eq!(graph::why_paths(&module, y), ["a.x", "base"]);
}

#[test]
fn isolated_keys_answer_empty_and_unknown_keys_resolve_none() {
    let module = module();
    let solo = graph::resolve_key(&module, "b.solo").expect("b.solo");
    assert!(graph::impact_paths(&module, solo).is_empty());
    assert!(graph::why_paths(&module, solo).is_empty());
    assert!(graph::resolve_key(&module, "nowhere").is_none());
    assert!(graph::resolve_key(&module, "a.nowhere").is_none());
}

#[test]
fn renderings_are_deterministic_and_valid() {
    let module = module();
    let mermaid = graph::to_mermaid(&module);
    assert!(mermaid.starts_with("flowchart TD\n"), "{mermaid}");
    assert!(mermaid.contains("-->"), "{mermaid}");
    let dot = graph::to_dot(&module);
    assert!(dot.starts_with("digraph active {"), "{dot}");
    assert!(dot.contains("->"), "{dot}");
    let json = graph::to_graph_json(&module);
    assert!(json["nodes"].as_array().expect("nodes").len() > 3);
    assert!(!json["edges"].as_array().expect("edges").is_empty());
    // Same input, same bytes — twice.
    assert_eq!(mermaid, graph::to_mermaid(&module));
    assert_eq!(dot, graph::to_dot(&module));
    assert_eq!(json, graph::to_graph_json(&module));
}

#[test]
fn graph_output_never_carries_values() {
    // Labels are names only: a secret value flowing through the
    // graph must not appear in any rendering.
    let module = parse(
        "token = secret(\"s3cr3t-graph\")\nurl = \"https://x\"\n",
        "graph",
    )
    .expect("must parse");
    let flat = format!(
        "{}{}{}",
        graph::to_mermaid(&module),
        graph::to_dot(&module),
        graph::to_graph_json(&module)
    );
    assert!(!flat.contains("s3cr3t-graph"), "{flat}");
    assert!(flat.contains("token"), "{flat}");
}

#[test]
fn node_labels_prefer_paths_then_bindings() {
    let module = module();
    let base = graph::resolve_key(&module, "base").expect("base");
    assert_eq!(graph::node_label(&module, base), "base");
    let x = graph::resolve_key(&module, "a.x").expect("a.x");
    assert_eq!(graph::node_label(&module, x), "a.x");
    // Unmapped internals keep the spec'd `node{id}` form (spec/graph.md).
    let internal = (0..module.arena.len() as u32)
        .map(active_core::ir::NodeId)
        .find(|id| graph::node_label(&module, *id).starts_with("node"))
        .expect("an internal node has a node{id} label");
    assert_eq!(
        graph::node_label(&module, internal),
        format!("node{}", internal.0)
    );
}

#[test]
fn renderings_are_byte_identical_to_the_reference_format() {
    // LANG-K-007: the exporters now write into the buffer instead of
    // allocating a String per line. The bytes must not change, so this
    // rebuilds the documented format from the same sorted node/edge lists
    // and compares.
    let module = module();
    let json = graph::to_graph_json(&module);
    let nodes: Vec<(String, String)> = json["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|n| {
            (
                n["id"].as_str().expect("id").to_string(),
                n["label"].as_str().expect("label").to_string(),
            )
        })
        .collect();
    let edges: Vec<(String, String)> = json["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .map(|e| {
            (
                e["from"].as_str().expect("from").to_string(),
                e["to"].as_str().expect("to").to_string(),
            )
        })
        .collect();
    let mut mermaid = String::from("flowchart TD\n");
    for (id, label) in &nodes {
        mermaid.push_str(&format!("    {id}[\"{label}\"]\n"));
    }
    for (from, to) in &edges {
        mermaid.push_str(&format!("    {from} --> {to}\n"));
    }
    assert_eq!(graph::to_mermaid(&module), mermaid);

    let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut dot = String::from("digraph active {\n");
    for (id, label) in &nodes {
        dot.push_str(&format!("    \"{id}\" [label=\"{}\"];\n", escape(label)));
    }
    for (from, to) in &edges {
        dot.push_str(&format!("    \"{from}\" -> \"{to}\";\n"));
    }
    dot.push_str("}\n");
    assert_eq!(graph::to_dot(&module), dot);
}

#[test]
fn graph_labels_and_paths_redact_a_material_binding_name() {
    // SOLID-014: a 2-byte secret names a `let`; every graph surface must
    // show the marker, not the name, and keep the structure.
    let src = "let q7 = 1\na:\n  x: q7\n  q7: 2\ns = secret(\"q7\")\npublic = 3\n";
    let module = parse(src, "graph-secret").expect("parse");
    let binding = module.bindings.get("q7").copied().expect("binding");

    assert_eq!(graph::node_label(&module, binding), "***SECRET***");

    let mermaid = graph::to_mermaid(&module);
    assert!(!mermaid.contains("q7"), "{mermaid}");
    assert!(mermaid.contains("***SECRET***"), "{mermaid}");
    assert!(mermaid.contains("flowchart TD"), "{mermaid}");

    let dot = graph::to_dot(&module);
    assert!(!dot.contains("q7"), "{dot}");
    assert!(dot.contains("***SECRET***"), "{dot}");

    let json = graph::to_graph_json(&module).to_string();
    assert!(!json.contains("q7"), "{json}");
    assert!(json.contains("***SECRET***"), "{json}");

    // A path segment that is material redacts; the edge structure stays.
    let x = graph::resolve_key(&module, "a.x").expect("a.x");
    let why = graph::why_paths(&module, x);
    assert!(why.iter().any(|p| p == "a.***SECRET***"), "{why:?}");
    assert!(!why.iter().any(|p| p.contains("q7")), "{why:?}");
}

#[test]
fn graph_labels_keep_a_document_without_secrets() {
    let module = module();
    let base = graph::resolve_key(&module, "base").expect("base");
    assert_eq!(graph::node_label(&module, base), "base");
    let mermaid = graph::to_mermaid(&module);
    assert!(mermaid.contains("a.x"), "{mermaid}");
    assert!(!mermaid.contains("***SECRET***"), "{mermaid}");
}

#[test]
fn every_schema_argument_slot_has_a_dependency_edge() {
    // SOLID-067: a computed expression in format/requires/
    // enum_descriptions/blob_media_type/blob_max_size/description and a
    // OneOf branch must be visible to the dependency graph.
    let src = "let v = \"prod\"\nlet n = 10\nschema = {\n  mode = String(description = v),\n  x = Int(requires = v, default = n),\n  y = String(format = v),\n  z = Blob(media_type = v, max_size = n),\n  e = Enum(\"red\", \"blue\", descriptions = [v, v]),\n  o = OneOf(Int(min = n), String),\n}\n";
    let module = parse(src, "schema-graph").expect("parse");
    let schema = module.schema.expect("root schema");
    let active_core::ir::Node::SchemaTable { fields, .. } = module.get(schema).expect("schema")
    else {
        panic!("root is a schema table")
    };
    let field_graph = |name: &str| {
        module
            .node_to_graph
            .get(&fields[name])
            .copied()
            .unwrap_or_else(|| panic!("{name} has a graph node"))
    };
    for name in ["mode", "x", "y", "z", "e"] {
        let active_core::ir::Node::SchemaField { field } = module.get(fields[name]).expect("field")
        else {
            panic!("{name} is a schema field")
        };
        let target = field_graph(name);
        for arg in [
            field.description,
            field.requires,
            field.default,
            field.format,
            field.enum_descriptions,
            field.blob_media_type,
            field.blob_max_size,
        ]
        .into_iter()
        .flatten()
        {
            let source = module.node_to_graph.get(&arg).copied().expect("arg graph");
            assert!(
                module.graph.contains_edge(source, target),
                "{name}: missing edge for schema argument {arg:?}"
            );
        }
    }
    let active_core::ir::Node::SchemaField { field: disjunction } =
        module.get(fields["o"]).expect("field")
    else {
        panic!("o is a schema field")
    };
    let target = field_graph("o");
    for branch in &disjunction.one_of {
        let source = module
            .node_to_graph
            .get(branch)
            .copied()
            .expect("branch graph");
        assert!(
            module.graph.contains_edge(source, target),
            "a OneOf branch must have an edge to its field"
        );
    }
}
