//! Tooling-surface tests (LSP.008/009/010, LSP.007): formatting,
//! symbols, completion depth, semantic-token classes, and code-action
//! plans. These drive the shipped analysis functions the server calls.

use active_ls::analysis::{self, Doc};
use lsp_types::{Position, Range, Url};

fn open(text: &str) -> Doc {
    analysis::open_doc(
        Url::parse("file:///tooling.active").expect("url"),
        text.to_string(),
        1,
        None,
    )
}

#[test]
fn range_formatting_refuses_a_document_that_needs_repair() {
    // A healed parse is never rewritten (LANG-D-001): the repair would be
    // baked into the buffer by a range edit too, not only by a full one.
    let doc = open("port = \"abc\nsecond=2\n");
    assert!(!doc.module.healing.is_empty(), "fixture must heal");
    assert!(
        analysis::formatting_edits(&doc).is_empty(),
        "full formatting must refuse a healed document"
    );
    let edits = analysis::range_formatting_edits(
        &doc,
        Range {
            start: Position {
                line: 1,
                character: 0,
            },
            end: Position {
                line: 1,
                character: 8,
            },
        },
    );
    assert!(edits.is_empty(), "range formatting refused: {edits:?}");
}

#[test]
fn formatting_edits_are_canonical_and_idempotent() {
    let doc = open("port=8080\n");
    let edits = analysis::formatting_edits(&doc);
    assert_eq!(edits.len(), 1, "unformatted text needs one edit");
    assert_eq!(edits[0].new_text, "port = 8080\n");

    let canonical = open("port = 8080\n");
    assert!(
        analysis::formatting_edits(&canonical).is_empty(),
        "canonical text yields no edit"
    );
}

#[test]
fn range_formatting_stays_inside_the_selection() {
    let doc = open("[app]\nport=8080\nname = \"x\"\n");
    let range = Range {
        start: Position {
            line: 1,
            character: 0,
        },
        end: Position {
            line: 2,
            character: 8,
        },
    };
    let edits = analysis::range_formatting_edits(&doc, range);
    assert_eq!(edits.len(), 1, "changed hunk inside range");
    for edit in &edits {
        assert!(edit.range.start.line >= 1, "{edit:?}");
        assert!(edit.range.end.line <= 2, "{edit:?}");
        assert!(edit.new_text.contains("port = 8080"), "{edit:?}");
    }
    // A selection far from the hunk yields nothing.
    let elsewhere = Range {
        start: Position {
            line: 0,
            character: 0,
        },
        end: Position {
            line: 0,
            character: 4,
        },
    };
    assert!(analysis::range_formatting_edits(&doc, elsewhere).is_empty());
}

#[test]
fn document_symbols_cover_paths_and_bindings() {
    let doc = open("let limit = 3\n[server]\nhost = \"x\"\nport = limit\n");
    let symbols = analysis::document_symbols(&doc);
    let names: Vec<&str> = symbols.iter().map(|s| s.name.as_str()).collect();
    for expected in ["server", "host", "port", "limit"] {
        assert!(names.contains(&expected), "missing {expected}: {names:?}");
    }
    assert!(symbols
        .iter()
        .any(|s| s.container_name.as_deref() == Some("server")));
}

#[test]
fn a_let_binding_is_one_symbol_and_duration_spans_cover_the_unit() {
    // LANG-G-019: the binding's value node also appears in value_paths, so
    // `api_base` used to be emitted twice (FIELD and VARIABLE, identical
    // ranges); and a duration symbol spanned only the digits.
    let doc = open("let api_base = \"x\"\ntimeout = 5s\n");
    let symbols = analysis::document_symbols(&doc);
    let bindings: Vec<_> = symbols.iter().filter(|s| s.name == "api_base").collect();
    assert_eq!(bindings.len(), 1, "one binding entry: {symbols:?}");
    assert_eq!(bindings[0].kind, lsp_types::SymbolKind::VARIABLE);
    let timeout = symbols
        .iter()
        .find(|s| s.name == "timeout")
        .expect("timeout symbol");
    assert_eq!(
        (
            timeout.location.range.start.character,
            timeout.location.range.end.character
        ),
        (10, 12),
        "the span covers `5s`, not just `5`: {timeout:?}"
    );
}

#[test]
fn workspace_symbols_filter_by_query() {
    let a = open("[server]\nhost = \"x\"\n");
    let b = open("[cache]\nttl = 5\n");
    let all = analysis::workspace_symbols([&a, &b].into_iter(), "");
    assert!(all.len() >= 4, "{all:?}");
    let filtered = analysis::workspace_symbols([&a, &b].into_iter(), "host");
    assert!(
        filtered.iter().all(|s| s.name.contains("host")),
        "{filtered:?}"
    );
    assert!(!filtered.is_empty());
}

#[test]
fn completion_offers_units_and_mode_keys() {
    // Unit completion inserts after the digits without replacing them.
    let doc = open("timeout = 30");
    let items = analysis::completion_at(&doc, 0, 12);
    assert!(
        items.iter().any(|i| i.label == "ms"),
        "units offered: {:?}",
        items.iter().map(|i| &i.label).collect::<Vec<_>>()
    );
    let ms = items.iter().find(|i| i.label == "ms").expect("ms item");
    match ms.text_edit.as_ref() {
        Some(lsp_types::CompletionTextEdit::Edit(edit)) => {
            assert_eq!(edit.range.start.character, 12, "zero-width insertion");
            assert_eq!(edit.range.end.character, 12);
        }
        other => panic!("expected a text edit, got {other:?}"),
    }

    // Root-level metadata keys complete by prefix.
    let doc = open("active_");
    let items = analysis::completion_at(&doc, 0, 7);
    let labels: Vec<&str> = items.iter().map(|i| i.label.as_str()).collect();
    assert!(labels.contains(&"active_mode"), "{labels:?}");
    assert!(labels.contains(&"active_capabilities"), "{labels:?}");
}

#[test]
fn semantic_tokens_classify_secret_mode_blob_schema() {
    let legend = analysis::token_legend();
    let types: Vec<String> = legend
        .token_types
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    for custom in ["secret", "mode", "contentAddressed", "schema"] {
        assert!(types.iter().any(|t| t == custom), "legend lacks {custom}");
    }
    let secret_idx = types.iter().position(|t| t == "secret").unwrap() as u32;
    let mode_idx = types.iter().position(|t| t == "mode").unwrap() as u32;
    let ca_idx = types.iter().position(|t| t == "contentAddressed").unwrap() as u32;
    let schema_idx = types.iter().position(|t| t == "schema").unwrap() as u32;

    let text = "active_mode = \"data\"\nschema = { a = Int }\nlet pw = secret(\"x\")\nid = blob(\"text/plain\", \"hi\")\n";
    let tokens = analysis::semantic_tokens_absolute(text);
    let have = |idx: u32| tokens.iter().any(|t| t.3 == idx);
    assert!(have(mode_idx), "mode marker classified: {tokens:?}");
    assert!(have(schema_idx), "schema classified: {tokens:?}");
    assert!(have(secret_idx), "secret classified: {tokens:?}");
    assert!(have(ca_idx), "blob classified: {tokens:?}");
}

#[test]
fn code_actions_offer_mode_marker_and_repair_plan() {
    let doc = open("port=8080\n");
    let actions = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    let titles: Vec<&str> = actions.iter().map(|a| a.title.as_str()).collect();
    assert!(
        titles.iter().any(|t| t.contains("active_mode")),
        "mode marker action: {titles:?}"
    );

    let broken = open("schema = { port = Int(default = 8080) }\n");
    let plan = analysis::code_actions(
        &broken,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    assert!(
        plan.iter().any(|a| a.title.contains("repair plan")),
        "multi-step plan action: {:?}",
        plan.iter().map(|a| &a.title).collect::<Vec<_>>()
    );
}

#[test]
fn formatting_refuses_broken_documents() {
    let doc = open("port=8080\nbad = = 2\n");
    assert!(
        analysis::formatting_edits(&doc).is_empty(),
        "a document with parse errors must not be reformatted"
    );
    let full = Range {
        start: Position {
            line: 0,
            character: 0,
        },
        end: Position {
            line: 2,
            character: 0,
        },
    };
    assert!(analysis::range_formatting_edits(&doc, full).is_empty());
}

#[test]
fn annotation_action_skips_multiline_string_bodies() {
    let doc = open("sql = \"\"\"\nselect a = b\n\"\"\"\n");
    let body = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 1,
                character: 0,
            },
            end: Position {
                line: 1,
                character: 0,
            },
        },
    );
    assert!(
        !body.iter().any(|a| a.title.contains("ai_immutable")),
        "annotating a string body rewrites the value: {body:?}"
    );
    let opening = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    assert!(
        opening.iter().any(|a| a.title.contains("ai_immutable")),
        "the binding line stays annotatable: {opening:?}"
    );
}

#[test]
fn mode_marker_action_respects_a_bom() {
    let doc = open("\u{feff}port = 1\n");
    let actions = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    let action = actions
        .iter()
        .find(|a| a.title.contains("active_mode"))
        .expect("mode action");
    let edit = action
        .edit
        .as_ref()
        .and_then(|workspace| workspace.changes.as_ref())
        .and_then(|changes| changes.values().next())
        .and_then(|edits| edits.first())
        .expect("edit");
    assert_eq!(edit.range.start.character, 1, "insert after the BOM");
}

#[test]
fn annotation_action_handles_escaped_delimiters_and_comments() {
    // `\"""` is an escaped quote plus two quotes, not a closing fence:
    // the lexer keeps the body open, and the action must skip it.
    let doc = open("sql = \"\"\"\nselect '\\\"\"\"' as q\nport = 1\n\"\"\"\n");
    let body = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 2,
                character: 0,
            },
            end: Position {
                line: 2,
                character: 0,
            },
        },
    );
    assert!(
        !body.iter().any(|a| a.title.contains("ai_immutable")),
        "escaped quote must not close the string: {body:?}"
    );
    // A fence inside a comment does not open a string.
    let doc = open("# use \"\"\" fences\nport = 1\n");
    let actions = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 1,
                character: 0,
            },
            end: Position {
                line: 1,
                character: 0,
            },
        },
    );
    assert!(
        actions.iter().any(|a| a.title.contains("ai_immutable")),
        "a comment fence must not suppress the action: {actions:?}"
    );
}

#[test]
fn formatting_preserves_includes_without_inlining() {
    let dir = std::env::temp_dir().join(format!("active-lsp-fmt-inc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("inc.active"), "host = \"included\"\nport = 8080\n").expect("include");
    let main = dir.join("main.active");
    let text = "include \"inc.active\"\nlocal=1\n";
    std::fs::write(&main, text).expect("main");
    let uri = Url::from_file_path(&main).expect("file url");
    let doc = analysis::open_doc(uri, text.to_string(), 1, None);
    let edits = analysis::formatting_edits(&doc);
    assert_eq!(edits.len(), 1, "unformatted local line needs one edit");
    let formatted = &edits[0].new_text;
    assert!(
        formatted.contains("include \"inc.active\""),
        "include statement preserved: {formatted:?}"
    );
    assert!(
        !formatted.contains("host") && !formatted.contains("8080"),
        "included keys must not be inlined into the buffer: {formatted:?}"
    );
    let range = Range {
        start: Position {
            line: 0,
            character: 0,
        },
        end: Position {
            line: 1,
            character: 0,
        },
    };
    for edit in analysis::range_formatting_edits(&doc, range) {
        assert!(
            !edit.new_text.contains("host") && !edit.new_text.contains("8080"),
            "range formatting inlined includes: {:?}",
            edit.new_text
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn repair_action_uses_included_schema_and_stays_in_the_buffer() {
    let dir = std::env::temp_dir().join(format!("active-lsp-repair-inc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(
        dir.join("schema.active"),
        "schema = { port = Int(default = 8080) }\n",
    )
    .expect("include");
    let main = dir.join("main.active");
    let text = "include \"schema.active\"\nname = \"x\"\n";
    std::fs::write(&main, text).expect("main");
    let uri = Url::from_file_path(&main).expect("file url");
    let doc = analysis::open_doc(uri, text.to_string(), 1, None);
    let actions = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    let repair = actions
        .iter()
        .find(|action| action.title.contains("repair plan"))
        .unwrap_or_else(|| panic!("no repair plan from an included schema: {actions:?}"));
    let edit = repair
        .edit
        .as_ref()
        .and_then(|workspace| workspace.changes.as_ref())
        .and_then(|changes| changes.values().next())
        .and_then(|edits| edits.first())
        .expect("repair edit");
    assert!(
        edit.new_text.contains("@patch(\"port\", 8080)"),
        "included schema must drive the plan: {:?}",
        edit.new_text
    );
    assert!(
        !edit.new_text.contains("schema = {"),
        "included schema must not be copied into the buffer: {:?}",
        edit.new_text
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn untitled_buffers_do_not_read_includes_from_disk() {
    let doc = analysis::open_doc(
        Url::parse("untitled:hermetic").expect("url"),
        "include \"definitely-not-here.active\"\nlocal = 1\n".to_string(),
        1,
        None,
    );
    assert!(
        doc.parse_diags.is_empty(),
        "an untitled include must not be loaded: {:?}",
        doc.parse_diags
    );
    let value = doc.value.as_ref().expect("value");
    let active_core::Value::Table(map) = value else {
        panic!("expected a table, got {value:?}");
    };
    assert!(matches!(map.get("local"), Some(active_core::Value::Int(1))));
    assert!(!map.contains_key("included_key"), "{map:?}");
}

#[test]
fn analysis_and_repair_ignore_ambient_environment() {
    // H3 regression: the server engine is hermetic. Setting a process
    // variable must not change the evaluated tree or a repair action.
    std::env::set_var("ACTIVE_LSP_REPAIR_PROBE", "from-ambient");
    let doc = open("p = env.ACTIVE_LSP_REPAIR_PROBE\nname = p ?: \"fallback\"\n");
    let value = doc.value.as_ref().expect("evaluated value");
    let active_core::Value::Table(map) = value else {
        panic!("expected a table, got {value:?}");
    };
    assert!(
        matches!(map.get("p"), Some(active_core::Value::Null)),
        "ambient environment reached analysis: {map:?}"
    );
    let actions = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    for action in &actions {
        let rendered = format!("{action:?}");
        assert!(
            !rendered.contains("from-ambient"),
            "repair action used ambient state: {rendered}"
        );
    }
    std::env::remove_var("ACTIVE_LSP_REPAIR_PROBE");
}

#[test]
fn inlay_hints_withhold_material_values() {
    // A plain number used as a secret locator must not publish its
    // normalized value in a hint.
    let doc = open("let x = 42\nk = secret(x)\nq = 1ms * x\n");
    let hints = analysis::inlay_hints(&doc, None);
    for hint in &hints {
        let label = format!("{:?}", hint.label);
        assert!(!label.contains("42"), "inlay hint leaked material: {label}");
    }
    assert!(!hints.is_empty(), "hints expected for a valid document");

    // Review round 12: a material Match result path must not publish its
    // normalized duration value either. The conservative Match marking
    // covers the result path even though the selection is not replayed.
    let doc = open(
        "schema = { state = Enum(\"idle\") }\nstate = \"idle\"\ns = secret.env(\"TOK\")\nbudget = env.TOK ?: 500ms\ncode = match state { \"idle\" => budget }\n",
    );
    let hints = analysis::inlay_hints(&doc, None);
    for hint in &hints {
        let label = format!("{:?}", hint.label);
        assert!(
            !label.contains("500 ms"),
            "inlay leaked a material Match result: {label}"
        );
    }
}

#[test]
fn document_symbols_exclude_included_files() {
    let dir = std::env::temp_dir().join(format!("active-lsp-symbols-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("inc.active"), "host = \"included\"\n").expect("include");
    let main = dir.join("main.active");
    let text = "include \"inc.active\"\nport = 1\n";
    std::fs::write(&main, text).expect("main");
    let uri = Url::from_file_path(&main).expect("file url");
    let doc = analysis::open_doc(uri, text.to_string(), 1, None);
    let symbols = analysis::document_symbols(&doc);
    let names: Vec<&str> = symbols.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"port"), "{names:?}");
    assert!(
        !names.contains(&"host"),
        "included symbols must not be attributed to the open document: {names:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn mode_marker_action_uses_exact_key() {
    let lookalike = open("active_mode_extra = 1\n");
    let actions = analysis::code_actions(
        &lookalike,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    assert!(
        actions.iter().any(|a| a.title.contains("active_mode")),
        "lookalike key must not suppress the marker action"
    );
    let real = open("active_mode = \"data\"\n");
    let actions = analysis::code_actions(
        &real,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    assert!(!actions.iter().any(|a| a.title.contains("Set active_mode")));

    // A nested key with the same name is data, not a root marker.
    let nested = open("[server]\nactive_mode = \"data\"\n");
    let actions = analysis::code_actions(
        &nested,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    assert!(
        actions.iter().any(|a| a.title.contains("active_mode")),
        "nested marker must not suppress the root action"
    );
}

#[test]
fn style_conversion_is_withheld_for_broken_documents() {
    let doc = open("port=8080\nbad = = 2\n");
    let actions = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 6,
            },
        },
    );
    assert!(
        !actions.iter().any(|a| a.title.starts_with("Convert to")),
        "style conversion must not rewrite a broken buffer: {:?}",
        actions.iter().map(|a| &a.title).collect::<Vec<_>>()
    );
}

#[test]
fn annotation_action_skips_plain_string_bodies() {
    // F7 (round 22): plain double-quoted strings may span physical
    // lines too; a continuation line is value text, never a binding.
    let doc = open("x = \"abc\nport = 1\ndef\"\n");
    let actions = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 1,
                character: 0,
            },
            end: Position {
                line: 1,
                character: 0,
            },
        },
    );
    assert!(
        !actions
            .iter()
            .any(|action| action.title.contains("@ai_immutable")),
        "annotating a string body rewrites the value: {actions:?}"
    );
}

#[test]
fn annotation_action_respects_a_bom() {
    let doc = open("\u{feff}port = 1\n");
    let actions = analysis::code_actions(
        &doc,
        Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        },
    );
    let edit = actions
        .iter()
        .find(|action| action.title.contains("@ai_immutable"))
        .and_then(|action| action.edit.as_ref())
        .and_then(|edit| edit.changes.as_ref())
        .and_then(|changes| changes.values().next())
        .and_then(|edits| edits.first())
        .expect("annotation edit");
    assert_eq!(edit.range.start.character, 1, "insert after the BOM");
}

#[test]
fn hover_redacts_a_path_material_profile_value() {
    // Review 39: hover must consult path materiality, not only nodes.
    let doc = open(
        "let d = 30m\nk = secret(d)\nn = 1\nactive_profile = \"p\"\nprofile \"p\" { n = d }\n",
    );
    let hover = analysis::hover_at(&doc, 2, 0).expect("hover on n");
    let text = format!("{:?}", hover.contents);
    assert!(!text.contains("1800000"), "hover leaked: {text}");
    assert!(
        !text.contains("30m") || text.contains("***SECRET***"),
        "{text}"
    );
}

#[test]
fn hover_redacts_a_copy_of_a_computed_let_secret() {
    // Review 47: a secret bound to a `let` name never enters the
    // exported tree; hover seeds its redactor from the evaluation.
    let doc = open("let v = \"PIN-${1234}\"\nlet k = secret(v)\ncopy = \"PIN-1234\"\n");
    let hover = analysis::hover_at(&doc, 2, 0).expect("hover on copy");
    let text = format!("{:?}", hover.contents);
    assert!(!text.contains("PIN-1234"), "hover leaked: {text}");
}

#[test]
fn hover_redacts_a_copy_of_a_nested_profile_alias() {
    // Review 59: a profile value in a nested table, reached through a
    // long alias chain, must seed hover for a copy elsewhere.
    let chain: String = (0..=20)
        .map(|i| {
            if i == 0 {
                "let a0 = \"hunter2-alias\"\n".to_string()
            } else {
                format!("let a{i} = a{}\n", i - 1)
            }
        })
        .collect();
    let src = format!(
        "{chain}t = {{ s = secret(\"hunter2-target\") }}\nother = a20\nactive_profile = \"p\"\nprofile \"p\" {{ other = 1, t = {{ s = a20 }} }}\ndup = \"hunter2-alias\"\n"
    );
    let doc = open(&src);
    let hover = analysis::hover_at(&doc, 25, 0).expect("hover on dup");
    let text = format!("{:?}", hover.contents);
    assert!(!text.contains("hunter2-alias"), "hover leaked: {text}");
}

#[test]
fn hover_redacts_a_copy_of_a_computed_profile_value() {
    // Review 60: a computed selector's inherited-material value seeds
    // copies even though no concrete profile path is in the tree map.
    let doc = open(
        "active_profile = env.P ?: \"p\"\na = secret(\"hunter2-base\")\nprofile \"p\" { a = { x = \"hunter2-plain\" } }\ndup = \"hunter2-plain\"\n",
    );
    let hover = analysis::hover_at(&doc, 3, 0).expect("hover on dup");
    let text = format!("{:?}", hover.contents);
    assert!(!text.contains("hunter2-plain"), "hover leaked: {text}");
}

#[test]
fn inlay_hints_redact_a_path_material_profile_value() {
    let doc = open(
        "let d = 30m\nk = secret(d)\nn = 1\nactive_profile = \"p\"\nprofile \"p\" { n = d }\n",
    );
    let hints = analysis::inlay_hints(&doc, None);
    for hint in &hints {
        let label = format!("{:?}", hint.label);
        assert!(!label.contains("1800000"), "inlay leaked: {label}");
    }
}

#[test]
fn hover_redacts_secret_text_quoted_in_an_intent() {
    // Review 65: hover renders annotation prose too.
    let doc = open(
        "token = secret(\"s3cr3t-lsp\")\n# @intent: \"the token is s3cr3t-lsp\"\nname = \"x\"\n",
    );
    let hover = analysis::hover_at(&doc, 2, 0).expect("hover on name");
    let text = format!("{:?}", hover.contents);
    assert!(!text.contains("s3cr3t-lsp"), "hover leaked: {text}");
}

#[test]
fn hover_redacts_a_short_path_material_copy() {
    // Review 65: whole-value matching covers short copies.
    let doc = open(
        "active_profile = \"p\"\na = secret(\"base\")\nprofile \"p\" { a = \"ABC\" }\nb = \"ABC\"\n",
    );
    let hover = analysis::hover_at(&doc, 3, 0).expect("hover on b");
    let text = format!("{:?}", hover.contents);
    assert!(!text.contains("ABC"), "hover leaked: {text}");
}

#[test]
fn hover_appends_deterministic_guidance_for_lint_findings() {
    let doc = open("let idle = 1\nport = 8080\n");
    let hover = analysis::hover_at(&doc, 0, 4).expect("hover on the binding");
    let value = match hover.contents {
        lsp_types::HoverContents::Markup(markup) => markup.value,
        other => panic!("unexpected hover contents: {other:?}"),
    };
    assert!(value.contains("L001"), "{value}");
    assert!(value.contains("_fix_: "), "{value}");
    // The guidance is the shipped canned text, not a reimplementation.
    let guidance = active_core::convert::explain::explain_code("L001");
    assert!(value.contains(guidance), "{value}");
}

#[test]
fn explainer_and_step_bridges_use_the_shipped_engine() {
    let doc = open("let idle = 1\nport = 8080\n");
    let explanations = analysis::explain_snapshot(&doc);
    let items = explanations.as_array().expect("array");
    assert!(items.iter().any(|e| e["code"] == "L001"), "{explanations}");
    assert!(
        items.iter().all(|e| e["guidance"].is_string()),
        "{explanations}"
    );

    let steps = analysis::steps_snapshot(&doc, Some("path:port"));
    assert_eq!(steps["breakpoint"], "path:port", "{steps}");
    assert!(steps["matched"].is_number(), "{steps}");
    let shown = steps["steps"].as_array().expect("steps");
    assert!(!shown.is_empty(), "{steps}");
    assert!(steps["total_steps"].as_u64().unwrap_or(0) >= shown.len() as u64);

    let unbounded = analysis::steps_snapshot(&doc, None);
    assert!(
        unbounded["total_steps"].as_u64() >= Some(shown.len() as u64),
        "{unbounded}"
    );
}

#[test]
fn step_bridge_is_hermetic_for_environment_reads() {
    // The LSP never reads the ambient environment; a step trace must not
    // show a host value that hover/diagnostics report as absent.
    let name = "ACTIVE_LSP_STEPS_PROBE";
    std::env::set_var(name, "ambient-value-xyz");
    let doc = open("port = env.ACTIVE_LSP_STEPS_PROBE\n");
    let steps = analysis::steps_snapshot(&doc, None);
    std::env::remove_var(name);
    let text = steps.to_string();
    assert!(!text.contains("ambient-value-xyz"), "{steps}");
    assert!(text.contains("null"), "{steps}");
}
