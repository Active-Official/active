//! Migration kit examples must enforce what their guides promise
//! (SOLID-111): the Kit C agent table is closed and its tool list is an
//! enum, so the example cannot teach an open pattern.

use active_core::{parse, Engine};

fn kit_c() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../docs-site/src/migration/kit-c-after.active");
    std::fs::read_to_string(path).expect("read kit-c-after.active")
}

#[test]
fn the_kit_c_example_is_closed_with_an_enum_tool_list() {
    let module = parse(&kit_c(), "kit-c").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        diags.is_empty(),
        "the shipped example must be clean: {diags:?}"
    );

    // An extra agent field is refused by the closed table.
    let extra = kit_c().replace("model = \"acme-4\"", "model = \"acme-4\"\nunexpected = 1");
    let module = parse(&extra, "kit-c-extra").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        diags.iter().any(|d| d.code == "T005"),
        "the closed table must refuse an extra field: {diags:?}"
    );

    // A tool outside the enum is refused by the element type.
    let tool = kit_c().replace(
        "tools = [\"search\", \"exec\"]",
        "tools = [\"search\", \"delete\"]",
    );
    let module = parse(&tool, "kit-c-tool").expect("parse");
    let (_value, diags) = Engine::new().evaluate(&module).expect("evaluate");
    assert!(
        diags.iter().any(|d| {
            d.code == "T003"
                && d.path.as_deref() == Some("agent.tools[1]")
                && d.message.contains("not a member of Enum")
        }),
        "the enum tool list must refuse a non-whitelisted tool: {diags:?}"
    );
}
