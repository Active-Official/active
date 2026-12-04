//! `expr_signature` cycle/depth guard (SOLID-015).
//!
//! Bindings resolve in parse order, so `let a = b` before `let b = a`
//! leaves both as `Ref`s and the graph records a back-edge. The signature
//! walk must report an opaque expression, never overflow the stack.

use active_core::ir::{expr_signature, Node};
use active_core::parse;

#[test]
fn expr_signature_terminates_on_a_constructible_ref_cycle() {
    let module = parse("let a = b\nlet b = a\n", "sig-cycle").expect("parse");
    let a = module.bindings["a"];
    let b = module.bindings["b"];
    assert_eq!(expr_signature(&module, a), None);
    assert_eq!(expr_signature(&module, b), None);
}

#[test]
fn expr_signature_still_renders_a_ref_chain() {
    let module = parse("let x = 1\nlet y = x\n", "sig-chain").expect("parse");
    let y = module.bindings["y"];
    assert_eq!(expr_signature(&module, y), Some("1".to_string()));
}

#[test]
fn expr_signature_revisits_a_shared_ref_on_sibling_branches() {
    // Path-based visited set: `x + x` must render both operands, not
    // turn the second into an opaque `None`.
    let module = parse("let x = 1\nlet y = x + x\n", "sig-shared").expect("parse");
    let y = module.bindings["y"];
    assert_eq!(expr_signature(&module, y), Some("(1 Add 1)".to_string()));
}

#[test]
fn expr_signature_bounds_a_very_deep_chain() {
    let mut src = String::from("let n0 = 1\n");
    for i in 1..400 {
        src.push_str(&format!("let n{i} = n{}\n", i - 1));
    }
    let module = parse(&src, "sig-deep").expect("parse");
    let last = module.bindings["n399"];
    assert_eq!(expr_signature(&module, last), None);
}

#[test]
fn a_cyclic_schema_constraint_is_opaque_without_overflowing() {
    let src = "let a = b\nlet b = a\nschema = { x = OneOf(Int(min = a), String) }\nx = 1\n";
    let module = parse(src, "sig-schema").expect("parse");
    let schema = module.schema.expect("schema");
    let Node::SchemaTable { fields, .. } = module.get(schema).expect("root schema") else {
        panic!("schema root");
    };
    let Node::SchemaField { field } = module.get(fields["x"]).expect("field") else {
        panic!("x is a field");
    };
    // The entry key walks the branches; it must terminate.
    let entry_key = field.branch_key(&module);
    assert!(entry_key.contains("OneOf"), "{entry_key}");
    let branch = field
        .one_of
        .iter()
        .find_map(|id| match module.get(*id) {
            Some(Node::SchemaField { field }) if field.min.is_some() => Some(field),
            _ => None,
        })
        .expect("Int branch");
    assert!(branch.branch_opaque(&module));
    assert!(branch.branch_key(&module).contains("?#"));
}
