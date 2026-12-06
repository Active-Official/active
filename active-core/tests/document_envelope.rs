//! The `DocumentEnvelope` type (RELAY-7, spec/tool-result-envelope.md §1).
//!
//! The type is the language-level contract; its wire form is the canonical
//! Infinity binary the adapter builds from `to_value`. These tests pin the
//! shape, the v1/v2 rules, the legacy alias, and the redacting JSON view.

use active_core::diag::{Diagnostic, Severity};
use active_core::envelope::{
    DocumentBudgetReport, DocumentEnvelope, DocumentGas, DocumentGasBill, DocumentReceipt,
    DocumentSender, FailureClass, ReceiptOutcome,
};
use active_core::eval::{Budget, EvalError};
use active_core::ir::{Mode, Value};

fn code(error: EvalError) -> String {
    match error {
        EvalError::ValidationFailed { diagnostics } => diagnostics[0].code.clone(),
        other => panic!("expected a validation failure, got {other:?}"),
    }
}

fn v2_envelope() -> DocumentEnvelope {
    DocumentEnvelope {
        version: "2.0.0".into(),
        profile: "strict".into(),
        capabilities: Some(vec!["evaluate".into()]),
        tainted: false,
        payload: Value::Table(indexmap::IndexMap::from([
            ("ok".to_string(), Value::Bool(true)),
            ("port".to_string(), Value::Int(8080)),
        ])),
        budget: Some(DocumentBudgetReport {
            nodes: 3,
            depth: 2,
            keys: 2,
            value_size: 12,
            total_size: 12,
            headroom: 99_988,
        }),
        diagnostics: vec![Diagnostic {
            severity: Severity::Warning,
            code: "W001".into(),
            message: "value-free".into(),
            path: Some("payload.port".into()),
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        }],
        repair: None,
        receipt: Some(DocumentReceipt {
            outcome: ReceiptOutcome::Clean,
            failure_class: None,
            diagnostics: Vec::new(),
            result: Some(format!("sha256:{}", "a".repeat(64))),
            schema_version: Some("1.0.0".into()),
            profile: None,
            mode: Some(Mode::Data),
            budget: Some(Budget::default()),
            gas: Some(DocumentGas {
                parse: 10,
                resolve: 2,
                materialise: 3,
                total: 15,
                limit: Some(100_000_000),
                bill: DocumentGasBill::Known {
                    nodes: Value::Array(Vec::new()),
                    parse: 10,
                    resolve: 2,
                    dynamic: 0,
                    other: 1,
                    total: 15,
                    truncated: false,
                },
                overrun: false,
                limit_field: None,
                materialise_static: true,
            }),
            effects: None,
            include_resolutions: None,
            applied: None,
            document_clean: None,
            attenuation: None,
            closed_tables: None,
        }),
        sender: Some(DocumentSender {
            id: "agent://build-17".into(),
            key: None,
            signature: None,
        }),
        result: Some(format!("sha256:{}", "a".repeat(64))),
    }
}

#[test]
fn a_v2_envelope_round_trips_through_value() {
    let envelope = v2_envelope();
    let value = envelope.to_value();
    let decoded = DocumentEnvelope::from_value(&value).expect("from_value");
    assert_eq!(decoded, envelope);
    assert_eq!(decoded.profile, "strict");
    assert_eq!(decoded.capabilities, Some(vec!["evaluate".into()]));
    assert_eq!(
        decoded.receipt.as_ref().map(|r| r.outcome),
        Some(ReceiptOutcome::Clean)
    );
    assert_eq!(
        decoded.receipt.as_ref().and_then(|r| r.budget),
        Some(Budget::default())
    );
    decoded
        .validate()
        .expect("a v2 envelope with capabilities is valid");
}

#[test]
fn a_v1_envelope_round_trips_and_writes_the_profile_spelling() {
    let mut envelope = v2_envelope();
    envelope.version = "1.0.0".into();
    envelope.capabilities = None;
    envelope.receipt = None;
    envelope.result = Some(format!("sha256:{}", "b".repeat(64)));
    let value = envelope.to_value();
    let table = match &value {
        Value::Table(table) => table,
        other => panic!("{other:?}"),
    };
    assert!(table.contains_key("profile"), "{table:?}");
    assert!(
        !table.contains_key("capability"),
        "the v2 spelling is written: {table:?}"
    );
    let decoded = DocumentEnvelope::from_value(&value).expect("from_value");
    assert_eq!(decoded, envelope);
    decoded
        .validate()
        .expect("a v1 envelope needs no capabilities");
}

#[test]
fn the_legacy_capability_alias_is_accepted_on_read_and_must_agree() {
    let mut value = v2_envelope().to_value();
    {
        let Value::Table(table) = &mut value else {
            panic!("table")
        };
        table.shift_remove("profile");
        table.insert("capability".to_string(), Value::String("strict".into()));
    }
    let decoded = DocumentEnvelope::from_value(&value).expect("alias accepted");
    assert_eq!(decoded.profile, "strict");

    {
        let Value::Table(table) = &mut value else {
            panic!("table")
        };
        table.insert("profile".to_string(), Value::String("agent".into()));
    }
    let error = DocumentEnvelope::from_value(&value).expect_err("disagreement");
    assert_eq!(code(error), "E033");
}

#[test]
fn shape_and_authority_defects_use_the_spec_codes() {
    let mut missing_payload = v2_envelope().to_value();
    {
        let Value::Table(table) = &mut missing_payload else {
            panic!("table")
        };
        table.shift_remove("payload");
    }
    assert_eq!(
        code(DocumentEnvelope::from_value(&missing_payload).expect_err("payload")),
        "E042"
    );

    let mut no_capabilities = v2_envelope();
    no_capabilities.capabilities = None;
    assert_eq!(
        code(no_capabilities.validate().expect_err("v2 needs")),
        "E042"
    );

    let mut unknown_major = v2_envelope();
    unknown_major.version = "3.0.0".into();
    assert_eq!(code(unknown_major.validate().expect_err("major")), "E033");

    let mut empty_sender = v2_envelope();
    empty_sender.sender = Some(DocumentSender::default());
    assert_eq!(code(empty_sender.validate().expect_err("sender")), "E043");

    let mut half_signed = v2_envelope();
    half_signed.sender = Some(DocumentSender {
        id: "agent://x".into(),
        key: Some("k".into()),
        signature: None,
    });
    assert_eq!(code(half_signed.validate().expect_err("pair")), "E043");
}

#[test]
fn an_unknown_top_level_member_is_refused_fail_closed() {
    let mut value = v2_envelope().to_value();
    {
        let Value::Table(table) = &mut value else {
            panic!("table")
        };
        table.insert("extra".to_string(), Value::Int(1));
    }
    assert_eq!(
        code(DocumentEnvelope::from_value(&value).expect_err("unknown member")),
        "E042"
    );
}

#[test]
fn a_failed_receipt_requires_its_class_and_carries_unknown_bill() {
    let mut envelope = v2_envelope();
    envelope.receipt = Some(DocumentReceipt {
        outcome: ReceiptOutcome::Failed,
        failure_class: Some(FailureClass::Budget),
        diagnostics: vec![Diagnostic {
            severity: Severity::Error,
            code: "X001".into(),
            message: String::new(),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        }],
        result: None,
        schema_version: None,
        profile: None,
        mode: Some(Mode::Data),
        budget: Some(Budget::default()),
        gas: Some(DocumentGas {
            parse: 10,
            resolve: 2,
            materialise: 3,
            total: 15,
            limit: Some(100_000_000),
            bill: DocumentGasBill::Unknown,
            overrun: true,
            limit_field: Some("nodes".into()),
            materialise_static: true,
        }),
        effects: None,
        include_resolutions: None,
        applied: None,
        document_clean: None,
        attenuation: None,
        closed_tables: None,
    });
    envelope.result = None;
    envelope
        .validate()
        .expect("a failed receipt with a class is valid");
    let decoded = DocumentEnvelope::from_value(&envelope.to_value()).expect("from_value");
    assert_eq!(decoded, envelope);
    let receipt = decoded.receipt.expect("receipt");
    assert_eq!(receipt.outcome, ReceiptOutcome::Failed);
    assert_eq!(receipt.failure_class, Some(FailureClass::Budget));
    let gas = receipt.gas.expect("gas");
    assert_eq!(gas.bill, DocumentGasBill::Unknown);
    assert!(gas.overrun);
    assert_eq!(gas.limit_field.as_deref(), Some("nodes"));

    envelope.receipt.as_mut().expect("receipt").failure_class = None;
    assert_eq!(code(envelope.validate().expect_err("class")), "E042");
}

#[test]
fn the_json_rendering_redacts_secrets_and_uses_the_wire_wrappers() {
    let mut envelope = v2_envelope();
    envelope.payload = Value::Table(indexmap::IndexMap::from([
        (
            "token".to_string(),
            Value::Secret(zeroize::Zeroizing::new("hunter2".into())),
        ),
        ("timeout".to_string(), Value::DurationMs(30_000)),
    ]));
    let json = envelope.to_json();
    assert!(!json.contains("hunter2"), "{json}");
    assert!(json.contains("***SECRET***"), "{json}");
    assert!(json.contains("\"$active.duration\""), "{json}");
    assert!(json.contains("\"ms\": 30000"), "{json}");
}
