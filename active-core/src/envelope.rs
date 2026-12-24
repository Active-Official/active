//! Receiver-side interchange gate (spec/agent-interchange-profile.md §4,
//! LANG-C-004).
//!
//! The interchange profile's receiver rules - reject an unknown envelope
//! major, refuse capabilities the host does not offer, reject a missing or
//! unparseable envelope version - are the transport's negotiation layer.
//! They used to exist only on the `--sandbox` / `capability --check-doc`
//! paths, so a peer document evaluated through plain `eval` was acted on as
//! if this receiver implemented everything it claimed.
//!
//! [`EnvelopeGate`] makes the rules part of evaluation, default-on for every
//! embedding (`Engine::envelope_gate`). The gate runs before any evaluation
//! work, refuses with stable codes (`E033` for the version, `E034` for
//! capabilities), and fails closed in strict and resilient modes alike: a
//! peer cannot negotiate the receiver into evaluating semantics it does not
//! implement.

use crate::convert::capability::refused;
use crate::diag::{Diagnostic, Severity};
use crate::eval::EvalError;
use crate::ir::{Mode, Module, Node, Value};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// L-P35: the authority set declared by a Data-mode envelope, or `None`
/// when the envelope omits it (the v1/local bridge: held set applies).
/// Unknown names, duplicates, a non-array, or a v1 field are refusals.
pub fn declared_capabilities(
    module: &Module,
) -> Result<Option<crate::authority::CapabilitySet>, EvalError> {
    if module.mode != Mode::Data {
        return Ok(None);
    }
    let refs = match envelope_fields(module) {
        EnvelopeLookup::Absent => return Ok(None),
        EnvelopeLookup::Unresolvable(node) => {
            // Same class and wording as the post-eval gate: a non-table
            // envelope is E033 whether it is caught before or after the
            // walk (review M3), and the reference interpreter agrees.
            return Err(EvalError::ValidationFailed {
                diagnostics: vec![Diagnostic {
                    severity: Severity::Error,
                    code: "E033".into(),
                    message: "envelope must be a table".into(),
                    path: Some("envelope".into()),
                    span: module.node_spans.get(&node).cloned(),
                    repair: None,
                    confidence: 1.0,
                    file: module.node_files.get(&node).cloned(),
                }],
            });
        }
        EnvelopeLookup::Found(refs) => refs,
    };
    let Some(table) = deref_table(module, refs.envelope) else {
        return Ok(None);
    };
    let Some(Node::Table { fields }) = module.get(table) else {
        return Ok(None);
    };
    let Some(capabilities) = fields.get("capabilities").copied() else {
        return Ok(None);
    };
    if matches!(version_major(module, refs.version), VersionCheck::Major(1)) {
        return Err(validation_error(
            "E042",
            "envelope.capabilities",
            "a v1 envelope cannot carry capabilities",
        ));
    }
    let Some(Node::Array { elements, .. }) = deref_value(module, capabilities) else {
        return Err(validation_error(
            "E042",
            "envelope.capabilities",
            "capabilities must be an array of authority names",
        ));
    };
    let mut names = Vec::new();
    for child in elements {
        let Some(Node::Literal(Value::String(text))) = deref_value(module, *child) else {
            return Err(validation_error(
                "E042",
                "envelope.capabilities",
                "capabilities must be literal strings",
            ));
        };
        names.push(text.as_str());
    }
    crate::authority::CapabilitySet::parse_list(names)
        .map(Some)
        .map_err(|_| {
            validation_error(
                "E042",
                "envelope.capabilities",
                "capabilities contain an unknown or duplicate name",
            )
        })
}

/// The effective authority set for this document and host: the declared
/// set when present, else the host's held set (the v1/local bridge).
/// Relays use this to re-emit the correct attenuation after evaluating.
///
/// Refuses a declared set the host does not hold: a relay that returned it
/// would advertise authority it never had (review M5), and re-emitting the
/// field directly would widen the chain.
pub fn effective_granted(
    module: &Module,
    held: crate::authority::CapabilitySet,
) -> Result<crate::authority::CapabilitySet, EvalError> {
    let granted = declared_capabilities(module)?.unwrap_or(held);
    if let Some(missing) = granted.first_missing(held) {
        return Err(EvalError::CapabilityDenied {
            capability: missing.as_str(),
            span: None,
        });
    }
    Ok(granted)
}

fn deref_value(module: &Module, mut id: crate::ir::NodeId) -> Option<&Node> {
    for _ in 0..64 {
        match module.get(id)? {
            Node::Ref(next) => id = *next,
            node => return Some(node),
        }
    }
    None
}

/// Envelope major versions this library implements. The 1.x line
/// implements major 1; v2 adds receipts, sender identity, and the bound
/// result hash (L-T06). A receiver refuses any other major before
/// evaluation (spec/agent-interchange-profile.md §2 rule 3).
pub const SUPPORTED_ENVELOPE_MAJORS: &[u64] = &[1, 2];

/// The receiver policy the gate enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EnvelopeGate {
    /// Envelope majors this receiver implements. Empty refuses every
    /// envelope, which is what a receiver that implements none should say.
    pub majors: Vec<u64>,
    /// Tool names this receiver offers (the capability handshake set).
    /// Declared capabilities outside it are refused.
    pub host_tools: Vec<String>,
    /// L-P35 review M7: refuse a v2 envelope that omits `capabilities`.
    /// Off by default so the v1/local bridge keeps working; a relay or a
    /// strict receiver turns it on to make omission indistinguishable
    /// from stripping (both are refused).
    pub require_capabilities: bool,
}

impl Default for EnvelopeGate {
    fn default() -> Self {
        Self::shipped()
    }
}

impl EnvelopeGate {
    /// The shipped receiver policy: major 1, every tool this library
    /// ships (`capability::known_tools()`, the union of the sandbox
    /// profiles and the capability descriptor).
    pub fn shipped() -> Self {
        Self {
            majors: SUPPORTED_ENVELOPE_MAJORS.to_vec(),
            host_tools: crate::convert::capability::known_tools()
                .into_iter()
                .map(str::to_string)
                .collect(),
            require_capabilities: false,
        }
    }

    /// Require every v2 envelope to carry `capabilities` (M7).
    pub fn with_required_capabilities(mut self) -> Self {
        self.require_capabilities = true;
        self
    }

    /// The shipped policy with a different offered-tool set: a host that
    /// implements a subset of the tools (an embedded runtime, a
    /// restricted sandbox) advertises exactly that subset.
    pub fn with_tools<I, S>(tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            majors: SUPPORTED_ENVELOPE_MAJORS.to_vec(),
            host_tools: tools.into_iter().map(Into::into).collect(),
            require_capabilities: false,
        }
    }

    /// Enforce the receiver rules on `module`. `Ok(())` means the document
    /// may be evaluated; `Err` carries the refusal diagnostics, which the
    /// caller surfaces as a fail-closed evaluation error.
    ///
    /// Config Mode documents are not interchange envelopes (spec §2 rule
    /// 1), so they pass untouched. Data Mode documents are gated on the
    /// two claims a receiver must not take on faith: the version of the
    /// envelope they carry (when they carry one) and the capabilities
    /// they ask the receiver to offer.
    pub fn check(&self, module: &Module) -> Result<(), EvalError> {
        if module.mode != Mode::Data {
            return Ok(());
        }
        let mut diagnostics = Vec::new();

        // Capability handshake (spec §2 rule 2): anything declared but not
        // offered is refused, in declaration order, without duplicates.
        let host: Vec<&str> = self.host_tools.iter().map(String::as_str).collect();
        for _ in refused(&module.capabilities, &host) {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "E034".into(),
                // Fixed wording: the declared name is document data and
                // may be secret-derived; the path and span locate it.
                message: format!(
                    "a declared capability is not offered by this receiver; offered: {}",
                    summarise(&self.host_tools)
                ),
                path: Some("active_capabilities".into()),
                span: None,
                repair: None,
                confidence: 1.0,
                file: None,
            });
        }

        // Envelope version (spec §2 rule 3, §3).
        match envelope_fields(module) {
            EnvelopeLookup::Absent => {}
            EnvelopeLookup::Unresolvable(node) => diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "E033".into(),
                message: "envelope must be a table (or a bounded alias of one)".into(),
                path: Some("envelope".into()),
                span: module.node_spans.get(&node).cloned(),
                repair: None,
                confidence: 1.0,
                file: None,
            }),
            EnvelopeLookup::Found(refs) => {
                let span = refs
                    .version
                    .as_ref()
                    .and_then(|node| module.node_spans.get(node).cloned())
                    .or_else(|| module.node_spans.get(&refs.envelope).cloned());
                match version_major(module, refs.version) {
                    VersionCheck::Missing => diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E033".into(),
                        message: "envelope has no `version`: a receiver must know which envelope \
                              semantics it is being asked to honor"
                            .into(),
                        path: Some("envelope.version".into()),
                        span,
                        repair: None,
                        confidence: 1.0,
                        file: None,
                    }),
                    VersionCheck::Unparseable => diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E033".into(),
                        // Fixed wording: the received text is document data
                        // and may be secret-derived (review C3).
                        message: "envelope version is not major.minor.patch with numeric parts"
                            .into(),
                        path: Some("envelope.version".into()),
                        span,
                        repair: None,
                        confidence: 1.0,
                        file: None,
                    }),
                    VersionCheck::Major(major) if !self.majors.contains(&major) => diagnostics
                        .push(Diagnostic {
                            severity: Severity::Error,
                            code: "E033".into(),
                            message: format!(
                                "envelope major {major} is not supported by this receiver; \
                             supported: {}",
                                summarise_majors(&self.majors)
                            ),
                            path: Some("envelope.version".into()),
                            span,
                            repair: None,
                            confidence: 1.0,
                            file: None,
                        }),
                    VersionCheck::Major(major) => {
                        if major == 2 {
                            self.check_v2(module, &refs, &mut diagnostics);
                        } else if major == 1 && v1_has_v2_fields(module, &refs) {
                            diagnostics.push(Diagnostic {
                                severity: Severity::Error,
                                code: "E033".into(),
                                message: "a v1 envelope cannot carry v2 receipt/sender fields"
                                    .into(),
                                path: Some("envelope".into()),
                                span,
                                repair: None,
                                confidence: 1.0,
                                file: None,
                            });
                        }
                    }
                }
            }
        }

        // Self-containment (LANG-F-007): an interchange document that reads
        // the receiver's environment, resolves includes against the
        // receiver's filesystem, or depends on a profile the receiver picks
        // is not the document the sender evaluated. Refuse it instead of
        // silently rebinding the sender's meaning.
        for (node, message) in self_containment_violations(module) {
            let span = node.and_then(|n| module.node_spans.get(&n).cloned());
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "E036".into(),
                message,
                path: None,
                span,
                repair: None,
                confidence: 1.0,
                file: None,
            });
        }

        if diagnostics.is_empty() {
            Ok(())
        } else {
            Err(EvalError::ValidationFailed { diagnostics })
        }
    }

    /// v2 shape rules (L-T06): a receipt is mandatory, its outcome and
    /// failure class are closed, clean results are required and equal,
    /// metadata is closed, and an optional sender block is structurally
    /// valid. Present-but-unresolvable fields are malformed, never
    /// silently absent. Signature verification is a receiver policy step
    /// ([`verify_sender`]); the bound result is verified post-evaluation
    /// by [`check_evaluated`].
    fn check_v2(&self, module: &Module, refs: &EnvelopeRefs, diagnostics: &mut Vec<Diagnostic>) {
        let Some(table) = deref_table(module, refs.envelope) else {
            return;
        };
        let Some(Node::Table { fields }) = module.get(table) else {
            return;
        };
        let mut push = |code: &'static str, path: &'static str, message: &'static str| {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: code.into(),
                message: message.into(),
                path: Some(path.into()),
                span: None,
                repair: None,
                confidence: 1.0,
                file: None,
            });
        };

        let receipt_fields = match field_table(module, fields, "receipt") {
            FieldTable::Absent => {
                push(
                    "E042",
                    "envelope.receipt",
                    "envelope v2 requires a `receipt` table; an adversarial outcome must ship its audit record",
                );
                return;
            }
            FieldTable::Malformed => {
                push(
                    "E042",
                    "envelope.receipt",
                    "envelope.receipt must be a table",
                );
                return;
            }
            FieldTable::Table(table) => match module.get(table) {
                Some(Node::Table { fields }) => fields,
                _ => {
                    push(
                        "E042",
                        "envelope.receipt",
                        "envelope.receipt must be a table",
                    );
                    return;
                }
            },
        };

        let outcome = match field_text(module, receipt_fields, "outcome") {
            FieldText::Text(text) => text,
            _ => {
                push(
                    "E042",
                    "envelope.receipt.outcome",
                    "envelope.receipt.outcome must be \"clean\" or \"failed\"",
                );
                return;
            }
        };
        if !matches!(outcome.as_str(), "clean" | "failed") {
            push(
                "E042",
                "envelope.receipt.outcome",
                "envelope.receipt.outcome must be \"clean\" or \"failed\"",
            );
            return;
        }
        match field_text(module, receipt_fields, "failure_class") {
            FieldText::Absent if outcome == "failed" => push(
                "E042",
                "envelope.receipt.failure_class",
                "a failed receipt must name its failure_class (parse, budget, validation, other)",
            ),
            FieldText::Text(class)
                if !matches!(class.as_str(), "parse" | "budget" | "validation" | "other") =>
            {
                push(
                    "E042",
                    "envelope.receipt.failure_class",
                    "envelope.receipt.failure_class must be one of \"parse\", \"budget\", \"validation\", \"other\"",
                )
            }
            FieldText::Malformed => push(
                "E042",
                "envelope.receipt.failure_class",
                "envelope.receipt.failure_class must be a literal string",
            ),
            _ => {}
        }
        let receipt_result = match field_text(module, receipt_fields, "result") {
            FieldText::Absent => None,
            FieldText::Text(text) if is_sha256(&text) => Some(text),
            _ => {
                push(
                    "E042",
                    "envelope.receipt.result",
                    "envelope.receipt.result must be `sha256:<64 hex>`",
                );
                None
            }
        };
        match field_text(module, receipt_fields, "mode") {
            FieldText::Absent => {}
            FieldText::Text(mode) if matches!(mode.as_str(), "config" | "data") => {}
            _ => push(
                "E042",
                "envelope.receipt.mode",
                "envelope.receipt.mode must be \"config\" or \"data\"",
            ),
        }
        for key in ["profile", "schema_version"] {
            if matches!(
                field_text(module, receipt_fields, key),
                FieldText::Malformed
            ) {
                push(
                    "E042",
                    "envelope.receipt",
                    "envelope.receipt metadata fields must be literal strings",
                );
                break;
            }
        }
        if matches!(
            field_table(module, receipt_fields, "budget"),
            FieldTable::Malformed
        ) {
            push(
                "E042",
                "envelope.receipt.budget",
                "envelope.receipt.budget must be a table",
            );
        }
        // L-P11: the optional closed-table audit is a sender claim (bound
        // by receipt_digest, not recomputed by the receiver), but a
        // malformed receipt is still a malformed receipt.
        if receipt_fields.contains_key("closed_tables")
            && !closed_tables_shape_ir(module, receipt_fields)
        {
            push(
                "E042",
                "envelope.receipt.closed_tables",
                "envelope.receipt.closed_tables must be an array of `{ path, keys }` tables with string names",
            );
        }

        let sender_fields = match field_table(module, fields, "sender") {
            FieldTable::Absent => None,
            FieldTable::Malformed => {
                push("E043", "envelope.sender", "envelope.sender must be a table");
                return;
            }
            FieldTable::Table(table) => match module.get(table) {
                Some(Node::Table { fields }) => Some(fields),
                _ => {
                    push("E043", "envelope.sender", "envelope.sender must be a table");
                    return;
                }
            },
        };
        if let Some(sender_fields) = sender_fields {
            match field_text(module, sender_fields, "id") {
                FieldText::Text(id)
                    if !id.trim().is_empty() && !id.chars().any(char::is_control) => {}
                _ => push(
                    "E043",
                    "envelope.sender.id",
                    "envelope.sender.id must be a non-empty, control-free string",
                ),
            }
            let key = match field_text(module, sender_fields, "key") {
                FieldText::Absent => None,
                FieldText::Text(key) if crate::sign::valid_kid(&key) => Some(key),
                _ => {
                    push(
                        "E043",
                        "envelope.sender.key",
                        "envelope.sender.key must be a valid key id",
                    );
                    None
                }
            };
            let signature = match field_text(module, sender_fields, "signature") {
                FieldText::Absent => None,
                FieldText::Text(signature)
                    if signature.len() == 128
                        && signature.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    Some(signature)
                }
                _ => {
                    push(
                        "E043",
                        "envelope.sender.signature",
                        "envelope.sender.signature must be 128 hex characters",
                    );
                    None
                }
            };
            if key.is_some() != signature.is_some() {
                push(
                    "E043",
                    "envelope.sender",
                    "envelope.sender.key and envelope.sender.signature must be given together",
                );
            }
        }

        let result = match field_text(module, fields, "result") {
            FieldText::Absent => None,
            FieldText::Text(text) if is_sha256(&text) => Some(text),
            _ => {
                push(
                    "E043",
                    "envelope.result",
                    "envelope.result must be `sha256:<64 hex>`",
                );
                None
            }
        };
        if outcome == "clean" {
            if result.is_none() || receipt_result.is_none() {
                push(
                    "E042",
                    "envelope.result",
                    "a clean v2 envelope must carry `result` and `receipt.result`",
                );
            } else if result != receipt_result {
                push(
                    "E042",
                    "envelope.result",
                    "envelope.result and envelope.receipt.result must be equal",
                );
            }
        } else if let (Some(left), Some(right)) = (&result, &receipt_result) {
            if left != right {
                push(
                    "E042",
                    "envelope.result",
                    "envelope.result and envelope.receipt.result must be equal",
                );
            }
        }
        let capability_field = field_text(module, fields, "capability");
        let profile_field = field_text(module, fields, "profile");
        match &capability_field {
            FieldText::Absent => {}
            FieldText::Text(capability) if is_closed_budget_profile(capability) => {}
            _ => push(
                "E043",
                "envelope.capability",
                "envelope.capability must be strict, data, agent, or trusted",
            ),
        }
        match &profile_field {
            FieldText::Absent => {}
            FieldText::Text(profile) if is_closed_budget_profile(profile) => {}
            _ => push(
                "E043",
                "envelope.profile",
                "envelope.profile must be strict, data, agent, or trusted",
            ),
        }
        if let (FieldText::Text(capability), FieldText::Text(profile)) =
            (&capability_field, &profile_field)
        {
            if capability != profile {
                push(
                    "E043",
                    "envelope.profile",
                    "envelope.profile and legacy capability disagree",
                );
            }
        }
    }
}

enum FieldText {
    Absent,
    Text(String),
    Malformed,
}

fn field_text(
    module: &Module,
    fields: &indexmap::IndexMap<String, crate::ir::NodeId>,
    key: &str,
) -> FieldText {
    match fields.get(key) {
        None => FieldText::Absent,
        Some(node) => match literal_string(module, *node) {
            Some(text) => FieldText::Text(text),
            None => FieldText::Malformed,
        },
    }
}

enum FieldTable {
    Absent,
    Table(crate::ir::NodeId),
    Malformed,
}

fn field_table(
    module: &Module,
    fields: &indexmap::IndexMap<String, crate::ir::NodeId>,
    key: &str,
) -> FieldTable {
    match fields.get(key) {
        None => FieldTable::Absent,
        Some(node) => match deref_table(module, *node) {
            Some(table) => FieldTable::Table(table),
            None => FieldTable::Malformed,
        },
    }
}

/// The source-AST shape of an optional `receipt.closed_tables` member
/// (L-P11): an array of tables with a string `path` and an array of string
/// `keys`. `true` when absent, or present and well shaped.
fn closed_tables_shape_ir(
    module: &Module,
    receipt_fields: &indexmap::IndexMap<String, crate::ir::NodeId>,
) -> bool {
    let Some(node) = receipt_fields.get("closed_tables") else {
        return true;
    };
    let Some(Node::Array { elements }) = module.get(*node) else {
        return false;
    };
    elements.iter().all(|element| match module.get(*element) {
        Some(Node::Table { fields }) => {
            // Exactly `{ path, keys }`: an extra member would let a sender
            // persist arbitrary text in a receipt a receiver may log.
            fields.len() == 2
                && fields.contains_key("path")
                && fields.contains_key("keys")
                && matches!(field_text(module, fields, "path"), FieldText::Text(_))
                && match fields.get("keys").and_then(|id| module.get(*id)) {
                    Some(Node::Array { elements }) => elements.iter().all(|key| {
                        matches!(module.get(*key), Some(Node::Literal(Value::String(_))))
                    }),
                    _ => false,
                }
        }
        _ => false,
    })
}

/// Whether a `closed_tables` member echoes text the receiver knows is
/// material (L-P11). A sender-side secret the receiver never saw cannot
/// be detected; this is the receiver's available defense in depth.
fn closed_tables_echo_material(
    receipt: &indexmap::IndexMap<String, Value>,
    profile: &crate::secret::SecretProfile,
) -> bool {
    let Some(Value::Array(items)) = receipt.get("closed_tables") else {
        return false;
    };
    fn material(text: &str, profile: &crate::secret::SecretProfile) -> bool {
        profile.is_material_text(text) || profile.redact_text(text).is_some()
    }
    items.iter().any(|item| {
        let Value::Table(map) = item else {
            return false;
        };
        let path_material = match map.get("path") {
            Some(Value::String(text)) => material(text, profile),
            _ => false,
        };
        let keys_material = match map.get("keys") {
            Some(Value::Array(keys)) => keys.iter().any(|key| match key {
                Value::String(text) => material(text, profile),
                _ => false,
            }),
            _ => false,
        };
        path_material || keys_material
    })
}

/// The evaluated shape of an optional `receipt.closed_tables` member
/// (L-P11). See [`closed_tables_shape_ir`].
fn closed_tables_shape_value(receipt: &indexmap::IndexMap<String, Value>) -> bool {
    let Some(value) = receipt.get("closed_tables") else {
        return true;
    };
    let Value::Array(items) = value else {
        return false;
    };
    items.iter().all(|item| match item {
        Value::Table(map) => {
            // Exactly `{ path, keys }` (see the IR twin).
            map.len() == 2
                && map.contains_key("path")
                && map.contains_key("keys")
                && matches!(map.get("path"), Some(Value::String(_)))
                && matches!(
                    map.get("keys"),
                    Some(Value::Array(keys))
                        if keys.iter().all(|key| matches!(key, Value::String(_)))
                )
        }
        _ => false,
    })
}

fn is_closed_budget_profile(text: &str) -> bool {
    matches!(text, "strict" | "data" | "agent" | "trusted")
}

/// Post-evaluation v2 verification (review C1/C2/H1/H5). The pre-gate
/// checks the source AST; profiles and patches can rewrite or inject the
/// `envelope` afterwards, so the evaluated tree is checked again:
///
/// - the envelope is a table with a supported version;
/// - capabilities are offered and the document is self-contained;
/// - v2 receipts/results/senders obey the shape rules;
/// - a clean v2 `result` and `receipt.result` both equal the bound hash of
///   the (redacted) payload + schema version + profile + resolved budget +
///   mode + capability.
///
/// Any failure is fatal in strict and resilient modes: a receiver must
/// not act on an envelope it cannot verify.
pub struct CheckContext<'a> {
    pub held: crate::authority::CapabilitySet,
    pub granted: crate::authority::CapabilitySet,
    pub budget: &'a crate::eval::Budget,
    pub profile: Option<&'a str>,
    pub material: Option<&'a crate::secret::SecretProfile>,
    pub trust: Option<&'a crate::sign::TrustedKeys>,
}

pub fn check_evaluated(
    value: &Value,
    module: &Module,
    gate: &EnvelopeGate,
    context: &CheckContext<'_>,
) -> Result<(), EvalError> {
    if module.mode != Mode::Data {
        return Ok(());
    }
    let material = context.material;
    let Value::Table(root) = value else {
        return Ok(());
    };
    let Some(envelope) = root.get("envelope") else {
        return Ok(());
    };
    let Value::Table(fields) = envelope else {
        return Err(validation_error(
            "E033",
            "envelope",
            "envelope must be a table",
        ));
    };
    let version = match fields.get("version") {
        Some(Value::String(text)) => text.clone(),
        _ => {
            return Err(validation_error(
                "E033",
                "envelope.version",
                "envelope has no literal version",
            ))
        }
    };
    let Some(major) = parse_major(&version) else {
        return Err(validation_error(
            "E033",
            "envelope.version",
            "envelope version is not major.minor.patch with numeric parts",
        ));
    };
    if !gate.majors.contains(&major) {
        return Err(validation_error(
            "E033",
            "envelope.version",
            "envelope major is not supported by this receiver",
        ));
    }
    if major == 2 && gate.require_capabilities && !fields.contains_key("capabilities") {
        return Err(validation_error(
            "E042",
            "envelope.capabilities",
            "a v2 envelope must declare its capabilities",
        ));
    }
    let host: Vec<&str> = gate.host_tools.iter().map(String::as_str).collect();
    let declared: Vec<String> = root
        .get("active_capabilities")
        .and_then(|value| match value {
            Value::Array(items) => Some(
                items
                    .iter()
                    .filter_map(|item| match item {
                        Value::String(name) => Some(name.clone()),
                        _ => None,
                    })
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    if !refused(&declared, &host).is_empty() {
        return Err(validation_error(
            "E034",
            "active_capabilities",
            "a declared capability is not offered by this receiver",
        ));
    }
    if !self_containment_violations_any(module).is_empty() {
        return Err(validation_error(
            "E036",
            "envelope",
            "interchange document is not self-contained",
        ));
    }
    // The evaluated taint claim must match the evaluated payload; a patch
    // can flip or remove the source claim (review H3a).
    let claim = match fields.get("tainted") {
        Some(Value::Bool(claim)) => *claim,
        _ => {
            return Err(validation_error(
                "E035",
                "envelope.tainted",
                "envelope.tainted must be a boolean claim",
            ))
        }
    };
    let payload = fields.get("payload").cloned().unwrap_or(Value::Null);
    let actual = payload_tainted(&payload)
        || material
            .map(|profile| {
                crate::convert::value_to_json_with(profile, &payload)
                    .to_string()
                    .contains(crate::secret::MARKER)
            })
            .unwrap_or(false);
    if claim != actual {
        return Err(validation_error(
            "E035",
            "envelope.tainted",
            "the evaluated tainted claim does not match the evaluated payload",
        ));
    }
    if major != 2 {
        if major == 1 {
            // v2 added receipts, sender identity, and the granted
            // authority set (L-P35). A v1 envelope carrying any of them
            // is shape-wrong, so a patch that rewrites the version
            // cannot shed the v2 rules (review M1).
            // A capability set is a capability-shape defect, so it uses
            // the same E042 the source gate reports for it; receipt and
            // sender are version-shape defects (E033 at both gates).
            if fields.contains_key("capabilities") {
                return Err(validation_error(
                    "E042",
                    "envelope.capabilities",
                    "a v1 envelope cannot carry capabilities",
                ));
            }
            if fields.contains_key("receipt") || fields.contains_key("sender") {
                return Err(validation_error(
                    "E033",
                    "envelope",
                    "a v1 envelope cannot carry v2 receipt/sender fields",
                ));
            }
            // A v1 envelope carries no grant, so it can only confer the
            // receiver's held set. When the source declared a narrower
            // set, stripping the v2 fields and rewriting the version
            // would let the next hop re-grant everything the receiver
            // holds. Refuse it here, with the same code and wording the
            // v2 path uses when `capabilities` disappears (SOLID-004).
            if context.granted != context.held {
                return Err(validation_error(
                    "E049",
                    "envelope.capabilities",
                    "capabilities were removed after evaluation",
                ));
            }
        }
        return Ok(());
    }
    check_v2_value(fields, module, context)
}

#[cfg(test)]
fn check_ctx(
    value: &Value,
    module: &Module,
    gate: &EnvelopeGate,
    budget: &crate::eval::Budget,
    profile: Option<&str>,
    material: Option<&crate::secret::SecretProfile>,
    trust: Option<&crate::sign::TrustedKeys>,
) -> Result<(), EvalError> {
    let context = CheckContext {
        held: crate::authority::CapabilitySet::all(),
        granted: crate::authority::CapabilitySet::all(),
        budget,
        profile,
        material,
        trust,
    };
    check_evaluated(value, module, gate, &context)
}

/// L-P35 producer side: build the receipt attenuation link. Refuses a
/// grant the producer does not hold (never widen), naming the capability.
pub fn attenuation_value(
    held: crate::authority::CapabilitySet,
    granted: crate::authority::CapabilitySet,
    by: &str,
) -> Result<Value, EvalError> {
    if let Some(missing) = granted.first_missing(held) {
        return Err(EvalError::CapabilityDenied {
            capability: missing.as_str(),
            span: None,
        });
    }
    // A producer must not write a link the receiver will refuse.
    if by.is_empty() || by.chars().any(char::is_control) {
        return Err(validation_error(
            "E042",
            "envelope.receipt.attenuation.by",
            "attenuation.by must be non-empty and control-free",
        ));
    }
    let names = |set: crate::authority::CapabilitySet| {
        Value::Array(
            set.wire_names()
                .into_iter()
                .map(|name| Value::String(name.into()))
                .collect(),
        )
    };
    let mut record = indexmap::IndexMap::new();
    record.insert("from".into(), names(held));
    record.insert("to".into(), names(granted));
    record.insert("by".into(), Value::String(by.into()));
    Ok(Value::Table(record))
}

/// L-P35 rename: `profile` in v2, `capability` accepted as the legacy
/// alias; both present must agree. Unknown/malformed is E043.
pub fn v2_budget_profile(fields: &indexmap::IndexMap<String, Value>) -> Result<String, EvalError> {
    let profile = value_text(fields, "profile");
    let capability = value_text(fields, "capability");
    let text = |value: &FieldText| match value {
        FieldText::Text(text) if is_closed_budget_profile(text) => Ok(text.clone()),
        _ => Err(validation_error(
            "E043",
            "envelope.profile",
            "envelope.profile must be strict, data, agent, or trusted",
        )),
    };
    match (profile, capability) {
        (FieldText::Absent, FieldText::Absent) => Err(validation_error(
            "E043",
            "envelope.profile",
            "envelope.profile is required",
        )),
        (FieldText::Absent, capability) => text(&capability),
        (profile, FieldText::Absent) => text(&profile),
        (profile, capability) => {
            let left = text(&profile)?;
            let right = text(&capability)?;
            if left == right {
                Ok(left)
            } else {
                Err(validation_error(
                    "E043",
                    "envelope.profile",
                    "envelope.profile and legacy capability disagree",
                ))
            }
        }
    }
}

pub fn check_attenuation(
    fields: &indexmap::IndexMap<String, Value>,
    receipt: &indexmap::IndexMap<String, Value>,
    outcome: &str,
    context: &CheckContext<'_>,
) -> Result<(), EvalError> {
    let held = context.held;
    let granted = context.granted;
    let material = context.material;
    let declared = match fields.get("capabilities") {
        None => None,
        Some(Value::Array(items)) => {
            let names: Vec<&str> = items
                .iter()
                .filter_map(|item| match item {
                    Value::String(text) => Some(text.as_str()),
                    _ => None,
                })
                .collect();
            // Shape defects are E042 on both sides of the walk
            // (review M4); E049 is reserved for authority denial.
            if names.len() != items.len() {
                return Err(validation_error(
                    "E042",
                    "envelope.capabilities",
                    "capabilities must be strings",
                ));
            }
            match crate::authority::CapabilitySet::parse_list(names) {
                Ok(set) => Some(set),
                Err(_) => {
                    return Err(validation_error(
                        "E042",
                        "envelope.capabilities",
                        "capabilities contain an unknown or duplicate name",
                    ))
                }
            }
        }
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.capabilities",
                "capabilities must be an array",
            ))
        }
    };
    if let Some(declared) = declared {
        if !declared.is_subset(held) {
            return Err(validation_error(
                "E049",
                "envelope.capabilities",
                "capabilities are not held by this receiver",
            ));
        }
        if declared != granted {
            return Err(validation_error(
                "E049",
                "envelope.capabilities",
                "capabilities changed after evaluation",
            ));
        }
    }
    let attenuation = match receipt.get("attenuation") {
        None => None,
        Some(Value::Table(table)) => {
            let allowed = ["from", "to", "by"];
            if table.keys().any(|key| !allowed.contains(&key.as_str())) {
                return Err(validation_error(
                    "E042",
                    "envelope.receipt.attenuation",
                    "attenuation accepts exactly from, to, by",
                ));
            }
            Some(table)
        }
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.attenuation",
                "attenuation must be a table",
            ))
        }
    };
    match (declared, attenuation) {
        (None, None) => {
            // The evaluated envelope advertises no grant. That is the
            // v1/local bridge only when the source declared nothing; if
            // the source narrowed the set, dropping `capabilities` is
            // stripping it, and the next hop would re-grant its full held
            // set (review M1: a transform may not widen a chain).
            if granted != held {
                return Err(validation_error(
                    "E049",
                    "envelope.capabilities",
                    "capabilities were removed after evaluation",
                ));
            }
            Ok(())
        }
        (None, Some(_)) => Err(validation_error(
            "E042",
            "envelope.receipt.attenuation",
            "an attenuation record requires envelope.capabilities",
        )),
        // The spec requires the link for a clean outcome only
        // (spec/tool-result-envelope.md receipt table); a failed receipt
        // may carry capabilities without one.
        (Some(_declared), None) if outcome == "clean" => Err(validation_error(
            "E042",
            "envelope.receipt.attenuation",
            "a clean v2 envelope with capabilities requires its attenuation record",
        )),
        (Some(_declared), None) => Ok(()),
        (Some(declared), Some(record)) => {
            let parse_set = |key: &'static str, path: &'static str| {
                let Some(Value::Array(items)) = record.get(key) else {
                    return Err(validation_error(
                        "E042",
                        path,
                        "attenuation sets must be arrays",
                    ));
                };
                let names: Vec<&str> = items
                    .iter()
                    .filter_map(|item| match item {
                        Value::String(text) => Some(text.as_str()),
                        _ => None,
                    })
                    .collect();
                if names.len() != items.len() {
                    return Err(validation_error("E042", path, "sets must be strings"));
                }
                crate::authority::CapabilitySet::parse_list(names).map_err(|_| {
                    validation_error("E042", path, "sets contain unknown or duplicate names")
                })
            };
            let from = parse_set("from", "envelope.receipt.attenuation.from")?;
            let to = parse_set("to", "envelope.receipt.attenuation.to")?;
            if to != declared || !declared.is_subset(from) {
                return Err(validation_error(
                    "E042",
                    "envelope.receipt.attenuation",
                    "attenuation must narrow: from superset of to == envelope.capabilities",
                ));
            }
            let expected_by = match fields.get("sender") {
                Some(Value::Table(sender)) => match sender.get("id") {
                    Some(Value::String(id)) => Some(id.as_str()),
                    _ => None,
                },
                _ => None,
            };
            // One refusal for every `by` failure (review H7): reporting
            // "material" separately turns this attacker-controlled field
            // into a equality oracle against the receiver's secret set.
            let by_is_clean = match record.get("by") {
                Some(Value::String(by)) => {
                    !by.chars().any(char::is_control)
                        && !material.is_some_and(|profile| {
                            profile.redact_text(by).is_some() || profile.is_material_text(by)
                        })
                }
                _ => false,
            };
            let by_matches = match (record.get("by"), expected_by) {
                (Some(Value::String(by)), Some(id)) => by == id,
                (Some(Value::String(by)), None) => by == "local",
                _ => false,
            };
            if by_is_clean && by_matches {
                Ok(())
            } else {
                Err(validation_error(
                    "E042",
                    "envelope.receipt.attenuation.by",
                    "attenuation.by must equal sender.id, or `local` without a sender",
                ))
            }
        }
    }
}

fn validation_error(code: &'static str, path: &'static str, message: &'static str) -> EvalError {
    EvalError::ValidationFailed {
        diagnostics: vec![Diagnostic {
            severity: Severity::Error,
            code: code.into(),
            message: message.into(),
            path: Some(path.into()),
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        }],
    }
}

fn value_text(fields: &indexmap::IndexMap<String, Value>, key: &str) -> FieldText {
    match fields.get(key) {
        None => FieldText::Absent,
        Some(Value::String(text)) => FieldText::Text(text.clone()),
        Some(_) => FieldText::Malformed,
    }
}

fn value_table<'a>(
    fields: &'a indexmap::IndexMap<String, Value>,
    key: &str,
) -> Result<Option<&'a indexmap::IndexMap<String, Value>>, ()> {
    match fields.get(key) {
        None => Ok(None),
        Some(Value::Table(table)) => Ok(Some(table)),
        Some(_) => Err(()),
    }
}

fn check_v2_value(
    fields: &indexmap::IndexMap<String, Value>,
    module: &Module,
    context: &CheckContext<'_>,
) -> Result<(), EvalError> {
    let budget = context.budget;
    let profile = context.profile;
    let material = context.material;
    let trust = context.trust;
    let receipt = match value_table(fields, "receipt") {
        Ok(Some(table)) => table,
        Ok(None) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt",
                "envelope v2 requires a `receipt` table",
            ))
        }
        Err(()) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt",
                "envelope.receipt must be a table",
            ))
        }
    };
    let outcome = match value_text(receipt, "outcome") {
        FieldText::Text(text) if matches!(text.as_str(), "clean" | "failed") => text,
        _ => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.outcome",
                "envelope.receipt.outcome must be \"clean\" or \"failed\"",
            ))
        }
    };
    if outcome == "failed" {
        if !matches!(fields.get("payload"), None | Some(Value::Null)) {
            return Err(validation_error(
                "E042",
                "envelope.payload",
                "a failed v2 envelope must not carry a payload",
            ));
        }
        match value_text(receipt, "failure_class") {
            FieldText::Text(class)
                if matches!(class.as_str(), "parse" | "budget" | "validation" | "other") => {}
            _ => {
                return Err(validation_error(
                    "E042",
                    "envelope.receipt.failure_class",
                    "a failed receipt must name its failure_class",
                ))
            }
        }
    }
    if let FieldText::Text(mode) = value_text(receipt, "mode") {
        if !matches!(mode.as_str(), "config" | "data") {
            return Err(validation_error(
                "E042",
                "envelope.receipt.mode",
                "envelope.receipt.mode must be \"config\" or \"data\"",
            ));
        }
    }
    if let Ok(Some(budget_table)) = value_table(receipt, "budget") {
        let _ = budget_table;
    } else if matches!(receipt.get("budget"), Some(value) if !matches!(value, Value::Table(_))) {
        return Err(validation_error(
            "E042",
            "envelope.receipt.budget",
            "envelope.receipt.budget must be a table",
        ));
    }
    // L-P11: the closed-table audit is a sender claim bound by the
    // receipt digest; its shape is still gated.
    if !closed_tables_shape_value(receipt) {
        return Err(validation_error(
            "E042",
            "envelope.receipt.closed_tables",
            "envelope.receipt.closed_tables must be an array of `{ path, keys }` tables with string names",
        ));
    }
    // A forged audit could copy material into a field a receiver may log.
    // The producer redacts; the receiver refuses text it knows is
    // material (it cannot detect a secret only the sender knew).
    if let Some(profile) = material {
        if closed_tables_echo_material(receipt, profile) {
            return Err(validation_error(
                "E042",
                "envelope.receipt.closed_tables",
                "a closed-table audit entry would echo material",
            ));
        }
    }
    if let Some(Value::Table(sender)) = fields.get("sender") {
        match value_text(sender, "id") {
            FieldText::Text(id) if !id.trim().is_empty() && !id.chars().any(char::is_control) => {}
            _ => {
                return Err(validation_error(
                    "E043",
                    "envelope.sender.id",
                    "envelope.sender.id must be a non-empty, control-free string",
                ))
            }
        }
        let key = value_text(sender, "key");
        let signature = value_text(sender, "signature");
        if matches!(key, FieldText::Absent) != matches!(signature, FieldText::Absent) {
            return Err(validation_error(
                "E043",
                "envelope.sender",
                "envelope.sender.key and envelope.sender.signature must be given together",
            ));
        }
        if let FieldText::Text(key) = &key {
            if !crate::sign::valid_kid(key) {
                return Err(validation_error(
                    "E043",
                    "envelope.sender.key",
                    "envelope.sender.key must be a valid key id",
                ));
            }
        }
        if let FieldText::Text(signature) = &signature {
            if signature.len() != 128 || !signature.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(validation_error(
                    "E043",
                    "envelope.sender.signature",
                    "envelope.sender.signature must be 128 hex characters",
                ));
            }
        }
        if matches!(key, FieldText::Malformed) || matches!(signature, FieldText::Malformed) {
            return Err(validation_error(
                "E043",
                "envelope.sender",
                "envelope.sender fields must be literal strings",
            ));
        }
    } else if fields.get("sender").is_some() {
        return Err(validation_error(
            "E043",
            "envelope.sender",
            "envelope.sender must be a table",
        ));
    }
    check_attenuation(fields, receipt, &outcome, context)?;
    let envelope_result = value_text(fields, "result");
    let receipt_result = value_text(receipt, "result");
    for (value, path) in [
        (&envelope_result, "envelope.result"),
        (&receipt_result, "envelope.receipt.result"),
    ] {
        match value {
            FieldText::Absent => {}
            FieldText::Text(text) if is_sha256(text) => {}
            _ => {
                return Err(validation_error(
                    "E042",
                    path,
                    "result fields must be `sha256:<64 hex>`",
                ))
            }
        }
    }
    if outcome == "failed" && sender_signature_present(fields) {
        return Err(validation_error(
            "E043",
            "envelope.sender",
            "a failed receipt cannot carry a sender signature",
        ));
    }
    let _profile = v2_budget_profile(fields)?;
    if outcome == "clean" {
        // Receipt metadata is authoritative for reconstruction and must
        // match the local context (review H1). Cross-host budgets are
        // accepted only when they do not exceed this receiver's ceiling.
        let local_mode = match module.mode {
            Mode::Config => "config",
            Mode::Data => "data",
        };
        match value_text(receipt, "mode") {
            FieldText::Text(mode) if mode == local_mode => {}
            _ => {
                return Err(validation_error(
                    "E042",
                    "envelope.receipt.mode",
                    "a clean receipt must name the evaluated mode",
                ))
            }
        }
        match value_text(receipt, "profile") {
            FieldText::Absent if profile.is_none() => {}
            FieldText::Text(value) if Some(value.as_str()) == profile => {}
            _ => {
                return Err(validation_error(
                    "E042",
                    "envelope.receipt.profile",
                    "envelope.receipt.profile must match the effective profile",
                ))
            }
        }
        let local_schema = document_schema_version(module);
        match value_text(receipt, "schema_version") {
            FieldText::Absent if local_schema.is_none() => {}
            FieldText::Text(value) if Some(&value) == local_schema.as_ref() => {}
            _ => {
                return Err(validation_error(
                    "E042",
                    "envelope.receipt.schema_version",
                    "envelope.receipt.schema_version must match the document schema",
                ))
            }
        }
        let declared_budget = parse_budget(receipt)?;
        let local = budget.resolve();
        for (declared, ceiling, key) in [
            (declared_budget.max_nodes, local.max_nodes, "nodes"),
            (declared_budget.max_depth, local.max_depth, "depth"),
            (
                declared_budget.max_array_len,
                local.max_array_len,
                "array_len",
            ),
            (declared_budget.max_keys, local.max_keys, "keys"),
            (declared_budget.max_wall_ms, local.max_wall_ms, "wall_ms"),
            (
                declared_budget.max_value_size,
                local.max_value_size,
                "value_size",
            ),
            (
                declared_budget.max_total_value_size,
                local.max_total_value_size,
                "total_size",
            ),
        ] {
            if declared > ceiling {
                return Err(EvalError::ValidationFailed {
                    diagnostics: vec![Diagnostic {
                        severity: Severity::Error,
                        code: "E044".into(),
                        message: format!("envelope.receipt.budget.{key} exceeds the local ceiling"),
                        path: Some("envelope.receipt.budget".into()),
                        span: None,
                        repair: None,
                        confidence: 1.0,
                        file: None,
                    }],
                });
            }
        }
        let (FieldText::Text(left), FieldText::Text(right)) = (&envelope_result, &receipt_result)
        else {
            return Err(validation_error(
                "E042",
                "envelope.result",
                "a clean v2 envelope must carry `result` and `receipt.result`",
            ));
        };
        if left != right {
            return Err(validation_error(
                "E042",
                "envelope.result",
                "envelope.result and envelope.receipt.result must be equal",
            ));
        }
        // A present key/signature must verify against a trusted key. No
        // trust set means the signature cannot be accepted (review H4).
        if let Some(Value::Table(sender)) = fields.get("sender") {
            if let (FieldText::Text(key), FieldText::Text(signature)) =
                (value_text(sender, "key"), value_text(sender, "signature"))
            {
                let id = match value_text(sender, "id") {
                    FieldText::Text(id) => id,
                    _ => {
                        return Err(validation_error(
                            "E043",
                            "envelope.sender.id",
                            "envelope.sender.id must be a string",
                        ))
                    }
                };
                let trust = trust.ok_or_else(|| {
                    validation_error(
                        "E045",
                        "envelope.sender",
                        "sender signature cannot be verified: no trusted keys configured",
                    )
                })?;
                if trust.revoked.contains(&key) {
                    return Err(validation_error(
                        "E045",
                        "envelope.sender.key",
                        "sender key is revoked by the trust file",
                    ));
                }
                let verifying = trust.key(&key).ok_or_else(|| {
                    validation_error(
                        "E045",
                        "envelope.sender.key",
                        "sender key is not in the trusted set",
                    )
                })?;
                let version = match fields.get("version") {
                    Some(Value::String(version)) => version.clone(),
                    _ => String::new(),
                };
                let digest = receipt_digest(&Value::Table(receipt.clone()));
                crate::envelope::verify_sender(
                    &crate::sign::public_hex(verifying),
                    &id,
                    &key,
                    &version,
                    left,
                    &digest,
                    &signature,
                )
                .map_err(|reason| EvalError::ValidationFailed {
                    diagnostics: vec![Diagnostic {
                        severity: Severity::Error,
                        code: "E045".into(),
                        message: format!("sender signature is invalid: {reason}"),
                        path: Some("envelope.sender".into()),
                        span: None,
                        repair: None,
                        confidence: 1.0,
                        file: None,
                    }],
                })?;
            }
        }
        if !fields.contains_key("payload") {
            return Err(validation_error(
                "E042",
                "envelope.payload",
                "a clean v2 envelope must carry its payload",
            ));
        }
        let tainted = match fields.get("tainted") {
            Some(Value::Bool(tainted)) => *tainted,
            _ => {
                return Err(validation_error(
                    "E035",
                    "envelope.tainted",
                    "envelope.tainted must be a boolean claim",
                ))
            }
        };
        if tainted && sender_signature_present(fields) {
            return Err(validation_error(
                "E043",
                "envelope.sender",
                "a tainted payload cannot be authorship-bound; omit the signature",
            ));
        }
        let payload = fields.get("payload").cloned().unwrap_or(Value::Null);
        // The bound hash is taken on the redacted tree; `bound_content_hash`
        // wants a `&Value`, so leave the sealed boundary here (the tree is
        // already redacted, and the unwrap cannot un-redact it).
        let payload = match material {
            Some(profile) => crate::convert::redact_value(profile, &payload).into_value(),
            None => payload,
        };
        let capability = Some(v2_budget_profile(fields)?);
        let computed = bound_content_hash(
            &payload,
            document_schema_version(module).as_deref(),
            profile,
            &declared_budget,
            module.mode,
            capability.as_deref(),
            tainted,
        );
        if &computed != left {
            return Err(validation_error(
                "E044",
                "envelope.result",
                "envelope.result does not match the bound payload/schema/profile/budget/mode/capability",
            ));
        }
    }
    Ok(())
}

/// The document schema's `version`, when it declares one.
pub fn document_schema_version(module: &Module) -> Option<String> {
    let schema = module.schema?;
    match module.get(schema) {
        Some(Node::SchemaTable { meta, .. }) => meta.version.clone(),
        _ => None,
    }
}

/// Whether a payload structurally contains a secret (the taint claim an
/// emitter writes).
pub fn payload_tainted(value: &Value) -> bool {
    crate::eval::value_has_secret(value)
}

/// One audited closed table (L-P11): the document path of the table
/// instance and the key names present at it. Structural only - names,
/// never values, so a receipt can never echo material.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ClosedTable {
    pub path: String,
    pub keys: Vec<String>,
}

/// Every closed schema table instance in an evaluated, redacted document,
/// with the key names present at each (L-P11). A closed table is a
/// promise ("no more keys"); this is the audit record of that promise.
///
/// The walk follows the schema tree over the value tree. Disjunction
/// branches participate only when their shape accepts the value
/// (structural acceptance: types, enum membership, required fields,
/// closedness, nested tables and arrays); constraint arguments are not
/// evaluated, because the entry audits the key set of a closed shape, not
/// which validation branch produced a pass. A branch that cannot be
/// proven to match contributes no fact. Paths are dotted
/// (`a.b[0].c`); `"."` is the document root. Entries and key lists are
/// sorted, and identical entries (several structurally matching branches
/// at one path) are deduplicated.
pub fn closed_tables(module: &Module, value: &Value) -> Vec<ClosedTable> {
    let Some(root) = module.schema else {
        return Vec::new();
    };
    let mut facts = Vec::new();
    collect_closed_tables(module, root, value, value, "", &mut facts);
    facts.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.keys.cmp(&right.keys))
    });
    facts.dedup();
    facts
}

fn collect_closed_tables(
    module: &Module,
    schema_id: crate::ir::NodeId,
    value: &Value,
    root: &Value,
    path: &str,
    out: &mut Vec<ClosedTable>,
) {
    match module.get(schema_id) {
        Some(Node::SchemaTable { fields, closed, .. }) => {
            let Value::Table(map) = value else {
                return;
            };
            if *closed {
                // Only declared keys belong to this closed shape. A
                // matching value declares them all; filtering keeps an
                // unexpected key (already T005) out of the audit rather
                // than attributing it to a promise it violates.
                let mut keys: Vec<String> = map
                    .keys()
                    .filter(|key| fields.contains_key(*key))
                    .cloned()
                    .collect();
                keys.sort();
                out.push(ClosedTable {
                    path: if path.is_empty() {
                        ".".to_string()
                    } else {
                        path.to_string()
                    },
                    keys,
                });
            }
            for (name, child) in fields {
                if let Some(child_value) = map.get(name) {
                    let child_path = if path.is_empty() {
                        name.clone()
                    } else {
                        format!("{path}.{name}")
                    };
                    collect_closed_tables(module, *child, child_value, root, &child_path, out);
                }
            }
        }
        Some(Node::SchemaField { field }) => {
            // A disjunction has no single nested table: descend into the
            // branches whose shape the value satisfies.
            for branch in &field.one_of {
                if node_accepts(module, *branch, value, root) {
                    collect_closed_tables(module, *branch, value, root, path, out);
                }
            }
        }
        Some(Node::SchemaArray { element }) => {
            let Value::Array(items) = value else {
                return;
            };
            for (index, item) in items.iter().enumerate() {
                collect_closed_tables(
                    module,
                    *element,
                    item,
                    root,
                    &format!("{path}[{index}]"),
                    out,
                );
            }
        }
        _ => {}
    }
}

/// Structural acceptance for the receipt walk: does this schema shape
/// accept this value? Constraint arguments are deliberately not
/// evaluated (see [`closed_tables`]).
fn node_accepts(
    module: &Module,
    schema_id: crate::ir::NodeId,
    value: &Value,
    root: &Value,
) -> bool {
    match module.get(schema_id) {
        Some(Node::SchemaTable { fields, closed, .. }) => {
            let Value::Table(map) = value else {
                return false;
            };
            if *closed && map.keys().any(|key| !fields.contains_key(key)) {
                return false;
            }
            for (name, child) in fields {
                match map.get(name) {
                    Some(child_value) => {
                        if !node_accepts(module, *child, child_value, root) {
                            return false;
                        }
                    }
                    None => {
                        if field_required(module, *child, map, root) {
                            return false;
                        }
                    }
                }
            }
            true
        }
        Some(Node::SchemaField { field }) => {
            if field.one_of.is_empty() {
                leaf_accepts(&field.typ, value)
            } else {
                field
                    .one_of
                    .iter()
                    .any(|branch| node_accepts(module, *branch, value, root))
            }
        }
        Some(Node::SchemaArray { element }) => match value {
            Value::Array(items) => items
                .iter()
                .all(|item| node_accepts(module, *element, item, root)),
            _ => false,
        },
        _ => false,
    }
}

/// A table entry is required unless it is Null-typed, a deprecated field
/// with a default (omission is the migration path), or a field whose
/// `requires` trigger is disabled (absence is its contract, L-P10 row 3).
/// Structural nodes (nested tables and arrays) are always required.
fn field_required(
    module: &Module,
    field_id: crate::ir::NodeId,
    table: &indexmap::IndexMap<String, Value>,
    root: &Value,
) -> bool {
    let Some(Node::SchemaField { field }) = module.get(field_id) else {
        return true;
    };
    if matches!(field.typ, crate::types::ActiveType::Null) {
        return false;
    }
    if field.deprecated.is_some() && field.default.is_some() {
        return false;
    }
    if let Some(target) = literal_requires_target(module, field.requires) {
        if crate::convert::requires_target_exists(module, field_id, &target) {
            let sibling = crate::validate::table_has(table, &target);
            let absolute = matches!(root, Value::Table(root_map)
                if crate::validate::table_has(root_map, &target));
            if !sibling && !absolute {
                return false;
            }
        }
    }
    true
}

/// The authored text of a `requires` target, for the excuse rule. A
/// literal or a reference to a literal is the documented form; a computed
/// target stays required (fail closed, as validation does).
fn literal_requires_target(module: &Module, slot: Option<crate::ir::NodeId>) -> Option<String> {
    match slot.and_then(|id| module.get(id)) {
        Some(Node::Literal(Value::String(text))) => Some(text.clone()),
        Some(Node::Ref(to)) => match module.get(*to) {
            Some(Node::Literal(Value::String(text))) => Some(text.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// Leaf type acceptance, with the enum member check done here (validation
/// reports a wrong member as T003, so `type_accepts` alone would accept
/// any string).
fn leaf_accepts(typ: &crate::types::ActiveType, value: &Value) -> bool {
    match typ {
        crate::types::ActiveType::Enum(members) => {
            matches!(value, Value::String(text) if members.iter().any(|member| member == text))
        }
        _ => crate::validate::type_accepts(typ, value),
    }
}

/// Why a Data Mode document that carries an `envelope` table is not
/// self-contained (LANG-F-007), one entry per violation: the offending node
/// (for a span) and a message. `env.*` reads, `include` statements, and
/// profiles all resolve against the RECEIVER's ambient state, so the
/// sender's meaning silently rebinds. Shared by the sender-side lint (L017)
/// and the receiver gate (E036) so the two can never disagree.
pub(crate) fn self_containment_violations(
    module: &Module,
) -> Vec<(Option<crate::ir::NodeId>, String)> {
    self_containment_violations_inner(module, true)
}

/// Scan without requiring the SOURCE root to carry `envelope`: used by
/// the post-evaluation check, where a profile/patch can inject one
/// (review H3b).
pub(crate) fn self_containment_violations_any(
    module: &Module,
) -> Vec<(Option<crate::ir::NodeId>, String)> {
    self_containment_violations_inner(module, false)
}

fn self_containment_violations_inner(
    module: &Module,
    require_envelope: bool,
) -> Vec<(Option<crate::ir::NodeId>, String)> {
    let mut out = Vec::new();
    if module.mode != crate::ir::Mode::Data {
        return out;
    }
    let Some(root) = module.root else {
        return out;
    };
    let Some(Node::Table { fields }) = module.get(root) else {
        return out;
    };
    if require_envelope && !fields.contains_key("envelope") {
        return out;
    }
    for (index, node) in module.arena.iter().enumerate() {
        if let Node::Env { .. } = node {
            out.push((
                Some(crate::ir::NodeId(index as u32)),
                "interchange document reads the receiver's environment; pin the value before \
                 transmission"
                    .to_string(),
            ));
        }
    }
    for _include in &module.includes {
        out.push((
            None,
            "interchange document includes a file; the receiver resolves includes against its \
             own filesystem - inline the content before transmission"
                .to_string(),
        ));
    }
    if !module.profiles.is_empty() {
        out.push((
            None,
            "interchange document declares profiles; the receiver selects a profile from its \
             own configuration - send the selected value"
                .into(),
        ));
    }
    out
}

/// The state of the sender's `envelope.tainted` claim (LANG-F-004). This is
/// an UNVERIFIED sender assertion: the receiver cross-checks it against the
/// evaluated *payload's* structural taint, and a missing or non-boolean
/// claim in an envelope table is malformed rather than silently ignored.
pub(crate) enum TaintClaim {
    /// The document has no envelope table: a plain data document makes no
    /// claim to police.
    NoEnvelope,
    /// A literal boolean claim.
    Claim(bool),
    /// The envelope exists but has no `tainted` member.
    Missing,
    /// The member exists but does not resolve to a literal boolean.
    Malformed,
}

pub(crate) fn sender_taint(module: &Module) -> TaintClaim {
    let refs = match envelope_fields(module) {
        EnvelopeLookup::Found(refs) => refs,
        EnvelopeLookup::Absent => return TaintClaim::NoEnvelope,
        EnvelopeLookup::Unresolvable(_) => return TaintClaim::Malformed,
    };
    // An `envelope` key is the interchange envelope in Data mode, or when it
    // carries a version. In Config mode without a version it is ordinary
    // data, and policing it would reject unrelated documents (LANG-F-004:
    // the claim rule applies to envelopes, not to any table named
    // `envelope`).
    if module.mode != crate::ir::Mode::Data && refs.version.is_none() {
        return TaintClaim::NoEnvelope;
    }
    let Some(table) = deref_table(module, refs.envelope) else {
        return TaintClaim::Malformed;
    };
    let fields = match module.get(table) {
        Some(Node::Table { fields }) => fields,
        _ => return TaintClaim::Malformed,
    };
    let Some(mut id) = fields.get("tainted").copied() else {
        return TaintClaim::Missing;
    };
    for _ in 0..64 {
        match module.get(id) {
            Some(Node::Literal(Value::Bool(claimed))) => return TaintClaim::Claim(*claimed),
            Some(Node::Ref(next)) => id = *next,
            _ => return TaintClaim::Malformed,
        }
    }
    TaintClaim::Malformed
}

/// The root envelope table and its `version` node. `Absent` is a plain
/// data document; `Unresolvable` is a present `envelope` key that is not
/// a table (or an alias chain past the bound) and must fail closed rather
/// than pass as "no envelope" (review H3).
struct EnvelopeRefs {
    envelope: crate::ir::NodeId,
    version: Option<crate::ir::NodeId>,
}

enum EnvelopeLookup {
    Absent,
    Unresolvable(crate::ir::NodeId),
    Found(EnvelopeRefs),
}

fn envelope_fields(module: &Module) -> EnvelopeLookup {
    let Some(root) = module.root else {
        return EnvelopeLookup::Absent;
    };
    let fields = match module.get(root) {
        Some(Node::Table { fields }) => fields,
        _ => return EnvelopeLookup::Absent,
    };
    let Some(envelope) = fields.get("envelope").copied() else {
        return EnvelopeLookup::Absent;
    };
    let Some(table) = deref_table(module, envelope) else {
        return EnvelopeLookup::Unresolvable(envelope);
    };
    let version = match module.get(table) {
        Some(Node::Table { fields }) => fields.get("version").copied(),
        _ => None,
    };
    EnvelopeLookup::Found(EnvelopeRefs { envelope, version })
}

/// The envelope subtree root when the module carries a resolvable
/// envelope, else `None`. The demand closure includes this subtree so a
/// cone cannot skip sender verification (L-P40 §2.2.4).
pub(crate) fn envelope_root(module: &Module) -> Option<crate::ir::NodeId> {
    match envelope_fields(module) {
        EnvelopeLookup::Found(refs) => Some(refs.envelope),
        EnvelopeLookup::Absent | EnvelopeLookup::Unresolvable(_) => None,
    }
}

/// True when a dotted patch path writes the interchange envelope: the
/// root key `envelope`, or a member under it (`envelope.…`, `envelope[…]`).
/// The envelope is always the document's root `envelope` key
/// (`envelope_fields` looks up exactly that), so a directive that names it
/// must run under a cone exactly as in the full run. Otherwise the
/// post-transform gate would read an unpatched envelope and miss the E035
/// the whole-document run reports (L-P40 §2.2.4). A sibling whose key
/// merely starts with `envelope` (e.g. `envelope_extra`) does not match.
pub(crate) fn is_envelope_path(path: &str) -> bool {
    path == "envelope" || path.starts_with("envelope.") || path.starts_with("envelope[")
}

fn v1_has_v2_fields(module: &Module, refs: &EnvelopeRefs) -> bool {
    let Some(table) = deref_table(module, refs.envelope) else {
        return false;
    };
    let Some(Node::Table { fields }) = module.get(table) else {
        return false;
    };
    fields.contains_key("receipt") || fields.contains_key("sender")
}

/// Major version of the envelope's `version` value. An alias resolves; a
/// version that is not a literal string cannot be negotiated and is
/// refused rather than guessed.
///
/// The walk is ITERATIVE and bounded: the gate runs before evaluation, so
/// the cycle check has not run yet, and a crafted `envelope.version` that
/// aliases its way around a loop would otherwise overflow the stack here
/// (review finding on LANG-C-004; `deref_table` was already bounded).
fn version_major(module: &Module, version_node: Option<crate::ir::NodeId>) -> VersionCheck {
    let Some(mut node) = version_node else {
        return VersionCheck::Missing;
    };
    for _ in 0..64 {
        match module.get(node) {
            Some(Node::Literal(Value::String(text))) => {
                return match parse_major(text) {
                    Some(major) => VersionCheck::Major(major),
                    None => VersionCheck::Unparseable,
                }
            }
            Some(Node::Literal(_)) => return VersionCheck::Unparseable,
            Some(Node::Ref(target)) => node = *target,
            _ => return VersionCheck::Missing,
        }
    }
    // A ref chain longer than the bound is malformed (the parser's graph is
    // acyclic by construction; a loop means recovery built one). Refuse
    // rather than guess.
    VersionCheck::Missing
}

enum VersionCheck {
    Missing,
    Unparseable,
    Major(u64),
}

/// Follow `Ref` links to a table literal (bounded: a ref chain cannot loop
/// forever, but a malformed graph must not spin).
fn deref_table(module: &Module, mut id: crate::ir::NodeId) -> Option<crate::ir::NodeId> {
    for _ in 0..64 {
        match module.get(id)? {
            Node::Table { .. } => return Some(id),
            Node::Ref(next) => id = *next,
            _ => return None,
        }
    }
    None
}

/// Domain-separated value for the bound hash: a `Secret` serializes as
/// `{"$active.secret":"***SECRET***"}`, so it cannot share bytes with a
/// literal string `"***SECRET***"` (review H2). Secret *values* remain
/// non-authenticatable by design; a tainted payload cannot carry a sender
/// signature (E043).
fn hash_value(value: &Value) -> Value {
    match value {
        Value::Table(fields) => Value::Table(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), hash_value(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(hash_value).collect()),
        Value::Secret(_) => {
            let mut marker = indexmap::IndexMap::new();
            marker.insert(
                "$active.secret".to_string(),
                Value::String("***SECRET***".to_string()),
            );
            Value::Table(marker)
        }
        other => other.clone(),
    }
}

/// Parse the required clean-receipt budget table into resolved limits.
fn parse_budget(
    receipt: &indexmap::IndexMap<String, Value>,
) -> Result<crate::eval::Budget, EvalError> {
    let table = match value_table(receipt, "budget") {
        Ok(Some(table)) => table,
        _ => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.budget",
                "a clean receipt must carry its resolved budget limits",
            ))
        }
    };
    let number = |key: &str| -> Result<u64, EvalError> {
        match table.get(key) {
            Some(Value::Int(value)) if *value > 0 => Ok(*value as u64),
            _ => Err(validation_error(
                "E042",
                "envelope.receipt.budget",
                "envelope.receipt.budget fields must be non-negative integers",
            )),
        }
    };
    Ok(crate::eval::Budget {
        max_nodes: number("nodes")?,
        max_depth: number("depth")?,
        max_array_len: number("array_len")?,
        max_keys: number("keys")?,
        max_wall_ms: number("wall_ms")?,
        max_value_size: number("value_size")?,
        max_total_value_size: number("total_size")?,
    })
}

fn sender_signature_present(fields: &indexmap::IndexMap<String, Value>) -> bool {
    match fields.get("sender") {
        Some(Value::Table(sender)) => matches!(sender.get("signature"), Some(Value::String(_))),
        _ => false,
    }
}

/// v2 result identity (L-T06): the payload plus the schema version, the
/// document profile selector, the resolved budget, the mode, and the
/// budget profile that produced it. The document selector is the
/// `profile` slot; the budget profile is the `capability` slot. They are
/// different domains and are never interchangeable.
/// Redact plain locator copies before calling; blob payloads are stripped
/// exactly as [`crate::provenance::content_hash`] strips them. The JSON is
/// key-sorted recursively, so source table order cannot change identity
/// (B-004 review M4).
pub fn bound_content_hash(
    value: &Value,
    schema_version: Option<&str>,
    profile: Option<&str>,
    budget: &crate::eval::Budget,
    mode: Mode,
    budget_profile: Option<&str>,
    tainted: bool,
) -> String {
    let budget = budget.resolve();
    let mut object = serde_json::Map::new();
    object.insert("active.envelope".into(), serde_json::json!(2));
    object.insert("tainted".into(), serde_json::json!(tainted));
    object.insert(
        "mode".into(),
        serde_json::json!(match mode {
            Mode::Config => "config",
            Mode::Data => "data",
        }),
    );
    object.insert(
        "budget".into(),
        serde_json::json!({
            "nodes": budget.max_nodes,
            "depth": budget.max_depth,
            "array_len": budget.max_array_len,
            "keys": budget.max_keys,
            "wall_ms": budget.max_wall_ms,
            "value_size": budget.max_value_size,
            "total_size": budget.max_total_value_size,
        }),
    );
    if let Some(version) = schema_version {
        object.insert("schema_version".into(), serde_json::json!(version));
    }
    if let Some(profile) = profile {
        object.insert("profile".into(), serde_json::json!(profile));
    }
    if let Some(budget_profile) = budget_profile {
        object.insert("capability".into(), serde_json::json!(budget_profile));
    }
    object.insert(
        "value".into(),
        crate::convert::value_to_json(&crate::convert::strip_blob_payloads(&hash_value(value))),
    );
    let canonical = canonical_json(&serde_json::Value::Object(object));
    format!(
        "sha256:{}",
        crate::provenance::sha256_hex(canonical.as_bytes())
    )
}

/// Canonical JSON bytes: object keys sorted recursively, scalars through
/// serde_json. Used for the v2 bound hash and the sender receipt digest.
pub fn canonical_json(value: &serde_json::Value) -> String {
    fn write(value: &serde_json::Value, out: &mut String) {
        match value {
            serde_json::Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                out.push('{');
                for (index, key) in keys.into_iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(key).unwrap_or_default());
                    out.push(':');
                    write(&map[key], out);
                }
                out.push('}');
            }
            serde_json::Value::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write(item, out);
                }
                out.push(']');
            }
            other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
        }
    }
    let mut out = String::new();
    write(value, &mut out);
    out
}

/// Canonical digest of a receipt, signed by the sender so outcome,
/// failure class, mode, profile, schema version, and budget cannot be
/// changed after signing (review H4).
pub fn receipt_digest(receipt: &Value) -> String {
    let json = crate::convert::value_to_json(&crate::convert::strip_blob_payloads(receipt));
    format!(
        "sha256:{}",
        crate::provenance::sha256_hex(canonical_json(&json).as_bytes())
    )
}

/// The bytes a v2 sender signs: the sender identity, key id, envelope
/// version, bound result hash, and receipt digest. Fields are length-
/// prefixed so no two tuples can concatenate to the same bytes (review
/// M2); the receipt digest binds outcome/failure class/mode/profile/
/// schema/budget to the signature (review H4).
pub fn sender_message(
    sender_id: &str,
    key_id: &str,
    envelope_version: &str,
    result: &str,
    receipt_digest: &str,
) -> Vec<u8> {
    let mut out = String::from("active-envelope-sender-v2\n");
    for field in [sender_id, key_id, envelope_version, result, receipt_digest] {
        out.push_str(&field.len().to_string());
        out.push(':');
        out.push_str(field);
        out.push('\n');
    }
    out.into_bytes()
}

/// Sign an envelope sender block with an Ed25519 secret key.
pub fn sign_sender(
    key: &SigningKey,
    sender_id: &str,
    key_id: &str,
    envelope_version: &str,
    result: &str,
    receipt_digest: &str,
) -> Result<String, String> {
    if sender_id.trim().is_empty() || sender_id.chars().any(char::is_control) {
        return Err("refusing to sign an empty or control-bearing sender identity".to_string());
    }
    if !crate::sign::valid_kid(key_id) {
        return Err("refusing to sign under an invalid key id".to_string());
    }
    if parse_major(envelope_version) != Some(2) {
        return Err("refusing to sign a non-v2 envelope version".to_string());
    }
    if !is_sha256(result) || !is_sha256(receipt_digest) {
        return Err("refusing to sign a malformed result or receipt digest".to_string());
    }
    let signature = key.sign(&sender_message(
        sender_id,
        key_id,
        envelope_version,
        result,
        receipt_digest,
    ));
    Ok(hex_encode(&signature.to_bytes()))
}

/// Verify a v2 sender block against a public key (64 hex chars). Every
/// failure is a plain reason; callers map it to their transport code.
#[allow(clippy::too_many_arguments)]
pub fn verify_sender(
    public_hex: &str,
    sender_id: &str,
    key_id: &str,
    envelope_version: &str,
    result: &str,
    receipt_digest: &str,
    signature_hex: &str,
) -> Result<(), String> {
    if !crate::sign::valid_kid(key_id) {
        return Err("sender key id is invalid".to_string());
    }
    let public = hex_decode(public_hex)
        .ok_or_else(|| "sender public key is not 64 hex characters".to_string())?;
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| "sender public key is not 32 bytes".to_string())?;
    let key = VerifyingKey::from_bytes(&public)
        .map_err(|e| format!("sender public key is invalid: {e}"))?;
    let signature =
        hex_decode(signature_hex).ok_or_else(|| "sender signature is not hex".to_string())?;
    let signature = Signature::from_slice(&signature)
        .map_err(|e| format!("sender signature is malformed: {e}"))?;
    key.verify_strict(
        &sender_message(sender_id, key_id, envelope_version, result, receipt_digest),
        &signature,
    )
    .map_err(|_| "sender signature does not match the envelope receipt".to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push((high as u8) << 4 | low as u8);
    }
    Some(out)
}

/// `sha256:<64 hex>`.
fn is_sha256(text: &str) -> bool {
    let Some(hex) = text.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Follow `Ref` links to a string literal.
fn literal_string(module: &Module, mut id: crate::ir::NodeId) -> Option<String> {
    for _ in 0..64 {
        match module.get(id)? {
            Node::Literal(Value::String(text)) => return Some(text.clone()),
            Node::Ref(next) => id = *next,
            _ => return None,
        }
    }
    None
}

/// Major component of a `major.minor.patch` version string, or `None` when
/// the text is not exactly three numeric parts holding a `u64` major.
/// Digits and dots only: a leading sign, whitespace, or build metadata is
/// not part of the envelope's schema version, so it is refused rather than
/// interpreted.
fn parse_major(text: &str) -> Option<u64> {
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    let mut parts = text.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    for _ in 0..2 {
        parts.next()?.parse::<u64>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(major)
}

/// Bounded list rendering for refusal messages (hostile documents cannot
/// inflate a diagnostic through an enormous declared capability list).
fn summarise(items: &[String]) -> String {
    const SHOWN: usize = 12;
    let mut text = items
        .iter()
        .take(SHOWN)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > SHOWN {
        text.push_str(&format!(" (+{} more)", items.len() - SHOWN));
    }
    text
}

fn summarise_majors(majors: &[u64]) -> String {
    if majors.is_empty() {
        return "none (this receiver implements no envelope major)".into();
    }
    majors
        .iter()
        .map(|m| m.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------
// The document envelope type (RELAY-7, spec/tool-result-envelope.md §1).
//
// This is the language-level result contract carried inside Active RPC
// payloads (spec/rpc-interop.md §2). The transport-agnostic shape lives
// here, next to the gate and the hash helpers that operate on it.
//
// It deliberately does NOT derive serde `Serialize`/`Deserialize`.
// `Value` has no `Serialize` by design (the membrane doctest in
// convert/membrane.rs); deriving serde on a struct that contains it would
// reopen that generic door. The wire form is the canonical Infinity binary
// the adapter builds from `to_value`; the JSON rendering is `to_json`,
// which goes through the redacting profile-unaware exporter.
// ---------------------------------------------------------------------

/// Observed budget usage and headroom (a REPORT, never a ceiling).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentBudgetReport {
    pub nodes: u64,
    pub depth: u64,
    pub keys: u64,
    pub value_size: u64,
    pub total_size: u64,
    pub headroom: u64,
}

/// One receipt outcome (spec §1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptOutcome {
    Clean,
    Failed,
}

/// A failed receipt's failure class (spec §1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    Parse,
    Budget,
    Validation,
    Other,
}

impl FailureClass {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureClass::Parse => "parse",
            FailureClass::Budget => "budget",
            FailureClass::Validation => "validation",
            FailureClass::Other => "other",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "parse" => FailureClass::Parse,
            "budget" => FailureClass::Budget,
            "validation" => FailureClass::Validation,
            "other" => FailureClass::Other,
            _ => return None,
        })
    }
}

/// The gas bill. A failed budget run reports `"unknown"` (spec §1.1).
#[derive(Debug, Clone)]
pub enum DocumentGasBill {
    Known {
        /// The bounded top-256 ranking (`viz::gas_json` bill rows), carried
        /// as the redacted value the gas model produced.
        nodes: Value,
        parse: u64,
        resolve: u64,
        dynamic: u64,
        other: u64,
        total: u64,
        truncated: bool,
    },
    Unknown,
}

impl PartialEq for DocumentGasBill {
    /// The nodes ranking is a `Value`, which intentionally has no
    /// `PartialEq`; compare its wire form (secrets redacted).
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (DocumentGasBill::Unknown, DocumentGasBill::Unknown) => true,
            (
                DocumentGasBill::Known {
                    nodes,
                    parse,
                    resolve,
                    dynamic,
                    other,
                    total,
                    truncated,
                },
                DocumentGasBill::Known {
                    nodes: other_nodes,
                    parse: other_parse,
                    resolve: other_resolve,
                    dynamic: other_dynamic,
                    other: other_other,
                    total: other_total,
                    truncated: other_truncated,
                },
            ) => {
                crate::convert::value_to_json(nodes) == crate::convert::value_to_json(other_nodes)
                    && parse == other_parse
                    && resolve == other_resolve
                    && dynamic == other_dynamic
                    && other == other_other
                    && total == other_total
                    && truncated == other_truncated
            }
            _ => false,
        }
    }
}

/// The deterministic gas reading (L-P64, spec §1.1).
#[derive(Debug, Clone, PartialEq)]
pub struct DocumentGas {
    pub parse: u64,
    pub resolve: u64,
    pub materialise: u64,
    pub total: u64,
    /// `None` when the ceiling is disabled.
    pub limit: Option<u64>,
    pub bill: DocumentGasBill,
    pub overrun: bool,
    pub limit_field: Option<String>,
    pub materialise_static: bool,
}

/// The v2 receipt (spec §1.1). Complex sub-records the adapter does not
/// construct are carried as typed values; the shape they must have is
/// checked by the receiver gate (E042) and by `to_value`'s callers.
#[derive(Debug, Clone)]
pub struct DocumentReceipt {
    pub outcome: ReceiptOutcome,
    pub failure_class: Option<FailureClass>,
    pub diagnostics: Vec<Diagnostic>,
    pub result: Option<String>,
    pub schema_version: Option<String>,
    pub profile: Option<String>,
    pub mode: Option<Mode>,
    pub budget: Option<crate::eval::Budget>,
    pub gas: Option<DocumentGas>,
    pub effects: Option<Value>,
    pub include_resolutions: Option<Value>,
    pub applied: Option<Value>,
    pub document_clean: Option<bool>,
    pub attenuation: Option<Value>,
    pub closed_tables: Option<Value>,
}

/// Sender identity (spec §1.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocumentSender {
    pub id: String,
    pub key: Option<String>,
    pub signature: Option<String>,
}

/// The document envelope (spec/tool-result-envelope.md §1). Majors 1 and 2
/// are implemented; the receiver gate refuses any other major.
#[derive(Debug, Clone)]
pub struct DocumentEnvelope {
    /// `major.minor.patch`.
    pub version: String,
    /// Budget profile (`strict`/`data`/`agent`/`trusted`). The legacy
    /// `capability` alias is accepted by `from_value`; both must agree.
    pub profile: String,
    /// Content authorities. `None` is the v1/local bridge.
    pub capabilities: Option<Vec<String>>,
    /// The taint claim, verified by the receiver (E035).
    pub tainted: bool,
    /// The tool-call payload (source string for a request, evaluated
    /// value for a result).
    pub payload: Value,
    /// Observed usage/headroom (a report).
    pub budget: Option<DocumentBudgetReport>,
    pub diagnostics: Vec<Diagnostic>,
    pub repair: Option<Value>,
    pub receipt: Option<DocumentReceipt>,
    pub sender: Option<DocumentSender>,
    /// The bound content hash (v1 payload-only, v2 bound tuple).
    pub result: Option<String>,
}

impl PartialEq for DocumentEnvelope {
    /// Compares the envelope's wire form. Secret material is redacted by
    /// `value_to_json`, so two different secrets compare equal here; the
    /// taint claim remains a separate field.
    fn eq(&self, other: &Self) -> bool {
        crate::convert::value_to_json(&self.to_value())
            == crate::convert::value_to_json(&other.to_value())
    }
}

impl Eq for DocumentEnvelope {}

impl DocumentEnvelope {
    /// Sender-side validation (adapter §3.5 step 1). The first failure is
    /// returned; the adapter maps it to `InvalidArgument`.
    pub fn validate(&self) -> Result<(), EvalError> {
        let major = parse_major(&self.version).ok_or_else(|| {
            validation_error(
                "E033",
                "envelope.version",
                "envelope version is not major.minor.patch with numeric parts",
            )
        })?;
        if !SUPPORTED_ENVELOPE_MAJORS.contains(&major) {
            return Err(validation_error(
                "E033",
                "envelope.version",
                "envelope major is not supported by this receiver",
            ));
        }
        if major >= 2 && self.capabilities.is_none() {
            return Err(validation_error(
                "E042",
                "envelope.capabilities",
                "a v2 envelope must declare its capabilities",
            ));
        }
        if let Some(sender) = &self.sender {
            if sender.id.is_empty() || sender.id.chars().any(|c| c.is_control()) {
                return Err(validation_error(
                    "E043",
                    "envelope.sender.id",
                    "sender id must be non-empty and control-free",
                ));
            }
            if sender.key.is_some() != sender.signature.is_some() {
                return Err(validation_error(
                    "E043",
                    "envelope.sender",
                    "sender key and signature are given together",
                ));
            }
        }
        if let Some(receipt) = &self.receipt {
            if receipt.outcome == ReceiptOutcome::Failed && receipt.failure_class.is_none() {
                return Err(validation_error(
                    "E042",
                    "envelope.receipt.failure_class",
                    "a failed receipt requires a failure_class",
                ));
            }
        }
        Ok(())
    }

    /// The envelope as a `Value` table, in the spec's field order. Writes
    /// the v2 `profile` spelling; the legacy `capability` alias is read
    /// only.
    pub fn to_value(&self) -> Value {
        let mut table = indexmap::IndexMap::new();
        table.insert("version".to_string(), Value::String(self.version.clone()));
        table.insert("profile".to_string(), Value::String(self.profile.clone()));
        if let Some(capabilities) = &self.capabilities {
            table.insert(
                "capabilities".to_string(),
                Value::Array(
                    capabilities
                        .iter()
                        .map(|name| Value::String(name.clone()))
                        .collect(),
                ),
            );
        }
        table.insert("tainted".to_string(), Value::Bool(self.tainted));
        table.insert("payload".to_string(), self.payload.clone());
        if let Some(budget) = &self.budget {
            let mut report = indexmap::IndexMap::new();
            report.insert("nodes".into(), Value::Int(budget.nodes as i64));
            report.insert("depth".into(), Value::Int(budget.depth as i64));
            report.insert("keys".into(), Value::Int(budget.keys as i64));
            report.insert("value_size".into(), Value::Int(budget.value_size as i64));
            report.insert("total_size".into(), Value::Int(budget.total_size as i64));
            report.insert("headroom".into(), Value::Int(budget.headroom as i64));
            table.insert("budget".to_string(), Value::Table(report));
        }
        table.insert(
            "diagnostics".to_string(),
            Value::Array(self.diagnostics.iter().map(diagnostic_value).collect()),
        );
        if let Some(repair) = &self.repair {
            table.insert("repair".to_string(), repair.clone());
        }
        if let Some(receipt) = &self.receipt {
            table.insert("receipt".to_string(), receipt_value(receipt));
        }
        if let Some(sender) = &self.sender {
            let mut block = indexmap::IndexMap::new();
            block.insert("id".into(), Value::String(sender.id.clone()));
            if let Some(key) = &sender.key {
                block.insert("key".into(), Value::String(key.clone()));
            }
            if let Some(signature) = &sender.signature {
                block.insert("signature".into(), Value::String(signature.clone()));
            }
            table.insert("sender".to_string(), Value::Table(block));
        }
        if let Some(result) = &self.result {
            table.insert("result".to_string(), Value::String(result.clone()));
        }
        Value::Table(table)
    }

    /// Parse an envelope table. Accepts the legacy `capability` alias for
    /// `profile` on read; both present must agree (E033). Shape defects are
    /// E033/E042/E043 as the spec assigns them.
    pub fn from_value(value: &Value) -> Result<Self, EvalError> {
        let Value::Table(table) = value else {
            return Err(validation_error(
                "E033",
                "envelope",
                "envelope must be a table",
            ));
        };
        // Exact shape, fail closed (RELAY-7 review): the envelope has a
        // closed field set. An unknown member is a shape defect, never
        // silently ignored — an extra key must not ride along unvalidated.
        for key in table.keys() {
            if !matches!(
                key.as_str(),
                "version"
                    | "profile"
                    | "capability"
                    | "capabilities"
                    | "tainted"
                    | "payload"
                    | "budget"
                    | "diagnostics"
                    | "repair"
                    | "receipt"
                    | "sender"
                    | "result"
            ) {
                return Err(validation_error(
                    "E042",
                    "envelope",
                    "envelope carries an unknown member",
                ));
            }
        }
        let version = required_string(table, "version", "envelope.version", "E033")?;
        let profile = match (table.get("profile"), table.get("capability")) {
            (Some(Value::String(profile)), Some(Value::String(capability)))
                if profile != capability =>
            {
                return Err(validation_error(
                    "E033",
                    "envelope",
                    "envelope profile and legacy capability disagree",
                ));
            }
            (Some(Value::String(profile)), _) => profile.clone(),
            (None, Some(Value::String(capability))) => capability.clone(),
            (None, None) => {
                return Err(validation_error(
                    "E033",
                    "envelope.profile",
                    "envelope has no profile",
                ))
            }
            _ => {
                return Err(validation_error(
                    "E033",
                    "envelope.profile",
                    "envelope profile must be a string",
                ))
            }
        };
        let capabilities = match table.get("capabilities") {
            None => None,
            Some(Value::Array(items)) => {
                let mut names = Vec::with_capacity(items.len());
                for item in items {
                    let Value::String(name) = item else {
                        return Err(validation_error(
                            "E042",
                            "envelope.capabilities",
                            "capabilities must be an array of authority names",
                        ));
                    };
                    names.push(name.clone());
                }
                Some(names)
            }
            Some(_) => {
                return Err(validation_error(
                    "E042",
                    "envelope.capabilities",
                    "capabilities must be an array of authority names",
                ))
            }
        };
        let tainted = match table.get("tainted") {
            Some(Value::Bool(claim)) => *claim,
            _ => {
                return Err(validation_error(
                    "E042",
                    "envelope.tainted",
                    "envelope.tainted must be a boolean",
                ))
            }
        };
        let Some(payload) = table.get("payload") else {
            return Err(validation_error(
                "E042",
                "envelope.payload",
                "envelope has no payload member",
            ));
        };
        let budget = table
            .get("budget")
            .map(budget_report_from_value)
            .transpose()?;
        let diagnostics = match table.get("diagnostics") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(diagnostic_from_value)
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => {
                return Err(validation_error(
                    "E042",
                    "envelope.diagnostics",
                    "diagnostics must be an array",
                ))
            }
        };
        let repair = table.get("repair").cloned();
        let receipt = table.get("receipt").map(receipt_from_value).transpose()?;
        let sender = table.get("sender").map(sender_from_value).transpose()?;
        let result = match table.get("result") {
            None => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(_) => {
                return Err(validation_error(
                    "E042",
                    "envelope.result",
                    "envelope.result must be a string",
                ))
            }
        };
        Ok(Self {
            version,
            profile,
            capabilities,
            tainted,
            payload: payload.clone(),
            budget,
            diagnostics,
            repair,
            receipt,
            sender,
            result,
        })
    }

    /// JSON rendering for a host that cannot speak Active (spec §3).
    /// Secrets render as the marker, blobs with their identity shape, and
    /// diagnostics as stable codes. The rendering is never the authority;
    /// `result` is always computed over the canonical form.
    pub fn to_json(&self) -> String {
        crate::convert::value_to_pretty_json(&self.to_value())
    }
}

fn required_string(
    table: &indexmap::IndexMap<String, Value>,
    key: &'static str,
    path: &'static str,
    code: &'static str,
) -> Result<String, EvalError> {
    match table.get(key) {
        Some(Value::String(text)) => Ok(text.clone()),
        _ => Err(validation_error(
            code,
            path,
            "a required string member is missing",
        )),
    }
}

fn budget_report_from_value(value: &Value) -> Result<DocumentBudgetReport, EvalError> {
    let Value::Table(table) = value else {
        return Err(validation_error(
            "E042",
            "envelope.budget",
            "budget must be a table",
        ));
    };
    let number = |key: &'static str, path: &'static str| -> Result<u64, EvalError> {
        match table.get(key) {
            Some(Value::Int(n)) if *n >= 0 => Ok(*n as u64),
            _ => Err(validation_error(
                "E042",
                path,
                "budget member must be a non-negative integer",
            )),
        }
    };
    Ok(DocumentBudgetReport {
        nodes: number("nodes", "envelope.budget.nodes")?,
        depth: number("depth", "envelope.budget.depth")?,
        keys: number("keys", "envelope.budget.keys")?,
        value_size: number("value_size", "envelope.budget.value_size")?,
        total_size: number("total_size", "envelope.budget.total_size")?,
        headroom: number("headroom", "envelope.budget.headroom")?,
    })
}

fn diagnostic_value(diagnostic: &Diagnostic) -> Value {
    let mut table = indexmap::IndexMap::new();
    table.insert("code".into(), Value::String(diagnostic.code.clone()));
    table.insert(
        "severity".into(),
        Value::String(
            match diagnostic.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Info => "info",
                Severity::Hint => "hint",
            }
            .to_string(),
        ),
    );
    if let Some(path) = &diagnostic.path {
        table.insert("path".into(), Value::String(path.clone()));
    }
    if let Some(span) = &diagnostic.span {
        let mut s = indexmap::IndexMap::new();
        s.insert("line".into(), Value::Int(span.line as i64));
        s.insert("column".into(), Value::Int(span.column as i64));
        s.insert("end_line".into(), Value::Int(span.end_line as i64));
        s.insert("end_column".into(), Value::Int(span.end_column as i64));
        table.insert("span".into(), Value::Table(s));
    }
    Value::Table(table)
}

fn diagnostic_from_value(value: &Value) -> Result<Diagnostic, EvalError> {
    let Value::Table(table) = value else {
        return Err(validation_error(
            "E042",
            "envelope.diagnostics",
            "a diagnostic must be a table",
        ));
    };
    let code = required_string(table, "code", "envelope.diagnostics.code", "E042")?;
    let severity = match table.get("severity") {
        Some(Value::String(text)) => match text.as_str() {
            "error" => Severity::Error,
            "warning" => Severity::Warning,
            "info" => Severity::Info,
            "hint" => Severity::Hint,
            _ => {
                return Err(validation_error(
                    "E042",
                    "envelope.diagnostics.severity",
                    "unknown diagnostic severity",
                ))
            }
        },
        _ => {
            return Err(validation_error(
                "E042",
                "envelope.diagnostics.severity",
                "diagnostic severity must be a string",
            ))
        }
    };
    let path = match table.get("path") {
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.diagnostics.path",
                "diagnostic path must be a string",
            ))
        }
        None => None,
    };
    let span = match table.get("span") {
        None => None,
        Some(Value::Table(span)) => {
            let number = |key: &'static str| -> Result<u32, EvalError> {
                match span.get(key) {
                    Some(Value::Int(n)) if *n >= 0 && *n <= u32::MAX as i64 => Ok(*n as u32),
                    _ => Err(validation_error(
                        "E042",
                        "envelope.diagnostics.span",
                        "span members must be non-negative integers",
                    )),
                }
            };
            Some(crate::diag::Span {
                line: number("line")?,
                column: number("column")?,
                end_line: number("end_line")?,
                end_column: number("end_column")?,
            })
        }
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.diagnostics.span",
                "diagnostic span must be a table",
            ))
        }
    };
    Ok(Diagnostic {
        severity,
        code,
        message: String::new(),
        path,
        span,
        repair: None,
        confidence: 1.0,
        file: None,
    })
}

fn receipt_value(receipt: &DocumentReceipt) -> Value {
    let mut table = indexmap::IndexMap::new();
    table.insert(
        "outcome".into(),
        Value::String(
            match receipt.outcome {
                ReceiptOutcome::Clean => "clean",
                ReceiptOutcome::Failed => "failed",
            }
            .to_string(),
        ),
    );
    if let Some(class) = receipt.failure_class {
        table.insert("failure_class".into(), Value::String(class.as_str().into()));
    }
    table.insert(
        "diagnostics".into(),
        Value::Array(receipt.diagnostics.iter().map(diagnostic_value).collect()),
    );
    if let Some(result) = &receipt.result {
        table.insert("result".into(), Value::String(result.clone()));
    }
    if let Some(version) = &receipt.schema_version {
        table.insert("schema_version".into(), Value::String(version.clone()));
    }
    if let Some(profile) = &receipt.profile {
        table.insert("profile".into(), Value::String(profile.clone()));
    }
    if let Some(mode) = receipt.mode {
        table.insert(
            "mode".into(),
            Value::String(
                match mode {
                    Mode::Config => "config",
                    Mode::Data => "data",
                }
                .to_string(),
            ),
        );
    }
    if let Some(budget) = &receipt.budget {
        let budget = budget.resolve();
        let mut limits = indexmap::IndexMap::new();
        limits.insert("nodes".into(), Value::Int(budget.max_nodes as i64));
        limits.insert("depth".into(), Value::Int(budget.max_depth as i64));
        limits.insert("array_len".into(), Value::Int(budget.max_array_len as i64));
        limits.insert("keys".into(), Value::Int(budget.max_keys as i64));
        limits.insert("wall_ms".into(), Value::Int(budget.max_wall_ms as i64));
        limits.insert(
            "value_size".into(),
            Value::Int(budget.max_value_size as i64),
        );
        limits.insert(
            "total_size".into(),
            Value::Int(budget.max_total_value_size as i64),
        );
        table.insert("budget".into(), Value::Table(limits));
    }
    if let Some(gas) = &receipt.gas {
        table.insert("gas".into(), gas_value(gas));
    }
    if let Some(effects) = &receipt.effects {
        table.insert("effects".into(), effects.clone());
    }
    if let Some(resolutions) = &receipt.include_resolutions {
        table.insert("include_resolutions".into(), resolutions.clone());
    }
    if let Some(applied) = &receipt.applied {
        table.insert("applied".into(), applied.clone());
    }
    if let Some(clean) = receipt.document_clean {
        table.insert("document_clean".into(), Value::Bool(clean));
    }
    if let Some(attenuation) = &receipt.attenuation {
        table.insert("attenuation".into(), attenuation.clone());
    }
    if let Some(closed) = &receipt.closed_tables {
        table.insert("closed_tables".into(), closed.clone());
    }
    Value::Table(table)
}

fn gas_value(gas: &DocumentGas) -> Value {
    let mut table = indexmap::IndexMap::new();
    table.insert("unit".into(), Value::String("dp-unit".into()));
    let mut price = indexmap::IndexMap::new();
    price.insert("parse".into(), Value::String("per_byte".into()));
    price.insert("resolve".into(), Value::String("per_edge".into()));
    price.insert("materialise".into(), Value::String("per_value".into()));
    table.insert("table".into(), Value::Table(price));
    table.insert("parse".into(), Value::Int(gas.parse as i64));
    table.insert("resolve".into(), Value::Int(gas.resolve as i64));
    table.insert("materialise".into(), Value::Int(gas.materialise as i64));
    table.insert("total".into(), Value::Int(gas.total as i64));
    table.insert(
        "limit".into(),
        gas.limit.map_or(Value::Null, |n| Value::Int(n as i64)),
    );
    match &gas.bill {
        DocumentGasBill::Unknown => {
            table.insert("bill".into(), Value::String("unknown".into()));
        }
        DocumentGasBill::Known {
            nodes,
            parse,
            resolve,
            dynamic,
            other,
            total,
            truncated,
        } => {
            let mut bill = indexmap::IndexMap::new();
            bill.insert("nodes".into(), nodes.clone());
            bill.insert("parse".into(), Value::Int(*parse as i64));
            bill.insert("resolve".into(), Value::Int(*resolve as i64));
            bill.insert("dynamic".into(), Value::Int(*dynamic as i64));
            bill.insert("other".into(), Value::Int(*other as i64));
            bill.insert("total".into(), Value::Int(*total as i64));
            bill.insert("truncated".into(), Value::Bool(*truncated));
            table.insert("bill".into(), Value::Table(bill));
        }
    }
    if gas.overrun {
        table.insert("overrun".into(), Value::Bool(true));
    }
    if let Some(field) = &gas.limit_field {
        table.insert("limit_field".into(), Value::String(field.clone()));
    }
    if gas.materialise_static {
        table.insert("materialise_static".into(), Value::Bool(true));
    }
    Value::Table(table)
}

fn receipt_from_value(value: &Value) -> Result<DocumentReceipt, EvalError> {
    let Value::Table(table) = value else {
        return Err(validation_error(
            "E042",
            "envelope.receipt",
            "receipt must be a table",
        ));
    };
    let outcome = match table.get("outcome") {
        Some(Value::String(text)) if text == "clean" => ReceiptOutcome::Clean,
        Some(Value::String(text)) if text == "failed" => ReceiptOutcome::Failed,
        _ => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.outcome",
                "receipt outcome must be \"clean\" or \"failed\"",
            ))
        }
    };
    let failure_class = match table.get("failure_class") {
        None => None,
        Some(Value::String(text)) => Some(FailureClass::parse(text).ok_or_else(|| {
            validation_error(
                "E042",
                "envelope.receipt.failure_class",
                "receipt failure_class must be one of \"parse\", \"budget\", \"validation\", \"other\"",
            )
        })?),
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.failure_class",
                "receipt failure_class must be a string",
            ))
        }
    };
    let diagnostics = match table.get("diagnostics") {
        None => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(diagnostic_from_value)
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.diagnostics",
                "receipt diagnostics must be an array",
            ))
        }
    };
    let string = |key: &'static str| -> Result<Option<String>, EvalError> {
        match table.get(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(validation_error(
                "E042",
                "envelope.receipt",
                "receipt member must be a string",
            )),
        }
    };
    let result = string("result")?;
    if let Some(result) = &result {
        if !result.starts_with("sha256:") || result.len() != 7 + 64 {
            return Err(validation_error(
                "E042",
                "envelope.receipt.result",
                "receipt result must be `sha256:<64 hex>`",
            ));
        }
    }
    let schema_version = string("schema_version")?;
    let profile = string("profile")?;
    let mode = match string("mode")?.as_deref() {
        None => None,
        Some("config") => Some(Mode::Config),
        Some("data") => Some(Mode::Data),
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.mode",
                "receipt mode must be \"config\" or \"data\"",
            ))
        }
    };
    let budget = match table.get("budget") {
        None => None,
        Some(value) => Some(budget_limits_from_value(value)?),
    };
    let gas = table.get("gas").map(gas_from_value).transpose()?;
    let effects = table.get("effects").cloned();
    let include_resolutions = table.get("include_resolutions").cloned();
    let applied = table.get("applied").cloned();
    let document_clean = match table.get("document_clean") {
        None => None,
        Some(Value::Bool(flag)) => Some(*flag),
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.document_clean",
                "receipt document_clean must be a boolean",
            ))
        }
    };
    let attenuation = table.get("attenuation").cloned();
    let closed_tables = table.get("closed_tables").cloned();
    Ok(DocumentReceipt {
        outcome,
        failure_class,
        diagnostics,
        result,
        schema_version,
        profile,
        mode,
        budget,
        gas,
        effects,
        include_resolutions,
        applied,
        document_clean,
        attenuation,
        closed_tables,
    })
}

fn budget_limits_from_value(value: &Value) -> Result<crate::eval::Budget, EvalError> {
    let Value::Table(table) = value else {
        return Err(validation_error(
            "E042",
            "envelope.receipt.budget",
            "receipt budget must be a table",
        ));
    };
    let number = |key: &'static str, path: &'static str| -> Result<u64, EvalError> {
        match table.get(key) {
            Some(Value::Int(n)) if *n > 0 => Ok(*n as u64),
            _ => Err(validation_error(
                "E042",
                path,
                "resolved budget member must be a positive integer",
            )),
        }
    };
    Ok(crate::eval::Budget {
        max_nodes: number("nodes", "envelope.receipt.budget.nodes")?,
        max_depth: number("depth", "envelope.receipt.budget.depth")?,
        max_array_len: number("array_len", "envelope.receipt.budget.array_len")?,
        max_keys: number("keys", "envelope.receipt.budget.keys")?,
        max_wall_ms: number("wall_ms", "envelope.receipt.budget.wall_ms")?,
        max_value_size: number("value_size", "envelope.receipt.budget.value_size")?,
        max_total_value_size: number("total_size", "envelope.receipt.budget.total_size")?,
    })
}

fn gas_from_value(value: &Value) -> Result<DocumentGas, EvalError> {
    let Value::Table(table) = value else {
        return Err(validation_error(
            "E042",
            "envelope.receipt.gas",
            "gas must be a table",
        ));
    };
    let number = |key: &'static str, path: &'static str| -> Result<u64, EvalError> {
        match table.get(key) {
            Some(Value::Int(n)) if *n >= 0 => Ok(*n as u64),
            _ => Err(validation_error(
                "E042",
                path,
                "gas member must be a non-negative integer",
            )),
        }
    };
    let limit = match table.get("limit") {
        None | Some(Value::Null) => None,
        Some(Value::Int(n)) if *n >= 0 => Some(*n as u64),
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.gas.limit",
                "gas limit must be a non-negative integer or null",
            ))
        }
    };
    let bill = match table.get("bill") {
        Some(Value::String(text)) if text == "unknown" => DocumentGasBill::Unknown,
        Some(Value::Table(bill)) => {
            let number = |key: &'static str| -> Result<u64, EvalError> {
                match bill.get(key) {
                    Some(Value::Int(n)) if *n >= 0 => Ok(*n as u64),
                    _ => Err(validation_error(
                        "E042",
                        "envelope.receipt.gas.bill",
                        "gas bill member must be a non-negative integer",
                    )),
                }
            };
            let truncated = match bill.get("truncated") {
                Some(Value::Bool(flag)) => *flag,
                _ => {
                    return Err(validation_error(
                        "E042",
                        "envelope.receipt.gas.bill",
                        "gas bill truncated must be a boolean",
                    ))
                }
            };
            let Some(nodes) = bill.get("nodes").cloned() else {
                return Err(validation_error(
                    "E042",
                    "envelope.receipt.gas.bill",
                    "gas bill has no nodes ranking",
                ));
            };
            DocumentGasBill::Known {
                nodes: nodes.clone(),
                parse: number("parse")?,
                resolve: number("resolve")?,
                dynamic: number("dynamic")?,
                other: number("other")?,
                total: number("total")?,
                truncated,
            }
        }
        _ => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.gas.bill",
                "gas bill must be a table or \"unknown\"",
            ))
        }
    };
    let overrun = match table.get("overrun") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.gas.overrun",
                "gas overrun must be a boolean",
            ))
        }
    };
    let limit_field = match table.get("limit_field") {
        None => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.gas.limit_field",
                "gas limit_field must be a string",
            ))
        }
    };
    let materialise_static = match table.get("materialise_static") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => {
            return Err(validation_error(
                "E042",
                "envelope.receipt.gas.materialise_static",
                "gas materialise_static must be a boolean",
            ))
        }
    };
    Ok(DocumentGas {
        parse: number("parse", "envelope.receipt.gas.parse")?,
        resolve: number("resolve", "envelope.receipt.gas.resolve")?,
        materialise: number("materialise", "envelope.receipt.gas.materialise")?,
        total: number("total", "envelope.receipt.gas.total")?,
        limit,
        bill,
        overrun,
        limit_field,
        materialise_static,
    })
}

fn sender_from_value(value: &Value) -> Result<DocumentSender, EvalError> {
    let Value::Table(table) = value else {
        return Err(validation_error(
            "E043",
            "envelope.sender",
            "sender must be a table",
        ));
    };
    let id = match table.get("id") {
        Some(Value::String(text)) if !text.is_empty() && !text.chars().any(|c| c.is_control()) => {
            text.clone()
        }
        _ => {
            return Err(validation_error(
                "E043",
                "envelope.sender.id",
                "sender id must be non-empty and control-free",
            ))
        }
    };
    let field = |key: &'static str| -> Result<Option<String>, EvalError> {
        match table.get(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(validation_error(
                "E043",
                "envelope.sender",
                "sender member must be a string",
            )),
        }
    };
    let key = field("key")?;
    let signature = field("signature")?;
    if key.is_some() != signature.is_some() {
        return Err(validation_error(
            "E043",
            "envelope.sender",
            "sender key and signature are given together",
        ));
    }
    Ok(DocumentSender { id, key, signature })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing_accepts_exactly_three_numeric_parts() {
        assert_eq!(parse_major("1.0.0"), Some(1));
        assert_eq!(parse_major("12.34.56"), Some(12));
        for bad in [
            "", "1", "1.0", "1.0.0.0", "one.0.0", "1.x.0", " 1.0.0", "1.0.0 ", "-1.0.0", "1..0",
            "1.0.-1", "+1.0.0",
        ] {
            assert_eq!(parse_major(bad), None, "{bad:?} must not parse");
        }
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;

    const RECEIPT: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn bound(
        value: &Value,
        schema: Option<&str>,
        profile: Option<&str>,
        budget: &crate::eval::Budget,
        mode: Mode,
    ) -> String {
        bound_content_hash(value, schema, profile, budget, mode, Some("agent"), false)
    }

    fn module(src: &str) -> Module {
        crate::parser::parse(src, "envelope").expect("parse")
    }

    const V2_OK: &str = r#"active_mode = "data"
envelope = {
  version = "2.0.0",
  capability = "agent",
  tainted = false,
  payload = { ok = true },
  receipt = { outcome = "clean", mode = "data", result = "sha256:96b0634c75260144b34ae641a7d11a0a054a9edb6978a7e5bc097dc6ab6674a4", budget = { nodes = 100000, depth = 256, array_len = 100000, keys = 100000, wall_ms = 100, value_size = 10000000, total_size = 100000000 } },
  sender = { id = "agent://example" },
  result = "sha256:96b0634c75260144b34ae641a7d11a0a054a9edb6978a7e5bc097dc6ab6674a4"
}
"#;

    fn codes(result: Result<(), EvalError>) -> Vec<String> {
        match result {
            Ok(()) => Vec::new(),
            Err(EvalError::ValidationFailed { diagnostics }) => {
                diagnostics.iter().map(|d| d.code.clone()).collect()
            }
            Err(error) => vec![error.code().to_string()],
        }
    }

    #[test]
    fn a_well_formed_v2_envelope_passes() {
        let gate = EnvelopeGate::shipped();
        assert!(
            gate.check(&module(V2_OK)).is_ok(),
            "v2 envelope must pass: {:?}",
            codes(gate.check(&module(V2_OK)))
        );
    }

    #[test]
    fn attenuation_rule_is_reached_for_the_conformance_vectors() {
        // Review M3: the 0070/0071 vectors must trip the attenuation
        // rule, not the pre-gate's clean-result requirement. With a valid
        // `result`/`receipt.result` pair evaluation proceeds and the
        // post-evaluation attenuation rule is the refusal.
        let clean = |attenuation: &str| {
            format!(
                "active_mode = \"data\"\nenvelope = {{ version = \"2.0.0\", \
                 profile = \"agent\", capabilities = [\"evaluate\"], tainted = false, \
                 payload = {{ ok = true }}, result = \"{RECEIPT}\", receipt = {{ \
                 outcome = \"clean\", mode = \"data\", result = \"{RECEIPT}\", budget = {{ \
                 nodes = 100000, depth = 256, array_len = 100000, keys = 100000, wall_ms = 100, \
                 value_size = 10000000, total_size = 100000000 }}{attenuation} }} }}\n"
            )
        };
        let refusal = |src: &str| match crate::eval::Engine::new().evaluate(&module(src)) {
            Err(EvalError::ValidationFailed { diagnostics }) => diagnostics,
            Err(other) => panic!("unexpected error: {}", other.code()),
            Ok((value, _)) => panic!("expected refusal, evaluated {value:?}"),
        };

        let widening =
            clean(", attenuation = { from = [\"apply\"], to = [\"evaluate\"], by = \"local\" }");
        let diags = refusal(&widening);
        assert_eq!(
            diags.iter().map(|d| d.code.as_str()).collect::<Vec<_>>(),
            vec!["E042"]
        );
        assert!(
            diags[0].message.contains("attenuation must narrow"),
            "{:?}",
            diags[0].message
        );

        let missing = clean("");
        let diags = refusal(&missing);
        assert_eq!(
            diags.iter().map(|d| d.code.as_str()).collect::<Vec<_>>(),
            vec!["E042"]
        );
        assert!(
            diags[0].message.contains("requires its attenuation record"),
            "{:?}",
            diags[0].message
        );
    }

    #[test]
    fn v2_receipt_and_sender_shapes_are_enforced() {
        let gate = EnvelopeGate::shipped();
        for (label, src) in [
            (
                "missing receipt",
                "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true } }\n",
            ),
            (
                "bad outcome",
                "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"maybe\" } }\n",
            ),
            (
                "sender not a table",
                "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"clean\" }, sender = \"agent\" }\n",
            ),
            (
                "sender without signature",
                "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"clean\" }, sender = { id = \"a\", key = \"k\" } }\n",
            ),
            (
                "bad signature shape",
                "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"clean\" }, sender = { id = \"a\", key = \"k\", signature = \"abc\" } }\n",
            ),
            (
                "bad result",
                "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"clean\" }, result = \"abc\" }\n",
            ),
        ] {
            let got = codes(gate.check(&module(src)));
            assert!(
                got.iter().any(|c| c == "E042" || c == "E043"),
                "{label}: E042/E043 expected, got {got:?}"
            );
        }
        let got = codes(gate.check(&module(
            "active_mode = \"data\"\nenvelope = { version = \"3.0.0\" }\n",
        )));
        assert_eq!(got, vec!["E033"], "unknown major is still E033");
    }

    #[test]
    fn bound_hash_covers_payload_schema_profile_budget_and_mode() {
        let budget = crate::eval::Budget::default();
        let base = bound(
            &Value::Int(1),
            Some("1.0.0"),
            Some("prod"),
            &budget,
            Mode::Config,
        );
        assert_eq!(
            base,
            bound(
                &Value::Int(1),
                Some("1.0.0"),
                Some("prod"),
                &budget,
                Mode::Config
            )
        );
        assert_ne!(
            base,
            bound(
                &Value::Int(2),
                Some("1.0.0"),
                Some("prod"),
                &budget,
                Mode::Config
            )
        );
        assert_ne!(
            base,
            bound(
                &Value::Int(1),
                Some("2.0.0"),
                Some("prod"),
                &budget,
                Mode::Config
            )
        );
        assert_ne!(
            base,
            bound(
                &Value::Int(1),
                Some("1.0.0"),
                Some("dev"),
                &budget,
                Mode::Config
            )
        );
        assert_ne!(
            base,
            bound(
                &Value::Int(1),
                Some("1.0.0"),
                Some("prod"),
                &budget,
                Mode::Data
            )
        );
        let mut other_budget = crate::eval::Budget::default();
        other_budget.max_nodes += 1;
        assert_ne!(
            base,
            bound(
                &Value::Int(1),
                Some("1.0.0"),
                Some("prod"),
                &other_budget,
                Mode::Config
            )
        );
        assert!(base.starts_with("sha256:") && base.len() == 71);
    }

    #[test]
    fn sender_signature_binds_the_receipt() {
        let key = crate::sign::generate_secret_key().expect("key");
        let public = crate::sign::public_hex(&key.verifying_key());
        let result = "sha256:96b0634c75260144b34ae641a7d11a0a054a9edb6978a7e5bc097dc6ab6674a4";
        let signature =
            sign_sender(&key, "agent://a", "k1", "2.0.0", result, RECEIPT).expect("sign");
        verify_sender(
            &public,
            "agent://a",
            "k1",
            "2.0.0",
            result,
            RECEIPT,
            &signature,
        )
        .expect("round trip");
        assert!(
            verify_sender(
                &public,
                "agent://a",
                "k1",
                "2.0.0",
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                RECEIPT,
                &signature
            )
            .is_err(),
            "a different result must not verify"
        );
        assert!(
            verify_sender(
                &public,
                "agent://b",
                "k1",
                "2.0.0",
                result,
                RECEIPT,
                &signature
            )
            .is_err(),
            "a different sender must not verify"
        );
        assert!(sign_sender(&key, "", "k1", "2.0.0", result, RECEIPT).is_err());
        assert!(sign_sender(&key, "a", "bad\"kid", "2.0.0", result, RECEIPT).is_err());
    }
}

#[cfg(test)]
mod strict_v2_tests {
    use super::*;

    fn module(src: &str) -> Module {
        crate::parser::parse(src, "envelope").expect("parse")
    }

    fn codes(err: EvalError) -> Vec<String> {
        match err {
            EvalError::ValidationFailed { diagnostics } => {
                diagnostics.iter().map(|d| d.code.clone()).collect()
            }
            other => vec![other.code().to_string()],
        }
    }

    #[test]
    fn a_malformed_envelope_is_not_absent() {
        let gate = EnvelopeGate::shipped();
        let err = gate
            .check(&module(
                "active_mode = \"data\"\nenvelope = \"not a table\"\n",
            ))
            .expect_err("must refuse");
        assert_eq!(codes(err), vec!["E033"]);
    }

    #[test]
    fn a_failed_receipt_requires_its_class() {
        let gate = EnvelopeGate::shipped();
        for src in [
            "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"failed\" } }\n",
            "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"failed\", failure_class = 5 } }\n",
        ] {
            let err = gate.check(&module(src)).expect_err("must refuse");
            assert_eq!(codes(err), vec!["E042"], "{src}");
        }
    }

    #[test]
    fn clean_results_are_required_equal_and_sha256() {
        let gate = EnvelopeGate::shipped();
        let base = "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"clean\"";
        for suffix in [
            " } }\n",
            ", result = \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" } }\n",
            ", result = \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" }, result = \"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" }\n",
            ", result = 5 }, result = 5 }\n",
        ] {
            let err = gate.check(&module(&format!("{base}{suffix}"))).expect_err("must refuse");
            assert!(
                codes(err).iter().any(|c| c == "E042" || c == "E043"),
                "{suffix}"
            );
        }
    }

    #[test]
    fn closed_metadata_and_sender_shapes() {
        let gate = EnvelopeGate::shipped();
        for src in [
            "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", capability = \"root\", tainted = false, payload = { ok = true }, receipt = { outcome = \"clean\", result = \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" }, result = \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" }\n",
            "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"clean\", result = \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", mode = \"bogus\" }, result = \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" }\n",
            "active_mode = \"data\"\nenvelope = { version = \"2.0.0\", tainted = false, payload = { ok = true }, receipt = { outcome = \"clean\", result = \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" }, sender = { id = \"  \" }, result = \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" }\n",
        ] {
            assert!(gate.check(&module(src)).is_err(), "{src}");
        }
    }

    #[test]
    fn canonical_hashing_ignores_table_order() {
        let mut a = indexmap::IndexMap::new();
        a.insert("b".to_string(), Value::Int(2));
        a.insert("a".to_string(), Value::Int(1));
        let mut b = indexmap::IndexMap::new();
        b.insert("a".to_string(), Value::Int(1));
        b.insert("b".to_string(), Value::Int(2));
        let budget = crate::eval::Budget::default();
        assert_eq!(
            bound_content_hash(
                &Value::Table(a),
                None,
                None,
                &budget,
                Mode::Data,
                Some("agent"),
                false,
            ),
            bound_content_hash(
                &Value::Table(b),
                None,
                None,
                &budget,
                Mode::Data,
                Some("agent"),
                false,
            )
        );
    }

    #[test]
    fn sign_sender_refuses_malformed_shapes() {
        let key = crate::sign::generate_secret_key().expect("key");
        let result = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let receipt = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        assert!(sign_sender(&key, "a", "k", "1.0.0", result, receipt).is_err());
        assert!(sign_sender(&key, "a", "k", "2.0.0", "not-a-hash", receipt).is_err());
        assert!(sign_sender(&key, "a", "k", "2.0.0", result, "not-a-hash").is_err());
        let sig = sign_sender(&key, "a", "k", "2.0.0", result, receipt).expect("sign");
        let public = crate::sign::public_hex(&key.verifying_key());
        assert!(verify_sender(&public, "a", "k", "2.0.0", result, receipt, &sig).is_ok());
        let other_receipt =
            "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        assert!(verify_sender(&public, "a", "k", "2.0.0", result, other_receipt, &sig).is_err());
    }
}

#[cfg(test)]
mod trust_tests {
    use super::*;

    fn table(pairs: Vec<(&str, Value)>) -> Value {
        let mut map = indexmap::IndexMap::new();
        for (key, value) in pairs {
            map.insert(key.to_string(), value);
        }
        Value::Table(map)
    }

    fn budget_value() -> Value {
        let b = crate::eval::Budget::default();
        table(vec![
            ("nodes", Value::Int(b.max_nodes as i64)),
            ("depth", Value::Int(b.max_depth as i64)),
            ("array_len", Value::Int(b.max_array_len as i64)),
            ("keys", Value::Int(b.max_keys as i64)),
            ("wall_ms", Value::Int(b.max_wall_ms as i64)),
            ("value_size", Value::Int(b.max_value_size as i64)),
            ("total_size", Value::Int(b.max_total_value_size as i64)),
        ])
    }

    #[test]
    fn a_signed_v2_envelope_requires_and_verifies_trust() {
        let key = crate::sign::generate_secret_key().expect("key");
        let public = crate::sign::public_hex(&key.verifying_key());
        let trust = crate::sign::load_trusted_keys(&format!(
            "[[keys]]\nid = \"k\"\npublic = \"{public}\"\n"
        ))
        .expect("trust");
        let payload = table(vec![("ok", Value::Bool(true)), ("port", Value::Int(8080))]);
        let budget = crate::eval::Budget::default();
        let bound = bound_content_hash(
            &payload,
            None,
            None,
            &budget,
            Mode::Data,
            Some("agent"),
            false,
        );
        let receipt = table(vec![
            ("outcome", Value::String("clean".into())),
            ("mode", Value::String("data".into())),
            ("result", Value::String(bound.clone())),
            ("budget", budget_value()),
        ]);
        let digest = receipt_digest(&receipt);
        let signature =
            sign_sender(&key, "agent://a", "k", "2.0.0", &bound, &digest).expect("sign");
        let sender = table(vec![
            ("id", Value::String("agent://a".into())),
            ("key", Value::String("k".into())),
            ("signature", Value::String(signature)),
        ]);
        let envelope = table(vec![
            ("version", Value::String("2.0.0".into())),
            ("capability", Value::String("agent".into())),
            ("tainted", Value::Bool(false)),
            ("payload", payload),
            ("receipt", receipt),
            ("sender", sender),
            ("result", Value::String(bound)),
        ]);
        let value = table(vec![("envelope", envelope)]);
        let module = crate::parser::parse("active_mode = \"data\"\nx = 1\n", "e").expect("parse");
        let gate = EnvelopeGate::shipped();
        check_ctx(&value, &module, &gate, &budget, None, None, Some(&trust))
            .expect("a valid signature with trust passes");
        // No trust set: an unverifiable signature is refused.
        let err = check_ctx(&value, &module, &gate, &budget, None, None, None)
            .expect_err("no trust must refuse a signature");
        assert_eq!(codes(err), vec!["E045"]);
        // A tampered payload no longer matches the bound result.
        let mut fields = match &value {
            Value::Table(root) => root.clone(),
            _ => unreachable!(),
        };
        if let Some(Value::Table(envelope)) = fields.get_mut("envelope") {
            envelope.insert(
                "payload".into(),
                table(vec![("ok", Value::Bool(true)), ("port", Value::Int(9090))]),
            );
        }
        let err = check_ctx(
            &Value::Table(fields),
            &module,
            &gate,
            &budget,
            None,
            None,
            Some(&trust),
        )
        .expect_err("a tampered payload must fail");
        assert_eq!(codes(err), vec!["E044"]);
    }

    fn codes(err: EvalError) -> Vec<String> {
        match err {
            EvalError::ValidationFailed { diagnostics } => {
                diagnostics.iter().map(|d| d.code.clone()).collect()
            }
            other => vec![other.code().to_string()],
        }
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn document_schema_version_is_read_from_schema_meta() {
        let module = crate::parser::parse(
            "schema = { version = \"1.2.0\", port = Int }\nport = 1\n",
            "schema",
        )
        .expect("parse");
        assert_eq!(document_schema_version(&module).as_deref(), Some("1.2.0"));
        let budget = crate::eval::Budget::default();
        let a = bound_content_hash(
            &Value::Int(1),
            Some("1.2.0"),
            None,
            &budget,
            Mode::Data,
            Some("agent"),
            false,
        );
        let b = bound_content_hash(
            &Value::Int(1),
            Some("9.9.9"),
            None,
            &budget,
            Mode::Data,
            Some("agent"),
            false,
        );
        assert_ne!(a, b, "the schema version must change the bound hash");
    }

    #[test]
    fn a_revoked_sender_key_is_refused() {
        let key = crate::sign::generate_secret_key().expect("key");
        let public = crate::sign::public_hex(&key.verifying_key());
        let trust = crate::sign::load_trusted_keys(&format!(
            "revoked = [\"k\"]\n[[keys]]\nid = \"k\"\npublic = \"{public}\"\n"
        ))
        .expect("trust");
        let payload = Value::Table(indexmap::IndexMap::from([(
            "ok".to_string(),
            Value::Bool(true),
        )]));
        let budget = crate::eval::Budget::default();
        let bound = bound_content_hash(
            &payload,
            None,
            None,
            &budget,
            Mode::Data,
            Some("agent"),
            false,
        );
        let mut receipt_fields = indexmap::IndexMap::new();
        receipt_fields.insert("outcome".to_string(), Value::String("clean".into()));
        receipt_fields.insert("mode".to_string(), Value::String("data".into()));
        receipt_fields.insert("result".to_string(), Value::String(bound.clone()));
        let mut budget_fields = indexmap::IndexMap::new();
        for (key, value) in [
            ("nodes", budget.max_nodes),
            ("depth", budget.max_depth),
            ("array_len", budget.max_array_len),
            ("keys", budget.max_keys),
            ("wall_ms", budget.max_wall_ms),
            ("value_size", budget.max_value_size),
            ("total_size", budget.max_total_value_size),
        ] {
            budget_fields.insert(key.to_string(), Value::Int(value as i64));
        }
        receipt_fields.insert("budget".to_string(), Value::Table(budget_fields));
        let receipt = Value::Table(receipt_fields);
        let digest = receipt_digest(&receipt);
        let signature =
            sign_sender(&key, "agent://a", "k", "2.0.0", &bound, &digest).expect("sign");
        let sender = Value::Table(indexmap::IndexMap::from([
            ("id".to_string(), Value::String("agent://a".into())),
            ("key".to_string(), Value::String("k".into())),
            ("signature".to_string(), Value::String(signature)),
        ]));
        let mut fields = indexmap::IndexMap::new();
        fields.insert("version".to_string(), Value::String("2.0.0".into()));
        fields.insert("capability".to_string(), Value::String("agent".into()));
        fields.insert("tainted".to_string(), Value::Bool(false));
        fields.insert("payload".to_string(), payload);
        fields.insert("receipt".to_string(), receipt);
        fields.insert("sender".to_string(), sender);
        fields.insert("result".to_string(), Value::String(bound));
        let value = Value::Table(indexmap::IndexMap::from([(
            "envelope".to_string(),
            Value::Table(fields),
        )]));
        let module = crate::parser::parse("active_mode = \"data\"\nx = 1\n", "e").expect("parse");
        let err = check_ctx(
            &value,
            &module,
            &EnvelopeGate::shipped(),
            &budget,
            None,
            None,
            Some(&trust),
        )
        .expect_err("a revoked key must be refused");
        let EvalError::ValidationFailed { diagnostics } = err else {
            panic!("expected validation failure")
        };
        assert_eq!(diagnostics[0].code, "E045");
    }
}
