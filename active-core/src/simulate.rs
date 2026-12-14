//! L-P61 simulation: a mock environment/include closure evaluated against
//! a document, with a stale-date refusal (E060) and a report that never
//! emits mock material.
//!
//! The public surface is fixed by the coding-phase ruling. The CLI is a
//! thin adapter; this module owns validation, the simulation parse and
//! evaluation, freshness, closure construction, report assembly and every
//! redaction order.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value as JsonValue};

use crate::authority::{Capability, CapabilitySet};
use crate::convert::{redact_value, value_to_json, RedactedValue};
use crate::diag::{Diagnostic, Severity};
use crate::effects::effect_map;
use crate::envelope::{
    bound_content_hash, canonical_json, document_schema_version, payload_tainted,
};
use crate::eval::cost::gas_model;
use crate::eval::Engine;
use crate::ir::{Mode, Value};
use crate::parser::ParseOptions;
use crate::provenance::sha256_hex;
use crate::receipt::{BudgetProfileName, ReportReceipt};
use crate::sandbox::{IncludeFile, InputClosure, Sandbox};
use crate::secret::{active_profile_name, SecretProfile};

/// The simulation document's closed schema.
#[derive(Clone, PartialEq, Eq)]
pub struct Simulation {
    pub env: BTreeMap<String, Option<String>>,
    pub includes: BTreeMap<String, String>,
    pub profile: Option<String>,
    pub models: Option<String>,
    pub stale_after: Option<String>,
}

impl std::fmt::Debug for Simulation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Simulation")
            .field("env_count", &self.env.len())
            .field("include_count", &self.includes.len())
            .field("profile_present", &self.profile.is_some())
            .field("models_present", &self.models.is_some())
            .field("stale_after_present", &self.stale_after.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TodaySource {
    Flag,
    SystemDate,
}

impl TodaySource {
    pub fn as_str(self) -> &'static str {
        match self {
            TodaySource::Flag => "--today",
            TodaySource::SystemDate => "system-date",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    pub max_input_bytes: usize,
    pub max_wall_ms: u64,
    pub max_nodes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: crate::parser::DEFAULT_MAX_INPUT_BYTES,
            max_wall_ms: crate::parser::DEFAULT_MAX_PARSE_WALL_MS,
            max_nodes: crate::parser::DEFAULT_MAX_PARSE_NODES,
        }
    }
}

#[derive(PartialEq, Eq)]
pub struct SimulateRequest {
    pub simulation_source: String,
    pub simulation_name: String,
    pub document_source: String,
    pub document_name: String,
    pub today: String,
    pub today_source: TodaySource,
    pub budget_profile: BudgetProfileName,
    pub capabilities: CapabilitySet,
    pub parse_limits: ParseLimits,
    pub ambient_env: BTreeMap<String, String>,
}

impl std::fmt::Debug for SimulateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimulateRequest")
            .field("simulation_name_len", &self.simulation_name.len())
            .field("document_name_len", &self.document_name.len())
            .field("today", &"<today>")
            .field("today_source", &self.today_source)
            .field("budget_profile", &self.budget_profile)
            .field("capabilities", &self.capabilities)
            .field("parse_limits", &self.parse_limits)
            .finish()
    }
}

#[derive(PartialEq, Eq)]
pub struct PrepareSimulationRequest {
    pub simulation_source: String,
    pub simulation_name: String,
    pub document_name: String,
    pub today: String,
    pub today_source: TodaySource,
    pub budget_profile: BudgetProfileName,
    pub capabilities: CapabilitySet,
    pub parse_limits: ParseLimits,
}

impl std::fmt::Debug for PrepareSimulationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrepareSimulationRequest")
            .field("simulation_name_len", &self.simulation_name.len())
            .field("document_name_len", &self.document_name.len())
            .field("today", &"<today>")
            .field("today_source", &self.today_source)
            .field("budget_profile", &self.budget_profile)
            .field("capabilities", &self.capabilities)
            .field("parse_limits", &self.parse_limits)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationReportMeta {
    models: Option<String>,
    today: String,
    today_source: TodaySource,
    simulated: bool,
    env_names: Vec<String>,
    include_keys: Vec<String>,
}

impl SimulationReportMeta {
    pub fn models(&self) -> Option<&str> {
        self.models.as_deref()
    }
    pub fn today(&self) -> &str {
        &self.today
    }
    pub fn today_source(&self) -> TodaySource {
        self.today_source
    }
    pub fn simulated(&self) -> bool {
        self.simulated
    }
    pub fn env_names(&self) -> &[String] {
        &self.env_names
    }
    pub fn include_keys(&self) -> &[String] {
        &self.include_keys
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentReportMeta {
    source_name: String,
    path: String,
    value_hash: String,
}

impl DocumentReportMeta {
    pub fn source_name(&self) -> &str {
        &self.source_name
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn value_hash(&self) -> &str {
        &self.value_hash
    }
}

#[derive(Clone)]
pub struct SimulateReport {
    simulation: SimulationReportMeta,
    document: DocumentReportMeta,
    receipt: ReportReceipt,
    value: RedactedValue,
    diagnostics: Vec<Diagnostic>,
}

impl std::fmt::Debug for SimulateReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimulateReport")
            .field("models", &self.simulation.models)
            .field("today", &self.simulation.today)
            .field("env_names", &self.simulation.env_names)
            .field("include_keys", &self.simulation.include_keys)
            .field("source_name", &self.document.source_name)
            .field("value_hash", &self.document.value_hash)
            .field("receipt_result", &self.receipt.result)
            .finish()
    }
}

impl SimulateReport {
    pub fn simulation(&self) -> &SimulationReportMeta {
        &self.simulation
    }
    pub fn document(&self) -> &DocumentReportMeta {
        &self.document
    }
    pub fn receipt(&self) -> &ReportReceipt {
        &self.receipt
    }
    pub fn value(&self) -> &RedactedValue {
        &self.value
    }
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "version": 1,
            "simulation": {
                "models": self.simulation.models,
                "today": self.simulation.today,
                "today_source": self.simulation.today_source.as_str(),
                "simulated": true,
                "env_names": self.simulation.env_names,
                "include_keys": self.simulation.include_keys,
            },
            "document": {
                "path": self.document.path,
                "source_name": self.document.source_name,
                "value_hash": self.document.value_hash,
            },
            "receipt": self.receipt.to_json(),
            "value": value_to_json(self.value.as_value()),
        })
    }

    pub fn render_json(&self) -> String {
        let mut out = canonical_json(&self.to_json());
        out.push('\n');
        out
    }

    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str("version: 1\n");
        out.push_str(&format!(
            "simulation.models: {}\n",
            json_or_null(self.simulation.models.as_deref())
        ));
        out.push_str(&format!("simulation.today: {}\n", self.simulation.today));
        out.push_str(&format!(
            "simulation.today_source: {}\n",
            self.simulation.today_source.as_str()
        ));
        out.push_str("simulation.simulated: true\n");
        out.push_str(&format!(
            "simulation.env_names: {}\n",
            text_list(&self.simulation.env_names)
        ));
        out.push_str(&format!(
            "simulation.include_keys: {}\n",
            text_list(&self.simulation.include_keys)
        ));
        out.push_str(&format!(
            "document.source_name: {}\n",
            quote(&self.document.source_name)
        ));
        out.push_str("document.path: \"\"\n");
        out.push_str(&format!(
            "document.value_hash: {}\n",
            self.document.value_hash
        ));
        out.push_str(&format!(
            "receipt.result: {}\n",
            self.receipt.result.as_deref().unwrap_or("null")
        ));
        out.push_str(&format!(
            "receipt.schema_version: {}\n",
            json_or_null(self.receipt.schema_version.as_deref())
        ));
        out.push_str(&format!(
            "receipt.profile: {}\n",
            json_or_null(self.receipt.profile.as_deref())
        ));
        out.push_str(&format!(
            "receipt.capability: {}\n",
            self.receipt.capability
        ));
        out.push_str(&format!(
            "receipt.mode: {}\n",
            match self.receipt.mode {
                Mode::Config => "config",
                Mode::Data => "data",
            }
        ));
        let budget = self.receipt.budget.resolve();
        out.push_str(&format!(
            "receipt.budget: nodes={} depth={} array_len={} keys={} wall_ms={} value_size={} total_size={}\n",
            budget.max_nodes,
            budget.max_depth,
            budget.max_array_len,
            budget.max_keys,
            budget.max_wall_ms,
            budget.max_value_size,
            budget.max_total_value_size
        ));
        out.push_str(&format!(
            "receipt.gas: {}\n",
            canonical_json(&self.receipt.gas)
        ));
        out.push_str(&effect_text(&self.receipt.effects));
        out.push_str(&format!(
            "value: {}\n",
            canonical_json(&value_to_json(self.value.as_value()))
        ));
        out
    }
}

fn json_or_null(value: Option<&str>) -> String {
    match value {
        Some(value) => quote(value),
        None => "null".to_string(),
    }
}

fn quote(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

fn text_list(values: &[String]) -> String {
    if values.is_empty() {
        "none".to_string()
    } else {
        values
            .iter()
            .map(|value| quote(value))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn effect_text(effects: &JsonValue) -> String {
    if effects.as_str() == Some("unknown") {
        return "receipt.effects: unknown\n".to_string();
    }
    let Some(object) = effects.as_object() else {
        return "receipt.effects: unknown\n".to_string();
    };
    let set = object
        .get("set")
        .and_then(|value| value.as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let mut out = if set.is_empty() {
        "receipt.effects: none\n".to_string()
    } else {
        format!("receipt.effects: {set}\n")
    };
    for (key, label) in [
        ("reads-env", "reads-env"),
        ("came-from-include", "came-from-include"),
        ("came-from-profile", "came-from-profile"),
    ] {
        let values = object
            .get(key)
            .and_then(|value| value.as_array())
            .map(|values| {
                values
                    .iter()
                    .filter_map(|value| value.as_str())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if !values.is_empty() {
            out.push_str(&format!(
                "  {}: {}\n",
                label,
                values
                    .iter()
                    .map(|value| quote(value))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    out
}

pub enum SimulateError {
    InvalidRequest {
        field: &'static str,
        message: String,
    },
    Authority {
        capability: Capability,
    },
    Schema {
        field: String,
        message: String,
    },
    Stale {
        today: String,
        today_source: TodaySource,
        stale_after: String,
    },
    MalformedStaleAfter,
    Closure(crate::sandbox::ClosureError),
    SimulationDiagnostics(Vec<Diagnostic>),
    DocumentDiagnostics(Vec<Diagnostic>),
    Evaluation(crate::eval::EvalError),
    Budget {
        error: crate::eval::EvalError,
        receipt: Box<ReportReceipt>,
    },
}

impl std::fmt::Display for SimulateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SimulateError::InvalidRequest { field, message } => {
                write!(f, "invalid simulate request: {field}: {message}")
            }
            SimulateError::Authority { capability } => {
                write!(f, "E049: capability '{}' is not granted", capability.as_str())
            }
            SimulateError::Schema { message, .. } => {
                write!(f, "simulation schema: {message}")
            }
            SimulateError::Stale {
                today,
                today_source,
                stale_after,
            } => write!(
                f,
                "E060: simulation is stale: today {today} ({}) is after stale_after {stale_after}; re-date the simulation or pass --today",
                today_source.as_str()
            ),
            SimulateError::MalformedStaleAfter => write!(
                f,
                "E060: simulation field `stale_after` is not a valid ISO date (want YYYY-MM-DD)"
            ),
            SimulateError::Closure(error) => write!(f, "simulation schema: {}", closure_text(error)),
            SimulateError::SimulationDiagnostics(_) => {
                write!(f, "simulation document is invalid")
            }
            SimulateError::DocumentDiagnostics(_) => {
                write!(f, "document is invalid under simulation")
            }
            SimulateError::Evaluation(error) => {
                write!(f, "{}: {}", error.code(), error)
            }
            SimulateError::Budget { error, receipt } => write!(
                f,
                "{}: {}\nreceipt: {}",
                error.code(),
                error,
                canonical_json(&receipt.to_json())
            ),
        }
    }
}

impl std::error::Error for SimulateError {}

impl std::fmt::Debug for SimulateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn codes(diagnostics: &[Diagnostic]) -> Vec<&str> {
            diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code.as_str())
                .collect()
        }
        match self {
            SimulateError::InvalidRequest { .. } => f.write_str("SimulateError::InvalidRequest"),
            SimulateError::Authority { capability } => write!(
                f,
                "SimulateError::Authority {{ capability: \"{}\" }}",
                capability.as_str()
            ),
            SimulateError::Schema { .. } => f.write_str("SimulateError::Schema"),
            SimulateError::Stale { .. } => f.write_str("SimulateError::Stale"),
            SimulateError::MalformedStaleAfter => f.write_str("SimulateError::MalformedStaleAfter"),
            SimulateError::Closure(_) => f.write_str("SimulateError::Closure"),
            SimulateError::SimulationDiagnostics(diagnostics) => write!(
                f,
                "SimulateError::SimulationDiagnostics {{ codes: {:?} }}",
                codes(diagnostics)
            ),
            SimulateError::DocumentDiagnostics(diagnostics) => write!(
                f,
                "SimulateError::DocumentDiagnostics {{ codes: {:?} }}",
                codes(diagnostics)
            ),
            SimulateError::Evaluation(error) => write!(
                f,
                "SimulateError::Evaluation {{ code: \"{}\" }}",
                error.code()
            ),
            SimulateError::Budget { error, .. } => write!(
                f,
                "SimulateError::Budget {{ code: \"{}\", receipt: true }}",
                error.code()
            ),
        }
    }
}

fn closure_text(error: &crate::sandbox::ClosureError) -> String {
    match error {
        crate::sandbox::ClosureError::DuplicateEnv(_) => {
            "duplicate environment name after folding".to_string()
        }
        crate::sandbox::ClosureError::Size(what) => {
            format!("closure `{what}` exceeds the size cap")
        }
        _ => "closure construction refused".to_string(),
    }
}

pub struct SimulateFailure {
    pub error: SimulateError,
    pub diagnostics: Vec<Diagnostic>,
}

impl std::fmt::Debug for SimulateFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimulateFailure")
            .field("error", &self.error)
            .field(
                "diagnostics",
                &self
                    .diagnostics
                    .iter()
                    .map(|diagnostic| diagnostic.code.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl std::fmt::Display for SimulateFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for SimulateFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

pub struct PreparedSimulation {
    simulation: Simulation,
    raw_diagnostics: Vec<Diagnostic>,
    material: SecretProfile,
    echo: SecretProfile,
    document_name: String,
    today: String,
    today_source: TodaySource,
    budget_profile: BudgetProfileName,
    capabilities: CapabilitySet,
    parse_limits: ParseLimits,
}

impl std::fmt::Debug for PreparedSimulation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSimulation")
            .field("env_count", &self.simulation.env.len())
            .field("include_count", &self.simulation.includes.len())
            .field("today", &"<today>")
            .finish()
    }
}

impl PreparedSimulation {
    /// Owned pre-document-suppressed diagnostics for a document read
    /// failure after a successful prepare.
    pub fn diagnostics(&self) -> Vec<Diagnostic> {
        self.raw_diagnostics
            .iter()
            .map(|diagnostic| suppressed_diagnostic(diagnostic, "document profile unavailable"))
            .collect()
    }

    pub fn run(
        self,
        document_source: String,
        ambient_env: &BTreeMap<String, String>,
    ) -> Result<SimulateReport, SimulateFailure> {
        // Ambient validation is the first run() check.
        if let Some((field, message)) = validate_ambient(ambient_env) {
            return Err(SimulateFailure {
                error: SimulateError::InvalidRequest { field, message },
                diagnostics: self.diagnostics(),
            });
        }
        let mut includes = BTreeMap::new();
        for (path, text) in &self.simulation.includes {
            includes.insert(
                path.clone(),
                IncludeFile {
                    bytes: text.clone().into(),
                    sha256: crate::sandbox::sha256(text.as_bytes()),
                },
            );
        }
        let closure = InputClosure::new(
            document_source,
            self.document_name.clone(),
            includes,
            self.simulation.env.clone(),
            self.simulation.profile.clone(),
        )
        .map_err(|error| SimulateFailure {
            error: SimulateError::Closure(error),
            diagnostics: self.diagnostics(),
        })?;
        let sandbox = Sandbox::new(closure).map_err(|error| SimulateFailure {
            error: SimulateError::Closure(error),
            diagnostics: self.diagnostics(),
        })?;

        let budget = self.budget_profile.budget();
        let mut engine = Engine::hermetic();
        engine.resilient = false;
        engine.budget = budget;
        engine.capabilities = self.capabilities;
        engine.env = ambient_env.clone().into_iter().collect();
        engine.env_fallback = None;
        engine.pure = false;
        engine.materialise_blobs = true;
        engine.taint_probe = true;
        engine.profile_override = None;
        engine.reader_version = None;
        engine.envelope_gate = Some(crate::envelope::EnvelopeGate::shipped());
        engine.envelope_trust = None;
        engine.blob_salt = None;

        let mut guarded = engine.clone();
        if let Err(error) = sandbox.configure_engine(&mut guarded) {
            // configure_engine runs in the simulation stage, before the
            // document is read: its message takes the pre-document
            // suppression form.
            return Err(SimulateFailure {
                error: SimulateError::Evaluation(suppress_eval_message(error)),
                diagnostics: self.diagnostics(),
            });
        }
        let options = ParseOptions {
            resilient: false,
            max_input_bytes: self.parse_limits.max_input_bytes,
            max_wall_ms: self.parse_limits.max_wall_ms,
            max_nodes: self.parse_limits.max_nodes,
            ..ParseOptions::default()
        }
        .resolve();

        let module = match sandbox.parse_deferring_profile_check(options) {
            Ok(module) => module,
            Err(diagnostics) => {
                let diagnostics =
                    finalize_diagnostics(&diagnostics, true, false, &[], &SecretProfile::default());
                return Err(SimulateFailure {
                    error: SimulateError::DocumentDiagnostics(diagnostics),
                    diagnostics: self.diagnostics(),
                });
            }
        };
        let parsed = module.module();
        let mut document_diagnostics: Vec<Diagnostic> = Vec::new();
        document_diagnostics.extend(parsed.diagnostics.iter().cloned());
        document_diagnostics.extend(parsed.healing.iter().cloned());
        let has_error = document_diagnostics
            .iter()
            .any(|d| matches!(d.severity, Severity::Error));
        let has_warning = document_diagnostics
            .iter()
            .any(|d| matches!(d.severity, Severity::Warning));
        if has_error {
            let variant = finalize_diagnostics(
                &document_diagnostics,
                true,
                false,
                &[],
                &SecretProfile::default(),
            );
            return Err(SimulateFailure {
                error: SimulateError::DocumentDiagnostics(variant),
                diagnostics: self.diagnostics(),
            });
        }
        if has_warning {
            let structural = SecretProfile::for_engine(
                parsed,
                &guarded,
                &crate::secret::SecretRedactor::default(),
            );
            let truncated = structural.truncated() || self.material.truncated();
            let variant = finalize_diagnostics(
                &document_diagnostics,
                false,
                truncated,
                &[&structural, &self.material],
                &self.echo,
            );
            return Err(SimulateFailure {
                error: SimulateError::DocumentDiagnostics(variant),
                diagnostics: self.diagnostics(),
            });
        }
        if let Some(profile) = &self.simulation.profile {
            if !parsed.profiles.contains_key(profile) {
                // The live diagnostic names the selector. The structural
                // profile (clean parse, no evaluation) proves the name
                // clean of document material; the retained simulation
                // material and the echo pass follow. A truncated profile
                // or a control-bearing name suppresses the spelling.
                let structural = SecretProfile::for_engine(
                    parsed,
                    &guarded,
                    &crate::secret::SecretRedactor::default(),
                );
                let truncated = structural.truncated() || self.material.truncated();
                let spelling = if truncated || has_control(profile) {
                    None
                } else if structural.redact_authored_text(profile).is_some()
                    || self.material.redact_authored_text(profile).is_some()
                    || self.echo.redact_echo_authored_text(profile).is_some()
                {
                    Some(crate::secret::MARKER.to_string())
                } else {
                    Some(profile.clone())
                };
                let message = match spelling {
                    Some(name) => {
                        format!("sandbox profile `{name}` is not declared by the document")
                    }
                    None => "sandbox profile is not declared by the document".into(),
                };
                let diagnostic = Diagnostic {
                    severity: Severity::Error,
                    code: "E048".into(),
                    message,
                    path: Some("active_profile".into()),
                    span: None,
                    repair: None,
                    confidence: 1.0,
                    file: None,
                };
                let wrapper = finalize_diagnostics(
                    &self.raw_diagnostics,
                    false,
                    truncated,
                    &[&structural, &self.material],
                    &self.echo,
                );
                return Err(SimulateFailure {
                    error: SimulateError::DocumentDiagnostics(vec![diagnostic]),
                    diagnostics: wrapper,
                });
            }
        }

        let seam = match sandbox.evaluate_for_simulation(&module, engine) {
            Ok(seam) => seam,
            Err(seam) => {
                let diagnostics = self.diagnostics();
                return Err(map_document_seam_error(
                    seam,
                    diagnostics,
                    &self.simulation,
                    &self.echo,
                    &self.material,
                    self.budget_profile,
                ));
            }
        };

        let module = &seam.module;
        let material = SecretProfile::for_engine(module, &guarded, &seam.seeds);
        if material.truncated() {
            return Err(SimulateFailure {
                error: SimulateError::Evaluation(crate::eval::EvalError::SandboxRefused {
                    message: "secret analysis truncated; refusing to emit the report".into(),
                    span: None,
                    file: None,
                }),
                diagnostics: self.diagnostics(),
            });
        }
        let effects = effect_map(module, &seam.layers, Some(&seam.merges), Some(&material));
        let effects_json =
            redact_effect_labels(&effects.union_json(), &material, &self.material, &self.echo);
        let redacted = redact_value(&material, &seam.value);
        let value_hash = sha256_hex(canonical_json(&value_to_json(redacted.as_value())).as_bytes());
        let schema_version = document_schema_version(module);
        let effective_profile = self.simulation.profile.clone().or_else(|| {
            active_profile_name(module).filter(|name| module.profiles.contains_key(name))
        });
        if selector_material(
            effective_profile.as_deref(),
            &material,
            &self.material,
            &self.echo,
        ) || selector_material(
            schema_version.as_deref(),
            &material,
            &self.material,
            &self.echo,
        ) {
            return Err(SimulateFailure {
                error: SimulateError::Evaluation(crate::eval::EvalError::ProfileError {
                    message: "profile or schema selector is material; refusing to emit the report"
                        .into(),
                    span: None,
                    file: None,
                }),
                diagnostics: self.diagnostics(),
            });
        }
        let result = bound_content_hash(
            redacted.as_value(),
            schema_version.as_deref(),
            effective_profile.as_deref(),
            &budget,
            module.mode,
            Some(self.budget_profile.capability_label()),
            payload_tainted(redacted.as_value()),
        );
        let mut gas = gas_model(
            module,
            &budget,
            &crate::Demand::All,
            &material,
            Some(seam.charge),
        );
        let extra = gas_extra(&self.echo, &self.material);
        gas.materialise_units = gas.materialise_units.saturating_add(extra);
        gas.dynamic_units = gas.materialise_units.saturating_sub(gas.static_units);
        gas.total = gas
            .parse_units
            .saturating_add(gas.resolve_units)
            .saturating_add(gas.materialise_units);
        let mut gas_json = crate::viz::gas_json(&gas, &material);
        redact_gas_paths(&mut gas_json, &material, &self.material, &self.echo);
        let receipt = ReportReceipt {
            result: Some(result),
            schema_version,
            profile: effective_profile,
            capability: self.budget_profile.capability_label().to_string(),
            mode: module.mode,
            budget,
            gas: gas_json,
            effects: effects_json,
            loser_effects: None,
            demand: None,
        };

        let document_name =
            redact_file_chain(&self.document_name, &material, &self.material, &self.echo);
        let today = redact_today(&self.today, &material, &self.material, &self.echo);
        let models = self
            .simulation
            .models
            .as_deref()
            .map(|value| redact_field(value, &material, &self.material, &self.echo));
        let env_names: Vec<String> = self
            .simulation
            .env
            .keys()
            .map(|name| redact_field(name, &material, &self.material, &self.echo))
            .collect();
        let include_keys: Vec<String> = self
            .simulation
            .includes
            .keys()
            .map(|key| redact_field(key, &material, &self.material, &self.echo))
            .collect();
        let simulation = SimulationReportMeta {
            models,
            today,
            today_source: self.today_source,
            simulated: true,
            env_names,
            include_keys,
        };
        let document = DocumentReportMeta {
            source_name: document_name,
            path: String::new(),
            value_hash,
        };
        let mut collected = self.raw_diagnostics.clone();
        collected.extend(seam.diagnostics.iter().cloned());
        let mut wrapper = Vec::new();
        let mut variant = Vec::new();
        partition_diagnostics(&collected, &mut wrapper, &mut variant);
        let truncated = material.truncated() || self.material.truncated();
        let mut diagnostics = finalize_diagnostics(
            &wrapper,
            false,
            truncated,
            &[&material, &self.material],
            &self.echo,
        );
        diagnostics.extend(finalize_diagnostics(
            &variant,
            false,
            truncated,
            &[&material, &self.material],
            &self.echo,
        ));
        Ok(SimulateReport {
            simulation,
            document,
            receipt,
            value: redacted,
            diagnostics,
        })
    }
}

fn gas_extra(echo: &SecretProfile, material: &SecretProfile) -> u64 {
    let seeds = echo
        .echo_seed_bytes()
        .saturating_add(echo.path_index().accounted_bytes() as u64);
    let index = material.path_index().accounted_bytes() as u64;
    seeds.saturating_add(index)
}

fn validate_ambient(ambient: &BTreeMap<String, String>) -> Option<(&'static str, String)> {
    let mut folded: BTreeSet<String> = BTreeSet::new();
    for name in ambient.keys() {
        if name.is_empty() {
            return Some(("ambient_env", "name must not be empty".into()));
        }
        if name
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '=')
        {
            return Some(("ambient_env", "name contains an invalid character".into()));
        }
        if !folded.insert(canonical_env_name(name)) {
            return Some(("ambient_env", "duplicate name after folding".into()));
        }
    }
    None
}

pub fn canonical_env_name(name: &str) -> String {
    name.to_ascii_uppercase()
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn suppressed_diagnostic(diagnostic: &Diagnostic, message: &str) -> Diagnostic {
    let mut copy = diagnostic.clone();
    copy.message = format!("diagnostic suppressed: {message}");
    copy.path = None;
    copy.file = None;
    copy.repair = None;
    copy
}

fn fixed_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    bytes.len() == 4 && bytes[0].is_ascii_uppercase() && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn has_control(text: &str) -> bool {
    text.chars()
        .any(|ch| (ch as u32) <= 0x1F || ch as u32 == 0x7F)
}

fn control_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if code <= 0x1F || code == 0x7F {
            out.push_str(&format!("\\u{code:04x}"));
        } else {
            out.push(ch);
        }
    }
    out
}

fn redact_diagnostic_ordinary(diagnostic: &Diagnostic, profiles: &[&SecretProfile]) -> Diagnostic {
    let mut copy = diagnostic.clone();
    for profile in profiles {
        if let Some(message) = profile.redact_authored_text(&copy.message) {
            copy.message = message;
        }
        if let Some(path) = copy.path.as_ref() {
            if let Some(redacted) = profile.redact_authored_text(path) {
                copy.path = Some(redacted);
            }
        }
        if let Some(file) = copy.file.as_ref() {
            if let Some(redacted) = profile.redact_authored_text(file) {
                copy.file = Some(redacted);
            }
        }
        if let Some(repair) = copy.repair.as_mut() {
            profile.redact_repair(repair);
        }
    }
    copy
}

fn finalize_diagnostics(
    diagnostics: &[Diagnostic],
    pre_document: bool,
    truncated: bool,
    profiles: &[&SecretProfile],
    echo: &SecretProfile,
) -> Vec<Diagnostic> {
    let mut out = Vec::with_capacity(diagnostics.len());
    for diagnostic in diagnostics {
        if !fixed_code(&diagnostic.code) {
            continue;
        }
        // A form (1) or (2) message already applied at an earlier stage is
        // final: suppression precedence forbids replacing it with a lower
        // form.
        if diagnostic
            .message
            .starts_with("diagnostic suppressed: document profile unavailable")
            || diagnostic
                .message
                .starts_with("diagnostic suppressed: secret analysis truncated")
        {
            out.push(diagnostic.clone());
            continue;
        }
        if pre_document {
            out.push(suppressed_diagnostic(
                diagnostic,
                "document profile unavailable",
            ));
            continue;
        }
        if truncated {
            out.push(suppressed_diagnostic(
                diagnostic,
                "secret analysis truncated",
            ));
            continue;
        }
        let mut copy = redact_diagnostic_ordinary(diagnostic, profiles);
        if let Some(message) = echo.redact_echo_text(&copy.message) {
            copy.message = message;
        }
        if let Some(path) = copy.path.as_ref() {
            if let Some(redacted) = echo.redact_echo_authored_text(path) {
                copy.path = Some(redacted);
            }
        }
        if let Some(file) = copy.file.as_ref() {
            if let Some(redacted) = echo.redact_echo_authored_text(file) {
                copy.file = Some(redacted);
            }
        }
        copy.message = control_escape(&copy.message);
        if copy.path.as_deref().is_some_and(has_control) {
            copy.path = None;
        }
        if copy.file.as_deref().is_some_and(has_control) {
            copy.file = None;
        }
        if let Some(repair) = copy.repair.as_mut() {
            // A repair carries paths/goal spellings beyond the fields the
            // live profile pass touches; apply the same whole-spelling
            // chain to every public string.
            let document_profile = profiles.first().copied().unwrap_or(echo);
            let simulation_profile = profiles.get(1).copied().unwrap_or(echo);
            repair.original =
                redact_field(&repair.original, document_profile, simulation_profile, echo);
            repair.suggested = redact_field(
                &repair.suggested,
                document_profile,
                simulation_profile,
                echo,
            );
            for path in &mut repair.side_effects {
                *path = redact_field(path, document_profile, simulation_profile, echo);
            }
            for step in &mut repair.steps {
                step.target =
                    redact_field(&step.target, document_profile, simulation_profile, echo);
            }
            if let Some(crate::diag::RepairGoal::PreserveKey(paths)) = &mut repair.goal {
                for path in paths {
                    *path = redact_field(path, document_profile, simulation_profile, echo);
                }
            }
            if let crate::diag::RepairKind::Other(text) = &mut repair.kind {
                *text = redact_field(text, document_profile, simulation_profile, echo);
            }
            if has_control(&repair.original)
                || has_control(&repair.suggested)
                || repair.side_effects.iter().any(|path| has_control(path))
            {
                copy.repair = None;
            }
        }
        out.push(copy);
    }
    out
}

fn redact_field(
    value: &str,
    document: &SecretProfile,
    simulation: &SecretProfile,
    echo: &SecretProfile,
) -> String {
    // Whole-field surfaces redact the ENTIRE spelling to the marker when
    // any pass matches; a partial replacement would leave the other
    // profile's material visible in the same field.
    if document.redact_authored_text(value).is_some()
        || simulation.redact_authored_text(value).is_some()
        || echo.redact_echo_authored_text(value).is_some()
    {
        crate::secret::MARKER.to_string()
    } else {
        value.to_string()
    }
}

fn redact_file_chain(
    value: &str,
    document: &SecretProfile,
    simulation: &SecretProfile,
    echo: &SecretProfile,
) -> String {
    let redacted = redact_field(value, document, simulation, echo);
    echo.redact_echo_authored_text(&redacted)
        .unwrap_or(redacted)
}

fn redact_today(
    value: &str,
    document: &SecretProfile,
    simulation: &SecretProfile,
    echo: &SecretProfile,
) -> String {
    if document.truncated() || simulation.truncated() {
        return crate::secret::MARKER.to_string();
    }
    redact_field(value, document, simulation, echo)
}

/// Gas bill paths are joined names: a document secret spanning a separator
/// is invisible to gas_json's segment pass, so the whole spelling and each
/// segment are redacted again here.
fn redact_gas_paths(
    gas: &mut JsonValue,
    document: &SecretProfile,
    simulation: &SecretProfile,
    echo: &SecretProfile,
) {
    let Some(nodes) = gas
        .get_mut("bill")
        .and_then(|bill| bill.get_mut("nodes"))
        .and_then(|nodes| nodes.as_array_mut())
    else {
        return;
    };
    for node in nodes {
        let Some(path) = node.get_mut("path") else {
            continue;
        };
        let Some(text) = path.as_str() else {
            continue;
        };
        let joined = redact_field(text, document, simulation, echo);
        let segments = text
            .split('.')
            .map(|segment| redact_field(segment, document, simulation, echo))
            .collect::<Vec<_>>()
            .join(".");
        let redacted = if joined == text { segments } else { joined };
        if redacted != text {
            *path = json!(redacted);
        }
    }
}

fn redact_effect_labels(
    effects: &JsonValue,
    document: &SecretProfile,
    simulation: &SecretProfile,
    echo: &SecretProfile,
) -> JsonValue {
    let Some(object) = effects.as_object() else {
        return effects.clone();
    };
    let mut out = serde_json::Map::new();
    for (key, value) in object {
        // Only the detail arrays carry path/env/include spellings. The
        // fixed `set` and `contains-secret` arrays are closed grammar and
        // are never redacted.
        let detail = matches!(
            key.as_str(),
            "reads-env" | "came-from-include" | "came-from-profile"
        );
        if !detail {
            out.insert(key.clone(), value.clone());
            continue;
        }
        let redacted = value
            .as_array()
            .map(|values| {
                let mut seen = std::collections::HashSet::new();
                JsonValue::Array(
                    values
                        .iter()
                        .filter(|value| {
                            // A base loser's detail can be the raw kind word
                            // `include` on this surface (0111 pins it as an
                            // empty detail list); a real include FILE is
                            // always emitted as its path.
                            key != "came-from-include" || value.as_str() != Some("include")
                        })
                        .filter_map(|value| {
                            let text = value.as_str().unwrap_or("");
                            let text = text
                                .strip_prefix("include \"")
                                .and_then(|rest| rest.strip_suffix('"'))
                                .unwrap_or(text);
                            let redacted = redact_field(text, document, simulation, echo);
                            seen.insert(redacted.clone())
                                .then_some(JsonValue::String(redacted))
                        })
                        .collect(),
                )
            })
            .unwrap_or_else(|| value.clone());
        out.insert(key.clone(), redacted);
    }
    JsonValue::Object(out)
}

fn selector_material(
    selector: Option<&str>,
    document: &SecretProfile,
    simulation: &SecretProfile,
    echo: &SecretProfile,
) -> bool {
    let Some(selector) = selector else {
        return false;
    };
    document.blob_identity_is_material(selector)
        || simulation.blob_identity_is_material(selector)
        || echo.redact_echo_authored_text(selector).is_some()
}

fn same_diagnostic(left: &Diagnostic, right: &Diagnostic) -> bool {
    let same_span = match (&left.span, &right.span) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.line == right.line
                && left.column == right.column
                && left.end_line == right.end_line
                && left.end_column == right.end_column
        }
        _ => false,
    };
    left.severity == right.severity
        && left.code == right.code
        && left.message == right.message
        && left.path == right.path
        && same_span
        && left.file == right.file
        && left.confidence == right.confidence
}

fn partition_diagnostics(
    diagnostics: &[Diagnostic],
    wrapper: &mut Vec<Diagnostic>,
    variant: &mut Vec<Diagnostic>,
) {
    for diagnostic in diagnostics {
        let target: &mut Vec<Diagnostic> =
            if matches!(diagnostic.severity, Severity::Error | Severity::Warning) {
                &mut *variant
            } else {
                &mut *wrapper
            };
        if !target
            .iter()
            .any(|existing| same_diagnostic(existing, diagnostic))
        {
            target.push(diagnostic.clone());
        }
    }
}

fn suppress_eval_message(error: crate::eval::EvalError) -> crate::eval::EvalError {
    use crate::eval::EvalError;
    match error {
        EvalError::TypeError { span, .. } => EvalError::TypeError {
            message: "evaluation failed".into(),
            span,
            file: None,
        },
        EvalError::PatchError { span, .. } => EvalError::PatchError {
            message: "evaluation failed".into(),
            span,
            file: None,
        },
        EvalError::ProfileError { span, .. } => EvalError::ProfileError {
            message: "evaluation failed".into(),
            span,
            file: None,
        },
        EvalError::SandboxRefused { span, .. } => EvalError::SandboxRefused {
            message: "evaluation failed".into(),
            span,
            file: None,
        },
        EvalError::PureRefused { span, .. } => EvalError::PureRefused {
            message: "evaluation failed".into(),
            span,
            file: None,
        },
        EvalError::BlobError { code, span, .. } => EvalError::BlobError {
            code,
            message: "evaluation failed".into(),
            span,
            file: None,
        },
        EvalError::ExpansionRefused { code, span, .. } => EvalError::ExpansionRefused {
            code,
            message: "evaluation failed".into(),
            span,
            file: None,
        },
        EvalError::SecretLeak { .. } => EvalError::SecretLeak { file: None },
        EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            ..
        } => EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file: None,
        },
        other => other,
    }
}

fn limit_field(error: &crate::eval::EvalError) -> (&'static str, u64) {
    match error {
        crate::eval::EvalError::BudgetExceeded { kind, limit, .. } => {
            let field = match kind {
                crate::eval::BudgetKind::Nodes => "nodes",
                crate::eval::BudgetKind::WallClock => "wall_ms",
                crate::eval::BudgetKind::Depth => "depth",
                crate::eval::BudgetKind::ArrayLength => "array_len",
                crate::eval::BudgetKind::Keys => "keys",
                crate::eval::BudgetKind::ValueSize => "value_size",
                crate::eval::BudgetKind::TotalSize => "total_size",
            };
            (field, *limit)
        }
        _ => ("nodes", 0),
    }
}

fn redact_text_chain(text: &str, profiles: &[&SecretProfile], echo: &SecretProfile) -> String {
    let mut out = text.to_string();
    for profile in profiles {
        if let Some(redacted) = profile.redact_authored_text(&out) {
            out = redacted;
        }
    }
    if let Some(redacted) = echo.redact_echo_text(&out) {
        out = redacted;
    }
    control_escape(&out)
}

fn redact_optional_file_chain(
    file: Option<String>,
    profiles: &[&SecretProfile],
    echo: &SecretProfile,
) -> Option<String> {
    let mut out = file?;
    for profile in profiles {
        if let Some(redacted) = profile.redact_authored_text(&out) {
            out = redacted;
        }
    }
    if let Some(redacted) = echo.redact_echo_authored_text(&out) {
        out = redacted;
    }
    if has_control(&out) {
        None
    } else {
        Some(out)
    }
}

fn redact_eval_error(
    error: crate::eval::EvalError,
    truncated: bool,
    profiles: &[&SecretProfile],
    echo: &SecretProfile,
) -> crate::eval::EvalError {
    use crate::eval::EvalError;
    if truncated {
        return suppress_eval_message(error);
    }
    match error {
        EvalError::TypeError {
            message,
            span,
            file,
        } => EvalError::TypeError {
            message: redact_text_chain(&message, profiles, echo),
            span,
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::PatchError {
            message,
            span,
            file,
        } => EvalError::PatchError {
            message: redact_text_chain(&message, profiles, echo),
            span,
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::ProfileError {
            message,
            span,
            file,
        } => EvalError::ProfileError {
            message: redact_text_chain(&message, profiles, echo),
            span,
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::SandboxRefused {
            message,
            span,
            file,
        } => EvalError::SandboxRefused {
            message: redact_text_chain(&message, profiles, echo),
            span,
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::PureRefused {
            message,
            span,
            file,
        } => EvalError::PureRefused {
            message: redact_text_chain(&message, profiles, echo),
            span,
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::BlobError {
            code,
            message,
            span,
            file,
        } => EvalError::BlobError {
            code,
            message: redact_text_chain(&message, profiles, echo),
            span,
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::ExpansionRefused {
            code,
            message,
            span,
            file,
        } => EvalError::ExpansionRefused {
            code,
            message: redact_text_chain(&message, profiles, echo),
            span,
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::SecretLeak { file } => EvalError::SecretLeak {
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file,
        } => EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file: redact_optional_file_chain(file, profiles, echo),
        },
        EvalError::ValidationFailed { diagnostics } => EvalError::ValidationFailed {
            diagnostics: finalize_diagnostics(&diagnostics, false, false, profiles, echo),
        },
        other => other,
    }
}

/// The inputs a failure receipt assembles from: the failing error and its
/// module, the arm's gas profile, and the redaction profiles.
struct FailureReceiptInput<'a> {
    error: &'a crate::eval::EvalError,
    module: &'a crate::ir::Module,
    gas_profile: &'a SecretProfile,
    budget_profile: BudgetProfileName,
    profile_selector: Option<String>,
    echo: &'a SecretProfile,
    retained: &'a SecretProfile,
    selectors_always_null: bool,
}

fn failure_receipt(input: FailureReceiptInput<'_>) -> ReportReceipt {
    let FailureReceiptInput {
        error,
        module,
        gas_profile,
        budget_profile,
        profile_selector,
        echo,
        retained,
        selectors_always_null,
    } = input;
    let budget = budget_profile.budget();
    let mut model = gas_model(module, &budget, &crate::Demand::All, gas_profile, None);
    let extra = gas_extra(echo, retained);
    model.materialise_units = model.materialise_units.saturating_add(extra);
    model.dynamic_units = model.materialise_units.saturating_sub(model.static_units);
    model.total = model
        .parse_units
        .saturating_add(model.resolve_units)
        .saturating_add(model.materialise_units);
    let mut gas = crate::viz::gas_json(&model, gas_profile);
    let (field, limit) = limit_field(error);
    if let Some(object) = gas.as_object_mut() {
        object.insert("bill".into(), json!("unknown"));
        object.insert("materialise_static".into(), json!(true));
        object.insert("overrun".into(), json!(true));
        object.insert("limit_field".into(), json!(field));
        object.insert("limit".into(), json!(limit));
    }
    let profile = if selectors_always_null || gas_profile.truncated() || retained.truncated() {
        None
    } else {
        profile_selector.filter(|selector| {
            module.profiles.contains_key(selector)
                && !selector_material(Some(selector), gas_profile, retained, echo)
        })
    };
    let schema_version = if selectors_always_null || gas_profile.truncated() || retained.truncated()
    {
        None
    } else {
        document_schema_version(module)
            .filter(|selector| !selector_material(Some(selector), gas_profile, retained, echo))
    };
    ReportReceipt {
        result: None,
        schema_version,
        profile,
        capability: budget_profile.capability_label().to_string(),
        mode: module.mode,
        budget,
        gas,
        effects: json!("unknown"),
        loser_effects: None,
        demand: None,
    }
}

fn map_simulation_seam_error(
    seam: crate::eval::SeamError,
    wrapper: Vec<Diagnostic>,
    budget_profile: BudgetProfileName,
) -> SimulateFailure {
    let crate::eval::SeamError {
        error,
        module,
        engine: seam_engine,
        diagnostics,
        seeds,
    } = seam;
    let gas_profile = SecretProfile::for_engine(&module, &seam_engine, &seeds);
    let mut wrapper = wrapper;
    let mut variant = Vec::new();
    partition_diagnostics(&diagnostics, &mut wrapper, &mut variant);
    match error {
        crate::eval::EvalError::ValidationFailed {
            diagnostics: errors,
        } => {
            let mut variant = errors;
            for diagnostic in variant_from(&diagnostics) {
                if !variant
                    .iter()
                    .any(|existing| same_diagnostic(existing, &diagnostic))
                {
                    variant.push(diagnostic);
                }
            }
            let wrapper =
                finalize_diagnostics(&wrapper, true, false, &[], &SecretProfile::default());
            let variant =
                finalize_diagnostics(&variant, true, false, &[], &SecretProfile::default());
            SimulateFailure {
                error: SimulateError::SimulationDiagnostics(variant),
                diagnostics: wrapper,
            }
        }
        crate::eval::EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file: _,
        } => {
            wrapper.extend(warnings);
            let wrapper =
                finalize_diagnostics(&wrapper, true, false, &[], &SecretProfile::default());
            let bare = crate::eval::EvalError::BudgetExceeded {
                kind,
                limit,
                warnings: Vec::new(),
                span,
                file: None,
            };
            let receipt = failure_receipt(FailureReceiptInput {
                error: &bare,
                module: &module,
                gas_profile: &gas_profile,
                budget_profile,
                profile_selector: None,
                echo: &SecretProfile::default(),
                // The simulation material profile is this arm's gas
                // profile; its index already enters through gas_model,
                // so A is zero here (Item 3 staging completion).
                retained: &SecretProfile::default(),
                selectors_always_null: true,
            });
            SimulateFailure {
                error: SimulateError::Budget {
                    error: bare,
                    receipt: Box::new(receipt),
                },
                diagnostics: wrapper,
            }
        }
        other => {
            let wrapper =
                finalize_diagnostics(&wrapper, true, false, &[], &SecretProfile::default());
            SimulateFailure {
                error: SimulateError::Evaluation(suppress_eval_message(other)),
                diagnostics: wrapper,
            }
        }
    }
}

fn variant_from(diagnostics: &[Diagnostic]) -> Vec<Diagnostic> {
    diagnostics
        .iter()
        .filter(|diagnostic| matches!(diagnostic.severity, Severity::Error | Severity::Warning))
        .cloned()
        .collect()
}

fn map_document_seam_error(
    seam: crate::eval::SeamError,
    wrapper: Vec<Diagnostic>,
    simulation: &Simulation,
    echo: &SecretProfile,
    retained: &SecretProfile,
    budget_profile: BudgetProfileName,
) -> SimulateFailure {
    let crate::eval::SeamError {
        error,
        module,
        engine: seam_engine,
        diagnostics,
        seeds,
    } = seam;
    let gas_profile = SecretProfile::for_engine(&module, &seam_engine, &seeds);
    let truncated = gas_profile.truncated() || retained.truncated();
    let profiles: [&SecretProfile; 2] = [&gas_profile, retained];
    let mut wrapper = wrapper;
    let mut variant = Vec::new();
    partition_diagnostics(&diagnostics, &mut wrapper, &mut variant);
    let profile_selector = simulation
        .profile
        .clone()
        .or_else(|| active_profile_name(&module).filter(|name| module.profiles.contains_key(name)));
    match error {
        crate::eval::EvalError::ValidationFailed {
            diagnostics: errors,
        } => {
            let mut errors = errors;
            for diagnostic in variant_from(&diagnostics) {
                if !errors
                    .iter()
                    .any(|existing| same_diagnostic(existing, &diagnostic))
                {
                    errors.push(diagnostic);
                }
            }
            let wrapper = finalize_diagnostics(&wrapper, false, truncated, &profiles, echo);
            let variant = finalize_diagnostics(&errors, false, truncated, &profiles, echo);
            SimulateFailure {
                error: SimulateError::DocumentDiagnostics(variant),
                diagnostics: wrapper,
            }
        }
        crate::eval::EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file,
        } => {
            wrapper.extend(warnings);
            let wrapper = finalize_diagnostics(&wrapper, false, truncated, &profiles, echo);
            let bare = crate::eval::EvalError::BudgetExceeded {
                kind,
                limit,
                warnings: Vec::new(),
                span,
                file: redact_optional_file_chain(file, &profiles, echo),
            };
            let receipt = failure_receipt(FailureReceiptInput {
                error: &bare,
                module: &module,
                gas_profile: &gas_profile,
                budget_profile,
                profile_selector,
                echo,
                retained,
                selectors_always_null: false,
            });
            SimulateFailure {
                error: SimulateError::Budget {
                    error: bare,
                    receipt: Box::new(receipt),
                },
                diagnostics: wrapper,
            }
        }
        other => {
            let wrapper = finalize_diagnostics(&wrapper, false, truncated, &profiles, echo);
            let error = redact_eval_error(other, truncated, &profiles, echo);
            SimulateFailure {
                error: SimulateError::Evaluation(error),
                diagnostics: wrapper,
            }
        }
    }
}

impl Simulation {
    pub(crate) fn from_value(value: &Value) -> Result<Simulation, SimulateError> {
        let Value::Table(root) = value else {
            return Err(schema("root", "root must be a table"));
        };
        let known = [
            "environment",
            "includes",
            "profile",
            "models",
            "stale_after",
        ];
        let mut unknown: Vec<&String> = root
            .keys()
            .filter(|key| !known.contains(&key.as_str()))
            .collect();
        unknown.sort();
        if let Some(key) = unknown.first() {
            let _ = key;
            return Err(schema("root", "unknown field in simulation document"));
        }
        let mut env = BTreeMap::new();
        if let Some(value) = root.get("environment") {
            let Value::Table(table) = value else {
                return Err(schema("environment", "field `environment` must be a table"));
            };
            let mut folded: BTreeSet<String> = BTreeSet::new();
            let mut keys: Vec<&String> = table.keys().collect();
            keys.sort();
            for key in keys {
                if !valid_env_name(key) {
                    return Err(schema(
                        "environment",
                        "invalid environment name in field `environment`",
                    ));
                }
                let item = table.get(key).expect("key");
                let item = match item {
                    Value::Null => None,
                    Value::String(text) => Some(text.clone()),
                    _ => {
                        return Err(schema(
                            "environment",
                            "environment value in field `environment` must be a string or null",
                        ))
                    }
                };
                if !folded.insert(canonical_env_name(key)) {
                    return Err(schema(
                        "environment",
                        "duplicate environment name after folding",
                    ));
                }
                // The declared name is stored folded: the closure folds it
                // too, and `env_names` reports folded names sorted by that
                // spelling.
                env.insert(canonical_env_name(key), item);
            }
        }
        let mut includes = BTreeMap::new();
        if let Some(value) = root.get("includes") {
            let Value::Array(items) = value else {
                return Err(schema("includes", "field `includes` must be an array"));
            };
            for (index, item) in items.iter().enumerate() {
                let Value::Table(entry) = item else {
                    return Err(schema(
                        &format!("includes[{index}]"),
                        &format!("includes[{index}] must be a table"),
                    ));
                };
                let allowed = ["path", "text"];
                let mut unknown: Vec<&String> = entry
                    .keys()
                    .filter(|key| !allowed.contains(&key.as_str()))
                    .collect();
                unknown.sort();
                if !unknown.is_empty() {
                    return Err(schema(
                        &format!("includes[{index}]"),
                        &format!("includes[{index}] has an unknown field"),
                    ));
                }
                let path = entry.get("path").ok_or_else(|| {
                    schema(
                        &format!("includes[{index}]"),
                        &format!("includes[{index}] is missing field `path`"),
                    )
                })?;
                let text = entry.get("text").ok_or_else(|| {
                    schema(
                        &format!("includes[{index}]"),
                        &format!("includes[{index}] is missing field `text`"),
                    )
                })?;
                let Value::String(path) = path else {
                    return Err(schema(
                        &format!("includes[{index}].path"),
                        &format!("includes[{index}].path must be a string"),
                    ));
                };
                let Value::String(text) = text else {
                    return Err(schema(
                        &format!("includes[{index}].text"),
                        &format!("includes[{index}].text must be a string"),
                    ));
                };
                let key = crate::sandbox::normalize_include_key(path).map_err(|_| {
                    schema(
                        &format!("includes[{index}].path"),
                        &format!("includes[{index}].path is not a valid include key"),
                    )
                })?;
                if includes.insert(key.clone(), text.clone()).is_some() {
                    return Err(schema(
                        "includes",
                        "duplicate include path after normalisation",
                    ));
                }
            }
        }
        let profile = optional_string(root, "profile")?;
        let models = optional_string(root, "models")?;
        let stale_after = match root.get("stale_after") {
            None => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(_) => {
                return Err(schema(
                    "stale_after",
                    "field `stale_after` must be a string",
                ))
            }
        };
        Ok(Simulation {
            env,
            includes,
            profile,
            models,
            stale_after,
        })
    }
}

fn optional_string(
    root: &indexmap::IndexMap<String, Value>,
    key: &str,
) -> Result<Option<String>, SimulateError> {
    match root.get(key) {
        None => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(_) => Err(schema(
            key,
            &format!("field `{key}` must be a non-empty string"),
        )),
    }
}

fn schema(field: &str, message: &str) -> SimulateError {
    SimulateError::Schema {
        field: field.to_string(),
        message: message.to_string(),
    }
}

pub fn validate_today(today: &str) -> bool {
    let bytes = today.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return false;
    }
    let year: u32 = today[0..4].parse().unwrap_or(0);
    let month: u32 = today[5..7].parse().unwrap_or(0);
    let day: u32 = today[8..10].parse().unwrap_or(0);
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let max = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    (1..=max).contains(&day)
}

impl SimulateRequest {
    pub fn validate(&self) -> Result<(), SimulateError> {
        validate_name("simulation_name", &self.simulation_name)?;
        validate_name("document_name", &self.document_name)?;
        if !validate_today(&self.today) {
            return Err(SimulateError::InvalidRequest {
                field: "today",
                message: "expected a valid ISO date (YYYY-MM-DD)".into(),
            });
        }
        if let Some((field, message)) = validate_ambient(&self.ambient_env) {
            return Err(SimulateError::InvalidRequest { field, message });
        }
        Ok(())
    }
}

fn validate_name(field: &'static str, value: &str) -> Result<(), SimulateError> {
    if value.is_empty() {
        return Err(SimulateError::InvalidRequest {
            field,
            message: "must not be empty".into(),
        });
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || ch == '/' || ch == '\\')
    {
        return Err(SimulateError::InvalidRequest {
            field,
            message: "is not a valid base name".into(),
        });
    }
    Ok(())
}

pub fn prepare_simulation(
    request: &PrepareSimulationRequest,
) -> Result<PreparedSimulation, SimulateFailure> {
    // Authority: evaluate, then inspect.
    for capability in [Capability::Evaluate, Capability::Inspect] {
        if !request.capabilities.contains(capability) {
            return Err(SimulateFailure {
                error: SimulateError::Authority { capability },
                diagnostics: Vec::new(),
            });
        }
    }
    validate_name("simulation_name", &request.simulation_name)
        .and_then(|_| validate_name("document_name", &request.document_name))
        .and_then(|_| {
            if validate_today(&request.today) {
                Ok(())
            } else {
                Err(SimulateError::InvalidRequest {
                    field: "today",
                    message: "expected a valid ISO date (YYYY-MM-DD)".into(),
                })
            }
        })
        .map_err(|error| SimulateFailure {
            error,
            diagnostics: Vec::new(),
        })?;

    let budget = request.budget_profile.budget();
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = budget;
    engine.capabilities = request.capabilities;
    engine.env_fallback = None;
    engine.pure = false;
    engine.materialise_blobs = true;
    engine.taint_probe = true;
    engine.profile_override = None;
    engine.reader_version = None;
    engine.envelope_gate = Some(crate::envelope::EnvelopeGate::shipped());
    engine.envelope_trust = None;
    engine.blob_salt = None;

    let options = ParseOptions {
        resilient: false,
        enable_includes: false,
        resolve_includes: false,
        allow_parent_escapes: false,
        include_loader: None,
        max_input_bytes: request.parse_limits.max_input_bytes,
        max_wall_ms: request.parse_limits.max_wall_ms,
        max_nodes: request.parse_limits.max_nodes,
        ..ParseOptions::default()
    }
    .resolve();

    let (module, parse_diagnostics) = crate::parser::parse_recovering(
        &request.simulation_source,
        &request.simulation_name,
        options,
    );
    let mut collected: Vec<Diagnostic> = parse_diagnostics;
    collected.extend(module.diagnostics.iter().cloned());
    collected.extend(module.healing.iter().cloned());
    collected.retain(|diagnostic| fixed_code(&diagnostic.code));
    let parse_error = collected
        .iter()
        .any(|d| matches!(d.severity, Severity::Error));
    let duplicate_key = collected.iter().any(|d| {
        d.severity == Severity::Warning && d.code == "W011" && d.message.contains("duplicate key")
    });
    let other_warning = collected
        .iter()
        .any(|d| matches!(d.severity, Severity::Warning));
    if parse_error || duplicate_key || other_warning {
        let mut wrapper = Vec::new();
        let mut variant = Vec::new();
        partition_diagnostics(&collected, &mut wrapper, &mut variant);
        let diagnostics: Vec<Diagnostic> = wrapper
            .iter()
            .map(|d| suppressed_diagnostic(d, "document profile unavailable"))
            .collect();
        let error = if parse_error {
            SimulateError::SimulationDiagnostics(finalize_diagnostics(
                &variant,
                true,
                false,
                &[],
                &SecretProfile::default(),
            ))
        } else if duplicate_key {
            SimulateError::Schema {
                field: "root".into(),
                message: "duplicate key in simulation document".into(),
            }
        } else {
            SimulateError::SimulationDiagnostics(finalize_diagnostics(
                &variant,
                true,
                false,
                &[],
                &SecretProfile::default(),
            ))
        };
        return Err(SimulateFailure { error, diagnostics });
    }

    let seam = match engine.evaluate_seam(&module, &crate::Demand::All) {
        Ok(seam) => seam,
        Err(seam) => {
            let diagnostics = collected
                .iter()
                .map(|d| suppressed_diagnostic(d, "document profile unavailable"))
                .collect();
            return Err(map_simulation_seam_error(
                seam,
                diagnostics,
                request.budget_profile,
            ));
        }
    };
    let material = SecretProfile::for_engine(&seam.module, &seam.engine, &seam.seeds);
    let echo = echo_from_value(&seam.value);
    let simulation = Simulation::from_value(&seam.value).map_err(|error| SimulateFailure {
        error,
        diagnostics: collected
            .iter()
            .map(|d| suppressed_diagnostic(d, "document profile unavailable"))
            .collect(),
    })?;
    if let Some(stale_after) = &simulation.stale_after {
        if !validate_today(stale_after) {
            return Err(SimulateFailure {
                error: SimulateError::MalformedStaleAfter,
                diagnostics: collected
                    .iter()
                    .map(|d| suppressed_diagnostic(d, "document profile unavailable"))
                    .collect(),
            });
        }
        if request.today.as_str() > stale_after.as_str() {
            let today = if material.truncated() {
                crate::secret::MARKER.to_string()
            } else {
                redact_field(&request.today, &material, &material, &echo)
            };
            let stale_after = if material.truncated() {
                crate::secret::MARKER.to_string()
            } else {
                redact_field(stale_after, &material, &material, &echo)
            };
            return Err(SimulateFailure {
                error: SimulateError::Stale {
                    today,
                    today_source: request.today_source,
                    stale_after,
                },
                diagnostics: collected
                    .iter()
                    .map(|d| suppressed_diagnostic(d, "document profile unavailable"))
                    .collect(),
            });
        }
    }
    Ok(PreparedSimulation {
        simulation,
        raw_diagnostics: collected,
        material,
        echo,
        document_name: request.document_name.clone(),
        today: request.today.clone(),
        today_source: request.today_source,
        budget_profile: request.budget_profile,
        capabilities: request.capabilities,
        parse_limits: request.parse_limits,
    })
}

fn echo_from_value(value: &Value) -> SecretProfile {
    let mut seeds: Vec<String> = Vec::new();
    if let Value::Table(root) = value {
        if let Some(Value::Table(environment)) = root.get("environment") {
            for item in environment.values() {
                if let Value::String(text) = item {
                    if !text.is_empty() {
                        seeds.push(text.clone());
                        for line in text.lines() {
                            if !line.is_empty() {
                                seeds.push(line.to_string());
                            }
                        }
                    }
                }
            }
        }
        if let Some(Value::Array(includes)) = root.get("includes") {
            for item in includes {
                if let Value::Table(entry) = item {
                    if let Some(Value::String(text)) = entry.get("text") {
                        if !text.is_empty() {
                            seeds.push(text.clone());
                            for line in text.lines() {
                                if !line.is_empty() {
                                    seeds.push(line.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    SecretProfile::echo_only(seeds)
}

pub fn simulate(request: &SimulateRequest) -> Result<SimulateReport, SimulateFailure> {
    for capability in [Capability::Evaluate, Capability::Inspect] {
        if !request.capabilities.contains(capability) {
            return Err(SimulateFailure {
                error: SimulateError::Authority { capability },
                diagnostics: Vec::new(),
            });
        }
    }
    request.validate().map_err(|error| SimulateFailure {
        error,
        diagnostics: Vec::new(),
    })?;
    let prepare = PrepareSimulationRequest {
        simulation_source: request.simulation_source.clone(),
        simulation_name: request.simulation_name.clone(),
        document_name: request.document_name.clone(),
        today: request.today.clone(),
        today_source: request.today_source,
        budget_profile: request.budget_profile,
        capabilities: request.capabilities,
        parse_limits: request.parse_limits,
    };
    let prepared = prepare_simulation(&prepare)?;
    prepared.run(request.document_source.clone(), &request.ambient_env)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::CapabilitySet;
    use indexmap::IndexMap;

    fn simulate_doc(
        simulation: &str,
        document: &str,
        today: &str,
    ) -> Result<SimulateReport, SimulateFailure> {
        let request = SimulateRequest {
            simulation_source: simulation.to_string(),
            simulation_name: "simulation.active".into(),
            document_source: document.to_string(),
            document_name: "document.active".into(),
            today: today.to_string(),
            today_source: TodaySource::Flag,
            budget_profile: BudgetProfileName::Strict,
            capabilities: CapabilitySet::all(),
            parse_limits: ParseLimits::default(),
            ambient_env: BTreeMap::new(),
        };
        simulate(&request)
    }

    fn table(pairs: &[(&str, Value)]) -> Value {
        let mut map = IndexMap::new();
        for (key, value) in pairs {
            map.insert((*key).to_string(), value.clone());
        }
        Value::Table(map)
    }

    #[test]
    fn simulate_date_grammar_rejects_non_iso() {
        for good in ["0001-01-01", "2024-02-29", "2000-02-29", "9999-12-31"] {
            assert!(validate_today(good), "{good} should be valid");
        }
        for bad in [
            "2027-02-30",
            "2027-13-01",
            "2027-00-01",
            "2027-01-00",
            "2027-1-01",
            "2027-01-1",
            "2027-01-01T00:00",
            "+2027-01-01",
            " 2027-01-01",
            "2027/01/01",
            "1900-02-29",
            "0000-01-01",
        ] {
            assert!(!validate_today(bad), "{bad} should be invalid");
        }
    }

    #[test]
    fn simulate_malformed_stale_after_is_e060() {
        let failure = simulate_doc("stale_after = \"2027-02-30\"\n", "x = 1\n", "2027-02-15")
            .expect_err("malformed stale_after");
        assert!(matches!(failure.error, SimulateError::MalformedStaleAfter));
        assert_eq!(
            failure.error.to_string(),
            "E060: simulation field `stale_after` is not a valid ISO date (want YYYY-MM-DD)"
        );
    }

    #[test]
    fn simulate_validation_order_profile_e048_after_parse() {
        // A parse Error outranks the undeclared profile.
        let failure = simulate_doc("profile = \"prod\"\n", "x = [1, 2\n", "2027-02-15")
            .expect_err("parse error");
        let SimulateError::DocumentDiagnostics(diagnostics) = &failure.error else {
            panic!("expected document diagnostics, got {:?}", failure.error);
        };
        assert!(!diagnostics.is_empty(), "parse diagnostics carried");
        assert!(
            diagnostics.iter().all(|d| d.code != "E048"),
            "E048 must not be minted after a parse error"
        );
        assert!(
            diagnostics
                .iter()
                .all(|d| d.message.starts_with("diagnostic suppressed:")),
            "no document profile exists, so every parse diagnostic takes form (1)"
        );
        assert!(
            diagnostics
                .iter()
                .all(|d| d.path.is_none() && d.file.is_none() && d.repair.is_none()),
            "form (1) suppresses path/file/repair"
        );

        // A parse Warning outranks the undeclared profile too.
        let failure = simulate_doc("profile = \"prod\"\n", "x = 1\nx = 1\n", "2027-02-15")
            .expect_err("parse warning");
        let SimulateError::DocumentDiagnostics(diagnostics) = &failure.error else {
            panic!("expected document diagnostics, got {:?}", failure.error);
        };
        assert!(!diagnostics.is_empty(), "warning diagnostics carried");
        assert!(
            diagnostics.iter().all(|d| d.code != "E048"),
            "E048 must not be minted after a parse warning"
        );

        // A clean parse with an undeclared profile refuses E048 with the
        // fixed message; the name is not echoed.
        let failure =
            simulate_doc("profile = \"prod\"\n", "x = 1\n", "2027-02-15").expect_err("E048");
        let SimulateError::DocumentDiagnostics(diagnostics) = &failure.error else {
            panic!("expected document diagnostics, got {:?}", failure.error);
        };
        assert_eq!(diagnostics.len(), 1, "exactly one E048 diagnostic");
        assert_eq!(diagnostics[0].code, "E048");
        assert_eq!(
            diagnostics[0].message,
            "sandbox profile `prod` is not declared by the document"
        );
        assert_eq!(diagnostics[0].path.as_deref(), Some("active_profile"));
        assert_eq!(
            failure.error.to_string(),
            "document is invalid under simulation"
        );
        assert!(
            !format!("{:?}", failure.error).contains("prod"),
            "the undeclared name is not echoed in Debug"
        );
    }

    #[test]
    fn simulate_error_display_table() {
        use crate::eval::EvalError;
        assert_eq!(
            SimulateError::InvalidRequest {
                field: "today",
                message: "expected a valid ISO date (YYYY-MM-DD)".into(),
            }
            .to_string(),
            "invalid simulate request: today: expected a valid ISO date (YYYY-MM-DD)"
        );
        assert_eq!(
            SimulateError::Authority {
                capability: Capability::Inspect,
            }
            .to_string(),
            "E049: capability 'inspect' is not granted"
        );
        assert_eq!(
            SimulateError::Schema {
                field: "root".into(),
                message: "unknown field in simulation document".into(),
            }
            .to_string(),
            "simulation schema: unknown field in simulation document"
        );
        assert_eq!(
            SimulateError::Stale {
                today: "2027-02-15".into(),
                today_source: TodaySource::Flag,
                stale_after: "2027-02-14".into(),
            }
            .to_string(),
            "E060: simulation is stale: today 2027-02-15 (--today) is after stale_after 2027-02-14; re-date the simulation or pass --today"
        );
        assert_eq!(
            SimulateError::MalformedStaleAfter.to_string(),
            "E060: simulation field `stale_after` is not a valid ISO date (want YYYY-MM-DD)"
        );
        let duplicate = SimulateError::Closure(crate::sandbox::ClosureError::DuplicateEnv(
            "SECRET_ENV_NAME".into(),
        ));
        assert_eq!(
            duplicate.to_string(),
            "simulation schema: duplicate environment name after folding"
        );
        assert!(!duplicate.to_string().contains("SECRET_ENV_NAME"));
        assert_eq!(
            SimulateError::Closure(crate::sandbox::ClosureError::Size("document".into()))
                .to_string(),
            "simulation schema: closure `document` exceeds the size cap"
        );
        assert_eq!(
            SimulateError::Closure(crate::sandbox::ClosureError::IncludeKey(
                "SECRET_KEY".into()
            ))
            .to_string(),
            "simulation schema: closure construction refused"
        );
        assert_eq!(
            SimulateError::SimulationDiagnostics(Vec::new()).to_string(),
            "simulation document is invalid"
        );
        assert_eq!(
            SimulateError::DocumentDiagnostics(Vec::new()).to_string(),
            "document is invalid under simulation"
        );
        assert_eq!(
            SimulateError::Evaluation(EvalError::TypeError {
                message: "inner".into(),
                span: None,
                file: None,
            })
            .to_string(),
            "T001: type error: inner"
        );

        // CONTROL-CHAR FORM: C0/DEL become \u00XX in the redacted message,
        // and a control-bearing file field is suppressed whole.
        let redacted = redact_eval_error(
            EvalError::TypeError {
                message: "a\nb\rc\td\u{7f}e".into(),
                span: None,
                file: Some("file\nname".into()),
            },
            false,
            &[],
            &SecretProfile::default(),
        );
        let display = redacted.to_string();
        assert!(display.contains("\\u000a"), "{display}");
        assert!(display.contains("\\u000d"), "{display}");
        assert!(display.contains("\\u0009"), "{display}");
        assert!(display.contains("\\u007f"), "{display}");
        assert!(!display.contains('\n') && !display.contains('\r') && !display.contains('\t'));
        assert!(redacted.file().is_none(), "control-bearing file suppressed");

        // Budget displays exactly one line; the receipt is a separate line
        // the CLI appends.
        let error = EvalError::BudgetExceeded {
            kind: crate::eval::BudgetKind::Nodes,
            limit: 100_000,
            warnings: Vec::new(),
            span: None,
            file: None,
        };
        let receipt = ReportReceipt {
            result: None,
            schema_version: None,
            profile: None,
            capability: "strict".into(),
            mode: Mode::Config,
            budget: crate::eval::Budget::strict(),
            gas: json!({"bill": "unknown"}),
            effects: json!("unknown"),
            loser_effects: None,
            demand: None,
        };
        let budget = SimulateError::Budget {
            error,
            receipt: Box::new(receipt),
        };
        let display = budget.to_string();
        let lines: Vec<&str> = display.lines().collect();
        assert_eq!(lines.len(), 2, "Budget Display is exactly two lines");
        assert!(
            lines[0].starts_with("X001: evaluation budget exceeded: node budget (limit 100000)"),
            "{display}"
        );
        assert!(lines[1].starts_with("receipt: {"), "{display}");
        assert!(
            !format!("{budget:?}").contains("node budget"),
            "Debug carries the code only"
        );
        assert_eq!(
            format!("{duplicate:?}"),
            "SimulateError::Closure",
            "Closure Debug never echoes a payload"
        );
    }

    #[test]
    fn simulate_prior_diagnostics_on_refusal() {
        fn diagnostic(severity: Severity, code: &str, message: &str, line: u32) -> Diagnostic {
            Diagnostic {
                severity,
                code: code.into(),
                message: message.into(),
                path: Some("p".into()),
                span: Some(crate::diag::Span {
                    line,
                    column: 1,
                    end_line: line,
                    end_column: 2,
                }),
                repair: None,
                confidence: 1.0,
                file: Some("f".into()),
            }
        }
        let info_a = diagnostic(Severity::Info, "H001", "a", 1);
        let info_d = diagnostic(Severity::Hint, "H002", "d", 4);
        let error_b = diagnostic(Severity::Error, "E001", "b", 2);
        let warning_c = diagnostic(Severity::Warning, "W011", "c", 3);
        let collected = vec![
            info_a.clone(),
            error_b.clone(),
            info_a.clone(),
            warning_c.clone(),
            info_d.clone(),
        ];
        let mut wrapper = Vec::new();
        let mut variant = Vec::new();
        partition_diagnostics(&collected, &mut wrapper, &mut variant);
        assert_eq!(
            wrapper.iter().map(|d| d.code.as_str()).collect::<Vec<_>>(),
            ["H001", "H002"],
            "wrapper order, exact duplicate collapsed"
        );
        assert_eq!(
            variant.iter().map(|d| d.code.as_str()).collect::<Vec<_>>(),
            ["E001", "W011"],
            "variant order"
        );

        // A prepared value owns one raw list. Pre-document diagnostics take
        // form (1); run() redacts its own assembly without mutating or
        // re-merging the stored list.
        let request = PrepareSimulationRequest {
            simulation_source: "models = \"abc".into(),
            simulation_name: "simulation.active".into(),
            document_name: "document.active".into(),
            today: "2027-02-15".into(),
            today_source: TodaySource::Flag,
            budget_profile: BudgetProfileName::Strict,
            capabilities: CapabilitySet::all(),
            parse_limits: ParseLimits::default(),
        };
        let mut prepared = prepare_simulation(&request).expect("prepare");
        assert!(
            prepared.raw_diagnostics.iter().any(|d| d.code == "H001"),
            "the unclosed string produced an Info diagnostic"
        );
        prepared.raw_diagnostics.push(diagnostic(
            Severity::Info,
            "H900",
            "copied sk_document_secret\ncontrol",
            9,
        ));
        let first = prepared.diagnostics();
        let second = prepared.diagnostics();
        assert_eq!(first.len(), second.len(), "diagnostics() is stable");
        for entry in &first {
            assert_eq!(
                entry.message,
                "diagnostic suppressed: document profile unavailable"
            );
            assert!(entry.path.is_none() && entry.file.is_none() && entry.repair.is_none());
            assert!(!entry.message.contains("sk_document_secret"));
            assert!(!entry.message.contains('\n'));
        }
        assert_eq!(
            prepared.raw_diagnostics.len(),
            first.len(),
            "diagnostics() returns an owned copy and mutates nothing"
        );
        let report = prepared
            .run(
                "k = secret(\"sk_document_secret\")\n".to_string(),
                &BTreeMap::new(),
            )
            .expect("document succeeds");
        assert_eq!(
            report
                .diagnostics()
                .iter()
                .filter(|d| d.code == "H900")
                .count(),
            1,
            "the owned copy is not re-merged or re-printed"
        );
        for entry in report.diagnostics() {
            assert!(
                !entry.message.contains("sk_document_secret"),
                "document material is redacted from the simulation Info: {}",
                entry.message
            );
            assert!(
                !entry.message.contains('\n') && !entry.message.contains('\r'),
                "control characters are escaped: {}",
                entry.message
            );
        }
    }

    #[test]
    fn simulate_stale_after_equality_is_fresh() {
        let report = simulate_doc("stale_after = \"2027-02-14\"\n", "x = 1\n", "2027-02-14")
            .expect("equality is fresh");
        assert_eq!(report.simulation().today(), "2027-02-14");
    }

    #[test]
    fn simulate_validation_order_stale_before_document() {
        let failure = simulate_doc(
            "stale_after = \"2027-02-14\"\n",
            "this is not active (((\n",
            "2027-02-15",
        )
        .expect_err("stale");
        assert!(matches!(failure.error, SimulateError::Stale { .. }));
    }

    #[test]
    fn simulate_closed_schema_types_and_unknown_keys() {
        let cases: Vec<(Value, &str)> = vec![
            (Value::String("x".into()), "root must be a table"),
            (
                table(&[("unknown", Value::Null)]),
                "unknown field in simulation document",
            ),
            (
                table(&[("environment", Value::String("x".into()))]),
                "field `environment` must be a table",
            ),
            (
                table(&[("environment", table(&[("PORT", Value::Int(1))]))]),
                "environment value in field `environment` must be a string or null",
            ),
            (
                table(&[("includes", Value::String("x".into()))]),
                "field `includes` must be an array",
            ),
            (
                table(&[("profile", Value::String(String::new()))]),
                "field `profile` must be a non-empty string",
            ),
            (
                table(&[("stale_after", Value::Int(1))]),
                "field `stale_after` must be a string",
            ),
        ];
        for (value, message) in cases {
            let error = Simulation::from_value(&value).expect_err(message);
            assert_eq!(error.to_string(), format!("simulation schema: {message}"));
        }
    }

    #[test]
    fn simulate_duplicate_folded_env_refuses() {
        let value = table(&[(
            "environment",
            table(&[
                ("Path", Value::String("a".into())),
                ("PATH", Value::String("b".into())),
            ]),
        )]);
        let error = Simulation::from_value(&value).expect_err("duplicate folded");
        assert_eq!(
            error.to_string(),
            "simulation schema: duplicate environment name after folding"
        );
    }

    #[test]
    fn simulate_duplicate_normalised_include_refuses() {
        let includes = vec![
            table(&[
                ("path", Value::String("lib//a.active".into())),
                ("text", Value::String("x".into())),
            ]),
            table(&[
                ("path", Value::String("lib/a.active".into())),
                ("text", Value::String("y".into())),
            ]),
        ];
        let value = table(&[("includes", Value::Array(includes))]);
        let error = Simulation::from_value(&value).expect_err("duplicate include");
        assert_eq!(
            error.to_string(),
            "simulation schema: duplicate include path after normalisation"
        );
    }

    #[test]
    fn simulate_env_include_normalisation_errors() {
        let bad_env = table(&[("environment", table(&[("A-B", Value::String("x".into()))]))]);
        assert_eq!(
            Simulation::from_value(&bad_env)
                .expect_err("bad env name")
                .to_string(),
            "simulation schema: invalid environment name in field `environment`"
        );
        let bad_include = table(&[(
            "includes",
            Value::Array(vec![table(&[
                ("path", Value::String("../outside".into())),
                ("text", Value::String("x".into())),
            ])]),
        )]);
        assert_eq!(
            Simulation::from_value(&bad_include)
                .expect_err("bad include key")
                .to_string(),
            "simulation schema: includes[0].path is not a valid include key"
        );
    }

    #[test]
    fn simulate_core_validation_authority() {
        let mut request = SimulateRequest {
            simulation_source: String::new(),
            simulation_name: String::new(),
            document_source: String::new(),
            document_name: String::new(),
            today: "2027-02-15".into(),
            today_source: TodaySource::Flag,
            budget_profile: BudgetProfileName::Strict,
            capabilities: CapabilitySet::none(),
            parse_limits: ParseLimits::default(),
            ambient_env: BTreeMap::new(),
        };
        let failure = simulate(&request).expect_err("authority");
        assert!(matches!(
            failure.error,
            SimulateError::Authority {
                capability: crate::authority::Capability::Evaluate
            }
        ));
        request.capabilities = CapabilitySet::all();
        let failure = simulate(&request).expect_err("name");
        assert!(matches!(
            failure.error,
            SimulateError::InvalidRequest {
                field: "simulation_name",
                ..
            }
        ));
        request.simulation_name = "simulation.active".into();
        request.document_name = "document.active".into();
        request.today = "2027-02-30".into();
        let failure = simulate(&request).expect_err("today");
        assert!(matches!(
            failure.error,
            SimulateError::InvalidRequest { field: "today", .. }
        ));
    }

    #[test]
    fn simulate_duplicate_key_w011_refuses() {
        let failure = simulate_doc("environment = { A = 1, A = 2 }\n", "x = 1\n", "2027-02-15")
            .expect_err("duplicate key");
        match failure.error {
            SimulateError::Schema { message, .. } => {
                assert_eq!(message, "duplicate key in simulation document");
            }
            other => panic!("expected Schema, got {other:?}"),
        }
    }

    #[test]
    fn simulate_debug_never_prints_mock_material() {
        let request = SimulateRequest {
            simulation_source: "s = secret(\"zz\")\n".into(),
            simulation_name: "zz.active".into(),
            document_source: String::new(),
            document_name: "zz.active".into(),
            today: "2027-02-15".into(),
            today_source: TodaySource::Flag,
            budget_profile: BudgetProfileName::Strict,
            capabilities: CapabilitySet::all(),
            parse_limits: ParseLimits::default(),
            ambient_env: BTreeMap::new(),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("zz"), "{debug}");
        assert!(debug.contains("<today>"), "{debug}");
    }

    #[test]
    fn simulate_effects_union_and_unknown() {
        let report = simulate_doc(
            "environment = { PORT = \"8080\" }\n",
            "port = env.PORT\n",
            "2027-02-15",
        )
        .expect("report");
        let effects = &report.receipt().effects;
        assert!(effects.is_object(), "{effects}");
        assert_eq!(
            effects
                .get("reads-env")
                .and_then(|value| value.as_array())
                .map(|values| values.len()),
            Some(1)
        );
    }

    #[test]
    fn simulate_report_json_text_grammar_exact() {
        let report = simulate_doc(
            "environment = { PORT = \"8080\" }\n",
            "port = env.PORT\n",
            "2027-02-15",
        )
        .expect("report");
        let text = report.render_text();
        assert!(text.ends_with('\n'));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "version: 1");
        assert_eq!(lines[1], "simulation.models: null");
        assert_eq!(lines[2], "simulation.today: 2027-02-15");
        assert_eq!(lines[3], "simulation.today_source: --today");
        assert_eq!(lines[4], "simulation.simulated: true");
        assert_eq!(lines[5], "simulation.env_names: \"PORT\"");
        assert_eq!(lines[6], "simulation.include_keys: none");
        assert_eq!(lines[7], "document.source_name: \"document.active\"");
        assert_eq!(lines[8], "document.path: \"\"");
        assert!(lines[9].starts_with("document.value_hash: "));
        assert!(lines[10].starts_with("receipt.result: sha256:"));
        assert_eq!(lines[11], "receipt.schema_version: null");
        assert_eq!(lines[12], "receipt.profile: null");
        assert_eq!(lines[13], "receipt.capability: strict");
        assert_eq!(lines[14], "receipt.mode: config");
        assert!(lines[15].starts_with("receipt.budget: nodes="));
        assert!(lines[16].starts_with("receipt.gas: {"));
        assert_eq!(lines[17], "receipt.effects: reads-env, came-from-include");
        assert_eq!(lines[18], "  reads-env: \"PORT\"");
        assert!(lines[19].starts_with("value: {"));

        let json = report.render_json();
        assert!(json.ends_with('\n'));
        let value: serde_json::Value = serde_json::from_str(&json).expect("json");
        let keys: Vec<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            vec!["document", "receipt", "simulation", "value", "version"]
        );
        let receipt = value
            .get("receipt")
            .and_then(|value| value.as_object())
            .expect("receipt");
        let receipt_keys: Vec<&str> = receipt.keys().map(String::as_str).collect();
        assert_eq!(
            receipt_keys,
            vec![
                "budget",
                "capability",
                "effects",
                "gas",
                "mode",
                "profile",
                "result",
                "schema_version"
            ]
        );
    }

    #[test]
    fn simulate_receipt_exact_calls_and_capability_label() {
        let strict = simulate_doc(
            "environment = { PORT = \"8080\" }\n",
            "port = env.PORT\n",
            "2027-02-15",
        )
        .expect("strict");
        assert_eq!(strict.receipt().capability, "strict");
        assert!(strict
            .receipt()
            .result
            .as_deref()
            .map(|value| value.starts_with("sha256:"))
            .unwrap_or(false));
        let request = SimulateRequest {
            simulation_source: "environment = { PORT = \"8080\" }\n".into(),
            simulation_name: "simulation.active".into(),
            document_source: "port = env.PORT\n".into(),
            document_name: "document.active".into(),
            today: "2027-02-15".into(),
            today_source: TodaySource::Flag,
            budget_profile: BudgetProfileName::Interactive,
            capabilities: CapabilitySet::all(),
            parse_limits: ParseLimits::default(),
            ambient_env: BTreeMap::new(),
        };
        let interactive = simulate(&request).expect("interactive");
        assert_eq!(interactive.receipt().capability, "agent");
    }

    fn simulate_named(
        simulation: &str,
        document: &str,
        document_name: &str,
        today: &str,
    ) -> Result<SimulateReport, SimulateFailure> {
        let request = SimulateRequest {
            simulation_source: simulation.to_string(),
            simulation_name: "simulation.active".into(),
            document_source: document.to_string(),
            document_name: document_name.to_string(),
            today: today.to_string(),
            today_source: TodaySource::Flag,
            budget_profile: BudgetProfileName::Strict,
            capabilities: CapabilitySet::all(),
            parse_limits: ParseLimits::default(),
            ambient_env: BTreeMap::new(),
        };
        simulate(&request)
    }

    fn report_output(report: &SimulateReport) -> String {
        format!(
            "{}\n{}\n{:?}\n{:?}",
            report.render_json(),
            report.render_text(),
            report,
            report.receipt()
        )
    }

    fn failure_output(failure: &SimulateFailure) -> String {
        let diagnostics = failure
            .diagnostics
            .iter()
            .map(|d| format!("{:?}/{}", d.message, d.path.as_deref().unwrap_or("")))
            .collect::<Vec<_>>()
            .join("\n");
        format!("{failure}\n{failure:?}\n{diagnostics}")
    }

    #[test]
    fn simulate_mock_material_never_echoed() {
        // A mock value reused as an env name, include key, models and the
        // document base name never reaches a success report.
        let simulation = "environment = { MOCK_LEAK_7 = \"MOCK_LEAK_7\", MOCK_FILE = \"MOCK_LEAK_7.active\" }\nincludes = [{ path = \"MOCK_LEAK_7.active\", text = \"v = 1\" }]\nmodels = \"MOCK_LEAK_7\"\n";
        let document = "include \"MOCK_LEAK_7.active\"\nv = 1\n";
        let report = simulate_named(simulation, document, "MOCK_LEAK_7", "2027-02-15")
            .expect("successful mock surfaces");
        assert!(
            report
                .simulation()
                .env_names()
                .iter()
                .any(|name| name == "***SECRET***"),
            "the mock env name is redacted"
        );
        assert_eq!(report.simulation().include_keys(), ["***SECRET***"]);
        assert_eq!(report.simulation().models(), Some("***SECRET***"));
        assert_eq!(report.document().source_name(), "***SECRET***");
        assert!(!report_output(&report).contains("MOCK_LEAK_7"));

        // Declared names are stored folded in the report meta.
        let folded = simulate_doc(
            "environment = { port = \"8080\" }\n",
            "p = env.PORT\n",
            "2027-02-15",
        )
        .expect("folded name");
        assert_eq!(folded.simulation().env_names(), ["PORT"]);
        assert_eq!(folded.receipt().effects["reads-env"], json!(["PORT"]));

        // Unknown schema key and duplicate key spellings never echo.
        for simulation in [
            "environment = { PORT = \"MOCK_LEAK_7\" }\nMOCK_LEAK_7 = 1\n",
            "environment = { PORT = \"MOCK_LEAK_7\" }\nMOCK_LEAK_7 = 1\nMOCK_LEAK_7 = 2\n",
        ] {
            let failure = simulate_doc(simulation, "x = 1\n", "2027-02-15").expect_err("schema");
            assert!(!failure_output(&failure).contains("MOCK_LEAK_7"));
        }

        // A computed mock value seeds the echo redactor too.
        let computed = "let COMP = \"COMP_MOCK\"\nenvironment = { PORT = \"${COMP}\" }\n";
        let report = simulate_doc(computed, "x = 1\n", "2027-02-15").expect("computed");
        assert!(!report_output(&report).contains("COMP_MOCK"));
        let failure = simulate_doc(
            "let COMP = \"COMP_MOCK\"\nenvironment = { PORT = \"${COMP}\" }\nCOMP_MOCK = 1\n",
            "x = 1\n",
            "2027-02-15",
        )
        .expect_err("computed unknown key");
        assert!(!failure_output(&failure).contains("COMP_MOCK"));

        // A selector equal to a mock value, a document secret or a
        // simulation secret refuses E027; the spelling never echoes.
        for (simulation, document) in [
            (
                "environment = { PORT = \"abc\" }\nprofile = \"abcx\"\n",
                "profile \"abcx\" { x = 1 }\n",
            ),
            (
                "profile = \"abcx\"\n",
                "k = secret(\"abc\")\nprofile \"abcx\" { x = 1 }\n",
            ),
            (
                "let s = secret(\"abc\")\nprofile = \"abcx\"\n",
                "profile \"abcx\" { x = 1 }\n",
            ),
        ] {
            let failure = simulate_doc(simulation, document, "2027-02-15").expect_err("E027");
            assert!(
                matches!(failure.error, SimulateError::Evaluation(_)),
                "An evaluation refusal is expected, got {:?}",
                failure.error
            );
            assert!(
                failure.error.to_string().contains("E027"),
                "{}",
                failure.error
            );
            assert!(!failure_output(&failure).contains("abcx"));
        }

        // A whole field matching a document secret AND a simulation secret
        // still redacts whole; a partial replacement would leak the second.
        let report = simulate_doc(
            "let s = secret(\"SIMSECRET\")\nmodels = \"DOCSECRET-SIMSECRET\"\nenvironment = { M = \"MOCKPART\" }\n",
            "k = secret(\"DOCSECRET\")\n",
            "2027-02-15",
        )
        .expect("combined material");
        assert_eq!(report.simulation().models(), Some("***SECRET***"));
        assert!(!report_output(&report).contains("DOCSECRET"));
        assert!(!report_output(&report).contains("SIMSECRET"));
        assert!(!report_output(&report).contains("MOCKPART"));

        // A date-shaped substring secret marks the whole stored date.
        let report = simulate_doc("environment = {}\n", "k = secret(\"2027\")\n", "2027-02-15")
            .expect("date substring");
        assert_eq!(report.simulation().today(), "***SECRET***");
        assert!(!report_output(&report).contains("2027-02-15"));

        // An undeclared selector spelling is redacted through the
        // structural profile; the fixed form appears only when it cannot
        // be proved clean.
        let failure = simulate_doc(
            "environment = {}\nprofile = \"sk_doc_secret\"\n",
            "k = secret(\"sk_doc_secret\")\n",
            "2027-02-15",
        )
        .expect_err("undeclared material selector");
        let SimulateError::DocumentDiagnostics(diagnostics) = &failure.error else {
            panic!("expected document diagnostics, got {:?}", failure.error);
        };
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0].message.contains("***SECRET***"),
            "selector spelling is marked: {}",
            diagnostics[0].message
        );
        assert!(!failure_output(&failure).contains("sk_doc_secret"));
        // A document secret spanning a separator redacts the joined gas
        // bill path.
        let report = simulate_doc(
            "environment = {}\n",
            "k = secret(\"abc.def\")\nabc = { def = 1 }\n",
            "2027-02-15",
        )
        .expect("joined path");
        assert!(!report_output(&report).contains("abc.def"));
        assert!(!report.receipt().gas.to_string().contains("abc.def"));

        // A document secret copied into models, an env name, an include
        // key and an undeclared profile name never echoes on refusal.
        let failure = simulate_doc(
            "environment = { sk_doc_secret = \"v\" }\nincludes = [{ path = \"sk_doc_secret\", text = \"x = 1\" }]\nmodels = \"sk_doc_secret\"\nprofile = \"sk_doc_secret\"\n",
            "k = secret(\"sk_doc_secret\")\n",
            "2027-02-15",
        )
        .expect_err("undeclared profile");
        assert!(!failure_output(&failure).contains("sk_doc_secret"));

        // SIMULATION-STAGE PRE-DOCUMENT SUPPRESSION: a message-bearing
        // variant loses its message and file; a fixed variant keeps its
        // fixed text and loses only the file.
        let suppressed = suppress_eval_message(crate::eval::EvalError::TypeError {
            message: "copied sk_doc_secret".into(),
            span: Some(crate::diag::Span {
                line: 1,
                column: 1,
                end_line: 1,
                end_column: 2,
            }),
            file: Some("sk_doc_secret.active".into()),
        });
        assert_eq!(suppressed.to_string(), "type error: evaluation failed");
        assert_eq!(suppressed.code(), "T001");
        assert!(suppressed.file().is_none());
        assert!(!format!("{suppressed:?}").contains("sk_doc_secret"));
        let fixed = suppress_eval_message(crate::eval::EvalError::SecretLeak {
            file: Some("sk_doc_secret.active".into()),
        });
        assert_eq!(fixed.to_string(), "secret used in unsafe context");
        assert!(fixed.file().is_none());

        // PARSE-ERROR subcases: an unknown schema type spelling is echoed
        // live by the parser, so a pre-document diagnostic takes form (1)
        // with code/span/confidence unchanged.
        let failure = simulate_doc("schema x = \"sk_doc_secret\"\n", "x = 1\n", "2027-02-15")
            .expect_err("simulation parse error");
        let SimulateError::SimulationDiagnostics(diagnostics) = &failure.error else {
            panic!("expected simulation diagnostics, got {:?}", failure.error);
        };
        assert!(!diagnostics.is_empty());
        for diagnostic in diagnostics {
            assert_eq!(
                diagnostic.message,
                "diagnostic suppressed: document profile unavailable"
            );
            assert!(
                diagnostic.path.is_none()
                    && diagnostic.file.is_none()
                    && diagnostic.repair.is_none()
            );
            assert!(!diagnostic.code.is_empty() && diagnostic.span.is_some());
        }
        assert!(!failure_output(&failure).contains("sk_doc_secret"));

        let failure = simulate_doc(
            "environment = {}\n",
            "schema x = \"sk_doc_secret\"\n",
            "2027-02-15",
        )
        .expect_err("document parse error");
        let SimulateError::DocumentDiagnostics(diagnostics) = &failure.error else {
            panic!("expected document diagnostics, got {:?}", failure.error);
        };
        for diagnostic in diagnostics {
            assert_eq!(
                diagnostic.message,
                "diagnostic suppressed: document profile unavailable"
            );
            assert!(diagnostic.path.is_none() && diagnostic.file.is_none());
        }
        assert!(!failure_output(&failure).contains("sk_doc_secret"));

        // SUPERSTRING whole-field and prose rows.
        let echo = SecretProfile::echo_only(["abc".to_string()]);
        let exact = finalize_diagnostics(
            &[Diagnostic {
                severity: Severity::Warning,
                code: "W100".into(),
                message: "abc".into(),
                path: None,
                span: None,
                repair: None,
                confidence: 1.0,
                file: None,
            }],
            false,
            false,
            &[],
            &echo,
        );
        assert_eq!(
            exact[0].message, "***SECRET***",
            "an exact short seed redacts"
        );
        let prose = finalize_diagnostics(
            &[Diagnostic {
                severity: Severity::Warning,
                code: "W100".into(),
                message: "long prose abc around".into(),
                path: None,
                span: None,
                repair: None,
                confidence: 1.0,
                file: None,
            }],
            false,
            false,
            &[],
            &echo,
        );
        assert_eq!(
            prose[0].message, "long prose abc around",
            "the short embedded form keeps the narrowed prose claim"
        );
        let longer = SecretProfile::echo_only(["abcd".to_string()]);
        let prose = finalize_diagnostics(
            &[Diagnostic {
                severity: Severity::Warning,
                code: "W100".into(),
                message: "long prose abcd around".into(),
                path: None,
                span: None,
                repair: None,
                confidence: 1.0,
                file: None,
            }],
            false,
            false,
            &[],
            &longer,
        );
        assert!(
            !prose[0].message.contains("abcd"),
            "a 4-byte substring redacts"
        );

        // DATE ruling: a mock date and a document secret equal to --today
        // are stored as the marker on every channel.
        let report = simulate_doc(
            "environment = { TODAY = \"2027-02-15\" }\n",
            "x = 1\n",
            "2027-02-15",
        )
        .expect("mock today");
        assert_eq!(report.simulation().today(), "***SECRET***");
        assert_eq!(report.simulation().today_source().as_str(), "--today");
        assert!(!report_output(&report).contains("2027-02-15"));
        let failure = simulate_doc(
            "environment = { OLD = \"2027-02-14\" }\nstale_after = \"2027-02-14\"\n",
            "x = 1\n",
            "2027-02-15",
        )
        .expect_err("stale today");
        assert!(failure.error.to_string().contains("2027-02-15"));
        assert!(!failure.error.to_string().contains("2027-02-14"));
        assert!(!format!("{:?}", failure.error).contains("2027-02-14"));
        let report = simulate_doc(
            "environment = {}\n",
            "k = secret(\"2027-02-15\")\n",
            "2027-02-15",
        )
        .expect("document secret today");
        assert_eq!(report.simulation().today(), "***SECRET***");
        assert!(!report_output(&report).contains("2027-02-15"));
    }
}
