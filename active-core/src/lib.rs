//! Active Core — Parser, IR, Evaluator, Types, Diagnostics
//!
//! This is the alpha production foundation of the Active language.

pub mod ast;
pub mod authority;
pub mod blob;
pub mod cache;
pub mod contracts;
pub mod convert;
pub mod debug;
pub mod desugar;
pub mod diag;
pub mod diff;
pub mod effects;
pub mod envelope;
pub mod eval;
pub mod fmt;
pub mod graph;
pub mod heal;
pub mod ir;
pub mod layers;
pub mod lineage;
pub mod lint;
pub(crate) mod match_check;
pub mod overlay;
pub mod parser;
pub mod provenance;
pub mod query;
pub mod receipt;
pub mod registry;
pub mod sandbox;
pub mod secret;
pub mod sign;
pub mod simulate;
pub mod state;
pub mod store;
pub mod trace;
pub mod types;
pub mod unify;
pub mod validate;
pub mod viz;

pub use authority::{Capability, CapabilitySet};
pub use diag::{Diagnostic, Repair, RepairKind, Severity};
pub use envelope::{EnvelopeGate, SUPPORTED_ENVELOPE_MAJORS};
pub use eval::{
    Budget, BudgetKind, ChargeReport, Demand, DemandOutcome, Engine, EnvLookup, EvalError,
    IncrementalMemo, StepEvent,
};
pub use ir::{
    Annotation, AnnotationKind, Attachment, BinOp, Contract, DependsOn, IncludeStmt, InterpPart,
    MatchArm, Mode, Module, Node, NodeId, Origin, PatchOp, SchemaField, SchemaMeta, SemanticTag,
    Style, TriviaComment, UnOp, Value,
};
pub use lineage::{
    assemble_lineage, lineage_output_within_ceiling, prepare_lineage, render_lineage_json,
    render_lineage_text, Attribution, AttributionKind, EffectSummary, LineageEffects, LineageError,
    LineageFormat, LineageHash, LineageInput, LineageOutcome, LineageRecord, LineageSource,
    LineageTime, UnknownReason, MAX_LINEAGE_BYTES, MAX_LINEAGE_HISTORY,
};
pub use lint::{lint, lint_with, LintOptions};
pub use parser::{
    parse, parse_file, parse_file_recovering, parse_file_with_trust, parse_recovering,
    parse_text_recovering_with_file, parse_text_with_file, parse_text_with_trust, parse_with,
    validate_patch_path, IncludeLoader, Lexed, ParseOptions, PathSeg,
};
pub use query::{
    run_query, run_query_cached, Query, QueryError, QueryFailure, QueryOutcome, QueryReport,
    QueryRequest, QueryRow, ViewCache, ViewIdentity, MAX_VIEW_CACHE_ACCOUNTED_BYTES,
    MAX_VIEW_CACHE_ENTRIES,
};
pub use receipt::{BudgetProfileName, ReportReceipt};
pub use simulate::{
    prepare_simulation, simulate, DocumentReportMeta, ParseLimits, PrepareSimulationRequest,
    PreparedSimulation, SimulateError, SimulateFailure, SimulateReport, SimulateRequest,
    Simulation, SimulationReportMeta, TodaySource,
};

pub use sandbox::{ClosureError, IncludeFile, InputClosure, Sandbox, SandboxedModule};
pub use types::{Constraint, Unit};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
