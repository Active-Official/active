use active_core::convert::{
    collect_items_with_profile, doc_to_html, doc_to_man, doc_to_markdown, json_text_to_active,
    jsonschema_to_active, schema_inspect_with_profile, toml_text_to_active, value_to_pretty_json,
    value_to_pretty_json_materialised, value_to_toml_string, value_to_toml_string_materialised,
    value_to_yaml_string, value_to_yaml_string_materialised, yaml_text_to_active,
};
use active_core::diag::{Diagnostic, Severity};
use active_core::lineage::{prepare_lineage, LineageFormat, LineageOutcome};
use active_core::{
    parse_file, Budget, Demand, Engine, EvalError, InputClosure, ParseOptions, Sandbox, Style,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

mod overlay_cmd;
mod state_cmd;
mod test_runner;

/// Write to stdout without panicking on a closed reader.
///
/// The print macros panic on `EPIPE` from any thread except the main one
/// (rust-lang/rust#46016), so `active eval ... | head -1` turned a normal
/// end of pipeline into exit 101 plus a traceback. Every stdout write
/// goes through here instead: a broken pipe leaves with the conventional
/// filter status (128 + SIGPIPE = 141), and any other write failure is
/// reported on stderr and fails the run, so a full disk cannot pass for
/// success.
fn write_stdout(args: std::fmt::Arguments<'_>, newline: bool) {
    use std::io::Write as _;
    let mut stdout = std::io::stdout().lock();
    let result = if newline {
        writeln!(stdout, "{args}")
    } else {
        write!(stdout, "{args}")
    };
    if let Err(err) = result {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(141);
        }
        let _ = writeln!(std::io::stderr(), "active: cannot write to stdout: {err}");
        std::process::exit(1);
    }
}

/// `println!` with a broken pipe treated as end of output.
macro_rules! outln {
    ($($arg:tt)*) => {
        crate::write_stdout(format_args!($($arg)*), true)
    };
}

/// `print!` with a broken pipe treated as end of output.
macro_rules! out {
    ($($arg:tt)*) => {
        crate::write_stdout(format_args!($($arg)*), false)
    };
}

#[derive(Parser)]
#[command(
    name = "active",
    version,
    about = "Active configuration language toolchain"
)]
struct Cli {
    /// Maximum document size the parser accepts, in bytes (default
    /// 4194304; LANG-C-003). Oversized input fails with E029 before it
    /// is read or lexed. `0` disables the cap.
    #[arg(long, global = true, value_name = "BYTES")]
    max_input_bytes: Option<usize>,
    /// Parse-phase wall-clock base budget in milliseconds (default 100;
    /// LANG-C-003). The effective deadline adds 30 ms per KiB of input, so
    /// the bound scales with the document; `0` disables it. Raise the base
    /// only for hosts slower than the reference measured in
    /// spec/budgets.md §1b.
    #[arg(long, global = true, value_name = "MS")]
    parse_wall_ms: Option<u64>,
    /// Evaluate through an L-P28 input-closure manifest (§7.2a). The
    /// positional document is used when `document_b64` is absent; include
    /// bytes are read and digested by this host before the closure exists.
    #[arg(long, global = true, value_name = "MANIFEST")]
    sandbox_closure: Option<PathBuf>,
    /// L-P35: narrow the authorities this host holds (repeatable). The
    /// default is all five; a profile never grants authority.
    #[arg(long, global = true, value_name = "NAME")]
    capability: Vec<String>,
    #[command(subcommand)]
    command: Commands,
}

/// Process-wide parse limits from the global flags (LANG-C-003): the
/// parser is constructed in several command paths, and the limits are a
/// property of the process invocation, so they are resolved once here.
static PARSE_LIMITS: std::sync::OnceLock<(usize, u64)> = std::sync::OnceLock::new();
static HELD_CAPABILITIES: std::sync::OnceLock<active_core::CapabilitySet> =
    std::sync::OnceLock::new();

thread_local! {
    /// L-P28 CLI adapter: the closure manifest for this invocation and
    /// the sandbox built for the most recent parsed document.
    static SANDBOX: std::cell::RefCell<Option<(std::path::PathBuf, Option<Sandbox>)>> =
        const { std::cell::RefCell::new(None) };
    /// L-P63: the raw --at flag value for eval/check/convert, so the
    /// closure manifest comparison (2a) can run inside parse_maybe_sandboxed
    /// before the positional document is read.
    static REQUESTED_AT: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

fn install_sandbox_manifest(path: &std::path::Path) {
    SANDBOX.with(|slot| {
        *slot.borrow_mut() = Some((path.to_path_buf(), None));
    });
}

fn set_profile_override(engine: &mut Engine, profile: Option<String>) {
    // A closure profile is part of the sandbox tuple; a later CLI
    // assignment of None must not erase it (M-4).
    if active_sandbox().is_some() {
        return;
    }
    engine.profile_override = profile;
}

fn sandboxed_engine(mut engine: Engine) -> Engine {
    if let Some(held) = HELD_CAPABILITIES.get() {
        engine.capabilities = *held;
    }
    if let Some(sandbox) = active_sandbox() {
        // Engine::new snapshots the process ambient. A sandboxed command
        // must not retain it even if configure_engine later fails.
        engine.env.clear();
        engine.env_fallback = None;
        let _ = sandbox.configure_engine(&mut engine);
    }
    engine
}

fn active_sandbox() -> Option<Sandbox> {
    SANDBOX.with(|slot| {
        slot.borrow()
            .as_ref()
            .and_then(|(_, sandbox)| sandbox.clone())
    })
}

fn parse_maybe_sandboxed(
    file: &std::path::Path,
    options: ParseOptions,
) -> Result<active_core::Module, Vec<active_core::Diagnostic>> {
    let manifest = SANDBOX.with(|slot| slot.borrow().as_ref().map(|(path, _)| path.clone()));
    let Some(manifest) = manifest else {
        return parse_file(file, options);
    };
    let requested_at = REQUESTED_AT.with(|slot| slot.borrow().clone());
    let closure =
        load_closure_checked(&manifest, file, requested_at.as_deref()).map_err(|error| {
            vec![active_core::Diagnostic {
                severity: active_core::Severity::Error,
                code: "E048".into(),
                message: error.to_string(),
                path: None,
                span: None,
                repair: None,
                confidence: 1.0,
                file: None,
            }]
        })?;
    let sandbox = Sandbox::new(closure).map_err(|error| {
        vec![active_core::Diagnostic {
            severity: active_core::Severity::Error,
            code: "E048".into(),
            message: error.to_string(),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        }]
    })?;
    let module = sandbox.parse(options)?;
    let parsed = module.module().clone();
    SANDBOX.with(|slot| {
        if let Some((_, current)) = slot.borrow_mut().as_mut() {
            *current = Some(sandbox);
        }
    });
    Ok(parsed)
}

/// Apply the process-wide parse limits (LANG-C-003) to a constructed
/// option set. Absent flags leave the library defaults intact.
pub(crate) fn with_parse_limits(mut options: ParseOptions) -> ParseOptions {
    if let Some((bytes, ms)) = PARSE_LIMITS.get() {
        options.max_input_bytes = *bytes;
        options.max_wall_ms = *ms;
    }
    options
}

/// Evaluator resource limits (spec/budgets.md, C-037). Omitted flags
/// use the shipped profile; an explicit `0` disables that limit (the
/// `eval::UNLIMITED` sentinel - a library `Budget` zero means "shipped
/// default" instead, LANG-C-015). Options (rather
/// than clap defaults) let the audit path reject limits it cannot
/// store and let reduction report what the user asked for.
#[derive(Args, Clone)]
struct BudgetArgs {
    /// Maximum IR nodes visited during evaluation (default 100000)
    #[arg(long)]
    max_nodes: Option<u64>,
    /// Maximum value nesting depth (default 256)
    #[arg(long)]
    max_depth: Option<u64>,
    /// Longest single array (default 100000)
    #[arg(long)]
    max_array_len: Option<u64>,
    /// Total table keys across the document (default 100000)
    #[arg(long)]
    max_keys: Option<u64>,
    /// Wall-clock milliseconds for the whole evaluation (default 100)
    #[arg(long)]
    max_wall_ms: Option<u64>,
    /// Maximum materialized value size (default 10000000)
    #[arg(long)]
    max_value_size: Option<u64>,
    /// Maximum cumulative materialized size (default 100000000)
    #[arg(long)]
    max_total_value_size: Option<u64>,
    /// Named budget profile: strict (CI/serverless), interactive
    /// (REPL/playground), or trusted (vendored/generated input).
    /// A profile replaces every per-field limit above.
    #[arg(long, value_enum)]
    budget_profile: Option<BudgetProfile>,
}

/// Reject limits the audit document cannot represent: it stores them as
/// Active integers (i64), so `active check` would reject a larger value
/// with E023.
///
/// The raw flag is inspected, not the resolved budget. An explicit `0` is
/// the documented unlimited opt-out; it maps to the `UNLIMITED` sentinel,
/// which `write_audit_trail` stores back as `0`, so the `0` round-trips.
/// That mapping makes `0` and the sentinel's own magnitude
/// (`i64::MAX + 1`, `u64::MAX`) indistinguishable once resolved, so a
/// literal value above `i64::MAX` is caught here, on the flag itself.
fn validate_audit_limits(args: &BudgetArgs) -> anyhow::Result<()> {
    for (flag, value) in [
        ("max-nodes", args.max_nodes),
        ("max-depth", args.max_depth),
        ("max-array-len", args.max_array_len),
        ("max-keys", args.max_keys),
        ("max-wall-ms", args.max_wall_ms),
        ("max-value-size", args.max_value_size),
        ("max-total-value-size", args.max_total_value_size),
    ] {
        if let Some(v) = value {
            if v > i64::MAX as u64 {
                anyhow::bail!(
                    "--{flag} {v} exceeds i64::MAX; the audit document stores limits as Active integers (use 0 for unlimited)"
                );
            }
        }
    }
    Ok(())
}

/// Named budget profiles. Parsed by clap, so a typo fails fast with
/// a usage error instead of a runtime bail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BudgetProfile {
    /// CI/serverless: identical to the compiled-in defaults.
    Strict,
    /// REPL/playground: generous interactive ceilings.
    Interactive,
    /// Vendored/generated input: minimal guardrails.
    Trusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LineageOutputFormat {
    Json,
    Text,
}

/// `--history` accepts exactly one digit 1-8: no leading zeros, no sign,
/// no other integer spelling.
fn parse_lineage_history(value: &str) -> Result<usize, String> {
    let bytes = value.as_bytes();
    if bytes.len() == 1 && (b'1'..=b'8').contains(&bytes[0]) {
        Ok((bytes[0] - b'0') as usize)
    } else {
        Err("--history must be an integer in 1..=8".to_string())
    }
}

fn parse_lineage_profile(value: &str) -> Result<String, String> {
    if value.is_empty() {
        Err("--profile must not be empty".to_string())
    } else {
        Ok(value.to_string())
    }
}

impl BudgetArgs {
    /// True when the user passed an explicit per-field limit (a named
    /// profile alone is reported separately by `resolve`).
    fn has_explicit(&self) -> bool {
        self.max_nodes.is_some()
            || self.max_depth.is_some()
            || self.max_array_len.is_some()
            || self.max_keys.is_some()
            || self.max_wall_ms.is_some()
            || self.max_value_size.is_some()
            || self.max_total_value_size.is_some()
    }

    fn budget(&self) -> Budget {
        // One meaning across surfaces (LANG-C-015): an ABSENT flag uses the
        // shipped default, and an explicit `0` is the documented opt-out
        // (the UNLIMITED sentinel). The core resolves a zero field to the
        // shipped default, so an explicit 0 must become the sentinel here
        // rather than travelling as a zero.
        let default = Budget::default();
        let pick = |v: Option<u64>, d: u64| match v {
            None => d,
            Some(0) => active_core::eval::UNLIMITED,
            Some(n) => n,
        };
        Budget {
            max_nodes: pick(self.max_nodes, default.max_nodes),
            max_depth: pick(self.max_depth, default.max_depth),
            max_array_len: pick(self.max_array_len, default.max_array_len),
            max_keys: pick(self.max_keys, default.max_keys),
            max_wall_ms: pick(self.max_wall_ms, default.max_wall_ms),
            max_value_size: pick(self.max_value_size, default.max_value_size),
            max_total_value_size: pick(self.max_total_value_size, default.max_total_value_size),
        }
    }

    /// Named budget profile (`strict`, `interactive`, `trusted`)
    /// or explicit per-field limits. A profile wins entirely when
    /// set; per-field flags apply only without a profile. Passing
    /// both prints a warning so a stale `--max-*` flag cannot
    /// silently do nothing.
    fn resolve(&self) -> anyhow::Result<Budget> {
        let budget = match self.budget_profile {
            None => self.budget(),
            Some(BudgetProfile::Strict) => Budget::strict(),
            Some(BudgetProfile::Interactive) => Budget::interactive(),
            Some(BudgetProfile::Trusted) => Budget::trusted(),
        };
        if self.budget_profile.is_some() && self.has_explicit() {
            eprintln!("warning: --budget-profile overrides the explicit --max-* flags");
        }
        // The audit document stores limits as Active integers (i64);
        // larger limits are rejected at the audit call site.
        Ok(budget)
    }
}

/// Machine-readable output shape for agent-facing commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutFormat {
    /// Human-readable lines (default).
    Text,
    /// JSON array for programmatic consumers.
    Json,
}

/// Decidable graph queries (PROPOSAL §2.6, CHECKLIST GQ.001–GQ.004):
/// a closed set over the dependency DAG plus value-tree queries.
/// Outputs are paths and identity metadata only — values and secrets
/// never appear.
#[derive(Debug, Clone, Subcommand)]
enum GraphQuery {
    /// Run one named query.
    Query {
        /// Input .active file (defaults to the outer `graph` file)
        #[arg(long)]
        from: Option<PathBuf>,
        /// Query name: dependents-of, dependencies-of, shortest-path,
        /// secret-tainted-cone, content-addressed-above-size
        #[arg(long)]
        query: String,
        /// Dotted key for dependents-of / dependencies-of; "a,b" pair
        /// for shortest-path
        #[arg(long)]
        key: Option<String>,
        /// Minimum blob size in bytes (content-addressed-above-size)
        #[arg(long, default_value_t = 1)]
        min_size: u64,
        /// Output format (defaults to the outer `--format`)
        #[arg(long)]
        format: Option<String>,
        /// Select a profile by name, overriding the active_profile key
        /// (accepted here as well as on the outer `graph` command)
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum LogAction {
    /// Verify the hash chain and (with --trust-keys) every publisher signature
    Verify {
        /// Registry directory
        #[arg(long)]
        registry: PathBuf,
        /// Trusted keys for publisher signatures
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Refuse unless the log head still equals this recorded `sha256:` hash
        #[arg(long)]
        expect_head: Option<String>,
        /// Print a JSON object instead of a line
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum StoreAction {
    /// List stored content digests
    List {
        /// Print a JSON array
        #[arg(long)]
        json: bool,
        /// Store root (default: $ACTIVE_STORE_DIR or ~/.cache/active/store)
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Store a file's bytes and print their SHA-256
    Add {
        /// File to store
        file: PathBuf,
        /// Store root (default: $ACTIVE_STORE_DIR or ~/.cache/active/store)
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Delete entries not referenced by the given lockfiles
    Gc {
        /// Lockfile whose sha256 values are GC roots (repeatable)
        #[arg(long = "root", required_unless_present = "all")]
        roots: Vec<PathBuf>,
        /// Delete every entry, including ones a lockfile still names
        #[arg(long, conflicts_with = "roots")]
        all: bool,
        /// Report what would be removed without deleting
        #[arg(long)]
        dry_run: bool,
        /// Store root (default: $ACTIVE_STORE_DIR or ~/.cache/active/store)
        #[arg(long)]
        store: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Parse and evaluate a .active file, print as JSON
    Eval {
        /// Input .active file
        file: PathBuf,
        /// Output format
        #[arg(short, long, default_value = "json")]
        format: String,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Refuse ambient input (L-P05): any env read, any include without
        /// a content pin, and any profile override is E047. The document's
        /// own profile block stays allowed, and a pure document evaluates
        /// identically with and without the flag.
        #[arg(long)]
        pure: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). A sibling `active-lock.toml`, when present, is applied
        /// by default (L-P03): a pinned include whose bytes changed is
        /// E041. With no lockfile, signature verification is unchanged.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Verify a lockfile's recorded file hashes before evaluating;
        /// fails closed when the main document changed (LANG-I-002c). Version 2
        /// locks also pin the include graph by identity (L-P03): a changed
        /// include is E041 and an include absent from the lock is E041.
        /// A version 1 lock checks recorded includes as drift and admits
        /// a new edge by content with W017.
        #[arg(long)]
        lockfile: Option<PathBuf>,
        /// Store every include's parsed bytes in this content-addressed
        /// directory and deduplicate them by SHA-256 (L-P04)
        #[arg(long)]
        store: Option<PathBuf>,
        /// Content-keyed evaluation cache directory (L-P29): a repeat run
        /// with identical source, includes, mode, profile, budget,
        /// environment, and output variant prints the stored result
        /// without re-evaluating. Ignored with --audit-trail, --envelope,
        /// --trace, --store, --trust-keys, --lockfile, and
        /// --envelope-trust.
        #[arg(long)]
        cache: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
        /// Emit opt-in evaluation trace (counts and diagnostic codes
        /// only, never values, sources, or secrets) as JSONL on stderr
        #[arg(long)]
        trace: bool,
        /// Materialise untainted blob payloads into the output
        /// (`payload_b64` alongside the identity; spec/blob.md §5).
        /// Tainted blobs never materialise. Payload bytes are charged
        /// against the materialised-size budgets.
        #[arg(long)]
        materialise_blobs: bool,
        /// Evaluate only the demanded cone of this path (L-P40, PROPOSAL
        /// §2.2). The whole-document static phase still runs and still
        /// fails closed - parse and include caps, cycles, static shape,
        /// the whole-graph DP bound, and the safety gates - but the value
        /// walk materialises only the path's closure, so an undemanded
        /// pathological subtree cannot deny service to the cone. The
        /// printed cone equals the projection of the full value, and
        /// evaluation and validation diagnostics are scoped to the closure
        /// (LANG-C-013, spec/agent-interchange-profile.md section 4b).
        /// Dotted/index path (`server.host`, `ports[0]`).
        #[arg(long)]
        path: Option<String>,
        /// With `--path`, report the whole document's traversal and
        /// diagnostics instead of the cone (the pre-L-P40 behavior). The
        /// path still selects what is printed, so the printed cone is
        /// unchanged. Ignored without `--path`.
        #[arg(long)]
        whole_document: bool,
        /// Sender identity recorded in the audit trail when this process
        /// received the document from a peer (a transport supplies it;
        /// omitted for local runs). LANG-F-010.
        #[arg(long)]
        peer: Option<String>,
        /// Write a secret-redacted audit document of this evaluation
        /// (PROPOSAL §5.1): counts, diagnostic codes, content hash —
        /// itself a valid Active document, never raw values.
        #[arg(long)]
        audit_trail: Option<PathBuf>,
        /// Write a v2 tool-result envelope (JSON) here, for success and
        /// for failed attempts (L-T06)
        #[arg(long)]
        envelope: Option<PathBuf>,
        /// Trusted keys for v2 sender signatures (E045 when a signed
        /// envelope's key is unknown)
        #[arg(long)]
        envelope_trust: Option<PathBuf>,
        /// Named sandbox profile (strict|data|agent|trusted): selects
        /// the profile's budget preset and refuses to evaluate
        /// documents declaring capabilities outside the profile
        #[arg(long)]
        sandbox: Option<String>,
        /// Declare the deterministic evaluation instant (L-P63):
        /// RFC-3339 uppercase UTC (`YYYY-MM-DDTHH:MM:SSZ`) or epoch
        /// seconds in [-62135596800, 253402300799]. Supplies `clock.now`;
        /// without it, a `clock.now` read is E056.
        #[arg(long, allow_hyphen_values = true)]
        at: Option<String>,
        /// Declare this host's reader version (`major.minor.patch`).
        /// A document whose schema `min_reader` is above it is refused
        /// with T007; without the flag the running library is the
        /// reader, so the same refusal applies
        /// (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Check a file for errors / cycles / unresolved names. With
    /// --trust-keys a sibling `active-lock.toml` is applied by default,
    /// matching `eval` (L-P03).
    Check {
        file: PathBuf,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Refuse ambient input (L-P05): env reads, unpinned includes, and
        /// profile overrides are E047, matching `eval --pure`.
        #[arg(long)]
        pure: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
        /// Emit opt-in evaluation trace (counts and diagnostic codes
        /// only, never values, sources, or secrets) as JSONL on stderr
        #[arg(long)]
        trace: bool,
        /// Declare this host's reader version (`major.minor.patch`).
        /// A document whose schema `min_reader` is above it is refused
        /// with T007; without the flag the running library is the
        /// reader, so the same refusal applies
        /// (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        /// Declare the deterministic evaluation instant (L-P63):
        /// RFC-3339 uppercase UTC (`YYYY-MM-DDTHH:MM:SSZ`) or epoch
        /// seconds in [-62135596800, 253402300799]. Supplies `clock.now`;
        /// without it, a `clock.now` read is E056.
        #[arg(long, allow_hyphen_values = true)]
        at: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Show dependency graph (text, Mermaid, DOT, or JSON).
    /// With a subcommand, run a decidable graph query instead
    /// (PROPOSAL §2.6): `active graph [FILE] query --query <name>`.
    Graph {
        /// Input .active file (also the default for `query --from`)
        file: Option<PathBuf>,
        /// Output format
        #[arg(long, default_value = "text")]
        format: String,
        #[command(subcommand)]
        command: Option<GraphQuery>,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
    },
    /// List what breaks if a key's value changes (transitive dependents)
    Impact {
        /// Dotted key path (or `let` name)
        key: String,
        file: PathBuf,
        /// Output format
        #[arg(long, default_value = "text")]
        format: String,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
    },
    /// List what a key's value is built from (transitive dependencies)
    Why {
        /// Dotted key path (or `let` name)
        key: String,
        file: PathBuf,
        /// Output format
        #[arg(long, default_value = "text")]
        format: String,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
    },
    /// Convert evaluated result to JSON, YAML, or TOML
    Convert {
        file: PathBuf,
        #[arg(short, long, default_value = "json")]
        to: String,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
        /// Declare this host's reader version (`major.minor.patch`).
        /// A document whose schema `min_reader` is above it is refused
        /// with T007; without the flag the running library is the
        /// reader, so the same refusal applies
        /// (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        /// Declare the deterministic evaluation instant (L-P63):
        /// RFC-3339 uppercase UTC (`YYYY-MM-DDTHH:MM:SSZ`) or epoch
        /// seconds in [-62135596800, 253402300799]. Supplies `clock.now`;
        /// without it, a `clock.now` read is E056.
        #[arg(long, allow_hyphen_values = true)]
        at: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Import JSON, YAML, or TOML as Active source (best-effort)
    Import {
        /// Input file
        file: PathBuf,
        /// Source format
        #[arg(short, long, default_value = "json")]
        from: String,
    },
    /// Generate typed bindings from an Active schema
    Generate {
        /// Input .active file (must contain a schema block)
        #[arg(short, long)]
        from: PathBuf,
        /// Output target: `jsonschema` (alias `json-schema`), `openapi`,
        /// `typescript` (alias `ts`), `go`, `rust` (alias `serde`),
        /// `python` (alias `py`), `terraform` (alias `tf`), `pulumi`, or
        /// `cdk`
        #[arg(short, long)]
        to: String,
        /// Root type name
        #[arg(long, default_value = "Config")]
        name: String,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
    },
    /// Inspect a schema block or one value path as queryable JSON
    Inspect {
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// Dotted/index path to inspect (defaults to the schema view).
        /// With a path, only that path's cone is walked (L-P40 §2.4): the
        /// static phase stays whole-document, the report is unchanged, and
        /// evaluation and validation diagnostics scope to the closure.
        #[arg(long)]
        path: Option<String>,
        /// With `--path`, walk the whole document instead of the cone
        /// (the pre-L-P40 behavior). The report is unchanged. Ignored
        /// without `--path`.
        #[arg(long)]
        whole_document: bool,
        /// Output format: json (default) or text (path mode)
        #[arg(long, default_value = "json")]
        format: String,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
    },
    /// Step, breakpoint, replay, or reduce a document (debugger)
    Debug {
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// Stop at the first matching breakpoint: taint, path:<prefix>,
        /// code:<CODE>, node:<n>, budget:<percent>, or budget:nodes:<n>
        #[arg(long = "break", conflicts_with_all = ["replay", "minimize"])]
        break_at: Option<String>,
        /// Deterministic replay: evaluate twice and compare hashes,
        /// codes, and step traces (plus a wall-bounded preflight)
        #[arg(long, conflicts_with = "minimize")]
        replay: bool,
        /// Expected content hash for --replay, or the expected trace
        /// address for --trace-replay (sha256:...)
        #[arg(long)]
        expect: Option<String>,
        /// Write a recorded trace as an L-T06 envelope v2 (JSON)
        #[arg(long, conflicts_with_all = ["replay", "minimize", "break_at"])]
        trace: Option<PathBuf>,
        /// Read a recorded trace envelope from --from instead of a
        /// document; verify its address and answer queries from the
        /// record (no re-evaluation)
        #[arg(long = "trace-replay", conflicts_with_all = ["replay", "minimize", "break_at", "trace"])]
        trace_replay: bool,
        /// Trace query: a shipped selector (`taint`, `path:<prefix>`,
        /// `code:<CODE>`, `node:<n>`, `budget:<percent>`,
        /// `budget:nodes:<n>`) or `taint:<path>` for a path's taint moment
        #[arg(long, conflicts_with_all = ["replay", "minimize", "break_at"])]
        at: Option<String>,
        /// Move the trace cursor back N steps (from the matched step, or
        /// the end of the walk)
        #[arg(long, value_name = "N", conflicts_with_all = ["replay", "minimize", "break_at", "forward"])]
        back: Option<usize>,
        /// Move the trace cursor forward N steps (from the matched step,
        /// or the start of the walk)
        #[arg(long, value_name = "N", conflicts_with_all = ["replay", "minimize", "break_at"])]
        forward: Option<usize>,
        /// Reduce the document while the given diagnostic code survives
        #[arg(long)]
        minimize: Option<String>,
        /// Maximum reduction attempts (requires --minimize)
        #[arg(long, requires = "minimize")]
        max_attempts: Option<usize>,
        /// Output format: json (default) or text
        #[arg(long, default_value = "json")]
        format: String,
        /// Profile override for stepping, replay, and reduction
        /// (audit reproducibility)
        #[arg(long)]
        profile: Option<String>,
        /// Resilient evaluation for stepping, replay, and reduction
        /// (match a resilient audited run; `eval` is strict by default)
        #[arg(long)]
        resilient: bool,
        /// Allow includes to escape the directory (match an audit or
        /// reduction run that used --allow-parent-escapes)
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Resource limits for stepping, replay, and reduction; pass
        /// the same limits the audited run used to reproduce its hash
        #[command(flatten)]
        budget: BudgetArgs,
        /// Declare this host's reader version (`major.minor.patch`).
        /// Replay and stepping use the running library as the reader,
        /// so the flag does not change this command's checks
        /// (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
    },
    /// Export visualizer data: graph, taint, budget, schema, or repair
    Viz {
        /// What to export: graph, taint, budget, schema, repair
        kind: String,
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// graph output: json, mermaid, or dot (other kinds: json)
        #[arg(long, default_value = "json")]
        format: String,
        /// Repair goal: validate, preserve-key, or minimize-diff
        #[arg(long, default_value = "validate")]
        goal: String,
        /// Path to preserve (repeatable, repair only)
        #[arg(long)]
        preserve: Vec<String>,
        /// Maximum repair plan steps
        #[arg(long, default_value_t = 8)]
        max_steps: usize,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
    },
    /// Explain every diagnostic in a file with stable repair guidance
    Explain {
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// Output format for machine consumers
        #[arg(long, value_enum, default_value_t = OutFormat::Text)]
        format: OutFormat,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Declare this host's reader version (`major.minor.patch`).
        /// This command does not evaluate the document, so no reader
        /// floor check runs (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Suggest minimal @patch/@rename directives for mechanical diagnostics
    Patch {
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// Output format for machine consumers
        #[arg(long, value_enum, default_value_t = OutFormat::Text)]
        format: OutFormat,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Declare this host's reader version (`major.minor.patch`).
        /// This command does not evaluate the document, so no reader
        /// floor check runs (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Print the agent capability descriptor; optionally check its major
    Capability {
        /// Fail unless the descriptor major version equals this
        #[arg(long)]
        require_major: Option<u64>,
        /// Verify a document's declared capabilities against the
        /// advertised tools (negotiation handshake); fail on refused
        #[arg(long)]
        check_doc: Option<PathBuf>,
        /// Print one sandbox profile (strict|data|agent|trusted)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Compare two documents' schema blocks for compatibility
    /// (PROPOSAL §2.4): added/removed fields, type changes, tightened
    /// blob constraints, version regressions, raised reader floors.
    /// Exits nonzero when any breaking (error-severity) finding exists.
    Compatibility {
        /// Old (baseline) .active file
        old: PathBuf,
        /// New (candidate) .active file
        new: PathBuf,
        /// Output format
        #[arg(short, long, default_value = "text")]
        format: String,
    },
    /// Semantic diff of two evaluated documents (L-P52): changed values,
    /// schema compatibility, affected dependents, and whether every
    /// compared value is equal. Both documents parse and evaluate
    /// strictly; an error or warning refuses with its stable codes.
    /// Emits a machine-readable document (json) or a human rendering
    /// (text).
    Diff {
        /// Baseline .active file
        old: PathBuf,
        /// Candidate .active file
        new: PathBuf,
        /// Output format
        #[arg(short, long, default_value = "text")]
        format: String,
        /// Select a profile by name for both documents
        #[arg(long)]
        profile: Option<String>,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify both documents and their includes against a
        /// trusted-keys file
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Show what replacing one document with another does (L-P16): the
    /// semantic diff, the affected dependents, a risk class, and a keyed
    /// approval hash. Writes a plan file only with --output; `apply` is
    /// the separate, audited step.
    Plan {
        /// Baseline .active file (the one apply replaces)
        old: PathBuf,
        /// Candidate .active file
        new: PathBuf,
        /// Output format
        #[arg(short, long, default_value = "text")]
        format: String,
        /// Write the JSON plan here (needed for `active apply`)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Directory the plan's relative paths are resolved under
        /// (default: the inputs' common ancestor)
        #[arg(long)]
        root: Option<PathBuf>,
        /// Exit nonzero when the plan's risk is `breaking`
        #[arg(long)]
        fail_on_breaking: bool,
        /// Select a profile by name for both documents
        #[arg(long)]
        profile: Option<String>,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify both documents and their includes against a
        /// trusted-keys file
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Apply an approved plan (L-P16): verify the plan's keyed hash, the
    /// recorded context and hashes, re-run the review on the exact
    /// files, replace the old file atomically, and write an auditable
    /// receipt.
    Apply {
        /// JSON plan written by `active plan --output`
        plan: PathBuf,
        /// Approval hash printed by plan (required; `mac:` or bare hex)
        #[arg(long)]
        approve: String,
        /// Directory the plan's relative paths are resolved under
        /// (default: the plan file's directory)
        #[arg(long)]
        root: Option<PathBuf>,
        /// Receipt path (default: <plan>.receipt.json)
        #[arg(long)]
        receipt: Option<PathBuf>,
        /// Operator identity recorded in the receipt
        #[arg(long)]
        operator: Option<String>,
        /// Overwrite an existing receipt
        #[arg(long)]
        force: bool,
        /// Output format for the applied receipt
        #[arg(short, long, default_value = "text")]
        format: String,
        /// Trusted keys when the plan was built with --trust-keys
        #[arg(long)]
        trust_keys: Option<PathBuf>,
    },
    /// Repair a document toward a goal (PROPOSAL §2.1): multi-step
    /// plan of safe @patch/@rename directives applied through the
    /// shipped patch engine, re-evaluated each step. Stops on clean,
    /// stuck (same codes twice, H006), or unrepairable (H008).
    /// Exits nonzero unless the result is clean.
    Repair {
        /// Input .active file
        #[arg(long)]
        from: PathBuf,
        /// Repair goal: validate, preserve-key, minimize-diff
        #[arg(long, default_value = "validate")]
        goal: String,
        /// Dotted paths the loop must never touch (repeatable)
        #[arg(long)]
        preserve: Vec<String>,
        /// Maximum applied directives (capped at 64)
        #[arg(long, default_value_t = 8)]
        max_steps: usize,
        /// Output format for the plan
        #[arg(short, long, default_value = "text")]
        format: String,
        /// Write the repaired source here (directives prepended;
        /// skipped with a warning unless the result is clean)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Write the L-T06 v2 repair receipt here (applied set, statuses,
        /// proofs, source/target hashes; written on success and refusal)
        #[arg(long)]
        receipt: Option<PathBuf>,
        /// Apply only steps up to this zero-based index (partial apply)
        #[arg(long)]
        apply_step: Option<usize>,
        /// Apply only steps whose target path starts with this prefix
        #[arg(long)]
        cherry_pick: Option<String>,
        /// Emit the unified browser model (diagnostics + plan) as JSON
        #[arg(long)]
        browser: bool,
        /// Browser filter: keep diagnostics with this code (repeatable)
        #[arg(long = "filter-code", requires = "browser")]
        filter_code: Vec<String>,
        /// Browser filter: keep diagnostics with this severity
        /// (error|warning|info|hint, repeatable)
        #[arg(long = "filter-severity", requires = "browser")]
        filter_severity: Vec<String>,
        /// Browser filter: keep diagnostics at or under this path
        /// prefix (repeatable)
        #[arg(long = "filter-path", requires = "browser")]
        filter_path: Vec<String>,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
        /// Declare this host's reader version (`major.minor.patch`).
        /// A document whose schema `min_reader` is above it is refused
        /// with T007; without the flag the running library is the
        /// reader, so the same refusal applies
        /// (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Render schema, intent, and comments as documentation
    Doc {
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// Output format
        #[arg(short, long, default_value = "markdown")]
        to: String,
        /// Document title (defaults to the file stem)
        #[arg(long)]
        title: Option<String>,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Declare this host's reader version (`major.minor.patch`).
        /// A document whose schema `min_reader` is above it is refused
        /// with T007; without the flag the running library is the
        /// reader, so the same refusal applies
        /// (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Emit a reproducible lockfile (content hash + provenance)
    Lock {
        /// Input .active file
        file: PathBuf,
        /// Write lockfile here instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Store every include's parsed bytes in this content-addressed
        /// directory and deduplicate them by SHA-256 (L-P04)
        #[arg(long)]
        store: Option<PathBuf>,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
        /// Declare this host's reader version (`major.minor.patch`).
        /// A document whose schema `min_reader` is above it is refused
        /// with T007; without the flag the running library is the
        /// reader, so the same refusal applies
        /// (spec/schema-evolution.md §1).
        #[arg(long)]
        reader_version: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Manage the content-addressed include store (L-P04)
    Store {
        #[command(subcommand)]
        action: StoreAction,
    },
    /// Publish a document's content address and append a transparency-log entry
    ///
    /// The address is the shipped `content_hash` over the canonical,
    /// redacted, payload-free tree. The registry stores the canonical bytes
    /// and appends one signed, hash-chained entry (L-P31).
    Publish {
        /// Input .active file
        file: PathBuf,
        /// Registry directory (created when absent)
        #[arg(long)]
        registry: PathBuf,
        /// Ed25519 secret key file (64 hex chars)
        #[arg(long)]
        key: PathBuf,
        /// Key id recorded in the log entry
        #[arg(long)]
        kid: String,
        /// Logical config name used by consumer supersession policy (default: file stem)
        #[arg(long)]
        name: Option<String>,
        /// Publication time in Unix seconds (default: now; tests pin it)
        #[arg(long)]
        time: Option<u64>,
        /// Verify the root document and its includes against a trusted-keys file
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Enable medium-confidence healing repairs (resilient mode)
        #[arg(long)]
        resilient: bool,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Store every include's parsed bytes in this content-addressed directory
        #[arg(long)]
        store: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
        /// Declare this host's reader version (`major.minor.patch`)
        #[arg(long)]
        reader_version: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
        /// Print a JSON object instead of a line
        #[arg(long)]
        json: bool,
    },
    /// Fetch a config version by address, verifying its hash and inclusion
    ///
    /// Both checks must pass: the canonical bytes must hash to the
    /// address, and the address must appear in a log whose chain
    /// recomputes cleanly. A consumer policy document may also refuse a
    /// superseded version (E052).
    Fetch {
        /// Address: `sha256:<64 hex>`
        address: String,
        /// Registry directory
        #[arg(long)]
        registry: PathBuf,
        /// Write the canonical bytes here instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
        /// Consumer policy document with a `registry_policy` table
        /// (overrides the default `registry-policy.active` in the
        /// consumer's working directory)
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Disable the consumer's default-on `registry-policy.active` for
        /// this invocation
        #[arg(long, conflicts_with = "policy")]
        no_policy: bool,
        /// Trusted keys for publisher signatures
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Policy clock in Unix seconds (default: now; tests pin it)
        #[arg(long)]
        time: Option<u64>,
        /// Refuse unless the log head still equals this recorded `sha256:` hash
        #[arg(long)]
        expect_head: Option<String>,
        /// Print a JSON status object instead of the bytes
        #[arg(long)]
        json: bool,
    },
    /// Inspect the registry's transparency log
    Log {
        #[command(subcommand)]
        action: LogAction,
    },
    /// Run schema validation, lint, fmt-check, and conformance vectors in one pass
    ///
    /// Exit 0 only when every check passes. Warnings fail only with
    /// --strict. No external test framework.
    Test {
        /// Files or directories to check (default: the conformance manifest only)
        paths: Vec<PathBuf>,
        /// Conformance manifest (default: <dir>/conformance/manifest.toml or ./conformance/manifest.toml)
        #[arg(long)]
        conformance: Option<PathBuf>,
        /// Fail on warnings as well as errors
        #[arg(long)]
        strict: bool,
        /// Environment value for evaluation as KEY=VALUE (repeatable;
        /// the test runner is hermetic otherwise)
        #[arg(long = "env", value_name = "KEY=VALUE")]
        env: Vec<String>,
    },
    /// Propose → verify loop with the verifier as the gate (L-P62)
    ///
    /// Takes a candidate (from `--candidate`, stdin, or a `--generator`
    /// command), verifies it with the same checks as `active gate`, and on
    /// rejection applies the shipped repair plan and verifies again, up to
    /// `--rounds`. Writes an output file only when a round is accepted.
    Propose {
        /// Prose request the candidate answers (literal text, or @path)
        #[arg(long)]
        request: String,
        /// Candidate supplied by the caller (path, or `-` for stdin)
        #[arg(long)]
        candidate: Option<PathBuf>,
        /// Generator command: reads the request on stdin, writes the
        /// candidate to stdout (round 1 only)
        #[arg(long)]
        generator: Option<String>,
        /// Rounds of verify-and-repair (default 2, capped at 5)
        #[arg(long, default_value_t = 2)]
        rounds: usize,
        /// Write the ACCEPTED candidate here (never written on rejection)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Output format: text (human) or json (stable record)
        #[arg(short, long, default_value = "text")]
        format: String,
        /// Write the final L-T06 envelope v2 receipt here
        #[arg(long)]
        receipt: Option<PathBuf>,
        /// Fail on warnings as well as errors
        #[arg(long)]
        strict: bool,
        /// Environment value for evaluation as KEY=VALUE (repeatable)
        #[arg(long = "env", value_name = "KEY=VALUE")]
        env: Vec<String>,
        /// Sandbox profile recorded in the receipt (default agent)
        #[arg(long)]
        sandbox: Option<String>,
        /// Named profile to evaluate
        #[arg(long)]
        profile: Option<String>,
        /// Reader version for schema floors
        #[arg(long)]
        reader_version: Option<String>,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Verify includes against a trusted-keys file (E032)
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Verify includes against this lockfile
        #[arg(long)]
        lockfile: Option<PathBuf>,
        /// Overwrite existing --output and --receipt files
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Verify a candidate document end to end and accept or reject it (L-P62)
    ///
    /// The verifier is the gate: runs the shipped per-file conformance
    /// checks (strict parse and healing refusal, canonical formatting,
    /// strict evaluation under the budget, schema validation, and project
    /// lint). Named `gate` because `active verify` is the signature
    /// command. Acceptance can write an L-T06 envelope v2 receipt; a
    /// rejection writes diagnostics and, with `--receipt`, a receipt with
    /// its failure class.
    Gate {
        /// Candidate .active file
        file: PathBuf,
        /// Output format: text (human) or json (stable verdict)
        #[arg(short, long, default_value = "text")]
        format: String,
        /// Write an L-T06 envelope v2 receipt here
        #[arg(long)]
        receipt: Option<PathBuf>,
        /// Fail on warnings as well as errors
        #[arg(long)]
        strict: bool,
        /// Environment value for evaluation as KEY=VALUE (repeatable;
        /// verification is hermetic otherwise)
        #[arg(long = "env", value_name = "KEY=VALUE")]
        env: Vec<String>,
        /// Sandbox profile recorded in the receipt (default agent)
        #[arg(long)]
        sandbox: Option<String>,
        /// Named profile to evaluate
        #[arg(long)]
        profile: Option<String>,
        /// Reader version for schema floors
        #[arg(long)]
        reader_version: Option<String>,
        /// Verify includes against a trusted-keys file (E032)
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Verify includes against this lockfile (default: the sibling
        /// `active-lock.toml` when --trust-keys is given, like eval)
        #[arg(long)]
        lockfile: Option<PathBuf>,
        /// Allow includes to use absolute paths or escape the directory
        #[arg(long)]
        allow_parent_escapes: bool,
        /// Overwrite an existing --receipt file
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Serve documents over stdio with length-prefixed frames (L-T05)
    ///
    /// Each request is a JSON object `{id, source, name?, env?}` in a
    /// `u32` little-endian length-prefixed frame; each response carries
    /// the shared L-T06 envelope v2. The server is hermetic: it resolves
    /// no includes and reads no ambient environment (request `env` only).
    Serve {
        /// Maximum frame payload in bytes (enforced before allocation)
        #[arg(long, default_value_t = 16 * 1024 * 1024)]
        max_frame: usize,
        /// Named profile for every request
        #[arg(long)]
        profile: Option<String>,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Generate an Ed25519 key pair for overlay signing
    Keygen {
        /// Output prefix: writes <prefix>.secret (0600 on Unix) and
        /// <prefix>.public (0644 on Unix). Windows has no POSIX modes:
        /// both files inherit the directory ACL, so generate keys in a
        /// directory only the key owner can write.
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Sign a file into a detached `<file>.sig` sidecar
    ///
    /// The signature binds the identity path (and optional expiry), so it
    /// verifies only for that path: use `--as` with the exact include
    /// spelling the document will use.
    Sign {
        /// File to sign
        file: PathBuf,
        /// Secret key file (64 hex chars)
        #[arg(long)]
        key: PathBuf,
        /// Key id recorded in the sidecar
        #[arg(long)]
        kid: String,
        /// Identity path recorded and signed (defaults to the file path)
        #[arg(long = "as")]
        identity: Option<String>,
        /// Expiry date (YYYY-MM-DD); the sidecar fails closed after it
        #[arg(long)]
        expires: Option<String>,
        /// Replace an existing `.sig` sidecar (refused by default, so a
        /// mistaken re-sign cannot destroy the only copy)
        #[arg(long)]
        force: bool,
    },
    /// Verify a file against its sidecar and a trusted-keys file
    ///
    /// Verification checks the signature, the path binding, expiry, and
    /// revocation; the file path must be spelled as it was signed.
    Verify {
        /// File to verify
        file: PathBuf,
        /// Trusted keys TOML
        #[arg(long)]
        trust_keys: PathBuf,
    },
    /// Format files in a canonical style (spec/formatter.md)
    ///
    /// Output is LF-only on every platform. CRLF input is accepted and
    /// normalized to LF, so `--check` reports a CRLF file as needing
    /// reformatting until it is formatted once.
    Fmt {
        /// Input .active files (at least one)
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Output style: brace, indent (default), or preserve
        #[arg(long, default_value = "indent")]
        style: String,
        /// Rewrite files in place
        #[arg(long)]
        write: bool,
        /// CI mode: report files needing formatting, write nothing
        #[arg(long)]
        check: bool,
    },
    /// Lint files with independent rules (spec/linter.md)
    Lint {
        /// Input .active files (at least one)
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Disable a rule (repeatable); rule IDs are listed by
        /// `docs/lint-rules.md`
        #[arg(long = "disable-lint")]
        disable: Vec<String>,
        /// Project configuration file (.active-lint.toml). When
        /// absent, the nearest configuration above each input file
        /// is discovered automatically.
        #[arg(long = "config")]
        config_file: Option<PathBuf>,
        /// Output format: text (human), json (stable schema), sarif 2.1.0
        #[arg(long = "format", default_value = "text")]
        output_format: String,
        /// Allow includes to use absolute paths or escape the directory
        /// (so include-hygiene can report them)
        #[arg(long)]
        allow_parent_escapes: bool,
    },
    /// Schema query alias surface: `active schema inspect ...`
    Schema {
        #[command(subcommand)]
        action: SchemaAction,
    },
    /// Report the document mode and declared capabilities
    Mode {
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// Output format: text (default) or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Explain the effective budget and observed usage
    Budget {
        #[command(subcommand)]
        action: BudgetAction,
    },
    /// Run a document under a mock simulation closure (L-P61)
    Simulate {
        /// Simulation file (.active)
        simulation: PathBuf,
        /// Document file (.active)
        document: PathBuf,
        /// Output format: text (default) or json
        #[arg(long, value_name = "FORMAT")]
        format: Option<std::ffi::OsString>,
        /// Write the report to this path instead of stdout
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Budget profile (strict, interactive or trusted; default strict)
        #[arg(long, value_name = "PROFILE")]
        budget_profile: Option<std::ffi::OsString>,
        /// ISO date (YYYY-MM-DD); default is the UTC system date
        #[arg(long, value_name = "DATE")]
        today: Option<std::ffi::OsString>,
    },
    /// Run an active-query/v1 query, or materialise a named view
    Query {
        /// Query text followed by the file, or the file with --materialise
        #[arg(value_name = "QUERY_OR_FILE [FILE]", num_args = 1..=2)]
        positional: Vec<std::ffi::OsString>,
        /// Output format: text (default) or json
        #[arg(long, value_name = "FORMAT")]
        format: Option<std::ffi::OsString>,
        /// Maximum results (1-10000; default 100)
        #[arg(long, value_name = "N")]
        limit: Option<std::ffi::OsString>,
        /// Select a profile by name
        #[arg(long, value_name = "NAME")]
        profile: Option<std::ffi::OsString>,
        /// Budget profile: strict (default), interactive or trusted
        #[arg(long, value_name = "PROFILE")]
        budget_profile: Option<std::ffi::OsString>,
        /// Resolve this named view from --views and evaluate it
        #[arg(long, value_name = "VIEW")]
        materialise: Option<std::ffi::OsString>,
        /// Views sidecar file (required with --materialise)
        #[arg(long, value_name = "PATH")]
        views: Option<std::ffi::OsString>,
    },
    /// Show the provenance lineage of one value path
    Lineage {
        /// Dotted/index path to explain (same syntax as inspect --path)
        path: String,
        /// Input .active file
        file: PathBuf,
        /// Output format: text (default) or json
        #[arg(long, value_enum, default_value_t = LineageOutputFormat::Text)]
        format: LineageOutputFormat,
        /// Replacements to retain (1-8, default 1)
        #[arg(long, default_value_t = 1, value_parser = parse_lineage_history)]
        history: usize,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long, value_parser = parse_lineage_profile)]
        profile: Option<String>,
        /// Budget profile for evaluation (strict, interactive or trusted; default strict). The 1 MiB lineage ceiling (X008) is profile-invariant
        #[arg(long, value_enum, default_value_t = BudgetProfile::Strict)]
        budget_profile: BudgetProfile,
    },
    /// Check the toolchain, this binary, and (in a source checkout) the
    /// repository state, then print a fix list (INNOVATIONS L-P48)
    Doctor {
        /// Source checkout to inspect (defaults to the current directory)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Output format: text (default) or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// CRDT overlays for fleet state: merge and apply (L-P33)
    Overlay {
        #[command(subcommand)]
        command: OverlayCommands,
    },
    /// Applied-state artifacts: record and show (L-P17)
    State {
        #[command(subcommand)]
        command: StateCommands,
    },
}

#[derive(Subcommand)]
enum StateCommands {
    /// Recompute, sign, and record the applied state of a document
    Record {
        /// Document input
        document: PathBuf,
        /// v2 tool-result envelope (JSON) to verify
        #[arg(long)]
        receipt: PathBuf,
        /// Ed25519 secret key file (64 hex chars)
        #[arg(long)]
        key: PathBuf,
        /// Key id recorded in the state sidecar
        #[arg(long)]
        kid: String,
        /// Sidecar expiry date (YYYY-MM-DD)
        #[arg(long)]
        expires: Option<String>,
        /// Lockfile bytes to record
        #[arg(long)]
        lockfile: Option<PathBuf>,
        /// Environment snapshot for evaluation
        #[arg(long)]
        env_file: Option<PathBuf>,
        /// State head path (defaults to <document>.state)
        #[arg(long)]
        state: Option<PathBuf>,
        /// Reason for this record (genesis, apply, rollback)
        #[arg(long, value_parser = ["genesis", "apply", "rollback"])]
        reason: Option<String>,
        /// Trusted keys for the receipt sender signature
        #[arg(long)]
        envelope_trust: Option<PathBuf>,
        /// Permit recording a state whose document contains secret material
        #[arg(long)]
        allow_secret_hash: bool,
    },
    /// Verify a state and recompute staleness
    Show {
        /// Document input
        document: PathBuf,
        /// State head path (defaults to <document>.state)
        #[arg(long)]
        state: Option<PathBuf>,
        /// Trusted-keys TOML for the state sidecar
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Lockfile to compare against the recorded hash
        #[arg(long)]
        lockfile: Option<PathBuf>,
        /// Environment snapshot for recomputation
        #[arg(long)]
        env_file: Option<PathBuf>,
        /// Exit 1 when the document or lockfile is stale
        #[arg(long)]
        require_current: bool,
    },
}

#[derive(Subcommand)]
enum OverlayCommands {
    /// Merge two signed overlays into canonical source
    Merge {
        /// Left overlay input
        left: PathBuf,
        /// Right overlay input
        right: PathBuf,
        /// Trusted-keys TOML (Strict validation)
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Write merged canonical source to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Apply a signed overlay to a document
    Apply {
        /// Signed overlay input
        overlay: PathBuf,
        /// Base document input
        document: PathBuf,
        /// Trusted-keys TOML (Strict validation)
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Write redacted result JSON to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write the redacted conflict report to this file instead of stderr
        #[arg(long)]
        report: Option<PathBuf>,
    },
}

/// `active schema ...` subcommands (QUERY.002).
#[derive(Subcommand)]
enum SchemaAction {
    /// Inspect a schema block or one value path
    Inspect {
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// Dotted/index path to inspect (defaults to the schema view).
        /// With a path, only that path's cone is walked (L-P40 §2.4).
        #[arg(long)]
        path: Option<String>,
        /// With `--path`, walk the whole document instead of the cone.
        /// Ignored without `--path`.
        #[arg(long)]
        whole_document: bool,
        /// Output format: json (default) or text (path mode)
        #[arg(long, default_value = "json")]
        format: String,
        /// Verify the root document and its includes against a
        /// trusted-keys file (E032; C-052 signed includes, LANG-C-007
        /// root). Before LANG-C-007 this covered includes only.
        #[arg(long)]
        trust_keys: Option<PathBuf>,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
    },
}

/// `active budget ...` subcommands (QUERY.004).
#[derive(Subcommand)]
enum BudgetAction {
    /// Explain limits, observed usage, and headroom
    Explain {
        /// Input .active file
        #[arg(short, long)]
        from: PathBuf,
        /// Output format: text (default) or json
        #[arg(long, default_value = "text")]
        format: String,
        /// Select a profile by name, overriding the active_profile key
        #[arg(long)]
        profile: Option<String>,
        /// Report one demanded cone's cost instead of the whole document
        /// (L-P40 §3.2): the walk runs `Cone(P)` and `cost_model.demand`
        /// names it. The JSON dashboard carries `cost_model` either way.
        #[arg(long)]
        path: Option<String>,
        /// With `--path`, report the whole document's traversal and
        /// diagnostics instead of the cone (the pre-L-P40 behavior).
        /// Ignored without `--path`.
        #[arg(long)]
        whole_document: bool,
    },
}

/// Lint report formats (LINT.008).
#[derive(Clone, Copy, PartialEq, Eq)]
enum LintFormat {
    Text,
    Json,
    Sarif,
}

impl LintFormat {
    fn parse(value: &str) -> anyhow::Result<Self> {
        match value {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            other => anyhow::bail!("unknown lint format `{other}` (want text|json|sarif)"),
        }
    }
}

/// Shared implementation of `inspect` and `schema inspect` (QUERY.002).
/// One `active doctor` check (INNOVATIONS L-P48).
struct DoctorCheck {
    id: &'static str,
    /// `pass`, `warn`, `fail`, or `skip`.
    status: &'static str,
    detail: String,
}

impl DoctorCheck {
    fn new(id: &'static str, status: &'static str, detail: impl Into<String>) -> Self {
        Self {
            id,
            status,
            detail: detail.into(),
        }
    }
    fn pass(id: &'static str, detail: impl Into<String>) -> Self {
        Self::new(id, "pass", detail)
    }
    fn warn(id: &'static str, detail: impl Into<String>) -> Self {
        Self::new(id, "warn", detail)
    }
    fn fail(id: &'static str, detail: impl Into<String>) -> Self {
        Self::new(id, "fail", detail)
    }
    fn skip(id: &'static str, detail: impl Into<String>) -> Self {
        Self::new(id, "skip", detail)
    }
}

/// Names that may never appear in `active-core`'s dependency closure
/// (DEC-002; mirrors `research_battery::rb_066`).
const NETWORK_BANNED: [&str; 22] = [
    "reqwest",
    "hyper",
    "tokio",
    "mio",
    "socket2",
    "h2",
    "tungstenite",
    "ureq",
    "isahc",
    "curl",
    "curl-sys",
    "openssl",
    "rustls",
    "native-tls",
    "hyper-util",
    "axum",
    "actix-web",
    "actix-rt",
    "warp",
    "rouille",
    "tiny_http",
    "quinn",
];

/// Banned crates present in `active-core`'s lockfile closure (DEC-002:
/// the ban is scoped to the evaluator, dev-dependencies excluded).
fn banned_in_evaluator_closure(manifest_dir: &Path) -> Result<Vec<String>, String> {
    let lock = std::fs::read_to_string(manifest_dir.join("..").join("Cargo.lock"))
        .map_err(|e| format!("cannot read Cargo.lock: {e}"))?;
    let mut deps_of: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut current: Option<String> = None;
    let mut in_deps = false;
    for line in lock.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            current = None;
            in_deps = false;
        } else if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                current = Some(name.to_string());
                deps_of.entry(name.to_string()).or_default();
            }
        } else if line == "dependencies = [" {
            in_deps = true;
        } else if in_deps {
            if line == "]" {
                in_deps = false;
            } else {
                let dep = line.trim_matches(|c| c == '"' || c == ',');
                let dep_name = dep.split_whitespace().next().unwrap_or("").to_string();
                if !dep_name.is_empty() {
                    if let Some(pkg) = &current {
                        deps_of.entry(pkg.clone()).or_default().push(dep_name);
                    }
                }
            }
        }
    }
    let manifest = std::fs::read_to_string(manifest_dir.join("Cargo.toml"))
        .map_err(|e| format!("cannot read Cargo.toml: {e}"))?;
    let read_section = |wanted: &str| -> Vec<String> {
        let mut names = Vec::new();
        let mut on = false;
        for line in manifest.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                on = line == wanted;
            } else if on && !line.starts_with('#') {
                if let Some((name, _)) = line.split_once('=') {
                    names.push(name.trim().trim_matches('"').to_string());
                }
            }
        }
        names
    };
    let dev = read_section("[dev-dependencies]");
    let normal = read_section("[dependencies]");
    let dev_only: Vec<String> = dev.into_iter().filter(|n| !normal.contains(n)).collect();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut queue: Vec<String> = vec!["active-core".to_string()];
    seen.insert("active-core".to_string());
    let mut first_hop = true;
    while let Some(pkg) = queue.pop() {
        if let Some(deps) = deps_of.get(&pkg) {
            for dep in deps {
                if first_hop && dev_only.contains(dep) {
                    continue;
                }
                if seen.insert(dep.clone()) {
                    queue.push(dep.clone());
                }
            }
        }
        first_hop = false;
    }
    Ok(seen
        .into_iter()
        .filter(|n| NETWORK_BANNED.contains(&n.as_str()))
        .collect())
}

/// `active doctor`: check the binary, the language invariants that must
/// hold on any host, and (in a source checkout) the repository state.
/// Prints a report; exits non-zero when any check fails.
///
/// `explicit_path` is true when the caller named `--path`: asking for a
/// specific checkout makes its required files mandatory, so a missing or
/// unreadable manifest, lockfile, or committed FFI header is a failure
/// rather than a skip.
fn run_doctor(root: &Path, explicit_path: bool, format: &str) -> anyhow::Result<()> {
    let mut checks: Vec<DoctorCheck> = Vec::new();

    checks.push(DoctorCheck::pass(
        "version",
        format!(
            "active {} ({} {})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
    ));

    // The binary evaluates a known document to the known value.
    let self_eval = active_core::parse("a = 1\nb = a + 1\n", "doctor");
    match self_eval {
        Ok(module) => {
            let engine = sandboxed_engine(Engine::new());
            match engine.evaluate(&module) {
                Ok((value, _)) => {
                    let json = active_core::convert::value_to_json(&value);
                    if json == serde_json::json!({"a": 1, "b": 2}) {
                        checks.push(DoctorCheck::pass(
                            "self-eval",
                            "a = 1, b = a + 1 -> {a:1,b:2}",
                        ));
                    } else {
                        checks.push(DoctorCheck::fail(
                            "self-eval",
                            format!("unexpected evaluation result: {json}"),
                        ));
                    }
                }
                Err(e) => checks.push(DoctorCheck::fail(
                    "self-eval",
                    format!("evaluation failed: {e}"),
                )),
            }
        }
        Err(d) => checks.push(DoctorCheck::fail(
            "self-eval",
            format!("the shipped parser rejected a valid document: {d:?}"),
        )),
    }

    // The refusal contract: a value that violates its schema must produce
    // an error-severity diagnostic, never a silent success.
    match active_core::parse(
        "schema = {\n  port = Int\n}\nport = \"not an int\"\n",
        "doctor-refusal",
    ) {
        Ok(module) => {
            let engine = sandboxed_engine(Engine::new());
            let refused = match engine.evaluate(&module) {
                Ok((_, diags)) => diags
                    .iter()
                    .any(|d| d.severity == active_core::Severity::Error),
                Err(_) => true,
            };
            if refused {
                checks.push(DoctorCheck::pass(
                    "refusal",
                    "a schema violation reports an error-severity diagnostic",
                ));
            } else {
                checks.push(DoctorCheck::fail(
                    "refusal",
                    "a schema violation produced no error-severity diagnostic",
                ));
            }
        }
        Err(d) => checks.push(DoctorCheck::fail("refusal", format!("parse failed: {d:?}"))),
    }

    // Budgets fail closed: one node under a one-node cap is refused.
    match active_core::parse("a = 1\nb = 2\nc = 3\n", "doctor-budget") {
        Ok(module) => {
            let mut engine = sandboxed_engine(Engine::new());
            engine.budget.max_nodes = 1;
            match engine.evaluate(&module) {
                Err(EvalError::BudgetExceeded { .. }) => checks.push(DoctorCheck::pass(
                    "budgets",
                    "a one-node cap refuses a three-node document",
                )),
                other => checks.push(DoctorCheck::fail(
                    "budgets",
                    format!("a one-node cap did not refuse the document: {other:?}"),
                )),
            }
        }
        Err(d) => checks.push(DoctorCheck::fail("budgets", format!("parse failed: {d:?}"))),
    }

    if Budget::wall_supported() {
        checks.push(DoctorCheck::pass(
            "clock",
            "wall-clock budgets are supported on this target",
        ));
    } else {
        checks.push(DoctorCheck::warn(
            "clock",
            "wall-clock budgets are unavailable on this target; static caps still apply",
        ));
    }

    // Source-checkout checks. A named --path makes them mandatory; the
    // default (cwd) only checks when it looks like a checkout, so an
    // installed binary run from anywhere still reports a useful.
    let manifest = root.join("Cargo.toml");
    let lock = root.join("Cargo.lock");
    let is_checkout = manifest.is_file() && lock.is_file();
    let strict = explicit_path || is_checkout;
    if !is_checkout {
        if strict {
            checks.push(DoctorCheck::fail(
                "source-tree",
                format!(
                    "{} is not a source checkout (Cargo.toml and Cargo.lock both required)",
                    root.display()
                ),
            ));
        } else {
            checks.push(DoctorCheck::skip(
                "source-tree",
                "not a source checkout (pass --path to a repository root to inspect one)",
            ));
        }
    } else {
        let text = std::fs::read_to_string(&manifest).unwrap_or_default();
        let mut on = false;
        let mut workspace_version = None;
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                on = line == "[workspace.package]";
            } else if on {
                if let Some((key, value)) = line.split_once('=') {
                    if key.trim() == "version" {
                        workspace_version = Some(value.trim().trim_matches('"').to_string());
                    }
                }
            }
        }
        match workspace_version {
            Some(version) if version == env!("CARGO_PKG_VERSION") => {
                checks.push(DoctorCheck::pass(
                    "version-source",
                    format!("CLI and workspace agree on {version}"),
                ))
            }
            Some(version) => checks.push(DoctorCheck::fail(
                "version-source",
                format!(
                    "CLI {} but workspace package version {version}",
                    env!("CARGO_PKG_VERSION")
                ),
            )),
            None => checks.push(DoctorCheck::fail(
                "version-source",
                "no [workspace.package] version found",
            )),
        }

        match banned_in_evaluator_closure(&root.join("active-core")) {
            Ok(hits) if hits.is_empty() => checks.push(DoctorCheck::pass(
                "network-closure",
                "no network-capable crate in active-core's dependency closure",
            )),
            Ok(mut hits) => {
                // Deterministic report: HashSet order varies per run.
                hits.sort();
                checks.push(DoctorCheck::fail(
                    "network-closure",
                    format!("network-capable crates in the evaluator's closure: {hits:?}"),
                ))
            }
            Err(e) => checks.push(DoctorCheck::fail("network-closure", e)),
        }

        let header = root.join("active-ffi").join("active.h");
        if header.is_file() {
            checks.push(DoctorCheck::pass(
                "ffi-header",
                "active-ffi/active.h is present; drift gate: cargo test -p active-ffi --test header_drift",
            ));
        } else {
            // The header is committed: a checkout without it is broken.
            checks.push(DoctorCheck::fail(
                "ffi-header",
                "active-ffi/active.h is missing",
            ));
        }

        let wasm = ["pkg-web", "pkg-nodejs"].iter().any(|dir| {
            root.join("active-wasm")
                .join(dir)
                .join("active_wasm_bg.wasm")
                .is_file()
        });
        if wasm {
            checks.push(DoctorCheck::pass(
                "wasm-artifact",
                "a built WASM artifact is present under active-wasm/pkg-*",
            ));
        } else {
            checks.push(DoctorCheck::warn(
                "wasm-artifact",
                "no built WASM artifact (engine.wasm build required; LANG-G-023)",
            ));
        }
    }

    let fails = checks.iter().filter(|c| c.status == "fail").count();
    match format {
        "json" => {
            let items: Vec<serde_json::Value> = checks
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.id,
                        "status": c.status,
                        "detail": c.detail,
                    })
                })
                .collect();
            outln!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": fails == 0,
                    "checks": items,
                }))?
            );
        }
        "text" => {
            for c in &checks {
                outln!("{:<5}{:<18}{}", c.status, c.id, c.detail);
            }
        }
        other => anyhow::bail!("unknown doctor format `{other}` (want text|json)"),
    }
    if fails > 0 {
        anyhow::bail!("doctor found {fails} failing check(s)");
    }
    Ok(())
}

fn run_inspect(
    from: &Path,
    path: Option<&str>,
    whole_document: bool,
    format: &str,
    trust_keys: &Option<PathBuf>,
    profile: &Option<String>,
) -> anyhow::Result<()> {
    let trust = load_trust(trust_keys)?;
    let module = parse_input(from, false, false, &trust)?;
    // Report/material profiles must use the closure's host profile; the
    // CLI --profile is refused under the flag, so it cannot supply it.
    let profile = profile.clone().or_else(|| {
        active_sandbox().and_then(|sandbox| sandbox.profile_override().map(str::to_string))
    });
    let profile = &profile;
    match path {
        None => {
            if format != "json" {
                anyhow::bail!("schema inspection supports --format json only");
            }
            let mut inspected = schema_inspect_with_profile(&module, profile.as_deref())
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            // Schema prose can equal a host value; redact it with the
            // authored + process-env material set.
            let schema_profile = material_profile_with(&module, profile.as_deref())?;
            schema_profile.redact_json(&mut inspected);
            outln!(
                "{}",
                serde_json::to_string_pretty(&inspected).map_err(|e| anyhow::anyhow!("{e}"))?
            );
        }
        Some(path) => {
            let mut evaluation_engine = sandboxed_engine(Engine::new());
            set_profile_override(&mut evaluation_engine, profile.clone());
            // Retain payloads so a payload-resident secret is visible to
            // the taint check; the report strips payloads before output.
            evaluation_engine.materialise_blobs = true;
            evaluation_engine.taint_probe = true;
            // L-P40 §2.4: `inspect --path P` walks the cone `P` (the static
            // phase stays whole-document); `--whole-document` walks it all.
            // One evaluation supplies the tree, redaction seeds, layer
            // provenance, and merge provenance: a second pass would double
            // the wall cost and could diverge on a marginal budget.
            let demand = if whole_document {
                active_core::Demand::All
            } else {
                active_core::Demand::Cone(path.to_string())
            };
            let (value, diagnostics, layers, merges, seeds) = evaluation_engine
                .evaluate_with_layers_merges_and_seeds_demanded(&module, &demand)
                .map_err(|e| {
                    anyhow::anyhow!("cannot evaluate for inspection: {}: {e}", e.code())
                })?;
            // W020 (and any other evaluation warning or notice) describes
            // the walk the report came from; the JSON stays on stdout, the
            // notice goes to stderr so a piped report is unchanged.
            let fallback_file = from.to_string_lossy();
            for diagnostic in &diagnostics {
                if matches!(
                    diagnostic.severity,
                    active_core::Severity::Warning | active_core::Severity::Info
                ) {
                    report(diagnostic, &fallback_file);
                }
            }
            // L-P45: derive the effect record from the same evaluation's
            // graph and provenance, then attach it to the report.
            let material =
                active_core::secret::SecretProfile::for_engine(&module, &evaluation_engine, &seeds);
            let effects =
                active_core::effects::effect_map(&module, &layers, Some(&merges), Some(&material));
            let mut report = active_core::convert::inspect_path_with_layers_and_merges(
                &module,
                &value,
                path,
                profile.as_deref(),
                Some(&evaluation_engine.env),
                Some(&seeds),
                &layers,
                Some(&merges),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            // The inspect report is a serialisation boundary. If the
            // effect record says `contains-secret`, the value must
            // already be redacted; a raw material value refuses (E053)
            // rather than being emitted.
            if let active_core::effects::EffectsView::Known(record) = effects.view(path) {
                if record
                    .set
                    .contains(active_core::effects::EffectSet::CONTAINS_SECRET)
                {
                    let rendered = serde_json::to_string(&report["value"]).unwrap_or_default();
                    let redacted = material.is_redacted(&rendered);
                    active_core::effects::check_secret_boundary(
                        &active_core::effects::EffectsView::Known(record),
                        redacted,
                    )
                    .map_err(|message| {
                        let safe_path = material.redact_path(path);
                        anyhow::anyhow!("E053: {message} at path `{safe_path}`")
                    })?;
                }
            }
            active_core::effects::attach(&mut report, Some(&effects), path);
            match format {
                "json" => outln!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| anyhow::anyhow!("{e}"))?
                ),
                "text" => out!("{}", active_core::convert::render_inspection_text(&report)),
                other => anyhow::bail!("unknown inspect format `{other}` (want json|text)"),
            }
        }
    }
    Ok(())
}

fn options(resilient: bool, allow_parent_escapes: bool) -> ParseOptions {
    with_parse_limits(ParseOptions {
        resilient,
        allow_parent_escapes,
        ..ParseOptions::default()
    })
}

/// Parse options carrying an include lock (L-P03): include resolution
/// verifies each file against the pinned content hash.
fn options_with_lock(
    resilient: bool,
    allow_parent_escapes: bool,
    lock: Option<active_core::provenance::IncludeLock>,
    store: Option<PathBuf>,
) -> ParseOptions {
    let mut options = options(resilient, allow_parent_escapes);
    options.include_lock = lock;
    options.include_store = store;
    options
}

/// Load a trusted-keys file for overlay enforcement (C-052), or
/// nothing when the flag is absent (legacy behavior preserved).
fn load_trust(path: &Option<PathBuf>) -> anyhow::Result<Option<active_core::sign::TrustedKeys>> {
    match path {
        None => Ok(None),
        Some(file) => {
            let text = std::fs::read_to_string(file)
                .map_err(|e| anyhow::anyhow!("cannot read trust file {}: {e}", file.display()))?;
            active_core::sign::load_trusted_keys(&text)
                .map(Some)
                .map_err(|e| anyhow::anyhow!("{e}"))
        }
    }
}

/// Largest lockfile the CLI will read. A lockfile is a small provenance
/// document; an attacker-supplied sibling under `--trust-keys` must not
/// turn evaluation into an unbounded read.
const MAX_LOCKFILE_BYTES: u64 = 1 << 20;

/// Read and size-check one lockfile, then verify its recorded file
/// hashes (LANG-I-002c) before it can influence evaluation.
fn read_lockfile(
    path: &std::path::Path,
    expected_main: &std::path::Path,
    restrict_root: Option<&std::path::Path>,
) -> anyhow::Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|e| anyhow::anyhow!("cannot read lockfile {}: {e}", path.display()))?;
    let mut text = String::new();
    // Read through a hard cap so a lockfile swapped after open cannot
    // outgrow the bound between a stat and the read.
    file.take(MAX_LOCKFILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| anyhow::anyhow!("cannot read lockfile {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_LOCKFILE_BYTES {
        return Err(anyhow::anyhow!(
            "lockfile {} exceeds the {} byte limit",
            path.display(),
            MAX_LOCKFILE_BYTES
        ));
    }
    // Relative recorded paths resolve against the lockfile's directory,
    // and a lock naming another main document is refused (L-P03).
    active_core::provenance::verify_lockfile_files_scoped(
        &text,
        path.parent(),
        Some(expected_main),
        restrict_root,
    )
    .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    Ok(text)
}

/// Read an explicit lockfile and pick its resolution mode (L-P03). A
/// lockfile with spelling pins enforces them; a v1 lockfile written
/// before those existed resolves legacy content hashes in warn mode,
/// because it cannot name the includes it did not see. `parse` derives
/// the mode from the pins it found.
fn explicit_include_lock(
    path: &std::path::Path,
    expected_main: &std::path::Path,
    restrict_root: Option<&std::path::Path>,
) -> anyhow::Result<active_core::provenance::IncludeLock> {
    let text = read_lockfile(path, expected_main, restrict_root)?;
    active_core::provenance::IncludeLock::parse(&text).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Discover the sibling `active-lock.toml` used by trusted evaluation
/// (L-P03). Trust defaults to the lock when one exists; with none, the
/// established signature-only behavior is unchanged.
fn sibling_include_lock(
    file: &std::path::Path,
) -> anyhow::Result<Option<active_core::provenance::IncludeLock>> {
    let sibling = file.with_file_name("active-lock.toml");
    if !sibling.is_file() {
        return Ok(None);
    }
    Ok(Some(explicit_include_lock(&sibling, file, file.parent())?))
}

/// Parse a file, enforcing overlay signatures when trust is set, and
/// resolving includes against the sibling lockfile when one exists
/// (L-P03) so every trusted surface agrees with `eval`.
fn parse_input(
    file: &std::path::Path,
    resilient: bool,
    allow_parent_escapes: bool,
    trust: &Option<active_core::sign::TrustedKeys>,
) -> anyhow::Result<active_core::Module> {
    let name = file.to_string_lossy().to_string();
    let lock = match trust {
        Some(_) => sibling_include_lock(file)?,
        None => None,
    };
    let options = options_with_lock(resilient, allow_parent_escapes, lock, None);
    let result = if SANDBOX.with(|slot| slot.borrow().is_some()) {
        parse_maybe_sandboxed(file, options)
    } else {
        match trust {
            Some(keys) => active_core::parse_file_with_trust(file, options, keys),
            None => parse_file(file, options),
        }
    };
    result.map_err(|diags| {
        for d in &diags {
            report(d, &name);
        }
        anyhow::anyhow!("parse failed")
    })
}

/// Parse with signature enforcement but WITHOUT lockfile pins. Maintenance
/// commands (`lock`, `repair`) must be able to read a stale tree to
/// refresh or repair it; inline `sha256:` pins still apply because they
/// live in the document. Pin enforcement for lockfiles belongs to
/// evaluation surfaces.
fn parse_input_unpinned(
    file: &std::path::Path,
    resilient: bool,
    allow_parent_escapes: bool,
    trust: &Option<active_core::sign::TrustedKeys>,
    store: Option<PathBuf>,
) -> anyhow::Result<active_core::Module> {
    let name = file.to_string_lossy().to_string();
    let mut options = options(resilient, allow_parent_escapes);
    options.include_store = store;
    let result = if SANDBOX.with(|slot| slot.borrow().is_some()) {
        parse_maybe_sandboxed(file, options)
    } else {
        match trust {
            Some(keys) => active_core::parse_file_with_trust(file, options, keys),
            None => parse_file(file, options),
        }
    };
    result.map_err(|diags| {
        for d in &diags {
            report(d, &name);
        }
        anyhow::anyhow!("parse failed")
    })
}

/// Parse for the eval path, keeping the diagnostics on failure so a
/// requested audit can record them before the error propagates
/// (LANG-F-010). Read surfaces keep `parse_input` (pins enforced) or
/// `parse_input_unpinned` (maintenance only); both report and discard
/// the diagnostics. Carries an include lock (L-P03).
fn parse_input_or_diags_locked(
    file: &std::path::Path,
    resilient: bool,
    allow_parent_escapes: bool,
    trust: &Option<active_core::sign::TrustedKeys>,
    lock: Option<active_core::provenance::IncludeLock>,
    store: Option<PathBuf>,
) -> Result<active_core::Module, Vec<active_core::Diagnostic>> {
    let options = options_with_lock(resilient, allow_parent_escapes, lock, store);
    if SANDBOX.with(|slot| slot.borrow().is_some()) {
        return parse_maybe_sandboxed(file, options);
    }
    match trust {
        Some(keys) => active_core::parse_file_with_trust(file, options, keys),
        None => parse_file(file, options),
    }
}

/// Join a list for a diagnostic, capping untrusted length. A hostile
/// capability declaration must not become a megabyte error line.
fn capped_list(items: &[&str]) -> String {
    const SHOWN: usize = 20;
    let mut text = items
        .iter()
        .take(SHOWN)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > SHOWN {
        text.push_str(&format!(" (+{} more)", items.len() - SHOWN));
    }
    text
}

/// Negotiation handshake (PROPOSAL §6.3, CHECKLIST CAP.003): verify a
/// document's declared capabilities against the host's advertised
/// tools. Anything declared but not offered is refused, fail-closed,
/// before evaluation. Prints the verdict; Ok(()) only when nothing
/// is refused.
fn check_declared_against(
    file: &std::path::Path,
    descriptor: &serde_json::Value,
) -> anyhow::Result<()> {
    let name = file.to_string_lossy().to_string();
    let module = parse_input(file, false, false, &None)?;
    let host_tools: Vec<&str> = descriptor
        .get("tools")
        .and_then(|t| t.as_array())
        .map(|tools| {
            tools
                .iter()
                .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
                .collect()
        })
        .unwrap_or_default();
    let refused = active_core::convert::refused_capabilities(&module.capabilities, &host_tools);
    if refused.is_empty() {
        if module.capabilities.is_empty() {
            outln!("capabilities ok (none declared)");
        } else {
            outln!(
                "capabilities ok: {}",
                capped_list(
                    &module
                        .capabilities
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                )
            );
        }
        let _ = name;
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "host refuses capabilities: {} (document {name} declares them, this host does not offer them)",
            capped_list(&refused)
        ))
    }
}

/// Drop retained blob payloads for hashing: the audit result must be
/// stable across `--materialise-blobs` (identity is the content).
fn strip_blob_payloads(value: &active_core::Value) -> active_core::Value {
    active_core::convert::strip_blob_payloads(value)
}

/// True when the arena builds any content-addressed value.
fn module_has_blobs(module: &active_core::Module) -> bool {
    module
        .arena
        .iter()
        .any(|node| matches!(node, active_core::ir::Node::ContentAddressed { .. }))
}

/// Evaluate an in-memory source in the given file context and report
/// whether it is clean plus its sorted diagnostic codes. Used by partial
/// repair so the reported verdict describes the applied subset.
/// Whether a path is `prefix` or lies below it (a segment boundary, not
/// a string prefix: `server` does not match `serverBackup`).
fn path_matches(path: &str, prefix: &str) -> bool {
    path == prefix || {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('['))
    }
}

/// Lowercase severity name for machine-readable verdicts.
fn severity_name(severity: active_core::diag::Severity) -> &'static str {
    match severity {
        active_core::diag::Severity::Error => "error",
        active_core::diag::Severity::Warning => "warning",
        active_core::diag::Severity::Info => "info",
        active_core::diag::Severity::Hint => "hint",
    }
}

/// Structured findings for `gate` and `propose` output.
fn findings_json(findings: &[test_runner::Finding]) -> Vec<serde_json::Value> {
    findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "check": finding.check,
                "severity": severity_name(finding.severity()),
                "codes": finding.codes,
                "count": finding.count,
                "detail": finding.detail,
            })
        })
        .collect()
}

/// Run the caller's generator (L-P62): the prose request on stdin, the
/// candidate on stdout. A non-zero exit is a generation failure, never a
/// rejection.
fn run_generator(command: &str, request: &str) -> anyhow::Result<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    const MAX_OUTPUT: usize = 8 << 20;
    const MAX_ERROR: usize = 64 << 10;
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);
    // Windows runs the command from a temporary `.cmd` file so quoting
    // behaves like a batch line: a bare `cmd /C "<command>"` argument
    // cannot carry a quoted path reliably through the standard process
    // API. Unix uses `sh -c`.
    #[cfg(windows)]
    let (mut cmd, script) = {
        let mut created = None;
        for attempt in 0..8u32 {
            let script = std::env::temp_dir()
                .join(format!("active-generator-{attempt}-{}.cmd", random_token()));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            match options.open(&script) {
                Ok(mut file) => {
                    file.write_all(format!("@echo off\r\n{command}\r\n").as_bytes())
                        .map_err(|e| anyhow::anyhow!("cannot write generator script: {e}"))?;
                    drop(file);
                    created = Some(script);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    anyhow::bail!("cannot create a generator script: {error}");
                }
            }
        }
        let script = created.ok_or_else(|| anyhow::anyhow!("cannot create a generator script"))?;
        let mut cmd = Command::new("cmd");
        cmd.args(["/D", "/C"]).arg(&script);
        (cmd, Some(script))
    };
    #[cfg(not(windows))]
    let (mut cmd, script) = {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(command);
        (cmd, None)
    };
    // Removed on every exit path, including a spawn or wait error.
    let _script_guard = RemoveOnDrop(script.clone());
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("cannot start generator: {e}"))?;
    // Streams are drained on their own threads with hard caps, so a
    // chatty generator cannot deadlock us on a full pipe and cannot make
    // us allocate without bound; the request is written on its own thread
    // so a generator that never reads stdin cannot block us either.
    let mut stdin = child.stdin.take();
    let request_bytes = request.as_bytes().to_vec();
    let stdin_thread = std::thread::spawn(move || {
        if let Some(mut stdin) = stdin.take() {
            let _ = stdin.write_all(&request_bytes);
        }
    });
    let (tx, rx) = mpsc::channel::<(&'static str, Vec<u8>, usize)>();
    if let Some(stdout) = child.stdout.take() {
        let tx = tx.clone();
        std::thread::spawn(move || drain_stream("stdout", stdout, MAX_OUTPUT, tx));
    }
    if let Some(stderr) = child.stderr.take() {
        let tx = tx.clone();
        std::thread::spawn(move || drain_stream("stderr", stderr, MAX_ERROR, tx));
    }
    drop(tx);
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| anyhow::anyhow!("generator failed: {e}"))?
        {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            return Err(anyhow::anyhow!(
                "generator did not finish within {} seconds",
                DEADLINE.as_secs()
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    };
    let _ = stdin_thread.join();
    let mut stdout_bytes: Vec<u8> = Vec::new();
    let mut stdout_total = 0usize;
    let mut stderr_total = 0usize;
    let mut seen_stdout = false;
    let mut seen_stderr = false;
    let drain_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !(seen_stdout && seen_stderr) {
        let left = drain_deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match rx.recv_timeout(left) {
            Ok(("stdout", bytes, total)) => {
                stdout_bytes = bytes;
                stdout_total = total;
                seen_stdout = true;
            }
            Ok((_, _, total)) => {
                stderr_total = total;
                seen_stderr = true;
            }
            Err(_) => break,
        }
    }
    if !seen_stdout {
        anyhow::bail!("generator output stream closed without a result");
    }
    if stdout_total > MAX_OUTPUT {
        anyhow::bail!("generator output exceeds {MAX_OUTPUT} bytes");
    }
    if !status.success() {
        anyhow::bail!(
            "generator exited with status {:?} ({} bytes on stderr)",
            status.code(),
            stderr_total
        );
    }
    String::from_utf8(stdout_bytes).map_err(|_| anyhow::anyhow!("generator output is not UTF-8"))
}

// ----------------------------------------------------------------------
// L-T05: stdio document transport (`active serve`)
// ----------------------------------------------------------------------

/// Read length-prefixed request frames from stdin and write one response
/// frame per request. The cap is checked from the length prefix before
/// any payload allocation; an oversized frame is answered with a clean
/// diagnostic and the stream stops (it cannot be resynchronized).
fn serve_stdio(
    profile: &Option<String>,
    budget: active_core::eval::Budget,
    max_frame: usize,
    budget_label: &str,
) -> anyhow::Result<()> {
    use std::io::{Read, Write};
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    loop {
        let mut header = [0u8; 4];
        // A zero-byte read is a clean EOF; a partial header is a torn
        // stream and ends the server non-zero with no frame (the client
        // must not see a clean shutdown for a dropped request).
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) => {
                return Err(anyhow::anyhow!("cannot read a frame header: {error}"));
            }
        }
        reader
            .read_exact(&mut header[1..])
            .map_err(|_| anyhow::anyhow!("truncated frame header"))?;
        let len = u32::from_le_bytes(header) as usize;
        if len > max_frame {
            let frame = serde_json::json!({
                "id": serde_json::Value::Null,
                "error": {
                    "code": "E029",
                    "message": format!("frame is {len} bytes; the limit is {max_frame}"),
                },
            });
            write_frame(&mut writer, &serde_json::to_vec(&frame)?)?;
            writer.flush()?;
            return Ok(());
        }
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(len)
            .map_err(|_| anyhow::anyhow!("cannot allocate a {len}-byte frame payload"))?;
        payload.resize(len, 0);
        reader
            .read_exact(&mut payload)
            .map_err(|e| anyhow::anyhow!("cannot read a frame payload: {e}"))?;
        let response = serve_request(&payload, profile, budget, max_frame, budget_label);
        write_frame(&mut writer, &response)?;
        writer.flush()?;
    }
}

fn write_frame(writer: &mut impl std::io::Write, payload: &[u8]) -> anyhow::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| anyhow::anyhow!("response exceeds the frame-length field"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    Ok(())
}

/// An error frame that always fits the cap: a large echoed `id` would
/// otherwise make the refusal itself unframable, so the fallback drops the
/// id before giving up. Never returns an empty frame.
fn serve_error_frame(
    id: serde_json::Value,
    code: &str,
    message: &str,
    max_frame: usize,
) -> Vec<u8> {
    let build = |id: serde_json::Value| {
        serde_json::to_vec(&serde_json::json!({
            "id": id,
            "error": { "code": code, "message": message },
        }))
        .unwrap_or_default()
    };
    let bytes = build(id);
    if bytes.len() <= max_frame && !bytes.is_empty() {
        return bytes;
    }
    let fallback = build(serde_json::Value::Null);
    if fallback.len() <= max_frame && !fallback.is_empty() {
        return fallback;
    }
    // The message is fixed and short, and the cap is at least 256; this
    // is unreachable for a valid cap but must never emit a zero-length
    // frame.
    br#"{"id":null,"error":{"code":"E029","message":"frame too large"}}"#.to_vec()
}

fn serve_request(
    payload: &[u8],
    profile: &Option<String>,
    budget: active_core::eval::Budget,
    max_frame: usize,
    budget_label: &str,
) -> Vec<u8> {
    let request: serde_json::Value = match serde_json::from_slice(payload) {
        Ok(value) => value,
        Err(_) => {
            return serve_error_frame(
                serde_json::Value::Null,
                "E017",
                "request is not valid JSON",
                max_frame,
            )
        }
    };
    let id = request
        .get("id")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    if matches!(
        id,
        serde_json::Value::Array(_) | serde_json::Value::Object(_)
    ) {
        return serve_error_frame(
            serde_json::Value::Null,
            "E017",
            "request `id` must be a JSON scalar",
            max_frame,
        );
    }
    let Some(source) = request.get("source").and_then(|value| value.as_str()) else {
        return serve_error_frame(id, "E017", "request needs a string `source`", max_frame);
    };
    let name = match request.get("name") {
        None | Some(serde_json::Value::Null) => "serve".to_string(),
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(_) => {
            return serve_error_frame(id, "E017", "request `name` must be a string", max_frame);
        }
    };
    let mut env = std::collections::HashMap::new();
    match request.get("env") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Object(map)) => {
            for (key, value) in map {
                let Some(text) = value.as_str() else {
                    return serve_error_frame(
                        id,
                        "E017",
                        "request `env` values must be strings",
                        max_frame,
                    );
                };
                env.insert(key.clone(), text.to_string());
            }
        }
        Some(_) => {
            return serve_error_frame(id, "E017", "request `env` must be an object", max_frame);
        }
    }
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    set_profile_override(&mut engine, profile.clone());
    engine.budget = budget;
    // L-P35 review H6: `serve --capability` narrows every request, not
    // just the local command surfaces.
    engine.capabilities = held_authority();
    let engine = engine.with_env(env);
    let envelope = serve_evaluate(source, &name, &engine, budget_label);
    if envelope.is_null() {
        return serve_error_frame(id, "E029", "cannot render the response envelope", max_frame);
    }
    let frame = serde_json::json!({ "id": id, "envelope": envelope });
    let bytes = serde_json::to_vec(&frame).unwrap_or_default();
    if bytes.len() > max_frame {
        return serve_error_frame(id, "E029", "response exceeds the frame limit", max_frame);
    }
    bytes
}

/// Evaluate one document and produce the shared L-T06 envelope: the same
/// shape, hash binding, and redaction every other transport uses.
fn serve_evaluate(
    source: &str,
    name: &str,
    engine: &Engine,
    budget_label: &str,
) -> serde_json::Value {
    // The process-wide parse limits (`--max-input-bytes`,
    // `--parse-wall-ms`) apply here like every other parse path.
    let options = crate::with_parse_limits(ParseOptions::default());
    // Budget before parse: an oversized document is refused with the
    // shipped parse diagnostic, without tokenizing a byte.
    if options.max_input_bytes != 0 && source.len() > options.max_input_bytes {
        let codes = vec!["E029".to_string()];
        let receipt = serve_failure_receipt(None, &engine.budget, codes, "parse", budget_label);
        // No module parsed, so the producer can only claim what it holds.
        return render_envelope_v2(EnvelopeV2 {
            budget_profile: budget_label,
            granted: held_authority(),
            tainted: false,
            payload: serde_json::Value::Null,
            result: None,
            receipt,
            sender: None,
        })
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(serde_json::Value::Null);
    }
    // Hermetic: no include reads (an `include` is E015, not a file read)
    // and no ambient environment (only the request's explicit `env`).
    let hermetic_options = ParseOptions {
        enable_includes: false,
        resolve_includes: false,
        ..options
    };
    let module = match active_core::parse_with(source, name, hermetic_options) {
        Ok(module) => module,
        Err(diagnostics) => {
            let codes: Vec<String> = diagnostics.iter().map(|d| d.code.clone()).collect();
            let receipt = serve_failure_receipt(None, &engine.budget, codes, "parse", budget_label);
            return render_envelope_v2(EnvelopeV2 {
                budget_profile: budget_label,
                granted: held_authority(),
                tainted: false,
                payload: serde_json::Value::Null,
                result: None,
                receipt,
                sender: None,
            })
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or(serde_json::Value::Null);
        }
    };
    // An explicit selector wins even when it is unknown (eval then fails
    // W002); falling back to the document's selector here would bind a
    // profile the evaluator never used.
    let effective_profile = match &engine.profile_override {
        Some(name) => module.profiles.contains_key(name).then(|| name.clone()),
        None => active_core::secret::active_profile_name(&module)
            .filter(|name| module.profiles.contains_key(name)),
    };
    // Runtime secrets (a let-bound copy, a computed value, a lazy env
    // lookup) only appear in the seeds; redaction without them leaks a
    // value eval redacts. The analysis is also refused when it hit its
    // own bounds: a truncated profile may lie.
    let (evaluated, seeds, codes, failure) = match engine.evaluate_with_seeds(&module) {
        Ok((value, diagnostics, seeds)) => {
            let codes: Vec<String> = diagnostics.iter().map(|d| d.code.clone()).collect();
            let failed = had_failure(&diagnostics, engine.resilient);
            (
                Some(value),
                Some(seeds),
                codes,
                if failed { Some("validation") } else { None },
            )
        }
        Err(active_core::EvalError::ValidationFailed { diagnostics }) => {
            let codes: Vec<String> = diagnostics.iter().map(|d| d.code.clone()).collect();
            (None, None, codes, Some("validation"))
        }
        Err(error) => {
            // Keep the progressive warnings eval prints: a budget trip
            // carries the W013/X-code pair, and the code alone reads as a
            // different failure.
            let mut codes: Vec<String> = error
                .attached_warnings()
                .iter()
                .map(|d| d.code.clone())
                .collect();
            codes.push(error.code().to_string());
            let class = if error.code().starts_with('X') {
                "budget"
            } else {
                "other"
            };
            (None, None, codes, Some(class))
        }
    };
    let failed = failure.is_some();
    let mut payload = active_core::Value::Null;
    let mut payload_json = serde_json::Value::Null;
    let mut tainted = false;
    // A material selector must not be written in cleartext (eval H-04)
    // and a truncated secret analysis may lie: both refuse the envelope.
    let selectors_material = |profile: &active_core::secret::SecretProfile| {
        [
            effective_profile.as_deref(),
            active_core::envelope::document_schema_version(&module).as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|text| profile.is_material_text(text) || profile.redact_text(text).is_some())
    };
    let mut refusal: Option<(&'static str, &'static str)> = None;
    if let Some(seeds) = &seeds {
        match complete_profile(active_core::secret::SecretProfile::for_engine(
            &module, engine, seeds,
        )) {
            Ok(profile) => {
                if selectors_material(&profile) {
                    refusal = Some(("E027", "other"));
                } else if !failed {
                    if let Some(value) = &evaluated {
                        payload = active_core::convert::redact_value(&profile, value).into_value();
                        payload_json = serde_json::from_str(
                            &active_core::convert::value_to_pretty_json(&payload),
                        )
                        .unwrap_or(serde_json::Value::Null);
                        tainted = active_core::envelope::payload_tainted(&payload);
                    }
                }
            }
            // The analysis hit its own bounds; a benign value might be
            // redacted or a material one missed. Refuse.
            Err(_) => refusal = Some(("E029", "budget")),
        }
    } else if failed {
        let profile = active_core::secret::SecretProfile::with_context(
            &module,
            effective_profile.as_deref(),
            Some(&engine.env),
            None,
        );
        if selectors_material(&profile) {
            refusal = Some(("E027", "other"));
        }
    }
    let receipt = if let Some((code, class)) = refusal {
        let mut refusal_codes = codes.clone();
        if !refusal_codes.iter().any(|existing| existing == code) {
            refusal_codes.push(code.to_string());
        }
        serve_failure_receipt(
            Some(&module),
            &engine.budget,
            refusal_codes,
            class,
            budget_label,
        )
    } else {
        outcome_receipt(
            &module,
            effective_profile.as_deref(),
            &engine.budget,
            &payload,
            Some(&payload),
            budget_label,
            &codes,
            failed,
            failure.unwrap_or("other"),
        )
    };
    let refused =
        refusal.is_some() || receipt.get("outcome").and_then(|v| v.as_str()) == Some("failed");
    let result = if refused {
        None
    } else {
        receipt
            .get("result")
            .and_then(|value| value.as_str())
            .map(str::to_string)
    };
    if refused {
        payload_json = serde_json::Value::Null;
        tainted = false;
    }
    render_envelope_v2(EnvelopeV2 {
        budget_profile: budget_label,
        granted: producer_granted(&module),
        tainted,
        payload: payload_json,
        result: result.as_deref(),
        receipt,
        sender: None,
    })
    .ok()
    .and_then(|text| serde_json::from_str(&text).ok())
    .unwrap_or(serde_json::Value::Null)
}

/// A failed-attempt receipt for a refusal that never reaches
/// `outcome_receipt` (pre-parse, parse failure, material selector,
/// truncated analysis). It carries the resolved budget and, when the
/// document parsed, its mode; it never carries a value or a selector.
fn serve_failure_receipt(
    module: Option<&active_core::Module>,
    budget: &active_core::eval::Budget,
    codes: Vec<String>,
    failure_class: &str,
    budget_label: &str,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("outcome".into(), serde_json::json!("failed"));
    map.insert("failure_class".into(), serde_json::json!(failure_class));
    map.insert("capability".into(), serde_json::json!(budget_label));
    if let Some(module) = module {
        map.insert(
            "mode".into(),
            serde_json::json!(match module.mode {
                active_core::Mode::Config => "config",
                active_core::Mode::Data => "data",
            }),
        );
    }
    map.insert("budget".into(), receipt_budget(budget));
    map.insert("diagnostics".into(), serde_json::json!(codes));
    map.insert(
        "effects".into(),
        serde_json::Value::String("unknown".to_string()),
    );
    // L-P64 gas is emitted by a path that has the evaluator's complete
    // runtime secret profile (budget explain / the eval envelope). A
    // pre-evaluation refusal here has no seeds, and a static analysis
    // would leak env-secret key text and unclamped lengths; omit it
    // rather than emit a misleading bill.
    serde_json::Value::Object(map)
}

/// The resolved budget block a receipt records.
fn receipt_budget(budget: &active_core::eval::Budget) -> serde_json::Value {
    let resolved = budget.resolve();
    serde_json::json!({
        "nodes": resolved.max_nodes,
        "depth": resolved.max_depth,
        "array_len": resolved.max_array_len,
        "keys": resolved.max_keys,
        "wall_ms": resolved.max_wall_ms,
        "value_size": resolved.max_value_size,
        "total_size": resolved.max_total_value_size,
    })
}

/// L-P41: the effective parse input cap for a source read (the process-wide
/// limit, which `--max-input-bytes` may raise or disable).
fn parse_input_cap() -> u64 {
    PARSE_LIMITS
        .get()
        .map(|(bytes, _)| *bytes as u64)
        .unwrap_or(active_core::parser::DEFAULT_MAX_INPUT_BYTES as u64)
}

fn source_verdict(
    engine: &Engine,
    source: &str,
    file: &std::path::Path,
    allow_parent_escapes: bool,
) -> (bool, Vec<String>, bool) {
    // Mirror the repair loop exactly: `ParseOptions::strict()` (no CLI
    // limit overrides, which the loop does not apply either) plus the
    // caller's include policy, so a partial verdict can never disagree
    // with the loop about what the document is.
    let mut options = ParseOptions::strict();
    options.enable_includes = true;
    options.allow_parent_escapes = allow_parent_escapes;
    let name = file.to_string_lossy();
    let (module, parse_diags) =
        active_core::parse_text_recovering_with_file(source, &name, options, file);
    // `final_codes` convention (RepairOutcome): parse failures carry bare
    // codes, evaluation diagnostics carry `CODE@path`, and only blocking
    // severities count toward `clean`.
    let mut codes: Vec<String> = parse_diags.iter().map(|d| d.code.clone()).collect();
    if parse_diags.is_empty() {
        let blocking = |d: &active_core::Diagnostic| {
            matches!(
                d.severity,
                active_core::diag::Severity::Error | active_core::diag::Severity::Warning
            )
        };
        let code_of = |d: &active_core::Diagnostic| {
            format!(
                "{}{}",
                d.code,
                d.path
                    .as_deref()
                    .map(|p| format!("@{p}"))
                    .unwrap_or_default()
            )
        };
        match engine.evaluate(&module) {
            Ok((_, diags)) => codes.extend(diags.iter().filter(|d| blocking(d)).map(code_of)),
            // Strict validation surfaces its diagnostics inside the
            // error; keep their paths so the verdict names the failing
            // location, exactly as the Ok path does.
            Err(active_core::EvalError::ValidationFailed { diagnostics }) => {
                codes.extend(diagnostics.iter().filter(|d| blocking(d)).map(code_of));
            }
            Err(e) => codes.push(e.code().to_string()),
        }
    }
    codes.sort();
    codes.dedup();
    (codes.is_empty(), codes, parse_diags.is_empty())
}

/// L-P41: refuse to overwrite an in-place repair target when its bytes
/// changed since the command read them. The window between this check and
/// the atomic rename is the documented external-writer residual.
fn verify_unchanged(path: &Path, expected: &[u8]) -> anyhow::Result<()> {
    let current = read_capped(path, parse_input_cap())
        .map_err(|e| anyhow::anyhow!("cannot re-read {}: {e}", display_path(path)))?;
    if current != expected {
        anyhow::bail!(
            "refusing to overwrite {}: the input changed since it was read",
            display_path(path)
        );
    }
    Ok(())
}

/// Drain one generator stream with a hard cap, reporting the kept bytes
/// and the total read (so an oversize stream is detected after it is
/// fully drained, never by blocking the child on a full pipe).
fn drain_stream<R: std::io::Read>(
    name: &'static str,
    mut stream: R,
    cap: usize,
    tx: std::sync::mpsc::Sender<(&'static str, Vec<u8>, usize)>,
) {
    let mut kept: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                total += read;
                let room = cap.saturating_sub(kept.len());
                if room > 0 {
                    kept.extend_from_slice(&chunk[..read.min(room)]);
                }
            }
            Err(_) => break,
        }
    }
    let _ = tx.send((name, kept, total));
}

/// A 128-bit unpredictable token for temporary names: `RandomState` is
/// seeded per instance, so two hashers give independent outputs. A
/// squatter cannot pre-create the names we pick.
fn random_token() -> u128 {
    use std::hash::{BuildHasher, Hasher};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let state = std::collections::hash_map::RandomState::new();
    let mut time_hasher = state.build_hasher();
    time_hasher.write_u64(nanos);
    let mut process_hasher = state.build_hasher();
    process_hasher.write_u32(std::process::id());
    ((time_hasher.finish() as u128) << 64) | process_hasher.finish() as u128
}

/// Removes a file when it leaves scope, including early error returns.
struct RemoveOnDrop(Option<std::path::PathBuf>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The directory that anchors include resolution and lint discovery for/// a path: its parent, or the current directory for a bare file name (an
/// empty parent is not the process directory).
fn parent_dir(path: &std::path::Path) -> Option<std::path::PathBuf> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => Some(parent.to_path_buf()),
        _ => std::env::current_dir().ok(),
    }
}

/// A hidden, exclusively-created candidate copy (L-P62). Holds the open
/// handle so every rewrite goes to the inode we created, and removes the
/// file on every exit path (including an early error). Hidden files are
/// skipped by `active test` walks, so a concurrent run cannot see it.
struct TempCandidate {
    path: std::path::PathBuf,
    file: std::fs::File,
}

impl TempCandidate {
    fn create(dir: &std::path::Path) -> anyhow::Result<Self> {
        for attempt in 0..8u32 {
            let path = dir.join(format!(
                ".active-propose-{}-{attempt}.active",
                random_token()
            ));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).read(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => return Ok(Self { path, file }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    anyhow::bail!("cannot create {}: {error}", path.display());
                }
            }
        }
        anyhow::bail!("cannot create a temporary candidate in {}", dir.display())
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn write(&self, text: &str) -> anyhow::Result<()> {
        use std::io::{Seek, Write};
        let mut file = &self.file;
        file.set_len(0)?;
        file.seek(std::io::SeekFrom::Start(0))?;
        file.write_all(text.as_bytes())?;
        file.flush()?;
        Ok(())
    }
}

impl Drop for TempCandidate {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Write a file atomically, refusing to replace an existing one unless
/// `force`. The bytes land in a fresh sibling file (created exclusively)
/// and are renamed over the target, so a symlink planted at the target is
/// replaced as a link, never followed to its destination.
fn write_checked(path: &std::path::Path, force: bool, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    if !force && std::fs::symlink_metadata(path).is_ok() {
        anyhow::bail!(
            "{} already exists (pass --force to replace it)",
            path.display()
        );
    }
    let mut tmp = path.to_path_buf();
    let name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "active".to_string()),
        random_token()
    );
    tmp.set_file_name(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", tmp.display()))?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.flush())
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", tmp.display()));
    drop(file);
    if let Err(error) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if !force {
        // Atomic no-replace: the link fails if the destination exists
        // (a file or a symlink), so a racer that creates the target
        // after the check still cannot be overwritten.
        std::fs::hard_link(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            anyhow::anyhow!(
                "cannot write {}: {e} (pass --force to replace it)",
                path.display()
            )
        })?;
        let _ = std::fs::remove_file(&tmp);
        return Ok(());
    }
    // Replace the directory entry (not a symlink target) before the
    // rename; the rename itself also replaces atomically.
    let _ = std::fs::remove_file(path);
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        anyhow::anyhow!("cannot write {}: {e}", path.display())
    })
}

/// The authority this process holds: the `--capability` set when given,
/// else all five (an unconstrained local run). L-P35 review M2/M5.
fn held_authority() -> active_core::CapabilitySet {
    HELD_CAPABILITIES
        .get()
        .copied()
        .unwrap_or_else(active_core::CapabilitySet::all)
}

/// The authority a producer may claim for `module`: the document's declared
/// set when present (it may only narrow), else what the process holds. A
/// declared set the process does not hold falls back to the held set: a
/// relay that advertised a grant it never had would widen the chain
/// (L-P35 review M5).
fn producer_granted(module: &active_core::Module) -> active_core::CapabilitySet {
    active_core::envelope::effective_granted(module, held_authority())
        .unwrap_or_else(|_| held_authority())
}

/// The truthful budget-profile label for a run (L-P35 review M2). A
/// `--sandbox` name is itself in the closed set (`strict|data|agent|
/// trusted`) and wins; a stray value reads as `agent`. Otherwise the
/// `--budget-profile` preset maps to its label, and no flag at all reads
/// as `strict`, because the shipped defaults are strict's limits
/// (`Budget::default() == Budget::strict()`). The label is what the run
/// actually resolved, never a hardcoded constant.
fn budget_profile_label(sandbox: Option<&str>, profile: Option<BudgetProfile>) -> &'static str {
    if let Some(name) = sandbox {
        return match name {
            "strict" => "strict",
            "data" => "data",
            "agent" => "agent",
            "trusted" => "trusted",
            _ => "agent",
        };
    }
    match profile {
        Some(BudgetProfile::Strict) => "strict",
        Some(BudgetProfile::Interactive) => "agent",
        Some(BudgetProfile::Trusted) => "trusted",
        None => "strict",
    }
}

/// The v2 tool-result envelope body (L-T06/L-P35): the fields shared by
/// the renderer and the atomic writer, so neither takes a long argument
/// list. `sender` names the attenuation author; `None` means a local hop.
struct EnvelopeV2<'a> {
    budget_profile: &'a str,
    granted: active_core::CapabilitySet,
    tainted: bool,
    payload: serde_json::Value,
    result: Option<&'a str>,
    receipt: serde_json::Value,
    sender: Option<&'a str>,
}

/// Render a v2 tool-result envelope (L-T06): success and adversarial
/// outcomes share the shape; a failed attempt carries `payload = null`
/// and a receipt with its failure class.
fn render_envelope_v2(body: EnvelopeV2<'_>) -> anyhow::Result<String> {
    render_envelope_v2_mode(body, true)
}

/// Render an envelope v2, optionally compact. Recorded traces use the
/// compact form: pretty indentation grows with value nesting, so a legal
/// deep trace could otherwise exceed the receiver's file cap.
fn render_envelope_v2_mode(body: EnvelopeV2<'_>, pretty: bool) -> anyhow::Result<String> {
    let EnvelopeV2 {
        budget_profile,
        granted,
        tainted,
        payload,
        result,
        receipt,
        sender,
    } = body;
    let mut envelope = serde_json::Map::new();
    envelope.insert("version".into(), serde_json::json!("2.0.0"));
    // L-P35: v2 names the budget profile `profile`; the legacy key stays
    // for receivers that have not migrated, and both must agree.
    envelope.insert("profile".into(), serde_json::json!(budget_profile));
    envelope.insert("capability".into(), serde_json::json!(budget_profile));
    // The claim is exactly the authority this producer grants for the
    // document: a narrowed `--capability` is never widened, and a document
    // that declares a narrower set is recorded as such.
    let held = held_authority();
    envelope.insert(
        "capabilities".into(),
        serde_json::json!(granted.wire_names()),
    );
    let by = sender.unwrap_or("local");
    // `attenuation_value` refuses a grant the producer does not hold, so a
    // widened `granted` cannot reach the wire.
    let attenuation = active_core::convert::value_to_json(
        &active_core::envelope::attenuation_value(held, granted, by)
            .map_err(|error| anyhow::anyhow!("{error}"))?,
    );
    let mut receipt = receipt;
    if let Some(record) = receipt.as_object_mut() {
        record.entry("attenuation").or_insert(attenuation);
    }
    envelope.insert("tainted".into(), serde_json::json!(tainted));
    envelope.insert("payload".into(), payload);
    envelope.insert("receipt".into(), receipt);
    if let Some(result) = result {
        envelope.insert("result".into(), serde_json::json!(result));
    }
    if let Some(sender) = sender {
        envelope.insert("sender".into(), serde_json::json!({ "id": sender }));
    }
    let value = serde_json::Value::Object(envelope);
    if pretty {
        serde_json::to_string_pretty(&value)
    } else {
        serde_json::to_string(&value)
    }
    .map_err(|e| anyhow::anyhow!("cannot render envelope: {e}"))
}

fn write_envelope_v2(path: &std::path::Path, body: EnvelopeV2<'_>) -> anyhow::Result<()> {
    let text = render_envelope_v2(body)?;
    // L-P41: a receipt is a committed artifact too. A plain truncating
    // write can leave half a receipt after a crash; publish it through
    // the same atomic path the plan receipts use.
    Ok(atomic_write(path, text.as_bytes())?)
}

/// Trace-size profile for the debug trace surface (L-P51 §6.3): the
/// bound is a safety invariant, so a budget profile raises it and no
/// per-command flag can. `strict` is the shipped default.
fn trace_limit(profile: Option<BudgetProfile>) -> active_core::debug::TraceLimit {
    match profile {
        Some(BudgetProfile::Interactive) => active_core::debug::TraceLimit::interactive(),
        Some(BudgetProfile::Trusted) => active_core::debug::TraceLimit::trusted(),
        _ => active_core::debug::TraceLimit::strict(),
    }
}

/// Largest envelope file the receiver will read for a trace. The trace
/// itself is charged in compact bytes at record time; pretty-printed
/// JSON and the receipt add bounded overhead, so the file cap is a
/// multiple of the invariant rather than a second, silent limit.
fn trace_file_cap(limit: active_core::debug::TraceLimit) -> u64 {
    if limit.max_trace_bytes == active_core::eval::UNLIMITED {
        u64::MAX
    } else {
        limit
            .max_trace_bytes
            .saturating_mul(4)
            .saturating_add(2 * 1024 * 1024)
    }
}

/// The trace summary shared by the write, replay, and query surfaces.
fn trace_summary(trace: &active_core::debug::Trace, hash: &str) -> serde_json::Value {
    serde_json::json!({
        "hash": hash,
        "source_sha256": trace.source_sha256,
        "env": trace.env,
        "profile": trace.profile,
        "mode": trace.mode,
        "budget": trace.budget,
        "total_steps": trace.steps.len(),
        "tainted": trace.tainted(),
    })
}

/// Deepest JSON nesting a trace envelope may use. The trusted
/// `max_depth` is 2048 and the envelope/step wrappers add a few levels;
/// 3072 leaves headroom while keeping the depth-safe parser bounded.
const MAX_TRACE_JSON_DEPTH: usize = 3072;

/// Reject over-deep JSON before the depth-safe parser walks it. The
/// scan is iterative and string-aware, so `{` inside a string is not
/// nesting. This is the stack-overflow guard that lets the reader
/// disable serde_json's 128-level recursion limit (a legal trace can
/// carry a value 256 deep, spec/budgets.md).
fn check_json_depth(text: &str, limit: usize) -> anyhow::Result<()> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > limit {
                    anyhow::bail!("trace envelope nesting exceeds {limit} levels");
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Load and verify a trace envelope (L-P51 §3.2). The address is
/// recomputed from the payload and must agree with the envelope's
/// `result`, the receipt, and the optional `--expect` pin. Nothing is
/// re-evaluated.
fn load_trace_envelope(
    path: &std::path::Path,
    limit: active_core::debug::TraceLimit,
    expected: Option<&str>,
) -> anyhow::Result<(active_core::debug::Trace, String)> {
    let metadata =
        std::fs::metadata(path).map_err(|e| anyhow::anyhow!("cannot read trace envelope: {e}"))?;
    if !metadata.is_file() {
        anyhow::bail!("trace envelope is not a regular file");
    }
    let cap = trace_file_cap(limit);
    if metadata.len() > cap {
        anyhow::bail!(
            "trace envelope is {} bytes; the {} byte trace bound is a safety invariant",
            metadata.len(),
            limit.max_trace_bytes
        );
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read trace envelope: {e}"))?;
    check_json_depth(&text, MAX_TRACE_JSON_DEPTH)?;
    // A legal value may be 256 deep; serde_json's default text reader
    // stops at 128. The depth scan above is the guard that makes
    // disabling the recursion limit safe.
    let mut deserializer = serde_json::Deserializer::from_str(&text);
    deserializer.disable_recursion_limit();
    let mut values = deserializer.into_iter::<serde_json::Value>();
    let envelope = values
        .next()
        .ok_or_else(|| anyhow::anyhow!("trace envelope is empty"))?
        .map_err(|e| anyhow::anyhow!("trace envelope is not valid JSON: {e}"))?;
    if values.next().is_some() {
        anyhow::bail!("trace envelope has trailing data");
    }
    // L-T06 v2 has a closed top-level shape. An unknown member would
    // otherwise let a hostile file carry arbitrary payload weight past
    // the allowlisted checks.
    const ALLOWED_KEYS: &[&str] = &[
        "version",
        "profile",
        "capability",
        "capabilities",
        "tainted",
        "payload",
        "receipt",
        "result",
        "sender",
    ];
    let object = envelope
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("trace envelope must be a JSON object"))?;
    if let Some(key) = object
        .keys()
        .find(|key| !ALLOWED_KEYS.contains(&key.as_str()))
    {
        anyhow::bail!("trace envelope has an unknown top-level member `{key}`");
    }
    let version = envelope
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("trace envelope has no version"))?;
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
        || parts[0] != "2"
    {
        anyhow::bail!("trace envelope version {version} is not supported (want 2.x.y)");
    }
    // The budget profile fields are a closed set, and the v2 legacy
    // `capability` must agree with `profile` (spec/tool-result-envelope.md
    // §1.1a). A trace replay has no evaluation gate to do this later.
    let profile_field = |key: &str| -> anyhow::Result<Option<&str>> {
        match envelope.get(key) {
            None => Ok(None),
            Some(serde_json::Value::String(text))
                if matches!(text.as_str(), "strict" | "data" | "agent" | "trusted") =>
            {
                Ok(Some(text))
            }
            Some(serde_json::Value::String(_)) => {
                anyhow::bail!("trace envelope {key} must be strict, data, agent, or trusted")
            }
            Some(_) => anyhow::bail!("trace envelope {key} must be a string"),
        }
    };
    let capability_field = profile_field("capability")?;
    let profile_field = profile_field("profile")?;
    if let (Some(capability), Some(profile)) = (capability_field, profile_field) {
        if capability != profile {
            anyhow::bail!("trace envelope profile and legacy capability disagree");
        }
    }
    let payload = envelope
        .get("payload")
        .ok_or_else(|| anyhow::anyhow!("trace envelope has no payload"))?;
    let (trace, hash) = active_core::debug::verify_trace_payload(payload, expected)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // The receiver's bound applies even when the producer recorded under
    // a larger profile.
    trace
        .check_limit(limit)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let claimed = envelope
        .get("result")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("trace envelope has no result"))?;
    if claimed != hash {
        anyhow::bail!("trace envelope result {claimed} does not match the payload hash {hash}");
    }
    let receipt = envelope
        .get("receipt")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("trace envelope has no receipt"))?;
    const RECEIPT_KEYS: &[&str] = &[
        "outcome",
        "failure_class",
        "diagnostics",
        "result",
        "schema_version",
        "profile",
        "mode",
        "budget",
        "include_resolutions",
        "applied",
        "document_clean",
        "attenuation",
        "closed_tables",
    ];
    if let Some(key) = receipt
        .keys()
        .find(|key| !RECEIPT_KEYS.contains(&key.as_str()))
    {
        anyhow::bail!("trace receipt has an unknown member `{key}`");
    }
    if receipt.get("outcome").and_then(serde_json::Value::as_str) != Some("clean") {
        anyhow::bail!("trace envelope receipt is not clean");
    }
    match receipt.get("result").and_then(serde_json::Value::as_str) {
        Some(result) if result == hash => {}
        Some(result) => {
            anyhow::bail!("trace receipt result {result} does not match the payload hash {hash}")
        }
        None => anyhow::bail!("trace receipt has no result"),
    }
    // The receipt's evaluation identity must agree with the recorded
    // trace; a clean v2 receipt requires mode and the seven-field
    // resolved budget.
    if receipt.get("mode").and_then(serde_json::Value::as_str) != Some(trace.mode.as_str()) {
        anyhow::bail!("trace receipt mode disagrees with the recorded trace");
    }
    match receipt.get("profile") {
        None => {
            if trace.profile.is_some() {
                anyhow::bail!("trace receipt profile is missing");
            }
        }
        Some(serde_json::Value::String(profile)) => {
            if trace.profile.as_deref() != Some(profile.as_str()) {
                anyhow::bail!("trace receipt profile disagrees with the recorded trace");
            }
        }
        Some(_) => anyhow::bail!("trace receipt profile must be a string"),
    }
    let receipt_budget = receipt
        .get("budget")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("trace receipt has no budget"))?;
    for (key, value) in [
        ("nodes", trace.budget.max_nodes),
        ("depth", trace.budget.max_depth),
        ("array_len", trace.budget.max_array_len),
        ("keys", trace.budget.max_keys),
        ("wall_ms", trace.budget.max_wall_ms),
        ("value_size", trace.budget.max_value_size),
        ("total_size", trace.budget.max_total_value_size),
    ] {
        if receipt_budget.get(key).and_then(serde_json::Value::as_u64) != Some(value) {
            anyhow::bail!("trace receipt budget `{key}` disagrees with the recorded budget");
        }
    }
    // L-T06 sender shape. A trace replay has no trust file, so a
    // signature is an assertion (spec/tool-result-envelope.md §1.2); its
    // shape is still checked.
    let sender_id = match envelope.get("sender") {
        None => None,
        Some(sender) => {
            let sender = sender
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("trace envelope sender must be a table"))?;
            if sender
                .keys()
                .any(|key| !matches!(key.as_str(), "id" | "key" | "signature"))
            {
                anyhow::bail!("trace envelope sender accepts exactly id, key, signature");
            }
            let id = sender
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| !id.is_empty() && !id.chars().any(char::is_control))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "trace envelope sender.id must be a non-empty control-free string"
                    )
                })?;
            match (sender.get("key"), sender.get("signature")) {
                (None, None) => {}
                (Some(key), Some(signature)) => {
                    let key = key.as_str().ok_or_else(|| {
                        anyhow::anyhow!("trace envelope sender.key must be a string")
                    })?;
                    if !active_core::sign::valid_kid(key) {
                        anyhow::bail!("trace envelope sender.key is not a valid key id");
                    }
                    let signature = signature.as_str().ok_or_else(|| {
                        anyhow::anyhow!("trace envelope sender.signature must be a string")
                    })?;
                    if signature.len() != 128 || !signature.bytes().all(|b| b.is_ascii_hexdigit()) {
                        anyhow::bail!("trace envelope sender.signature must be 128 hex characters");
                    }
                }
                _ => anyhow::bail!(
                    "trace envelope sender.key and sender.signature are given together"
                ),
            }
            Some(id)
        }
    };
    // L-T06 v2 shape: capabilities, when present, are a closed set the
    // receiver holds, and a clean envelope carries its attenuation link.
    // A trace replay never evaluates, but an envelope it accepts must
    // still be well formed.
    if let Some(capabilities) = envelope.get("capabilities") {
        let items = capabilities
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("trace envelope capabilities must be an array"))?;
        let names: Vec<&str> = items.iter().filter_map(serde_json::Value::as_str).collect();
        if names.len() != items.len() {
            anyhow::bail!("trace envelope capabilities must be strings");
        }
        let granted = active_core::CapabilitySet::parse_list(names).map_err(|_| {
            anyhow::anyhow!("trace envelope capabilities contain an unknown or duplicate name")
        })?;
        if !granted.is_subset(held_authority()) {
            anyhow::bail!("trace envelope grants capabilities this receiver does not hold");
        }
        let attenuation = receipt
            .get("attenuation")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "a clean v2 trace envelope with capabilities requires its attenuation record"
                )
            })?;
        if attenuation
            .keys()
            .any(|key| !matches!(key.as_str(), "from" | "to" | "by"))
        {
            anyhow::bail!("trace envelope attenuation accepts exactly from, to, by");
        }
        let attenuation_set = |key: &str| -> anyhow::Result<active_core::CapabilitySet> {
            let items = attenuation
                .get(key)
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| {
                    anyhow::anyhow!("trace envelope attenuation `{key}` must be an array")
                })?;
            let names: Vec<&str> = items.iter().filter_map(serde_json::Value::as_str).collect();
            if names.len() != items.len() {
                anyhow::bail!("trace envelope attenuation `{key}` must be strings");
            }
            active_core::CapabilitySet::parse_list(names).map_err(|_| {
                anyhow::anyhow!(
                    "trace envelope attenuation `{key}` has an unknown or duplicate name"
                )
            })
        };
        let from = attenuation_set("from")?;
        let to = attenuation_set("to")?;
        if to != granted {
            anyhow::bail!("trace envelope attenuation `to` disagrees with capabilities");
        }
        if !to.is_subset(from) {
            anyhow::bail!("trace envelope attenuation widens the grant");
        }
        let by = attenuation
            .get("by")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("trace envelope attenuation `by` must be a string"))?;
        if by.is_empty() || by.chars().any(char::is_control) {
            anyhow::bail!(
                "trace envelope attenuation `by` must be a non-empty control-free string"
            );
        }
        match sender_id {
            Some(sender) if by == sender => {}
            None if by == "local" => {}
            Some(_) => {
                anyhow::bail!("trace envelope attenuation `by` must equal sender.id");
            }
            None => {
                anyhow::bail!("trace envelope attenuation `by` must be `local`");
            }
        }
    } else if receipt.contains_key("attenuation") {
        anyhow::bail!("trace envelope attenuation requires capabilities");
    }
    let tainted = envelope
        .get("tainted")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| anyhow::anyhow!("trace envelope has no tainted claim"))?;
    if tainted != trace.tainted() {
        anyhow::bail!("trace envelope tainted claim disagrees with the recorded steps");
    }
    Ok((trace, hash))
}

/// Answer one fixed trace query from the record (L-P51 §5.1). The
/// cursor is a read position; `world(i)` is the prefix of the recorded
/// walk through it.
fn trace_query_report(
    trace: &active_core::debug::Trace,
    hash: &str,
    at: Option<&str>,
    back: Option<usize>,
    forward: Option<usize>,
) -> anyhow::Result<serde_json::Value> {
    let cursor = active_core::debug::trace_cursor(trace, at, back, forward, trace.budget.max_nodes)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "trace query{} matched no recorded step",
                at.map(|selector| format!(" ({selector})"))
                    .unwrap_or_default()
            )
        })?;
    let world = trace.world(cursor);
    Ok(serde_json::json!({
        "trace": trace_summary(trace, hash),
        "query": { "at": at, "back": back, "forward": forward },
        "cursor": cursor,
        "world": world,
    }))
}

/// Print a trace query in the selected format.
fn emit_trace_query(
    trace: &active_core::debug::Trace,
    hash: &str,
    at: Option<&str>,
    back: Option<usize>,
    forward: Option<usize>,
    format: &str,
    trace_file: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    let report = trace_query_report(trace, hash, at, back, forward)?;
    if format == "text" {
        if let Some(path) = trace_file {
            outln!("trace {hash} -> {}", path.display());
        }
        let cursor = report["cursor"].as_u64().unwrap_or(0) as usize;
        let world = trace.world(cursor);
        out!("{}", active_core::debug::render_trace_steps(world));
        outln!(
            "cursor #{cursor} of {} (world: {} steps)",
            trace.steps.len(),
            world.len()
        );
    } else {
        outln!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| anyhow::anyhow!("{e}"))?
        );
    }
    Ok(())
}

/// Print only the trace summary. A write reports its address and step
/// count; the full walk lives in the envelope and is read back with a
/// bare `--trace-replay`.
fn emit_trace_summary(
    trace: &active_core::debug::Trace,
    hash: &str,
    format: &str,
    trace_file: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    if format == "text" {
        match trace_file {
            Some(path) => outln!(
                "trace {hash} ({} steps, tainted={}) -> {}",
                trace.steps.len(),
                trace.tainted(),
                path.display()
            ),
            None => outln!(
                "trace {hash} ({} steps, tainted={})",
                trace.steps.len(),
                trace.tainted()
            ),
        }
    } else {
        let report = serde_json::json!({
            "trace": trace_summary(trace, hash),
            "file": trace_file.map(|path| path.display().to_string()),
        });
        outln!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| anyhow::anyhow!("{e}"))?
        );
    }
    Ok(())
}

/// Print a whole recorded trace (verification output for a replay with
/// no query).
fn emit_trace_full(
    trace: &active_core::debug::Trace,
    hash: &str,
    format: &str,
    trace_file: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    if format == "text" {
        out!("{}", active_core::debug::render_trace_steps(&trace.steps));
        match trace_file {
            Some(path) => outln!(
                "trace {hash} ({} steps, tainted={}) -> {}",
                trace.steps.len(),
                trace.tainted(),
                path.display()
            ),
            None => outln!(
                "trace {hash} ({} steps, tainted={})",
                trace.steps.len(),
                trace.tainted()
            ),
        }
    } else {
        let report = serde_json::json!({
            "trace": trace_summary(trace, hash),
            "file": trace_file.map(|path| path.display().to_string()),
            "steps": trace.steps,
        });
        outln!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| anyhow::anyhow!("{e}"))?
        );
    }
    Ok(())
}

/// Render the L-T06 envelope v2 that carries a trace. The receipt is a
/// clean v2 receipt with the standard seven-field resolved budget; the
/// payload is the recorded trace and `result` binds it.
fn trace_envelope_text(
    trace: &active_core::debug::Trace,
    hash: &str,
    budget_label: &str,
) -> anyhow::Result<String> {
    let mut receipt = serde_json::Map::new();
    receipt.insert("outcome".into(), serde_json::json!("clean"));
    receipt.insert("result".into(), serde_json::json!(hash));
    receipt.insert("mode".into(), serde_json::json!(trace.mode));
    if let Some(profile) = trace.profile.as_deref() {
        receipt.insert("profile".into(), serde_json::json!(profile));
    }
    // The trace's recorded budget is the effective one (the canonical
    // passes may have replaced a tighter or unbounded wall clock). The
    // receipt must state the same limits, or a receiver's consistency
    // check would refuse its own writer.
    receipt.insert(
        "budget".into(),
        serde_json::json!({
            "nodes": trace.budget.max_nodes,
            "depth": trace.budget.max_depth,
            "array_len": trace.budget.max_array_len,
            "keys": trace.budget.max_keys,
            "wall_ms": trace.budget.max_wall_ms,
            "value_size": trace.budget.max_value_size,
            "total_size": trace.budget.max_total_value_size,
        }),
    );
    render_envelope_v2_mode(
        EnvelopeV2 {
            budget_profile: budget_label,
            // A trace is a read-only, shareable artifact: it grants the
            // receiver `inspect`, never the producer's evaluate/apply/sign
            // authority. A receiver with only inspect can replay it.
            granted: active_core::CapabilitySet::parse_list(["inspect"])
                .expect("inspect is a capability"),
            tainted: trace.tainted(),
            payload: serde_json::to_value(trace).map_err(|e| anyhow::anyhow!("{e}"))?,
            result: Some(hash),
            receipt: serde_json::Value::Object(receipt),
            sender: None,
        },
        false,
    )
}

/// Secret-redacted audit document (PROPOSAL §5.1, CHECKLIST AUD.001):
/// counts, diagnostic codes, mode, and the content hash of the REDACTED
/// result — itself a valid Active document, never raw values or secrets.
/// Written on success, on validation failure, and on fatal engine errors
/// (LANG-F-010: the failure_class field names the stage). `value` is the
/// canonical redacted full tree, already payload-free.
#[allow(clippy::too_many_arguments)]
fn write_audit_trail(
    path: &std::path::Path,
    file: &std::path::Path,
    module: &active_core::Module,
    value: Option<&active_core::Value>,
    diags: &[active_core::Diagnostic],
    resilient: bool,
    profile: Option<&str>,
    budget: &active_core::Budget,
    allow_parent_escapes: bool,
    materialise_blobs: bool,
    failure_class: Option<&str>,
    peer: Option<&str>,
    evaluated_at: Option<&str>,
) -> anyhow::Result<()> {
    fn quote(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                // A raw `$` opens interpolation; `\$` is the literal
                // dollar escape, so a path like `${x}.active` stays
                // data and the audit re-validates.
                '$' => out.push_str("\\$"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\0' => out.push_str("\\0"),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
    let mut codes: Vec<String> = diags
        .iter()
        .map(|d| {
            format!(
                "{}{}",
                d.code,
                d.path
                    .as_deref()
                    .map(|p| format!("@{p}"))
                    .unwrap_or_default()
            )
        })
        .collect();
    codes.sort();
    codes.dedup();
    let codes_list = codes
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    // Outcome mirrors had_failure exactly: strict fails on any
    // warning; resilient tolerates warnings but never errors. A strict
    // validation failure has no result tree; `result = null` keeps the
    // audit valid Active.
    let failed = had_failure(diags, resilient);
    let result = match value {
        Some(value) => format!("\"{}\"", active_core::provenance::content_hash(value)),
        None => "null".to_string(),
    };
    let profile_line = profile
        .map(|name| format!("  profile = {},\n", quote(name)))
        .unwrap_or_default();
    // The resolved evaluation inputs are recorded so an audit is
    // self-describing: replay must use the same limits and parse flags.
    // A limit is stored as an Active integer; an explicitly unlimited
    // field (`UNLIMITED`) is written as the documented `0` opt-out so the
    // document stays valid and replaying `--max-* 0` reproduces the run.
    let limit = |v: u64| if Budget::is_unlimited(v) { 0 } else { v };
    let budget_line = format!(
        "  budget = {{ nodes = {}, depth = {}, array_len = {}, keys = {}, wall_ms = {}, value_size = {}, total_size = {} }},\n  parse = {{ resilient = {}, allow_parent_escapes = {}, materialise_blobs = {} }},\n",
        limit(budget.max_nodes),
        limit(budget.max_depth),
        limit(budget.max_array_len),
        limit(budget.max_keys),
        limit(budget.max_wall_ms),
        limit(budget.max_value_size),
        limit(budget.max_total_value_size),
        resilient,
        allow_parent_escapes,
        materialise_blobs,
    );
    // LANG-F-010: a failed attempt records WHY it failed (parse, budget,
    // validation, other) and, when a transport supplied one, the peer the
    // document came from - a rejected peer document leaves auditable
    // evidence instead of nothing.
    let class_line = failure_class
        .map(|class| format!("  failure_class = {},\n", quote(class)))
        .unwrap_or_default();
    let peer_line = peer
        .map(|id| format!("  peer = {},\n", quote(id)))
        .unwrap_or_default();
    // L-P63: the caller-declared instant the run evaluated at, recorded
    // only when a well-formed `--at` was supplied.
    let evaluated_line = evaluated_at
        .map(|text| format!("  evaluated_at = {},\n", quote(text)))
        .unwrap_or_default();
    // L-P03: the receipt records how every include was resolved (inline
    // pin, lockfile path/content, or unpinned), so a replay can prove the
    // include graph it ran.
    let include_line = if module.include_resolutions.is_empty() {
        String::new()
    } else {
        let entries = module
            .include_resolutions
            .iter()
            .map(|(pin, kind)| {
                let source = match kind {
                    active_core::ir::IncludeResolutionKind::Inline => "inline",
                    active_core::ir::IncludeResolutionKind::LockPath => "lock-path",
                    active_core::ir::IncludeResolutionKind::LockContent => "lock-content",
                    active_core::ir::IncludeResolutionKind::Unpinned => "unpinned",
                };
                format!(
                    "{{ path = {}, resolved = {}, sha256 = \"sha256:{}\", source = \"{source}\" }}",
                    quote(&pin.as_written),
                    quote(&pin.resolved),
                    pin.sha256
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        format!("  include_resolutions = [{entries}],\n")
    };
    let doc = format!(
        "audit = {{\n  tool = \"active\",\n  version = {},\n  source = {},\n  mode = \"{}\",\n{}{}{}{}{}{}  nodes = {},\n  diagnostics = [{}],\n  result = {},\n  outcome = \"{}\"\n}}\n",
        quote(env!("CARGO_PKG_VERSION")),
        quote(&file.to_string_lossy()),
        match module.mode {
            active_core::Mode::Data => "data",
            active_core::Mode::Config => "config",
        },
        profile_line,
        budget_line,
        class_line,
        peer_line,
        evaluated_line,
        include_line,
        module.arena.len(),
        codes_list,
        result,
        if failed { "failed" } else { "clean" },
    );
    // L-P35 review H1: an audit trail is a report artifact like the plan
    // and envelope receipts. Publish it through the same atomic path so a
    // crash cannot leave half a document and a symlink planted at the
    // target is replaced as a link, never followed.
    Ok(atomic_write(path, doc.as_bytes())?)
}

/// LANG-F-010: a parse failure that was asked for an audit writes one. No
/// module exists, so the record carries the attempt's identity, the parse
/// diagnostics, the resolved budget, and `result = null`.
#[allow(clippy::too_many_arguments)]
fn write_failed_parse_audit(
    path: &std::path::Path,
    file: &std::path::Path,
    diags: &[active_core::Diagnostic],
    resilient: bool,
    allow_parent_escapes: bool,
    materialise_blobs: bool,
    peer: Option<&str>,
    budget: &Budget,
    evaluated_at: Option<&str>,
    failure_class: &str,
) -> anyhow::Result<()> {
    fn quote(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '$' => out.push_str("\\$"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\0' => out.push_str("\\0"),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
    let mut codes: Vec<String> = diags.iter().map(|d| d.code.clone()).collect();
    codes.sort();
    codes.dedup();
    let codes_list = codes
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let peer_line = peer
        .map(|id| format!("  peer = {},\n", quote(id)))
        .unwrap_or_default();
    // L-P63: a parse failure with a well-formed `--at` still records the
    // instant the attempt was made at.
    let evaluated_line = evaluated_at
        .map(|text| format!("  evaluated_at = {},\n", quote(text)))
        .unwrap_or_default();
    // Like `write_audit_trail`: a limit disabled by the `UNLIMITED`
    // sentinel is written as the documented `0` opt-out, so the
    // failed-parse document also re-parses and replays.
    let limit = |v: u64| if Budget::is_unlimited(v) { 0 } else { v };
    let doc = format!(
        "audit = {{\n  tool = \"active\",\n  version = {},\n  source = {},\n  mode = \"unknown\",\n  budget = {{ nodes = {}, depth = {}, array_len = {}, keys = {}, wall_ms = {}, value_size = {}, total_size = {} }},\n  parse = {{ resilient = {}, allow_parent_escapes = {}, materialise_blobs = {} }},\n{}{}  nodes = 0,\n  diagnostics = [{}],\n  result = null,\n  failure_class = {},\n  outcome = \"failed\"\n}}\n",
        quote(env!("CARGO_PKG_VERSION")),
        quote(&file.to_string_lossy()),
        limit(budget.max_nodes),
        limit(budget.max_depth),
        limit(budget.max_array_len),
        limit(budget.max_keys),
        limit(budget.max_wall_ms),
        limit(budget.max_value_size),
        limit(budget.max_total_value_size),
        resilient,
        allow_parent_escapes,
        materialise_blobs,
        peer_line,
        evaluated_line,
        codes_list,
        quote(failure_class),
    );
    // L-P35 review H1: the failed-parse audit publishes atomically too.
    Ok(atomic_write(path, doc.as_bytes())?)
}

/// Decidable graph query entry point (PROPOSAL §2.6, CHECKLIST
/// GQ.004): runs one named query over the parsed module, evaluating
/// only for value-dependent queries (secret-tainted-cone,
/// content-addressed-above-size). Outputs are paths and identity
/// metadata only — values and secrets never cross.
#[allow(clippy::too_many_arguments)]
fn run_graph_query(
    from: &std::path::Path,
    query: &str,
    key: Option<&str>,
    min_size: u64,
    format: &str,
    resilient: bool,
    allow_parent_escapes: bool,
    trust_keys: &Option<PathBuf>,
    profile: &Option<String>,
) -> anyhow::Result<()> {
    let trust = load_trust(trust_keys)?;
    let module = parse_input(from, resilient, allow_parent_escapes, &trust)?;
    let mut evaluation_engine = engine(resilient, profile, Budget::default(), None);
    let name = from.to_string_lossy().to_string();
    for d in &module.healing {
        report(d, &name);
    }
    let need_key = |what: &str| -> anyhow::Result<String> {
        key.map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("{what} needs --key <dotted-path>"))
    };
    let print_paths = |title: &str, paths: &[String]| -> anyhow::Result<()> {
        match format {
            "text" => {
                for p in paths {
                    outln!("{p}");
                }
                Ok(())
            }
            "json" => {
                outln!("{}", serde_json::json!({"query": title, "paths": paths}));
                Ok(())
            }
            other => anyhow::bail!("unsupported format: {other}"),
        }
    };
    match query {
        "dependents-of" => {
            let key = need_key("dependents-of")?;
            let id = active_core::graph::resolve_key(&module, &key)
                .ok_or_else(|| anyhow::anyhow!("unknown key '{key}' in {name}"))?;
            print_paths(query, &active_core::graph::impact_paths(&module, id))
        }
        "dependencies-of" => {
            let key = need_key("dependencies-of")?;
            let id = active_core::graph::resolve_key(&module, &key)
                .ok_or_else(|| anyhow::anyhow!("unknown key '{key}' in {name}"))?;
            print_paths(query, &active_core::graph::why_paths(&module, id))
        }
        "shortest-path" => {
            let pair = need_key("shortest-path (as \"from-key,to-key\")")?;
            let mut parts = pair.splitn(2, ',');
            let (from_key, to_key) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            if from_key.is_empty() || to_key.is_empty() {
                anyhow::bail!("shortest-path needs --key <from-key>,<to-key>");
            }
            let from_id = active_core::graph::resolve_key(&module, from_key)
                .ok_or_else(|| anyhow::anyhow!("unknown key '{from_key}' in {name}"))?;
            let to_id = active_core::graph::resolve_key(&module, to_key)
                .ok_or_else(|| anyhow::anyhow!("unknown key '{to_key}' in {name}"))?;
            match active_core::graph::shortest_path(&module, from_id, to_id) {
                Some(path) => print_paths(query, &path),
                None => anyhow::bail!("no path from '{from_key}' to '{to_key}'"),
            }
        }
        "secret-tainted-cone" | "content-addressed-above-size" => {
            if query.starts_with("secret") {
                // Payload-resident secrets are only visible when the
                // bytes are retained; the query emits paths, never bytes.
                evaluation_engine.materialise_blobs = true;
                evaluation_engine.taint_probe = true;
            }
            let (value, diags, seeds) = evaluation_engine
                .evaluate_with_seeds(&module)
                .map_err(|e| anyhow::anyhow!("evaluation failed: {e}"))?;
            for d in &diags {
                report(d, &name);
            }
            if query.starts_with("secret") {
                print_paths(
                    query,
                    &active_core::graph::secret_tainted_paths_with_seeds(
                        &module,
                        &value,
                        profile.as_deref(),
                        Some(&evaluation_engine.env),
                        Some(&seeds),
                    ),
                )
            } else {
                // Profile-aware: an identity the export would redact
                // (path materiality, a material media type, or a
                // payload-resident secret) is reported with the synthetic
                // redacted digest, never the hidden hash.
                let material_profile = active_core::secret::SecretProfile::for_engine(
                    &module,
                    &evaluation_engine,
                    &seeds,
                );
                let blobs = active_core::graph::blobs_above_size_with(
                    &value,
                    min_size,
                    &material_profile,
                );
                match format {
                    "text" => {
                        for (path, size, hash) in &blobs {
                            outln!("{path} size={size} blake3:{hash}");
                        }
                        Ok(())
                    }
                    "json" => {
                        outln!(
                            "{}",
                            serde_json::json!({"query": query, "blobs": blobs.iter().map(|(path, size, hash)| serde_json::json!({"path": path, "size": size, "hash": format!("blake3:{hash}")})).collect::<Vec<_>>()})
                        );
                        Ok(())
                    }
                    other => anyhow::bail!("unsupported format: {other}"),
                }
            }
        }
        other => anyhow::bail!(
            "unknown query: {other} (want dependents-of | dependencies-of | shortest-path | secret-tainted-cone | content-addressed-above-size)"
        ),
    }
}

fn engine(
    resilient: bool,
    profile: &Option<String>,
    budget: Budget,
    reader_version: Option<&str>,
) -> Engine {
    let mut engine = sandboxed_engine(Engine::new()); // The CLI is strict by default: only --resilient tolerates
                                                      // violations. Engine::new stays resilient for library use.
    engine.resilient = resilient;
    set_profile_override(&mut engine, profile.clone());
    engine.budget = budget;
    engine.reader_version = reader_version.map(str::to_string);
    if let Some(held) = HELD_CAPABILITIES.get() {
        engine.capabilities = *held;
    }
    if let Some(sandbox) = active_sandbox() {
        let _ = sandbox.configure_engine(&mut engine);
    }
    engine
}

/// Parse a file for graph queries (no evaluation needed — the
/// dependency structure is fully present after parsing).
fn parse_graph_input(
    file: &std::path::Path,
    resilient: bool,
    allow_parent_escapes: bool,
    trust: &Option<active_core::sign::TrustedKeys>,
) -> anyhow::Result<(active_core::Module, String)> {
    let name = file.to_string_lossy().to_string();
    let module = parse_input(file, resilient, allow_parent_escapes, trust)?;
    Ok((module, name))
}

/// Embedded agent capability descriptor (agent-kit/capability.schema.json).
/// Compiled in so installs answer the handshake without the repo tree.
const CAPABILITY_JSON: &str = include_str!("../../agent-kit/capability.schema.json");

/// Material profile for planning output: module prose plus the process
/// environment values its material env reads would resolve to. Hermetic
/// tools do not evaluate, so this is the widest context they can see.
fn material_profile(
    module: &active_core::Module,
) -> anyhow::Result<active_core::secret::SecretProfile> {
    material_profile_with(module, None)
}

/// Write a key file with pinned permissions (LANG-H-002/H-901).
///
/// Unix: the file is CREATED with `mode` (0600 secrets, 0644 public), so
/// there is no write-then-chmod window; the mode is pinned again after
/// opening so a pre-existing file cannot keep a wider mode. Windows has no
/// POSIX modes: the file inherits the directory ACL, which `keygen`'s help
/// states.
fn write_key_file(path: &std::path::Path, contents: &str, mode: u32) -> anyhow::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?;
    file.write_all(contents.as_bytes())
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| anyhow::anyhow!("cannot flush {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| anyhow::anyhow!("cannot chmod {}: {e}", path.display()))?;
    }
    Ok(())
}

/// LANG-K-001: a profile that hit an analysis bound treats every unknown
/// path as material, so presenting its tree would replace benign values
/// with `***SECRET***`. Value exports refuse loudly instead of lying; the
/// profile caps exceed the trusted budget, so this is the honest signal
/// for a host that raised the parse caps past the evaluator's scale.
fn complete_profile(
    profile: active_core::secret::SecretProfile,
) -> anyhow::Result<active_core::secret::SecretProfile> {
    if profile.truncated() {
        anyhow::bail!(
            "secret analysis hit its analysis bounds (path or work caps); refusing to \
             export a document whose benign values may be redacted"
        );
    }
    Ok(profile)
}

/// Material profile under an optional `--profile` override. The
/// override can select a path whose environment read is material, so
/// analyzing with the document selector alone would miss it.
fn material_profile_with(
    module: &active_core::Module,
    override_profile: Option<&str>,
) -> anyhow::Result<active_core::secret::SecretProfile> {
    let mut profile =
        active_core::secret::SecretProfile::analyze_with_profile(module, override_profile);
    let mut env = std::collections::HashMap::new();
    let sandbox = active_sandbox();
    for node in &module.arena {
        if let active_core::ir::Node::Env { name, .. } = node {
            if profile.env_is_material(name) {
                // LANG-H-003: the engine folds env names to uppercase at
                // snapshot time. Under a closure the only value is the
                // declared one; a declared-absent name never falls back to
                // the process environment (H-1).
                match sandbox.as_ref() {
                    Some(sandbox) => {
                        if let Some(Some(value)) = sandbox.env_value(name) {
                            env.insert(
                                active_core::eval::canonical_env_name(name),
                                value.to_string(),
                            );
                        }
                    }
                    None => {
                        if let Ok(value) =
                            std::env::var(active_core::eval::canonical_env_name(name))
                        {
                            env.insert(active_core::eval::canonical_env_name(name), value);
                        }
                    }
                }
            }
        }
    }
    profile.absorb_environment(&env);
    complete_profile(profile)
}

/// Strict-evaluation diagnostics for the explain/patch surfaces: parse
/// errors abort in parse_input; validation diagnostics are the working
/// set; any other engine failure is fatal and reported.
fn collect_diags(
    module: &active_core::Module,
    filename: &str,
    budget: Budget,
) -> (Vec<Diagnostic>, bool) {
    match engine(false, &None, budget, None).evaluate(module) {
        Ok((_, diags)) => (diags, false),
        Err(EvalError::ValidationFailed { diagnostics }) => (diagnostics, false),
        Err(e) => {
            // LANG-G-005: a hard evaluation error is still explainable. The
            // error's code and message become one explanation item (the
            // same shape soft diagnostics use), so `--format json` carries
            // it in the stable array and text prints the canned guidance.
            // The command keeps exit 2: the document still fails.
            let diagnostic = Diagnostic {
                severity: active_core::Severity::Error,
                code: e.code().to_string(),
                message: format!("{e}"),
                path: None,
                span: e.span().cloned(),
                repair: None,
                confidence: 1.0,
                file: Some(filename.to_string()),
            };
            let _ = filename;
            (vec![diagnostic], true)
        }
    }
}

/// Stable (code, path, span) triples feeding both text and JSON output.
fn explain_items(diags: &[Diagnostic]) -> Vec<(String, Option<String>, Option<String>)> {
    diags
        .iter()
        .map(|d| {
            let span = d
                .span
                .as_ref()
                .map(|s| format!("{}:{}-{}:{}", s.line, s.column, s.end_line, s.end_column));
            (d.code.clone(), d.path.clone(), span)
        })
        .collect()
}

/// Stable `CODE path span: guidance` lines (value-free by construction).
fn explain_lines(diags: &[Diagnostic]) -> Vec<String> {
    active_core::convert::explain_all(&explain_items(diags))
}

/// True when the exit code must be non-zero: strict mode fails on any
/// Warning-or-Error; resilient mode fails only on Error.
/// L-P63: validate a `--at` flag value. Returns the epoch seconds, or
/// an E056 diagnostic quoting the caller's text. The echo is the
/// caller's flag text escaped as a JSON string without its surrounding
/// double quotes, plus `'` -> `\'` (a flag is not secret-bearing, so
/// it is quoted and never redacted).
fn escape_at_flag(at: &str) -> String {
    let quoted = serde_json::to_string(at).unwrap_or_else(|_| "\"\"".to_string());
    let inner = quoted
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or("");
    inner.replace('\'', "\\'")
}

fn clock_gate_value(at: &str) -> Result<i64, Box<active_core::Diagnostic>> {
    match active_core::types::parse_instant_value(at) {
        Ok(epoch) => Ok(epoch),
        Err(e) => Err(Box::new(active_core::Diagnostic {
            severity: active_core::Severity::Error,
            code: "E056".to_string(),
            message: format!(
                "--at '{}' is not a valid instant: {}",
                escape_at_flag(at),
                e.reason()
            ),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        })),
    }
}

/// L-P63: the audit `evaluated_at` value for a well-formed `--at`.
fn evaluated_at_text(epoch: i64) -> String {
    active_core::types::format_instant_rfc3339(epoch)
}

fn had_failure(diags: &[Diagnostic], resilient: bool) -> bool {
    diags
        .iter()
        .any(|d| d.severity == Severity::Error || (!resilient && d.severity == Severity::Warning))
}

/// Longest scalar echo kept in one diff line: enough to recognise a
/// value, short enough that a large string cannot dominate the report.
const MAX_DIFF_ECHO_CHARS: usize = 256;

/// A redacted scalar echo for one changed path, or `None` for a
/// container, an unreachable path (a whole material subtree redacted to
/// one secret), or a value the caller must not print.
fn diff_echo(root: &active_core::Value, path: &str) -> Option<String> {
    let value = if path.is_empty() {
        root
    } else {
        active_core::convert::project_path(root, path).ok()?
    };
    let text = match value {
        active_core::Value::Array(_) | active_core::Value::Table(_) => return None,
        // Material is never echoed, and never compared: the marker is the
        // only stable output.
        active_core::Value::Secret(_) => "\"***SECRET***\"".to_string(),
        // A blob identity is a content hash: for a secret-derived payload
        // it is an unsalted oracle, and a one-sided secret change can
        // leave the other side's identity untainted. Never echo one.
        active_core::Value::Blob { .. } => "\"***SECRET***\"".to_string(),
        // Truncate before JSON encoding: a huge string must not be
        // serialized just to keep 256 characters.
        active_core::Value::String(value) if value.chars().count() > MAX_DIFF_ECHO_CHARS => {
            // Encode the ellipsis inside the string, so the echo stays
            // valid JSON text like every other scalar echo.
            let preview: String = value
                .chars()
                .take(MAX_DIFF_ECHO_CHARS)
                .chain(std::iter::once('…'))
                .collect();
            serde_json::to_string(&preview).unwrap_or_else(|_| "\"\"".to_string())
        }
        other => active_core::convert::value_to_pretty_json(other)
            .trim()
            .to_string(),
    };
    Some(text)
}

/// A path read by a human or agent: every segment goes through both
/// documents' redaction, exactly like the other export surfaces.
fn redact_diff_path(
    old: &active_core::secret::SecretProfile,
    new: &active_core::secret::SecretProfile,
    path: &str,
) -> String {
    new.redact_path(&old.redact_path(path))
}

/// Strip `[index]` suffixes so a resolver sees dotted keys only.
fn dotted_only(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut depth = 0usize;
    for ch in path.chars() {
        match ch {
            '[' => depth += 1,
            ']' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Resolve the longest dotted prefix of a changed path that names a
/// node, candidate first. A nested change reports its own consumers
/// (`t.k`), not just the table's.
fn resolve_diff_impact<'m>(
    new_module: &'m active_core::Module,
    old_module: &'m active_core::Module,
    path: &str,
) -> Option<(&'m active_core::Module, String, active_core::ir::NodeId)> {
    let dotted = dotted_only(path);
    let mut candidate = dotted.as_str();
    loop {
        if !candidate.is_empty() {
            if let Some(id) = active_core::graph::resolve_key(new_module, candidate) {
                return Some((new_module, candidate.to_string(), id));
            }
            if let Some(id) = active_core::graph::resolve_key(old_module, candidate) {
                return Some((old_module, candidate.to_string(), id));
            }
        }
        candidate = &candidate[..candidate.rfind('.')?];
    }
}

/// Load (or create) the per-user cache MAC key. The key lives outside
/// the cache directory, so the directory alone cannot reproduce a key
/// name or confirm a guessed environment value (L-P29 review F2/F3).
fn cache_signing_key() -> Result<([u8; active_core::cache::KEY_BYTES], Option<u32>), String> {
    let path = active_core::cache::default_key_path().ok_or_else(|| {
        format!(
            "cannot locate a cache key file; set {}",
            active_core::cache::KEY_ENV
        )
    })?;
    let key = active_core::cache::load_or_create_key(&path)?;
    Ok((key, active_core::cache::file_owner(&path)))
}

/// The L-T06 v2 receipt for an evaluation outcome: it binds the served
/// value to the schema, profile, budget, mode, and capability that
/// produced it, so a cache entry (L-P29) or a gate verdict (L-P62) is
/// provenance evidence rather than an unverifiable blob. `failed` is the
/// caller's verdict (a cache entry derives it from its diagnostics; a
/// gate adds its format/lint findings).
#[allow(clippy::too_many_arguments)]
fn outcome_receipt(
    module: &active_core::Module,
    profile: Option<&str>,
    budget: &active_core::eval::Budget,
    value: &active_core::Value,
    document: Option<&active_core::Value>,
    capability: &str,
    codes: &[String],
    failed: bool,
    failure_class: &str,
) -> serde_json::Value {
    let bound = active_core::envelope::bound_content_hash(
        value,
        active_core::envelope::document_schema_version(module).as_deref(),
        profile,
        budget,
        module.mode,
        Some(capability),
        active_core::envelope::payload_tainted(value),
    );
    let resolved = budget.resolve();
    let mut receipt = serde_json::Map::new();
    receipt.insert(
        "outcome".into(),
        serde_json::json!(if failed { "failed" } else { "clean" }),
    );
    if failed {
        receipt.insert("failure_class".into(), serde_json::json!(failure_class));
    } else {
        receipt.insert("result".into(), serde_json::json!(bound));
    }
    receipt.insert("capability".into(), serde_json::json!(capability));
    receipt.insert(
        "mode".into(),
        serde_json::json!(match module.mode {
            active_core::Mode::Config => "config",
            active_core::Mode::Data => "data",
        }),
    );
    if let Some(profile) = profile {
        receipt.insert("profile".into(), serde_json::json!(profile));
    }
    if let Some(version) = active_core::envelope::document_schema_version(module) {
        receipt.insert("schema_version".into(), serde_json::json!(version));
    }
    receipt.insert(
        "budget".into(),
        serde_json::json!({
            "nodes": resolved.max_nodes,
            "depth": resolved.max_depth,
            "array_len": resolved.max_array_len,
            "keys": resolved.max_keys,
            "wall_ms": resolved.max_wall_ms,
            "value_size": resolved.max_value_size,
            "total_size": resolved.max_total_value_size,
        }),
    );
    receipt.insert("diagnostics".into(), serde_json::json!(codes));
    // L-P11: a clean evaluation records every closed table instance with
    // the key names present at it ("these keys were present when I closed
    // it"). Key names only; the walk runs over the redacted document, so a
    // material key renders as the marker exactly like the payload. A
    // failed attempt has no promise to audit.
    if !failed {
        if let Some(document) = document {
            if let Some(member) = closed_tables_member(module, document) {
                receipt.insert("closed_tables".into(), member);
            }
        }
    }
    // L-P45: every v2 receipt names its effects. This builder has no
    // effect map (gate/serve receipts do not record one), so it says
    // `unknown` rather than silently dropping the member.
    receipt.insert(
        "effects".into(),
        serde_json::Value::String("unknown".to_string()),
    );
    serde_json::Value::Object(receipt)
}

/// The receipt's closed-table audit member (L-P11), or `None` when the
/// document declares no closed table. One builder for every receipt site
/// (`outcome_receipt` and the inline `eval --envelope` receipt).
fn closed_tables_member(
    module: &active_core::Module,
    document: &active_core::Value,
) -> Option<serde_json::Value> {
    let closed = active_core::envelope::closed_tables(module, document);
    if closed.is_empty() {
        return None;
    }
    Some(serde_json::Value::Array(
        closed
            .into_iter()
            .map(|fact| serde_json::json!({ "path": fact.path, "keys": fact.keys }))
            .collect(),
    ))
}

/// L-P41: the L-T06 failure class for a refused repair. The classes are
/// the envelope's closed set (parse|budget|validation|other); a bare
/// parser code means the composed source never became a document.
fn repair_failure_class(codes: &[String]) -> &'static str {
    fn base(code: &str) -> &str {
        code.split_once('@').map_or(code, |(code, _)| code)
    }
    fn number(code: &str) -> Option<u32> {
        base(code).strip_prefix('E')?.parse().ok()
    }
    if codes.iter().any(|code| base(code).starts_with('X')) {
        return "budget";
    }
    if codes.iter().any(|code| base(code) == "E029") {
        return "budget";
    }
    if codes
        .iter()
        .any(|code| matches!(number(code), Some(1..=18) | Some(22) | Some(23) | Some(26)))
    {
        return "parse";
    }
    if codes.iter().any(|code| base(code).starts_with('E')) {
        // Schema, annotation, patch, mode, capability, and secret-selector
        // refusals are validation-class, not parse.
        return "validation";
    }
    if codes.iter().any(|code| {
        let code = base(code);
        code.starts_with('T')
            || code.starts_with('W')
            || code.starts_with('H')
            || code.starts_with('B')
            || code.starts_with('C')
            || code.starts_with('L')
            || code.starts_with('S')
    }) {
        return "validation";
    }
    "other"
}

/// L-P41: the L-T06 v2 repair receipt. The payload (a committed run only)
/// is the structural applied set and the source/target hashes; a refusal
/// carries no payload and `failure_class`, and the receipt's `applied`
/// member records the attempted set. Directives and values never appear:
/// a repair directive can carry a value, so kind/path/status/side effects
/// and the proof (codes and paths) stand in for it.
#[allow(clippy::too_many_arguments)]
fn write_repair_receipt(
    path: &std::path::Path,
    engine: &active_core::Engine,
    profile_flag: Option<&str>,
    budget_label: &str,
    outcome: &active_core::convert::repair::RepairOutcome,
    applied: &[usize],
    source: &str,
    target: &str,
    from: &std::path::Path,
    allow_parent_escapes: bool,
    committed: bool,
    document_clean: bool,
) -> anyhow::Result<()> {
    let source_hash = format!(
        "sha256:{}",
        active_core::provenance::sha256_hex(source.as_bytes())
    );
    let target_hash = committed.then(|| {
        format!(
            "sha256:{}",
            active_core::provenance::sha256_hex(target.as_bytes())
        )
    });
    let raw_payload = outcome.receipt_payload(
        applied,
        &source_hash,
        target_hash.as_deref(),
        document_clean,
    );
    // L-P41/L1: parse with the file's include context, exactly as the loop
    // and the verdict do. The target supplies the mode/schema/profile when
    // it parses cleanly; the source always supplies the material model for
    // redaction (a refusal's target may not parse).
    fn parse_with_context(
        source: &str,
        from: &std::path::Path,
        allow_parent_escapes: bool,
    ) -> (active_core::Module, bool) {
        let mut options = ParseOptions::strict();
        options.enable_includes = true;
        options.allow_parent_escapes = allow_parent_escapes;
        let name = from.to_string_lossy();
        let (module, diags) =
            active_core::parse_text_recovering_with_file(source, &name, options, from);
        (module, diags.is_empty())
    }
    let (source_module, _) = parse_with_context(source, from, allow_parent_escapes);
    let (target_module, target_clean) = parse_with_context(target, from, allow_parent_escapes);
    let context = target_clean.then_some(&target_module);
    let material = active_core::secret::SecretProfile::with_context(
        &source_module,
        profile_flag,
        Some(&engine.env),
        None,
    );
    let payload = active_core::convert::redact_value(&material, &raw_payload).into_value();
    let tainted = active_core::envelope::payload_tainted(&payload);
    let effective_profile = engine.profile_override.clone().or_else(|| {
        context.and_then(|module| {
            active_core::secret::active_profile_name(module)
                .filter(|name| module.profiles.contains_key(name))
        })
    });
    let schema_version = context.and_then(active_core::envelope::document_schema_version);
    let mode = context.map(|module| module.mode);
    let payload_json = serde_json::from_str(&active_core::convert::value_to_pretty_json(&payload))
        .unwrap_or(serde_json::Value::Null);
    let applied_json = payload_json
        .get("steps")
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    let resolved = engine.budget.resolve();
    let mut receipt = serde_json::Map::new();
    receipt.insert(
        "outcome".into(),
        serde_json::json!(if committed { "clean" } else { "failed" }),
    );
    let bound = if committed {
        let bound = active_core::envelope::bound_content_hash(
            &payload,
            schema_version.as_deref(),
            effective_profile.as_deref(),
            &engine.budget,
            mode.unwrap_or(active_core::Mode::Config),
            Some(budget_label),
            tainted,
        );
        receipt.insert("result".into(), serde_json::json!(bound));
        Some(bound)
    } else {
        receipt.insert(
            "failure_class".into(),
            serde_json::json!(repair_failure_class(&outcome.final_codes)),
        );
        None
    };
    receipt.insert("capability".into(), serde_json::json!(budget_label));
    if let Some(mode) = mode {
        receipt.insert(
            "mode".into(),
            serde_json::json!(match mode {
                active_core::Mode::Config => "config",
                active_core::Mode::Data => "data",
            }),
        );
    }
    if let Some(profile) = effective_profile.as_deref() {
        receipt.insert("profile".into(), serde_json::json!(profile));
    }
    if let Some(version) = schema_version {
        receipt.insert("schema_version".into(), serde_json::json!(version));
    }
    receipt.insert(
        "budget".into(),
        serde_json::json!({
            "nodes": resolved.max_nodes,
            "depth": resolved.max_depth,
            "array_len": resolved.max_array_len,
            "keys": resolved.max_keys,
            "wall_ms": resolved.max_wall_ms,
            "value_size": resolved.max_value_size,
            "total_size": resolved.max_total_value_size,
        }),
    );
    let codes: Vec<String> = outcome
        .final_codes
        .iter()
        .map(|code| material.redact_text(code).unwrap_or_else(|| code.clone()))
        .collect();
    receipt.insert("diagnostics".into(), serde_json::json!(codes));
    receipt.insert("applied".into(), applied_json);
    receipt.insert("document_clean".into(), serde_json::json!(document_clean));
    // A repair receipt describes a commit, not an evaluated result; it
    // carries no effect set and says so explicitly.
    receipt.insert(
        "effects".into(),
        serde_json::Value::String("unknown".to_string()),
    );
    let payload_out = if committed {
        payload_json
    } else {
        serde_json::Value::Null
    };
    write_envelope_v2(
        path,
        EnvelopeV2 {
            budget_profile: budget_label,
            granted: producer_granted(context.unwrap_or(&source_module)),
            tainted: tainted && committed,
            payload: payload_out,
            result: bound.as_deref(),
            receipt: serde_json::Value::Object(receipt),
            sender: None,
        },
    )
}

/// The evidence behind a gate verdict (L-P62): the redacted payload an
/// accepted candidate binds, the L-T06 receipt, and the failure class a
/// rejection names. One implementation for `active gate` and the
/// terminal round of `active propose`.
struct GateEvidence {
    payload: serde_json::Value,
    tainted: bool,
    result: Option<String>,
    receipt: serde_json::Value,
    /// The authority the producer claims for the verified document: its
    /// declared set when present, else what the process holds (L-P35 M5).
    granted: active_core::CapabilitySet,
}

fn gate_evidence(
    verdict: &test_runner::Verdict,
    accept: bool,
    profile: Option<&str>,
    capability: &str,
) -> GateEvidence {
    let mut failure_class = "other";
    if verdict
        .findings
        .iter()
        .any(|finding| finding.check == "parse" || finding.check == "size")
    {
        failure_class = "parse";
    } else if verdict
        .findings
        .iter()
        .any(|finding| finding.check == "schema" || finding.check == "schema-fatal")
    {
        // A fatal evaluation that is a budget trip keeps the L-T06 budget
        // class; any other schema-stage failure is validation.
        failure_class = match verdict.eval_failure.as_ref() {
            Some((code, _)) if code.starts_with('X') => "budget",
            _ => "validation",
        };
    }
    let mut codes: Vec<String> = Vec::new();
    for finding in &verdict.findings {
        for code in &finding.codes {
            if !codes.contains(code) {
                codes.push(code.clone());
            }
        }
    }
    let Some(module) = verdict.module.as_ref() else {
        return GateEvidence {
            payload: serde_json::Value::Null,
            tainted: false,
            result: None,
            granted: held_authority(),
            receipt: serde_json::json!({
                "outcome": if accept { "clean" } else { "failed" },
                "failure_class": failure_class,
                "capability": capability,
                "diagnostics": codes,
                "effects": "unknown",
            }),
        };
    };
    let effective_profile = profile
        .map(str::to_string)
        .or_else(|| active_core::secret::active_profile_name(module));
    // The verdict already ran the evaluation; binding a receipt never
    // re-evaluates (a second run could disagree with the verdict through
    // a wall-clock flake).
    let payload = match verdict.evaluated.as_ref() {
        Some((value, diags)) => {
            for diag in diags {
                if !codes.contains(&diag.code) {
                    codes.push(diag.code.clone());
                }
            }
            if accept {
                let material = active_core::secret::SecretProfile::with_context(
                    module,
                    effective_profile.as_deref(),
                    Some(&verdict.env),
                    None,
                );
                active_core::convert::redact_value(&material, value).into_value()
            } else {
                active_core::Value::Null
            }
        }
        None => {
            if let Some((code, diagnostics)) = verdict.eval_failure.as_ref() {
                if !code.is_empty() && !codes.contains(code) {
                    codes.push(code.clone());
                }
                for diag in diagnostics {
                    if !codes.contains(&diag.code) {
                        codes.push(diag.code.clone());
                    }
                }
            }
            active_core::Value::Null
        }
    };
    let receipt = outcome_receipt(
        module,
        effective_profile.as_deref(),
        &verdict.budget,
        &payload,
        Some(&payload),
        capability,
        &codes,
        !accept,
        failure_class,
    );
    let result = receipt
        .get("result")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let mut payload_json = serde_json::Value::Null;
    let mut tainted = false;
    if accept {
        payload_json = serde_json::from_str(&active_core::convert::value_to_pretty_json(&payload))
            .unwrap_or(serde_json::Value::Null);
        tainted = active_core::envelope::payload_tainted(&payload);
    }
    GateEvidence {
        payload: payload_json,
        tainted,
        result,
        granted: producer_granted(module),
        receipt,
    }
}

/// Dump the opt-in evaluation trail as JSONL on stderr. Events carry
/// counts and diagnostic codes only, never values, sources, or secrets
/// (enforced by construction in active_core::trace).
fn dump_trail(enabled: bool) {
    if !enabled {
        return;
    }
    // Trace serialization cannot fail for the closed TraceEvent shape,
    // but a failed event must never abort a successful evaluation:
    // skip it so --trace stays observability-only.
    for event in active_core::trace::take_trail() {
        if let Ok(value) = serde_json::to_value(&event) {
            eprintln!("{value}");
        }
    }
}

/// Print a diagnostic with its file and span when available. Multi-file
/// documents (includes) attribute each diagnostic to its own file.
fn report(d: &Diagnostic, fallback_file: &str) {
    let file = d.file.as_deref().unwrap_or(fallback_file);
    match &d.span {
        Some(s) => eprintln!(
            "{}:{}:{}: [{:?}] {}: {}",
            file, s.line, s.column, d.severity, d.code, d.message
        ),
        None => eprintln!("[{:?}] {}: {}", d.severity, d.code, d.message),
    }
}

/// Print an evaluation failure. Schema violations (strict mode) print
/// every carried diagnostic before the summary error.
/// Unix seconds for log and policy clocks.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// A registry refusal is always the documented E052 with a nonzero exit:
/// a partial pass never returns bytes and never silently proceeds.
fn registry_refuse(message: &str) -> ! {
    eprintln!("E052: {message}");
    std::process::exit(1);
}

fn report_eval_error(e: &EvalError, name: &str) {
    if let EvalError::ValidationFailed { diagnostics } = e {
        for d in diagnostics {
            report(d, name);
        }
    }
    // LANG-C-009: a budget trip replaces the diagnostics the walk had
    // collected, so the progressive warnings that preceded it travel on the
    // error. Print them first: they are the operator's advance notice.
    for d in e.attached_warnings() {
        report(d, name);
    }
    let file = e.file().unwrap_or(name);
    match e.span() {
        Some(s) => eprintln!(
            "{}:{}:{}: [Error] {}: {}",
            file,
            s.line,
            s.column,
            e.code(),
            e
        ),
        None => eprintln!("[Error] {}: {}", e.code(), e),
    }
}

/// Join a worker thread, turning a panic into a coded, non-panicking
/// failure (LANG-I-012). The FFI and WASM boundaries already isolate
/// panics; the CLI must not abort with exit 101 and a bare trace. The
/// panic payload is deliberately not echoed: it can contain document
/// text or secret material.
fn join_worker<T>(handle: std::thread::JoinHandle<T>, what: &str) -> anyhow::Result<T> {
    match handle.join() {
        Ok(value) => Ok(value),
        Err(_) => Err(anyhow::anyhow!(
            "E030: {what} panicked and the run was aborted; no partial output was released \
             (report this with the input if it is shareable)"
        )),
    }
}

/// LANG-H-007: Rust ignores `SIGPIPE` at startup, so a pipeline reader
/// that closes early (`active eval ... | head -1`) turns the next stdout
/// write into an EPIPE panic (exit 101) with a backtrace instead of the
/// conventional silent death (141) every Unix shell expects.
///
/// The disposition is restored with `sigaction`, not `signal`: on macOS
/// `signal()` reports success while writes still return `EPIPE` (Apple's
/// libc keeps extra action state, so only a fully zeroed action with
/// `SA_SIGINFO` clear restores the default). See the `sigpipe` crate,
/// which exists for this exact platform difference.
#[cfg(unix)]
fn restore_default_sigpipe() {
    // SAFETY: `action` is fully initialised before use (`zeroed` is the
    // documented starting point for `sigaction`, `sigemptyset` writes the
    // mask) and a disposition change is process-global by definition.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        libc::sigaction(libc::SIGPIPE, &action, std::ptr::null_mut());
    }
}

/// One semantic-diff result, shared by `active diff` and `active plan`.
struct DiffOutcome {
    old: PathBuf,
    new: PathBuf,
    old_hash: String,
    new_hash: String,
    old_includes: Vec<String>,
    new_includes: Vec<String>,
    old_include_paths: Vec<PathBuf>,
    new_include_paths: Vec<PathBuf>,
    values: Vec<active_core::diff::ValueChange>,
    schema: Vec<active_core::convert::CompatFinding>,
    impact: Vec<serde_json::Value>,
    impact_truncated: bool,
    notes: Vec<String>,
    behaviour: &'static str,
    old_has_schema: bool,
    new_has_schema: bool,
    profile: Option<String>,
    budget: active_core::eval::Budget,
    allow_parent_escapes: bool,
    trusted: bool,
}

impl DiffOutcome {
    /// The `diff` object used by `--format json` and embedded in a plan.
    fn document(&self) -> serde_json::Value {
        serde_json::json!({
            "old": self.old.to_string_lossy(),
            "new": self.new.to_string_lossy(),
            "behaviour": self.behaviour,
            "values": self.values,
            "schema": self.schema.iter().map(|finding| serde_json::json!({
                "code": finding.code,
                "severity": finding.severity,
                "path": finding.path,
                "message": finding.message,
            })).collect::<Vec<_>>(),
            "impact": self.impact,
            "impact_truncated": self.impact_truncated,
            "notes": self.notes,
        })
    }
}

/// Largest root document `plan`/`apply` will hash and evaluate. The
/// parser's own byte cap is the same order; this one runs before any
/// allocation.
const MAX_DIFF_INPUT_BYTES: u64 = 4 * 1024 * 1024;

/// Sorted include content identities: enough to verify that the graph
/// a plan reviewed is the graph apply would install.
fn include_hashes(module: &active_core::Module) -> Vec<String> {
    let mut hashes: Vec<String> = module
        .include_pins
        .iter()
        .map(|pin| format!("sha256:{}", pin.sha256))
        .collect();
    hashes.sort();
    hashes.dedup();
    hashes
}

fn render_diff_text(outcome: &DiffOutcome) {
    outln!("behaviour: {}", outcome.behaviour);
    if outcome.values.is_empty() {
        outln!("values: none");
    } else {
        outln!("values:");
        for change in &outcome.values {
            let marker = match change.change {
                active_core::diff::ChangeKind::Added => "+",
                active_core::diff::ChangeKind::Removed => "-",
                active_core::diff::ChangeKind::Changed => "~",
            };
            let types = match (&change.old_type, &change.new_type) {
                (Some(before), Some(after)) if before != after => format!("{before} -> {after}"),
                (Some(before), _) => before.clone(),
                (None, Some(after)) => after.clone(),
                (None, None) => "unknown".to_string(),
            };
            let echo = match (&change.old, &change.new) {
                (Some(before), Some(after)) => format!(" ({before} -> {after})"),
                (Some(before), None) => format!(" ({before})"),
                (None, Some(after)) => format!(" ({after})"),
                (None, None) => String::new(),
            };
            let path = if change.path.is_empty() {
                "<root>"
            } else {
                change.path.as_str()
            };
            outln!("  {marker} {path}: {types}{echo}");
        }
    }
    if !outcome.schema.is_empty() {
        outln!("schema:");
        for finding in &outcome.schema {
            outln!(
                "  [{}] {} {}: {}",
                finding.severity,
                finding.code,
                finding.path,
                finding.message
            );
        }
    }
    if !outcome.impact.is_empty() {
        outln!("impact:");
        for entry in &outcome.impact {
            let key = entry["key"].as_str().unwrap_or("");
            let paths = entry["paths"]
                .as_array()
                .map(|paths| {
                    paths
                        .iter()
                        .filter_map(|path| path.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            if paths.is_empty() {
                if entry["table_dependents_excluded"]
                    .as_bool()
                    .unwrap_or(false)
                {
                    outln!(
                        "  {key}: no non-table dependents (table dependents excluded by design)"
                    );
                } else {
                    outln!("  {key}: none");
                }
            } else {
                outln!("  {key}: {paths}");
            }
        }
    }
    if outcome.impact_truncated {
        outln!("note: impact output truncated");
    }
    for note in &outcome.notes {
        outln!("note: {note}");
    }
}

/// Build the strict semantic diff shared by `diff` and `plan`.
#[allow(clippy::too_many_arguments)]
fn build_semantic_diff(
    old: &Path,
    new: &Path,
    profile: &Option<String>,
    allow_parent_escapes: bool,
    trust: &Option<active_core::sign::TrustedKeys>,
    budget: active_core::eval::Budget,
) -> anyhow::Result<DiffOutcome> {
    let old_bytes = read_plan_input(old)?;
    let new_bytes = read_plan_input(new)?;
    let old_hash = active_core::provenance::sha256_hex(&old_bytes);
    let new_hash = active_core::provenance::sha256_hex(&new_bytes);
    // Strict on both sides: a diff of a repaired or invalid tree would
    // report a verdict for a document the language refuses.
    let old_module = parse_input(old, false, allow_parent_escapes, trust)?;
    let new_module = parse_input(new, false, allow_parent_escapes, trust)?;
    // The hash above and the parse below are two reads; if the bytes
    // moved between them, the plan would describe content it does not
    // install. Refuse instead of guessing.
    if read_plan_input(old)? != old_bytes {
        anyhow::bail!("{} changed while planning; re-run", display_path(old));
    }
    if read_plan_input(new)? != new_bytes {
        anyhow::bail!("{} changed while planning; re-run", display_path(new));
    }
    let old_includes = include_hashes(&old_module);
    let new_includes = include_hashes(&new_module);
    let old_include_paths: Vec<PathBuf> = old_module
        .include_pins
        .iter()
        .map(|pin| PathBuf::from(&pin.stamp))
        .collect();
    let new_include_paths: Vec<PathBuf> = new_module
        .include_pins
        .iter()
        .map(|pin| PathBuf::from(&pin.stamp))
        .collect();
    let mut engine = Engine::strict();
    set_profile_override(&mut engine, profile.clone());
    engine.budget = budget;
    if let Some(held) = HELD_CAPABILITIES.get() {
        engine.capabilities = *held;
    }
    let old_name = old.to_string_lossy().to_string();
    let new_name = new.to_string_lossy().to_string();
    let (old_value, old_diags, old_seeds) = match engine.evaluate_with_seeds(&old_module) {
        Ok(out) => out,
        Err(error) => {
            report_eval_error(&error, &old_name);
            anyhow::bail!("{}: evaluation failed", old.display());
        }
    };
    let (new_value, new_diags, new_seeds) = match engine.evaluate_with_seeds(&new_module) {
        Ok(out) => out,
        Err(error) => {
            report_eval_error(&error, &new_name);
            anyhow::bail!("{}: evaluation failed", new.display());
        }
    };
    for diagnostic in &old_diags {
        report(diagnostic, &old_name);
    }
    for diagnostic in &new_diags {
        report(diagnostic, &new_name);
    }
    // Strict mode treats a warning as a refusal (the CLI convention);
    // the report is only meaningful for two clean documents.
    if had_failure(&old_diags, false) || had_failure(&new_diags, false) {
        anyhow::bail!("diff refused: a document has errors or warnings (see diagnostics)");
    }
    let mut old_profile = complete_profile(active_core::secret::SecretProfile::for_engine(
        &old_module,
        &engine,
        &old_seeds,
    ))?;
    let mut new_profile = complete_profile(active_core::secret::SecretProfile::for_engine(
        &new_module,
        &engine,
        &new_seeds,
    ))?;
    // A value that is secret on only ONE side (for example a plain env
    // read becoming `secret(env.X)`) must redact on both, or the diff
    // itself becomes the oracle the redaction exists to prevent. Absorb
    // both directions, then seed the union's environment values.
    let new_snapshot = new_profile.clone();
    old_profile.absorb_material_profile(&new_snapshot);
    new_profile.absorb_material_profile(&old_profile);
    old_profile.absorb_environment(&engine.env);
    new_profile.absorb_environment(&engine.env);
    // Payload bytes never enter the comparison or the echoes; dropping
    // them halves the two-tree memory.
    let old_redacted = strip_blob_payloads(
        active_core::convert::redact_value(&old_profile, &old_value).as_value(),
    );
    let new_redacted = strip_blob_payloads(
        active_core::convert::redact_value(&new_profile, &new_value).as_value(),
    );
    // Compare the REDACTED trees: material values are never compared (a
    // secret or blob is always "changed"), so a guess can never be
    // confirmed by an "identical" answer.
    let mut values = active_core::diff::diff_values(&old_redacted, &new_redacted);
    for change in &mut values {
        change.old = diff_echo(&old_redacted, &change.path);
        change.new = diff_echo(&new_redacted, &change.path);
    }

    // Schema compatibility when both documents declare a schema; a
    // one-sided schema is a note, not a finding.
    let mut schema_findings: Vec<active_core::convert::CompatFinding> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    match (old_module.schema.is_some(), new_module.schema.is_some()) {
        (true, true) => {
            let mut findings = active_core::convert::compare_schemas(&old_module, &new_module)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            for finding in &mut findings {
                for profile in [&old_profile, &new_profile] {
                    if let Some(text) = profile.redact_authored_text(&finding.message) {
                        finding.message = text;
                    }
                    if let Some(text) = profile.redact_text(&finding.message) {
                        finding.message = text;
                    }
                }
                finding.path = redact_diff_path(&old_profile, &new_profile, &finding.path);
            }
            schema_findings = findings;
        }
        (true, false) => notes.push("only the old document declares a schema".to_string()),
        (false, true) => notes.push("only the new document declares a schema".to_string()),
        (false, false) => notes.push("neither document declares a schema".to_string()),
    }
    if !old_module.profiles.is_empty() || !new_module.profiles.is_empty() {
        notes.push("profile bodies other than the selected profile are not compared".to_string());
    }

    // Dependents of every changed path, resolved to the longest dotted
    // prefix in the document that still has it (candidate first). The
    // output is capped: a long alias chain must not turn a diff into an
    // unbounded report.
    const MAX_DIFF_IMPACT_KEYS: usize = 64;
    const MAX_DIFF_IMPACT_PATHS: usize = 4096;
    let mut impact: Vec<serde_json::Value> = Vec::new();
    let mut impact_truncated = false;
    let mut total_paths = 0usize;
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for change in &values {
        let Some((module, resolved_key, id)) =
            resolve_diff_impact(&new_module, &old_module, &change.path)
        else {
            continue;
        };
        if !seen.insert(resolved_key.clone()) {
            continue;
        }
        if impact.len() >= MAX_DIFF_IMPACT_KEYS {
            impact_truncated = true;
            break;
        }
        let found = active_core::graph::impact_paths_detailed(module, id);
        let mut paths = found.paths;
        if total_paths.saturating_add(paths.len()) > MAX_DIFF_IMPACT_PATHS {
            paths.truncate(MAX_DIFF_IMPACT_PATHS.saturating_sub(total_paths));
            impact_truncated = true;
        }
        total_paths = total_paths.saturating_add(paths.len());
        let paths: Vec<String> = paths
            .into_iter()
            .map(|path| redact_diff_path(&old_profile, &new_profile, &path))
            .collect();
        impact.push(serde_json::json!({
            "key": redact_diff_path(&old_profile, &new_profile, &resolved_key),
            "paths": paths,
            "table_dependents_excluded": found.table_dependents_excluded,
        }));
    }
    // Paths are read by humans and agents; a material key renders as the
    // marker like every other export surface.
    for change in &mut values {
        change.path = redact_diff_path(&old_profile, &new_profile, &change.path);
    }

    let behaviour = if values.is_empty() {
        "identical"
    } else {
        "changed"
    };
    Ok(DiffOutcome {
        old: old.to_path_buf(),
        new: new.to_path_buf(),
        old_hash,
        new_hash,
        old_includes,
        new_includes,
        old_include_paths,
        new_include_paths,
        values,
        schema: schema_findings,
        impact,
        impact_truncated,
        notes,
        behaviour,
        old_has_schema: old_module.schema.is_some(),
        new_has_schema: new_module.schema.is_some(),
        profile: profile.clone(),
        budget: engine.budget.resolve(),
        allow_parent_escapes,
        trusted: trust.is_some(),
    })
}

/// A path for humans: drop the Windows verbatim prefix.
fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    match text.strip_prefix(r"\\?\") {
        Some(stripped) => stripped.to_string(),
        None => text,
    }
}

/// Read a regular file with a hard byte cap. Symlinks, devices, and
/// pipes are refused: a plan must not be able to hang or exhaust a read.
fn read_capped(path: &Path, limit: u64) -> anyhow::Result<Vec<u8>> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| anyhow::anyhow!("cannot inspect {}: {e}", path.display()))?;
    if !metadata.file_type().is_file() {
        anyhow::bail!("{} is not a regular file", display_path(path));
    }
    if metadata.len() > limit && limit != u64::MAX {
        anyhow::bail!("{} exceeds the {limit} byte limit", display_path(path));
    }
    let mut bytes = Vec::new();
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        // A FIFO swapped in after the path check must not block the open.
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    // Re-check the OPENED handle, not only the path.
    let opened = file
        .metadata()
        .map_err(|e| anyhow::anyhow!("cannot inspect {}: {e}", path.display()))?;
    if !opened.is_file() {
        anyhow::bail!("{} is not a regular file", display_path(path));
    }
    if opened.len() > limit && limit != u64::MAX {
        anyhow::bail!("{} exceeds the {limit} byte limit", display_path(path));
    }
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > limit && limit != u64::MAX {
        anyhow::bail!("{} exceeds the {limit} byte limit", display_path(path));
    }
    Ok(bytes)
}

fn read_plan_input(path: &Path) -> anyhow::Result<Vec<u8>> {
    read_capped(path, MAX_DIFF_INPUT_BYTES)
}

/// True when two paths name the same target (existing or intended).
fn same_target(a: &Path, b: &Path) -> bool {
    fn absolute(path: &Path) -> PathBuf {
        if let Ok(canonical) = std::fs::canonicalize(path) {
            return canonical;
        }
        let parent = path
            .parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok())
            .unwrap_or_else(|| PathBuf::from("."));
        parent.join(path.file_name().unwrap_or_default())
    }
    absolute(a) == absolute(b)
}

/// The deepest directory that contains both inputs, used as the
/// default plan root so the plan's relative paths stay confined.
fn common_root(old: &Path, new: &Path) -> PathBuf {
    let mut candidate = old.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    while !new.starts_with(&candidate) {
        candidate = match candidate.parent() {
            Some(parent) => parent.to_path_buf(),
            None => return PathBuf::from("."),
        };
    }
    candidate
}

/// A path relative to the plan's root, slash-separated.
fn confined_relative(root: &Path, file: &Path) -> anyhow::Result<String> {
    let relative = file.strip_prefix(root).map_err(|_| {
        anyhow::anyhow!(
            "{} is outside --root {}; pass the common ancestor",
            display_path(file),
            display_path(root)
        )
    })?;
    let relative = relative.to_str().ok_or_else(|| {
        anyhow::anyhow!(
            "{} has a non-UTF-8 name; a plan cannot carry it",
            display_path(file)
        )
    })?;
    let text = relative.replace('\\', "/");
    if text.is_empty()
        || text.starts_with('/')
        || text
            .split('/')
            .any(|segment| segment.is_empty() || segment == "..")
    {
        anyhow::bail!("{} is not a confined plan path", display_path(file));
    }
    Ok(text)
}

/// Reject absolute paths and `..` before joining under the apply root.
fn relative_plan_path(raw: &str) -> anyhow::Result<PathBuf> {
    if raw.is_empty() {
        anyhow::bail!("apply refused [plan-shape]: an empty path");
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        anyhow::bail!("apply refused [root]: absolute plan paths are not allowed");
    }
    for component in path.components() {
        match component {
            std::path::Component::Normal(_) => {}
            _ => anyhow::bail!("apply refused [root]: a plan path escapes the root"),
        }
    }
    Ok(path.to_path_buf())
}

/// Resolve a relative plan path under the canonical root, refusing any
/// escape and any non-regular target.
fn confined_join(root: &Path, relative: &Path) -> anyhow::Result<PathBuf> {
    let joined = root.join(relative);
    let canonical = std::fs::canonicalize(&joined)
        .map_err(|e| anyhow::anyhow!("apply refused [root]: {}: {e}", display_path(&joined)))?;
    if !canonical.starts_with(root) {
        anyhow::bail!(
            "apply refused [root]: {} escapes the root",
            display_path(&joined)
        );
    }
    let metadata = std::fs::symlink_metadata(&canonical)
        .map_err(|e| anyhow::anyhow!("apply refused [root]: {}: {e}", display_path(&canonical)))?;
    if !metadata.file_type().is_file() {
        anyhow::bail!(
            "apply refused [root]: {} is not a regular file",
            display_path(&canonical)
        );
    }
    Ok(canonical)
}

fn require_exact_keys(
    value: &serde_json::Value,
    expected: &[&str],
    label: &str,
) -> anyhow::Result<()> {
    let map = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("apply refused [plan-shape]: {label} is not an object"))?;
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected: Vec<&str> = expected.to_vec();
    expected.sort_unstable();
    if keys != expected {
        anyhow::bail!("apply refused [plan-shape]: {label} keys are {keys:?}, want {expected:?}");
    }
    Ok(())
}

fn budget_json(budget: &active_core::eval::Budget) -> serde_json::Value {
    let resolved = budget.resolve();
    serde_json::json!({
        "nodes": resolved.max_nodes,
        "depth": resolved.max_depth,
        "array_len": resolved.max_array_len,
        "keys": resolved.max_keys,
        "wall_ms": resolved.max_wall_ms,
        "value_size": resolved.max_value_size,
        "total_size": resolved.max_total_value_size,
    })
}

fn budget_from_json(value: &serde_json::Value) -> anyhow::Result<active_core::eval::Budget> {
    require_exact_keys(
        value,
        &[
            "nodes",
            "depth",
            "array_len",
            "keys",
            "wall_ms",
            "value_size",
            "total_size",
        ],
        "context.budget",
    )?;
    let number = |name: &str| {
        value[name]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("apply refused [plan-shape]: budget.{name}"))
    };
    Ok(active_core::eval::Budget {
        max_nodes: number("nodes")?,
        max_depth: number("depth")?,
        max_array_len: number("array_len")?,
        max_keys: number("keys")?,
        max_wall_ms: number("wall_ms")?,
        max_value_size: number("value_size")?,
        max_total_value_size: number("total_size")?,
    })
}

fn string_array(value: &serde_json::Value, label: &str) -> anyhow::Result<Vec<String>> {
    let items = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("apply refused [plan-shape]: {label} is not an array"))?;
    items
        .iter()
        .map(|item| {
            item.as_str().map(str::to_string).ok_or_else(|| {
                anyhow::anyhow!("apply refused [plan-shape]: {label} has a non-string")
            })
        })
        .collect()
}

/// A domain-separated MAC over a JSON document without its own field.
fn document_mac(
    document: &serde_json::Value,
    field: &str,
    key: &[u8; active_core::cache::KEY_BYTES],
    domain: &str,
) -> anyhow::Result<String> {
    let mut object = document.clone();
    let map = object
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("document is not a JSON object"))?;
    map.remove(field);
    let canonical = active_core::envelope::canonical_json(&object);
    Ok(active_core::cache::keyed_mac(
        key,
        domain,
        canonical.as_bytes(),
    ))
}

fn plan_risk(outcome: &DiffOutcome) -> &'static str {
    let breaking = outcome.schema.iter().any(|finding| finding.is_breaking());
    if breaking || (outcome.old_has_schema && !outcome.new_has_schema) {
        "breaking"
    } else if !outcome.values.is_empty() {
        "behavior-change"
    } else {
        "review-required"
    }
}

/// A diff view without the display paths, for comparing a plan's
/// narrative with a fresh review of the resolved files.
fn narrative(document: &serde_json::Value) -> serde_json::Value {
    let mut view = document.clone();
    if let Some(map) = view.as_object_mut() {
        map.remove("old");
        map.remove("new");
    }
    view
}

fn looks_like_receipt(path: &Path) -> bool {
    read_capped(path, 1024 * 1024)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .map(|document| {
            let applied = document["apply"]["version"].as_u64() == Some(1)
                && document["apply"]["applied"].as_bool() == Some(true);
            // L-P41: a refusal receipt is a receipt too; --force may
            // replace it (the baseline was never touched).
            let refused = document["refusal"]["version"].as_u64() == Some(1)
                && document["refusal"]["applied"].as_bool() == Some(false);
            applied || refused
        })
        .unwrap_or(false)
}

/// L-P41: the stable refusal class an `active apply` failure printed, for
/// the refusal receipt. Unknown shapes become `other` (the CLI's message
/// prefix is the public contract; the class list is closed).
fn apply_refusal_class(error: &anyhow::Error) -> &'static str {
    let text = format!("{error}");
    let Some((_, rest)) = text.split_once("apply refused [") else {
        return "other";
    };
    let Some((class, _)) = rest.split_once(']') else {
        return "other";
    };
    match class {
        "plan-shape" => "plan-shape",
        "plan-hash" => "plan-hash",
        "root" => "root",
        "context" => "context",
        "baseline" => "baseline",
        "candidate" => "candidate",
        "drift" => "drift",
        "receipt" => "receipt",
        "io" => "io",
        _ => "other",
    }
}

/// L-P41: the refusal receipt for a failed `active apply`. It records the
/// stable class and, only when the plan's MAC and approval verified, the
/// plan hash and its structural steps. The baseline is never touched.
fn write_apply_refusal_receipt(
    path: &Path,
    force: bool,
    class: &str,
    plan_hash: Option<&str>,
    steps: Option<&serde_json::Value>,
    key: &[u8; active_core::cache::KEY_BYTES],
) -> anyhow::Result<()> {
    if path.exists() {
        if !force {
            anyhow::bail!(
                "apply refused [receipt]: {} exists; pass --force",
                display_path(path)
            );
        }
        if !looks_like_receipt(path) {
            anyhow::bail!(
                "apply refused [receipt]: --force only replaces an apply receipt, and {} is not one",
                display_path(path)
            );
        }
    }
    let mut refusal = serde_json::json!({
        "version": 1,
        "applied": false,
        "failure_class": class,
    });
    if let Some(hash) = plan_hash {
        refusal["plan_hash"] = serde_json::json!(hash);
    }
    if let Some(steps) = steps {
        refusal["steps"] = steps.clone();
    }
    let receipt_hash = document_mac(&refusal, "receipt_hash", key, "active.plan-receipt.v1")?;
    refusal["receipt_hash"] = serde_json::json!(receipt_hash);
    let document = serde_json::json!({ "refusal": refusal });
    let rendered = serde_json::to_string_pretty(&document)
        .map_err(|e| anyhow::anyhow!("receipt serialize failed: {e}"))?;
    Ok(atomic_write(path, rendered.as_bytes())?)
}

fn normalize_approve(approve: &str) -> String {
    let approve = approve.trim();
    if approve.starts_with("mac:") {
        approve.to_string()
    } else {
        format!("mac:{approve}")
    }
}

/// A prepared temporary file that removes itself unless published.
pub(crate) struct Prepared {
    path: PathBuf,
    published: bool,
    /// The target's permissions, applied after the rename so a secret
    /// temporary file never inherits a wider mode before it is published.
    permissions: Option<std::fs::Permissions>,
    /// L-P33 replace-link mode: a symlink/junction/reparse target is
    /// replaced by name, and publish performs the mandatory Unix
    /// parent-directory sync.
    replace_link: bool,
}

/// Internal test seam for the atomic-write primitive: `tokens` supplies
/// deterministic temp tokens (planted-temp sub-case).
#[derive(Default)]
pub(crate) struct WriteSeams {
    pub tokens: Option<std::collections::VecDeque<u128>>,
}

#[cfg(test)]
thread_local! {
    /// Test-only parent-directory-sync fault seam: pins the
    /// PublishedParentSync row by unit instance.
    pub(crate) static FAIL_PARENT_SYNC: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

impl Drop for Prepared {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Structured atomic-write failure: the stage is carried as data because
/// simulate must map it to a fixed reason while every other caller keeps
/// the live byte-identical messages through Display.
pub(crate) enum AtomicWriteError {
    SymlinkRefused {
        target: PathBuf,
    },
    TempCreate {
        temp: PathBuf,
        error: std::io::Error,
    },
    TempCreateExhausted {
        target: PathBuf,
    },
    Write {
        temp: PathBuf,
        error: std::io::Error,
    },
    Rename {
        target: PathBuf,
        error: std::io::Error,
    },
    RenameRestorePermissions {
        target: PathBuf,
        rename: std::io::Error,
        restore: std::io::Error,
    },
    PublishedRestorePermissions {
        target: PathBuf,
        error: std::io::Error,
    },
    /// L-P33: the new bytes are published, but the mandatory Unix
    /// parent-directory sync failed (never rolled back).
    PublishedParentSync {
        target: PathBuf,
        error: std::io::Error,
    },
}

impl std::fmt::Debug for AtomicWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AtomicWriteError::SymlinkRefused { .. } => {
                write!(f, "AtomicWriteError::SymlinkRefused")
            }
            AtomicWriteError::TempCreate { error, .. } => {
                write!(f, "AtomicWriteError::TempCreate {{ error: {error:?} }}")
            }
            AtomicWriteError::TempCreateExhausted { .. } => {
                write!(f, "AtomicWriteError::TempCreateExhausted")
            }
            AtomicWriteError::Write { error, .. } => {
                write!(f, "AtomicWriteError::Write {{ error: {error:?} }}")
            }
            AtomicWriteError::Rename { error, .. } => {
                write!(f, "AtomicWriteError::Rename {{ error: {error:?} }}")
            }
            AtomicWriteError::RenameRestorePermissions {
                rename, restore, ..
            } => write!(
                f,
                "AtomicWriteError::RenameRestorePermissions {{ rename: {rename:?}, restore: {restore:?} }}"
            ),
            AtomicWriteError::PublishedRestorePermissions { error, .. } => write!(
                f,
                "AtomicWriteError::PublishedRestorePermissions {{ error: {error:?} }}"
            ),
            AtomicWriteError::PublishedParentSync { error, .. } => write!(
                f,
                "AtomicWriteError::PublishedParentSync {{ error: {error:?} }}"
            ),
        }
    }
}

impl std::fmt::Display for AtomicWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AtomicWriteError::SymlinkRefused { target } => {
                write!(
                    f,
                    "refusing to replace the symlink {}",
                    display_path(target)
                )
            }
            AtomicWriteError::TempCreate { temp, error } => {
                write!(f, "cannot create {}: {error}", display_path(temp))
            }
            AtomicWriteError::TempCreateExhausted { target } => write!(
                f,
                "cannot create a temporary file next to {}",
                display_path(target)
            ),
            AtomicWriteError::Write { temp, error } => {
                write!(f, "cannot write {}: {error}", display_path(temp))
            }
            AtomicWriteError::Rename { target, error } => {
                write!(f, "cannot publish {}: {error}", display_path(target))
            }
            AtomicWriteError::RenameRestorePermissions { target, rename, .. } => write!(
                f,
                "cannot publish {} ({rename}); the destination's permissions could not be restored",
                display_path(target)
            ),
            AtomicWriteError::PublishedRestorePermissions { target, error } => write!(
                f,
                "published {} but could not restore its permissions: {error}",
                display_path(target)
            ),
            AtomicWriteError::PublishedParentSync { target, error } => write!(
                f,
                "published {} but could not sync its parent directory: {error}",
                display_path(target)
            ),
        }
    }
}

impl std::error::Error for AtomicWriteError {}

/// A symlink, junction, or other reparse point at `meta` (dangling
/// included). Ordinary prepare refuses symlinks; replace-link replaces
/// the link itself and never writes through it.
fn is_link_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn temp_component(stem: &str, pid: u32, token: u128, attempt: usize) -> String {
    format!(".{stem}.tmp-{pid}-{token:x}-{attempt}")
}

/// The sibling temp stem: the target's final name, or `file` when the
/// name is absent/non-UTF-8 or the derived component would exceed 240
/// UTF-16 code units.
fn temp_stem(path: &Path, pid: u32, token: u128, attempt: usize) -> String {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return "file".to_string();
    };
    if temp_component(name, pid, token, attempt)
        .encode_utf16()
        .count()
        > 240
    {
        "file".to_string()
    } else {
        name.to_string()
    }
}

/// Create the temporary file for an atomic publish, owner-only on Unix
/// and never following a pre-created path. The caller publishes it.
#[allow(clippy::permissions_set_readonly_false)]
pub(crate) fn prepare_write(path: &Path, bytes: &[u8]) -> Result<Prepared, AtomicWriteError> {
    prepare_write_seamed(path, bytes, false, &mut WriteSeams::default())
}

/// L-P33 replace-link primitive: identical to `prepare_write` except a
/// symlink/junction/reparse point at the target (dangling included) is
/// replaced by name and its target is never opened, written through,
/// truncated, permission-cleared, or permission-restored.
pub(crate) fn prepare_write_replace_link(
    path: &Path,
    bytes: &[u8],
) -> Result<Prepared, AtomicWriteError> {
    prepare_write_seamed(path, bytes, true, &mut WriteSeams::default())
}

pub(crate) fn prepare_write_seamed(
    path: &Path,
    bytes: &[u8],
    replace_link: bool,
    seams: &mut WriteSeams,
) -> Result<Prepared, AtomicWriteError> {
    if !replace_link {
        // A symlink at the target is not a file to replace (Item 2).
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.file_type().is_symlink() {
                return Err(AtomicWriteError::SymlinkRefused {
                    target: path.to_path_buf(),
                });
            }
        }
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let pid = std::process::id();
    for attempt in 0..16 {
        // An unpredictable name: a local squatter cannot pre-create the
        // one file the write will use. The create_new open remains the
        // authority; a collision retries with a fresh token.
        let token = seams
            .tokens
            .as_mut()
            .and_then(|tokens| tokens.pop_front())
            .unwrap_or_else(random_token);
        let stem = temp_stem(path, pid, token, attempt);
        let tmp = parent.join(temp_component(&stem, pid, token, attempt));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&tmp) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(AtomicWriteError::TempCreate { temp: tmp, error });
            }
        };
        if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(AtomicWriteError::Write { temp: tmp, error });
        }
        drop(file);
        // Capture but do not apply the target's permissions: the temp
        // stays owner-only until the rename, then the mode is restored.
        // A replaced link and an absent target capture nothing.
        let permissions = if replace_link {
            match std::fs::symlink_metadata(path) {
                Ok(meta) if !is_link_or_reparse(&meta) && meta.file_type().is_file() => {
                    Some(meta.permissions())
                }
                _ => None,
            }
        } else {
            std::fs::metadata(path).ok().map(|meta| meta.permissions())
        };
        return Ok(Prepared {
            path: tmp,
            published: false,
            permissions,
            replace_link,
        });
    }
    Err(AtomicWriteError::TempCreateExhausted {
        target: path.to_path_buf(),
    })
}

/// Publish a prepared temporary file over its target.
pub(crate) fn publish(prepared: &mut Prepared, path: &Path) -> Result<(), AtomicWriteError> {
    publish_with(prepared, path, false)
}

/// State-record publication: like [`publish`], but a writable+executable
/// yet unreadable parent directory (whose parent fsync cannot open the
/// directory read-only on Unix) is not a write refusal - the rename
/// already published the file, and record's pinned unreadable-parent
/// arm requires success. Overlay publication keeps the strict
/// [`publish`] contract (`PublishedParentSync` on any parent open/sync
/// failure).
pub(crate) fn publish_state(prepared: &mut Prepared, path: &Path) -> Result<(), AtomicWriteError> {
    publish_with(prepared, path, true)
}

#[allow(clippy::permissions_set_readonly_false)]
fn publish_with(
    prepared: &mut Prepared,
    path: &Path,
    tolerate_unreadable_parent_sync: bool,
) -> Result<(), AtomicWriteError> {
    #[cfg(test)]
    let fail_parent_sync = FAIL_PARENT_SYNC.with(|flag| flag.get());
    #[cfg(not(test))]
    let fail_parent_sync = false;
    let tmp = prepared.path.clone();
    // The temp stays owner-only until the rename; the target's mode is
    // restored afterwards (a read-only target must be writable to rename
    // over on Windows, so clear that bit first).
    if let Some(permissions) = prepared.permissions.as_ref() {
        if permissions.readonly() {
            let mut writable = permissions.clone();
            writable.set_readonly(false);
            let _ = std::fs::set_permissions(path, writable);
        }
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        if let Some(permissions) = prepared.permissions.take() {
            if let Err(restore) = std::fs::set_permissions(path, permissions) {
                let _ = std::fs::remove_file(&tmp);
                return Err(AtomicWriteError::RenameRestorePermissions {
                    target: path.to_path_buf(),
                    rename: error,
                    restore,
                });
            }
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(AtomicWriteError::Rename {
            target: path.to_path_buf(),
            error,
        });
    }
    prepared.published = true;
    if let Some(permissions) = prepared.permissions.take() {
        if let Err(error) = std::fs::set_permissions(path, permissions) {
            return Err(AtomicWriteError::PublishedRestorePermissions {
                target: path.to_path_buf(),
                error,
            });
        }
    }
    if prepared.replace_link {
        #[cfg(unix)]
        {
            if fail_parent_sync {
                return Err(AtomicWriteError::PublishedParentSync {
                    target: path.to_path_buf(),
                    error: std::io::Error::other("test parent-directory sync failure"),
                });
            }
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            match std::fs::File::open(parent) {
                Ok(dir) => {
                    if let Err(error) = dir.sync_all() {
                        return Err(AtomicWriteError::PublishedParentSync {
                            target: path.to_path_buf(),
                            error,
                        });
                    }
                }
                // A writable+executable but unreadable parent directory
                // cannot be opened read-only for fsync, while the rename
                // itself needs only write+execute and already published
                // the file. Only state publication tolerates the
                // unavailable parent sync; overlay publication keeps the
                // strict PublishedParentSync contract.
                Err(error)
                    if tolerate_unreadable_parent_sync
                        && error.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(error) => {
                    return Err(AtomicWriteError::PublishedParentSync {
                        target: path.to_path_buf(),
                        error,
                    });
                }
            }
        }
        #[cfg(not(unix))]
        {
            // Windows performs no parent-directory sync, so the Unix
            // unreadable-parent tolerance has nothing to apply to; the
            // test-only seam still pins the failure row by unit instance.
            let _ = tolerate_unreadable_parent_sync;
            if fail_parent_sync {
                return Err(AtomicWriteError::PublishedParentSync {
                    target: path.to_path_buf(),
                    error: std::io::Error::other("test parent-directory sync failure"),
                });
            }
        }
    } else {
        #[cfg(unix)]
        {
            if let Some(parent) = path.parent() {
                if let Ok(directory) = std::fs::File::open(parent) {
                    let _ = directory.sync_all();
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = fail_parent_sync;
        }
    }
    Ok(())
}

/// Write a file atomically, preserving an existing target's permissions.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), AtomicWriteError> {
    let mut prepared = prepare_write(path, bytes)?;
    publish(&mut prepared, path)
}

/// L-P63: read and validate a closure manifest WITHOUT touching the
/// positional document. Manifest validation wins over the document read:
/// an invalid manifest is E048 before the document is opened.
fn load_manifest_checked(
    manifest: &std::path::Path,
) -> anyhow::Result<(String, active_core::sandbox::ManifestSummary)> {
    if let Ok(metadata) = std::fs::metadata(manifest) {
        if metadata.len() > 24 * 1024 * 1024 {
            anyhow::bail!("closure manifest exceeds the 24 MiB transport cap");
        }
    }
    let manifest_text = std::fs::read_to_string(manifest)?;
    let summary = active_core::sandbox::InputClosure::validate_manifest_json(&manifest_text)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok((manifest_text, summary))
}

/// L-P63 (2a): compare a `--at` flag with the closure manifest `clock_s`.
/// A well-formed `--at` equal to `clock_s` proceeds; a disagreeing or
/// absent `clock_s` is E048 at (2a). A malformed `--at` is not compared
/// and falls through to step (4) (E056 invalid after read+parse).
fn closure_clock_compare(at: Option<&str>, clock_s: Option<i64>) -> anyhow::Result<()> {
    if let Some(text) = at {
        if let Ok(epoch) = active_core::types::parse_instant_value(text) {
            match clock_s {
                Some(declared) if declared == epoch => {}
                Some(_) => {
                    anyhow::bail!("closure manifest clock_s disagrees with --at")
                }
                None => anyhow::bail!("closure manifest declares no clock_s for --at"),
            }
        }
    }
    Ok(())
}

/// L-P63: validate the manifest, compare `--at`, then read the positional
/// document only when the manifest carries no `document_b64`, then build
/// the closure. `build_closure` keeps the no-`at` form for callers with no
/// clock channel.
fn load_closure_checked(
    manifest: &std::path::Path,
    document: &std::path::Path,
    at: Option<&str>,
) -> anyhow::Result<InputClosure> {
    let (manifest_text, summary) = load_manifest_checked(manifest)?;
    closure_clock_compare(at, summary.clock_s)?;
    // Only read the positional document when the closure does not carry
    // its own bytes; a self-contained manifest plus a nonexistent path
    // must still work and must not touch the host file (M-5).
    let document_text = if summary.has_document_b64 {
        None
    } else {
        Some(std::fs::read_to_string(document)?)
    };
    let base = document
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    InputClosure::from_manifest(&manifest_text, document_text.as_deref(), |include| {
        std::fs::read_to_string(base.join(include))
            .map_err(|error| format!("cannot read include `{include}`: {error}"))
    })
    .map_err(|error| anyhow::anyhow!("{error}"))
}

fn sandboxed_outcome(
    manifest: &std::path::Path,
    document: &std::path::Path,
    resilient: bool,
    pure: bool,
    redact: bool,
    at: Option<&str>,
) -> anyhow::Result<(active_core::Value, Vec<active_core::Diagnostic>)> {
    let closure = load_closure_checked(manifest, document, at)
        .map_err(|error| anyhow::anyhow!("E048: {error}"))?;
    let sandbox = Sandbox::new(closure).map_err(|error| anyhow::anyhow!("E048: {error}"))?;
    let options = with_parse_limits(ParseOptions {
        resilient,
        ..Default::default()
    });
    let name = document.to_string_lossy().to_string();
    let module = match sandbox.parse(options) {
        Ok(module) => module,
        Err(diagnostics) => {
            for d in &diagnostics {
                report(d, &name);
            }
            anyhow::bail!("parse failed");
        }
    };
    // (4) malformed --at after parse, before evaluation.
    if let Some(text) = at {
        if let Err(diag) = clock_gate_value(text) {
            report(&diag, &name);
            std::process::exit(1);
        }
    }
    let mut engine = Engine::hermetic();
    engine.resilient = resilient;
    engine.pure = pure;
    // L-P35 review H5: the closure path honours the host's held set;
    // otherwise `--sandbox-closure --capability` would silently widen.
    if let Some(held) = HELD_CAPABILITIES.get() {
        engine.capabilities = *held;
    }
    let outcome = if redact {
        sandbox
            .evaluate_redacted(&engine, &module)
            .map(|(value, diagnostics)| (value.into_value(), diagnostics))
    } else {
        sandbox.evaluate(&engine, &module)
    };
    outcome.map_err(|error| anyhow::anyhow!("{}: {error}", error.code()))
}

fn run_sandboxed_command(command: &Commands, manifest: &std::path::Path) -> anyhow::Result<()> {
    match command {
        Commands::Eval {
            file,
            format,
            resilient,
            pure,
            at,
            ..
        } => {
            // (3) the format gate runs BEFORE manifest load, document
            // read/parse, and malformed --at.
            if format != "json" {
                anyhow::bail!("--sandbox-closure supports `eval --format json`");
            }
            let (value, diagnostics) =
                sandboxed_outcome(manifest, file, *resilient, *pure, true, at.as_deref())?;
            for diagnostic in &diagnostics {
                eprintln!(
                    "[{:?}] {}: {}",
                    diagnostic.severity, diagnostic.code, diagnostic.message
                );
            }
            println!("{}", active_core::convert::value_to_pretty_json(&value));
            if diagnostics
                .iter()
                .any(|d| d.severity == active_core::Severity::Error)
            {
                anyhow::bail!("sandboxed evaluation reported errors");
            }
            Ok(())
        }
        Commands::Check {
            file,
            resilient,
            pure,
            at,
            ..
        } => {
            let (_, diagnostics) =
                sandboxed_outcome(manifest, file, *resilient, *pure, false, at.as_deref())?;
            for diagnostic in &diagnostics {
                eprintln!(
                    "[{:?}] {}: {}",
                    diagnostic.severity, diagnostic.code, diagnostic.message
                );
            }
            if diagnostics
                .iter()
                .any(|d| d.severity == active_core::Severity::Error)
            {
                anyhow::bail!("sandboxed check reported errors");
            }
            Ok(())
        }
        Commands::Test { paths, strict, .. } => {
            let mut failed = false;
            for path in paths {
                let files = if path.is_dir() {
                    std::fs::read_dir(path)?
                        .filter_map(Result::ok)
                        .map(|entry| entry.path())
                        .filter(|path| path.extension().is_some_and(|ext| ext == "active"))
                        .collect::<Vec<_>>()
                } else {
                    vec![path.clone()]
                };
                for file in files {
                    let (_, diagnostics) =
                        sandboxed_outcome(manifest, &file, true, false, false, None)?;
                    let bad = diagnostics.iter().any(|d| {
                        d.severity == active_core::Severity::Error
                            || (*strict && d.severity == active_core::Severity::Warning)
                    });
                    if bad {
                        failed = true;
                        for diagnostic in &diagnostics {
                            eprintln!(
                                "{}: [{:?}] {}: {}",
                                file.display(),
                                diagnostic.severity,
                                diagnostic.code,
                                diagnostic.message
                            );
                        }
                    }
                }
            }
            if failed {
                anyhow::bail!("sandboxed test reported failures");
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// L-P35 review M5: the one mapping from a command to the authority it
/// needs. `evaluate` and `read-secrets` are enforced inside the engine;
/// this covers the workspace-mutating (`apply`) and tree-reading
/// (`inspect`) surfaces, plus `sign`. `spec/tool-result-envelope.md`
/// carries the normative table.
fn required_authority(command: &Commands) -> Option<active_core::Capability> {
    use active_core::Capability;
    match command {
        // Workspace mutation: writing source, plans, lockfiles, stores,
        // receipts, audit trails, or generated output paths.
        Commands::Apply { .. } | Commands::Repair { .. } | Commands::Store { .. } => {
            Some(Capability::Apply)
        }
        Commands::Plan { output, .. } => output
            .as_ref()
            .map(|_| Capability::Apply)
            .or(Some(Capability::Inspect)),
        // L-P35 review H1: a proposal's receipt is a workspace write like
        // its output (`spec/tool-result-envelope.md` §51, the apply row).
        Commands::Propose {
            output,
            receipt,
            generator,
            ..
        } => (output.is_some() || receipt.is_some() || generator.is_some())
            .then_some(Capability::Apply)
            .or(Some(Capability::Inspect)),
        // L-P35 review H1: `lock --store` writes the include store.
        Commands::Lock { output, store, .. } => (output.is_some() || store.is_some())
            .then_some(Capability::Apply)
            .or(Some(Capability::Inspect)),
        Commands::Gate { receipt, .. } => receipt
            .as_ref()
            .map(|_| Capability::Apply)
            .or(Some(Capability::Inspect)),
        // L-P45: `why` derives effect/loser records from an evaluation,
        // so it needs evaluate (the engine adds read-secrets when the
        // document reads env or secrets).
        Commands::Why { .. } => Some(Capability::Evaluate),
        Commands::Simulate { .. } => None,
        // L-P58: query checks evaluate then inspect itself, in that order.
        Commands::Query { .. } => None,
        Commands::Fmt { write: true, .. } => Some(Capability::Apply),
        // L-P51: `--trace FILE` is a workspace write (apply). A
        // source-backed query evaluates the document (evaluate); only a
        // `--trace-replay` reads a record without evaluating (inspect).
        Commands::Debug {
            trace,
            trace_replay,
            ..
        } => {
            if *trace_replay {
                Some(Capability::Inspect)
            } else if trace.is_some() {
                Some(Capability::Apply)
            } else {
                // The default step trace, `--break`, `--replay`, and a
                // source-backed query all evaluate the document.
                Some(Capability::Evaluate)
            }
        }
        // L-P35 review H1: an envelope, an audit trail, and the include
        // store are workspace writes (the apply row), so `--capability`
        // that lacks `apply` must refuse them rather than produce them
        // with only evaluate's authority. A plain eval needs only the
        // engine's evaluate/read-secrets gates.
        Commands::Eval {
            store,
            envelope,
            audit_trail,
            cache,
            ..
        } => (store.is_some() || envelope.is_some() || audit_trail.is_some() || cache.is_some())
            .then_some(Capability::Apply),
        // Tree- and document-reading surfaces.
        Commands::Graph { .. }
        | Commands::Impact { .. }
        | Commands::Inspect { .. }
        | Commands::Explain { .. }
        | Commands::Schema { .. }
        | Commands::Viz { .. }
        | Commands::Capability { .. }
        | Commands::Compatibility { .. }
        | Commands::Diff { .. }
        | Commands::Doc { .. }
        | Commands::Budget { .. }
        | Commands::Mode { .. }
        | Commands::Lineage { .. }
        | Commands::Doctor { .. } => Some(Capability::Inspect),
        Commands::Sign { .. } | Commands::Keygen { .. } => Some(Capability::Sign),
        // Publication consumes the signing key (the key is the narrower
        // authority; the registry write is named in spec/registry.md).
        Commands::Publish { .. } => Some(Capability::Sign),
        Commands::Fetch { out, .. } => out
            .as_ref()
            .map(|_| Capability::Apply)
            .or(Some(Capability::Inspect)),
        Commands::Log { .. } => Some(Capability::Inspect),
        // Evaluation-only surfaces: the engine enforces evaluate and
        // read-secrets; no additional authority is required.
        Commands::Check { .. }
        | Commands::Convert { .. }
        | Commands::Import { .. }
        | Commands::Generate { .. }
        | Commands::Patch { .. }
        | Commands::Test { .. }
        | Commands::Serve { .. }
        | Commands::Verify { .. }
        | Commands::Lint { .. }
        | Commands::Overlay { .. }
        | Commands::Fmt { write: false, .. } => None,
        Commands::State { .. } => None,
    }
}

/// L-P63: a narrow argv pre-scan for the exact adjacent `--at --` token
/// pair on eval/check/convert before any earlier bare `--` separator.
/// clap's allow_hyphen_values consumes a bare `--` as the value; the
/// ruling pins `--at --` as missing-value exit 2. No other token is
/// pre-judged (`--at=--` is a single token and stays E056 invalid).
fn prescan_at_bare_double_dash() -> bool {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let mut index = 0usize;
    let mut subcommand: Option<&str> = None;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--capability" || token == "--sandbox-closure" {
            index += 2;
            continue;
        }
        if token.starts_with("--capability=") || token.starts_with("--sandbox-closure=") {
            index += 1;
            continue;
        }
        if token.starts_with('-') {
            index += 1;
            continue;
        }
        subcommand = Some(token);
        index += 1;
        break;
    }
    let Some(sub) = subcommand else {
        return false;
    };
    if !matches!(sub, "eval" | "check" | "convert") {
        return false;
    }
    let mut i = index;
    while i < args.len() {
        if args[i] == "--at" && i + 1 < args.len() && args[i + 1] == "--" {
            return true;
        }
        if args[i] == "--" {
            return false;
        }
        i += 1;
    }
    false
}

/// L-P63 closure flag-drop scan, exact state machine: scan raw argv
/// tokens after the subcommand in order; `--at` consumes exactly the next
/// token as its value (even a dropped-flag spelling, except bare `--`,
/// which is not consumed) and neither is judged; `--at=<v>` is never
/// judged; every other token equal to a dropped flag or starting
/// `<dropped>=` is rejected naming that flag, first in argv order. The
/// exemption applies to --at on eval/check/convert only.
fn closure_flag_drop_scan(inspect_command: bool) -> anyhow::Result<()> {
    let dropped = [
        "--profile",
        "--trust-keys",
        "--lockfile",
        "--store",
        "--cache",
        "--trace",
        "--materialise-blobs",
        "--path",
        "--peer",
        "--audit-trail",
        "--envelope",
        "--envelope-trust",
        "--sandbox",
        "--reader-version",
        "--pure",
        "--budget-profile",
        "--allow-parent-escapes",
        "--max-nodes",
        "--max-depth",
        "--max-array-len",
        "--max-keys",
        "--max-wall-ms",
        "--max-value-size",
        "--max-total-value-size",
    ];
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // Locate the subcommand token (skipping value-taking global flags).
    let mut start = 0usize;
    while start < args.len() {
        let token = args[start].as_str();
        if token == "--capability" || token == "--sandbox-closure" {
            start += 2;
            continue;
        }
        if token.starts_with("--capability=") || token.starts_with("--sandbox-closure=") {
            start += 1;
            continue;
        }
        if token.starts_with('-') {
            start += 1;
            continue;
        }
        break;
    }
    let subcommand = args.get(start).map(String::as_str).unwrap_or("");
    let at_exempt = matches!(subcommand, "eval" | "check" | "convert");
    let mut index = start + 1;
    while index < args.len() {
        let token = args[index].as_str();
        if at_exempt && token == "--at" {
            if index + 1 < args.len() && args[index + 1] != "--" {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if at_exempt && token.starts_with("--at=") {
            index += 1;
            continue;
        }
        let flag = token.split('=').next().unwrap_or(token);
        if flag == "--path" && inspect_command {
            index += 1;
            continue;
        }
        if dropped.contains(&flag) {
            anyhow::bail!(
                "--sandbox-closure does not silently drop `{flag}`; configure it in the closure/engine or remove it"
            );
        }
        index += 1;
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    // Before any output: the first write after an early reader close must
    // kill the filter, not panic.
    #[cfg(unix)]
    restore_default_sigpipe();
    // L-P63: `--at --` is missing-value exit 2 before clap runs.
    if prescan_at_bare_double_dash() {
        eprintln!(
            "error: a value is required for '--at <AT>' but none was supplied\n\nFor more information, try '--help'."
        );
        std::process::exit(2);
    }
    // The derived clap command tree is large; parse on a thread with a
    // generous stack so debug builds on Windows cannot overflow while
    // building help or parsing arguments.
    let cli = join_worker(
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(Cli::parse)
            .expect("spawn argument parser"),
        "the argument parser",
    )?;
    // Resolve the global parse limits once, before any command runs
    // (LANG-C-003): every parse path then reads the same values.
    // Same one-meaning rule as the evaluation budgets (LANG-C-015): an
    // absent flag uses the default, an explicit 0 is the documented opt-out
    // (the parse sentinel), never a zero travelling as "default".
    let parse_bytes = match cli.max_input_bytes {
        None => active_core::parser::DEFAULT_MAX_INPUT_BYTES,
        Some(0) => active_core::parser::UNLIMITED_PARSE_BYTES,
        Some(n) => n,
    };
    let parse_ms = match cli.parse_wall_ms {
        None => active_core::parser::DEFAULT_MAX_PARSE_WALL_MS,
        Some(0) => active_core::parser::UNLIMITED_PARSE_WALL_MS,
        Some(n) => n,
    };
    let _ = PARSE_LIMITS.set((parse_bytes, parse_ms));
    // L-P63: record the requested --at for the closure manifest compare
    // (2a) that runs inside parse_maybe_sandboxed before the document read.
    REQUESTED_AT.with(|slot| {
        *slot.borrow_mut() = match &cli.command {
            Commands::Eval { at, .. }
            | Commands::Check { at, .. }
            | Commands::Convert { at, .. } => at.clone(),
            _ => None,
        };
    });

    // Parsing and evaluation are recursive; run the command on a worker
    // with a generous stack so the documented 64-level expression limit
    // stays reachable in unoptimized builds (debug CLIs, test runners).
    let worker = std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(move || -> anyhow::Result<()> {
    // Simulate's manual validation is exit 2 and must beat the capability
    // name parse in (b); it runs before the held set is built.
    if let Commands::Simulate {
        format,
        budget_profile,
        today,
        out,
        ..
    } = &cli.command
    {
        if let Err(line) = validate_simulate_manual(
            format.as_ref(),
            budget_profile.as_ref(),
            today.as_ref(),
            out.as_ref(),
        ) {
            eprintln!("{line}");
            std::process::exit(2);
        }
    }
    // L-P58: query's manual validation is exit 2 and must beat the
    // capability name parse; it runs before the held set is built.
    if let Commands::Query {
        positional,
        format,
        limit,
        profile,
        budget_profile,
        materialise,
        views,
    } = &cli.command
    {
        if let Err(line) = validate_query_manual(QueryManualInput {
            positional,
            format: format.as_ref(),
            limit: limit.as_ref(),
            profile: profile.as_ref(),
            budget_profile: budget_profile.as_ref(),
            materialise: materialise.as_ref(),
            views: views.as_ref(),
        }) {
            eprintln!("{line}");
            std::process::exit(2);
        }
    }
    let held = if cli.capability.is_empty() {
        active_core::CapabilitySet::all()
    } else {
        match active_core::CapabilitySet::parse_list(
            cli.capability.iter().map(String::as_str),
        ) {
            Ok(set) => set,
            Err(error) => {
                if matches!(
                    cli.command,
                    Commands::Simulate { .. } | Commands::Query { .. }
                ) {
                    anyhow::bail!("invalid --capability: {}", escape_capability_echo(&error));
                }
                anyhow::bail!("invalid --capability: {error}")
            }
        }
    };
    HELD_CAPABILITIES.set(held).ok();
    // L-P33: overlay secondary authorities (inspect/apply or
    // evaluate/apply), the non-closure-wired sandbox refusal (never loads
    // a manifest), and output aliasing all run before any file read.
    if let Commands::Overlay { command } = &cli.command {
        use active_core::Capability;
        let mut required = Vec::new();
        match command {
            OverlayCommands::Merge { out, .. } => {
                required.push(Capability::Inspect);
                if out.is_some() {
                    required.push(Capability::Apply);
                }
            }
            OverlayCommands::Apply { out, report, .. } => {
                required.push(Capability::Evaluate);
                if out.is_some() || report.is_some() {
                    required.push(Capability::Apply);
                }
            }
        }
        for capability in required {
            if !held.contains(capability) {
                eprintln!(
                    "[Error] E049: capability '{}' is not granted",
                    capability.as_str()
                );
                std::process::exit(1);
            }
        }
        if cli.sandbox_closure.is_some() {
            for arg in std::env::args_os().skip(1) {
                let arg = arg.to_string_lossy();
                let flag = arg.split('=').next().unwrap_or(&arg);
                if matches!(
                    flag,
                    "--profile"
                        | "--trust-keys"
                        | "--lockfile"
                        | "--store"
                        | "--cache"
                        | "--trace"
                        | "--materialise-blobs"
                        | "--path"
                        | "--peer"
                        | "--audit-trail"
                        | "--envelope"
                        | "--envelope-trust"
                        | "--sandbox"
                        | "--reader-version"
                        | "--pure"
                        | "--budget-profile"
                        | "--allow-parent-escapes"
                        | "--max-nodes"
                        | "--max-depth"
                        | "--max-array-len"
                        | "--max-keys"
                        | "--max-wall-ms"
                        | "--max-value-size"
                        | "--max-total-value-size"
                ) {
                    anyhow::bail!(
                        "--sandbox-closure does not silently drop `{flag}`; configure it in the closure/engine or remove it"
                    );
                }
            }
            anyhow::bail!(
                "--sandbox-closure is not closure-wired for this command yet; use eval, check, convert, graph, impact, why, or inspect"
            );
        }
        if let Some(line) = overlay_cmd::aliasing_refusal(command) {
            eprintln!("{line}");
            std::process::exit(1);
        }
    }
    // L-P17: applied-state secondary authorities (record evaluate/apply/sign;
    // show inspect/evaluate), the non-closure-wired sandbox refusal (never
    // loads a manifest), the lexical state-path identity refusal, and the
    // metadata-only record aliasing check all run before any file read.
    if let Commands::State { command } = &cli.command {
        if let Some(line) = state_cmd::authority_refusal(command, held) {
            eprint!("{line}");
            std::process::exit(1);
        }
        if cli.sandbox_closure.is_some() {
            for arg in std::env::args_os().skip(1) {
                let arg = arg.to_string_lossy();
                let flag = arg.split('=').next().unwrap_or(&arg);
                if matches!(
                    flag,
                    "--profile"
                        | "--trust-keys"
                        | "--lockfile"
                        | "--store"
                        | "--cache"
                        | "--trace"
                        | "--materialise-blobs"
                        | "--path"
                        | "--peer"
                        | "--audit-trail"
                        | "--envelope"
                        | "--envelope-trust"
                        | "--sandbox"
                        | "--reader-version"
                        | "--pure"
                        | "--budget-profile"
                        | "--allow-parent-escapes"
                        | "--max-nodes"
                        | "--max-depth"
                        | "--max-array-len"
                        | "--max-keys"
                        | "--max-wall-ms"
                        | "--max-value-size"
                        | "--max-total-value-size"
                        | "--env-file"
                        | "--state"
                        | "--receipt"
                        | "--key"
                        | "--kid"
                        | "--expires"
                        | "--reason"
                        | "--allow-secret-hash"
                        | "--require-current"
                ) {
                    anyhow::bail!(
                        "--sandbox-closure does not silently drop `{flag}`; configure it in the closure/engine or remove it"
                    );
                }
            }
            anyhow::bail!(
                "--sandbox-closure is not closure-wired for this command yet; use eval, check, convert, graph, impact, why, or inspect"
            );
        }
        if let Some(line) = state_cmd::pre_dispatch_refusal(command) {
            eprint!("{line}");
            std::process::exit(1);
        }
    }
    // L-P58: query requires evaluate, then inspect, before validation,
    // parsing or any file read. The core re-checks the same order.
    if matches!(cli.command, Commands::Query { .. }) {
        for required in [
            active_core::Capability::Evaluate,
            active_core::Capability::Inspect,
        ] {
            if !held.contains(required) {
                anyhow::bail!("E049: capability '{}' is not granted", required.as_str());
            }
        }
    }
    // L-P51 round 4: `--trace` is evaluate + inspect + apply, and all three
    // are checked here, before parsing or any output work. Apply alone (the
    // workspace write) does not imply the inspect authority the trace
    // renderer uses, and neither implies evaluate.
    if let Commands::Debug {
        trace: Some(_),
        trace_replay: false,
        ..
    } = &cli.command
    {
        for required in [
            active_core::Capability::Evaluate,
            active_core::Capability::Inspect,
            active_core::Capability::Apply,
        ] {
            if !held.contains(required) {
                anyhow::bail!(
                    "E049: capability '{}' is not granted",
                    required.as_str()
                );
            }
        }
    }
    // Simulate needs evaluate, then inspect, then apply iff --out. The
    // core re-checks the first two; apply is CLI-only.
    if let Commands::Simulate { out, .. } = &cli.command {
        for required in [
            active_core::Capability::Evaluate,
            active_core::Capability::Inspect,
        ] {
            if !held.contains(required) {
                anyhow::bail!(
                    "E049: capability '{}' is not granted",
                    required.as_str()
                );
            }
        }
        if out.is_some() && !held.contains(active_core::Capability::Apply) {
            anyhow::bail!("E049: capability 'apply' is not granted");
        }
    }
    // Lineage needs BOTH evaluate and inspect: evaluate first, then
    // inspect through required_authority (the tree-reading arm).
    if matches!(cli.command, Commands::Lineage { .. })
        && !held.contains(active_core::Capability::Evaluate)
    {
        anyhow::bail!("E049: capability 'evaluate' is not granted");
    }
    if let Some(required) = required_authority(&cli.command) {
        if !held.contains(required) {
            anyhow::bail!(
                "E049: capability '{}' is not granted",
                required.as_str()
            );
        }
    }
    // Publication both signs and writes the registry. The single mapped
    // authority is `sign` (the narrower key-consuming one), so require
    // `apply` for the write explicitly as well.
    if matches!(cli.command, Commands::Publish { .. })
        && !held.contains(active_core::Capability::Apply)
    {
        anyhow::bail!("E049: capability 'apply' is not granted");
    }
    if let Some(manifest) = cli.sandbox_closure.clone() {
        install_sandbox_manifest(&manifest);
        // Simulate uses the parsed-flag scan: a positional or a flag value
        // spelling a droppable flag is exempt, and `--` ends the flags.
        if let Commands::Simulate {
            format,
            out,
            budget_profile,
            today,
            ..
        } = &cli.command
        {
            for (flag, present) in [
                ("--budget-profile", budget_profile.is_some()),
                ("--today", today.is_some()),
                ("--format", format.is_some()),
                ("--out", out.is_some()),
            ] {
                if present {
                    anyhow::bail!(
                        "--sandbox-closure does not silently drop `{flag}`; configure it in the closure/engine or remove it"
                    );
                }
            }
            anyhow::bail!(
                "--sandbox-closure is not closure-wired for this command yet; use eval, check, convert, graph, impact, why, or inspect"
            );
        }
        // L-P58: query inspects parsed fields only; --format/--limit/
        // --materialise/--views are exempt and fall through to
        // not-closure-wired.
        if let Commands::Query {
            profile,
            budget_profile,
            ..
        } = &cli.command
        {
            for (flag, present) in [
                ("--profile", profile.is_some()),
                ("--budget-profile", budget_profile.is_some()),
            ] {
                if present {
                    anyhow::bail!(
                        "--sandbox-closure does not silently drop `{flag}`; configure it in the closure/engine or remove it"
                    );
                }
            }
            anyhow::bail!(
                "--sandbox-closure is not closure-wired for this command yet; use eval, check, convert, graph, impact, why, or inspect"
            );
        }
        let inspect_command = matches!(cli.command, Commands::Inspect { .. });
        closure_flag_drop_scan(inspect_command)?;
        match &cli.command {
            Commands::Eval { .. } | Commands::Check { .. } => {
                return run_sandboxed_command(&cli.command, &manifest);
            }
            Commands::Test { .. } => {
                anyhow::bail!(
                    "test --sandbox-closure needs the closure-backed test runner; use eval/check or drop the flag"
                );
            }
            // Commands whose whole evaluation goes through the shared
            // parse/engine adapters. Provenance-rebuilding commands
            // (lock/audit/repair/plan/diff/...) still read host paths and
            // fail loudly until their closure wiring lands (BLOCKS B2).
            Commands::Convert { .. }
            | Commands::Graph { .. }
            | Commands::Impact { .. }
            | Commands::Why { .. }
            | Commands::Inspect { .. } => {}
            _ => anyhow::bail!(
                "--sandbox-closure is not closure-wired for this command yet; use eval, check, convert, graph, impact, why, or inspect"
            ),
        }
    }
    match cli.command {
        Commands::Overlay { command } => {
            let code = overlay_cmd::dispatch(command);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::State { command } => {
            let code = state_cmd::dispatch(command);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Eval {
            file,
            format,
            resilient,
            pure,
            allow_parent_escapes,
            trust_keys,
            lockfile,
            store,
            cache,
            profile,
            trace,
            materialise_blobs,
            path,
            whole_document,
            audit_trail,
            envelope,
            envelope_trust,
            peer,
            sandbox,
            at,
            budget,
            reader_version,
        } => {
            let name = file.to_string_lossy().to_string();
            // LANG-I-002c: lockfile drift fails closed before evaluation.
            // L-P03: the same lock also pins the include graph by
            // spelling/resolved path; `--trust-keys` defaults to the
            // sibling `active-lock.toml`.
            let trust = load_trust(&trust_keys)?;
            let include_lock = match lockfile.as_deref() {
                Some(lock) => Some(explicit_include_lock(lock, &file, None)?),
                None if trust.is_some() => sibling_include_lock(&file)?,
                None => None,
            };
            let store_requested = store.is_some();
            // L-P29: a content-keyed cache turns a repeat run into a
            // read. Run observers (the audit trail, the envelope, the
            // trace) record THIS run, and admission flags (the L-P04
            // store, trust keys, a lockfile, envelope trust) add side
            // effects, policy, or parse-time diagnostics that are not in
            // the key; each of those bypasses the cache. Decide before
            // parsing so the warning also appears on a parse failure.
            let cache_compatible = audit_trail.is_none()
                && envelope.is_none()
                && !trace
                && !store_requested
                && trust_keys.is_none()
                && lockfile.is_none()
                && envelope_trust.is_none();
            if cache.is_some() && !cache_compatible {
                eprintln!(
                    "warning: --cache is not used with --audit-trail, --envelope, --trace, --store, --trust-keys, --lockfile, or --envelope-trust"
                );
            }
            // An empty root would resolve entry names against the
            // working directory; refuse it like the include store does.
            if cache
                .as_ref()
                .is_some_and(|path| path.as_os_str().is_empty())
            {
                anyhow::bail!("--cache requires a directory path");
            }
            // M2: the budget-profile label every emitter in this arm
            // records, resolved from the flags actually given. Computed
            // before `budget` is shadowed below and before any parse, so
            // the parse-failure receipt is labelled truthfully too.
            let budget_label = budget_profile_label(sandbox.as_deref(), budget.budget_profile);

            // LANG-F-010: the effective limits are resolved before the
            // parse. A parse-failure audit must record the budget the run
            // would have used (spec/audit-trail.md), and a limit the
            // audit document cannot represent is refused before any work.
            // A raw --max-* flag only reaches the document when neither a
            // named profile nor a sandbox replaces the per-field limits
            // (both warn and ignore them), so only then is it checked.
            let explicit_flags = budget.has_explicit();
            if audit_trail.is_some() && budget.budget_profile.is_none() && sandbox.is_none() {
                validate_audit_limits(&budget)?;
            }
            let mut budget = budget.resolve()?;
            // The sandbox gate (PROPOSAL §3.5) selects the named profile's
            // budget preset here, so the parse-failure audit records the
            // preset's limits; the capability refusal runs after the parse
            // because it needs the module.
            let sandbox_def = match sandbox.as_deref() {
                Some(name) => Some(active_core::convert::sandbox_profile(name).ok_or_else(
                    || {
                        anyhow::anyhow!(
                            "unknown sandbox profile: {name} (want strict|data|agent|trusted)"
                        )
                    },
                )?),
                None => None,
            };
            if let Some(profile_def) = sandbox_def.as_ref() {
                // Like --budget-profile: a named preset wins over
                // explicit per-field flags — warn only when the user
                // actually passed --max-* (not when another profile
                // already selected non-default budgets).
                if explicit_flags {
                    eprintln!("warning: --sandbox overrides the explicit --max-* flags");
                }
                budget = match profile_def.budget {
                    "strict" => Budget::strict(),
                    "interactive" => Budget::interactive(),
                    "trusted" => Budget::trusted(),
                    other => anyhow::bail!("unknown profile budget: {other}"),
                };
            }

            // H1 (B1): envelope-trust load moved to immediately after
            // sandbox-profile resolution and BEFORE audit capture, eval
            // only, exactly once; the loaded value is assigned to the
            // engine later with no second load. Its failure is therefore
            // pre-capture (exit 1, no audit record) and beats the document
            // read E017, parse diagnostics, malformed --at E056, and the
            // sandbox-capability gate.
            let envelope_trust_keys = load_trust(&envelope_trust)?;
            // AUDIT SETUP POINT: capture happens before the document read.
            // L-P63 clock gate (B1): capture the caller-declared instant
            // BEFORE reading the document, so even a parse failure or a
            // malformed `--at` leaves the right audit evidence. A
            // malformed value is E056 invalid; the engine's requires
            // scan (no declared instant) is E056 requires.
            let clock_diag: Option<active_core::Diagnostic> = match at.as_deref() {
                Some(text) => clock_gate_value(text).err().map(|boxed| *boxed),
                None => None,
            };
            let clock_epoch: Option<i64> = match at.as_deref() {
                Some(text) => clock_gate_value(text).ok(),
                None => None,
            };
            let evaluated_at: Option<String> =
                clock_epoch.map(evaluated_at_text);
            // L-P63/C18: the include store is published at step (iv),
            // after the audit record and the format bail, never during
            // parsing; an unsupported --format or an envelope build
            // failure therefore leaves --store untouched.
            let module = match parse_input_or_diags_locked(
                &file,
                resilient,
                allow_parent_escapes,
                &trust,
                include_lock,
                None,
            ) {
                Ok(module) => module,
                Err(diags) => {
                    for d in &diags {
                        report(d, &name);
                    }
                    // LANG-F-010: a parse failure leaves auditable evidence.
                    if let Some(audit_path) = audit_trail.as_ref() {
                        write_failed_parse_audit(
                            audit_path,
                            &file,
                            &diags,
                            resilient,
                            allow_parent_escapes,
                            materialise_blobs,
                            peer.as_deref(),
                            &budget,
                            // L-P63: a parse failure with a well-formed
                            // `--at` records evaluated_at; a malformed
                            // one leaves no evaluated_at (the parse
                            // error preempts the clock gate).
                            evaluated_at.as_deref(),
                            "parse",
                        )?;
                    }
                    if let Some(envelope_path) = envelope.as_ref() {
                        let codes: Vec<String> =
                            diags.iter().map(|d| d.code.clone()).collect();
                        write_envelope_v2(
                            envelope_path,
                            EnvelopeV2 {
                                budget_profile: budget_label,
                                granted: held_authority(),
                                tainted: false,
                                payload: serde_json::Value::Null,
                                result: None,
                                receipt: serde_json::json!({
                                    "outcome": "failed",
                                    "failure_class": "parse",
                                    "diagnostics": codes,
                                    "effects": "unknown",
                                }),
                                sender: peer.as_deref(),
                            },
                        )?;
                    }
                    return Err(anyhow::anyhow!("parse failed"));
                }
            };

            // (4) Malformed --at: E056 invalid exit 1 immediately after
            // parse, before the sandbox-capability gate, cache lookup, and
            // engine construction. The record reuses the failed-parse
            // writer parameterised to failure_class "other" with
            // diagnostics [E056] (mode unknown, nodes 0, result null,
            // evaluated_at absent), never a third writer.
            if let Some(diag) = clock_diag.as_ref() {
                if let Some(audit_path) = audit_trail.as_ref() {
                    write_failed_parse_audit(
                        audit_path,
                        &file,
                        std::slice::from_ref(diag),
                        resilient,
                        allow_parent_escapes,
                        materialise_blobs,
                        peer.as_deref(),
                        &budget,
                        None,
                        "other",
                    )?;
                }
                if let Some(envelope_path) = envelope.as_ref() {
                    write_envelope_v2(
                        envelope_path,
                        EnvelopeV2 {
                            budget_profile: budget_label,
                            granted: producer_granted(&module),
                            tainted: false,
                            payload: serde_json::Value::Null,
                            result: None,
                            receipt: serde_json::json!({
                                "outcome": "failed",
                                "failure_class": "other",
                                "diagnostics": ["E056"],
                                "effects": "unknown",
                            }),
                            sender: peer.as_deref(),
                        },
                    )?;
                }
                report(diag, &name);
                return Err(anyhow::anyhow!("evaluation failed"));
            }
            // Sandbox gate (PROPOSAL §3.5): the budget preset was applied
            // before the parse; the host now refuses a document declaring
            // capabilities outside the profile's tool set — excess
            // requests are refused before evaluation.
            if let (Some(profile_def), Some(sandbox)) = (sandbox_def.as_ref(), sandbox.as_deref()) {
                let host_tools: Vec<&str> = profile_def.tools.to_vec();
                let refused =
                    active_core::convert::refused_capabilities(&module.capabilities, &host_tools);
                if !refused.is_empty() {
                    if let Some(path) = envelope.as_ref() {
                        write_envelope_v2(
                            path,
                            EnvelopeV2 {
                                budget_profile: budget_label,
                                granted: producer_granted(&module),
                                tainted: false,
                                payload: serde_json::Value::Null,
                                result: None,
                                receipt: serde_json::json!({
                                    "outcome": "failed",
                                    "failure_class": "validation",
                                    "diagnostics": ["E034"],
                                    "effects": "unknown",
                                }),
                                sender: peer.as_deref(),
                            },
                        )?;
                    }
                    // Names are document data and may be secret-derived;
                    // the count locates the problem without echoing them.
                    anyhow::bail!(
                        "sandbox '{sandbox}' refuses {} declared capabilit{}",
                        refused.len(),
                        if refused.len() == 1 { "y" } else { "ies" }
                    );
                }
            }

            let mut eng = engine(resilient, &profile, budget, reader_version.as_deref());
            eng.clock = clock_epoch;
            eng.materialise_blobs = materialise_blobs;
            eng.envelope_trust = envelope_trust_keys;
            // L-P05: the flag is enforced in the engine (pre-scan), not by
            // filtering here, so FFI/WASM hosts get the same refusals.
            eng.pure = pure;
            // The effective profile (override wins, else the document's
            // literal selector) is recorded in the audit so replay can
            // reproduce the same hash.
            let effective_profile = eng.profile_override.clone().or_else(|| {
                active_core::secret::active_profile_name(&module)
                    .filter(|name| module.profiles.contains_key(name))
            });
            // L-P63 RULING CACHE, FOUR CASES: the uncharged Clock-presence
            // predicate over the composed arena (includes, inactive
            // profiles, schema defaults, @patch payloads, overlays, dead
            // bindings, expanded comprehension bodies). Case A (no instant,
            // Clock present): bypass the cache entirely. Case B (no instant,
            // no Clock): pre-scan gates + ONE charged clockless scan, then
            // key clock=null. Case C (instant, Clock present): key
            // clock=<epoch>. Case D (instant, no Clock): uncharged presence
            // test only, key clock=null.
            let has_clock = module
                .arena
                .iter()
                .any(|node| matches!(node, active_core::Node::Clock));
            let cache_case_a = eng.clock.is_none() && has_clock;
            let cache_case_b = eng.clock.is_none() && !has_clock;
            // L-P29: a run whose callers need the run itself, or whose
            // admission adds side effects outside the key, was already
            // reported as uncached before parsing. Case A bypasses too.
            let cache_dir = cache.filter(|_| cache_compatible && !cache_case_a);
            let cache_key_clock = if has_clock { eng.clock } else { None };
            // Case B only: step-(5) pre-scan gates, then the ONE charged
            // clockless scan before the lookup; a hit never bypasses them
            // and X001 precedes the hit. On a miss the precharge rides
            // into evaluate so the scan is never re-run or re-charged.
            let preflight_error: Option<active_core::EvalError> =
                if cache_dir.is_some() && cache_case_b {
                    match eng.clock_preflight_scan(&module) {
                        Ok(examined) => {
                            eng.set_clock_precharge(examined);
                            None
                        }
                        Err(error) => Some(error),
                    }
                } else {
                    None
                };
            let engine = eng;
            // L-P35 review H1: authority is part of the key. A narrowed
            // run must never read the entry a full-authority run filled
            // (the cache is consulted before evaluation).
            let held = HELD_CAPABILITIES
                .get()
                .copied()
                .unwrap_or_else(active_core::CapabilitySet::all);
            let cache_variant = format!(
                "source={:?};path={:?};whole_document={whole_document};materialise={materialise_blobs};reader={:?};resilient={resilient};capability={budget_label};profile={:?};caps={}",
                file.as_path(),
                path.as_deref(),
                reader_version.as_deref(),
                profile.as_deref(),
                held.wire_names().join(","),
            );
            // The MAC key lives outside the cache directory: a listing
            // cannot reproduce a key or confirm a guessed environment
            // value. Without it the run proceeds uncached.
            let (cache_key, cache_owner) = if cache_dir.is_some() {
                match cache_signing_key() {
                    Ok((key, owner)) => (
                        active_core::cache::eval_key(
                            &module,
                            effective_profile.as_deref(),
                            &engine.budget,
                            module.mode,
                            &cache_variant,
                            &engine.env,
                            &key,
                            engine.pure,
                            cache_key_clock,
                        ),
                        owner,
                    ),
                    Err(e) => {
                        eprintln!("warning: --cache is not used: {e}");
                        (None, None)
                    }
                }
            } else {
                (None, None)
            };
            if preflight_error.is_none() {
            if let (Some(dir), Some(key)) = (cache_dir.as_ref(), cache_key.as_ref()) {
                match active_core::cache::EvalCache::new(dir)
                    .with_owner(cache_owner)
                    .get(key)
                {
                    Ok(Some(entry)) => {
                        for d in &entry.diagnostics {
                            report(d, &name);
                        }
                        match format.as_str() {
                            "json" => outln!("{}", entry.json),
                            "yaml" => match (&entry.yaml, &entry.yaml_error) {
                                (Some(text), _) => outln!("{text}"),
                                (None, Some(e)) => anyhow::bail!("yaml export failed: {e}"),
                                (None, None) => anyhow::bail!(
                                    "yaml export failed: cache entry carries no rendering"
                                ),
                            },
                            "toml" => match (&entry.toml, &entry.toml_error) {
                                (Some(text), _) => {
                                    for d in &entry.export_diagnostics {
                                        report(d, &name);
                                    }
                                    outln!("{text}");
                                }
                                (None, Some(e)) => anyhow::bail!("toml export failed: {e}"),
                                (None, None) => anyhow::bail!(
                                    "toml export failed: cache entry carries no rendering"
                                ),
                            },
                            other => anyhow::bail!("unsupported format: {other}"),
                        }
                        if had_failure(&entry.diagnostics, resilient) {
                            std::process::exit(1);
                        }
                        return Ok(());
                    }
                    Ok(None) => {}
                    // A corrupt entry is a miss with a warning: the cache
                    // is an optimization, never an input.
                    Err(e) => eprintln!("warning: ignoring cache entry: {e}"),
                }
            }
            }
            active_core::trace::set_tracing(trace);
            // L-P40 §2.4: `eval --path P` walks the cone `P`; `--whole-document`
            // (or no `--path`) walks the whole document. Under a cone the
            // whole-document static phase still runs first and fails closed,
            // and the printed cone equals the projection of the full value.
            // A document-level receipt is a whole-document promise: its
            // `content_hash` and its `closed_tables` audit describe the whole
            // document, so `--audit-trail`, `--envelope`, and `--cache` all
            // select `All` for the run. A cone walk would write a receipt
            // whose hash and closed-table set are partial, contradicting
            // `spec/tool-result-envelope.md` and §2.4. The printed value is
            // projected below either way, so `--path` still selects the cone
            // the caller sees.
            let demand = match (path.as_deref(), whole_document) {
                (Some(p), false)
                    if audit_trail.is_none() && envelope.is_none() && cache_dir.is_none() =>
                {
                    active_core::Demand::Cone(p.to_string())
                }
                _ => active_core::Demand::All,
            };
            // L-P45: an envelope carries the result's effect set, so only
            // that run records layers/merges; a plain eval pays nothing.
            let layered_run = envelope.is_some();
            let evaluated = match preflight_error {
                Some(error) => Err(error),
                None if layered_run => engine
                    .evaluate_with_layers_merges_and_seeds_demanded(&module, &demand)
                    .map(|outcome| {
                        // (value, diagnostics, layers, merges, seeds)
                        (
                            outcome.0,
                            outcome.1,
                            outcome.4,
                            Some(outcome.2),
                            Some(outcome.3),
                        )
                    }),
                None => engine
                    .evaluate_with_seeds_demanded(&module, &demand)
                    .map(|outcome| (outcome.value, outcome.diagnostics, outcome.seeds, None, None)),
            };
            let (value, diags, seeds, layers, merges) = match evaluated {
                Ok(outcome) => {
                    dump_trail(trace);
                    (
                        outcome.0,
                        outcome.1,
                        outcome.2,
                        outcome.3,
                        outcome.4,
                    )
                }
                Err(e) => {
                    dump_trail(trace);
                    // LANG-F-010: EVERY failed attempt leaves an audit when
                    // one was requested - budget trips included, not only
                    // strict validation refusals. The class names which
                    // stage refused, so a dispute has evidence.
                    if let Some(audit_path) = audit_trail.as_ref() {
                        // The audit names the refusing code, not only the
                        // warnings that preceded it.
                        let class_of = |e: &active_core::EvalError| match e {
                            active_core::EvalError::ValidationFailed { .. } => "validation",
                            active_core::EvalError::BudgetExceeded { .. } => "budget",
                            _ => "other",
                        };
                        let code_diag = active_core::Diagnostic {
                            severity: active_core::Severity::Error,
                            code: e.code().to_string(),
                            message: format!("{e}"),
                            path: None,
                            span: None,
                            repair: None,
                            confidence: 1.0,
                            file: None,
                        };
                        let audit_diags: Vec<active_core::Diagnostic> = match &e {
                            active_core::EvalError::ValidationFailed { diagnostics } => {
                                diagnostics.clone()
                            }
                            active_core::EvalError::BudgetExceeded { warnings, .. } => {
                                let mut v = warnings.clone();
                                v.push(code_diag);
                                v
                            }
                            _ => vec![code_diag],
                        };
                        let class = class_of(&e);
                        write_audit_trail(
                            audit_path,
                            &file,
                            &module,
                            None,
                            &audit_diags,
                            resilient,
                            effective_profile.as_deref(),
                            &engine.budget,
                            allow_parent_escapes,
                            materialise_blobs,
                            Some(class),
                            peer.as_deref(),
                            evaluated_at.as_deref(),
                        )?;
                    }
                    if let Some(envelope_path) = envelope.as_ref() {
                        let class = match &e {
                            active_core::EvalError::ValidationFailed { .. } => "validation",
                            active_core::EvalError::BudgetExceeded { .. } => "budget",
                            _ => "other",
                        };
                        let codes = match &e {
                            active_core::EvalError::ValidationFailed { diagnostics } => diagnostics
                                .iter()
                                .map(|d| d.code.clone())
                                .collect::<Vec<_>>(),
                            active_core::EvalError::BudgetExceeded { warnings, .. } => warnings
                                .iter()
                                .map(|d| d.code.clone())
                                .chain(std::iter::once(e.code().to_string()))
                                .collect(),
                            _ => vec![e.code().to_string()],
                        };
                        // L-P64: the failure receipt carries the gas
                        // reading. The complete runtime profile is not
                        // returned by a failed evaluation; `for_engine`
                        // with the engine's env and no runtime seeds is
                        // the widest safe context available here, and
                        // the bill is marked materialise-static.
                        let gas_profile = active_core::secret::SecretProfile::for_engine(
                            &module,
                            &engine,
                            &active_core::secret::SecretRedactor::default(),
                        );
                        let gas_deadline = std::time::Instant::now()
                            + std::time::Duration::from_millis(
                                engine.budget.resolve().max_wall_ms,
                            );
                        let gas_module = active_core::desugar::expand_if_needed(
                            &module,
                            &engine.budget,
                            Some(gas_deadline),
                        )
                        .map(|expanded| expanded.into_owned())
                        .unwrap_or_else(|_| module.clone());
                        let gas = active_core::eval::cost::gas_model(
                            &gas_module,
                            &engine.budget,
                            &active_core::Demand::All,
                            &gas_profile,
                            None,
                        );
                        let mut gas_json =
                            active_core::viz::gas_json(&gas, &gas_profile);
                        // A failed evaluation does not return its runtime
                        // seeds; without them a per-node bill could leak
                        // env-secret key text or an unclamped length.
                        // Keep the deterministic cost and tripped limit,
                        // report the bill as unknown, and mark the
                        // static materialise term.
                        gas_json["bill"] = serde_json::json!("unknown");
                        gas_json["materialise_static"] =
                            serde_json::json!(true);
                        if let active_core::EvalError::BudgetExceeded {
                            kind, limit, ..
                        } = &e
                        {
                            gas_json["overrun"] = serde_json::json!(true);
                            gas_json["limit_field"] = serde_json::json!(match kind {
                                active_core::eval::BudgetKind::Nodes => "nodes",
                                active_core::eval::BudgetKind::WallClock => "wall_ms",
                                active_core::eval::BudgetKind::Depth => "depth",
                                active_core::eval::BudgetKind::ArrayLength => "array_len",
                                active_core::eval::BudgetKind::Keys => "keys",
                                active_core::eval::BudgetKind::ValueSize => "value_size",
                                active_core::eval::BudgetKind::TotalSize => "total_size",
                            });
                            gas_json["limit"] = serde_json::json!(limit);
                        }
                        write_envelope_v2(
                            envelope_path,
                            EnvelopeV2 {
                                budget_profile: budget_label,
                                granted: producer_granted(&module),
                                tainted: false,
                                payload: serde_json::Value::Null,
                                result: None,
                                receipt: serde_json::json!({
                                    "outcome": "failed",
                                    "failure_class": class,
                                    "diagnostics": codes,
                                    "effects": "unknown",
                                    "gas": gas_json,
                                }),
                                sender: peer.as_deref(),
                            },
                        )?;
                    }
                    report_eval_error(&e, &name);
                    return Err(anyhow::anyhow!("evaluation failed"));
                }
            };
            for d in &diags {
                report(d, &name);
            }

            // L-P63/C18 success-path side-effect TOTAL ORDER:
            // (i) --path projection and format/output bytes precomputed;
            // (ii) envelope build in memory; (iii) the audit record;
            // (iv) store, envelope write, stdout/format output last.
            // A failure in step (i) or the B003 materialise demand writes
            // the fatal-writer audit record (exactly one); an unsupported
            // --format writes the success/validation record and then bails
            // with the envelope never built and store/--out untouched.
            let write_fatal_audit = |audit_path: &std::path::Path,
                                     audit_diags: &[active_core::Diagnostic],
                                     class: &str|
             -> anyhow::Result<()> {
                write_audit_trail(
                    audit_path,
                    &file,
                    &module,
                    None,
                    audit_diags,
                    resilient,
                    effective_profile.as_deref(),
                    &engine.budget,
                    allow_parent_escapes,
                    materialise_blobs,
                    Some(class),
                    peer.as_deref(),
                    evaluated_at.as_deref(),
                )
            };
            // Demanded cone selection (PROPOSAL §2.2): project AFTER the
            // budgeted evaluation, so safety stays whole-document while
            // agents fetch only what they need. The evaluated tree is
            // redacted first, then projected: it is already redacted at
            // document paths, so it must NOT be re-rooted and re-redacted,
            // and the seal keeps the document as the redaction root so the
            // path-relative taint survives. Under `Cone(P)` the tree is
            // already cone-shaped, and `project(P)` selects the same
            // subtree the full tree would (invariant §2.1).
            let profile = match complete_profile(active_core::secret::SecretProfile::for_engine(
                &module, &engine, &seeds,
            )) {
                Ok(profile) => profile,
                Err(error) => {
                    if let Some(audit_path) = audit_trail.as_ref() {
                        write_fatal_audit(audit_path, &[], "other")?;
                    }
                    return Err(error);
                }
            };
            let full_value = active_core::convert::redact_value(&profile, &value);
            let value = match path.as_deref() {
                Some(p) => match full_value.project(p) {
                    Ok(projected) => projected,
                    Err(e) => {
                        if let Some(audit_path) = audit_trail.as_ref() {
                            write_fatal_audit(audit_path, &[], "other")?;
                        }
                        return Err(anyhow::anyhow!("{e}"));
                    }
                },
                None => full_value.clone(),
            };
            // Explicit materialisation demand (spec/blob.md §5) runs on
            // the redacted cone: a tainted blob (node- or path-material)
            // is marked tainted there, so the demand fails closed with
            // B003 instead of silently dropping the payload. The failure
            // is a post-capture fatal-writer audit record.
            if materialise_blobs {
                if let Err(e) = active_core::convert::require_materialised(value.as_value()) {
                    if let Some(audit_path) = audit_trail.as_ref() {
                        let code_diag = active_core::Diagnostic {
                            severity: active_core::Severity::Error,
                            code: e.code().to_string(),
                            message: format!("{e}"),
                            path: None,
                            span: None,
                            repair: None,
                            confidence: 1.0,
                            file: None,
                        };
                        write_fatal_audit(
                            audit_path,
                            std::slice::from_ref(&code_diag),
                            "validation",
                        )?;
                    }
                    if let Some(path) = envelope.as_ref() {
                        write_envelope_v2(
                            path,
                            EnvelopeV2 {
                                budget_profile: budget_label,
                                granted: producer_granted(&module),
                                tainted: false,
                                payload: serde_json::Value::Null,
                                result: None,
                                receipt: serde_json::json!({
                                    "outcome": "failed",
                                    "failure_class": "validation",
                                    "diagnostics": ["B003"],
                                    "effects": "unknown",
                                }),
                                sender: peer.as_deref(),
                            },
                        )?;
                    }
                    report_eval_error(&e, &name);
                    return Err(anyhow::anyhow!("evaluation failed"));
                }
            }

            // (i) Format/output precompute. An unsupported --format (or a
            // YAML/TOML render error) is a format bail AFTER the
            // success/validation audit record; the envelope is never built
            // and store/--out are untouched.
            let cache_enabled = cache_key.is_some();
            let supported_format = matches!(format.as_str(), "json" | "yaml" | "toml");
            let json_text = (format == "json" || cache_enabled).then(|| {
                if materialise_blobs {
                    value_to_pretty_json_materialised(&value)
                } else {
                    value_to_pretty_json(value.as_value())
                }
            });
            let cache_json_fits = json_text.as_ref().is_none_or(|text| {
                text.len() as u64 <= active_core::cache::MAX_ENTRY_BYTES
            });
            let cache_extras = cache_enabled && cache_json_fits;
            let yaml_render = (format == "yaml" || cache_extras).then(|| {
                if materialise_blobs {
                    value_to_yaml_string_materialised(&value)
                } else {
                    value_to_yaml_string(value.as_value())
                }
            });
            let toml_render = (format == "toml" || cache_extras).then(|| {
                if materialise_blobs {
                    value_to_toml_string_materialised(&value)
                } else {
                    value_to_toml_string(value.as_value())
                }
            });
            let format_bail: Option<String> = if !supported_format {
                Some(format!("unsupported format: {}", format))
            } else {
                match format.as_str() {
                    "yaml" => yaml_render.as_ref().and_then(|rendered| {
                        rendered
                            .as_ref()
                            .err()
                            .map(|e| format!("yaml export failed: {e}"))
                    }),
                    "toml" => toml_render.as_ref().and_then(|rendered| {
                        rendered
                            .as_ref()
                            .err()
                            .map(|e| format!("toml export failed: {e}"))
                    }),
                    _ => None,
                }
            };

            // (ii) Envelope build in memory (skipped when the format/output
            // precompute already failed: a latent envelope-build failure is
            // never judged on that arm). A build failure here is the one
            // post-capture no-audit exception: zero records, no stdout.
            let mut envelope_pending: Option<(std::path::PathBuf, String)> = None;
            if let Some(envelope_path) = envelope.as_ref() {
                if format_bail.is_none() {
                    // Config documents are not interchange envelopes
                    // (spec/agent-interchange-profile.md §2 rule 1), so a
                    // tool-result envelope is refused rather than produced
                    // for a table that is ordinary data (review M-07).
                    if module.mode != active_core::Mode::Data {
                        anyhow::bail!(
                            "--envelope requires a Data-mode document (`active_mode = \"data\"`)"
                        );
                    }
                    // A material profile/schema selector must not be
                    // written in cleartext (review H-04); refuse emission
                    // instead.
                    for (label, selector) in [
                        ("profile", effective_profile.as_deref()),
                        (
                            "schema_version",
                            active_core::envelope::document_schema_version(&module).as_deref(),
                        ),
                    ] {
                        if selector.is_some_and(|text| {
                            profile.is_material_text(text)
                                || profile.redact_text(text).is_some()
                        }) {
                            anyhow::bail!(
                                "refusing to emit envelope: {label} is material and would leak in cleartext"
                            );
                        }
                    }
                    // The emitted envelope wraps the full redacted value, or
                    // that document's own `envelope.payload` when it already
                    // is an interchange document. Taint is computed from the
                    // pre-redaction payload, so a plain secret never becomes
                    // `tainted: false` (review M1).
                    let projected = path.is_some();
                    let selected = value.as_value();
                    let original_payload = if projected {
                        selected.clone()
                    } else {
                        match selected {
                            active_core::Value::Table(root) => match root.get("envelope") {
                                Some(active_core::Value::Table(fields)) => fields
                                    .get("payload")
                                    .cloned()
                                    .unwrap_or_else(|| selected.clone()),
                                _ => selected.clone(),
                            },
                            _ => selected.clone(),
                        }
                    };
                    let computed_taint =
                        active_core::envelope::payload_tainted(&original_payload);
                    let full_view = full_value.as_value();
                    let (payload, capability, claimed_tainted) = if projected {
                        (selected.clone(), "agent".to_string(), computed_taint)
                    } else {
                        match full_view {
                            active_core::Value::Table(root) => match root.get("envelope") {
                                Some(active_core::Value::Table(fields)) => (
                                    fields
                                        .get("payload")
                                        .cloned()
                                        .unwrap_or(active_core::Value::Null),
                                    match fields.get("capability") {
                                        Some(active_core::Value::String(name)) => name.clone(),
                                        _ => "agent".to_string(),
                                    },
                                    matches!(
                                        fields.get("tainted"),
                                        Some(active_core::Value::Bool(true))
                                    ),
                                ),
                                _ => (full_view.clone(), "agent".to_string(), false),
                            },
                            _ => (full_view.clone(), "agent".to_string(), false),
                        }
                    };
                    let mut tainted = claimed_tainted || computed_taint;
                    let _ = capability;
                    let bound = active_core::envelope::bound_content_hash(
                        &payload,
                        active_core::envelope::document_schema_version(&module).as_deref(),
                        effective_profile.as_deref(),
                        &engine.budget,
                        module.mode,
                        Some(budget_label),
                        tainted,
                    );
                    let resolved = engine.budget.resolve();
                    let mut receipt = serde_json::Map::new();
                    receipt.insert("outcome".into(), serde_json::json!("clean"));
                    receipt.insert("result".into(), serde_json::json!(bound.clone()));
                    receipt.insert(
                        "mode".into(),
                        serde_json::json!(match module.mode {
                            active_core::Mode::Config => "config",
                            active_core::Mode::Data => "data",
                        }),
                    );
                    if let Some(profile) = effective_profile.as_deref() {
                        receipt.insert("profile".into(), serde_json::json!(profile));
                    }
                    if let Some(version) =
                        active_core::envelope::document_schema_version(&module)
                    {
                        receipt.insert("schema_version".into(), serde_json::json!(version));
                    }
                    receipt.insert(
                        "budget".into(),
                        serde_json::json!({
                            "nodes": resolved.max_nodes,
                            "depth": resolved.max_depth,
                            "array_len": resolved.max_array_len,
                            "keys": resolved.max_keys,
                            "wall_ms": resolved.max_wall_ms,
                            "value_size": resolved.max_value_size,
                            "total_size": resolved.max_total_value_size,
                        }),
                    );
                    receipt.insert(
                        "diagnostics".into(),
                        serde_json::json!(diags
                            .iter()
                            .map(|d| d.code.clone())
                            .collect::<Vec<_>>()),
                    );
                    let mut payload_json =
                        serde_json::from_str(&active_core::convert::value_to_pretty_json(
                            &payload,
                        ))
                        .unwrap_or(serde_json::Value::Null);
                    let mut result = Some(bound.clone());
                    // Strict-mode warnings already make the process exit 1;
                    // the envelope must agree with the audit/exit verdict
                    // (review M2).
                    let envelope_failed = had_failure(&diags, resilient);
                    if envelope_failed {
                        payload_json = serde_json::Value::Null;
                        tainted = false;
                        result = None;
                        receipt.insert("outcome".into(), serde_json::json!("failed"));
                        receipt.insert("failure_class".into(), serde_json::json!("other"));
                        receipt.remove("result");
                    }
                    // L-P11: audit every closed table against the full
                    // document (never the demand cone): the promise is a
                    // property of the document, and a projected root has no
                    // schema root to walk.
                    if !envelope_failed {
                        if let Some(member) =
                            closed_tables_member(&module, full_value.as_value())
                        {
                            receipt.insert("closed_tables".into(), member);
                        }
                    }
                    // L-P45/L-P64: the receipt carries the result's effect
                    // set and the deterministic gas reading.
                    let gas_profile = active_core::secret::SecretProfile::for_engine(
                        &module, &engine, &seeds,
                    );
                    let gas_deadline = std::time::Instant::now()
                        + std::time::Duration::from_millis(engine.budget.resolve().max_wall_ms);
                    let gas_module = active_core::desugar::expand_if_needed(
                        &module,
                        &engine.budget,
                        Some(gas_deadline),
                    )
                    .map(|expanded| expanded.into_owned())
                    .unwrap_or_else(|_| module.clone());
                    let gas = active_core::eval::cost::gas_model(
                        &gas_module,
                        &engine.budget,
                        &active_core::Demand::All,
                        &gas_profile,
                        None,
                    );
                    receipt.insert("gas".into(), active_core::viz::gas_json(&gas, &gas_profile));
                    receipt.insert(
                        "effects".into(),
                        if envelope_failed {
                            // The result was discarded; there is no result
                            // effect set to claim.
                            serde_json::Value::String("unknown".to_string())
                        } else {
                            match (layers.as_ref(), merges.as_ref()) {
                                (Some(layers), Some(merges)) => {
                                    active_core::effects::effect_map(
                                        &module,
                                        layers,
                                        Some(merges),
                                        Some(&gas_profile),
                                    )
                                    .union_json()
                                }
                                _ => serde_json::Value::String("unknown".to_string()),
                            }
                        },
                    );
                    let text = render_envelope_v2(EnvelopeV2 {
                        budget_profile: budget_label,
                        granted: producer_granted(&module),
                        tainted,
                        payload: payload_json,
                        result: result.as_deref(),
                        receipt: serde_json::Value::Object(receipt),
                        sender: peer.as_deref(),
                    })?;
                    envelope_pending = Some((envelope_path.clone(), text));
                }
            }

            // (iii) The audit record: success/validation (or the
            // unsupported-format record) before any store/envelope
            // write/stdout side effect. Audit re-evaluation inherits the
            // captured instant; its failure writes zero records.
            if let Some(audit_path) = audit_trail.as_ref() {
                // Canonical audit form: when the document builds blobs
                // and the run did not materialise them, hash a
                // materialised view so a payload-resident secret is
                // detected. An audit forces `Demand::All` above, so
                // `full_value` is a whole-document view and `diags` are
                // the whole document's; the audit is a whole-document
                // receipt (L-P40 section 2.4), and `debug --replay` walks
                // `All`, so its hash must be the whole document's, not a
                // cone's. Payloads are stripped afterwards, so the result
                // does not depend on `--materialise-blobs` and replay can
                // reproduce it with one fixed policy.
                let canonical = if materialise_blobs || !module_has_blobs(&module) {
                    full_value.clone()
                } else {
                    let mut canonical_engine = engine.clone();
                    canonical_engine.materialise_blobs = true;
                    canonical_engine.taint_probe = true;
                    // A second pass must not fail on the caller's wall
                    // clock after the first succeeded; counts and sizes
                    // still bind.
                    canonical_engine.budget =
                        active_core::eval::canonical_budget(&canonical_engine.budget);
                    let (canonical_value, _, canonical_seeds) = canonical_engine
                        .evaluate_with_seeds(&module)
                        .map_err(|e| anyhow::anyhow!("audit evaluation failed: {e}"))?;
                    let canonical_profile = complete_profile(
                        active_core::secret::SecretProfile::for_engine(
                            &module,
                            &canonical_engine,
                            &canonical_seeds,
                        ),
                    )?;
                    active_core::convert::redact_value(&canonical_profile, &canonical_value)
                };
                let audited = strip_blob_payloads(canonical.as_value());
                write_audit_trail(
                    audit_path,
                    &file,
                    &module,
                    Some(&audited),
                    &diags,
                    resilient,
                    effective_profile.as_deref(),
                    &engine.budget,
                    allow_parent_escapes,
                    materialise_blobs,
                    None,
                    peer.as_deref(),
                    evaluated_at.as_deref(),
                )?;
            }
            if let Some(message) = format_bail {
                anyhow::bail!("{message}");
            }

            // (iv) Store, envelope write, stdout/format output last.
            // L-P63/C18: --store publishes each resolved include's bytes
            // here (after the format bail and the audit record). The
            // bytes must still hash to the pin the parse recorded.
            if let Some(store_dir) = store.as_ref() {
                let store_handle = active_core::store::Store::new(store_dir);
                let mut seen = std::collections::HashSet::new();
                for (pin, _kind) in &module.include_resolutions {
                    if !seen.insert(pin.sha256.clone()) {
                        continue;
                    }
                    if store_handle.contains(&pin.sha256) {
                        continue;
                    }
                    let result = std::fs::read(&pin.stamp)
                        .map_err(|error| error.to_string())
                        .and_then(|bytes| {
                            let hash = active_core::provenance::sha256_hex(&bytes);
                            if !hash.eq_ignore_ascii_case(&pin.sha256) {
                                return Err(format!(
                                    "include `{}` changed after parsing",
                                    pin.as_written
                                ));
                            }
                            store_handle.put(&bytes).map(|_| ())
                        });
                    if let Err(error) = result {
                        eprintln!("[Info] W018: include store write failed: {error}");
                    }
                }
            }
            if let (Some(dir), Some(key)) = (cache_dir.as_ref(), cache_key.as_ref()) {
                let yaml_text = yaml_render
                    .as_ref()
                    .and_then(|render| render.as_ref().ok().map(String::as_str));
                let toml_text = toml_render
                    .as_ref()
                    .and_then(|render| render.as_ref().ok().map(|(text, _)| text.as_str()));
                // A material profile or schema selector must not be
                // written in cleartext (the envelope path refuses the
                // same leak); the entry is skipped entirely so neither
                // the selector nor a hash of it lands on disk.
                let selector_material = effective_profile
                    .as_deref()
                    .is_some_and(|text| {
                        profile.is_material_text(text) || profile.redact_text(text).is_some()
                    })
                    || active_core::envelope::document_schema_version(&module)
                        .as_deref()
                        .is_some_and(|text| {
                            profile.is_material_text(text) || profile.redact_text(text).is_some()
                        });
                if selector_material {
                    eprintln!(
                        "warning: cache entry not written: profile or schema selector is material"
                    );
                } else {
                    let diag_codes: Vec<String> =
                        diags.iter().map(|d| d.code.clone()).collect();
                    let receipt = outcome_receipt(
                        &module,
                        effective_profile.as_deref(),
                        &engine.budget,
                        value.as_value(),
                        Some(full_value.as_value()),
                        budget_label,
                        &diag_codes,
                        had_failure(&diags, resilient),
                        "other",
                    );
                    // Count every serialized part, not a guess: long
                    // diagnostic messages or a large receipt must not
                    // reach the clones or the writer.
                    let extra = serde_json::to_string(&diags)
                        .map(|text| text.len())
                        .unwrap_or(usize::MAX)
                        .saturating_add(
                            serde_json::to_string(&receipt)
                                .map(|text| text.len())
                                .unwrap_or(usize::MAX),
                        )
                        .saturating_add(match toml_render.as_ref() {
                            Some(Ok((_, export_diags))) => serde_json::to_string(export_diags)
                                .map(|text| text.len())
                                .unwrap_or(usize::MAX),
                            _ => 0,
                        })
                        .saturating_add(match yaml_render.as_ref() {
                            Some(Err(e)) => e.len(),
                            _ => 0,
                        })
                        .saturating_add(match toml_render.as_ref() {
                            Some(Err(e)) => e.len(),
                            _ => 0,
                        })
                        .saturating_add(256) as u64;
                    if !cache_json_fits
                        || !active_core::cache::entry_fits(
                            json_text.as_deref().unwrap_or(""),
                            yaml_text,
                            toml_text,
                            extra,
                        )
                    {
                        eprintln!("warning: result exceeds the cache entry limit; not cached");
                    } else {
                        let (yaml, yaml_error) = match yaml_render.as_ref() {
                            Some(Ok(text)) => (Some(text.clone()), None),
                            Some(Err(e)) => (None, Some(e.clone())),
                            None => (None, None),
                        };
                        let (toml, toml_error, export_diagnostics) = match toml_render.as_ref() {
                            Some(Ok((text, export_diags))) => {
                                (Some(text.clone()), None, export_diags.clone())
                            }
                            Some(Err(e)) => (None, Some(e.clone()), Vec::new()),
                            None => (None, None, Vec::new()),
                        };
                        let entry = active_core::cache::CacheEntry {
                            version: active_core::cache::CACHE_VERSION,
                            key: key.clone(),
                            json: json_text.clone().unwrap_or_default(),
                            yaml,
                            yaml_error,
                            toml,
                            toml_error,
                            export_diagnostics,
                            diagnostics: diags.clone(),
                            receipt,
                        };
                        // Best-effort: a cache that cannot write never fails
                        // an evaluation that already succeeded.
                        if let Err(e) = active_core::cache::EvalCache::new(dir)
                            .with_owner(cache_owner)
                            .put(&entry)
                        {
                            eprintln!("warning: cannot write cache entry: {e}");
                        }
                    }
                }
            }
            if let Some((path, text)) = envelope_pending {
                atomic_write(&path, text.as_bytes())?;
            }
            if format == "json" {
                if let Some(text) = json_text.as_deref() {
                    outln!("{text}");
                }
            }
            if format == "yaml" {
                if let Some(Ok(yaml)) = yaml_render.as_ref() {
                    outln!("{yaml}");
                }
            }
            if format == "toml" {
                if let Some(Ok((toml, export_diags))) = toml_render.as_ref() {
                    for d in export_diags {
                        report(d, &name);
                    }
                    outln!("{toml}");
                }
            }
            if had_failure(&diags, resilient) {
                std::process::exit(1);
            }
        }
        Commands::Check {
            file,
            resilient,
            pure,
            allow_parent_escapes,
            trust_keys,
            profile,
            trace,
            at,
            budget,
            reader_version,
        } => {
            let name = file.to_string_lossy().to_string();
            let trust = load_trust(&trust_keys)?;
            match parse_input(&file, resilient, allow_parent_escapes, &trust) {
                Ok(module) => {
                    // L-P63 clock gate: a malformed `--at` is E056
                    // invalid before evaluation; a well-formed one
                    // supplies `clock.now`.
                    if let Some(text) = at.as_deref() {
                        if let Err(diag) = clock_gate_value(text) {
                            report(&diag, &name);
                            std::process::exit(1);
                        }
                    }
                    let mut engine = engine(resilient, &profile, budget.resolve()?, reader_version.as_deref());
                    engine.clock = at
                        .as_deref()
                        .and_then(|text| clock_gate_value(text).ok());
                    engine.pure = pure;
                    active_core::trace::set_tracing(trace);
                    match engine.evaluate(&module) {
                        Ok((_, diags)) => {
                            dump_trail(trace);
                            if diags.is_empty() {
                                outln!("OK");
                            } else {
                                for d in &diags {
                                    report(d, &name);
                                }
                            }
                            if had_failure(&diags, resilient) {
                                std::process::exit(1);
                            }
                        }
                        Err(e) => {
                            dump_trail(trace);
                            report_eval_error(&e, &name);
                            std::process::exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Graph {
            file,
            format,
            command,
            resilient,
            allow_parent_escapes,
            trust_keys,
            profile,
        } => {
            if let Some(GraphQuery::Query {
                from: sub_from,
                query,
                key,
                min_size,
                format: qformat,
                profile: qprofile,
            }) = command
            {
                let resolved = sub_from.or(file).ok_or_else(|| {
                    anyhow::anyhow!("graph query needs a file: pass FILE or --from FILE")
                })?;
                // An explicit inner --format wins; otherwise the outer
                // --format applies. Trust/include/resilience/profile
                // pass through so the query path cannot bypass the
                // same gates as `active graph`.
                let effective_format = qformat.unwrap_or_else(|| format.clone());
                // The inner flag wins when both are given; the outer
                // form keeps working for scripts written before the
                // documented `graph query … --profile` grammar.
                let selected_profile = qprofile.or(profile);
                return run_graph_query(
                    &resolved,
                    &query,
                    key.as_deref(),
                    min_size,
                    &effective_format,
                    resilient,
                    allow_parent_escapes,
                    &trust_keys,
                    &selected_profile,
                );
            }
            let file = file.ok_or_else(|| {
                anyhow::anyhow!("graph needs a FILE (or use `graph query --from FILE`)")
            })?;
            let name = file.to_string_lossy().to_string();
            let trust = load_trust(&trust_keys)?;
            let module = parse_input(&file, resilient, allow_parent_escapes, &trust)?;
            for d in &module.healing {
                report(d, &name);
            }

            match format.as_str() {
                "text" => {
                    // SOLID-014: labels and binding names are identity
                    // text. Build the redacted map once (the old loop
                    // rebuilt it per node, SOLID-019) and sweep the
                    // binding list with the same profile.
                    let material = material_profile(&module)?;
                    let labels = active_core::graph::label_map_with(&module, &material);
                    outln!("Bindings:");
                    let mut bindings: Vec<(&String, &active_core::NodeId)> =
                        module.bindings.iter().collect();
                    bindings.sort_by(|a, b| a.0.cmp(b.0));
                    for (name, id) in bindings {
                        outln!(
                            "  let {} = NodeId({})",
                            material.redact_identity(name),
                            id.0
                        );
                    }
                    outln!("\nGraph edges (dependency → dependent):");
                    for edge in module.graph.raw_edges() {
                        let from = module.graph[edge.source()];
                        let to = module.graph[edge.target()];
                        outln!(
                            "  {} → {}",
                            active_core::graph::label_in(&labels, from),
                            active_core::graph::label_in(&labels, to)
                        );
                    }
                }
                "mermaid" => outln!("{}", active_core::graph::to_mermaid(&module)),
                "dot" => outln!("{}", active_core::graph::to_dot(&module)),
                "json" => outln!(
                    "{}",
                    serde_json::to_string_pretty(&active_core::graph::to_graph_json(&module))
                        .map_err(|e| anyhow::anyhow!("graph serialize failed: {e}"))?
                ),
                other => anyhow::bail!("unsupported format: {}", other),
            }
            if had_failure(&module.healing, resilient) {
                std::process::exit(1);
            }
        }
        Commands::Impact {
            key,
            file,
            format,
            resilient,
            allow_parent_escapes,
            trust_keys,
        } => {
            let trust = load_trust(&trust_keys)?;
            let (module, filename) =
                parse_graph_input(&file, resilient, allow_parent_escapes, &trust)?;
            let id = active_core::graph::resolve_key(&module, &key)
                .ok_or_else(|| anyhow::anyhow!("unknown key '{key}' in {filename}"))?;
            let impact = active_core::graph::impact_paths_detailed(&module, id);
            // LANG-G-016: an empty answer caused by the container
            // exclusion says so instead of reading as "no dependents".
            let note = (impact.paths.is_empty() && impact.table_dependents_excluded)
                .then_some("no non-table dependents (table dependents excluded by design)");
            match format.as_str() {
                "text" => {
                    for path in &impact.paths {
                        outln!("{path}");
                    }
                    if let Some(note) = note {
                        outln!("note: {note}");
                    }
                }
                "json" => {
                    let mut out = serde_json::json!({"key": key, "paths": impact.paths});
                    if let Some(note) = note {
                        out["note"] = serde_json::json!(note);
                    }
                    outln!("{out}");
                }
                other => anyhow::bail!("unsupported format: {}", other),
            }
        }
        Commands::Why {
            key,
            file,
            format,
            resilient,
            allow_parent_escapes,
            trust_keys,
        } => {
            let trust = load_trust(&trust_keys)?;
            let (module, filename) =
                parse_graph_input(&file, resilient, allow_parent_escapes, &trust)?;
            let id = active_core::graph::resolve_key(&module, &key)
                .ok_or_else(|| anyhow::anyhow!("unknown key '{key}' in {filename}"))?;
            let paths = active_core::graph::why_paths(&module, id);
            // L-P45: `why` names the effect sources. A failed evaluation
            // leaves the effects unknown, never empty.
            let evaluated = (|| -> anyhow::Result<active_core::effects::EffectMap> {
                let mut evaluation_engine = sandboxed_engine(Engine::new());
                evaluation_engine.budget.max_wall_ms = 60_000;
                // `why` is an explanatory read: a recoverable merge
                // diagnostic must not turn the effect record into
                // `unknown`. `--resilient` is accepted for symmetry; the
                // command always evaluates resiliently.
                evaluation_engine.resilient = true;
                let (_, _, layers, merges, seeds) = evaluation_engine
                    .evaluate_with_layers_merges_and_seeds(&module)
                    .map_err(|error| {
                        anyhow::anyhow!("{}: {error}", error.code())
                    })?;
                let material = active_core::secret::SecretProfile::for_engine(
                    &module,
                    &evaluation_engine,
                    &seeds,
                );
                Ok(active_core::effects::effect_map(
                    &module,
                    &layers,
                    Some(&merges),
                    Some(&material),
                ))
            })();
            // A sandbox refusal (out-of-closure env/include/profile) is
            // a policy failure and must fail closed. Outside a sandbox a
            // failed evaluation still leaves the effects `unknown`.
            let effects = match evaluated {
                Ok(map) => Some(map),
                Err(error) => {
                    if active_sandbox().is_some() {
                        return Err(error);
                    }
                    None
                }
            };
            let effects_json = effects
                .as_ref()
                .map(|map| map.json_for(&key))
                .unwrap_or_else(|| serde_json::Value::String("unknown".to_string()));
            let losers_json = effects
                .as_ref()
                .map(|map| map.losers_json(&key))
                .unwrap_or_else(|| serde_json::Value::String("unknown".to_string()));
            match format.as_str() {
                "text" => {
                    for path in paths {
                        outln!("{path}");
                    }
                    match &effects_json {
                        serde_json::Value::Object(map) => {
                            let set = map
                                .get("set")
                                .and_then(|value| value.as_array())
                                .map(|items| {
                                    items
                                        .iter()
                                        .filter_map(|value| value.as_str())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                })
                                .unwrap_or_default();
                            outln!("effects: {set}");
                            for name in [
                                "reads-env",
                                "came-from-include",
                                "came-from-profile",
                            ] {
                                if let Some(items) =
                                    map.get(name).and_then(|value| value.as_array())
                                {
                                    for item in items.iter().filter_map(|value| value.as_str()) {
                                        outln!(
                                            "{name}: {}",
                                            active_core::unify::escape_text(item)
                                        );
                                    }
                                }
                            }
                        }
                        _ => outln!("effects: unknown"),
                    }
                    match &losers_json {
                        serde_json::Value::Array(losers) => {
                            for loser in losers {
                                let kind =
                                    loser.get("kind").and_then(|v| v.as_str()).unwrap_or("?");
                                let label = active_core::unify::escape_text(
                                    loser.get("label").and_then(|v| v.as_str()).unwrap_or("?"),
                                );
                                let file = active_core::unify::escape_text(
                                    loser.get("file").and_then(|v| v.as_str()).unwrap_or(""),
                                );
                                let line = loser.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
                                match loser.get("effects") {
                                    Some(serde_json::Value::Object(map)) => {
                                        let set = map
                                            .get("set")
                                            .and_then(|v| v.as_array())
                                            .map(|items| {
                                                items
                                                    .iter()
                                                    .filter_map(|v| v.as_str())
                                                    .collect::<Vec<_>>()
                                                    .join(", ")
                                            })
                                            .unwrap_or_default();
                                        outln!(
                                            "loser ({kind}): {label} ({file}:{line}) effects: {set}"
                                        );
                                        for name in
                                            ["reads-env", "came-from-include", "came-from-profile"]
                                        {
                                            if let Some(items) =
                                                map.get(name).and_then(|v| v.as_array())
                                            {
                                                for item in
                                                    items.iter().filter_map(|v| v.as_str())
                                                {
                                                    outln!(
                                                        "  loser {name}: {}",
                                                        active_core::unify::escape_text(item)
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    _ => outln!(
                                        "loser ({kind}): {label} ({file}:{line}) effects: unknown"
                                    ),
                                }
                            }
                        }
                        _ => outln!("losers: unknown"),
                    }
                }
                "json" => outln!(
                    "{}",
                    serde_json::json!({
                        "key": key,
                        "paths": paths,
                        "effects": effects_json,
                        "losers": losers_json,
                    })
                ),
                other => anyhow::bail!("unsupported format: {}", other),
            }
        }
        Commands::Convert {
            file,
            to,
            resilient,
            allow_parent_escapes,
            trust_keys,
            profile,
            at,
            budget,
            reader_version,
        } => {
            let name = file.to_string_lossy().to_string();
            let trust = load_trust(&trust_keys)?;
            let module = parse_input(&file, resilient, allow_parent_escapes, &trust)?;
            // L-P63 clock gate: a malformed `--at` is E056 invalid
            // before evaluation; a well-formed one supplies `clock.now`.
            if let Some(text) = at.as_deref() {
                if let Err(diag) = clock_gate_value(text) {
                    report(&diag, &name);
                    std::process::exit(1);
                }
            }
            let mut engine = engine(resilient, &profile, budget.resolve()?, reader_version.as_deref());
            engine.clock = at
                .as_deref()
                .and_then(|text| clock_gate_value(text).ok());
            let (value, diags, seeds) = engine
                .evaluate_with_seeds(&module)
                .inspect_err(|e| report_eval_error(e, &name))?;
            for d in &diags {
                report(d, &name);
            }
            let profile = complete_profile(active_core::secret::SecretProfile::for_engine(
                &module, &engine, &seeds,
            ))?;
            match to.as_str() {
                "json" => outln!(
                    "{}",
                    active_core::convert::value_to_pretty_json_with(&profile, &value)
                ),
                "yaml" => match active_core::convert::value_to_yaml_string_with(&profile, &value) {
                    Ok(yaml) => outln!("{yaml}"),
                    Err(e) => anyhow::bail!("yaml export failed: {e}"),
                },
                "toml" => match active_core::convert::value_to_toml_string_with(&profile, &value) {
                    Ok((toml, export_diags)) => {
                        for d in &export_diags {
                            report(d, &name);
                        }
                        outln!("{toml}");
                    }
                    Err(e) => anyhow::bail!("toml export failed: {e}"),
                },
                other => anyhow::bail!("unsupported target: {}", other),
            }
            if had_failure(&diags, resilient) {
                std::process::exit(1);
            }
        }
        Commands::Import { file, from } => {
            let name = file.to_string_lossy().to_string();
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", name))?;
            // Hard syntax failures exit non-zero; lossy corners are
            // diagnosed to stderr, best-effort, exit 0 (spec §5).
            let (source, notes) = match from.as_str() {
                "json" => json_text_to_active(&text).map_err(|e| anyhow::anyhow!("{e}"))?,
                "yaml" | "yml" => yaml_text_to_active(&text).map_err(|e| anyhow::anyhow!("{e}"))?,
                "toml" => toml_text_to_active(&text).map_err(|e| anyhow::anyhow!("{e}"))?,
                "jsonschema" => jsonschema_to_active(&text).map_err(|e| anyhow::anyhow!("{e}"))?,
                other => anyhow::bail!("unsupported source: {}", other),
            };
            for d in &notes {
                report(d, &name);
            }
            // A hard import refusal (E054 and future Error codes) means
            // the emitted source is not faithful; exit non-zero. Lossy
            // W-codes stay best-effort with exit 0 (spec §5).
            if notes
                .iter()
                .any(|d| d.severity == active_core::Severity::Error)
            {
                std::process::exit(1);
            }
            out!("{source}");
        }
        Commands::Generate {
            from,
            to,
            name,
            trust_keys,
        } => {
            let trust = load_trust(&trust_keys)?;
            let module = parse_input(&from, false, false, &trust)?;
            // Generators see the same authored + process-env material
            // set as planning, so a schema literal equal to a host
            // value is withheld instead of emitted.
            let profile = material_profile(&module)?;
            // Documents without a schema block exit non-zero (spec §5).
            let output = match to.as_str() {
                "jsonschema" | "json-schema" => {
                    active_core::convert::schema_to_json_schema_with_profile(&module, &profile)
                        .and_then(|schema| {
                            serde_json::to_string_pretty(&schema)
                                .map_err(|e| format!("generate serialize failed: {e}"))
                        })
                }
                "openapi" => {
                    active_core::convert::schema_to_openapi_with_profile(&module, &name, &profile)
                        .and_then(|schema| {
                            serde_json::to_string_pretty(&schema)
                                .map_err(|e| format!("generate serialize failed: {e}"))
                        })
                }
                "typescript" | "ts" => active_core::convert::schema_to_typescript_with_profile(
                    &module, &name, &profile,
                ),
                "go" => active_core::convert::schema_to_go_with_profile(&module, &name, &profile),
                "rust" | "serde" => {
                    active_core::convert::schema_to_rust_with_profile(&module, &name, &profile)
                }
                "python" | "py" => {
                    active_core::convert::schema_to_python_with_profile(&module, &name, &profile)
                }
                "terraform" | "tf" => active_core::convert::schema_to_terraform_with_profile(
                    &module, &name, &profile,
                ),
                "pulumi" => active_core::convert::schema_to_pulumi_with_profile(
                    &module, &name, &profile,
                ),
                "cdk" => active_core::convert::schema_to_cdk_with_profile(
                    &module, &name, &profile,
                ),
                other => anyhow::bail!(
                    "unsupported target: {other} (want jsonschema|json-schema, \
                     openapi, typescript|ts, go, rust|serde, python|py, \
                     terraform|tf, pulumi, cdk)"
                ),
            }
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            // Emit exactly one trailing newline: generator outputs
            // already end with `\n`, and `outln!` would append a
            // second one (a blank line that `gofmt` rejects).
            outln!("{}", output.trim_end_matches('\n'));
        }
        Commands::Inspect {
            from,
            path,
            whole_document,
            format,
            trust_keys,
            profile,
        } => {
            run_inspect(
                &from,
                path.as_deref(),
                whole_document,
                &format,
                &trust_keys,
                &profile,
            )?;
        }
        Commands::Schema { action } => {
            let SchemaAction::Inspect {
                from,
                path,
                whole_document,
                format,
                trust_keys,
                profile,
            } = action;
            run_inspect(
                &from,
                path.as_deref(),
                whole_document,
                &format,
                &trust_keys,
                &profile,
            )?;
        }
        Commands::Mode { from, format } => {
            let module = parse_input(&from, false, false, &None)?;
            let marker = module.mode_marker;
            let mode = match module.mode {
                active_core::Mode::Data => "data",
                active_core::Mode::Config => "config",
            };
            if format == "text" {
                outln!("mode: {mode}");
                outln!("marker: {}", if marker { "present" } else { "absent" });
                if module.capabilities.is_empty() {
                    outln!("capabilities: (none)");
                } else {
                    outln!("capabilities: {}", module.capabilities.join(", "));
                }
            } else if format == "json" {
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": mode,
                        "marker": marker,
                        "capabilities": module.capabilities,
                    }))
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                );
            } else {
                anyhow::bail!("unknown mode format `{format}` (want json|text)");
            }
        }
        Commands::Budget { action } => {
            let BudgetAction::Explain {
                from,
                format,
                profile,
                path,
                whole_document,
            } = action;
            let module = parse_input(&from, false, false, &None)?;
            let mut evaluation_engine = sandboxed_engine(Engine::new());
            set_profile_override(&mut evaluation_engine, profile.clone());
            // L-P40 §3.2: `budget explain --path P` runs `Cone(P)` and
            // reports that cone's cost_model plus its charge; without
            // `--path` it reports the whole-document run.
            // `spec/partial-eval.md` §1: `--whole-document` is the
            // compatibility door that selects `Demand::All`; `--path`
            // still has to resolve, so an unknown path fails closed.
            let demand = match (path.as_deref(), whole_document) {
                (Some(p), false) => active_core::Demand::Cone(p.to_string()),
                _ => active_core::Demand::All,
            };
            let outcome = evaluation_engine
                .evaluate_with_seeds_demanded(&module, &demand)
                .map_err(|e| anyhow::anyhow!("cannot evaluate: {e}"))?;
            // M2: an unresolvable demand fails closed, exactly as
            // `eval --path` and `inspect --path` do. This surface projects
            // nothing, so without the check an unknown path silently fell
            // back to the whole-document run and reported its dashboard.
            // The cone-shaped value holds the demanded spine, so the
            // projection succeeds for a real path; an unknown one reaches
            // the whole tree and fails with the same message the other
            // surfaces print.
            if let Some(p) = path.as_deref() {
                active_core::convert::project_path(&outcome.value, p)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            // L-P12: report the module the run evaluated. A comprehension
            // is expanded into a clone before the walk, so its node count
            // and DP units belong to the expanded arena (the same one X001
            // bounded and the charge was seeded from). The effective demand
            // is the one the walk used: a cone over a comprehension (or an
            // unshapeable path) runs as the whole document, so the report
            // must say so or its scope and charge disagree.
            let evaluated = outcome.expanded.as_ref().unwrap_or(&module);
            let data = active_core::viz::budget_data_with_seeds_demand(
                evaluated,
                &outcome.value,
                &evaluation_engine.budget,
                &outcome.diagnostics,
                active_core::viz::SeedContext {
                    profile_override: profile.as_deref(),
                    env: Some(&evaluation_engine.env),
                    seeds: Some(&outcome.seeds),
                },
                &outcome.effective_demand,
                Some(outcome.charge),
            );
            if format == "text" {
                let limits = &data["limits"];
                let usage = &data["usage"];
                let headroom = &data["headroom"];
                for (label, key) in [
                    ("nodes", "nodes"),
                    ("depth", "depth"),
                    ("array length", "array_len"),
                    ("keys", "keys"),
                    ("value size", "value_size"),
                    ("total size", "total_size"),
                ] {
                    outln!(
                        "{label}: used {} of {} (headroom {})",
                        usage[key], limits[key], headroom[key]
                    );
                }
                outln!(
                    "wall clock: {} ms (host-time limit; not sampled here)",
                    limits["wall_ms"]
                );
                // L-P40 §3.2: the cost report is display data (paths and
                // DP units only, no values). Text form names the demand and
                // the per-class charges; the JSON form carries the full
                // bounded top-256 node ranking.
                let cost = &data["cost_model"];
                let demand_label = cost["demand"].as_str().unwrap_or("all");
                outln!("cost model (demand {demand_label}):");
                for class in cost["classes"].as_array().into_iter().flatten() {
                    outln!(
                        "  {:<9} {} nodes, {} charged units",
                        class["class"].as_str().unwrap_or("?"),
                        class["nodes"],
                        class["charged_units"],
                    );
                }
                if cost["truncated"].as_bool().unwrap_or(false) {
                    outln!("  (node ranking truncated to the top 256)");
                }
                // L-P40 §3.4: what the run spent against the dynamic
                // ceiling. `null` only for a caller that ran no accountant.
                // A ceiling disabled by the `UNLIMITED` sentinel reads as a
                // statement about that run rather than as a confusing
                // `of 18446744073709551615`.
                // L-P64: one gas unit, one table, one bounded bill.
                let gas = &data["gas"];
                let gas_limit = &gas["limit"];
                let limit_text = if gas_limit.is_null() {
                    "none".to_string()
                } else {
                    gas_limit.to_string()
                };
                outln!(
                    "gas ({}): {} (parse {}, resolve {}, materialise {}); ceiling {}",
                    gas["unit"].as_str().unwrap_or("dp-unit"),
                    gas["total"],
                    gas["parse"],
                    gas["resolve"],
                    gas["materialise"],
                    limit_text,
                );
                let bill = &gas["bill"];
                for node in bill["nodes"].as_array().into_iter().flatten().take(5) {
                    outln!(
                        "  {:<10} {} units  {}",
                        node["class"].as_str().unwrap_or("?"),
                        node["charged_units"],
                        node["path"].as_str().unwrap_or("(internal)"),
                    );
                }
                if bill["truncated"].as_bool().unwrap_or(false) {
                    outln!("  (gas bill truncated to the top 256)");
                }
                match data.get("charge") {
                    Some(c) if !c.is_null() => {
                        let limit = c["limit"].as_u64().unwrap_or(0);
                        if Budget::is_unlimited(limit) {
                            outln!("charge: {} (no total-value ceiling)", c["total"]);
                        } else {
                            outln!("charge: {} of {}", c["total"], limit);
                        }
                    }
                    _ => outln!("charge: (not measured)"),
                }
            } else if format == "json" {
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| anyhow::anyhow!("{e}"))?
                );
            } else {
                anyhow::bail!("unknown budget format `{format}` (want json|text)");
            }
        }
        Commands::Debug {
            from,
            break_at,
            replay,
            expect,
            trace: trace_path,
            trace_replay,
            at,
            back,
            forward,
            minimize,
            max_attempts,
            format,
            profile,
            resilient,
            allow_parent_escapes,
            budget,
            trust_keys,
            reader_version: _,
        } => {
            if minimize.is_some() && trust_keys.is_some() {
                anyhow::bail!(
                    "--trust-keys is not supported with --minimize (signed-include reduction)"
                );
            }
            if expect.is_some() && !replay && !trace_replay {
                anyhow::bail!("--expect requires --replay or --trace-replay");
            }
            let trust = load_trust(&trust_keys)?;
            if format != "json" && format != "text" {
                anyhow::bail!("unknown debug format `{format}` (want json|text)");
            }
            if trace_replay {
                // A replay reads the record; input-evaluation flags have
                // nothing to act on and are refused rather than ignored.
                if profile.is_some()
                    || resilient
                    || allow_parent_escapes
                    || trust_keys.is_some()
                    || budget.has_explicit()
                {
                    anyhow::bail!(
                        "--profile/--resilient/--allow-parent-escapes/--trust-keys/--max-* do not apply to --trace-replay"
                    );
                }
                let limit = trace_limit(budget.budget_profile);
                let (recorded, hash) = load_trace_envelope(&from, limit, expect.as_deref())?;
                let query = at.is_some() || back.is_some() || forward.is_some();
                if query {
                    emit_trace_query(
                        &recorded,
                        &hash,
                        at.as_deref(),
                        back,
                        forward,
                        &format,
                        Some(&from),
                    )?;
                } else {
                    emit_trace_full(&recorded, &hash, &format, Some(&from))?;
                }
                return Ok(());
            }
            if let Some(path) = trace_path.as_deref() {
                // Refuse an output that resolves to the input document:
                // the trace write happens after the walk and would
                // otherwise replace the source it just recorded.
                let source = std::fs::canonicalize(&from).ok();
                let target = std::fs::canonicalize(path)
                    .ok()
                    .or_else(|| std::path::absolute(path).ok());
                if source.is_some() && source == target {
                    anyhow::bail!("--trace must not overwrite the input document");
                }
                // The envelope grants `inspect`; the producer must hold
                // it or the attenuation record is unsatisfiable. Refuse
                // before the two canonical evaluations.
                let inspect = active_core::CapabilitySet::parse_list(["inspect"])
                    .expect("inspect is a capability");
                if !inspect.is_subset(held_authority()) {
                    anyhow::bail!(
                        "E049: capability 'inspect' is not granted for --trace (the envelope grants inspect)"
                    );
                }
            }
            // Reduction works on raw source: a document with parse
            // errors is exactly the case it exists for, so handle it
            // before parsing the module.
            if let Some(code) = minimize {
                let source = std::fs::read_to_string(&from)
                    .map_err(|e| anyhow::anyhow!("cannot read source: {e}"))?;
                let resolved_budget = budget.resolve()?;
                let report = active_core::debug::minimal_case_with_options(
                    &source,
                    &code,
                    max_attempts.unwrap_or(200),
                    Some(&from),
                    active_core::debug::DebugOptions {
                        resilient,
                        allow_parent_escapes,
                        profile: profile.as_deref(),
                        budget: Some(&resolved_budget),
                        capabilities: HELD_CAPABILITIES.get().copied(),
                    },
                );
                if format == "text" {
                    outln!(
                        "reduced {} -> {} bytes ({} attempts) keeping {}",
                        report["original_bytes"], report["reduced_bytes"], report["attempts"], code
                    );
                    out!("{}", report["reduced"].as_str().unwrap_or(""));
                } else {
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .map_err(|e| anyhow::anyhow!("{e}"))?
                    );
                }
                if !report["target_present"].as_bool().unwrap_or(false) {
                    if format == "text" {
                        outln!("target {code} not found in the document");
                    }
                    std::process::exit(1);
                }
                return Ok(());
            }
            let module = parse_input(&from, resilient, allow_parent_escapes, &trust)?;
            if replay {
                let report = active_core::debug::replay_with_budget_and_capabilities(
                    &module,
                    expect.as_deref(),
                    profile.as_deref(),
                    &budget.resolve()?,
                    resilient,
                    HELD_CAPABILITIES
                        .get()
                        .copied()
                        .unwrap_or_else(active_core::CapabilitySet::all),
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                if format == "text" {
                    outln!(
                        "replay: {} hash={} steps={} steps_match={}",
                        if report["ok"].as_bool().unwrap_or(false) {
                            "OK"
                        } else {
                            "MISMATCH"
                        },
                        report["hash"].as_str().unwrap_or("?"),
                        report["steps"].as_u64().unwrap_or(0),
                        report["steps_match"].as_bool().unwrap_or(false)
                    );
                } else {
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .map_err(|e| anyhow::anyhow!("{e}"))?
                    );
                }
                if !report["ok"].as_bool().unwrap_or(false) {
                    std::process::exit(1);
                }
                return Ok(());
            }
            // L-P51: record + address + cursor + fixed queries over the
            // canonical full walk. Recording runs the same two
            // materialised step passes as replay and verifies they
            // agree; a query only reads the record.
            let query = at.is_some() || back.is_some() || forward.is_some();
            let recording = trace_path.is_some() || query;
            let mut step_engine = sandboxed_engine(Engine::new());
            set_profile_override(&mut step_engine, profile.clone());
            step_engine.resilient = resilient;
            step_engine.budget = budget.resolve()?;
            if recording {
                // Canonical recorded form: two materialised step passes
                // (like replay), then the record. The trace wraps the
                // verified steps; a query never evaluates.
                step_engine.materialise_blobs = true;
                step_engine.taint_probe = true;
                let limit = trace_limit(budget.budget_profile);
                let recorded = active_core::debug::record_trace_canonical(
                    &module,
                    &step_engine,
                    profile.as_deref(),
                    limit,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                let hash = recorded.hash().map_err(|e| anyhow::anyhow!("{e}"))?;
                if let Some(path) = trace_path.as_deref() {
                    let label = budget_profile_label(None, budget.budget_profile);
                    let text = trace_envelope_text(&recorded, &hash, label)?;
                    if text.len() as u64 > trace_file_cap(limit) {
                        anyhow::bail!(
                            "canonical trace envelope is {} bytes; the {} byte trace bound is a safety invariant",
                            text.len(),
                            limit.max_trace_bytes
                        );
                    }
                    atomic_write(path, text.as_bytes())?;
                }
                if query {
                    emit_trace_query(
                        &recorded,
                        &hash,
                        at.as_deref(),
                        back,
                        forward,
                        &format,
                        trace_path.as_deref(),
                    )?;
                } else {
                    emit_trace_summary(&recorded, &hash, &format, trace_path.as_deref())?;
                }
                return Ok(());
            }
            let (_, _, steps) = step_engine
                .evaluate_with_steps(&module)
                .map_err(|e| anyhow::anyhow!("cannot evaluate for stepping: {e}"))?;
            let (shown, matched) = match break_at.as_deref() {
                Some(selector) => match active_core::debug::breakpoint_index_with_budget(
                    &steps,
                    selector,
                    step_engine.budget.max_nodes,
                ) {
                    Some(index) => (steps[..=index].to_vec(), Some(index)),
                    None => (Vec::new(), None),
                },
                None => (steps.clone(), None),
            };
            if format == "text" {
                out!("{}", active_core::debug::render_steps(&shown));
                if let Some(selector) = &break_at {
                    match matched {
                        Some(index) => outln!("break at #{index} ({selector})"),
                        None => outln!("breakpoint not reached ({selector})"),
                    }
                }
            } else {
                let report = serde_json::json!({
                    "breakpoint": break_at,
                    "matched": matched,
                    "total_steps": steps.len(),
                    "steps": shown,
                });
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| anyhow::anyhow!("{e}"))?
                );
            }
            if break_at.is_some() && matched.is_none() {
                std::process::exit(1);
            }
        }
        Commands::Viz {
            kind,
            from,
            format,
            goal,
            preserve,
            max_steps,
            allow_parent_escapes,
            trust_keys,
            profile,
        } => {
            let trust = load_trust(&trust_keys)?;
            // Reject flags that do not apply to this kind instead of
            // accepting and silently ignoring them.
            if kind != "graph" && format != "json" {
                anyhow::bail!("--format is only meaningful for `viz graph` (want json)");
            }
            if kind != "repair" && (goal != "validate" || !preserve.is_empty() || max_steps != 8) {
                anyhow::bail!("--goal/--preserve/--max-steps only apply to `viz repair`");
            }
            if profile.is_some() && kind != "taint" && kind != "budget" {
                anyhow::bail!("--profile only applies to `viz taint` and `viz budget`");
            }
            if kind == "repair" {
                if max_steps > 64 {
                    anyhow::bail!(
                        "--max-steps capped at 64 (bounded loop; larger plans split across runs)"
                    );
                }
                let parsed_goal = match goal.as_str() {
                    "validate" => active_core::diag::RepairGoal::Validate,
                    "preserve-key" => {
                        if preserve.is_empty() {
                            anyhow::bail!("preserve-key goal needs at least one --preserve <path>");
                        }
                        active_core::diag::RepairGoal::PreserveKey(preserve.clone())
                    }
                    "minimize-diff" => active_core::diag::RepairGoal::MinimizeDiff,
                    other => anyhow::bail!(
                        "unknown repair goal `{other}` (want validate|preserve-key|minimize-diff)"
                    ),
                };
                // Repair plans raw source with the file context, so an
                // unparseable document still yields the H008 outcome and
                // includes resolve exactly as `active repair` resolves
                // them (spec/viz.md §3).
                if trust.is_some() {
                    parse_input_unpinned(&from, false, allow_parent_escapes, &trust, None)?;
                }
                let source = std::fs::read_to_string(&from)
                    .map_err(|e| anyhow::anyhow!("cannot read source: {e}"))?;
                let mut engine = sandboxed_engine(Engine::new());
                engine.resilient = false;
                let outcome = active_core::convert::repair::repair_with_engine_and_options(
                    &source,
                    parsed_goal,
                    &preserve,
                    max_steps,
                    &engine,
                    Some(&from),
                    allow_parent_escapes,
                );
                // The plan is display data: strip the source, which can
                // contain an authored secret literal (spec/viz.md §3).
                // Directives stay verbatim: planning already withholds a
                // fill that would copy material, and redacting the path
                // would make the plan stop applying.
                let mut data =
                    serde_json::to_value(&outcome).map_err(|e| anyhow::anyhow!("{e}"))?;
                if let Some(object) = data.as_object_mut() {
                    object.remove("repaired_source");
                }
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| anyhow::anyhow!("{e}"))?
                );
                return Ok(());
            }
            let module = parse_input(&from, false, allow_parent_escapes, &trust)?;
            match kind.as_str() {
                "graph" => match format.as_str() {
                    "json" => outln!(
                        "{}",
                        serde_json::to_string_pretty(&active_core::graph::to_graph_json(&module))
                            .map_err(|e| anyhow::anyhow!("{e}"))?
                    ),
                    "mermaid" => out!("{}", active_core::graph::to_mermaid(&module)),
                    "dot" => out!("{}", active_core::graph::to_dot(&module)),
                    other => {
                        anyhow::bail!("unknown graph format `{other}` (want json|mermaid|dot)")
                    }
                },
                "taint" => {
                    let mut evaluation_engine = sandboxed_engine(Engine::new());
                    set_profile_override(&mut evaluation_engine, profile.clone());
                    // Taint queries need payload bytes to see a
                    // payload-resident secret; only paths are emitted.
                    evaluation_engine.materialise_blobs = true;
                    evaluation_engine.taint_probe = true;
                    let (value, _, seeds) = evaluation_engine
                        .evaluate_with_seeds(&module)
                        .map_err(|e| anyhow::anyhow!("cannot evaluate: {e}"))?;
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&active_core::viz::taint_data_with_seeds(
                            &module,
                            &value,
                            profile.as_deref(),
                            Some(&evaluation_engine.env),
                            Some(&seeds),
                        ))
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                    );
                }
                "budget" => {
                    let mut evaluation_engine = sandboxed_engine(Engine::new());
                    set_profile_override(&mut evaluation_engine, profile.clone());
                    // L-P40 §3.4: report the whole-document run's charge.
                    // `evaluate_with_seeds` returns no `ChargeReport`, so
                    // use the demand-aware form with `Demand::All`.
                    let outcome = evaluation_engine
                        .evaluate_with_seeds_demanded(&module, &active_core::Demand::All)
                        .map_err(|e| anyhow::anyhow!("cannot evaluate: {e}"))?;
                    // L-P12: report the module the run evaluated (the
                    // comprehension-expanded clone when one exists).
                    let evaluated = outcome.expanded.as_ref().unwrap_or(&module);
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(
                            &active_core::viz::budget_data_with_seeds_demand(
                                evaluated,
                                &outcome.value,
                                &evaluation_engine.budget,
                                &outcome.diagnostics,
                                active_core::viz::SeedContext {
                                    profile_override: profile.as_deref(),
                                    env: Some(&evaluation_engine.env),
                                    seeds: Some(&outcome.seeds),
                                },
                                &outcome.effective_demand,
                                Some(outcome.charge),
                            )
                        )
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                    );
                }
                "schema" => {
                    let mut data = active_core::viz::schema_data(&module)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    // Schema prose can equal a host value.
                    material_profile(&module)?.redact_json(&mut data);
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&data).map_err(|e| anyhow::anyhow!("{e}"))?
                    );
                }
                "repair" => unreachable!("repair handled before parsing"),
                other => anyhow::bail!(
                    "unknown viz kind `{other}` (want graph|taint|budget|schema|repair)"
                ),
            }
        }
        Commands::Explain {
            from,
            format,
            allow_parent_escapes,
            trust_keys,
            budget,
            reader_version: _,
        } => {
            let filename = from.to_string_lossy().to_string();
            let trust = load_trust(&trust_keys)?;
            let module = parse_input(&from, false, allow_parent_escapes, &trust)?;
            let (diags, hard_error) = collect_diags(&module, &filename, budget.resolve()?);
            match format {
                OutFormat::Text => {
                    for line in explain_lines(&diags) {
                        outln!("{line}");
                    }
                }
                OutFormat::Json => {
                    let items = explain_items(&diags);
                    let structured = active_core::convert::explain_structured(&items);
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&structured)
                            .map_err(|e| anyhow::anyhow!("{e}"))?
                    );
                }
            }
            if hard_error {
                std::process::exit(2);
            }
        }
        Commands::Patch {
            from,
            format,
            allow_parent_escapes,
            trust_keys,
            budget,
            reader_version: _,
        } => {
            let filename = from.to_string_lossy().to_string();
            let trust = load_trust(&trust_keys)?;
            let module = parse_input(&from, false, allow_parent_escapes, &trust)?;
            let (diags, hard_error) = collect_diags(&module, &filename, budget.resolve()?);
            if hard_error {
                // LANG-G-005: `active patch` still fails closed on a hard
                // error (nothing to plan); the code and message are on
                // stderr via the same diagnostic shape.
                for d in &diags {
                    report(d, &filename);
                }
                std::process::exit(2);
            }
            // Planning with the material profile: a default that copies
            // an authored or environment secret yields no directive.
            let profile = material_profile(&module)?;
            let structured = active_core::convert::suggest_patches_structured_with_profile(
                &module, &diags, &profile,
            );
            match format {
                OutFormat::Text => {
                    for suggestion in &structured {
                        outln!("{}", suggestion.directive);
                    }
                }
                OutFormat::Json => {
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&structured)
                            .map_err(|e| anyhow::anyhow!("{e}"))?
                    );
                }
            }
        }
        Commands::Capability {
            require_major,
            check_doc,
            profile,
        } => {
            // The descriptor is embedded at build time and must parse:
            // a corrupt descriptor is a build bug, so fail closed
            // instead of printing an empty success.
            let descriptor: serde_json::Value = serde_json::from_str(CAPABILITY_JSON)
                .map_err(|e| anyhow::anyhow!("capability descriptor corrupt: {e}"))?;
            if let Some(want) = require_major {
                let version = descriptor
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let major: u64 = version
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .parse()
                    .unwrap_or(u64::MAX);
                if major != want {
                    anyhow::bail!(
                        "capability major mismatch: descriptor is {version}, agent requires {want}"
                    );
                }
            }
            let want_profile = profile.is_some();
            if let Some(name) = profile {
                match active_core::convert::sandbox_profile(&name) {
                    Some(p) => outln!(
                        "{}",
                        serde_json::json!({
                            "profile": p.name,
                            "budget": p.budget,
                            "tools": p.tools,
                        })
                    ),
                    None => anyhow::bail!(
                        "unknown sandbox profile: {name} (want strict|data|agent|trusted)"
                    ),
                }
            }
            if let Some(doc) = check_doc {
                return check_declared_against(&doc, &descriptor);
            }
            if want_profile {
                return Ok(());
            }
            outln!(
                "{}",
                serde_json::to_string_pretty(&descriptor)
                    .map_err(|e| anyhow::anyhow!("capability serialize failed: {e}"))?
            );
        }
        Commands::Compatibility { old, new, format } => {
            let old_module = parse_input(&old, false, false, &None)?;
            let new_module = parse_input(&new, false, false, &None)?;
            let mut findings = active_core::convert::compare_schemas(&old_module, &new_module)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            // Findings are value-free by contract. `compare_schemas`
            // redacts with the document selector; an env-resolved value
            // copied into an enum member or media type is material only
            // when the process environment is consulted, so sweep the
            // messages again with both documents' material profiles.
            let old_profile = material_profile(&old_module)?;
            let new_profile = material_profile(&new_module)?;
            for finding in &mut findings {
                if let Some(text) = old_profile.redact_text(&finding.message) {
                    finding.message = text;
                }
                if let Some(text) = new_profile.redact_text(&finding.message) {
                    finding.message = text;
                }
            }
            match format.as_str() {
                "json" => outln!(
                    "{}",
                    serde_json::to_string_pretty(&findings)
                        .map_err(|e| anyhow::anyhow!("compatibility serialize failed: {e}"))?
                ),
                "text" => {
                    if findings.is_empty() {
                        outln!("compatible: no schema changes");
                    }
                    for finding in &findings {
                        outln!(
                            "[{}] {} {}: {}",
                            finding.severity, finding.code, finding.path, finding.message
                        );
                    }
                }
                other => anyhow::bail!("unsupported format: {other}"),
            }
            if findings.iter().any(|finding| finding.is_breaking()) {
                anyhow::bail!("E040: breaking schema changes detected");
            }
        }
        Commands::Diff {
            old,
            new,
            format,
            profile,
            allow_parent_escapes,
            trust_keys,
            budget,
        } => {
            let trust = load_trust(&trust_keys)?;
            let outcome = build_semantic_diff(
                &old,
                &new,
                &profile,
                allow_parent_escapes,
                &trust,
                budget.resolve()?,
            )?;
            match format.as_str() {
                "json" => {
                    let document = serde_json::json!({"diff": outcome.document()});
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&document)
                            .map_err(|e| anyhow::anyhow!("diff serialize failed: {e}"))?
                    );
                }
                "text" => render_diff_text(&outcome),
                other => anyhow::bail!("unsupported format: {other}"),
            }
        }
        Commands::Plan {
            old,
            new,
            format,
            output,
            root,
            fail_on_breaking,
            profile,
            allow_parent_escapes,
            trust_keys,
            budget,
        } => {
            if !matches!(format.as_str(), "text" | "json") {
                anyhow::bail!("unsupported format: {format}");
            }
            let trust = load_trust(&trust_keys)?;
            let outcome = build_semantic_diff(
                &old,
                &new,
                &profile,
                allow_parent_escapes,
                &trust,
                budget.resolve()?,
            )?;
            let old_abs = std::fs::canonicalize(&old)
                .map_err(|e| anyhow::anyhow!("cannot resolve {}: {e}", old.display()))?;
            let new_abs = std::fs::canonicalize(&new)
                .map_err(|e| anyhow::anyhow!("cannot resolve {}: {e}", new.display()))?;
            let root_abs = match root {
                Some(root) => std::fs::canonicalize(&root).map_err(|e| {
                    anyhow::anyhow!("cannot resolve --root {}: {e}", root.display())
                })?,
                None => common_root(&old_abs, &new_abs),
            };
            if old_abs == new_abs {
                anyhow::bail!("plan refuses to replace a document with itself");
            }
            // Relative includes resolve against the file's directory; a
            // candidate from another directory would install different
            // semantics than the plan reviewed.
            if old_abs.parent() != new_abs.parent() {
                anyhow::bail!(
                    "plan requires both documents in the same directory; relative includes resolve at the baseline"
                );
            }
            let old_rel = confined_relative(&root_abs, &old_abs)?;
            let new_rel = confined_relative(&root_abs, &new_abs)?;
            if let Some(output) = output.as_ref() {
                let mut targets = vec![old_abs.clone(), new_abs.clone()];
                targets.extend(outcome.old_include_paths.iter().cloned());
                targets.extend(outcome.new_include_paths.iter().cloned());
                targets.push(old_abs.with_file_name("active-lock.toml"));
                targets.push(new_abs.with_file_name("active-lock.toml"));
                if let Some(trust) = trust_keys.as_ref() {
                    targets.push(trust.clone());
                }
                for target in &targets {
                    if same_target(output, target) {
                        anyhow::bail!("--output must not overwrite {}", display_path(target));
                    }
                }
            }
            let (key, _) = cache_signing_key()
                .map_err(|e| anyhow::anyhow!("plan requires the per-user key: {e}"))?;
            let mut breaking = outcome
                .schema
                .iter()
                .filter(|finding| finding.is_breaking())
                .count();
            if outcome.old_has_schema && !outcome.new_has_schema {
                breaking += 1;
            }
            let risk = plan_risk(&outcome);
            let mut steps = vec![
                format!("replace {old_rel} with {new_rel}"),
                format!("review {} value change(s)", outcome.values.len()),
                format!("accept {breaking} breaking schema finding(s)"),
                format!("review {} dependent key(s)", outcome.impact.len()),
            ];
            if outcome.old_has_schema && !outcome.new_has_schema {
                steps.push("the new document declares no schema".to_string());
            }
            let context = serde_json::json!({
                "profile": outcome.profile.clone(),
                "budget": budget_json(&outcome.budget),
                "allow_parent_escapes": outcome.allow_parent_escapes,
                "trusted": outcome.trusted,
            });
            let mut diff_document = outcome.document();
            diff_document["old"] = serde_json::json!(old_rel);
            diff_document["new"] = serde_json::json!(new_rel);
            let mut plan = serde_json::json!({
                "version": 1,
                "old": {"path": old_rel, "sha256": format!("sha256:{}", outcome.old_hash)},
                "new": {"path": new_rel, "sha256": format!("sha256:{}", outcome.new_hash)},
                "old_includes": outcome.old_includes.clone(),
                "new_includes": outcome.new_includes.clone(),
                "context": context,
                "risk": risk,
                "behaviour": outcome.behaviour,
                "steps": steps.clone(),
                "diff": diff_document,
            });
            let digest = document_mac(&plan, "plan_hash", &key, "active.plan.v1")?;
            plan["plan_hash"] = serde_json::json!(digest.clone());
            let document = serde_json::json!({"plan": plan});
            let rendered = serde_json::to_string_pretty(&document)
                .map_err(|e| anyhow::anyhow!("plan serialize failed: {e}"))?;
            if rendered.len() as u64 > 32 * 1024 * 1024 {
                anyhow::bail!("plan exceeds the 32 MiB limit");
            }
            if let Some(output) = output.as_ref() {
                atomic_write(output, rendered.as_bytes())?;
            }
            match format.as_str() {
                "json" => outln!("{rendered}"),
                "text" => {
                    outln!("plan: replace {old_rel} with {new_rel}");
                    outln!("risk: {risk}");
                    render_diff_text(&outcome);
                    outln!("steps:");
                    for (index, step) in steps.iter().enumerate() {
                        outln!("  {}. {step}", index + 1);
                    }
                    outln!("plan hash: {digest}");
                    match output.as_ref() {
                        Some(output) => outln!(
                            "apply: active apply {} --root {} --approve {digest}",
                            display_path(output),
                            display_path(&root_abs)
                        ),
                        None => outln!(
                            "apply: re-run with --output plan.json, then active apply plan.json --root <root> --approve {digest}"
                        ),
                    }
                }
                _ => unreachable!(),
            }
            if fail_on_breaking && risk == "breaking" {
                std::process::exit(1);
            }
        }
        Commands::Apply {
            plan,
            approve,
            root,
            receipt,
            operator,
            force,
            format,
            trust_keys,
        } => {
            // L-P41: a refused apply still produces an auditable receipt.
            // The receipt path is known before validation; the plan hash
            // and steps are recorded only after the MAC and approval
            // verified (untrusted plan text never lands in a receipt).
            let refusal_receipt = receipt
                .clone()
                .unwrap_or_else(|| plan.with_extension("receipt.json"));
            let mut refusal_plan_hash: Option<String> = None;
            let mut refusal_steps: Option<serde_json::Value> = None;
            // The key is needed for every refusal receipt, including a plan
            // that fails shape checks, so resolve it before the attempt.
            let (apply_key, _) = cache_signing_key()
                .map_err(|e| anyhow::anyhow!("apply refused [plan-hash]: {e}"))?;
            let refusal_key: Option<[u8; active_core::cache::KEY_BYTES]> = Some(apply_key);
            let applied_run = (|| -> anyhow::Result<()> {
            if !matches!(format.as_str(), "text" | "json") {
                anyhow::bail!("unsupported format: {format}");
            }
            const MAX_PLAN_BYTES: u64 = 32 * 1024 * 1024;
            let bytes = read_capped(&plan, MAX_PLAN_BYTES)
                .map_err(|e| anyhow::anyhow!("apply refused [io]: {e}"))?;
            let document: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                anyhow::anyhow!(
                    "apply refused [plan-shape]: {}: {e}",
                    display_path(&plan)
                )
            })?;
            require_exact_keys(&document, &["plan"], "document")?;
            let plan_value = &document["plan"];
            require_exact_keys(
                plan_value,
                &[
                    "version",
                    "old",
                    "new",
                    "old_includes",
                    "new_includes",
                    "context",
                    "risk",
                    "behaviour",
                    "steps",
                    "diff",
                    "plan_hash",
                ],
                "plan",
            )?;
            if plan_value["version"].as_u64() != Some(1) {
                anyhow::bail!("apply refused [plan-shape]: unsupported plan version");
            }
            let stored = plan_value["plan_hash"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("apply refused [plan-shape]: no plan_hash"))?;
            if !stored.starts_with("mac:") {
                anyhow::bail!("apply refused [plan-hash]: plan_hash is not a keyed MAC");
            }
            let key = apply_key;
            let computed = document_mac(plan_value, "plan_hash", &key, "active.plan.v1")?;
            if stored != computed {
                anyhow::bail!(
                    "apply refused [plan-hash]: the plan changed after it was approved"
                );
            }
            let approve = normalize_approve(&approve);
            if approve != computed {
                anyhow::bail!(
                    "apply refused [plan-hash]: approval hash does not match this plan"
                );
            }
            // The plan is now authenticated: a refusal may record its
            // hash and structural steps without copying untrusted text.
            refusal_plan_hash = Some(stored.to_string());
            refusal_steps = Some(plan_value["steps"].clone());
            let old_rel = relative_plan_path(
                plan_value["old"]["path"].as_str().ok_or_else(|| {
                    anyhow::anyhow!("apply refused [plan-shape]: no old.path")
                })?,
            )?;
            let new_rel = relative_plan_path(
                plan_value["new"]["path"].as_str().ok_or_else(|| {
                    anyhow::anyhow!("apply refused [plan-shape]: no new.path")
                })?,
            )?;
            let root = root.unwrap_or_else(|| {
                plan.parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            let root_abs = std::fs::canonicalize(&root).map_err(|e| {
                anyhow::anyhow!("apply refused [root]: {}: {e}", display_path(&root))
            })?;
            let old_path = confined_join(&root_abs, &old_rel)?;
            let new_path = confined_join(&root_abs, &new_rel)?;
            if old_path == new_path {
                anyhow::bail!(
                    "apply refused [plan-shape]: the plan replaces a document with itself"
                );
            }
            if old_path.parent() != new_path.parent() {
                anyhow::bail!(
                    "apply refused [root]: the plan moves a document across directories; relative includes would change"
                );
            }
            let context = &plan_value["context"];
            require_exact_keys(
                context,
                &["profile", "budget", "allow_parent_escapes", "trusted"],
                "context",
            )?;
            let profile = match context["profile"].as_str() {
                Some(profile) => Some(profile.to_string()),
                None if context["profile"].is_null() => None,
                None => anyhow::bail!("apply refused [plan-shape]: context.profile"),
            };
            let allow_parent_escapes = context["allow_parent_escapes"].as_bool().ok_or_else(
                || anyhow::anyhow!("apply refused [plan-shape]: context.allow_parent_escapes"),
            )?;
            let trusted = context["trusted"].as_bool().ok_or_else(|| {
                anyhow::anyhow!("apply refused [plan-shape]: context.trusted")
            })?;
            let budget = budget_from_json(&context["budget"])?;
            let trust = load_trust(&trust_keys)
                .map_err(|e| anyhow::anyhow!("apply refused [context]: {e}"))?;
            if trusted && trust.is_none() {
                anyhow::bail!(
                    "apply refused [context]: the plan was built with --trust-keys; pass it"
                );
            }
            if !trusted && trust.is_some() {
                anyhow::bail!(
                    "apply refused [context]: the plan was built without --trust-keys; drop the flag"
                );
            }
            let baseline_module = parse_input(&old_path, false, allow_parent_escapes, &trust)
                .map_err(|e| anyhow::anyhow!("apply refused [baseline]: {e}"))?;
            let mut baseline_engine = Engine::strict();
            set_profile_override(&mut baseline_engine, profile.clone());
            baseline_engine.budget = budget;
            if let Some(held) = HELD_CAPABILITIES.get() {
                baseline_engine.capabilities = *held;
            }
            match baseline_engine.evaluate_with_seeds(&baseline_module) {
                Ok((_, diagnostics, _)) => {
                    if had_failure(&diagnostics, false) {
                        anyhow::bail!(
                            "apply refused [baseline]: the baseline has errors or warnings"
                        );
                    }
                }
                Err(error) => {
                    report_eval_error(&error, &display_path(&old_path));
                    anyhow::bail!("apply refused [baseline]: evaluation failed");
                }
            }
            let outcome = build_semantic_diff(
                &old_path,
                &new_path,
                &profile,
                allow_parent_escapes,
                &trust,
                budget,
            )
            .map_err(|e| anyhow::anyhow!("apply refused [candidate]: {e}"))?;
            let expected_old = plan_value["old"]["sha256"].as_str().ok_or_else(|| {
                anyhow::anyhow!("apply refused [plan-shape]: no old.sha256")
            })?;
            let expected_new = plan_value["new"]["sha256"].as_str().ok_or_else(|| {
                anyhow::anyhow!("apply refused [plan-shape]: no new.sha256")
            })?;
            if format!("sha256:{}", outcome.old_hash) != expected_old
                || format!("sha256:{}", outcome.new_hash) != expected_new
            {
                anyhow::bail!(
                    "apply refused [drift]: a document changed since the plan was approved"
                );
            }
            let planned_old_includes = string_array(&plan_value["old_includes"], "old_includes")?;
            let planned_new_includes = string_array(&plan_value["new_includes"], "new_includes")?;
            if outcome.old_includes != planned_old_includes
                || outcome.new_includes != planned_new_includes
            {
                anyhow::bail!(
                    "apply refused [drift]: the include graph changed since the plan was approved"
                );
            }
            if active_core::envelope::canonical_json(&narrative(&outcome.document()))
                != active_core::envelope::canonical_json(&narrative(&plan_value["diff"]))
            {
                anyhow::bail!(
                    "apply refused [drift]: the plan's diff does not match the files"
                );
            }
            let risk = plan_risk(&outcome);
            if plan_value["risk"].as_str() != Some(risk)
                || plan_value["behaviour"].as_str() != Some(outcome.behaviour)
            {
                anyhow::bail!(
                    "apply refused [drift]: the plan's risk or behaviour does not match"
                );
            }
            let receipt_path = refusal_receipt.clone();
            let mut targets = vec![old_path.clone(), new_path.clone(), plan.clone()];
            targets.extend(outcome.old_include_paths.iter().cloned());
            targets.extend(outcome.new_include_paths.iter().cloned());
            targets.push(old_path.with_file_name("active-lock.toml"));
            targets.push(new_path.with_file_name("active-lock.toml"));
            if let Some(trust) = trust_keys.as_ref() {
                targets.push(trust.clone());
            }
            for target in &targets {
                if same_target(&receipt_path, target) {
                    anyhow::bail!(
                        "apply refused [receipt]: the receipt would overwrite {}",
                        display_path(target)
                    );
                }
            }
            if receipt_path.exists() {
                if !force {
                    anyhow::bail!(
                        "apply refused [receipt]: {} exists; pass --force",
                        display_path(&receipt_path)
                    );
                }
                if !looks_like_receipt(&receipt_path) {
                    anyhow::bail!(
                        "apply refused [receipt]: --force only replaces an apply receipt, and {} is not one",
                        display_path(&receipt_path)
                    );
                }
            }
            let mut applied = serde_json::json!({
                "version": 1,
                "applied": true,
                "plan_hash": stored,
                "root": display_path(&root_abs),
                "old": {"path": display_path(&old_path), "sha256": expected_old},
                "new": {"path": display_path(&new_path), "sha256": expected_new},
                // L-P41: the applied set (the plan's structural steps, as
                // approved). The receipt_hash below covers it.
                "steps": plan_value["steps"].clone(),
            });
            if let Some(operator) = operator.as_deref() {
                applied["operator"] = serde_json::json!(operator);
            }
            let receipt_hash =
                document_mac(&applied, "receipt_hash", &key, "active.plan-receipt.v1")?;
            applied["receipt_hash"] = serde_json::json!(receipt_hash);
            let receipt_document = serde_json::json!({"apply": applied});
            let rendered = serde_json::to_string_pretty(&receipt_document)
                .map_err(|e| anyhow::anyhow!("receipt serialize failed: {e}"))?;
            let mut receipt_tmp = prepare_write(&receipt_path, rendered.as_bytes())
                .map_err(|e| anyhow::anyhow!("apply refused [receipt]: {e}"))?;
            let current = read_capped(&old_path, MAX_DIFF_INPUT_BYTES)
                .map_err(|e| anyhow::anyhow!("apply refused [baseline]: {e}"))?;
            if format!(
                "sha256:{}",
                active_core::provenance::sha256_hex(&current)
            ) != expected_old
            {
                anyhow::bail!(
                    "apply refused [drift]: the baseline changed before it could be replaced"
                );
            }
            let candidate = read_capped(&new_path, MAX_DIFF_INPUT_BYTES)
                .map_err(|e| anyhow::anyhow!("apply refused [candidate]: {e}"))?;
            if format!(
                "sha256:{}",
                active_core::provenance::sha256_hex(&candidate)
            ) != expected_new
            {
                anyhow::bail!(
                    "apply refused [drift]: the candidate changed before it could be installed"
                );
            }
            atomic_write(&old_path, &candidate)
                .map_err(|e| anyhow::anyhow!("apply refused [baseline]: {e}"))?;
            if let Err(error) = publish(&mut receipt_tmp, &receipt_path) {
                outln!(
                    "apply: baseline {} was replaced, but the receipt could not be published: {error}",
                    display_path(&old_path)
                );
                std::process::exit(1);
            }
            match format.as_str() {
                "json" => outln!("{rendered}"),
                "text" => {
                    outln!("applied: {}", display_path(&old_path));
                    outln!(
                        "receipt: {} ({receipt_hash})",
                        display_path(&receipt_path)
                    );
                }
                _ => unreachable!(),
            }
            Ok(())
            })();
            if let Err(error) = applied_run {
                if let Some(key) = refusal_key.as_ref() {
                    let class = apply_refusal_class(&error);
                    if let Err(receipt_error) = write_apply_refusal_receipt(
                        &refusal_receipt,
                        force,
                        class,
                        refusal_plan_hash.as_deref(),
                        refusal_steps.as_ref(),
                        key,
                    ) {
                        eprintln!(
                            "warning: could not write the refusal receipt: {receipt_error}"
                        );
                    }
                }
                return Err(error);
            }
        }
        Commands::Repair {
            from,
            goal,
            preserve,
            max_steps,
            format,
            output,
            receipt,
            apply_step,
            cherry_pick,
            browser,
            filter_code,
            filter_severity,
            filter_path,
            allow_parent_escapes,
            trust_keys,
            profile,
            budget,
            reader_version,
        } => {
            use active_core::diag::RepairGoal;
            if max_steps > 64 {
                anyhow::bail!(
                    "--max-steps capped at 64 (bounded loop; larger plans split across runs)"
                );
            }
            // L-P41: a commit must never write two artifacts to one path.
            // In-place repair (`--output` == input) stays allowed and is
            // drift-checked immediately before the publish.
            if let Some(receipt_path) = receipt.as_ref() {
                if same_target(receipt_path, &from) {
                    anyhow::bail!("--receipt must not overwrite the input document");
                }
                if let Some(output_path) = output.as_ref() {
                    if same_target(receipt_path, output_path) {
                        anyhow::bail!("--output and --receipt must be different files");
                    }
                }
            }
            let goal_parsed = match goal.as_str() {
                "validate" => RepairGoal::Validate,
                "minimize-diff" => RepairGoal::MinimizeDiff,
                "preserve-key" => {
                    if preserve.is_empty() {
                        anyhow::bail!("preserve-key goal needs at least one --preserve <path>");
                    }
                    RepairGoal::PreserveKey(preserve.clone())
                }
                other => anyhow::bail!(
                    "unknown repair goal: {other} (want validate|preserve-key|minimize-diff)"
                ),
            };
            let source = read_capped(&from, parse_input_cap())
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", from.display()))?;
            let source = String::from_utf8(source)
                .map_err(|_| anyhow::anyhow!("{} is not UTF-8", from.display()))?;
            let trust = load_trust(&trust_keys)?;
            if trust.is_some() {
                // Gate the original file through trust verification
                // before planning: untrusted includes fail here, the
                // same as every other tool path.
                parse_input_unpinned(&from, false, allow_parent_escapes, &trust, None)?;
            }
            let mut eng = engine(false, &profile, budget.resolve()?, reader_version.as_deref());
            eng.materialise_blobs = false;
            if browser {
                if apply_step.is_some() || cherry_pick.is_some() || output.is_some() {
                    anyhow::bail!(
                        "--browser emits the JSON model and cannot be combined with --apply-step, --cherry-pick, or --output"
                    );
                }
                if receipt.is_some() {
                    anyhow::bail!("--browser emits the JSON model and cannot be combined with --receipt");
                }
                if format != "text" && format != "json" {
                    anyhow::bail!("--browser always emits JSON (--format json|text)");
                }
                let mut model = active_core::convert::repair::browser_model_with(
                    &source,
                    goal_parsed.clone(),
                    &preserve,
                    max_steps,
                    &eng,
                    Some(&from),
                    allow_parent_escapes,
                );
                // Browser filters select the diagnostics shown. The plan
                // stays whole: filtering steps would change what
                // `--apply-step` means, and the browser must never
                // disagree with the shipped plan.
                for severity in &filter_severity {
                    let known = ["error", "warning", "info", "hint"];
                    if !known.contains(&severity.as_str()) {
                        anyhow::bail!(
                            "unknown --filter-severity `{severity}` (want error|warning|info|hint)"
                        );
                    }
                }
                if !filter_code.is_empty() || !filter_severity.is_empty() || !filter_path.is_empty()
                {
                    if let Some(items) = model["diagnostics"].as_array_mut() {
                        items.retain(|item| {
                            let code = item["code"].as_str().unwrap_or_default();
                            let severity = item["severity"].as_str().unwrap_or_default();
                            let path = item["path"].as_str().unwrap_or_default();
                            // A path filter selects that path and its
                            // subtree, never a sibling whose name merely
                            // starts with the same text.
                            let path_ok = filter_path.is_empty()
                                || filter_path.iter().any(|p| path_matches(path, p));
                            (filter_code.is_empty() || filter_code.iter().any(|c| c == code))
                                && (filter_severity.is_empty()
                                    || filter_severity.iter().any(|s| s == severity))
                                && path_ok
                        });
                    }
                }
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&model)
                        .map_err(|e| anyhow::anyhow!("browser serialize failed: {e}"))?
                );
                return Ok(());
            }
            let outcome = active_core::convert::repair::repair_with_engine_and_options(
                &source,
                goal_parsed,
                &preserve,
                max_steps,
                &eng,
                Some(&from),
                allow_parent_escapes,
            );
            // Partial application (REPAIR-UI.003): an explicit subset
            // applies only safe steps inside the index bound and/or
            // matching the path prefix, in plan order. Indexes (not
            // directive text) identify the set, so two identical
            // directives never conflate their status or proof.
            let partial = apply_step.is_some() || cherry_pick.is_some();
            let (target_source, applied_indexes) = if partial {
                active_core::convert::repair::apply_selected_with_indexes(
                    &source,
                    &outcome.steps,
                    apply_step,
                    cherry_pick.as_deref(),
                )
            } else {
                let indexes = outcome
                    .steps
                    .iter()
                    .enumerate()
                    .filter(|(_, step)| {
                        matches!(
                            step.status,
                            active_core::convert::repair::StepStatus::Applied
                        )
                    })
                    .map(|(index, _)| index)
                    .collect();
                (outcome.repaired_source.clone(), indexes)
            };
            // L-P41: validate the composed source before ANY write, for the
            // full plan and the selected subset alike. `parsed` separates a
            // parse failure (never publish) from remaining warnings (a
            // partial commit may proceed, and says so).
            let (verified_clean, verified_codes, verified_parsed) =
                source_verdict(&eng, &target_source, &from, allow_parent_escapes);
            let mut display = outcome.clone();
            display.clean = verified_clean;
            display.final_codes = verified_codes;
            if partial {
                let selected: std::collections::HashSet<usize> =
                    applied_indexes.iter().copied().collect();
                display.repaired_source = target_source.clone();
                for (index, step) in display.steps.iter_mut().enumerate() {
                    if matches!(
                        step.status,
                        active_core::convert::repair::StepStatus::Applied
                    ) && !selected.contains(&index)
                    {
                        step.status = active_core::convert::repair::StepStatus::Skipped {
                            reason: "not selected by --apply-step/--cherry-pick".to_string(),
                        };
                        // A skipped step carries no proof: its check
                        // describes a document this run did not write.
                        step.proof = None;
                    }
                }
                // The full plan's terminal state describes a trajectory the
                // subset did not run: a subset cannot be "stuck" (no loop
                // ran) and its findings belong to the full plan.
                display.stuck = false;
                display.unrepairable = false;
                display.findings.clear();
            }
            // L-P41/F4: the printed plan must not echo authored secret
            // literals (the source is written only by --output). Redact the
            // displayed source and directive text with the document's
            // material profile; the receipt and the output use the
            // unmodified source.
            let mut shown = display.clone();
            {
                let mut options = ParseOptions::strict();
                options.enable_includes = true;
                options.allow_parent_escapes = allow_parent_escapes;
                let name = from.to_string_lossy();
                let (module, _) = active_core::parse_text_recovering_with_file(
                    &source, &name, options, &from,
                );
                let material = active_core::secret::SecretProfile::with_context(
                    &module,
                    profile.as_deref(),
                    Some(&eng.env),
                    None,
                );
                if let Some(text) = material.redact_text(&shown.repaired_source) {
                    shown.repaired_source = text;
                }
                for step in &mut shown.steps {
                    if let Some(text) = material.redact_text(&step.directive) {
                        step.directive = text;
                    }
                }
            }
            match format.as_str() {
                "json" => outln!(
                    "{}",
                    serde_json::to_string_pretty(&shown)
                        .map_err(|e| anyhow::anyhow!("repair serialize failed: {e}"))?
                ),
                "text" => {
                    if shown.clean {
                        outln!("repair: clean");
                    }
                    for step in &shown.steps {
                        match &step.status {
                            active_core::convert::repair::StepStatus::Applied => {
                                outln!("applied {} {}", step.kind, step.directive);
                                // L-P53: the mechanical proof the loop
                                // checked by re-evaluation. Codes and
                                // paths only, never values.
                                if let Some(proof) = &step.proof {
                                    if proof.verified {
                                        outln!(
                                            "  proof: verified (removed {}; no new diagnostics; {} values checked)",
                                            if proof.removes.is_empty() {
                                                "none".to_string()
                                            } else {
                                                proof.removes.join(", ")
                                            },
                                            proof.checked_paths
                                        );
                                    } else {
                                        outln!(
                                            "  proof: unverified ({})",
                                            proof.reason.as_deref().unwrap_or("no reason recorded")
                                        );
                                    }
                                }
                            }
                            active_core::convert::repair::StepStatus::Skipped { reason } => {
                                outln!("skipped {} {} ({reason})", step.kind, step.directive)
                            }
                        }
                    }
                    for finding in &shown.findings {
                        report(finding, &from.to_string_lossy());
                    }
                    if !shown.clean {
                        outln!("repair: not clean ({})", shown.final_codes.join(", "));
                    }
                    if partial {
                        outln!("selected: {} directives", applied_indexes.len());
                        for index in &applied_indexes {
                            outln!("apply {}", shown.steps[*index].directive);
                        }
                    }
                }
                other => anyhow::bail!("unsupported format: {other}"),
            }
            let mut committed = false;
            if let Some(path) = output {
                // L-P41: a commit validates the whole set first (the plan
                // loop and `source_verdict` already did), then publishes
                // the composed source atomically. A refusal or crash leaves
                // the destination byte-identical and no temp behind.
                let should_write = if partial {
                    // A partial commit is allowed with warnings, never with
                    // an unparseable source.
                    verified_parsed && !applied_indexes.is_empty()
                } else {
                    verified_clean
                };
                if should_write {
                    // An in-place repair must not clobber a concurrent edit
                    // between the initial read and the publish.
                    if same_target(&path, &from) {
                        verify_unchanged(&path, source.as_bytes())?;
                    }
                    atomic_write(&path, target_source.as_bytes())
                        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?;
                    committed = true;
                    if partial && !display.clean {
                        eprintln!(
                            "warning: wrote a partial repair to {} (plan is not clean yet)",
                            path.display()
                        );
                    }
                } else if !verified_parsed {
                    eprintln!(
                        "warning: not writing {}: the repaired source does not parse",
                        path.display()
                    );
                } else if partial {
                    eprintln!(
                        "warning: not writing {}: no steps were selected",
                        path.display()
                    );
                } else {
                    eprintln!(
                        "warning: not writing {}: repair did not reach clean",
                        path.display()
                    );
                }
            }
            if let Some(path) = receipt {
                write_repair_receipt(
                    &path,
                    &eng,
                    profile.as_deref(),
                    budget_profile_label(None, budget.budget_profile),
                    &display,
                    &applied_indexes,
                    &source,
                    &target_source,
                    &from,
                    allow_parent_escapes,
                    committed,
                    display.clean,
                )?;
            }
            if partial {
                if applied_indexes.is_empty() || !verified_parsed {
                    std::process::exit(1);
                }
            } else if !verified_clean {
                std::process::exit(1);
            }
        }
        Commands::Doc {
            from,
            to,
            title,
            resilient,
            allow_parent_escapes,
            trust_keys,
            budget,
            reader_version,
        } => {
            let filename = from.to_string_lossy().to_string();
            let title = title.unwrap_or_else(|| {
                from.file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Configuration".to_string())
            });
            let trust = load_trust(&trust_keys)?;
            let module = parse_input(&from, resilient, allow_parent_escapes, &trust)?;
            let engine = engine(resilient, &None, budget.resolve()?, reader_version.as_deref());
            let (value, diags, seeds) = engine
                .evaluate_with_seeds(&module)
                .map_err(|e| anyhow::anyhow!("evaluation failed: {e}"))?;
            for d in &diags {
                report(d, &filename);
            }
            let profile = complete_profile(active_core::secret::SecretProfile::for_engine(
                &module, &engine, &seeds,
            ))?;
            let items = collect_items_with_profile(
                &module,
                active_core::convert::redact_value(&profile, &value).as_value(),
                &profile,
            );
            match to.as_str() {
                "markdown" | "md" => outln!("{}", doc_to_markdown(&title, &items)),
                "html" => outln!("{}", doc_to_html(&title, &items)),
                "man" => outln!("{}", doc_to_man(&title, &items)),
                other => anyhow::bail!("unsupported target: {}", other),
            }
        }
        Commands::Lock {
            file,
            output,
            store,
            resilient,
            allow_parent_escapes,
            trust_keys,
            profile,
            budget,
            reader_version,
        } => {
            let name = file.to_string_lossy().to_string();
            let trust = load_trust(&trust_keys)?;
            let module = parse_input_unpinned(&file, resilient, allow_parent_escapes, &trust, store)?;
            let engine = engine(resilient, &profile, budget.resolve()?, reader_version.as_deref());
            let (value, diags, seeds) = engine
                .evaluate_with_seeds(&module)
                .inspect_err(|e| report_eval_error(e, &name))?;
            for d in &diags {
                report(d, &name);
            }
            // The effective profile, when one is active: selection
            // changes values, so it joins the provenance (override
            // wins, else the document's own valid selector).
            let effective = profile.clone().or_else(|| {
                // Read the document's own literal selector BEFORE
                // patches: a patch must not be able to rename the
                // provenance profile.
                active_core::secret::active_profile_name(&module)
                    .filter(|name| module.profiles.contains_key(name))
            });
            // LANG-I-001: a re-lock reuses the salts stored in the
            // existing lockfile, so an unchanged document renders the same
            // bytes. stdout output has no prior file and gets a fresh salt.
            let previous_salts = output
                .as_ref()
                .and_then(|path| std::fs::read_to_string(path).ok())
                .map(|text| active_core::provenance::env_salts_from_lock(&text));
            let provenance = active_core::provenance::collect_provenance_with_salts(
                &module,
                &engine.env,
                Some(file.as_path()),
                effective.as_deref(),
                Some(&seeds),
                previous_salts.as_ref(),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let secret_profile = complete_profile(
                active_core::secret::SecretProfile::for_engine(&module, &engine, &seeds),
            )?;
            // Canonical lock identity: same materialise → redact → strip
            // policy as the audit, so both hash the same document.
            let canonical = if module_has_blobs(&module) && !engine.materialise_blobs {
                let mut canonical_engine = engine.clone();
                canonical_engine.materialise_blobs = true;
                canonical_engine.taint_probe = true;
                canonical_engine.budget =
                    active_core::eval::canonical_budget(&canonical_engine.budget);
                let (canonical_value, _, canonical_seeds) = canonical_engine
                    .evaluate_with_seeds(&module)
                    .map_err(|e| anyhow::anyhow!("lock evaluation failed: {e}"))?;
                let canonical_profile = complete_profile(
                        active_core::secret::SecretProfile::for_engine(
                            &module,
                            &canonical_engine,
                            &canonical_seeds,
                        ),
                    )?;
                active_core::convert::redact_value(&canonical_profile, &canonical_value)
            } else {
                active_core::convert::redact_value(&secret_profile, &value)
            };
            let mut manifest = active_core::provenance::LockManifest::new(
                format!(
                    "active-cli {} / active-core {}",
                    env!("CARGO_PKG_VERSION"),
                    active_core::VERSION
                ),
                &strip_blob_payloads(canonical.as_value()),
                provenance,
            );
            // A lock written to a file records its inputs relative to
            // that file, so verification resolves them from the lock's
            // own directory (L-P03).
            if let Some(path) = output.as_ref() {
                let base = match path.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
                    _ => std::path::PathBuf::from("."),
                };
                manifest.rebase_paths(&base);
            }
            let rendered = manifest.render();
            match output {
                Some(path) => std::fs::write(&path, &rendered)
                    .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?,
                None => out!("{rendered}"),
            }
            if had_failure(&diags, resilient) {
                std::process::exit(1);
            }
        }
        Commands::Publish {
            file,
            registry,
            key,
            kid,
            name,
            time,
            trust_keys,
            resilient,
            allow_parent_escapes,
            store,
            profile,
            reader_version,
            budget,
            json,
        } => {
            let label = file.to_string_lossy().to_string();
            let trust = load_trust(&trust_keys)?;
            let module = parse_input_unpinned(
                &file,
                resilient,
                allow_parent_escapes,
                &trust,
                store,
            )?;
            let engine = engine(
                resilient,
                &profile,
                budget.resolve()?,
                reader_version.as_deref(),
            );
            let (value, diags, seeds) = engine
                .evaluate_with_seeds(&module)
                .inspect_err(|e| report_eval_error(e, &label))?;
            for diagnostic in &diags {
                report(diagnostic, &label);
            }
            if had_failure(&diags, resilient) {
                std::process::exit(1);
            }
            let payload = active_core::registry::canonical_payload(
                &module, &engine, &value, &seeds,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let secret = active_core::registry::load_secret_key(&key)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if !active_core::sign::valid_kid(&kid) {
                anyhow::bail!("invalid key id for publication");
            }
            let logical = name.or_else(|| {
                file.file_stem()
                    .map(|stem| stem.to_string_lossy().to_string())
            });
            // A bounds violation must refuse before any registry write.
            if let Some(name) = logical.as_deref() {
                active_core::registry::validate_name(name)
                    .unwrap_or_else(|e| registry_refuse(&e));
            }
            let registry_root = active_core::registry::Registry::open(&registry, true)
                .unwrap_or_else(|e| registry_refuse(&e));
            registry_root
                .put(&payload.address, &payload.bytes)
                .unwrap_or_else(|e| registry_refuse(&e));
            let published_at = time.unwrap_or_else(unix_now);
            let signer = active_core::registry::Signer {
                key: &secret,
                kid: kid.clone(),
            };
            let entry = registry_root
                .append(
                    active_core::registry::Draft {
                        address: &payload.address,
                        name: logical.as_deref(),
                        time: published_at,
                    },
                    &signer,
                )
                .unwrap_or_else(|e| registry_refuse(&e));
            if json {
                outln!(
                    "{}",
                    serde_json::json!({
                        "address": payload.address.as_str(),
                        "seq": entry.seq,
                        "hash": entry.hash,
                        "name": entry.name,
                        "publisher": entry.publisher,
                        "time": entry.time,
                    })
                );
            } else {
                outln!("{} (log entry {})", payload.address, entry.seq);
            }
        }
        Commands::Fetch {
            address,
            registry,
            out,
            policy,
            no_policy,
            trust_keys,
            time,
            expect_head,
            json,
        } => {
            let address = active_core::registry::Address::parse(&address)
                .unwrap_or_else(|e| registry_refuse(&e));
            let registry_root = active_core::registry::Registry::open(&registry, false)
                .unwrap_or_else(|e| registry_refuse(&e));
            let bytes = registry_root
                .get(&address)
                .unwrap_or_else(|e| registry_refuse(&e));
            let digest = active_core::provenance::sha256_hex(&bytes);
            if digest != address.hex() {
                registry_refuse(&format!(
                    "the fetched bytes do not hash to {address}; refusing"
                ));
            }
            let value: serde_json::Value = serde_json::from_slice(&bytes)
                .unwrap_or_else(|e| registry_refuse(&format!("stored payload is not JSON: {e}")));
            if active_core::envelope::canonical_json(&value).as_bytes() != bytes.as_slice() {
                registry_refuse("the fetched bytes are not in canonical form");
            }
            let entries = registry_root
                .entries()
                .unwrap_or_else(|e| registry_refuse(&e));
            if let Some(head) = expect_head.as_deref() {
                active_core::registry::verify_head(&entries, head)
                    .unwrap_or_else(|e| registry_refuse(&e));
            }
            let entry =
                active_core::registry::Registry::latest_for_address(&entries, address.as_str())
                    .unwrap_or_else(|| {
                        registry_refuse(&format!("{address} is not included in the log"))
                    });
            let trusted = load_trust(&trust_keys)?;
            if let Some(trusted) = &trusted {
                active_core::registry::verify_entry_signature(entry, trusted)
                    .unwrap_or_else(|failure| registry_refuse(&failure.message));
            }
            // Q4: the consumer's policy file is default-on. `--policy`
            // overrides the discovered file; `--no-policy` disables it for
            // this invocation.
            let policy_path = if no_policy {
                None
            } else {
                match policy.as_ref() {
                    Some(path) => Some(path.clone()),
                    None => {
                        let default = std::path::PathBuf::from("registry-policy.active");
                        // A present but unusable path is a refusal, never an
                        // absent policy: only a real (or symlinked real) file
                        // applies, and a dangling link fails closed.
                        match std::fs::symlink_metadata(&default) {
                            Ok(metadata) => {
                                let resolved = if metadata.file_type().is_symlink() {
                                    std::fs::metadata(&default)
                                } else {
                                    Ok(metadata)
                                };
                                match resolved {
                                    Ok(metadata) if metadata.is_file() => Some(default),
                                    Ok(_) => registry_refuse(
                                        "registry-policy.active exists but is not a regular file",
                                    ),
                                    Err(error) => registry_refuse(&format!(
                                        "registry-policy.active symlink is unusable: {error}"
                                    )),
                                }
                            }
                            Err(error)
                                if error.kind() == std::io::ErrorKind::NotFound =>
                            {
                                None
                            }
                            Err(error) => registry_refuse(&format!(
                                "cannot inspect registry-policy.active: {error}"
                            )),
                        }
                    }
                }
            };
            let consumer_policy = match policy_path.as_ref() {
                None => None,
                Some(path) => {
                    let module = parse_input_unpinned(path, false, false, &None, None)
                        .unwrap_or_else(|e| {
                            registry_refuse(&format!("policy document: {e}"))
                        });
                    let engine = engine(
                        false,
                        &None,
                        active_core::eval::Budget::default(),
                        None,
                    );
                    let (value, diags) = engine
                        .evaluate(&module)
                        .unwrap_or_else(|e| {
                            registry_refuse(&format!("policy document: {e}"))
                        });
                    if had_failure(&diags, false) {
                        let codes: Vec<&str> =
                            diags.iter().map(|d| d.code.as_str()).collect();
                        registry_refuse(&format!(
                            "policy document has diagnostics: {}",
                            codes.join(", ")
                        ));
                    }
                    Some(
                        active_core::registry::Policy::from_value(&value)
                            .unwrap_or_else(|e| registry_refuse(&e)),
                    )
                }
            };
            if let Some(policy) = &consumer_policy {
                if policy.require_signature && trusted.is_none() {
                    registry_refuse(
                        "the consumer policy requires a publisher signature; pass --trust-keys",
                    );
                }
                // A supersession rule without an anchored head can be
                // defeated by truncating the log, so require the pin: the
                // consumer records a head from `log verify --json` and
                // passes it on every policy fetch.
                if policy.max_superseded_days.is_some() && expect_head.is_none() {
                    registry_refuse(
                        "a supersession policy requires --expect-head; record one with \
                         `active log verify --json`",
                    );
                }
                let now = time.unwrap_or_else(unix_now);
                policy
                    .check(&entries, address.as_str(), now)
                    .unwrap_or_else(|e| registry_refuse(&e));
            }
            if let Some(path) = out.as_ref() {
                active_core::registry::write_atomic_file(path, &bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
            } else if !json {
                use std::io::Write;
                std::io::stdout()
                    .write_all(&bytes)
                    .map_err(|e| anyhow::anyhow!("cannot write the payload: {e}"))?;
            }
            if json {
                outln!(
                    "{}",
                    serde_json::json!({
                        "address": address.as_str(),
                        "seq": entry.seq,
                        "hash": entry.hash,
                        "name": entry.name,
                        "publisher": entry.publisher,
                        "time": entry.time,
                        "bytes": bytes.len(),
                        "out": out.as_ref().map(|path| path.display().to_string()),
                    })
                );
            }
        }
        Commands::Log {
            action: LogAction::Verify {
                registry,
                trust_keys,
                expect_head,
                json,
            },
        } => {
            let registry_root = active_core::registry::Registry::open(&registry, false)
                .unwrap_or_else(|e| registry_refuse(&e));
            let entries = registry_root
                .entries()
                .unwrap_or_else(|e| registry_refuse(&e));
            if let Some(head) = expect_head.as_deref() {
                active_core::registry::verify_head(&entries, head)
                    .unwrap_or_else(|e| registry_refuse(&e));
            }
            let trusted = load_trust(&trust_keys)?;
            if let Some(trusted) = &trusted {
                for entry in &entries {
                    active_core::registry::verify_entry_signature(entry, trusted)
                        .unwrap_or_else(|failure| registry_refuse(&failure.message));
                }
            }
            let head = entries
                .last()
                .map(|entry| entry.hash.clone())
                .unwrap_or_else(|| active_core::registry::GENESIS.to_string());
            if json {
                outln!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "entries": entries.len(),
                        "head": head,
                        "signatures_checked": trusted.is_some(),
                    })
                );
            } else {
                outln!(
                    "log ok: {} entries, head {}{}",
                    entries.len(),
                    head,
                    if trusted.is_some() {
                        ", signatures verified"
                    } else {
                        ""
                    }
                );
            }
        }
        Commands::Test {
            paths,
            conformance,
            strict,
            env,
        } => {
            let mut values = std::collections::HashMap::new();
            for item in env {
                let (key, value) = item.split_once('=').ok_or_else(|| {
                    anyhow::anyhow!("--env expects KEY=VALUE, got `{item}`")
                })?;
                values.insert(key.to_string(), value.to_string());
            }
            let report = test_runner::run(&paths, conformance.as_deref(), strict, &values)?;
            for note in &report.notes {
                outln!("{note}");
            }
            for failure in &report.failures {
                eprintln!("FAIL: {failure}");
            }
            let file_failures = report.failures.len().saturating_sub(report.case_failures);
            outln!(
                "test: {} file(s), {} failure(s); {} conformance case(s), {} failure(s)",
                report.files,
                file_failures,
                report.cases,
                report.case_failures
            );
            if !report.failures.is_empty() {
                std::process::exit(1);
            }
        }
        Commands::Propose {
            request,
            candidate,
            generator,
            rounds,
            output,
            format,
            receipt,
            strict,
            env,
            sandbox,
            profile,
            reader_version,
            allow_parent_escapes,
            trust_keys,
            lockfile,
            force,
            budget,
        } => {
            // L-P62: any generator is acceptable because the verifier is
            // the gate. The first generator is the caller (a candidate or
            // a command); later rounds use the shipped repair plan.
            use active_core::diag::RepairGoal;
            if !(1..=5).contains(&rounds) {
                anyhow::bail!("--rounds must be between 1 and 5 (got {rounds})");
            }
            const MAX_CANDIDATE_BYTES: usize = 8 << 20;
            let request_text = match request.strip_prefix('@') {
                Some(path) => {
                    let mut text = String::new();
                    use std::io::Read;
                    std::fs::File::open(path)
                        .map_err(|e| anyhow::anyhow!("cannot read request {path}: {e}"))?
                        .take(MAX_CANDIDATE_BYTES as u64 + 1)
                        .read_to_string(&mut text)
                        .map_err(|e| anyhow::anyhow!("cannot read request {path}: {e}"))?;
                    if text.len() > MAX_CANDIDATE_BYTES {
                        anyhow::bail!("request {path} exceeds {MAX_CANDIDATE_BYTES} bytes");
                    }
                    text
                }
                None => request,
            };
            let mut values = std::collections::HashMap::new();
            for item in env {
                let (key, value) = item.split_once('=').ok_or_else(|| {
                    anyhow::anyhow!("--env expects KEY=VALUE, got `{item}`")
                })?;
                values.insert(key.to_string(), value.to_string());
            }
            let eng = engine(false, &profile, budget.resolve()?, reader_version.as_deref())
                .with_env(values);
            // Verify a temporary copy in the candidate's own directory when
            // there is one, so include resolution and lint discovery see
            // the candidate's project policy; a pasted candidate uses the
            // output's directory, else the current directory.
            let base_dir = candidate
                .as_ref()
                .filter(|path| path.as_os_str() != "-")
                .and_then(|path| parent_dir(path))
                .or_else(|| {
                    output
                        .as_ref()
                        .and_then(|path| parent_dir(path))
                })
                .unwrap_or_else(|| {
                    std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir())
                });
            // Keep the candidate's real path (the lock and trust checks
            // anchor on it); the text below consumes the option.
            let candidate_path = candidate
                .as_ref()
                .filter(|path| path.as_os_str() != "-")
                .cloned();
            let mut current = match (candidate, generator) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("--candidate and --generator are exclusive")
                }
                (None, None) => anyhow::bail!(
                    "propose needs --candidate <path|-> or --generator <command>"
                ),
                (Some(path), None) => {
                    let text = if path.as_os_str() == "-" {
                        let mut buf = String::new();
                        use std::io::Read;
                        std::io::stdin()
                            .take(MAX_CANDIDATE_BYTES as u64 + 1)
                            .read_to_string(&mut buf)
                            .map_err(|e| anyhow::anyhow!("cannot read stdin: {e}"))?;
                        buf
                    } else {
                        use std::io::Read;
                        let mut buf = String::new();
                        std::fs::File::open(&path)
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "cannot read candidate {}: {e}",
                                    path.display()
                                )
                            })?
                            .take(MAX_CANDIDATE_BYTES as u64 + 1)
                            .read_to_string(&mut buf)
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "cannot read candidate {}: {e}",
                                    path.display()
                                )
                            })?;
                        buf
                    };
                    text
                }
                (None, Some(command)) => run_generator(&command, &request_text)?,
            };
            if current.len() > MAX_CANDIDATE_BYTES {
                anyhow::bail!("candidate exceeds {MAX_CANDIDATE_BYTES} bytes");
            }
            let capability = budget_profile_label(sandbox.as_deref(), budget.budget_profile);
            // A hidden, exclusively-created directory holds the candidate
            // copy: `active test` walks skip hidden directories (so a
            // concurrent run cannot see it), the file is created
            // exclusively (no pre-existing path or symlink is followed),
            // and the guard removes it on every exit path, including an
            // early error.
            let temp = TempCandidate::create(&base_dir)?;
            let tmp = temp.path().to_path_buf();
            temp.write(&current)?;
            let trust = load_trust(&trust_keys)?;
            let lock = match (&lockfile, trust.is_some()) {
                (Some(path), _) => {
                    let Some(root) = candidate_path.as_deref() else {
                        anyhow::bail!(
                            "--lockfile needs --candidate <path>: a lockfile pins the root document"
                        );
                    };
                    Some(explicit_include_lock(path, root, root.parent())?)
                }
                (None, true) => match candidate_path.as_deref() {
                    Some(path) => sibling_include_lock(path)?,
                    None => None,
                },
                (None, false) => None,
            };
            let mut rounds_report: Vec<serde_json::Value> = Vec::new();
            let mut accepted = false;
            let mut terminal: Option<serde_json::Value> = None;
            let mut final_verdict: Option<test_runner::Verdict> = None;
            for round in 1..=rounds {
                // The candidate text is verified directly (no path read),
                // so swapping the temp path cannot change what is checked;
                // the path only anchors includes and lint discovery.
                let verdict = test_runner::verdict_from(
                    &tmp,
                    &current,
                    strict,
                    &eng,
                    trust.as_ref(),
                    allow_parent_escapes,
                    lock.as_ref(),
                );
                let clean = verdict.clean();
                rounds_report.push(serde_json::json!({
                    "round": round,
                    "verdict": if clean { "accept" } else { "reject" },
                    "findings": findings_json(&verdict.findings),
                }));
                if clean {
                    accepted = true;
                    final_verdict = Some(verdict);
                    break;
                }
                let remaining: Vec<String> = verdict
                    .findings
                    .iter()
                    .map(|finding| {
                        if finding.codes.is_empty() {
                            finding.check.to_string()
                        } else {
                            finding.codes.join(",")
                        }
                    })
                    .collect();
                if round == rounds {
                    terminal = Some(serde_json::json!({
                        "code": "H008",
                        "message": format!(
                            "proposal rounds exhausted ({rounds}); remaining [{}]",
                            remaining.join(",")
                        ),
                    }));
                    final_verdict = Some(verdict);
                    break;
                }
                // The next round is the shipped repair plan applied to the
                // rejected candidate (L-P53's directives and proofs).
                let outcome = active_core::convert::repair::repair_with_engine_and_options(
                    &current,
                    RepairGoal::Validate,
                    &[],
                    8,
                    &eng,
                    Some(&tmp),
                    allow_parent_escapes,
                );
                if outcome.repaired_source == current {
                    terminal = Some(serde_json::json!({
                        "code": "H008",
                        "message": format!(
                            "no safe repair step for remaining [{}]",
                            remaining.join(",")
                        ),
                    }));
                    final_verdict = Some(verdict);
                    break;
                }
                // A repaired source is not canonical (directives are
                // prepended); the formatter is value-preserving, so
                // normalize before the next round. A refused format keeps
                // the repaired text and fails the next round's check.
                let mut next = outcome.repaired_source;
                let syntax_options = crate::with_parse_limits(ParseOptions {
                    resolve_includes: false,
                    ..ParseOptions::default()
                });
                if let Ok(syntax) = active_core::parser::parse_text_with_file(
                    &next,
                    &tmp.to_string_lossy(),
                    syntax_options,
                    &tmp,
                ) {
                    if let Ok(formatted) =
                        active_core::fmt::try_format(&syntax, active_core::Style::Indent)
                    {
                        next = formatted;
                    }
                }
                current = next;
                if current.len() > MAX_CANDIDATE_BYTES {
                    terminal = Some(serde_json::json!({
                        "code": "H008",
                        "message": format!(
                            "a repair grew the candidate past {MAX_CANDIDATE_BYTES} bytes"
                        ),
                    }));
                    final_verdict = Some(verdict);
                    break;
                }
                temp.write(&current)?;
            }
            // The candidate becomes real only when a round accepted it.
            if accepted {
                if let Some(path) = &output {
                    write_checked(path, force, current.as_bytes())?;
                }
            } else if output.is_some() {
                eprintln!("warning: candidate was not accepted; no output written");
            }
            let evidence = final_verdict
                .as_ref()
                .map(|verdict| gate_evidence(verdict, accepted, profile.as_deref(), capability));
            let propose_result = evidence.as_ref().and_then(|e| e.result.clone());
            if let Some(path) = receipt {
                let evidence = evidence.unwrap_or(GateEvidence {
                    payload: serde_json::Value::Null,
                    tainted: false,
                    result: None,
                    granted: held_authority(),
                    receipt: serde_json::json!({
                        "outcome": if accepted { "clean" } else { "failed" },
                        "failure_class": "other",
                        "capability": capability,
                        "diagnostics": [],
                        "effects": "unknown",
                    }),
                });
                let text = render_envelope_v2(EnvelopeV2 {
                    budget_profile: capability,
                    granted: evidence.granted,
                    tainted: evidence.tainted,
                    payload: evidence.payload,
                    result: evidence.result.as_deref(),
                    receipt: evidence.receipt,
                    sender: None,
                })?;
                write_checked(&path, force, text.as_bytes())?;
            }
            match format.as_str() {
                "json" => {
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "verdict": if accepted { "accept" } else { "reject" },
                            "rounds": rounds_report,
                            "terminal": terminal,
                            "result": propose_result,
                            "output": output.as_ref().map(|p| p.to_string_lossy()),
                        }))?
                    );
                }
                "text" => {
                    for record in &rounds_report {
                        outln!(
                            "propose: round {} {}",
                            record["round"],
                            record["verdict"].as_str().unwrap_or("reject")
                        );
                        if let Some(findings) = record["findings"].as_array() {
                            for finding in findings {
                                outln!(
                                    "  {} [{}]",
                                    finding["check"].as_str().unwrap_or("check"),
                                    finding["codes"]
                                        .as_array()
                                        .map(|codes| codes
                                            .iter()
                                            .filter_map(|c| c.as_str())
                                            .collect::<Vec<_>>()
                                            .join(","))
                                        .unwrap_or_default()
                                );
                            }
                        }
                    }
                    outln!(
                        "propose: {}",
                        if accepted { "accept" } else { "reject" }
                    );
                    if let Some(terminal) = &terminal {
                        outln!(
                            "  {}: {}",
                            terminal["code"].as_str().unwrap_or("H008"),
                            terminal["message"].as_str().unwrap_or("")
                        );
                    }
                }
                other => anyhow::bail!("unsupported format: {other}"),
            }
            if !accepted {
                // `process::exit` skips destructors: remove the working
                // copy explicitly before leaving.
                drop(temp);
                std::process::exit(1);
            }
        }
        Commands::Gate {
            file,
            format,
            receipt,
            strict,
            env,
            sandbox,
            profile,
            reader_version,
            trust_keys,
            lockfile,
            allow_parent_escapes,
            force,
            budget,
        } => {
            // L-P62: the verifier is the product. `gate` runs the shipped
            // per-file conformance checks (the same pipeline
            // `active test` uses) under the caller's engine, and accepts
            // or rejects with an L-T06 receipt.
            let mut values = std::collections::HashMap::new();
            for item in env {
                let (key, value) = item.split_once('=').ok_or_else(|| {
                    anyhow::anyhow!("--env expects KEY=VALUE, got `{item}`")
                })?;
                values.insert(key.to_string(), value.to_string());
            }
            let eng = engine(false, &profile, budget.resolve()?, reader_version.as_deref())
                .with_env(values);
            let trust = load_trust(&trust_keys)?;
            // Eval's rule: an explicit lockfile always applies; with trust
            // a sibling `active-lock.toml` applies too.
            let lock = match (&lockfile, trust.is_some()) {
                (Some(path), _) => Some(explicit_include_lock(path, &file, file.parent())?),
                (None, true) => sibling_include_lock(&file)?,
                (None, false) => None,
            };
            let verdict = test_runner::verdict(
                &file,
                strict,
                &eng,
                trust.as_ref(),
                allow_parent_escapes,
                lock.as_ref(),
            );
            let accept = verdict.clean();
            let capability = budget_profile_label(sandbox.as_deref(), budget.budget_profile);
            let evidence = gate_evidence(&verdict, accept, profile.as_deref(), capability);
            let result_hash = evidence.result.clone();
            if let Some(path) = receipt {
                let text = render_envelope_v2(EnvelopeV2 {
                    budget_profile: capability,
                    granted: evidence.granted,
                    tainted: evidence.tainted,
                    payload: evidence.payload,
                    result: result_hash.as_deref(),
                    receipt: evidence.receipt,
                    sender: None,
                })?;
                write_checked(&path, force, text.as_bytes())?;
            }
            match format.as_str() {
                "json" => {
                    let findings = findings_json(&verdict.findings);
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "verdict": if accept { "accept" } else { "reject" },
                            "file": file.to_string_lossy(),
                            "findings": findings,
                            "result": result_hash,
                        }))?
                    );
                }
                "text" => {
                    outln!("gate: {}", if accept { "accept" } else { "reject" });
                    for finding in &verdict.findings {
                        outln!("  {}", test_runner::render(&file, finding));
                    }
                }
                other => anyhow::bail!("unsupported format: {other}"),
            }
            if !accept {
                std::process::exit(1);
            }
        }
        Commands::Serve {
            max_frame,
            profile,
            budget,
        } => {
            // L-T05: stdio document transport. The frame cap is enforced
            // from the length prefix BEFORE any payload allocation, and
            // the server is hermetic (no include reads, no ambient env).
            if max_frame < 256 || max_frame > u32::MAX as usize {
                anyhow::bail!(
                    "--max-frame must be between 256 and {} bytes",
                    u32::MAX
                );
            }
            let label = budget_profile_label(None, budget.budget_profile);
            serve_stdio(&profile, budget.resolve()?, max_frame, label)?;
        }
        Commands::Store { action } => {            let resolve_root = |explicit: Option<PathBuf>| -> anyhow::Result<PathBuf> {
                explicit
                    .or_else(active_core::store::Store::default_root)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "no store directory: pass --store or set {}",
                            active_core::store::ENV_STORE_DIR
                        )
                    })
            };
            match action {
                StoreAction::Add { file, store } => {
                    let meta = std::fs::metadata(&file).map_err(|e| {
                        anyhow::anyhow!("cannot read {}: {e}", file.display())
                    })?;
                    if !meta.is_file() {
                        anyhow::bail!("{} is not a regular file", file.display());
                    }
                    if meta.len() > active_core::store::MAX_ENTRY_BYTES {
                        anyhow::bail!(
                            "{} is {} bytes; the store limit is {}",
                            file.display(),
                            meta.len(),
                            active_core::store::MAX_ENTRY_BYTES
                        );
                    }
                    let bytes = std::fs::read(&file)
                        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", file.display()))?;
                    let store = active_core::store::Store::new(resolve_root(store)?);
                    let hash = store.put(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
                    outln!("{hash}");
                }
                StoreAction::List { json, store } => {
                    let store = active_core::store::Store::new(resolve_root(store)?);
                    let hashes = store.hashes().map_err(|e| anyhow::anyhow!("{e}"))?;
                    if json {
                        outln!(
                            "{}",
                            serde_json::to_string_pretty(&hashes)
                                .map_err(|e| anyhow::anyhow!("{e}"))?
                        );
                    } else {
                        for hash in hashes {
                            outln!("{hash}");
                        }
                    }
                }
                StoreAction::Gc {
                    roots,
                    all,
                    dry_run,
                    store,
                } => {
                    let store = active_core::store::Store::new(resolve_root(store)?);
                    let mut keep = std::collections::HashSet::new();
                    if !all {
                        for path in roots {
                            let meta = std::fs::metadata(&path).map_err(|e| {
                                anyhow::anyhow!("cannot read root {}: {e}", path.display())
                            })?;
                            if !meta.is_file() {
                                anyhow::bail!("{} is not a regular file", path.display());
                            }
                            if meta.len() > active_core::store::MAX_ROOT_BYTES {
                                anyhow::bail!(
                                    "{} exceeds the {} byte root limit",
                                    path.display(),
                                    active_core::store::MAX_ROOT_BYTES
                                );
                            }
                            let text = std::fs::read_to_string(&path).map_err(|e| {
                                anyhow::anyhow!("cannot read root {}: {e}", path.display())
                            })?;
                            let found =
                                active_core::store::roots_from_lockfile(&text).map_err(|e| {
                                    anyhow::anyhow!("{}: {e}", path.display())
                                })?;
                            keep.extend(found);
                        }
                    }
                    let removed = store
                        .gc(&keep, dry_run)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    for hash in &removed {
                        if dry_run {
                            outln!("would remove {hash}");
                        } else {
                            outln!("removed {hash}");
                        }
                    }
                    outln!(
                        "{} entr{} {}",
                        removed.len(),
                        if removed.len() == 1 { "y" } else { "ies" },
                        if dry_run { "would be removed" } else { "removed" }
                    );
                }
            }
        }
        Commands::Keygen { out } => {
            // Fresh Ed25519 seed from OS randomness. Both files are
            // created with their final mode in one open (LANG-H-002/H-901):
            // no write-then-chmod window, and the public half is not
            // umask-dependent.
            let key =
                active_core::sign::generate_secret_key().map_err(|e| anyhow::anyhow!("{e}"))?;
            let secret_path = out.with_extension("secret");
            let public_path = out.with_extension("public");
            write_key_file(
                &secret_path,
                &active_core::sign::secret_hex(&key),
                0o600,
            )?;
            let verifying = key.verifying_key();
            write_key_file(
                &public_path,
                &active_core::sign::public_hex(&verifying),
                0o644,
            )?;
            outln!(
                "wrote {} and {}",
                secret_path.display(),
                public_path.display()
            );
        }
        Commands::Sign {
            file,
            key,
            kid,
            identity,
            expires,
            force,
        } => {
            let label = file.to_string_lossy().to_string();
            let secret_text = std::fs::read_to_string(&key)
                .map_err(|e| anyhow::anyhow!("cannot read key {}: {e}", key.display()))?;
            let secret = active_core::sign::load_secret_key(&secret_text)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let bytes =
                std::fs::read(&file).map_err(|e| anyhow::anyhow!("cannot read {label}: {e}"))?;
            // LANG-I-002: the signature binds the identity path, so a
            // signed overlay copied elsewhere fails verification.
            let binding = active_core::sign::SignBinding {
                path: identity.as_deref().unwrap_or(&label),
                role: None,
                version: None,
                expires: expires.as_deref(),
            };
            let sidecar = active_core::sign::sign_bytes(&secret, &kid, &binding, &bytes)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let sidecar_path = active_core::sign::sidecar_path_for(&file);
            // LANG-I-017: a re-sign overwrites the only copy of the old
            // sidecar; require an explicit --force.
            if sidecar_path.exists() && !force {
                anyhow::bail!(
                    "{} already exists; pass --force to re-sign",
                    sidecar_path.display()
                );
            }
            std::fs::write(&sidecar_path, sidecar).map_err(|e| {
                anyhow::anyhow!(
                    "cannot write {}: {e}",
                    std::path::PathBuf::from(&sidecar_path).display()
                )
            })?;
            outln!("signed {label} for key '{kid}'");
        }
        Commands::Verify { file, trust_keys } => {
            let label = file.to_string_lossy().to_string();
            // Verify without a trust file is meaningless: fail closed
            // instead of panicking on the missing keys.
            let trust = load_trust(&Some(trust_keys))?
                .ok_or_else(|| anyhow::anyhow!("verify requires --trust-keys <file>"))?;
            match active_core::sign::verify_file(&file, &trust) {
                Ok(kid) => outln!("{label}: valid signature from key '{kid}'"),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Fmt {
            files,
            style,
            write,
            check,
        } => {
            let style = match style.as_str() {
                "brace" | "bracketed" => Style::Brace,
                "indent" | "indented" => Style::Indent,
                "preserve" => Style::Preserve,
                other => anyhow::bail!("unsupported style: {other} (brace|indent|preserve)"),
            };
            if write && check {
                anyhow::bail!("--write and --check are contradictory");
            }
            if files.len() != 1 && !write && !check {
                anyhow::bail!("multiple files require --write or --check");
            }
            // Formatting parses strictly with includes unresolved: the
            // composition structure survives and files needing repair
            // fail instead of being rewritten.
            let options = with_parse_limits(ParseOptions {
                resolve_includes: false,
                ..ParseOptions::default()
            });
            let mut dirty = false;
            for file in &files {
                let name = file.to_string_lossy().to_string();
                let module = parse_file(file, options.clone()).map_err(|diags| {
                    for d in &diags {
                        report(d, &name);
                    }
                    anyhow::anyhow!("cannot format a file with parse errors: {name}")
                })?;
                // Strict by contract (LANG-D-001, spec/formatter.md 2): the
                // parser records auto-applied healing instead of failing, so
                // refuse here when it had to repair anything. Formatting a
                // repaired tree would bake the repair into the source.
                if !module.healing.is_empty() {
                    for d in &module.healing {
                        report(d, &name);
                    }
                    anyhow::bail!("cannot format a file that needs repair: {name}");
                }
                // `try_format` refuses when the result cannot be trusted
                // (a reference graph the parser never builds, or an
                // output that does not re-parse), so `--write` never
                // replaces a valid file with an invalid one.
                let out = active_core::fmt::try_format(&module, style)
                    .map_err(|error| anyhow::anyhow!("cannot format {name}: {error}"))?;
                let current = std::fs::read(file)?;
                let unchanged = current == out.as_bytes();
                if check {
                    if !unchanged {
                        outln!("would reformat: {name}");
                        dirty = true;
                    }
                    continue;
                }
                if write {
                    if !unchanged {
                        std::fs::write(file, &out)?;
                        outln!("formatted {name}");
                    }
                    continue;
                }
                out!("{out}");
            }
            if dirty {
                std::process::exit(1);
            }
        }
        Commands::Lint {
            files,
            disable,
            config_file,
            output_format,
            allow_parent_escapes,
        } => {
            use active_core::lint;
            let format = LintFormat::parse(&output_format)?;
            let parse_options = with_parse_limits(ParseOptions {
                allow_parent_escapes,
                ..Default::default()
            });
            // An explicit file wins; otherwise each input discovers the
            // nearest `.active-lint.toml` above it (deterministic per
            // file, so a workspace can scope rules by subtree).
            let explicit = match &config_file {
                Some(path) => Some(
                    lint::LintConfig::load(path)
                        .map_err(|e| anyhow::anyhow!("bad --config file: {e}"))?,
                ),
                None => None,
            };
            // Read-only across files: every file always runs, even
            // when an earlier file fails to parse.
            let mut dirty = false;
            let mut items: Vec<(String, Diagnostic)> = Vec::new();
            for file in &files {
                let name = file.to_string_lossy().to_string();
                let options = if let Some(config) = &explicit {
                    config.options(&disable)
                } else if let Some((_, config)) = lint::LintConfig::discover(file)
                    .map_err(|e| anyhow::anyhow!("bad .active-lint.toml: {e}"))?
                {
                    config.options(&disable)
                } else {
                    lint::LintOptions::with_disabled(&disable)
                }
                .map_err(|e| {
                    eprintln!("[Error] {e}");
                    anyhow::anyhow!("bad lint configuration")
                })?;
                let module = match parse_file(file, parse_options.clone()) {
                    Ok(module) => module,
                    Err(diags) => {
                        // Parse failures are not lint findings: the
                        // pinned JSON/SARIF schema admits `^L[0-9]{3}$`
                        // only. They still reach the user (stderr) and
                        // still fail the run.
                        for d in &diags {
                            report(d, &name);
                        }
                        dirty = true;
                        continue;
                    }
                };
                // Lint messages can quote schema prose; a deprecation
                // reason copied from a host value must redact like every
                // other prose surface. The linter itself stays hermetic
                // (no environment snapshot), so the CLI applies the
                // analyzed material set here.
                let material = material_profile(&module)?;
                for mut d in lint::lint_with(&module, &options) {
                    // SOLID-008: the message and the structured path are
                    // identity text, not document data. Segment-splitting
                    // catches a short (1-3 byte) material key that sits
                    // between separators, where the substring floor
                    // cannot see it; the whole-string pass still covers
                    // longer embedded values.
                    d.message = material.redact_identity(&d.message);
                    if let Some(path) = d.path.take() {
                        d.path = Some(material.redact_identity(&path));
                    }
                    if format == LintFormat::Text {
                        report(&d, &name);
                    } else {
                        items.push((name.clone(), d.clone()));
                    }
                    dirty = true;
                }
            }
            match format {
                LintFormat::Text => {}
                LintFormat::Json => {
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&lint::json_report(&items))?
                    );
                }
                LintFormat::Sarif => {
                    outln!(
                        "{}",
                        serde_json::to_string_pretty(&lint::sarif_report(
                            &items,
                            env!("CARGO_PKG_VERSION")
                        ))?
                    );
                }
            }
            if dirty {
                std::process::exit(1);
            }
        }
        Commands::Lineage {
            path,
            file,
            format,
            history,
            profile,
            budget_profile,
        } => {
            run_lineage(LineageInvocation {
                file,
                path,
                format,
                history,
                profile,
                budget_profile,
            })?;
        }
        Commands::Simulate {
            simulation,
            document,
            format,
            out,
            budget_profile,
            today,
        } => {
            run_simulate(SimulateInvocation {
                simulation,
                document,
                format,
                out,
                budget_profile,
                today,
                parse_bytes,
                parse_ms,
            })?;
        }
        Commands::Query {
            positional,
            format,
            limit,
            profile,
            budget_profile,
            materialise,
            views,
        } => {
            run_query_command(QueryInvocation {
                positional,
                format,
                limit,
                profile,
                budget_profile,
                materialise,
                views,
                parse_bytes,
                parse_ms,
            })?;
        }
        Commands::Doctor { path, format } => {
            let explicit = path.is_some();
            let root = match path {
                Some(p) => p,
                None => std::env::current_dir()?,
            };
            run_doctor(&root, explicit, &format)?;
        }
    }
    Ok(())
        })
        .expect("spawn command thread");
    join_worker(worker, "the command")?
}

/// Emit one lineage outcome into the caller-owned byte budget. `at_cap`
/// and `over_cap` are refused: a record that only just fits, or does not
/// fit, is a `LineageError::OutputCeiling` verdict, never an emitted
/// record. A per-record refusal becomes the CLI's non-zero outcome with no
/// record bytes added to the output.
fn write_stderr_best_effort_to(stderr: &mut dyn std::io::Write, message: &str) {
    let _ = stderr.write_all(message.as_bytes());
    let _ = stderr.flush();
}

/// The CLI arm's one ceiling/emit boundary. Returns the process exit code.
/// Rendered bytes are written only when they fit; a ceiling, path-not-found
/// or E053 outcome writes its exact final line and emits nothing on stdout.
fn emit_lineage_outcome(
    outcome: &LineageOutcome,
    stdout: &mut dyn std::io::Write,
    stderr: &mut dyn std::io::Write,
) -> i32 {
    match outcome {
        LineageOutcome::Rendered { rendered, .. } => {
            if let Err(error) = stdout.write_all(rendered.as_bytes()) {
                if error.kind() == std::io::ErrorKind::BrokenPipe {
                    return 141;
                }
                write_stderr_best_effort_to(
                    stderr,
                    &format!("active: cannot write to stdout: {error}\n"),
                );
                return 1;
            }
            if let Err(error) = stdout.flush() {
                if error.kind() == std::io::ErrorKind::BrokenPipe {
                    return 141;
                }
                write_stderr_best_effort_to(
                    stderr,
                    &format!("active: cannot write to stdout: {error}\n"),
                );
                return 1;
            }
            0
        }
        LineageOutcome::Ceiling { .. } => {
            write_stderr_best_effort_to(
                stderr,
                "Error: X008: marshalled lineage output exceeds the lineage byte ceiling (limit 1048576 bytes)\n",
            );
            1
        }
        LineageOutcome::PathNotFound {
            reason,
            redacted_path,
            ..
        } => {
            write_stderr_best_effort_to(
                stderr,
                &format!("Error: cannot inspect `{redacted_path}`: {reason}\n"),
            );
            1
        }
        LineageOutcome::SecretBoundary { error, .. } => {
            write_stderr_best_effort_to(stderr, &format!("Error: {error}\n"));
            1
        }
    }
}

/// Start the process-wide stderr writer watchdog. It must not print a
/// traceback when the reader is already gone: the write attempt returns
/// immediately and the caller treats the broken pipe as end of output.
fn spawn_stderr_listener() -> std::thread::JoinHandle<()> {
    std::thread::spawn(kill_on_broken_pipe)
}

/// Probe the stderr writer once. A closed reader yields `EPIPE`, which the
/// caller converts into the conventional filter exit (141) rather than a
/// panic or a partial report.
fn kill_on_broken_pipe() {
    let err = std::io::stderr();
    let mut lock = err.lock();
    let _ = std::io::Write::write_all(&mut lock, b"");
}

fn render_lineage_path(segments: &[active_core::parser::PathSeg]) -> String {
    let mut out = String::new();
    for segment in segments {
        match segment {
            active_core::parser::PathSeg::Key(key) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(key);
            }
            active_core::parser::PathSeg::Index(index) => {
                out.push('[');
                out.push_str(&index.to_string());
                out.push(']');
            }
        }
    }
    out
}

/// Lexical root/file split, never `Path::parent`/`file_name`. A trailing
/// separator, `/`, `C:\\`, `.` and `..` have no final component: file is
/// empty and root is the spelling as given.
fn split_lineage_file(name: &str) -> (String, String) {
    if name.ends_with('/') || name.ends_with('\\') || name == "." || name == ".." {
        return (name.to_string(), String::new());
    }
    match name.rfind(['/', '\\']) {
        None => (String::new(), name.to_string()),
        Some(index) => {
            let root = &name[..index];
            let file = &name[index + 1..];
            if file.is_empty() {
                return (name.to_string(), String::new());
            }
            let root = if root.is_empty() {
                name[..1].to_string()
            } else {
                root.to_string()
            };
            (root, file.to_string())
        }
    }
}

/// One `active lineage` invocation.
struct LineageInvocation {
    file: PathBuf,
    path: String,
    format: LineageOutputFormat,
    history: usize,
    profile: Option<String>,
    budget_profile: BudgetProfile,
}

fn run_lineage(invocation: LineageInvocation) -> anyhow::Result<()> {
    let LineageInvocation {
        file,
        path,
        format,
        history,
        profile,
        budget_profile,
    } = invocation;
    let format = match format {
        LineageOutputFormat::Json => LineageFormat::Json,
        LineageOutputFormat::Text => LineageFormat::Text,
    };
    let canonical = active_core::parser::validate_patch_path(&path)
        .ok()
        .map(|segments| render_lineage_path(&segments));
    let name = file.to_string_lossy().to_string();
    let module = match parse_file(&file, options(false, false)) {
        Ok(module) => module,
        Err(diagnostics) => {
            // The parser redacts message, path, repair and file at mint
            // time with the whole spliced arena's secret literals; the
            // CLI layer only re-applies the path/control transform.
            let material = active_core::secret::SecretProfile::default();
            for diagnostic in &diagnostics {
                report_lineage_diagnostic(diagnostic, &name, &material);
            }
            anyhow::bail!("parse failed");
        }
    };
    let mut engine = Engine::new();
    engine.resilient = true;
    engine.budget = match budget_profile {
        BudgetProfile::Strict => Budget::strict(),
        BudgetProfile::Interactive => Budget::interactive(),
        BudgetProfile::Trusted => Budget::trusted(),
    };
    engine.profile_override = profile;
    engine.capabilities = held_authority();
    engine.env_fallback = None;
    engine.pure = false;
    engine.materialise_blobs = true;
    engine.taint_probe = true;
    engine.reader_version = None;
    engine.envelope_gate = Some(active_core::envelope::EnvelopeGate::shipped());
    engine.envelope_trust = None;
    engine.blob_salt = None;
    let (value, diagnostics, layers, merges, seeds) = match engine
        .evaluate_with_layers_merges_and_seeds_demanded(&module, &Demand::Cone(path.clone()))
    {
        Ok(result) => result,
        Err(error) => {
            let material = active_core::secret::SecretProfile::analyze(&module);
            report_lineage_eval_error(&error, &name, &material);
            anyhow::bail!("evaluation failed");
        }
    };
    let (root, document_file) = split_lineage_file(&name);
    let listener = spawn_stderr_listener();
    let outcome = prepare_lineage(
        &module,
        &engine,
        &value,
        &layers,
        &merges,
        &seeds,
        &path,
        canonical.as_deref(),
        &root,
        &document_file,
        history,
        format,
    );
    let material = lineage_outcome_material(&outcome);
    for diagnostic in &diagnostics {
        report_lineage_diagnostic(diagnostic, &name, material);
    }
    let code = {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        emit_lineage_outcome(&outcome, &mut stdout, &mut stderr)
    };
    let _ = listener.join();
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}
fn lineage_outcome_material(outcome: &LineageOutcome) -> &active_core::secret::SecretProfile {
    match outcome {
        LineageOutcome::Rendered { material, .. }
        | LineageOutcome::PathNotFound { material, .. }
        | LineageOutcome::SecretBoundary { material, .. }
        | LineageOutcome::Ceiling { material } => material,
    }
}

/// A diagnostic file is authored text (an include spelling), not a
/// structured path: redact the authored text first, then apply the path
/// transform, then remove controls so the prefix stays one line.
fn redact_lineage_file(material: &active_core::secret::SecretProfile, file: &str) -> String {
    let authored = material
        .redact_authored_text(file)
        .unwrap_or_else(|| file.to_string());
    material
        .redact_path(&authored)
        .chars()
        .map(|ch| if ch.is_control() { '\u{FFFD}' } else { ch })
        .collect()
}

fn report_lineage_diagnostic(
    diagnostic: &Diagnostic,
    fallback: &str,
    material: &active_core::secret::SecretProfile,
) {
    let mut redacted = diagnostic.clone();
    let message = material
        .redact_authored_text(&diagnostic.message)
        .unwrap_or_else(|| diagnostic.message.clone());
    redacted.message = message
        .chars()
        .map(|ch| if ch.is_control() { '\u{FFFD}' } else { ch })
        .collect();
    if let Some(path) = &diagnostic.path {
        redacted.path = Some(material.redact_path(path));
    }
    if let Some(file) = &diagnostic.file {
        redacted.file = Some(redact_lineage_file(material, file));
    }
    report(&redacted, &redact_lineage_file(material, fallback));
}

/// The fatal-evaluation summary and carried diagnostics, redacted and
/// control-sanitised with the module's material profile. Mirrors
/// `report_eval_error`, which prints the raw file/message for other
/// commands.
fn report_lineage_eval_error(
    error: &EvalError,
    fallback: &str,
    material: &active_core::secret::SecretProfile,
) {
    if let EvalError::ValidationFailed { diagnostics } = error {
        for diagnostic in diagnostics {
            report_lineage_diagnostic(diagnostic, fallback, material);
        }
    }
    for diagnostic in error.attached_warnings() {
        report_lineage_diagnostic(diagnostic, fallback, material);
    }
    let file = redact_lineage_file(material, error.file().unwrap_or(fallback));
    let message = material
        .redact_authored_text(&error.to_string())
        .unwrap_or_else(|| error.to_string());
    let message: String = message
        .chars()
        .map(|ch| if ch.is_control() { '\u{FFFD}' } else { ch })
        .collect();
    match error.span() {
        Some(span) => eprintln!(
            "{}:{}:{}: [Error] {}: {}",
            file,
            span.line,
            span.column,
            error.code(),
            message
        ),
        None => eprintln!("[Error] {}: {}", error.code(), message),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimulateFormat {
    Json,
    Text,
}

fn validate_simulate_manual(
    format: Option<&std::ffi::OsString>,
    budget_profile: Option<&std::ffi::OsString>,
    today: Option<&std::ffi::OsString>,
    out: Option<&PathBuf>,
) -> Result<(), String> {
    if let Some(value) = format {
        let text = value
            .to_str()
            .ok_or_else(|| "error: invalid value for '--format': expected json|text".to_string())?;
        if text != "json" && text != "text" {
            return Err("error: invalid value for '--format': expected json|text".into());
        }
    }
    if let Some(value) = budget_profile {
        let text = value.to_str().ok_or_else(|| {
            "error: invalid value for '--budget-profile': expected strict|interactive|trusted"
                .to_string()
        })?;
        if !matches!(text, "strict" | "interactive" | "trusted") {
            return Err(
                "error: invalid value for '--budget-profile': expected strict|interactive|trusted"
                    .into(),
            );
        }
    }
    if let Some(value) = today {
        let text = value.to_str().ok_or_else(|| {
            "error: invalid value for '--today': expected a valid ISO date (YYYY-MM-DD)".to_string()
        })?;
        if !active_core::simulate::validate_today(text) {
            return Err(
                "error: invalid value for '--today': expected a valid ISO date (YYYY-MM-DD)".into(),
            );
        }
    }
    if let Some(value) = out {
        if value.as_os_str().is_empty() {
            return Err("error: invalid value for '--out': path must not be empty".into());
        }
    }
    Ok(())
}

fn simulate_format(format: Option<&std::ffi::OsString>) -> SimulateFormat {
    match format.and_then(|value| value.to_str()) {
        Some("json") => SimulateFormat::Json,
        _ => SimulateFormat::Text,
    }
}

fn simulate_budget_profile(profile: Option<&std::ffi::OsString>) -> active_core::BudgetProfileName {
    match profile.and_then(|value| value.to_str()) {
        Some("interactive") => active_core::BudgetProfileName::Interactive,
        Some("trusted") => active_core::BudgetProfileName::Trusted,
        _ => active_core::BudgetProfileName::Strict,
    }
}

fn escape_capability_echo(text: &str) -> String {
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

fn escape_operator_path(path: &Path) -> String {
    let mut out = String::new();
    for ch in path.to_string_lossy().chars() {
        if ch.is_control() {
            out.push_str(&format!("\\u{:04x}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn simulate_base_name(path: &Path) -> Result<String, String> {
    match path.file_name() {
        None => Err("path has no file name".into()),
        Some(name) => {
            let text = name
                .to_str()
                .ok_or_else(|| "file name is not valid UTF-8".to_string())?;
            if text.chars().any(|ch| ch.is_control() || ch == '\\') {
                return Err("file name is not a valid base name".into());
            }
            Ok(text.to_string())
        }
    }
}

enum BoundedRead {
    Source(String),
    Oversize(u64),
    Reason(String),
}

enum BoundedBytes {
    Bytes(Vec<u8>),
    Oversize(u64),
    Reason(String),
}

/// The read stage, factored so a deterministic test can supply metadata
/// length and a reader that yields limit + 1 bytes without a filesystem
/// race. Metadata-over-cap refuses before the reader is touched.
fn read_bounded_reader<R: std::io::Read>(
    mut reader: R,
    metadata_len: u64,
    limit: usize,
) -> BoundedBytes {
    let unlimited = limit == active_core::parser::UNLIMITED_PARSE_BYTES;
    if !unlimited && metadata_len > limit as u64 {
        return BoundedBytes::Oversize(metadata_len);
    }
    let mut bytes = Vec::new();
    if let Err(error) =
        std::io::Read::take(&mut reader, limit.saturating_add(1) as u64).read_to_end(&mut bytes)
    {
        return BoundedBytes::Reason(error.to_string());
    }
    if !unlimited && bytes.len() > limit {
        return BoundedBytes::Oversize(bytes.len() as u64);
    }
    BoundedBytes::Bytes(bytes)
}

fn bounded_pre_read_len(opened_len: u64, limit: usize, unlimited: bool) -> u64 {
    if unlimited {
        opened_len
    } else {
        opened_len.min(limit as u64)
    }
}

fn read_bounded_utf8(path: &Path, limit: usize) -> BoundedRead {
    let unlimited = limit == active_core::parser::UNLIMITED_PARSE_BYTES;
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return BoundedRead::Reason(error.to_string()),
    };
    if !metadata.is_file() {
        return BoundedRead::Reason("not a regular file".into());
    }
    if !unlimited && metadata.len() > limit as u64 {
        return BoundedRead::Oversize(metadata.len());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        // A FIFO swapped in after the path check must not block the open.
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) => return BoundedRead::Reason(error.to_string()),
    };
    let opened = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return BoundedRead::Reason(error.to_string()),
    };
    if !opened.is_file() {
        return BoundedRead::Reason("not a regular file".into());
    }
    // A file that grew between the initial metadata and the open is
    // caught by the read stage and reported as limit + 1, never as its
    // true length.
    let pre_read = bounded_pre_read_len(opened.len(), limit, unlimited);
    match read_bounded_reader(file, pre_read, limit) {
        BoundedBytes::Bytes(bytes) => match String::from_utf8(bytes) {
            Ok(text) => BoundedRead::Source(text),
            Err(_) => BoundedRead::Reason("not valid UTF-8".into()),
        },
        BoundedBytes::Oversize(size) => BoundedRead::Oversize(size),
        BoundedBytes::Reason(reason) => BoundedRead::Reason(reason),
    }
}

fn ambient_snapshot() -> BTreeMap<String, String> {
    let mut chosen: BTreeMap<String, (bool, String)> = BTreeMap::new();
    for (name, value) in std::env::vars_os() {
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(value) = value.to_str() else {
            continue;
        };
        if name.is_empty()
            || name
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '=')
        {
            continue;
        }
        let folded = active_core::simulate::canonical_env_name(name);
        let exact = name == folded;
        match chosen.get_mut(&folded) {
            None => {
                chosen.insert(folded, (exact, value.to_string()));
            }
            Some((existing_exact, existing_value)) => {
                if exact && !*existing_exact {
                    *existing_exact = true;
                    *existing_value = value.to_string();
                }
            }
        }
    }
    chosen
        .into_iter()
        .map(|(name, (_, value))| (name, value))
        .collect()
}

fn utc_today() -> Option<String> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let days = (seconds / 86_400) as i64;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    Some(format!("{year:04}-{m:02}-{d:02}"))
}

/// One `active simulate` invocation: the parsed command plus the
/// process-wide parse limits resolved once in `main`.
struct SimulateInvocation {
    simulation: PathBuf,
    document: PathBuf,
    format: Option<std::ffi::OsString>,
    out: Option<PathBuf>,
    budget_profile: Option<std::ffi::OsString>,
    today: Option<std::ffi::OsString>,
    parse_bytes: usize,
    parse_ms: u64,
}

fn run_simulate(invocation: SimulateInvocation) -> anyhow::Result<()> {
    let SimulateInvocation {
        simulation,
        document,
        format,
        out,
        budget_profile,
        today,
        parse_bytes,
        parse_ms,
    } = invocation;
    let simulation_name = simulate_base_name(&simulation).map_err(|reason| {
        anyhow::anyhow!(
            "cannot read {}: {reason}",
            escape_operator_path(&simulation)
        )
    })?;
    let document_name = simulate_base_name(&document).map_err(|reason| {
        anyhow::anyhow!("cannot read {}: {reason}", escape_operator_path(&document))
    })?;
    if let Some(out_path) = &out {
        if let Some(line) = out_identity_refusal(out_path, &simulation, &document) {
            eprintln!("{line}");
            std::process::exit(1);
        }
    }
    let simulation_source = match read_bounded_utf8(&simulation, parse_bytes) {
        BoundedRead::Source(source) => source,
        BoundedRead::Oversize(n) => anyhow::bail!(
            "E029: parse budget exceeded: input is {n} bytes; the limit is {parse_bytes}"
        ),
        BoundedRead::Reason(reason) => anyhow::bail!(
            "cannot read {}: {reason}",
            escape_operator_path(&simulation)
        ),
    };
    let format = simulate_format(format.as_ref());
    let budget_profile = simulate_budget_profile(budget_profile.as_ref());
    let today_source = if today.is_some() {
        active_core::TodaySource::Flag
    } else {
        active_core::TodaySource::SystemDate
    };
    let today = match today.as_ref().and_then(|value| value.to_str()) {
        Some(value) => value.to_string(),
        None => utc_today().ok_or_else(|| anyhow::anyhow!("cannot read the system date"))?,
    };
    let prepare = active_core::PrepareSimulationRequest {
        simulation_source,
        simulation_name,
        document_name: document_name.clone(),
        today,
        today_source,
        budget_profile,
        capabilities: held_authority(),
        parse_limits: active_core::ParseLimits {
            max_input_bytes: parse_bytes,
            max_wall_ms: parse_ms,
            max_nodes: active_core::parser::DEFAULT_MAX_PARSE_NODES,
        },
    };
    let prepared = match active_core::prepare_simulation(&prepare) {
        Ok(prepared) => prepared,
        Err(failure) => {
            print_simulate_failure(&failure, &document_name);
            std::process::exit(1);
        }
    };
    // Only after a successful prepare (schema + freshness) is the
    // document read; a stale/malformed simulation never touches it.
    let document_source = match read_bounded_utf8(&document, parse_bytes) {
        BoundedRead::Source(source) => source,
        BoundedRead::Oversize(n) => {
            for diagnostic in prepared.diagnostics() {
                report_simulate_diagnostic(&diagnostic, "simulation");
            }
            anyhow::bail!(
                "E029: parse budget exceeded: input is {n} bytes; the limit is {parse_bytes}"
            );
        }
        BoundedRead::Reason(reason) => {
            for diagnostic in prepared.diagnostics() {
                report_simulate_diagnostic(&diagnostic, "simulation");
            }
            anyhow::bail!("cannot read {}: {reason}", escape_operator_path(&document));
        }
    };
    let ambient = ambient_snapshot();
    match prepared.run(document_source, &ambient) {
        Ok(report) => {
            for diagnostic in report.diagnostics() {
                report_simulate_diagnostic(diagnostic, "document");
            }
            let rendered = match format {
                SimulateFormat::Json => report.render_json(),
                SimulateFormat::Text => report.render_text(),
            };
            match out {
                Some(path) => {
                    if let Err(error) = atomic_write(&path, rendered.as_bytes()) {
                        eprintln!(
                            "Error: cannot write {}: {}",
                            escape_operator_path(&path),
                            simulate_write_reason(&error)
                        );
                        std::process::exit(1);
                    }
                }
                None => {
                    let mut stdout = std::io::stdout().lock();
                    std::io::Write::write_all(&mut stdout, rendered.as_bytes())?;
                    let _ = std::io::Write::flush(&mut stdout);
                }
            }
            Ok(())
        }
        Err(failure) => {
            print_simulate_failure(&failure, &document_name);
            std::process::exit(1);
        }
    }
}

fn report_simulate_diagnostic(diagnostic: &active_core::Diagnostic, fallback: &str) {
    // Core finalized message/path/file/repair. A file-less diagnostic has
    // no profile at print time that could prove the request's base name
    // clean, so it falls back to the fixed word for its stage.
    let file = diagnostic.file.as_deref().unwrap_or(fallback);
    report(diagnostic, file);
}

/// The ordinary fatal evaluation line uses the ERROR TABLE final-line-only
/// shape (file:line:col when a span exists), never `Error: ` + Display.
fn print_simulate_eval_final(error: &active_core::EvalError, fallback: &str) {
    let file = error.file().unwrap_or(fallback);
    match error.span() {
        Some(span) => eprintln!(
            "{}:{}:{}: [Error] {}: {}",
            file,
            span.line,
            span.column,
            error.code(),
            error
        ),
        None => eprintln!("[Error] {}: {}", error.code(), error),
    }
}

fn print_simulate_failure(failure: &active_core::SimulateFailure, fallback: &str) {
    for diagnostic in &failure.diagnostics {
        report_simulate_diagnostic(diagnostic, "simulation");
    }
    match &failure.error {
        active_core::SimulateError::SimulationDiagnostics(diagnostics)
        | active_core::SimulateError::DocumentDiagnostics(diagnostics) => {
            for diagnostic in diagnostics {
                report_simulate_diagnostic(diagnostic, "document");
            }
            eprintln!("Error: {}", failure.error);
        }
        active_core::SimulateError::Evaluation(error) => {
            // Truncated-material/selector sub-rows keep their exact
            // `Error: E048:` / `Error: E027:` line; every other fatal
            // evaluation uses the ERROR TABLE final-line-only shape.
            if matches!(error.code(), "E048" | "E027") {
                eprintln!("Error: {}: {}", error.code(), error);
            } else {
                let _ = fallback;
                print_simulate_eval_final(error, "document");
            }
        }
        other => eprintln!("Error: {other}"),
    }
}

// ---------------------------------------------------------------------
// L-P58: `active query`

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueryManual {
    format: SimulateFormat,
    limit: usize,
    profile: Option<String>,
    budget_profile: active_core::BudgetProfileName,
    materialise: Option<String>,
}

fn query_view_ident(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    let mut after_hyphen = false;
    for ch in chars {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            after_hyphen = false;
            continue;
        }
        if ch == '-' && !after_hyphen {
            after_hyphen = true;
            continue;
        }
        return false;
    }
    !after_hyphen
}

fn query_limit_value(text: &str) -> Option<usize> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let value: u32 = text.parse().ok()?;
    (1..=10000).contains(&value).then_some(value as usize)
}

struct QueryManualInput<'a> {
    positional: &'a [std::ffi::OsString],
    format: Option<&'a std::ffi::OsString>,
    limit: Option<&'a std::ffi::OsString>,
    profile: Option<&'a std::ffi::OsString>,
    budget_profile: Option<&'a std::ffi::OsString>,
    materialise: Option<&'a std::ffi::OsString>,
    views: Option<&'a std::ffi::OsString>,
}

fn validate_query_manual(input: QueryManualInput<'_>) -> Result<QueryManual, String> {
    let QueryManualInput {
        positional,
        format,
        limit,
        profile,
        budget_profile,
        materialise,
        views,
    } = input;
    let format = match format {
        None => SimulateFormat::Text,
        Some(value) => {
            let text = value.to_str().ok_or_else(|| {
                "error: invalid value for '--format': expected json|text".to_string()
            })?;
            match text {
                "json" => SimulateFormat::Json,
                "text" => SimulateFormat::Text,
                _ => {
                    return Err(
                        "error: invalid value for '--format': expected json|text".to_string()
                    )
                }
            }
        }
    };
    let limit = match limit {
        None => active_core::query::DEFAULT_LIMIT,
        Some(value) => {
            let text = value.to_str().ok_or_else(|| {
                "error: invalid value for '--limit': expected an integer in 1..=10000".to_string()
            })?;
            query_limit_value(text).ok_or_else(|| {
                "error: invalid value for '--limit': expected an integer in 1..=10000".to_string()
            })?
        }
    };
    let profile = match profile {
        None => None,
        Some(value) => {
            let text = value.to_str().ok_or_else(|| {
                "error: invalid value for '--profile': expected a non-empty name".to_string()
            })?;
            if text.is_empty() {
                return Err(
                    "error: invalid value for '--profile': expected a non-empty name".to_string(),
                );
            }
            Some(text.to_string())
        }
    };
    let budget_profile = match budget_profile {
        None => active_core::BudgetProfileName::Strict,
        Some(value) => {
            let text = value.to_str().ok_or_else(|| {
                "error: invalid value for '--budget-profile': expected strict|interactive|trusted"
                    .to_string()
            })?;
            match text {
                "strict" => active_core::BudgetProfileName::Strict,
                "interactive" => active_core::BudgetProfileName::Interactive,
                "trusted" => active_core::BudgetProfileName::Trusted,
                _ => {
                    return Err(
                        "error: invalid value for '--budget-profile': expected strict|interactive|trusted"
                            .to_string(),
                    )
                }
            }
        }
    };
    let materialise = match materialise {
        None => None,
        Some(value) => {
            let text = value.to_str().ok_or_else(|| {
                "error: invalid value for '--materialise': expected a view name".to_string()
            })?;
            if !query_view_ident(text) {
                return Err(
                    "error: invalid value for '--materialise': expected a view name".to_string(),
                );
            }
            Some(text.to_string())
        }
    };
    if views.is_some_and(|value| value.as_os_str().is_empty()) {
        return Err("error: invalid value for '--views': path must not be empty".to_string());
    }
    match (&materialise, views) {
        (None, Some(_)) => return Err("error: '--views' requires '--materialise'".into()),
        (Some(_), None) => return Err("error: '--materialise' requires '--views'".into()),
        _ => {}
    }
    if materialise.is_some() {
        if positional.len() != 1 {
            return Err(
                "error: expected <query> <file> or --materialise <view> --views <path> <file>"
                    .into(),
            );
        }
    } else if positional.len() != 2 {
        return Err(
            "error: expected <query> <file> or --materialise <view> --views <path> <file>".into(),
        );
    }
    if materialise.is_none() && positional[0].to_str().is_none() {
        return Err("error: invalid value for '<query>': expected valid UTF-8".into());
    }
    Ok(QueryManual {
        format,
        limit,
        profile,
        budget_profile,
        materialise,
    })
}

struct QueryInvocation {
    positional: Vec<std::ffi::OsString>,
    format: Option<std::ffi::OsString>,
    limit: Option<std::ffi::OsString>,
    profile: Option<std::ffi::OsString>,
    budget_profile: Option<std::ffi::OsString>,
    materialise: Option<std::ffi::OsString>,
    views: Option<std::ffi::OsString>,
    parse_bytes: usize,
    parse_ms: u64,
}

fn query_base_name(path: &Path) -> anyhow::Result<String> {
    simulate_base_name(path)
        .map_err(|reason| anyhow::anyhow!("cannot read {}: {reason}", escape_operator_path(path)))
}

fn run_query_command(invocation: QueryInvocation) -> anyhow::Result<()> {
    let QueryInvocation {
        positional,
        format,
        limit,
        profile,
        budget_profile,
        materialise,
        views,
        parse_bytes,
        parse_ms,
    } = invocation;
    let manual = validate_query_manual(QueryManualInput {
        positional: &positional,
        format: format.as_ref(),
        limit: limit.as_ref(),
        profile: profile.as_ref(),
        budget_profile: budget_profile.as_ref(),
        materialise: materialise.as_ref(),
        views: views.as_ref(),
    })
    .unwrap_or_else(|line| {
        eprintln!("{line}");
        std::process::exit(2);
    });

    let materialise = manual.materialise.clone();
    let (query, views_path, document_path) = match &materialise {
        Some(_) => {
            let views = views.expect("validated --views");
            (
                None,
                Some(PathBuf::from(views)),
                PathBuf::from(positional[0].clone()),
            )
        }
        None => {
            let text = positional[0]
                .to_str()
                .expect("validated query text is UTF-8");
            let query = match active_core::Query::parse(text) {
                Ok(query) => query,
                Err(error) => {
                    eprintln!("Error: {error}");
                    std::process::exit(1);
                }
            };
            (Some(query), None, PathBuf::from(positional[1].clone()))
        }
    };

    let views_name = match &views_path {
        Some(path) => Some(query_base_name(path)?),
        None => None,
    };
    let document_name = query_base_name(&document_path)?;
    let views_source = match &views_path {
        Some(path) => match read_bounded_utf8(path, parse_bytes) {
            BoundedRead::Source(source) => Some(source),
            BoundedRead::Oversize(n) => anyhow::bail!(
                "E029: parse budget exceeded: input is {n} bytes; the limit is {parse_bytes}"
            ),
            BoundedRead::Reason(reason) => {
                anyhow::bail!("cannot read {}: {reason}", escape_operator_path(path))
            }
        },
        None => None,
    };
    let document_source = match read_bounded_utf8(&document_path, parse_bytes) {
        BoundedRead::Source(source) => source,
        BoundedRead::Oversize(n) => anyhow::bail!(
            "E029: parse budget exceeded: input is {n} bytes; the limit is {parse_bytes}"
        ),
        BoundedRead::Reason(reason) => anyhow::bail!(
            "cannot read {}: {reason}",
            escape_operator_path(&document_path)
        ),
    };
    let request = active_core::QueryRequest {
        query,
        view_name: materialise,
        views_source,
        views_name,
        document_source,
        document_name,
        document_path: Some(document_path),
        include_loader: None,
        parse_limits: active_core::ParseLimits {
            max_input_bytes: parse_bytes,
            max_wall_ms: parse_ms,
            max_nodes: active_core::parser::DEFAULT_MAX_PARSE_NODES,
        },
        capabilities: held_authority(),
        profile: manual.profile,
        budget_profile: manual.budget_profile,
        max_nodes: None,
        query_work_limit: None,
        limit: manual.limit,
        env: ambient_snapshot(),
    };
    match active_core::run_query(&request) {
        Ok(query_report) => {
            for diagnostic in query_report.diagnostics() {
                report(diagnostic, "document");
            }
            let rendered = match manual.format {
                SimulateFormat::Json => query_report.render_json(),
                SimulateFormat::Text => query_report.render_text(),
            };
            let mut stdout = std::io::stdout().lock();
            std::io::Write::write_all(&mut stdout, rendered.as_bytes())?;
            let _ = std::io::Write::flush(&mut stdout);
            Ok(())
        }
        Err(failure) => {
            print_query_failure(&failure);
            std::process::exit(1);
        }
    }
}

const QUERY_TRUNCATED_MATERIAL: &str = "secret analysis truncated; refusing to emit the report";
const QUERY_MATERIAL_SELECTOR: &str =
    "profile or schema selector is material; refusing to emit the report";

fn print_query_failure(failure: &active_core::QueryFailure) {
    use active_core::QueryError;
    let sidecar_stage = matches!(
        failure.error,
        QueryError::Sidecar { .. } | QueryError::SidecarDiagnostics(_) | QueryError::UnknownView
    );
    // A sidecar-stage Evaluation/Budget wrapper diagnostic is finalized
    // pre-document (the stage is not in the error variant); its suppressed
    // message identifies the stage for the fallback word.
    let sidecar_pre_document = matches!(
        failure.error,
        QueryError::Evaluation(_) | QueryError::Budget { .. }
    ) && failure.diagnostics.iter().any(|diagnostic| {
        diagnostic
            .message
            .starts_with("diagnostic suppressed: document profile unavailable")
    });
    let fallback = if sidecar_stage || sidecar_pre_document {
        "views"
    } else {
        "document"
    };
    for diagnostic in &failure.diagnostics {
        report(diagnostic, fallback);
    }
    match &failure.error {
        QueryError::SidecarDiagnostics(diagnostics) => {
            for diagnostic in diagnostics {
                report(diagnostic, "views");
            }
            eprintln!("Error: {}", failure.error);
        }
        QueryError::DocumentDiagnostics(diagnostics) => {
            for diagnostic in diagnostics {
                report(diagnostic, "document");
            }
            eprintln!("Error: {}", failure.error);
        }
        QueryError::Evaluation(error) => {
            let pinned = (error.code() == "E048" && error.to_string() == QUERY_TRUNCATED_MATERIAL)
                || (error.code() == "E027" && error.to_string() == QUERY_MATERIAL_SELECTOR);
            if pinned {
                eprintln!("Error: {}: {}", error.code(), error);
            } else {
                let file = error.file().unwrap_or(fallback);
                match error.span() {
                    Some(span) => eprintln!(
                        "{file}:{}:{}: [Error] {}: {error}",
                        span.line,
                        span.column,
                        error.code()
                    ),
                    None => eprintln!("[Error] {}: {error}", error.code()),
                }
            }
        }
        other => eprintln!("Error: {other}"),
    }
}

#[cfg(unix)]
fn file_identity_with_links(path: &Path) -> Option<((u64, u64), u32)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path).ok()?;
    Some(((metadata.dev(), metadata.ino()), metadata.nlink() as u32))
}

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    file_identity_with_links(path).map(|(identity, _)| identity)
}

#[cfg(windows)]
fn file_identity_with_links(path: &Path) -> Option<((u64, u64), u32)> {
    use std::os::windows::ffi::OsStrExt;
    type Handle = *mut std::ffi::c_void;
    #[repr(C)]
    struct FileInformation {
        attributes: u32,
        creation: [u32; 2],
        access: [u32; 2],
        write: [u32; 2],
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut std::ffi::c_void,
            creation: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn GetFileInformationByHandle(handle: Handle, info: *mut FileInformation) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return None;
    }
    wide.push(0);
    // SAFETY: the path is a valid NUL-terminated wide string, the handle is
    // closed on every success path, and the information buffer is sized for
    // BY_HANDLE_FILE_INFORMATION.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0,
            7,
            std::ptr::null_mut(),
            3,
            0x0200_0000,
            std::ptr::null_mut(),
        );
        if handle as isize == -1 {
            return None;
        }
        let mut info = std::mem::zeroed::<FileInformation>();
        let ok = GetFileInformationByHandle(handle, &mut info);
        let _ = CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some((
            (
                info.volume as u64,
                ((info.index_high as u64) << 32) | info.index_low as u64,
            ),
            info.links,
        ))
    }
}

#[cfg(windows)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    file_identity_with_links(path).map(|(identity, _)| identity)
}

#[cfg(not(any(unix, windows)))]
fn file_identity_with_links(_path: &Path) -> Option<((u64, u64), u32)> {
    None
}

#[cfg(not(any(unix, windows)))]
fn file_identity(_path: &Path) -> Option<(u64, u64)> {
    None
}

/// L-P17 applied-state wrapper over the reviewed file-identity helper
/// (kept private so the RB-063 unsafe exception matches its function).
pub(crate) fn state_file_identity_with_links(path: &Path) -> Option<((u64, u64), u32)> {
    file_identity_with_links(path)
}

/// L-P17 applied-state wrapper over the reviewed file-identity helper.
pub(crate) fn state_file_identity(path: &Path) -> Option<(u64, u64)> {
    file_identity(path)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IdentityMeta {
    Absent,
    Present,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum IdentityVerdict {
    Allow,
    SameFile(&'static str),
    CannotProve(&'static str),
}

/// The pure identity verdict: spelling never decides, only the metadata
/// state and the platform file identity. Fail-closed on any unknown.
fn identity_verdict(
    out_meta: IdentityMeta,
    out_id: Option<(u64, u64)>,
    inputs: [(IdentityMeta, Option<(u64, u64)>); 2],
) -> IdentityVerdict {
    if out_meta == IdentityMeta::Failed {
        return IdentityVerdict::CannotProve("simulation");
    }
    if out_meta == IdentityMeta::Absent {
        return IdentityVerdict::Allow;
    }
    for (label, (meta, id)) in ["simulation", "document"].into_iter().zip(inputs) {
        match meta {
            IdentityMeta::Absent => continue,
            IdentityMeta::Failed => return IdentityVerdict::CannotProve(label),
            IdentityMeta::Present => match (out_id, id) {
                (Some(left), Some(right)) if left == right => {
                    return IdentityVerdict::SameFile(label)
                }
                (Some(_), Some(_)) => {}
                _ => return IdentityVerdict::CannotProve(label),
            },
        }
    }
    IdentityVerdict::Allow
}

pub(crate) fn identity_meta(path: &Path) -> IdentityMeta {
    match std::fs::metadata(path) {
        Ok(_) => IdentityMeta::Present,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => IdentityMeta::Absent,
        Err(_) => IdentityMeta::Failed,
    }
}

fn identity_line(out: &Path, verdict: IdentityVerdict) -> Option<String> {
    let path = escape_operator_path(out);
    match verdict {
        IdentityVerdict::Allow => None,
        IdentityVerdict::SameFile(label) => Some(format!(
            "Error: cannot write {path}: --out is the same file as the {label} input"
        )),
        IdentityVerdict::CannotProve(label) => Some(format!(
            "Error: cannot write {path}: cannot prove --out is distinct from the {label} input"
        )),
    }
}

fn out_identity_refusal(out: &Path, simulation: &Path, document: &Path) -> Option<String> {
    let out_meta = identity_meta(out);
    let out_id = if out_meta == IdentityMeta::Present {
        file_identity(out)
    } else {
        None
    };
    let simulation_meta = identity_meta(simulation);
    let document_meta = identity_meta(document);
    let simulation_id = if simulation_meta == IdentityMeta::Present {
        file_identity(simulation)
    } else {
        None
    };
    let document_id = if document_meta == IdentityMeta::Present {
        file_identity(document)
    } else {
        None
    };
    identity_line(
        out,
        identity_verdict(
            out_meta,
            out_id,
            [
                (simulation_meta, simulation_id),
                (document_meta, document_id),
            ],
        ),
    )
}

fn simulate_write_reason(error: &AtomicWriteError) -> String {
    match error {
        AtomicWriteError::SymlinkRefused { .. } => "refusing to replace a symlink".into(),
        AtomicWriteError::TempCreate { error, .. }
        | AtomicWriteError::Write { error, .. }
        | AtomicWriteError::Rename { error, .. } => error.to_string(),
        AtomicWriteError::TempCreateExhausted { .. } => "cannot create a temporary file".into(),
        AtomicWriteError::PublishedRestorePermissions { error, .. } => {
            format!("published but could not restore permissions: {error}")
        }
        AtomicWriteError::RenameRestorePermissions { restore, .. } => {
            format!("rename failed and destination permissions could not be restored: {restore}")
        }
        AtomicWriteError::PublishedParentSync { error, .. } => {
            format!("published but could not sync its parent directory: {error}")
        }
    }
}

#[cfg(test)]
mod simulate_identity_tests {
    use super::*;

    // Instance of the CLI named test over the pure identity verdict: the
    // cannot-prove rows cannot be forced through a real filesystem.
    #[test]
    fn simulate_bounded_reads_exact() {
        struct Unreadable;
        impl std::io::Read for Unreadable {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                panic!("the reader must not be touched when metadata is over the cap")
            }
        }
        match read_bounded_reader(Unreadable, 65, 64) {
            BoundedBytes::Oversize(65) => {}
            _ => panic!("metadata over the cap refuses before read"),
        }
        let grown = [b'a'; 65];
        match read_bounded_reader(&grown[..], 64, 64) {
            BoundedBytes::Oversize(65) => {}
            _ => panic!("a grown file is caught by take(limit + 1)"),
        }
        let under = [b'a'; 64];
        match read_bounded_reader(&under[..], 64, 64) {
            BoundedBytes::Bytes(bytes) => assert_eq!(bytes, under),
            _ => panic!("a file exactly at the cap is accepted"),
        }
        match read_bounded_reader(&under[..], 64, active_core::parser::UNLIMITED_PARSE_BYTES) {
            BoundedBytes::Bytes(bytes) => assert_eq!(bytes.len(), 64),
            _ => panic!("the unlimited sentinel reads the whole file"),
        }
    }

    #[test]
    fn query_bounded_metadata_reads_unit() {
        // The query command reads its views sidecar and document through
        // the same helper; the injected pair proves metadata-over-cap
        // refuses before the reader is touched and a grown file is caught
        // by take(limit + 1).
        struct Unreadable;
        impl std::io::Read for Unreadable {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                panic!("the reader must not be touched when metadata is over the cap")
            }
        }
        match read_bounded_reader(Unreadable, 65, 64) {
            BoundedBytes::Oversize(65) => {}
            _ => panic!("metadata over the cap refuses before read"),
        }
        let grown = [b'a'; 65];
        match read_bounded_reader(&grown[..], 64, 64) {
            BoundedBytes::Oversize(65) => {}
            _ => panic!("a grown file is caught by take(limit + 1)"),
        }
        let under = [b'a'; 64];
        match read_bounded_reader(&under[..], 64, 64) {
            BoundedBytes::Bytes(bytes) => assert_eq!(bytes, under),
            _ => panic!("a file exactly at the cap is accepted"),
        }
        // The opened-handle length is clamped before the read so growth
        // is reported as limit + 1, never as the true length.
        assert_eq!(bounded_pre_read_len(200, 64, false), 64);
        match read_bounded_reader(std::io::Cursor::new(vec![b'x'; 65]), 64, 64) {
            BoundedBytes::Oversize(65) => {}
            _ => panic!("clamped pre-read reports limit + 1"),
        }
    }

    #[test]
    fn simulate_out_untouched_on_refusal() {
        let out = Path::new("report.json");
        let exact = |verdict| identity_line(out, verdict);
        assert_eq!(
            identity_verdict(
                IdentityMeta::Failed,
                None,
                [(IdentityMeta::Absent, None), (IdentityMeta::Absent, None)]
            ),
            IdentityVerdict::CannotProve("simulation")
        );
        assert_eq!(
            exact(IdentityVerdict::CannotProve("simulation")).as_deref(),
            Some(
                "Error: cannot write report.json: cannot prove --out is distinct from the simulation input"
            )
        );
        assert_eq!(
            identity_verdict(
                IdentityMeta::Present,
                Some((1, 2)),
                [(IdentityMeta::Failed, None), (IdentityMeta::Absent, None)]
            ),
            IdentityVerdict::CannotProve("simulation")
        );
        assert_eq!(
            identity_verdict(
                IdentityMeta::Present,
                Some((1, 2)),
                [(IdentityMeta::Present, None), (IdentityMeta::Absent, None)]
            ),
            IdentityVerdict::CannotProve("simulation")
        );
        assert_eq!(
            identity_verdict(
                IdentityMeta::Present,
                None,
                [
                    (IdentityMeta::Present, Some((1, 2))),
                    (IdentityMeta::Absent, None)
                ]
            ),
            IdentityVerdict::CannotProve("simulation")
        );
        assert_eq!(
            identity_verdict(
                IdentityMeta::Present,
                Some((1, 2)),
                [
                    (IdentityMeta::Present, Some((1, 2))),
                    (IdentityMeta::Absent, None)
                ]
            ),
            IdentityVerdict::SameFile("simulation")
        );
        assert_eq!(
            identity_verdict(
                IdentityMeta::Present,
                Some((1, 2)),
                [
                    (IdentityMeta::Present, Some((3, 4))),
                    (IdentityMeta::Failed, None)
                ]
            ),
            IdentityVerdict::CannotProve("document")
        );
        assert_eq!(
            exact(IdentityVerdict::CannotProve("document")).as_deref(),
            Some(
                "Error: cannot write report.json: cannot prove --out is distinct from the document input"
            )
        );
        assert_eq!(
            identity_verdict(
                IdentityMeta::Present,
                Some((1, 2)),
                [
                    (IdentityMeta::Absent, None),
                    (IdentityMeta::Present, Some((1, 2)))
                ]
            ),
            IdentityVerdict::SameFile("document")
        );
        assert_eq!(
            exact(IdentityVerdict::SameFile("document")).as_deref(),
            Some("Error: cannot write report.json: --out is the same file as the document input")
        );
        assert_eq!(
            identity_verdict(
                IdentityMeta::Present,
                Some((1, 2)),
                [
                    (IdentityMeta::Present, Some((3, 4))),
                    (IdentityMeta::Present, Some((5, 6)))
                ]
            ),
            IdentityVerdict::Allow
        );
        assert_eq!(
            identity_line(out, IdentityVerdict::Allow),
            None,
            "a distinct or absent --out is allowed"
        );
        assert_eq!(
            identity_verdict(
                IdentityMeta::Absent,
                None,
                [(IdentityMeta::Failed, None), (IdentityMeta::Failed, None)]
            ),
            IdentityVerdict::Allow,
            "an absent --out cannot overwrite anything"
        );
    }
}

#[cfg(test)]
mod lineage_emit_tests {
    use super::*;
    use active_core::lineage::{
        lineage_output_within_ceiling, render_lineage_json, EffectSummary, LineageEffects,
        LineageError, LineageHash, LineageOutcome, LineageRecord, LineageSource, LineageTime,
        MAX_LINEAGE_BYTES,
    };
    use active_core::secret::SecretProfile;

    fn padded_record(pad: usize) -> LineageRecord {
        LineageRecord {
            path: "p".to_string(),
            value_hash: LineageHash::Sha256("0".repeat(64)),
            source: LineageSource::Document {
                file: Some("doc.active".to_string()),
                line: 1,
                column: 1,
                label: Some("a".repeat(pad)),
            },
            replaced: Vec::new(),
            replaced_truncated: false,
            effects: LineageEffects::Known(EffectSummary {
                set: Vec::new(),
                reads_env: Vec::new(),
                contains_secret: Vec::new(),
                came_from_include: Vec::new(),
                came_from_profile: Vec::new(),
            }),
            receipt: None,
            at: LineageTime::Unknown,
        }
    }

    fn at_cap() -> String {
        let base = padded_record(0);
        let base_len = render_lineage_json(&base).len();
        render_lineage_json(&padded_record(MAX_LINEAGE_BYTES - base_len))
    }

    fn over_cap() -> String {
        let base = padded_record(0);
        let base_len = render_lineage_json(&base).len();
        render_lineage_json(&padded_record(MAX_LINEAGE_BYTES + 1 - base_len))
    }

    struct BrokenPipeWriter;
    impl std::io::Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "reader closed",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct FlushBrokenWriter {
        bytes: usize,
    }
    impl std::io::Write for FlushBrokenWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.bytes += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "flush closed",
            ))
        }
    }

    struct OtherErrorWriter;
    impl std::io::Write for OtherErrorWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk full for test"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn lineage_emit_write_errors_exact() {
        // Over-cap: the record-to-Ceiling decision, then the pinned line.
        let over = over_cap();
        assert!(!lineage_output_within_ceiling(&over));
        let outcome = LineageOutcome::Ceiling {
            material: SecretProfile::default(),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = emit_lineage_outcome(&outcome, &mut stdout, &mut stderr);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8(stderr).expect("utf8"),
            "Error: X008: marshalled lineage output exceeds the lineage byte ceiling (limit 1048576 bytes)\n"
        );

        // At-cap: emitted whole, no stderr.
        let at = at_cap();
        assert_eq!(at.len(), MAX_LINEAGE_BYTES);
        assert!(lineage_output_within_ceiling(&at));
        let outcome = LineageOutcome::Rendered {
            rendered: at,
            material: SecretProfile::default(),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(emit_lineage_outcome(&outcome, &mut stdout, &mut stderr), 0);
        assert_eq!(stdout.len(), MAX_LINEAGE_BYTES);
        assert!(stderr.is_empty());

        // Broken pipe on write: 141, no stderr attempt.
        let outcome = LineageOutcome::Rendered {
            rendered: "x\n".to_string(),
            material: SecretProfile::default(),
        };
        let mut stderr = Vec::new();
        assert_eq!(
            emit_lineage_outcome(&outcome, &mut BrokenPipeWriter, &mut stderr),
            141
        );
        assert!(stderr.is_empty());

        // Broken pipe on flush: 141, no stderr attempt.
        let mut writer = FlushBrokenWriter { bytes: 0 };
        let mut stderr = Vec::new();
        assert_eq!(
            emit_lineage_outcome(&outcome, &mut writer, &mut stderr),
            141
        );
        assert!(stderr.is_empty());

        // Another write error: exact message, return 1.
        let mut stderr = Vec::new();
        assert_eq!(
            emit_lineage_outcome(&outcome, &mut OtherErrorWriter, &mut stderr),
            1
        );
        assert_eq!(
            String::from_utf8(stderr).expect("utf8"),
            "active: cannot write to stdout: disk full for test\n"
        );

        // Another write error and a failing stderr: still 1, no panic.
        assert_eq!(
            emit_lineage_outcome(&outcome, &mut OtherErrorWriter, &mut BrokenPipeWriter),
            1
        );

        // Refusal arms with a failing stderr stay 1 and emit nothing.
        for outcome in [
            LineageOutcome::Ceiling {
                material: SecretProfile::default(),
            },
            LineageOutcome::PathNotFound {
                reason: "missing".to_string(),
                redacted_path: "p".to_string(),
                material: SecretProfile::default(),
            },
            LineageOutcome::SecretBoundary {
                error: LineageError::SecretBoundary {
                    message: "boundary".to_string(),
                    redacted_path: "p".to_string(),
                },
                material: SecretProfile::default(),
            },
        ] {
            let mut stdout = Vec::new();
            assert_eq!(
                emit_lineage_outcome(&outcome, &mut stdout, &mut BrokenPipeWriter),
                1
            );
            assert!(stdout.is_empty());
        }
    }

    #[test]
    fn lineage_ceiling_profile_invariant() {
        // The ceiling constant and verdict take no budget-profile input.
        assert_eq!(MAX_LINEAGE_BYTES, 1_048_576);
        for _profile in ["strict", "interactive", "trusted", "omitted"] {
            assert!(lineage_output_within_ceiling(
                &"x".repeat(MAX_LINEAGE_BYTES)
            ));
            assert!(!lineage_output_within_ceiling(
                &"x".repeat(MAX_LINEAGE_BYTES + 1)
            ));
        }
    }

    #[test]
    fn lineage_e053_boundary_and_walk_divergence() {
        let error = LineageError::SecretBoundary {
            message: "secret boundary test".to_string(),
            redacted_path: "p".to_string(),
        };
        let outcome = LineageOutcome::SecretBoundary {
            error,
            material: SecretProfile::default(),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(emit_lineage_outcome(&outcome, &mut stdout, &mut stderr), 1);
        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8(stderr).expect("utf8"),
            "Error: E053: secret boundary test at path `p`\n"
        );
    }

    #[test]
    fn lineage_stderr_write_errors_exact() {
        let refusal = LineageOutcome::PathNotFound {
            reason: "missing".to_string(),
            redacted_path: "p".to_string(),
            material: SecretProfile::default(),
        };
        let mut stdout = Vec::new();
        assert_eq!(
            emit_lineage_outcome(&refusal, &mut stdout, &mut BrokenPipeWriter),
            1
        );
        assert!(stdout.is_empty());
    }

    #[test]
    fn lineage_debug_never_leaks_material() {
        let module = active_core::parse("s = secret(\"ab\")\n", "doc.active").expect("parse");
        let material = SecretProfile::analyze(&module);
        let outcomes = [
            LineageOutcome::Rendered {
                rendered: "ab".to_string(),
                material: material.clone(),
            },
            LineageOutcome::PathNotFound {
                reason: "ab".to_string(),
                redacted_path: "ab".to_string(),
                material: material.clone(),
            },
            LineageOutcome::SecretBoundary {
                error: LineageError::SecretBoundary {
                    message: "ab".to_string(),
                    redacted_path: "ab".to_string(),
                },
                material: material.clone(),
            },
            LineageOutcome::Ceiling {
                material: material.clone(),
            },
        ];
        for outcome in &outcomes {
            let debug = format!("{outcome:?}");
            assert!(!debug.contains("ab"), "{debug}");
            assert!(!debug.contains("secret"), "{debug}");
        }
    }
}
#[cfg(test)]
mod panic_isolation_tests {
    use super::join_worker;

    #[test]
    fn a_panicking_worker_becomes_a_coded_error() {
        // LANG-I-012: the CLI joins its workers through this helper, so a
        // panic in evaluation reports E030 and exit 1 instead of a bare
        // exit 101 with a trace.
        let handle = std::thread::spawn(|| -> anyhow::Result<()> { panic!("boom") });
        let err = join_worker(handle, "the command").expect_err("panic must not propagate");
        assert!(err.to_string().starts_with("E030"), "{err}");
        // The payload is not echoed: it can contain document text.
        assert!(!err.to_string().contains("boom"), "{err}");
    }

    #[test]
    fn a_clean_worker_result_passes_through() {
        let handle = std::thread::spawn(|| -> anyhow::Result<()> { Ok(()) });
        assert!(join_worker(handle, "the command").expect("clean").is_ok());
    }
}

#[cfg(test)]
mod lp41_unit_tests {
    use super::*;

    #[test]
    fn in_place_drift_is_detected() {
        let dir = std::env::temp_dir().join("active-cli-lp41-unit");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("doc.active");
        std::fs::write(&path, "one = 1\n").expect("write");
        assert!(verify_unchanged(&path, b"one = 1\n").is_ok());
        assert!(
            verify_unchanged(&path, b"one = 2\n").is_err(),
            "a changed in-place target must be refused"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(all(test, unix))]
mod lp41_unix_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_prepared_temp_stays_owner_only() {
        let dir = std::env::temp_dir().join("active-cli-lp41-mode");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("doc.active");
        std::fs::write(&path, b"old").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("mode");
        let prepared = prepare_write(&path, b"new").expect("prepare");
        let mode = std::fs::metadata(&prepared.path)
            .expect("temp metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the temp must stay owner-only");
        drop(prepared);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn atomic_write_restores_the_target_mode_after_the_rename() {
        let dir = std::env::temp_dir().join("active-cli-lp41-mode2");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("doc.active");
        std::fs::write(&path, b"old").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("mode");
        atomic_write(&path, b"new").expect("write");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "the target's mode is restored");
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod query_bounded_tests {
    use super::*;

    #[test]
    fn query_bounded_metadata_reads() {
        let directory =
            std::env::temp_dir().join(format!("active-query-reads-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("temp dir");
        let dir_path = directory.join("a-directory");
        std::fs::create_dir_all(&dir_path).expect("directory");
        assert!(matches!(
            read_bounded_utf8(&dir_path, 1024),
            BoundedRead::Reason(reason) if reason == "not a regular file"
        ));

        let invalid = directory.join("invalid.active");
        std::fs::write(&invalid, [0xFF, 0xFE]).expect("invalid");
        assert!(matches!(
            read_bounded_utf8(&invalid, 1024),
            BoundedRead::Reason(reason) if reason == "not valid UTF-8"
        ));

        let oversize = directory.join("oversize.active");
        std::fs::write(&oversize, b"0123456789").expect("oversize");
        assert!(matches!(
            read_bounded_utf8(&oversize, 8),
            BoundedRead::Oversize(10)
        ));

        // A file grown after the metadata check is caught by take(limit+1).
        let grown = read_bounded_reader(std::io::Cursor::new(vec![b'x'; 9]), 8, 8);
        assert!(matches!(grown, BoundedBytes::Oversize(9)));

        // Two roots each under the cap both parse even when their sum is
        // over it: the limit is per root, never aggregate.
        let left = directory.join("left.active");
        let right = directory.join("right.active");
        std::fs::write(&left, b"a = 1\n").expect("left");
        std::fs::write(&right, b"b = 2\n").expect("right");
        assert!(matches!(
            read_bounded_utf8(&left, 8),
            BoundedRead::Source(_)
        ));
        assert!(matches!(
            read_bounded_utf8(&right, 8),
            BoundedRead::Source(_)
        ));
        let _ = std::fs::remove_dir_all(&directory);
    }
}
