//! Full recursive-descent parser for the Active alpha.
//!
//! Supported surface language:
//! - `let name = expr`
//! - `[table]` blocks with `key = expr`
//! - top-level and nested `key = expr`
//! - `env.NAME ?: default`
//! - `secret("…")` / `secret(env.NAME)`
//! - integers, floats, bools, null, strings (single & double quoted)
//! - unit suffixes on numbers (`5s`, `512MiB`, `100/req/s` …) → Quantity nodes
//! - full string interpolation `"…${ident}…"` (and nested simple expressions)
//! - arrays `[ … ]`
//! - inline tables `{ k = v, … }`
//! - binary operators with correct precedence:
//!   `||` `&&` `==` `!=` `<` `<=` `>` `>=` `+` `-` `*` `/`
//! - unary `-` and `!`
//! - parentheses for grouping
//!
//! After parsing, a resolution pass turns Ident nodes that match `let`
//! bindings into Ref nodes and builds the dependency graph.

mod intern;
mod lexer;

use intern::IncludeIntern;
use std::cell::RefCell;
use std::rc::Rc;

pub(crate) use lexer::ESCAPED_DOLLAR;
pub(crate) use lexer::SENTINEL_POS;
pub use lexer::{Lexed, Lexer, Token, TokenKind};

/// Extract the span of a token.
fn span_of(tok: &Token) -> Span {
    Span {
        line: tok.line,
        column: tok.col,
        end_line: tok.end_line,
        end_column: tok.end_col,
    }
}

/// Parse an `@intent` payload as one string literal, mirroring the
/// language's escape rules (double-quoted: `\n \t \r \\ \" \0 \$`;
/// single-quoted: `\\ \'`; anything else kept verbatim). Unlike lexer
/// strings there is no healing inside comments: an unterminated
/// literal or trailing text is an error for E021.
fn parse_annotation_string(payload: &str) -> Result<String, String> {
    let mut chars = payload.chars().peekable();
    let quote = chars.next().ok_or("expected a string literal")?;
    if quote != '"' && quote != '\'' {
        return Err("expected a string literal".to_string());
    }
    let mut out = String::new();
    let mut escaped = false;
    for c in chars.by_ref() {
        if escaped {
            match (quote, c) {
                ('"', 'n') => out.push('\n'),
                ('"', 't') => out.push('\t'),
                ('"', 'r') => out.push('\r'),
                ('"', '0') => out.push('\0'),
                ('"', '$') => out.push('$'),
                (_, '\\') => out.push('\\'),
                ('"', '"') => out.push('"'),
                ('\'', '\'') => out.push('\''),
                _ => {
                    out.push('\\');
                    out.push(c);
                }
            }
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == quote {
            // Closing quote: only trailing whitespace may follow.
            for rest in chars.by_ref() {
                if !rest.is_whitespace() {
                    return Err("unexpected text after the string literal".to_string());
                }
            }
            return Ok(out);
        } else {
            out.push(c);
        }
    }
    Err("unterminated string literal".to_string())
}

/// Maximum expression nesting depth (parenthesized expressions, unary
/// operator chains, nested arrays, nested inline tables). A hard limit
/// that prevents stack exhaustion from pathological input — the
/// parser-side half of the execution budget (see C-037).
const MAX_EXPR_DEPTH: usize = 64;

/// Maximum structural (table/block) nesting depth. Bounds parser recursion
/// on pathological input; exceeding it is E011 (see C-037).
const MAX_BLOCK_DEPTH: usize = 64;

/// Maximum dotted segments in one table header. Dotted headers do not
/// consume the lexical block budget, so they need their own ceiling:
/// the recursive extraction/marking walks must never exhaust the stack.
/// 256 keeps the formatter's deep-header round-trip (70) and stays far
/// below the measured overflow threshold (~1000).
const MAX_TABLE_PATH_SEGMENTS: usize = 256;

/// Maximum schema-type nesting depth (`Array<Array<…>>`,
/// `Table { … Table { … } … }`). Bounds parser recursion on pathological
/// input; exceeding it is E004 (see C-037).
const MAX_SCHEMA_DEPTH: usize = 64;

/// Maximum branches in one schema disjunction (L-P10). A disjunction is
/// a human/agent contract, not a generated lookup table; the bound keeps
/// per-value validation (which trials every branch) and the parsed node
/// count finite. Exceeding it is E020.
const MAX_ONE_OF_BRANCHES: usize = 32;

/// Maximum members in one `Enum(...)` (L-P23). The member list is a
/// human/agent contract, not a generated lookup table; the bound keeps
/// the shared Match member set (and every arm comparison) finite.
/// Exceeding it is E020.
const MAX_ENUM_MEMBERS: usize = 4096;

/// Maximum diagnostics retained per parse. Bounds output (not input):
/// a kilobytes-long adversarial file can otherwise emit thousands of
/// identical errors (megabytes of stderr, an LSP publish storm per
/// keystroke, agent-log bloat) while staying fail-closed. The first
/// diagnostics — including the root-cause error — are retained in
/// emission order, so the cap only drops the pathological tail; the
/// parse still fails. Deterministic: emission order is deterministic.
///
/// Healing diagnostics (`module.healing`: H001/H003/W011) count against
/// the same budget as errors, through the same choke point
/// (`push_heal`/`extend_heal`). They are the same flood through a
/// different door — a comma-less array or a duplicate-key pile emits one
/// healing record per element — so a separate cap would only hide it
/// (see LANG-A-001 / LANG-A-901).
const MAX_PARSE_DIAGNOSTICS: usize = 1024;

/// Set when the shared diagnostic budget dropped at least one record.
/// The retained set gains a single synthetic notice so truncation is
/// visible, never silent; the parse still fails/behaves as before.
const TRUNCATED_CODE: &str = "W014";
const TRUNCATED_MESSAGE: &str =
    "further diagnostics truncated: the 1024-diagnostic output budget was reached";

use crate::convert::schema_extract::ExtractError;
use crate::diag::{thresholds, Diagnostic, Repair, RepairKind, Severity, Span};
use crate::ir::{NodeId, SchemaField, SemanticTag, *};
use crate::types::{ActiveType, Unit};
use crate::unify::{MergeCandidate, MergePriority, MergeSource, PendingMerge};
use indexmap::IndexMap;

/// Host-provided include source resolver (F-016): maps a canonical path
/// string to file content. Replaces ONLY the filesystem read; path
/// canonicalization, parent-escape policy, and trust verification around
/// the read are unchanged. `Err` surfaces exactly like a read failure.
///
/// The `arc_with_non_send_sync` lint is allowed here with justification:
/// the parser is single-threaded by construction and the FFI contract
/// confines modules to the calling thread, so this Arc is intra-thread
/// shared ownership (cheap cloning into sub-parsers), never cross-thread
/// sharing.
#[allow(clippy::arc_with_non_send_sync)]
pub type IncludeLoader = std::sync::Arc<dyn Fn(&str) -> Result<String, String>>;

/// Options controlling parsing and healing behavior.
#[derive(Clone)]
pub struct ParseOptions {
    /// When true, medium-confidence repairs (0.70–0.94) are applied and
    /// reported as warnings. When false (strict, the default), they are
    /// declined and the underlying syntax diagnostic stands.
    pub resilient: bool,
    /// When true, `include` statements are loaded from the filesystem
    /// (spec §2.7). False by default: string-based parsing stays hermetic
    /// (the fuzz harness depends on this). `parse_file` enables it.
    pub enable_includes: bool,
    /// When true (default), recorded includes are resolved and merged.
    /// `active-fmt` disables it so formatting preserves include statements
    /// alongside local keys instead of a composed tree.
    pub resolve_includes: bool,
    /// When true, include paths may be absolute or escape the including
    /// directory via `..`. False by default (E015 otherwise).
    pub allow_parent_escapes: bool,
    /// Maximum source bytes accepted (LANG-C-003). A zero field means the
    /// shipped default (see [`ParseOptions::resolve`]); disabling it takes
    /// the `UNLIMITED_PARSE_BYTES` sentinel. Parsing is linear in input
    /// size, so this is the primary total-work bound: it rejects an
    /// oversized body by metadata before a byte is allocated. 4 MiB is
    /// more than an order of magnitude above the largest real
    /// configuration in this repository (the biggest shipped fixture is
    /// ~250 KB) and still small enough that a hostile body cannot
    /// monopolize a serving thread.
    pub max_input_bytes: usize,
    /// Parse wall-clock base budget in milliseconds; 0 disables the clock
    /// entirely (LANG-C-003). The effective deadline is this base plus
    /// `PARSE_MS_PER_KIB` (30 ms) per KiB of input, so the bound scales
    /// with the document: a document near the size cap earns the time its
    /// own size justifies, and a hostile superlinear shape fails within a
    /// small multiple of that legitimate cost. Sampled in the lexer and
    /// the statement loop, so a pathological shape fails with E029
    /// instead of hanging the embedding thread.
    ///
    /// The default base is 100 ms (the same number as the evaluator's
    /// wall backstop). Measured on the reference machine, 1 MiB of
    /// `k = v` statements parses in ~0.82 s unoptimized and ~0.24 s
    /// optimized, against a 1 MiB budget of 30.8 s; the slowest shape
    /// measured (5,000 tables in 160 KB) takes ~3.0 s against a 4.9 s
    /// budget.
    pub max_wall_ms: u64,
    /// Parse-phase arena cap (LANG-C-003): the parser stops and fails
    /// once the arena reaches this many nodes, so a document cannot hand
    /// evaluation a 300k-node arena it will reject anyway. Deterministic
    /// (unlike the clock): the same document trips at the same point on
    /// every machine.
    pub max_nodes: usize,
    /// Host-provided source resolver consulted INSTEAD of the filesystem
    /// read when set (F-016). `None` preserves all legacy behavior.
    pub include_loader: Option<IncludeLoader>,
    /// Include pins loaded from a lockfile (L-P03). `None` leaves
    /// include resolution path-based; `Some` verifies every include's
    /// content against the pin (E041) and records the resolution.
    pub include_lock: Option<crate::provenance::IncludeLock>,
    /// Directory of the root document, canonical when available. File
    /// based parsers set it; it anchors the root-relative `resolved` path
    /// recorded in include pins, so a lockfile stays valid when the tree
    /// moves (L-P03). `None` records canonical absolute paths.
    pub root_dir: Option<std::path::PathBuf>,
    /// Content-addressed store root (L-P04). When set, every include's
    /// parsed bytes are stored by SHA-256. A store failure is W018 and
    /// never changes the evaluated tree.
    pub include_store: Option<std::path::PathBuf>,
    /// Diagnostic code for an include-loader failure (L-P28). `None` keeps
    /// E017; the sandbox sets E048 so an out-of-closure read is a sandbox
    /// refusal.
    pub include_error_code: Option<&'static str>,
}

/// Default parse input cap: 4 MiB (LANG-C-003). Above any real
/// configuration, and large enough to hold a 1 MB scalar literal plus the
/// rest of a document (spec/budgets.md §6 keeps such scalars ordinary).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Default parse wall-clock base budget in milliseconds (LANG-C-003).
/// The effective deadline adds `PARSE_MS_PER_KIB` (30 ms) per KiB of
/// input.
pub const DEFAULT_MAX_PARSE_WALL_MS: u64 = 100;
/// Default parse arena cap in nodes (LANG-C-003).
pub const DEFAULT_MAX_PARSE_NODES: usize = 1_000_000;

/// Explicit "no input cap" sentinel for [`ParseOptions::max_input_bytes`].
/// A zero means the shipped default under [`ParseOptions::resolve`].
pub const UNLIMITED_PARSE_BYTES: usize = usize::MAX;
/// Explicit "no parse clock" sentinel for [`ParseOptions::max_wall_ms`].
pub const UNLIMITED_PARSE_WALL_MS: u64 = u64::MAX;
/// Explicit "no arena cap" sentinel for [`ParseOptions::max_nodes`].
pub const UNLIMITED_PARSE_NODES: usize = usize::MAX;

impl ParseOptions {
    /// Every parse bound disabled, explicitly (the sentinel values, not
    /// zeros: a zero field means the shipped default under
    /// [`ParseOptions::resolve`]).
    pub fn unlimited() -> Self {
        Self {
            max_input_bytes: UNLIMITED_PARSE_BYTES,
            max_wall_ms: UNLIMITED_PARSE_WALL_MS,
            max_nodes: UNLIMITED_PARSE_NODES,
            ..ParseOptions::default()
        }
    }

    /// Resolve zero fields to their shipped default, so one meaning holds on
    /// every surface (LANG-C-015): a zero field is "use the default", never
    /// "disable". The sentinels stay unlimited.
    pub fn resolve(self) -> Self {
        let pick_b = |v: usize, d: usize| if v == 0 { d } else { v };
        let pick_m = |v: u64, d: u64| if v == 0 { d } else { v };
        Self {
            max_input_bytes: pick_b(self.max_input_bytes, DEFAULT_MAX_INPUT_BYTES),
            max_wall_ms: pick_m(self.max_wall_ms, DEFAULT_MAX_PARSE_WALL_MS),
            max_nodes: pick_b(self.max_nodes, DEFAULT_MAX_PARSE_NODES),
            ..self
        }
    }
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            resilient: false,
            enable_includes: false,
            resolve_includes: true,
            allow_parent_escapes: false,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_wall_ms: DEFAULT_MAX_PARSE_WALL_MS,
            max_nodes: DEFAULT_MAX_PARSE_NODES,
            include_loader: None,
            include_lock: None,
            root_dir: None,
            include_store: None,
            include_error_code: None,
        }
    }
}

impl ParseOptions {
    /// Strict defaults (const-compatible for test constants).
    pub const fn strict() -> Self {
        Self {
            resilient: false,
            enable_includes: false,
            resolve_includes: true,
            allow_parent_escapes: false,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_wall_ms: DEFAULT_MAX_PARSE_WALL_MS,
            max_nodes: DEFAULT_MAX_PARSE_NODES,
            include_loader: None,
            include_lock: None,
            root_dir: None,
            include_store: None,
            include_error_code: None,
        }
    }

    /// Resilient-mode defaults (const-compatible for test constants).
    pub const fn resilient_mode() -> Self {
        Self {
            resilient: true,
            enable_includes: false,
            resolve_includes: true,
            allow_parent_escapes: false,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_wall_ms: DEFAULT_MAX_PARSE_WALL_MS,
            max_nodes: DEFAULT_MAX_PARSE_NODES,
            include_loader: None,
            include_lock: None,
            root_dir: None,
            include_store: None,
            include_error_code: None,
        }
    }
}

pub fn parse(source: &str, name: &str) -> Result<Module, Vec<Diagnostic>> {
    parse_with(source, name, ParseOptions::default())
}

pub fn parse_with(
    source: &str,
    name: &str,
    options: ParseOptions,
) -> Result<Module, Vec<Diagnostic>> {
    let (module, errors) = parse_recovering(source, name, options);
    if errors.is_empty() {
        Ok(module)
    } else {
        Err(errors)
    }
}

/// Parse buffer text as if it were the file at `path`: `include`
/// statements resolve against the file's directory (spec §2.7), and
/// diagnostics carry the file's identity. The language server's
/// dirty-buffer path (C-043): unsaved edits analyze with the saved
/// file's include context. Includes are enabled regardless of the
/// passed options' `enable_includes` flag; every other option is
/// honored as given.
pub fn parse_text_with_file(
    source: &str,
    name: &str,
    options: ParseOptions,
    path: &std::path::Path,
) -> Result<Module, Vec<Diagnostic>> {
    let mut options = options;
    options.enable_includes = true;
    options.root_dir = root_dir_of(path, options.include_loader.is_some());
    let (module, errors) = parse_recovering_impl(source, name, options, Some(path), None);
    if errors.is_empty() {
        Ok(module)
    } else {
        Err(errors)
    }
}

/// Parse buffer text as above but always return the module, even
/// when diagnostics were recorded. Tooling (editor diagnostics on
/// broken files) needs the partial tree; crucially, the file context
/// is preserved so `include` statements never fall back to resolving
/// from the process working directory.
pub fn parse_text_recovering_with_file(
    source: &str,
    name: &str,
    options: ParseOptions,
    path: &std::path::Path,
) -> (Module, Vec<Diagnostic>) {
    let mut options = options;
    options.enable_includes = true;
    options.root_dir = root_dir_of(path, options.include_loader.is_some());
    parse_recovering_impl(source, name, options, Some(path), None)
}

/// Root directory for root-relative include pins (L-P03): the canonical
/// parent of the document when it exists, else its literal parent. A
/// loader-backed parse uses a lexical absolute parent instead, so loader
/// paths and the root share one (non-verbatim) Windows frame.
fn root_dir_of(path: &std::path::Path, lexical: bool) -> Option<std::path::PathBuf> {
    if lexical {
        return std::path::absolute(path)
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
    }
    path.canonicalize()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        .or_else(|| {
            std::path::absolute(path)
                .ok()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        })
}

/// Parse a file from the filesystem, resolving `include` statements
/// against the file's directory (spec §2.7). Includes are enabled
/// regardless of the passed options' `enable_includes` flag; every other
/// option is honored as given.
/// Read a document from disk under the input-size cap (LANG-C-003).
///
/// The metadata check runs BEFORE the read, so a hostile or accidental
/// multi-gigabyte file is rejected without allocating it. The
/// post-read cap inside `parse_recovering_impl` still binds, which covers
/// a file that grew between the stat and the read: no check/use gap.
fn read_document_file(
    path: &std::path::Path,
    max_input_bytes: usize,
) -> Result<String, Vec<Diagnostic>> {
    let file = path.to_string_lossy().into_owned();
    let unreadable = |e: std::io::Error| {
        vec![Diagnostic {
            severity: Severity::Error,
            code: "E017".into(),
            message: format!("cannot read file {}: {e}", path.display()),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: Some(file.clone()),
        }]
    };
    if max_input_bytes != 0 {
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.len() > max_input_bytes as u64 {
                return Err(vec![Diagnostic {
                    severity: Severity::Error,
                    code: "E029".into(),
                    message: format!(
                        "parse budget exceeded: input is {} bytes; the limit is {}",
                        meta.len(),
                        max_input_bytes
                    ),
                    path: None,
                    span: None,
                    repair: None,
                    confidence: 1.0,
                    file: Some(file),
                }]);
            }
        }
    }
    let mut src = String::new();
    {
        use std::io::Read;
        let file = std::fs::File::open(path).map_err(unreadable)?;
        if max_input_bytes == 0 {
            file.take(u64::MAX)
                .read_to_string(&mut src)
                .map_err(unreadable)?;
        } else {
            // Read one byte past the limit: the check is authoritative
            // even if the file grew between the metadata probe and the
            // read, and a hostile file cannot allocate without bound.
            // Saturating handles the `usize::MAX` unlimited sentinel.
            file.take(max_input_bytes.saturating_add(1) as u64)
                .read_to_string(&mut src)
                .map_err(unreadable)?;
        }
    }
    if max_input_bytes != 0 && src.len() > max_input_bytes {
        return Err(vec![Diagnostic {
            severity: Severity::Error,
            code: "E029".into(),
            message: format!(
                "parse budget exceeded: input is {} bytes; the limit is {}",
                src.len(),
                max_input_bytes
            ),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: Some(file.clone()),
        }]);
    }
    Ok(src)
}

pub fn parse_file_recovering(
    path: &std::path::Path,
    options: ParseOptions,
) -> Result<(Module, Vec<Diagnostic>), Vec<Diagnostic>> {
    let src = read_document_file(path, options.max_input_bytes)?;
    let mut options = options;
    options.enable_includes = true;
    options.root_dir = root_dir_of(path, options.include_loader.is_some());
    let (module, diagnostics) =
        parse_recovering_impl(&src, &path.to_string_lossy(), options, Some(path), None);
    Ok((module, diagnostics))
}

/// Parse a file strictly, discarding the partial module on any diagnostic.
///
/// The recovering twin above keeps that module for callers that must redact
/// diagnostics from the partial tree; this function is the one historical
/// entry point and delegates to it so the read/options/root/include path is
/// shared, never duplicated.
pub fn parse_file(
    path: &std::path::Path,
    options: ParseOptions,
) -> Result<Module, Vec<Diagnostic>> {
    let (module, diagnostics) = parse_file_recovering(path, options)?;
    if diagnostics.is_empty() {
        Ok(module)
    } else {
        Err(diagnostics)
    }
}

/// Parse a file with overlay enforcement (C-052): identical to
/// `parse_file`, but every `include` must carry a valid sibling
/// signature from `trusted` (E032 otherwise). Use with
/// `--trust-keys`; without it, `parse_file` preserves legacy
/// behavior exactly.
pub fn parse_file_with_trust(
    path: &std::path::Path,
    options: ParseOptions,
    trusted: &crate::sign::TrustedKeys,
) -> Result<Module, Vec<Diagnostic>> {
    let src = read_document_file(path, options.max_input_bytes)?;
    // Root verification first (LANG-C-007): with a trust set the receiver
    // authenticates the document it was handed, not only its includes. The
    // bytes read above are the bytes verified, so there is no check/use
    // window; includes verify their own reads the same way.
    verify_root_bytes(path, &src, trusted)?;
    let mut options = options;
    options.enable_includes = true;
    options.root_dir = root_dir_of(path, options.include_loader.is_some());
    let (module, errors) = parse_recovering_impl(
        &src,
        &path.to_string_lossy(),
        options,
        Some(path),
        Some(trusted.clone()),
    );
    if errors.is_empty() {
        Ok(module)
    } else {
        Err(errors)
    }
}

/// Verify a root document's already-read bytes against its sidecar
/// (LANG-C-007). Callers that hold the bytes (a buffer parse, a tool
/// verifying caller-supplied text) must never re-open the path: the
/// bytes verified are the bytes parsed.
fn verify_root_bytes(
    path: &std::path::Path,
    src: &str,
    trusted: &crate::sign::TrustedKeys,
) -> Result<(), Vec<Diagnostic>> {
    let label = path.to_string_lossy().into_owned();
    let root_failure = |code: &str, reason: String| {
        vec![Diagnostic {
            severity: Severity::Error,
            code: code.to_string(),
            message: reason,
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: Some(label.clone()),
        }]
    };
    let sidecar = crate::sign::read_sidecar(path, &label)
        .map_err(|failure| root_failure(failure.code, failure.message))?;
    crate::sign::verify_bytes(&label, &label, src.as_bytes(), &sidecar, trusted)
        .map_err(|failure| root_failure(failure.code, failure.message))?;
    Ok(())
}

/// Parse caller-supplied text as if it were the file at `path`, with
/// overlay enforcement: the same root verification as
/// [`parse_file_with_trust`], applied to the supplied bytes (never a
/// re-read of the path), then includes verified on their own reads.
pub fn parse_text_with_trust(
    source: &str,
    name: &str,
    options: ParseOptions,
    path: &std::path::Path,
    trusted: &crate::sign::TrustedKeys,
) -> Result<Module, Vec<Diagnostic>> {
    verify_root_bytes(path, source, trusted)?;
    let mut options = options;
    options.enable_includes = true;
    options.root_dir = root_dir_of(path, options.include_loader.is_some());
    let (module, errors) =
        parse_recovering_impl(source, name, options, Some(path), Some(trusted.clone()));
    if errors.is_empty() {
        Ok(module)
    } else {
        Err(errors)
    }
}

/// Parse and return the module even when diagnostics were recorded.
///
/// Tooling (editor diagnostics on broken files) and recovery tests need the
/// partial tree; `parse` stays the strict entry point that fails on any
/// error. Trivia and spans remain accurate for the parts that parsed.
pub fn parse_recovering(
    source: &str,
    name: &str,
    options: ParseOptions,
) -> (Module, Vec<Diagnostic>) {
    parse_recovering_impl(source, name, options, None, None)
}

/// Build the fail-closed result for a parse that exceeded a LANG-C-003
/// bound: one E029 diagnostic over an empty module. Every parse-budget
/// exit (input size, lexer clock, parser clock, arena cap) funnels through
/// here, so hosts see one stable shape regardless of which bound tripped.
fn parse_budget_exceeded(
    name: &str,
    root_file: Option<&std::path::Path>,
    message: String,
) -> (Module, Vec<Diagnostic>) {
    let mut module = Module::new(name);
    module.diagnostics.push(Diagnostic {
        severity: Severity::Error,
        code: "E029".into(),
        message,
        path: None,
        span: None,
        repair: None,
        confidence: 1.0,
        file: root_file.map(|p| p.to_string_lossy().into_owned()),
    });
    let diags = module.diagnostics.clone();
    (module, diags)
}

/// Parse wall budget per KiB of input, in milliseconds (LANG-C-003).
/// Parsing is linear in the document's own input bytes, so the deadline
/// scales with the legal input: a tiny document gets no more than the
/// base budget, while a document near the size cap gets the time its own
/// size justifies.
///
/// The rate is calibrated against the slowest shipped shape rather than
/// the average: table-dense documents (one snapshot of the enclosing
/// field map per child table) measure 18.6 ms/KiB unoptimized at 5,000
/// tables on the reference machine, against 0.7-2.0 ms/KiB for flat keys,
/// strings, arrays, and interpolation-heavy input. 30 ms/KiB is ~1.6x the
/// slowest measured cost and an order of magnitude above the rest, so a
/// linear parse never trips the clock on any build; the clock stays a
/// backstop against superlinear work, and the size and node caps remain
/// the primary, deterministic bounds.
pub const PARSE_MS_PER_KIB: u64 = 30;

/// Total parse wall budget for an input of `input_bytes`, in
/// milliseconds: the configured base plus the size-scaled allowance.
/// `0` means the bound is disabled.
pub fn parse_wall_budget_ms(max_wall_ms: u64, input_bytes: usize) -> u64 {
    if max_wall_ms == 0 {
        return 0;
    }
    let kib = (input_bytes as u64).div_ceil(1024);
    max_wall_ms.saturating_add(kib.saturating_mul(PARSE_MS_PER_KIB))
}

/// Start of the parse's wall-clock accounting, or `None` when the clock is
/// disabled (`max_wall_ms == 0`) or the target has no monotonic clock
/// (wasm32-unknown-unknown, miri). The deadline is derived from this
/// anchor plus the budget for the bytes charged so far, so a document that
/// pulls in includes earns the time its own total size justifies instead
/// of a budget sized by its root alone.
fn parse_wall_anchor(max_wall_ms: u64) -> Option<std::time::Instant> {
    if max_wall_ms == 0 || !crate::eval::Budget::wall_supported() {
        return None;
    }
    Some(std::time::Instant::now())
}

fn parse_recovering_impl(
    source: &str,
    name: &str,
    options: ParseOptions,
    root_file: Option<&std::path::Path>,
    trust: Option<crate::sign::TrustedKeys>,
) -> (Module, Vec<Diagnostic>) {
    // One meaning for a zero field on every surface (LANG-C-015): zero is
    // the shipped default; the UNLIMITED_PARSE_* sentinels disable a bound.
    let options = options.resolve();
    // Input-size cap first (LANG-C-003): parsing is linear in size, so
    // this bounds total work before a byte is lexed. Without it a peer
    // can hand the embedder an arbitrarily large body and pin the
    // serving thread.
    // L-P12: the desugar pass charges emitted nodes against this cap, so
    // capture it before `options` moves into the parser (0 = uncapped).
    let parse_node_cap = options.max_nodes;
    if options.max_input_bytes != 0 && source.len() > options.max_input_bytes {
        return parse_budget_exceeded(
            name,
            root_file,
            format!(
                "parse budget exceeded: input is {} bytes; the limit is {}",
                source.len(),
                options.max_input_bytes
            ),
        );
    }
    let wall_base_ms = options.max_wall_ms;
    let wall_anchor = parse_wall_anchor(wall_base_ms);
    let wall_budget_ms = parse_wall_budget_ms(options.max_wall_ms, source.len());
    let deadline = wall_anchor
        .and_then(|anchor| anchor.checked_add(std::time::Duration::from_millis(wall_budget_ms)));
    let mut lexer = Lexer::new(source);
    lexer.deadline = deadline;
    let mut lexed = lexer.tokenize();
    if lexed.budget_exceeded {
        return parse_budget_exceeded(
            name,
            root_file,
            format!(
                "parse budget exceeded: the {wall_budget_ms} ms parse wall budget was reached while lexing"
            ),
        );
    }
    let n_comments = lexed.comments.len();
    // Root comments stamp with the session file (None for string
    // input): annotation block scans match on (line, file), so the
    // stamp must equal `current_file_name()` during the root parse.
    let root_stamp = root_file.map(|p| p.to_string_lossy().into_owned());
    let source_text = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut line_starts = vec![0usize];
    for (index, ch) in source_text.char_indices() {
        if ch == '\n' {
            line_starts.push(index + 1);
        }
    }
    let mut parser = Parser {
        tokens: lexed.tokens,
        pos: 0,
        source: source_text.to_string(),
        line_starts,
        module: Module::new(name),
        errors: Vec::new(),
        secret_literals: crate::secret::SecretRedactor::new(),
        ident_scopes: Vec::new(),
        binder_occurrences: std::collections::HashSet::new(),
        match_scrutinee_nodes: std::collections::HashSet::new(),
        ref_spellings: std::collections::HashMap::new(),
        parent_field_scopes: Vec::new(),
        depth: 0,
        diag_truncated: false,
        errors_truncated: false,
        healing_truncated: false,
        options,
        block_depth: 0,
        value_table_depth: 0,
        schema_depth: 0,
        schema_context: SchemaContext::OrdinaryNested,
        comments: lexed.comments,
        comment_files: vec![root_stamp; n_comments],
        statements: Vec::new(),
        blocks: Vec::new(),
        current_path: Vec::new(),
        brace_tables: 0,
        indent_tables: 0,
        current_file: root_file.map(|p| p.to_path_buf()),
        current_lexical_file: root_file.map(|p| p.to_path_buf()),
        include_intern: Rc::new(RefCell::new(IncludeIntern::default())),
        include_stack: Vec::new(),
        includes_resolved: 0,
        included_bytes: 0,
        wall_anchor,
        wall_base_ms,
        wall_bytes: source.len(),
        wall_budget_ms,
        ticks: 0,
        budget_violation: None,
        in_include: false,
        in_profile: false,
        array_depth: 0,
        binding_spliced: std::collections::HashSet::new(),
        pending_profiles: Vec::new(),
        trust,
        merge_scopes: Vec::new(),
    };
    parser.module.source_sha256 = crate::provenance::sha256_hex(source.as_bytes());
    parser.module.source_text = source.to_string();
    // L-P12: the desugar pass charges emitted nodes against the parse-phase
    // arena cap, so it needs the resolved value here (0 = uncapped).
    parser.module.parse_node_cap = parse_node_cap;
    // Lexer diagnostics carry no file; stamp the session file (includes
    // attribute their own file when their sub-parse runs).
    let lex_file = parser.current_file_name();
    for d in lexed.errors.iter_mut().chain(lexed.repairs.iter_mut()) {
        if d.file.is_none() {
            d.file = lex_file.clone();
        }
    }
    parser.extend_heal(lexed.repairs);
    parser.extend_diags(lexed.errors);
    if lexed.errors_truncated {
        parser.errors_truncated = true;
        parser.diag_truncated = true;
    }
    parser.parse_document();
    // Parse budget (LANG-C-003): a bound that tripped mid-document left a
    // prefix arena that is not a document. Fail closed with the single
    // E029 rather than handing evaluation a truncated tree.
    if let Some(message) = parser.budget_violation.take() {
        return parse_budget_exceeded(name, root_file, message);
    }
    // Schema extraction before graph build: `schema` tables leave value
    // fields for the schema tree (spec §2.10), so neither sibling
    // resolution nor evaluation ever sees them as data.
    parser.extract_schemas();
    // Dependency metadata leaves value fields the same way (spec §2.11).
    parser.extract_depends_on();
    parser.scrub_repeated_metadata();
    // Mode marker resolution (PROPOSAL §0.2, Phase M): reads the
    // `active_mode` marker but leaves it as data (self-describing
    // documents carry the marker into evaluated JSON).
    parser.resolve_mode();
    // Capability declarations (PROPOSAL §3.5, CHECKLIST CAP.001).
    parser.resolve_capabilities();
    parser.attach_trivia();
    parser.module.source_style = if parser.indent_tables > parser.brace_tables {
        Style::Indent
    } else {
        Style::Brace
    };
    parser.module.mixed_syntax = parser.brace_tables > 0 && parser.indent_tables > 0;
    parser.build_graph();
    parser.module.resolved_spellings = std::mem::take(&mut parser.ref_spellings);
    parser.record_include_sources();
    // Shared diagnostic budget: make any truncation visible in the
    // retained set (LANG-A-001/A-901), after every channel has merged.
    parser.finalize_diagnostics();
    // SOLID-012: parse messages interpolate authored identifiers (profile,
    // check, schema-type, tag names). Redact them against the static
    // secret literals before the caller prints or embeds the diagnostic.
    parser.collect_secret_literals();
    parser.redact_parse_diagnostics();
    (parser.module, parser.errors)
}

// Test-only step counter for the sentinel position resolution
// (SOLID-002). The reproduction proves the resolution is linear; the
// negative control swaps in the old backward scan and the count blows
// up quadratically.
#[cfg(test)]
thread_local! {
    static POS_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_pos_steps() {
    POS_STEPS.with(|steps| steps.set(0));
}

#[cfg(test)]
fn pos_steps() -> u64 {
    POS_STEPS.with(std::cell::Cell::get)
}

// Test-only count of budget checks made inside the trivia attachment
// scans (SOLID-003). The regression asserts the inner scans actually
// consult the budget; the negative control removes those calls and the
// count collapses to zero.
#[cfg(test)]
thread_local! {
    static ATTACH_BUDGET_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_attach_budget_checks() {
    ATTACH_BUDGET_CHECKS.with(|checks| checks.set(0));
}

#[cfg(test)]
fn attach_budget_checks() -> u64 {
    ATTACH_BUDGET_CHECKS.with(std::cell::Cell::get)
}

/// Resolve sentinel entries once, in one linear pass: a marked entry
/// inherits the nearest preceding real position (`None` before the
/// first), because marks must never reach line/column arithmetic. The
/// old per-character backward scan was O(n) per lookup and O(n²) over an
/// all-sentinel string (SOLID-002); callers now resolve once and index.
fn resolve_positions(pos: &[(u32, u32)]) -> Vec<Option<(u32, u32)>> {
    let mut resolved = Vec::with_capacity(pos.len());
    let mut last = None;
    for &entry in pos {
        #[cfg(test)]
        POS_STEPS.with(|steps| steps.set(steps.get() + 1));
        if entry != SENTINEL_POS {
            last = Some(entry);
        }
        resolved.push(last);
    }
    resolved
}

/// Compute each comment's normative attachment (spec/dual-syntax.md §7.2)
/// and store it in the module's trivia list.
impl Parser {
    fn attach_trivia(&mut self) {
        let comments = std::mem::take(&mut self.comments);
        // Kept aligned with `comments` (taken together): files stamp
        // every comment so attachment matches (line, file).
        let comment_files = std::mem::take(&mut self.comment_files);
        let statements = std::mem::take(&mut self.statements);
        let blocks = std::mem::take(&mut self.blocks);

        let mut trivia = Vec::with_capacity(comments.len());
        for ((text, span), file) in comments.into_iter().zip(comment_files) {
            // Attachment scans every statement; sample the parse clock so
            // a comment flood cannot run past the wall budget.
            if self.check_parse_budget() {
                break;
            }
            let Some(attachment) = self.attach_one(&span, &file, &statements, &blocks) else {
                break;
            };
            trivia.push(TriviaComment {
                text,
                span,
                attachment,
                file,
            });
        }
        self.module.trivia = trivia;
    }

    /// A budget check inside the attachment scans: the top-level
    /// per-comment check is not enough when one comment can scan every
    /// block and statement (SOLID-003).
    fn attach_budget_check(&mut self) -> bool {
        #[cfg(test)]
        ATTACH_BUDGET_CHECKS.with(|checks| checks.set(checks.get() + 1));
        self.check_parse_budget()
    }

    /// The best statement by start line (`prefer_max`) among those the
    /// predicate keeps, sampling the budget each iteration. `None` means
    /// either no match or a budget trip; the caller distinguishes them by
    /// `budget_violation`.
    fn best_statement<'a>(
        &mut self,
        stmts: &'a [StmtInfo],
        prefer_max: bool,
        mut keep: impl FnMut(&StmtInfo) -> bool,
    ) -> Option<&'a StmtInfo> {
        let mut best: Option<&'a StmtInfo> = None;
        for stmt in stmts {
            if self.attach_budget_check() {
                return None;
            }
            if !keep(stmt) {
                continue;
            }
            let better = match best {
                None => true,
                Some(previous) => {
                    if prefer_max {
                        stmt.start_line >= previous.start_line
                    } else {
                        stmt.start_line < previous.start_line
                    }
                }
            };
            if better {
                best = Some(stmt);
            }
        }
        best
    }

    /// Whether any statement matches, sampling the budget each iteration.
    /// `None` is a budget trip.
    fn any_statement(
        &mut self,
        stmts: &[StmtInfo],
        mut keep: impl FnMut(&StmtInfo) -> bool,
    ) -> Option<bool> {
        for stmt in stmts {
            if self.attach_budget_check() {
                return None;
            }
            if keep(stmt) {
                return Some(true);
            }
        }
        Some(false)
    }

    fn attach_one(
        &mut self,
        span: &Span,
        file: &Option<String>,
        stmts: &[StmtInfo],
        blocks: &[BlockInfo],
    ) -> Option<Attachment> {
        let line = span.line;
        let level = span.column.saturating_sub(1) as usize;

        // Rule 1: after code on the same line as any statement — either the
        // line the statement begins on (a table header, `[app] # note`) or
        // the line it ends on (a multi-line value). Same file only:
        // line numbers repeat across includes.
        let trailing = self.best_statement(stmts, true, |s| {
            &s.file == file && (s.start_line == line || s.end_line == line)
        });
        if self.budget_violation.is_some() {
            return None;
        }
        if let Some(stmt) = trailing {
            return Some(Attachment::Trailing(qualified(&stmt.path, &stmt.key)));
        }

        // Determine the comment's block (spec §7.1): the innermost block
        // that still owns the comment's line, preferring one whose body is
        // at exactly the comment's own indentation level.
        let owner = self.owning_block(line, level, file, stmts, blocks);
        if self.budget_violation.is_some() {
            return None;
        }
        if let Some(b) = &owner {
            // A comment immediately before a repeated header of the same
            // table leads that header (L-P09 phase 3). Without this it
            // would attach to the first key of the new body, moving an
            // annotation (`@ai_immutable`) off the table path.
            let next_after =
                self.best_statement(stmts, false, |s| &s.file == file && s.start_line > line);
            if self.budget_violation.is_some() {
                return None;
            }
            if let Some(stmt) = next_after {
                if qualified(&stmt.path, &stmt.key) == b.path {
                    return Some(Attachment::Leading(b.path.clone()));
                }
            }
            // Rule 2: any statement (including a nested table header)
            // follows within the same block.
            let in_block = self.best_statement(stmts, false, |s| {
                &s.file == file && s.start_line > line && s.path == b.path
            });
            if self.budget_violation.is_some() {
                return None;
            }
            if let Some(stmt) = in_block {
                return Some(Attachment::Leading(qualified(&stmt.path, &stmt.key)));
            }
            // Rule 3: trailing comment of that block.
            return Some(Attachment::TrailingBlock(b.path.clone()));
        }

        // Rule 2 at document level, then rule 4.
        let document = self.best_statement(stmts, false, |s| {
            &s.file == file && s.start_line > line && s.path.is_empty()
        });
        if self.budget_violation.is_some() {
            return None;
        }
        if let Some(stmt) = document {
            return Some(Attachment::Leading(qualified(&stmt.path, &stmt.key)));
        }
        Some(Attachment::TrailingDocument)
    }

    /// The innermost block owning `line` at indentation `level`, per §7.1.
    fn owning_block(
        &mut self,
        line: u32,
        level: usize,
        file: &Option<String>,
        stmts: &[StmtInfo],
        blocks: &[BlockInfo],
    ) -> Option<BlockInfo> {
        // Score prefers, in order: a block with a statement after the
        // comment (that statement is the comment's leading target, Rule 2),
        // an exact indentation-level match, the innermost block (deepest
        // path), a deeper indentation level, then a later start.
        //
        // The first component is what keeps a comment between two sibling
        // blocks attached to the ENCLOSING block, so Rule 2 can find the
        // following header. Without it a brace-style nested block (same
        // indentation as its parent) wins and the comment re-attaches
        // inside that block on the next parse (fuzz seeds crash-8e989b62 /
        // crash-d1726a54).
        fn score(b: &BlockInfo, level: usize, has_following: bool) -> (u8, u8, usize, usize, u32) {
            (
                if has_following { 1 } else { 0 },
                if b.level == level { 1 } else { 0 },
                b.path.matches('.').count(),
                b.level,
                b.start_line,
            )
        }
        let mut best: Option<&BlockInfo> = None;
        for b in blocks {
            if self.attach_budget_check() {
                return None;
            }
            if &b.file != file || b.start_line > line {
                continue;
            }
            // The block owns lines up to the next statement at or above its
            // own level *after this comment*.
            let next_sibling = self.best_statement(stmts, false, |s| {
                &s.file == file && s.start_line > line && s.level <= b.level
            });
            if self.budget_violation.is_some() {
                return None;
            }
            let next_sibling = next_sibling.map(|s| s.start_line).unwrap_or(u32::MAX);
            if line >= next_sibling {
                continue;
            }
            let has_following = self.any_statement(stmts, |s| {
                &s.file == file && s.start_line > line && s.path == b.path
            })?;
            let better = match best {
                None => true,
                Some(prev) => {
                    let prev_following = self.any_statement(stmts, |s| {
                        &s.file == file && s.start_line > line && s.path == prev.path
                    })?;
                    score(b, level, has_following) >= score(prev, level, prev_following)
                }
            };
            if better {
                best = Some(b);
            }
        }
        best.cloned()
    }
}

/// The fully qualified key of a statement (`table.key`, or just `key` at
/// document level) — the identity comments attach to.
fn qualified(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

/// Validate and split a patch path (`a.b[0].c`) into segments.
/// Keys follow identifier syntax (ASCII letter or `_` first, then ASCII
/// alphanumerics or `_`); an index suffix `[n]` may repeat (`a[0][1]`
/// walks nested arrays). Empty paths/segments, malformed brackets, and
/// non-integer indices are E019 at parse time; missing targets are W004
/// at apply.
pub fn validate_patch_path(path: &str) -> Result<Vec<PathSeg>, String> {
    fn is_key(s: &str) -> bool {
        let mut chars = s.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
            _ => return false,
        }
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }
    if path.is_empty() {
        return Err("empty path".into());
    }
    let mut segs = Vec::new();
    for part in path.split('.') {
        if part.is_empty() {
            return Err("empty segment".into());
        }
        // Split `key`, `key[0]`, `key[0][1]` (multi-index, applied left
        // to right).
        let mut rest = part;
        let key_end = rest.find('[').unwrap_or(rest.len());
        let key = &rest[..key_end];
        if !is_key(key) {
            return Err(format!("invalid key `{key}` in segment `{part}`"));
        }
        segs.push(PathSeg::Key(key.to_string()));
        rest = &rest[key_end..];
        while !rest.is_empty() {
            if !rest.starts_with('[') {
                return Err(format!("unexpected text in segment `{part}`"));
            }
            let close = rest
                .find(']')
                .ok_or_else(|| format!("unclosed bracket in segment `{part}`"))?;
            let idx: usize = rest[1..close]
                .parse()
                .map_err(|_| format!("array index must be a non-negative integer in `{part}`"))?;
            segs.push(PathSeg::Index(idx));
            rest = &rest[close + 1..];
        }
    }
    Ok(segs)
}

/// One segment of a patch path (spec §2.9): a table key, optionally
/// followed by an array index (`servers[0]` lexes as Key+Index).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSeg {
    Key(String),
    Index(usize),
}
/// One body's key → node map. See [`SharedFields`].
type FieldMap = indexmap::IndexMap<String, NodeId>;

/// A body's fields behind shared ownership.
///
/// A nested table snapshots its enclosing map for parent fallback
/// (LANG-A-002) by sharing it, so starting a child is O(1) instead of
/// copying every key of the parent: a wide document with N sibling tables
/// under a parent of K keys used to cost O(N·K) string copies (measured
/// 11.35 ms/KiB at 5,000 tables versus 0.43 ms/KiB for the same keys in
/// one table, P-001). Mutation goes through [`std::rc::Rc::make_mut`],
/// which copies only while a snapshot is alive; snapshots are popped
/// before the enclosing map is extended, so the copy-on-write does not
/// fire on the hot path.
type SharedFields = std::rc::Rc<FieldMap>;

/// Take the owned map back from [`SharedFields`], copying only if a
/// snapshot still holds it (it cannot at body end: snapshots are popped
/// before the table node is built).
fn own_fields(fields: SharedFields) -> FieldMap {
    std::rc::Rc::try_unwrap(fields).unwrap_or_else(|shared| (*shared).clone())
}

/// The schema-placement state (L-P22): exactly five states replace the live
/// `root_schema` boolean for every placement decision (spec/grammar.md
/// §2.10, spec/validation.md §12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaContext {
    /// The effective root schema of the local document.
    RootLocal,
    /// The root schema of an included document.
    RootIncluded,
    /// The root entries of a contract table, wherever the contract sits.
    ContractRoot,
    /// Any table nested inside a contract (OneOf/Array tables included).
    InContractNested,
    /// Any other nested schema table (OneOf/Array tables included).
    OrdinaryNested,
}

impl SchemaContext {
    /// A contract annotation is admitted at the document roots and in any
    /// ordinary nested table; a contract cannot declare a contract.
    fn admits_contract(self) -> bool {
        matches!(
            self,
            SchemaContext::RootLocal | SchemaContext::RootIncluded | SchemaContext::OrdinaryNested
        )
    }

    /// A check block is admitted only at the root schema and a contract root.
    fn admits_check(self) -> bool {
        matches!(self, SchemaContext::RootLocal | SchemaContext::ContractRoot)
    }

    /// Whether this context is inside a contract (a leaf `default` is E020).
    fn in_contract(self) -> bool {
        matches!(
            self,
            SchemaContext::ContractRoot | SchemaContext::InContractNested
        )
    }
}

/// The parsed entries of one schema table, including its reserved entries.
struct ParsedSchema {
    fields: IndexMap<String, NodeId>,
    closed: bool,
    meta: crate::ir::SchemaMeta,
    checks: Vec<crate::ir::CheckRule>,
    contracts: Vec<crate::ir::Contract>,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    /// The source text (BOM-stripped), for slicing authored predicates.
    source: String,
    /// Byte offset of each source line, so predicate slicing is O(rule).
    line_starts: Vec<usize>,
    module: Module,
    errors: Vec<Diagnostic>,
    /// Literal `secret(...)` texts seen by this parse (includes included).
    /// Parse diagnostics redact their interpolated identifiers against
    /// this set before a module exists (SOLID-012). A runtime env value
    /// is unknowable at parse time and stays out.
    secret_literals: crate::secret::SecretRedactor,
    /// Stack of per-scope (owning key, Ident node id) pairs, used to resolve
    /// sibling-key references (e.g. `can_scale = !is_prod` inside the same
    /// table). The owning key prevents a key's own value from resolving to
    /// itself.
    ident_scopes: Vec<Vec<(String, NodeId)>>,
    /// Node ids of `Ident` occurrences a comprehension binder owns. Every
    /// `Ident` registers as a sibling-reference candidate, but inside an
    /// element expression the binder shadows a sibling key of the same name
    /// (L-P12), so `resolve_sibling_refs` leaves these as `Ident` for the
    /// desugar pass instead of rewriting them to `Ref`.
    binder_occurrences: std::collections::HashSet<NodeId>,
    /// Node ids of the root-anchored scrutinee Idents of `Node::Match`
    /// (L-P23). The generic graph-build Ident arm must not resolve these
    /// through bindings or sibling scopes; the Match arm resolves them
    /// against the document root exactly once.
    match_scrutinee_nodes: std::collections::HashSet<NodeId>,
    /// The authored spelling of each `Ident` the parser rewrote to a `Ref`
    /// (L-P12). A bare `x` and a dotted `a.x` both become `Ref` nodes, but a
    /// comprehension binder shadows only the former; without the spelling a
    /// shadow rewrite cannot tell `a.x` from a read of the binder.
    ref_spellings: std::collections::HashMap<NodeId, String>,
    /// Enclosing tables' field maps, innermost last. Lets a nested table
    /// reference a key defined in an enclosing table (LANG-A-002 parent
    /// fallback): `[t] x = a` resolves `a` from the root when `t` has no
    /// sibling `a`. Snapshots are taken when the nested body starts, so
    /// they hold every key declared above it.
    parent_field_scopes: Vec<SharedFields>,
    /// Current expression nesting depth, guarded by MAX_EXPR_DEPTH.
    depth: usize,
    /// Set when the shared diagnostic budget (errors + healing) dropped
    /// at least one record; the finalize pass then appends one visible
    /// truncation notice (LANG-A-001/A-901).
    diag_truncated: bool,
    /// Which channel actually lost records. The W014 notice must land in the
    /// list the caller receives: errors on a failed parse (the module is
    /// discarded), healing on a successful one. A fatal error flood or a
    /// lexer cap is otherwise silently truncated (LANG-A-001 class).
    errors_truncated: bool,
    healing_truncated: bool,
    /// Healing mode for this parse.
    options: ParseOptions,
    /// Current block nesting depth, guarded by MAX_BLOCK_DEPTH.
    block_depth: usize,
    /// Current schema-type nesting depth (`Array<…>` / `Table {…}`),
    /// guarded by MAX_SCHEMA_DEPTH. Schema recursion bypasses both the
    /// expression and block guards, so it needs its own counter.
    /// Current value-table nesting depth (`{ ... }` and indented
    /// bodies). A root schema must be at depth zero; a schema inside any
    /// value table is not the document's root schema.
    value_table_depth: usize,
    schema_depth: usize,
    /// Schema placement state (L-P22): root, contract root or nested.
    schema_context: SchemaContext,
    /// Comments from the lexer, awaiting attachment computation.
    comments: Vec<(String, Span)>,
    /// Source file per comment, parallel to `comments`: `None` for the
    /// root document, `Some` for included files (C-033). Lines repeat
    /// across files, so annotation block scans must match on
    /// (line, file) — never bare lines.
    comment_files: Vec<Option<String>>,
    /// Statement records used for comment attachment (spec §7).
    statements: Vec<StmtInfo>,
    /// Block (table) records used for comment attachment (spec §7).
    blocks: Vec<BlockInfo>,
    /// Enclosing table path while parsing.
    current_path: Vec<String>,
    /// Counts of brace-style and indentation-style table declarations.
    brace_tables: usize,
    indent_tables: usize,
    /// File currently being parsed (None for string input). Diagnostics
    /// record it; include paths resolve against its directory.
    current_file: Option<std::path::PathBuf>,
    /// The same file in the include loader's lexical frame (the path the
    /// host knows). Filesystem parses mirror `current_file`; loader
    /// parses keep the virtual spelling so nested callbacks stay
    /// relative and cwd-independent.
    current_lexical_file: Option<std::path::PathBuf>,
    /// Per-parse include interning (L-P32): source bytes by canonical
    /// path and lexed streams by content hash. Shared with sub-parsers.
    include_intern: Rc<RefCell<IncludeIntern>>,
    /// Canonicalized files on the include stack (cycle detection, C-025).
    include_stack: Vec<std::path::PathBuf>,
    /// Includes resolved so far in this parse (LANG-C-002): a diamond
    /// or a fan-out graph re-reads the same file, so depth alone does
    /// not bound the work. Each successful resolution counts.
    includes_resolved: usize,
    /// Bytes read through includes so far in this parse.
    included_bytes: usize,
    /// Start of the wall-clock accounting (LANG-C-003), or `None` when the
    /// clock is off (base 0, clock-less target). The deadline slides with
    /// the bytes charged so far: `anchor + budget(wall_bytes)`.
    wall_anchor: Option<std::time::Instant>,
    /// Configured base budget in milliseconds (the `max_wall_ms` option).
    wall_base_ms: u64,
    /// Bytes charged to the wall budget: the root source plus every
    /// included source read so far. Includes are parsed under the same
    /// clock, so their bytes extend the budget they consume.
    wall_bytes: usize,
    /// Current effective budget in milliseconds, recomputed whenever
    /// `wall_bytes` grows. Carried for the diagnostic message (0 =
    /// disabled).
    wall_budget_ms: u64,
    /// Statement-loop iterations since this parser started; the sampling
    /// divisor for the wall-clock check.
    ticks: u32,
    /// Set to the E029 message once a parse budget trips, so one
    /// pathological document yields one diagnostic rather than a flood.
    /// Doubles as the halt latch: every enclosing statement loop unwinds
    /// without emitting follow-on syntax errors, and
    /// `parse_recovering_impl` returns the fail-closed module instead of
    /// the partial one.
    budget_violation: Option<String>,
    /// True while parsing an included file: `let` bindings use
    /// first-wins (local) semantics instead of overwriting.
    in_include: bool,
    /// True while parsing a profile body: `schema` tables are E020
    /// there (profiles merge values; the root schema validates).
    in_profile: bool,
    /// Array nesting depth: `schema` blocks are E020 inside array
    /// elements (spec §2.10) — element types use `Array<T>`, so inline
    /// metadata blocks would only evade schema extraction and leak
    /// `"schema": null` into exports.
    array_depth: usize,
    /// Binding names contributed by includes (module-global). A local
    /// `let` clears its mark, so later includes skip it (local-wins)
    /// while earlier-only names cascade.
    binding_spliced: std::collections::HashSet<String>,
    /// Profile scopes awaiting the final resolution pass: their ident
    /// nodes plus a copy of their fields. Resolved after the document
    /// root completes so profiles see root keys (forward-safe).
    pending_profiles: Vec<ProfileScope>,
    /// Trusted overlay keys (C-052): when set, every `include` load
    /// must carry a valid sibling signature from this set (E032
    /// otherwise). `None` preserves all legacy behavior.
    trust: Option<crate::sign::TrustedKeys>,
    /// Deferred same-priority merge candidates, one vector per open
    /// scope (L-P09). The innermost scope receives records; the vector is
    /// attached to the scope's table node once that node exists.
    merge_scopes: Vec<Vec<PendingMerge>>,
}

impl Parser {
    /// The dotted path of the enclosing table (empty at document level).
    fn path_str(&self) -> String {
        self.current_path.join(".")
    }

    /// Open a merge scope before parsing a table body (L-P09). `profile`
    /// marks a body inside a profile block (a separate namespace).
    fn push_merge_scope(&mut self) {
        self.merge_scopes.push(Vec::new());
    }

    /// Attach the closed scope's deferred merges to its table node and
    /// make every later candidate a dependency of that node, so the
    /// evaluator has their values when it applies the merge.
    fn attach_merge_scope(&mut self, node: NodeId) {
        let Some(pending) = self.merge_scopes.pop() else {
            return;
        };
        if pending.is_empty() {
            return;
        }
        for entry in &pending {
            for candidate in entry.candidates.iter().skip(1) {
                self.module.add_edge(candidate.node, node);
            }
        }
        self.module.merge_pending.insert(node, pending);
    }

    /// True for contract nodes, which merge by schema rules rather than
    /// by value unification.
    fn is_contract(&self, id: NodeId) -> bool {
        matches!(
            self.module.get(id),
            Some(Node::SchemaTable { .. } | Node::SchemaField { .. } | Node::SchemaArray { .. })
        )
    }

    /// Record two same-priority candidates the parser cannot compare.
    /// The existing node stays in the tree (first in source order); the
    /// evaluator unifies their values once evaluation produces them.
    fn record_merge(&mut self, existing: NodeId, incoming: NodeId, local: &str) {
        // Schema trees are contracts merged by their own rules; they do
        // not evaluate to values, so a value merge cannot compare them.
        if self.is_contract(existing) || self.is_contract(incoming) {
            return;
        }
        if self.merge_scopes.is_empty() {
            return;
        }
        let scope = self.current_path.join(".");
        let path = if scope.is_empty() {
            local.to_string()
        } else {
            format!("{scope}.{local}")
        };
        let candidates = vec![
            MergeCandidate {
                node: existing,
                source: self.merge_source(existing),
            },
            MergeCandidate {
                node: incoming,
                source: self.merge_source(incoming),
            },
        ];
        if let Some(scope) = self.merge_scopes.last_mut() {
            scope.push(PendingMerge {
                path,
                local: local.to_string(),
                candidates,
            });
        }
    }

    /// Source identity for a local value (a repeated table header). Both
    /// sides are Local priority; the first body stays in the tree.
    fn local_source(&self, id: NodeId, label: &str) -> MergeSource {
        let line = self.module.node_spans.get(&id).map_or(0, |span| span.line);
        MergeSource::new(MergePriority::Local, None, line, label)
    }

    /// Source identity for a same-priority local collision: a node from
    /// another file is include-provided (Include), a node from the
    /// current file is Local.
    fn priority_source(&self, id: NodeId, label: &str) -> MergeSource {
        let file = self.module.node_files.get(&id);
        let current = self.current_file_name();
        let local = file.is_none() || file == current.as_ref();
        if local {
            self.local_source(id, label)
        } else {
            self.merge_source(id)
        }
    }

    /// Record a same-priority leaf collision (L-P09 phase 3). The first
    /// node stays in the tree; the evaluator compares the values and
    /// reports E046 at a disagreement.
    fn record_local_pending(&mut self, existing: NodeId, incoming: NodeId, local: &str) {
        if self.merge_scopes.is_empty() {
            return;
        }
        let label = format!("[{local}]");
        let scope = self.current_path.join(".");
        let path = if scope.is_empty() {
            local.to_string()
        } else {
            format!("{scope}.{local}")
        };
        let candidates = vec![
            MergeCandidate {
                node: existing,
                source: self.priority_source(existing, &label),
            },
            MergeCandidate {
                node: incoming,
                source: self.priority_source(incoming, &label),
            },
        ];
        if let Some(scope) = self.merge_scopes.last_mut() {
            scope.push(PendingMerge {
                path,
                local: local.to_string(),
                candidates,
            });
        }
    }

    /// Add `from -> to` to the dependency graph unless the edge would
    /// close a cycle. A moved merge candidate that reads the surviving
    /// table cannot be ordered before it; its value is then absent and
    /// the evaluator reports a fail-closed merge diagnostic.
    fn ensure_merge_edge(&mut self, from: NodeId, to: NodeId) {
        if self.check_parse_budget() {
            return;
        }
        if from == to {
            return;
        }
        let (Some(&f), Some(&t)) = (
            self.module.node_to_graph.get(&from),
            self.module.node_to_graph.get(&to),
        ) else {
            return;
        };
        if petgraph::algo::has_path_connecting(&self.module.graph, t, f, None) {
            return;
        }
        self.module.graph.add_edge(f, t, ());
    }

    /// Merge a repeated table body into the first one at parse time
    /// (L-P09 phase 3). Tables union recursively; a leaf written again in
    /// the same file is deferred as a same-priority collision (E046 at
    /// eval); a leaf supplied by an include is Include priority and the
    /// local body replaces it. The first body's pre-merge fields are
    /// snapshotted for the formatter.
    fn merge_local_fields(&mut self, existing: NodeId, incoming: NodeId, path: &str) {
        let inc_fields = match self.module.get(incoming) {
            Some(Node::Table { fields }) => fields.clone(),
            _ => return,
        };
        if matches!(self.module.get(existing), Some(Node::Ref(_))) {
            // A body cannot extend an alias: the candidate's value may be
            // a table, so a value-level merge would silently union it and
            // the formatter cannot re-emit the body after the alias line.
            // Refuse the shape instead.
            let message = "a repeated table body cannot extend an alias; assign a literal table";
            if let Some(span) = self.module.node_spans.get(&existing).cloned() {
                self.error_at_span("E046", message, &span);
            } else {
                self.error("E046", message);
            }
            return;
        }
        if !matches!(self.module.get(existing), Some(Node::Table { .. })) {
            // A table body over a scalar/array/expression is a shape
            // conflict at equal priority, not a silent failure.
            self.record_local_pending(existing, incoming, path);
            return;
        }
        if !self.module.body_fields.contains_key(&existing) {
            let snapshot = match self.module.get(existing) {
                Some(Node::Table { fields }) => Some(fields.clone()),
                _ => None,
            };
            if let Some(fields) = snapshot {
                self.module.body_fields.entry(existing).or_insert(fields);
            }
        }
        // The incoming body's own scope merges move to the first table:
        // they are evaluated against the merged scope. Pin their later
        // candidates as dependencies of the surviving table, unless that
        // would close a cycle (a candidate that reads the table).
        if let Some(pending) = self.module.merge_pending.remove(&incoming) {
            for entry in &pending {
                for candidate in &entry.candidates {
                    self.ensure_merge_edge(candidate.node, existing);
                }
            }
            self.module
                .merge_pending
                .entry(existing)
                .or_default()
                .extend(pending);
        }
        if let Some(extra) = self.module.repeated_tables.remove(&incoming) {
            self.module
                .repeated_tables
                .entry(existing)
                .or_default()
                .extend(extra);
        }
        for (key, inc_node) in inc_fields {
            let child_path = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            let old = match self.module.get(existing) {
                Some(Node::Table { fields }) => fields.get(&key).copied(),
                _ => None,
            };
            match old {
                None => {
                    if let Some(Node::Table { fields }) = self.module.get_mut(existing) {
                        fields.insert(key.clone(), inc_node);
                    }
                    self.module.add_edge(inc_node, existing);
                }
                Some(old) if old == inc_node => {}
                Some(old) => {
                    if key == "depends_on" {
                        let old_elements = match self.module.get(old) {
                            Some(Node::Array { elements }) => Some(elements.clone()),
                            _ => None,
                        };
                        let new_elements = match self.module.get(inc_node) {
                            Some(Node::Array { elements }) => Some(elements.clone()),
                            _ => None,
                        };
                        if let (Some(old_elements), Some(new_elements)) =
                            (old_elements, new_elements)
                        {
                            // Metadata lists union by path; a bad entry is
                            // E022, exactly like the first declaration.
                            let mut paths: Vec<String> = Vec::new();
                            for element in &old_elements {
                                if let Some(Node::Literal(Value::String(path))) =
                                    self.module.get(*element)
                                {
                                    paths.push(path.clone());
                                }
                            }
                            let mut additions: Vec<NodeId> = Vec::new();
                            let mut bad = false;
                            for element in &new_elements {
                                match self.module.get(*element) {
                                    Some(Node::Literal(Value::String(path))) => {
                                        if !paths.contains(path) {
                                            paths.push(path.clone());
                                            additions.push(*element);
                                        }
                                    }
                                    _ => {
                                        bad = true;
                                        if let Some(span) =
                                            self.module.node_spans.get(element).cloned()
                                        {
                                            self.error_at_span(
                                                "E022",
                                                "depends_on entries must be string literals",
                                                &span,
                                            );
                                        }
                                    }
                                }
                            }
                            if bad {
                                continue;
                            }
                            if let Some(Node::Array { elements }) = self.module.get_mut(old) {
                                elements.extend(additions.iter().copied());
                            }
                            for element in additions {
                                self.module.add_edge(element, old);
                            }
                            continue;
                        }
                        if let Some(Node::Array { elements }) = self.module.get(inc_node) {
                            let elements = elements.clone();
                            for element in elements {
                                if !matches!(
                                    self.module.get(element),
                                    Some(Node::Literal(Value::String(_)))
                                ) {
                                    if let Some(span) =
                                        self.module.node_spans.get(&element).cloned()
                                    {
                                        self.error_at_span(
                                            "E022",
                                            "depends_on entries must be string literals",
                                            &span,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    let old_schema = matches!(self.module.get(old), Some(Node::SchemaTable { .. }));
                    let inc_schema =
                        matches!(self.module.get(inc_node), Some(Node::SchemaTable { .. }));
                    if old_schema && inc_schema {
                        // Schema declarations follow the same priority
                        // direction as values: a local body upgrades an
                        // include schema; an include never overrides a
                        // local one; same-priority declarations keep the
                        // first field and the first `closed` flag.
                        let current = self.current_file_name();
                        let old_local = self
                            .module
                            .node_files
                            .get(&old)
                            .is_none_or(|file| Some(file) == current.as_ref());
                        let new_local = self
                            .module
                            .node_files
                            .get(&inc_node)
                            .is_none_or(|file| Some(file) == current.as_ref());
                        if old_local && !new_local {
                            continue;
                        }
                        let overwrite = new_local && !old_local;
                        let mut marks = std::collections::HashSet::new();
                        match self.merge_schemas_inner(
                            old,
                            inc_node,
                            &child_path,
                            &mut marks,
                            overwrite,
                        ) {
                            Ok(_) => {}
                            Err(message) => {
                                self.record_merge_identity_error(message, inc_node);
                            }
                        }
                        continue;
                    }
                    let both_tables = matches!(self.module.get(old), Some(Node::Table { .. }))
                        && matches!(self.module.get(inc_node), Some(Node::Table { .. }));
                    if both_tables {
                        self.merge_local_fields(old, inc_node, &child_path);
                    } else {
                        let current = self.current_file_name();
                        let old_file = self.module.node_files.get(&old).cloned();
                        let new_file = self.module.node_files.get(&inc_node).cloned();
                        let old_local = old_file.is_none() || old_file.as_ref() == current.as_ref();
                        let new_local = new_file.is_none() || new_file.as_ref() == current.as_ref();
                        let full = if self.current_path.is_empty() {
                            child_path.clone()
                        } else {
                            format!("{}.{}", self.path_str(), child_path)
                        };
                        if !old_local && new_local {
                            // Local beats Include: replace the included
                            // leaf; its pending (if any) is skipped because
                            // the tree no longer holds its candidate. Keep
                            // the displaced include's attribution for the
                            // effect loser (L-P45 M3).
                            if let Some(Node::Table { fields }) = self.module.get_mut(existing) {
                                fields.insert(key, inc_node);
                            }
                            self.module.add_edge(inc_node, existing);
                            self.record_replaced_include(&full, old);
                        } else if old_local && !new_local {
                            // Include never overrides local: keep the
                            // earlier local value, and retain the displaced
                            // include source for the effect loser (M3).
                            self.record_replaced_include(&full, inc_node);
                        } else {
                            self.record_local_pending(old, inc_node, &child_path);
                        }
                    }
                }
            }
        }
    }

    /// L-P21: remember which exported document paths an include
    /// contributed, with that include's source identity, so a contract
    /// failure at a plain include fill (not a conflict) can name it.
    fn record_include_sources(&mut self) {
        // The root is identified by the file it was parsed from, not by
        // the caller's logical source name (a base name may differ from
        // the path a host parsed; query and simulation pass both).
        let main = self.current_file_name();
        if let Some(main) = &main {
            if self.module.node_files.values().all(|file| file == main) {
                return;
            }
        }
        let bindings: std::collections::HashSet<NodeId> =
            self.module.bindings.values().copied().collect();
        let mut sources = std::collections::BTreeMap::new();
        for (id, path) in self.module.value_paths() {
            if bindings.contains(&id) {
                continue;
            }
            let from_include = match (main.as_deref(), self.module.node_files.get(&id)) {
                (Some(main), Some(file)) => file != main,
                (None, Some(_)) => true,
                _ => false,
            };
            if from_include {
                sources.insert(path, self.merge_source(id));
            }
        }
        self.module.include_sources = sources;
    }

    /// The full document path for a path relative to the scope currently
    /// being spliced. `merge_local_fields` already composes its paths;
    /// the table merges receive a scope-relative key (M-1).
    fn document_path(&self, path: &str) -> String {
        if self.current_path.is_empty() {
            path.to_string()
        } else {
            format!("{}.{}", self.path_str(), path)
        }
    }

    /// Remember an include value a local body displaced. The include's
    /// graph is not retained, but its attribution is, so L-P45 can report
    /// the include loser as `unknown` with its source (M3). Several
    /// includes can lose at one path; each source is kept once.
    fn record_replaced_include(&mut self, path: &str, include: NodeId) {
        let source = self.merge_source(include);
        self.module.replaced_paths.insert(path.to_string());
        let sources = self
            .module
            .replaced_sources
            .entry(path.to_string())
            .or_default();
        if !sources.contains(&source) {
            sources.push(source);
        }
    }

    /// Source identity for an included value. The document spelling from
    /// the include pin keeps diagnostics portable; the span line points
    /// into the included file.
    fn merge_source(&self, id: NodeId) -> MergeSource {
        let spelled = self.module.node_files.get(&id).and_then(|stamp| {
            self.module
                .include_pins
                .iter()
                .rev()
                .find(|pin| &pin.stamp == stamp)
                .map(|pin| pin.as_written.clone())
        });
        let line = self.module.node_spans.get(&id).map_or(0, |span| span.line);
        let label = match &spelled {
            Some(name) => format!("include \"{name}\""),
            None => "include".to_string(),
        };
        MergeSource::new(MergePriority::Include, None, line, label)
    }

    /// End line of the most recently consumed token.
    fn last_end_line(&self) -> u32 {
        self.tokens
            .get(self.pos.saturating_sub(1))
            .map(|t| t.end_line)
            .unwrap_or(1)
    }

    /// Record a statement for comment attachment.
    fn record_stmt(&mut self, key: &str, start_line: u32, end_line: u32, level: usize) {
        self.statements.push(StmtInfo {
            key: key.to_string(),
            path: self.path_str(),
            start_line,
            end_line,
            level,
            file: self.current_file_name(),
        });
    }
}

/// A statement's source extent, for comment attachment.
#[derive(Debug, Clone)]
struct StmtInfo {
    key: String,
    path: String,
    start_line: u32,
    end_line: u32,
    level: usize,
    /// Source file (includes parse as their own documents, C-025):
    /// line numbers repeat across files, so scans match (line, file).
    file: Option<String>,
}

/// A table/block's source extent, for comment attachment.
#[derive(Debug, Clone)]
struct BlockInfo {
    path: String,
    level: usize,
    start_line: u32,
    /// Source file, like statements: block matching is (line, file).
    file: Option<String>,
}

/// An `include` statement recorded while parsing a body, resolved and
/// merged when the enclosing scope closes (spec §2.7).
#[derive(Debug, Clone)]
struct PendingInclude {
    path: String,
    alias: Option<String>,
    private: bool,
    /// Inline content pin (`include "x" sha256:<hex>`, L-P06).
    expected_hash: Option<String>,
    tok: Token,
    /// Length of `module.patches` when the statement was encountered:
    /// included patches splice in at this position so application order
    /// matches textual source order across files (spec §2.9).
    patch_mark: usize,
}

/// What terminates a schema entry list (spec §2.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaEnd {
    /// `}` closes an inline or brace-form schema table.
    Brace,
    /// A Dedent (or EOF) closes an indentation-form schema body.
    Indent,
    /// A header-form schema (`[schema]`, `[t.schema]`) ends at the next
    /// header, at the next document-level `let`/`profile`/`include`, or at
    /// a stray closer. Carries the header's indentation level.
    Header(usize),
}

/// A profile scope stashed for the final resolution pass: ident nodes
/// (with owning keys) plus a copy of the profile's fields.
type ProfileScope = (Vec<(String, NodeId)>, SharedFields);

/// What terminates a statement body (spec/dual-syntax.md §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyEnd {
    /// Document root: Dedents are the EOF flush and carry no block meaning.
    Document,
    /// An indented block at indentation level `n`: ends at a Dedent whose
    /// target level is below `n`, which it consumes.
    Block(usize),
    /// A brace block (`key { … }`): ends at and consumes its `}`.
    Brace,
    /// The body of a `[header]` written at column `n`: ends (without
    /// consuming) when the next statement belongs to the enclosing scope.
    HeaderBody(usize),
}

/// The indentation level an Indent/Dedent token refers to (its text).
fn indent_level(tok: &Token) -> usize {
    tok.text.parse().unwrap_or(0)
}

/// True for `C:\x` and `C:/x` on every host platform. Shared by the
/// linter (L016) and the include loader, which refuses the form as
/// non-portable (E026, LANG-H-004).
pub(crate) fn looks_windows_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

impl Parser {
    // ------------------------------------------------------------------
    // Low-level token helpers
    // ------------------------------------------------------------------

    fn peek(&self) -> &Token {
        // The lexer always appends a trailing Eof token and `bump` never
        // advances past it, so the fallback borrows from the token stream
        // itself instead of a function-local temporary (fixes E0515).
        self.tokens.get(self.pos).unwrap_or_else(|| {
            self.tokens
                .last()
                .expect("token stream is never empty; the lexer appends Eof")
        })
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn bump(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, kind: TokenKind) -> Option<Token> {
        // Compare by discriminant so Unit(String) still matches Unit(_)
        if std::mem::discriminant(self.peek_kind()) == std::mem::discriminant(&kind) {
            Some(self.bump())
        } else {
            self.error(
                "E001",
                format!("expected {:?}, found {:?}", kind, self.peek_kind()),
            );
            None
        }
    }

    /// Push a diagnostic unless the per-parse bound is reached (see
    /// MAX_PARSE_DIAGNOSTICS). Single choke point for direct pushes:
    /// every error site routes through here so no input shape can
    /// grow the error vector without bound. Errors and healing share
    /// one budget (LANG-A-001/A-901): both are diagnostic volume.
    fn push_diag(&mut self, diag: Diagnostic) {
        if self.budget_full() {
            self.errors_truncated = true;
            return;
        }
        self.errors.push(diag);
    }

    /// Push a healing diagnostic (H001/H003/W011/W012…) through the
    /// same shared budget as errors. Healing is the same flood through
    /// a different door: one record per array element or duplicate key.
    fn push_heal(&mut self, diag: Diagnostic) {
        if self.budget_full() {
            self.healing_truncated = true;
            return;
        }
        self.module.healing.push(diag);
    }

    /// Extend the error vector with another error vector, keeping only
    /// up to the bound. Lexer and sub-parse merges use this so many
    /// includes cannot push the total past the cap. Order-preserving:
    /// existing entries keep their positions and the incoming tail
    /// is dropped, deterministically.
    fn extend_diags(&mut self, more: Vec<Diagnostic>) {
        let room = MAX_PARSE_DIAGNOSTICS.saturating_sub(self.diag_budget_used());
        if more.len() > room {
            self.diag_truncated = true;
            self.errors_truncated = true;
        }
        self.errors.extend(more.into_iter().take(room));
    }

    /// Merge a healing batch (lexer repairs, sub-parse healing) through
    /// the shared budget, with the same order-preserving truncation.
    fn extend_heal(&mut self, more: Vec<Diagnostic>) {
        let room = MAX_PARSE_DIAGNOSTICS.saturating_sub(self.diag_budget_used());
        if more.len() > room {
            self.diag_truncated = true;
            self.healing_truncated = true;
        }
        self.module.healing.extend(more.into_iter().take(room));
    }

    /// Diagnostics retained so far across both channels.
    fn diag_budget_used(&self) -> usize {
        self.errors.len() + self.module.healing.len()
    }

    /// Whether the shared retention budget is exhausted; records that a
    /// drop happened so the finalize pass can emit the notice.
    fn budget_full(&mut self) -> bool {
        if self.diag_budget_used() >= MAX_PARSE_DIAGNOSTICS {
            self.diag_truncated = true;
            return true;
        }
        false
    }

    /// Make truncation visible and keep the total within the budget:
    /// when any record was dropped, trim the retained tail to
    /// `MAX_PARSE_DIAGNOSTICS - 1` and append ONE synthetic notice, so
    /// the final count stays <= MAX and a reader can tell that the list
    /// was cut. Deterministic: the trim order is fixed (healing tail
    /// first, then error tail), so the same input always yields the
    /// same retained set.
    fn finalize_diagnostics(&mut self) {
        if !self.diag_truncated {
            return;
        }
        let keep = MAX_PARSE_DIAGNOSTICS.saturating_sub(1);
        while self.diag_budget_used() > keep {
            if self.module.healing.pop().is_none() {
                self.errors.pop();
                self.errors_truncated = true;
            } else {
                self.healing_truncated = true;
            }
        }
        // Deliberately outside the budget: the notice takes the slot just
        // trimmed, so the total stays exactly `keep + 1` in the list the
        // caller sees. A failed parse returns only `errors` (the module is
        // discarded), so the notice goes there; a successful parse returns
        // the module, so it goes to `healing`. Only the truncated channel
        // gets a notice - claiming truncation of a list that was not cut
        // would be its own lie.
        let notice = || Diagnostic {
            severity: Severity::Warning,
            code: TRUNCATED_CODE.into(),
            message: TRUNCATED_MESSAGE.into(),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        };
        if !self.errors.is_empty() {
            // Any dropped record - in either channel - must be visible in the
            // list this failed parse returns: the module (and its healing
            // list) is discarded, so an error-only caller would otherwise
            // never learn that the document's diagnostics were cut.
            if self.errors_truncated || self.healing_truncated {
                self.errors.push(notice());
            }
        } else if self.healing_truncated {
            self.module.healing.push(notice());
        }
    }

    /// Follow a `secret(...)` locator to a static string. One literal hop
    /// chain (`Ref`/`Ident`) is enough for authored locators; a computed
    /// locator stays unknown.
    fn static_secret_text(&self, mut id: NodeId) -> Option<String> {
        for _ in 0..64 {
            match self.module.get(id)? {
                Node::Literal(Value::String(text)) => return Some(text.clone()),
                Node::Ref(next) => id = *next,
                Node::Ident(name) => id = *self.module.bindings.get(name)?,
                _ => return None,
            }
        }
        None
    }

    /// Collect every static `secret(...)` literal in the parsed arena.
    /// Parse diagnostics are minted before a `SecretProfile` exists, so
    /// this small set is the redaction authority for them (SOLID-012).
    fn collect_secret_literals(&mut self) {
        if !self
            .module
            .arena
            .iter()
            .any(|node| matches!(node, Node::Secret { .. }))
        {
            return;
        }
        let mut texts = Vec::new();
        for node in &self.module.arena {
            if let Node::Secret { locator } = node {
                if let Some(text) = self.static_secret_text(*locator) {
                    texts.push(text);
                }
            }
        }
        for text in texts {
            self.secret_literals.insert(text);
        }
    }

    /// Redact interpolated identifiers in parse diagnostics. A profile
    /// name, check name, schema type, or tag can be a `secret(...)`
    /// literal copy; identity redaction hides it at any length while a
    /// benign identifier still names what is wrong (SOLID-012).
    fn redact_parse_diagnostics(&mut self) {
        if self.secret_literals.is_empty() {
            return;
        }
        let Self {
            errors,
            module,
            secret_literals,
            ..
        } = self;
        let redact = |text: &str| crate::secret::redact_identity_with(secret_literals, text);
        for diagnostic in errors.iter_mut().chain(module.healing.iter_mut()) {
            diagnostic.message = redact(&diagnostic.message);
            if let Some(path) = diagnostic.path.as_mut() {
                *path = redact(path);
            }
            // The file prefix is authored text too: a secret spelled into
            // an include or document name must not survive the parse
            // diagnostic (the same separator-aware identity rule).
            if let Some(file) = diagnostic.file.as_mut() {
                *file = redact(file);
            }
            if let Some(repair) = diagnostic.repair.as_mut() {
                repair.original = redact(&repair.original);
                repair.suggested = redact(&repair.suggested);
                for path in &mut repair.side_effects {
                    *path = redact(path);
                }
                for step in &mut repair.steps {
                    step.action = redact(&step.action);
                    step.target = redact(&step.target);
                    step.effect = redact(&step.effect);
                }
            }
        }
    }

    /// Warning at an explicit token's span, through the same shared
    /// budget as errors and healing (LANG-A-001).
    fn warn_at(&mut self, code: &str, message: impl Into<String>, tok: &Token) {
        self.push_heal(Diagnostic {
            severity: Severity::Warning,
            code: code.into(),
            message: message.into(),
            path: None,
            span: Some(span_of(tok)),
            repair: None,
            confidence: 1.0,
            file: self.current_file_name(),
        });
    }

    /// Informational note: reported with the healing diagnostics, never
    /// fatal under the strict warning policy.
    fn note_at(&mut self, code: &str, message: impl Into<String>, tok: &Token) {
        self.push_heal(Diagnostic {
            severity: Severity::Info,
            code: code.into(),
            message: message.into(),
            path: None,
            span: Some(span_of(tok)),
            repair: None,
            confidence: 1.0,
            file: self.current_file_name(),
        });
    }

    fn error(&mut self, code: &str, message: impl Into<String>) {
        let t = self.peek();
        self.push_diag(Diagnostic {
            severity: Severity::Error,
            code: code.into(),
            message: message.into(),
            path: None,
            span: Some(Span {
                line: t.line,
                column: t.col,
                end_line: t.end_line,
                end_column: t.end_col,
            }),
            repair: None,
            confidence: 1.0,
            file: self.current_file_name(),
        });
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek_kind(), TokenKind::Newline) {
            self.bump();
        }
    }

    /// Current absolute deadline: the parse anchor plus the budget for the
    /// bytes charged so far. Recomputed on every sample so include bytes
    /// extend the budget they consume.
    fn wall_deadline(&self) -> Option<std::time::Instant> {
        self.wall_anchor.and_then(|anchor| {
            anchor.checked_add(std::time::Duration::from_millis(self.wall_budget_ms))
        })
    }

    /// Charge `bytes` of newly read include source to the wall budget and
    /// to the include-byte budget (LANG-C-003): an include-heavy document
    /// earns the time its own total size justifies instead of being held
    /// to a budget sized by its root alone.
    fn charge_include_bytes(&mut self, bytes: usize) {
        self.wall_bytes = self.wall_bytes.saturating_add(bytes);
        self.wall_budget_ms = parse_wall_budget_ms(self.wall_base_ms, self.wall_bytes);
    }

    /// Statement-loop iterations between wall-clock reads (LANG-C-003).
    /// A statement costs microseconds, so 16 keeps the sample interval
    /// under ~50 µs while the `Instant::now()` cost stays well below a
    /// percent of parse time.
    const BUDGET_SAMPLE_EVERY: u32 = 16;

    /// Budget hook for the parse phase (LANG-C-003), called once per
    /// statement and per array element. Returns true when parsing must
    /// stop: a trip records one E029 and latches the halt so enclosing
    /// loops unwind instead of emitting phantom syntax errors.
    ///
    /// The arena check is unconditional because it is load-independent
    /// (determinism: the same document must fail at the same point on
    /// every machine). The clock check samples, because its outcome
    /// depends on host speed by nature.
    fn check_parse_budget(&mut self) -> bool {
        if self.budget_violation.is_some() {
            return true;
        }
        if self.options.max_nodes != 0 && self.module.arena.len() >= self.options.max_nodes {
            let message = format!(
                "parse budget exceeded: node limit {} reached",
                self.options.max_nodes
            );
            self.budget_violation = Some(message.clone());
            self.error("E029", message);
            return true;
        }
        self.ticks = self.ticks.wrapping_add(1);
        if !self.ticks.is_multiple_of(Self::BUDGET_SAMPLE_EVERY) {
            return false;
        }
        if let Some(end) = self.wall_deadline() {
            if std::time::Instant::now() >= end {
                let message = format!(
                    "parse budget exceeded: the {} ms parse wall budget was reached",
                    self.wall_budget_ms
                );
                self.budget_violation = Some(message.clone());
                self.error("E029", message);
                return true;
            }
        }
        false
    }

    /// Token kind `n` positions ahead (0 = current). Used for the two-token
    /// lookahead that distinguishes `key =`, `key:`, and `key {`.
    fn peek_kind_at(&self, n: usize) -> TokenKind {
        self.peek_at(n)
            .map(|t| t.kind.clone())
            .unwrap_or(TokenKind::Eof)
    }

    fn peek_at(&self, n: usize) -> Option<Token> {
        self.tokens.get(self.pos + n).cloned()
    }

    /// Parse statements into `fields` until the body terminator
    /// (spec/dual-syntax.md §2, §5). Structural nesting is bounded by
    /// MAX_BLOCK_DEPTH so pathological input cannot exhaust the stack.
    /// `pending` collects `include` statements for this scope; the caller
    /// splices them when the scope closes (spec §2.7).
    fn parse_body(
        &mut self,
        fields: &mut SharedFields,
        end: BodyEnd,
        pending: &mut Vec<PendingInclude>,
    ) {
        self.block_depth += 1;
        // The document root body consumes one level; the documented
        // budget is MAX_BLOCK_DEPTH nested tables (63 nested below the
        // root parse; 64 trips). (LANG-A-003)
        if self.block_depth > MAX_BLOCK_DEPTH + 1 {
            self.error(
                "E011",
                format!("maximum block nesting depth ({MAX_BLOCK_DEPTH}) exceeded"),
            );
            self.block_depth -= 1;
            self.recover_block(end);
            return;
        }
        self.parse_body_inner(fields, end, pending);
        self.block_depth -= 1;
    }

    /// Skip tokens until the terminator of an over-deep body, so recovery
    /// makes progress without recursing further. Terminator- and
    /// level-aware: a Dedent that closes a deeper child must not stop the
    /// skip early, or later statements would leak into an outer scope.
    fn recover_block(&mut self, end: BodyEnd) {
        let mut open_braces = 0usize;
        loop {
            match self.peek_kind() {
                TokenKind::Eof => return,
                TokenKind::LBrace => {
                    open_braces += 1;
                    self.bump();
                }
                TokenKind::RBrace => {
                    if open_braces > 0 {
                        open_braces -= 1;
                        self.bump();
                    } else if end == BodyEnd::Brace {
                        self.bump();
                        return;
                    } else {
                        self.bump();
                    }
                }
                TokenKind::Dedent => {
                    let tok = self.peek().clone();
                    let target = indent_level(&tok);
                    match end {
                        BodyEnd::Block(level) | BodyEnd::HeaderBody(level) => {
                            self.bump();
                            if target < level {
                                return;
                            }
                        }
                        _ => {
                            self.bump();
                        }
                    }
                }
                TokenKind::LBracket | TokenKind::Let if matches!(end, BodyEnd::HeaderBody(_)) => {
                    return
                }
                _ => {
                    self.bump();
                }
            }
        }
    }

    fn parse_body_inner(
        &mut self,
        fields: &mut SharedFields,
        end: BodyEnd,
        pending: &mut Vec<PendingInclude>,
    ) {
        // W015 is once per statement (spec/grammar.md §2.1): the first
        // stray token names the problem, the rest of the same statement's
        // trailing run is skipped without a second warning. A new
        // statement on the same line resets this.
        let mut w015_line: Option<u32> = None;
        loop {
            // Parse budget (LANG-C-003): one pathological document must
            // fail with E029 rather than hold the embedding thread.
            if self.check_parse_budget() {
                return;
            }
            self.skip_newlines();
            match self.peek_kind() {
                TokenKind::Eof => {
                    if end == BodyEnd::Brace {
                        self.error("E001", "expected `}`, found end of input");
                    }
                    return;
                }
                TokenKind::Dedent => {
                    let tok = self.peek().clone();
                    let target = indent_level(&tok);
                    match end {
                        // The EOF flush emits Dedent tokens; they carry no
                        // block meaning at document level.
                        BodyEnd::Document | BodyEnd::Brace => {
                            self.bump();
                        }
                        BodyEnd::Block(level) => {
                            self.bump();
                            if target >= level {
                                // Closes a nested block that was recovered
                                // under E010 (§6), not this block.
                                continue;
                            }
                            return;
                        }
                        BodyEnd::HeaderBody(level) => {
                            if target >= level {
                                self.bump();
                                continue;
                            }
                            return;
                        }
                    }
                }
                TokenKind::RBrace => match end {
                    BodyEnd::Brace => {
                        self.bump();
                        return;
                    }
                    // §5.3: a brace cannot close an indentation block.
                    BodyEnd::Block(_) => {
                        self.error("E001", "expected Dedent to close this block, found `}`");
                        self.bump();
                        return;
                    }
                    BodyEnd::HeaderBody(_) => return,
                    BodyEnd::Document => {
                        self.error("E002", "unexpected `}`");
                        self.bump();
                    }
                },
                // A header body ends (without consuming) when the next
                // statement belongs to the enclosing scope: a new header,
                // a `let`, or a document-level `profile`/`include`
                // statement (spec §2.7, §2.8). Only column-0 (header-level)
                // statements terminate: indented content stays nested, so
                // a nested `profile` still earns E018 and a nested
                // `include` merges into its true scope.
                TokenKind::LBracket | TokenKind::Let if matches!(end, BodyEnd::HeaderBody(_)) => {
                    return
                }
                TokenKind::Ident => {
                    let t = self.peek().clone();
                    if let BodyEnd::HeaderBody(level) = end {
                        if (t.text == "profile" || t.text == "include")
                            && t.col.saturating_sub(1) as usize <= level
                            && !matches!(
                                self.peek_kind_at(1),
                                TokenKind::Assign | TokenKind::Colon | TokenKind::LBrace
                            )
                        {
                            return;
                        }
                    }
                    self.note_same_line_statement();
                    w015_line = None;
                    self.parse_ident_statement(fields, pending);
                }
                TokenKind::Let => {
                    w015_line = None;
                    self.parse_let();
                }
                TokenKind::LBracket => {
                    w015_line = None;
                    self.parse_table_header(fields);
                }
                TokenKind::At => {
                    w015_line = None;
                    // `@…` statements: patch directives (`@patch`, `@remove`,
                    // `@rename` with `(`) or bare semantic blocks. Patches
                    // live at document root only (spec §2.9). A
                    // document-level patch directive ends a header body
                    // (like profile/include/let); nested content stays in
                    // its scope.
                    if let BodyEnd::HeaderBody(level) = end {
                        let is_patch = matches!(self.peek_kind_at(1), TokenKind::Ident) && {
                            let tag = self.peek_at(1).map(|t| t.text.clone()).unwrap_or_default();
                            (tag == "patch" || tag == "remove" || tag == "rename")
                                && matches!(self.peek_kind_at(2), TokenKind::LParen)
                        };
                        let t = self.peek().clone();
                        if is_patch && t.col.saturating_sub(1) as usize <= level {
                            return;
                        }
                    }
                    let at_tok = self.peek().clone();
                    if matches!(self.peek_kind_at(1), TokenKind::Ident) {
                        let tag = self.peek_at(1).map(|t| t.text.clone()).unwrap_or_default();
                        if tag == "patch" || tag == "remove" || tag == "rename" {
                            // Reserved directives (spec §2.9): only `(` can
                            // follow. Keys cannot contain `@`, so no
                            // ordinary-key fallback exists — E019.
                            if !matches!(self.peek_kind_at(2), TokenKind::LParen) {
                                let tag_tok = self.peek_at(1).unwrap_or_else(|| at_tok.clone());
                                self.error_at(
                                    "E019",
                                    format!("expected `(` after `@{tag}`"),
                                    &tag_tok,
                                );
                                self.bump();
                                self.bump();
                                continue;
                            }
                            self.parse_patch_statement(&at_tok);
                            continue;
                        }
                    }
                    self.bump();
                    let id = self.parse_semantic_block(&at_tok);
                    if let Some(Node::Semantic { tag, .. }) = self.module.get(id) {
                        let key = tag.as_str().to_string();
                        self.record_stmt(
                            &key,
                            at_tok.line,
                            self.last_end_line(),
                            at_tok.col.saturating_sub(1) as usize,
                        );
                        std::rc::Rc::make_mut(fields).insert(key, id);
                    }
                }
                TokenKind::Indent => {
                    // E010 unexpected indentation (§6): consume the Indent,
                    // parse the line in the enclosing block, and let the
                    // level-aware Dedent rule above discard its matching
                    // Dedent (the enclosing block's level comparison).
                    self.error("E010", "unexpected indentation");
                    self.bump();
                }
                TokenKind::String(_)
                | TokenKind::SingleString
                | TokenKind::MlString(_)
                | TokenKind::MlSingleString => {
                    // Quoted keys are not part of the grammar (identifiers
                    // only): a string literal cannot start a statement.
                    // Skipping it would silently drop data (research
                    // HIST-YAML-020), so this is a loud E002 instead.
                    let tok = self.peek().clone();
                    self.error_at(
                        "E002",
                        "unexpected string literal at statement position (keys must be identifiers)",
                        &tok,
                    );
                    self.bump();
                }
                _ => {
                    // A token that follows a complete value on the same line
                    // is absorbed only for the two documented §4.1 quirks;
                    // everything else is a loud E002 (LANG-A-005). Before
                    // this change `a = 1 2 3`, `e = 1.2.3`, and `a = 1 b = 2`
                    // all yielded the first value with zero diagnostics —
                    // silent truncation in a language that promises none.
                    //
                    // A comma between entries is a separator, not a stray:
                    // `profile "p" { x = p, y = p }` stays legal.
                    //
                    // Quirk 1 (`x = 5 5`): a single stray number whose text
                    // equals the value token immediately before it.
                    // Quirk 2 (`d = 1.`): a lone trailing dot right after a
                    // numeric literal. Both are pinned by §4.1.
                    //
                    // Kept from research P1-TI-011: a VALUE token starting a
                    // statement (at the body's statement column) is always
                    // loud, because nothing routes value-first tokens.
                    let tok = self.peek().clone();
                    let stmt_col = match end {
                        BodyEnd::Block(l) | BodyEnd::HeaderBody(l) => (l + 1) as u32,
                        _ => 1,
                    };
                    let prev = self
                        .pos
                        .checked_sub(1)
                        .and_then(|p| self.tokens.get(p))
                        .cloned();
                    let next_is_line_end =
                        matches!(self.peek_kind_at(1), TokenKind::Newline | TokenKind::Eof);
                    let quirk_duplicate_number = next_is_line_end
                        && matches!(
                            (&tok.kind, prev.as_ref().map(|p| &p.kind)),
                            (TokenKind::Integer, Some(TokenKind::Integer))
                                | (TokenKind::Float, Some(TokenKind::Float))
                        )
                        && prev.as_ref().is_some_and(|p| p.text == tok.text);
                    let quirk_trailing_dot = matches!(tok.kind, TokenKind::Dot)
                        && next_is_line_end
                        && prev.as_ref().is_some_and(|p| {
                            matches!(p.kind, TokenKind::Integer | TokenKind::Float)
                        });
                    let value_at_statement = tok.col == stmt_col
                        && matches!(
                            tok.kind,
                            TokenKind::Integer
                                | TokenKind::Float
                                | TokenKind::True
                                | TokenKind::False
                                | TokenKind::Null
                                | TokenKind::Env
                                | TokenKind::Secret
                                | TokenKind::Blob
                                | TokenKind::Minus
                                | TokenKind::Bang
                                | TokenKind::LParen
                        );
                    if matches!(tok.kind, TokenKind::HashPin(_)) {
                        self.error_at(
                            "E002",
                            "sha256 content pins are only valid on the include statement line",
                            &tok,
                        );
                    } else if value_at_statement {
                        self.error_at(
                            "E002",
                            "unexpected value at statement position (values need a key: `name = ...`)",
                            &tok,
                        );
                    } else if !matches!(tok.kind, TokenKind::Comma)
                        && !quirk_duplicate_number
                        && !quirk_trailing_dot
                    {
                        // Name the real cause when the shape is one of the
                        // three near-misses the audit found (LANG-A-007):
                        // exponent/hex-looking literals, a detached unit
                        // suffix, or an unknown unit spelled with a space.
                        let prev_numeric = prev.as_ref().is_some_and(|p| {
                            matches!(p.kind, TokenKind::Integer | TokenKind::Float)
                        });
                        let message =
                            if matches!(tok.kind, TokenKind::Unit(_)) {
                                "unit suffixes must attach directly to the number (no space)"
                                    .to_string()
                            } else if prev_numeric {
                                match &tok.kind {
                                TokenKind::Ident
                                    if matches!(prev.as_ref().map(|p| p.text.as_str()), Some("0"))
                                        && (tok.text.starts_with('x')
                                            || tok.text.starts_with('X')) =>
                                {
                                    "hex literals are not supported; write the number in decimal"
                                        .to_string()
                                }
                                TokenKind::Ident
                                    if (tok.text.starts_with('e') || tok.text.starts_with('E'))
                                        && tok.text[1..].chars().all(|c| c.is_ascii_digit()) =>
                                {
                                    "exponent notation is not supported; write the number in full"
                                        .to_string()
                                }
                                TokenKind::Ident => format!(
                                    "unknown unit suffix `{}` (units are case-sensitive and \
                                     attach directly to the number)",
                                    tok.text
                                ),
                                _ => "trailing token after a complete value is ignored; \
                                      separate statements with a newline (spec/grammar.md §2.1)"
                                    .to_string(),
                            }
                            } else {
                                "trailing token after a complete value is ignored; \
                             separate statements with a newline (spec/grammar.md §2.1)"
                                    .to_string()
                            };
                        if w015_line != Some(tok.line) {
                            self.warn_at("W015", message, &tok);
                            w015_line = Some(tok.line);
                        }
                    }
                    self.bump();
                }
            }
        }
    }

    /// A new statement starting on the same physical line as the value
    /// that ended the previous one (`a = 1 b = 2`) is announced (W015):
    /// statements are newline-separated, and silently accepting the
    /// second one hides both from a reader scanning the left margin.
    /// A `{` before it is legal (`server { host = "a" }`), so only a
    /// value-ending predecessor counts. (LANG-A-005)
    fn note_same_line_statement(&mut self) {
        let prev = self.pos.checked_sub(1).and_then(|p| self.tokens.get(p));
        let Some(prev) = prev else {
            return;
        };
        let ends_value = matches!(
            prev.kind,
            TokenKind::Integer
                | TokenKind::Float
                | TokenKind::True
                | TokenKind::False
                | TokenKind::Null
                | TokenKind::String(_)
                | TokenKind::SingleString
                | TokenKind::MlString(_)
                | TokenKind::MlSingleString
                | TokenKind::Ident
                | TokenKind::Unit(_)
                | TokenKind::RParen
                | TokenKind::RBracket
                | TokenKind::RBrace
        );
        let here = self.peek().clone();
        if ends_value && prev.line == here.line {
            self.warn_at(
                "W015",
                "a second statement on the same line after a complete value is \
                 accepted but discouraged; separate statements with a newline \
                 (spec/grammar.md §2.1)",
                &here,
            );
        }
    }

    /// Dispatch a statement that begins with an identifier: `key = value`,
    /// `key: value`, `key:` block header, `key { … }` table block, an
    /// `include` statement, or a `profile` block (`include`/`profile` are
    /// contextual: followed by `=`, `:`, or `{` they stay ordinary keys).
    fn parse_ident_statement(
        &mut self,
        fields: &mut SharedFields,
        pending: &mut Vec<PendingInclude>,
    ) {
        let start = self.peek().clone();
        let level = start.col.saturating_sub(1) as usize;
        if start.text == "include"
            && !matches!(
                self.peek_kind_at(1),
                TokenKind::Assign | TokenKind::Colon | TokenKind::LBrace
            )
        {
            self.parse_include(pending);
            return;
        }
        if start.text == "profile"
            && !matches!(
                self.peek_kind_at(1),
                TokenKind::Assign | TokenKind::Colon | TokenKind::LBrace
            )
        {
            self.parse_profile();
            return;
        }
        match self.peek_kind_at(1) {
            TokenKind::Assign => {
                if let Some((k, id)) = self.parse_key_value_sep(TokenKind::Assign) {
                    let end = self.last_end_line();
                    self.record_stmt(&k, start.line, end, level);
                    self.extract_annotations(&k, id, start.line);
                    if self.check_depends_on_statement(&k, id) {
                        self.note_duplicate_key(&k, Some(span_of(&start)), fields.contains_key(&k));
                        std::rc::Rc::make_mut(fields).insert(k, id);
                    }
                }
            }
            TokenKind::Colon => {
                if matches!(self.peek_kind_at(2), TokenKind::Newline | TokenKind::Eof) {
                    self.parse_block_header(fields);
                } else if let Some((k, id)) = self.parse_key_value_sep(TokenKind::Colon) {
                    let end = self.last_end_line();
                    self.record_stmt(&k, start.line, end, level);
                    self.extract_annotations(&k, id, start.line);
                    if self.check_depends_on_statement(&k, id) {
                        self.note_duplicate_key(&k, Some(span_of(&start)), fields.contains_key(&k));
                        std::rc::Rc::make_mut(fields).insert(k, id);
                    }
                }
            }
            TokenKind::LBrace => self.parse_table_block(fields),
            _ => {
                // Not a statement form the grammar accepts; keep progress.
                // The message names the real cause for the two shapes users
                // actually type (LANG-A-007): a unit/exponent/hex tail glued
                // to a number, and a bare identifier that is missing its
                // `=`/`:`/`{`.
                let tok = self.peek().clone();
                let prev = self
                    .pos
                    .checked_sub(1)
                    .and_then(|p| self.tokens.get(p))
                    .cloned();
                let key = start.text.clone();
                let message = match &prev {
                    Some(p) if matches!(p.kind, TokenKind::Integer | TokenKind::Float) => {
                        if p.text == "0" && (key.starts_with('x') || key.starts_with('X')) {
                            "hex literals are not supported; write the number in decimal"
                                .to_string()
                        } else if (key.starts_with('e') || key.starts_with('E'))
                            && key[1..].chars().all(|c| c.is_ascii_digit())
                            && key.len() > 1
                        {
                            "exponent notation is not supported; write the number in full"
                                .to_string()
                        } else {
                            format!(
                                "unknown unit suffix `{key}` — unit suffixes are \
                                 case-sensitive and attach directly to the number (no space)"
                            )
                        }
                    }
                    _ => "unexpected token after identifier".to_string(),
                };
                self.error_at("E002", message, &tok);
                self.bump();
            }
        }
    }

    // ------------------------------------------------------------------
    // profile "name" { … }  (spec §2.8, C-027)
    // ------------------------------------------------------------------

    /// Parse a profile block. Profiles live at document root only and
    /// merge into the root value at evaluation; they never enter the
    /// enclosing fields. References to document-root keys resolve in a
    /// final pass after the root completes (forward-safe).
    fn parse_profile(&mut self) {
        let kw = self.bump(); // consume `profile`
        if !self.current_path.is_empty() {
            self.error_at(
                "E018",
                "profile blocks may only appear at document root",
                &kw,
            );
            return;
        }
        let name_tok = self.peek().clone();
        let name = match &name_tok.kind {
            TokenKind::String(_)
            | TokenKind::SingleString
            | TokenKind::MlString(_)
            | TokenKind::MlSingleString => {
                self.bump();
                // A profile name is a static label; interpolation in it is
                // meaningless, so require a plain name.
                if name_tok.text.contains("${") {
                    self.error_at(
                        "E018",
                        "profile names must be plain string literals",
                        &name_tok,
                    );
                    return;
                }
                name_tok.text.clone()
            }
            _ => {
                self.error_at("E018", "profile blocks need a string name", &name_tok);
                return;
            }
        };
        // Normalize the name before anything else: it is a static label,
        // never interpolated, so an escaped dollar is a plain dollar here.
        // Normalizing first keeps duplicate detection sound (`"$"` vs
        // `"\$"` collide instead of silently replacing). Only marked
        // sentinels convert; a literal U+E000 keeps its identity.
        let name = Self::render_marked(&name, &Self::sentinel_marks(&name, &name_tok.kind));
        if name.is_empty() {
            self.error_at("E018", "profile name must not be empty", &name_tok);
            return;
        }
        if self.module.profiles.contains_key(&name) {
            self.error_at("E018", format!("duplicate profile \"{name}\""), &name_tok);
            return;
        }
        // Brace form (`profile "n" { … }`) or indentation form
        // (`profile "n":` + indented body, spec §2.8).
        enum ProfileBody {
            Brace,
            Block(usize),
        }
        let body = match self.peek_kind() {
            TokenKind::LBrace => {
                self.bump();
                ProfileBody::Brace
            }
            TokenKind::Colon => {
                let colon = self.bump();
                self.skip_newlines();
                match self.peek_kind() {
                    TokenKind::Indent => {
                        let indent = self.bump();
                        ProfileBody::Block(indent_level(&indent))
                    }
                    _ => {
                        self.error_at("E018", "profile block has no indented body", &colon);
                        return;
                    }
                }
            }
            _ => {
                let tok = self.peek().clone();
                self.error_at("E018", "expected `{` or `:` after the profile name", &tok);
                return;
            }
        };
        self.record_stmt(
            &name,
            kw.line,
            self.last_end_line(),
            kw.col.saturating_sub(1) as usize,
        );
        let profile_stmt = self.statements.len() - 1;
        self.current_path.push(name.clone());
        self.ident_scopes.push(Vec::new());
        self.parent_field_scopes
            .push(std::rc::Rc::new(FieldMap::new()));
        let mut fields: SharedFields = std::rc::Rc::new(FieldMap::new());
        let mut pending = Vec::new();
        let saved_in_profile = self.in_profile;
        self.in_profile = true;
        self.push_merge_scope();
        match body {
            ProfileBody::Brace => self.parse_body(&mut fields, BodyEnd::Brace, &mut pending),
            ProfileBody::Block(level) => {
                self.parse_body(&mut fields, BodyEnd::Block(level), &mut pending)
            }
        }
        self.in_profile = saved_in_profile;
        self.parent_field_scopes.pop();
        self.splice_includes(&mut fields, pending, true);
        let idents = self.ident_scopes.pop().unwrap_or_default();
        // Sibling resolution against the profile's own fields happens in
        // the final pass (together with the root fallback) so forward
        // references work uniformly.
        self.pending_profiles.push((idents, fields.clone()));
        let table_id = self.module.add_node(Node::Table {
            fields: own_fields(fields),
        });
        self.attach_merge_scope(table_id);
        self.statements[profile_stmt].end_line = self.last_end_line();
        self.current_path.pop();
        self.module.profiles.insert(name, table_id);
    }

    // ------------------------------------------------------------------
    // include "path" [as alias] [private]  (spec §2.7)
    // ------------------------------------------------------------------

    /// Maximum include nesting depth (files within files).
    const MAX_INCLUDE_DEPTH: usize = 32;
    /// Maximum include resolutions per parse (LANG-C-002). Depth is
    /// bounded separately; this bounds BREADTH and repetition, which is
    /// what makes a 1 KB fan-out graph exponential. 256 resolutions is
    /// far above any real document (the repo's own include fixtures use
    /// fewer than ten) and still bounds work to a linear scan of that
    /// many files.
    const MAX_INCLUDES_PER_PARSE: usize = 256;
    /// Maximum bytes read through includes per parse: 16 MiB. Bounds
    /// the parse-phase arena growth a hostile graph can force, even when
    /// the file count stays under the resolution cap.
    const MAX_INCLUDED_BYTES: usize = 16 * 1024 * 1024;

    /// Parse an `include` statement. The path must be a string literal;
    /// anything else is E015. The statement is recorded for resolution
    /// when the enclosing scope closes (includes are file-level defaults
    /// merged after all local keys are known).
    fn parse_include(&mut self, pending: &mut Vec<PendingInclude>) {
        let kw = self.bump(); // consume `include`
        let path_tok = self.peek().clone();
        let path = match &path_tok.kind {
            TokenKind::String(_)
            | TokenKind::SingleString
            | TokenKind::MlString(_)
            | TokenKind::MlSingleString => {
                self.bump();
                path_tok.text.clone()
            }
            _ => {
                self.error_at("E015", "include paths must be string literals", &path_tok);
                self.bump(); // guarantee progress
                return;
            }
        };
        if path.contains("${")
            || Self::has_marked(&path, &Self::sentinel_marks(&path, &path_tok.kind))
        {
            self.error_at(
                "E015",
                "interpolation in include paths is a hard error; paths must be static string literals",
                &path_tok,
            );
            return;
        }
        // Portability (LANG-H-004): refuse the form at parse time in every
        // mode, so a string-only embedding (FFI/WASM) reports the same
        // E026 a file parse does instead of the generic "includes need a
        // file" E015.
        if path.contains('\\') || looks_windows_absolute(&path) {
            self.error_at(
                "E026",
                format!(
                    "include path is not portable (got `{path}`): use '/' separators and a path relative to the including file"
                ),
                &path_tok,
            );
            return;
        }
        // Optional inline content pin, `as alias`, and `private`, in any
        // order (L-P06 pins the file's bytes; the pin belongs in the
        // importing document).
        let mut alias: Option<String> = None;
        let mut private = false;
        let mut expected_hash: Option<String> = None;
        loop {
            let t = self.peek().clone();
            match &t.kind {
                TokenKind::HashPin(digest) if expected_hash.is_none() => {
                    self.bump();
                    expected_hash = Some(digest.clone());
                }
                TokenKind::Ident if t.text == "as" && alias.is_none() => {
                    self.bump();
                    match self.expect(TokenKind::Ident) {
                        Some(name) => alias = Some(name.text),
                        None => return,
                    }
                }
                TokenKind::Ident if t.text == "private" && !private => {
                    self.bump();
                    private = true;
                }
                _ => break,
            }
        }
        // L-P06: a malformed or repeated option must not fall through to
        // statement parsing - that would export a bogus `sha256` key and
        // silently skip the pin. Only same-line tokens are candidate
        // options; `sha256 = ...` on the next line is an ordinary key.
        let next = self.peek().clone();
        if next.line == path_tok.end_line {
            match &next.kind {
                TokenKind::HashPin(_) => {
                    self.error_at(
                        "E015",
                        "include statement has a repeated sha256 pin; give the pin once"
                            .to_string(),
                        &next,
                    );
                    return;
                }
                TokenKind::Ident if matches!(next.text.as_str(), "sha256" | "as" | "private") => {
                    self.error_at(
                        "E015",
                        format!(
                            "malformed include statement: `{}` needs its value and may appear only once",
                            next.text
                        ),
                        &next,
                    );
                    return;
                }
                _ => {}
            }
        }
        let key = alias.clone().unwrap_or_else(|| path.clone());
        self.record_stmt(
            &key,
            kw.line,
            self.last_end_line(),
            kw.col.saturating_sub(1) as usize,
        );
        self.module.includes.push(IncludeStmt {
            path: path.clone(),
            alias: alias.clone(),
            private,
            expected_hash: expected_hash.clone(),
            scope_path: self.current_path.clone(),
            profile: self.in_profile,
            line: kw.line,
        });
        pending.push(PendingInclude {
            path,
            alias,
            private,
            expected_hash,
            tok: path_tok,
            patch_mark: self.module.patches.len(),
        });
    }

    /// Load and sub-parse one include, returning its root table node.
    /// Returns None after recording E015/E016/E017. The sub-parse shares
    /// the arena, bindings, graph, and diagnostics; scope stacks, file
    /// identity, style counters, and the module root are saved and
    /// restored so the included file parses as its own document.
    fn load_include(&mut self, inc: &PendingInclude) -> Option<NodeId> {
        use std::path::{Component, PathBuf};
        let fail = |me: &mut Parser, code: &str, msg: String| {
            me.error_at(code, msg, &inc.tok);
            None
        };
        // An empty path is E015 (no path declared), not a host-dependent
        // E017 from asking the filesystem to read the including directory
        // (LANG-H-902).
        if inc.path.trim().is_empty() {
            return fail(self, "E015", "include needs a path".to_string());
        }
        // Portability (LANG-H-004): include paths are '/'-separated and
        // relative to the including file. A backslash separator or a
        // Windows drive-letter absolute resolves differently on every host
        // (or not at all), so it is refused on all of them instead of
        // surfacing as a host-dependent E017.
        if inc.path.contains('\\') || looks_windows_absolute(&inc.path) {
            return fail(
                self,
                "E026",
                format!(
                    "include path is not portable (got `{}`): use '/' separators and a path relative to the including file",
                    inc.path
                ),
            );
        }
        // Policy: literal relative paths stay inside the tree by default.
        let raw = std::path::Path::new(&inc.path);
        if !self.options.allow_parent_escapes {
            if raw.is_absolute() {
                return fail(
                    self,
                    "E015",
                    format!(
                        "include paths must be relative (got `{}`); pass --allow-parent-escapes to override",
                        inc.path
                    ),
                );
            }
            if raw.components().any(|c| matches!(c, Component::ParentDir)) {
                return fail(
                    self,
                    "E015",
                    format!(
                        "include paths must not escape the including directory via `..` (got `{}`); pass --allow-parent-escapes to override",
                        inc.path
                    ),
                );
            }
        }
        // A loader parse resolves and calls back in the lexical frame the
        // host supplied; a filesystem parse uses the canonical file.
        let base_file = if self.options.include_loader.is_some() {
            self.current_lexical_file
                .as_ref()
                .or(self.current_file.as_ref())
        } else {
            self.current_file.as_ref()
        };
        let base_dir: PathBuf = base_file
            .and_then(|f| f.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let joined = base_dir.join(raw);
        // Canonicalization splits by source (F-016): the filesystem path
        // needs existence, so a host loader (virtual FS: browser blobs,
        // archives, test fixtures) takes the lexical branch, which never
        // touches the disk. `..`/absolute were already gated above (or
        // explicitly allowed); symlinks do not resolve on the lexical
        // branch, a documented delta the parent-escape check below covers
        // by comparing normalized stems on both sides.
        fn lexical_join(base: &std::path::Path, raw: &std::path::Path) -> PathBuf {
            let mut out = base.to_path_buf();
            for c in raw.components() {
                match c {
                    Component::CurDir => {}
                    Component::ParentDir => {
                        out.pop();
                    }
                    Component::Normal(s) => out.push(s),
                    Component::RootDir | Component::Prefix(_) => {
                        out = PathBuf::from(c.as_os_str());
                    }
                }
            }
            out
        }
        let has_loader = self.options.include_loader.is_some();
        let lexical_include = has_loader.then(|| lexical_join(&base_dir, raw));
        let canonical = if let Some(lexical) = &lexical_include {
            // Loader paths never touch the disk. They still share the
            // document's frame: make the lexical join absolute so
            // root-relative include pins match a filesystem parse of the
            // same tree (L-P03). The loader callback keeps receiving the
            // lexical path (the host's virtual-path contract).
            std::path::absolute(lexical).unwrap_or_else(|_| lexical.clone())
        } else {
            match joined.canonicalize() {
                Ok(p) => p,
                Err(e) => {
                    return fail(
                        self,
                        "E017",
                        format!("cannot read include file `{}`: {e}", joined.display()),
                    );
                }
            }
        };
        if !self.options.allow_parent_escapes {
            let contained = if has_loader {
                let base = std::path::absolute(&base_dir).unwrap_or_else(|_| base_dir.clone());
                canonical.starts_with(base)
            } else if let Ok(base_canon) = base_dir.canonicalize() {
                canonical.starts_with(&base_canon)
            } else {
                true
            };
            if !contained {
                return fail(
                        self,
                        "E015",
                        format!(
                            "include target `{}` escapes the including directory; pass --allow-parent-escapes to override",
                            canonical.display()
                        ),
                    );
            }
        }
        if self.include_stack.contains(&canonical) {
            return fail(
                self,
                "E016",
                format!(
                    "circular include detected: `{}` is already being parsed ({})",
                    canonical.display(),
                    self.include_stack
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(" -> ")
                ),
            );
        }
        if self.include_stack.len() >= Self::MAX_INCLUDE_DEPTH {
            return fail(
                self,
                "E016",
                format!(
                    "maximum include depth ({}) exceeded",
                    Self::MAX_INCLUDE_DEPTH
                ),
            );
        }
        // Breadth/repetition bound (LANG-C-002): a fan-out graph resolves
        // exponentially many includes at a small depth. Fail fast with a
        // dedicated code instead of grinding through gigabytes of arena.
        if self.includes_resolved >= Self::MAX_INCLUDES_PER_PARSE {
            return fail(
                self,
                "E028",
                format!(
                    "include fan-out budget exceeded ({} resolutions); a document may include at most {} files",
                    self.includes_resolved,
                    Self::MAX_INCLUDES_PER_PARSE
                ),
            );
        }
        if self.included_bytes >= Self::MAX_INCLUDED_BYTES {
            return fail(
                self,
                "E028",
                format!(
                    "include size budget exceeded ({} bytes read); a document may include at most {} bytes",
                    self.included_bytes,
                    Self::MAX_INCLUDED_BYTES
                ),
            );
        }
        // Signed overlays (C-052): with a trusted set, the include
        // must carry a valid sibling signature — fail closed before
        // a single byte is parsed. The content below is read once
        // and verified in memory (no check/use gap); only the
        // sidecar itself is read separately, which cannot smuggle
        // unverified content past the check. (Cloned: the failure
        // path needs `self` mutably.)
        let trust = self.trust.clone();
        // Host loader hook (F-016): replaces ONLY the filesystem read.
        // Canonicalization, depth, and trust verification around it are
        // unchanged; a hook failure surfaces exactly like a read failure.
        let src = match self.options.include_loader.clone() {
            Some(loader) => {
                let callback_path = lexical_include
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| canonical.to_string_lossy().into_owned());
                match loader(&callback_path) {
                    Ok(s) => {
                        let remaining =
                            Self::MAX_INCLUDED_BYTES.saturating_sub(self.included_bytes);
                        if s.len() > remaining {
                            return fail(
                                self,
                                "E028",
                                format!(
                                    "include size budget exceeded ({} bytes read); a document may include at most {} bytes",
                                    self.included_bytes,
                                    Self::MAX_INCLUDED_BYTES
                                ),
                            );
                        }
                        if self.options.max_input_bytes != 0
                            && s.len() > self.options.max_input_bytes
                        {
                            self.budget_violation =
                                Some("include exceeds max_input_bytes".to_string());
                            return fail(
                                self,
                                "E029",
                                format!(
                                    "parse budget exceeded: input is {} bytes; the limit is {}",
                                    s.len(),
                                    self.options.max_input_bytes
                                ),
                            );
                        }
                        std::sync::Arc::new(s)
                    }
                    Err(e) => {
                        return fail(
                            self,
                            self.options.include_error_code.unwrap_or("E017"),
                            format!("include loader refused `{raw:?}`: {e}"),
                        );
                    }
                }
            }
            None => {
                // Size pre-check before allocating (LANG-C-003): an
                // include over the remaining byte budget must be rejected
                // by its metadata, never read into memory first.
                if let Ok(meta) = std::fs::metadata(&canonical) {
                    let remaining = Self::MAX_INCLUDED_BYTES.saturating_sub(self.included_bytes);
                    if meta.len() > remaining as u64 {
                        return fail(
                            self,
                            "E028",
                            format!(
                                "include size budget exceeded ({} bytes read); a document may include at most {} bytes",
                                self.included_bytes,
                                Self::MAX_INCLUDED_BYTES
                            ),
                        );
                    }
                    if self.options.max_input_bytes != 0
                        && meta.len() > self.options.max_input_bytes as u64
                    {
                        let message = format!(
                            "parse budget exceeded: input is {} bytes; the limit is {}",
                            meta.len(),
                            self.options.max_input_bytes
                        );
                        self.budget_violation = Some(message.clone());
                        return fail(self, "E029", message);
                    }
                }
                let read = self.include_intern.borrow_mut().source(&canonical);
                match read {
                    Ok(s) => s,
                    Err(e) => {
                        return fail(
                            self,
                            "E017",
                            format!("cannot read include file `{}`: {e}", canonical.display()),
                        );
                    }
                }
            }
        };
        // One digest per include: pins, provenance, the store, and the
        // lex cache all use it (L-P03/L-P04/L-P32).
        let content_hash = crate::provenance::sha256_hex(src.as_bytes());
        if let Some(keys) = &trust {
            let label = canonical.to_string_lossy().into_owned();
            match crate::sign::read_sidecar(&canonical, &label) {
                Err(failure) => {
                    return fail(self, failure.code, failure.message);
                }
                Ok(sidecar) => {
                    // The identity is the include path as the document
                    // spells it (LANG-I-002): a signed file copied to
                    // another path fails E039.
                    if let Err(failure) =
                        crate::sign::verify_bytes(&label, &inc.path, src.as_bytes(), &sidecar, keys)
                    {
                        return fail(self, failure.code, failure.message);
                    }
                }
            }
        }
        // L-P03/L-P06: verify the include's content against the pin in the
        // importing document (inline `sha256:<hex>`) and/or the lockfile.
        // A mismatch is a hard error; a missing pin is an error in Enforce
        // mode and a loud W017 in Warn mode. The accepted resolution is
        // recorded for the audit receipt.
        let actual_hash = content_hash.clone();
        let resolved =
            crate::provenance::root_relative(&canonical, self.options.root_dir.as_deref());
        let mut resolution = crate::ir::IncludeResolutionKind::Unpinned;
        if let Some(expected) = &inc.expected_hash {
            if !expected.eq_ignore_ascii_case(&actual_hash) {
                return fail(
                    self,
                    "E041",
                    format!(
                        "include `{}` content hash mismatch: the document pins sha256:{expected}, the file is sha256:{actual_hash}",
                        inc.path
                    ),
                );
            }
            resolution = crate::ir::IncludeResolutionKind::Inline;
        }
        // Decide before any diagnostic borrows the parser mutably, so the
        // lock is read in place (no per-include clone).
        enum LockVerdict {
            Matched,
            Content,
            Mismatch(String),
            Missing,
            Unpinned,
        }
        let verdict = match self.options.include_lock.as_ref() {
            None => None,
            Some(lock) => {
                // The resolved path disambiguates one spelling used from
                // several directories; a spelling pin serves hand-written
                // locks that record no resolved path.
                let pinned = lock
                    .resolved
                    .get(&resolved)
                    .or_else(|| lock.pins.get(&inc.path));
                Some(match pinned {
                    Some(wants)
                        if !wants
                            .iter()
                            .any(|want| want.eq_ignore_ascii_case(&actual_hash)) =>
                    {
                        LockVerdict::Mismatch(wants.first().cloned().unwrap_or_default())
                    }
                    Some(_) => LockVerdict::Matched,
                    // Content admits a renamed include only in warn mode
                    // (a lockfile that predates spelling pins). Under
                    // enforcement a lockfile is an allow-list of edges as
                    // well as bytes: a spelling absent from the lock is
                    // refused even when its content matches another pin.
                    None if lock.mode == crate::provenance::LockMode::Warn
                        && lock.hashes.contains(&actual_hash) =>
                    {
                        LockVerdict::Content
                    }
                    None if lock.mode == crate::provenance::LockMode::Enforce => {
                        LockVerdict::Missing
                    }
                    None => LockVerdict::Unpinned,
                })
            }
        };
        match verdict {
            Some(LockVerdict::Mismatch(want)) => {
                return fail(
                    self,
                    "E041",
                    format!(
                        "include `{}` ({resolved}) does not match the lockfile pin (lockfile sha256:{want}, file sha256:{actual_hash})",
                        inc.path
                    ),
                );
            }
            Some(LockVerdict::Matched) => {
                if !matches!(resolution, crate::ir::IncludeResolutionKind::Inline) {
                    resolution = crate::ir::IncludeResolutionKind::LockPath;
                }
            }
            Some(LockVerdict::Content) => {
                if !matches!(resolution, crate::ir::IncludeResolutionKind::Inline) {
                    resolution = crate::ir::IncludeResolutionKind::LockContent;
                }
            }
            Some(LockVerdict::Missing) => {
                return fail(
                    self,
                    "E041",
                    format!(
                        "include `{}` has no lockfile pin; re-run `active lock` before evaluating",
                        inc.path
                    ),
                );
            }
            Some(LockVerdict::Unpinned) => {
                // An inline pin already proved this include; a legacy
                // lock's lack of a spelling pin is not a warning.
                if !matches!(resolution, crate::ir::IncludeResolutionKind::Inline) {
                    self.warn_at(
                        "W017",
                        format!(
                            "include `{}` is not pinned by the lockfile; the file is trusted by path only",
                            inc.path
                        ),
                        &inc.tok,
                    );
                }
            }
            None => {}
        }
        // L-P04: deduplicate the include graph at the storage layer. A
        // cache failure is informational: the tree and hashes are
        // unchanged.
        if let Some(root) = self.options.include_store.clone() {
            let store = crate::store::Store::new(root);
            let published = self.include_intern.borrow().published(&actual_hash);
            if !published {
                match store.put_hashed(&actual_hash, src.as_bytes()) {
                    Ok(()) => self
                        .include_intern
                        .borrow_mut()
                        .mark_published(actual_hash.clone()),
                    Err(e) => {
                        self.note_at("W018", format!("include store write failed: {e}"), &inc.tok)
                    }
                }
            }
        }
        let pin = crate::ir::IncludePin {
            as_written: inc.path.clone(),
            resolved,
            stamp: canonical.to_string_lossy().into_owned(),
            sha256: actual_hash,
        };
        self.module.include_pins.push(pin.clone());
        self.module.include_resolutions.push((pin, resolution));
        // Save per-file session state; the arena, bindings, graph,
        // diagnostics, and options are intentionally shared.
        let saved_file = self.current_file.clone();
        let saved_lexical_file = self.current_lexical_file.clone();
        let saved_root = self.module.root;
        let saved_scopes = std::mem::take(&mut self.ident_scopes);
        let saved_path = self.current_path.clone();
        let saved_brace = self.brace_tables;
        let saved_indent = self.indent_tables;
        let saved_in_include = self.in_include;
        let saved_in_profile = self.in_profile;
        self.current_file = Some(canonical.clone());
        self.current_lexical_file = lexical_include.clone().or_else(|| Some(canonical.clone()));
        self.includes_resolved = self.includes_resolved.saturating_add(1);
        self.included_bytes = self.included_bytes.saturating_add(src.len());
        self.include_stack.push(canonical);
        self.in_include = true;
        // An included file is a fresh document: profiles allowed at its
        // root, with resolution deferred to the outer document end.
        self.in_profile = false;
        // Included files lex fresh (their own Indent/Dedent stacks),
        // under the same sliding deadline as the document that included
        // them: an include graph is one parse from the host's point of
        // view, and its bytes extend the budget they consume.
        self.charge_include_bytes(src.len());
        // L-P32: intern the lexed stream by content hash. Distinct-file
        // fan-out is still bounded by C-002 above; this only avoids
        // re-lexing identical content already parsed in this evaluation.
        let cached = self.include_intern.borrow().lexed(&content_hash);
        if cached.is_some() {
            // A cache hit skips the lexer loop, so keep the documented
            // "once per include" clock check before reusing it.
            if let Some(end) = self.wall_deadline() {
                if std::time::Instant::now() >= end {
                    let message = format!(
                        "parse budget exceeded: the {} ms parse wall budget was reached while lexing an include",
                        self.wall_budget_ms
                    );
                    self.budget_violation = Some(message.clone());
                    return fail(self, "E029", message);
                }
            }
        }
        let lexed = if let Some(cached) = cached {
            cached
        } else {
            let mut lexer = Lexer::new(&src);
            lexer.deadline = self.wall_deadline();
            let lexed = std::sync::Arc::new(lexer.tokenize());
            if lexed.budget_exceeded {
                let message = format!(
                    "parse budget exceeded: the {} ms parse wall budget was reached while lexing an include",
                    self.wall_budget_ms
                );
                self.budget_violation = Some(message.clone());
                return fail(self, "E029", message);
            }
            self.include_intern
                .borrow_mut()
                .store_lexed(content_hash.clone(), lexed.clone());
            lexed
        };
        let lex_file = self.current_file_name();
        // Included comments join the shared stream with their file
        // stamped, so annotation extraction sees included bindings'
        // contracts (C-033) without cross-file line collisions.
        let n_lex_comments = lexed.comments.len();
        self.comments.extend(lexed.comments.iter().cloned());
        self.comment_files
            .extend(std::iter::repeat_with(|| lex_file.clone()).take(n_lex_comments));
        // Aliased includes nest under the alias: scope the sub-parse
        // path so annotation paths match the merged tree (C-033).
        if let Some(alias) = inc.alias.clone() {
            self.current_path.push(alias);
        }
        let lexer_truncated = lexed.errors_truncated;
        let mut sub_errors = lexed.errors.clone();
        let mut sub_repairs = lexed.repairs.clone();
        for d in sub_errors.iter_mut().chain(sub_repairs.iter_mut()) {
            if d.file.is_none() {
                d.file = lex_file.clone();
            }
        }
        self.extend_diags(sub_errors);
        self.extend_heal(sub_repairs);
        if lexer_truncated {
            self.errors_truncated = true;
            self.diag_truncated = true;
        }
        // The outer token stream is NOT exhausted (table bodies end
        // mid-stream), so save and restore it around the sub-parse.
        let saved_tokens = std::mem::take(&mut self.tokens);
        let saved_pos = self.pos;
        let include_source = (*src).clone();
        let saved_source = std::mem::replace(&mut self.source, include_source.clone());
        let mut include_line_starts = vec![0usize];
        for (index, ch) in include_source.char_indices() {
            if ch == '\n' {
                include_line_starts.push(index + 1);
            }
        }
        let saved_line_starts = std::mem::replace(&mut self.line_starts, include_line_starts);
        self.tokens = lexed.tokens.clone();
        self.pos = 0;
        self.parse_document();
        self.tokens = saved_tokens;
        self.pos = saved_pos;
        self.source = saved_source;
        self.line_starts = saved_line_starts;
        // Restore the outer session; keep the shared arena, bindings,
        // graph, diagnostics, includes list, and trivia.
        let sub_root = self.module.root;
        self.module.root = saved_root;
        self.current_file = saved_file;
        self.current_lexical_file = saved_lexical_file;
        self.include_stack.pop();
        self.current_path = saved_path;
        self.brace_tables = saved_brace;
        self.indent_tables = saved_indent;
        self.in_include = saved_in_include;
        self.in_profile = saved_in_profile;
        self.ident_scopes = saved_scopes;
        sub_root
    }

    /// Resolve and merge a scope's recorded includes (spec §2.7).
    /// Included files provide defaults: explicit local keys always win
    /// regardless of position; among several included files the LAST one
    /// wins (cascade). Tables merge recursively with local-wins at every
    /// level (see merge_tables_at). An included file's `let` bindings
    /// merge into the shared bindings without overwriting local ones;
    /// private includes contribute only bindings, never fields.
    /// `profile_scope` is true when the target scope is a profile body:
    /// schemas arriving through those includes are E020 (spec §2.10).
    fn splice_includes(
        &mut self,
        fields: &mut SharedFields,
        mut pending: Vec<PendingInclude>,
        profile_scope: bool,
    ) {
        if pending.is_empty() {
            return;
        }
        if !self.options.enable_includes {
            for inc in &pending {
                self.error_at(
                    "E015",
                    "include statements require file-based parsing (parse_file); string input stays hermetic",
                    &inc.tok,
                );
            }
            return;
        }
        if !self.options.resolve_includes {
            // Formatting mode: keep the statements, skip the merge.
            return;
        }
        // Dotted paths of keys contributed by includes in this scope
        // (spec §2.7). A marked path cascades (later includes win); an
        // unmarked path is local content that never loses. Subtree paths
        // are marked on insert so nested levels decide correctly.
        let mut spliced: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Bare includes splice their root's *fields*, so the included root
        // node is not part of the parent tree. Its deferred merges must be
        // transferred to this scope for the accepted paths, or the union
        // would be computed on an orphan value.
        let mut bare_roots: Vec<NodeId> = Vec::new();
        let mut pi = 0usize;
        while pi < pending.len() {
            let inc = pending[pi].clone();
            let patches_before = self.module.patches.len();
            let loaded = self.load_include(&inc);
            // Included patches belong textually at the include statement:
            // move everything the load appended back to the recorded mark
            // so cross-file application order matches source order.
            // Layout: [head..mark] ++ [mark..old] ++ [new...] becomes
            // [head..mark] ++ [new...] ++ [mark..old]. Marks recorded
            // after this insertion point shift by the inserted count so
            // later includes keep stable source-order positions.
            let mark = inc.patch_mark.min(patches_before);
            let old_tail_len = patches_before - mark;
            let mut inserted = 0usize;
            if self.module.patches.len() > patches_before {
                let mut tail: Vec<NodeId> = self.module.patches.drain(mark..).collect();
                let new_part: Vec<NodeId> = tail.split_off(old_tail_len.min(tail.len()));
                inserted = new_part.len();
                self.module.patches.extend(new_part);
                self.module.patches.extend(tail);
            }
            for later in pending.iter_mut().skip(pi + 1) {
                if later.patch_mark >= mark {
                    later.patch_mark += inserted;
                }
            }
            pi += 1;
            let Some(sub_root) = loaded else {
                continue;
            };
            let sub_fields = match self.module.get(sub_root) {
                Some(Node::Table { fields }) => fields.clone(),
                _ => continue,
            };
            if inc.private {
                match inc.alias {
                    Some(name) => {
                        // The alias itself becomes a referenceable binding;
                        // a local `let` of the same name always wins, and
                        // parse_let clears the mark so later includes skip.
                        if !self.module.bindings.contains_key(&name)
                            || self.binding_spliced.contains(&name)
                        {
                            self.module.bindings.insert(name.clone(), sub_root);
                            self.binding_spliced.insert(name);
                        }
                    }
                    None => {
                        for (k, v) in sub_fields {
                            if !self.module.bindings.contains_key(&k)
                                || self.binding_spliced.contains(&k)
                            {
                                self.module.bindings.insert(k.clone(), v);
                                self.binding_spliced.insert(k);
                            }
                        }
                    }
                }
                continue;
            }
            match inc.alias {
                Some(name) => {
                    // Aliased public includes nest under the alias with
                    // the same defaults rule as bare keys.
                    self.merge_key(fields, name, sub_root, &mut spliced);
                }
                None => {
                    for (k, v) in sub_fields {
                        self.merge_key(fields, k, v, &mut spliced);
                    }
                    bare_roots.push(sub_root);
                }
            }
        }
        // A bare include's root node is not live in this tree, so move the
        // deferred merges it recorded to this scope, but only for paths
        // whose kept candidate actually survived the local-wins splice.
        for root in bare_roots {
            let Some(pending) = self.module.merge_pending.remove(&root) else {
                continue;
            };
            for mut entry in pending {
                // The path is include-provided in this scope (a later
                // source may have replaced the node itself), so both
                // peers compete; a local path stays local-wins.
                if spliced.contains(&entry.local) {
                    // Relative to this document every candidate came
                    // through an include, even when it was local to the
                    // included file.
                    for candidate in &mut entry.candidates {
                        candidate.source = self.merge_source(candidate.node);
                    }
                    if let Some(scope) = self.merge_scopes.last_mut() {
                        scope.push(entry);
                    }
                }
            }
        }
        if profile_scope {
            self.reject_profile_schemas(fields);
        }
    }

    /// Reject schemas that entered a profile through an include (spec
    /// §2.10, E020). Direct schema blocks are already banned inside
    /// profiles (`in_profile`), but included files parse fresh with
    /// `in_profile = false`, so without this check an included schema
    /// would survive as a SchemaTable value, evaluate to Null, and leak
    /// `"schema": null` into profile exports. Every offending schema is
    /// reported at its own span (with its file) and detached so profile
    /// values stay clean; the rest of the included data merges normally.
    /// Ancestor data tables are preserved: only the schema keys leave.
    fn reject_profile_schemas(&mut self, fields: &mut SharedFields) {
        let keys: Vec<(String, NodeId)> = fields.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (key, id) in keys {
            if matches!(self.module.get(id), Some(Node::SchemaTable { .. })) {
                self.report_profile_schema(id);
                std::rc::Rc::make_mut(fields).shift_remove(&key);
                continue;
            }
            let mut hits = Vec::new();
            self.strip_schema_tables(id, &mut hits);
            for hit in hits {
                self.report_profile_schema(hit);
            }
        }
    }

    /// Report one include-smuggled profile schema at its own span.
    fn report_profile_schema(&mut self, schema_id: NodeId) {
        let span = self.module.node_spans.get(&schema_id).cloned();
        let file = self.module.node_files.get(&schema_id).cloned();
        self.push_diag(Diagnostic {
            severity: Severity::Error,
            code: "E020".into(),
            message: "schemas may not appear inside profiles, including through includes; move the schema to the document root".into(),
            path: None,
            span,
            repair: None,
            confidence: 1.0,
            file,
        });
    }

    /// Remove SchemaTable nodes under the value table `id`, recursing
    /// into nested tables (an aliased include can nest a schema under
    /// data). Direct schema children leave by key; deeper hits are
    /// removed in place so ancestor data tables survive. Collects every
    /// removed schema node for diagnostics.
    fn strip_schema_tables(&mut self, id: NodeId, out: &mut Vec<NodeId>) {
        let children: Vec<(String, NodeId)> = match self.module.get(id) {
            Some(Node::Table { fields }) => fields.clone().into_iter().collect(),
            // A schema node here means strip was called on one directly;
            // the caller drops its key, so just record it.
            Some(Node::SchemaTable { .. }) => {
                out.push(id);
                return;
            }
            _ => return,
        };
        for (k, v) in &children {
            if matches!(self.module.get(*v), Some(Node::SchemaTable { .. })) {
                if let Some(Node::Table { fields }) = self.module.get_mut(id) {
                    fields.shift_remove(k);
                }
                out.push(*v);
            } else {
                self.strip_schema_tables(*v, out);
            }
        }
    }

    /// Merge one included value under `key` (spec §2.7 defaults rule):
    /// fresh keys are taken (whole subtree marked); conflicts on marked
    /// paths cascade (later file wins, tables recurse); conflicts on
    /// unmarked paths fill gaps only (tables recurse with local-wins,
    /// scalars untouched).
    fn merge_key(
        &mut self,
        fields: &mut SharedFields,
        key: String,
        inc_id: NodeId,
        spliced: &mut std::collections::HashSet<String>,
    ) {
        // Included root metadata never enters the composed tree: the
        // host resolves mode/capabilities from the main file only
        // (spec/mode.md §1; includes inherit nothing). A root `schema`
        // IS composable: included schemas are a supported
        // contract-sharing feature (spec §2.7). A root
        // `active_profile` is an ordinary value the evaluator reads
        // after the merge, so an include may supply it as a default
        // (spec/grammar.md §2.7, spec/specification.md §3.5).
        if matches!(key.as_str(), "active_mode" | "active_capabilities") {
            return;
        }
        match fields.get(&key) {
            None => {
                std::rc::Rc::make_mut(fields).insert(key.clone(), inc_id);
                self.mark_subtree(&key, inc_id, spliced);
            }
            Some(_) if spliced.contains(&key) => {
                self.merge_tables_at(fields, &key, inc_id, spliced, true);
            }
            Some(_) => {
                self.merge_tables_at(fields, &key, inc_id, spliced, false);
            }
        }
    }

    /// Merge table `inc_id` into the table under `key` in place when both
    /// sides are tables; on a scalar conflict overwrite only in cascade
    /// mode. Anything else is a no-op (the defaults rule already
    /// decided). Merging in place keeps edges and references valid;
    /// merged-in fields gain dependency edges to their new parent.
    fn merge_tables_at(
        &mut self,
        fields: &mut SharedFields,
        key: &str,
        inc_id: NodeId,
        spliced: &mut std::collections::HashSet<String>,
        overwrite: bool,
    ) {
        // SchemaTable × SchemaTable unions field-wise like value tables
        // (spec §2.10): an included schema merges with a local one
        // instead of clobbering it. Schema-vs-data conflicts fall
        // through to the scalar rules below.
        if matches!(self.module.get(inc_id), Some(Node::SchemaTable { .. })) {
            if let Some(&local_id) = fields.get(key) {
                if local_id != inc_id
                    && matches!(self.module.get(local_id), Some(Node::SchemaTable { .. }))
                {
                    match self.merge_schemas_inner(local_id, inc_id, key, spliced, overwrite) {
                        Ok(changed) => {
                            if changed {
                                spliced.insert(key.to_string());
                            }
                        }
                        Err(message) => self.record_merge_identity_error(message, inc_id),
                    }
                    return;
                }
            }
        }
        let Some(Node::Table { fields: inc_fields }) = self.module.get(inc_id) else {
            // Scalar-vs-table conflict: replace only when cascading over a
            // fully include-provided table. A table with any local
            // (unmarked) content keeps local-wins and ignores the scalar.
            if spliced.contains(key) {
                if let Some(&local_id) = fields.get(key) {
                    if !self.has_unmarked(local_id, key, spliced) {
                        if self.is_contract(local_id) || self.is_contract(inc_id) {
                            std::rc::Rc::make_mut(fields).insert(key.to_string(), inc_id);
                            self.mark_subtree(key, inc_id, spliced);
                        } else {
                            // Two included values disagree on shape; the
                            // evaluator compares them and reports E046.
                            self.record_merge(local_id, inc_id, key);
                        }
                    } else {
                        // The include's scalar lost to local table
                        // content; retain its attribution (M3).
                        let full = self.document_path(key);
                        self.record_replaced_include(&full, inc_id);
                    }
                }
            } else {
                // The include's value lost to a local value; retain its
                // attribution for the effect loser (M3).
                let full = self.document_path(key);
                self.record_replaced_include(&full, inc_id);
            }
            return;
        };
        let inc_fields = inc_fields.clone();
        let Some(&local_id) = fields.get(key) else {
            return;
        };
        if local_id == inc_id {
            return;
        }
        let Some(Node::Table { .. }) = self.module.get(local_id) else {
            // Table-vs-scalar conflict: a marked (previously included)
            // scalar is an equal-priority disagreement; a local scalar
            // always wins.
            if spliced.contains(key) {
                if self.is_contract(local_id) || self.is_contract(inc_id) {
                    std::rc::Rc::make_mut(fields).insert(key.to_string(), inc_id);
                    self.mark_subtree(key, inc_id, spliced);
                } else {
                    self.record_merge(local_id, inc_id, key);
                }
            } else {
                // The included table lost to a local scalar; retain its
                // attribution for the effect loser (M3).
                let full = self.document_path(key);
                self.record_replaced_include(&full, inc_id);
            }
            return;
        };
        let mut merged = match self.module.get(local_id) {
            Some(Node::Table { fields: lf }) => lf.clone(),
            _ => return,
        };
        let mut changed = false;
        for (k, v) in &inc_fields {
            let child = format!("{key}.{k}");
            match merged.get(k) {
                None => {
                    merged.insert(k.clone(), *v);
                    self.module.add_edge(*v, local_id);
                    self.mark_subtree(&child, *v, spliced);
                    changed = true;
                }
                Some(&sub_local) => {
                    if sub_local == *v {
                        continue;
                    }
                    let local_kind = self.module.get(sub_local).cloned();
                    let inc_kind = self.module.get(*v).cloned();
                    // Nested schemas union like their parents (spec §2.10).
                    if matches!(
                        (&local_kind, &inc_kind),
                        (
                            Some(Node::SchemaTable { .. }),
                            Some(Node::SchemaTable { .. })
                        )
                    ) {
                        let sub_overwrite = overwrite && spliced.contains(&child);
                        match self.merge_schemas_inner(
                            sub_local,
                            *v,
                            &child,
                            spliced,
                            sub_overwrite,
                        ) {
                            Ok(changed_here) => {
                                if changed_here {
                                    changed = true;
                                }
                            }
                            Err(message) => self.record_merge_identity_error(message, *v),
                        }
                        continue;
                    }
                    let both_tables = matches!(
                        (&local_kind, &inc_kind),
                        (Some(Node::Table { .. }), Some(Node::Table { .. }))
                    );
                    if !both_tables {
                        if spliced.contains(&child) {
                            if self.is_contract(sub_local) || self.is_contract(*v) {
                                merged.insert(k.clone(), *v);
                                self.module.add_edge(*v, local_id);
                                changed = true;
                            } else {
                                self.record_merge(sub_local, *v, &child);
                            }
                        } else {
                            // The include's leaf lost to local content;
                            // retain its attribution (M3).
                            let full = self.document_path(&child);
                            self.record_replaced_include(&full, *v);
                        }
                        continue;
                    }
                    // Recurse: the overwrite decision follows the leaf's
                    // own mark, so an included leaf nested under a local
                    // container still competes at equal priority.
                    let sub_overwrite = spliced.contains(&child);
                    if self.merge_tables_inner(sub_local, *v, &child, spliced, sub_overwrite) {
                        changed = true;
                    }
                }
            }
        }
        if changed {
            if let Some(Node::Table { fields: slot }) = self.module.get_mut(local_id) {
                *slot = merged;
            }
            spliced.insert(key.to_string());
        }
    }

    /// Merge table `inc_id`'s fields into table `local_id` in place.
    /// Shared worker for nested recursion. Returns true when the tree
    /// was actually mutated, so callers mark provenance precisely.
    fn merge_tables_inner(
        &mut self,
        local_id: NodeId,
        inc_id: NodeId,
        path: &str,
        spliced: &mut std::collections::HashSet<String>,
        overwrite: bool,
    ) -> bool {
        let Some(Node::Table { fields: inc_fields }) = self.module.get(inc_id) else {
            return false;
        };
        let inc_fields = inc_fields.clone();
        let mut merged = match self.module.get(local_id) {
            Some(Node::Table { fields: lf }) => lf.clone(),
            _ => return false,
        };
        let mut changed = false;
        for (k, v) in &inc_fields {
            let child = format!("{path}.{k}");
            match merged.get(k) {
                None => {
                    merged.insert(k.clone(), *v);
                    self.module.add_edge(*v, local_id);
                    self.mark_subtree(&child, *v, spliced);
                    changed = true;
                }
                Some(&sub_local) => {
                    if sub_local == *v {
                        continue;
                    }
                    let local_kind = self.module.get(sub_local).cloned();
                    let inc_kind = self.module.get(*v).cloned();
                    // Nested schemas union like their parents (spec §2.10).
                    if matches!(
                        (&local_kind, &inc_kind),
                        (
                            Some(Node::SchemaTable { .. }),
                            Some(Node::SchemaTable { .. })
                        )
                    ) {
                        let sub_overwrite = overwrite && spliced.contains(&child);
                        match self.merge_schemas_inner(
                            sub_local,
                            *v,
                            &child,
                            spliced,
                            sub_overwrite,
                        ) {
                            Ok(changed_here) => {
                                if changed_here {
                                    changed = true;
                                }
                            }
                            Err(message) => self.record_merge_identity_error(message, *v),
                        }
                        continue;
                    }
                    let both_tables = matches!(
                        (&local_kind, &inc_kind),
                        (Some(Node::Table { .. }), Some(Node::Table { .. }))
                    );
                    if !both_tables {
                        if spliced.contains(&child) {
                            if self.is_contract(sub_local) || self.is_contract(*v) {
                                merged.insert(k.clone(), *v);
                                self.module.add_edge(*v, local_id);
                                changed = true;
                            } else {
                                self.record_merge(sub_local, *v, &child);
                            }
                        } else {
                            // The include's leaf lost to local content;
                            // retain its attribution (M3).
                            let full = self.document_path(&child);
                            self.record_replaced_include(&full, *v);
                        }
                        continue;
                    }
                    let sub_overwrite = spliced.contains(&child);
                    if self.merge_tables_inner(sub_local, *v, &child, spliced, sub_overwrite) {
                        changed = true;
                    }
                }
            }
        }
        if changed {
            if let Some(Node::Table { fields: slot }) = self.module.get_mut(local_id) {
                *slot = merged;
            }
        }
        changed
    }

    /// Union an included schema table into a local one in place (spec
    /// §2.10): missing fields are taken, conflicting leaf fields follow
    /// local-wins (or cascade when `overwrite` over an included path),
    /// nested schema tables recurse, and `closed` follows the winner.
    /// Merging in place keeps edges valid; returns true on mutation.
    fn merge_schemas_inner(
        &mut self,
        local_id: NodeId,
        inc_id: NodeId,
        path: &str,
        spliced: &mut std::collections::HashSet<String>,
        overwrite: bool,
    ) -> Result<bool, ExtractError> {
        let (local_fields, local_closed, local_contracts) = match self.module.get(local_id) {
            Some(Node::SchemaTable {
                fields,
                closed,
                contracts,
                ..
            }) => (fields.clone(), *closed, contracts.clone()),
            _ => return Ok(false),
        };
        let (inc_fields, inc_closed, inc_meta, inc_contracts) = match self.module.get(inc_id) {
            Some(Node::SchemaTable {
                fields,
                closed,
                meta,
                contracts,
            }) => (fields.clone(), *closed, meta.clone(), contracts.clone()),
            _ => return Ok(false),
        };
        let mut merged = local_fields;
        let mut merged_closed = local_closed;
        let mut changed = false;
        if overwrite && merged_closed != inc_closed {
            merged_closed = inc_closed;
            changed = true;
        }
        for (k, v) in &inc_fields {
            let child = format!("{path}.{k}");
            match merged.get(k) {
                None => {
                    merged.insert(k.clone(), *v);
                    self.module.add_edge(*v, local_id);
                    self.mark_subtree(&child, *v, spliced);
                    changed = true;
                }
                Some(&sub_local) => {
                    if sub_local == *v {
                        continue;
                    }
                    let both_schema = matches!(
                        (self.module.get(sub_local), self.module.get(*v)),
                        (
                            Some(Node::SchemaTable { .. }),
                            Some(Node::SchemaTable { .. })
                        )
                    );
                    if both_schema {
                        let sub_overwrite = overwrite && spliced.contains(&child);
                        if self.merge_schemas_inner(
                            sub_local,
                            *v,
                            &child,
                            spliced,
                            sub_overwrite,
                        )? {
                            changed = true;
                        }
                        continue;
                    }
                    if overwrite && spliced.contains(&child) {
                        merged.insert(k.clone(), *v);
                        self.module.add_edge(*v, local_id);
                        changed = true;
                    }
                }
            }
        }
        // Evolution metadata follows local-wins: absent local keys
        // inherit the included ones. Computed outside the field
        // gate so a metadata-only inheritance still registers.
        let mut meta_changed = false;
        if let Some(Node::SchemaTable {
            meta: meta_slot, ..
        }) = self.module.get_mut(local_id)
        {
            if meta_slot.version.is_none() && inc_meta.version.is_some() {
                meta_slot.version = inc_meta.version.clone();
                meta_changed = true;
            }
            if meta_slot.min_reader.is_none() && inc_meta.min_reader.is_some() {
                meta_slot.min_reader = inc_meta.min_reader.clone();
                meta_changed = true;
            }
            if meta_slot.min_writer.is_none() && inc_meta.min_writer.is_some() {
                meta_slot.min_writer = inc_meta.min_writer.clone();
                meta_changed = true;
            }
        }
        // Contracts conjoin (L-P22): the union deduped by
        // contract_identity_key, in source/survivor order. The highest
        // priority source supplies the surviving span; an overwriting
        // duplicate replaces the earlier entry at its appended position.
        let local_snapshot = local_contracts.clone();
        let mut merged_contracts = local_contracts;
        for inc_contract in &inc_contracts {
            let inc_key = crate::ir::contract_identity_key(&self.module, inc_contract)?;
            let mut duplicate = None;
            for (index, existing) in merged_contracts.iter().enumerate() {
                let existing_key = crate::ir::contract_identity_key(&self.module, existing)?;
                if existing_key == inc_key {
                    duplicate = Some(index);
                    break;
                }
            }
            match duplicate {
                None => merged_contracts.push(inc_contract.clone()),
                Some(index) => {
                    if overwrite {
                        merged_contracts.remove(index);
                        merged_contracts.push(inc_contract.clone());
                    }
                }
            }
        }
        let contracts_changed = !Self::contracts_same_impl(&merged_contracts, &local_snapshot);
        if changed || contracts_changed {
            if let Some(Node::SchemaTable {
                fields: slot,
                closed,
                contracts,
                ..
            }) = self.module.get_mut(local_id)
            {
                *slot = merged;
                *closed = merged_closed;
                *contracts = merged_contracts;
            }
        }
        Ok(changed || meta_changed || contracts_changed)
    }

    /// Structural equality of two conjoined contract lists: node identity
    /// plus the survivor span (spans are not `PartialEq`).
    fn contracts_same_impl(left: &[crate::ir::Contract], right: &[crate::ir::Contract]) -> bool {
        left.len() == right.len()
            && left.iter().zip(right).all(|(a, b)| {
                a.schema == b.schema
                    && match (&a.span, &b.span) {
                        (None, None) => true,
                        (Some(a), Some(b)) => {
                            a.line == b.line
                                && a.column == b.column
                                && a.end_line == b.end_line
                                && a.end_column == b.end_column
                        }
                        _ => false,
                    }
            })
    }

    /// True when a table subtree contains any local (unmarked) content.
    /// Guards whole-table replacement: a later include's scalar never
    /// discards a table that still holds explicit local keys.
    fn has_unmarked(
        &self,
        id: NodeId,
        path: &str,
        spliced: &std::collections::HashSet<String>,
    ) -> bool {
        if !spliced.contains(path) {
            return true;
        }
        match self.module.get(id) {
            Some(Node::Table { fields }) => {
                let fields = fields.clone();
                fields.iter().any(|(k, v)| {
                    let child = format!("{path}.{k}");
                    self.has_unmarked(*v, &child, spliced)
                })
            }
            _ => false,
        }
    }

    /// Mark a key path and every table path below it as include-provided,
    /// so nested cascade decisions see the full provenance. Schema
    /// tables descend like value tables: without this, a later include
    /// could never cascade over an earlier include's schema fields.
    fn mark_subtree(
        &self,
        path: &str,
        id: NodeId,
        spliced: &mut std::collections::HashSet<String>,
    ) {
        spliced.insert(path.to_string());
        let children: Vec<(String, NodeId)> = match self.module.get(id) {
            Some(Node::Table { fields }) | Some(Node::SchemaTable { fields, .. }) => {
                fields.clone().into_iter().collect()
            }
            _ => return,
        };
        for (k, v) in &children {
            let child = format!("{path}.{k}");
            self.mark_subtree(&child, *v, spliced);
        }
    }

    /// `key:` followed by an indented block (indentation style, §2 and §5).
    fn parse_block_header(&mut self, parent: &mut SharedFields) {
        let key_tok = self.peek().clone();
        let key = self
            .expect(TokenKind::Ident)
            .map(|t| t.text)
            .unwrap_or_default();
        let colon = self.expect(TokenKind::Colon);
        self.skip_newlines();
        let level = if matches!(self.peek_kind(), TokenKind::Indent) {
            let indent = self.bump();
            indent_level(&indent)
        } else {
            // E008: the header has no indented body (including at EOF).
            let tok = colon.unwrap_or_else(|| self.peek().clone());
            self.error_at(
                "E008",
                format!("block header `{key}:` has no indented body"),
                &tok,
            );
            return;
        };
        // A `schema:` header parses its indented body as a schema
        // (spec §2.10).
        if key == "schema" {
            if self.in_profile {
                self.error_at("E020", "schemas may not appear inside profiles", &key_tok);
                return;
            }
            self.indent_tables += 1;
            self.record_stmt(
                &key,
                key_tok.line,
                self.last_end_line(),
                key_tok.col.saturating_sub(1) as usize,
            );
            let node = self.parse_schema_indent(&key_tok, level);
            std::rc::Rc::make_mut(parent).insert(key, node);
            return;
        }
        self.indent_tables += 1;
        let stmt_idx = self.statements.len();
        self.statements.push(StmtInfo {
            key: key.clone(),
            path: self.path_str(),
            start_line: key_tok.line,
            end_line: key_tok.line,
            level: key_tok.col.saturating_sub(1) as usize,
            file: self.current_file_name(),
        });
        self.current_path.push(key.clone());
        self.blocks.push(BlockInfo {
            path: self.path_str(),
            level,
            start_line: key_tok.line,
            file: self.current_file_name(),
        });
        self.ident_scopes.push(Vec::new());
        let mut fields: SharedFields = std::rc::Rc::new(FieldMap::new());
        let mut pending = Vec::new();
        self.parent_field_scopes.push(parent.clone());
        self.push_merge_scope();
        self.parse_body(&mut fields, BodyEnd::Block(level), &mut pending);
        self.splice_includes(&mut fields, pending, false);
        let idents = self.ident_scopes.pop().unwrap_or_default();
        let _ = self.resolve_sibling_refs(idents, &fields);
        self.parent_field_scopes.pop();
        // Tables carry their name-token span (and file stamp) like
        // every value node: tooling scopes extents off them (C-043).
        let table_id = self.add_spanned(
            Node::Table {
                fields: own_fields(fields),
            },
            &key_tok,
        );
        self.attach_merge_scope(table_id);
        self.statements[stmt_idx].end_line = self.last_end_line();
        self.current_path.pop();
        self.extract_annotations(&key, table_id, key_tok.line);
        // Repeated tables merge (L-P09): the first body stays in the
        // tree, the second is a Local-priority candidate. Tables union;
        // a disagreeing leaf is E046. No W011: nothing is discarded.
        if let Some(old) = parent.get(&key).copied() {
            self.merge_local_fields(old, table_id, &key);
            self.module
                .repeated_tables
                .entry(old)
                .or_default()
                .push(table_id);
        } else {
            std::rc::Rc::make_mut(parent).insert(key, table_id);
        }
    }

    /// `key { … }` brace-style table block (HCL-style, §2).
    fn parse_table_block(&mut self, parent: &mut SharedFields) {
        let key_tok = self.peek().clone();
        let key = self
            .expect(TokenKind::Ident)
            .map(|t| t.text)
            .unwrap_or_default();
        // A `schema` table block parses as a schema (spec §2.10).
        // The `{` is still next: parse_schema_brace consumes it.
        if key == "schema" {
            if self.in_profile {
                self.error_at("E020", "schemas may not appear inside profiles", &key_tok);
                return;
            }
            self.brace_tables += 1;
            self.record_stmt(
                &key,
                key_tok.line,
                self.last_end_line(),
                key_tok.col.saturating_sub(1) as usize,
            );
            let node = self.parse_schema_brace(&key_tok);
            std::rc::Rc::make_mut(parent).insert(key, node);
            return;
        }
        self.expect(TokenKind::LBrace);
        self.brace_tables += 1;
        let stmt_idx = self.statements.len();
        self.statements.push(StmtInfo {
            key: key.clone(),
            path: self.path_str(),
            start_line: key_tok.line,
            end_line: key_tok.line,
            level: key_tok.col.saturating_sub(1) as usize,
            file: self.current_file_name(),
        });
        self.current_path.push(key.clone());
        self.blocks.push(BlockInfo {
            path: self.path_str(),
            level: key_tok.col.saturating_sub(1) as usize,
            start_line: key_tok.line,
            file: self.current_file_name(),
        });
        self.ident_scopes.push(Vec::new());
        let mut fields: SharedFields = std::rc::Rc::new(FieldMap::new());
        let mut pending = Vec::new();
        self.parent_field_scopes.push(parent.clone());
        self.push_merge_scope();
        self.parse_body(&mut fields, BodyEnd::Brace, &mut pending);
        self.splice_includes(&mut fields, pending, false);
        let idents = self.ident_scopes.pop().unwrap_or_default();
        let _ = self.resolve_sibling_refs(idents, &fields);
        self.parent_field_scopes.pop();
        // Name-token span and file stamp, as above (C-043 scopes).
        let table_id = self.add_spanned(
            Node::Table {
                fields: own_fields(fields),
            },
            &key_tok,
        );
        self.attach_merge_scope(table_id);
        self.statements[stmt_idx].end_line = self.last_end_line();
        self.current_path.pop();
        self.extract_annotations(&key, table_id, key_tok.line);
        // Repeated tables merge (L-P09): the first body stays in the
        // tree, the second is a Local-priority candidate. Tables union;
        // a disagreeing leaf is E046. No W011: nothing is discarded.
        if let Some(old) = parent.get(&key).copied() {
            self.merge_local_fields(old, table_id, &key);
            self.module
                .repeated_tables
                .entry(old)
                .or_default()
                .push(table_id);
        } else {
            std::rc::Rc::make_mut(parent).insert(key, table_id);
        }
    }

    /// Diagnostic at an explicit token's span.
    fn error_at(&mut self, code: &str, message: impl Into<String>, tok: &Token) {
        self.push_diag(Diagnostic {
            severity: Severity::Error,
            code: code.into(),
            message: message.into(),
            path: None,
            span: Some(span_of(tok)),
            repair: None,
            confidence: 1.0,
            file: self.current_file_name(),
        });
    }

    /// Diagnostic at an explicit span (for comment-anchored diagnostics
    /// such as malformed annotations, which have no token).
    fn error_at_span(&mut self, code: &str, message: impl Into<String>, span: &Span) {
        self.push_diag(Diagnostic {
            severity: Severity::Error,
            code: code.into(),
            message: message.into(),
            path: None,
            span: Some(span.clone()),
            repair: None,
            confidence: 1.0,
            file: self.current_file_name(),
        });
    }

    /// Map a failed contract identity encoding during schema merge to one
    /// E020 parse refusal carrying the exact identity message.
    fn record_merge_identity_error(&mut self, message: ExtractError, id: NodeId) {
        let span = self.module.node_spans.get(&id).cloned();
        let file = self.module.node_files.get(&id).cloned();
        self.push_diag(Diagnostic {
            severity: Severity::Error,
            code: "E020".into(),
            message: message.to_string(),
            path: None,
            span,
            repair: None,
            confidence: 1.0,
            file,
        });
    }

    /// A repeated *schema* header still replaces the whole earlier schema
    /// (schema contracts union separately at value extraction); value
    /// table bodies merge under L-P09 and never reach this warning.
    fn warn_duplicate_table(&mut self, key: &str, span: Span) {
        self.push_heal(Diagnostic {
            severity: Severity::Warning,
            code: "W011".into(),
            message: format!("duplicate table '{key}'; previous body discarded"),
            path: None,
            span: Some(span),
            repair: None,
            confidence: 1.0,
            file: self.current_file_name(),
        });
    }

    /// Duplicate-key notice (W011): a same-scope redefinition keeps
    /// last-wins (long-standing behavior everywhere), but silence is not
    /// allowed (research P1-TI-012/HIST-YAML-004). Warning-class, recorded
    /// on module.healing so strict parsing still succeeds and the notice
    /// surfaces through evaluation diagnostics. Call BEFORE overwriting;
    /// pass whether the key already exists. Include-merge paths never call
    /// this (cross-file composition is designed, not accidental).
    fn note_duplicate_key(&mut self, key: &str, span: Option<Span>, existed: bool) {
        if existed {
            self.push_heal(Diagnostic {
                severity: Severity::Warning,
                code: "W011".into(),
                message: format!("duplicate key '{key}'; last wins"),
                path: None,
                span,
                repair: None,
                confidence: 1.0,
                file: self.current_file_name(),
            });
        }
    }

    /// Extract `schema` tables from value fields into the schema tree
    /// (spec §2.10, C-030). Runs once per document after the body parses
    /// and includes splice, before the dependency graph builds. A `schema`
    /// key holding a SchemaTable node becomes schema (never data); any
    /// other `schema`-keyed value stays ordinary data. Nested schemas
    /// attach under their parent's schema node, creating open parents
    /// as needed. Runs only at the top-level document; included files
    /// contribute through the shared fields.
    fn extract_schemas(&mut self) {
        if self.in_include {
            return;
        }
        let Some(root) = self.module.root else {
            return;
        };
        if let Some(schema_id) = self.extract_table_schema(root) {
            self.module.schema = Some(schema_id);
        }
    }

    /// Extract schemas from one value table node. Returns the schema
    /// node for this table when it has a direct `schema` child or any
    /// nested schemas, creating an open parent as needed.
    fn extract_table_schema(&mut self, table_id: NodeId) -> Option<NodeId> {
        // Snapshot the fields: extraction mutates the table in place.
        let fields = match self.module.get(table_id) {
            Some(Node::Table { fields }) => fields.clone(),
            _ => return None,
        };
        // Direct `schema` child?
        let mut schema_id = match fields.get("schema") {
            Some(&id) => match self.module.get(id) {
                Some(Node::SchemaTable { .. }) => {
                    // Detach from value fields so it never exports.
                    if let Some(Node::Table { fields }) = self.module.get_mut(table_id) {
                        fields.shift_remove("schema");
                    }
                    if let Some(snapshot) = self.module.body_fields.get_mut(&table_id) {
                        snapshot.shift_remove("schema");
                    }
                    Some(id)
                }
                // `schema` with a table value IS schema syntax
                // (spec/grammar.md section 2.10), but only a literal block
                // can declare one: an alias to a table is ambiguous (data
                // table or schema?), and guessing either way silently
                // changes the document (fuzz seed crash-a0f12d89, where a
                // recovered alias rendered as `schema = {...}` and
                // re-parsed as a schema block). Fail closed with a span.
                Some(Node::Ref(_)) => {
                    let resolves_to_table = {
                        let mut cur = id;
                        let mut table = false;
                        for _ in 0..64 {
                            match self.module.get(cur) {
                                Some(Node::Ref(next)) => cur = *next,
                                Some(Node::Table { .. }) => {
                                    table = true;
                                    break;
                                }
                                _ => break,
                            }
                        }
                        table
                    };
                    if resolves_to_table {
                        let span = self.module.node_spans.get(&id).cloned();
                        self.push_diag(Diagnostic {
                            severity: Severity::Error,
                            code: "E020".into(),
                            message: "`schema` resolves to a table through an alias; a schema \
                                      block must be written literally (rename the key if it is data)"
                                .into(),
                            path: None,
                            span,
                            repair: None,
                            confidence: 1.0,
                            file: self.current_file_name(),
                        });
                    }
                    None
                }
                _ => None,
            },
            None => None,
        };
        // Recurse into value-table children for nested schemas.
        let mut nested: IndexMap<String, NodeId> = IndexMap::new();
        for (k, v) in &fields {
            if *k == "schema" {
                continue;
            }
            if matches!(self.module.get(*v), Some(Node::Table { .. })) {
                if let Some(sub) = self.extract_table_schema(*v) {
                    nested.insert(k.clone(), sub);
                }
            }
        }
        if nested.is_empty() {
            return schema_id;
        }
        // Nested schemas need a parent: reuse the direct one or create
        // an open table.
        let parent = match schema_id {
            Some(id) => id,
            None => {
                let id = self.module.add_node(Node::SchemaTable {
                    fields: IndexMap::new(),
                    closed: false,
                    meta: crate::ir::SchemaMeta::default(),
                    contracts: Vec::new(),
                });
                schema_id = Some(id);
                id
            }
        };
        if let Some(Node::SchemaTable { fields, .. }) = self.module.get_mut(parent) {
            for (k, v) in nested {
                fields.insert(k, v);
            }
        }
        schema_id
    }

    /// Extract `depends_on` arrays from value fields into the metadata
    /// side table (spec §2.11, C-042). Runs once per document alongside
    /// schema extraction, before the dependency graph builds. A
    /// `depends_on` key holding an array of string literals detaches
    /// into `Module.depends_on` (never data, never exported); any
    /// other value stays ordinary data. Non-string elements are E022.
    /// Nested tables recurse; included files contribute through the
    /// shared fields.
    fn extract_depends_on(&mut self) {
        if self.in_include {
            return;
        }
        let Some(root) = self.module.root else {
            return;
        };
        self.extract_table_depends_on(root);
    }

    /// Remove extracted metadata from repeated bodies so the formatter
    /// does not re-emit `schema` as data or a second `depends_on` block.
    /// Runs after the live tree's extraction.
    fn scrub_repeated_metadata(&mut self) {
        let bodies: Vec<NodeId> = self
            .module
            .repeated_tables
            .values()
            .flatten()
            .copied()
            .collect();
        let mut visited = std::collections::HashSet::new();
        for id in bodies {
            self.scrub_metadata_subtree(id, &mut visited);
        }
    }

    /// Remove extracted metadata from one repeated-body table and every
    /// nested table below it, including any formatter snapshot.
    fn scrub_metadata_subtree(
        &mut self,
        id: NodeId,
        visited: &mut std::collections::HashSet<NodeId>,
    ) {
        if !visited.insert(id) {
            return;
        }
        let fields = match self.module.get(id) {
            Some(Node::Table { fields }) => fields.clone(),
            _ => return,
        };
        let remove_schema = fields
            .get("schema")
            .is_some_and(|node| matches!(self.module.get(*node), Some(Node::SchemaTable { .. })));
        let remove_depends = fields.get("depends_on").is_some_and(|node| {
            matches!(
                self.module.get(*node),
                Some(Node::Array { elements })
                    if elements.iter().all(|element| matches!(
                        self.module.get(*element),
                        Some(Node::Literal(Value::String(_)))
                    ))
            )
        });
        if let Some(Node::Table { fields }) = self.module.get_mut(id) {
            if remove_schema {
                fields.shift_remove("schema");
            }
            if remove_depends {
                fields.shift_remove("depends_on");
            }
        }
        if let Some(snapshot) = self.module.body_fields.get_mut(&id) {
            if remove_schema {
                snapshot.shift_remove("schema");
            }
            if remove_depends {
                snapshot.shift_remove("depends_on");
            }
        }
        let children: Vec<NodeId> = fields.values().copied().collect();
        for child in children {
            if matches!(self.module.get(child), Some(Node::Table { .. })) {
                self.scrub_metadata_subtree(child, visited);
            }
        }
    }

    /// Resolve the evaluation mode from a root-level
    /// `active_mode = "data" | "config"` marker (PROPOSAL §0.2, Phase
    /// M, CHECKLIST M.001–M.002). The marker STAYS a regular value
    /// key (self-describing documents; the interchange profile
    /// mandates a visible marker) while `Module.mode` drives the
    /// engine. Unknown values and non-string markers are E024 schema
    /// bugs, never silent defaults. Runs once per top-level
    /// document; included files cannot set the mode.
    fn resolve_mode(&mut self) {
        if self.in_include {
            return;
        }
        let root = match self.module.root {
            Some(root) => root,
            _ => return,
        };
        let fields = match self.module.get(root) {
            Some(Node::Table { fields, .. }) => fields.clone(),
            _ => return,
        };
        let Some(marker) = fields.get("active_mode") else {
            return;
        };
        // Only the top-level document's own marker counts: a merged
        // `active_mode` from an include is ignored entirely (no E024),
        // so included files can neither set the mode nor break the
        // document. Local markers carry the current file (or nothing
        // for plain string parses); included markers carry the
        // included file's identity.
        let here = self
            .current_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        if self.module.node_files.get(marker).cloned() != here {
            return;
        }
        // The marker is local to the root document (nested keys and
        // included markers never reach this point).
        self.module.mode_marker = true;
        let (text, tok) = match self.module.get(*marker) {
            Some(Node::Literal(Value::String(s))) => (s.clone(), *marker),
            _ => {
                let bad = self.module.node_spans.get(marker).cloned();
                let file = self.module.node_files.get(marker).cloned();
                self.push_diag(Diagnostic {
                    severity: Severity::Error,
                    code: "E024".into(),
                    message: "active_mode must be \"data\" or \"config\"".into(),
                    path: Some("active_mode".into()),
                    span: bad,
                    repair: None,
                    confidence: 1.0,
                    file,
                });
                return;
            }
        };
        match text.as_str() {
            "data" => self.module.mode = crate::ir::Mode::Data,
            "config" => self.module.mode = crate::ir::Mode::Config,
            _ => {
                let span = self.module.node_spans.get(&tok).cloned();
                let file = self.module.node_files.get(&tok).cloned();
                self.push_diag(Diagnostic {
                    severity: Severity::Error,
                    code: "E024".into(),
                    // Names and paths only: the value is data and may
                    // quote a secret.
                    message: "unknown active_mode: want \"data\" or \"config\"".into(),
                    path: Some("active_mode".into()),
                    span,
                    repair: None,
                    confidence: 1.0,
                    file,
                });
            }
        }
    }

    /// Capability declarations (PROPOSAL §3.5, CHECKLIST CAP.001):
    /// a root-level `active_capabilities = ["eval", "inspect", ...]`
    /// records what the document asks the host for. The marker stays
    /// a regular value (like `active_mode`); this records the parsed
    /// list on the module for the handshake (`active capability
    /// --check-doc`) and sandbox gates. Non-array or non-string
    /// entries are E025 schema bugs; merged include markers follow
    /// the same file-identity rule as modes (ignored when foreign).
    fn resolve_capabilities(&mut self) {
        if self.in_include {
            return;
        }
        let fields = match self.module.root.and_then(|root| self.module.get(root)) {
            Some(Node::Table { fields, .. }) => fields.clone(),
            _ => return,
        };
        let Some(marker) = fields.get("active_capabilities") else {
            return;
        };
        let marker = *marker;
        if self.module.node_files.get(&marker).cloned()
            != self
                .current_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
        {
            return;
        }
        let mut caps = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut ok = true;
        match self.module.get(marker) {
            Some(Node::Array { elements }) => {
                let ids = elements.clone();
                for id in &ids {
                    match self.module.get(*id) {
                        Some(Node::Literal(Value::String(s))) => {
                            // Deduplicate at parse: repeats are the same
                            // declaration, and downstream diffing stays clean.
                            if seen.insert(s.clone()) {
                                caps.push(s.clone());
                            }
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
            }
            _ => ok = false,
        }
        if !ok {
            self.push_diag(Diagnostic {
                severity: Severity::Error,
                code: "E025".into(),
                message: "active_capabilities must be an array of strings".into(),
                path: Some("active_capabilities".into()),
                span: self.module.node_spans.get(&marker).cloned(),
                repair: None,
                confidence: 1.0,
                file: self.module.node_files.get(&marker).cloned(),
            });
            return;
        }
        self.module.capabilities = caps;
    }

    /// Extract `depends_on` from one value table node and recurse.
    fn extract_table_depends_on(&mut self, table_id: NodeId) {
        let fields = match self.module.get(table_id) {
            Some(Node::Table { fields }) => fields.clone(),
            _ => return,
        };
        if let Some(&id) = fields.get("depends_on") {
            if let Some(Node::Array { elements }) = self.module.get(id).cloned() {
                let mut paths = Vec::new();
                let mut bad = false;
                for element in &elements {
                    match self.module.get(*element) {
                        Some(Node::Literal(Value::String(path))) => paths.push(path.clone()),
                        _ => {
                            bad = true;
                            if let Some(span) = self.module.node_spans.get(element).cloned() {
                                self.error_at_span(
                                    "E022",
                                    "depends_on entries must be string literals",
                                    &span,
                                );
                            }
                        }
                    }
                }
                if !bad {
                    if let Some(Node::Table { fields }) = self.module.get_mut(table_id) {
                        fields.shift_remove("depends_on");
                    }
                    if let Some(snapshot) = self.module.body_fields.get_mut(&table_id) {
                        snapshot.shift_remove("depends_on");
                    }
                    let span =
                        self.module
                            .node_spans
                            .get(&id)
                            .cloned()
                            .unwrap_or(crate::diag::Span {
                                line: 1,
                                column: 1,
                                end_line: 1,
                                end_column: 1,
                            });
                    self.module
                        .depends_on
                        .insert(table_id, DependsOn { paths, span });
                }
            }
        }
        // Recurse into remaining value-table children (inline tables
        // included — inline `depends_on` arrays already errored at
        // parse, so only statement-level blocks arrive here).
        let fields = match self.module.get(table_id) {
            Some(Node::Table { fields }) => fields.clone(),
            _ => return,
        };
        for (k, v) in &fields {
            if *k == "depends_on" {
                continue;
            }
            if matches!(self.module.get(*v), Some(Node::Table { .. })) {
                self.extract_table_depends_on(*v);
            }
        }
    }

    /// Display name of the file currently being parsed, for diagnostics.
    fn current_file_name(&self) -> Option<String> {
        self.current_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
    }

    /// Add a node and record the span of the token that produced it, so
    /// evaluation-time diagnostics can point at real source positions.
    fn add_spanned(&mut self, node: Node, tok: &Token) -> NodeId {
        let id = self.module.add_node(node);
        self.module.record_span(id, span_of(tok));
        if let Some(file) = self.current_file_name() {
            self.module.record_file(id, file);
        }
        id
    }

    // ------------------------------------------------------------------
    // Healing (C-016): syntactic repairs with confidence scoring
    // ------------------------------------------------------------------

    /// Record a healing diagnostic. The confidence policy decides whether
    /// the repair is applied at all:
    /// - ≥ 0.95: applied in every mode (Info)
    /// - 0.85–0.94: applied in every mode (Warning; strict fails on it at
    ///   the exit-code level)
    /// - 0.70–0.84: applied only in resilient mode
    /// - < 0.70: never applied — the caller's error path stands
    fn heal(
        &mut self,
        code: &str,
        message: String,
        tok: &Token,
        repair: Repair,
        confidence: f64,
    ) -> bool {
        let applies = confidence >= thresholds::HIGH
            || (self.options.resilient && confidence >= thresholds::MEDIUM);
        if !applies {
            return false;
        }
        self.push_heal(Diagnostic {
            severity: if confidence >= thresholds::AUTO_APPLY {
                Severity::Info
            } else {
                Severity::Warning
            },
            code: code.into(),
            message,
            path: None,
            span: Some(span_of(tok)),
            repair: Some(repair),
            confidence,
            file: self.current_file_name(),
        });
        true
    }

    /// Consume a closing delimiter, healing a bracket/brace mismatch when
    /// the mode allows it (H004, medium confidence: single-token
    /// substitution). Returns true when the delimiter was consumed.
    fn expect_closing_healing(&mut self, expected: TokenKind, heal_code: &str) -> bool {
        let next = self.peek().clone();
        if next.kind == expected {
            self.bump();
            return true;
        }
        let healable = matches!(
            (&expected, &next.kind),
            (TokenKind::RBracket, TokenKind::RBrace) | (TokenKind::RBrace, TokenKind::RBracket)
        );
        if healable {
            let applied = self.heal(
                heal_code,
                format!(
                    "mismatched closing delimiter; replaced {:?} with {:?}",
                    next.kind, expected
                ),
                &next,
                Repair {
                    original: format!("{:?}", next.kind),
                    suggested: format!("{:?}", expected),
                    kind: RepairKind::Other("bracket_mismatch".into()),
                    safe: false,
                    side_effects: Vec::new(),
                    goal: None,
                    steps: Vec::new(),
                },
                thresholds::MEDIUM + 0.12, // 0.82 — resilient mode only
            );
            if applied {
                self.bump();
                return true;
            }
        }
        // Not healed: report the missing delimiter and leave the token for
        // the caller's error path.
        self.error(
            "E001",
            format!("expected {:?}, found {:?}", expected, next.kind),
        );
        false
    }

    // ------------------------------------------------------------------
    // Document entry point
    // ------------------------------------------------------------------

    fn parse_document(&mut self) {
        let mut root_fields: SharedFields = std::rc::Rc::new(FieldMap::new());
        self.ident_scopes.push(Vec::new());

        let mut pending = Vec::new();
        self.push_merge_scope();
        self.parse_body(&mut root_fields, BodyEnd::Document, &mut pending);
        self.splice_includes(&mut root_fields, pending, false);

        let root_idents = self.ident_scopes.pop().unwrap_or_default();
        let _ = self.resolve_sibling_refs(root_idents, &root_fields);

        // Final profile pass (spec §2.6): each profile scope resolves
        // against its own fields, then the leftovers fall back to the
        // completed root fields, so profiles reference base keys forward
        // and backward. Anything still unresolved falls through to `let`
        // bindings in build_graph, then W001. Runs only at the top-level
        // document: included files stash theirs for the outer pass so
        // every profile sees the composed root.
        if !self.in_include {
            let profiles = std::mem::take(&mut self.pending_profiles);
            for (idents, prof_fields) in profiles {
                let leftover = self.resolve_sibling_refs(idents, &prof_fields);
                // Root fallback: a profile key may shadow a base key of
                // the same name (`port = port`), so the self-reference
                // exclusion is lifted here — the nodes differ, no cycle
                // is possible (base keys never reference profiles).
                let unowned: Vec<(String, NodeId)> = leftover
                    .into_iter()
                    .map(|(_, id)| (String::new(), id))
                    .collect();
                let _ = self.resolve_sibling_refs(unowned, &root_fields);
            }
        }

        let root_id = self.module.add_node(Node::Table {
            fields: own_fields(root_fields),
        });
        self.attach_merge_scope(root_id);
        self.module.root = Some(root_id);
    }

    // ------------------------------------------------------------------
    // let name = expr
    // ------------------------------------------------------------------

    fn parse_let(&mut self) {
        let let_tok = self.peek().clone();
        self.bump(); // consume `let`
        let name_tok = match self.expect(TokenKind::Ident) {
            Some(t) => t,
            None => return,
        };
        if self.expect(TokenKind::Assign).is_none() {
            return;
        }
        let expr = self.parse_expression();
        self.record_stmt(
            &name_tok.text,
            let_tok.line,
            self.last_end_line(),
            let_tok.col.saturating_sub(1) as usize,
        );
        self.extract_annotations(&name_tok.text, expr, let_tok.line);
        if self.in_include {
            // Included files provide defaults: a local `let` of the same
            // name always wins (spec §2.7).
            self.module.bindings.entry(name_tok.text).or_insert(expr);
        } else {
            self.note_duplicate_key(
                &name_tok.text,
                Some(span_of(&name_tok)),
                self.module.bindings.contains_key(&name_tok.text),
            );
            self.module.bindings.insert(name_tok.text.clone(), expr);
            // A local `let` reclaims its name: later includes must skip it.
            self.binding_spliced.remove(&name_tok.text);
        }
    }

    // ------------------------------------------------------------------
    // [table] … key = expr
    // ------------------------------------------------------------------

    /// Fields of the table a dotted header nests under (`[a.b]` -> `a`).
    /// Returns `None` when the chain does not exist yet, so the caller
    /// simply adds no snapshot.
    fn dotted_enclosing_fields(
        &self,
        segments: &[String],
    ) -> Option<indexmap::IndexMap<String, NodeId>> {
        let root = self.module.root?;
        let mut cur = root;
        for seg in &segments[..segments.len().saturating_sub(1)] {
            cur = match self.module.get(cur) {
                Some(Node::Table { fields }) => fields.get(seg).copied()?,
                _ => return None,
            };
        }
        match self.module.get(cur) {
            Some(Node::Table { fields }) => Some(fields.clone()),
            _ => None,
        }
    }

    fn parse_table_header(&mut self, parent: &mut SharedFields) {
        let open = self.peek().clone();
        // Source columns are 1-based; indentation levels are 0-based.
        let header_level = open.col.saturating_sub(1) as usize;
        self.bump(); // [
        let name_tok = match self.expect(TokenKind::Ident) {
            Some(t) => t,
            None => return,
        };
        // Dotted table paths [a.b.c]: each further segment descends
        // into (or creates) a nested table; the body belongs to the
        // leaf. Single-segment headers behave exactly as before.
        let mut segments = vec![name_tok.text.clone()];
        while matches!(self.peek_kind(), TokenKind::Dot) {
            self.bump(); // .
            match self.expect(TokenKind::Ident) {
                Some(t) => segments.push(t.text.clone()),
                None => return,
            }
        }
        let close = match self.expect(TokenKind::RBracket) {
            Some(t) => t,
            None => return,
        };
        // A dotted header is block nesting: cap it like any other so the
        // recursive extraction/marking walks cannot exhaust the stack.
        if segments.len() > MAX_TABLE_PATH_SEGMENTS {
            self.error_at(
                "E011",
                format!(
                    "maximum table path depth ({MAX_TABLE_PATH_SEGMENTS}) exceeded: {} segments",
                    segments.len()
                ),
                &close,
            );
            return;
        }
        self.brace_tables += 1;
        // Descend to the leaf container, creating intermediate tables
        // (span-less synthetics, like the document root). A present
        // non-table is a structural conflict, not a silent overwrite.
        // The descent resolves owned ids with short-lived borrows only,
        // so no map borrow is held across the body parse below.
        let mut scope: Option<NodeId> = None;
        for seg in &segments[..segments.len() - 1] {
            let found = match scope {
                None => parent.get(seg).copied(),
                Some(id) => match self.module.get(id) {
                    Some(Node::Table { fields }) => fields.get(seg).copied(),
                    _ => None,
                },
            };
            let next = match found {
                Some(id) => match self.module.get(id) {
                    Some(Node::Table { .. }) => id,
                    _ => {
                        self.error(
                            "E001",
                            format!(
                                "table path '{}' conflicts with a non-table value at '{}'",
                                segments.join("."),
                                seg
                            ),
                        );
                        return;
                    }
                },
                None => {
                    let id = self.module.add_node(Node::Table {
                        fields: indexmap::IndexMap::new(),
                    });
                    match scope {
                        None => {
                            std::rc::Rc::make_mut(parent).insert(seg.clone(), id);
                        }
                        Some(pid) => match self.module.get_mut(pid) {
                            Some(Node::Table { fields }) => {
                                fields.insert(seg.clone(), id);
                            }
                            _ => {
                                self.error(
                                    "E001",
                                    format!(
                                        "table path '{}' conflicts with a non-table value",
                                        segments.join(".")
                                    ),
                                );
                                return;
                            }
                        },
                    }
                    id
                }
            };
            scope = Some(next);
        }
        let name = segments.join(".");
        let leaf = segments.last().cloned().unwrap_or_default();
        let stmt_idx = self.statements.len();
        self.statements.push(StmtInfo {
            key: name.clone(),
            path: self.path_str(),
            start_line: open.line,
            end_line: open.line,
            level: header_level,
            file: self.current_file_name(),
        });
        for seg in &segments {
            self.current_path.push(seg.clone());
        }
        self.blocks.push(BlockInfo {
            path: self.path_str(),
            level: header_level,
            start_line: open.line,
            file: self.current_file_name(),
        });

        // A header whose leaf is `schema` declares a schema block, exactly
        // like the `schema { ... }` and `schema:` forms: the grammar makes
        // `schema` contextual on a table value (spec/grammar.md §2.10), and
        // treating `[schema]` as data let a formatter change its meaning by
        // emitting the indented form (fuzz seed crash-504a8155).
        if leaf == "schema" && !self.in_profile && self.array_depth == 0 {
            let context = if !self.in_profile && self.value_table_depth == 0 && segments.len() == 1
            {
                if self.in_include {
                    SchemaContext::RootIncluded
                } else {
                    SchemaContext::RootLocal
                }
            } else {
                SchemaContext::OrdinaryNested
            };
            let parsed = self.parse_schema_entries(SchemaEnd::Header(header_level), context);
            let schema_id = self.module.add_node(Node::SchemaTable {
                fields: parsed.fields,
                closed: parsed.closed,
                meta: parsed.meta,
                contracts: parsed.contracts,
            });
            let checks = parsed.checks;
            if !checks.is_empty() {
                self.module.schema_checks.insert(schema_id, checks);
            }
            self.module.record_span(
                schema_id,
                Span {
                    line: open.line,
                    column: open.col,
                    end_line: close.end_line,
                    end_column: close.end_col,
                },
            );
            if let Some(file) = self.current_file_name() {
                self.module.record_file(schema_id, file);
            }
            self.statements[stmt_idx].end_line = self.last_end_line();
            for _ in &segments {
                self.current_path.pop();
            }
            self.extract_annotations(&name, schema_id, open.line);
            match scope {
                None => {
                    if parent.contains_key(&leaf) {
                        self.warn_duplicate_table(&leaf, span_of(&open));
                    }
                    std::rc::Rc::make_mut(parent).insert(leaf, schema_id);
                }
                Some(pid) => {
                    let existed = matches!(
                        self.module.get(pid),
                        Some(Node::Table { fields }) if fields.contains_key(&leaf)
                    );
                    if existed {
                        self.warn_duplicate_table(&leaf, span_of(&open));
                    }
                    match self.module.get_mut(pid) {
                        Some(Node::Table { fields }) => {
                            fields.insert(leaf, schema_id);
                        }
                        _ => {
                            self.error(
                                "E001",
                                format!(
                                    "table path '{}' conflicts with a non-table value",
                                    segments.join(".")
                                ),
                            );
                        }
                    }
                }
            }
            return;
        }

        self.ident_scopes.push(Vec::new());
        let mut fields: SharedFields = std::rc::Rc::new(FieldMap::new());
        let mut pending = Vec::new();
        self.push_merge_scope();
        // Snapshot the enclosing scopes: the live parent map (always
        // available mid-parse) and, for a dotted header, the table the
        // path nests under (its fields already exist in the arena).
        let scope_base = self.parent_field_scopes.len();
        self.parent_field_scopes.push(parent.clone());
        if segments.len() > 1 {
            if let Some(map) = self.dotted_enclosing_fields(&segments) {
                self.parent_field_scopes.push(std::rc::Rc::new(map));
            }
        }
        self.parse_body(&mut fields, BodyEnd::HeaderBody(header_level), &mut pending);
        self.splice_includes(&mut fields, pending, false);
        let idents = self.ident_scopes.pop().unwrap_or_default();
        let _ = self.resolve_sibling_refs(idents, &fields);
        self.parent_field_scopes.truncate(scope_base);
        // Name-token span and file stamp, as above (C-043 scopes),
        // widened to the full header so dotted tables point at
        // `[a.b]`, not just `a`.
        let table_id = self.module.add_node(Node::Table {
            fields: own_fields(fields),
        });
        self.attach_merge_scope(table_id);
        self.module.record_span(
            table_id,
            Span {
                line: open.line,
                column: open.col,
                end_line: close.end_line,
                end_column: close.end_col,
            },
        );
        if let Some(file) = self.current_file_name() {
            self.module.record_file(table_id, file);
        }
        self.statements[stmt_idx].end_line = self.last_end_line();
        for _ in &segments {
            self.current_path.pop();
        }
        self.extract_annotations(&name, table_id, open.line);
        let header_local = segments.join(".");
        match scope {
            None => {
                if let Some(old) = parent.get(&leaf).copied() {
                    // Repeated header: merge the body structurally at
                    // Local priority; a same-file leaf conflict defers to
                    // the evaluator as E046.
                    self.merge_local_fields(old, table_id, &header_local);
                    self.module
                        .repeated_tables
                        .entry(old)
                        .or_default()
                        .push(table_id);
                } else {
                    std::rc::Rc::make_mut(parent).insert(leaf, table_id);
                }
            }
            Some(pid) => {
                let old = match self.module.get(pid) {
                    Some(Node::Table { fields }) => fields.get(&leaf).copied(),
                    _ => None,
                };
                if let Some(old) = old {
                    self.merge_local_fields(old, table_id, &header_local);
                    self.module
                        .repeated_tables
                        .entry(old)
                        .or_default()
                        .push(table_id);
                } else {
                    match self.module.get_mut(pid) {
                        Some(Node::Table { fields }) => {
                            fields.insert(leaf, table_id);
                        }
                        _ => {
                            self.error(
                                "E001",
                                format!(
                                    "table path '{}' conflicts with a non-table value",
                                    segments.join(".")
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // key = expr
    // ------------------------------------------------------------------

    /// Statement-level `depends_on` gate (spec/linter.md §2): array
    /// values are dependency metadata (extracted post-parse, never
    /// exported); anything else stays ordinary data. Inside profiles
    /// the metadata form is E022 and dropped. Returns false when the
    /// entry must not enter the value fields.
    fn check_depends_on_statement(&mut self, key: &str, id: NodeId) -> bool {
        if key != "depends_on" || !matches!(self.module.get(id), Some(Node::Array { .. })) {
            return true;
        }
        if self.in_profile {
            if let Some(span) = self.module.node_spans.get(&id).cloned() {
                self.error_at_span("E022", "depends_on is not allowed inside profiles", &span);
            }
            return false;
        }
        true
    }

    fn parse_key_value(&mut self) -> Option<(String, NodeId)> {
        let (key, id) = self.parse_key_value_sep(TokenKind::Assign)?;
        // Dependency blocks belong to named scopes only: an inline or
        // array-element `depends_on` array is E022 (spec/linter.md §2).
        // Non-array values stay ordinary data wherever they appear.
        if key == "depends_on" && matches!(self.module.get(id), Some(Node::Array { .. })) {
            if let Some(span) = self.module.node_spans.get(&id).cloned() {
                self.error_at_span(
                    "E022",
                    "depends_on is only allowed as a direct table member",
                    &span,
                );
            }
        }
        Some((key, id))
    }

    /// `key = expr` or `key: expr` (spec/dual-syntax.md §2).
    fn parse_key_value_sep(&mut self, sep: TokenKind) -> Option<(String, NodeId)> {
        let key_tok = self.expect(TokenKind::Ident)?;
        let key = key_tok.text.clone();
        self.expect(sep)?;
        // A `schema` key with a table value parses as a schema block
        // (spec §2.10); anything else stays ordinary data.
        if key == "schema" && matches!(self.peek_kind(), TokenKind::LBrace) {
            if self.array_depth > 0 {
                self.error_at(
                    "E020",
                    "schemas may not appear inside arrays; describe element types with Array<T>",
                    &key_tok,
                );
                return None;
            }
            if self.in_profile {
                self.error_at("E020", "schemas may not appear inside profiles", &key_tok);
                return None;
            }
            let node = self.parse_schema_inline(&key_tok);
            self.record_stmt(
                &key,
                key_tok.line,
                self.last_end_line(),
                key_tok.col.saturating_sub(1) as usize,
            );
            return Some((key, node));
        }
        // Tag Ident nodes created directly in this key's value expression
        // with the owning key so sibling resolution can skip self-references.
        let scope_start = self.ident_scopes.last().map_or(0, |s| s.len());
        let value = self.parse_expression();
        if let Some(scope) = self.ident_scopes.last_mut() {
            for entry in scope.iter_mut().skip(scope_start) {
                entry.0 = key.clone();
            }
        }
        Some((key, value))
    }

    /// Resolve an identifier (possibly dotted) to the node it names.
    /// The first segment resolves sibling-first, then through enclosing
    /// scopes (parent fallback); each further segment must be a key of a
    /// table. Returns `None` when any step does not resolve, so the caller
    /// can fall through to `let` bindings and finally W001 (LANG-A-002).
    fn resolve_dotted(
        &self,
        name: &str,
        owner_key: &str,
        fields: &indexmap::IndexMap<String, NodeId>,
    ) -> Option<NodeId> {
        let mut parts = name.split('.');
        let first = parts.next()?;
        if first == owner_key && !name.contains('.') {
            return None;
        }
        let mut cur = fields.get(first).copied().or_else(|| {
            if self.in_profile {
                return None;
            }
            self.parent_field_scopes
                .iter()
                .rev()
                .find_map(|scope| scope.get(first).copied())
        })?;
        for seg in parts {
            cur = match self.module.get(cur) {
                Some(Node::Table { fields }) => fields.get(seg).copied()?,
                _ => return None,
            };
        }
        Some(cur)
    }

    /// Rewrite Ident nodes collected in `idents` that match a sibling key of
    /// the just-parsed scope into Ref nodes with dependency edges. Runs after
    /// the whole scope is parsed, so forward references within the scope
    /// resolve too. Returns the idents that matched nothing, for fallback
    /// passes (profile root-fallback, spec §2.6).
    fn resolve_sibling_refs(
        &mut self,
        idents: Vec<(String, NodeId)>,
        fields: &indexmap::IndexMap<String, NodeId>,
    ) -> Vec<(String, NodeId)> {
        let mut leftover = Vec::new();
        for (owner_key, id) in idents {
            // A comprehension binder shadows every sibling key of the same
            // name inside its element expression (L-P12 §3.4). The node
            // stays an `Ident` so the desugar pass substitutes the current
            // item for it; resolving it here, or handing it to an enclosing
            // scope, would bind it to a same-named sibling instead. It is
            // dropped rather than left over: no outer scope may claim it.
            if self.binder_occurrences.contains(&id) {
                continue;
            }
            let name = match self.module.get(id) {
                Some(Node::Ident(n)) => n.clone(),
                _ => continue,
            };
            // A key's own value expression must not resolve to its own
            // binding; it falls through to let-binding resolution instead.
            if name == owner_key {
                leftover.push((owner_key, id));
                continue;
            }
            // Resolve sibling-first, then through enclosing scopes, then
            // along dotted member access (LANG-A-002).
            let found = self.resolve_dotted(&name, &owner_key, fields);
            if let Some(target) = found {
                if let Some(slot) = self.module.get_mut(id) {
                    *slot = Node::Ref(target);
                }
                // Keep the authored spelling: a later comprehension binder
                // shadow must tell a bare `x` from a dotted `a.x`.
                self.ref_spellings.insert(id, name);
                self.module.add_edge(target, id);
            } else {
                leftover.push((owner_key, id));
            }
        }
        leftover
    }

    // ------------------------------------------------------------------
    // # @intent / @constraint / @ai_immutable  (spec/annotations.md, C-033)
    // ------------------------------------------------------------------

    /// Extract annotations for a just-parsed statement (spec §1). The
    /// contiguous comment block directly above `stmt_line` is scanned;
    /// known `@…` lines attach to `node` (schemas never do), everything
    /// else stays an ordinary comment for the formatter. `node`'s scope
    /// path plus `key` becomes the enforcement path. Call sites are
    /// statement-level only — inline-table values never attach (their
    /// comments cannot precede a binding line).
    fn extract_annotations(&mut self, key: &str, node: NodeId, stmt_line: u32) {
        if matches!(self.module.get(node), Some(Node::SchemaTable { .. })) {
            return;
        }
        // Profile bodies take no annotations (spec §1): their paths
        // are variant-qualified and enforcement works on document
        // paths. Profiles keep their comments as plain trivia.
        if self.in_profile {
            return;
        }
        let scope = self.path_str();
        let full_path = if scope.is_empty() {
            key.to_string()
        } else {
            format!("{scope}.{key}")
        };
        // Walk upward through consecutive comment lines. A comment
        // sharing its line with a statement end is trailing on that
        // line — it belongs there, never to the block above. Matching
        // is by (line, file): line numbers repeat across includes.
        let here = self.current_file_name();
        let mut line = stmt_line.saturating_sub(1);
        let mut block: Vec<(String, Span)> = Vec::new();
        while line >= 1 {
            let comment = self
                .comments
                .iter()
                .zip(self.comment_files.iter())
                .find(|((_, s), f)| s.line == line && *f == &here)
                .map(|((text, span), _)| (text.clone(), span.clone()));
            let Some((text, span)) = comment else {
                break;
            };
            if self
                .statements
                .iter()
                .any(|st| st.end_line == line && st.file == here)
            {
                break;
            }
            block.push((text, span));
            if line == 1 {
                break;
            }
            line -= 1;
        }
        // Source order, so multi-annotation nodes read deterministically.
        for (text, span) in block.into_iter().rev() {
            if let Some(kind) = self.parse_annotation_line(&text, &span, node) {
                self.module
                    .annotations
                    .entry(node)
                    .or_default()
                    .push(Annotation {
                        kind,
                        path: full_path.clone(),
                        span,
                    });
            }
        }
    }

    /// Parse one comment line as an annotation. Ordinary comments —
    /// including unknown `@…` kinds — return None silently. Malformed
    /// known annotations are E021 at the comment's span.
    fn parse_annotation_line(
        &mut self,
        text: &str,
        span: &Span,
        target: NodeId,
    ) -> Option<AnnotationKind> {
        let body = text.strip_prefix('#').unwrap_or(text).trim_start();
        let rest = body.strip_prefix('@')?;
        let kind_len = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .count();
        let (kind, after) = rest.split_at(kind_len);
        match kind {
            "intent" | "constraint" | "ai_immutable" => {}
            _ => return None,
        }
        // Bare `# @ai_immutable` (no payload at all) is the flag form
        // of `true` — older documents used it as a plain comment, and
        // annotations must never turn previously-valid documents into
        // errors.
        if kind == "ai_immutable" && after.trim_start().is_empty() {
            return Some(AnnotationKind::AiImmutable(true));
        }
        let payload = match after.trim_start().strip_prefix(':') {
            Some(p) => p.trim_start(),
            None => {
                self.error_at_span(
                    "E021",
                    format!("invalid @{kind} annotation: expected ':' after the kind"),
                    span,
                );
                return None;
            }
        };
        match kind {
            // String literals are preferred, but bare prose is also an
            // intent: documentation must never punish informality, and
            // older documents already used free-text `@intent` comments.
            // A payload that opens a quote is held to literal rules.
            "intent" => {
                let wants_literal = payload.starts_with('"') || payload.starts_with('\'');
                match parse_annotation_string(payload) {
                    Ok(documented) => Some(AnnotationKind::Intent(documented)),
                    Err(_) if !wants_literal && !payload.is_empty() => {
                        Some(AnnotationKind::Intent(payload.to_string()))
                    }
                    Err(detail) => {
                        self.error_at_span(
                            "E021",
                            format!("invalid @intent annotation: {detail}"),
                            span,
                        );
                        None
                    }
                }
            }
            "ai_immutable" => match payload {
                "true" => Some(AnnotationKind::AiImmutable(true)),
                "false" => Some(AnnotationKind::AiImmutable(false)),
                _ => {
                    self.error_at_span(
                        "E021",
                        "invalid @ai_immutable annotation: expected 'true' or 'false'",
                        span,
                    );
                    None
                }
            },
            "constraint" => {
                if payload.is_empty() {
                    self.error_at_span(
                        "E021",
                        "invalid @constraint annotation: empty predicate",
                        span,
                    );
                    return None;
                }
                // 1-based column where the payload starts: the comment's
                // column plus the characters before the payload.
                let payload_col =
                    span.column + (text.chars().count() - payload.chars().count()) as u32;
                self.parse_constraint(payload, span, payload_col, target)
                    .map(|expr| AnnotationKind::Constraint {
                        source: payload.to_string(),
                        expr,
                    })
            }
            _ => None,
        }
    }

    /// Parse a `@constraint` payload as a boolean expression, splicing
    /// nodes into the shared arena (single-line sibling of
    /// parse_embedded_expression: same arena swap, ident transfer, and
    /// span rebase, but anchored on the comment position). `value`
    /// references rewrite to `target` before ident transfer so the name
    /// can never resolve as a sibling or binding. Returns None after
    /// recording E021.
    fn parse_constraint(
        &mut self,
        payload: &str,
        comment: &Span,
        payload_col: u32,
        target: NodeId,
    ) -> Option<NodeId> {
        let mut lexer = Lexer::new(payload);
        let lexed = lexer.tokenize();
        let module = std::mem::replace(&mut self.module, Module::new(""));
        let inherited_len = self.ident_scopes.last().map_or(0, |s| s.len());
        let mut sub = Parser {
            tokens: lexed.tokens,
            pos: 0,
            module,
            source: payload.to_string(),
            line_starts: payload
                .char_indices()
                .filter(|(_, ch)| *ch == '\n')
                .map(|(index, _)| index + 1)
                .fold(vec![0usize], |mut starts, offset| {
                    starts.push(offset);
                    starts
                }),
            errors: Vec::new(),
            secret_literals: crate::secret::SecretRedactor::new(),
            ident_scopes: self.ident_scopes.clone(),
            binder_occurrences: self.binder_occurrences.clone(),
            match_scrutinee_nodes: self.match_scrutinee_nodes.clone(),
            ref_spellings: self.ref_spellings.clone(),
            parent_field_scopes: self.parent_field_scopes.clone(),
            depth: self.depth,
            diag_truncated: false,
            errors_truncated: false,
            healing_truncated: false,
            options: self.options.clone(),
            block_depth: 0,
            value_table_depth: self.value_table_depth,
            schema_depth: self.schema_depth,
            schema_context: self.schema_context,
            array_depth: self.array_depth,
            comments: Vec::new(),
            comment_files: Vec::new(),
            statements: Vec::new(),
            blocks: Vec::new(),
            current_path: self.current_path.clone(),
            brace_tables: 0,
            indent_tables: 0,
            current_file: self.current_file.clone(),
            current_lexical_file: self.current_lexical_file.clone(),
            include_intern: self.include_intern.clone(),
            include_stack: Vec::new(),
            includes_resolved: self.includes_resolved,
            included_bytes: self.included_bytes,
            wall_anchor: self.wall_anchor,
            wall_base_ms: self.wall_base_ms,
            wall_bytes: self.wall_bytes,
            wall_budget_ms: self.wall_budget_ms,
            ticks: 0,
            budget_violation: self.budget_violation.take(),
            in_include: self.in_include,
            in_profile: self.in_profile,
            binding_spliced: self.binding_spliced.clone(),
            pending_profiles: Vec::new(),
            trust: self.trust.clone(),
            merge_scopes: Vec::new(),
        };
        let node_base = sub.module.arena.len() as u32;
        let id = sub.parse_expression();
        while matches!(sub.peek_kind(), TokenKind::Newline) {
            sub.bump();
        }
        if !matches!(sub.peek_kind(), TokenKind::Eof) {
            let leftover = sub.peek().clone();
            sub.error_at(
                "E021",
                format!(
                    "invalid @constraint annotation: unexpected {:?} after the predicate",
                    leftover.kind
                ),
                &leftover,
            );
        }
        // `value` ≡ the annotated node (spec §3): rewrite direct
        // references so they never enter sibling/binding resolution.
        let mut rewritten = std::collections::HashSet::new();
        for i in node_base..sub.module.arena.len() as u32 {
            let nid = NodeId(i);
            if matches!(sub.module.get(nid), Some(Node::Ident(name)) if name == "value") {
                if let Some(slot) = sub.module.get_mut(nid) {
                    *slot = Node::Ref(target);
                }
                sub.module.add_edge(target, nid);
                rewritten.insert(nid);
            }
        }
        let new_idents: Vec<(String, NodeId)> = sub
            .ident_scopes
            .last()
            .map(|s| {
                s[inherited_len.min(s.len())..]
                    .iter()
                    .filter(|(_, nid)| !rewritten.contains(nid))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        // Payload-local spans (line 1) land on the comment line with
        // columns shifted by the payload start. Payloads are single
        // line by construction (comment text never holds `\n`).
        let lift = |line_1: u32, col_1: u32| -> (u32, u32) {
            let line = comment.line + line_1.saturating_sub(1);
            let col = if line_1 <= 1 {
                payload_col + col_1.saturating_sub(1)
            } else {
                col_1
            };
            (line, col)
        };
        // Rebase exactly the nodes this predicate created (ids at or above
        // `node_base`), addressed by id: scanning the whole span map per
        // annotation makes a document with N annotations cost O(N^2).
        for id in node_base..sub.module.arena.len() as u32 {
            let Some(span) = sub.module.node_spans.get_mut(&NodeId(id)) else {
                continue;
            };
            let (line, col) = lift(span.line, span.column);
            span.line = line;
            span.column = col;
            let (line, col) = lift(span.end_line, span.end_column);
            span.end_line = line;
            span.end_column = col;
        }
        let mut sub_errors = std::mem::take(&mut sub.errors);
        let sub_lex_truncated = lexed.errors_truncated;
        let sub_errors_truncated = sub.errors_truncated;
        let sub_healing_truncated = sub.healing_truncated;
        let mut sub_lex_errors = lexed.errors;
        for d in sub_errors.iter_mut().chain(sub_lex_errors.iter_mut()) {
            if let Some(s) = &mut d.span {
                let (line, col) = lift(s.line, s.column);
                s.line = line;
                s.column = col;
                let (line, col) = lift(s.end_line, s.end_column);
                s.end_line = line;
                s.end_column = col;
            }
            if d.file.is_none() {
                d.file = self.current_file_name();
            }
        }
        self.extend_diags(sub_lex_errors);
        self.extend_diags(sub_errors);
        if sub_lex_truncated || sub_errors_truncated {
            self.errors_truncated = true;
            self.diag_truncated = true;
        }
        if sub_healing_truncated {
            self.healing_truncated = true;
            self.diag_truncated = true;
        }
        self.module = std::mem::replace(&mut sub.module, Module::new(""));
        // A budget trip inside the embedded expression (shared arena,
        // shared deadline) halts the enclosing document too.
        if let Some(message) = sub.budget_violation.take() {
            self.budget_violation = Some(message);
        }
        if let Some(scope) = self.ident_scopes.last_mut() {
            scope.extend(new_idents);
        }
        self.binder_occurrences
            .extend(std::mem::take(&mut sub.binder_occurrences));
        self.match_scrutinee_nodes
            .extend(std::mem::take(&mut sub.match_scrutinee_nodes));
        self.ref_spellings
            .extend(std::mem::take(&mut sub.ref_spellings));
        Some(id)
    }

    // ------------------------------------------------------------------
    // Expression parser — classic precedence climbing
    // ------------------------------------------------------------------

    fn parse_expression(&mut self) -> NodeId {
        let guard_tok = self.peek().clone();
        self.depth += 1;
        // The outermost value parse consumes one level; the documented
        // budget is MAX_EXPR_DEPTH *nesting* levels, so 64 parentheses
        // parse and 65 trip. (LANG-A-003)
        if self.depth > MAX_EXPR_DEPTH + 1 {
            self.error(
                "E004",
                format!("maximum expression nesting depth ({MAX_EXPR_DEPTH}) exceeded"),
            );
            self.depth -= 1;
            // Recover to a stable point instead of bubbling one error per
            // enclosing level (LANG-A-006): consume the offending opener
            // and, for brackets/braces/parens, everything through its
            // balanced closer, so each enclosing construct still finds
            // its own delimiter. One root-cause E004, no E001 cascade.
            self.skip_over_deep_construct();
            return self.add_spanned(Node::Literal(Value::Null), &guard_tok);
        }
        let node = self.parse_or();
        self.depth -= 1;
        node
    }

    /// Recover from an over-depth expression: consume the offending token
    /// and, when it opens a delimiter, everything through the matching
    /// closer (depth-counted). Newline/EOF terminate the recovery so a
    /// single malformed statement never swallows the next one. This is
    /// what keeps one depth failure to one diagnostic (LANG-A-006).
    fn skip_over_deep_construct(&mut self) {
        let open = self.peek_kind().clone();
        self.bump(); // always consume the offending token
        let mut level: usize = 1;
        loop {
            let k = self.peek_kind().clone();
            if matches!(k, TokenKind::Eof | TokenKind::Newline) {
                return;
            }
            let opens_here = matches!(
                (&open, &k),
                (TokenKind::LParen, TokenKind::LParen)
                    | (TokenKind::LBracket, TokenKind::LBracket)
                    | (TokenKind::LBrace, TokenKind::LBrace)
            );
            let closes_here = matches!(
                (&open, &k),
                (TokenKind::LParen, TokenKind::RParen)
                    | (TokenKind::LBracket, TokenKind::RBracket)
                    | (TokenKind::LBrace, TokenKind::RBrace)
            );
            let delimited = matches!(
                open,
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace
            );
            if !delimited {
                // No matching closer for this construct (literal, ident,
                // operator): one token consumed above is the whole fix.
                return;
            }
            if opens_here {
                level += 1;
            } else if closes_here {
                level -= 1;
                self.bump();
                if level == 0 {
                    return;
                }
                continue;
            }
            self.bump();
        }
    }

    /// Whether the token at the cursor cannot start an expression, which
    /// after an operator means the operand is missing (`a = 1 +`). Only
    /// hard terminators count, so every real expression start passes.
    /// Makes the missing operand an E001 at parse time instead of a null
    /// that later fails as a type error (LANG-A-005).
    fn missing_operand(&self) -> bool {
        matches!(
            self.peek_kind(),
            TokenKind::Newline
                | TokenKind::Eof
                | TokenKind::RParen
                | TokenKind::RBracket
                | TokenKind::RBrace
                | TokenKind::Comma
                | TokenKind::Dot
        )
    }

    fn parse_or(&mut self) -> NodeId {
        let mut left = self.parse_and();
        while matches!(self.peek_kind(), TokenKind::OrOr) {
            let op_tok = self.bump();
            if self.missing_operand() {
                self.error_at("E001", "expected an expression after the operator", &op_tok);
                return left;
            }
            let right = self.parse_and();
            left = self.add_spanned(
                Node::Binary {
                    op: BinOp::Or,
                    lhs: left,
                    rhs: right,
                },
                &op_tok,
            );
        }
        left
    }

    fn parse_and(&mut self) -> NodeId {
        let mut left = self.parse_equality();
        while matches!(self.peek_kind(), TokenKind::AndAnd) {
            let op_tok = self.bump();
            if self.missing_operand() {
                self.error_at("E001", "expected an expression after the operator", &op_tok);
                return left;
            }
            let right = self.parse_equality();
            left = self.add_spanned(
                Node::Binary {
                    op: BinOp::And,
                    lhs: left,
                    rhs: right,
                },
                &op_tok,
            );
        }
        left
    }

    fn parse_equality(&mut self) -> NodeId {
        let mut left = self.parse_comparison();
        loop {
            let op = match self.peek_kind() {
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::NotEq => BinOp::Ne,
                _ => break,
            };
            let op_tok = self.bump();
            if self.missing_operand() {
                self.error_at("E001", "expected an expression after the operator", &op_tok);
                return left;
            }
            let right = self.parse_comparison();
            left = self.add_spanned(
                Node::Binary {
                    op,
                    lhs: left,
                    rhs: right,
                },
                &op_tok,
            );
        }
        left
    }

    fn parse_comparison(&mut self) -> NodeId {
        let mut left = self.parse_term();
        loop {
            let op = match self.peek_kind() {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::GtEq => BinOp::Ge,
                _ => break,
            };
            let op_tok = self.bump();
            if self.missing_operand() {
                self.error_at("E001", "expected an expression after the operator", &op_tok);
                return left;
            }
            let right = self.parse_term();
            left = self.add_spanned(
                Node::Binary {
                    op,
                    lhs: left,
                    rhs: right,
                },
                &op_tok,
            );
        }
        left
    }

    fn parse_term(&mut self) -> NodeId {
        let mut left = self.parse_factor();
        loop {
            let op = match self.peek_kind() {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            let op_tok = self.bump();
            if self.missing_operand() {
                self.error_at("E001", "expected an expression after the operator", &op_tok);
                return left;
            }
            let right = self.parse_factor();
            left = self.add_spanned(
                Node::Binary {
                    op,
                    lhs: left,
                    rhs: right,
                },
                &op_tok,
            );
        }
        left
    }

    fn parse_factor(&mut self) -> NodeId {
        let mut left = self.parse_unary();
        loop {
            let op = match self.peek_kind() {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                _ => break,
            };
            let op_tok = self.bump();
            if self.missing_operand() {
                self.error_at("E001", "expected an expression after the operator", &op_tok);
                return left;
            }
            let right = self.parse_unary();
            left = self.add_spanned(
                Node::Binary {
                    op,
                    lhs: left,
                    rhs: right,
                },
                &op_tok,
            );
        }
        left
    }

    fn parse_unary(&mut self) -> NodeId {
        match self.peek_kind() {
            TokenKind::Minus | TokenKind::Bang => {
                let op_tok = self.peek().clone();
                // Unary chains recurse through parse_unary, so the depth
                // guard must live here too (parse_expression cannot see it).
                self.depth += 1;
                // Same outermost-level accounting as parse_expression:
                // a chain of 64 unary operators parses, 65 trips.
                if self.depth > MAX_EXPR_DEPTH + 1 {
                    self.error(
                        "E004",
                        format!("maximum expression nesting depth ({MAX_EXPR_DEPTH}) exceeded"),
                    );
                    self.depth -= 1;
                    self.bump(); // consume the operator to guarantee progress
                                 // Also consume its operand so the chain leaves no
                                 // stray token behind (one diagnostic, not an E002
                                 // follower): a balanced construct when it is one.
                    if !matches!(self.peek_kind(), TokenKind::Newline | TokenKind::Eof) {
                        self.skip_over_deep_construct();
                    }
                    return self.add_spanned(Node::Literal(Value::Null), &op_tok);
                }
                let op = if matches!(self.peek_kind(), TokenKind::Minus) {
                    UnOp::Neg
                } else {
                    UnOp::Not
                };
                self.bump();
                let expr = self.parse_unary();
                self.depth -= 1;
                // Affine units are order-sensitive: `-40Fahr` must negate the
                // literal BEFORE the Fahrenheit→kelvin transform, otherwise
                // the famous crossover silently breaks (spec Ch. 4 §4.1).
                // Linear units are unaffected (negation commutes with scaling
                // and clamps), so only Celsius/Fahrenheit fold here.
                if op == UnOp::Neg {
                    if let Some(folded) = self.fold_affine_negation(expr) {
                        return folded;
                    }
                }
                self.add_spanned(Node::Unary { op, expr }, &op_tok)
            }
            _ => self.parse_primary(),
        }
    }

    /// Fold unary minus into an affine-unit quantity literal.
    ///
    /// `-40Fahr` must mean negative-forty-Fahrenheit (233.15 K), not the
    /// negation of positive-forty-Fahrenheit in kelvin: affine transforms
    /// do not commute with negation (spec Ch. 4 §4.1). Linear units are
    /// unaffected (negation commutes with scaling), so only
    /// Celsius/Fahrenheit fold here. Returns None for any other operand.
    fn fold_affine_negation(&mut self, expr: NodeId) -> Option<NodeId> {
        let value_id = match self.module.get(expr) {
            Some(Node::Quantity {
                value,
                unit: Unit::Celsius | Unit::Fahrenheit,
            }) => *value,
            _ => return None,
        };
        match self.module.get_mut(value_id) {
            Some(Node::Literal(Value::Int(n))) => {
                *n = n.saturating_neg();
            }
            Some(Node::Literal(Value::Float(f))) => {
                *f = -*f;
            }
            _ => return None,
        }
        Some(expr)
    }

    // ------------------------------------------------------------------
    // Primary expressions
    // ------------------------------------------------------------------

    /// True when the tokens after `match` form a dotted path followed by
    /// `{`, so `match` begins the L-P23 match primary. Preserves every
    /// ordinary identifier spelling, including the comprehension element
    /// `[match for x in S]`, where `for` is a contextual clause starter
    /// and not a scrutinee path.
    fn match_starts_expression(&self) -> bool {
        let path_ahead = || {
            let mut index = 1usize;
            loop {
                if !matches!(self.peek_kind_at(index), TokenKind::Ident) {
                    return false;
                }
                index += 1;
                if matches!(self.peek_kind_at(index), TokenKind::Dot) {
                    index += 1;
                    continue;
                }
                return matches!(self.peek_kind_at(index), TokenKind::LBrace);
            }
        };
        if let Some(next) = self.peek_at(1) {
            if matches!(next.kind, TokenKind::Ident) {
                // Any identifier after `match` is a Match scrutinee only
                // when the complete dotted path is followed by `{`.
                // `a = match b` keeps its ordinary identifier reading and
                // `[match for x in S]` keeps `for` as a clause starter.
                return path_ahead();
            }
        }
        // A non-identifier scrutinee is still a Match primary when the
        // next token starts an expression shape (`match "x"`, `match
        // arr[0]`, `match { ... }`); it is refused as E002 by
        // parse_match_expr. Only continuations of the plain identifier
        // keep their old meaning.
        !matches!(
            self.peek_kind_at(1),
            TokenKind::Newline
                | TokenKind::Eof
                | TokenKind::Assign
                | TokenKind::Dot
                | TokenKind::Comma
                | TokenKind::RParen
                | TokenKind::RBrace
                | TokenKind::RBracket
                | TokenKind::Plus
                | TokenKind::Minus
                | TokenKind::Star
                | TokenKind::Slash
                | TokenKind::EqEq
                | TokenKind::NotEq
                | TokenKind::Lt
                | TokenKind::LtEq
                | TokenKind::Gt
                | TokenKind::GtEq
                | TokenKind::AndAnd
                | TokenKind::OrOr
                | TokenKind::Bang
                | TokenKind::QuestionColon
        )
    }

    /// Parse `match <dotted-path> { pattern => expr, ... }` after the
    /// `match` identifier has been recognised. Empty arm blocks parse; the
    /// static check reports their uncovered members (E055 message 4).
    fn parse_match_expr(&mut self, match_tok: &Token) -> NodeId {
        self.bump(); // `match`
        let mut path: Vec<String> = Vec::new();
        let first = self.peek().clone();
        if !matches!(first.kind, TokenKind::Ident) {
            self.error_at(
                "E002",
                "match scrutinee must be a dotted identifier path",
                &first,
            );
            return self.add_spanned(Node::Literal(Value::Null), match_tok);
        }
        self.bump();
        path.push(first.text.clone());
        while matches!(self.peek_kind(), TokenKind::Dot) {
            self.bump();
            let segment = self.peek().clone();
            if !matches!(segment.kind, TokenKind::Ident) {
                self.error_at(
                    "E002",
                    "match scrutinee must be a dotted identifier path",
                    &segment,
                );
                break;
            }
            self.bump();
            path.push(segment.text.clone());
            if path.len() > crate::ir::MAX_MATCH_PATH_SEGMENTS {
                self.error_at(
                    "E011",
                    format!(
                        "maximum match scrutinee path depth ({}) exceeded: {} segments",
                        crate::ir::MAX_MATCH_PATH_SEGMENTS,
                        path.len()
                    ),
                    &segment,
                );
                return self.add_spanned(Node::Literal(Value::Null), match_tok);
            }
        }
        if !matches!(self.peek_kind(), TokenKind::LBrace) {
            let found = self.peek().clone();
            self.error_at("E002", "expected `{` after the match scrutinee", &found);
            return self.add_spanned(Node::Literal(Value::Null), match_tok);
        }
        self.bump(); // `{`
        let scrutinee = self.add_spanned(Node::Ident(path.join(".")), match_tok);
        self.match_scrutinee_nodes.insert(scrutinee);
        let mut arms: Vec<crate::ir::MatchArm> = Vec::new();
        loop {
            self.skip_newlines();
            if matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
                break;
            }
            let pattern_tok = self.peek().clone();
            let member = match &pattern_tok.kind {
                TokenKind::String(_) => {
                    if pattern_tok.text.contains("${") {
                        self.error_at(
                            "E002",
                            "match arm pattern must be a string literal",
                            &pattern_tok,
                        );
                        self.bump();
                        continue;
                    }
                    self.bump();
                    let marks = Self::sentinel_marks(&pattern_tok.text, &pattern_tok.kind);
                    let mut text = String::new();
                    for (index, ch) in pattern_tok.text.chars().enumerate() {
                        text.push(Self::render_char(ch, marks.get(index) == Some(&true)));
                    }
                    Some(text)
                }
                TokenKind::Ident if pattern_tok.text == "_" => {
                    self.bump();
                    None
                }
                _ => {
                    self.error_at(
                        "E002",
                        "match arm pattern must be a string literal or `_`",
                        &pattern_tok,
                    );
                    self.bump();
                    continue;
                }
            };
            self.skip_newlines();
            let arrow = self.peek().clone();
            if !matches!(arrow.kind, TokenKind::Assign) {
                self.error_at("E002", "expected `=>` after the match pattern", &arrow);
                continue;
            }
            self.bump();
            let gt = self.peek().clone();
            if !matches!(gt.kind, TokenKind::Gt) {
                self.error_at("E002", "expected `=>` after the match pattern", &gt);
                continue;
            }
            self.bump();
            self.skip_newlines();
            let body = self.parse_expression();
            let span = Some(crate::diag::Span {
                line: pattern_tok.line,
                column: pattern_tok.col,
                end_line: pattern_tok.end_line,
                end_column: pattern_tok.end_col,
            });
            arms.push(crate::ir::MatchArm { member, body, span });
            self.skip_newlines();
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.bump();
                continue;
            }
            if matches!(self.peek_kind(), TokenKind::RBrace | TokenKind::Eof) {
                break;
            }
            let found = self.peek().clone();
            self.error_at("E002", "expected `,` between match arms", &found);
        }
        let close = self.expect(TokenKind::RBrace);
        let mut covered = match_tok.clone();
        if let Some(close) = close {
            covered.end_line = close.end_line;
            covered.end_col = close.end_col;
        }
        self.add_spanned(
            crate::ir::Node::Match {
                path,
                scrutinee,
                arms,
            },
            &covered,
        )
    }

    fn parse_primary(&mut self) -> NodeId {
        let tok = self.peek().clone();
        match &tok.kind {
            TokenKind::String(src_pos) => {
                self.bump();
                let linemap = linemap_from_charmap(&tok.text, tok.line, src_pos);
                let marks = Self::sentinel_marks(&tok.text, &tok.kind);
                self.parse_string_literal(&tok.text, &tok, Some(&linemap), &marks)
            }

            TokenKind::SingleString => {
                // Single-quoted strings are literal: `${…}` is not special
                // (spec/grammar.md §2.5).
                self.bump();
                let text = tok.text.clone();
                self.add_spanned(Node::Literal(Value::String(text)), &tok)
            }

            TokenKind::MlString(src_pos) => {
                // Triple-double-quoted: common-indent stripping, then full
                // `${…}` expression interpolation (spec §1.4.1). The line
                // map keeps interpolation diagnostics on their true source
                // positions after stripping; src_pos corrects for `\n`
                // escapes decoded into newlines.
                self.bump();
                let (stripped, linemap, marks) =
                    strip_common_indent_mapped(&tok.text, tok.line, tok.col, 3, Some(src_pos));
                self.parse_string_literal(&stripped, &tok, Some(&linemap), &marks)
            }

            TokenKind::MlSingleString => {
                // Triple-single-quoted: common-indent stripping, fully
                // literal (spec §1.4.1).
                self.bump();
                let stripped = strip_common_indent(&tok.text);
                self.add_spanned(Node::Literal(Value::String(stripped)), &tok)
            }

            TokenKind::At => {
                self.bump();
                // Patch directives are statements, never values.
                if matches!(self.peek_kind(), TokenKind::Ident) {
                    let tag_tok = self.peek().clone();
                    let tag = tag_tok.text.clone();
                    if (tag == "patch" || tag == "remove" || tag == "rename")
                        && matches!(self.peek_kind_at(1), TokenKind::LParen)
                    {
                        self.error_at(
                            "E019",
                            "patch statements may only appear at document root, never as values",
                            &tag_tok,
                        );
                        return self.add_spanned(Node::Literal(Value::Null), &tok);
                    }
                }
                self.parse_semantic_block(&tok)
            }

            TokenKind::Integer => {
                self.bump();
                // Out-of-range literals must never silently become 0:
                // E023 records the overflow and the value saturates at
                // i64::MAX (spec/specification.md §1.3). A leading `-`
                // is a separate unary operator, so `-9223372036854775808`
                // evaluates to `i64::MIN + 1`, still with E023.
                // P38-F2: an `ms` duration literal is a u64 and stays
                // exact (never routed through f64 like a quantity).
                if let TokenKind::Unit(unit) = self.peek_kind() {
                    if unit == "ms" {
                        if let Ok(ms) = tok.text.parse::<u64>() {
                            let unit_tok = self.bump();
                            let mut covered = tok.clone();
                            covered.end_line = unit_tok.end_line;
                            covered.end_col = unit_tok.end_col;
                            return self
                                .add_spanned(Node::Literal(Value::DurationMs(ms)), &covered);
                        }
                    }
                }
                let n: i64 = match tok.text.parse() {
                    Ok(n) => n,
                    Err(_) => {
                        self.error_at(
                            "E023",
                            format!("integer literal out of i64 range: `{}`", tok.text),
                            &tok,
                        );
                        i64::MAX
                    }
                };
                let mut node = self.add_spanned(Node::Literal(Value::Int(n)), &tok);
                // optional unit suffix
                if let TokenKind::Unit(_) = self.peek_kind() {
                    let unit_tok = self.bump();
                    if let Some(unit) = Unit::from_suffix(&unit_tok.text) {
                        // The literal is digits + suffix: the node span
                        // covers the whole token pair (LANG-G-019).
                        let mut covered = tok.clone();
                        covered.end_line = unit_tok.end_line;
                        covered.end_col = unit_tok.end_col;
                        node = self.add_spanned(Node::Quantity { value: node, unit }, &covered);
                    }
                }
                node
            }

            TokenKind::Float => {
                self.bump();
                let parsed: f64 = tok.text.parse().unwrap_or(0.0);
                // Rust's f64 parser returns Ok(inf) on overflow. A literal
                // that cannot be represented is E023 (never a silent inf
                // that later exports as null): LANG-B-009.
                let f = if parsed.is_finite() {
                    parsed
                } else {
                    self.error_at(
                        "E023",
                        format!(
                            "float literal out of range: `{}`; saturating at the largest representable value",
                            tok.text
                        ),
                        &tok,
                    );
                    if parsed.is_sign_negative() {
                        f64::MIN
                    } else {
                        f64::MAX
                    }
                };
                let mut node = self.add_spanned(Node::Literal(Value::Float(f)), &tok);
                if let TokenKind::Unit(_) = self.peek_kind() {
                    let unit_tok = self.bump();
                    if let Some(unit) = Unit::from_suffix(&unit_tok.text) {
                        // Digits + suffix form one literal (LANG-G-019).
                        let mut covered = tok.clone();
                        covered.end_line = unit_tok.end_line;
                        covered.end_col = unit_tok.end_col;
                        node = self.add_spanned(Node::Quantity { value: node, unit }, &covered);
                    }
                }
                node
            }

            TokenKind::True => {
                self.bump();
                self.add_spanned(Node::Literal(Value::Bool(true)), &tok)
            }
            TokenKind::False => {
                self.bump();
                self.add_spanned(Node::Literal(Value::Bool(false)), &tok)
            }
            TokenKind::Null => {
                self.bump();
                self.add_spanned(Node::Literal(Value::Null), &tok)
            }

            TokenKind::Env => {
                self.bump();
                self.expect(TokenKind::Dot);
                let var = self
                    .expect(TokenKind::Ident)
                    .map(|t| t.text)
                    .unwrap_or_default();
                let default = if matches!(self.peek_kind(), TokenKind::QuestionColon) {
                    self.bump();
                    Some(self.parse_expression())
                } else {
                    None
                };
                self.add_spanned(Node::Env { name: var, default }, &tok)
            }

            TokenKind::Secret => {
                self.bump();
                // `secret(expr)` — locator is the expression; or
                // `secret.env(name)` — name is a string literal and the
                // secret is the env var's value.
                let from_env = if matches!(self.peek_kind(), TokenKind::Dot) {
                    self.bump();
                    if !matches!(self.peek_kind(), TokenKind::Env) {
                        self.error(
                            "E003",
                            "expected `env` after `secret.` (use secret.env(name))",
                        );
                    } else {
                        self.bump();
                    }
                    true
                } else {
                    false
                };
                self.expect(TokenKind::LParen);
                let arg = self.parse_expression();
                self.expect(TokenKind::RParen);
                let locator = if from_env {
                    match self.module.get(arg) {
                        Some(Node::Literal(Value::String(name))) => self.add_spanned(
                            Node::Env {
                                name: name.clone(),
                                default: None,
                            },
                            &tok,
                        ),
                        _ => {
                            self.error(
                                "E003",
                                "secret.env() requires a string literal env var name",
                            );
                            arg
                        }
                    }
                } else {
                    // L-P33: the `secret(env.NAME)` spelling carries the
                    // parser/eval canonical uppercase env fold; the string
                    // spelling `secret.env("NAME")` stays exact.
                    if let Some(Node::Env {
                        name,
                        default: None,
                    }) = self.module.get(arg)
                    {
                        let folded = crate::eval::canonical_env_name(name);
                        if folded != *name {
                            self.module.arena[arg.0 as usize] = Node::Env {
                                name: folded,
                                default: None,
                            };
                        }
                    }
                    arg
                };
                self.add_spanned(Node::Secret { locator }, &tok)
            }

            TokenKind::Blob => {
                self.bump();
                // `blob(media_type, data)` — both arguments must be
                // string literals, except `data` may also be a
                // `secret(...)` / `secret.env(...)` locator (then the
                // blob is structurally tainted). `Ident`/`Ref` nodes
                // (let-bound or key aliases) are allowed through: they
                // resolve before evaluation, which enforces the string
                // shape with a type error. Anything else is B001; the
                // node is still built so parsing continues and
                // evaluation reports, never panics. Arity errors are
                // B001 as well (never a generic E001/E002): the call
                // shape is blob-specific, so peek-guards replace
                // `expect` for every structural token here.
                if !matches!(self.peek_kind(), TokenKind::LParen) {
                    self.error(
                        "B001",
                        "blob() takes exactly two arguments: blob(media_type, data)",
                    );
                    // Recover with empty parts; evaluation reports.
                    let empty = self.add_spanned(Node::Literal(Value::String(String::new())), &tok);
                    self.add_spanned(
                        Node::ContentAddressed {
                            media_type: empty,
                            data: empty,
                        },
                        &tok,
                    )
                } else {
                    self.bump(); // consume `(`
                    let media = self.parse_expression();
                    let mut arity_ok = true;
                    if !matches!(self.peek_kind(), TokenKind::Comma) {
                        self.error(
                            "B001",
                            "blob() takes exactly two arguments: blob(media_type, data)",
                        );
                        arity_ok = false;
                    } else {
                        self.bump(); // consume `,`
                    }
                    let data = self.parse_expression();
                    if !matches!(self.peek_kind(), TokenKind::RParen) {
                        self.error(
                            "B001",
                            "blob() takes exactly two arguments: blob(media_type, data)",
                        );
                        arity_ok = false;
                    } else {
                        self.bump(); // consume `)`
                    }
                    let ok_media = matches!(
                        self.module.get(media),
                        Some(Node::Literal(Value::String(_)))
                            | Some(Node::Ident(_))
                            | Some(Node::Ref(_))
                    );
                    let ok_data = matches!(
                        self.module.get(data),
                        Some(Node::Literal(Value::String(_)))
                            | Some(Node::Secret { .. })
                            | Some(Node::Ident(_))
                            | Some(Node::Ref(_))
                    );
                    if !arity_ok || !ok_media || !ok_data {
                        self.error(
                            "B001",
                            "blob() takes a string media type and string (or secret) data: blob(\"text/plain\", \"...\")",
                        );
                    }
                    self.add_spanned(
                        Node::ContentAddressed {
                            media_type: media,
                            data,
                        },
                        &tok,
                    )
                }
            }

            TokenKind::Ident => {
                // L-P63: `clock` is a contextual primary only through the
                // token lookahead `clock` `.` — spaced spellings are the
                // same tokens. `now` emits Node::Clock; any other member,
                // a member after `now`, or a call postfix is E056 unknown
                // member (the clock has exactly one member). Bare `clock`
                // and key-position `clock` never enter here with a dot
                // lookahead, so the preserved identifier forms are intact.
                if tok.text == "clock" && self.peek_kind_at(1) == TokenKind::Dot {
                    return self.parse_clock_ref(&tok);
                }
                // L-P23: `match` is a contextual primary. It is an
                // expression only when the next token can begin a dotted
                // scrutinee and an arm block; every other spelling keeps
                // its ordinary identifier meaning.
                if tok.text == "match" && self.match_starts_expression() {
                    return self.parse_match_expr(&tok);
                }
                self.bump();
                // Dotted member access (LANG-A-002): `server.port` reads a
                // key from a named table. The whole path becomes one Ident
                // node; resolution walks the table chain. `env.` and
                // `secret.env(...)` are handled earlier and never reach here.
                let mut text = tok.text.clone();
                while matches!(self.peek_kind(), TokenKind::Dot)
                    && matches!(self.peek_kind_at(1), TokenKind::Ident)
                {
                    self.bump(); // `.`
                    let seg = self.peek().clone();
                    self.bump();
                    text.push('.');
                    text.push_str(&seg.text);
                }
                let id = self.add_spanned(Node::Ident(text), &tok);
                if let Some(scope) = self.ident_scopes.last_mut() {
                    scope.push((String::new(), id));
                }
                id
            }

            TokenKind::LBracket => self.parse_array(),
            TokenKind::LBrace => self.parse_inline_table(),

            TokenKind::LParen => {
                self.bump();
                let expr = self.parse_expression();
                self.expect(TokenKind::RParen);
                // L-P63: `(clock).now` is ordinary member access on the
                // parenthesised identifier, NOT a clock-ref. The live
                // grammar has no general grouped postfix, so only the
                // single-segment `clock` identifier merges its trailing
                // dotted segments into one Ident node; every other
                // grouped shape keeps the live trailing-token behaviour.
                if matches!(self.module.get(expr), Some(Node::Ident(name)) if name == "clock")
                    && matches!(self.peek_kind(), TokenKind::Dot)
                    && matches!(self.peek_kind_at(1), TokenKind::Ident)
                {
                    let mut text = String::from("clock");
                    while matches!(self.peek_kind(), TokenKind::Dot)
                        && matches!(self.peek_kind_at(1), TokenKind::Ident)
                    {
                        self.bump(); // `.`
                        let seg = self.peek().clone();
                        self.bump();
                        text.push('.');
                        text.push_str(&seg.text);
                    }
                    if let Some(node) = self.module.arena.get_mut(expr.0 as usize) {
                        *node = Node::Ident(text);
                    }
                }
                expr
            }

            _ => {
                let message = if matches!(tok.kind, TokenKind::HashPin(_)) {
                    "sha256 content pins are only valid on the include statement line".to_string()
                } else {
                    format!("unexpected token {:?}", tok.kind)
                };
                self.error("E002", message);
                self.bump();
                self.module.add_node(Node::Literal(Value::Null))
            }
        }
    }
    /// L-P63: `clock.<member>` in primary position. The caller has
    /// peeked `clock` + `.`; `now` emits Node::Clock. Any other member,
    /// a member after `now`, or a call postfix `()` is the E056
    /// unknown-member diagnostic at the offending span (never a Clock
    /// node, never a trailing-token warning); the rest of the dotted
    /// chain is consumed silently and a Null literal is returned.
    fn parse_clock_ref(&mut self, clock_tok: &Token) -> NodeId {
        self.bump(); // `clock`
        self.bump(); // `.`
        let member_tok = self.peek().clone();
        // A missing member is the parser's own E001; never add a second
        // spurious E056 naming an empty member.
        let Some(member_token) = self.expect(TokenKind::Ident) else {
            self.skip_clock_tail();
            return self.add_spanned(Node::Literal(Value::Null), clock_tok);
        };
        let member = member_token.text;
        if member != "now" {
            self.error_at(
                "E056",
                format!("unknown clock member '{member}' (only 'now' is admitted)"),
                &member_tok,
            );
            self.skip_clock_tail();
            return self.add_spanned(Node::Literal(Value::Null), clock_tok);
        }
        if matches!(self.peek_kind(), TokenKind::Dot)
            && matches!(self.peek_kind_at(1), TokenKind::Ident)
        {
            self.bump(); // `.`
            let extra = self.peek().clone();
            self.bump();
            self.error_at(
                "E056",
                format!(
                    "unknown clock member '{}' (only 'now' is admitted)",
                    extra.text
                ),
                &extra,
            );
            self.skip_clock_tail();
            return self.add_spanned(Node::Literal(Value::Null), clock_tok);
        }
        if matches!(self.peek_kind(), TokenKind::LParen) {
            let paren = self.peek().clone();
            self.error_at(
                "E056",
                "unknown clock member '()' (only 'now' is admitted)".to_string(),
                &paren,
            );
            self.skip_clock_call();
            self.skip_clock_tail();
            return self.add_spanned(Node::Literal(Value::Null), clock_tok);
        }
        self.add_spanned(Node::Clock, clock_tok)
    }

    /// Consume one balanced `(...)` call suffix after a refused clock
    /// member so no trailing-token warning follows.
    fn skip_clock_call(&mut self) {
        let mut depth = 0usize;
        loop {
            match self.peek_kind() {
                TokenKind::LParen => {
                    depth += 1;
                    self.bump();
                }
                TokenKind::RParen => {
                    self.bump();
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                TokenKind::Eof => break,
                _ => {
                    self.bump();
                }
            }
        }
    }

    /// Consume any remaining `.member` / call segments after a refused
    /// clock member so the tail raises no second diagnostic.
    fn skip_clock_tail(&mut self) {
        loop {
            if matches!(self.peek_kind(), TokenKind::Dot)
                && matches!(self.peek_kind_at(1), TokenKind::Ident)
            {
                self.bump();
                self.bump();
            } else if matches!(self.peek_kind(), TokenKind::LParen) {
                self.skip_clock_call();
            } else {
                break;
            }
        }
    }

    fn parse_semantic_block(&mut self, at_tok: &Token) -> NodeId {
        let tag_tok = self.peek().clone();
        let tag = match &tag_tok.kind {
            TokenKind::Ident => {
                self.bump();
                tag_tok.text.clone()
            }
            _ => {
                self.error_at(
                    "E014",
                    "expected a semantic tag (prompt, policy, template) after `@`",
                    &tag_tok,
                );
                String::new()
            }
        };
        let tag = match SemanticTag::parse_tag(&tag) {
            Some(t) => t,
            None => {
                self.error_at(
                    "E014",
                    format!("unknown semantic tag `@{tag}` (expected prompt, policy, or template)"),
                    &tag_tok,
                );
                SemanticTag::Prompt
            }
        };
        let str_tok = self.peek().clone();
        let inner = match &str_tok.kind {
            TokenKind::MlString(src_pos) => {
                self.bump();
                let (stripped, linemap, marks) = strip_common_indent_mapped(
                    &str_tok.text,
                    str_tok.line,
                    str_tok.col,
                    3,
                    Some(src_pos),
                );
                self.parse_string_literal(&stripped, &str_tok, Some(&linemap), &marks)
            }
            TokenKind::MlSingleString => {
                self.bump();
                let stripped = strip_common_indent(&str_tok.text);
                self.add_spanned(Node::Literal(Value::String(stripped)), &str_tok)
            }
            _ => {
                self.error_at(
                    "E014",
                    "a semantic tag must be followed by a multi-line string (`\"\"\"…\"\"\"` or `'''…'''`)",
                    &str_tok,
                );
                self.add_spanned(Node::Literal(Value::String(String::new())), at_tok)
            }
        };
        let id = self.add_spanned(Node::Semantic { tag, inner }, at_tok);
        // The inner→outer edge is recorded in build_graph with every other
        // node kind (single place for edge creation).
        id
    }
}

/// Strip the common leading-whitespace prefix from a multi-line string
/// (spec §1.4.1): drop the leading newline when the first line is blank,
/// remove the longest common whitespace prefix of all non-blank lines
/// (tabs and spaces are distinct characters — a line whose indentation
/// diverges keeps its excess), and drop a trailing whitespace-only line
/// before the closing delimiter.
pub(crate) fn strip_common_indent(raw: &str) -> String {
    strip_common_indent_mapped(raw, 1, 1, 0, None).0
}

/// Multi-line text plus the `\$` sentinel marks, for consumers that
/// compare decoded values (debugger reduction).
pub(crate) fn ml_text_and_marks(
    raw: &str,
    line: u32,
    col: u32,
    positions: &[(u32, u32)],
) -> (String, Vec<bool>) {
    let (text, _, marks) = strip_common_indent_mapped(raw, line, col, 3, Some(positions));
    (text, marks)
}
/// Where one stripped line sits in the source: the source line number and
/// the source column of every stripped character on that line.
#[derive(Debug, Clone)]
struct MlLineMap {
    src_line: u32,
    src_cols: Vec<u32>,
}

/// Build a line map from a token's per-character source positions:
/// group decoded characters into lines, recording each line's source
/// line and per-character source columns. Used for single-line strings
/// (whose escapes still decode (\n, \t) and shift positions).
fn linemap_from_charmap(text: &str, tok_line: u32, charmap: &[(u32, u32)]) -> Vec<MlLineMap> {
    let chars: Vec<char> = text.chars().collect();
    let mut lines: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for (i, c) in chars.iter().enumerate() {
        if *c == '\n' {
            lines.push((start, i));
            start = i + 1;
        }
    }
    lines.push((start, chars.len()));
    let resolved = resolve_positions(charmap);
    lines
        .iter()
        .map(|&(s, e)| {
            let src_line = tok_line
                + resolved
                    .get(s)
                    .copied()
                    .flatten()
                    .map(|entry| entry.0)
                    .unwrap_or(0);
            let src_cols = (s..e)
                .map(|k| {
                    resolved
                        .get(k)
                        .copied()
                        .flatten()
                        .map(|entry| entry.1)
                        .unwrap_or(0)
                })
                .collect();
            MlLineMap { src_line, src_cols }
        })
        .collect()
}

/// Strip common indent and record, for every stripped line, its source
/// position. `tok_line`/`tok_col` locate the opening delimiter;
/// `src_pos` holds the source position (physical line offset, column) of
/// every decoded character (`None` means decoded and physical positions
/// coincide, as for verbatim strings). Also returns sentinel marks parallel
/// to the stripped text: `\$`-sentinels survive stripping and stay marked.
fn strip_common_indent_mapped(
    raw: &str,
    tok_line: u32,
    tok_col: u32,
    delim_len: u32,
    src_pos: Option<&[(u32, u32)]>,
) -> (String, Vec<MlLineMap>, Vec<bool>) {
    let mut lines: Vec<&str> = raw.split('\n').collect();
    // Raw line indices that survive: drop a blank first line (the newline
    // after the delimiter) and a whitespace-only last line (indentation
    // before the closing delimiter).
    let mut kept: Vec<usize> = (0..lines.len()).collect();
    if !lines.is_empty() && lines[0].trim().is_empty() {
        kept.remove(0);
        lines.remove(0);
    }
    if !lines.is_empty() && lines.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
        lines.pop();
    }
    // Longest shared whitespace prefix over the surviving content lines.
    let mut prefix: Vec<char> = Vec::new();
    let mut seen_content = false;
    for line in lines.iter() {
        if line.trim().is_empty() {
            continue;
        }
        let indent: Vec<char> = line
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect();
        if !seen_content {
            prefix = indent;
            seen_content = true;
        } else {
            let shared = prefix
                .iter()
                .zip(indent.iter())
                .take_while(|(a, b)| a == b)
                .count();
            prefix.truncate(shared);
        }
        if prefix.is_empty() {
            break;
        }
    }
    let mut out = Vec::with_capacity(lines.len());
    let mut map = Vec::with_capacity(lines.len());
    // Sentinel marks parallel to the stripped text: `\$`-sentinels survive
    // stripping (they are never whitespace), carried per kept character.
    let mut out_marks: Vec<Vec<bool>> = Vec::with_capacity(lines.len());
    // Decoded character index of each surviving line's first character,
    // for looking up per-character source positions. Recomputed from the
    // original split (before blank-line removal): each line starts after
    // the previous line's characters plus its newline.
    let all: Vec<&str> = raw.split('\n').collect();
    let mut line_start: Vec<usize> = Vec::with_capacity(all.len());
    let mut acc = 0usize;
    for l in &all {
        line_start.push(acc);
        acc += l.chars().count() + 1; // +1 for the newline
    }
    let line_start_for =
        |raw_idx: usize| -> usize { line_start.get(raw_idx).copied().unwrap_or(0) };
    // Resolve the sentinel positions once, not once per character.
    let resolved_pos = src_pos.map(resolve_positions);
    for (j, l) in lines.iter().enumerate() {
        let raw_idx = kept[j];
        let decoded_start = line_start_for(raw_idx);
        let at = |k: usize| -> (u32, u32) {
            match &resolved_pos {
                // Marked sentinel entries inherit a real position: marks
                // must never reach line/column arithmetic.
                Some(resolved) => resolved
                    .get(k)
                    .copied()
                    .flatten()
                    .unwrap_or((raw_idx as u32, k as u32)),
                None => (raw_idx as u32, k as u32),
            }
        };
        let is_marked =
            |k: usize| -> bool { src_pos.and_then(|p| p.get(k)).copied() == Some(SENTINEL_POS) };
        let shared = if l.trim().is_empty() {
            0
        } else {
            prefix
                .iter()
                .zip(l.chars())
                .take_while(|(a, b)| *a == b)
                .count()
        };
        // Whitespace-only interior lines normalize to empty (spec §1.4.1).
        if l.trim().is_empty() {
            let (line_off, _) = at(decoded_start);
            map.push(MlLineMap {
                src_line: tok_line + line_off,
                src_cols: Vec::new(),
            });
            out.push(String::new());
            out_marks.push(Vec::new());
            continue;
        }
        let text: String = l.chars().skip(shared).collect();
        // Source line/columns of the kept characters.
        let first_kept = decoded_start + shared;
        let (line_off, _) = at(first_kept.min(decoded_start + l.chars().count()));
        let src_line = tok_line + line_off;
        let cols: Vec<u32> = if src_pos.is_some() {
            (0..text.chars().count())
                .map(|c| at(first_kept + c).1)
                .collect()
        } else if raw_idx == 0 {
            // Synthetic positions: content follows the opening delimiter.
            (0..text.chars().count())
                .map(|c| tok_col + delim_len + shared as u32 + c as u32)
                .collect()
        } else {
            (0..text.chars().count())
                .map(|c| shared as u32 + 1 + c as u32)
                .collect()
        };
        // Marks for the kept characters: a kept `\$`-sentinel stays marked
        // exactly when its source entry is marked.
        let mline: Vec<bool> = text
            .chars()
            .enumerate()
            .map(|(c, ch)| ch == ESCAPED_DOLLAR && is_marked(first_kept + c))
            .collect();
        out.push(text);
        out_marks.push(mline);
        map.push(MlLineMap {
            src_line,
            src_cols: cols,
        });
    }
    let mut marks = Vec::new();
    for (j, mline) in out_marks.iter().enumerate() {
        if j > 0 {
            marks.push(false);
        }
        marks.extend(mline.iter().copied());
    }
    (out.join("\n"), map, marks)
}

impl Parser {
    // ------------------------------------------------------------------
    // @patch / @remove / @rename  (spec §2.9, C-028)
    // ------------------------------------------------------------------

    /// Parse a patch directive statement. The `@tag` and `(` are already
    /// confirmed by the caller; `at_tok` is the `@` token for spans.
    /// Directives live at document root only and are recorded in
    /// encounter order on `module.patches`. The full statement is always
    /// consumed (even on error) so the enclosing loop makes progress.
    fn parse_patch_statement(&mut self, at_tok: &Token) {
        let nested = !self.current_path.is_empty();
        self.bump(); // consume `@`
        let tag_tok = self.bump(); // consume patch/remove/rename
        let tag = tag_tok.text.clone();
        if self.expect(TokenKind::LParen).is_none() {
            return;
        }
        let path_tok = self.peek().clone();
        let path = match &path_tok.kind {
            TokenKind::String(_) | TokenKind::SingleString => {
                self.bump();
                path_tok.text.clone()
            }
            _ => {
                self.error_at("E019", "patch paths must be string literals", &path_tok);
                return;
            }
        };
        if path.contains("${")
            || Self::has_marked(&path, &Self::sentinel_marks(&path, &path_tok.kind))
        {
            self.error_at(
                "E019",
                "interpolation in patch paths is a hard error; paths must be static",
                &path_tok,
            );
            return;
        }
        if let Err(why) = validate_patch_path(&path) {
            self.error_at(
                "E019",
                format!("invalid patch path `{path}`: {why}"),
                &path_tok,
            );
            return;
        }
        let op = match tag.as_str() {
            "remove" => {
                if self.expect(TokenKind::RParen).is_none() {
                    return;
                }
                PatchOp::Remove { path: path.clone() }
            }
            "rename" => {
                if self.expect(TokenKind::Comma).is_none() {
                    return;
                }
                let new_tok = self.peek().clone();
                let new_name = match &new_tok.kind {
                    TokenKind::String(_) | TokenKind::SingleString => {
                        self.bump();
                        Self::render_marked(
                            &new_tok.text,
                            &Self::sentinel_marks(&new_tok.text, &new_tok.kind),
                        )
                    }
                    _ => {
                        self.error_at(
                            "E019",
                            "rename needs a new key name as a string literal",
                            &new_tok,
                        );
                        return;
                    }
                };
                if new_name.contains('.') || new_name.contains('[') || new_name.is_empty() {
                    self.error_at(
                        "E019",
                        "rename target must be a plain key name in the same parent",
                        &new_tok,
                    );
                    return;
                }
                if self.expect(TokenKind::RParen).is_none() {
                    return;
                }
                PatchOp::Rename {
                    from: path.clone(),
                    to: new_name,
                }
            }
            _ => {
                // patch
                if self.expect(TokenKind::Comma).is_none() {
                    return;
                }
                let value = self.parse_expression();
                if self.expect(TokenKind::RParen).is_none() {
                    return;
                }
                PatchOp::Set {
                    path: path.clone(),
                    value,
                }
            }
        };
        let stmt_key = match &op {
            PatchOp::Set { path, .. } => format!("@patch({path})"),
            PatchOp::Remove { path } => format!("@remove({path})"),
            PatchOp::Rename { from, .. } => format!("@rename({from})"),
        };
        if nested {
            self.error_at(
                "E019",
                "patch statements may only appear at document root",
                at_tok,
            );
            return;
        }
        self.record_stmt(
            &stmt_key,
            at_tok.line,
            self.last_end_line(),
            at_tok.col.saturating_sub(1) as usize,
        );
        let id = self.add_spanned(Node::PatchDirective { op }, at_tok);
        // The value expression participates in the graph so patches are
        // dependency-aware; paths are static and need no edges.
        if let Some(Node::PatchDirective {
            op: PatchOp::Set { value, .. },
        }) = self.module.get(id)
        {
            let value = *value;
            self.module.add_edge(value, id);
        }
        self.module.patches.push(id);
    }

    // ------------------------------------------------------------------
    // Schema blocks (spec §2.10, C-030)
    // ------------------------------------------------------------------

    /// Parse an inline schema table after `schema =` (the `{` is next).
    /// Returns a SchemaTable node for later extraction.
    fn parse_schema_inline(&mut self, key_tok: &Token) -> NodeId {
        let open = self
            .expect(TokenKind::LBrace)
            .unwrap_or_else(|| key_tok.clone());
        let parsed = self.parse_schema_entries(SchemaEnd::Brace, self.document_schema_context());
        let id = self.add_spanned(
            Node::SchemaTable {
                fields: parsed.fields,
                closed: parsed.closed,
                meta: parsed.meta,
                contracts: parsed.contracts,
            },
            &open,
        );
        if !parsed.checks.is_empty() {
            self.module.schema_checks.insert(id, parsed.checks);
        }
        id
    }

    /// Parse a `schema { … }` brace block (the `{` is next).
    fn parse_schema_brace(&mut self, key_tok: &Token) -> NodeId {
        let open = self
            .expect(TokenKind::LBrace)
            .unwrap_or_else(|| key_tok.clone());
        self.brace_tables += 1;
        let parsed = self.parse_schema_entries(SchemaEnd::Brace, self.document_schema_context());
        let id = self.add_spanned(
            Node::SchemaTable {
                fields: parsed.fields,
                closed: parsed.closed,
                meta: parsed.meta,
                contracts: parsed.contracts,
            },
            &open,
        );
        if !parsed.checks.is_empty() {
            self.module.schema_checks.insert(id, parsed.checks);
        }
        id
    }

    /// Parse a `schema:` indented body (the Indent is next).
    fn parse_schema_indent(&mut self, key_tok: &Token, _level: usize) -> NodeId {
        let parsed = self.parse_schema_entries(SchemaEnd::Indent, self.document_schema_context());
        let id = self.add_spanned(
            Node::SchemaTable {
                fields: parsed.fields,
                closed: parsed.closed,
                meta: parsed.meta,
                contracts: parsed.contracts,
            },
            key_tok,
        );
        if !parsed.checks.is_empty() {
            self.module.schema_checks.insert(id, parsed.checks);
        }
        id
    }

    /// The placement state of a `schema` block: a document root (local or
    /// included) at table depth zero, otherwise an ordinary nested table.
    fn document_schema_context(&self) -> SchemaContext {
        if self.in_profile
            || self.array_depth != 0
            || self.value_table_depth != 0
            || !self.current_path.is_empty()
        {
            SchemaContext::OrdinaryNested
        } else if self.in_include {
            SchemaContext::RootIncluded
        } else {
            SchemaContext::RootLocal
        }
    }

    /// The placement state of a nested `Table { ... }` type.
    fn nested_schema_context(&self) -> SchemaContext {
        if self.schema_context.in_contract() {
            SchemaContext::InContractNested
        } else {
            SchemaContext::OrdinaryNested
        }
    }

    /// `major.minor.patch` with all-numeric parts (PROPOSAL §2.4):
    /// the only accepted shape for `version` / `min_reader` /
    /// `min_writer` / `removed_in`. Anything else is an E020
    /// schema bug at the use site.
    fn is_schema_version(text: &str) -> bool {
        let parts: Vec<&str> = text.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    }

    /// Parse `name = type` entries (plus the reserved `closed` flag,
    /// schema-evolution metadata, `contract = Table { ... }` annotations and
    /// `check` blocks) until the terminator. `context` decides the placement
    /// rules (spec/grammar.md §2.10, spec/validation.md §12).
    fn parse_schema_entries(&mut self, end: SchemaEnd, context: SchemaContext) -> ParsedSchema {
        let saved_context = self.schema_context;
        self.schema_context = context;
        let mut fields = IndexMap::new();
        let mut closed = false;
        let mut meta = crate::ir::SchemaMeta::default();
        let mut checks: Vec<crate::ir::CheckRule> = Vec::new();
        let mut contracts: Vec<crate::ir::Contract> = Vec::new();
        let mut saw_contract = false;
        loop {
            if self.check_parse_budget() {
                break;
            }
            self.skip_newlines();
            match self.peek_kind() {
                TokenKind::Eof => {
                    // An indentation-form schema ends naturally at EOF
                    // (like any indent block), but a brace form without
                    // its closer is a syntax error (E001), never silent.
                    if matches!(end, SchemaEnd::Brace) {
                        self.error(
                            "E001",
                            "unclosed schema block: expected `}` before end of file",
                        );
                    }
                    break;
                }
                TokenKind::RBrace if matches!(end, SchemaEnd::Brace) => {
                    self.bump();
                    break;
                }
                TokenKind::Dedent if matches!(end, SchemaEnd::Indent) => {
                    self.bump();
                    break;
                }
                TokenKind::RBrace | TokenKind::Dedent => {
                    // Wrong closer for this form: stop and let the caller
                    // diagnose (keeps progress either way).
                    break;
                }
                TokenKind::Comma => {
                    self.bump();
                    continue;
                }
                TokenKind::LBracket if matches!(end, SchemaEnd::Header(_)) => {
                    // The next `[header]` owns the following statements.
                    break;
                }
                TokenKind::Let if matches!(end, SchemaEnd::Header(_)) => break,
                TokenKind::Ident => {
                    if let SchemaEnd::Header(level) = end {
                        // A document-level `profile`/`include` ends the
                        // body, exactly like `parse_body`'s header rule.
                        let t = self.peek().clone();
                        if (t.text == "profile" || t.text == "include")
                            && t.col.saturating_sub(1) as usize <= level
                            && !matches!(
                                self.peek_kind_at(1),
                                TokenKind::Assign | TokenKind::Colon | TokenKind::LBrace
                            )
                        {
                            break;
                        }
                    }
                    let name_tok = self.bump();
                    let name = name_tok.text.clone();
                    // L-P19: a root-schema or contract-root `check { ... }` /
                    // `check:` block. The brace/colon forms are distinct from
                    // a field (`check = Type`), so they stay additive.
                    if name == "check" {
                        match self.peek_kind() {
                            TokenKind::LBrace => {
                                self.parse_schema_checks(&name_tok, context, &mut checks);
                                self.skip_newlines();
                                if matches!(self.peek_kind(), TokenKind::Comma) {
                                    self.bump();
                                }
                                continue;
                            }
                            TokenKind::Colon => {
                                self.parse_schema_checks_indent(&name_tok, context, &mut checks);
                                continue;
                            }
                            _ => {}
                        }
                    }
                    if self.expect(TokenKind::Assign).is_none() {
                        // The colon form of a reserved entry is E020 as well
                        // as the ordinary E001.
                        if name == "contract" {
                            self.error_at("E020", "contract must be a table schema", &name_tok);
                        }
                        continue;
                    }
                    if name == "contract" {
                        if self.in_profile {
                            self.error_at(
                                "E020",
                                "a contract cannot be declared inside a profile",
                                &name_tok,
                            );
                            let _ = self.parse_contract_table(&name_tok);
                        } else if !context.admits_contract() {
                            self.error_at(
                                "E020",
                                "a contract cannot declare a contract",
                                &name_tok,
                            );
                            let _ = self.parse_contract_table(&name_tok);
                        } else if saw_contract {
                            self.error_at(
                                "E020",
                                "duplicate 'contract' entry in table schema",
                                &name_tok,
                            );
                            let _ = self.parse_contract_table(&name_tok);
                        } else {
                            saw_contract = true;
                            if let Some(contract) = self.parse_contract_table(&name_tok) {
                                contracts.push(contract);
                            }
                        }
                        self.skip_newlines();
                        if matches!(self.peek_kind(), TokenKind::Comma) {
                            self.bump();
                        }
                        continue;
                    }
                    if name == "closed" {
                        match self.peek_kind() {
                            TokenKind::True | TokenKind::False => {
                                let value = matches!(self.peek_kind(), TokenKind::True);
                                self.bump();
                                if context == SchemaContext::ContractRoot {
                                    self.error_at(
                                        "E020",
                                        "a contract projects; it does not close the table",
                                        &name_tok,
                                    );
                                } else {
                                    closed = value;
                                }
                            }
                            _ => {
                                let tok = self.peek().clone();
                                self.error_at("E020", "closed must be true or false", &tok);
                            }
                        }
                        self.skip_newlines();
                        if matches!(self.peek_kind(), TokenKind::Comma) {
                            self.bump();
                        }
                        continue;
                    }
                    // Schema evolution metadata (PROPOSAL §2.4,
                    // CHECKLIST SC.005): reserved string keys holding
                    // `major.minor.patch` versions. Only a plain string
                    // literal is metadata - a type expression under the
                    // same name (e.g. `version = String(...)`) is an
                    // ordinary field, so existing schemas keep working.
                    // Malformed versions are E020 schema bugs, never silent.
                    if (name == "version" || name == "min_reader" || name == "min_writer")
                        && matches!(
                            self.peek_kind(),
                            TokenKind::String(_)
                                | TokenKind::SingleString
                                | TokenKind::MlString(_)
                                | TokenKind::MlSingleString
                        )
                    {
                        let vtok = self.bump();
                        let version = vtok.text.clone();
                        if !Self::is_schema_version(&version) {
                            self.error_at(
                                "E020",
                                format!("{name} must be major.minor.patch"),
                                &vtok,
                            );
                        } else {
                            let slot = match name.as_str() {
                                "version" => &mut meta.version,
                                "min_reader" => &mut meta.min_reader,
                                _ => &mut meta.min_writer,
                            };
                            // First wins, like every other argument.
                            if slot.is_none() {
                                *slot = Some(version);
                            }
                        }
                        self.skip_newlines();
                        if matches!(self.peek_kind(), TokenKind::Comma) {
                            self.bump();
                        }
                        continue;
                    }
                    let id = self.parse_schema_type(&name_tok);
                    // Tag arg idents with the entry name for sibling
                    // resolution parity with value parsing.
                    // Schema entries are statements for comment
                    // attachment (spec/dual-syntax.md §7): per-field
                    // documentation comments attach like value
                    // bindings, so the C-048 docgen renders them.
                    // Top-level tables only (schema_depth == 0):
                    // nested inline element fields would record
                    // document-level statements under bare names the
                    // docgen never renders, shadowing real ones.
                    if self.schema_depth == 0 {
                        self.record_stmt(
                            &name,
                            name_tok.line,
                            self.last_end_line(),
                            name_tok.col.saturating_sub(1) as usize,
                        );
                    }
                    // A redefined schema field is last-wins like any
                    // other key, so it gets the same announcement
                    // (LANG-B-015). Silence here hid a schema bug
                    // that changes validation.
                    self.note_duplicate_key(
                        &name,
                        Some(span_of(&name_tok)),
                        fields.contains_key(&name),
                    );
                    fields.insert(name, id);
                    self.skip_newlines();
                    if matches!(self.peek_kind(), TokenKind::Comma) {
                        self.bump();
                    }
                }
                _ => {
                    let tok = self.peek().clone();
                    self.error_at("E020", "expected a schema entry (`name = Type`)", &tok);
                    self.bump();
                }
            }
        }
        self.schema_context = saved_context;
        ParsedSchema {
            fields,
            closed,
            meta,
            checks,
            contracts,
        }
    }

    /// Parse the right-hand side of `contract = ...` as a table schema and
    /// build its schema node. A non-table right-hand side is E020; the type
    /// is still parsed for recovery and discarded.
    fn parse_contract_table(&mut self, starter: &Token) -> Option<crate::ir::Contract> {
        let rhs = self.peek().clone();
        if !(matches!(rhs.kind, TokenKind::Ident)
            && rhs.text == "Table"
            && matches!(self.peek_kind_at(1), TokenKind::LBrace))
        {
            self.error_at("E020", "contract must be a table schema", &rhs);
            let _ = self.parse_schema_type(&rhs);
            return None;
        }
        self.bump(); // `Table`
        self.expect(TokenKind::LBrace);
        if self.enter_schema_depth(&rhs) {
            return None;
        }
        let parsed = self.parse_schema_entries(SchemaEnd::Brace, SchemaContext::ContractRoot);
        self.exit_schema_depth();
        let id = self.add_spanned(
            Node::SchemaTable {
                fields: parsed.fields,
                closed: false,
                meta: parsed.meta,
                contracts: Vec::new(),
            },
            starter,
        );
        if !parsed.checks.is_empty() {
            self.module.schema_checks.insert(id, parsed.checks);
        }
        Some(crate::ir::Contract {
            schema: id,
            span: Some(span_of(starter)),
        })
    }

    /// Guard one level of schema-type recursion (`Array<…>` nesting,
    /// nested `Table {…}`) against stack exhaustion. Returns true when
    /// the limit is exceeded: the counter is already restored and E004
    /// recorded, so the caller bails out with a fallback field. Every
    /// `true`…`false` pair brackets exactly one recursive call, so a
    /// matching `exit_schema_depth` must follow the non-bail path.
    fn enter_schema_depth(&mut self, tok: &Token) -> bool {
        self.schema_depth += 1;
        // Each wrapper (`Array<...>` / `Table {...}`) is exactly one
        // nesting level — there is no outer level to discount here, so
        // the plain comparison gives the documented budget: 64 wrappers
        // parse, 65 trips. (LANG-A-003)
        if self.schema_depth > MAX_SCHEMA_DEPTH {
            self.schema_depth -= 1;
            self.error_at(
                "E004",
                format!("maximum schema nesting depth ({MAX_SCHEMA_DEPTH}) exceeded"),
                tok,
            );
            return true;
        }
        false
    }

    fn exit_schema_depth(&mut self) {
        self.schema_depth = self.schema_depth.saturating_sub(1);
    }

    /// The authored predicate text between two tokens (inclusive end).
    /// The formatter emits this verbatim, so a dotted reference is never
    /// rewritten through the value-expression renderer.
    fn check_source(&self, start: &Token, end: &Token) -> String {
        let start_line = (start.line as usize).saturating_sub(1);
        let end_line = (end.end_line as usize).saturating_sub(1);
        if start_line >= self.line_starts.len() {
            return String::new();
        }
        let line_end = |line: usize| {
            self.line_starts
                .get(line + 1)
                .copied()
                .unwrap_or(self.source.len())
        };
        let byte_at = |line: usize, column: usize| -> usize {
            let line_start = self.line_starts[line];
            let text = &self.source[line_start..line_end(line)];
            text.char_indices()
                .nth(column.saturating_sub(1))
                .map(|(index, _)| line_start + index)
                .unwrap_or_else(|| line_end(line))
        };
        let start_byte = byte_at(start_line, start.col as usize);
        let end_byte = if end_line < self.line_starts.len() {
            byte_at(end_line, end.end_col as usize)
        } else {
            self.source.len()
        };
        if end_byte <= start_byte {
            return String::new();
        }
        self.source[start_byte..end_byte].trim().to_string()
    }

    /// One `name = predicate` entry. The predicate's arena nodes are
    /// recorded so the main walk skips them; the authored source is kept
    /// for the formatter.
    fn parse_schema_check_rule(&mut self, store: bool, checks: &mut Vec<crate::ir::CheckRule>) {
        let name_tok = self.bump();
        let name = name_tok.text.clone();
        if self.expect(TokenKind::Assign).is_none() {
            return;
        }
        let start = self.peek().clone();
        let first_node = self.module.arena.len();
        let expr = self.parse_expression();
        let nodes: Vec<NodeId> = (first_node..self.module.arena.len())
            .map(|index| NodeId(index as u32))
            .collect();
        let end = self
            .tokens
            .get(self.pos.saturating_sub(1))
            .cloned()
            .unwrap_or_else(|| start.clone());
        let source = self.check_source(&start, &end);
        // Skip every parsed predicate, stored or rejected: a nested
        // rule is E020, and its expression must never reach the main
        // walk as an orphan (LSP/recovering hosts evaluate the module).
        self.module.check_nodes.extend(nodes.iter().copied());
        if store {
            if checks.iter().any(|rule| rule.name == name) {
                self.error_at("E020", format!("duplicate check name '{name}'"), &name_tok);
                return;
            }
            checks.push(crate::ir::CheckRule {
                name,
                source,
                expr,
                span: crate::diag::Span {
                    line: name_tok.line,
                    column: name_tok.col,
                    end_line: name_tok.end_line,
                    end_column: name_tok.end_col,
                },
            });
        }
    }

    /// Parse one root-schema `check { name = predicate }` block (L-P19).
    /// Nested schemas, profiles, and included files reject checks: only
    /// the effective root schema may constrain the document.
    fn parse_schema_checks(
        &mut self,
        header: &Token,
        context: SchemaContext,
        checks: &mut Vec<crate::ir::CheckRule>,
    ) {
        if !context.admits_check() {
            self.error_at(
                "E020",
                "check blocks are only allowed in the document's root schema or a contract root",
                header,
            );
        }
        self.bump(); // `{`
        loop {
            if self.check_parse_budget() {
                break;
            }
            self.skip_newlines();
            match self.peek_kind() {
                TokenKind::RBrace => {
                    self.bump();
                    break;
                }
                TokenKind::Eof => {
                    self.error_at(
                        "E001",
                        "unclosed check block: expected `}` before end of file",
                        header,
                    );
                    break;
                }
                TokenKind::Comma => {
                    self.bump();
                    continue;
                }
                TokenKind::Ident => self.parse_schema_check_rule(context.admits_check(), checks),
                _ => {
                    let tok = self.peek().clone();
                    self.error_at("E001", "expected a check name", &tok);
                    self.bump();
                }
            }
        }
    }

    /// Indentation-form `check:` block, emitted by the canonical
    /// formatter for indent-style documents.
    fn parse_schema_checks_indent(
        &mut self,
        header: &Token,
        context: SchemaContext,
        checks: &mut Vec<crate::ir::CheckRule>,
    ) {
        if !context.admits_check() {
            self.error_at(
                "E020",
                "check blocks are only allowed in the document's root schema or a contract root",
                header,
            );
        }
        self.bump(); // `:`
        self.skip_newlines();
        if !matches!(self.peek_kind(), TokenKind::Indent) {
            let tok = self.peek().clone();
            self.error_at("E001", "expected an indented check body", &tok);
            return;
        }
        self.bump(); // Indent
        loop {
            if self.check_parse_budget() {
                break;
            }
            self.skip_newlines();
            match self.peek_kind() {
                TokenKind::Dedent => {
                    self.bump();
                    break;
                }
                TokenKind::Eof => {
                    self.error_at(
                        "E001",
                        "unclosed check block: expected a dedent before end of file",
                        header,
                    );
                    break;
                }
                TokenKind::Comma => {
                    self.bump();
                    continue;
                }
                TokenKind::Ident => self.parse_schema_check_rule(context.admits_check(), checks),
                _ => {
                    let tok = self.peek().clone();
                    self.error_at("E001", "expected a check name", &tok);
                    self.bump();
                }
            }
        }
    }

    /// Parse one schema type expression into a SchemaField,
    /// SchemaTable, or SchemaArray node (spec §2.10). `name_tok`
    /// positions the entry for diagnostics.
    fn parse_schema_type(&mut self, _name_tok: &Token) -> NodeId {
        let tok = self.peek().clone();
        let TokenKind::Ident = &tok.kind else {
            self.error_at("E020", "expected a schema type", &tok);
            self.bump();
            return self.fallback_schema_field(&tok);
        };
        let type_name = tok.text.clone();
        // Array<T>: element type in angle brackets (nestable).
        if type_name == "Array" {
            self.bump();
            if self.expect(TokenKind::Lt).is_none() {
                self.error_at("E020", "Array needs an element type: Array<T>", &tok);
                return self.fallback_schema_field(&tok);
            }
            let elem_tok = self.peek().clone();
            if self.enter_schema_depth(&tok) {
                return self.fallback_schema_field(&tok);
            }
            let element = self.parse_schema_type(&elem_tok);
            self.exit_schema_depth();
            if self.expect(TokenKind::Gt).is_none() {
                return self.fallback_schema_field(&tok);
            }
            return self.add_spanned(Node::SchemaArray { element }, &tok);
        }
        // Enum("a", "b"): positional strings, at least one.
        if type_name == "Enum" {
            self.bump();
            if self.expect(TokenKind::LParen).is_none() {
                self.error_at("E020", "Enum needs a value list: Enum(\"a\", ...)", &tok);
                return self.fallback_schema_field(&tok);
            }
            let mut values = Vec::new();
            let mut enum_cap_reported = false;
            let mut deprecated: Option<String> = None;
            let mut field = SchemaField {
                typ: ActiveType::Enum(Vec::new()),
                min: None,
                max: None,
                min_len: None,
                max_len: None,
                pattern: None,
                format: None,
                description: None,
                enum_descriptions: None,
                requires: None,
                default: None,
                blob_media_type: None,
                blob_max_size: None,
                removed_in: None,
                deprecated: None,
                one_of: Vec::new(),
                span: Some(span_of(&tok)),
            };
            let proxy = ActiveType::Enum(Vec::new());
            loop {
                self.skip_newlines();
                match self.peek_kind() {
                    TokenKind::RParen | TokenKind::Eof => break,
                    TokenKind::Comma => {
                        self.bump();
                        continue;
                    }
                    TokenKind::String(_) | TokenKind::SingleString => {
                        let v = self.bump();
                        if values.len() >= MAX_ENUM_MEMBERS {
                            if !enum_cap_reported {
                                self.error_at(
                                    "E020",
                                    format!("Enum supports at most {MAX_ENUM_MEMBERS} members"),
                                    &v,
                                );
                                enum_cap_reported = true;
                            }
                            continue;
                        }
                        values.push(Self::render_marked(
                            &v.text,
                            &Self::sentinel_marks(&v.text, &v.kind),
                        ));
                    }
                    TokenKind::Ident if self.peek().text == "deprecated" => {
                        // Trailing `deprecated = true | "msg"` inside
                        // Enum parens (spec/linter.md §3): every leaf
                        // type accepts it, including Enum.
                        self.bump();
                        if self.expect(TokenKind::Assign).is_none() {
                            continue;
                        }
                        deprecated = match self.peek_kind() {
                            TokenKind::True => {
                                self.bump();
                                Some(String::new())
                            }
                            TokenKind::String(_) | TokenKind::SingleString => {
                                let v = self.bump();
                                Some(Self::render_marked(
                                    &v.text,
                                    &Self::sentinel_marks(&v.text, &v.kind),
                                ))
                            }
                            _ => {
                                let bad = self.peek().clone();
                                self.error_at(
                                    "E020",
                                    "deprecated takes `true` or a string message",
                                    &bad,
                                );
                                None
                            }
                        };
                    }
                    _ => {
                        // Named argument inside Enum parens
                        // (`descriptions = [...]`, `deprecated = …` above):
                        // an identifier directly followed by `=`.
                        if matches!(self.peek_kind(), TokenKind::Ident)
                            && matches!(self.peek_kind_at(1), TokenKind::Assign)
                        {
                            let arg_tok = self.bump();
                            let arg = arg_tok.text.clone();
                            self.bump();
                            let value = self.parse_expression();
                            if arg == "default" && self.schema_context.in_contract() {
                                self.error_at(
                                    "E020",
                                    "a contract checks; it does not fill",
                                    &arg_tok,
                                );
                                continue;
                            }
                            if !Self::store_schema_arg(&mut field, &proxy, &arg, value) {
                                self.error_at(
                                    "E020",
                                    format!("unknown argument `{arg}` for Enum"),
                                    &arg_tok,
                                );
                            }
                            continue;
                        }
                        let bad = self.peek().clone();
                        self.error_at("E020", "Enum values must be string literals", &bad);
                        self.bump();
                    }
                }
                self.skip_newlines();
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    self.bump();
                }
            }
            self.expect(TokenKind::RParen);
            if values.is_empty() {
                self.error_at("E020", "Enum needs at least one value", &tok);
            }
            field.typ = ActiveType::Enum(values);
            field.deprecated = deprecated;
            return self.add_spanned(Node::SchemaField { field }, &tok);
        }
        // Table { ... }: nested schema table (closed flag included).
        if type_name == "Table" && matches!(self.peek_kind_at(1), TokenKind::LBrace) {
            self.bump();
            let open = self
                .expect(TokenKind::LBrace)
                .unwrap_or_else(|| tok.clone());
            if self.enter_schema_depth(&tok) {
                return self.fallback_schema_field(&tok);
            }
            let parsed = self.parse_schema_entries(SchemaEnd::Brace, self.nested_schema_context());
            self.exit_schema_depth();
            return self.add_spanned(
                Node::SchemaTable {
                    fields: parsed.fields,
                    closed: parsed.closed,
                    meta: parsed.meta,
                    contracts: parsed.contracts,
                },
                &open,
            );
        }
        // OneOf(...): a schema disjunction (L-P10). Branches are full
        // schema types, so nested tables and per-branch constraints
        // survive; the entry field owns the named arguments.
        if type_name == "OneOf" && matches!(self.peek_kind_at(1), TokenKind::LParen) {
            self.bump(); // OneOf
            let open = self
                .expect(TokenKind::LParen)
                .unwrap_or_else(|| tok.clone());
            if self.enter_schema_depth(&tok) {
                return self.fallback_schema_field(&tok);
            }
            let mut field = SchemaField::bare(ActiveType::OneOf, Some(span_of(&tok)));
            let mut branches: Vec<NodeId> = Vec::new();
            loop {
                self.skip_newlines();
                // A disjunction with thousands of branches is not a
                // schema a human or an agent can act on; bound the work
                // and the node count, refuse the schema, and skip the
                // rest of the list so recovery stays clean.
                if branches.len() >= MAX_ONE_OF_BRANCHES {
                    self.error_at(
                        "E020",
                        format!("OneOf supports at most {MAX_ONE_OF_BRANCHES} branches"),
                        &open,
                    );
                    let mut depth = 1usize;
                    while depth > 0 {
                        match self.peek_kind() {
                            TokenKind::LParen => {
                                self.bump();
                                depth += 1;
                            }
                            TokenKind::RParen => {
                                self.bump();
                                depth -= 1;
                            }
                            TokenKind::Eof => break,
                            _ => {
                                self.bump();
                            }
                        }
                    }
                    self.exit_schema_depth();
                    return self.fallback_schema_field(&tok);
                }
                match self.peek_kind() {
                    TokenKind::RParen | TokenKind::Eof => break,
                    TokenKind::Comma => {
                        self.bump();
                        continue;
                    }
                    TokenKind::Ident if matches!(self.peek_kind_at(1), TokenKind::Assign) => {
                        let arg_tok = self.bump();
                        let arg = arg_tok.text.clone();
                        if self.expect(TokenKind::Assign).is_none() {
                            continue;
                        }
                        if arg == "deprecated" {
                            let value = self.parse_expression();
                            if field.deprecated.is_none() {
                                match self.module.get(value) {
                                    Some(Node::Literal(Value::Bool(true))) => {
                                        field.deprecated = Some(String::new());
                                    }
                                    Some(Node::Literal(Value::String(msg))) => {
                                        field.deprecated = Some(msg.clone());
                                    }
                                    _ => {
                                        self.error_at(
                                            "E020",
                                            "deprecated takes `true` or a string message",
                                            &arg_tok,
                                        );
                                    }
                                }
                            }
                        } else if arg == "removed_in" {
                            let value = self.parse_expression();
                            if field.removed_in.is_none() {
                                match self.module.get(value) {
                                    Some(Node::Literal(Value::String(v)))
                                        if Self::is_schema_version(v) =>
                                    {
                                        field.removed_in = Some(v.clone());
                                    }
                                    _ => {
                                        self.error_at(
                                            "E020",
                                            "removed_in takes a version string (major.minor.patch)",
                                            &arg_tok,
                                        );
                                    }
                                }
                            }
                        } else if matches!(
                            arg.as_str(),
                            "min"
                                | "max"
                                | "min_len"
                                | "max_len"
                                | "pattern"
                                | "format"
                                | "descriptions"
                                | "media_type"
                                | "max_size"
                        ) {
                            // Leaf-only constraints have no branch to
                            // attach to; they belong on a branch.
                            let value = self.parse_expression();
                            let _ = value;
                            self.error_at(
                                "E020",
                                format!(
                                    "argument `{arg}` belongs on a branch of OneOf, not on the disjunction"
                                ),
                                &arg_tok,
                            );
                        } else {
                            let value = self.parse_expression();
                            if arg == "default" && self.schema_context.in_contract() {
                                self.error_at(
                                    "E020",
                                    "a contract checks; it does not fill",
                                    &arg_tok,
                                );
                                continue;
                            }
                            if !Self::store_schema_arg(&mut field, &ActiveType::OneOf, &arg, value)
                            {
                                self.error_at(
                                    "E020",
                                    format!("unknown argument `{arg}` for OneOf"),
                                    &arg_tok,
                                );
                            }
                        }
                        continue;
                    }
                    _ => {
                        let branch_tok = self.peek().clone();
                        let branch = self.parse_schema_type(&branch_tok);
                        // A branch's own default/requires has no entry
                        // to apply to (fills and conditionals are decided
                        // by the field the disjunction belongs to), so
                        // accepting it would silently ignore it.
                        let branch_flags = match self.module.get(branch) {
                            Some(Node::SchemaField { field }) => {
                                (field.default.is_some(), field.requires.is_some())
                            }
                            _ => (false, false),
                        };
                        if branch_flags.0 {
                            self.error_at(
                                "E020",
                                "a OneOf branch cannot declare its own default; put the default on the entry",
                                &branch_tok,
                            );
                        }
                        if branch_flags.1 {
                            self.error_at(
                                "E020",
                                "a OneOf branch cannot declare its own requires; put it on the entry",
                                &branch_tok,
                            );
                        }
                        branches.push(branch);
                    }
                }
                self.skip_newlines();
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    self.bump();
                }
            }
            self.expect(TokenKind::RParen);
            self.exit_schema_depth();
            if self.check_parse_budget() {
                return self.fallback_schema_field(&tok);
            }
            if branches.len() < 2 {
                self.error_at("E020", "OneOf needs at least two branches", &open);
                // Never install a degenerate disjunction: a single branch
                // would silently behave like that type, and zero branches
                // would validate as an always-failing union. The E020 has
                // already refused the schema; recovery uses the neutral
                // fallback field.
                return self.fallback_schema_field(&tok);
            }
            // A nested OneOf is flattened into this branch list; a nested
            // one that carries its own default is E020 (the default
            // belongs to the entry).
            let mut flattened: Vec<NodeId> = Vec::new();
            for branch in branches {
                let nested = match self.module.get(branch) {
                    Some(Node::SchemaField { field }) if !field.one_of.is_empty() => {
                        Some((field.default.is_some(), field.one_of.clone()))
                    }
                    _ => None,
                };
                match nested {
                    Some((has_default, inner)) => {
                        if has_default {
                            self.error_at(
                                "E020",
                                "a nested OneOf cannot carry its own default; put the default on the outer OneOf",
                                &tok,
                            );
                        }
                        flattened.extend(inner);
                    }
                    None => flattened.push(branch),
                }
            }
            // Flattening can exceed the pre-flatten bound
            // (`OneOf(OneOf(32), OneOf(32))`); the installed branch list
            // is what validation trials, so bound it again.
            if flattened.len() > MAX_ONE_OF_BRANCHES {
                self.error_at(
                    "E020",
                    format!("OneOf supports at most {MAX_ONE_OF_BRANCHES} branches"),
                    &open,
                );
                return self.fallback_schema_field(&tok);
            }
            // Identical branches are one branch: duplicating a schema
            // must not turn a coercible value into "ambiguous" at
            // validation. The structural key includes table fields and
            // constraint arguments, so only genuinely identical branches
            // collapse.
            let mut deduped: Vec<NodeId> = Vec::new();
            let mut seen: Vec<String> = Vec::new();
            for branch in flattened {
                match crate::ir::schema_node_key(&self.module, branch) {
                    Ok(key) => {
                        if seen.iter().any(|seen| seen == &key) {
                            continue;
                        }
                        seen.push(key);
                        deduped.push(branch);
                    }
                    Err(message) => {
                        // A failed key never dedupes: keep the branch and
                        // record exactly one E020 for this dedupe.
                        self.error_at("E020", message.to_string(), &open);
                        deduped.push(branch);
                    }
                }
            }
            field.one_of = deduped;
            return self.add_spanned(Node::SchemaField { field }, &tok);
        }
        // Bare or call-form type.
        let Some(typ) = ActiveType::bare(&type_name) else {
            self.error_at("E020", format!("unknown schema type `{type_name}`"), &tok);
            self.bump();
            return self.fallback_schema_field(&tok);
        };
        self.bump();
        if !matches!(self.peek_kind(), TokenKind::LParen) {
            let field = SchemaField::bare(typ, Some(span_of(&tok)));
            return self.add_spanned(Node::SchemaField { field }, &tok);
        }
        // `Table` takes no call arguments (spec §2.10): nested schemas
        // use `Table { … }`, handled above. Anything parenthesized here
        // is E020; the balanced list is skipped so recovery stays clean.
        if matches!(typ, ActiveType::Table { .. }) {
            self.error_at(
                "E020",
                "Table takes no call arguments; write Table { ... } for a nested schema",
                &tok,
            );
            self.bump(); // consume `(`
            let mut paren_depth = 1usize;
            while paren_depth > 0 {
                match self.peek_kind() {
                    TokenKind::LParen => {
                        self.bump();
                        paren_depth += 1;
                    }
                    TokenKind::RParen => {
                        self.bump();
                        paren_depth -= 1;
                    }
                    TokenKind::Eof => break,
                    _ => {
                        self.bump();
                    }
                }
            }
            return self.fallback_schema_field(&tok);
        }
        self.bump(); // consume `(`
        let mut field = SchemaField::bare(typ.clone(), Some(span_of(&tok)));
        loop {
            self.skip_newlines();
            match self.peek_kind() {
                TokenKind::RParen | TokenKind::Eof => break,
                TokenKind::Comma => {
                    self.bump();
                    continue;
                }
                TokenKind::Ident => {
                    let arg_tok = self.bump();
                    let arg = arg_tok.text.clone();
                    if self.expect(TokenKind::Assign).is_none() {
                        continue;
                    }
                    // `deprecated` is static text on every leaf type
                    // (spec/linter.md §3, C-042): `true` or a string
                    // literal migration message — never an expression.
                    if arg == "deprecated" {
                        let value = self.parse_expression();
                        // First wins, like every other argument.
                        if field.deprecated.is_none() {
                            match self.module.get(value) {
                                Some(Node::Literal(Value::Bool(true))) => {
                                    field.deprecated = Some(String::new());
                                }
                                Some(Node::Literal(Value::String(msg))) => {
                                    field.deprecated = Some(msg.clone());
                                }
                                _ => {
                                    self.error_at(
                                        "E020",
                                        "deprecated takes `true` or a string message",
                                        &arg_tok,
                                    );
                                }
                            }
                        }
                        continue;
                    }
                    let value = self.parse_expression();
                    if arg == "default" && self.schema_context.in_contract() {
                        self.error_at("E020", "a contract checks; it does not fill", &arg_tok);
                        continue;
                    }
                    // `removed_in` is static text on every leaf type
                    // (PROPOSAL §2.4): a `major.minor.patch` version
                    // string — never an expression.
                    if arg == "removed_in" {
                        if field.removed_in.is_none() {
                            match self.module.get(value) {
                                Some(Node::Literal(Value::String(v)))
                                    if Self::is_schema_version(v) =>
                                {
                                    field.removed_in = Some(v.clone());
                                }
                                _ => {
                                    self.error_at(
                                        "E020",
                                        "removed_in takes a version string (major.minor.patch)",
                                        &arg_tok,
                                    );
                                }
                            }
                        }
                        continue;
                    }
                    if !Self::store_schema_arg(&mut field, &typ, &arg, value) {
                        self.error_at(
                            "E020",
                            format!("unknown argument `{arg}` for {}", typ.name()),
                            &arg_tok,
                        );
                    }
                }
                _ => {
                    let bad = self.peek().clone();
                    self.error_at("E020", "expected a named argument (`name = value`)", &bad);
                    self.bump();
                }
            }
            self.skip_newlines();
            if matches!(self.peek_kind(), TokenKind::Comma) {
                self.bump();
            }
        }
        self.expect(TokenKind::RParen);
        self.add_spanned(Node::SchemaField { field }, &tok)
    }

    /// Placeholder field used for error recovery (E020 already recorded).
    fn fallback_schema_field(&mut self, tok: &Token) -> NodeId {
        let field = SchemaField::bare(ActiveType::Any, Some(span_of(tok)));
        self.add_spanned(Node::SchemaField { field }, tok)
    }

    /// Store one named constraint argument if the type allows it.
    /// Returns false for unknown arguments (E020 by the caller).
    /// A repeated argument keeps the first value.
    fn store_schema_arg(
        field: &mut SchemaField,
        typ: &ActiveType,
        arg: &str,
        value: NodeId,
    ) -> bool {
        use ActiveType::*;
        let slot = match (typ, arg) {
            (Int | Float | Duration | Bytes | Instant, "min") => &mut field.min,
            (Int | Float | Duration | Bytes | Instant, "max") => &mut field.max,
            (String, "min_len") => &mut field.min_len,
            (String, "max_len") => &mut field.max_len,
            (String, "pattern") => &mut field.pattern,
            (String, "format") => &mut field.format,
            (Blob, "media_type") => &mut field.blob_media_type,
            (Blob, "max_size") => &mut field.blob_max_size,
            (_, "description") => &mut field.description,
            (Enum(_), "descriptions") => &mut field.enum_descriptions,
            (_, "requires") => &mut field.requires,
            (_, "default") => &mut field.default,
            _ => return false,
        };
        if slot.is_none() {
            *slot = Some(value);
        }
        true
    }
    /// Sentinel-mark helpers (spec/grammar.md §1.4 string fidelity).
    ///
    /// The lexer pushes SENTINEL_POS for characters decoded from a `\$` escape
    /// and real positions otherwise. A genuine U+E000 in source keeps its real
    /// position, so the parser can tell `\$` (marked) from user data (unmarked):
    /// marked sentinels render as `$`, every other char — including a literal
    /// U+E000 — is kept verbatim. Kinds without a position vector can never
    /// carry a sentinel.
    /// Per-character marks parallel to `text.chars()`: true where the char is a
    /// `\$`-sentinel.
    fn sentinel_marks(text: &str, kind: &TokenKind) -> Vec<bool> {
        let pos = match kind {
            TokenKind::String(p) | TokenKind::MlString(p) => p,
            _ => return vec![false; text.chars().count()],
        };
        text.chars()
            .enumerate()
            .map(|(i, c)| c == ESCAPED_DOLLAR && pos.get(i) == Some(&SENTINEL_POS))
            .collect()
    }

    /// Render string text: marked sentinels become `$`; everything else stays.
    fn render_marked(text: &str, marks: &[bool]) -> String {
        let mut out = String::with_capacity(text.len());
        for (i, c) in text.chars().enumerate() {
            if c == ESCAPED_DOLLAR && marks.get(i) == Some(&true) {
                out.push('$');
            } else {
                out.push(c);
            }
        }
        out
    }

    /// Render one already-split char.
    fn render_char(c: char, marked: bool) -> char {
        if c == ESCAPED_DOLLAR && marked {
            '$'
        } else {
            c
        }
    }

    /// True if the text holds at least one `\$`-sentinel.
    fn has_marked(text: &str, marks: &[bool]) -> bool {
        text.chars()
            .enumerate()
            .any(|(i, c)| c == ESCAPED_DOLLAR && marks.get(i) == Some(&true))
    }

    fn parse_string_literal(
        &mut self,
        raw: &str,
        tok: &Token,
        linemap: Option<&[MlLineMap]>,
        marks: &[bool],
    ) -> NodeId {
        // The lexer marks `\$` with a sentinel; convert only marked chars so
        // a literal U+E000 in user data survives verbatim.
        if !raw.contains("${") && !Self::has_marked(raw, marks) {
            return self.add_spanned(Node::Literal(Value::String(raw.to_string())), tok);
        }

        let chars: Vec<char> = raw.chars().collect();
        let marked = |i: usize| -> bool { marks.get(i) == Some(&true) };
        let mut parts: Vec<InterpPart> = Vec::new();
        let mut literal = String::new();
        let mut i = 0usize;

        while i < chars.len() {
            // An escaped dollar is literal text, never interpolation — and
            // because the lexer marked it, a real `\` before `${` stays a
            // backslash (parity is preserved).
            if chars[i] == ESCAPED_DOLLAR && marked(i) {
                literal.push('$');
                i += 1;
                continue;
            }
            if chars[i] == '$' && i + 1 < chars.len() && chars[i + 1] == '{' {
                match self.find_interpolation_end(&chars, i + 2) {
                    Some(end) => {
                        if !literal.is_empty() {
                            parts.push(InterpPart::Literal(std::mem::take(&mut literal)));
                        }
                        let inner: String = chars[i + 2..end].iter().collect();
                        // Offset of the expression's first character inside
                        // the token, for precise diagnostic spans.
                        let offset = i + 2;
                        let id = self.parse_embedded_expression(&inner, tok, raw, offset, linemap);
                        parts.push(InterpPart::Expr(id));
                        i = end + 1;
                        continue;
                    }
                    None => {
                        // Unterminated interpolation: diagnose and treat the
                        // remainder as literal text (sentinels still render).
                        let span = self.interp_span(tok, raw, i, linemap);
                        self.error_at(
                            "E012",
                            "unterminated interpolation: `${` has no matching `}`",
                            &span,
                        );
                        for (k, c) in chars[i..].iter().enumerate() {
                            literal.push(Self::render_char(*c, marked(i + k)));
                        }
                        break;
                    }
                }
            }
            literal.push(Self::render_char(chars[i], marked(i)));
            i += 1;
        }
        if !literal.is_empty() {
            parts.push(InterpPart::Literal(literal));
        }

        self.add_spanned(Node::Interpolate { parts }, tok)
    }

    /// Find the `}` matching a `${` that starts at `start`, skipping string
    /// literals, nested interpolations, and plain brace nesting (an inline
    /// table inside `${ … }` is an expression with its own braces).
    fn find_interpolation_end(&self, chars: &[char], start: usize) -> Option<usize> {
        let mut i = start;
        let mut depth = 0usize;
        let mut in_string: Option<char> = None;
        let mut escaped = false;
        while i < chars.len() {
            let c = chars[i];
            if let Some(quote) = in_string {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == quote {
                    in_string = None;
                }
                i += 1;
                continue;
            }
            match c {
                '"' | '\'' => in_string = Some(c),
                '$' if i + 1 < chars.len() && chars[i + 1] == '{' => {
                    depth += 1;
                    i += 2;
                    continue;
                }
                '{' => depth += 1,
                '}' => {
                    if depth == 0 {
                        return Some(i);
                    }
                    depth -= 1;
                }
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// A span pointing inside the string token at character offset `offset`
    /// (offset 0 is the first character after the opening quote; the lexer's
    /// token text is the decoded content, so offsets are approximate when the
    /// source contained escapes). With a line map (multi-line strings),
    /// `stripped` locates the offset's stripped line and the map converts
    /// it to the true source position.
    fn interp_span(
        &self,
        tok: &Token,
        stripped: &str,
        offset: usize,
        linemap: Option<&[MlLineMap]>,
    ) -> Token {
        let mut t = tok.clone();
        match linemap {
            Some(map) => {
                // Walk the stripped text to the offset's stripped line and
                // column, then map through the per-character source columns.
                let mut line = 0usize;
                let mut col = 0usize;
                for c in stripped.chars().take(offset) {
                    if c == '\n' {
                        line += 1;
                        col = 0;
                    } else {
                        col += 1;
                    }
                }
                match map
                    .get(line)
                    .and_then(|m| m.src_cols.get(col).map(|&c| (m.src_line, c)))
                {
                    Some((src_line, src_col)) => {
                        t.line = src_line;
                        t.col = src_col;
                        t.end_line = src_line;
                        t.end_col = src_col + 1;
                    }
                    None => {
                        t.col = tok.col + 1 + offset as u32;
                        t.end_col = t.col + 1;
                    }
                }
            }
            None => {
                t.col = tok.col + 1 + offset as u32;
                t.end_col = t.col + 1;
            }
        }
        t
    }

    /// Parse the contents of `${ … }` as a full expression, splicing the
    /// resulting nodes into this module's arena. Supports nested
    /// interpolation, env defaults, arithmetic, and every other expression
    /// form; sub-expression diagnostics have their spans rebased onto the
    /// enclosing string's position (`stripped` is the scanned string and
    /// `offset` the expression's first character within it; `linemap`
    /// maps stripped lines to source positions for multi-line strings).
    fn parse_embedded_expression(
        &mut self,
        text: &str,
        tok: &Token,
        stripped: &str,
        offset: usize,
        linemap: Option<&[MlLineMap]>,
    ) -> NodeId {
        // Embedded expressions are not laid out: trim the padding so the
        // sub-lexer never measures indentation inside `${ … }`. Count
        // trimmed characters (not bytes) — `offset` is a char count used
        // by span rebasing.
        let leading_ws = text.chars().count() - text.trim_start().chars().count();
        let text = text.trim();
        let offset = offset + leading_ws;
        if text.is_empty() {
            let span = self.interp_span(tok, stripped, offset, linemap);
            self.error_at(
                "E013",
                "empty interpolation: `${}` has no expression",
                &span,
            );
            return self.add_spanned(Node::Literal(Value::Null), tok);
        }
        let mut lexer = Lexer::new(text);
        let lexed = lexer.tokenize();

        // Anchor of this expression within the stripped string: the
        // stripped line/column where the expression's first character
        // sits. Sub-lexer spans are expression-local; adding the anchor
        // lands them in the stripped frame, and the line map converts
        // stripped coordinates to source positions exactly once — for
        // direct spans and (recursively) for nested spans alike, because
        // nested calls first land their spans in *their* parent
        // expression's frame, which this same step then lifts.
        let (anchor_line, anchor_col) = if linemap.is_some() {
            let mut al = 0u32;
            let mut ac = 0u32;
            for c in stripped.chars().take(offset) {
                if c == '\n' {
                    al += 1;
                    ac = 0;
                } else {
                    ac += 1;
                }
            }
            (al, ac)
        } else {
            (0, 0)
        };

        // Move the arena into a sub-parser so embedded nodes land in the
        // same module.
        let module = std::mem::replace(&mut self.module, Module::new(""));
        // Length of the inherited scope: only identifiers created *by this
        // expression* are transferred back, so repeated interpolations cannot
        // duplicate the enclosing scope.
        // Hand the scope state to the sub-parser by move, not by clone:
        // cloning the ident and parent-scope stacks per interpolation makes
        // a document with N interpolations cost O(N^2) string copies
        // (measured: 200 us per line at 2,000 lines, unoptimized). The
        // sub-parse only appends to the innermost scope, so the state is
        // reconstructed below from the inherited shape plus this
        // expression's own identifiers.
        let inherited_depth = self.ident_scopes.len();
        let inherited_len = self.ident_scopes.last().map_or(0, |s| s.len());
        let inherited_parents = self.parent_field_scopes.len();
        let inherited_path = self.current_path.len();
        let mut sub = Parser {
            tokens: lexed.tokens,
            pos: 0,
            module,
            source: text.to_string(),
            line_starts: text
                .char_indices()
                .filter(|(_, ch)| *ch == '\n')
                .map(|(index, _)| index + 1)
                .fold(vec![0usize], |mut starts, offset| {
                    starts.push(offset);
                    starts
                }),
            errors: Vec::new(),
            secret_literals: crate::secret::SecretRedactor::new(),
            ident_scopes: std::mem::take(&mut self.ident_scopes),
            binder_occurrences: std::mem::take(&mut self.binder_occurrences),
            match_scrutinee_nodes: std::mem::take(&mut self.match_scrutinee_nodes),
            ref_spellings: std::mem::take(&mut self.ref_spellings),
            parent_field_scopes: std::mem::take(&mut self.parent_field_scopes),
            depth: self.depth,
            diag_truncated: false,
            errors_truncated: false,
            healing_truncated: false,
            options: self.options.clone(),
            block_depth: 0,
            value_table_depth: self.value_table_depth,
            schema_depth: self.schema_depth,
            schema_context: self.schema_context,
            comments: Vec::new(),
            comment_files: Vec::new(),
            statements: Vec::new(),
            blocks: Vec::new(),
            current_path: std::mem::take(&mut self.current_path),
            brace_tables: 0,
            indent_tables: 0,
            current_file: self.current_file.clone(),
            current_lexical_file: self.current_lexical_file.clone(),
            include_intern: self.include_intern.clone(),
            include_stack: Vec::new(),
            includes_resolved: self.includes_resolved,
            included_bytes: self.included_bytes,
            wall_anchor: self.wall_anchor,
            wall_base_ms: self.wall_base_ms,
            wall_bytes: self.wall_bytes,
            wall_budget_ms: self.wall_budget_ms,
            ticks: 0,
            budget_violation: self.budget_violation.take(),
            in_include: self.in_include,
            in_profile: self.in_profile,
            array_depth: self.array_depth,
            binding_spliced: std::mem::take(&mut self.binding_spliced),
            pending_profiles: Vec::new(),
            trust: self.trust.clone(),
            merge_scopes: Vec::new(),
        };
        // Arena ids below this base predate the embedded expression (the
        // sub-parser shares the outer arena); only spans at or above it
        // may be rebased.
        let node_base = sub.module.arena.len() as u32;
        let id = sub.parse_expression();
        // Anything left over that is not a newline is unconsumed input.
        while matches!(sub.peek_kind(), TokenKind::Newline) {
            sub.bump();
        }
        if !matches!(sub.peek_kind(), TokenKind::Eof) {
            let leftover = sub.peek().clone();
            sub.error_at(
                "E002",
                format!(
                    "unexpected {:?} after the interpolated expression",
                    leftover.kind
                ),
                &leftover,
            );
        }

        let new_idents: Vec<(String, NodeId)> = sub
            .ident_scopes
            .last()
            .map(|s| s[inherited_len.min(s.len())..].to_vec())
            .unwrap_or_default();
        let mut sub_errors = std::mem::take(&mut sub.errors);
        let mut sub_repairs = std::mem::take(&mut sub.module.healing);
        let sub_errors_truncated = sub.errors_truncated;
        let sub_healing_truncated = sub.healing_truncated;
        let sub_lex_truncated = lexed.errors_truncated;
        let mut sub_lex_errors = lexed.errors;
        let mut sub_lex_repairs = lexed.repairs;
        // Embedded nodes carry sub-parser-relative spans in node_spans;
        // rebase only the spans created by this embedded expression
        // (arena ids at or above node_base) so evaluation-time errors
        // point correctly without touching outer nodes.
        // Must run before the module swap below. With a line map the
        // tokens were pre-shifted into the stripped frame, so the map
        // lookup suffices; without one, the same tok+offset shift as
        // diagnostics applies (this also lands nested spans in the
        // stripped frame for the outer map pass).
        // Lift an expression-local span into source coordinates. With a
        // line map, the anchor lands the span in the stripped frame and
        // the map converts stripped coordinates to source positions;
        // nested spans compose because each level's map targets its own
        // parent frame. Without a map, the tok+offset shift lands it in
        // source coordinates directly.
        let lift = |line_1: u32, col_1: u32| -> Option<(u32, u32)> {
            match linemap {
                Some(map) => {
                    let sl = anchor_line as usize + (line_1 as usize).saturating_sub(1);
                    let sc = if line_1 <= 1 {
                        anchor_col as usize + (col_1 as usize).saturating_sub(1)
                    } else {
                        (col_1 as usize).saturating_sub(1)
                    };
                    let m = map.get(sl)?;
                    let col = m.src_cols.get(sc).copied()?;
                    Some((m.src_line, col))
                }
                None => {
                    let line = tok.line + line_1.saturating_sub(1);
                    let col = if line_1 <= 1 {
                        tok.col + offset as u32 + col_1.saturating_sub(1)
                    } else {
                        col_1
                    };
                    Some((line, col))
                }
            }
        };
        // Rebase exactly the nodes this expression created (ids at or above
        // `node_base`), addressed by id: scanning the whole span map per
        // interpolation makes a document with N interpolations cost
        // O(N^2) map iterations.
        for id in node_base..sub.module.arena.len() as u32 {
            let Some(span) = sub.module.node_spans.get_mut(&NodeId(id)) else {
                continue;
            };
            if let Some((line, col)) = lift(span.line, span.column) {
                span.line = line;
                span.column = col;
            }
            if let Some((line, col)) = lift(span.end_line, span.end_column) {
                span.end_line = line;
                span.end_column = col;
            }
        }
        self.module = std::mem::replace(&mut sub.module, Module::new(""));
        // A budget trip inside the interpolated expression (shared arena,
        // shared deadline) halts the enclosing document too.
        if let Some(message) = sub.budget_violation.take() {
            self.budget_violation = Some(message);
        }

        // Reconstruct the inherited scope shape: surplus scopes or entries
        // a recovery path may have left behind are dropped, then this
        // expression's own identifiers are merged exactly as the previous
        // clone-and-extend did.
        let mut idents = std::mem::take(&mut sub.ident_scopes);
        idents.truncate(inherited_depth);
        if let Some(scope) = idents.last_mut() {
            scope.truncate(inherited_len.min(scope.len()));
            scope.extend(new_idents);
        }
        self.ident_scopes = idents;
        self.binder_occurrences
            .extend(std::mem::take(&mut sub.binder_occurrences));
        self.match_scrutinee_nodes
            .extend(std::mem::take(&mut sub.match_scrutinee_nodes));
        self.ref_spellings
            .extend(std::mem::take(&mut sub.ref_spellings));
        let mut parents = std::mem::take(&mut sub.parent_field_scopes);
        parents.truncate(inherited_parents);
        self.parent_field_scopes = parents;
        let mut path = std::mem::take(&mut sub.current_path);
        path.truncate(inherited_path);
        self.current_path = path;
        self.binding_spliced = std::mem::take(&mut sub.binding_spliced);
        // Rebase embedded diagnostics onto the string's source position
        // through the same lift: expression-local → stripped → source.
        let rebase = |d: &mut Diagnostic| {
            if let Some(s) = &mut d.span {
                if let Some((line, col)) = lift(s.line, s.column) {
                    s.line = line;
                    s.column = col;
                }
                if let Some((line, col)) = lift(s.end_line, s.end_column) {
                    s.end_line = line;
                    s.end_column = col;
                }
            }
        };
        for d in sub_lex_errors
            .iter_mut()
            .chain(sub_lex_repairs.iter_mut())
            .chain(sub_errors.iter_mut())
            .chain(sub_repairs.iter_mut())
        {
            rebase(d);
        }
        // Sub-lexer diagnostics belong to the same file as the enclosing
        // string (current_file already tracks include nesting).
        let sub_file = self.current_file_name();
        for d in sub_lex_errors.iter_mut().chain(sub_lex_repairs.iter_mut()) {
            if d.file.is_none() {
                d.file = sub_file.clone();
            }
        }
        self.extend_diags(sub_lex_errors);
        self.extend_diags(sub_errors);
        self.extend_heal(sub_lex_repairs);
        self.extend_heal(sub_repairs);
        if sub_lex_truncated || sub_errors_truncated {
            self.errors_truncated = true;
            self.diag_truncated = true;
        }
        if sub_healing_truncated {
            self.healing_truncated = true;
            self.diag_truncated = true;
        }
        id
    }

    /// Whether the cursor sits on an identifier that directly abuts a
    /// number literal (`1e308` -> Integer 1 then Ident e308, no space and
    /// no comma). That shape is a malformed literal, never a missing
    /// comma, so H003 must not heal it (LANG-L-001).
    fn number_ident_abutment(&self) -> Option<Token> {
        let prev = self.pos.checked_sub(1).and_then(|p| self.tokens.get(p))?;
        let here = self.peek();
        let numeric = matches!(prev.kind, TokenKind::Integer | TokenKind::Float);
        let ident = matches!(here.kind, TokenKind::Ident);
        if numeric && ident && here.col == prev.end_col {
            Some(here.clone())
        } else {
            None
        }
    }

    fn parse_array(&mut self) -> NodeId {
        let open = self.peek().clone();
        self.bump(); // [
                     // Schema blocks are banned inside array elements (spec §2.10):
                     // the counter covers inline tables at any depth within.
        self.array_depth += 1;
        let mut elements = Vec::new();
        loop {
            // Parse budget (LANG-C-003): a single huge array literal is
            // one statement, so the statement loop alone cannot bound it.
            if self.check_parse_budget() {
                break;
            }
            self.skip_newlines();
            // RBrace is a mismatched closer: stop so the closing-delimiter
            // healer (H004) can see it instead of parse_primary eating it.
            if matches!(
                self.peek_kind(),
                TokenKind::RBracket | TokenKind::RBrace | TokenKind::Eof
            ) {
                break;
            }
            if matches!(self.peek_kind(), TokenKind::Comma) {
                // Stray or repeated comma: heal as a removal.
                let comma = self.bump();
                if !self.heal(
                    "H002",
                    "removed stray comma".into(),
                    &comma,
                    Repair {
                        original: ",".into(),
                        suggested: String::new(),
                        kind: RepairKind::RemoveTrailingComma,
                        safe: true,
                        side_effects: Vec::new(),
                        goal: None,
                        steps: Vec::new(),
                    },
                    thresholds::AUTO_APPLY + 0.03,
                ) {
                    self.error("E002", "unexpected comma");
                }
                continue;
            }
            elements.push(self.parse_expression());
            self.skip_newlines();
            // L-P12: a comprehension clause (spec/grammar.md §2.6). `for`
            // and `in` are contextual identifiers, not keywords: a clause
            // begins only here, after a complete element expression and
            // before any comma. `[for]` and `{ for = 1 }` are untouched
            // because the element expression is already consumed.
            if self.peek_ident_text_is("for") {
                if elements.len() == 1 {
                    let element = elements.pop().expect("just pushed one element");
                    let comprehension = self.parse_comprehension_clause(element);
                    self.skip_newlines();
                    if !matches!(
                        self.peek_kind(),
                        TokenKind::RBracket | TokenKind::RBrace | TokenKind::Eof
                    ) {
                        let tok = self.peek().clone();
                        self.error_at(
                            "E002",
                            format!(
                                "expected `]` to close the comprehension, found {:?}",
                                tok.kind
                            ),
                            &tok,
                        );
                    }
                    elements.push(comprehension);
                    break;
                }
                // The comma already committed this construct to a plain
                // array, so the clause is a shape error here (design §7).
                // Consume it anyway so the array recovers at its `]`.
                let tok = self.peek().clone();
                self.error_at(
                    "E002",
                    "a comprehension clause cannot follow a comma: \
                     `[ E for x in S ]` takes exactly one element expression",
                    &tok,
                );
                self.parse_for_clause();
                self.skip_newlines();
                continue;
            }
            // L-P12: `[ E in S ]` is a comprehension that lost its `for`.
            // `in` is a contextual identifier, so without this branch the
            // parser reads it as an element and reports two missing commas
            // (H003) plus two unresolved identifiers on a tree that never
            // existed. The clause is the shape error (spec/grammar.md §2.6),
            // so name it: one E002 at the `in`, one element slot, no
            // follow-on warning.
            if elements.len() == 1 && self.peek_ident_text_is("in") {
                let tok = self.peek().clone();
                self.error_at(
                    "E002",
                    "expected `for` in the comprehension clause: `[ E for x in S ]`",
                    &tok,
                );
                self.bump(); // `in`
                self.skip_newlines();
                // Consume the source so the array recovers at its `]` and a
                // shape error inside the source still surfaces. Both the
                // element and the source are discarded, so neither leaves a
                // live node behind: the element becomes the array's one inert
                // slot and the source is inert at its own id.
                let source = self.parse_expression();
                self.skip_newlines();
                self.neutralise_subtree(source);
                if let Some(element) = elements.pop() {
                    self.neutralise_subtree(element);
                    elements.push(element);
                }
                continue;
            }
            if matches!(self.peek_kind(), TokenKind::Comma) {
                let comma = self.bump();
                self.skip_newlines();
                if matches!(
                    self.peek_kind(),
                    TokenKind::RBracket | TokenKind::RBrace | TokenKind::Eof
                ) {
                    self.heal(
                        "H002",
                        "removed trailing comma before closing bracket".into(),
                        &comma,
                        Repair {
                            original: ",".into(),
                            suggested: String::new(),
                            kind: RepairKind::RemoveTrailingComma,
                            safe: true,
                            side_effects: Vec::new(),
                            goal: None,
                            steps: Vec::new(),
                        },
                        thresholds::AUTO_APPLY + 0.03,
                    );
                }
            } else if !matches!(
                self.peek_kind(),
                TokenKind::RBracket | TokenKind::RBrace | TokenKind::Eof
            ) {
                // A number glued to an identifier is a malformed literal
                // (`[1e308]`), not a missing comma. Healing it would bake a
                // phantom identifier into the source (LANG-L-001).
                if let Some(tok) = self.number_ident_abutment() {
                    self.error_at(
                        "E002",
                        format!(
                            "unknown unit suffix `{}` — unit suffixes are case-sensitive and \
                             attach directly to the number (no space)",
                            tok.text
                        ),
                        &tok,
                    );
                    self.bump();
                    continue;
                }
                // Missing comma between elements.
                let tok = self.peek().clone();
                if !self.heal(
                    "H003",
                    "inserted missing comma between array elements".into(),
                    &tok,
                    Repair {
                        original: String::new(),
                        suggested: ",".into(),
                        kind: RepairKind::Other("insert_comma".into()),
                        safe: false,
                        side_effects: Vec::new(),
                        goal: None,
                        steps: Vec::new(),
                    },
                    thresholds::HIGH + 0.05, // 0.90 — auto-apply with warning
                ) {
                    self.error(
                        "E001",
                        format!("expected `,` between array elements, found {:?}", tok.kind),
                    );
                }
            }
        }
        self.expect_closing_healing(TokenKind::RBracket, "H004");
        self.array_depth = self.array_depth.saturating_sub(1);
        self.add_spanned(Node::Array { elements }, &open)
    }

    /// L-P12: `[ E for x in S ]` (spec/grammar.md §2.6). `element` is the
    /// already-parsed element expression; this consumes the `for` clause
    /// and builds the comprehension node. The node's span is the `for`
    /// token, so a structural complaint about the comprehension points at
    /// the clause and names the construct, never at the expansion it
    /// becomes (design §7).
    fn parse_comprehension_clause(&mut self, element: NodeId) -> NodeId {
        let clause = self.peek().clone();
        let (binder, source) = self.parse_for_clause();
        self.shadow_binder_occurrences(element, &binder);
        self.add_spanned(
            Node::Comprehension {
                element,
                binder,
                source,
            },
            &clause,
        )
    }

    /// Mark every free occurrence of the binder `binder` in the element
    /// expression as binder-owned, so the desugar pass substitutes the
    /// current item for it.
    ///
    /// The element is parsed before the binder is known (it precedes the
    /// `for` clause), so the shadowing is applied once the clause is
    /// complete. The binder is the innermost binding over the element: it
    /// shadows every `let` and every sibling key of the same name, at any
    /// depth inside the element.
    ///
    /// A `let` of the same name leaves an `Ident` for the pass to find. An
    /// inline table is different: it resolves a read of its own sibling keys
    /// as it parses, before the clause is seen, so a read of a same-named
    /// sibling key is already a `Ref` to that key's value. Such a read is an
    /// occurrence of the binder too, so it is turned back into a free
    /// `Ident` and its now-stale dependency edge is dropped.
    fn shadow_binder_occurrences(&mut self, element: NodeId, binder: &str) {
        enum Shadow {
            /// Mark the node as a binder occurrence; it keeps its text.
            Mark,
            /// Rewrite a resolved `Ref` back to this free `Ident` text and
            /// drop the now-stale dependency edge.
            Rewrite(String),
        }
        if binder.is_empty() {
            return;
        }
        let mut seen = std::collections::HashSet::new();
        let mut stack = vec![element];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            // Decide from an immutable borrow, then act: a rewrite mutates
            // the node and its edge.
            let action = match self.module.get(id) {
                Some(Node::Ident(name)) if name == binder => Some(Shadow::Mark),
                // `x.a`: the binder heads a dotted name. R1 has no field
                // access on the item (L-P12 design §3.4), so the name stays
                // unresolved; shielding it also stops an outer scope from
                // reading the shadowed name it merely starts with.
                Some(Node::Ident(name)) if Self::dotted_binder_head(name, binder) => {
                    Some(Shadow::Mark)
                }
                // A bare read of a shadowed sibling/outer key is an
                // occurrence of the binder; a dotted `a.x` that merely ends
                // in the binder's name is an ordinary member read and keeps
                // its target and edge.
                Some(Node::Ref(_)) => match self.ref_spellings.get(&id).map(String::as_str) {
                    Some(name) if name == binder => Some(Shadow::Rewrite(binder.to_string())),
                    Some(name) if Self::dotted_binder_head(name, binder) => {
                        Some(Shadow::Rewrite(name.to_string()))
                    }
                    _ => None,
                },
                _ => None,
            };
            match action {
                Some(Shadow::Mark) => {
                    self.binder_occurrences.insert(id);
                }
                Some(Shadow::Rewrite(text)) => {
                    if let Some(Node::Ref(target)) = self.module.get(id) {
                        self.module.remove_edge(*target, id);
                    }
                    if let Some(slot) = self.module.get_mut(id) {
                        *slot = Node::Ident(text);
                    }
                    self.binder_occurrences.insert(id);
                }
                None => {
                    // Value children only, never a `Ref` target: a reference
                    // that left the element reads a shared `let` or an outer
                    // key, which the binder does not shadow.
                    let children = match self.module.get(id) {
                        Some(Node::Ident(_)) | Some(Node::Ref(_)) => Vec::new(),
                        // L-P23: Match is transparent for owner search.
                        // The scrutinee is root-anchored and never
                        // binder-bound; arms inherit the binder stack at
                        // the Match's position.
                        Some(Node::Match { arms, .. }) => arms.iter().map(|arm| arm.body).collect(),
                        Some(node) => crate::secret::node_children(node),
                        None => Vec::new(),
                    };
                    stack.extend(children);
                }
            }
        }
    }

    /// True when `name` is `binder` followed by a dot: the binder heads a
    /// dotted name (`x.a`). A field of the current item is out of scope for
    /// R1 (L-P12 design §3.4).
    fn dotted_binder_head(name: &str, binder: &str) -> bool {
        name.strip_prefix(binder)
            .is_some_and(|rest| rest.starts_with('.'))
    }

    /// L-P12: make a discarded expression subtree inert.
    ///
    /// Mirror of `shadow_binder_occurrences`'s walk: value children only,
    /// never a `Ref` target, because a resolved reference points at a shared
    /// `let` or sibling key the rest of the document still uses. Every
    /// visited node becomes `null`, so a malformed clause that never became a
    /// comprehension leaves no live node behind.
    fn neutralise_subtree(&mut self, root: NodeId) {
        let mut stack = vec![root];
        let mut seen = std::collections::HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            let children = match self.module.get(id) {
                Some(Node::Ref(_)) => Vec::new(),
                Some(Node::Match { arms, .. }) => arms.iter().map(|arm| arm.body).collect(),
                Some(node) => crate::secret::node_children(node),
                None => Vec::new(),
            };
            if let Some(slot) = self.module.get_mut(id) {
                *slot = Node::Literal(Value::Null);
            }
            stack.extend(children);
        }
    }

    /// Consume `for <ident> in <source>` and return `(binder, source)`.
    /// Shape errors reuse the generic syntax code E002 and still return,
    /// so recovery has one path and the caller's `]` check stands.
    fn parse_for_clause(&mut self) -> (String, NodeId) {
        // Consume `for`.
        self.bump();
        // The clause may span lines (L-P12 design §3.1) the same way an
        // array body may: the binder may open the next line after `for`.
        self.skip_newlines();
        // A contextual `in` immediately after `for` is the clause keyword
        // unless a second `in` follows (a binder literally named `in`).
        // Without this lookahead `[ x for in [1] ]` consumes `in` as the
        // binder and blames the source's `[` for the missing keyword
        // (L-P12 review): the defect is the missing binder, at the first
        // `in`.
        if self.peek_ident_text_is("in") && !self.next_non_newline_ident_is("in") {
            let tok = self.peek().clone();
            self.error_at("E002", "expected a binder identifier after `for`", &tok);
            self.bump(); // the clause keyword
            self.skip_newlines();
            let source = self.parse_expression();
            return (String::new(), source);
        }
        let binder = if matches!(self.peek_kind(), TokenKind::Ident) {
            self.bump().text
        } else {
            let tok = self.peek().clone();
            self.error_at(
                "E002",
                format!(
                    "expected a binder identifier after `for`, found {:?}",
                    tok.kind
                ),
                &tok,
            );
            String::new()
        };
        self.skip_newlines();
        if self.peek_ident_text_is("in") {
            self.bump();
        } else {
            let tok = self.peek().clone();
            self.error_at(
                "E002",
                format!(
                    "expected `in` in the comprehension clause, found {:?}",
                    tok.kind
                ),
                &tok,
            );
        }
        self.skip_newlines();
        let source = self.parse_expression();
        (binder, source)
    }

    /// True when the next token is an identifier spelling `text`. `for`
    /// and `in` are contextual: they lex as ordinary identifiers, so this
    /// is a text comparison rather than a keyword check.
    fn peek_ident_text_is(&self, text: &str) -> bool {
        matches!(self.peek_kind(), TokenKind::Ident) && self.peek().text == text
    }

    /// True when the first non-newline token after the current one is an
    /// identifier spelling `text`. The clause may break lines between the
    /// binder and `in`, so the lookahead must skip newlines.
    fn next_non_newline_ident_is(&self, text: &str) -> bool {
        let mut offset = 1;
        while let Some(tok) = self.peek_at(offset) {
            if matches!(tok.kind, TokenKind::Newline) {
                offset += 1;
                continue;
            }
            return matches!(tok.kind, TokenKind::Ident) && tok.text == text;
        }
        false
    }

    fn parse_inline_table(&mut self) -> NodeId {
        let open = self.peek().clone();
        self.bump(); // {
        self.value_table_depth += 1;
        self.ident_scopes.push(Vec::new());
        let mut fields = indexmap::IndexMap::new();
        loop {
            self.skip_newlines();
            if matches!(
                self.peek_kind(),
                TokenKind::RBrace | TokenKind::RBracket | TokenKind::Eof
            ) {
                break;
            }
            if matches!(self.peek_kind(), TokenKind::Comma) {
                let comma = self.bump();
                if !self.heal(
                    "H002",
                    "removed stray comma".into(),
                    &comma,
                    Repair {
                        original: ",".into(),
                        suggested: String::new(),
                        kind: RepairKind::RemoveTrailingComma,
                        safe: true,
                        side_effects: Vec::new(),
                        goal: None,
                        steps: Vec::new(),
                    },
                    thresholds::AUTO_APPLY + 0.03,
                ) {
                    self.error("E002", "unexpected comma");
                }
                continue;
            }
            if let Some((k, id)) = self.parse_key_value() {
                let span = self.module.node_spans.get(&id).cloned();
                self.note_duplicate_key(&k, span, fields.contains_key(&k));
                fields.insert(k, id);
            } else {
                break;
            }
            self.skip_newlines();
            if matches!(self.peek_kind(), TokenKind::Comma) {
                let comma = self.bump();
                self.skip_newlines();
                if matches!(
                    self.peek_kind(),
                    TokenKind::RBrace | TokenKind::RBracket | TokenKind::Eof
                ) {
                    self.heal(
                        "H002",
                        "removed trailing comma before closing brace".into(),
                        &comma,
                        Repair {
                            original: ",".into(),
                            suggested: String::new(),
                            kind: RepairKind::RemoveTrailingComma,
                            safe: true,
                            side_effects: Vec::new(),
                            goal: None,
                            steps: Vec::new(),
                        },
                        thresholds::AUTO_APPLY + 0.03,
                    );
                }
            } else if !matches!(
                self.peek_kind(),
                TokenKind::RBrace | TokenKind::RBracket | TokenKind::Eof
            ) {
                if let Some(tok) = self.number_ident_abutment() {
                    self.error_at(
                        "E002",
                        format!(
                            "unknown unit suffix `{}` — unit suffixes are case-sensitive and \
                             attach directly to the number (no space)",
                            tok.text
                        ),
                        &tok,
                    );
                    self.bump();
                    continue;
                }
                let tok = self.peek().clone();
                if !self.heal(
                    "H003",
                    "inserted missing comma between table entries".into(),
                    &tok,
                    Repair {
                        original: String::new(),
                        suggested: ",".into(),
                        kind: RepairKind::Other("insert_comma".into()),
                        safe: false,
                        side_effects: Vec::new(),
                        goal: None,
                        steps: Vec::new(),
                    },
                    thresholds::HIGH + 0.05, // 0.90 — auto-apply with warning
                ) {
                    self.error(
                        "E001",
                        format!("expected `,` between table entries, found {:?}", tok.kind),
                    );
                }
            }
        }
        self.expect_closing_healing(TokenKind::RBrace, "H004");
        let idents = self.ident_scopes.pop().unwrap_or_default();
        // Resolve only against this table's OWN keys, then hand the
        // leftovers to the enclosing scope. The parent chain is hidden for
        // this pass: the enclosing table's fields are the next scope, and
        // they are not on that chain (an inline table cannot see them
        // directly). Without this, `[t] a = 2; v = { x = a }` resolved `a`
        // through the root snapshot (the root's `a`), skipping `t`'s.
        let saved_parents = std::mem::take(&mut self.parent_field_scopes);
        let leftover = self.resolve_sibling_refs(idents, &fields);
        self.parent_field_scopes = saved_parents;
        if !leftover.is_empty() {
            if let Some(scope) = self.ident_scopes.last_mut() {
                scope.extend(leftover);
            }
        }
        self.value_table_depth = self.value_table_depth.saturating_sub(1);
        self.add_spanned(Node::Table { fields }, &open)
    }

    // ------------------------------------------------------------------
    // Dependency-graph construction & Ident → Ref resolution
    // ------------------------------------------------------------------

    fn build_graph(&mut self) {
        let bindings = self.module.bindings.clone();
        // Declared dependencies become edges (spec/linter.md §2):
        // unresolvable paths are skipped here and reported as L002 by
        // the linter; declared cycles surface as S001 like all cycles.
        // Cloned up front: resolution borrows the module.
        let declared: Vec<(NodeId, Vec<String>)> = self
            .module
            .depends_on
            .iter()
            .map(|(id, dep)| (*id, dep.paths.clone()))
            .collect();
        for (scope, paths) in &declared {
            for path in paths {
                if let Some(target) = self.module.resolve_value_path(path) {
                    self.module.add_edge(target, *scope);
                }
            }
        }

        for i in 0..self.module.arena.len() {
            let id = NodeId(i as u32);
            let node = self.module.get(id).cloned();
            match node {
                Some(Node::Ident(name)) => {
                    if self.match_scrutinee_nodes.contains(&id) {
                        continue;
                    }
                    // L-P12: a comprehension binder occurrence is not a free
                    // identifier. The desugar pass substitutes the current
                    // item for it; binding it here to a same-named `let` would
                    // make the element read the outer binding, and when that
                    // `let` owns the comprehension it is a false self-cycle
                    // (the fixed point then reports E051).
                    if self.binder_occurrences.contains(&id) {
                        continue;
                    }
                    if let Some(&target) = bindings.get(&name) {
                        if let Some(slot) = self.module.get_mut(id) {
                            *slot = Node::Ref(target);
                        }
                        // edge: dependency → dependent
                        self.module.add_edge(target, id);
                    }
                }
                Some(Node::Env {
                    default: Some(def), ..
                }) => {
                    self.module.add_edge(def, id);
                }
                Some(Node::Interpolate { parts }) => {
                    for part in &parts {
                        if let InterpPart::Expr(expr_id) = part {
                            self.module.add_edge(*expr_id, id);
                        }
                    }
                }
                Some(Node::Binary { lhs, rhs, .. }) => {
                    self.module.add_edge(lhs, id);
                    self.module.add_edge(rhs, id);
                }
                Some(Node::Unary { expr, .. }) => {
                    self.module.add_edge(expr, id);
                }
                Some(Node::Quantity { value, .. }) => {
                    self.module.add_edge(value, id);
                }
                Some(Node::Semantic { inner, .. }) => {
                    self.module.add_edge(inner, id);
                }
                Some(Node::SchemaField { field }) => {
                    // Constraint and metadata arguments evaluate with the
                    // document; C-031 reads their values during
                    // validation, and every slot that can hold a
                    // computed expression needs its dependency edge
                    // (SOLID-067).
                    for arg in [
                        field.min,
                        field.max,
                        field.min_len,
                        field.max_len,
                        field.pattern,
                        field.format,
                        field.description,
                        field.enum_descriptions,
                        field.requires,
                        field.default,
                        field.blob_media_type,
                        field.blob_max_size,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        self.module.add_edge(arg, id);
                    }
                    for branch in &field.one_of {
                        self.module.add_edge(*branch, id);
                    }
                }
                Some(Node::SchemaTable { fields, .. }) => {
                    for child in fields.values() {
                        self.module.add_edge(*child, id);
                    }
                }
                Some(Node::SchemaArray { element }) => {
                    self.module.add_edge(element, id);
                }
                Some(Node::Array { elements }) => {
                    for e in &elements {
                        self.module.add_edge(*e, id);
                    }
                }
                Some(Node::Comprehension {
                    element, source, ..
                }) => {
                    // L-P12: the authored form's two subexpressions.
                    // Desugar replaces this node before evaluation, so
                    // these edges shape only the parsed document's graph
                    // (viz, cycle detection over the authored tree).
                    self.module.add_edge(element, id);
                    self.module.add_edge(source, id);
                }
                Some(Node::Table { fields }) => {
                    for (_, fid) in &fields {
                        self.module.add_edge(*fid, id);
                    }
                }
                Some(Node::Secret { locator }) => {
                    self.module.add_edge(locator, id);
                }
                Some(Node::ContentAddressed { media_type, data }) => {
                    self.module.add_edge(media_type, id);
                    self.module.add_edge(data, id);
                }
                Some(Node::Match {
                    path,
                    scrutinee,
                    arms,
                }) => {
                    // The scrutinee is root-anchored (L-P23): resolve its
                    // authored dotted path through the document root table
                    // only, never through bindings or sibling scopes. A
                    // failed path leaves the Ident in place; the static
                    // E055 check reports it.
                    if let Some(root) = self.module.root {
                        if let Some(target) = crate::match_check::resolve_root_document_path(
                            &self.module,
                            root,
                            &path,
                        ) {
                            if let Some(slot) = self.module.get_mut(scrutinee) {
                                *slot = Node::Ref(target);
                            }
                            self.module.add_edge(target, scrutinee);
                        }
                    }
                    // The match consumes its scrutinee before selecting;
                    // the generic Ident arm above leaves this node alone.
                    self.module.add_edge(scrutinee, id);
                    for arm in arms {
                        self.module.add_edge(arm.body, id);
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod solid002_tests {
    use super::*;

    #[test]
    fn solid_002_resolve_positions_is_linear_on_all_sentinels() {
        let n = 20_000;
        let pos = vec![SENTINEL_POS; n];
        reset_pos_steps();
        let resolved = resolve_positions(&pos);
        assert_eq!(resolved.len(), n);
        assert!(resolved.iter().all(Option::is_none));
        assert!(
            pos_steps() <= n as u64 + 1,
            "steps {} for {n} sentinels",
            pos_steps()
        );
    }

    #[test]
    fn solid_002_resolve_positions_preserves_semantics() {
        assert!(resolve_positions(&[]).is_empty());
        let none = vec![(3, 4), (5, 6)];
        assert_eq!(resolve_positions(&none), vec![Some((3, 4)), Some((5, 6))]);
        let start = vec![SENTINEL_POS, (2, 7), (9, 9)];
        assert_eq!(
            resolve_positions(&start),
            vec![None, Some((2, 7)), Some((9, 9))]
        );
        let end = vec![(1, 1), SENTINEL_POS];
        assert_eq!(resolve_positions(&end), vec![Some((1, 1)), Some((1, 1))]);
        let run = vec![(1, 1), SENTINEL_POS, SENTINEL_POS, (2, 2)];
        assert_eq!(
            resolve_positions(&run),
            vec![Some((1, 1)), Some((1, 1)), Some((1, 1)), Some((2, 2))]
        );
    }

    #[test]
    fn solid_002_all_sentinel_multiline_parse_is_bounded() {
        let n = 10_000;
        let source = format!("s = \"\"\"{}\"\"\"\n", "\\$".repeat(n));
        reset_pos_steps();
        let module = crate::parse(&source, "solid-002").expect("parse");
        let steps = pos_steps();
        assert!(steps <= (n as u64) * 8, "steps {steps} for {n} sentinels");
        assert!(module.root.is_some());
    }
}

#[cfg(test)]
mod solid003_tests {
    use super::*;

    #[test]
    fn solid_003_one_comment_many_blocks_checks_the_budget_inside() {
        let mut source = String::from("# c\n");
        for index in 0..200 {
            source.push_str(&format!("[t{index}]\na = 1\n"));
        }
        reset_attach_budget_checks();
        let module = crate::parse(&source, "solid-003-blocks").expect("parse");
        assert_eq!(module.trivia.len(), 1);
        assert!(
            attach_budget_checks() >= 200,
            "inner block scan made only {} budget checks",
            attach_budget_checks()
        );
    }

    #[test]
    fn solid_003_many_comments_one_block_checks_the_budget_inside() {
        let mut source = String::new();
        for index in 0..100 {
            source.push_str(&format!("# c{index}\n"));
        }
        source.push_str("[t]\na = 1\n");
        reset_attach_budget_checks();
        let module = crate::parse(&source, "solid-003-comments").expect("parse");
        assert_eq!(module.trivia.len(), 100);
        assert!(
            attach_budget_checks() >= 100,
            "inner statement scans made only {} budget checks",
            attach_budget_checks()
        );
    }

    #[test]
    fn solid_003_no_comments_does_no_attachment_work() {
        reset_attach_budget_checks();
        let module = crate::parse("a = 1\n", "solid-003-none").expect("parse");
        assert!(module.trivia.is_empty());
        assert_eq!(attach_budget_checks(), 0);
    }

    #[test]
    fn solid_003_start_end_and_nested_comments_still_attach() {
        let source = "# top\n[a]\n# inside\nx = 1\n# after\n[b]\ny = 2\n# end\n";
        let module = crate::parse(source, "solid-003-edges").expect("parse");
        assert_eq!(module.trivia.len(), 4);
        let rendered: Vec<String> = module
            .trivia
            .iter()
            .map(|comment| format!("{:?}", comment.attachment))
            .collect();
        assert!(
            rendered
                .iter()
                .all(|attachment| attachment.contains("Leading")
                    || attachment.contains("Trailing")),
            "{rendered:?}"
        );
    }

    fn recover_case(name: &str, source: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("active-recover-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(format!("{name}.active"));
        std::fs::write(&path, source).expect("fixture");
        path
    }

    type DiagnosticFact = (
        String,
        String,
        String,
        Option<String>,
        Option<(u32, u32, u32, u32)>,
    );

    fn diagnostic_facts(diagnostics: &[Diagnostic]) -> Vec<DiagnosticFact> {
        diagnostics
            .iter()
            .map(|d| {
                (
                    format!("{:?}", d.severity),
                    d.code.clone(),
                    d.message.clone(),
                    d.file.clone(),
                    d.span
                        .as_ref()
                        .map(|s| (s.line, s.column, s.end_line, s.end_column)),
                )
            })
            .collect()
    }

    #[test]
    fn parse_file_recovering_shares_parse_file_facts() {
        let clean = recover_case("clean", "host = \"db\"\nport = 5432\n");
        let (module, diagnostics) =
            parse_file_recovering(&clean, ParseOptions::default()).expect("clean file reads");
        assert!(diagnostics.is_empty());
        let strict = parse_file(&clean, ParseOptions::default()).expect("strict clean");
        assert!(module.root.is_some());
        assert!(module.healing.is_empty());
        let paths = module.value_paths();
        assert!(paths.values().any(|path| path == "host"));
        assert!(paths.values().any(|path| path == "port"));
        assert_eq!(module.root, strict.root);

        // An independent pinned-include fixture proves the shared path keeps
        // pins, rather than comparing the delegating function to itself.
        let child = recover_case("child", "x = 1\n");
        let child_hash =
            crate::provenance::sha256_hex(std::fs::read(&child).expect("child bytes").as_slice());
        let parent = child.with_file_name("parent.active");
        std::fs::write(
            &parent,
            format!("include \"child.active\" sha256:{child_hash}\nx = 1\n"),
        )
        .expect("parent fixture");
        let (module, diagnostics) =
            parse_file_recovering(&parent, ParseOptions::default()).expect("pinned include");
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert!(!module.include_pins.is_empty(), "the pin survives recovery");
        let strict = parse_file(&parent, ParseOptions::default()).expect("strict pinned");
        assert_eq!(module.include_pins, strict.include_pins);
        assert_eq!(module.root, strict.root);

        let broken = recover_case("broken", "x = [1,\n");
        let (partial, errors) = parse_file_recovering(&broken, ParseOptions::default())
            .expect("a syntax error still returns the partial module");
        assert!(!partial.arena.is_empty());
        assert!(errors.iter().any(|d| d.severity == Severity::Error));
        assert!(errors.iter().any(|d| d.code == "E001"), "{errors:?}");
        let strict_errors = parse_file(&broken, ParseOptions::default()).expect_err("strict Err");
        assert_eq!(diagnostic_facts(&errors), diagnostic_facts(&strict_errors));

        let include = recover_case("include", "include \"missing.active\"\nx = 1\n");
        let (partial, errors) = parse_file_recovering(&include, ParseOptions::default())
            .expect("an include failure still returns the partial module");
        assert!(!partial.arena.is_empty());
        assert!(errors.iter().any(|d| d.severity == Severity::Error));
        assert!(
            errors
                .iter()
                .any(|d| matches!(d.code.as_str(), "E015" | "E016" | "E017")),
            "{errors:?}"
        );
        let strict_errors =
            parse_file(&include, ParseOptions::default()).expect_err("strict include Err");
        assert_eq!(diagnostic_facts(&errors), diagnostic_facts(&strict_errors));
    }

    #[test]
    fn parse_file_recovering_redacts_the_partial_module_path() {
        let path = recover_case("xabc", "s = secret(\"abc\")\nx = [1,\n");
        let (module, errors) =
            parse_file_recovering(&path, ParseOptions::default()).expect("partial module");
        assert!(errors.iter().any(|d| d.severity == Severity::Error));
        let profile = crate::secret::SecretProfile::analyze(&module);
        assert_eq!(
            profile.redact_authored_text("xabc.active").as_deref(),
            Some("x***SECRET***.active")
        );
    }

    #[test]
    fn parse_file_recovering_read_failures_have_no_module() {
        let missing = std::env::temp_dir().join("active-recover-missing-file.active");
        let error =
            parse_file_recovering(&missing, ParseOptions::default()).expect_err("missing input");
        assert!(error.iter().any(|d| d.code == "E017"));

        let oversize = recover_case("oversize", "x = 1234567890\n");
        let options = ParseOptions {
            max_input_bytes: 1,
            ..ParseOptions::default()
        };
        let error = parse_file_recovering(&oversize, options.clone()).expect_err("oversize input");
        assert!(error.iter().any(|d| d.code == "E029"));
        let strict = parse_file(&oversize, options).expect_err("strict oversize");
        assert_eq!(diagnostic_facts(&error), diagnostic_facts(&strict));
    }
}
