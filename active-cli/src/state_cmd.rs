//! L-P17 `active state record` / `active state show`.
//!
//! The state module owns format/shape; this module owns the exact
//! record/show precedence, evaluation, trust, locking, aliasing, and
//! atomic publication. No diagnostic code is added here.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use active_core::state::{
    self, Applied, Applier, Evaluation, HistoryEntry, ParsedState, Reason, StateArtifact,
    ABSENT_PARENT_LOCK_LINE, E048_RECORD_LINE, HEAD_HARDLINK_LINE, HEAD_LINK_UNKNOWN_LINE,
    HEAD_SYMLINK_LINE, LOCK_ACQUIRE_LINE, LOCK_NONREGULAR_LINE, LOCK_OPEN_LINE, PRUNE_WARNING_LINE,
    STATE_LOCK_WAIT_MS, STATE_READ_CAP, TIMEOUT_LOCK_LINE,
};
use active_core::{
    Capability, CapabilitySet, Diagnostic, Engine, EvalError, Mode, Node, Severity, Value,
};

use crate::overlay_cmd::{
    canonical_identity, format_diagnostic_line, identities_equal, windows_component_refusal_label,
};
use crate::StateCommands;

pub(crate) const STATE_LOCK_POLL_MS: u64 = 50;
const MAX_PRUNE_GENERATION: i64 = 9;

pub(crate) fn plain_io(role: &str, read: bool) -> String {
    if read {
        crate::overlay_cmd::plain_io(role)
    } else {
        crate::overlay_cmd::plain_write(role)
    }
}

pub(crate) fn state_path_for(document: &Path, explicit: Option<&PathBuf>) -> PathBuf {
    match explicit {
        Some(state) => state.clone(),
        None => {
            let mut path = document.as_os_str().to_owned();
            path.push(".state");
            PathBuf::from(path)
        }
    }
}

pub(crate) fn source_name_for(
    document: &Path,
    profile: &active_core::secret::SecretProfile,
) -> String {
    let supplied = document.to_string_lossy();
    let relative = relativise_source_name(&supplied);
    profile.redact_source_name(&relative)
}

fn relativise_source_name(supplied: &str) -> String {
    // Absolute-class spellings are resolved by the OS in
    // `canonical_source_name`; only relative spellings are lexical.
    if is_absolute_class(supplied) {
        return canonical_source_name(supplied);
    }
    let unified = supplied.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for component in unified.split('/') {
        match component {
            "" | "." => {}
            ".." => match parts.last() {
                Some(previous) if *previous != ".." => {
                    parts.pop();
                }
                _ => parts.push(".."),
            },
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        unified
            .split('/')
            .find(|component| !component.is_empty() && *component != ".")
            .unwrap_or("")
            .to_string()
    } else {
        parts.join("/")
    }
}

fn is_absolute_class(supplied: &str) -> bool {
    let bytes = supplied.as_bytes();
    if supplied.starts_with("\\\\") || supplied.starts_with("//") {
        return true;
    }
    if supplied.starts_with('\\') || supplied.starts_with('/') {
        return true;
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    false
}

/// NTFS ordinal ignore-case fold: the 1:1 upcase table maps each UTF-16
/// code unit to one code unit and never expands (`ß` never equals `SS`).
/// Characters whose uppercase mapping would expand are kept unchanged,
/// so a distinct name is never folded onto an unrelated directory.
#[cfg(windows)]
fn windows_ordinal_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let mut upper = c.to_uppercase();
        match (upper.next(), upper.next()) {
            (Some(single), None) => out.push(single),
            _ => out.push(c),
        }
    }
    out
}

/// Component-wise prefix strip: the path must start with every component
/// of `base`. On Windows the comparison folds case per component with
/// the NTFS ordinal rule (drive and UNC prefixes included); elsewhere it
/// is exact.
fn strip_prefix_components(path: &Path, base: &Path) -> Option<PathBuf> {
    let path_components: Vec<std::path::Component<'_>> = path.components().collect();
    let base_components: Vec<std::path::Component<'_>> = base.components().collect();
    if path_components.len() < base_components.len() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::path::Component;
        let fold = |text: std::borrow::Cow<'_, str>| windows_ordinal_fold(&text);
        for (path_component, base_component) in path_components.iter().zip(base_components.iter()) {
            let equal = match (path_component, base_component) {
                (Component::Prefix(left), Component::Prefix(right)) => {
                    // `Prefix::kind()` embeds the server/share/drive text,
                    // so kind equality alone is case-sensitive; accept the
                    // compatible prefix pairs and compare folded spellings.
                    let compatible = matches!(
                        (left.kind(), right.kind()),
                        (std::path::Prefix::UNC(..), std::path::Prefix::UNC(..))
                            | (
                                std::path::Prefix::VerbatimUNC(..),
                                std::path::Prefix::VerbatimUNC(..),
                            )
                            | (
                                std::path::Prefix::UNC(..),
                                std::path::Prefix::VerbatimUNC(..)
                            )
                            | (
                                std::path::Prefix::VerbatimUNC(..),
                                std::path::Prefix::UNC(..)
                            )
                            | (std::path::Prefix::Disk(_), std::path::Prefix::Disk(_))
                            | (
                                std::path::Prefix::VerbatimDisk(_),
                                std::path::Prefix::VerbatimDisk(_),
                            )
                            | (
                                std::path::Prefix::Disk(_),
                                std::path::Prefix::VerbatimDisk(_)
                            )
                            | (
                                std::path::Prefix::VerbatimDisk(_),
                                std::path::Prefix::Disk(_)
                            )
                            | (
                                std::path::Prefix::DeviceNS(_),
                                std::path::Prefix::DeviceNS(_)
                            )
                    );
                    compatible
                        && fold(left.as_os_str().to_string_lossy())
                            == fold(right.as_os_str().to_string_lossy())
                }
                (Component::Normal(left), Component::Normal(right)) => {
                    fold(left.to_string_lossy()) == fold(right.to_string_lossy())
                }
                (Component::RootDir, Component::RootDir)
                | (Component::CurDir, Component::CurDir)
                | (Component::ParentDir, Component::ParentDir) => true,
                _ => false,
            };
            if !equal {
                return None;
            }
        }
    }
    #[cfg(not(windows))]
    {
        if path_components[..base_components.len()] != base_components[..] {
            return None;
        }
    }
    Some(path_components[base_components.len()..].iter().collect())
}

fn source_name_from_canonical(canonical: &Path, cwd: Option<&Path>) -> String {
    if let Some(cwd) = cwd {
        if let Some(rest) = strip_prefix_components(canonical, cwd) {
            if !rest.as_os_str().is_empty() {
                return rest.to_string_lossy().replace('\\', "/");
            }
        }
    }
    canonical
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn canonical_source_name(supplied: &str) -> String {
    let path = Path::new(supplied);
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|cwd| std::fs::canonicalize(cwd).ok());
    source_name_from_canonical(&canonical, cwd.as_deref())
}

#[derive(Debug, Clone)]
pub(crate) struct EnvFile {
    pub values: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub(crate) struct EnvFileError {
    pub line: Option<usize>,
}

pub(crate) fn parse_env_file_bytes(bytes: &[u8]) -> Result<EnvFile, EnvFileError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(EnvFileError { line: Some(1) });
    }
    let mut values = BTreeMap::new();
    // Per-line UTF-8 decoding keeps the 1-based line number determinate
    // for every malformed input (LF cannot occur inside a UTF-8 sequence).
    for (index, raw) in bytes.split(|byte| *byte == b'\n').enumerate() {
        let line_no = index + 1;
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        let line = std::str::from_utf8(raw).map_err(|_| EnvFileError {
            line: Some(line_no),
        })?;
        // A NUL byte anywhere on a line is malformed, including inside a
        // comment or blank line (the comment skip never hides it).
        if raw.contains(&0) {
            return Err(EnvFileError {
                line: Some(line_no),
            });
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(EnvFileError {
                line: Some(line_no),
            });
        };
        if name.is_empty()
            || !name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(EnvFileError {
                line: Some(line_no),
            });
        }
        let folded = active_core::eval::canonical_env_name(name);
        if values.insert(folded, value.to_string()).is_some() {
            return Err(EnvFileError {
                line: Some(line_no),
            });
        }
    }
    Ok(EnvFile { values })
}

pub(crate) fn env_file_error_line(error: &EnvFileError) -> String {
    match error.line {
        Some(line) => format!("Error: malformed env-file at line {line}\n"),
        None => "Error: malformed env-file\n".to_string(),
    }
}

pub(crate) fn read_state_capped(path: &Path) -> Result<Vec<u8>, StateReadError> {
    use std::io::Read;
    // Stat first (following symlinks): only a regular file is read, so a
    // FIFO or device never blocks the open and a symlink to a non-regular
    // file is the step's missing/unreadable outcome.
    if !std::fs::metadata(path)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
    {
        return Err(StateReadError::Io);
    }
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return Err(StateReadError::Io),
    };
    let mut bytes = Vec::new();
    let result = file.take(STATE_READ_CAP + 1).read_to_end(&mut bytes);
    if result.is_err() {
        return Err(StateReadError::Io);
    }
    if bytes.len() as u64 > STATE_READ_CAP {
        return Err(StateReadError::Oversize);
    }
    Ok(bytes)
}

/// Readable-file probe for record step (2): the path must resolve to a
/// regular file and one byte must read, proving the document is readable
/// without loading an arbitrarily large (or blocking) input before the
/// parser's own cap runs.
fn probe_readable_file(path: &Path) -> bool {
    use std::io::Read;
    if !std::fs::metadata(path)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
    {
        return false;
    }
    match std::fs::File::open(path) {
        Ok(mut file) => {
            let mut probe = [0u8; 1];
            file.read(&mut probe).is_ok()
        }
        Err(_) => false,
    }
}

/// Read at most `cap + 1` bytes (the extra byte lets the caller detect
/// an over-cap input without reading the whole file). `usize::MAX` means
/// the parse-global cap was disabled. Only regular files are read (stat
/// follows symlinks; directories, FIFOs, and devices refuse without
/// blocking the open).
fn read_capped_file(path: &Path, cap: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    if !std::fs::metadata(path)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let file = std::fs::File::open(path)?;
    let limit = if cap == usize::MAX {
        u64::MAX
    } else {
        (cap as u64).saturating_add(1)
    };
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Read a side input (key, trust file, env-file, sidecar) capped at the
/// fixed state read cap so a hostile file cannot allocate without bound
/// before its shape is judged. `Io` covers open/read errors and
/// directories; `Oversize` is a readable file over the cap, mapped by
/// role (malformed for key and env-file, unreadable for trust files and
/// the sidecar).
fn read_side_bytes(path: &Path) -> Result<Vec<u8>, StateReadError> {
    let bytes = read_capped_file(path, STATE_READ_CAP as usize).map_err(|_| StateReadError::Io)?;
    if bytes.len() as u64 > STATE_READ_CAP {
        return Err(StateReadError::Oversize);
    }
    Ok(bytes)
}

/// UTF-8 twin of `read_side_bytes` for text-only side inputs whose
/// failures are all the same unreadable case (trust files, sidecars).
fn read_side_text(path: &Path) -> Option<String> {
    String::from_utf8(read_side_bytes(path).ok()?).ok()
}

/// Streamed SHA-256 of a regular lockfile: non-regular files (FIFOs,
/// devices, directories) refuse without blocking the open and map to
/// the lockfile IO / lockfile-unreadable branches like any other read
/// failure.
fn hash_lockfile(path: &Path) -> std::io::Result<String> {
    if !std::fs::metadata(path)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    active_core::provenance::sha256_file_hex(path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StateReadError {
    Io,
    Oversize,
}

pub(crate) fn dispatch(command: StateCommands) -> i32 {
    let held = crate::held_authority();
    match command {
        StateCommands::Record {
            document,
            receipt,
            key,
            kid,
            expires,
            lockfile,
            env_file,
            state: state_path,
            reason,
            envelope_trust,
            allow_secret_hash,
        } => run_record(RecordArgs {
            document,
            receipt,
            key,
            kid,
            expires,
            lockfile,
            env_file,
            state_path,
            reason,
            envelope_trust,
            allow_secret_hash,
            held,
        }),
        StateCommands::Show {
            document,
            state: state_path,
            trust_keys,
            lockfile,
            env_file,
            require_current,
        } => run_show(ShowArgs {
            document,
            state_path,
            trust_keys,
            lockfile,
            env_file,
            require_current,
            held,
        }),
    }
}

/// Up-front secondary authorities: record [evaluate, apply, sign];
/// show [inspect, evaluate]. First missing = E049.
pub(crate) fn authority_refusal(command: &StateCommands, held: CapabilitySet) -> Option<String> {
    let required: &[Capability] = match command {
        StateCommands::Record { .. } => {
            &[Capability::Evaluate, Capability::Apply, Capability::Sign]
        }
        StateCommands::Show { .. } => &[Capability::Inspect, Capability::Evaluate],
    };
    for capability in required {
        if !held.contains(*capability) {
            return Some(format!(
                "[Error] E049: capability '{}' is not granted\n",
                capability.as_str()
            ));
        }
    }
    None
}

/// Step (1) tail: the lexical state-path identity refusal (no stat, no
/// read) followed by the record aliasing check (metadata only).
pub(crate) fn pre_dispatch_refusal(command: &StateCommands) -> Option<String> {
    let StateCommands::Record {
        document,
        receipt,
        key,
        lockfile,
        env_file,
        state: state_path,
        envelope_trust,
        ..
    } = command
    else {
        return None;
    };
    let state = state_path_for(document, state_path.as_ref());
    let state_name = state.to_string_lossy().into_owned();
    if active_core::sign::identity_refusable(&state_name) {
        return Some("Error: refusing a refusable state identity\n".to_string());
    }
    let sidecar = active_core::sign::sidecar_path_for(&state);
    state_alias_check(
        &state,
        &sidecar,
        &AliasInputs {
            document,
            receipt,
            key,
            env_file: env_file.as_deref(),
            lockfile: lockfile.as_deref(),
            envelope_trust: envelope_trust.as_deref(),
        },
    )
}

struct RecordArgs {
    document: PathBuf,
    receipt: PathBuf,
    key: PathBuf,
    kid: String,
    expires: Option<String>,
    lockfile: Option<PathBuf>,
    env_file: Option<PathBuf>,
    state_path: Option<PathBuf>,
    reason: Option<String>,
    envelope_trust: Option<PathBuf>,
    allow_secret_hash: bool,
    held: CapabilitySet,
}

struct ShowArgs {
    document: PathBuf,
    state_path: Option<PathBuf>,
    trust_keys: Option<PathBuf>,
    lockfile: Option<PathBuf>,
    env_file: Option<PathBuf>,
    require_current: bool,
    held: CapabilitySet,
}

// ------------------------------------------------------------------
// Shared helpers
// ------------------------------------------------------------------

fn diag(code: &str, message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        severity: Severity::Error,
        code: code.to_string(),
        message: message.into(),
        path: None,
        span: None,
        repair: None,
        confidence: 1.0,
        file: None,
    }
}

#[derive(PartialEq, Eq, Hash, Clone)]
struct DiagKey {
    code: String,
    message: String,
    span: Option<(u32, u32, u32, u32)>,
    file: Option<String>,
    severity: u8,
}

/// Store one non-error diagnostic exactly once: identical diagnostics
/// re-reported by a later stage (a parse warning the walk emits again)
/// must produce one physical stderr line, never two.
fn store_diag(stored: &mut Vec<(Diagnostic, String)>, d: &Diagnostic, fallback: &str) {
    if !stored.iter().any(|(s, _)| diag_key(s) == diag_key(d)) {
        stored.push((d.clone(), fallback.to_string()));
    }
}

fn diag_key(d: &Diagnostic) -> DiagKey {
    let sev = match d.severity {
        Severity::Error => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
        Severity::Hint => 3,
    };
    DiagKey {
        code: d.code.clone(),
        message: d.message.clone(),
        span: d
            .span
            .as_ref()
            .map(|s| (s.line, s.column, s.end_line, s.end_column)),
        file: d.file.clone(),
        severity: sev,
    }
}

/// Format one coded refusal line: `[Error] CODE: <message>` with the
/// message redacted through `profile` (authored-text pass) or
/// suppressed to the marker when no profile is in force.
fn refusal_line(
    code: &str,
    message: &str,
    profile: Option<&active_core::secret::SecretProfile>,
) -> String {
    let message = match profile {
        Some(profile) => profile
            .redact_authored_text(message)
            .unwrap_or_else(|| profile.redact_identity(message)),
        None => active_core::secret::MARKER.to_string(),
    };
    state::state_error_line(code, &message)
}

#[cfg(test)]
thread_local! {
    /// Unit-test capture seam: when set, this thread's state-command
    /// output goes to these buffers instead of the process streams.
    static TEST_STDOUT: std::cell::RefCell<Option<Vec<u8>>> =
        const { std::cell::RefCell::new(None) };
    static TEST_STDERR: std::cell::RefCell<Option<Vec<u8>>> =
        const { std::cell::RefCell::new(None) };
    /// Unit-test seam for the E048 truncated-profile record gate.
    static TEST_FORCE_TRUNCATED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn emit_stderr_bytes(bytes: &[u8]) -> bool {
    #[cfg(test)]
    {
        let captured = TEST_STDERR.with(|slot| {
            let mut slot = slot.borrow_mut();
            match slot.as_mut() {
                Some(buffer) => {
                    buffer.extend_from_slice(bytes);
                    true
                }
                None => false,
            }
        });
        if captured {
            return true;
        }
    }
    std::io::stderr().write_all(bytes).is_ok()
}

fn flush_stderr() -> bool {
    #[cfg(test)]
    {
        if TEST_STDERR.with(|slot| slot.borrow().is_some()) {
            return true;
        }
    }
    std::io::stderr().flush().is_ok()
}

fn emit_stdout_bytes(bytes: &[u8]) -> bool {
    #[cfg(test)]
    {
        let captured = TEST_STDOUT.with(|slot| {
            let mut slot = slot.borrow_mut();
            match slot.as_mut() {
                Some(buffer) => {
                    buffer.extend_from_slice(bytes);
                    true
                }
                None => false,
            }
        });
        if captured {
            return true;
        }
    }
    let mut out = std::io::stdout().lock();
    if out.write_all(bytes).is_err() {
        return false;
    }
    out.flush().is_ok()
}

fn profile_is_truncated(profile: &active_core::secret::SecretProfile) -> bool {
    #[cfg(test)]
    {
        if TEST_FORCE_TRUNCATED.with(|flag| flag.get()) {
            return true;
        }
    }
    profile.truncated()
}

fn emit_stored(
    stored: &[(Diagnostic, String)],
    profile: Option<&active_core::secret::SecretProfile>,
) -> bool {
    for (d, fallback) in stored {
        let line = format_diagnostic_line(d, fallback, profile);
        if !emit_stderr_bytes(line.as_bytes()) {
            return false;
        }
    }
    flush_stderr()
}

fn refuse_with(
    stored: &[(Diagnostic, String)],
    profile: Option<&active_core::secret::SecretProfile>,
    lines: &[String],
) -> i32 {
    for (d, fallback) in stored {
        let line = format_diagnostic_line(d, fallback, profile);
        if !emit_stderr_bytes(line.as_bytes()) {
            return 1;
        }
    }
    for line in lines {
        if !emit_stderr_bytes(line.as_bytes()) {
            return 1;
        }
    }
    let _ = flush_stderr();
    1
}

fn refuse_plain(
    stored: &[(Diagnostic, String)],
    profile: Option<&active_core::secret::SecretProfile>,
    line: &str,
) -> i32 {
    refuse_with(stored, profile, &[line.to_string()])
}

fn usage_refusal(
    stored: &[(Diagnostic, String)],
    profile: Option<&active_core::secret::SecretProfile>,
    line: &str,
) -> i32 {
    for (d, fallback) in stored {
        let l = format_diagnostic_line(d, fallback, profile);
        if !emit_stderr_bytes(l.as_bytes()) {
            return 1;
        }
    }
    if !emit_stderr_bytes(line.as_bytes()) {
        return 1;
    }
    if !flush_stderr() {
        return 1;
    }
    2
}

fn emit_json(text: &str, exit: i32) -> i32 {
    if !emit_stdout_bytes(text.as_bytes()) {
        return 1;
    }
    exit
}

fn emit_stderr_then_json(
    stored: &[(Diagnostic, String)],
    profile: Option<&active_core::secret::SecretProfile>,
    detail: Option<&str>,
    json: &str,
    exit: i32,
) -> i32 {
    for (d, fallback) in stored {
        let line = format_diagnostic_line(d, fallback, profile);
        if !emit_stderr_bytes(line.as_bytes()) {
            return 1;
        }
    }
    if let Some(detail) = detail {
        if !emit_stderr_bytes(detail.as_bytes()) {
            return 1;
        }
    }
    if !flush_stderr() {
        return 1;
    }
    emit_json(json, exit)
}

fn unverifiable_json(reason: &str) -> String {
    let mut text = active_core::envelope::canonical_json(&serde_json::json!({
        "reason": reason,
        "state": "unverifiable",
    }));
    text.push('\n');
    text
}

fn record_stdout(generation: i64, state_name: &str) -> String {
    let mut text = active_core::envelope::canonical_json(&serde_json::json!({
        "generation": generation,
        "state": state_name,
    }));
    text.push('\n');
    text
}

fn lock_path_for(state: &Path) -> PathBuf {
    let identity = canonical_identity(state);
    let mut path = identity.as_os_str().to_owned();
    path.push(".lock");
    PathBuf::from(path)
}

fn derived_lock_identity(state: &Path) -> PathBuf {
    lock_path_for(state)
}

fn meta_is_link_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn lock_path_is_nonregular(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta_is_link_or_reparse(&meta) || !meta.file_type().is_file(),
        Err(_) => false,
    }
}

fn exists_lstat(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn alias_line(output: &str, protected: &str, cannot_prove: bool) -> String {
    if cannot_prove {
        format!(
            "Error: refusing aliased state output path: cannot prove {output} is distinct from {protected}\n"
        )
    } else {
        format!("Error: refusing aliased state output path: {output} aliases {protected}\n")
    }
}

/// Pure pair verdict over already-gathered metadata: canonical identities
/// equal -> alias; both present and file identities equal -> alias;
/// non-NotFound metadata failure or both present with an unknown file
/// identity -> cannot-prove-distinct. `Some(true)` = alias, `Some(false)`
/// = cannot prove, `None` = distinct.
fn pair_verdict_pure(
    canonical_equal: bool,
    out_meta: crate::IdentityMeta,
    protected_meta: crate::IdentityMeta,
    out_id: Option<(u64, u64)>,
    protected_id: Option<(u64, u64)>,
) -> Option<bool> {
    if canonical_equal {
        return Some(true);
    }
    if out_meta == crate::IdentityMeta::Failed || protected_meta == crate::IdentityMeta::Failed {
        return Some(false);
    }
    if out_meta == crate::IdentityMeta::Present && protected_meta == crate::IdentityMeta::Present {
        match (out_id, protected_id) {
            (Some(left), Some(right)) if left == right => return Some(true),
            (Some(_), Some(_)) => {}
            _ => return Some(false),
        }
    }
    None
}

fn pair_verdict(
    output: &Path,
    protected: &Path,
    output_role: &str,
    protected_role: &str,
) -> Option<String> {
    let canonical_equal =
        identities_equal(&canonical_identity(output), &canonical_identity(protected));
    let out_meta = crate::identity_meta(output);
    let protected_meta = crate::identity_meta(protected);
    let out_id = if out_meta == crate::IdentityMeta::Present {
        crate::state_file_identity(output)
    } else {
        None
    };
    let protected_id = if protected_meta == crate::IdentityMeta::Present {
        crate::state_file_identity(protected)
    } else {
        None
    };
    match pair_verdict_pure(
        canonical_equal,
        out_meta,
        protected_meta,
        out_id,
        protected_id,
    ) {
        Some(true) => Some(alias_line(output_role, protected_role, false)),
        Some(false) => Some(alias_line(output_role, protected_role, true)),
        None => None,
    }
}

/// Pure head verdict over already-gathered metadata: a link/reparse head
/// is refused unfollowed, a regular file with more than one hard link is
/// refused, and a regular file whose link count cannot be read is refused
/// fail-closed. `None` = clear.
fn head_verdict_pure(
    is_link_or_reparse: bool,
    is_file: bool,
    link_count: Option<u32>,
) -> Option<&'static str> {
    if is_link_or_reparse {
        return Some(HEAD_SYMLINK_LINE);
    }
    if is_file {
        match link_count {
            None => return Some(HEAD_LINK_UNKNOWN_LINE),
            Some(links) if links > 1 => return Some(HEAD_HARDLINK_LINE),
            Some(_) => {}
        }
    }
    None
}

fn state_windows_component_refusal(path: &Path) -> Option<String> {
    windows_component_refusal_label("state head", path).map(|line| {
        format!(
            "{}\n",
            line.replacen(
                "Error: refusing aliased output path: ",
                "Error: refusing aliased state output path: ",
                1,
            )
        )
    })
}

struct AliasInputs<'a> {
    document: &'a Path,
    receipt: &'a Path,
    key: &'a Path,
    env_file: Option<&'a Path>,
    lockfile: Option<&'a Path>,
    envelope_trust: Option<&'a Path>,
}

impl<'a> AliasInputs<'a> {
    fn protected(&self) -> [(&'static str, Option<&'a Path>); 6] {
        [
            ("document", Some(self.document)),
            ("receipt", Some(self.receipt)),
            ("key", Some(self.key)),
            ("env-file", self.env_file),
            ("lockfile", self.lockfile),
            ("envelope-trust file", self.envelope_trust),
        ]
    }
}

fn state_alias_check(state: &Path, sidecar: &Path, inputs: &AliasInputs<'_>) -> Option<String> {
    if let Some(line) = state_windows_component_refusal(state) {
        return Some(line);
    }
    match std::fs::symlink_metadata(state) {
        Ok(meta) => {
            let is_link = meta_is_link_or_reparse(&meta);
            let is_file = meta.file_type().is_file();
            let links = if is_file && !is_link {
                crate::state_file_identity_with_links(state).map(|(_, links)| links)
            } else {
                None
            };
            if let Some(line) = head_verdict_pure(is_link, is_file, links) {
                return Some(line.to_string());
            }
        }
        // Only NotFound means an absent head (genesis, no link count to
        // judge). Any other metadata failure is fail-closed: the head may
        // exist and its link count is unreadable.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Some(HEAD_LINK_UNKNOWN_LINE.to_string()),
    }
    // The lock identity is derived only after the Windows component
    // refusal: canonicalising a reserved or ADS spelling must never
    // reach the OS resolver before the lexical check refuses it.
    let lock = derived_lock_identity(state);
    let outputs = [
        ("state head", state),
        ("state sidecar", sidecar),
        ("state lock", lock.as_path()),
    ];
    for (output_role, output) in outputs {
        for (protected_role, protected) in inputs.protected() {
            if let Some(protected) = protected {
                if let Some(line) = pair_verdict(output, protected, output_role, protected_role) {
                    return Some(line);
                }
            }
        }
    }
    let pairs = [
        ("state head", state, "state sidecar", sidecar),
        ("state head", state, "state lock", lock.as_path()),
        ("state sidecar", sidecar, "state lock", lock.as_path()),
    ];
    for (out_role, output, protected_role, protected) in pairs {
        if let Some(line) = pair_verdict(output, protected, out_role, protected_role) {
            return Some(line);
        }
    }
    None
}

fn state_archive_alias_check(
    archive_to_write: Option<&Path>,
    prunes: &[PathBuf],
    state: &Path,
    sidecar: &Path,
    lock: &Path,
    inputs: &AliasInputs<'_>,
) -> Option<String> {
    let check_one = |target: &Path| -> Option<String> {
        let mut protected = inputs.protected().to_vec();
        protected.extend([
            ("state head", Some(state)),
            ("state sidecar", Some(sidecar)),
            ("state lock", Some(lock)),
        ]);
        for (role, path) in protected {
            if let Some(path) = path {
                if let Some(line) = pair_verdict(target, path, "state archive", role) {
                    return Some(line);
                }
            }
        }
        None
    };
    if let Some(archive) = archive_to_write {
        if let Some(line) = check_one(archive) {
            return Some(line);
        }
    }
    for prune in prunes {
        if let Some(line) = check_one(prune) {
            return Some(line);
        }
        if let Some(archive) = archive_to_write {
            if let Some(line) = pair_verdict(prune, archive, "state archive", "state archive") {
                return Some(line);
            }
        }
    }
    None
}

/// Parse the canonical decimal generation from `<state>.<g>` suffix
/// bytes: non-empty, ASCII digits only, no leading zero.
fn canonical_generation_from_bytes(suffix: &[u8]) -> Option<u64> {
    if suffix.is_empty() || suffix.starts_with(b"0") || !suffix.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(suffix).ok()?.parse::<u64>().ok()
}

/// The generation of a directory entry named `<state>.<g>`, or `None`.
/// Off Windows the state final component is matched byte-exact (lossy
/// UTF-8 conversion could collapse distinct byte names onto U+FFFD); on
/// Windows the state component is compared under case folding while the
/// `.<g>` suffix stays exact.
fn archive_generation(entry_name: &std::ffi::OsStr, state_name: &std::ffi::OsStr) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let rest = entry_name
            .as_bytes()
            .strip_prefix(state_name.as_bytes())?
            .strip_prefix(b".")?;
        canonical_generation_from_bytes(rest)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let entry: Vec<u16> = entry_name.encode_wide().collect();
        let state: Vec<u16> = state_name.encode_wide().collect();
        if entry.len() <= state.len() {
            return None;
        }
        let (head, rest) = entry.split_at(state.len());
        if head != state.as_slice() {
            let head_text = String::from_utf16_lossy(head);
            let state_text = String::from_utf16_lossy(&state);
            if windows_ordinal_fold(&head_text) != windows_ordinal_fold(&state_text) {
                return None;
            }
        }
        if rest.first() != Some(&(b'.' as u16)) {
            return None;
        }
        let mut suffix = Vec::with_capacity(rest.len() - 1);
        for unit in &rest[1..] {
            if *unit > 0x7f {
                return None;
            }
            suffix.push(*unit as u8);
        }
        canonical_generation_from_bytes(&suffix)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let entry = entry_name.to_string_lossy();
        let state = state_name.to_string_lossy();
        let rest = entry.strip_prefix(state.as_ref())?.strip_prefix('.')?;
        canonical_generation_from_bytes(rest.as_bytes())
    }
}

/// One scan of the head's parent directory: existing `<state>.<g>`
/// targets with `1 <= g <= generation - 9`, canonical decimal only,
/// sorted ascending by generation (entry-name bytes breaking ties).
/// Any read or entry error fails the whole scan.
fn enumerate_prunes(state: &Path, generation: i64) -> std::io::Result<Vec<PathBuf>> {
    let limit = generation - MAX_PRUNE_GENERATION;
    let parent = match state.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Some(name) = state.file_name() else {
        return Ok(Vec::new());
    };
    if name.is_empty() || limit < 1 {
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(parent)?;
    let mut found: Vec<(u64, std::ffi::OsString, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let entry_name = entry.file_name();
        let Some(value) = archive_generation(&entry_name, name) else {
            continue;
        };
        if value == 0 || value > limit as u64 {
            continue;
        }
        found.push((value, entry_name, entry.path()));
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(found.into_iter().map(|(_, _, path)| path).collect())
}

fn canonical_archive_name(state: &Path, generation: u64) -> PathBuf {
    let mut path = state.as_os_str().to_owned();
    path.push(format!(".{generation}"));
    PathBuf::from(path)
}

struct LockHandle {
    file: std::fs::File,
    released: bool,
}

impl LockHandle {
    fn release(&mut self) {
        if !self.released {
            let _ = self.file.unlock();
            self.released = true;
        }
    }
}

impl Drop for LockHandle {
    fn drop(&mut self) {
        self.release();
    }
}

enum LockAttempt {
    Acquired(LockHandle),
    Refused(String),
}

/// Pure lock-error mapping: `WouldBlock` polls, an interrupted `try_lock`
/// retries inside the same deadline, any other `try_lock` error refuses
/// immediately with the acquire line, and any open error refuses with the
/// open line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockDecision {
    Acquired,
    Poll,
    Retry,
    Refuse(&'static str),
}

fn lock_decision(result: Result<(), std::fs::TryLockError>) -> LockDecision {
    match result {
        Ok(()) => LockDecision::Acquired,
        Err(std::fs::TryLockError::WouldBlock) => LockDecision::Poll,
        Err(std::fs::TryLockError::Error(error))
            if error.kind() == std::io::ErrorKind::Interrupted =>
        {
            LockDecision::Retry
        }
        Err(_) => LockDecision::Refuse(LOCK_ACQUIRE_LINE),
    }
}

fn lock_open_refusal(_error: &std::io::Error) -> &'static str {
    LOCK_OPEN_LINE
}

fn acquire_lock(state: &Path) -> LockAttempt {
    if let Some(parent) = state.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return LockAttempt::Refused(ABSENT_PARENT_LOCK_LINE.to_string());
        }
    }
    let lock_path = derived_lock_identity(state);
    if lock_path_is_nonregular(&lock_path) {
        return LockAttempt::Refused(LOCK_NONREGULAR_LINE.to_string());
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
    {
        Ok(file) => file,
        Err(error) => return LockAttempt::Refused(lock_open_refusal(&error).to_string()),
    };
    let deadline = std::time::Instant::now()
        .checked_add(std::time::Duration::from_millis(STATE_LOCK_WAIT_MS))
        .unwrap_or_else(std::time::Instant::now);
    loop {
        match lock_decision(file.try_lock()) {
            LockDecision::Acquired => {
                return LockAttempt::Acquired(LockHandle {
                    file,
                    released: false,
                });
            }
            LockDecision::Poll | LockDecision::Retry => {
                if std::time::Instant::now() >= deadline {
                    return LockAttempt::Refused(TIMEOUT_LOCK_LINE.to_string());
                }
                std::thread::sleep(std::time::Duration::from_millis(STATE_LOCK_POLL_MS));
            }
            LockDecision::Refuse(line) => return LockAttempt::Refused(line.to_string()),
        }
    }
}

fn write_atomic(path: &Path, bytes: &[u8], role: &str) -> Result<(), String> {
    let mut prepared =
        crate::prepare_write_replace_link(path, bytes).map_err(|_| plain_io(role, false))?;
    crate::publish_state(&mut prepared, path).map_err(|_| plain_io(role, false))
}

// ------------------------------------------------------------------
// Receipt parsing and shape (record steps (2b) and (3))
// ------------------------------------------------------------------

struct ParsedReceipt {
    envelope: Option<Value>,
    /// The raw `envelope.payload` JSON subtree of a JSON receipt, carried
    /// undecoded so step (6) compares its canonical JSON directly with
    /// `value_to_json(&redacted)` (a non-canonical wire-key spelling or a
    /// blob wrapper with extra members never round-trips into a match).
    /// None for Active-syntax receipts, whose payload is compared as an
    /// Active value through `value_to_json`.
    raw_payload: Option<serde_json::Value>,
    /// A syntactically valid receipt that is not an envelope document
    /// (JSON non-object or malformed reserved wrapper, Active root
    /// without an `envelope` table): a step-(3) shape failure that must
    /// not beat the document parse diagnostics.
    shape_error: Option<String>,
    stored: Vec<(Diagnostic, String)>,
    errors: Vec<Diagnostic>,
}

/// Receipt parse-budget admission shared by the JSON and Active receipt
/// paths: the process parse globals (`--max-input-bytes`,
/// `--parse-wall-ms`) resolve once, and the wall bound is the parser's
/// own size-scaled rule (base + 30 ms/KiB; 0 disables; targets without
/// a monotonic clock are exempt).
struct ReceiptParseLimits {
    max_input_bytes: usize,
    wall_budget_ms: u64,
    anchor: Option<std::time::Instant>,
}

impl ReceiptParseLimits {
    fn for_input(len: usize) -> Self {
        let options = crate::with_parse_limits(active_core::ParseOptions::default());
        let wall_budget_ms = active_core::parser::parse_wall_budget_ms(options.max_wall_ms, len);
        let anchor = if options.max_wall_ms == 0 || !active_core::eval::Budget::wall_supported() {
            None
        } else {
            Some(std::time::Instant::now())
        };
        Self {
            max_input_bytes: options.max_input_bytes,
            wall_budget_ms,
            anchor,
        }
    }

    fn wall_exceeded(&self) -> bool {
        self.anchor.is_some_and(|anchor| {
            anchor
                .checked_add(std::time::Duration::from_millis(self.wall_budget_ms))
                .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        })
    }
}

fn parse_receipt(bytes: &[u8], name: &str, reported_len: u64) -> ParsedReceipt {
    // Parse globals apply per parse: the receipt is its own parse input
    // and the 4 MiB default is E029, independent of the fixed state cap.
    // `reported_len` is the receipt's actual size (the bounded read stops
    // at cap + 1 bytes, so the trip message reports the file's real
    // length, never the truncated read).
    let limits = ReceiptParseLimits::for_input(bytes.len());
    let max_bytes = limits.max_input_bytes;
    if max_bytes != 0 && bytes.len() > max_bytes {
        let message = if max_bytes == usize::MAX {
            format!("parse budget exceeded: input is {reported_len} bytes")
        } else {
            format!(
                "parse budget exceeded: input is {reported_len} bytes; the limit is {max_bytes}"
            )
        };
        return ParsedReceipt {
            envelope: None,
            raw_payload: None,
            shape_error: None,
            stored: Vec::new(),
            errors: vec![diag("E029", message)],
        };
    }
    let first = bytes.iter().position(|b| !b.is_ascii_whitespace());
    // A receipt is JSON whenever the whole input is a syntactically valid
    // JSON value; any valid JSON root that is not an object is the
    // deferred step-(3) shape failure, never an Active parse error at
    // step (2b). A `{`-starting input that is not valid JSON stays a
    // receipt parse error; everything else parses as Active syntax.
    let json_attempt = state::parse_state_json_value(bytes);
    if limits.wall_exceeded() {
        let message = format!(
            "parse budget exceeded: the {} ms parse wall budget was reached",
            limits.wall_budget_ms
        );
        return ParsedReceipt {
            envelope: None,
            raw_payload: None,
            shape_error: None,
            stored: Vec::new(),
            errors: vec![diag("E029", message)],
        };
    }
    match json_attempt {
        Ok(json) => {
            // Carry the raw payload JSON for the step-(6) canonical
            // comparison and decode only the rest of the envelope, so a
            // non-canonical payload spelling is E044 at step (6), never
            // a decode refusal at step (3).
            let raw_payload = json.get("payload").cloned();
            let envelope_json = match json {
                serde_json::Value::Object(mut map) => {
                    map.remove("payload");
                    serde_json::Value::Object(map)
                }
                other => other,
            };
            return match active_core::convert::json_value::json_to_value(&envelope_json) {
                Ok(value @ Value::Table(_)) => ParsedReceipt {
                    envelope: Some(value),
                    raw_payload,
                    shape_error: None,
                    stored: Vec::new(),
                    errors: Vec::new(),
                },
                Ok(_) => ParsedReceipt {
                    envelope: None,
                    raw_payload: None,
                    shape_error: Some("envelope receipt must be a JSON object".to_string()),
                    stored: Vec::new(),
                    errors: Vec::new(),
                },
                Err(message) => ParsedReceipt {
                    envelope: None,
                    raw_payload: None,
                    shape_error: Some(format!(
                        "envelope receipt carries a malformed reserved wrapper: {message}"
                    )),
                    stored: Vec::new(),
                    errors: Vec::new(),
                },
            };
        }
        Err(_) if matches!(first.map(|i| bytes[i]), Some(b'{')) => {
            let message = if std::str::from_utf8(bytes).is_err() {
                "envelope receipt is not valid UTF-8"
            } else {
                "envelope receipt is not valid JSON"
            };
            return ParsedReceipt {
                envelope: None,
                raw_payload: None,
                shape_error: None,
                stored: Vec::new(),
                errors: vec![diag("E042", message)],
            };
        }
        Err(_) => {}
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            return ParsedReceipt {
                envelope: None,
                raw_payload: None,
                shape_error: None,
                stored: Vec::new(),
                errors: vec![diag("E042", "envelope receipt is not valid UTF-8")],
            };
        }
    };
    let options = crate::with_parse_limits(active_core::ParseOptions {
        resilient: false,
        enable_includes: false,
        allow_parent_escapes: false,
        ..active_core::ParseOptions::default()
    });
    let (module, parse_errors) = active_core::parser::parse_recovering(text, name, options);
    let mut stored = Vec::new();
    let mut errors = Vec::new();
    let mut seen = HashSet::new();
    for d in module
        .diagnostics
        .iter()
        .chain(module.healing.iter())
        .chain(parse_errors.iter())
    {
        if !seen.insert(diag_key(d)) {
            continue;
        }
        if d.severity == Severity::Error {
            errors.push(d.clone());
        } else {
            stored.push((d.clone(), name.to_string()));
        }
    }
    if !errors.is_empty() {
        return ParsedReceipt {
            envelope: None,
            raw_payload: None,
            shape_error: None,
            stored,
            errors,
        };
    }
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.envelope_gate = None;
    engine.capabilities = CapabilitySet::all();
    // The receipt's payload is already the redacted marker; record
    // verifies the taint claim against the document's recomputation at
    // step (6), so the receiver-side E035 post-check does not apply here.
    engine.verify_envelope_taint = false;
    match engine.evaluate(&module) {
        Ok((value, diags)) => {
            for d in diags {
                if d.severity != Severity::Error {
                    store_diag(&mut stored, &d, name);
                }
            }
            match value {
                Value::Table(root) => match root.get("envelope") {
                    Some(envelope @ Value::Table(_)) => ParsedReceipt {
                        envelope: Some(envelope.clone()),
                        raw_payload: None,
                        shape_error: None,
                        stored,
                        errors: Vec::new(),
                    },
                    _ => ParsedReceipt {
                        envelope: None,
                        raw_payload: None,
                        shape_error: Some(
                            "envelope receipt document has no envelope table".to_string(),
                        ),
                        stored,
                        errors: Vec::new(),
                    },
                },
                _ => ParsedReceipt {
                    envelope: None,
                    raw_payload: None,
                    shape_error: Some("envelope receipt document root is not a table".to_string()),
                    stored,
                    errors: Vec::new(),
                },
            }
        }
        Err(error) => {
            let mut errors = eval_error_diags(&error);
            if errors.is_empty() {
                errors.push(diag(error.code(), error.to_string()));
            }
            ParsedReceipt {
                envelope: None,
                raw_payload: None,
                shape_error: None,
                stored,
                errors,
            }
        }
    }
}

fn eval_error_diags(error: &EvalError) -> Vec<Diagnostic> {
    match error {
        EvalError::ValidationFailed { diagnostics } => diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .cloned()
            .collect(),
        _ => Vec::new(),
    }
}

fn eval_error_lines(
    error: &EvalError,
    profile: Option<&active_core::secret::SecretProfile>,
) -> Vec<String> {
    match error {
        EvalError::ValidationFailed { diagnostics } => {
            let mut lines: Vec<String> = diagnostics
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .map(|d| refusal_line(&d.code, &d.message, profile))
                .collect();
            if lines.is_empty() {
                lines.push(refusal_line(error.code(), &error.to_string(), profile));
            }
            lines
        }
        other => vec![refusal_line(other.code(), &other.to_string(), profile)],
    }
}

struct ReceiptInfo {
    receipt_table: Value,
    receipt_profile: Option<String>,
    schema_version: Option<String>,
    schema_version_malformed: bool,
    budget: active_core::Budget,
    mode_str: &'static str,
    budget_profile: String,
    result: String,
}

fn is_sha256_lower(text: &str) -> bool {
    text.len() == 71
        && text.starts_with("sha256:")
        && text[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_receipt_shape(envelope: &Value) -> Result<ReceiptInfo, (&'static str, String)> {
    let Value::Table(fields) = envelope else {
        return Err(("E042", "envelope must be a table".to_string()));
    };
    match fields.get("version") {
        Some(Value::String(version)) if version == "2.0.0" => {}
        _ => {
            return Err(("E042", "envelope version must be 2.0.0".to_string()));
        }
    }
    let receipt = match fields.get("receipt") {
        Some(Value::Table(receipt)) => receipt,
        _ => {
            return Err(("E042", "envelope v2 requires a `receipt` table".to_string()));
        }
    };
    match receipt.get("outcome") {
        Some(Value::String(outcome)) if outcome == "clean" => {}
        _ => {
            return Err((
                "E042",
                "envelope.receipt.outcome must be \"clean\"".to_string(),
            ));
        }
    }
    let result = match (fields.get("result"), receipt.get("result")) {
        (Some(Value::String(left)), Some(Value::String(right)))
            if is_sha256_lower(left) && is_sha256_lower(right) && left == right =>
        {
            left.clone()
        }
        _ => {
            return Err((
                "E042",
                "envelope.result and envelope.receipt.result must be equal sha256 digests"
                    .to_string(),
            ));
        }
    };
    let budget_table = match receipt.get("budget") {
        Some(Value::Table(budget)) => budget,
        _ => {
            return Err((
                "E042",
                "envelope.receipt.budget must be a table of seven limits".to_string(),
            ));
        }
    };
    const BUDGET_KEYS: [&str; 7] = [
        "nodes",
        "depth",
        "array_len",
        "keys",
        "wall_ms",
        "value_size",
        "total_size",
    ];
    if budget_table.len() != BUDGET_KEYS.len()
        || budget_table
            .keys()
            .any(|k| !BUDGET_KEYS.contains(&k.as_str()))
    {
        return Err((
            "E042",
            "envelope.receipt.budget must carry exactly its seven limits".to_string(),
        ));
    }
    let limit = |key: &str| -> Result<u64, (&'static str, String)> {
        match budget_table.get(key) {
            Some(Value::Int(value)) if *value >= 1 => Ok(*value as u64),
            _ => Err((
                "E042",
                "envelope.receipt.budget limits must be positive integers".to_string(),
            )),
        }
    };
    let budget = active_core::Budget {
        max_nodes: limit("nodes")?,
        max_depth: limit("depth")?,
        max_array_len: limit("array_len")?,
        max_keys: limit("keys")?,
        max_wall_ms: limit("wall_ms")?,
        max_value_size: limit("value_size")?,
        max_total_value_size: limit("total_size")?,
    };
    let mode_str = match receipt.get("mode") {
        Some(Value::String(mode)) if mode == "config" => "config",
        Some(Value::String(mode)) if mode == "data" => "data",
        _ => {
            return Err((
                "E042",
                "envelope.receipt.mode must be config or data".to_string(),
            ));
        }
    };
    let receipt_profile = match receipt.get("profile") {
        None => None,
        Some(Value::String(profile)) if !profile.is_empty() => Some(profile.clone()),
        _ => {
            return Err((
                "E042",
                "envelope.receipt.profile must be a non-empty string".to_string(),
            ));
        }
    };
    let (schema_version, schema_version_malformed) = match receipt.get("schema_version") {
        None => (None, false),
        Some(Value::String(version)) if !version.is_empty() => (Some(version.clone()), false),
        Some(_) => (None, true),
    };
    let budget_profile = match active_core::envelope::v2_budget_profile(fields) {
        Ok(label) => label,
        Err(error) => {
            let message = match &error {
                EvalError::ValidationFailed { diagnostics } => diagnostics
                    .first()
                    .map(|d| d.message.clone())
                    .unwrap_or_else(|| error.to_string()),
                other => other.to_string(),
            };
            return Err(("E043", message));
        }
    };
    Ok(ReceiptInfo {
        receipt_table: Value::Table(receipt.clone()),
        receipt_profile,
        schema_version,
        schema_version_malformed,
        budget,
        mode_str,
        budget_profile,
        result,
    })
}

fn state_engine(
    profile_override: Option<String>,
    budget: active_core::Budget,
    env: Option<&EnvFile>,
) -> Engine {
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.profile_override = profile_override;
    engine.budget = budget;
    // The state tool is the caller: evaluation runs with all ordinary
    // capabilities. The explicit record (3a) and show (8) E049 gates are
    // the sole authority gates for read-secrets.
    engine.capabilities = CapabilitySet::all();
    if let Some(env) = env {
        let mut map = std::collections::HashMap::new();
        for (name, value) in &env.values {
            map.insert(name.clone(), value.clone());
        }
        engine.env = map;
    }
    engine
}

fn effect_contains_secret(union: &serde_json::Value) -> bool {
    match union {
        serde_json::Value::Object(map) => map
            .get("set")
            .and_then(|set| set.as_array())
            .map(|names| {
                names
                    .iter()
                    .any(|name| name.as_str() == Some("contains-secret"))
            })
            .unwrap_or(false),
        // `"unknown"`: fail closed, the document may carry a secret.
        _ => true,
    }
}

fn lockfile_path_spelling(lockfile: &Path, document: &Path) -> String {
    let canonical_lock =
        std::fs::canonicalize(lockfile).unwrap_or_else(|_| canonical_identity(lockfile));
    let doc_dir = match document.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let canonical_dir =
        std::fs::canonicalize(doc_dir).unwrap_or_else(|_| canonical_identity(doc_dir));
    match strip_prefix_components(&canonical_lock, &canonical_dir) {
        Some(rest) if !rest.as_os_str().is_empty() => rest.to_string_lossy().replace('\\', "/"),
        _ => canonical_lock.to_string_lossy().into_owned(),
    }
}

// ------------------------------------------------------------------
// Record
// ------------------------------------------------------------------

fn run_record(args: RecordArgs) -> i32 {
    let RecordArgs {
        document,
        receipt,
        key,
        kid,
        expires,
        lockfile,
        env_file,
        state_path,
        reason,
        envelope_trust,
        allow_secret_hash,
        held,
    } = args;
    let state = state_path_for(&document, state_path.as_ref());
    let sidecar = active_core::sign::sidecar_path_for(&state);
    let state_name = state.to_string_lossy().into_owned();
    let document_name = document.to_string_lossy().into_owned();
    let receipt_name = receipt.to_string_lossy().into_owned();
    let mut stored: Vec<(Diagnostic, String)> = Vec::new();

    // Step (2): document and receipt reads (roles-only plain lines).
    // The document probe reads one byte; the receipt read is bounded by
    // the parse-global input cap (+1 to detect E029) instead of loading
    // an arbitrarily large file first.
    if !probe_readable_file(&document) {
        return refuse_plain(&[], None, &plain_io("document", true));
    }
    let receipt_cap =
        crate::with_parse_limits(active_core::ParseOptions::default()).max_input_bytes;
    let receipt_bytes = match read_capped_file(&receipt, receipt_cap) {
        Ok(bytes) => bytes,
        Err(_) => return refuse_plain(&[], None, &plain_io("receipt", true)),
    };
    // The bounded read stops at cap + 1 bytes; report the file's actual
    // length in the E029 trip message (metadata, falling back to the
    // read length when the file vanished between read and stat).
    let receipt_len = if receipt_cap != usize::MAX && receipt_bytes.len() > receipt_cap {
        std::fs::metadata(&receipt)
            .map(|meta| meta.len())
            .unwrap_or(receipt_bytes.len() as u64)
    } else {
        receipt_bytes.len() as u64
    };

    // Step (2a): lockfile bytes (streamed hash), envelope-trust load
    // (Ordinary), expires.
    let lockfile_record: Option<(String, String)> = match &lockfile {
        Some(path) => {
            let hash = match hash_lockfile(path) {
                Ok(hash) => hash,
                Err(_) => return refuse_plain(&[], None, &plain_io("lockfile", true)),
            };
            Some((hash, lockfile_path_spelling(path, &document)))
        }
        None => None,
    };
    let trust_loaded: Option<active_core::sign::TrustedKeys> = match &envelope_trust {
        Some(path) => {
            let text = match read_side_text(path) {
                Some(text) => text,
                None => {
                    return refuse_plain(&[], None, &plain_io("envelope-trust file", true));
                }
            };
            match active_core::sign::load_trusted_keys_mode(
                &text,
                active_core::sign::TrustedKeysMode::Ordinary,
            ) {
                Ok(trust) => Some(trust),
                Err(reason) => {
                    return refuse_with(&[], None, &[refusal_line("E032", &reason, None)]);
                }
            }
        }
        None => None,
    };
    if let Some(expires) = expires.as_deref() {
        if !active_core::sign::valid_expiry(expires) {
            return usage_refusal(
                &[],
                None,
                "Error: refusing to sign with a malformed expiry (want YYYY-MM-DD)\n",
            );
        }
    }

    // Step (2b): parse the receipt first, then the document.
    let receipt_parse = parse_receipt(&receipt_bytes, &receipt_name, receipt_len);
    stored.extend(receipt_parse.stored.iter().cloned());
    if !receipt_parse.errors.is_empty() {
        let lines: Vec<String> = receipt_parse
            .errors
            .iter()
            .map(|d| refusal_line(&d.code, &d.message, None))
            .collect();
        return refuse_with(&stored, None, &lines);
    }
    let parse_options = crate::with_parse_limits(active_core::ParseOptions {
        resilient: false,
        allow_parent_escapes: false,
        ..active_core::ParseOptions::default()
    });
    let (mut module, parse_diags) =
        match active_core::parser::parse_file_recovering(&document, parse_options) {
            Ok(pair) => pair,
            Err(diags) => {
                let mut lines = Vec::new();
                for d in &diags {
                    if d.severity == Severity::Error {
                        lines.push(refusal_line(&d.code, &d.message, None));
                    } else {
                        store_diag(&mut stored, d, &document_name);
                    }
                }
                if lines.is_empty() {
                    lines.push(refusal_line("E017", "cannot read document", None));
                }
                return refuse_with(&stored, None, &lines);
            }
        };
    let mut parse_errors: Vec<Diagnostic> = Vec::new();
    let mut seen = HashSet::new();
    for d in module
        .diagnostics
        .iter()
        .chain(module.healing.iter())
        .chain(parse_diags.iter())
    {
        if !seen.insert(diag_key(d)) {
            continue;
        }
        if d.severity == Severity::Error {
            parse_errors.push(d.clone());
        } else {
            store_diag(&mut stored, d, &document_name);
        }
    }
    if !parse_errors.is_empty() {
        let lines: Vec<String> = parse_errors
            .iter()
            .map(|d| refusal_line(&d.code, &d.message, None))
            .collect();
        return refuse_with(&stored, None, &lines);
    }

    // Step (3): receipt shape (E042), budget-profile label last (E043).
    // A syntactically valid receipt that is not an envelope document is
    // a shape failure here, after the document parse diagnostics.
    let envelope_value = match receipt_parse.envelope {
        Some(envelope) => envelope,
        None => {
            let message = receipt_parse
                .shape_error
                .unwrap_or_else(|| "envelope receipt document has no envelope table".to_string());
            return refuse_with(&stored, None, &[refusal_line("E042", &message, None)]);
        }
    };
    let shape = match validate_receipt_shape(&envelope_value) {
        Ok(shape) => shape,
        Err((code, message)) => {
            return refuse_with(&stored, None, &[refusal_line(code, &message, None)]);
        }
    };
    let Value::Table(envelope_fields) = &envelope_value else {
        return refuse_with(
            &stored,
            None,
            &[refusal_line("E042", "envelope must be a table", None)],
        );
    };

    // Step (3a): conditional read-secrets gate.
    let module_env_or_secret = module
        .arena
        .iter()
        .any(|node| matches!(node, Node::Env { .. } | Node::Secret { .. }));
    let tainted_claim_true = matches!(envelope_fields.get("tainted"), Some(Value::Bool(true)));
    if (module_env_or_secret || tainted_claim_true) && !held.contains(Capability::ReadSecrets) {
        return refuse_plain(
            &stored,
            None,
            "[Error] E049: capability 'read-secrets' is not granted\n",
        );
    }

    // Step (3b): read --key, then parse --env-file.
    let key_bytes = match read_side_bytes(&key) {
        Ok(bytes) => bytes,
        Err(StateReadError::Oversize) => {
            return refuse_plain(&stored, None, "Error: malformed key\n");
        }
        Err(StateReadError::Io) => {
            return refuse_plain(&stored, None, &plain_io("key", true));
        }
    };
    let key_text = match String::from_utf8(key_bytes) {
        Ok(text) => text,
        Err(_) => return refuse_plain(&stored, None, "Error: malformed key\n"),
    };
    let signing_key = match active_core::sign::load_secret_key(&key_text) {
        Ok(key) => key,
        Err(_) => return refuse_plain(&stored, None, "Error: malformed key\n"),
    };
    let env_snapshot: Option<EnvFile> = match &env_file {
        Some(path) => {
            let bytes = match read_side_bytes(path) {
                Ok(bytes) => bytes,
                Err(StateReadError::Oversize) => {
                    return refuse_plain(
                        &stored,
                        None,
                        &env_file_error_line(&EnvFileError { line: None }),
                    );
                }
                Err(StateReadError::Io) => {
                    return refuse_plain(&stored, None, &plain_io("env-file", true));
                }
            };
            match parse_env_file_bytes(&bytes) {
                Ok(env) => Some(env),
                Err(error) => {
                    return refuse_plain(&stored, None, &env_file_error_line(&error));
                }
            }
        }
        None => None,
    };

    // Step (4): Node::Env without --env-file.
    if env_file.is_none()
        && module
            .arena
            .iter()
            .any(|node| matches!(node, Node::Env { .. }))
    {
        return refuse_with(
            &stored,
            None,
            &[refusal_line(
                "E042",
                "a document with env reads requires --env-file",
                None,
            )],
        );
    }

    // Step (5): evaluation. The on-disk document is evaluated under the
    // receipt's mode (`module.mode` = `receipt.mode`); the document's own
    // parsed mode is saved and compared at step (6) (mismatch E044).
    let doc_mode_parsed = module.mode;
    module.mode = match shape.mode_str {
        "data" => Mode::Data,
        _ => Mode::Config,
    };
    let engine = state_engine(
        shape.receipt_profile.clone(),
        shape.budget,
        env_snapshot.as_ref(),
    );
    let evaluated = engine.evaluate_with_reads_and_provenance(&module);
    // The runtime seeds are returned even when the walk fails, so a
    // failing evaluation's diagnostics are redacted under the same
    // profile the success path uses (no-profile suppression only when
    // the profile is truncated).
    let profile =
        active_core::secret::SecretProfile::for_engine(&module, &engine, &evaluated.seeds);
    let truncated = profile_is_truncated(&profile);
    let eff: Option<&active_core::secret::SecretProfile> =
        if truncated { None } else { Some(&profile) };
    let (value, eval_diags) = match evaluated.outcome {
        Ok(pair) => pair,
        Err(error) => {
            if let EvalError::ValidationFailed { diagnostics } = &error {
                for d in diagnostics {
                    if d.severity != Severity::Error
                        && !stored.iter().any(|(s, _)| diag_key(s) == diag_key(d))
                    {
                        stored.push((d.clone(), document_name.clone()));
                    }
                }
            }
            for warning in error.attached_warnings() {
                if !stored.iter().any(|(s, _)| diag_key(s) == diag_key(warning)) {
                    stored.push((warning.clone(), document_name.clone()));
                }
            }
            let lines = eval_error_lines(&error, eff);
            return refuse_with(&stored, eff, &lines);
        }
    };
    for d in &eval_diags {
        if d.severity != Severity::Error {
            store_diag(&mut stored, d, &document_name);
        }
    }
    let redacted = active_core::convert::redact_value(&profile, &value).into_value();
    let tainted = active_core::envelope::payload_tainted(&redacted);
    let schema_version = active_core::envelope::document_schema_version(&module);
    let env_names = evaluated.env_reads.names();

    // Step (6): receipt mismatch intra-order. The document's own parsed
    // mode is compared with the receipt mode evaluation ran under.
    let doc_mode = match doc_mode_parsed {
        Mode::Config => "config",
        Mode::Data => "data",
    };
    if shape.mode_str != doc_mode {
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E044",
                "receipt mode does not match the document mode",
                eff,
            )],
        );
    }
    let claimed_taint = match envelope_fields.get("tainted") {
        Some(Value::Bool(claim)) => *claim,
        _ => {
            return refuse_with(
                &stored,
                eff,
                &[refusal_line(
                    "E035",
                    "envelope.tainted must be a boolean claim",
                    eff,
                )],
            );
        }
    };
    if claimed_taint != tainted {
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E035",
                "envelope.tainted does not match the evaluated payload",
                eff,
            )],
        );
    }
    if shape.schema_version_malformed || shape.schema_version != schema_version {
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E044",
                "receipt schema_version does not match the document schema",
                eff,
            )],
        );
    }
    if shape.receipt_profile.is_none()
        && active_core::secret::active_profile_selector_present(&module)
    {
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E044",
                "receipt profile is absent but the document carries an active_profile selector",
                eff,
            )],
        );
    }
    // Profile-selector E044: a receipt profile must resolve to a
    // document profile. The evaluator reports an unresolvable selector
    // (unknown override, non-table root, non-string selector) as W002
    // and falls back to the base tree; recording that would sign a state
    // show immediately refuses as document-unverifiable.
    if eval_diags.iter().any(|d| d.code == "W002") {
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E044",
                "receipt profile does not resolve to a document profile",
                eff,
            )],
        );
    }
    let computed = active_core::envelope::bound_content_hash(
        &redacted,
        schema_version.as_deref(),
        shape.receipt_profile.as_deref(),
        &shape.budget,
        module.mode,
        Some(&shape.budget_profile),
        tainted,
    );
    if computed != shape.result {
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E044",
                "envelope.result does not match the recomputed bound content hash",
                eff,
            )],
        );
    }
    // Canonical JSON equality against the receipt's payload: a JSON
    // receipt compares its raw payload subtree (never a decoded round
    // trip, which could collapse a non-canonical wire key or a blob
    // wrapper with extra members into a match); an Active receipt
    // compares its payload value through value_to_json.
    let redacted_json = active_core::convert::value_to_json(&redacted);
    let payload_ok = match (&receipt_parse.raw_payload, envelope_fields.get("payload")) {
        (Some(raw), _) => {
            active_core::envelope::canonical_json(&redacted_json)
                == active_core::envelope::canonical_json(raw)
        }
        (None, Some(payload)) => {
            active_core::envelope::canonical_json(&redacted_json)
                == active_core::envelope::canonical_json(&active_core::convert::value_to_json(
                    payload,
                ))
        }
        (None, None) => false,
    };
    if !payload_ok {
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E044",
                "envelope.payload does not match the redacted evaluated value",
                eff,
            )],
        );
    }

    // Step (7): sender shape E043 then validity E045.
    let receipt_sender: Option<String> = match envelope_fields.get("sender") {
        None => None,
        Some(sender) => {
            match check_sender(
                sender,
                &shape.receipt_table,
                &shape.result,
                envelope_fields
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("2.0.0"),
                trust_loaded.as_ref(),
                eff,
                tainted,
            ) {
                Ok(id) => Some(id),
                Err(line) => return refuse_with(&stored, eff, &[line]),
            }
        }
    };

    // Step (8): secret-hash gate E042.
    let effects = active_core::effects::effect_map(
        &module,
        &evaluated.layers,
        Some(&evaluated.merges),
        Some(&profile),
    );
    let contains_secret = effect_contains_secret(&effects.union_json());
    if contains_secret && !allow_secret_hash {
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E042",
                "a secret-bearing document requires --allow-secret-hash",
                eff,
            )],
        );
    }
    let secret_hash_allowed = allow_secret_hash && contains_secret;

    // Step (9): lock acquisition.
    let lock_handle = match acquire_lock(&state) {
        LockAttempt::Acquired(handle) => handle,
        LockAttempt::Refused(line) => return refuse_plain(&stored, eff, &line),
    };

    // Step (10): full aliasing recheck under the lock.
    let alias_inputs = AliasInputs {
        document: &document,
        receipt: &receipt,
        key: &key,
        env_file: env_file.as_deref(),
        lockfile: lockfile.as_deref(),
        envelope_trust: envelope_trust.as_deref(),
    };
    if let Some(line) = state_alias_check(&state, &sidecar, &alias_inputs) {
        drop(lock_handle);
        return refuse_plain(&stored, eff, &line);
    }
    let lock_identity = derived_lock_identity(&state);

    // Predecessor read, verification, reason consistency, overflow.
    let head_present = exists_lstat(&state);
    let mut predecessor: Option<StateArtifact> = None;
    let mut predecessor_bytes: Vec<u8> = Vec::new();
    if head_present {
        // Predecessor head and sidecar text are untrusted local input
        // outside the current document's profile: like show's code
        // refusals, every parse/verification failure suppresses its
        // message (profile None) instead of echoing bound paths, key
        // ids, or unknown member names.
        let bytes = match read_state_capped(&state) {
            Ok(bytes) => bytes,
            Err(_) => {
                drop(lock_handle);
                return refuse_with(
                    &stored,
                    eff,
                    &[refusal_line(
                        "E042",
                        "state head is malformed or unreadable",
                        None,
                    )],
                );
            }
        };
        let parsed = match state::parse_state_bytes(&bytes) {
            Ok(parsed) => parsed,
            Err(state::StateParseError::Malformed(_)) => {
                drop(lock_handle);
                return refuse_with(
                    &stored,
                    eff,
                    &[refusal_line("E042", "state head is malformed", None)],
                );
            }
        };
        if !state::is_canonical_state_bytes(&bytes) {
            drop(lock_handle);
            return refuse_with(
                &stored,
                eff,
                &[refusal_line(
                    "E042",
                    "state head bytes are not canonical",
                    None,
                )],
            );
        }
        if parsed.version_unknown {
            drop(lock_handle);
            return refuse_with(
                &stored,
                eff,
                &[refusal_line(
                    "E042",
                    "state head has an unknown state_version or missing evaluation",
                    None,
                )],
            );
        }
        let sidecar_text = match read_side_text(&sidecar) {
            Some(text) => text,
            None => {
                drop(lock_handle);
                return refuse_with(
                    &stored,
                    eff,
                    &[refusal_line(
                        "E032",
                        "state sidecar is missing or unreadable",
                        None,
                    )],
                );
            }
        };
        let trusted = active_core::sign::single_key_trust(&kid, &signing_key);
        match active_core::sign::verify_bytes_no_role_version(
            &state_name,
            &state_name,
            &bytes,
            &sidecar_text,
            &trusted,
        ) {
            Ok(returned_kid) => {
                let artifact = &parsed.artifact;
                if returned_kid != kid
                    || artifact.applier.kid != kid
                    || active_core::sign::normalize_identity(&artifact.applier.path)
                        != active_core::sign::normalize_identity(&state_name)
                {
                    drop(lock_handle);
                    return refuse_with(
                        &stored,
                        eff,
                        &[refusal_line(
                            "E039",
                            "state predecessor sidecar identity mismatch",
                            None,
                        )],
                    );
                }
            }
            Err(failure) => {
                drop(lock_handle);
                return refuse_with(
                    &stored,
                    eff,
                    &[refusal_line(failure.code, &failure.message, None)],
                );
            }
        }
        predecessor = Some(parsed.artifact);
        predecessor_bytes = bytes;
    }
    let new_reason = match (&predecessor, reason.as_deref()) {
        (None, None) | (None, Some("genesis")) => Reason::Genesis,
        (None, Some(_)) => {
            drop(lock_handle);
            return usage_refusal(
                &stored,
                eff,
                "Error: invalid-reason: apply and rollback require a predecessor\n",
            );
        }
        (Some(_), None) | (Some(_), Some("apply")) => Reason::Apply,
        (Some(_), Some("rollback")) => Reason::Rollback,
        (Some(_), Some("genesis")) => {
            drop(lock_handle);
            return usage_refusal(
                &stored,
                eff,
                "Error: invalid-reason: genesis requires no predecessor\n",
            );
        }
        (Some(_), Some(_)) => {
            drop(lock_handle);
            return usage_refusal(&stored, eff, "Error: invalid-reason\n");
        }
    };
    if let Some(pred) = &predecessor {
        if pred.applied.generation == i64::MAX {
            drop(lock_handle);
            return refuse_with(
                &stored,
                eff,
                &[refusal_line("E042", "state generation overflow", eff)],
            );
        }
    }

    // Step (11): archive/prune alias check at the start of step (11).
    let new_generation = match &predecessor {
        Some(pred) => pred.applied.generation + 1,
        None => 1,
    };
    let archive_to_write = predecessor
        .as_ref()
        .map(|pred| canonical_archive_name(&state, pred.applied.generation as u64));
    let mut prune_scan_failed = false;
    let prune_targets: Vec<PathBuf> = if new_generation > MAX_PRUNE_GENERATION {
        match enumerate_prunes(&state, new_generation) {
            Ok(targets) => targets,
            Err(_) => {
                prune_scan_failed = true;
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    if let Some(line) = state_archive_alias_check(
        archive_to_write.as_deref(),
        &prune_targets,
        &state,
        &sidecar,
        &lock_identity,
        &alias_inputs,
    ) {
        drop(lock_handle);
        return refuse_plain(&stored, eff, &line);
    }

    // Truncated-profile E048 record gate.
    if truncated {
        drop(lock_handle);
        if !emit_stored(&stored, None) {
            return 1;
        }
        let _ = emit_stderr_bytes(E048_RECORD_LINE.as_bytes());
        let _ = flush_stderr();
        return 1;
    }

    // Build the head bytes first (pure, no writes): the archive write,
    // signing, and publication follow only once the canonical head is
    // known to fit the fixed state read cap.
    let (previous_state, history, history_truncated) = match &predecessor {
        None => (None, Vec::new(), false),
        Some(pred) => {
            let mut history = Vec::with_capacity(8);
            history.push(HistoryEntry {
                document_hash: pred.applied.document_hash.clone(),
                generation: pred.applied.generation,
                reason: pred.applied.reason,
            });
            for entry in &pred.history {
                if history.len() < 8 {
                    history.push(entry.clone());
                }
            }
            (
                Some(state::sha256_hex(&predecessor_bytes)),
                history,
                new_generation - 1 > 8,
            )
        }
    };

    let artifact = StateArtifact {
        applied: Applied {
            document_hash: computed,
            evaluation: Evaluation {
                budget: shape.budget,
                budget_profile: shape.budget_profile.clone(),
                env_names,
                mode: module.mode,
                profile: shape.receipt_profile.clone(),
                schema_version,
                tainted,
            },
            generation: new_generation,
            lockfile_hash: lockfile_record.as_ref().map(|(hash, _)| hash.clone()),
            lockfile_path: lockfile_record.as_ref().map(|(_, path)| path.clone()),
            reason: new_reason,
            receipt: active_core::envelope::receipt_digest(&shape.receipt_table),
            source_name: source_name_for(&document, &profile),
        },
        applier: Applier {
            kid: kid.clone(),
            path: state_name.clone(),
        },
        history,
        history_truncated,
        previous_state,
        receipt_sender,
        secret_hash_allowed,
        state_version: state::STATE_VERSION,
    };
    let head_bytes = state::canonical_state_bytes(&artifact);
    // The fixed 4 MiB state read cap bounds every head the tool reads
    // back (show, predecessor verification); record must never mint a
    // head it could not read, so an over-cap head refuses E042 under the
    // lock before any archive, signing, or write.
    if head_bytes.len() as u64 > STATE_READ_CAP {
        drop(lock_handle);
        return refuse_with(
            &stored,
            eff,
            &[refusal_line(
                "E042",
                "state head would exceed the 4 MiB read cap",
                eff,
            )],
        );
    }
    // Archive write (predecessor head bytes), then sign and publish: the
    // archive precedes the head/sidecar commit point, and every refusal
    // above (including the head cap) wrote nothing.
    if let Some(archive) = &archive_to_write {
        if write_atomic(archive, &predecessor_bytes, "state archive").is_err() {
            drop(lock_handle);
            return refuse_plain(&stored, eff, &plain_io("state archive", false));
        }
    }
    let binding = active_core::sign::SignBinding {
        path: &state_name,
        role: None,
        version: None,
        expires: expires.as_deref(),
    };
    let sidecar_text =
        match active_core::sign::sign_bytes(&signing_key, &kid, &binding, &head_bytes) {
            Ok(text) => text,
            Err(_) => {
                drop(lock_handle);
                return refuse_plain(&stored, eff, "Error: cannot sign state\n");
            }
        };

    let mut head_prepared = match crate::prepare_write_replace_link(&state, &head_bytes) {
        Ok(prepared) => prepared,
        Err(_) => {
            drop(lock_handle);
            return refuse_plain(&stored, eff, &plain_io("state head", false));
        }
    };
    let mut sidecar_prepared =
        match crate::prepare_write_replace_link(&sidecar, sidecar_text.as_bytes()) {
            Ok(prepared) => prepared,
            Err(_) => {
                drop(head_prepared);
                drop(lock_handle);
                return refuse_plain(&stored, eff, &plain_io("state sidecar", false));
            }
        };
    if crate::publish_state(&mut head_prepared, &state).is_err() {
        drop(sidecar_prepared);
        drop(lock_handle);
        return refuse_plain(&stored, eff, &plain_io("state head", false));
    }
    if crate::publish_state(&mut sidecar_prepared, &sidecar).is_err() {
        drop(lock_handle);
        return refuse_plain(&stored, eff, &plain_io("state sidecar", false));
    }

    // Prune exactly the checked targets.
    let mut prune_failed = prune_scan_failed;
    for target in &prune_targets {
        match std::fs::remove_file(target) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => prune_failed = true,
        }
    }

    // The handle is held through head+sidecar rename and archive
    // pruning, then released before any diagnostics/stdout write.
    drop(lock_handle);

    // Stored diagnostics, prune warning, then stdout JSON.
    for (d, fallback) in &stored {
        let line = format_diagnostic_line(d, fallback, Some(&profile));
        if !emit_stderr_bytes(line.as_bytes()) {
            return 1;
        }
    }
    if prune_failed && !emit_stderr_bytes(PRUNE_WARNING_LINE.as_bytes()) {
        return 1;
    }
    if !flush_stderr() {
        return 1;
    }
    let out = record_stdout(new_generation, &state_name);
    emit_json(&out, 0)
}

fn check_sender(
    sender: &Value,
    receipt: &Value,
    result: &str,
    envelope_version: &str,
    trust: Option<&active_core::sign::TrustedKeys>,
    profile: Option<&active_core::secret::SecretProfile>,
    tainted: bool,
) -> Result<String, String> {
    let Value::Table(table) = sender else {
        return Err(refusal_line(
            "E043",
            "envelope.sender must be a table",
            profile,
        ));
    };
    let id = match table.get("id") {
        Some(Value::String(id)) if !id.trim().is_empty() && !id.chars().any(char::is_control) => {
            id.clone()
        }
        _ => {
            return Err(refusal_line(
                "E043",
                "envelope.sender.id must be a non-empty string",
                profile,
            ));
        }
    };
    let field = |key: &str| -> Result<Option<String>, String> {
        match table.get(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(refusal_line(
                "E043",
                "envelope.sender fields must be strings",
                profile,
            )),
        }
    };
    let key = field("key")?;
    let signature = field("signature")?;
    if key.is_some() != signature.is_some() {
        return Err(refusal_line(
            "E043",
            "envelope.sender.key and envelope.sender.signature must be given together",
            profile,
        ));
    }
    if let Some(key) = &key {
        if !active_core::sign::valid_kid(key) {
            return Err(refusal_line(
                "E043",
                "envelope.sender.key must be a valid key id",
                profile,
            ));
        }
    }
    if tainted && key.is_some() {
        return Err(refusal_line(
            "E043",
            "a tainted payload cannot be authorship-bound; omit the signature",
            profile,
        ));
    }
    if let Some(signature) = &signature {
        if signature.len() != 128 || !signature.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(refusal_line(
                "E043",
                "envelope.sender.signature must be 128 hex characters",
                profile,
            ));
        }
    }
    let (Some(key), Some(signature)) = (key, signature) else {
        // An id-only sender is unverified by construction.
        return Err(refusal_line(
            "E045",
            "sender signature cannot be verified: an id-only sender carries no signature",
            profile,
        ));
    };
    let Some(trust) = trust else {
        return Err(refusal_line(
            "E045",
            "sender signature cannot be verified: no trusted keys configured",
            profile,
        ));
    };
    if trust.revoked.contains(&key) {
        return Err(refusal_line(
            "E045",
            "sender key is revoked by the trust file",
            profile,
        ));
    }
    let Some(verifying) = trust.key(&key) else {
        return Err(refusal_line(
            "E045",
            "sender key is not in the trusted set",
            profile,
        ));
    };
    let digest = active_core::envelope::receipt_digest(receipt);
    active_core::envelope::verify_sender(
        &active_core::sign::public_hex(verifying),
        &id,
        &key,
        envelope_version,
        result,
        &digest,
        &signature,
    )
    .map_err(|reason| {
        refusal_line(
            "E045",
            &format!("sender signature is invalid: {reason}"),
            profile,
        )
    })?;
    Ok(id)
}

// ------------------------------------------------------------------
// Show
// ------------------------------------------------------------------

fn show_code_refusal(code: &str, message: &str) -> i32 {
    let line = refusal_line(code, message, None);
    let _ = emit_stderr_bytes(line.as_bytes());
    let _ = flush_stderr();
    1
}

fn run_show(args: ShowArgs) -> i32 {
    let ShowArgs {
        document,
        state_path,
        trust_keys,
        lockfile,
        env_file,
        require_current,
        held,
    } = args;
    let state = state_path_for(&document, state_path.as_ref());
    let sidecar = active_core::sign::sidecar_path_for(&state);
    let state_name = state.to_string_lossy().into_owned();
    let document_name = document.to_string_lossy().into_owned();

    // Step (1): no --trust-keys.
    let Some(trust_path) = trust_keys.as_ref() else {
        return emit_json(&unverifiable_json("no-trust-keys"), 1);
    };

    // Step (2): trust-file step (Ordinary loader mode).
    let trust_text = match read_side_text(trust_path) {
        Some(text) => text,
        None => return show_code_refusal("E032", "cannot read trusted-keys file"),
    };
    let trust = match active_core::sign::load_trusted_keys_mode(
        &trust_text,
        active_core::sign::TrustedKeysMode::Ordinary,
    ) {
        Ok(trust) => trust,
        Err(reason) => return show_code_refusal("E032", &reason),
    };

    // Step (3): sidecar verification. Head bytes read first.
    let head_bytes = match read_state_capped(&state) {
        Ok(bytes) => bytes,
        Err(_) => return show_code_refusal("E042", "state head is missing or unreadable"),
    };
    let sidecar_text = match read_side_text(&sidecar) {
        Some(text) => text,
        None => return show_code_refusal("E032", "state sidecar is missing or unreadable"),
    };
    let returned_kid = match active_core::sign::verify_bytes_no_role_version(
        &state_name,
        &state_name,
        &head_bytes,
        &sidecar_text,
        &trust,
    ) {
        Ok(kid) => kid,
        Err(failure) => return show_code_refusal(failure.code, &failure.message),
    };

    // Step (4): state E042.
    let parsed: ParsedState = match state::parse_state_bytes(&head_bytes) {
        Ok(parsed) => parsed,
        Err(state::StateParseError::Malformed(defect)) => {
            return show_code_refusal(
                "E042",
                &format!("state head is malformed: {}", defect.message),
            );
        }
    };
    if !state::is_canonical_state_bytes(&head_bytes) {
        return show_code_refusal("E042", "state head bytes are not canonical");
    }
    let artifact = &parsed.artifact;

    // Step (5): bound E039.
    if returned_kid != artifact.applier.kid
        || active_core::sign::normalize_identity(&artifact.applier.path)
            != active_core::sign::normalize_identity(&state_name)
    {
        return show_code_refusal("E039", "state sidecar bound path or key mismatch");
    }

    // Step (6): chain check (generation 1 has no chain check).
    if artifact.applied.generation > 1 {
        let archive = canonical_archive_name(&state, (artifact.applied.generation - 1) as u64);
        let archive_bytes = match read_state_capped(&archive) {
            Ok(bytes) => bytes,
            Err(_) => return emit_json(&unverifiable_json("chain-missing"), 1),
        };
        let expected = artifact.previous_state.as_deref().unwrap_or("");
        if state::sha256_hex(&archive_bytes) != expected {
            return emit_json(&unverifiable_json("chain-mismatch"), 1);
        }
    }

    // Step (7): version/evaluation unverifiable.
    if parsed.version_unknown {
        return emit_json(&unverifiable_json("state-version-unknown"), 1);
    }

    // Step (8): read-secrets gate.
    let needs_secrets =
        !artifact.applied.evaluation.env_names.is_empty() || artifact.applied.evaluation.tainted;
    if needs_secrets && !held.contains(Capability::ReadSecrets) {
        let line = "[Error] E049: capability 'read-secrets' is not granted\n";
        let _ = emit_stderr_bytes(line.as_bytes());
        let _ = flush_stderr();
        return 1;
    }

    // Step (9a): supplied --env-file unreadable or malformed.
    let env_snapshot: Option<EnvFile> = match &env_file {
        Some(path) => {
            let bytes = match read_side_bytes(path) {
                Ok(bytes) => bytes,
                Err(StateReadError::Oversize) => {
                    return emit_stderr_then_json(
                        &[],
                        None,
                        Some(&env_file_error_line(&EnvFileError { line: None })),
                        &unverifiable_json("env-file-unreadable"),
                        1,
                    );
                }
                Err(StateReadError::Io) => {
                    return emit_stderr_then_json(
                        &[],
                        None,
                        Some("Error: cannot read env-file\n"),
                        &unverifiable_json("env-file-unreadable"),
                        1,
                    );
                }
            };
            match parse_env_file_bytes(&bytes) {
                Ok(env) => Some(env),
                Err(error) => {
                    return emit_stderr_then_json(
                        &[],
                        None,
                        Some(&env_file_error_line(&error)),
                        &unverifiable_json("env-file-unreadable"),
                        1,
                    );
                }
            }
        }
        None => None,
    };

    // Step (9b): supplied name set equals env_names exactly.
    let supplied_names: Vec<String> = match &env_snapshot {
        Some(env) => env.values.keys().cloned().collect(),
        None => Vec::new(),
    };
    if supplied_names != artifact.applied.evaluation.env_names {
        return emit_json(&unverifiable_json("env-set-mismatch"), 1);
    }

    // Step (9c): document read/parse/evaluate under the stored tuple.
    let mut stored: Vec<(Diagnostic, String)> = Vec::new();
    // Only a regular file is read: a directory, FIFO, or device at the
    // document path is unreadable without blocking the open.
    if let Ok(meta) = std::fs::metadata(&document) {
        if !meta.is_file() {
            return emit_stderr_then_json(
                &stored,
                None,
                None,
                &unverifiable_json("document-unverifiable"),
                1,
            );
        }
    }
    let parse_options = crate::with_parse_limits(active_core::ParseOptions {
        resilient: false,
        allow_parent_escapes: false,
        ..active_core::ParseOptions::default()
    });
    let (mut module, parse_diags) =
        match active_core::parser::parse_file_recovering(&document, parse_options) {
            Ok(pair) => pair,
            Err(diags) => {
                for d in &diags {
                    if d.severity != Severity::Error {
                        store_diag(&mut stored, d, &document_name);
                    }
                }
                return emit_stderr_then_json(
                    &stored,
                    None,
                    None,
                    &unverifiable_json("document-unverifiable"),
                    1,
                );
            }
        };
    let mut parse_errors: Vec<Diagnostic> = Vec::new();
    let mut seen = HashSet::new();
    for d in module
        .diagnostics
        .iter()
        .chain(module.healing.iter())
        .chain(parse_diags.iter())
    {
        if !seen.insert(diag_key(d)) {
            continue;
        }
        if d.severity == Severity::Error {
            parse_errors.push(d.clone());
        } else {
            stored.push((d.clone(), document_name.clone()));
        }
    }
    if !parse_errors.is_empty() {
        return emit_stderr_then_json(
            &stored,
            None,
            None,
            &unverifiable_json("document-unverifiable"),
            1,
        );
    }
    // Recompute under the stored tuple: the stored mode governs the
    // evaluation, never the document's current mode marker.
    module.mode = artifact.applied.evaluation.mode;
    let engine = state_engine(
        artifact.applied.evaluation.profile.clone(),
        artifact.applied.evaluation.budget,
        env_snapshot.as_ref(),
    );
    let evaluated = engine.evaluate_with_env_reads(&module);
    // The runtime seeds are returned even when the walk fails, so the
    // collected warnings and the failing outcome are redacted under that
    // profile (no-profile suppression only when it is truncated).
    let profile =
        active_core::secret::SecretProfile::for_engine(&module, &engine, &evaluated.seeds);
    let eff: Option<&active_core::secret::SecretProfile> = if profile.truncated() {
        None
    } else {
        Some(&profile)
    };
    let (value, eval_diags) = match evaluated.outcome {
        Ok(pair) => pair,
        Err(error) => {
            if let EvalError::ValidationFailed { diagnostics } = &error {
                for d in diagnostics {
                    if d.severity != Severity::Error
                        && !stored.iter().any(|(s, _)| diag_key(s) == diag_key(d))
                    {
                        stored.push((d.clone(), document_name.clone()));
                    }
                }
            }
            for warning in error.attached_warnings() {
                if !stored.iter().any(|(s, _)| diag_key(s) == diag_key(warning)) {
                    stored.push((warning.clone(), document_name.clone()));
                }
            }
            return emit_stderr_then_json(
                &stored,
                eff,
                None,
                &unverifiable_json("document-unverifiable"),
                1,
            );
        }
    };
    for d in &eval_diags {
        if d.severity != Severity::Error {
            store_diag(&mut stored, d, &document_name);
        }
    }
    // A selector naming a missing profile cannot bind: whether the
    // stored profile is null (the document's own selector failed) or
    // non-null (the stored override no longer resolves), the stored
    // tuple cannot be evaluated as recorded, so the recomputation is
    // document-unverifiable, never stale or current.
    if eval_diags.iter().any(|d| d.code == "W002") {
        return emit_stderr_then_json(
            &stored,
            eff,
            None,
            &unverifiable_json("document-unverifiable"),
            1,
        );
    }
    let redacted = active_core::convert::redact_value(&profile, &value).into_value();
    let tainted_current = active_core::envelope::payload_tainted(&redacted);
    let schema_version_current = active_core::envelope::document_schema_version(&module);
    let stored_eval = &artifact.applied.evaluation;
    let computed = active_core::envelope::bound_content_hash(
        &redacted,
        schema_version_current.as_deref(),
        stored_eval.profile.as_deref(),
        &stored_eval.budget,
        stored_eval.mode,
        Some(&stored_eval.budget_profile),
        tainted_current,
    );
    let document_stale = computed != artifact.applied.document_hash;

    // Step (9d): lockfile comparison.
    enum LockfileState {
        NotRecorded,
        Verified,
        Stale { recomputed: String, stored: String },
    }
    let lockfile_state = match &artifact.applied.lockfile_hash {
        None => LockfileState::NotRecorded,
        Some(stored_hash) => {
            let effective: PathBuf = match &lockfile {
                Some(explicit) => explicit.clone(),
                None => {
                    let stored_path = artifact
                        .applied
                        .lockfile_path
                        .as_deref()
                        .unwrap_or_default();
                    let stored_path = Path::new(stored_path);
                    if stored_path.is_absolute() {
                        stored_path.to_path_buf()
                    } else {
                        let doc_dir = match document.parent() {
                            Some(parent) if !parent.as_os_str().is_empty() => parent,
                            _ => Path::new("."),
                        };
                        doc_dir.join(stored_path)
                    }
                }
            };
            let recomputed = match hash_lockfile(&effective) {
                Ok(hash) => hash,
                Err(_) => {
                    return emit_stderr_then_json(
                        &stored,
                        eff,
                        None,
                        &unverifiable_json("lockfile-unreadable"),
                        1,
                    );
                }
            };
            if &recomputed == stored_hash {
                LockfileState::Verified
            } else {
                LockfileState::Stale {
                    recomputed,
                    stored: stored_hash.clone(),
                }
            }
        }
    };

    // Step (9e): stale/current shapes.
    let lockfile_stale = matches!(lockfile_state, LockfileState::Stale { .. });
    let stale = document_stale || lockfile_stale;
    let lockfile_plain = match &lockfile_state {
        LockfileState::NotRecorded => "not-recorded",
        LockfileState::Verified => "verified",
        LockfileState::Stale { .. } => "stale",
    };
    let lockfile_value = match &lockfile_state {
        LockfileState::Stale { recomputed, stored } => serde_json::json!({
            "recomputed": recomputed,
            "stored": stored,
        }),
        _ => serde_json::json!(lockfile_plain),
    };
    let mut output = serde_json::Map::new();
    if document_stale {
        output.insert(
            "document_hash".into(),
            serde_json::json!({
                "recomputed": computed,
                "stored": artifact.applied.document_hash,
            }),
        );
    }
    output.insert(
        "generation".into(),
        serde_json::json!(artifact.applied.generation),
    );
    output.insert("lockfile".into(), lockfile_value);
    output.insert("stale".into(), serde_json::json!(stale));
    let mut text = active_core::envelope::canonical_json(&serde_json::Value::Object(output));
    text.push('\n');
    let exit = if stale && require_current { 1 } else { 0 };
    emit_stderr_then_json(&stored, eff, None, &text, exit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct UnitDir {
        path: PathBuf,
    }

    impl Drop for UnitDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn unit_dir(tag: &str) -> UnitDir {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "active-state-unit-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("unit temp dir");
        UnitDir { path }
    }

    fn conformance_state_file(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("conformance")
            .join("state")
            .join(rel)
    }

    #[test]
    fn state_unit_lock_error_mapping() {
        use std::fs::TryLockError;
        assert_eq!(lock_decision(Ok(())), LockDecision::Acquired);
        assert_eq!(
            lock_decision(Err(TryLockError::WouldBlock)),
            LockDecision::Poll
        );
        let interrupted = TryLockError::Error(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "interrupted",
        ));
        assert_eq!(lock_decision(Err(interrupted)), LockDecision::Retry);
        let other = TryLockError::Error(std::io::Error::other("boom"));
        assert_eq!(
            lock_decision(Err(other)),
            LockDecision::Refuse(LOCK_ACQUIRE_LINE)
        );
        let open_error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(lock_open_refusal(&open_error), LOCK_OPEN_LINE);
    }

    #[test]
    fn state_unit_alias_verdicts() {
        use crate::IdentityMeta;
        assert_eq!(
            pair_verdict_pure(true, IdentityMeta::Absent, IdentityMeta::Absent, None, None),
            Some(true)
        );
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Present,
                IdentityMeta::Present,
                Some((1, 2)),
                Some((1, 2))
            ),
            Some(true)
        );
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Present,
                IdentityMeta::Present,
                Some((1, 2)),
                Some((1, 3))
            ),
            None
        );
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Failed,
                IdentityMeta::Absent,
                None,
                None
            ),
            Some(false)
        );
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Absent,
                IdentityMeta::Failed,
                None,
                None
            ),
            Some(false)
        );
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Present,
                IdentityMeta::Present,
                None,
                Some((1, 2))
            ),
            Some(false)
        );
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Present,
                IdentityMeta::Present,
                None,
                None
            ),
            Some(false)
        );
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Absent,
                IdentityMeta::Present,
                None,
                Some((1, 2))
            ),
            None
        );

        assert_eq!(
            head_verdict_pure(true, true, Some(1)),
            Some(HEAD_SYMLINK_LINE)
        );
        assert_eq!(
            head_verdict_pure(false, true, None),
            Some(HEAD_LINK_UNKNOWN_LINE)
        );
        assert_eq!(
            head_verdict_pure(false, true, Some(2)),
            Some(HEAD_HARDLINK_LINE)
        );
        assert_eq!(head_verdict_pure(false, true, Some(1)), None);
        assert_eq!(head_verdict_pure(false, false, None), None);

        #[cfg(windows)]
        {
            let exact = "Error: refusing aliased state output path: state head has a Windows alternate-data-stream or reserved-device component\n";
            for path in [
                "CON",
                "CON\\app.active.state",
                "stream:ads\\app.state",
                "CONIN$.state",
                "COM\u{00B9}\\app.state",
            ] {
                assert_eq!(
                    state_windows_component_refusal(Path::new(path)).as_deref(),
                    Some(exact),
                    "{path}"
                );
            }
            assert_eq!(
                state_windows_component_refusal(Path::new("dir/app.active.state")),
                None
            );
        }
    }

    #[test]
    fn state_unit_truncated_gate_and_source_name() {
        // Relative source_name arms.
        assert_eq!(
            relativise_source_name("./deploy/../deploy/app.active"),
            "deploy/app.active"
        );
        assert_eq!(relativise_source_name("a/app.active"), "a/app.active");
        assert_eq!(relativise_source_name("b/app.active"), "b/app.active");
        assert_eq!(relativise_source_name("../x/app.active"), "../x/app.active");
        assert_eq!(
            relativise_source_name("deploy\\app.active"),
            "deploy/app.active"
        );
        // Absolute-class classification is spelling-based.
        for spelling in [
            "\\\\server\\share\\dir\\app.active",
            "//server/share/dir/app.active",
            "\\dir\\app.active",
            "/dir/app.active",
            "C:\\dir\\app.active",
            "C:/dir/app.active",
            "C:dir\\app.active",
            "C:app.active",
            "C:",
        ] {
            assert!(is_absolute_class(spelling), "{spelling}");
        }
        for spelling in [
            "app.active",
            "./app.active",
            "../app.active",
            "dir/app.active",
            "Capp.active",
        ] {
            assert!(!is_absolute_class(spelling), "{spelling}");
        }

        #[cfg(windows)]
        {
            let cwd = Path::new("C:\\work\\proj");
            assert_eq!(
                source_name_from_canonical(Path::new("C:\\work\\proj\\sub\\app.active"), Some(cwd)),
                "sub/app.active"
            );
            assert_eq!(
                source_name_from_canonical(Path::new("c:\\WORK\\proj\\sub\\app.active"), Some(cwd)),
                "sub/app.active"
            );
            assert_eq!(
                source_name_from_canonical(Path::new("C:\\dir\\app.active"), Some(cwd)),
                "app.active"
            );
            assert_eq!(
                source_name_from_canonical(Path::new("C:\\perdrive\\dir\\app.active"), Some(cwd)),
                "app.active"
            );
            assert_eq!(
                source_name_from_canonical(
                    Path::new("\\\\server\\share\\dir\\app.active"),
                    Some(cwd)
                ),
                "app.active"
            );
            assert_eq!(
                source_name_from_canonical(
                    Path::new("\\\\server\\share\\work\\proj\\sub\\app.active"),
                    Some(cwd)
                ),
                "app.active"
            );
            let unc_cwd = Path::new("\\\\server\\share\\work\\proj");
            assert_eq!(
                source_name_from_canonical(
                    Path::new("\\\\SERVER\\Share\\work\\proj\\sub\\app.active"),
                    Some(unc_cwd)
                ),
                "sub/app.active"
            );
            assert_eq!(
                source_name_from_canonical(
                    Path::new("\\\\server\\share\\other\\app.active"),
                    Some(unc_cwd)
                ),
                "app.active"
            );
        }
        #[cfg(not(windows))]
        {
            let cwd = Path::new("/work/proj");
            assert_eq!(
                source_name_from_canonical(Path::new("/work/proj/sub/app.active"), Some(cwd)),
                "sub/app.active"
            );
            assert_eq!(
                source_name_from_canonical(Path::new("/other/dir/app.active"), Some(cwd)),
                "app.active"
            );
        }

        // Truncated-profile E048 record gate: the unit seam forces the
        // document profile truncated; a secret-bearing source_name
        // component and a stored parse warning must both stay out of
        // the output while the exact E048 line is emitted.
        let dir = unit_dir("e048");
        let doc_name = "xfixture-secretx.active";
        let doc_path = dir.path.join(doc_name);
        std::fs::write(
            &doc_path,
            "token = secret(\"fixture-secret\")\ntoken = secret(\"fixture-secret\")\n",
        )
        .expect("write secret doc");
        let receipt_path = dir.path.join("receipt.active");
        std::fs::copy(
            conformance_state_file("0159-secret-state/receipt-secret.active"),
            &receipt_path,
        )
        .expect("copy receipt");
        let key = active_core::sign::generate_secret_key().expect("keygen");
        let key_path = dir.path.join("fixture.secret");
        std::fs::write(&key_path, active_core::sign::secret_hex(&key)).expect("write key");
        let state_path = dir.path.join("app.active.state");
        TEST_STDOUT.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
        TEST_STDERR.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
        TEST_FORCE_TRUNCATED.with(|flag| flag.set(true));
        let code = run_record(RecordArgs {
            document: doc_path,
            receipt: receipt_path,
            key: key_path,
            kid: "fixture-state".to_string(),
            expires: None,
            lockfile: None,
            env_file: None,
            state_path: Some(state_path.clone()),
            reason: None,
            envelope_trust: None,
            allow_secret_hash: true,
            held: CapabilitySet::all(),
        });
        TEST_FORCE_TRUNCATED.with(|flag| flag.set(false));
        let stdout = TEST_STDOUT.with(|slot| slot.borrow_mut().take().unwrap_or_default());
        let stderr = TEST_STDERR.with(|slot| slot.borrow_mut().take().unwrap_or_default());
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&stderr),
            "[Warning] W011: ***SECRET***\n[Error] E048: secret analysis truncated; refusing to record state\n"
        );
        assert!(!String::from_utf8_lossy(&stderr).contains("fixture-secret"));
        let mut sidecar = state_path.as_os_str().to_os_string();
        sidecar.push(".sig");
        assert!(!state_path.exists(), "E048 must not write the head");
        assert!(
            !PathBuf::from(sidecar).exists(),
            "E048 must not write the sidecar"
        );
        let prefix = "app.active.state.";
        if let Ok(entries) = std::fs::read_dir(&dir.path) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(prefix) || name.ends_with(".lock"),
                    "E048 must not create archive {name}"
                );
            }
        }
    }
}
