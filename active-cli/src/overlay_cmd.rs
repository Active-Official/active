//! L-P33 CRDT overlay CLI: `active overlay merge` and `active overlay
//! apply`. Authority, aliasing, trust, streams, redaction, and atomic
//! writes follow `spec/crdt-overlays.md` §7.

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use active_core::authority::CapabilitySet;
use active_core::diag::{Diagnostic, Severity};
use active_core::overlay::{
    apply_overlay, merge_overlays, redact_report_field, render_overlay_source, validate_overlay,
    ConflictReport, Overlay, OverlayApplyError, OverlayApplyOutcome,
};
use active_core::parser::{parse_file_recovering, parse_recovering, ParseOptions};
use active_core::secret::SecretProfile;
use active_core::sign::{
    load_trusted_keys_mode, read_sidecar, sidecar_path_for, verify_bytes_no_role_version,
    TrustedKeys, TrustedKeysMode,
};
use active_core::Module;

use crate::OverlayCommands;

const MARKER: &str = "***SECRET***";
const E048_LINE: &str =
    "[Error] E048: secret analysis truncated; refusing to emit the result or report\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputRole {
    Out,
    Report,
}

impl OutputRole {
    fn label(self) -> &'static str {
        match self {
            OutputRole::Out => "--out",
            OutputRole::Report => "--report",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtectedRole {
    LeftInput,
    RightInput,
    OverlayInput,
    DocumentInput,
    TrustKeys,
    LeftSidecar,
    RightSidecar,
    OverlaySidecar,
    Out,
}

impl ProtectedRole {
    fn label(self) -> &'static str {
        match self {
            ProtectedRole::LeftInput => "left input",
            ProtectedRole::RightInput => "right input",
            ProtectedRole::OverlayInput => "overlay input",
            ProtectedRole::DocumentInput => "document input",
            ProtectedRole::TrustKeys => "trust-keys file",
            ProtectedRole::LeftSidecar => "left sidecar",
            ProtectedRole::RightSidecar => "right sidecar",
            ProtectedRole::OverlaySidecar => "overlay sidecar",
            ProtectedRole::Out => "--out",
        }
    }
}

fn sidecar_of(path: &Path) -> PathBuf {
    sidecar_path_for(path)
}

/// Lexically absolute, `.`/`..`-normalised path (used when canonicalisation
/// cannot run). Never touches the filesystem.
pub(crate) fn lexical_absolute(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Canonical identity: the canonicalised path when it exists, otherwise
/// the canonicalised parent plus the final name, otherwise the absolute
/// lexically-normalised path.
pub(crate) fn canonical_identity(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
        return match path.file_name() {
            Some(name) => canonical_parent.join(name),
            None => canonical_parent,
        };
    }
    lexical_absolute(path)
}

#[cfg(windows)]
pub(crate) fn full_case_fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .collect()
}

#[cfg(windows)]
fn windows_key(path: &Path) -> String {
    let mut out = String::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                out.push_str(&full_case_fold(&prefix.as_os_str().to_string_lossy()));
                out.push('/');
            }
            Component::RootDir => out.push('/'),
            Component::CurDir => {}
            Component::ParentDir => out.push_str("../"),
            Component::Normal(part) => {
                let text = part.to_string_lossy();
                let folded = full_case_fold(&text);
                let stripped = folded.trim_end_matches(['.', ' ']);
                out.push_str(stripped);
                out.push('/');
            }
        }
    }
    out
}

pub(crate) fn identities_equal(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        windows_key(left) == windows_key(right)
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

#[cfg(windows)]
fn windows_reserved_base(component: &str) -> bool {
    let trimmed = component.trim_end_matches(['.', ' ']);
    let before_dot = trimmed.split('.').next().unwrap_or("");
    let base = full_case_fold(before_dot.trim_end_matches(['.', ' ']));
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = base.strip_prefix(prefix) {
            let mut chars = rest.chars();
            if let Some(first) = chars.next() {
                if chars.next().is_none()
                    && (first.is_ascii_digit()
                        || matches!(first, '\u{00B9}' | '\u{00B2}' | '\u{00B3}'))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn windows_component_refusal(role: OutputRole, path: &Path) -> Option<String> {
    windows_component_refusal_label(role.label(), path)
}

pub(crate) fn windows_component_refusal_label(role: &str, path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        // Inspect the supplied spelling's components directly so a
        // non-drive `name:stream` component cannot hide an ADS colon
        // behind Windows prefix normalization. A single ASCII letter and
        // ':' at the start is a drive prefix regardless of the following
        // byte (a drive-relative path like `C:merged.json` is not an
        // ADS).
        let raw = path.to_string_lossy().replace('\\', "/");
        let drive_like = |s: &str| {
            let bytes = s.as_bytes();
            bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        };
        let mut rest = raw.as_str();
        let mut verbatim = false;
        if let Some(stripped) = rest
            .strip_prefix("//?/")
            .or_else(|| rest.strip_prefix("//./"))
        {
            rest = stripped;
            verbatim = true;
        }
        let mut skip_first = 0usize;
        if verbatim
            && rest
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("UNC/"))
        {
            rest = &rest[4..];
            skip_first = 2;
        } else if let Some(stripped) = rest.strip_prefix("//") {
            rest = stripped;
            skip_first = 2;
        } else if let Some(stripped) = rest.strip_prefix('/') {
            rest = stripped;
        } else if drive_like(rest) {
            rest = &rest[2..];
            if let Some(stripped) = rest.strip_prefix('/') {
                rest = stripped;
            }
        }
        for part in rest
            .split('/')
            .filter(|part| !part.is_empty())
            .skip(skip_first)
        {
            if part == "." || part == ".." {
                continue;
            }
            let all_dots_or_spaces = part.chars().all(|c| c == '.' || c == ' ');
            if part.contains(':') || all_dots_or_spaces || windows_reserved_base(part) {
                return Some(format!(
                    "Error: refusing aliased output path: {role} has a Windows alternate-data-stream or reserved-device component"
                ));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (role, path);
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IdentityMeta {
    Absent,
    Present,
    Failed,
}

fn identity_meta(path: &Path) -> IdentityMeta {
    match std::fs::metadata(path) {
        Ok(_) => IdentityMeta::Present,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => IdentityMeta::Absent,
        Err(_) => IdentityMeta::Failed,
    }
}

/// Pure pair verdict over already-gathered metadata: canonical identities
/// equal -> alias; both present and file identities equal -> alias;
/// non-NotFound metadata failure or both present with an unknown file
/// identity -> cannot-prove-distinct. `Some(true)` = alias, `Some(false)`
/// = cannot prove, `None` = distinct.
fn pair_verdict_pure(
    canonical_equal: bool,
    out_meta: IdentityMeta,
    protected_meta: IdentityMeta,
    out_id: Option<(u64, u64)>,
    protected_id: Option<(u64, u64)>,
) -> Option<bool> {
    if canonical_equal {
        return Some(true);
    }
    if out_meta == IdentityMeta::Failed || protected_meta == IdentityMeta::Failed {
        return Some(false);
    }
    if out_meta == IdentityMeta::Present && protected_meta == IdentityMeta::Present {
        match (out_id, protected_id) {
            (Some(left), Some(right)) if left == right => return Some(true),
            (Some(_), Some(_)) => {}
            _ => return Some(false),
        }
    }
    None
}

fn pair_verdict(output: &Path, protected: &Path) -> Option<bool> {
    let out_canonical = canonical_identity(output);
    let protected_canonical = canonical_identity(protected);
    let canonical_equal = identities_equal(&out_canonical, &protected_canonical);
    let out_meta = identity_meta(output);
    let protected_meta = identity_meta(protected);
    let out_id = if out_meta == IdentityMeta::Present {
        crate::file_identity(output)
    } else {
        None
    };
    let protected_id = if protected_meta == IdentityMeta::Present {
        crate::file_identity(protected)
    } else {
        None
    };
    pair_verdict_pure(
        canonical_equal,
        out_meta,
        protected_meta,
        out_id,
        protected_id,
    )
}

fn alias_refusal_line(
    output_role: OutputRole,
    protected_role: ProtectedRole,
    alias: bool,
) -> String {
    if alias {
        format!(
            "Error: refusing aliased output path: {} aliases {}",
            output_role.label(),
            protected_role.label()
        )
    } else {
        format!(
            "Error: refusing aliased output path: cannot prove {} is distinct from {}",
            output_role.label(),
            protected_role.label()
        )
    }
}

fn check_output_aliases(
    output_role: OutputRole,
    output: &Path,
    protected: &[(ProtectedRole, &Path)],
) -> Option<String> {
    for (role, path) in protected {
        if let Some(alias) = pair_verdict(output, path) {
            return Some(alias_refusal_line(output_role, *role, alias));
        }
    }
    None
}

/// L-P33 aliasing check, metadata only, in the pinned pair order. Runs in
/// main after authorities and sandbox, before any file read or write.
pub(crate) fn aliasing_refusal(command: &OverlayCommands) -> Option<String> {
    match command {
        OverlayCommands::Merge {
            left,
            right,
            trust_keys,
            out,
        } => {
            let out = out.as_ref()?;
            if let Some(line) = windows_component_refusal(OutputRole::Out, out) {
                return Some(line);
            }
            let left_sidecar = sidecar_of(left);
            let right_sidecar = sidecar_of(right);
            let mut protected: Vec<(ProtectedRole, &Path)> = vec![
                (ProtectedRole::LeftInput, left.as_path()),
                (ProtectedRole::RightInput, right.as_path()),
            ];
            if let Some(keys) = trust_keys.as_ref() {
                protected.push((ProtectedRole::TrustKeys, keys.as_path()));
            }
            protected.push((ProtectedRole::LeftSidecar, left_sidecar.as_path()));
            protected.push((ProtectedRole::RightSidecar, right_sidecar.as_path()));
            check_output_aliases(OutputRole::Out, out, &protected)
        }
        OverlayCommands::Apply {
            overlay,
            document,
            trust_keys,
            out,
            report,
        } => {
            // Component checks for both outputs run before any stat or
            // pair check in this slot, in --out then --report order.
            if let Some(out_path) = out.as_ref() {
                if let Some(line) = windows_component_refusal(OutputRole::Out, out_path) {
                    return Some(line);
                }
            }
            if let Some(report_path) = report.as_ref() {
                if let Some(line) = windows_component_refusal(OutputRole::Report, report_path) {
                    return Some(line);
                }
            }
            let overlay_sidecar = sidecar_of(overlay);
            let mut protected: Vec<(ProtectedRole, &Path)> = vec![
                (ProtectedRole::OverlayInput, overlay.as_path()),
                (ProtectedRole::DocumentInput, document.as_path()),
            ];
            if let Some(keys) = trust_keys.as_ref() {
                protected.push((ProtectedRole::TrustKeys, keys.as_path()));
            }
            protected.push((ProtectedRole::OverlaySidecar, overlay_sidecar.as_path()));
            if let Some(out_path) = out.as_ref() {
                if let Some(line) = check_output_aliases(OutputRole::Out, out_path, &protected) {
                    return Some(line);
                }
            }
            if let Some(report_path) = report.as_ref() {
                if let Some(line) =
                    check_output_aliases(OutputRole::Report, report_path, &protected)
                {
                    return Some(line);
                }
                if let Some(out_path) = out.as_ref() {
                    if let Some(alias) = pair_verdict(report_path, out_path) {
                        return Some(alias_refusal_line(
                            OutputRole::Report,
                            ProtectedRole::Out,
                            alias,
                        ));
                    }
                }
            }
            None
        }
    }
}

#[derive(Default)]
struct Stored {
    items: Vec<(Diagnostic, String)>,
}

impl Stored {
    fn push_non_error(&mut self, diagnostic: &Diagnostic, fallback: &str) {
        if diagnostic.severity != Severity::Error {
            self.items.push((diagnostic.clone(), fallback.to_string()));
        }
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "Error",
        Severity::Warning => "Warning",
        Severity::Info => "Info",
        Severity::Hint => "Hint",
    }
}

pub(crate) fn escape_controls(text: &str) -> String {
    active_core::diag::escape_controls(text)
}

fn redact_identity_field(profile: &SecretProfile, text: &str) -> String {
    profile
        .redact_authored_text(text)
        .unwrap_or_else(|| profile.redact_identity(text))
}

fn redact_diagnostic(diagnostic: &Diagnostic, profile: Option<&SecretProfile>) -> Diagnostic {
    match profile {
        None => Diagnostic {
            severity: diagnostic.severity.clone(),
            code: diagnostic.code.clone(),
            message: MARKER.to_string(),
            path: None,
            span: diagnostic.span.clone(),
            repair: None,
            confidence: diagnostic.confidence,
            file: None,
        },
        Some(profile) => {
            let message = profile
                .redact_authored_text(&diagnostic.message)
                .unwrap_or_else(|| diagnostic.message.clone());
            let path = diagnostic
                .path
                .as_ref()
                .map(|path| redact_identity_field(profile, path));
            let file = diagnostic
                .file
                .as_ref()
                .map(|file| redact_identity_field(profile, file));
            let repair = diagnostic.repair.as_ref().map(|repair| {
                let mut repair = repair.clone();
                profile.redact_repair(&mut repair);
                for effect in &mut repair.side_effects {
                    if let Some(redacted) = profile.redact_authored_text(effect) {
                        *effect = redacted;
                    }
                }
                for step in &mut repair.steps {
                    if let Some(redacted) = profile.redact_authored_text(&step.target) {
                        step.target = redacted;
                    }
                }
                repair
            });
            Diagnostic {
                severity: diagnostic.severity.clone(),
                code: diagnostic.code.clone(),
                message,
                path,
                span: diagnostic.span.clone(),
                repair,
                confidence: diagnostic.confidence,
                file,
            }
        }
    }
}

pub(crate) fn format_diagnostic_line(
    diagnostic: &Diagnostic,
    fallback: &str,
    profile: Option<&SecretProfile>,
) -> String {
    let redacted = redact_diagnostic(diagnostic, profile);
    let severity = severity_label(redacted.severity);
    let message = escape_controls(&redacted.message);
    let file = match profile {
        None => None,
        Some(profile) => match redacted.file.clone() {
            Some(file) => Some(file),
            None => Some(redact_identity_field(profile, fallback)),
        },
    };
    match (&redacted.span, file) {
        (Some(span), Some(file)) => format!(
            "{}:{}:{}: [{}] {}: {}\n",
            escape_controls(&file),
            span.line,
            span.column,
            severity,
            redacted.code,
            message
        ),
        _ => format!("[{}] {}: {}\n", severity, redacted.code, message),
    }
}

fn emit_diagnostics(
    stored: &Stored,
    profile: Option<&SecretProfile>,
    stderr: &mut dyn Write,
) -> bool {
    for (diagnostic, fallback) in &stored.items {
        let line = format_diagnostic_line(diagnostic, fallback, profile);
        if stderr.write_all(line.as_bytes()).is_err() {
            return false;
        }
    }
    stderr.flush().is_ok()
}

fn emit_error_diagnostics(
    errors: &[(Diagnostic, String)],
    profile: Option<&SecretProfile>,
    stderr: &mut dyn Write,
) -> bool {
    for (diagnostic, fallback) in errors {
        let line = format_diagnostic_line(diagnostic, fallback, profile);
        if stderr.write_all(line.as_bytes()).is_err() {
            return false;
        }
    }
    stderr.flush().is_ok()
}

fn emit_plain(stderr: &mut dyn Write, line: &str) {
    let _ = stderr.write_all(line.as_bytes());
    let _ = stderr.flush();
}

pub(crate) fn plain_io(role: &str) -> String {
    format!("Error: cannot read {role}\n")
}

pub(crate) fn plain_write(role: &str) -> String {
    format!("Error: cannot write {role}\n")
}

fn error_diagnostic(code: &str, message: impl Into<String>) -> Diagnostic {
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

fn overlay_parse_options() -> ParseOptions {
    crate::with_parse_limits(ParseOptions {
        enable_includes: false,
        include_loader: None,
        include_lock: None,
        include_store: None,
        resolve_includes: true,
        resilient: false,
        allow_parent_escapes: false,
        ..ParseOptions::default()
    })
}

fn base_parse_options() -> ParseOptions {
    crate::with_parse_limits(ParseOptions {
        enable_includes: true,
        include_loader: None,
        include_lock: None,
        include_store: None,
        resolve_includes: true,
        resilient: false,
        allow_parent_escapes: false,
        ..ParseOptions::default()
    })
}

enum ReadOutcome {
    Bytes(Vec<u8>),
    Oversize(u64),
    Io,
    InvalidUtf8,
}

fn read_input(path: &Path, max_bytes: usize) -> ReadOutcome {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return ReadOutcome::Io,
    };
    let unlimited = max_bytes == usize::MAX;
    if !unlimited {
        if let Ok(meta) = file.metadata() {
            if meta.len() > max_bytes as u64 {
                return ReadOutcome::Oversize(meta.len());
            }
        }
    }
    let mut bytes = Vec::new();
    let result = if unlimited {
        file.take(u64::MAX).read_to_end(&mut bytes)
    } else {
        file.take(max_bytes.saturating_add(1) as u64)
            .read_to_end(&mut bytes)
    };
    if result.is_err() {
        return ReadOutcome::Io;
    }
    if !unlimited && bytes.len() > max_bytes {
        return ReadOutcome::Oversize(bytes.len() as u64);
    }
    if std::str::from_utf8(&bytes).is_err() {
        return ReadOutcome::InvalidUtf8;
    }
    ReadOutcome::Bytes(bytes)
}

struct ParsedSide {
    module: Option<Module>,
    overlay: Option<Overlay>,
    parsed_ok: bool,
    bytes: Option<Vec<u8>>,
    contribution: Vec<Diagnostic>,
    errors: Vec<(Diagnostic, String)>,
}

#[derive(PartialEq, Eq, Hash)]
struct DiagnosticKey {
    severity: &'static str,
    code: String,
    message: String,
    span: Option<(u32, u32, u32, u32)>,
    file: Option<String>,
}

fn parse_overlay_side(outcome: ReadOutcome, name: &str) -> ParsedSide {
    let max_bytes = overlay_parse_options().max_input_bytes;
    let bytes = match outcome {
        ReadOutcome::Bytes(bytes) => bytes,
        ReadOutcome::Oversize(len) => {
            let message = if max_bytes == usize::MAX {
                format!("parse budget exceeded: input is {len} bytes")
            } else {
                format!("parse budget exceeded: input is {len} bytes; the limit is {max_bytes}")
            };
            return ParsedSide {
                module: None,
                overlay: None,
                parsed_ok: false,
                bytes: None,
                contribution: Vec::new(),
                errors: vec![(error_diagnostic("E029", message), name.to_string())],
            };
        }
        ReadOutcome::Io | ReadOutcome::InvalidUtf8 => {
            return ParsedSide {
                module: None,
                overlay: None,
                parsed_ok: false,
                bytes: None,
                contribution: Vec::new(),
                errors: vec![(
                    error_diagnostic(
                        "E017",
                        format!("cannot read file {name}: input read failed"),
                    ),
                    name.to_string(),
                )],
            };
        }
    };
    let raw_bytes = bytes;
    let text = match String::from_utf8(raw_bytes.clone()) {
        Ok(text) => text,
        Err(_) => {
            return ParsedSide {
                module: None,
                overlay: None,
                parsed_ok: false,
                bytes: Some(raw_bytes),
                contribution: Vec::new(),
                errors: vec![(
                    error_diagnostic(
                        "E017",
                        format!("cannot read file {name}: stream did not contain valid UTF-8"),
                    ),
                    name.to_string(),
                )],
            };
        }
    };
    let options = overlay_parse_options();
    let (module, parse_errors) = parse_recovering(&text, name, options);
    let mut contribution = Vec::new();
    let mut errors: Vec<(Diagnostic, String)> = Vec::new();
    // `parse_recovering` reports a budget refusal (E029) in both
    // `module.diagnostics` and its returned error list; deduplicate exact
    // copies so each source is stored and emitted exactly once.
    let mut seen: std::collections::HashSet<DiagnosticKey> = std::collections::HashSet::new();
    let mut record = |diagnostic: &Diagnostic,
                      errors: &mut Vec<(Diagnostic, String)>,
                      contribution: &mut Vec<Diagnostic>| {
        let key = DiagnosticKey {
            severity: severity_label(diagnostic.severity.clone()),
            code: diagnostic.code.clone(),
            message: diagnostic.message.clone(),
            span: diagnostic
                .span
                .as_ref()
                .map(|span| (span.line, span.column, span.end_line, span.end_column)),
            file: diagnostic.file.clone(),
        };
        if !seen.insert(key) {
            return;
        }
        if diagnostic.severity == Severity::Error {
            errors.push((diagnostic.clone(), name.to_string()));
        } else {
            contribution.push(diagnostic.clone());
        }
    };
    for diagnostic in module.diagnostics.iter().chain(module.healing.iter()) {
        record(diagnostic, &mut errors, &mut contribution);
    }
    for diagnostic in &parse_errors {
        record(diagnostic, &mut errors, &mut contribution);
    }
    let parsed_ok = errors.is_empty();
    ParsedSide {
        module: Some(module),
        overlay: None,
        parsed_ok,
        bytes: Some(raw_bytes),
        contribution,
        errors,
    }
}

fn validate_overlay_side(mut side: ParsedSide, name: &str) -> ParsedSide {
    if !side.parsed_ok {
        return side;
    }
    if let Some(module) = side.module.as_ref() {
        match validate_overlay(module) {
            Ok(overlay) => side.overlay = Some(overlay),
            Err(diagnostic) => {
                side.errors.push((*diagnostic, name.to_string()));
            }
        }
    }
    side
}

fn merge_profile(left: &ParsedSide, right: &ParsedSide) -> Option<SecretProfile> {
    let left_profile = left
        .parsed_ok
        .then_some(left.module.as_ref())
        .flatten()
        .map(|module| SecretProfile::analyze_with_profile(module, None));
    let right_profile = right
        .parsed_ok
        .then_some(right.module.as_ref())
        .flatten()
        .map(|module| SecretProfile::analyze_with_profile(module, None));
    match (left_profile, right_profile) {
        (Some(mut profile), Some(other)) => {
            profile.absorb_material_profile(&other);
            Some(profile)
        }
        (Some(profile), None) => Some(profile),
        (None, Some(profile)) => Some(profile),
        (None, None) => None,
    }
}

fn effective_merge_profile(profile: Option<SecretProfile>) -> Option<SecretProfile> {
    #[cfg(test)]
    if TEST_FORCE_MERGE_TRUNCATED.with(|flag| flag.get()) {
        return None;
    }
    profile.filter(|profile| !profile.truncated())
}

#[cfg(test)]
thread_local! {
    /// Unit seam for the E048 emission gate: forces the CLI to treat an
    /// otherwise-clean apply as carrying a truncated union profile.
    static TEST_FORCE_TRUNCATED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Unit seam for merge truncation suppression (canonical source still
    /// emits; diagnostics suppressed; no E048).
    static TEST_FORCE_MERGE_TRUNCATED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn load_trust_strict(path: &Path) -> Result<TrustedKeys, Box<Diagnostic>> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        Box::new(error_diagnostic(
            "E032",
            format!("cannot read trusted-keys file {}: {error}", path.display()),
        ))
    })?;
    load_trusted_keys_mode(&text, TrustedKeysMode::Strict)
        .map_err(|reason| Box::new(error_diagnostic("E032", reason)))
}

fn verify_input_sidecar(
    path: &Path,
    bytes: &[u8],
    trusted: &TrustedKeys,
) -> Result<String, Box<Diagnostic>> {
    let label = path.to_string_lossy().into_owned();
    let sidecar_text = read_sidecar(path, &label)
        .map_err(|failure| Box::new(error_diagnostic(failure.code, failure.message)))?;
    verify_bytes_no_role_version(&label, &label, bytes, &sidecar_text, trusted)
        .map_err(|failure| Box::new(error_diagnostic(failure.code, failure.message)))
}

fn authorize_overlay(
    kid: &str,
    trusted: &TrustedKeys,
    overlay: &Overlay,
) -> Result<(), Box<Diagnostic>> {
    let allowed = trusted.agents.get(kid);
    for agent in &overlay.agents {
        if !allowed.is_some_and(|set| set.contains(agent)) {
            return Err(Box::new(error_diagnostic(
                "E059",
                format!("overlay agent '{agent}' is not authorised by signing key '{kid}'"),
            )));
        }
    }
    Ok(())
}

fn parse_base_document(path: &Path) -> Result<(Module, Vec<Diagnostic>), Vec<Diagnostic>> {
    parse_file_recovering(path, base_parse_options())
}

fn eval_error_diagnostics(error: &OverlayApplyError, fallback: &str) -> Vec<(Diagnostic, String)> {
    match error {
        OverlayApplyError::Diagnostic(diagnostic) => {
            vec![(diagnostic.clone(), fallback.to_string())]
        }
        OverlayApplyError::Eval(active_core::EvalError::ValidationFailed { diagnostics }) => {
            diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.severity == Severity::Error)
                .map(|diagnostic| (diagnostic.clone(), fallback.to_string()))
                .collect()
        }
        OverlayApplyError::Eval(error) => vec![(
            Diagnostic {
                severity: Severity::Error,
                code: error.code().to_string(),
                message: error.to_string(),
                path: None,
                span: error.span().cloned(),
                repair: None,
                confidence: 1.0,
                file: error.file().map(str::to_string),
            },
            fallback.to_string(),
        )],
    }
}

fn render_conflict_report(report: &ConflictReport, profile: &SecretProfile) -> String {
    let mut out = String::from("{\"conflicts\":[");
    for (index, entry) in report.conflicts.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let path = redact_report_field(profile, &entry.path);
        out.push_str("{\"path\":");
        out.push_str(&active_core::envelope::canonical_json(
            &serde_json::Value::String(path),
        ));
        out.push_str(",\"discarded\":[");
        for (loser_index, loser) in entry.discarded.iter().enumerate() {
            if loser_index > 0 {
                out.push(',');
            }
            let agent = redact_report_field(profile, &loser.agent);
            let value = redact_report_field(profile, &loser.value);
            out.push_str("{\"agent\":");
            out.push_str(&active_core::envelope::canonical_json(
                &serde_json::Value::String(agent),
            ));
            out.push_str(",\"counter\":");
            out.push_str(&active_core::envelope::canonical_json(&serde_json::json!(
                loser.counter
            )));
            out.push_str(",\"kind\":");
            out.push_str(&active_core::envelope::canonical_json(
                &serde_json::Value::String(loser.kind.name().to_string()),
            ));
            out.push_str(",\"value\":");
            out.push_str(&active_core::envelope::canonical_json(
                &serde_json::Value::String(value),
            ));
            out.push('}');
        }
        out.push_str("]}");
    }
    out.push_str("]}\n");
    out
}

fn render_result_json(result: &active_core::Value, profile: &SecretProfile) -> String {
    let redacted = active_core::convert::redact_value(profile, result);
    let json = active_core::convert::value_to_json(redacted.as_value());
    let mut out = active_core::envelope::canonical_json(&json);
    out.push('\n');
    out
}

/// Refusal before any output write: stored diagnostics first, then error
/// lines. Returns 1.
fn refuse(
    stored: &Stored,
    profile: Option<&SecretProfile>,
    errors: &[(Diagnostic, String)],
    stderr: &mut dyn Write,
) -> i32 {
    if !emit_diagnostics(stored, profile, stderr) {
        return 1;
    }
    let _ = emit_error_diagnostics(errors, profile, stderr);
    1
}

pub(crate) fn dispatch(command: OverlayCommands) -> i32 {
    let held = crate::held_authority();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    match command {
        OverlayCommands::Merge {
            left,
            right,
            trust_keys,
            out: out_path,
        } => run_merge(
            &left,
            &right,
            trust_keys.as_deref(),
            out_path.as_deref(),
            held,
            &mut out,
            &mut err,
        ),
        OverlayCommands::Apply {
            overlay,
            document,
            trust_keys,
            out: out_path,
            report,
        } => run_apply(
            &overlay,
            &document,
            &ApplyIo {
                trust_keys: trust_keys.as_deref(),
                out: out_path.as_deref(),
                report: report.as_deref(),
            },
            held,
            &mut out,
            &mut err,
        ),
    }
}

pub(crate) fn run_merge(
    left: &Path,
    right: &Path,
    trust_keys: Option<&Path>,
    out: Option<&Path>,
    _held: CapabilitySet,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let max_bytes = overlay_parse_options().max_input_bytes;
    let left_outcome = read_input(left, max_bytes);
    if matches!(left_outcome, ReadOutcome::Io | ReadOutcome::InvalidUtf8) {
        emit_plain(stderr, &plain_io("left input"));
        return 1;
    }
    let right_outcome = read_input(right, max_bytes);
    if matches!(right_outcome, ReadOutcome::Io | ReadOutcome::InvalidUtf8) {
        emit_plain(stderr, &plain_io("right input"));
        return 1;
    }
    let left_bytes = match &left_outcome {
        ReadOutcome::Bytes(bytes) => Some(bytes.clone()),
        _ => None,
    };
    let right_bytes = match &right_outcome {
        ReadOutcome::Bytes(bytes) => Some(bytes.clone()),
        _ => None,
    };
    let left_name = left.to_string_lossy().into_owned();
    let right_name = right.to_string_lossy().into_owned();
    let mut left_side = parse_overlay_side(left_outcome, &left_name);
    let mut right_side = parse_overlay_side(right_outcome, &right_name);
    let mut stored = Stored::default();
    for diagnostic in &left_side.contribution {
        stored.push_non_error(diagnostic, &left_name);
    }
    for diagnostic in &right_side.contribution {
        stored.push_non_error(diagnostic, &right_name);
    }
    let profile = effective_merge_profile(merge_profile(&left_side, &right_side));
    let profile_ref = profile.as_ref();

    // Parse own codes (left then right) before shape.
    if !left_side.errors.is_empty() {
        return refuse(&stored, profile_ref, &left_side.errors, stderr);
    }
    if !right_side.errors.is_empty() {
        return refuse(&stored, profile_ref, &right_side.errors, stderr);
    }
    // Shape E058 (left then right).
    left_side = validate_overlay_side(left_side, &left_name);
    if !left_side.errors.is_empty() {
        return refuse(&stored, profile_ref, &left_side.errors, stderr);
    }
    right_side = validate_overlay_side(right_side, &right_name);
    if !right_side.errors.is_empty() {
        return refuse(&stored, profile_ref, &right_side.errors, stderr);
    }
    let (Some(left_overlay), Some(right_overlay)) =
        (left_side.overlay.as_ref(), right_side.overlay.as_ref())
    else {
        return refuse(
            &stored,
            profile_ref,
            &[(
                error_diagnostic("E058", "shape: overlay was not validated"),
                left_name.clone(),
            )],
            stderr,
        );
    };

    // Trust-keys strict validation runs before the no-op return.
    let mut trusted_opt: Option<TrustedKeys> = None;
    if let Some(keys_path) = trust_keys {
        match load_trust_strict(keys_path) {
            Ok(trusted) => trusted_opt = Some(trusted),
            Err(diagnostic) => {
                return refuse(
                    &stored,
                    profile_ref,
                    &[(*diagnostic, keys_path.to_string_lossy().into_owned())],
                    stderr,
                );
            }
        }
    }
    let byte_identical = matches!((&left_bytes, &right_bytes), (Some(a), Some(b)) if a == b);
    let merged_source = if byte_identical {
        match render_overlay_source(left_overlay) {
            Ok(source) => source,
            Err(error) => {
                return refuse(
                    &stored,
                    profile_ref,
                    &[(error.to_diagnostic(None, None), left_name.clone())],
                    stderr,
                );
            }
        }
    } else {
        // Non-noop: trust file required, then sidecars, then authorisation.
        let Some(trusted) = trusted_opt.as_ref() else {
            return refuse(
                &stored,
                profile_ref,
                &[(
                    error_diagnostic(
                        "E032",
                        "overlay merge requires --trust-keys for a non-noop merge",
                    ),
                    left_name.clone(),
                )],
                stderr,
            );
        };
        let left_bytes_ref = left_bytes.as_deref().unwrap_or(&[]);
        let left_kid = match verify_input_sidecar(left, left_bytes_ref, trusted) {
            Ok(kid) => kid,
            Err(diagnostic) => {
                return refuse(
                    &stored,
                    profile_ref,
                    &[(*diagnostic, left_name.clone())],
                    stderr,
                );
            }
        };
        let right_bytes_ref = right_bytes.as_deref().unwrap_or(&[]);
        let right_kid = match verify_input_sidecar(right, right_bytes_ref, trusted) {
            Ok(kid) => kid,
            Err(diagnostic) => {
                return refuse(
                    &stored,
                    profile_ref,
                    &[(*diagnostic, right_name.clone())],
                    stderr,
                );
            }
        };
        if let Err(diagnostic) = authorize_overlay(&left_kid, trusted, left_overlay) {
            return refuse(
                &stored,
                profile_ref,
                &[(*diagnostic, left_name.clone())],
                stderr,
            );
        }
        if let Err(diagnostic) = authorize_overlay(&right_kid, trusted, right_overlay) {
            return refuse(
                &stored,
                profile_ref,
                &[(*diagnostic, right_name.clone())],
                stderr,
            );
        }
        let merged = match merge_overlays(left_overlay, right_overlay, false) {
            Ok(merged) => merged,
            Err(diagnostic) => {
                return refuse(
                    &stored,
                    profile_ref,
                    &[(*diagnostic, left_name.clone())],
                    stderr,
                );
            }
        };
        match render_overlay_source(&merged) {
            Ok(source) => source,
            Err(error) => {
                return refuse(
                    &stored,
                    profile_ref,
                    &[(error.to_diagnostic(None, None), left_name.clone())],
                    stderr,
                );
            }
        }
    };

    let bytes = merged_source.as_bytes();
    if let Some(out_path) = out {
        let mut prepared = match crate::prepare_write_replace_link(out_path, bytes) {
            Ok(prepared) => prepared,
            Err(_) => {
                if !emit_diagnostics(&stored, profile_ref, stderr) {
                    return 1;
                }
                emit_plain(stderr, &plain_write("--out"));
                return 1;
            }
        };
        if !emit_diagnostics(&stored, profile_ref, stderr) {
            return 1;
        }
        if crate::publish(&mut prepared, out_path).is_err() {
            emit_plain(stderr, &plain_write("--out"));
            return 1;
        }
        0
    } else {
        if !emit_diagnostics(&stored, profile_ref, stderr) {
            return 1;
        }
        if stdout.write_all(bytes).is_err() || stdout.flush().is_err() {
            emit_plain(stderr, "Error: cannot write stdout\n");
            return 1;
        }
        0
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ApplyIo<'a> {
    pub trust_keys: Option<&'a Path>,
    pub out: Option<&'a Path>,
    pub report: Option<&'a Path>,
}

pub(crate) fn run_apply(
    overlay_path: &Path,
    document_path: &Path,
    io: &ApplyIo<'_>,
    held: CapabilitySet,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let ApplyIo {
        trust_keys,
        out,
        report,
    } = *io;
    let max_bytes = overlay_parse_options().max_input_bytes;
    let overlay_outcome = read_input(overlay_path, max_bytes);
    if matches!(overlay_outcome, ReadOutcome::Io | ReadOutcome::InvalidUtf8) {
        emit_plain(stderr, &plain_io("overlay input"));
        return 1;
    }
    let overlay_name = overlay_path.to_string_lossy().into_owned();
    let document_name = document_path.to_string_lossy().into_owned();
    let mut overlay_side = parse_overlay_side(overlay_outcome, &overlay_name);
    let mut stored = Stored::default();
    for diagnostic in &overlay_side.contribution {
        stored.push_non_error(diagnostic, &overlay_name);
    }
    // Overlay parse/shape are pre-union: no-profile suppression.
    if !overlay_side.errors.is_empty() {
        return refuse(&stored, None, &overlay_side.errors, stderr);
    }
    overlay_side = validate_overlay_side(overlay_side, &overlay_name);
    if !overlay_side.errors.is_empty() {
        return refuse(&stored, None, &overlay_side.errors, stderr);
    }
    let Some(overlay_module) = overlay_side.module.as_ref() else {
        return refuse(
            &stored,
            None,
            &[(
                error_diagnostic("E058", "shape: overlay was not validated"),
                overlay_name.clone(),
            )],
            stderr,
        );
    };
    let Some(overlay_data) = overlay_side.overlay.as_ref() else {
        return refuse(
            &stored,
            None,
            &[(
                error_diagnostic("E058", "shape: overlay was not validated"),
                overlay_name.clone(),
            )],
            stderr,
        );
    };

    // Trust-keys: absent = E032 for every apply.
    let Some(keys_path) = trust_keys else {
        return refuse(
            &stored,
            None,
            &[(
                error_diagnostic(
                    "E032",
                    "overlay apply requires --trust-keys (absent --trust-keys = E032)",
                ),
                overlay_name.clone(),
            )],
            stderr,
        );
    };
    let trusted = match load_trust_strict(keys_path) {
        Ok(trusted) => trusted,
        Err(diagnostic) => {
            return refuse(
                &stored,
                None,
                &[(*diagnostic, keys_path.to_string_lossy().into_owned())],
                stderr,
            );
        }
    };
    let overlay_bytes = match overlay_side.bytes.as_deref() {
        Some(bytes) => bytes,
        None => {
            return refuse(
                &stored,
                None,
                &[(
                    error_diagnostic(
                        "E032",
                        "overlay sidecar verification needs the overlay bytes",
                    ),
                    overlay_name.clone(),
                )],
                stderr,
            );
        }
    };
    let kid = match verify_input_sidecar(overlay_path, overlay_bytes, &trusted) {
        Ok(kid) => kid,
        Err(diagnostic) => {
            return refuse(
                &stored,
                None,
                &[(*diagnostic, overlay_name.clone())],
                stderr,
            );
        }
    };
    if let Err(diagnostic) = authorize_overlay(&kid, &trusted, overlay_data) {
        return refuse(
            &stored,
            None,
            &[(*diagnostic, overlay_name.clone())],
            stderr,
        );
    }

    // Base document: parse+evaluate (missing/unreadable base = E017 here).
    let (base_module, base_errors) = match parse_base_document(document_path) {
        Ok(result) => result,
        Err(errors) => {
            let mut all = Vec::new();
            for diagnostic in errors {
                if diagnostic.severity == Severity::Error {
                    all.push((diagnostic, document_name.clone()));
                } else {
                    stored.push_non_error(&diagnostic, &document_name);
                }
            }
            if all.is_empty() {
                all.push((
                    error_diagnostic("E017", "cannot read base document"),
                    document_name.clone(),
                ));
            }
            return refuse(&stored, None, &all, stderr);
        }
    };
    for diagnostic in base_module
        .diagnostics
        .iter()
        .chain(base_module.healing.iter())
    {
        stored.push_non_error(diagnostic, &document_name);
    }
    if !base_errors.is_empty() {
        let mut all = Vec::new();
        for diagnostic in base_errors {
            if diagnostic.severity == Severity::Error {
                all.push((diagnostic, document_name.clone()));
            } else {
                stored.push_non_error(&diagnostic, &document_name);
            }
        }
        if !all.is_empty() {
            return refuse(&stored, None, &all, stderr);
        }
    }

    let outcome: OverlayApplyOutcome =
        apply_overlay(&base_module, overlay_module, overlay_data, held);
    for diagnostic in &outcome.diagnostics {
        stored.push_non_error(diagnostic, &document_name);
    }
    let error_fallback = outcome
        .error_fallback
        .clone()
        .unwrap_or_else(|| document_name.clone());

    #[cfg(test)]
    let outcome_truncated = outcome.truncated || TEST_FORCE_TRUNCATED.with(|flag| flag.get());
    #[cfg(not(test))]
    let outcome_truncated = outcome.truncated;
    if let Some(error) = outcome.error.as_ref() {
        let effective = if outcome_truncated {
            None
        } else {
            outcome.profile.as_ref()
        };
        let errors = eval_error_diagnostics(error, &error_fallback);
        return refuse(&stored, effective, &errors, stderr);
    }
    let Some(result) = outcome.result.as_ref() else {
        return refuse(
            &stored,
            None,
            &[(
                error_diagnostic("E058", "apply: overlay apply produced no result"),
                overlay_name.clone(),
            )],
            stderr,
        );
    };
    let Some(profile) = outcome.profile.as_ref() else {
        return refuse(
            &stored,
            None,
            &[(
                error_diagnostic("E058", "apply: overlay apply produced no profile"),
                overlay_name.clone(),
            )],
            stderr,
        );
    };
    if outcome_truncated {
        if !emit_diagnostics(&stored, None, stderr) {
            return 1;
        }
        emit_plain(stderr, E048_LINE);
        return 1;
    }
    let Some(report_data) = outcome.report.as_ref() else {
        return refuse(
            &stored,
            Some(profile),
            &[(
                error_diagnostic("E058", "apply: overlay apply produced no report"),
                overlay_name.clone(),
            )],
            stderr,
        );
    };
    let result_bytes = render_result_json(result, profile);
    let report_bytes = render_conflict_report(report_data, profile);

    // Prepare file temps first, then diagnostics, then renames/streams.
    let mut report_prepared = None;
    if let Some(report_path) = report {
        match crate::prepare_write_replace_link(report_path, report_bytes.as_bytes()) {
            Ok(prepared) => report_prepared = Some(prepared),
            Err(_) => {
                if !emit_diagnostics(&stored, Some(profile), stderr) {
                    return 1;
                }
                emit_plain(stderr, &plain_write("--report"));
                return 1;
            }
        }
    }
    let mut out_prepared = None;
    if let Some(out_path) = out {
        match crate::prepare_write_replace_link(out_path, result_bytes.as_bytes()) {
            Ok(prepared) => out_prepared = Some(prepared),
            Err(_) => {
                drop(report_prepared);
                if !emit_diagnostics(&stored, Some(profile), stderr) {
                    return 1;
                }
                emit_plain(stderr, &plain_write("--out"));
                return 1;
            }
        }
    }
    if !emit_diagnostics(&stored, Some(profile), stderr) {
        return 1;
    }
    if let (Some(mut prepared), Some(report_path)) = (report_prepared.take(), report) {
        if crate::publish(&mut prepared, report_path).is_err() {
            drop(out_prepared);
            emit_plain(stderr, &plain_write("--report"));
            return 1;
        }
    }
    if let (Some(mut prepared), Some(out_path)) = (out_prepared.take(), out) {
        if crate::publish(&mut prepared, out_path).is_err() {
            emit_plain(stderr, &plain_write("--out"));
            return 1;
        }
    }
    if out.is_none()
        && (stdout.write_all(result_bytes.as_bytes()).is_err() || stdout.flush().is_err())
    {
        emit_plain(stderr, "Error: cannot write stdout\n");
        return 1;
    }
    if report.is_none()
        && (stderr.write_all(report_bytes.as_bytes()).is_err() || stderr.flush().is_err())
    {
        return 1;
    }
    0
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        prepare_write_replace_link, prepare_write_seamed, publish, AtomicWriteError, WriteSeams,
    };
    use active_core::sign::{
        generate_secret_key, load_secret_key, public_hex, secret_hex, sidecar_path_for, sign_bytes,
        SignBinding,
    };
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct TempDir {
        path: PathBuf,
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn fresh_temp() -> TempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "active-crdt-unit-{}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
            nanos
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        TempDir { path }
    }

    struct TestKey {
        kid: String,
        secret: String,
        public: String,
    }

    fn make_key(dir: &Path, prefix: &str, kid: &str) -> TestKey {
        let signing = generate_secret_key().expect("keygen");
        let secret = secret_hex(&signing);
        let public = public_hex(&signing.verifying_key());
        std::fs::write(dir.join(format!("{prefix}.secret")), &secret).unwrap();
        TestKey {
            kid: kid.to_string(),
            secret,
            public,
        }
    }

    fn keys_text(entries: &[(&str, &str, &[&str])]) -> String {
        let mut out = String::new();
        for (index, (kid, public, agents)) in entries.iter().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            out.push_str("[[keys]]\n");
            out.push_str(&format!("id = \"{kid}\"\n"));
            out.push_str(&format!("public = \"{public}\"\n"));
            let list = agents
                .iter()
                .map(|a| format!("\"{a}\""))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("agents = [{list}]\n"));
        }
        out
    }

    fn sign_file(key: &TestKey, file: &Path) {
        let identity = file.to_string_lossy().into_owned();
        let bytes = std::fs::read(file).unwrap();
        let signing = load_secret_key(&key.secret).unwrap();
        let sidecar = sign_bytes(
            &signing,
            &key.kid,
            &SignBinding::path_only(&identity),
            &bytes,
        )
        .unwrap();
        std::fs::write(sidecar_path_for(file), sidecar).unwrap();
    }

    fn overlay_src(agents: &[&str], ops: &[String]) -> String {
        let agents = agents
            .iter()
            .map(|a| format!("\"{a}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [{agents}]\noperations = [\n{}\n]\n",
            ops.join(",\n")
        )
    }

    fn op_map_put(path: &str, value: &str, agent: &str, counter: i64) -> String {
        format!(
            "{{ kind = \"map_put\", path = \"{path}\", value = {value}, agent = \"{agent}\", counter = {counter} }}"
        )
    }

    fn op_remove(path: &str, agent: &str, counter: i64, observed: &[(&str, i64)]) -> String {
        let observed = observed
            .iter()
            .map(|(a, c)| format!("{{ agent = \"{a}\", counter = {c} }}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{{ kind = \"map_remove\", path = \"{path}\", agent = \"{agent}\", counter = {counter}, observed = [{observed}] }}"
        )
    }

    fn try_symlink_file(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link).is_ok()
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link);
            false
        }
    }

    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn assert_no_temp_files(dir: &Path) {
        let leftovers: Vec<String> = dir_entries(dir)
            .into_iter()
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    struct RecordingWriter {
        data: Vec<u8>,
        events: Arc<Mutex<Vec<String>>>,
        tag: String,
        fail: bool,
        check_path: Option<(PathBuf, Vec<u8>)>,
    }

    impl RecordingWriter {
        fn new(tag: &str) -> Self {
            Self {
                data: Vec::new(),
                events: Arc::new(Mutex::new(Vec::new())),
                tag: tag.to_string(),
                fail: false,
                check_path: None,
            }
        }
        fn with_events(
            tag: &str,
            events: Arc<Mutex<Vec<String>>>,
            check_path: Option<(PathBuf, Vec<u8>)>,
        ) -> Self {
            Self {
                data: Vec::new(),
                events,
                tag: tag.to_string(),
                fail: false,
                check_path,
            }
        }
        fn failing() -> Self {
            Self {
                data: Vec::new(),
                events: Arc::new(Mutex::new(Vec::new())),
                tag: "fail".into(),
                fail: true,
                check_path: None,
            }
        }
    }

    impl Write for RecordingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fail {
                return Err(std::io::Error::other("injected stream failure"));
            }
            if let Some((path, expected)) = &self.check_path {
                let actual = std::fs::read(path).unwrap_or_default();
                if &actual != expected {
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("{}:file-not-ready", self.tag));
                }
            }
            self.events.lock().unwrap().push(self.tag.clone());
            self.data.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn run_merge_files(
        left: &Path,
        right: &Path,
        trust: Option<&Path>,
        out: Option<&Path>,
    ) -> (i32, Vec<u8>, Vec<u8>) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_merge(
            left,
            right,
            trust,
            out,
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        (code, stdout, stderr)
    }

    fn run_apply_files(
        overlay: &Path,
        document: &Path,
        trust: Option<&Path>,
        out: Option<&Path>,
        report: Option<&Path>,
    ) -> (i32, Vec<u8>, Vec<u8>) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_apply(
            overlay,
            document,
            &ApplyIo {
                trust_keys: trust,
                out,
                report,
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        (code, stdout, stderr)
    }

    // 17
    #[test]
    fn crdt_pair_atomicity_per_write() {
        // Pure pair verdict cannot-prove-distinct rows.
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Failed,
                IdentityMeta::Present,
                Some((1, 2)),
                Some((3, 4))
            ),
            Some(false)
        );
        assert_eq!(
            pair_verdict_pure(
                false,
                IdentityMeta::Present,
                IdentityMeta::Failed,
                Some((1, 2)),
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
                Some((1, 2)),
                Some((3, 4))
            ),
            None
        );
        assert_eq!(
            pair_verdict_pure(true, IdentityMeta::Failed, IdentityMeta::Failed, None, None),
            Some(true)
        );

        // Atomic replace-link primitive: permissions, temp cleanup, mode.
        let temp = fresh_temp();
        let dir = &temp.path;
        let target = dir.join("target.txt");
        std::fs::write(&target, b"old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        let mut prepared =
            prepare_write_seamed(&target, b"new-bytes", true, &mut WriteSeams::default())
                .expect("prepare replace-link");
        assert!(prepared.replace_link);
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        publish(&mut prepared, &target).expect("publish");
        assert_eq!(std::fs::read(&target).unwrap(), b"new-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
        assert_no_temp_files(dir);

        // New target: Unix mode 0o600.
        let fresh = dir.join("fresh.txt");
        let mut prepared = prepare_write_replace_link(&fresh, b"fresh").expect("prepare fresh");
        publish(&mut prepared, &fresh).expect("publish fresh");
        assert_eq!(std::fs::read(&fresh).unwrap(), b"fresh");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Existing readonly regular target: readonly restored.
        let readonly = dir.join("readonly.txt");
        std::fs::write(&readonly, b"ro-old").unwrap();
        let mut perms = std::fs::metadata(&readonly).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&readonly, perms).unwrap();
        let mut prepared = prepare_write_replace_link(&readonly, b"ro-new").expect("prepare ro");
        publish(&mut prepared, &readonly).expect("publish ro");
        assert_eq!(std::fs::read(&readonly).unwrap(), b"ro-new");
        assert!(std::fs::metadata(&readonly)
            .unwrap()
            .permissions()
            .readonly());
        // Copy the writable permissions of the fresh file so cleanup can
        // remove the readonly target without touching set_readonly.
        let writable = std::fs::metadata(&fresh).unwrap().permissions();
        let _ = std::fs::set_permissions(&readonly, writable);

        // Symlink/junction target replaced itself; its target is never
        // written through (or created for a dangling link).
        let sentinel = dir.join("sentinel.txt");
        std::fs::write(&sentinel, b"sentinel").unwrap();
        let link_target = dir.join("link-target.txt");
        if try_symlink_file(&sentinel, &link_target) {
            let mut prepared =
                prepare_write_replace_link(&link_target, b"replaced").expect("prepare link");
            publish(&mut prepared, &link_target).expect("publish link");
            let meta = std::fs::symlink_metadata(&link_target).unwrap();
            assert!(!meta.file_type().is_symlink());
            assert_eq!(std::fs::read(&link_target).unwrap(), b"replaced");
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"sentinel");
            let dangling_target = dir.join("dangling.txt");
            let dangling_link = dir.join("dangling-link.txt");
            if try_symlink_file(&dangling_target, &dangling_link) {
                let mut prepared = prepare_write_replace_link(&dangling_link, b"replaced-dangling")
                    .expect("prepare dangling");
                publish(&mut prepared, &dangling_link).expect("publish dangling");
                assert_eq!(std::fs::read(&dangling_link).unwrap(), b"replaced-dangling");
                assert!(!dangling_target.exists());
            }
            // Ordinary prepare still refuses a symlink.
            let another = dir.join("ordinary-link.txt");
            if try_symlink_file(&sentinel, &another) {
                assert!(matches!(
                    crate::prepare_write(&another, b"x"),
                    Err(AtomicWriteError::SymlinkRefused { .. })
                ));
            }
        } else {
            eprintln!("n/a symlink replace-link sub-case: symlink creation unavailable");
        }
        assert_no_temp_files(dir);

        // Planted temp candidate is never followed; the next candidate
        // publishes. (Regular-file planted candidate when symlink creation
        // is unavailable; symlink planted on POSIX.)
        let planted_target = dir.join("planted.txt");
        std::fs::write(&planted_target, b"old").unwrap();
        let pid = std::process::id();
        let token1: u128 = 0x1234;
        let token2: u128 = 0x5678;
        let planted_name = format!(".planted.txt.tmp-{pid}-{token1:x}-0");
        let planted_path = dir.join(&planted_name);
        let mut planted_is_symlink = false;
        if try_symlink_file(&sentinel, &planted_path) {
            planted_is_symlink = true;
        } else {
            std::fs::write(&planted_path, b"planted-sentinel").unwrap();
        }
        let mut seams = WriteSeams {
            tokens: Some(VecDeque::from([token1, token2])),
        };
        let mut prepared =
            prepare_write_seamed(&planted_target, b"planted-new", true, &mut seams).expect("retry");
        let expected_name = format!(".planted.txt.tmp-{pid}-{token2:x}-1");
        assert_eq!(
            prepared.path.file_name().unwrap().to_string_lossy(),
            expected_name
        );
        publish(&mut prepared, &planted_target).expect("publish retry");
        assert_eq!(std::fs::read(&planted_target).unwrap(), b"planted-new");
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"sentinel");
        if planted_is_symlink {
            assert!(std::fs::symlink_metadata(&planted_path)
                .unwrap()
                .file_type()
                .is_symlink());
        } else {
            assert_eq!(std::fs::read(&planted_path).unwrap(), b"planted-sentinel");
        }
        let leftovers: Vec<String> = dir_entries(dir)
            .into_iter()
            .filter(|name| name.contains(".tmp-") && name != &planted_name)
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
        let _ = std::fs::remove_file(&planted_path);

        // Exhaustion variant: all 16 candidates planted; target untouched.
        let exhaust_target = dir.join("exhaust.txt");
        std::fs::write(&exhaust_target, b"exhaust-old").unwrap();
        let tokens: Vec<u128> = (1..=16u128).collect();
        for (attempt, token) in tokens.iter().enumerate() {
            let name = format!(".exhaust.txt.tmp-{pid}-{token:x}-{attempt}");
            std::fs::write(dir.join(name), b"planted").unwrap();
        }
        let mut seams = WriteSeams {
            tokens: Some(tokens.iter().copied().collect()),
        };
        let result = prepare_write_seamed(&exhaust_target, b"exhaust-new", true, &mut seams);
        assert!(matches!(
            result,
            Err(AtomicWriteError::TempCreateExhausted { .. })
        ));
        assert_eq!(std::fs::read(&exhaust_target).unwrap(), b"exhaust-old");
        for (attempt, token) in tokens.iter().enumerate() {
            let name = format!(".exhaust.txt.tmp-{pid}-{token:x}-{attempt}");
            let _ = std::fs::remove_file(dir.join(name));
        }

        // Parent-directory-sync failure seam: bytes published, error
        // variant and Display/Debug pinned.
        let sync_target = dir.join("sync.txt");
        std::fs::write(&sync_target, b"sync-old").unwrap();
        let mut prepared = prepare_write_replace_link(&sync_target, b"sync-new").unwrap();
        crate::FAIL_PARENT_SYNC.with(|flag| flag.set(true));
        let error = publish(&mut prepared, &sync_target).unwrap_err();
        crate::FAIL_PARENT_SYNC.with(|flag| flag.set(false));
        assert!(matches!(
            error,
            AtomicWriteError::PublishedParentSync { .. }
        ));
        assert!(format!("{error:?}").starts_with("AtomicWriteError::PublishedParentSync { error: "));
        assert!(format!("{error}").contains("but could not sync its parent directory"));
        assert_eq!(std::fs::read(&sync_target).unwrap(), b"sync-new");

        // Overlay publication keeps the strict PublishedParentSync
        // contract when the parent directory is writable+executable but
        // unreadable (its fsync cannot open the directory read-only):
        // bytes are published and the error is reported. n/a when the
        // user bypasses directory read bits.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.join("unreadable-parent");
            std::fs::create_dir(&unreadable).unwrap();
            let parent_sync_target = unreadable.join("out.bin");
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o311)).unwrap();
            let bypasses_read_bits = std::fs::read_dir(&unreadable).is_ok();
            if bypasses_read_bits {
                std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                eprintln!("n/a: directory read bits are bypassed on this platform/user");
            } else {
                let mut prepared =
                    prepare_write_replace_link(&parent_sync_target, b"overlay-new").unwrap();
                let error = publish(&mut prepared, &parent_sync_target).unwrap_err();
                std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                assert!(matches!(
                    error,
                    AtomicWriteError::PublishedParentSync { .. }
                ));
                assert_eq!(std::fs::read(&parent_sync_target).unwrap(), b"overlay-new");
            }
        }

        // Long final name: fallback stem `file` past 240 UTF-16 units.
        let long_name = "a".repeat(220);
        let long_target = dir.join(&long_name);
        let mut seams = WriteSeams {
            tokens: Some(VecDeque::from([u128::MAX])),
        };
        let mut prepared =
            prepare_write_seamed(&long_target, b"long", true, &mut seams).expect("long name");
        let prepared_name = prepared
            .path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(prepared_name.starts_with(".file.tmp-"), "{prepared_name}");
        assert!(
            prepared_name.encode_utf16().count() <= 240,
            "{prepared_name}"
        );
        publish(&mut prepared, &long_target).expect("publish long");
        assert_eq!(std::fs::read(&long_target).unwrap(), b"long");
        assert_no_temp_files(dir);

        // Hardlink and canonical aliasing pairs: merge --out against
        // left, right, trust, left sidecar, right sidecar; apply --out and
        // --report against overlay, document, trust, overlay sidecar, and
        // --report against --out.
        let key = make_key(dir, "k", "k1");
        let keys = dir.join("keys.toml");
        std::fs::write(
            &keys,
            keys_text(&[("k1", &key.public, &["agent-a", "agent-b"])]),
        )
        .unwrap();
        let left = dir.join("left.active");
        let right = dir.join("right.active");
        std::fs::write(
            &left,
            overlay_src(&["agent-a"], &[op_map_put("a", "1", "agent-a", 1)]),
        )
        .unwrap();
        std::fs::write(
            &right,
            overlay_src(&["agent-b"], &[op_map_put("b", "2", "agent-b", 1)]),
        )
        .unwrap();
        sign_file(&key, &left);
        sign_file(&key, &right);
        let doc = dir.join("doc.active");
        std::fs::write(&doc, "a = 0\n").unwrap();

        let merge_cmd = |out: Option<PathBuf>| OverlayCommands::Merge {
            left: left.clone(),
            right: right.clone(),
            trust_keys: Some(keys.clone()),
            out,
        };
        let apply_cmd = |out: Option<PathBuf>, report: Option<PathBuf>| OverlayCommands::Apply {
            overlay: left.clone(),
            document: doc.clone(),
            trust_keys: Some(keys.clone()),
            out,
            report,
        };

        let hardlink_pairs = [
            (left.clone(), "left input"),
            (right.clone(), "right input"),
            (keys.clone(), "trust-keys file"),
            (sidecar_path_for(&left), "left sidecar"),
            (sidecar_path_for(&right), "right sidecar"),
        ];
        for (protected, label) in &hardlink_pairs {
            let out = dir.join("alias-out.active");
            let _ = std::fs::remove_file(&out);
            std::fs::hard_link(protected, &out).unwrap();
            let before = std::fs::read(protected).unwrap();
            let line = aliasing_refusal(&merge_cmd(Some(out.clone()))).expect("alias refusal");
            assert_eq!(
                line,
                format!("Error: refusing aliased output path: --out aliases {label}")
            );
            assert_eq!(std::fs::read(protected).unwrap(), before);
            std::fs::remove_file(&out).unwrap();
        }
        let apply_pairs = [
            (left.clone(), "overlay input"),
            (doc.clone(), "document input"),
            (keys.clone(), "trust-keys file"),
            (sidecar_path_for(&left), "overlay sidecar"),
        ];
        for (protected, label) in &apply_pairs {
            let out = dir.join("alias-apply-out.json");
            let _ = std::fs::remove_file(&out);
            std::fs::hard_link(protected, &out).unwrap();
            let line = aliasing_refusal(&apply_cmd(Some(out.clone()), None)).expect("apply alias");
            assert_eq!(
                line,
                format!("Error: refusing aliased output path: --out aliases {label}")
            );
            std::fs::remove_file(&out).unwrap();
            let report = dir.join("alias-report.json");
            let _ = std::fs::remove_file(&report);
            std::fs::hard_link(protected, &report).unwrap();
            let line =
                aliasing_refusal(&apply_cmd(None, Some(report.clone()))).expect("report alias");
            assert_eq!(
                line,
                format!("Error: refusing aliased output path: --report aliases {label}")
            );
            std::fs::remove_file(&report).unwrap();
        }
        // --report hardlinked to --out (last pair).
        let out = dir.join("pair-out.json");
        let report = dir.join("pair-report.json");
        std::fs::write(&out, b"x").unwrap();
        std::fs::hard_link(&out, &report).unwrap();
        let line = aliasing_report_vs_out(&apply_cmd(Some(out.clone()), Some(report.clone())));
        assert_eq!(
            line,
            "Error: refusing aliased output path: --report aliases --out".to_string()
        );
        std::fs::remove_file(&report).unwrap();
        std::fs::remove_file(&out).unwrap();

        // Precedence: hardlinked --out beside a malformed overlay refuses
        // aliasing, never E058.
        let malformed = dir.join("malformed.active");
        std::fs::write(&malformed, "not an overlay\n").unwrap();
        let alias_out = dir.join("alias-malformed.json");
        std::fs::hard_link(&malformed, &alias_out).unwrap();
        let cmd = OverlayCommands::Apply {
            overlay: malformed.clone(),
            document: doc.clone(),
            trust_keys: Some(keys.clone()),
            out: Some(alias_out.clone()),
            report: None,
        };
        assert_eq!(
            aliasing_refusal(&cmd).unwrap(),
            "Error: refusing aliased output path: --out aliases overlay input"
        );
        std::fs::remove_file(&alias_out).unwrap();

        // Positive control: --out hardlinked only to an unprotected file
        // succeeds, replacing the --out name while the sentinel keeps old
        // bytes.
        let sentinel2 = dir.join("unprotected.txt");
        std::fs::write(&sentinel2, b"keep-me").unwrap();
        let out_ok = dir.join("ok-out.active");
        std::fs::hard_link(&sentinel2, &out_ok).unwrap();
        assert!(aliasing_refusal(&merge_cmd(Some(out_ok.clone()))).is_none());
        let (code, stdout, stderr) = run_merge_files(&left, &right, Some(&keys), Some(&out_ok));
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
        assert!(stdout.is_empty());
        assert!(stderr.is_empty());
        assert_eq!(std::fs::read(&sentinel2).unwrap(), b"keep-me");
        assert!(String::from_utf8_lossy(&std::fs::read(&out_ok).unwrap())
            .contains("overlay_kind = \"merged\""));
        // Two hardlinked inputs are not alias-refused.
        let left_hard = dir.join("left-hard.active");
        std::fs::hard_link(&left, &left_hard).unwrap();
        let hard_input_cmd = OverlayCommands::Merge {
            left: left.clone(),
            right: left_hard.clone(),
            trust_keys: Some(keys.clone()),
            out: None,
        };
        assert!(aliasing_refusal(&hard_input_cmd).is_none());

        // Absent sidecar reached through ./dir/../dir input spelling.
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let spelled_input = sub.join("..").join("sub").join("o.active");
        std::fs::write(&spelled_input, overlay_src(&["agent-a"], &[])).unwrap();
        let sidecar_out = sub.join("o.active.sig");
        let spelled_merge = OverlayCommands::Merge {
            left: spelled_input.clone(),
            right: right.clone(),
            trust_keys: Some(keys.clone()),
            out: Some(sidecar_out.clone()),
        };
        assert_eq!(
            aliasing_refusal(&spelled_merge).unwrap(),
            "Error: refusing aliased output path: --out aliases left sidecar"
        );
        let spelled_apply_out = OverlayCommands::Apply {
            overlay: spelled_input.clone(),
            document: doc.clone(),
            trust_keys: Some(keys.clone()),
            out: Some(sidecar_out.clone()),
            report: None,
        };
        assert_eq!(
            aliasing_refusal(&spelled_apply_out).unwrap(),
            "Error: refusing aliased output path: --out aliases overlay sidecar"
        );
        let spelled_apply_report = OverlayCommands::Apply {
            overlay: spelled_input.clone(),
            document: doc.clone(),
            trust_keys: Some(keys.clone()),
            out: None,
            report: Some(sidecar_out.clone()),
        };
        assert_eq!(
            aliasing_refusal(&spelled_apply_report).unwrap(),
            "Error: refusing aliased output path: --report aliases overlay sidecar"
        );
        assert!(!sidecar_out.exists());

        // Windows comparison-key and component sub-cases.
        #[cfg(windows)]
        {
            let absent_left = dir.join("case.active");
            let case_out = dir.join("CASE.ACTIVE");
            let cmd = OverlayCommands::Merge {
                left: absent_left.clone(),
                right: right.clone(),
                trust_keys: None,
                out: Some(case_out.clone()),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --out aliases left input"
            );
            let dot_out = dir.join("case.active.");
            let cmd = OverlayCommands::Merge {
                left: absent_left.clone(),
                right: right.clone(),
                trust_keys: None,
                out: Some(dot_out.clone()),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --out aliases left input"
            );
            let space_out = dir.join("case.active ");
            let cmd = OverlayCommands::Merge {
                left: absent_left.clone(),
                right: right.clone(),
                trust_keys: None,
                out: Some(space_out),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --out aliases left input"
            );
            let kelvin_in = dir.join("\u{212A}.active");
            let k_out = dir.join("K.active");
            let cmd = OverlayCommands::Merge {
                left: kelvin_in,
                right: right.clone(),
                trust_keys: None,
                out: Some(k_out),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --out aliases left input"
            );
            let refused = [
                "ab:c",
                "a:b:c",
                "dir:ads/out.active",
                "CON/out.active",
                "CON",
                "con.txt",
                "NUL.",
                "CON ",
                "CON .txt",
                "...",
                " ",
                "COM1",
                "com9.txt",
                "COM\u{00B9}",
                "LPT\u{00B3}.x",
                "PRN",
                "AUX",
                "CONIN$",
                "CONOUT$.x",
            ];
            for name in refused {
                let out = dir.join(name);
                let cmd = OverlayCommands::Merge {
                    left: left.clone(),
                    right: right.clone(),
                    trust_keys: None,
                    out: Some(out),
                };
                let refusal = aliasing_refusal(&cmd)
                    .unwrap_or_else(|| panic!("no refusal for reserved name {name:?}"));
                assert_eq!(
                    refusal,
                    "Error: refusing aliased output path: --out has a Windows alternate-data-stream or reserved-device component",
                    "name {name}"
                );
            }
            let report = dir.join("CON");
            let cmd = OverlayCommands::Apply {
                overlay: left.clone(),
                document: doc.clone(),
                trust_keys: None,
                out: None,
                report: Some(report),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --report has a Windows alternate-data-stream or reserved-device component"
            );
            // Component checks for both outputs run before any pair
            // check: --report's reserved component beats --out's alias.
            let aliased_out = dir.join("alias-out.active");
            std::fs::write(&aliased_out, b"x").unwrap();
            let cmd = OverlayCommands::Apply {
                overlay: aliased_out.clone(),
                document: doc.clone(),
                trust_keys: None,
                out: Some(aliased_out),
                report: Some(dir.join("CON")),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --report has a Windows alternate-data-stream or reserved-device component"
            );
            // A relative spelling beginning with `UNC` is not a UNC
            // prefix: every component is checked.
            let cmd = OverlayCommands::Merge {
                left: left.clone(),
                right: right.clone(),
                trust_keys: None,
                out: Some(PathBuf::from("UNC/dir/CON/out.active")),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --out has a Windows alternate-data-stream or reserved-device component"
            );
            // A non-ASCII leading component never panics the raw scan.
            let cmd = OverlayCommands::Merge {
                left: left.clone(),
                right: right.clone(),
                trust_keys: None,
                out: Some(PathBuf::from("a\u{e9}\u{e9}/out.active")),
            };
            assert!(aliasing_refusal(&cmd).is_none());
            // Drive-relative paths (single-letter prefix, any following
            // byte) and ordinary relative names pass the component check;
            // multi-character ADS names are refused.
            for name in ["C:merged.json", "C:sub/merged.json", "a:b"] {
                let cmd = OverlayCommands::Merge {
                    left: left.clone(),
                    right: right.clone(),
                    trust_keys: None,
                    out: Some(PathBuf::from(name)),
                };
                assert!(
                    aliasing_refusal(&cmd).is_none(),
                    "drive-relative/ordinary path {name:?}"
                );
            }
            // A reserved component beats a simultaneously aliased input.
            let cmd = OverlayCommands::Merge {
                left: dir.join("CON"),
                right: right.clone(),
                trust_keys: None,
                out: Some(dir.join("CON")),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --out has a Windows alternate-data-stream or reserved-device component"
            );
            // Merge --out case-variant of an existing input refuses.
            let cmd = OverlayCommands::Merge {
                left: left.clone(),
                right: right.clone(),
                trust_keys: None,
                out: Some(dir.join("LEFT.ACTIVE")),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --out aliases left input"
            );
            // K input against a Kelvin-sign output refuses as well.
            let k_in = dir.join("K.active");
            let cmd = OverlayCommands::Merge {
                left: k_in,
                right: right.clone(),
                trust_keys: None,
                out: Some(dir.join("\u{212A}.active")),
            };
            assert_eq!(
                aliasing_refusal(&cmd).unwrap(),
                "Error: refusing aliased output path: --out aliases left input"
            );
            // Absent --out/--report differing only by case, trailing dot,
            // or trailing space refuse with nothing created.
            for (out_name, report_name) in [
                ("PAIR.JSON", "pair.json"),
                ("pair.json.", "pair.json"),
                ("pair.json ", "pair.json"),
            ] {
                let cmd = OverlayCommands::Apply {
                    overlay: left.clone(),
                    document: doc.clone(),
                    trust_keys: None,
                    out: Some(dir.join(out_name)),
                    report: Some(dir.join(report_name)),
                };
                assert_eq!(
                    aliasing_refusal(&cmd).unwrap(),
                    "Error: refusing aliased output path: --report aliases --out",
                    "out {out_name:?} report {report_name:?}"
                );
                assert!(!dir.join(out_name).exists());
                assert!(!dir.join(report_name).exists());
            }
        }
        #[cfg(not(windows))]
        {
            for name in ["CON", "a:b", "CON ", "CON .txt"] {
                let out = dir.join(name);
                let cmd = OverlayCommands::Merge {
                    left: left.clone(),
                    right: right.clone(),
                    trust_keys: None,
                    out: Some(out.clone()),
                };
                assert!(aliasing_refusal(&cmd).is_none(), "POSIX name {name}");
                let mut prepared =
                    prepare_write_replace_link(&out, b"posix").expect("POSIX create");
                publish(&mut prepared, &out).expect("POSIX publish");
                assert_eq!(std::fs::read(&out).unwrap(), b"posix");
            }
            // The Windows case/trailing spellings remain distinct files on
            // POSIX.
            for (out_name, report_name) in [
                ("PAIR.JSON", "pair.json"),
                ("pair.json.", "pair.json"),
                ("pair.json ", "pair.json"),
            ] {
                let cmd = OverlayCommands::Apply {
                    overlay: left.clone(),
                    document: doc.clone(),
                    trust_keys: None,
                    out: Some(dir.join(out_name)),
                    report: Some(dir.join(report_name)),
                };
                assert!(
                    aliasing_refusal(&cmd).is_none(),
                    "POSIX distinct {out_name:?} vs {report_name:?}"
                );
            }
        }

        // Write-phase ordering and stream failures.
        let simple = dir.join("simple.active");
        std::fs::write(
            &simple,
            overlay_src(&["agent-a"], &[op_map_put("a", "1", "agent-a", 1)]),
        )
        .unwrap();
        sign_file(&key, &simple);
        let simple_doc = dir.join("simple-doc.active");
        std::fs::write(&simple_doc, "a = 0\n").unwrap();
        let expected_result = b"{\"a\":1}\n";

        // stdout precedes the stderr report when both are streams.
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut stdout = RecordingWriter::with_events("stdout", events.clone(), None);
        let mut stderr = RecordingWriter::with_events("report", events.clone(), None);
        let code = run_apply(
            &simple,
            &simple_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: None,
                report: None,
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert_eq!(stdout.data, expected_result);
        assert_eq!(stderr.data, b"{\"conflicts\":[]}\n");
        let recorded = events.lock().unwrap().clone();
        let first_stdout = recorded.iter().position(|e| e == "stdout").unwrap();
        let first_report = recorded.iter().position(|e| e == "report").unwrap();
        assert!(first_stdout < first_report, "{recorded:?}");

        // With --out, the rename precedes the stderr report stream.
        let out_ready = dir.join("ready-out.json");
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut stdout = RecordingWriter::new("stdout");
        let mut stderr = RecordingWriter::with_events(
            "report",
            events.clone(),
            Some((out_ready.clone(), expected_result.to_vec())),
        );
        let code = run_apply(
            &simple,
            &simple_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: Some(&out_ready),
                report: None,
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(stdout.data.is_empty());
        let recorded = events.lock().unwrap().clone();
        assert!(recorded.iter().all(|e| e == "report"), "{recorded:?}");

        // Diagnostics are written first, in production order, once each.
        let warn_doc = dir.join("warn-doc.active");
        std::fs::write(
            &warn_doc,
            "active_profile = \"missing\"\nx = { a = 1, a = 2 }\n",
        )
        .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut stdout = RecordingWriter::with_events("stdout", events.clone(), None);
        let mut stderr = RecordingWriter::with_events("stderr", events.clone(), None);
        let code = run_apply(
            &simple,
            &warn_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: None,
                report: None,
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr.data));
        let stderr_text = String::from_utf8_lossy(&stderr.data).into_owned();
        assert_eq_once(&stderr_text, "W011");
        assert_eq_once(&stderr_text, "W002");
        assert!(stderr_text.ends_with("{\"conflicts\":[]}\n"));
        assert!(stderr_text.find("W011").unwrap() < stderr_text.find("W002").unwrap());
        let recorded = events.lock().unwrap().clone();
        let first_diag = recorded.iter().position(|e| e == "stderr").unwrap();
        let first_stdout = recorded.iter().position(|e| e == "stdout").unwrap();
        let last_report = recorded.iter().rposition(|e| e == "stderr").unwrap();
        assert!(
            first_diag < first_stdout && first_stdout < last_report,
            "{recorded:?}"
        );

        // An overlay-parse healing warning precedes both base warnings
        // (overlay parse, then base parse+evaluate, then overlay eval),
        // each source exactly once.
        let warn_overlay = dir.join("warn-overlay.active");
        std::fs::write(
            &warn_overlay,
            overlay_src(
                &["agent-a"],
                &[op_map_put("a", "{ x = 1 y = 2 }", "agent-a", 1)],
            ),
        )
        .unwrap();
        sign_file(&key, &warn_overlay);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_apply(
            &warn_overlay,
            &warn_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: None,
                report: None,
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
        let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
        assert_eq_once(&stderr_text, "H003");
        assert_eq_once(&stderr_text, "W011");
        assert_eq_once(&stderr_text, "W002");
        assert!(
            stderr_text.find("H003").unwrap() < stderr_text.find("W011").unwrap()
                && stderr_text.find("W011").unwrap() < stderr_text.find("W002").unwrap(),
            "stage order: {stderr_text}"
        );
        assert!(stderr_text.ends_with("{\"conflicts\":[]}\n"));
        assert_eq!(
            stdout,
            b"{\"a\":{\"x\":1,\"y\":2},\"active_profile\":\"missing\",\"x\":{\"a\":2}}\n"
        );

        // Stream failures: stdout failure leaves files standing and adds
        // no report bytes; stderr report failure leaves stdout standing;
        // diagnostic write failure stops before any rename.
        let out_published = dir.join("stdout-fail-out.json");
        let mut stdout = RecordingWriter::failing();
        let mut stderr = Vec::new();
        let code = run_apply(
            &simple,
            &simple_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: None,
                report: None,
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert_eq!(stderr, b"Error: cannot write stdout\n");
        assert!(!String::from_utf8_lossy(&stderr).contains("conflicts"));
        let _ = out_published;
        let mut stdout = Vec::new();
        let mut stderr = RecordingWriter::failing();
        let code = run_apply(
            &simple,
            &simple_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: None,
                report: None,
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert_eq!(stdout, expected_result);
        let diag_fail_out = dir.join("diag-fail-out.json");
        let mut stdout = Vec::new();
        let mut stderr = RecordingWriter::failing();
        let code = run_apply(
            &simple,
            &warn_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: Some(&diag_fail_out),
                report: None,
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(!diag_fail_out.exists());
        assert_no_temp_files(dir);

        // Pair write phase: report rename failure drops the prepared out
        // temp; out rename failure after report rename leaves the new
        // report beside the old/absent out.
        let report_dir = dir.join("report-is-dir");
        std::fs::create_dir(&report_dir).unwrap();
        let out_untouched = dir.join("pair-out-untouched.json");
        let (code, _stdout, stderr) = run_apply_files(
            &simple,
            &simple_doc,
            Some(&keys),
            Some(&out_untouched),
            Some(&report_dir),
        );
        assert_eq!(code, 1);
        assert_eq!(stderr, b"Error: cannot write --report\n");
        assert!(!out_untouched.exists());
        assert!(report_dir.is_dir());
        assert_no_temp_files(dir);

        let out_dir = dir.join("out-is-dir");
        std::fs::create_dir(&out_dir).unwrap();
        let report_new = dir.join("pair-report-new.json");
        let (code, _stdout, stderr) = run_apply_files(
            &simple,
            &simple_doc,
            Some(&keys),
            Some(&out_dir),
            Some(&report_new),
        );
        assert_eq!(code, 1);
        assert_eq!(stderr, b"Error: cannot write --out\n");
        assert_eq!(std::fs::read(&report_new).unwrap(), b"{\"conflicts\":[]}\n");
        assert!(out_dir.is_dir());
        assert_no_temp_files(dir);

        // Merge write-phase: diagnostics before stdout, --out before
        // nothing else; prepare failure is a plain write line.
        let merge_out_dir = dir.join("merge-out-dir");
        std::fs::create_dir(&merge_out_dir).unwrap();
        let (code, stdout, stderr) =
            run_merge_files(&left, &right, Some(&keys), Some(&merge_out_dir));
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"Error: cannot write --out\n");
        assert_no_temp_files(dir);

        // Short-secret warning redaction: base warning naming xabx with
        // union secret ab emits x***SECRET***x; post-union semantic
        // refusal uses the same rung; pre-union and missing-base refusals
        // use the no-profile suppression.
        std::env::set_var("LP33_UNIT_PIN", "ab");
        let xabx_overlay = dir.join("xabx.active");
        std::fs::write(
            &xabx_overlay,
            overlay_src(
                &["agent-a"],
                &[op_map_put(
                    "s",
                    "secret.env(\"LP33_UNIT_PIN\")",
                    "agent-a",
                    1,
                )],
            ),
        )
        .unwrap();
        sign_file(&key, &xabx_overlay);
        let xabx_doc = dir.join("b-warn.active");
        std::fs::write(&xabx_doc, "active_profile = \"xabx\"\na = 0\n").unwrap();
        let (code, stdout, stderr) =
            run_apply_files(&xabx_overlay, &xabx_doc, Some(&keys), None, None);
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
        let stdout_text = String::from_utf8_lossy(&stdout);
        assert!(stdout_text.contains("\"a\":0"), "{stdout_text}");
        assert!(
            stdout_text.contains("\"s\":\"***SECRET***\""),
            "{stdout_text}"
        );
        let text = String::from_utf8_lossy(&stderr);
        assert!(text.contains("x***SECRET***x"), "{text}");
        assert!(!text.contains("xabx"), "{text}");
        assert!(!text.contains("ab"), "{text}");

        let xabx_semantic = dir.join("xabx-semantic.active");
        std::fs::write(
            &xabx_semantic,
            overlay_src(
                &["agent-a"],
                &[
                    op_map_put("s", "secret.env(\"LP33_UNIT_PIN\")", "agent-a", 1),
                    op_remove("a", "agent-a", 2, &[("agent-a", 1)]),
                ],
            ),
        )
        .unwrap();
        sign_file(&key, &xabx_semantic);
        let (code, _stdout, stderr) =
            run_apply_files(&xabx_semantic, &xabx_doc, Some(&keys), None, None);
        assert_eq!(code, 1);
        let text = String::from_utf8_lossy(&stderr);
        assert!(text.contains("x***SECRET***x"), "{text}");
        assert!(text.contains("observed-dot-kind"), "{text}");
        assert!(!text.contains("ab"), "{text}");

        // Pre-union shape refusal with agent xabx and base PIN=ab: stored
        // diagnostics and error line are suppressed to the marker; the
        // missing-base variant is identical.
        let shape_xabx = dir.join("shape-xabx.active");
        std::fs::write(
            &shape_xabx,
            "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"xabx\"]\noperations = []\nextra = 1\n",
        )
        .unwrap();
        let pin_doc = dir.join("pin-doc.active");
        std::fs::write(&pin_doc, "a = secret.env(\"LP33_UNIT_PIN\")\n").unwrap();
        let (code, stdout, stderr) =
            run_apply_files(&shape_xabx, &pin_doc, Some(&keys), None, None);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"[Error] E058: ***SECRET***\n");
        let missing = dir.join("missing-base.active");
        let (code, stdout, stderr) =
            run_apply_files(&shape_xabx, &missing, Some(&keys), None, None);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"[Error] E058: ***SECRET***\n");

        // Base warning xabx then fatal overlay evaluation after resolving
        // PIN=ab: stored warning and error message are both markers.
        let pin_overlay = dir.join("pin-overlay.active");
        std::fs::write(
            &pin_overlay,
            overlay_src(
                &["agent-a"],
                &[op_map_put(
                    "s",
                    "secret.env(\"LP33_UNIT_PIN\")",
                    "agent-a",
                    1,
                )],
            ),
        )
        .unwrap();
        sign_file(&key, &pin_overlay);
        let mut caps = CapabilitySet::all();
        caps.remove(active_core::Capability::ReadSecrets);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_apply(
            &pin_overlay,
            &xabx_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: None,
                report: None,
            },
            caps,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            b"[Warning] W002: ***SECRET***\n[Error] E049: ***SECRET***\n"
        );

        // Write-phase secret-path sub-case: an unwritable --out under an
        // xabx parent with secret ab material emits the redacted stored
        // diagnostics first, then the exact roles-only line; the path,
        // xabx, ab, and OS text appear nowhere and nothing is created.
        let xabx_out = dir.join("xabx-missing-dir").join("out.json");
        let (code, stdout, stderr) =
            run_apply_files(&pin_overlay, &xabx_doc, Some(&keys), Some(&xabx_out), None);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        let text = String::from_utf8_lossy(&stderr);
        assert!(text.contains("x***SECRET***x"), "{text}");
        assert!(text.ends_with("Error: cannot write --out\n"), "{text}");
        assert!(!text.contains("ab"), "{text}");
        assert!(!text.contains("xabx"), "{text}");
        assert!(!dir.join("xabx-missing-dir").exists());
        // An unreadable overlay at an xabx path is the plain read line.
        let missing_overlay = dir.join("xabx-missing.active");
        let (code, stdout, stderr) = run_apply_files(
            &missing_overlay,
            &xabx_doc,
            Some(&keys),
            Some(&dir.join("never-out.json")),
            Some(&dir.join("never-report.json")),
        );
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"Error: cannot read overlay input\n");
        assert!(!dir.join("never-out.json").exists());
        assert!(!dir.join("never-report.json").exists());
        std::env::remove_var("LP33_UNIT_PIN");

        // absorb_material_profile truncated propagation, both arms, over
        // real profiles from the public analysis limits seam.
        let small_module = active_core::parser::parse("a = 1\nb = 2\n", "profile.active").unwrap();
        let normal_profile = SecretProfile::analyze_with_profile(&small_module, None);
        assert!(!normal_profile.truncated());
        let truncated_profile = SecretProfile::analyze_with_limits(
            &small_module,
            None,
            active_core::secret::WalkLimits {
                max_paths: 1,
                max_depth: 1,
            },
        );
        assert!(truncated_profile.truncated());
        let mut absorbing = normal_profile.clone();
        absorbing.absorb_material_profile(&truncated_profile);
        assert!(
            absorbing.truncated(),
            "truncated absorbed side must propagate"
        );
        let mut absorbing = truncated_profile.clone();
        absorbing.absorb_material_profile(&normal_profile);
        assert!(
            absorbing.truncated(),
            "truncated absorbing side must stay truncated"
        );
        assert!(effective_merge_profile(Some(truncated_profile.clone())).is_none());
        assert!(effective_merge_profile(Some(normal_profile.clone())).is_some());

        // Truncated union on an otherwise-clean apply refuses the exact
        // E048 line after stored diagnostics under no-profile suppression,
        // with nothing written and pre-existing outputs untouched.
        let h003_overlay = dir.join("h003.active");
        std::fs::write(
            &h003_overlay,
            overlay_src(
                &["agent-a"],
                &[op_map_put("w", "{ a = 1 b = 2 }", "agent-a", 1)],
            ),
        )
        .unwrap();
        sign_file(&key, &h003_overlay);
        let e048_out = dir.join("e048-out.json");
        let e048_report = dir.join("e048-report.json");
        std::fs::write(&e048_out, b"pre-out").unwrap();
        std::fs::write(&e048_report, b"pre-report").unwrap();
        TEST_FORCE_TRUNCATED.with(|flag| flag.set(true));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_apply(
            &simple,
            &warn_doc,
            &ApplyIo {
                trust_keys: Some(&keys),
                out: Some(&e048_out),
                report: Some(&e048_report),
            },
            CapabilitySet::all(),
            &mut stdout,
            &mut stderr,
        );
        TEST_FORCE_TRUNCATED.with(|flag| flag.set(false));
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            b"[Warning] W011: ***SECRET***\n[Warning] W002: ***SECRET***\n[Error] E048: secret analysis truncated; refusing to emit the result or report\n",
            "got {}",
            String::from_utf8_lossy(&stderr)
        );
        assert_eq!(std::fs::read(&e048_out).unwrap(), b"pre-out");
        assert_eq!(std::fs::read(&e048_report).unwrap(), b"pre-report");
        assert_no_temp_files(dir);

        // Truncated right-side merge profile is suppression-only: the
        // canonical merged source still emits, diagnostics are suppressed,
        // and no E048 line appears.
        let (code, stdout, stderr) = run_merge_files(&h003_overlay, &right, Some(&keys), None);
        assert_eq!(code, 0);
        assert!(String::from_utf8_lossy(&stderr).contains("H003"));
        assert!(String::from_utf8(stdout)
            .expect("utf8 merge output")
            .starts_with("overlay_version = 1\n"));
        TEST_FORCE_MERGE_TRUNCATED.with(|flag| flag.set(true));
        let (code, stdout, stderr) = run_merge_files(&h003_overlay, &right, Some(&keys), None);
        TEST_FORCE_MERGE_TRUNCATED.with(|flag| flag.set(false));
        assert_eq!(code, 0);
        assert_eq!(stderr, b"[Warning] H003: ***SECRET***\n");
        assert!(!String::from_utf8_lossy(&stderr).contains("E048"));
        assert!(String::from_utf8(stdout)
            .expect("utf8 merge output")
            .starts_with("overlay_version = 1\n"));

        // Parser budget refusal (E029 from the node cap) appears in both
        // `module.diagnostics` and `parse_recovering`'s error list; the
        // overlay parse contribution must carry it exactly once.
        let mut huge = String::from("x = [");
        for _ in 0..1_000_000 {
            huge.push_str("1,");
        }
        huge.push_str("1]\n");
        let side = parse_overlay_side(ReadOutcome::Bytes(huge.into_bytes()), "huge.active");
        assert_eq!(side.errors.len(), 1, "one E029 line, never duplicated");
        assert_eq!(side.errors[0].0.code, "E029");
        assert!(!side.parsed_ok);
        assert!(side.contribution.is_empty());

        // Non-UTF-8 input is classified as a read failure at read_input,
        // never as a parse error carrying the supplied path.
        let bad = dir.join("badbytes.active");
        std::fs::write(&bad, [0xff, 0xfe]).unwrap();
        assert!(matches!(
            read_input(&bad, 4 * 1024 * 1024),
            ReadOutcome::InvalidUtf8
        ));
        let good = dir.join("goodbytes.active");
        std::fs::write(&good, b"x = 1\n").unwrap();
        assert!(matches!(
            read_input(&good, 4 * 1024 * 1024),
            ReadOutcome::Bytes(_)
        ));
    }

    fn aliasing_report_vs_out(command: &OverlayCommands) -> String {
        aliasing_refusal(command).expect("report/out alias")
    }

    fn assert_eq_once(haystack: &str, needle: &str) {
        assert_eq!(
            haystack.matches(needle).count(),
            1,
            "{needle} must appear exactly once in {haystack}"
        );
    }
}
