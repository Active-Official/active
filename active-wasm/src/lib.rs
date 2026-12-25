//! `active-wasm`: the Active evaluator for WebAssembly hosts (W-001).
//!
//! Same logical API as the C ABI, minus callbacks (WASM hosts pass
//! self-contained documents; includes and env resolve through the host
//! before calling in, exactly like the playground shell does). Linear
//! memory discipline: the host writes UTF-8 source via `active_alloc`,
//! calls `active_eval_json`, reads the returned envelope, and frees both
//! with `active_free`. Panics become JSON error envelopes, never traps.
//!
//! Deliberate non-duplication note: the parse/evaluate/collect
//! orchestration mirrors active-ffi by shape but differs in memory
//! discipline (linear-memory envelope vs handle/ownership transfer).
//! A shared internal crate waits for a third embedding (rule of three).

use active_core::diag::{Diagnostic, Severity};
use active_core::{parse, Engine, EvalError};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use std::str;

#[cfg(target_arch = "wasm32")]
mod wasm_random {
    /// getrandom custom backend (see Cargo.toml): wasm32-unknown-unknown
    /// has no OS entropy without JS imports, and this module ships zero
    /// imports by design. Fail loud; the core memo falls back and keygen
    /// errors honestly. Registration affects unsupported targets only.
    fn unavailable(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }

    getrandom::register_custom_getrandom!(unavailable);
}

use std::cell::RefCell;
use std::collections::HashMap;

// Live-buffer registry: every pointer handed to the host keys its exact
// owning Vec, so `active_free` drops the true allocation (length AND
// capacity) instead of reconstructing a guessed layout. Reconstructing
// `Vec::from_raw_parts(ptr, 0, len)` would free the wrong size whenever
// capacity exceeded length (heap corruption; caught by the secret-envelope
// case in node smoke). Single-threaded by construction (WASM has one
// thread here; native tests are per-thread via thread_local).
thread_local! {
    static LIVE: RefCell<HashMap<usize, Vec<u8>>> = RefCell::new(HashMap::new());
}

fn retain(mut bytes: Vec<u8>) -> (*mut u8, usize) {
    let len = bytes.len();
    let ptr = bytes.as_mut_ptr();
    LIVE.with(|live| {
        live.borrow_mut().insert(ptr as usize, bytes);
    });
    (ptr, len)
}

fn release(ptr: *mut u8) -> bool {
    if ptr.is_null() {
        return false;
    }
    LIVE.with(|live| live.borrow_mut().remove(&(ptr as usize)).is_some())
}

/// Length of the live allocation starting at `ptr`, when the host owns one.
/// Used by byte-taking exports to reject an out-of-bounds read instead of
/// constructing a slice past its allocation.
fn live_len(ptr: *const u8) -> Option<usize> {
    LIVE.with(|live| live.borrow().get(&(ptr as usize)).map(Vec::len))
}

/// True when `out_len` names a writable `usize` slot inside a live
/// registry buffer (SOLID-025). The export writes the envelope length
/// through this pointer; accepting a stale, too-small, misaligned, or
/// freed buffer would clobber unrelated memory. The same registry
/// discipline as [`source_bounds_error`], with the platform's `usize`
/// width and alignment.
fn out_len_writable(out_len: *const usize) -> bool {
    if out_len.is_null() {
        return false;
    }
    let addr = out_len as usize;
    let size = std::mem::size_of::<usize>();
    let align = std::mem::align_of::<usize>();
    LIVE.with(|live| {
        for (start, bytes) in live.borrow().iter() {
            if bytes.len() < size || addr < *start {
                continue;
            }
            let offset = addr - *start;
            if offset.is_multiple_of(align) && offset <= bytes.len() - size {
                return true;
            }
        }
        false
    })
}
/// Why a host-provided source slice must be refused, if it must be. A
/// length beyond the live allocation is UB in `from_raw_parts`, not a
/// catchable panic, so every byte-taking export checks it first. A null
/// pointer is the caller's separate error.
fn source_bounds_error(src_ptr: *const u8, src_len: usize) -> Option<&'static str> {
    if src_len > MAX_ALLOC_BYTES {
        return Some("source length exceeds the transport cap");
    }
    match live_len(src_ptr) {
        Some(allocated) if src_len <= allocated => None,
        _ => Some("source length exceeds the live allocation"),
    }
}

/// Largest single allocation the transport accepts (LANG-C-018): 64 MiB,
/// four times the default parse input cap and far above any legitimate
/// source buffer. `active_alloc(size)` is capped at 67108864 bytes; larger
/// requests return null instead of allocating.
pub const MAX_ALLOC_BYTES: usize = 64 * 1024 * 1024;

/// Allocate `size` bytes of linear memory for the host to fill. Free with
/// `active_free` using the same pointer. `size == 0` still returns a
/// distinct, free-able allocation (a zero-length `Vec`'s dangling pointer
/// would alias every other zero-length request).
///
/// `active_alloc(size)` is capped at 67108864 bytes (64 MiB); larger
/// requests return null instead of allocating, so a bad length cannot abort
/// the instance.
#[no_mangle]
pub extern "C" fn active_alloc(size: usize) -> *mut u8 {
    if size > MAX_ALLOC_BYTES {
        return std::ptr::null_mut();
    }
    let len = size.max(1);
    // `try_reserve_exact` reports allocation failure instead of aborting
    // the instance; the resize below uses the reserved capacity.
    let mut bytes: Vec<u8> = Vec::new();
    if bytes.try_reserve_exact(len).is_err() {
        return std::ptr::null_mut();
    }
    bytes.resize(len, 0);
    let (ptr, _) = retain(bytes);
    ptr
}

/// Free memory previously returned by `active_alloc`/`active_eval_json`.
/// Unknown pointers are ignored in every build profile (a host bug, never
/// a trap: a release build already ignored them, so a debug-only assert
/// made the two profiles disagree). Null is accepted. The registry owns
/// the length, so `size` is advisory; a mismatch frees the registered
/// buffer rather than trapping.
#[no_mangle]
pub extern "C" fn active_free(ptr: *mut u8, size: usize) {
    if ptr.is_null() {
        return;
    }
    let _freed = release(ptr);
    let _ = size;
}

fn severity_str(s: &Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "info",
        Severity::Hint => "hint",
    }
}

/// Structured diagnostic items for the envelope: code, message, severity,
/// and span (line/column/end_line/end_column, or null when spanless).
/// The legacy `diagnostics` text line is unchanged; `items` lets hosts
/// compare codes AND spans strictly without parsing prose.
fn diag_items(diags: &[Diagnostic]) -> String {
    let parts: Vec<String> = diags
        .iter()
        .map(|d| {
            let span = match &d.span {
                Some(s) => format!(
                    "{{\"line\":{},\"column\":{},\"end_line\":{},\"end_column\":{}}}",
                    s.line, s.column, s.end_line, s.end_column
                ),
                None => "null".to_string(),
            };
            format!(
                "{{\"code\":{},\"message\":{},\"severity\":\"{}\",\"span\":{}}}",
                serde_json::json!(d.code),
                serde_json::json!(d.message),
                severity_str(&d.severity),
                span
            )
        })
        .collect();
    format!("[{}]", parts.join(","))
}

/// Whether this build enforces a wall-clock deadline (LANG-C-012).
///
/// On wasm32 there is no monotonic clock, so evaluation runs without a time
/// backstop. The envelope reports it on every response so a host can detect
/// the degradation instead of discovering it under load.
fn wall_supported() -> bool {
    active_core::Budget::wall_supported()
}

fn envelope_ok(json: &str, diagnostics: &str, items: &str) -> String {
    let mut out = String::from("{\"ok\":true,\"wall_supported\":");
    out.push_str(if wall_supported() { "true" } else { "false" });
    out.push_str(",\"json\":");
    out.push_str(json);
    out.push_str(",\"diagnostics\":");
    out.push_str(diagnostics);
    out.push_str(",\"items\":");
    out.push_str(items);
    out.push('}');
    out
}

fn envelope_err_diagnostics(diagnostics: &str, items: &str) -> String {
    // Real diagnostic lines already carry their codes; no synthetic prefix
    // (a wrapper code here would pollute code-set comparisons downstream).
    format!(
        "{{\"ok\":false,\"wall_supported\":{},\"json\":\"\",\"diagnostics\":{},\"items\":{}}}",
        wall_supported(),
        serde_json::json!(diagnostics),
        items
    )
}

fn envelope_err(code: &str, message: &str, span: &str) -> String {
    // Bare codes are always [A-Z0-9]+ by construction; the message is
    // escaped, and span arrives pre-rendered (object or null).
    format!(
        "{{\"ok\":false,\"wall_supported\":{},\"json\":\"\",\"diagnostics\":\"[{code}] {message}\",\"items\":[{{\"code\":\"{code}\",\"message\":{},\"severity\":\"error\",\"span\":{span}}}]}}",
        wall_supported(),
        serde_json::json!(message),
        code = code,
        message = escape_json(message),
        span = span,
    )
}

fn span_json(span: Option<&active_core::diag::Span>) -> String {
    match span {
        Some(s) => format!(
            "{{\"line\":{},\"column\":{},\"end_line\":{},\"end_column\":{}}}",
            s.line, s.column, s.end_line, s.end_column
        ),
        None => "null".to_string(),
    }
}

fn escape_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn eval_manifest_inner(manifest: &str) -> String {
    let closure = match active_core::InputClosure::from_manifest(manifest, None, |path| {
        Err(format!("WASM closures must embed include `{path}` bytes"))
    }) {
        Ok(closure) => closure,
        Err(error) => {
            let code = if matches!(error, active_core::ClosureError::Manifest(_)) {
                "PARSE"
            } else {
                "E048"
            };
            return envelope_err(code, &error.to_string(), "null");
        }
    };
    let sandbox = match active_core::Sandbox::new(closure) {
        Ok(sandbox) => sandbox,
        Err(error) => return envelope_err("E048", &error.to_string(), "null"),
    };
    let module = match sandbox.parse(active_core::ParseOptions::default()) {
        Ok(module) => module,
        Err(diags) => {
            let lines: Vec<String> = diags
                .iter()
                .map(|d| format!("[{}] {}", d.code, d.message))
                .collect();
            return envelope_err_diagnostics(&lines.join("\n"), &diag_items(&diags));
        }
    };
    let engine = Engine::hermetic();
    match sandbox.evaluate_redacted(&engine, &module) {
        Ok((value, diags)) => {
            let json = active_core::convert::value_to_pretty_json(value.as_value());
            let lines: Vec<String> = diags
                .iter()
                .map(|d| format!("[{}] {}", d.code, d.message))
                .collect();
            let diagnosed_error = diags
                .iter()
                .any(|d| d.severity == active_core::Severity::Error);
            let envelope = envelope_ok(
                &json,
                &serde_json::json!(lines.join("\n")).to_string(),
                &diag_items(&diags),
            );
            if diagnosed_error {
                return envelope_err_diagnostics(&lines.join("\n"), &diag_items(&diags));
            }
            envelope
        }
        Err(error) => envelope_err(error.code(), &format!("{error}"), "null"),
    }
}

fn eval_inner(source: &str, pure: bool) -> String {
    eval_inner_caps(source, pure, None)
}

fn eval_inner_caps(source: &str, pure: bool, caps: Option<&str>) -> String {
    eval_inner_full(source, pure, caps, None)
}

/// Parse the budget object accepted by [`active_eval_json_budget`].
///
/// The keys are the seven `Budget` fields. A missing key (or an explicit
/// zero) is the shipped default, exactly like `Budget::resolve`; the
/// string `"unlimited"` (or a numeric string, for u64 precision) is the
/// disabled sentinel. Unknown keys, non-integers, and negatives are
/// refused instead of silently ignored.
fn budget_from_json(text: &str) -> Result<active_core::Budget, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("budget is not valid JSON: {e}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "budget must be a JSON object".to_string())?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "max_nodes"
                | "max_depth"
                | "max_array_len"
                | "max_keys"
                | "max_wall_ms"
                | "max_value_size"
                | "max_total_value_size"
        ) {
            return Err(format!("unknown budget field `{key}`"));
        }
    }
    let field = |name: &str| -> Result<u64, String> {
        match object.get(name) {
            None => Ok(0),
            Some(serde_json::Value::Number(number)) => number.as_u64().ok_or_else(|| {
                format!("budget field `{name}` must be a non-negative integer or \"unlimited\"")
            }),
            Some(serde_json::Value::String(text)) if text == "unlimited" => Ok(u64::MAX),
            Some(serde_json::Value::String(text)) => text.parse::<u64>().map_err(|_| {
                format!("budget field `{name}` must be a non-negative integer or \"unlimited\"")
            }),
            Some(_) => Err(format!(
                "budget field `{name}` must be a non-negative integer or \"unlimited\""
            )),
        }
    };
    Ok(active_core::Budget {
        max_nodes: field("max_nodes")?,
        max_depth: field("max_depth")?,
        max_array_len: field("max_array_len")?,
        max_keys: field("max_keys")?,
        max_wall_ms: field("max_wall_ms")?,
        max_value_size: field("max_value_size")?,
        max_total_value_size: field("max_total_value_size")?,
    }
    .resolve())
}

fn eval_inner_full(
    source: &str,
    pure: bool,
    caps: Option<&str>,
    budget: Option<active_core::Budget>,
) -> String {
    eval_inner_clock(source, pure, caps, budget, None)
}

fn eval_inner_clock(
    source: &str,
    pure: bool,
    caps: Option<&str>,
    budget: Option<active_core::Budget>,
    clock: Option<i64>,
) -> String {
    let module = match parse(source, "wasm") {
        Ok(m) => m,
        Err(diags) => {
            let lines: Vec<String> = diags
                .iter()
                .map(|d| format!("[{}] {}", d.code, d.message))
                .collect();
            return envelope_err_diagnostics(&lines.join("\n"), &diag_items(&diags));
        }
    };
    // Hermetic construction: Engine::new() snapshots the process ambient,
    // which aborts on wasm32-unknown-unknown. Hosts resolve env before
    // calling in (same rule as the FFI boundary).
    let mut engine = Engine::hermetic().with_pure(pure);
    // L-P63: the caller-declared instant from `active_eval_json_options`
    // (already window-validated by the options parser); none means a
    // `clock.now` read is E056.
    engine.clock = clock;
    if let Some(budget) = budget {
        // Already resolved by `budget_from_json`; the engine's own
        // resolution is idempotent, but assigning the resolved value keeps
        // the report trace identical to the numbers the host passed.
        engine.budget = budget;
    }
    if let Some(csv) = caps {
        let names: Vec<&str> = csv
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        match active_core::CapabilitySet::parse_list(names) {
            Ok(set) => engine.capabilities = set,
            Err(error) => return envelope_err("BAD_ARGUMENT", &error, "null"),
        }
    }
    match engine.evaluate_with_seeds(&module) {
        Ok((value, diags, seeds)) => {
            // Structural material (plain locator sources and derived
            // values) is redacted before serialization, matching the
            // CLI and FFI exporters. Seeds cover a secret bound to a
            // `let` name that never enters the exported tree.
            let profile = active_core::secret::SecretProfile::for_engine(&module, &engine, &seeds);
            let redacted = active_core::convert::redact_value(&profile, &value);
            let json = active_core::convert::value_to_pretty_json(redacted.as_value());
            let lines: Vec<String> = diags
                .iter()
                .map(|d| format!("[{}] {}", d.code, d.message))
                .collect();
            // DEC-004 / LANG-G-002: success is computed from the
            // diagnostics, not from the Result. An error-severity item
            // makes the envelope `ok: false` (same verdict as the CLI's
            // exit code) while the JSON and item list stay byte-identical,
            // so diagnosed-kind value assertions still compare.
            let diagnosed_error = diags
                .iter()
                .any(|d| d.severity == active_core::Severity::Error);
            let envelope = envelope_ok(
                &json,
                &serde_json::json!(lines.join("\n")).to_string(),
                &diag_items(&diags),
            );
            if diagnosed_error {
                envelope.replacen("\"ok\":true", "\"ok\":false", 1)
            } else {
                envelope
            }
        }
        Err(e) => match e {
            // Validation failures keep every diagnostic (codes AND spans),
            // not just the first code: strict hosts compare the full list.
            EvalError::ValidationFailed { diagnostics } => {
                let lines: Vec<String> = diagnostics
                    .iter()
                    .map(|d| format!("[{}] {}", d.code, d.message))
                    .collect();
                envelope_err_diagnostics(&lines.join("\n"), &diag_items(&diagnostics))
            }
            _ => envelope_err(e.code(), &e.to_string(), &span_json(e.span())),
        },
    }
}

/// Evaluate UTF-8 source to a JSON envelope
/// `{"ok":bool,"json":...,"diagnostics":"...",`items":[...]}`. The
/// `diagnostics` text line stays for prose readers; `items` carries one
/// `{code,message,severity,span}` object per diagnostic so hosts can
/// compare codes AND spans strictly without parsing prose. Returns the
/// envelope bytes (registry-owned, freed with `active_free`); `out_len`
/// receives the length. Secrets redact by construction; panics become
/// error envelopes.
///
/// # Safety
///
/// When `src_ptr` is non-null, `src_len` bytes starting at `src_ptr` must
/// be readable for this call; `out_len` is REQUIRED and must point to a
/// writable `usize` inside a live `active_alloc` buffer with room for it
/// (a null, freed, too-small, or misaligned slot returns null instead of
/// writing). All pointers obey the registry discipline (allocate here,
/// free here, same thread).
#[no_mangle]
pub unsafe extern "C" fn active_eval_json(
    src_ptr: *const u8,
    src_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len_writable(out_len) {
        // LANG-G-021: a pointer the host cannot measure is useless; fail
        // closed with null rather than handing back an envelope.
        return std::ptr::null_mut();
    }
    let envelope = match catch_unwind(AssertUnwindSafe(|| {
        if src_ptr.is_null() {
            return envelope_err("ABI", "null pointer argument", "null");
        }
        if let Some(message) = source_bounds_error(src_ptr, src_len) {
            return envelope_err("ABI", message, "null");
        }
        // SAFETY: the registry proves `src_len` bytes are live at `src_ptr`.
        let bytes = unsafe { slice::from_raw_parts(src_ptr, src_len) };
        match str::from_utf8(bytes) {
            Ok(text) => eval_inner(text, false),
            Err(_) => envelope_err("UTF8", "source is not valid UTF-8", "null"),
        }
    })) {
        Ok(env) => env,
        Err(_) => envelope_err("PANIC", "evaluation panicked; input rejected", "null"),
    };
    let bytes = envelope.into_bytes();
    let len = bytes.len();
    let (ptr, _) = retain(bytes);
    // SAFETY: out_len was checked writable in a live registry buffer.
    unsafe {
        *out_len = len;
    }
    ptr
}

/// Evaluate UTF-8 source under a host-supplied budget (Tier-1
/// validate-with-budget surface). The envelope shape is identical to
/// [`active_eval_json`], including `wall_supported`; a malformed budget
/// returns a `BAD_ARGUMENT` envelope instead of evaluating.
///
/// `budget_ptr`/`budget_len` hold a JSON object with the seven `Budget`
/// fields. A missing field or an explicit `0` means the shipped default;
/// the string `"unlimited"` (or a numeric string) is the disabled
/// sentinel. An empty budget (`budget_len == 0`) is the default budget.
/// On wasm32 the wall-clock field is accepted but not enforced; the
/// envelope's `wall_supported` reports that.
///
/// # Safety
///
/// Same obligations as [`active_eval_json`] for `src_ptr`, `out_len`, and
/// the registry; when `budget_len` is non-zero, those many bytes at
/// `budget_ptr` must be live in the registry.
#[no_mangle]
pub unsafe extern "C" fn active_eval_json_budget(
    src_ptr: *const u8,
    src_len: usize,
    budget_ptr: *const u8,
    budget_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len_writable(out_len) {
        return std::ptr::null_mut();
    }
    let envelope = match catch_unwind(AssertUnwindSafe(|| {
        if src_ptr.is_null() {
            return envelope_err("ABI", "null pointer argument", "null");
        }
        if let Some(message) = source_bounds_error(src_ptr, src_len) {
            return envelope_err("ABI", message, "null");
        }
        let budget = if budget_len == 0 {
            None
        } else {
            if budget_ptr.is_null() {
                return envelope_err("ABI", "null budget pointer", "null");
            }
            if let Some(message) = source_bounds_error(budget_ptr, budget_len) {
                return envelope_err("ABI", message, "null");
            }
            // SAFETY: the registry proves `budget_len` bytes are live.
            let budget_bytes = unsafe { slice::from_raw_parts(budget_ptr, budget_len) };
            match str::from_utf8(budget_bytes) {
                Ok(text) => match budget_from_json(text) {
                    Ok(budget) => Some(budget),
                    Err(message) => return envelope_err("BAD_ARGUMENT", &message, "null"),
                },
                Err(_) => return envelope_err("UTF8", "budget is not valid UTF-8", "null"),
            }
        };
        // SAFETY: the registry proves `src_len` bytes are live at `src_ptr`.
        let bytes = unsafe { slice::from_raw_parts(src_ptr, src_len) };
        match str::from_utf8(bytes) {
            Ok(text) => eval_inner_full(text, false, None, budget),
            Err(_) => envelope_err("UTF8", "source is not valid UTF-8", "null"),
        }
    })) {
        Ok(env) => env,
        Err(_) => envelope_err("PANIC", "evaluation panicked; input rejected", "null"),
    };
    let bytes = envelope.into_bytes();
    let len = bytes.len();
    let (ptr, _) = retain(bytes);
    // SAFETY: out_len was checked writable in a live registry buffer.
    unsafe {
        *out_len = len;
    }
    ptr
}

/// Evaluate UTF-8 source under pure mode (L-P05): env reads, unpinned
/// includes, and profile overrides are refused with E047 before any
/// work. This symbol is always pure (there is no flag to pass 0 through
/// it); the default mode stays [`active_eval_json`]. The envelope shape
/// is identical.
///
/// # Safety
///
/// Same obligations as [`active_eval_json`].
#[no_mangle]
pub unsafe extern "C" fn active_eval_json_pure(
    src_ptr: *const u8,
    src_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len_writable(out_len) {
        return std::ptr::null_mut();
    }
    let envelope = match catch_unwind(AssertUnwindSafe(|| {
        if src_ptr.is_null() {
            return envelope_err("ABI", "null pointer argument", "null");
        }
        if let Some(message) = source_bounds_error(src_ptr, src_len) {
            return envelope_err("ABI", message, "null");
        }
        // SAFETY: the registry proves `src_len` bytes are live at `src_ptr`.
        let bytes = unsafe { slice::from_raw_parts(src_ptr, src_len) };
        match str::from_utf8(bytes) {
            Ok(text) => eval_inner(text, true),
            Err(_) => envelope_err("UTF8", "source is not valid UTF-8", "null"),
        }
    })) {
        Ok(env) => env,
        Err(_) => envelope_err("PANIC", "evaluation panicked; input rejected", "null"),
    };
    let bytes = envelope.into_bytes();
    let len = bytes.len();
    let (ptr, _) = retain(bytes);
    // SAFETY: out_len was checked writable in a live registry buffer.
    unsafe {
        *out_len = len;
    }
    ptr
}

/// ABI version constant for hosts to check at load time.
#[no_mangle]
pub extern "C" fn active_abi_version() -> u32 {
    1
}

/// BLAKE3 hex digest of arbitrary bytes (L-P47 playground snippet
/// identity). The host allocates the source with `active_alloc`, fills it,
/// then passes the pointer and length; the return is a 64-byte ASCII hex
/// allocation, freed with `active_free(ptr, 64)`. A null source pointer or
/// allocation failure returns null; the digest itself never fails.
///
/// # Safety
///
/// `src_ptr` must point to `src_len` readable bytes in this instance's
/// linear memory (the WIRING contract, same as `active_eval_json`).
#[no_mangle]
pub unsafe extern "C" fn active_blake3(src_ptr: *const u8, src_len: usize) -> *mut u8 {
    if src_ptr.is_null() || src_len > MAX_ALLOC_BYTES {
        return std::ptr::null_mut();
    }
    // Reject a length past the host's live allocation: `from_raw_parts`
    // with an out-of-bounds length is UB, not a catchable panic. The host
    // normally passes the exact allocation length; a shorter sub-slice is
    // still inside it.
    let Some(allocated) = live_len(src_ptr) else {
        return std::ptr::null_mut();
    };
    if src_len > allocated {
        return std::ptr::null_mut();
    }
    let hashed = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the registry proves `src_len` bytes are live at `src_ptr`.
        let bytes = unsafe { slice::from_raw_parts(src_ptr, src_len) };
        active_core::blob::blake3_hex(bytes)
    }));
    match hashed {
        Ok(hex) => {
            let (ptr, _) = retain(hex.into_bytes());
            ptr
        }
        Err(_) => std::ptr::null_mut(),
    }
}

/// A registered `usize` slot for `out_len` (SOLID-025: the exports write
/// only into live registry buffers). Shared by both test modules.
#[cfg(test)]
fn out_slot() -> *mut usize {
    let ptr = active_alloc(std::mem::size_of::<usize>());
    assert!(!ptr.is_null(), "out_len slot allocation");
    ptr.cast::<usize>()
}

#[cfg(test)]
fn free_out_slot(slot: *mut usize) {
    active_free(slot.cast::<u8>(), std::mem::size_of::<usize>());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope_of(src: &str) -> serde_json::Value {
        let out = eval_inner(src, false);
        serde_json::from_str(&out).expect("envelope is JSON")
    }

    #[test]
    fn pure_mode_refuses_an_env_read() {
        // L-P05: the AA path carries the same refusal as the CLI/FFI.
        let out = eval_inner("v = env.PURITY_WASM ?: 1\n", true);
        let env: serde_json::Value = serde_json::from_str(&out).expect("envelope");
        assert_eq!(env["ok"], false);
        assert!(
            env["diagnostics"].as_str().unwrap().contains("E047"),
            "{env}"
        );
        assert!(env["diagnostics"].as_str().unwrap().contains("PURITY_WASM"));
        // The same source evaluates under the default mode.
        let plain = envelope_of("v = env.PURITY_WASM ?: 1\n");
        assert_eq!(plain["ok"], true);
        assert_eq!(plain["json"]["v"], 1);
    }

    #[test]
    fn zero_length_allocations_are_distinct_and_free_safe() {
        // Round-3 M1: a zero-length Vec's dangling pointer would alias
        // every other zero-length request.
        let a = active_alloc(0);
        let b = active_alloc(0);
        assert!(!a.is_null() && !b.is_null());
        assert_ne!(a, b, "zero-length allocations must not alias");
        active_free(a, 0);
        active_free(b, 0);
        // Over the transport cap: null, never a trap.
        assert!(active_alloc(MAX_ALLOC_BYTES + 1).is_null());
    }

    #[test]
    fn pure_export_symbol_refuses_through_the_abi() {
        // F5: the exported symbol itself (not just eval_inner) refuses,
        // and a null out_len stays the documented null. The source must
        // come from `active_alloc` (the ABI contract): the bounds guard
        // now validates it against the live allocation.
        let bytes = b"v = env.PURITY_ABI ?: 1\n";
        let src = active_alloc(bytes.len());
        assert!(!src.is_null());
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), src, bytes.len()) };
        let slot = out_slot();
        let ptr = unsafe { active_eval_json_pure(src, bytes.len(), slot) };
        let len = unsafe { *slot };
        assert!(!ptr.is_null());
        let text = unsafe { std::slice::from_raw_parts(ptr, len) };
        let env: serde_json::Value = serde_json::from_slice(text).expect("envelope");
        assert_eq!(env["ok"], false);
        assert!(
            env["diagnostics"].as_str().unwrap().contains("E047"),
            "{env}"
        );
        active_free(ptr, len);
        let null = unsafe { active_eval_json_pure(src, bytes.len(), std::ptr::null_mut()) };
        assert!(null.is_null());
        free_out_slot(slot);
        active_free(src, bytes.len());
    }

    #[test]
    fn envelope_accepts_clean_document() {
        let env = envelope_of("port = 8080\n");
        assert_eq!(env["ok"], true);
        assert_eq!(env["json"]["port"], 8080);
        assert_eq!(env["diagnostics"], "");
    }

    #[test]
    fn envelope_carries_diagnostic_codes() {
        let env = envelope_of("timeout = 5s + 512MiB\n");
        assert_eq!(env["ok"], false);
        assert!(env["diagnostics"].as_str().unwrap().contains("T001"));
    }

    #[test]
    fn envelope_items_carry_codes_and_spans() {
        // Structured items mirror the text line one to one: strict hosts
        // compare these, never prose.
        let env = envelope_of("timeout = 5s + 512MiB\n");
        let items = env["items"].as_array().expect("items array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["code"], "T001");
        assert_eq!(items[0]["severity"], "error");
        let span = &items[0]["span"];
        assert!(span.is_object(), "units refusal carries a span");
        assert_eq!(span["line"], 1);
        let clean = envelope_of("port = 8080\n");
        assert_eq!(clean["items"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn envelope_items_cover_spanless_warnings_and_repeats() {
        // S001 (cycle) is spanless: null span, still an item.
        let cycle = envelope_of("a = b\nb = a\n");
        assert_eq!(cycle["ok"], false);
        let items = cycle["items"].as_array().expect("items array");
        assert!(!items.is_empty());
        assert!(items.iter().all(|it| it["code"] == "S001"));
        assert!(items.iter().all(|it| it["span"].is_null()));
        // W001 carries warning severity with a span (conformance 0002).
        let norway = envelope_of("[country]\nname = NO\n");
        let items = norway["items"].as_array().expect("items array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["code"], "W001");
        assert_eq!(items[0]["severity"], "warning");
        assert!(items[0]["span"].is_object());
        // Recovery is now single-diagnostic per over-deep construct
        // (LANG-A-006): the 65-deep fixture yields exactly one E004, not
        // one per bracket. Occurrence preservation below the depth bound
        // is still pinned by the parser's own tests.
        let deep_src = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../conformance/cases/0006-budget-depth.active"
        ))
        .expect("budget fixture readable");
        let deep = envelope_of(&deep_src);
        let items = deep["items"].as_array().expect("items array");
        assert_eq!(items.len(), 1, "one root-cause item: {items:?}");
        assert_eq!(items[0]["code"], "E004");
    }

    #[test]
    fn envelope_flood_input_items_are_bounded() {
        // 300 unclosed brackets through the shipped envelope: fail-closed
        // with E004 items, total bounded by the parser diagnostic cap.
        // Contract guard (passes via the cap): prevents unbounded
        // envelope growth from reaching JSON hosts.
        let src = format!("value = {}", "[".repeat(300));
        let env = envelope_of(&src);
        assert_eq!(env["ok"], false);
        let items = env["items"].as_array().expect("items array");
        assert!(!items.is_empty(), "flood input must fail");
        assert!(
            items.len() <= 1024,
            "envelope items bounded, got {}",
            items.len()
        );
        assert!(
            items.iter().any(|it| it["code"] == "E004"),
            "depth refusal present"
        );
        assert!(
            items
                .iter()
                .all(|it| it["code"] == "E004" || it["code"] == "E001"),
            "only the depth family (E004 over-depth, E001 unclosed)"
        );
    }

    #[test]
    fn envelope_redacts_secrets() {
        let env = envelope_of("let pw = secret(\"hunter2\")\n[out]\npass = pw\n");
        assert_eq!(env["ok"], true);
        let flat = env.to_string();
        assert!(flat.contains("***SECRET***"), "{flat}");
        assert!(!flat.contains("hunter2"), "{flat}");
    }

    #[test]
    fn envelope_rejects_invalid_utf8_shape() {
        // Non-UTF8 is exercised at the byte boundary; the inner path
        // rejects unparseable source with a coded envelope instead.
        let env = envelope_of("[unclosed\n");
        assert_eq!(env["ok"], false);
        assert!(!env["diagnostics"].as_str().unwrap().is_empty());
    }

    /// LANG-C-012: the envelope reports whether this build enforces a wall
    /// clock, on success and failure alike, so a host can detect the
    /// degradation instead of discovering it under load.
    /// LANG-C-018: a request over the cap returns null instead of trying
    /// the allocation (which would abort the instance).
    #[test]
    fn an_absurd_allocation_returns_null_instead_of_aborting() {
        assert!(!active_alloc(64).is_null());
        assert!(active_alloc(MAX_ALLOC_BYTES + 1).is_null());
        assert!(active_alloc(usize::MAX).is_null());
    }

    #[test]
    fn a_null_out_len_returns_null_instead_of_an_unmeasurable_envelope() {
        // LANG-G-021: without the length slot the host cannot read the
        // envelope, so the call fails closed. With a real slot the same
        // source returns a readable envelope.
        let bytes = b"port = 8080\n";
        let src = active_alloc(bytes.len());
        assert!(!src.is_null());
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), src, bytes.len()) };
        let ptr = unsafe { active_eval_json(src, bytes.len(), std::ptr::null_mut()) };
        assert!(ptr.is_null(), "null out_len must not produce an envelope");
        let slot = out_slot();
        let ptr = unsafe { active_eval_json(src, bytes.len(), slot) };
        let len = unsafe { *slot };
        assert!(!ptr.is_null());
        assert!(len > 0);
        let envelope = unsafe { slice::from_raw_parts(ptr, len) };
        let parsed: serde_json::Value = serde_json::from_slice(envelope).expect("json");
        assert_eq!(parsed["ok"], serde_json::json!(true));
        active_free(ptr, len);
        free_out_slot(slot);
        active_free(src, bytes.len());
    }

    #[test]
    fn freeing_an_unknown_pointer_is_a_noop_in_every_profile() {
        // LANG-G-013: a release build ignored unknown pointers while a
        // debug_assert trapped in debug, so the profiles disagreed. The
        // documented contract is "ignored"; the registry must stay intact
        // and a real allocation must still free afterwards.
        active_free(0xdead_beef as *mut u8, 8);
        let ptr = active_alloc(16);
        assert!(!ptr.is_null());
        active_free(ptr, 16);
        // Double-free of the same (now unknown) pointer is a host bug and
        // still a no-op, never a trap.
        active_free(ptr, 16);
    }

    #[test]
    fn envelopes_report_the_wall_clock_capability() {
        let expected = active_core::Budget::wall_supported();
        let ok: serde_json::Value =
            serde_json::from_str(&envelope_ok("{}", "[]", "[]")).expect("ok envelope is json");
        assert_eq!(ok["wall_supported"], serde_json::json!(expected));
        assert_eq!(ok["ok"], serde_json::json!(true));

        let err: serde_json::Value =
            serde_json::from_str(&envelope_err("E001", "synthetic", "null"))
                .expect("error envelope is json");
        assert_eq!(err["wall_supported"], serde_json::json!(expected));
        assert_eq!(err["ok"], serde_json::json!(false));
    }

    /// The evaluator still returns a coded envelope for a budget trip.
    #[test]
    fn a_pathological_document_still_returns_a_coded_envelope() {
        // A 4 KiB literal doubled twelve times (each alias interpolates
        // the PREVIOUS alias) is 16 MiB of materialised string: the size
        // accountant must trip X006 (hermetic engine, no host environment).
        let mut source = String::from("s = \"");
        source.push_str(&"x".repeat(4096));
        source.push_str("\"\n");
        let mut prev = "s".to_string();
        for i in 0..12 {
            source.push_str(&format!("a{i} = \"${{{prev}}}${{{prev}}}\"\n"));
            prev = format!("a{i}");
        }
        let envelope = eval_inner(&source, false);
        let parsed: serde_json::Value = serde_json::from_str(&envelope).expect("json");
        assert_eq!(parsed["ok"], serde_json::json!(false), "{envelope}");
        assert!(
            parsed["diagnostics"].as_str().unwrap_or("").contains("X0"),
            "a budget trip is coded: {envelope}"
        );
    }
}

#[cfg(test)]
mod abi_guard_tests {
    use super::*;

    fn read_envelope(out: *mut u8, len: usize) -> String {
        let bytes = unsafe { slice::from_raw_parts(out, len).to_vec() };
        String::from_utf8(bytes).expect("envelope is UTF-8")
    }

    #[test]
    fn an_oversized_source_length_is_refused_without_reading_out_of_bounds() {
        let src = active_alloc(16);
        assert!(!src.is_null());
        let slot = out_slot();
        let out = unsafe { active_eval_json(src, 64 * 1024 * 1024, slot) };
        let len = unsafe { *slot };
        assert!(!out.is_null(), "an ABI error is an envelope, not a trap");
        let text = read_envelope(out, len);
        assert!(
            text.contains("ABI") && text.contains("live allocation"),
            "{text}"
        );
        active_free(out, len);
        free_out_slot(slot);

        // One byte past the allocation is refused by the hash export too.
        let hashed = unsafe { active_blake3(src, 17) };
        assert!(hashed.is_null(), "out-of-bounds hash length must be null");

        let digest = unsafe { active_blake3(src, 16) };
        assert!(!digest.is_null());
        let hex = read_envelope(digest, 64);
        assert!(
            hex.len() == 64
                && hex
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "{hex}"
        );
        active_free(digest, 64);
        active_free(src, 16);
    }

    #[test]
    fn a_null_source_pointer_is_refused() {
        let slot = out_slot();
        let out = unsafe { active_eval_json(std::ptr::null(), 0, slot) };
        let len = unsafe { *slot };
        assert!(!out.is_null());
        let text = read_envelope(out, len);
        assert!(text.contains("null pointer"), "{text}");
        active_free(out, len);
        free_out_slot(slot);
        assert!(unsafe { active_blake3(std::ptr::null(), 0) }.is_null());
    }

    #[test]
    fn out_len_must_be_a_writable_live_slot() {
        // SOLID-025: the length slot is written through a host pointer.
        let text = b"port = 8080\n";
        let src = active_alloc(text.len());
        assert!(!src.is_null());
        unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), src, text.len()) };
        let size = std::mem::size_of::<usize>();

        // Exactly one usize in a live buffer: accepted.
        let slot = out_slot();
        let out = unsafe { active_eval_json(src, text.len(), slot) };
        assert!(!out.is_null(), "an exact-size live slot must be accepted");
        let len = unsafe { *slot };
        active_free(out, len);
        free_out_slot(slot);

        // A live buffer too small for a usize: refused, and no write.
        let small = active_alloc(size - 1);
        assert!(!small.is_null());
        let out = unsafe { active_eval_json(src, text.len(), small.cast::<usize>()) };
        assert!(out.is_null(), "a too-small live slot must be refused");
        active_free(small, size - 1);

        // A freed buffer: refused.
        let freed = out_slot();
        free_out_slot(freed);
        let out = unsafe { active_eval_json(src, text.len(), freed) };
        assert!(out.is_null(), "a freed slot must be refused");

        // A pointer outside the live registry (a native stack slot is the
        // same shape): refused, never written.
        let mut stack = 0usize;
        let out = unsafe { active_eval_json(src, text.len(), &mut stack) };
        assert!(out.is_null(), "a non-registry slot must be refused");
        assert_eq!(stack, 0, "the refused call must not write");

        // A live but misaligned slot: refused.
        let raw = active_alloc(size + 1);
        assert!(!raw.is_null());
        let out = unsafe { active_eval_json(src, text.len(), raw.add(1).cast::<usize>()) };
        assert!(out.is_null(), "a misaligned slot must be refused");
        active_free(raw, size + 1);

        // Aliasing the source buffer is allowed by the registry when it has
        // room: the source is read before the length is written.
        let alias_len = size.max(text.len());
        let alias = active_alloc(alias_len);
        assert!(!alias.is_null());
        unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), alias, text.len()) };
        let out = unsafe { active_eval_json(alias, text.len(), alias.cast::<usize>()) };
        assert!(!out.is_null(), "an aliased live source slot is allowed");
        let len = unsafe { *(alias.cast::<usize>()) };
        active_free(out, len);
        active_free(alias, alias_len);

        active_free(src, text.len());
    }
    // ---- L-P63 (C15): active_eval_json_options contract ----
    fn call_options_raw(
        source: &[u8],
        options: Option<&[u8]>,
        out_len: *mut usize,
    ) -> (*mut u8, usize) {
        let src = active_alloc(source.len().max(1));
        assert!(!src.is_null());
        if !source.is_empty() {
            unsafe {
                std::ptr::copy_nonoverlapping(source.as_ptr(), src, source.len());
            }
        }
        let opt_ptr = match options {
            Some(bytes) => {
                let p = active_alloc(bytes.len().max(1));
                assert!(!p.is_null());
                if !bytes.is_empty() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
                    }
                }
                p
            }
            None => std::ptr::null_mut(),
        };
        let out = unsafe {
            active_eval_json_options(
                src,
                source.len(),
                opt_ptr,
                options.map(<[u8]>::len).unwrap_or(0),
                out_len,
            )
        };
        let len = if out.is_null() || out_len.is_null() {
            0
        } else {
            unsafe { *out_len }
        };
        // Free the inputs after the call; the envelope (if any) stays live.
        active_free(src, source.len().max(1));
        if !opt_ptr.is_null() {
            active_free(opt_ptr, options.map(<[u8]>::len).unwrap_or(1).max(1));
        }
        (out, len)
    }

    fn call_options(source: &str, options: Option<&str>) -> serde_json::Value {
        let slot = out_slot();
        let (out, len) = call_options_raw(source.as_bytes(), options.map(str::as_bytes), slot);
        assert!(!out.is_null(), "options call must return an envelope");
        let text = read_envelope(out, len);
        active_free(out, len);
        free_out_slot(slot);
        serde_json::from_str(&text).expect("envelope is JSON")
    }

    fn bad_argument(envelope: &serde_json::Value, needle: &str) {
        assert_eq!(envelope["ok"], serde_json::json!(false), "{envelope}");
        let diagnostics = envelope["diagnostics"]
            .as_str()
            .expect("diagnostics string");
        assert!(
            diagnostics.contains("[BAD_ARGUMENT]") && diagnostics.contains(needle),
            "{envelope}"
        );
        let item_message = envelope["items"][0]["message"]
            .as_str()
            .expect("item message");
        assert!(item_message.contains(needle), "{envelope}");
    }

    #[test]
    fn wasm_options_export_contract() {
        // clock_epoch_s in window supplies clock.now.
        let ok = call_options("a = clock.now\n", Some(r#"{"clock_epoch_s":1796688000}"#));
        assert_eq!(ok["ok"], serde_json::json!(true), "{ok}");
        assert_eq!(ok["json"]["a"]["$active.instant"]["epoch_s"], 1796688000);
        eprintln!("clock_gate_precedence_matrix#wasm-options-clock ok");
        // clock_epoch_s null = no clock; clock.now refuses E056.
        let none = call_options("a = clock.now\n", Some(r#"{"clock_epoch_s":null}"#));
        assert_eq!(none["ok"], serde_json::json!(false), "{none}");
        assert!(
            none["diagnostics"].as_str().unwrap().contains("E056"),
            "{none}"
        );
        eprintln!("clock_gate_precedence_matrix#wasm-options-null-clock ok");
        // Empty options (len 0, null ptr) = no clock, default budget.
        let slot = out_slot();
        let (out, len) = call_options_raw(b"a = 1\n", None, slot);
        assert!(!out.is_null());
        let text = read_envelope(out, len);
        let empty: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(empty["ok"], serde_json::json!(true), "{empty}");
        active_free(out, len);
        free_out_slot(slot);
        eprintln!("clock_gate_precedence_matrix#wasm-options-empty ok");
        // options_len > 0 with a null pointer.
        let slot = out_slot();
        let src = active_alloc(6);
        unsafe {
            std::ptr::copy_nonoverlapping(b"a = 1\n".as_ptr(), src, 6);
        }
        let out = unsafe { active_eval_json_options(src, 6, std::ptr::null(), 5, slot) };
        assert!(!out.is_null());
        let text = read_envelope(out, unsafe { *slot });
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert!(
            text.contains("ABI") && text.contains("null options pointer"),
            "{parsed}"
        );
        active_free(out, unsafe { *slot });
        free_out_slot(slot);
        active_free(src, 6);
        eprintln!("clock_gate_precedence_matrix#wasm-options-null-ptr ok");
        // Null source, null/misaligned out_len slot.
        let slot = out_slot();
        let out =
            unsafe { active_eval_json_options(std::ptr::null(), 0, std::ptr::null(), 0, slot) };
        assert!(!out.is_null());
        let text = read_envelope(out, unsafe { *slot });
        assert!(
            text.contains("ABI") && text.contains("null pointer argument"),
            "{text}"
        );
        active_free(out, unsafe { *slot });
        free_out_slot(slot);
        let src = active_alloc(6);
        unsafe {
            std::ptr::copy_nonoverlapping(b"a = 1\n".as_ptr(), src, 6);
        }
        assert!(unsafe {
            active_eval_json_options(src, 6, std::ptr::null(), 0, std::ptr::null_mut())
        }
        .is_null());
        let raw_slot = active_alloc(std::mem::size_of::<usize>() + 1);
        assert!(unsafe {
            active_eval_json_options(src, 6, std::ptr::null(), 0, raw_slot.add(1).cast::<usize>())
        }
        .is_null());
        active_free(raw_slot, std::mem::size_of::<usize>() + 1);
        active_free(src, 6);
        eprintln!("clock_gate_precedence_matrix#wasm-options-slot-and-source ok");
        // Unknown / duplicate / decoded-duplicate keys, with quote/backslash escaping.
        let unknown = call_options("a = 1\n", Some(r#"{"bogus":1}"#));
        bad_argument(&unknown, "unknown options field `bogus`");
        eprintln!("clock_gate_precedence_matrix#wasm-options-unknown-key ok");
        let duplicate = call_options("a = 1\n", Some(r#"{"clock_epoch_s":1,"clock_epoch_s":2}"#));
        bad_argument(&duplicate, "duplicate options field `clock_epoch_s`");
        let decoded_dup = call_options(
            "a = 1\n",
            Some(r#"{"clock_epoch_s":1,"clock_\u0065poch_s":2}"#),
        );
        bad_argument(&decoded_dup, "duplicate options field `clock_epoch_s`");
        eprintln!("clock_gate_precedence_matrix#wasm-options-duplicate-key ok");
        // Unknown and duplicate keys containing a quote and a backslash:
        // one parseable JSON envelope, decoded message exact, and the raw
        // diagnostics field escaped (no unescaped quote inside it).
        let tricky_key = "bog\"us\\key";
        let tricky_unknown_raw = r#"{"bog\"us\\key":1}"#;
        let slot = out_slot();
        let (out, len) = call_options_raw(b"a = 1\n", Some(tricky_unknown_raw.as_bytes()), slot);
        assert!(!out.is_null());
        let raw_text = read_envelope(out, len);
        active_free(out, len);
        free_out_slot(slot);
        let tricky_unknown: serde_json::Value =
            serde_json::from_str(&raw_text).expect("quote-key envelope is JSON");
        let expected_msg = format!("unknown options field `{tricky_key}`");
        assert_eq!(tricky_unknown["ok"], serde_json::json!(false), "{raw_text}");
        assert_eq!(
            tricky_unknown["diagnostics"],
            serde_json::json!(format!("[BAD_ARGUMENT] {expected_msg}")),
            "{raw_text}"
        );
        assert_eq!(
            tricky_unknown["items"][0]["message"],
            serde_json::json!(expected_msg),
            "{raw_text}"
        );
        assert!(
            raw_text.contains(r#"bog\"us\\key"#),
            "raw envelope must escape the key: {raw_text}"
        );
        let tricky_dup_raw = r#"{"bog\"us\\key":1,"bog\"us\\key":2}"#;
        let dup = call_options("a = 1\n", Some(tricky_dup_raw));
        let dup_msg = format!("duplicate options field `{tricky_key}`");
        bad_argument(&dup, &dup_msg);
        assert_eq!(
            dup["items"][0]["message"],
            serde_json::json!(dup_msg),
            "{dup}"
        );
        eprintln!("clock_gate_precedence_matrix#wasm-options-quote-key ok");
        let budget_dup = call_options(
            "a = 1\n",
            Some(r#"{"budget":{"max_nodes":1,"max_nodes":2}}"#),
        );
        bad_argument(&budget_dup, "duplicate budget field `max_nodes`");
        let budget_unknown = call_options("a = 1\n", Some(r#"{"budget":{"clock_epoch_s":1}}"#));
        bad_argument(&budget_unknown, "unknown budget field `clock_epoch_s`");
        let budget_null = call_options("a = 1\n", Some(r#"{"budget":null}"#));
        assert_eq!(budget_null["ok"], serde_json::json!(true), "{budget_null}");
        eprintln!("clock_gate_precedence_matrix#wasm-options-budget ok");
        // clock_epoch_s grammar: string/float/bool/out-of-window/-0 take the
        // clock message; a leading-zero token is malformed JSON.
        let clock_msg = "clock_epoch_s must be an integer in [-62135596800, 253402300799] or null";
        for raw in [
            r#"{"clock_epoch_s":"100"}"#,
            r#"{"clock_epoch_s":1.5}"#,
            r#"{"clock_epoch_s":true}"#,
            r#"{"clock_epoch_s":253402300800}"#,
            r#"{"clock_epoch_s":-62135596801}"#,
            r#"{"clock_epoch_s":-0}"#,
        ] {
            let out = call_options("a = 1\n", Some(raw));
            bad_argument(&out, clock_msg);
        }
        let leading = call_options("a = 1\n", Some(r#"{"clock_epoch_s":01}"#));
        assert!(
            leading["diagnostics"]
                .as_str()
                .unwrap()
                .contains("[BAD_ARGUMENT] options is not valid JSON"),
            "{leading}"
        );
        eprintln!("clock_gate_precedence_matrix#wasm-options-clock-grammar ok");
        let non_object = call_options("a = 1\n", Some("[]"));
        bad_argument(&non_object, "options must be a JSON object");
        eprintln!("clock_gate_precedence_matrix#wasm-options-non-object ok");
        // Existing exports gain no clock: active_eval_json refuses clock.now.
        let env: serde_json::Value =
            serde_json::from_str(&eval_inner("a = clock.now\n", false)).expect("envelope");
        assert_eq!(env["ok"], serde_json::json!(false), "{env}");
        assert!(
            env["diagnostics"].as_str().unwrap().contains("E056"),
            "{env}"
        );
        eprintln!("clock_gate_precedence_matrix#wasm-existing-export-no-clock ok");
        // Source UTF-8 is judged before options UTF-8.
        let slot = out_slot();
        let bad_src = active_alloc(2);
        unsafe {
            *bad_src = 0xFF;
            *bad_src.add(1) = 0xFE;
        }
        let bad_opt = active_alloc(2);
        unsafe {
            *bad_opt = 0xFF;
            *bad_opt.add(1) = 0xFE;
        }
        let out = unsafe { active_eval_json_options(bad_src, 2, bad_opt, 2, slot) };
        assert!(!out.is_null());
        let text = read_envelope(out, unsafe { *slot });
        assert!(
            text.contains("source is not valid UTF-8")
                && !text.contains("options is not valid UTF-8"),
            "{text}"
        );
        active_free(out, unsafe { *slot });
        free_out_slot(slot);
        active_free(bad_src, 2);
        active_free(bad_opt, 2);
        eprintln!("clock_gate_precedence_matrix#wasm-options-utf8-order ok");
    }

    fn call_sandboxed(manifest: &str) -> serde_json::Value {
        let src = active_alloc(manifest.len().max(1));
        assert!(!src.is_null());
        unsafe {
            std::ptr::copy_nonoverlapping(manifest.as_ptr(), src, manifest.len());
        }
        let slot = out_slot();
        let out = unsafe { active_eval_sandboxed_json(src, manifest.len(), slot) };
        assert!(!out.is_null(), "sandboxed call must return an envelope");
        let text = read_envelope(out, unsafe { *slot });
        active_free(out, unsafe { *slot });
        free_out_slot(slot);
        active_free(src, manifest.len().max(1));
        serde_json::from_str(&text).expect("envelope is JSON")
    }

    #[test]
    fn wasm_sandboxed_clock_contract() {
        // L-P63: the sandboxed export's sole clock channel is the closure
        // manifest clock_s (version 2); a clock_s defect is a manifest
        // failure (PARSE envelope), never BAD_ARGUMENT or E048.
        let doc_b64 = "YSA9IGNsb2NrLm5vdwo=";
        let with_clock = call_sandboxed(&format!(
            "{{\"version\":2,\"document_b64\":\"{doc_b64}\",\"clock_s\":1000}}"
        ));
        assert_eq!(with_clock["ok"], serde_json::json!(true), "{with_clock}");
        assert_eq!(
            with_clock["json"]["a"]["$active.instant"]["epoch_s"], 1000,
            "{with_clock}"
        );
        eprintln!("clock_sandbox_closure_at_agree_disagree_absent#wasm-sandboxed-with-clock-s ok");
        let without_clock =
            call_sandboxed(&format!("{{\"version\":2,\"document_b64\":\"{doc_b64}\"}}"));
        assert_eq!(
            without_clock["ok"],
            serde_json::json!(false),
            "{without_clock}"
        );
        let diags = without_clock["diagnostics"].as_str().expect("diagnostics");
        assert!(diags.contains("E056"), "{without_clock}");
        eprintln!(
            "clock_sandbox_closure_at_agree_disagree_absent#wasm-sandboxed-without-clock-s ok"
        );
        let bad_clock = call_sandboxed(&format!(
            "{{\"version\":2,\"document_b64\":\"{doc_b64}\",\"clock_s\":253402300800}}"
        ));
        assert_eq!(bad_clock["ok"], serde_json::json!(false), "{bad_clock}");
        let diags = bad_clock["diagnostics"].as_str().expect("diagnostics");
        assert!(
            diags.contains("PARSE") && !diags.contains("E048") && !diags.contains("BAD_ARGUMENT"),
            "bad clock_s is a manifest failure: {bad_clock}"
        );
        eprintln!(
            "clock_sandbox_closure_at_agree_disagree_absent#wasm-sandboxed-bad-clock-parse ok"
        );
    }
}

/// L-P28: evaluate a §7.2a closure manifest passed as UTF-8 bytes.
///
/// # Safety
///
/// `manifest_ptr` must point to `manifest_len` live bytes.
#[no_mangle]
pub unsafe extern "C" fn active_eval_sandboxed_json(
    manifest_ptr: *const u8,
    manifest_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len_writable(out_len) {
        return std::ptr::null_mut();
    }
    let envelope = match catch_unwind(AssertUnwindSafe(|| {
        if manifest_ptr.is_null() {
            return envelope_err("ABI", "null pointer argument", "null");
        }
        if let Some(message) = source_bounds_error(manifest_ptr, manifest_len) {
            return envelope_err("ABI", message, "null");
        }
        let bytes = unsafe { slice::from_raw_parts(manifest_ptr, manifest_len) };
        match str::from_utf8(bytes) {
            Ok(text) => eval_manifest_inner(text),
            Err(_) => envelope_err("UTF8", "manifest is not valid UTF-8", "null"),
        }
    })) {
        Ok(envelope) => envelope,
        Err(_) => envelope_err("PANIC", "evaluation panicked; input rejected", "null"),
    };
    let bytes = envelope.into_bytes();
    let len = bytes.len();
    let (ptr, _) = retain(bytes);
    unsafe { *out_len = len };
    ptr
}

/// L-P35: evaluate with a narrowed held-authority set (comma-separated
/// names in `caps_ptr`/`caps_len`; empty means none).
///
/// # Safety
///
/// Both byte ranges must be registered with `active_alloc`.
#[no_mangle]
pub unsafe extern "C" fn active_eval_json_caps(
    src_ptr: *const u8,
    src_len: usize,
    caps_ptr: *const u8,
    caps_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    eval_json_caps_impl(src_ptr, src_len, caps_ptr, caps_len, out_len, false)
}

/// L-P35 + L-P05: the capability export under pure evaluation. Refuses
/// env reads, unpinned includes, and profile overrides (E047) after the
/// authority set is applied.
///
/// # Safety
///
/// Both byte ranges must be registered with `active_alloc`.
#[no_mangle]
pub unsafe extern "C" fn active_eval_json_caps_pure(
    src_ptr: *const u8,
    src_len: usize,
    caps_ptr: *const u8,
    caps_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    eval_json_caps_impl(src_ptr, src_len, caps_ptr, caps_len, out_len, true)
}

unsafe fn eval_json_caps_impl(
    src_ptr: *const u8,
    src_len: usize,
    caps_ptr: *const u8,
    caps_len: usize,
    out_len: *mut usize,
    pure: bool,
) -> *mut u8 {
    if !out_len_writable(out_len) {
        return std::ptr::null_mut();
    }
    let envelope = match catch_unwind(AssertUnwindSafe(|| {
        if src_ptr.is_null() || caps_ptr.is_null() {
            return envelope_err("ABI", "null pointer argument", "null");
        }
        if let Some(message) = source_bounds_error(src_ptr, src_len) {
            return envelope_err("ABI", message, "null");
        }
        let caps = match source_bounds_error(caps_ptr, caps_len) {
            Some(message) => return envelope_err("ABI", message, "null"),
            None => unsafe { slice::from_raw_parts(caps_ptr, caps_len) },
        };
        let Ok(caps) = str::from_utf8(caps) else {
            return envelope_err("UTF8", "capabilities are not UTF-8", "null");
        };
        let bytes = unsafe { slice::from_raw_parts(src_ptr, src_len) };
        match str::from_utf8(bytes) {
            Ok(text) => eval_inner_caps(text, pure, Some(caps)),
            Err(_) => envelope_err("UTF8", "source is not valid UTF-8", "null"),
        }
    })) {
        Ok(env) => env,
        Err(_) => envelope_err("PANIC", "evaluation panicked; input rejected", "null"),
    };
    let bytes = envelope.into_bytes();
    let len = bytes.len();
    let (ptr, _) = retain(bytes);
    unsafe { *out_len = len };
    ptr
}

/// Parsed `active_eval_json_options` object (L-P63): the deterministic
/// clock (`clock_epoch_s`) and an optional `budget` object.
struct EvalOptions {
    budget: Option<active_core::Budget>,
    clock: Option<i64>,
}

const CLOCK_OPTION_MESSAGE: &str =
    "clock_epoch_s must be an integer in [-62135596800, 253402300799] or null";

fn json_skip_ws(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\n' | b'\r') {
        index += 1;
    }
    index
}

/// End index (exclusive) of the JSON string starting at `start` (which
/// must point at the opening quote). Valid JSON is assumed: the text was
/// already parsed by serde_json.
fn json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return Some(index + 1),
            _ => index += 1,
        }
    }
    None
}

/// End index (exclusive) of the JSON value starting at `start`.
fn json_value_end(bytes: &[u8], start: usize) -> Option<usize> {
    let index = json_skip_ws(bytes, start);
    if index >= bytes.len() {
        return None;
    }
    match bytes[index] {
        b'"' => json_string_end(bytes, index),
        b'{' => {
            let mut cursor = json_skip_ws(bytes, index + 1);
            if cursor < bytes.len() && bytes[cursor] == b'}' {
                return Some(cursor + 1);
            }
            loop {
                cursor = json_skip_ws(bytes, cursor);
                if cursor >= bytes.len() || bytes[cursor] != b'"' {
                    return None;
                }
                cursor = json_string_end(bytes, cursor)?;
                cursor = json_skip_ws(bytes, cursor);
                if cursor >= bytes.len() || bytes[cursor] != b':' {
                    return None;
                }
                cursor = json_value_end(bytes, cursor + 1)?;
                cursor = json_skip_ws(bytes, cursor);
                if cursor >= bytes.len() {
                    return None;
                }
                match bytes[cursor] {
                    b',' => cursor += 1,
                    b'}' => return Some(cursor + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            let mut cursor = json_skip_ws(bytes, index + 1);
            if cursor < bytes.len() && bytes[cursor] == b']' {
                return Some(cursor + 1);
            }
            loop {
                cursor = json_value_end(bytes, cursor)?;
                cursor = json_skip_ws(bytes, cursor);
                if cursor >= bytes.len() {
                    return None;
                }
                match bytes[cursor] {
                    b',' => cursor += 1,
                    b']' => return Some(cursor + 1),
                    _ => return None,
                }
            }
        }
        _ => {
            let mut cursor = index;
            while cursor < bytes.len()
                && !matches!(
                    bytes[cursor],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'
                )
            {
                cursor += 1;
            }
            (cursor > index).then_some(cursor)
        }
    }
}

/// Top-level `(decoded key, raw value text)` pairs of a JSON object.
/// Keys are compared after JSON unescaping, so `"a"` and `"\u0061"` are
/// the same key.
fn json_object_entries(text: &str) -> Option<Vec<(String, &str)>> {
    let bytes = text.as_bytes();
    let mut cursor = json_skip_ws(bytes, 0);
    if cursor >= bytes.len() || bytes[cursor] != b'{' {
        return None;
    }
    cursor = json_skip_ws(bytes, cursor + 1);
    let mut entries = Vec::new();
    if cursor < bytes.len() && bytes[cursor] == b'}' {
        return Some(entries);
    }
    loop {
        cursor = json_skip_ws(bytes, cursor);
        if cursor >= bytes.len() || bytes[cursor] != b'"' {
            return None;
        }
        let key_end = json_string_end(bytes, cursor)?;
        let key: String = serde_json::from_str(&text[cursor..key_end]).ok()?;
        cursor = json_skip_ws(bytes, key_end);
        if cursor >= bytes.len() || bytes[cursor] != b':' {
            return None;
        }
        let value_start = json_skip_ws(bytes, cursor + 1);
        let value_end = json_value_end(bytes, value_start)?;
        entries.push((key, &text[value_start..value_end]));
        cursor = json_skip_ws(bytes, value_end);
        if cursor >= bytes.len() {
            return None;
        }
        match bytes[cursor] {
            b',' => cursor += 1,
            b'}' => return Some(entries),
            _ => return None,
        }
    }
}

fn first_duplicate_key(entries: &[(String, &str)]) -> Option<String> {
    let mut seen = std::collections::HashSet::new();
    for (key, _) in entries {
        if !seen.insert(key.as_str()) {
            return Some(key.clone());
        }
    }
    None
}

/// The raw JSON integer token grammar `0|-?[1-9][0-9]*` (so `-0` and
/// leading zeros never match; a leading-zero token is rejected earlier as
/// malformed JSON).
fn is_json_integer_token(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes == b"0" {
        return true;
    }
    let digits = if bytes[0] == b'-' { &bytes[1..] } else { bytes };
    !digits.is_empty() && digits[0] != b'0' && digits.iter().all(|b| b.is_ascii_digit())
}

/// Parse the options object accepted by [`active_eval_json_options`].
///
/// The object admits exactly the optional keys `clock_epoch_s` (a JSON
/// integer token in [-62135596800, 253402300799], or null) and `budget`
/// (the existing budget object, or null). Unknown keys, duplicate keys at
/// the top level or inside budget (compared after JSON unescaping), a
/// non-object, malformed JSON, and any other `clock_epoch_s` shape are
/// BAD_ARGUMENT messages.
fn options_from_json(text: &str) -> Result<EvalOptions, String> {
    // Malformed JSON (including a leading-zero integer, which JSON
    // forbids) reports the serde error; `-0` is valid JSON and is judged
    // by the clock token grammar below.
    serde_json::from_str::<serde_json::Value>(text)
        .map_err(|e| format!("options is not valid JSON: {e}"))?;
    let Some(entries) = json_object_entries(text) else {
        return Err("options must be a JSON object".to_string());
    };
    if let Some(key) = first_duplicate_key(&entries) {
        return Err(format!("duplicate options field `{key}`"));
    }
    for (key, _) in &entries {
        if !matches!(key.as_str(), "clock_epoch_s" | "budget") {
            return Err(format!("unknown options field `{key}`"));
        }
    }
    let mut options = EvalOptions {
        budget: None,
        clock: None,
    };
    for (key, raw) in entries {
        if key == "budget" {
            if raw == "null" {
                continue;
            }
            if raw.starts_with('{') {
                if let Some(budget_entries) = json_object_entries(raw) {
                    if let Some(duplicate) = first_duplicate_key(&budget_entries) {
                        return Err(format!("duplicate budget field `{duplicate}`"));
                    }
                }
            }
            options.budget = Some(budget_from_json(raw)?);
        } else if key == "clock_epoch_s" {
            if raw == "null" {
                continue;
            }
            if !is_json_integer_token(raw) {
                return Err(CLOCK_OPTION_MESSAGE.to_string());
            }
            let Ok(epoch) = raw.parse::<i64>() else {
                return Err(CLOCK_OPTION_MESSAGE.to_string());
            };
            if !active_core::types::instant_in_window(epoch) {
                return Err(CLOCK_OPTION_MESSAGE.to_string());
            }
            options.clock = Some(epoch);
        }
    }
    Ok(options)
}

/// L-P63: evaluate UTF-8 source with a JSON options object carrying the
/// deterministic clock (`clock_epoch_s`, epoch seconds) and/or a budget.
/// The envelope shape is identical to [`active_eval_json`]; a malformed
/// options object returns a `BAD_ARGUMENT` envelope instead of evaluating.
/// Without `clock_epoch_s`, a `clock.now` read is E056.
///
/// # Safety
///
/// Same obligations as [`active_eval_json`] for `src_ptr` and `out_len`;
/// when `options_len` is non-zero, those many bytes at `options_ptr`
/// must be live in the registry. An empty options object (`options_len
/// == 0`) means no clock and the default budget, and `options_ptr` is
/// never dereferenced.
#[no_mangle]
pub unsafe extern "C" fn active_eval_json_options(
    src_ptr: *const u8,
    src_len: usize,
    options_ptr: *const u8,
    options_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len_writable(out_len) {
        return std::ptr::null_mut();
    }
    let envelope = match catch_unwind(AssertUnwindSafe(|| {
        if src_ptr.is_null() {
            return envelope_err("ABI", "null pointer argument", "null");
        }
        if let Some(message) = source_bounds_error(src_ptr, src_len) {
            return envelope_err("ABI", message, "null");
        }
        let options_bytes: Option<&[u8]> = if options_len == 0 {
            None
        } else {
            if options_ptr.is_null() {
                return envelope_err("ABI", "null options pointer", "null");
            }
            if let Some(message) = source_bounds_error(options_ptr, options_len) {
                return envelope_err("ABI", message, "null");
            }
            // SAFETY: the registry proves `options_len` bytes are live.
            Some(unsafe { slice::from_raw_parts(options_ptr, options_len) })
        };
        // SAFETY: the registry proves `src_len` bytes are live at `src_ptr`.
        let bytes = unsafe { slice::from_raw_parts(src_ptr, src_len) };
        let Ok(source) = str::from_utf8(bytes) else {
            return envelope_err("UTF8", "source is not valid UTF-8", "null");
        };
        let parsed = match options_bytes {
            None => EvalOptions {
                budget: None,
                clock: None,
            },
            Some(raw) => match str::from_utf8(raw) {
                Ok(text) => match options_from_json(text) {
                    Ok(parsed) => parsed,
                    Err(message) => return envelope_err("BAD_ARGUMENT", &message, "null"),
                },
                Err(_) => return envelope_err("UTF8", "options is not valid UTF-8", "null"),
            },
        };
        eval_inner_clock(source, false, None, parsed.budget, parsed.clock)
    })) {
        Ok(env) => env,
        Err(_) => envelope_err("PANIC", "evaluation panicked; input rejected", "null"),
    };
    let bytes = envelope.into_bytes();
    let len = bytes.len();
    let (ptr, _) = retain(bytes);
    // SAFETY: out_len was checked writable in a live registry buffer.
    unsafe {
        *out_len = len;
    }
    ptr
}
