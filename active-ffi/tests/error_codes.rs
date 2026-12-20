//! Reachable FFI error codes (LANG-G-007).
//!
//! Codes 2 (`UNRESOLVED_REF`) and 7 (`INCLUDE_FAIL`) were defined in the
//! header and documented in `docs/FFI.md`, yet no path ever passed them to
//! `set_last`: a C host switching on `active_last_error()` could never see
//! them. These tests drive the BUILT cdylib through the exported symbols
//! and assert each code is observable from the shipped behaviour:
//!
//! - an unresolved identifier warns (W001) and `active_check` reports 2;
//! - a document whose include cannot be resolved reports 7 from both
//!   `active_check` and `active_eval`, never the generic parse code 1;
//! - a refused array comprehension (E050/E051, L-P12) is a fail-closed
//!   source-layer refusal: `active_check`, `active_eval`, and
//!   `active_validate` all report 1, and eval returns null;
//! - a parse-budget refusal (E029) keeps that same class across all three
//!   surfaces. The code is the parser's own bound, and the one the L-P12
//!   expansion pass charges its emitted nodes against, so a host never sees
//!   either as a schema failure;
//! - a clean document keeps reporting 0, so the mapping cannot pass by
//!   turning every check into a failure.
//!
//! Skips honestly when the cdylib is absent (build the crate first), except
//! under CI where a missing artifact fails: a gate that claims to prove an
//! FFI path must not pass without the library under test. Miri always skips
//! (it cannot dlopen a host library).

use std::path::PathBuf;
use std::ptr;

type ParseFn =
    unsafe extern "C" fn(*const u8, usize, *const std::ffi::c_void) -> *mut std::ffi::c_void;
type CheckFn =
    unsafe extern "C" fn(*const std::ffi::c_void, *const std::ffi::c_void) -> *mut std::ffi::c_void;
type EvalFn =
    unsafe extern "C" fn(*const std::ffi::c_void, *const std::ffi::c_void) -> *mut std::ffi::c_void;
type LenFn = unsafe extern "C" fn(*const std::ffi::c_void) -> usize;
type CodeFn = unsafe extern "C" fn(*const std::ffi::c_void, usize) -> *const std::os::raw::c_char;
type SeverityFn = unsafe extern "C" fn(*const std::ffi::c_void, usize) -> u32;
type FreeFn = unsafe extern "C" fn(*mut std::ffi::c_void);
type LastErrorFn = unsafe extern "C" fn() -> i32;
type LimitsSetFn = unsafe extern "C" fn(usize, u64) -> i32;

const OK: i32 = 0;
const PARSE: i32 = 1;
const UNRESOLVED_REF: i32 = 2;
const INCLUDE_FAIL: i32 = 7;

fn cdylib_path() -> Option<PathBuf> {
    if cfg!(miri) {
        // Miri cannot dlopen a host cdylib: libloading calls OS APIs the
        // interpreter does not model. The library-level tests still run.
        return None;
    }
    // An explicit override wins, mirroring
    // `conformance/harness/diff_vectors.py::find_cdylib`: a container or
    // CI build lands in an isolated `CARGO_TARGET_DIR`, and a stale
    // in-repo artifact must never decide which cdylib this test drives.
    if let Some(explicit) = std::env::var_os("ACTIVE_FFI_LIB") {
        let candidate = PathBuf::from(explicit);
        return candidate.is_file().then_some(candidate);
    }
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let name = if cfg!(target_os = "windows") {
        "active_ffi.dll"
    } else if cfg!(target_os = "macos") {
        "libactive_ffi.dylib"
    } else {
        "libactive_ffi.so"
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("target")
        .join(profile)
        .join(name);
    path.is_file().then_some(path)
}

/// Everything the code assertions need from one loaded cdylib.
struct Api {
    parse: libloading::Symbol<'static, ParseFn>,
    check: libloading::Symbol<'static, CheckFn>,
    validate: libloading::Symbol<'static, CheckFn>,
    eval: libloading::Symbol<'static, EvalFn>,
    len: libloading::Symbol<'static, LenFn>,
    code: libloading::Symbol<'static, CodeFn>,
    severity: libloading::Symbol<'static, SeverityFn>,
    value_free: libloading::Symbol<'static, FreeFn>,
    diagnostics_free: libloading::Symbol<'static, FreeFn>,
    module_free: libloading::Symbol<'static, FreeFn>,
    last_error: libloading::Symbol<'static, LastErrorFn>,
    limits_set: libloading::Symbol<'static, LimitsSetFn>,
}

fn load() -> Option<Api> {
    let path = cdylib_path()?;
    // SAFETY: the library stays alive (leaked) for the whole test process,
    // so every symbol borrow is genuinely 'static.
    unsafe {
        let lib: &'static libloading::Library = Box::leak(Box::new(
            libloading::Library::new(&path).expect("dlopen cdylib"),
        ));
        Some(Api {
            parse: lib.get(b"active_module_parse").expect("symbol"),
            check: lib.get(b"active_check").expect("symbol"),
            validate: lib.get(b"active_validate").expect("symbol"),
            eval: lib.get(b"active_eval").expect("symbol"),
            len: lib.get(b"active_diagnostics_len").expect("symbol"),
            code: lib.get(b"active_diagnostic_code").expect("symbol"),
            severity: lib.get(b"active_diagnostic_severity").expect("symbol"),
            value_free: lib.get(b"active_value_free").expect("symbol"),
            diagnostics_free: lib.get(b"active_diagnostics_free").expect("symbol"),
            module_free: lib.get(b"active_module_free").expect("symbol"),
            last_error: lib.get(b"active_last_error").expect("symbol"),
            limits_set: lib.get(b"active_parse_limits_set").expect("symbol"),
        })
    }
}

/// Load the built cdylib, or report the skip honestly.
///
/// A local `cargo test -p active-ffi` does not build the `cdylib` artifact,
/// so a missing library skips (build the crate first). Under CI the
/// workspace is built before the test step, and an evidence test that
/// claims to drive an FFI path must not pass without the library under
/// test: a missing artifact is a configuration error. Miri cannot dlopen a
/// host library at all, so its skip is always expected.
fn load_or_skip() -> Option<Api> {
    let api = load();
    if api.is_none() {
        assert!(
            cfg!(miri) || std::env::var_os("CI").is_none(),
            "the FFI cdylib is absent under CI; build `active-ffi` first so this test provides evidence"
        );
        eprintln!("SKIP: cdylib absent (build the crate first)");
    }
    api
}

/// Parse source bytes into a handle; asserts the shipped parser accepts it
/// (both fixtures are syntactically valid, includes are only recorded).
unsafe fn parse(api: &Api, source: &str) -> *mut std::ffi::c_void {
    let handle = (api.parse)(source.as_ptr(), source.len(), ptr::null());
    assert!(
        !handle.is_null(),
        "the parser records includes and accepts `{}`; last_error={}",
        source.lines().next().unwrap_or(""),
        (api.last_error)()
    );
    assert_eq!(
        (api.last_error)(),
        OK,
        "a successful parse reports OK before any check runs"
    );
    handle
}

/// Severity-1/2/3/4 rows of a diagnostic set, then frees it.
unsafe fn drain(api: &Api, set: *mut std::ffi::c_void) -> Vec<(String, u32)> {
    assert!(!set.is_null(), "check must return an owned set, never null");
    let len = (api.len)(set);
    let mut rows = Vec::with_capacity(len);
    for i in 0..len {
        let code = (api.code)(set, i);
        assert!(!code.is_null(), "every diagnostic carries a code");
        let code = std::ffi::CStr::from_ptr(code)
            .to_string_lossy()
            .into_owned();
        rows.push((code, (api.severity)(set, i)));
    }
    (api.diagnostics_free)(set);
    rows
}

#[test]
fn an_unresolved_identifier_reports_code_2() {
    let Some(api) = load_or_skip() else {
        return;
    };
    // SAFETY: every pointer is produced by the library under test; the
    // handles are freed exactly once at the end of each branch.
    unsafe {
        let handle = parse(&api, "x = nosuch_name\n");
        let rows = drain(&api, (api.check)(handle, ptr::null()));
        assert!(
            rows.iter().any(|(code, sev)| code == "W001" && *sev == 2),
            "an unresolved identifier warns (W001, severity 2); got {rows:?}"
        );
        assert_eq!(
            (api.last_error)(),
            UNRESOLVED_REF,
            "a check that carries W001 reports code 2; got {}",
            (api.last_error)()
        );
        (api.module_free)(handle);
    }
}

#[test]
fn an_unresolvable_include_reports_code_7_from_check_and_eval() {
    let Some(api) = load_or_skip() else {
        return;
    };
    // SAFETY: see `an_unresolved_identifier_reports_code_2`.
    unsafe {
        // No include loader is registered, so the recorded include cannot
        // be resolved: the documented outcome is E015 and code 7.
        let handle = parse(&api, "include \"missing.active\"\nport = 8080\n");

        let rows = drain(&api, (api.check)(handle, ptr::null()));
        assert!(
            rows.iter()
                .any(|(code, sev)| code.starts_with("E0") && *sev == 1),
            "the include failure is an error-severity E-series diagnostic; got {rows:?}"
        );
        assert_eq!(
            (api.last_error)(),
            INCLUDE_FAIL,
            "an unresolvable include reports code 7, never the generic parse code 1"
        );

        let value = (api.eval)(handle, ptr::null());
        assert!(
            value.is_null(),
            "eval cannot produce a value when the include is unresolvable"
        );
        assert_eq!(
            (api.last_error)(),
            INCLUDE_FAIL,
            "eval agrees with check on the include class"
        );
        (api.module_free)(handle);
    }
}

#[test]
fn a_clean_document_reports_code_0() {
    let Some(api) = load_or_skip() else {
        return;
    };
    // SAFETY: see `an_unresolved_identifier_reports_code_2`.
    unsafe {
        let handle = parse(&api, "port = 8080\n");
        let rows = drain(&api, (api.check)(handle, ptr::null()));
        assert!(rows.is_empty(), "a clean document yields no diagnostics");
        assert_eq!(
            (api.last_error)(),
            OK,
            "the mapping must not turn every check into a failure"
        );

        let value = (api.eval)(handle, ptr::null());
        assert!(!value.is_null(), "a clean document evaluates");
        (api.value_free)(value);
        assert_eq!((api.last_error)(), OK);
        (api.module_free)(handle);
    }
}

/// Every FFI surface a host might switch on must agree that a refused
/// comprehension denotes no value. `5` is not a statically-known array, so
/// the expansion refuses with E050 at the source clause (L-P12, F3).
#[test]
fn a_refused_comprehension_reports_code_1_from_check_eval_and_validate() {
    let Some(api) = load_or_skip() else {
        return;
    };
    // SAFETY: see `an_unresolved_identifier_reports_code_2`.
    unsafe {
        let handle = parse(&api, "out = [ x for x in 5 ]\n");

        let rows = drain(&api, (api.check)(handle, ptr::null()));
        assert!(
            rows.iter().any(|(code, sev)| code == "E050" && *sev == 1),
            "a refused comprehension is an E050 error; got {rows:?}"
        );
        assert_eq!(
            (api.last_error)(),
            PARSE,
            "a source-layer refusal reports the parse class, never OK"
        );

        let rows = drain(&api, (api.validate)(handle, ptr::null()));
        assert!(
            rows.iter().any(|(code, sev)| code == "E050" && *sev == 1),
            "validate must not hide the refusal; got {rows:?}"
        );
        assert_eq!((api.last_error)(), PARSE, "validate agrees with check");

        let value = (api.eval)(handle, ptr::null());
        assert!(
            value.is_null(),
            "the document denotes no value, so eval returns null"
        );
        assert_eq!((api.last_error)(), PARSE, "eval agrees with check");

        (api.module_free)(handle);
    }
}

/// An exhaustive-match refusal (E055) is a fail-closed source refusal:
/// `active_check`, `active_eval`, and `active_validate` all report the
/// parse class, and the two surfaces agree.
#[test]
fn a_match_refusal_reports_code_1_from_check_eval_and_validate() {
    let Some(api) = load_or_skip() else {
        return;
    };
    // SAFETY: see `an_unresolved_identifier_reports_code_2`.
    unsafe {
        let handle = parse(
            &api,
            "schema = { state = Enum(\"idle\", \"running\") }\nstate = \"idle\"\ncode = match state { \"idle\" => 0 }\n",
        );
        let rows = drain(&api, (api.check)(handle, ptr::null()));
        assert!(
            rows.iter().any(|(code, sev)| code == "E055" && *sev == 1),
            "match refusal is an E055 error; got {rows:?}"
        );
        assert_eq!((api.last_error)(), PARSE, "check class");

        let rows = drain(&api, (api.validate)(handle, ptr::null()));
        assert!(
            rows.iter().any(|(code, sev)| code == "E055" && *sev == 1),
            "validate must not hide the refusal; got {rows:?}"
        );
        assert_eq!((api.last_error)(), PARSE, "validate agrees with check");

        let value = (api.eval)(handle, ptr::null());
        assert!(value.is_null(), "the document denotes no value");
        assert_eq!((api.last_error)(), PARSE, "eval agrees with check");
        (api.module_free)(handle);
    }
}

/// A source that resolves through a cycle is a distinct refusal (E051),
/// and it too crosses the boundary as the parse class.
#[test]
fn a_comprehension_through_a_cycle_reports_code_1() {
    let Some(api) = load_or_skip() else {
        return;
    };
    // SAFETY: see `an_unresolved_identifier_reports_code_2`.
    unsafe {
        let handle = parse(&api, "let a = a\nout = [ x for x in a ]\n");

        let rows = drain(&api, (api.check)(handle, ptr::null()));
        assert!(
            rows.iter().any(|(code, sev)| code == "E051" && *sev == 1),
            "a source through a cycle is an E051 error; got {rows:?}"
        );
        assert_eq!((api.last_error)(), PARSE, "E051 maps to the parse class");

        let value = (api.eval)(handle, ptr::null());
        assert!(value.is_null(), "a cyclic source yields no value");
        assert_eq!((api.last_error)(), PARSE);

        (api.module_free)(handle);
    }
}

/// E029 is the parse budget's own code: the input-size ceiling, the parse
/// clock, the arena cap, and (L-P12) an array-comprehension expansion that
/// outgrows that cap all carry it. It is a fail-closed source refusal, so every
/// surface must place it in the parse class, exactly like E050/E051 — the
/// boundary's `error_code_for` table must not file it under a schema failure.
///
/// The expansion trip itself runs inside evaluation, so it crosses exactly like
/// E050/E051 (which the two tests above already drive). This test drives the
/// trip a host can reach through the shipped ABI: `active_parse_limits_set`
/// lowers the input-size ceiling, while the arena cap (one million nodes) has no
/// ABI knob and the parse clock binds before it on any real expansion.
#[test]
fn a_parse_budget_refusal_reports_code_1_from_check_eval_and_validate() {
    let Some(api) = load_or_skip() else {
        return;
    };
    // SAFETY: see `an_unresolved_identifier_reports_code_2`.
    unsafe {
        // Valid source, comfortably over the ceiling this test sets below.
        // The ceiling is read per check/eval call (the handle stores the
        // source and re-parses), so the handle is built under the default
        // limit and the trip is armed afterwards.
        let mut source = String::from("out = 0\n");
        for i in 0..600 {
            source.push_str(&format!("k{i} = {i}\n"));
        }
        let handle = parse(&api, &source);

        assert_eq!(
            (api.limits_set)(4096, 0),
            OK,
            "a host may lower the parse input ceiling to an explicit value"
        );

        let rows = drain(&api, (api.check)(handle, ptr::null()));
        assert!(
            rows.iter().any(|(code, sev)| code == "E029" && *sev == 1),
            "an over-ceiling document is an E029 error; got {rows:?}"
        );
        assert_eq!(
            (api.last_error)(),
            PARSE,
            "a parse-budget refusal reports the parse class, never 8"
        );

        // A document that does not parse cannot be validated: `validate`
        // returns its documented null ("fatal failure") plus the refusal's
        // own class, never a lying empty set. The class is the assertion
        // here; the shape is validate's contract (docs/FFI.md section 2).
        let set = (api.validate)(handle, ptr::null());
        assert!(
            set.is_null(),
            "a refusal that prevents validation reports null, not a set"
        );
        assert_eq!((api.last_error)(), PARSE, "validate agrees with check");

        let value = (api.eval)(handle, ptr::null());
        assert!(
            value.is_null(),
            "the document denotes no value, so eval returns null"
        );
        assert_eq!((api.last_error)(), PARSE, "eval agrees with check");

        // Restore the library default for the rest of the process; `0`
        // means "keep the library default" (docs/FFI.md section 4).
        assert_eq!((api.limits_set)(0, 0), OK, "the ceiling is restorable");
        (api.module_free)(handle);
    }
}
