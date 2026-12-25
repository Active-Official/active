//! L-P63 clock ABI contract (C15/C16/C17/C20), driven through the built
//! cdylib. Each sub-case prints `clock_gate_precedence_matrix#ffi-<slug>`.
//! Skips honestly when the cdylib is absent (build the crate first).

use std::ffi::CString;
use std::os::raw::c_char;
use std::path::PathBuf;
use std::ptr;

type ParseFn = unsafe extern "C" fn(*const u8, usize, *const Options) -> *mut std::ffi::c_void;
type EvalFn = unsafe extern "C" fn(*const std::ffi::c_void, *const Budget) -> *mut std::ffi::c_void;
type CheckFn =
    unsafe extern "C" fn(*const std::ffi::c_void, *const Budget) -> *mut std::ffi::c_void;
type ValidateFn =
    unsafe extern "C" fn(*const std::ffi::c_void, *const Budget) -> *mut std::ffi::c_void;
type FormatFn = unsafe extern "C" fn(*const std::ffi::c_void, u32) -> *mut c_char;
type ValueTypeFn = unsafe extern "C" fn(*const std::ffi::c_void) -> u32;
type ToJsonFn = unsafe extern "C" fn(*const std::ffi::c_void) -> *mut c_char;
type ProjectFn = unsafe extern "C" fn(*const std::ffi::c_void, *const c_char, usize) -> *mut c_char;
type StringFreeFn = unsafe extern "C" fn(*mut c_char);
type ValueFreeFn = unsafe extern "C" fn(*mut std::ffi::c_void);
type ModuleFreeFn = unsafe extern "C" fn(*mut std::ffi::c_void);
type LastErrorFn = unsafe extern "C" fn() -> i32;
type DiagLenFn = unsafe extern "C" fn(*const std::ffi::c_void) -> usize;
type DiagCodeFn = unsafe extern "C" fn(*const std::ffi::c_void, usize) -> *const c_char;
type DiagFreeFn = unsafe extern "C" fn(*mut std::ffi::c_void);
type EvalSandboxedFn = unsafe extern "C" fn(*const c_char, *const Budget) -> *mut std::ffi::c_void;
type CheckSandboxedFn = unsafe extern "C" fn(*const c_char, *const Budget) -> *mut std::ffi::c_void;
type EvalSandboxedLenFn =
    unsafe extern "C" fn(*const u8, usize, *const Budget) -> *mut std::ffi::c_void;
type CheckSandboxedLenFn =
    unsafe extern "C" fn(*const u8, usize, *const Budget) -> *mut std::ffi::c_void;

const OK: i32 = 0;
const PARSE: i32 = 1;
const UNIT_MISMATCH: i32 = 4;
const NULL_HANDLE: i32 = 9;
const BAD_ARGUMENT: i32 = 14;
const CLOCK_REFUSED: i32 = 18;

const CLOCK_DOC: &str = "a = clock.now\n";
const CLOCK_DOC_B64: &str = "YSA9IGNsb2NrLm5vdwo=";

/// 24-byte L-P63 options: struct_size @0, trusted @4, clock_present @8,
/// padding 12..16, clock_epoch_s @16.
#[repr(C)]
struct Options {
    struct_size: u32,
    trusted: u32,
    clock_present: u32,
    clock_epoch_s: i64,
}

impl Options {
    fn clock(epoch: i64) -> Self {
        Self {
            struct_size: 24,
            trusted: 0,
            clock_present: 1,
            clock_epoch_s: epoch,
        }
    }
    fn no_clock() -> Self {
        Self {
            struct_size: 24,
            trusted: 0,
            clock_present: 0,
            clock_epoch_s: 0,
        }
    }
}

/// Legacy 8-byte options (pre-L-P63): trusted only, clock absent.
#[repr(C)]
struct LegacyOptions {
    struct_size: u32,
    trusted: u32,
}

#[repr(C, align(8))]
struct Aligned([u8; 32]);

#[repr(C)]
struct Budget {
    struct_size: u32,
    max_nodes: u64,
    max_depth: u64,
    max_array_len: u64,
    max_keys: u64,
    max_wall_ms: u64,
    max_value_size: u64,
    max_total_value_size: u64,
}

fn cdylib_path() -> Option<PathBuf> {
    if cfg!(miri) {
        return None;
    }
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

struct Api {
    parse: libloading::Symbol<'static, ParseFn>,
    eval: libloading::Symbol<'static, EvalFn>,
    check: libloading::Symbol<'static, CheckFn>,
    validate: libloading::Symbol<'static, ValidateFn>,
    format: libloading::Symbol<'static, FormatFn>,
    value_type: libloading::Symbol<'static, ValueTypeFn>,
    to_json: libloading::Symbol<'static, ToJsonFn>,
    project: libloading::Symbol<'static, ProjectFn>,
    string_free: libloading::Symbol<'static, StringFreeFn>,
    value_free: libloading::Symbol<'static, ValueFreeFn>,
    module_free: libloading::Symbol<'static, ModuleFreeFn>,
    last_error: libloading::Symbol<'static, LastErrorFn>,
    diag_len: libloading::Symbol<'static, DiagLenFn>,
    diag_code: libloading::Symbol<'static, DiagCodeFn>,
    diag_free: libloading::Symbol<'static, DiagFreeFn>,
    eval_sandboxed: libloading::Symbol<'static, EvalSandboxedFn>,
    check_sandboxed: libloading::Symbol<'static, CheckSandboxedFn>,
    eval_sandboxed_len: libloading::Symbol<'static, EvalSandboxedLenFn>,
    check_sandboxed_len: libloading::Symbol<'static, CheckSandboxedLenFn>,
}

fn load() -> Option<Api> {
    let path = cdylib_path()?;
    // SAFETY: the library is leaked so it outlives every symbol borrow.
    unsafe {
        let lib: &'static libloading::Library = Box::leak(Box::new(
            libloading::Library::new(&path).expect("dlopen cdylib"),
        ));
        Some(Api {
            parse: lib.get(b"active_module_parse").expect("symbol"),
            eval: lib.get(b"active_eval").expect("symbol"),
            check: lib.get(b"active_check").expect("symbol"),
            validate: lib.get(b"active_validate").expect("symbol"),
            format: lib.get(b"active_format").expect("symbol"),
            value_type: lib.get(b"active_value_type").expect("symbol"),
            to_json: lib.get(b"active_value_to_json").expect("symbol"),
            project: lib.get(b"active_value_project").expect("symbol"),
            string_free: lib.get(b"active_string_free").expect("symbol"),
            value_free: lib.get(b"active_value_free").expect("symbol"),
            module_free: lib.get(b"active_module_free").expect("symbol"),
            last_error: lib.get(b"active_last_error").expect("symbol"),
            diag_len: lib.get(b"active_diagnostics_len").expect("symbol"),
            diag_code: lib.get(b"active_diagnostic_code").expect("symbol"),
            diag_free: lib.get(b"active_diagnostics_free").expect("symbol"),
            eval_sandboxed: lib.get(b"active_eval_sandboxed").expect("symbol"),
            check_sandboxed: lib.get(b"active_check_sandboxed").expect("symbol"),
            eval_sandboxed_len: lib.get(b"active_eval_sandboxed_len").expect("symbol"),
            check_sandboxed_len: lib.get(b"active_check_sandboxed_len").expect("symbol"),
        })
    }
}

unsafe fn parse_doc(api: &Api, doc: &str, options: *const Options) -> *mut std::ffi::c_void {
    (api.parse)(doc.as_ptr(), doc.len(), options)
}

unsafe fn owned_string(api: &Api, raw: *mut c_char) -> String {
    let text = std::ffi::CStr::from_ptr(raw).to_string_lossy().into_owned();
    (api.string_free)(raw);
    text
}

unsafe fn diag_codes(api: &Api, set: *mut std::ffi::c_void) -> Vec<String> {
    if set.is_null() {
        return Vec::new();
    }
    let len = (api.diag_len)(set);
    let mut codes = Vec::with_capacity(len);
    for index in 0..len {
        let raw = (api.diag_code)(set, index);
        if !raw.is_null() {
            codes.push(std::ffi::CStr::from_ptr(raw).to_string_lossy().into_owned());
        }
    }
    (api.diag_free)(set);
    codes
}

#[test]
fn ffi_clock_abi_contract() {
    let Some(api) = load() else {
        eprintln!("SKIP: cdylib absent (build the crate first)");
        return;
    };
    // SAFETY: every pointer comes from the library under test and is freed
    // exactly once; the documents and option buffers are valid for each call.
    unsafe {
        // ---- C16: legacy 8-byte options, clock absent ----
        let legacy = LegacyOptions {
            struct_size: 8,
            trusted: 0,
        };
        let handle = (api.parse)(
            CLOCK_DOC.as_ptr(),
            CLOCK_DOC.len(),
            (&legacy as *const LegacyOptions).cast(),
        );
        assert!(!handle.is_null(), "legacy 8-byte options parse");
        let value = (api.eval)(handle, ptr::null());
        assert!(value.is_null(), "clockless legacy handle refuses clock.now");
        assert_eq!((api.last_error)(), CLOCK_REFUSED);
        (api.module_free)(handle);
        eprintln!("clock_gate_precedence_matrix#ffi-legacy-8-byte ok");

        // ---- C16: 24-byte options with the clock ----
        let opts = Options::clock(1796688000);
        let handle = parse_doc(&api, CLOCK_DOC, &opts);
        assert!(!handle.is_null(), "24-byte clock options parse");
        let value = (api.eval)(handle, ptr::null());
        assert!(
            !value.is_null(),
            "clock.now evaluates with the stored clock"
        );
        assert_eq!((api.last_error)(), OK);
        assert_eq!((api.value_type)(value), 8, "the root is a table");
        let set = (api.check)(handle, ptr::null());
        let codes = diag_codes(&api, set);
        assert!(
            codes.is_empty(),
            "check with the stored clock is clean: {codes:?}"
        );
        let json = owned_string(&api, (api.to_json)(value));
        assert!(
            json.contains("$active.instant") && json.contains("1796688000"),
            "{json}"
        );
        let path = CString::new("a").expect("path");
        let projected = owned_string(
            &api,
            (api.project)(value, path.as_ptr(), path.as_bytes().len()),
        );
        assert!(
            projected.contains("$active.instant") && projected.contains("1796688000"),
            "{projected}"
        );
        (api.value_free)(value);
        (api.module_free)(handle);
        eprintln!("clock_gate_precedence_matrix#ffi-24-byte-clock-tag-11 ok");

        // ---- C16: garbage padding accepted; 4-aligned (not 8) base ----
        let mut buffer = Aligned([0u8; 32]);
        let base = buffer.0.as_mut_ptr();
        // Write the 24-byte layout with garbage padding 12..16 at a
        // 4-aligned offset (base is 8-aligned, so +4 is 4-aligned).
        let shifted = base.add(4);
        shifted.add(0).cast::<u32>().write_unaligned(24);
        shifted.add(4).cast::<u32>().write_unaligned(0);
        shifted.add(8).cast::<u32>().write_unaligned(1);
        for byte in 12..16 {
            shifted.add(byte).write(0xAA);
        }
        shifted.add(16).cast::<i64>().write_unaligned(1796688000);
        assert_eq!(shifted as usize % 4, 0);
        let handle = (api.parse)(CLOCK_DOC.as_ptr(), CLOCK_DOC.len(), shifted.cast());
        assert!(
            !handle.is_null(),
            "4-aligned size-24 struct with garbage padding parses"
        );
        let value = (api.eval)(handle, ptr::null());
        assert!(!value.is_null());
        let json = owned_string(&api, (api.to_json)(value));
        assert!(json.contains("1796688000"), "{json}");
        (api.value_free)(value);
        (api.module_free)(handle);
        eprintln!("clock_gate_precedence_matrix#ffi-garbage-padding-4-aligned ok");

        // ---- C16: misaligned (+1) pointer refused without dereference ----
        let misaligned = base.add(1);
        let handle = (api.parse)(CLOCK_DOC.as_ptr(), CLOCK_DOC.len(), misaligned.cast());
        assert!(handle.is_null(), "misaligned options refused");
        assert_eq!((api.last_error)(), BAD_ARGUMENT);
        eprintln!("clock_gate_precedence_matrix#ffi-misaligned-pointer ok");

        // ---- C16/B2: size, trusted, clock_present, window validation ----
        for size in [0u32, 16, 32] {
            let mut bad = Options::no_clock();
            bad.struct_size = size;
            let handle = parse_doc(&api, "port = 1\n", &bad);
            assert!(handle.is_null(), "size {size} refused");
            assert_eq!((api.last_error)(), BAD_ARGUMENT);
        }
        eprintln!("clock_gate_precedence_matrix#ffi-struct-size ok");
        let mut bad = Options::no_clock();
        bad.trusted = 2;
        let handle = parse_doc(&api, "port = 1\n", &bad);
        assert!(handle.is_null() && (api.last_error)() == BAD_ARGUMENT);
        eprintln!("clock_gate_precedence_matrix#ffi-trusted ok");
        let mut bad = Options::no_clock();
        bad.clock_present = 2;
        let handle = parse_doc(&api, "port = 1\n", &bad);
        assert!(handle.is_null() && (api.last_error)() == BAD_ARGUMENT);
        eprintln!("clock_gate_precedence_matrix#ffi-clock-present ok");
        let bad = Options::clock(253402300800);
        let handle = parse_doc(&api, "port = 1\n", &bad);
        assert!(handle.is_null() && (api.last_error)() == BAD_ARGUMENT);
        eprintln!("clock_gate_precedence_matrix#ffi-window-bad-argument ok");
        // Validation order: null source first (NULL_HANDLE), before options.
        let handle = (api.parse)(ptr::null(), 0, (&bad as *const Options).cast());
        assert!(handle.is_null() && (api.last_error)() == NULL_HANDLE);
        eprintln!("clock_gate_precedence_matrix#ffi-null-source-first ok");

        // ---- C17: validate applies the stored clock; format has no clock ----
        let schema_doc = "schema = { t = Instant(min = 1800000000) }\nt = clock.now\n";
        let opts = Options::clock(1796688000);
        let handle = parse_doc(&api, schema_doc, &opts);
        assert!(!handle.is_null());
        let set = (api.validate)(handle, ptr::null());
        let codes = diag_codes(&api, set);
        assert!(codes.contains(&"T003".to_string()), "{codes:?}");
        assert_eq!((api.last_error)(), UNIT_MISMATCH);
        (api.module_free)(handle);
        eprintln!("clock_gate_precedence_matrix#ffi-validate-with-clock-t003 ok");
        let clean_doc = "schema = { t = Instant }\nt = clock.now\n";
        let handle = parse_doc(&api, clean_doc, &opts);
        let set = (api.validate)(handle, ptr::null());
        let codes = diag_codes(&api, set);
        assert!(codes.is_empty(), "{codes:?}");
        assert_eq!((api.last_error)(), OK);
        (api.module_free)(handle);
        eprintln!("clock_gate_precedence_matrix#ffi-validate-with-clock-clean ok");
        // Without a stored clock: validate surfaces E056 as the fatal code.
        let handle = parse_doc(&api, CLOCK_DOC, ptr::null());
        let set = (api.validate)(handle, ptr::null());
        let codes = diag_codes(&api, set);
        assert!(codes.contains(&"E056".to_string()), "{codes:?}");
        assert_eq!((api.last_error)(), CLOCK_REFUSED);
        (api.module_free)(handle);
        eprintln!("clock_gate_precedence_matrix#ffi-validate-without-clock-e056 ok");
        // Format never evaluates: clock.now formats with no stored clock.
        let handle = parse_doc(&api, CLOCK_DOC, ptr::null());
        let formatted = (api.format)(handle, 0);
        assert!(!formatted.is_null(), "format keeps clock.now");
        let text = owned_string(&api, formatted);
        assert!(text.contains("clock.now"), "{text}");
        assert_eq!((api.last_error)(), OK);
        (api.module_free)(handle);
        eprintln!("clock_gate_precedence_matrix#ffi-format-no-clock ok");

        // ---- Sandboxed entries: closure clock_s is the only clock channel ----
        let with_clock =
            format!("{{\"version\":2,\"document_b64\":\"{CLOCK_DOC_B64}\",\"clock_s\":1000}}");
        let closure = CString::new(with_clock.clone()).expect("closure");
        let value = (api.eval_sandboxed)(closure.as_ptr(), ptr::null());
        assert!(!value.is_null(), "sandboxed eval with clock_s");
        let json = owned_string(&api, (api.to_json)(value));
        assert!(json.contains("1000"), "{json}");
        (api.value_free)(value);
        let set = (api.check_sandboxed)(closure.as_ptr(), ptr::null());
        let codes = diag_codes(&api, set);
        assert!(
            codes.is_empty(),
            "sandboxed check with clock_s is clean: {codes:?}"
        );
        assert_eq!((api.last_error)(), OK);
        eprintln!("clock_gate_precedence_matrix#ffi-sandboxed-with-clock-s ok");
        let no_clock = format!("{{\"version\":2,\"document_b64\":\"{CLOCK_DOC_B64}\"}}");
        let closure = CString::new(no_clock.clone()).expect("closure");
        let value = (api.eval_sandboxed)(closure.as_ptr(), ptr::null());
        assert!(
            value.is_null(),
            "sandboxed eval without clock_s refuses clock.now"
        );
        assert_eq!((api.last_error)(), CLOCK_REFUSED);
        let set = (api.check_sandboxed)(closure.as_ptr(), ptr::null());
        let codes = diag_codes(&api, set);
        assert!(codes.contains(&"E056".to_string()), "{codes:?}");
        eprintln!("clock_gate_precedence_matrix#ffi-sandboxed-without-clock-s ok");
        // A clock_s defect is a manifest failure = PARSE (never SANDBOX_REFUSED).
        let bad_clock = format!(
            "{{\"version\":2,\"document_b64\":\"{CLOCK_DOC_B64}\",\"clock_s\":253402300800}}"
        );
        let closure = CString::new(bad_clock.clone()).expect("closure");
        let value = (api.eval_sandboxed)(closure.as_ptr(), ptr::null());
        assert!(value.is_null() && (api.last_error)() == PARSE);
        eprintln!("clock_gate_precedence_matrix#ffi-sandboxed-bad-clock-parse ok");

        // The length-bounded sandboxed entries share the same clock channel.
        let with_clock_bytes = with_clock.as_bytes();
        let value = (api.eval_sandboxed_len)(
            with_clock_bytes.as_ptr(),
            with_clock_bytes.len(),
            ptr::null(),
        );
        assert!(!value.is_null(), "sandboxed_len eval with clock_s");
        let json = owned_string(&api, (api.to_json)(value));
        assert!(json.contains("1000"), "{json}");
        (api.value_free)(value);
        let set = (api.check_sandboxed_len)(
            with_clock_bytes.as_ptr(),
            with_clock_bytes.len(),
            ptr::null(),
        );
        assert!(
            diag_codes(&api, set).is_empty(),
            "sandboxed_len check with clock_s is clean"
        );
        let no_clock_bytes = no_clock.as_bytes();
        let value =
            (api.eval_sandboxed_len)(no_clock_bytes.as_ptr(), no_clock_bytes.len(), ptr::null());
        assert!(
            value.is_null() && (api.last_error)() == CLOCK_REFUSED,
            "sandboxed_len eval without clock_s refuses clock.now"
        );
        let set =
            (api.check_sandboxed_len)(no_clock_bytes.as_ptr(), no_clock_bytes.len(), ptr::null());
        assert!(diag_codes(&api, set).contains(&"E056".to_string()));
        let bad_clock_bytes = bad_clock.as_bytes();
        let value =
            (api.eval_sandboxed_len)(bad_clock_bytes.as_ptr(), bad_clock_bytes.len(), ptr::null());
        assert!(value.is_null() && (api.last_error)() == PARSE);
        eprintln!("clock_gate_precedence_matrix#ffi-sandboxed-len ok");
    }
}
