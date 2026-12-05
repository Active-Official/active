//! The committed header must be callable from C (LANG-G-001).
//!
//! `header_drift.rs` proves the committed `active.h` equals fresh cbindgen
//! output. It cannot catch a declaration that is generated consistently and
//! still uncallable from C: an opaque struct where a function-pointer
//! typedef belongs left `active_set_include_loader` unusable. This test
//! compiles a C file that CALLS every export through the committed header,
//! so a regression fails here instead of shipping.
//!
//! Skips honestly when no C compiler is installed; CI runs it on every
//! platform.

use std::path::PathBuf;
use std::process::Command;

/// Every `active_*` identifier immediately followed by `(` in `text`.
/// Function declarations and calls both match; comments that name a
/// symbol without a call do not.
fn called_exports(text: &str) -> std::collections::BTreeSet<String> {
    let bytes = text.as_bytes();
    let needle = b"active_";
    let mut out = std::collections::BTreeSet::new();
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] != needle {
            i += 1;
            continue;
        }
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        i += needle.len();
        while i < bytes.len()
            && (bytes[i].is_ascii_lowercase() || bytes[i].is_ascii_digit() || bytes[i] == b'_')
        {
            i += 1;
        }
        let mut next = i;
        while next < bytes.len() && bytes[next].is_ascii_whitespace() {
            next += 1;
        }
        if next < bytes.len() && bytes[next] == b'(' {
            out.insert(text[start..i].to_string());
        }
    }
    out
}

fn compiler() -> Option<&'static str> {
    for candidate in ["cc", "gcc", "clang"] {
        let probe = Command::new(candidate).arg("--version").output();
        if probe.is_ok_and(|out| out.status.success()) {
            return Some(candidate);
        }
    }
    None
}

#[test]
fn the_call_gate_names_every_header_export() {
    // The C file is a gate only if it really calls every export. A new
    // declaration in `active.h` must fail here until the gate calls it.
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let header = std::fs::read_to_string(crate_dir.join("active.h")).expect("active.h readable");
    let gate = std::fs::read_to_string(crate_dir.join("tests").join("call_every_export.c"))
        .expect("call_every_export.c readable");
    let exports = called_exports(&header);
    let calls = called_exports(&gate);
    let missing: Vec<&String> = exports.difference(&calls).collect();
    assert!(
        missing.is_empty(),
        "call_every_export.c does not call every export in active.h: {missing:?}"
    );
    assert!(
        !exports.is_empty(),
        "no exports parsed from active.h; the gate would be vacuous"
    );
}

#[test]
fn every_export_is_callable_through_the_committed_header() {
    if cfg!(miri) {
        eprintln!("SKIP: Miri cannot spawn a C compiler");
        return;
    }
    let Some(cc) = compiler() else {
        eprintln!("SKIP: no C compiler (cc/gcc/clang) on PATH");
        return;
    };
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let source = crate_dir.join("tests").join("call_every_export.c");
    let out_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let object = out_dir.join("call_every_export.o");
    let compile = Command::new(cc)
        .arg("-std=c11")
        .arg("-Wall")
        .arg("-Werror")
        .arg("-c")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("run the C compiler");
    assert!(
        compile.status.success(),
        "the committed header must be callable from C:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    assert!(object.is_file(), "the compiler produced an object file");
}
