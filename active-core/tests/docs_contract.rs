//! Machine-enforced pairing record (LANG-E-003).
//!
//! `docs/interop-pairing.md` records the verified triple. A written rule
//! alone cannot stop version skew, so this test fails when the shipped
//! version, the codec the interop vectors pin, and the recorded triple
//! disagree. Bumping `active-core` without re-verifying and updating the
//! record turns the suite red; changing the checker's pin without updating
//! the record does the same.

use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn read(relative: &str) -> String {
    let path = repo().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Version cell of a table row whose first cell names `component`.
fn row_version(doc: &str, component: &str) -> String {
    let prefix = format!("| `{component}`");
    for line in doc.lines() {
        if line.trim_start().starts_with(&prefix) {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            // cells[0] is empty (leading pipe), cells[1] is the name.
            let version = cells.get(2).copied().unwrap_or_default();
            return version
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_matches('`')
                .to_string();
        }
    }
    panic!("docs/interop-pairing.md has no `{component}` row");
}

fn is_concrete(version: &str) -> bool {
    let mut parts = version.split('.');
    let ok = (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    });
    ok && parts.next().is_none()
}

#[test]
fn the_record_and_the_shipped_version_agree() {
    let doc = read("docs/interop-pairing.md");
    let recorded = row_version(&doc, "active-lang");
    assert_eq!(
        recorded,
        env!("CARGO_PKG_VERSION"),
        "docs/interop-pairing.md records active-lang {recorded} but this crate ships {}: \
         re-verify the bridge and update the triple before releasing",
        env!("CARGO_PKG_VERSION")
    );
    assert!(is_concrete(&recorded), "not a concrete version: {recorded}");
}

#[test]
fn the_secret_identity_rule_matches_the_shipped_boundary_rule() {
    let doc = read("spec/secrets.md");
    assert!(
        doc.contains("boundary-aligned run, longest first"),
        "spec/secrets.md must state the boundary-aligned run rule"
    );
    assert!(
        doc.contains("Markers\n  are opaque"),
        "spec/secrets.md must state that markers are opaque"
    );
    assert!(
        !doc.contains("four-byte substring rule for values that span a separator"),
        "spec/secrets.md still states the retired separator-spanning substring rule"
    );
}

#[test]
fn the_record_pins_a_concrete_standalone_triple() {
    let doc = read("docs/interop-pairing.md");
    for component in ["active-infinity", "active-rpc"] {
        let version = row_version(&doc, component);
        assert!(
            is_concrete(&version),
            "docs/interop-pairing.md records {component} as {version}; the record must name \
             the version that was verified, never a range"
        );
    }
    assert!(
        doc.contains("re-verifies the bridge"),
        "the record must state the re-verification rule"
    );
    assert!(
        doc.contains("conformance/interop"),
        "the record must name the owned vector set it re-verifies"
    );
}

#[test]
fn the_interop_checker_tests_the_recorded_codec() {
    let doc = read("docs/interop-pairing.md");
    let recorded = row_version(&doc, "active-infinity");
    let manifest = read("conformance/interop/checker/Cargo.toml");
    let pinned = manifest
        .lines()
        .find_map(|line| line.trim().strip_prefix("active-infinity = \"="))
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_else(|| {
            panic!("conformance/interop/checker/Cargo.toml must pin active-infinity with `=x.y.z`")
        });
    assert_eq!(
        pinned, recorded,
        "the checker pins active-infinity {pinned} but the record says {recorded}"
    );

    // The lockfile must resolve the pinned registry crate, not a local
    // path or a newer compatible version: the checker's whole purpose is
    // to exercise the version the record names.
    let lock = read("conformance/interop/checker/Cargo.lock");
    let mut lines = lock.lines();
    let mut found = false;
    while let Some(line) = lines.next() {
        if line.trim() == "name = \"active-infinity\"" {
            let version = lines
                .next()
                .unwrap_or_default()
                .trim()
                .trim_start_matches("version = ")
                .trim_matches('"');
            assert_eq!(
                version, recorded,
                "conformance/interop/checker/Cargo.lock resolves active-infinity {version}, \
                 the record says {recorded}"
            );
            found = true;
            break;
        }
    }
    assert!(found, "the checker lockfile has no active-infinity entry");
}

/// Every file name in the repository, excluding build and VCS trees.
fn repo_file_names() -> std::collections::HashSet<String> {
    fn walk(dir: &Path, names: &mut std::collections::HashSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if !matches!(name.as_str(), "target" | ".git" | "node_modules") {
                    walk(&path, names);
                }
            } else {
                names.insert(name);
            }
        }
    }
    let mut names = std::collections::HashSet::new();
    walk(&repo(), &mut names);
    names
}

/// Backticked tokens in a Markdown document.
fn backticked(doc: &str) -> Vec<&str> {
    doc.split('`').skip(1).step_by(2).collect()
}

#[test]
fn the_spec_test_matrix_covers_every_chapter() {
    let matrix = read("docs/spec-test-matrix.md");
    let spec_dir = repo().join("spec");
    let mut chapters: Vec<String> = std::fs::read_dir(&spec_dir)
        .unwrap_or_else(|e| panic!("{}: {e}", spec_dir.display()))
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".md"))
        .collect();
    chapters.sort();
    assert!(!chapters.is_empty(), "spec/ holds no chapters");

    let stated = matrix
        .split("(all ")
        .nth(1)
        .and_then(|rest| rest.split(" files)").next())
        .and_then(|digits| digits.parse::<usize>().ok())
        .unwrap_or_else(|| {
            panic!("docs/spec-test-matrix.md must state the chapter count as `(all N files)`")
        });
    assert_eq!(
        stated,
        chapters.len(),
        "docs/spec-test-matrix.md says {stated} chapters but spec/ holds {}",
        chapters.len()
    );

    for chapter in &chapters {
        assert!(
            matrix.contains(&format!("`{chapter}`")),
            "docs/spec-test-matrix.md has no row for spec/{chapter}"
        );
    }

    let names = repo_file_names();
    for token in backticked(&matrix) {
        let is_target = ["rs", "js", "py", "toml", "json"]
            .iter()
            .any(|ext| token.ends_with(&format!(".{ext}")));
        if !is_target || token.chars().any(char::is_whitespace) {
            continue;
        }
        let base = token.rsplit('/').next().unwrap_or(token);
        assert!(
            names.contains(base),
            "docs/spec-test-matrix.md names `{token}` but no file {base} exists"
        );
    }
}

#[test]
fn the_reader_floor_docs_state_the_enforced_rule() {
    let diagnostics = read("docs/diagnostics.md");
    let row = diagnostics
        .lines()
        .find(|line| line.starts_with("| T007 |"))
        .expect("docs/diagnostics.md has a T007 row");
    assert!(
        !row.contains("advisory"),
        "the T007 row still calls the floors advisory: {row}"
    );
    assert!(
        row.contains("running library"),
        "the T007 row must say an undeclared host uses the running library: {row}"
    );

    // Every surface that states the rule must state the enforced one.
    for doc in [
        "docs/diagnostics.md",
        "spec/schema-evolution.md",
        "active-core/tests/reader_floor.rs",
        "active-core/src/eval/mod.rs",
        "active-core/src/convert/explain.rs",
        "active-cli/src/main.rs",
    ] {
        let text = read(doc);
        for stale in ["floors stay advisory", "floors are advisory"] {
            assert!(
                !text.contains(stale),
                "{doc} still says `{stale}`; the spec and code enforce the floors"
            );
        }
    }
}

#[test]
fn the_threat_model_states_the_document_trust_split() {
    let model = read("spec/threat-model.md");
    let author = model
        .lines()
        .find(|line| line.contains("Document author (main file)"))
        .expect("the model names the main-document author");
    assert!(
        author.contains("Trusted"),
        "the model must trust the main document author: {author}"
    );
    assert!(
        model.contains("Include / overlay author") && model.contains("Untrusted by default"),
        "the model must mark include and overlay authors untrusted by default"
    );

    let summary = read("docs/threat-model-summary.md");
    assert!(
        summary.contains("main document") && summary.contains("trusted input"),
        "the summary must state the main-document trust split"
    );
    assert!(
        summary.contains("Includes and overlays are untrusted by default"),
        "the summary must mark includes and overlays untrusted by default"
    );

    let coverage = read("docs/threat-model-coverage.md");
    let logs = coverage
        .lines()
        .find(|line| line.starts_with("| Never in logs |"))
        .expect("the coverage table has a logs row");
    assert!(
        logs.contains("debug.rs") && logs.contains("inspect"),
        "the logs row must name the trace surface and the read-only inspect grant: {logs}"
    );
    assert!(
        !logs.contains("no tracing/log framework exists in the workspace"),
        "the logs row must not claim tracing does not exist: {logs}"
    );
}

#[test]
fn the_active_crate_ships_reachable_license_links() {
    // The `active` crate README links the two license files relatively.
    // Root copies alone leave the link broken inside the crate directory
    // and in the packaged crate; the crate ships its own copies, and this
    // test keeps them byte-identical to the repository copies.
    let readme = read("active/README.md");
    for name in ["LICENSE-APACHE", "LICENSE-MIT"] {
        assert!(
            readme.contains(&format!("]({name})")),
            "active/README.md must link {name} relatively"
        );
        assert_eq!(
            read(&format!("active/{name}")),
            read(name),
            "active/{name} must match the repository's {name}"
        );
    }
}

#[test]
fn the_cli_reference_lists_every_lint_rule() {
    let cli = read("docs-site/src/reference/cli.md");
    let catalog = read("docs/lint-rules.md");
    assert!(
        cli.contains("seventeen rules"),
        "cli.md must state the live rule count"
    );
    for rule in active_core::lint::ALL_RULES {
        assert!(
            cli.contains(&format!("`{rule}`")),
            "docs-site/src/reference/cli.md does not list `{rule}`"
        );
        assert!(
            catalog.contains(&format!("`{rule}`")),
            "docs/lint-rules.md does not list `{rule}`"
        );
    }
    assert_eq!(
        active_core::lint::ALL_RULES.len(),
        17,
        "the rule count changed: update cli.md's count, this pin, and the catalog together"
    );
}

#[test]
fn the_release_checklist_points_at_the_record() {
    let checklist = read("docs/release-checklist.md");
    assert!(
        checklist.contains("docs/interop-pairing.md"),
        "the release checklist must point a release operator at the pairing record"
    );
}
