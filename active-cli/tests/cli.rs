//! End-to-end CLI tests for the strict/resilient exit-code policy (C-016).
//!
//! Drives the real `active` binary so the policy is verified where users
//! feel it: the process exit code.

use std::path::PathBuf;
use std::process::Command;

fn active() -> Command {
    Command::new(env!("CARGO_BIN_EXE_active"))
}

fn fixture(name: &str, contents: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write fixture");
    path
}

/// Fixture inside a named subdirectory, for tests that need a scoped
/// project configuration without leaking it to every other test.
fn fixture_in(dir_name: &str, name: &str, contents: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("active-cli-tests").join(dir_name);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write fixture");
    path
}

// ------------------------------------------------------------------
// `active fmt` contract (C-040/C-041, spec/formatter.md).
// ------------------------------------------------------------------

#[test]
fn fmt_prints_canonical_form_to_stdout() {
    let f = fixture("fmt_stdout.active", "port=8080\n");
    let out = active()
        .args(["fmt", "--style", "brace"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "port = 8080\n");
}

#[test]
fn fmt_write_then_check_is_clean() {
    let f = fixture("fmt_write.active", "[app]\nname=\"svc\"\n");
    let write = active()
        .args(["fmt", "--write"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        write.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&write.stderr)
    );
    let check = active()
        .args(["fmt", "--check"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        check.status.success(),
        "written file must check clean; stderr: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    // A second write is a no-op: canonical files are left untouched.
    let again = std::fs::read_to_string(&f).expect("read back");
    assert!(again.contains("name = \"svc\""), "{again}");
}

#[test]
fn fmt_check_flags_unformatted_files() {
    let f = fixture("fmt_dirty.active", "port=8080\n");
    let out = active()
        .args(["fmt", "--check"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "--check must exit non-zero");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("would reformat:"),
        "must name the file: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn fmt_check_passes_canonical_files() {
    let f = fixture("fmt_clean.active", "port = 8080\n");
    let out = active()
        .args(["fmt", "--check"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fmt_rejects_contradictory_and_ambiguous_invocations() {
    let f = fixture("fmt_flags.active", "port = 8080\n");
    for args in [
        vec!["fmt", "--write", "--check"],
        vec!["fmt", "--style", "sideways"],
    ] {
        let out = active().args(&args).arg(&f).output().expect("run active");
        assert!(!out.status.success(), "{args:?} must fail");
    }
    // Multiple files need --write or --check.
    let g = fixture("fmt_flags2.active", "port = 8080\n");
    let out = active()
        .arg("fmt")
        .arg(&f)
        .arg(&g)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "multi-file stdout must fail");
}

#[test]
fn fmt_write_never_touches_unparseable_files() {
    let before = "port = [1,\n";
    let f = fixture("fmt_broken.active", before);
    let out = active()
        .args(["fmt", "--write"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unparseable must fail");
    assert_eq!(std::fs::read_to_string(&f).expect("read back"), before);
}

#[test]
fn fmt_indent_style_emits_headers() {
    let f = fixture("fmt_indent.active", "[app]\nname = \"svc\"\n");
    let out = active()
        .args(["fmt", "--style", "indent"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("app:"), "indent header expected:\n{text}");
}

#[test]
fn fmt_requires_at_least_one_file() {
    for args in [vec!["fmt", "--check"], vec!["fmt", "--write"]] {
        let out = active().args(&args).output().expect("run active");
        assert!(!out.status.success(), "{args:?} without files must fail");
    }
}

#[test]
fn fmt_write_stops_at_first_failure_leaving_later_files_untouched() {
    // file1 is valid-but-dirty (gets rewritten), file2 is unparseable
    // (aborts the run, unchanged), file3 is dirty (never reached).
    let f1 = fixture("fmt_multi1.active", "a=1\n");
    let f2 = fixture("fmt_multi2.active", "port = [1,\n");
    let f3 = fixture("fmt_multi3.active", "b=2\n");
    let out = active()
        .args(["fmt", "--write"])
        .arg(&f1)
        .arg(&f2)
        .arg(&f3)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "run must fail on the broken file");
    assert_eq!(
        std::fs::read_to_string(&f1).expect("read back"),
        "a = 1\n",
        "earlier writes stay done"
    );
    assert_eq!(
        std::fs::read_to_string(&f2).expect("read back"),
        "port = [1,\n",
        "failing file unchanged"
    );
    assert_eq!(
        std::fs::read_to_string(&f3).expect("read back"),
        "b=2\n",
        "later files untouched"
    );
}

// ------------------------------------------------------------------
// `active lint` contract (C-042, spec/linter.md).
// ------------------------------------------------------------------

#[test]
fn lint_clean_file_exits_zero() {
    let f = fixture("lint_clean.active", "port = 8080\n");
    let out = active()
        .args(["lint"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn lint_findings_exit_nonzero_with_codes() {
    let f = fixture("lint_dirty.active", "let idle = 1\nport = 8080\n");
    let out = active()
        .args(["lint"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "findings must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("L001"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn lint_disable_flag_silences_one_rule() {
    let f = fixture("lint_disable.active", "let idle = 1\nport = 8080\n");
    let out = active()
        .args(["lint", "--disable-lint", "unused-lets"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Unknown rules are an error listing the valid ones.
    let out = active()
        .args(["lint", "--disable-lint", "nope"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unused-lets"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn lint_project_config_is_discovered_and_can_be_explicit() {
    // Discovery: the configuration above the input file applies, so a
    // rule the project disabled does not fail the run.
    let doc = fixture_in(
        "lint-config-discovery",
        "doc.active",
        "let idle = 1\nport = 8080\n",
    );
    fixture_in(
        "lint-config-discovery",
        ".active-lint.toml",
        "disable = [\"unused-lets\"]\n",
    );
    let out = active().arg("lint").arg(&doc).output().expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Explicit --config applies regardless of where the file lives.
    let other = fixture("lint_config_other.active", "let idle = 1\nport = 8080\n");
    let config = fixture_in(
        "lint-config-explicit",
        "project.toml",
        "disable = [\"unused-lets\"]\n",
    );
    let out = active()
        .args(["lint", "--config"])
        .arg(&config)
        .arg(&other)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A severity override reaches the report.
    let config = fixture_in(
        "lint-config-severity",
        "project.toml",
        "[severity]\nunused-lets = \"error\"\n",
    );
    let out = active()
        .args(["lint", "--config"])
        .arg(&config)
        .arg(&other)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("L001"), "{stderr}");
    assert!(stderr.contains("[Error]"), "{stderr}");

    // A malformed discovered configuration fails loudly.
    let bad = fixture_in("lint-config-broken", "doc.active", "port = 8080\n");
    fixture_in(
        "lint-config-broken",
        ".active-lint.toml",
        "disable = [\"nope\"]\n",
    );
    let out = active().arg("lint").arg(&bad).output().expect("run active");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(".active-lint.toml"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn lint_needs_a_file_and_refuses_broken_ones() {
    let out = active().arg("lint").output().expect("run active");
    assert!(!out.status.success(), "empty file list must fail");
    let f = fixture("lint_broken.active", "port = [1,\n");
    let out = active()
        .args(["lint"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unparseable must fail");
}

#[test]
fn lint_processes_every_file_despite_failures() {
    // Broken first file reports and continues: the dirty file after
    // it is still linted, and the exit stays non-zero.
    let broken = fixture("lint_multi_broken.active", "port = [1,\n");
    let dirty = fixture("lint_multi_dirty.active", "let idle = 1\nport = 8080\n");
    let out = active()
        .args(["lint"])
        .arg(&broken)
        .arg(&dirty)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("L001"),
        "later file must be linted: {stderr}"
    );
}

#[test]
fn safe_repairs_do_not_fail_strict_mode() {
    // Trailing comma and unclosed string are safe (≥ 0.95) repairs.
    for (name, src) in [
        ("cfg_trailing_comma.active", "x = [1, 2,]\n"),
        ("cfg_unclosed_string.active", "x = \"abc\n"),
    ] {
        let f = fixture(name, src);
        let out = active().arg("check").arg(&f).output().expect("run active");
        assert!(
            out.status.success(),
            "{name}: safe repairs must pass strict mode; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn medium_repair_passes_resilient_and_fails_strict() {
    // Missing comma is 0.90 → Warning: applied in both modes, but strict
    // exits non-zero because a Warning is present.
    let f = fixture("cfg_missing_comma.active", "x = [1 2]\n");

    let strict = active().arg("check").arg(&f).output().expect("run active");
    assert!(
        !strict.status.success(),
        "strict must exit non-zero on a Warning-severity repair; stdout: {}",
        String::from_utf8_lossy(&strict.stdout)
    );
    assert!(
        String::from_utf8_lossy(&strict.stderr).contains("H003"),
        "the H003 repair must be reported"
    );

    let resilient = active()
        .args(["check", "--resilient"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        resilient.status.success(),
        "resilient must exit zero; stderr: {}",
        String::from_utf8_lossy(&resilient.stderr)
    );
}

#[test]
fn declined_repair_fails_in_strict_and_heals_in_resilient() {
    // Bracket mismatch is 0.82 → resilient-only.
    let f = fixture("cfg_bracket_mismatch.active", "x = [1}\n");

    let strict = active().arg("check").arg(&f).output().expect("run active");
    assert!(
        !strict.status.success(),
        "strict must reject the declined repair"
    );
    assert!(
        String::from_utf8_lossy(&strict.stderr).contains("E001"),
        "strict must report the syntax error"
    );

    let resilient = active()
        .args(["eval", "--resilient"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        resilient.status.success(),
        "resilient must heal; stderr: {}",
        String::from_utf8_lossy(&resilient.stderr)
    );
    assert!(
        String::from_utf8_lossy(&resilient.stderr).contains("H004"),
        "the H004 repair must be reported"
    );
}

#[test]
fn inspect_reports_merge_provenance() {
    let f = fixture(
        "inspect_merge.active",
        "base = 1\nprofile \"prod\" { base = 2 }\nactive_profile = \"prod\"\n",
    );
    let out = active()
        .args(["inspect", "--format", "json", "--from"])
        .arg(&f)
        .args(["--path", "base"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json inspection");
    assert_eq!(report["version"], serde_json::json!(2));
    assert_eq!(
        report["merge"]["winner"]["kind"],
        serde_json::json!("profile")
    );
}

#[test]
fn include_merge_conflict_is_e046_in_strict_and_resilient() {
    // L-P09: two includes at the same priority disagree at server.port.
    let dir = "merge_conflict";
    fixture_in(dir, "a.active", "[server]\nport = 100\n");
    fixture_in(dir, "b.active", "[server]\nport = 200\n");
    let main = fixture_in(
        dir,
        "main.active",
        "include \"a.active\"\ninclude \"b.active\"\n",
    );
    let strict = active()
        .arg("eval")
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        !strict.status.success(),
        "E046 must fail the strict exit code"
    );
    let stderr = String::from_utf8_lossy(&strict.stderr);
    assert!(stderr.contains("E046"), "{stderr}");
    assert!(stderr.contains("conflict"), "{stderr}");

    let resilient = active()
        .args(["eval", "--resilient"])
        .arg(&main)
        .output()
        .expect("run active");
    // E046 is an Error in both modes; resilient only keeps the first
    // source's value instead of refusing the tree.
    assert!(
        !resilient.status.success(),
        "resilient must still report E046"
    );
    let stderr = String::from_utf8_lossy(&resilient.stderr);
    assert!(stderr.contains("E046"), "{stderr}");
    let stdout = String::from_utf8_lossy(&resilient.stdout);
    assert!(stdout.contains("100"), "first source must win: {stdout}");
}

#[test]
fn unexpected_character_is_rejected_in_both_modes() {
    // Backtick is not part of the language in any position (note: `@`
    // became a real token with semantic blocks in C-024, so it no longer
    // qualifies as an unexpected character).
    let f = fixture("cfg_bad_char.active", "x = 1 ` 2\n");
    for args in [vec!["check"], vec!["check", "--resilient"]] {
        let out = active().args(&args).arg(&f).output().expect("run active");
        assert!(
            !out.status.success(),
            "{args:?} must reject an unexpected character"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("E005"));
    }
}

#[test]
fn secrets_never_reach_stdout_or_stderr() {
    // A secret-bearing document that also fails must not leak the value —
    // including nested inside collections.
    for (name, src) in [
        (
            "cfg_secret_leak.active",
            "x = secret(\"TOPSECRETVALUE\") + 1\n",
        ),
        (
            "cfg_secret_nested.active",
            "x = [secret(\"TOPSECRETVALUE\")] + 1\n",
        ),
        (
            "cfg_secret_table.active",
            "x = { token = secret(\"TOPSECRETVALUE\") } + 1\n",
        ),
    ] {
        let f = fixture(name, src);
        let out = active().arg("eval").arg(&f).output().expect("run active");
        assert!(!out.status.success(), "{name}: expected failure");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains("TOPSECRETVALUE"),
            "{name}: secret leaked to the console: {combined}"
        );
    }
}

#[test]
fn cone_path_redaction_matches_the_projection() {
    // L-P40 (§2.2.6): a cone run must seed the same runtime secret text
    // the full walk does, so a demanded value that copies an undemanded
    // secret's text is redacted identically to its projection. `keep`
    // copies the text `secret(a)` computes from `env.A`, and the demanded
    // path names `keep` while never referencing `a`.
    let f = fixture(
        "cone_secret_parity.active",
        "let a = \"x${env.A}\"\nloud = secret(a)\nkeep = \"xy\"\n",
    );
    let cone = active()
        .args(["eval", "--path", "keep"])
        .env("A", "y")
        .arg(&f)
        .output()
        .expect("run active");
    let projected = active()
        .args(["eval", "--path", "keep", "--whole-document"])
        .env("A", "y")
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        cone.status.success(),
        "{}",
        String::from_utf8_lossy(&cone.stderr)
    );
    let cone_out = String::from_utf8_lossy(&cone.stdout);
    let projected_out = String::from_utf8_lossy(&projected.stdout);
    assert_eq!(
        cone_out, projected_out,
        "cone value must equal the projection"
    );
    assert!(
        cone_out.contains("***SECRET***"),
        "demanded value not redacted: {cone_out}"
    );
    assert!(
        !cone_out.contains("xy"),
        "secret text leaked under the cone: {cone_out}"
    );
}

// ------------------------------------------------------------------
// Converter CLI contract (C-046, spec/converters.md §5).
// ------------------------------------------------------------------

#[test]
fn export_serves_all_three_formats_with_redaction() {
    let f = fixture(
        "conv_export.active",
        "port = 8080\nwait = 5s\ntoken = secret(\"TOPSECRETEXPORT\")\n[server]\nhost = \"h\"\n",
    );
    for (format, probes) in [
        (
            "json",
            vec!["\"port\": 8080", "\"ms\": 5000", "***SECRET***"],
        ),
        ("yaml", vec!["port: 8080", "ms: 5000", "***SECRET***"]),
        (
            "toml",
            vec![
                "port = 8080",
                // LANG-B-018: the typed wrapper, not the old magnitude
                // string, so the exported document can be imported back.
                "$active.duration",
                "ms = 5000",
                "[server]",
                "***SECRET***",
            ],
        ),
    ] {
        let out = active()
            .args(["eval", "--format", format])
            .arg(&f)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{format}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for probe in probes {
            assert!(stdout.contains(probe), "{format} missing {probe}: {stdout}");
        }
        assert!(
            !stdout.contains("TOPSECRETEXPORT"),
            "{format} leaked: {stdout}"
        );
    }
}

#[test]
fn export_rejects_unknown_formats() {
    let f = fixture("conv_format.active", "port = 1\n");
    let out = active()
        .args(["eval", "--format", "xml"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown format must fail");
}

#[test]
fn convert_subcommand_serves_yaml_and_toml() {
    let f = fixture("conv_sub.active", "[server]\nport = 8080\n");
    let out = active()
        .args(["convert", "--to", "yaml"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("port: 8080"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = active()
        .args(["convert", "--to", "toml"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("[server]"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = active()
        .args(["convert", "--to", "xml"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown target must fail");
}

#[test]
fn import_jsonschema_emits_checked_schema() {
    let f = fixture(
        "conv_schema.json",
        r#"{"type": "object", "properties": {"port": {"type": "integer", "minimum": 1}}, "required": ["port"]}"#,
    );
    let out = active()
        .args(["import", "--from", "jsonschema"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let source = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(source.contains("port = Int(min = 1)"), "{source}");
    // Garbage schema fails loud.
    let g = fixture("conv_schema_bad.json", "{oops");
    let out = active()
        .args(["import", "--from", "jsonschema"])
        .arg(&g)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "garbage schema must fail");
}

#[test]
fn import_round_trips_json_through_active() {
    let f = fixture(
        "conv_import.json",
        "{\"server\": {\"port\": 8080}, \"debug\": true}",
    );
    let out = active()
        .args(["import", "--from", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let source = String::from_utf8_lossy(&out.stdout);
    assert!(source.contains("server {"), "{source}");
    assert!(source.contains("port = 8080"), "{source}");
    // The emitted source evaluates back to the same tree.
    let f2 = fixture("conv_reimport.active", &source);
    let out = active()
        .args(["eval"])
        .arg(&f2)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8_lossy(&out.stdout);
    assert!(json.contains("\"port\": 8080"), "{json}");
}

#[test]
fn import_reports_lossy_corners_and_rejects_garbage() {
    // YAML non-string keys: diagnosed, exit 0.
    let f = fixture("conv_yaml_keys.yaml", "123: a\n");
    let out = active()
        .args(["import", "--from", "yaml"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("W007"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Garbage in: hard failure.
    let f = fixture("conv_garbage.json", "{bad");
    let out = active()
        .args(["import", "--from", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "garbage must fail");
    // Unknown source format: hard failure.
    let f = fixture("conv_unknown.json", "{}");
    let out = active()
        .args(["import", "--from", "xml"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown source must fail");
}

// ------------------------------------------------------------------
// `active generate` contract (C-047, spec/converters.md §5/§7).
// ------------------------------------------------------------------

#[test]
fn generate_serves_all_five_targets() {
    let f = fixture(
        "gen_schema.active",
        "schema = { port = Int(min = 1), host = String }\nport = 8080\n",
    );
    for (to, probes) in [
        ("jsonschema", vec!["\"type\": \"object\"", "\"minimum\": 1"]),
        ("openapi", vec!["\"openapi\": \"3.1.0\"", "\"minimum\": 1"]),
        (
            "typescript",
            vec!["export interface Config", "port: number"],
        ),
        (
            "go",
            vec![
                "type Config struct",
                "`json:\"port\" validate:\"required,min=1\"`",
            ],
        ),
        ("rust", vec!["pub struct Config", "pub port: i64"]),
    ] {
        let out = active()
            .args(["generate", "--from"])
            .arg(&f)
            .args(["--to", to])
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{to}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for probe in probes {
            assert!(stdout.contains(probe), "{to} missing {probe}: {stdout}");
        }
    }
}

#[test]
fn generate_accepts_the_hyphenated_schema_alias_and_lists_targets_in_help() {
    // LANG-G-015: the target everyone types (`json-schema`) must work, and
    // `generate --help` must name the targets so it is discoverable.
    let f = fixture("gen_alias.active", "schema = { port = Int }\nport = 8080\n");
    let out = active()
        .args(["generate", "--from"])
        .arg(&f)
        .args(["--to", "json-schema"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "json-schema alias must work: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("\"type\": \"object\""),
        "alias emits JSON Schema"
    );
    let help = active()
        .args(["generate", "--help"])
        .output()
        .expect("run active");
    let help_text = String::from_utf8_lossy(&help.stdout);
    for target in [
        "jsonschema",
        "openapi",
        "typescript",
        "go",
        "rust",
        "python",
    ] {
        assert!(
            help_text.contains(target),
            "generate --help must name `{target}`: {help_text}"
        );
    }
}

#[test]
fn generate_refuses_schemaless_documents_and_bad_targets() {
    let f = fixture("gen_noschema.active", "port = 1\n");
    let out = active()
        .args(["generate", "--from"])
        .arg(&f)
        .args(["--to", "rust"])
        .output()
        .expect("run active");
    assert!(!out.status.success(), "schemaless must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no schema"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let f = fixture("gen_schema2.active", "schema = { port = Int }\nport = 1\n");
    let out = active()
        .args(["generate", "--from"])
        .arg(&f)
        .args(["--to", "cobol"])
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown target must fail");
}

// ------------------------------------------------------------------
// `active doc` contract (C-048, spec/docgen.md).
// ------------------------------------------------------------------

#[test]
fn doc_serves_all_three_formats() {
    let f = fixture(
        "doc_src.active",
        "# @intent: \"Service port\"\nport = 8080\ntoken = secret(\"TOPSECRETDOC\")\n",
    );
    for (to, probes) in [
        ("markdown", vec!["# doc_src", "Service port", "8080"]),
        ("html", vec!["id=\"q\"", "Service port"]),
        ("man", vec![".TH", ".SH FIELDS"]),
    ] {
        let out = active()
            .args(["doc", "--from"])
            .arg(&f)
            .args(["--to", to])
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{to}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for probe in probes {
            assert!(stdout.contains(probe), "{to} missing {probe}: {stdout}");
        }
        assert!(!stdout.contains("TOPSECRETDOC"), "{to} leaked: {stdout}");
    }
}

#[test]
fn doc_rejects_bad_targets_and_broken_files() {
    let f = fixture("doc_src2.active", "port = 1\n");
    let out = active()
        .args(["doc", "--from"])
        .arg(&f)
        .args(["--to", "pdf"])
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown target must fail");
    let f = fixture("doc_broken.active", "port = [1,\n");
    let out = active()
        .args(["doc", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "broken input must fail");
}

#[test]
fn doc_parent_escapes_need_the_flag() {
    // `active doc` honors the same include policy as every command:
    // parent escapes fail by default (E015) and render with
    // --allow-parent-escapes.
    let dir = std::env::temp_dir().join("active-cli-tests");
    let sub = dir.join("doc_escape");
    std::fs::create_dir_all(&sub).expect("temp dir");
    std::fs::write(
        dir.join("doc_lib.active"),
        "# @intent: \"Lib port\"\nport = 1\n",
    )
    .expect("write lib");
    let main = sub.join("main.active");
    std::fs::write(&main, "include \"../doc_lib.active\"\n").expect("write main");
    let denied = active()
        .args(["doc", "--from"])
        .arg(&main)
        .output()
        .expect("run active");
    assert!(!denied.status.success(), "escape must fail by default");
    let allowed = active()
        .args(["doc", "--from"])
        .arg(&main)
        .args(["--allow-parent-escapes"])
        .output()
        .expect("run active");
    assert!(
        allowed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(
        String::from_utf8_lossy(&allowed.stdout).contains("Lib port"),
        "rendered: {}",
        String::from_utf8_lossy(&allowed.stdout)
    );
}

// ------------------------------------------------------------------
// Graph CLI contract (C-049, spec/graph.md §3).
// ------------------------------------------------------------------

const GRAPH_DOC: &str = "let base = 1\n[a]\nx = base\ny = x\n";

#[test]
fn graph_serves_all_four_formats() {
    let f = fixture("graph_doc.active", GRAPH_DOC);
    let out = active()
        .args(["graph"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Bindings:"), "{text}");
    assert!(text.contains("→"), "{text}");
    let out = active()
        .args(["graph", "--format", "mermaid"])
        .arg(&f)
        .output()
        .expect("run active");
    let mermaid = String::from_utf8_lossy(&out.stdout);
    assert!(mermaid.starts_with("flowchart TD"), "{mermaid}");
    let out = active()
        .args(["graph", "--format", "dot"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("digraph active {"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = active()
        .args(["graph", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    let json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid json");
    assert!(
        json.get("nodes").is_some() && json.get("edges").is_some(),
        "{json}"
    );
    let out = active()
        .args(["graph", "--format", "xml"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown format must fail");
}

#[test]
fn impact_and_why_answer_with_paths_and_json() {
    let f = fixture("graph_impact.active", GRAPH_DOC);
    let out = active()
        .args(["impact", "base"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("a.x"), "{text}");
    assert!(text.contains("a.y"), "{text}");
    let out = active()
        .args(["impact", "base", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    let json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid json");
    assert_eq!(json["key"], "base");
    assert!(json["paths"].as_array().expect("paths").len() >= 2);
    let out = active()
        .args(["why", "a.y"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("a.x"), "{text}");
    assert!(text.contains("base"), "{text}");
    let out = active()
        .args(["impact", "nowhere"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown keys must fail");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("nowhere"), "{combined}");
}

#[test]
fn impact_explains_an_empty_answer_caused_by_container_exclusion() {
    // LANG-G-016: a leaf whose only dependents are tables answered with
    // silence. The note names the exclusion; the JSON keeps `key` and
    // `paths` and adds the note additively. Unknown keys still fail.
    let f = fixture("graph_impact_note.active", "port = 8080\n");
    let out = active()
        .args(["impact", "port"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("note: no non-table dependents (table dependents excluded by design)"),
        "{text}"
    );
    let out = active()
        .args(["impact", "port", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    let json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid json");
    assert_eq!(json["key"], "port");
    assert_eq!(json["paths"].as_array().expect("paths").len(), 0);
    assert_eq!(
        json["note"],
        "no non-table dependents (table dependents excluded by design)"
    );
    let out = active()
        .args(["impact", "nowhere"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown keys must still fail");
}

// ------------------------------------------------------------------
// `active lock` contract (C-050/C-051, spec/reproducibility.md §4).
// ------------------------------------------------------------------

#[test]
fn lock_emits_versioned_hash_and_provenance() {
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("locklib.active"), "host = \"db\"\n").expect("write lib");
    let f = fixture(
        "lock_main.active",
        "include \"locklib.active\"\nport = 8080\nregion = env.ACTIVE_CLI_LOCK_REGION ?: \"r\"\n",
    );
    let out = active()
        .args(["lock"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for probe in [
        "version = 2",
        "content_hash = \"sha256:",
        "toolchain = ",
        "locklib.active",
        "ACTIVE_CLI_LOCK_REGION",
    ] {
        assert!(stdout.contains(probe), "missing {probe}:\n{stdout}");
    }
    // Re-parses as TOML with the required top-level keys.
    let parsed: toml::Value = toml::from_str(&stdout).expect("valid lockfile");
    assert_eq!(parsed["version"], toml::Value::Integer(2));
    // Deterministic: a second run reproduces the document byte-for-byte.
    let again = active()
        .args(["lock"])
        .arg(&f)
        .output()
        .expect("run active");
    assert_eq!(
        String::from_utf8_lossy(&again.stdout),
        stdout,
        "lockfiles must be byte-stable"
    );
}

#[test]
fn lock_writes_output_files_and_fails_cleanly() {
    let f = fixture("lock_out.active", "port = 1\n");
    let dir = std::env::temp_dir().join("active-cli-tests");
    let target = dir.join("lock_out.active.lock");
    let _ = std::fs::remove_file(&target);
    let out = active()
        .args(["lock", "--output"])
        .arg(&target)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let written = std::fs::read_to_string(&target).expect("lockfile written");
    assert!(written.contains("content_hash"), "{written}");
    // Broken input fails without writing.
    let f = fixture("lock_broken.active", "port = [1,\n");
    let out = active()
        .args(["lock"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "broken input must fail");
}

// ------------------------------------------------------------------
// Signing CLI contract (C-052, spec/threat-model.md §4).
// ------------------------------------------------------------------

#[test]
fn keygen_sign_verify_round_trip() {
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let prefix = dir.join("roundtrip");
    let out = active()
        .args(["keygen", "--out"])
        .arg(&prefix)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let secret_path = dir.join("roundtrip.secret");
    let public_path = dir.join("roundtrip.public");
    assert!(secret_path.exists() && public_path.exists());
    let public_hex = std::fs::read_to_string(&public_path).expect("public");
    assert_eq!(public_hex.len(), 64);
    // Sign a document overlay with the fresh key.
    let f = fixture("sign_lib.active", "host = \"db\"\n");
    // A previous run of this test may have left a sidecar; the signer
    // refuses to overwrite one without --force (LANG-I-017).
    let sidecar = dir.join("sign_lib.active.sig");
    let _ = std::fs::remove_file(&sidecar);
    let out = active()
        .args(["sign", "--key"])
        .arg(&secret_path)
        .args(["--kid", "test-key"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(sidecar.exists());
    // Verify against a trust file carrying the public half.
    let trust = dir.join("trust.toml");
    std::fs::write(
        &trust,
        format!("[[keys]]\nid = \"test-key\"\npublic = \"{public_hex}\"\n"),
    )
    .expect("write trust");
    let out = active()
        .args(["verify", "--trust-keys"])
        .arg(&trust)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("valid signature"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // Tampering breaks verification without leaking key material.
    std::fs::write(&f, "host = \"evil\"\n").expect("tamper");
    let out = active()
        .args(["verify", "--trust-keys"])
        .arg(&trust)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "tampered must fail");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("signature mismatch"), "{combined}");
    assert!(!combined.contains(&public_hex), "{combined}");
}

#[test]
fn trust_keys_gate_include_loading() {
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    // Key setup through the real commands.
    let prefix = dir.join("gate");
    assert!(active()
        .args(["keygen", "--out"])
        .arg(&prefix)
        .output()
        .expect("run")
        .status
        .success());
    let public_hex = std::fs::read_to_string(dir.join("gate.public")).expect("public");
    let trust = dir.join("gate-trust.toml");
    std::fs::write(
        &trust,
        format!("[[keys]]\nid = \"k\"\npublic = \"{public_hex}\"\n"),
    )
    .expect("write trust");
    // Unsigned include: clean without the flag, E032 with it.
    let _lib = fixture("gate_lib.active", "host = \"db\"\n");
    let main = fixture(
        "gate_main.active",
        "include \"gate_lib.active\"\nport = 1\n",
    );
    // A previous run may have left sidecars (possibly old-format, which
    // would read as E039); the unsigned check below must see none.
    let sidecar_of = |path: &std::path::Path| {
        let mut named = path.as_os_str().to_owned();
        named.push(".sig");
        std::path::PathBuf::from(named)
    };
    let _ = std::fs::remove_file(sidecar_of(&_lib));
    let _ = std::fs::remove_file(sidecar_of(&main));
    let out = active()
        .args(["check"])
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = active()
        .args(["check", "--trust-keys"])
        .arg(&trust)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unsigned must fail under trust");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("E032"), "{stderr}");
    // Signed include: passes under trust.
    let out = active()
        .args(["sign", "--key"])
        .arg(dir.join("gate.secret"))
        .args(["--kid", "k"])
        // LANG-I-002: the include binds the literal spelling the document
        // uses, not the absolute path the test happens to hold.
        .args(["--as", "gate_lib.active"])
        .arg(dir.join("gate_lib.active"))
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // LANG-C-007: the receiver verifies the ROOT as well, so sign it too.
    let out = active()
        .args(["sign", "--key"])
        .arg(dir.join("gate.secret"))
        .args(["--kid", "k"])
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = active()
        .args(["check", "--trust-keys"])
        .arg(&trust)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "signed root and include must pass: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Tampered root: the root signature covers the bytes read, so a change
    // after signing fails closed even though the include is still signed.
    std::fs::write(&main, "include \"gate_lib.active\"\nport = 2\n").expect("tamper root");
    let out = active()
        .args(["check", "--trust-keys"])
        .arg(&trust)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "tampered root must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("E032"), "{stderr}");
}

#[test]
fn signing_commands_fail_cleanly_on_bad_inputs() {
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    // Malformed trust file: clean error, no key material shown.
    let bad_trust = dir.join("bad-trust.toml");
    std::fs::write(&bad_trust, "[[keys]]\n").expect("write trust");
    let f = fixture("sign_bad_trust.active", "port = 1\n");
    let out = active()
        .args(["check", "--trust-keys"])
        .arg(&bad_trust)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "bad trust must fail");
    // Invalid kid: refused before any file is touched.
    let prefix = dir.join("badkid");
    assert!(active()
        .args(["keygen", "--out"])
        .arg(&prefix)
        .output()
        .expect("run")
        .status
        .success());
    let f = fixture("sign_bad_kid.active", "port = 1\n");
    let sidecar = dir.join("sign_bad_kid.active.sig");
    let _ = std::fs::remove_file(&sidecar);
    let out = active()
        .args(["sign", "--key"])
        .arg(dir.join("badkid.secret"))
        .args(["--kid", "bad\"kid"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "bad kid must fail");
    assert!(!sidecar.exists(), "no sidecar on refusal");
}

#[test]
#[cfg(unix)]
fn keygen_restricts_secret_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let prefix = dir.join("perms");
    let out = active()
        .args(["keygen", "--out"])
        .arg(&prefix)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = std::fs::metadata(dir.join("perms.secret"))
        .expect("meta")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "secret key must be owner-only");
}

// ------------------------------------------------------------------
// Agent-native surfaces (CHECKLIST F.003/F.004/F.006).
// ------------------------------------------------------------------

#[test]
fn explain_reports_stable_guidance_per_code() {
    let f = fixture(
        "explain_t003.active",
        "schema = { contact = String(format = \"email\") }\ncontact = \"not-an-email\"\n",
    );
    let out = active()
        .args(["explain", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("T003"), "{stdout}");
    assert!(stdout.contains("format"), "{stdout}");
    assert!(!stdout.contains("not-an-email"), "value leaked: {stdout}");
}

#[test]
fn patch_suggests_rename_and_fill() {
    let f = fixture(
        "patch_typo.active",
        "schema = { closed = true, host = String, port = Int(default = 8080) }\nHost = \"x\"\n",
    );
    let out = active()
        .args(["patch", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("@rename(\"Host\", \"host\")"), "{stdout}");
    assert!(stdout.contains("@patch(\"port\", 8080)"), "{stdout}");
}

#[test]
fn patch_is_empty_without_exact_mapping() {
    let f = fixture(
        "patch_t003.active",
        "schema = { contact = String(format = \"email\") }\ncontact = \"x\"\n",
    );
    let out = active()
        .args(["patch", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).trim().is_empty(),
        "T003 must not map: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn capability_handshake_accepts_major_one() {
    let out = active()
        .args(["capability", "--require-major", "1"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"schema-introspect\""), "{stdout}");
    assert!(stdout.contains("\"explain\""), "{stdout}");
    let bad = active()
        .args(["capability", "--require-major", "2"])
        .output()
        .expect("run active");
    assert!(!bad.status.success(), "major mismatch must fail");
}

#[test]
fn blob_materialise_flag_embeds_payload_and_default_does_not() {
    let f = fixture("blob_mat.active", "f = blob(\"text/plain\", \"hello\")\n");
    let plain = active()
        .args(["eval"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        plain.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let stdout = String::from_utf8_lossy(&plain.stdout);
    assert!(
        stdout.contains("blake3:ef8a8525ffd1d32141916f461ccb49c92ee84d57279145268364fb7c1c179eea"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("payload_b64"),
        "identity only without the flag: {stdout}"
    );
    let mat = active()
        .args(["eval", "--materialise-blobs"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        mat.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mat.stderr)
    );
    assert!(
        String::from_utf8_lossy(&mat.stdout).contains("\"payload_b64\": \"aGVsbG8=\""),
        "{}",
        String::from_utf8_lossy(&mat.stdout)
    );
}

#[test]
fn blob_materialise_refuses_tainted_with_b003() {
    let f = fixture(
        "blob_taint.active",
        "f = blob(\"text/plain\", secret(\"s3cr3t\"))\n",
    );
    let out = active()
        .args(["eval", "--materialise-blobs"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "tainted materialisation must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("B003"), "{stderr}");
    assert!(!stderr.contains("s3cr3t"), "secret leaked: {stderr}");
}

#[test]
fn unknown_budget_profile_fails_fast_with_usage() {
    // A typo'd profile must fail at argument-parse time (clap), not as
    // a runtime bail after the document is read.
    let f = fixture("budget_typo.active", "port = 8080\n");
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--budget-profile", "strictt"])
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown profile must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("strict") && stderr.contains("interactive") && stderr.contains("trusted"),
        "clap must list the valid profiles: {stderr}"
    );
}

#[test]
fn budget_profile_wins_over_explicit_flags_with_warning() {
    // A profile plus stale --max-* flags: the profile wins, and a
    // warning names the override so nothing is silently ignored.
    let f = fixture("budget_combo.active", "port = 8080\n");
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--budget-profile", "strict", "--max-nodes", "7"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "profile eval must succeed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--budget-profile overrides"),
        "must warn about the ignored flag: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn budget_profile_without_flags_stays_silent() {
    // No conflict, no warning: stderr carries only the JSON value.
    let f = fixture("budget_quiet.active", "port = 8080\n");
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--budget-profile", "trusted"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("overrides"),
        "no warning without explicit flags: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn explain_json_matches_text_field_for_field() {
    // Machine-readable output must carry the same content as text:
    // parse it, don't string-match it.
    let f = fixture(
        "explain_json.active",
        "schema = { contact = String(format = \"email\") }\ncontact = \"not-an-email\"\n",
    );
    let out = active()
        .args(["explain", "--from"])
        .arg(&f)
        .arg("--format")
        .arg("json")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let items: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must be a JSON array");
    let arr = items.as_array().expect("top level array");
    assert_eq!(arr.len(), 1, "{stdout}");
    let e = &arr[0];
    assert_eq!(e["code"], "T003");
    assert_eq!(e["path"], "contact");
    assert!(e["span"].as_str().is_some(), "{stdout}");
    assert!(
        e["guidance"].as_str().unwrap_or("").contains("format"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("not-an-email"),
        "value leaked into JSON: {stdout}"
    );
    // An unsupported format fails closed, like every other command.
    let bad = active()
        .args(["explain", "--from"])
        .arg(&f)
        .args(["--format", "yaml"])
        .output()
        .expect("run active");
    assert!(!bad.status.success(), "bad format must fail");
    // A clean file explains to an empty array, not empty output.
    let f2 = fixture("explain_json_empty.active", "port = 8080\n");
    let out2 = active()
        .args(["explain", "--from"])
        .arg(&f2)
        .arg("--format")
        .arg("json")
        .output()
        .expect("run active");
    assert!(out2.status.success());
    let items2: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out2.stdout)).expect("JSON array");
    assert_eq!(items2, serde_json::json!([]));
}

#[test]
fn patch_json_carries_kind_path_and_directive() {
    let f = fixture(
        "patch_json.active",
        "schema = { closed = true, host = String, port = Int(default = 8080) }\nHost = \"x\"\n",
    );
    let out = active()
        .args(["patch", "--from"])
        .arg(&f)
        .arg("--format")
        .arg("json")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let items: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must be a JSON array");
    let arr = items.as_array().expect("top level array");
    assert!(!arr.is_empty(), "{stdout}");
    let by_kind = |k: &str| {
        arr.iter()
            .find(|s| s["kind"] == k)
            .unwrap_or_else(|| panic!("missing {k} suggestion: {stdout}"))
            .clone()
    };
    let rename = by_kind("rename");
    assert_eq!(rename["path"], "Host");
    assert_eq!(rename["directive"], "@rename(\"Host\", \"host\")");
    let fill = by_kind("fill");
    assert_eq!(fill["path"], "port");
    assert_eq!(fill["directive"], "@patch(\"port\", 8080)");
    // Empty result is an empty array, not empty output.
    let f2 = fixture(
        "patch_json_empty.active",
        "schema = { contact = String(format = \"email\") }\ncontact = \"x\"\n",
    );
    let out2 = active()
        .args(["patch", "--from"])
        .arg(&f2)
        .arg("--format")
        .arg("json")
        .output()
        .expect("run active");
    assert!(out2.status.success());
    let items2: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out2.stdout)).expect("JSON array");
    assert_eq!(items2, serde_json::json!([]));
}

#[test]
fn capability_tools_all_map_to_real_subcommands() {
    // The capability descriptor is the agents' contract: every tool it
    // advertises must resolve to a real CLI subcommand, or agents are
    // sent to commands that do not exist. The `format` tool maps to
    // `fmt`; the `graph` tool fans out to graph/impact/why.
    let schema_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../agent-kit/capability.schema.json");
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&schema_path).expect("read capability schema"),
    )
    .expect("schema parses");
    let tools = doc["tools"].as_array().expect("tools array");
    assert!(!tools.is_empty(), "schema must advertise tools");
    let mut mapping: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
    mapping.insert("check", vec!["check"]);
    mapping.insert("eval", vec!["eval"]);
    mapping.insert("format", vec!["fmt"]);
    mapping.insert("lint", vec!["lint"]);
    mapping.insert("convert", vec!["convert"]);
    mapping.insert("graph", vec!["graph", "impact", "why"]);
    mapping.insert("generate", vec!["generate"]);
    mapping.insert("schema-introspect", vec!["inspect"]);
    mapping.insert("value-inspect", vec!["inspect"]);
    mapping.insert("schema-query", vec!["schema"]);
    mapping.insert("explain", vec!["explain"]);
    mapping.insert("patch", vec!["patch"]);
    mapping.insert("repair", vec!["repair"]);
    mapping.insert("compatibility", vec!["compatibility"]);
    mapping.insert("diff", vec!["diff"]);
    mapping.insert("plan", vec!["plan"]);
    mapping.insert("apply", vec!["apply"]);
    mapping.insert("capability", vec!["capability"]);
    mapping.insert("debug", vec!["debug"]);
    mapping.insert("viz", vec!["viz"]);
    mapping.insert("budget", vec!["budget"]);
    mapping.insert("mode", vec!["mode"]);
    mapping.insert("doc", vec!["doc"]);
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let cmds = mapping
            .get(name)
            .unwrap_or_else(|| panic!("schema tool {name} has no CLI mapping — update the test"));
        for cmd in cmds {
            let out = active()
                .arg(cmd)
                .arg("--help")
                .output()
                .expect("run active");
            assert!(
                out.status.success(),
                "tool {name} maps to missing/broken subcommand {cmd}"
            );
        }
    }
}

#[test]
fn compatibility_reports_breaking_changes_and_fails_closed() {
    let old = fixture(
        "compat_old.active",
        "schema = { host = String }\nhost = \"x\"\n",
    );
    let new = fixture(
        "compat_new.active",
        "schema = { host = String, port = Int }\nhost = \"x\"\nport = 1\n",
    );
    let out = active()
        .args(["compatibility"])
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "breaking change must fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("C040"), "{stdout}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("E040"), "{stderr}");
}

#[test]
fn compatibility_json_reports_compatible_schemas() {
    let src = "schema = { host = String }\nhost = \"x\"\n";
    let old = fixture("compat_same_old.active", src);
    let new = fixture("compat_same_new.active", src);
    let out = active()
        .args(["compatibility", "--format", "json"])
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let findings: serde_json::Value = serde_json::from_str(&stdout).expect("JSON array");
    assert_eq!(findings, serde_json::json!([]), "{stdout}");
}

#[test]
fn compatibility_reports_closed_table_changes_as_c046() {
    // L-P11: closing and opening are both first-class breaking changes,
    // through the shipped command (not only the library).
    let open = fixture(
        "compat_open.active",
        "schema = { t = Table { a = Int } }\nt = { a = 1 }\n",
    );
    let closed = fixture(
        "compat_closed.active",
        "schema = { t = Table { closed = true, a = Int } }\nt = { a = 1 }\n",
    );
    for (old, new, label) in [(&open, &closed, "closing"), (&closed, &open, "opening")] {
        let out = active()
            .args(["compatibility", "--format", "json"])
            .arg(old)
            .arg(new)
            .output()
            .expect("run active");
        assert!(!out.status.success(), "{label} must fail closed");
        let findings: serde_json::Value =
            serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("JSON array");
        assert!(
            findings
                .as_array()
                .is_some_and(|items| items.iter().any(|finding| {
                    finding["code"] == "C046"
                        && finding["severity"] == "error"
                        && finding["path"] == "t"
                })),
            "{label}: {findings}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("E040"), "{label}: {stderr}");
    }
}

#[test]
fn repair_reaches_clean_and_writes_output() {
    let f = fixture(
        "repair_clean.active",
        "schema = { closed = true, host = String, port = Int(default = 8080) }\nHost = \"x\"\n",
    );
    let out = active()
        .args(["repair", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("repair: clean"), "{stdout}");
    assert!(stdout.contains("@patch(\"port\", 8080)"), "{stdout}");
    assert!(stdout.contains("@rename(\"Host\", \"host\")"), "{stdout}");
}

#[test]
fn repair_reports_json_plan_and_output_file() {
    let f = fixture(
        "repair_json.active",
        "schema = { closed = true, host = String, port = Int(default = 8080) }\nHost = \"x\"\n",
    );
    let outpath = std::env::temp_dir().join("active-cli-tests-repaired.active");
    let out = active()
        .args(["repair", "--from"])
        .arg(&f)
        .args(["--format", "json", "--output"])
        .arg(&outpath)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("JSON plan");
    assert_eq!(plan["clean"], true);
    assert_eq!(plan["steps"].as_array().expect("steps").len(), 2);
    let written = std::fs::read_to_string(&outpath).expect("output written");
    assert!(written.contains("@patch(\"port\", 8080)"), "{written}");
    // The written artifact re-evaluates clean: the plan is executable.
    let check = active()
        .args(["repair", "--from"])
        .arg(&outpath)
        .output()
        .expect("run active");
    assert!(
        check.status.success(),
        "repaired file must evaluate clean: {}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[test]
fn repair_reports_a_verified_proof_per_applied_step() {
    // L-P53: the plan carries the mechanical check (removed / introduced /
    // changed elsewhere), and the text surface prints it.
    let f = fixture(
        "repair_proof.active",
        "schema = { closed = true, host = String, port = Int(default = 8080) }\nHost = \"x\"\n",
    );
    let out = active()
        .args(["repair", "--from"])
        .arg(&f)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(out.status.success());
    let plan: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("JSON plan");
    let steps = plan["steps"].as_array().expect("steps");
    assert!(!steps.is_empty());
    for step in steps {
        let proof = &step["proof"];
        assert_eq!(proof["verified"], serde_json::json!(true), "{step}");
        assert!(
            !proof["removes"].as_array().expect("removes").is_empty(),
            "{step}"
        );
        assert!(proof["introduces"]
            .as_array()
            .expect("introduces")
            .is_empty());
        assert!(proof["changes_elsewhere"]
            .as_array()
            .expect("changes")
            .is_empty());
    }
    let text = active()
        .args(["repair", "--from"])
        .arg(&f)
        .args(["--format", "text"])
        .output()
        .expect("run active");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("proof: verified"), "{stdout}");
}

#[test]
fn repair_fails_closed_on_unrepairable() {
    let f = fixture(
        "repair_bad.active",
        "schema = { contact = String(format = \"email\") }\ncontact = \"not-an-email\"\n",
    );
    let out = active()
        .args(["repair", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unrepairable must fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("not clean"), "{stdout}");
    // H008 terminal finding rides the diagnostic channel (stderr).
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("H008"), "{stderr}");
}

#[test]
fn eval_path_selects_demanded_cone() {
    let f = fixture(
        "cone.active",
        "server = { host = \"h\", ports = [80, 443] }\n",
    );
    let out = active()
        .args(["eval", "--path", "server.ports[1]"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "443",
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn eval_path_announces_a_whole_document_fallback() {
    // SOLID-044: an indexed path is a valid projection spelling but not a
    // cone, so the run is whole-document. The projection still succeeds;
    // W020 on stderr names the spelling instead of the fallback staying
    // silent. Info severity keeps the exit status at 0.
    let f = fixture(
        "cone_fallback.active",
        "server = { host = \"h\", ports = [80, 443] }\n",
    );
    let out = active()
        .args(["eval", "--path", "server.ports[1]"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "443");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("W020") && stderr.contains("server.ports[1]"),
        "the fallback must be announced: {stderr}"
    );

    let inspect = active()
        .args(["inspect", "--from"])
        .arg(&f)
        .args(["--path", "server.ports[1]"])
        .output()
        .expect("run active");
    assert!(inspect.status.success());
    let stderr = String::from_utf8_lossy(&inspect.stderr);
    assert!(
        stderr.contains("W020") && stderr.contains("server.ports[1]"),
        "inspect must announce the fallback too: {stderr}"
    );
}

#[test]
fn eval_path_unknown_fails_closed() {
    let f = fixture("cone_missing.active", "server = { host = \"h\" }\n");
    let out = active()
        .args(["eval", "--path", "server.missing"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unknown path must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unknown path"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn eval_path_cone_carries_document_redaction() {
    // L-P36 review, finding 5d: the demand cone inherits the
    // whole-document profile sweep. A PLAIN path selected only by the
    // profile (the argument of `secret(plain)`) inside the cone is a
    // marker, never the raw text, and the cone's other paths survive.
    let f = fixture(
        "cone_material.active",
        "[db]\nplain = \"cone-7x-live\"\ntoken = secret(plain)\nport = 5432\n",
    );
    let out = active()
        .args(["eval", "--path", "db"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("cone-7x-live"), "cone leaked: {stdout}");
    assert!(stdout.contains("***SECRET***"), "{stdout}");
    assert!(stdout.contains("5432"), "{stdout}");
}

#[test]
fn materialise_applies_to_cone_not_whole_tree() {
    // A tainted blob OUTSIDE the demanded cone must not fail the
    // fetch: the demand applies to the emitted cone only.
    let f = fixture(
        "cone_taint.active",
        "keep = blob(\"text/plain\", \"hello\")\ntainted = blob(\"text/plain\", secret(\"s3cr3t\"))\n",
    );
    let out = active()
        .args(["eval", "--materialise-blobs", "--path", "keep"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "cone fetch must succeed despite tainted sibling: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("payload_b64"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn graph_query_closed_set_end_to_end() {
    let f = fixture(
        "gq.active",
        "a = 1\nb = a\nc = b\ns = secret(\"s3cr3t\")\nt = s\n",
    );
    let run = |args: &[&str]| {
        let mut cmd = active();
        cmd.arg("graph").arg(&f);
        for a in args {
            cmd.arg(a);
        }
        cmd.output().expect("run active")
    };
    let out = run(&["query", "--query", "dependents-of", "--key", "a"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains('b') && text.contains('c'), "{text}");

    let out = run(&["query", "--query", "shortest-path", "--key", "a,c"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, vec!["a", "b", "c"]);

    let out = run(&["query", "--query", "secret-tainted-cone"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains('t'), "{text}");
    assert!(!text.contains("s3cr3t"), "secret leaked: {text}");

    let out = run(&["query", "--query", "nope"]);
    assert!(!out.status.success(), "unknown query must fail");
}
#[test]
fn capability_handshake_accepts_advertised_rejects_rest() {
    let ok = fixture(
        "cap_ok.active",
        "active_capabilities = [\"eval\", \"schema-introspect\"]\nport = 1\n",
    );
    let out = active()
        .args(["capability", "--check-doc"])
        .arg(&ok)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "advertised caps must pass: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bad = fixture(
        "cap_bad.active",
        "active_capabilities = [\"eval\", \"teleport\"]\nport = 1\n",
    );
    let out = active()
        .args(["capability", "--check-doc"])
        .arg(&bad)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "unadvertised caps must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("teleport"), "{stderr}");
    let out = active()
        .args(["capability", "--profile", "strict"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "profiles must print: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let profile: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("profile JSON");
    assert_eq!(profile["budget"], "strict");
}

#[test]
fn sandbox_gate_applies_budget_and_refuses_excess() {
    // Strict sandbox refuses a doc declaring agent-only tools.
    let f = fixture(
        "sandbox_refuse.active",
        "active_capabilities = [\"repair\"]\nport = 1\n",
    );
    let out = active()
        .args(["eval", "--sandbox", "strict"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "sandbox must refuse excess caps");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("refuses"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Same doc under agent sandbox evaluates fine.
    let out = active()
        .args(["eval", "--sandbox", "agent"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "agent sandbox must accept repair: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn audit_trail_is_valid_active_without_secrets() {
    let f = fixture(
        "audit_src.active",
        "token = secret(\"s3cr3t-audit\")\nport = 8080\n",
    );
    let audit = std::env::temp_dir().join("active-cli-tests-audit.active");
    let out = active()
        .args(["eval", "--audit-trail"])
        .arg(&audit)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(text.contains("outcome = \"clean\""), "{text}");
    assert!(!text.contains("s3cr3t-audit"), "audit leaked: {text}");
    assert!(text.contains("sha256:"), "{text}");
    // The audit artifact is itself valid Active.
    let check = active()
        .args(["check"])
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        check.status.success(),
        "audit file must check clean: {}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[test]
fn lint_json_and_sarif_are_machine_readable() {
    let f = fixture(
        "lint_formats.active",
        "[server]\nreadTimeout = 1\nmax_retries = 2\n",
    );
    let json_out = active()
        .args(["lint", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!json_out.status.success(), "findings exit non-zero");
    let json: serde_json::Value = serde_json::from_slice(&json_out.stdout).expect("stdout is JSON");
    let rows = json.as_array().expect("array");
    assert!(!rows.is_empty(), "{json}");
    assert_eq!(rows[0]["code"], "L008");
    assert!(rows[0]["message"].is_string());

    let sarif_out = active()
        .args(["lint", "--format", "sarif"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!sarif_out.status.success());
    let sarif: serde_json::Value =
        serde_json::from_slice(&sarif_out.stdout).expect("stdout is SARIF");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "active");
    assert!(!sarif["runs"][0]["results"]
        .as_array()
        .expect("results")
        .is_empty());
}

#[test]
fn lint_json_redacts_short_material_paths_and_messages() {
    // SOLID-008: a 2-byte secret names the deprecated field, so both the
    // message and the structured path would carry it. The JSON report
    // must redact the path too, and catch a short secret below the
    // four-byte substring floor.
    let f = fixture(
        "lint_short_secret.active",
        "schema = { ab = Int(deprecated = true) }\nab = 1\ns = secret(\"ab\")\n",
    );
    let out = active()
        .args(["lint", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "findings exit non-zero");
    let text = String::from_utf8(out.stdout).expect("utf8 json");
    let json: serde_json::Value = serde_json::from_str(&text).expect("stdout is JSON");
    let rows = json.as_array().expect("array");
    let row = rows
        .iter()
        .find(|row| row["code"] == "L005")
        .unwrap_or_else(|| panic!("L005 missing: {json}"));
    assert_eq!(row["path"], "***SECRET***", "{json}");
    assert_eq!(
        row["message"], "deprecated field '***SECRET***' is still used",
        "{json}"
    );
    assert!(!text.contains("\"ab\""), "raw short secret in JSON: {text}");
}

#[test]
fn inspect_path_reports_text_and_redacts() {
    let f = fixture(
        "inspect_path.active",
        "schema = { port = Int(min = 1, max = 65535, description = \"listen port\") }\nport = 8080\ntoken = secret(\"hunter2-inspect\")\n",
    );
    let text = active()
        .args(["inspect", "--from"])
        .arg(&f)
        .args(["--path", "port", "--format", "text"])
        .output()
        .expect("run active");
    assert!(
        text.status.success(),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    let body = String::from_utf8_lossy(&text.stdout);
    assert!(body.contains("constraint: min 1"), "{body}");
    assert!(body.contains("description: listen port"), "{body}");
    assert!(body.contains("8080"), "{body}");

    let secret = active()
        .args(["inspect", "--from"])
        .arg(&f)
        .args(["--path", "token"])
        .output()
        .expect("run active");
    assert!(secret.status.success());
    let body = String::from_utf8_lossy(&secret.stdout);
    assert!(body.contains("***SECRET***"), "{body}");
    assert!(!body.contains("hunter2"), "raw secret leaked: {body}");
}

#[test]
fn partial_repair_json_describes_the_applied_subset() {
    let f = fixture(
        "partial_json.active",
        "schema = { a = Int(default = 1), b = Int(default = 2) }\nx = 1\n",
    );
    let out = active()
        .args(["repair", "--from"])
        .arg(&f)
        .args(["--apply-step", "0", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("repair JSON");
    assert_eq!(report["steps"][0]["status"], "applied", "{report}");
    assert!(
        report["steps"][1]["status"].get("skipped").is_some(),
        "unselected step must be skipped: {report}"
    );
    let source = report["repaired_source"].as_str().expect("source");
    assert_eq!(
        source.matches("@patch").count(),
        1,
        "only the selected directive may be reported: {source}"
    );
    assert_eq!(report["clean"], false, "{report}");
    // A partial subset's terminal state is its own: the full plan's
    // stuck/unrepairable/findings describe a trajectory the subset did
    // not run (L-P53 round-2 M3).
    assert_eq!(report["stuck"], false, "{report}");
    assert_eq!(report["unrepairable"], false, "{report}");
    assert_eq!(
        report["findings"].as_array().map(|a| a.len()),
        Some(0),
        "{report}"
    );
    // L-P53 H2: a demoted (skipped) step carries no proof: its check
    // describes a document this run did not write.
    assert_eq!(
        report["steps"][1]["proof"],
        serde_json::Value::Null,
        "skipped step must not keep a proof: {report}"
    );
    assert_eq!(
        report["steps"][0]["proof"]["verified"],
        serde_json::json!(true),
        "the applied step keeps its verified proof: {report}"
    );
    assert!(
        report["final_codes"]
            .as_array()
            .expect("final_codes")
            .iter()
            .any(|code| code.as_str().is_some_and(|c| c.starts_with("T004@"))),
        "codes must carry their paths: {report}"
    );
}

#[test]
fn audit_hash_reproduces_under_the_profile_override() {
    let f = fixture(
        "audit_profile.active",
        "active_profile = \"a\"\nprofile \"a\" { x = 1 }\nprofile \"b\" { x = 42 }\nx = 0\n",
    );
    let audit = std::env::temp_dir().join(format!("audit-profile-{}.active", std::process::id()));
    let out = active()
        .args(["eval", "--profile", "b", "--audit-trail"])
        .arg(&audit)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(text.contains("profile = \"b\""), "{text}");
    let hash = text
        .split("result = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("no result hash: {text}"));
    let replay = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--replay", "--profile", "b", "--expect", hash])
        .output()
        .expect("run active");
    let report: serde_json::Value = serde_json::from_slice(&replay.stdout).expect("replay JSON");
    assert_eq!(report["ok"], true, "{report}");
}

#[test]
fn debug_budget_breakpoint_and_minimize_reproduction_inputs() {
    let f = fixture("debug_budget_break.active", "a = 1\nb = 2\nc = 3\n");
    let out = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--break", "budget:nodes:2", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("debug JSON");
    assert_eq!(report["breakpoint"], "budget:nodes:2", "{report}");
    assert_eq!(report["matched"], 1, "{report}");
    assert_eq!(report["total_steps"], 4, "{report}");
    assert_eq!(report["steps"].as_array().map(|s| s.len()), Some(2));

    let source = fixture(
        "debug_minimize.active",
        "schema = { port = Int }\nport = \"x\"\nprobe = env.ACTIVE_DBG_PORT ?: \"f\"\n",
    );
    let out = active()
        .args(["debug", "--from"])
        .arg(&source)
        .args(["--minimize", "T002"])
        .output()
        .expect("run active");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("minimize JSON");
    assert_eq!(report["target_present"], true, "{report}");
    assert_eq!(
        report["env"],
        serde_json::json!(["ACTIVE_DBG_PORT"]),
        "{report}"
    );
    // LANG-C-008: the reducer runs under the finite canonical wall budget
    // (30 s), and the report names the limit it actually enforced.
    assert_eq!(
        report["budget"]["max_wall_ms"],
        active_core::eval::CANONICAL_WALL_MS,
        "{report}"
    );
}

#[test]
fn exports_redact_structural_material() {
    let f = fixture(
        "export_redact.active",
        "let t = env.R20SECRET\nk = secret(t)\nleak = t\ntable = { inner = t }\ncomposed = \"pre-${t}\"\n",
    );
    for (label, args) in [
        ("eval-json", vec!["eval", "--format", "json"]),
        ("convert-toml", vec!["convert", "--to", "toml"]),
        ("doc-md", vec!["doc", "--to", "markdown", "--from"]),
        ("lock", vec!["lock"]),
    ] {
        let out = active()
            .args(&args)
            .arg(&f)
            .env("R20SECRET", "ENVSECRET-export")
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !text.contains("ENVSECRET"),
            "{label} leaked structural material: {text}"
        );
    }
    // The content hash is over the redacted tree: changing the material
    // value must not change it.
    let hash = |value: &str| {
        let out = active()
            .arg("lock")
            .arg(&f)
            .env("R20SECRET", value)
            .output()
            .expect("run active");
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .find(|line| line.starts_with("content_hash"))
            .unwrap_or_else(|| panic!("no hash: {text}"))
            .to_string()
    };
    assert_eq!(hash("A-MATERIAL-VALUE"), hash("B-MATERIAL-VALUE"));
}

#[test]
fn audit_hashes_the_full_redacted_tree_and_records_failures() {
    let f = fixture("audit_scope.active", "a = { b = 1 }\nc = 2\n");
    let audit = std::env::temp_dir().join(format!("audit-scope-{}.active", std::process::id()));
    let out = active()
        .args(["eval", "--path", "a.b", "--audit-trail"])
        .arg(&audit)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&audit).expect("audit written");
    let hash = text
        .split("result = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("no result hash: {text}"));
    let replay = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--replay", "--expect", hash])
        .output()
        .expect("run active");
    let report: serde_json::Value = serde_json::from_slice(&replay.stdout).expect("replay JSON");
    assert_eq!(report["ok"], true, "{report}");

    // A strict validation failure still writes an audit with no result.
    let bad = fixture("audit_bad.active", "schema = { n = Int }\nn = \"x\"\n");
    let bad_audit = std::env::temp_dir().join(format!("audit-bad-{}.active", std::process::id()));
    let out = active()
        .arg("eval")
        .arg("--audit-trail")
        .arg(&bad_audit)
        .arg(&bad)
        .output()
        .expect("run active");
    assert_eq!(out.status.code(), Some(1));
    let text = std::fs::read_to_string(&bad_audit).expect("failed audit written");
    assert!(text.contains("outcome = \"failed\""), "{text}");
    assert!(text.contains("result = null"), "{text}");
    assert!(text.contains("T002"), "{text}");
}

#[test]
fn debug_and_inspect_redact_interpolated_secret_sources() {
    let f = fixture(
        "debug_interp.active",
        "x = \"hunter2-interp\"\nmsg = \"prefix ${x}\"\nk = secret(x)\n",
    );
    let debug = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        debug.status.success(),
        "{}",
        String::from_utf8_lossy(&debug.stderr)
    );
    let body = String::from_utf8_lossy(&debug.stdout);
    assert!(
        !body.contains("hunter2"),
        "interpolated secret in debug steps: {body}"
    );
    let report: serde_json::Value = serde_json::from_slice(&debug.stdout).expect("JSON");
    let msg = report["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .find(|step| step["path"] == "msg")
        .unwrap_or_else(|| panic!("msg step missing: {body}"));
    assert_eq!(msg["value"], "***SECRET***", "{body}");
    assert_eq!(msg["tainted"], true, "{body}");

    let inspect = active()
        .args(["inspect", "--from"])
        .arg(&f)
        .args(["--path", "msg"])
        .output()
        .expect("run active");
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&inspect.stdout).expect("JSON");
    assert_eq!(report["tainted"], true, "{report}");
    assert_eq!(report["value"], "***SECRET***", "{report}");
    assert!(!report.to_string().contains("hunter2"), "{report}");
}

#[test]
fn repair_browser_type_error_messages_are_value_free() {
    let f = fixture(
        "browser_t001.active",
        "x = \"hunter2-LOC\"\nk = secret(x)\nbad = x < 1\n",
    );
    let out = active()
        .args(["repair", "--from"])
        .arg(&f)
        .arg("--browser")
        .output()
        .expect("run active");
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !body.contains("hunter2"),
        "type error leaked a value: {body}"
    );
    assert!(body.contains("T001"), "expected a type diagnostic: {body}");
}

#[test]
fn repair_browser_filters_select_diagnostics_without_touching_the_plan() {
    let f = fixture(
        "browser_filter.active",
        "schema = { a = Int, b = String }\na = \"x\"\nb = 1\n",
    );
    let full = active()
        .args(["repair", "--from"])
        .arg(&f)
        .arg("--browser")
        .output()
        .expect("run active");
    let model: serde_json::Value = serde_json::from_slice(&full.stdout).expect("browser JSON");
    let diagnostics = model["diagnostics"].as_array().expect("diagnostics");
    assert!(diagnostics.len() >= 2, "{model}");
    let code = diagnostics[0]["code"].as_str().expect("code").to_string();
    let expected = diagnostics
        .iter()
        .filter(|d| d["code"] == code.as_str())
        .count();

    let filtered = active()
        .args(["repair", "--from"])
        .arg(&f)
        .args(["--browser", "--filter-code", &code])
        .output()
        .expect("run active");
    let filtered: serde_json::Value =
        serde_json::from_slice(&filtered.stdout).expect("filtered JSON");
    let kept = filtered["diagnostics"].as_array().expect("diagnostics");
    assert_eq!(kept.len(), expected, "{filtered}");
    assert!(kept.iter().all(|d| d["code"] == code.as_str()));
    // The plan is not filtered: apply-step addresses plan indexes.
    assert_eq!(filtered["plan"], model["plan"], "{filtered}");

    // Unknown severity levels fail loudly.
    let out = active()
        .args(["repair", "--from"])
        .arg(&f)
        .args(["--browser", "--filter-severity", "loud"])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("filter-severity"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn debug_steps_break_and_replay_are_secret_safe() {
    let f = fixture(
        "debug.active",
        "schema = { port = Int(max = 10) }\nport = 999\nunrelated = 1\ntoken = secret(\"hunter2-debug\")\n",
    );
    let steps = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--format", "text", "--resilient"])
        .output()
        .expect("run active");
    assert!(
        steps.status.success(),
        "{}",
        String::from_utf8_lossy(&steps.stderr)
    );
    let body = String::from_utf8_lossy(&steps.stdout);
    assert!(body.contains("#0"), "{body}");
    assert!(body.contains("***SECRET***"), "{body}");
    assert!(!body.contains("hunter2"), "raw secret in steps: {body}");

    let break_out = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--break", "taint", "--format", "text", "--resilient"])
        .output()
        .expect("run active");
    assert!(break_out.status.success());
    assert!(String::from_utf8_lossy(&break_out.stdout).contains("break at #"));

    let replay = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--replay", "--format", "text", "--resilient"])
        .output()
        .expect("run active");
    assert!(replay.status.success());
    assert!(String::from_utf8_lossy(&replay.stdout).contains("replay: OK"));

    let reduce = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--minimize", "T003", "--format", "text"])
        .output()
        .expect("run active");
    assert!(
        reduce.status.success(),
        "{}",
        String::from_utf8_lossy(&reduce.stderr)
    );
    let body = String::from_utf8_lossy(&reduce.stdout);
    assert!(body.contains("keeping T003"), "{body}");
    assert!(
        !body.contains("hunter2"),
        "minimized body carries secret material: {body}"
    );
}

#[test]
fn viz_emitters_are_machine_readable_and_redacted() {
    let f = fixture(
        "viz.active",
        "schema = { port = Int(min = 1), token = String }\nport = 8080\ntoken = secret(\"hunter2-viz\")\n",
    );
    let graph = active()
        .args(["viz", "graph", "--from"])
        .arg(&f)
        .args(["--format", "mermaid"])
        .output()
        .expect("run active");
    assert!(graph.status.success());
    assert!(String::from_utf8_lossy(&graph.stdout).contains("flowchart TD"));

    for kind in ["taint", "budget", "schema"] {
        let out = active()
            .args(["viz", kind, "--from"])
            .arg(&f)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{kind}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(!body.contains("hunter2"), "{kind} leaked a secret: {body}");
        serde_json::from_str::<serde_json::Value>(&body)
            .unwrap_or_else(|e| panic!("{kind} is not JSON: {e}"));
    }

    let repair_fixture = fixture(
        "viz_repair.active",
        "schema = { port = Int(default = 8080) }\n",
    );
    let repair = active()
        .args(["viz", "repair", "--from"])
        .arg(&repair_fixture)
        .output()
        .expect("run active");
    assert!(repair.status.success());
    let plan: serde_json::Value = serde_json::from_slice(&repair.stdout).expect("repair JSON");
    assert!(!plan["steps"].as_array().expect("steps").is_empty());
}

#[test]
fn viz_unknown_kind_fails_closed() {
    let f = fixture("viz_bad.active", "port = 8080\n");
    let out = active()
        .args(["viz", "teleport", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown viz kind"));
}

#[test]
fn repair_browser_and_partial_apply() {
    let f = fixture(
        "repair_browser.active",
        "schema = { port = Int(default = 8080), host = String(default = \"x\") }\n",
    );
    let browser = active()
        .args(["repair", "--from"])
        .arg(&f)
        .arg("--browser")
        .output()
        .expect("run active");
    assert!(browser.status.success());
    let model: serde_json::Value = serde_json::from_slice(&browser.stdout).expect("browser JSON");
    assert!(model["diagnostics"].is_array());
    assert!(model["plan"]["steps"].is_array());
    assert!(model["plan"].get("repaired_source").is_none());

    let partial = active()
        .args(["repair", "--from"])
        .arg(&f)
        .args(["--apply-step", "0", "--format", "text"])
        .output()
        .expect("run active");
    assert!(
        partial.status.success(),
        "{}",
        String::from_utf8_lossy(&partial.stderr)
    );
    assert!(String::from_utf8_lossy(&partial.stdout).contains("selected: 1 directives"));

    let cherry = active()
        .args(["repair", "--from"])
        .arg(&f)
        .args(["--cherry-pick", "host", "--format", "text"])
        .output()
        .expect("run active");
    assert!(cherry.status.success());
    let body = String::from_utf8_lossy(&cherry.stdout);
    assert!(body.contains("apply @patch(\"host\""), "{body}");
}

#[test]
fn query_aliases_report_schema_mode_and_budget() {
    let f = fixture(
        "query_aliases.active",
        "schema = { port = Int(min = 1, max = 10) }\nport = 5\n",
    );
    let schema = active()
        .args(["schema", "inspect", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(schema.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&schema.stdout).expect("schema JSON");
    assert_eq!(doc["version"], 2);

    let mode = active()
        .args(["mode", "--from"])
        .arg(&f)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(mode.status.success());
    let mode_doc: serde_json::Value = serde_json::from_slice(&mode.stdout).expect("mode JSON");
    assert_eq!(mode_doc["mode"], "config");
    assert_eq!(mode_doc["marker"], false);

    let budget = active()
        .args(["budget", "explain", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(budget.status.success());
    let body = String::from_utf8_lossy(&budget.stdout);
    assert!(body.contains("nodes: used"), "{body}");
    assert!(body.contains("headroom"), "{body}");
}

#[test]
fn debug_minimize_works_on_unparseable_source() {
    let f = fixture(
        "debug_broken.active",
        "ok = 1\nbad = = 2\nnoise = 3\nmore = 4\n",
    );
    let out = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--minimize", "E002", "--format", "text"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("keeping E002"), "{body}");
    assert!(body.contains("bad = = 2"), "target line kept: {body}");
    assert!(!body.contains("noise = 3"), "noise removed: {body}");
}

#[test]
fn debug_text_prints_steps_before_the_verdict() {
    let f = fixture("debug_order.active", "token = secret(\"x\")\nport = 1\n");
    let out = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--break", "taint", "--format", "text"])
        .output()
        .expect("run active");
    let body = String::from_utf8_lossy(&out.stdout);
    let step = body.find("#0").expect("steps printed");
    let verdict = body.find("break at").expect("verdict printed");
    assert!(step < verdict, "steps must precede the verdict: {body}");
}

#[test]
fn mode_marker_ignores_longer_keys() {
    let f = fixture("mode_lookalike.active", "active_mode_extra = 1\nport = 1\n");
    let out = active()
        .args(["mode", "--from"])
        .arg(&f)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(out.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(doc["marker"], false);
}

#[test]
fn viz_rejects_flags_that_do_not_apply() {
    let f = fixture("viz_flags.active", "port = 1\n");
    let format = active()
        .args(["viz", "taint", "--from"])
        .arg(&f)
        .args(["--format", "mermaid"])
        .output()
        .expect("run active");
    assert!(!format.status.success());
    let goal = active()
        .args(["viz", "taint", "--from"])
        .arg(&f)
        .args(["--goal", "minimize-diff"])
        .output()
        .expect("run active");
    assert!(!goal.status.success());
}

#[test]
fn viz_repair_handles_unparseable_source_and_reports_outcome() {
    let f = fixture("viz_repair_broken.active", "port = = 2\nnoise = 1\n");
    let out = active()
        .args(["viz", "repair", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).expect("plan JSON");
    assert_eq!(plan["unrepairable"], true);
}

#[test]
fn nested_active_mode_is_not_a_root_marker() {
    let f = fixture(
        "mode_nested.active",
        "[server]\nactive_mode = \"data\"\nport = 1\n",
    );
    let out = active()
        .args(["mode", "--from"])
        .arg(&f)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(out.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(doc["marker"], false);
    assert_eq!(doc["mode"], "config");
}

#[test]
fn viz_repair_omits_source_and_secrets() {
    let f = fixture(
        "viz_repair_secret.active",
        "schema = { token = Int }\ntoken = secret(\"hunter2-viz-repair\")\n",
    );
    let out = active()
        .args(["viz", "repair", "--from"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(out.status.success());
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(
        !body.contains("hunter2"),
        "raw secret in viz repair: {body}"
    );
    assert!(!body.contains("repaired_source"), "{body}");
}

#[test]
fn graph_query_honors_outer_format_and_trust_gate() {
    let f = fixture("graph_query_flags.active", "[s]\na = 1\nb = a\n");
    let json = active()
        .args(["graph"])
        .arg(&f)
        .args([
            "--format",
            "json",
            "query",
            "--query",
            "dependents-of",
            "--key",
            "s.a",
        ])
        .output()
        .expect("run active");
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&json.stdout).expect("json output");
    assert_eq!(doc["query"], "dependents-of");

    let missing = std::env::temp_dir().join("active-missing-trust.toml");
    let trust = active()
        .args(["graph"])
        .arg(&f)
        .args(["--trust-keys"])
        .arg(&missing)
        .args(["query", "--query", "dependents-of", "--key", "s.a"])
        .output()
        .expect("run active");
    assert!(
        !trust.status.success(),
        "a missing trust set must fail, not be ignored"
    );
}

#[test]
fn repair_browser_resolves_includes_like_repair() {
    let dir = std::env::temp_dir().join(format!("active-browser-include-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("inc.active"), "host = \"x\"\n").expect("include");
    let main = dir.join("main.active");
    std::fs::write(
        &main,
        "include \"inc.active\"\nschema = { port = Int(default = 8080) }\n",
    )
    .expect("main");

    let browser = active()
        .args(["repair", "--from"])
        .arg(&main)
        .arg("--browser")
        .output()
        .expect("run active");
    assert!(
        browser.status.success(),
        "{}",
        String::from_utf8_lossy(&browser.stderr)
    );
    let model: serde_json::Value = serde_json::from_slice(&browser.stdout).expect("model");
    assert_eq!(model["plan"]["clean"], true, "{model}");
    assert!(
        !model["plan"]["steps"].as_array().expect("steps").is_empty(),
        "{model}"
    );

    let repair = active()
        .args(["repair", "--from"])
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        repair.status.success(),
        "CLI parity: {}",
        String::from_utf8_lossy(&repair.stderr)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn graph_query_is_strict_like_eval() {
    let f = fixture(
        "graph_strict.active",
        "schema = { port = Int }\nhost = \"x\"\n",
    );
    let out = active()
        .args(["graph"])
        .arg(&f)
        .args(["query", "--query", "secret-tainted-cone"])
        .output()
        .expect("run active");
    assert!(
        !out.status.success(),
        "strict validation must fail the query like eval"
    );
}

#[test]
fn inner_format_text_overrides_outer_json() {
    let f = fixture("graph_inner_format.active", "[s]\na = 1\nb = a\n");
    let out = active()
        .args(["graph"])
        .arg(&f)
        .args([
            "--format",
            "json",
            "query",
            "--query",
            "dependents-of",
            "--key",
            "s.a",
            "--format",
            "text",
        ])
        .output()
        .expect("run active");
    assert!(out.status.success());
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(!body.trim_start().starts_with('{'), "text expected: {body}");
    assert!(body.contains("s.b"), "{body}");
}

#[test]
fn viz_honors_allow_parent_escapes() {
    let dir = std::env::temp_dir().join(format!("active-viz-escape-{}", std::process::id()));
    let sub = dir.join("sub");
    std::fs::create_dir_all(&sub).expect("dirs");
    std::fs::write(dir.join("inc.active"), "host = \"x\"\n").expect("include");
    let main = sub.join("main.active");
    std::fs::write(&main, "include \"../inc.active\"\n").expect("main");

    let denied = active()
        .args(["viz", "graph", "--from"])
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        !denied.status.success(),
        "escape must fail without the flag"
    );
    let allowed = active()
        .args(["viz", "graph", "--from"])
        .arg(&main)
        .arg("--allow-parent-escapes")
        .output()
        .expect("run active");
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn viz_repair_honors_allow_parent_escapes() {
    let dir = std::env::temp_dir().join(format!("active-viz-repair-escape-{}", std::process::id()));
    let sub = dir.join("sub");
    std::fs::create_dir_all(&sub).expect("dirs");
    std::fs::write(dir.join("inc.active"), "host = \"x\"\n").expect("include");
    let main = sub.join("main.active");
    std::fs::write(
        &main,
        "include \"../inc.active\"\nschema = { port = Int(default = 8080) }\n",
    )
    .expect("main");

    let denied = active()
        .args(["viz", "repair", "--from"])
        .arg(&main)
        .output()
        .expect("run active");
    assert!(denied.status.success(), "viz export still prints the plan");
    let denied_plan: serde_json::Value = serde_json::from_slice(&denied.stdout).expect("plan JSON");
    assert_eq!(denied_plan["clean"], false, "{denied_plan}");
    assert!(
        denied_plan["final_codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c.as_str().unwrap_or("").starts_with("E015")),
        "escape must surface as E015: {denied_plan}"
    );
    let allowed = active()
        .args(["viz", "repair", "--from"])
        .arg(&main)
        .arg("--allow-parent-escapes")
        .output()
        .expect("run active");
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&allowed.stdout).expect("plan");
    assert_eq!(plan["clean"], true, "{plan}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn graph_query_threads_the_profile_override() {
    let f = fixture(
        "graph_profile.active",
        "profile \"prod\" { token = secret(\"hunter2-profile\") }\n",
    );
    let out = active()
        .args(["graph"])
        .arg(&f)
        .args([
            "--profile",
            "prod",
            "query",
            "--query",
            "secret-tainted-cone",
        ])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(
        body.contains("token"),
        "profile value not evaluated: {body}"
    );
    assert!(
        !body.contains("hunter2"),
        "raw secret in query output: {body}"
    );
}

#[test]
fn repair_browser_keeps_per_file_diagnostics_distinct() {
    let dir = std::env::temp_dir().join(format!("active-browser-dedup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dirs");
    std::fs::write(dir.join("a.active"), "x = = 1\n").expect("a");
    std::fs::write(dir.join("b.active"), "x = = 1\n").expect("b");
    let main = dir.join("main.active");
    std::fs::write(&main, "include \"a.active\"\ninclude \"b.active\"\n").expect("main");

    let out = active()
        .args(["repair", "--from"])
        .arg(&main)
        .arg("--browser")
        .output()
        .expect("run active");
    assert!(out.status.success());
    let model: serde_json::Value = serde_json::from_slice(&out.stdout).expect("model");
    let errors = model["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .filter(|d| d["code"] == "E002")
        .count();
    assert_eq!(errors, 2, "each included file keeps its own E002: {model}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn debug_minimize_resolves_includes_and_rejects_trust() {
    let dir = std::env::temp_dir().join(format!("active-debug-inc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dirs");
    std::fs::write(dir.join("inc.active"), "bad = = 1\n").expect("include");
    let main = dir.join("main.active");
    std::fs::write(&main, "include \"inc.active\"\nok = 1\n").expect("main");

    let out = active()
        .args(["debug", "--from"])
        .arg(&main)
        .args(["--minimize", "E002"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("minimize JSON");
    let reduced = report["reduced"].as_str().expect("reduced");
    assert!(reduced.contains("include \"inc.active\""), "{reduced}");
    assert!(
        !reduced.contains("ok = 1"),
        "unrelated line must be reduced away: {reduced}"
    );
    assert!(
        report["reduced_bytes"].as_u64().unwrap() < report["original_bytes"].as_u64().unwrap(),
        "reduction made no progress: {report}"
    );

    let missing = dir.join("missing.toml");
    let trust = active()
        .args(["debug", "--from"])
        .arg(&main)
        .args(["--minimize", "E002", "--trust-keys"])
        .arg(&missing)
        .output()
        .expect("run active");
    assert!(!trust.status.success(), "signed reduction is unsupported");
    assert!(String::from_utf8_lossy(&trust.stderr).contains("not supported"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn repair_browser_fatal_errors_keep_file_and_span() {
    let dir = std::env::temp_dir().join(format!("active-browser-fatal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dirs");
    std::fs::write(dir.join("inc.active"), "a = 1 + \"x\"\n").expect("include");
    let main = dir.join("main.active");
    std::fs::write(&main, "include \"inc.active\"\nport = 8080\n").expect("main");

    let out = active()
        .args(["repair", "--from"])
        .arg(&main)
        .arg("--browser")
        .output()
        .expect("run active");
    assert!(out.status.success());
    let model: serde_json::Value = serde_json::from_slice(&out.stdout).expect("model");
    let fatal = model["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .find(|d| d["code"] == "T001")
        .expect("type error row");
    assert!(
        fatal["file"].as_str().unwrap_or("").ends_with("inc.active"),
        "include file lost: {fatal}"
    );
    assert!(!fatal["span"].is_null(), "span lost: {fatal}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn debug_minimize_reports_an_absent_target() {
    let f = fixture("debug_clean.active", "port = 8080\n");
    let out = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--minimize", "T999"])
        .output()
        .expect("run active");
    assert_eq!(
        out.status.code(),
        Some(1),
        "documented absent-target exit: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    assert_eq!(report["target_present"], false);
}

#[test]
fn debug_rejects_inapplicable_flags() {
    let f = fixture("debug_flags.active", "port = 8080\n");
    let expect = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--expect", "sha256:deadbeef"])
        .output()
        .expect("run active");
    assert!(!expect.status.success(), "--expect requires --replay");

    let break_replay = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--break", "taint", "--replay"])
        .output()
        .expect("run active");
    assert!(
        !break_replay.status.success(),
        "break conflicts with replay"
    );

    let break_minimize = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--break", "taint", "--minimize", "E001"])
        .output()
        .expect("run active");
    assert_eq!(
        break_minimize.status.code(),
        Some(2),
        "clap must reject the combination: {}",
        String::from_utf8_lossy(&break_minimize.stderr)
    );
    assert!(String::from_utf8_lossy(&break_minimize.stderr).contains("cannot be used with"));

    let replay_minimize = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--replay", "--minimize", "E001"])
        .output()
        .expect("run active");
    assert_eq!(replay_minimize.status.code(), Some(2));

    // --max-attempts is a reduction knob; without --minimize it would
    // silently do nothing, so clap requires the flag.
    let attempts = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--max-attempts", "5"])
        .output()
        .expect("run active");
    assert_eq!(
        attempts.status.code(),
        Some(2),
        "clap must require --minimize: {}",
        String::from_utf8_lossy(&attempts.stderr)
    );
    assert!(String::from_utf8_lossy(&attempts.stderr).contains("--minimize"));
}

#[test]
fn graph_query_accepts_inner_profile_flag() {
    // F11: the documented grammar puts `--profile` after the query
    // name, not only on the outer `graph` command.
    let f = fixture(
        "gq_profile.active",
        "active_profile = \"a\"\nprofile \"a\" { n = \"benign\" }\nprofile \"b\" { n = env.ACTIVE_GQ_TOKEN }\nn = \"default\"\nk = secret(n)\n",
    );
    let query = |profile: &str| {
        active()
            .args(["graph", "query", "--from"])
            .arg(&f)
            .args(["--query", "secret-tainted-cone", "--profile", profile])
            .env("ACTIVE_GQ_TOKEN", "s3cr3t-gq")
            .output()
            .expect("run active")
    };
    let material = query("b");
    assert!(
        material.status.success(),
        "{}",
        String::from_utf8_lossy(&material.stderr)
    );
    let text = String::from_utf8_lossy(&material.stdout);
    assert!(
        text.lines().any(|line| line == "n"),
        "override b must taint the selected locator source: {text}"
    );
    assert!(!text.contains("s3cr3t-gq"), "secret leaked: {text}");
    let benign = query("a");
    assert!(benign.status.success());
    assert!(!String::from_utf8_lossy(&benign.stdout).contains("s3cr3t-gq"));
}

#[test]
fn inspect_accepts_profile_override() {
    // F12: `inspect --path` renders through the structural profile the
    // evaluation used, and the CLI exposes the selector.
    let f = fixture(
        "inspect_profile.active",
        "active_profile = \"a\"\nprofile \"a\" { n = \"benign\" }\nprofile \"b\" { n = env.ACTIVE_INSPECT_TOKEN }\nn = \"default\"\nk = secret(n)\n",
    );
    let run = |profile: &str| {
        active()
            .args(["inspect", "--from"])
            .arg(&f)
            .args(["--path", "n", "--profile", profile])
            .env("ACTIVE_INSPECT_TOKEN", "s3cr3t-inspect")
            .output()
            .expect("run active")
    };
    let material = run("b");
    assert!(
        material.status.success(),
        "{}",
        String::from_utf8_lossy(&material.stderr)
    );
    let text = String::from_utf8_lossy(&material.stdout);
    assert!(text.contains("***SECRET***"), "{text}");
    assert!(!text.contains("s3cr3t-inspect"), "secret leaked: {text}");
    // The selected profile is the locator source under every selector,
    // so `a` is material there too; the value it names must still be
    // redacted rather than published.
    let benign = run("a");
    assert!(benign.status.success());
    let text = String::from_utf8_lossy(&benign.stdout);
    assert!(!text.contains("benign"), "selected source leaked: {text}");
}

#[test]
fn viz_taint_accepts_profile_override() {
    // F12: viz taint shares the inspect model and honors the selector.
    let f = fixture(
        "viz_profile.active",
        "active_profile = \"a\"\nprofile \"a\" { n = \"benign\" }\nprofile \"b\" { n = env.ACTIVE_VIZ_TOKEN }\nn = \"default\"\nk = secret(n)\n",
    );
    let out = active()
        .args(["viz", "taint", "--from"])
        .arg(&f)
        .args(["--profile", "b"])
        .env("ACTIVE_VIZ_TOKEN", "s3cr3t-viz")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\"id\": \"n\""),
        "override b must mark the selected locator source: {text}"
    );
    assert!(!text.contains("s3cr3t-viz"), "secret leaked: {text}");
}

#[test]
fn budget_explain_profile_hides_material_length() {
    // F13: the dashboard is a redacted-size view; a profile override
    // must not leak the length of the selected material.
    let f = fixture(
        "budget_profile.active",
        "active_profile = \"a\"\nprofile \"a\" { n = \"benign\" }\nprofile \"b\" { n = env.ACTIVE_BUDGET_MATERIAL }\nn = \"default\"\nk = secret(n)\n",
    );
    let size_of = |material: &str| {
        let out = active()
            .args(["budget", "explain", "--from"])
            .arg(&f)
            .args(["--profile", "b", "--format", "json"])
            .env("ACTIVE_BUDGET_MATERIAL", material)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body: serde_json::Value = serde_json::from_slice(&out.stdout).expect("budget JSON");
        body["usage"]["value_size"].as_u64().expect("value_size")
    };
    assert_eq!(
        size_of("abcde"),
        size_of("0123456789012345678901234567890123456789"),
        "material length must not change the reported size"
    );
}

#[test]
fn viz_profile_is_rejected_for_kinds_without_values() {
    let f = fixture("viz_profile_reject.active", "port = 1\n");
    let out = active()
        .args(["viz", "schema", "--from"])
        .arg(&f)
        .args(["--profile", "b"])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--profile only applies"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn audit_source_path_with_interpolation_markers_revalidates() {
    // F11 (round 22): a source path containing `${…}` must not
    // interpolate inside the audit document. `\$` keeps it literal, so
    // the archived audit passes `active check`.
    let f = fixture("${x}.active", "port = 1\n");
    let audit = std::env::temp_dir().join(format!("audit-dollar-{}.active", std::process::id()));
    let out = active()
        .args(["eval", "--audit-trail"])
        .arg(&audit)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = std::fs::read_to_string(&audit).expect("audit file");
    assert!(body.contains("\\${x}"), "dollar not escaped: {body}");
    let checked = active()
        .arg("check")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        checked.status.success(),
        "audit must re-validate: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
}

#[test]
fn materialise_blobs_fails_closed_on_a_path_material_blob() {
    // N3 (review 32): a profile places a blob at an inherited material
    // path. The demand must fail with B003, not silently drop payload.
    let f = fixture(
        "materialise_path_taint.active",
        "let s = env.ACTIVE_MAT_R32\nk = secret(s)\nn = s\nb = blob(\"text/plain\", \"public\")\nactive_profile = \"p\"\nprofile \"p\" { n = b }\n",
    );
    let out = active()
        .args(["eval", "--materialise-blobs", "--profile", "p"])
        .arg(&f)
        .env("ACTIVE_MAT_R32", "mat-secret-r32")
        .output()
        .expect("run active");
    assert!(!out.status.success(), "path-material demand must fail");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("B003"), "{text}");
}

#[test]
fn materialise_blobs_never_emits_a_seeded_alias_payload() {
    // Review 59 (HIGH): a profile value behind a long alias chain used
    // to reach `payload_b64`. The payload must be refused (B003) or
    // redacted, and its bytes must never appear in either stream.
    let chain: String = (0..=20)
        .map(|i| {
            if i == 0 {
                "let a0 = \"hunter2-alias\"\n".to_string()
            } else {
                format!("let a{i} = a{}\n", i - 1)
            }
        })
        .collect();
    let src = format!(
        "{chain}t = {{ s = secret(\"hunter2-target\") }}\nother = a20\nactive_profile = \"p\"\nprofile \"p\" {{ other = 1, t = {{ s = a20 }} }}\ndup = \"hunter2-alias\"\nb = blob(\"text/plain\", a20)\n"
    );
    let f = fixture("r59_alias_blob.active", &src);
    let out = active()
        .args(["eval", "--materialise-blobs"])
        .arg(&f)
        .output()
        .expect("run active");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("hunter2-alias"), "{stdout}");
    assert!(!stderr.contains("hunter2-alias"), "{stderr}");
    assert!(!stdout.contains("payload_b64"), "{stdout}");
    if out.status.success() {
        assert!(stdout.contains("***SECRET***"), "{stdout}");
    } else {
        assert!(stderr.contains("B003"), "{stderr}");
    }
}

#[test]
fn materialise_blobs_never_emits_a_computed_profile_payload() {
    // Review 60 (HIGH): a computed selector's inherited-material value
    // must seed copies and payloads even though its path is not in the
    // evaluated-tree map.
    let f = fixture(
        "r60_computed_blob.active",
        "active_profile = env.P ?: \"p\"\na = secret(\"hunter2-base\")\nprofile \"p\" { a = { x = \"hunter2-plain\" } }\ndup = \"hunter2-plain\"\nb = blob(\"text/plain\", \"hunter2-plain\")\n",
    );
    let out = active()
        .args(["eval", "--materialise-blobs"])
        .arg(&f)
        .env("P", "p")
        .output()
        .expect("run active");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("hunter2-plain"), "{stdout}");
    assert!(!stderr.contains("hunter2-plain"), "{stderr}");
    assert!(!stdout.contains("payload_b64"), "{stdout}");
    if out.status.success() {
        assert!(stdout.contains("***SECRET***"), "{stdout}");
    } else {
        assert!(stderr.contains("B003"), "{stderr}");
    }
}

#[test]
fn materialise_blobs_never_emits_a_computed_sibling_payload() {
    // Review 61 (HIGH): a patch on one computed-profile element must not
    // drop the seed for a surviving sibling.
    let f = fixture(
        "r61_computed_sibling.active",
        "let x = \"hunter2-shared\"\nactive_profile = env.P ?: \"p\"\na = [secret(\"hunter2-b1\")]\nprofile \"p\" { a = [x, x] }\ndup = \"hunter2-shared\"\nb = blob(\"text/plain\", \"hunter2-shared\")\n@patch(\"a[0]\", \"benign\")\n",
    );
    let out = active()
        .args(["eval", "--materialise-blobs"])
        .arg(&f)
        .env("P", "p")
        .output()
        .expect("run active");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("hunter2-shared"), "{stdout}");
    assert!(!stderr.contains("hunter2-shared"), "{stderr}");
    assert!(!stdout.contains("payload_b64"), "{stdout}");
}

#[test]
fn eval_redacts_runtime_secrets_copied_outside_the_export_tree() {
    // Review 46: a let-bound runtime secret is not part of the exported
    // tree, so the export must seed the redactor from material env
    // values. Both the plain copy and the materialised payload drop.
    let f = fixture(
        "runtime_secret_let.active",
        "let s = env.ACTIVE_R46_A\nlet k = secret(s)\nlet b = env.ACTIVE_R46_B\nf = blob(\"text/plain\", b)\ncopy = b\n",
    );
    let out = active()
        .arg("eval")
        .arg(&f)
        .env("ACTIVE_R46_A", "r46-runtime-token")
        .env("ACTIVE_R46_B", "r46-runtime-token")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("r46-runtime-token"), "{text}");
    assert!(text.contains("***SECRET***"), "{text}");
}

#[test]
fn eval_redacts_a_profile_selected_env_copy() {
    // Review 46: a profile-selected plain env read is material only by
    // path; a copy of its value elsewhere must still redact.
    let f = fixture(
        "runtime_secret_profile.active",
        "let e = env.ACTIVE_R46_LIVE\nlet p = env.ACTIVE_R46_SRC\nk = secret(p)\nn = p\nactive_profile = \"pr\"\nprofile \"pr\" { n = e }\nlet d = env.ACTIVE_R46_DUP\ncopy = d\nf = blob(\"text/plain\", d)\n",
    );
    let out = active()
        .arg("eval")
        .arg(&f)
        .env("ACTIVE_R46_LIVE", "r46-profile-token")
        .env("ACTIVE_R46_SRC", "r46-source-token")
        .env("ACTIVE_R46_DUP", "r46-profile-token")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("r46-profile-token"), "{text}");
    assert!(text.contains("***SECRET***"), "{text}");
}

#[test]
fn audit_hash_replays_after_runtime_secret_redaction() {
    // Review 47: the audit and replay must hash the same redacted tree
    // even when the secret is bound to a `let` name and never exported.
    let f = fixture(
        "audit_replay_runtime.active",
        "let s = env.ACTIVE_R47_A\nlet k = secret(s)\ncopy = s\n",
    );
    let audit = f.with_extension("audit.active");
    let out = active()
        .arg("eval")
        .arg(&f)
        .arg("--audit-trail")
        .arg(&audit)
        .env("ACTIVE_R47_A", "r47-audit-token")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let audit_text = std::fs::read_to_string(&audit).expect("audit file");
    let hash = audit_text
        .lines()
        .find_map(|line| line.trim().strip_prefix("result = "))
        .map(|value| value.trim_end_matches(',').trim_matches('"').to_string())
        .expect("audit result hash");
    assert!(!hash.is_empty(), "{audit_text}");
    let replay = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--replay", "--expect"])
        .arg(&hash)
        .env("ACTIVE_R47_A", "r47-audit-token")
        .output()
        .expect("run active");
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let text = String::from_utf8_lossy(&replay.stdout);
    assert!(text.contains("\"ok\": true"), "{text}");
    assert!(text.contains("\"expected_match\": true"), "{text}");
}

#[test]
fn audit_hash_replays_with_a_materialised_payload_secret() {
    // Review 48: the audit hashes a canonical materialised tree and
    // replay uses the same policy, so a payload-resident secret cannot
    // make the expected hash unreachable.
    let f = fixture(
        "audit_replay_payload.active",
        "k = secret(\"PIN-r48-payload\")\nf = blob(\"text/plain\", \"PIN-r48-payload\")\nkeep = 1\n",
    );
    let audit = f.with_extension("audit.active");
    let out = active()
        .args(["eval", "--materialise-blobs", "--path", "keep"])
        .arg(&f)
        .arg("--audit-trail")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let audit_text = std::fs::read_to_string(&audit).expect("audit file");
    let hash = audit_text
        .lines()
        .find_map(|line| line.trim().strip_prefix("result = "))
        .map(|value| value.trim_end_matches(',').trim_matches('"').to_string())
        .expect("audit result hash");
    let replay = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--replay", "--expect"])
        .arg(&hash)
        .output()
        .expect("run active");
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let text = String::from_utf8_lossy(&replay.stdout);
    assert!(text.contains("\"ok\": true"), "{text}");
}

#[test]
fn budget_size_describes_the_redacted_export() {
    // Review 48: a copy of a runtime secret must report marker length,
    // not the secret's length.
    let short = fixture(
        "budget_short.active",
        "let v = \"PIN-${12}\"\nlet k = secret(v)\ncopy = \"PIN-12\"\n",
    );
    let long = fixture(
        "budget_long.active",
        "let v = \"PIN-${123456789012}\"\nlet k = secret(v)\ncopy = \"PIN-123456789012\"\n",
    );
    let usage = |path: &std::path::Path| -> u64 {
        let out = active()
            .args(["budget", "explain", "--from"])
            .arg(path)
            .args(["--format", "json"])
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("budget json");
        report["usage"]["value_size"].as_u64().expect("value_size")
    };
    assert_eq!(
        usage(&short),
        usage(&long),
        "secret length must not change the reported export size"
    );
}

#[test]
fn graph_secret_cone_includes_a_runtime_copy() {
    // Review 48: the query follows inspect/hover, which now include
    // evaluator seeds.
    let f = fixture(
        "graph_secret_cone.active",
        "let v = \"PIN-${1234}\"\nlet k = secret(v)\ncopy = \"PIN-1234\"\n",
    );
    let out = active()
        .args(["graph", "query", "--from"])
        .arg(&f)
        .args(["--query", "secret-tainted-cone", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("copy"), "{text}");
}

#[test]
fn lock_withholds_an_env_value_matching_a_runtime_secret() {
    // Review 49: provenance withholds a value whose text matches an
    // evaluator seed, even when its name is not structurally material.
    let f = fixture(
        "lock_runtime_env.active",
        "let v = \"PIN-${12 + 34}\"\nlet k = secret(v)\nout = env.ACTIVE_R49_PROV\n",
    );
    let out = active()
        .arg("lock")
        .arg(&f)
        .env("ACTIVE_R49_PROV", "PIN-46")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("PIN-46"), "{text}");
}

#[test]
fn audit_trail_succeeds_with_blob_aliases_near_the_budget() {
    // Review 49: the canonical audit pass uses a taint probe, so
    // per-alias payload accounting cannot fail a document that
    // exported successfully.
    let payload = "A".repeat(100);
    let src = format!(
        "d = \"{payload}\"\nb = blob(\"text/plain\", d)\nr1 = b\nr2 = b\nr3 = b\nr4 = b\nr5 = b\n"
    );
    let f = fixture("audit_blob_aliases.active", &src);
    let audit = f.with_extension("audit.active");
    let out = active()
        .arg("eval")
        .arg(&f)
        .arg("--max-total-value-size")
        .arg("2000")
        .arg("--audit-trail")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(audit.exists(), "audit file must be written");
}

#[test]
fn audit_and_lock_agree_on_a_payload_resident_secret() {
    // Review 49: both hashes come from the same canonicaliser.
    let f = fixture(
        "audit_lock_payload.active",
        "k = secret(\"PIN-r49-lock\")\nf = blob(\"text/plain\", \"PIN-r49-lock\")\nkeep = 1\n",
    );
    let audit = f.with_extension("audit.active");
    let out = active()
        .arg("eval")
        .arg(&f)
        .arg("--path")
        .arg("keep")
        .arg("--audit-trail")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let audit_text = std::fs::read_to_string(&audit).expect("audit file");
    let audit_hash = audit_text
        .lines()
        .find_map(|line| line.trim().strip_prefix("result = "))
        .map(|value| value.trim_end_matches(',').trim_matches('"').to_string())
        .expect("audit result hash");
    let lock = active().arg("lock").arg(&f).output().expect("run active");
    assert!(
        lock.status.success(),
        "{}",
        String::from_utf8_lossy(&lock.stderr)
    );
    let lock_text = String::from_utf8_lossy(&lock.stdout);
    assert!(lock_text.contains(&audit_hash), "{lock_text}");
}

#[test]
fn replay_reproduces_an_alias_heavy_audit_hash() {
    // Review 50: replay uses the same probe policy and the caller's
    // limits, so an audit written near a caller budget still replays.
    let payload = "A".repeat(150);
    let src = format!(
        "d = \"{payload}\"\nb = blob(\"text/plain\", d)\nr1 = b\nr2 = b\nr3 = b\nr4 = b\nr5 = b\n"
    );
    let f = fixture("audit_replay_aliases.active", &src);
    let audit = f.with_extension("audit.active");
    let out = active()
        .arg("eval")
        .arg(&f)
        .arg("--max-total-value-size")
        .arg("5000")
        .arg("--audit-trail")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let audit_text = std::fs::read_to_string(&audit).expect("audit file");
    let hash = audit_text
        .lines()
        .find_map(|line| line.trim().strip_prefix("result = "))
        .map(|value| value.trim_end_matches(',').trim_matches('"').to_string())
        .expect("audit result hash");
    let replay = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--replay", "--expect"])
        .arg(&hash)
        .args(["--max-total-value-size", "5000"])
        .output()
        .expect("run active");
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    // The budget is an input: replaying with a limit that rejects the
    // document must fail instead of silently using a different one.
    let tighter = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--replay", "--expect"])
        .arg(&hash)
        .args(["--max-nodes", "1"])
        .output()
        .expect("run active");
    assert!(
        !tighter.status.success(),
        "replay must honor the caller's limits"
    );
    let tighter_text = String::from_utf8_lossy(&tighter.stderr);
    assert!(tighter_text.contains("budget exceeded"), "{tighter_text}");
}

#[test]
fn debug_steps_honor_a_caller_budget() {
    // Review 52: the new --max-* flags bind stepping too, never a
    // silently accepted no-op.
    let f = fixture("debug_budget.active", "a = 1\nb = 2\n");
    let out = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--max-nodes", "1"])
        .output()
        .expect("run active");
    assert!(!out.status.success(), "node budget must bind stepping");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("budget exceeded"), "{text}");
}

#[test]
fn audit_records_limits_and_revalidates() {
    // Review 53: the audit is self-describing, and a limit above i64
    // is refused instead of writing an invalid document.
    let f = fixture("audit_limits.active", "a = 1\nb = 2\n");
    let audit = f.with_extension("audit.active");
    let out = active()
        .arg("eval")
        .arg(&f)
        .args(["--max-nodes", "500", "--max-wall-ms", "50"])
        .arg("--audit-trail")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&audit).expect("audit file");
    assert!(text.contains("budget = {"), "{text}");
    assert!(text.contains("parse = {"), "{text}");
    assert!(text.contains("nodes = 500"), "{text}");
    let checked = active()
        .arg("check")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        checked.status.success(),
        "audit must re-validate: {}",
        String::from_utf8_lossy(&checked.stderr)
    );

    let huge = active()
        .arg("eval")
        .arg(&f)
        .args(["--max-nodes", "18446744073709551615"])
        .arg("--audit-trail")
        .arg(f.with_extension("huge.active"))
        .output()
        .expect("run active");
    assert!(!huge.status.success(), "i64 overflow must be refused");
    let error = String::from_utf8_lossy(&huge.stderr);
    assert!(error.contains("i64"), "{error}");
}

#[test]
fn minimize_honors_strictness_and_budget() {
    // Review 53: the reducer evaluates exactly like the run it explains.
    let strict_doc = fixture(
        "minimize_strict.active",
        "schema = { with_default = Int(default = 7) }\nother = 1\n",
    );
    let strict = active()
        .args(["debug", "--from"])
        .arg(&strict_doc)
        .args(["--minimize", "W005"])
        .output()
        .expect("run active");
    assert!(
        !strict.status.success(),
        "strict mode must not report a resilient-only target"
    );
    let resilient = active()
        .args(["debug", "--from"])
        .arg(&strict_doc)
        .args(["--minimize", "W005", "--resilient"])
        .output()
        .expect("run active");
    assert!(
        resilient.status.success(),
        "{}",
        String::from_utf8_lossy(&resilient.stderr)
    );

    let budget_doc = fixture("minimize_budget.active", "a = 1\nb = 2\n");
    let default = active()
        .args(["debug", "--from"])
        .arg(&budget_doc)
        .args(["--minimize", "X001"])
        .output()
        .expect("run active");
    assert!(!default.status.success(), "X001 is absent by default");
    let bounded = active()
        .args(["debug", "--from"])
        .arg(&budget_doc)
        .args(["--minimize", "X001", "--max-nodes", "1"])
        .output()
        .expect("run active");
    assert!(
        bounded.status.success(),
        "{}",
        String::from_utf8_lossy(&bounded.stderr)
    );
}

#[test]
fn audit_accepts_the_i64_maximum() {
    // Review 54: the boundary itself is representable and revalidates.
    let f = fixture("audit_i64_max.active", "a = 1\nb = 2\n");
    let audit = f.with_extension("i64max.active");
    let out = active()
        .arg("eval")
        .arg(&f)
        .args(["--max-nodes", "9223372036854775807"])
        .arg("--audit-trail")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let checked = active()
        .arg("check")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
}

#[test]
fn minimize_redacts_duplicate_secret_literals() {
    // Review 54: a duplicate of a secret value outside the locator (a
    // blob payload here) must not survive in the reduction bundle.
    let raw = "PIN-r54-duplicate";
    let f = fixture(
        "minimize_duplicate.active",
        &format!(
            "schema = {{ f = Int }}\nf = blob(\"text/plain\", \"{raw}\")\ns = secret(\"{raw}\")\n"
        ),
    );
    let out = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--minimize", "T002", "--format", "json"])
        .output()
        .expect("run active");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains(raw), "{text}");
    assert!(text.contains("***SECRET***"), "{text}");
}

#[test]
fn minimize_parses_resiliently_when_asked() {
    // Review 54: --resilient must reach the parser, not only the
    // evaluator.
    let f = fixture("minimize_h004.active", "a = [1, 2}\n");
    let strict = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--minimize", "H004"])
        .output()
        .expect("run active");
    assert!(!strict.status.success(), "strict parse cannot heal H004");
    let resilient = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--minimize", "H004", "--resilient"])
        .output()
        .expect("run active");
    assert!(
        resilient.status.success(),
        "{}",
        String::from_utf8_lossy(&resilient.stderr)
    );
}

#[test]
fn minimize_redacts_an_env_value_duplicate() {
    // Review 55: the bundle redactor is seeded from the evaluator, so a
    // plain value equal to an env-backed secret is redacted.
    let f = fixture(
        "minimize_env_dup.active",
        "schema = { x = Int }\nx = \"hunter2-env-dup\"\ntoken = secret.env(\"PROBE_SECRET\")\n",
    );
    let out = active()
        .args(["debug", "--from"])
        .arg(&f)
        .args(["--minimize", "T002", "--format", "json"])
        .env("PROBE_SECRET", "hunter2-env-dup")
        .output()
        .expect("run active");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("hunter2-env-dup"), "{text}");
    assert!(text.contains("***SECRET***"), "{text}");
}

#[test]
fn schema_surfaces_redact_an_environment_equal_literal() {
    // Independent verification 72: the CLI schema views and generators
    // carry the process-environment material set.
    let f = fixture(
        "r72_env_schema.active",
        "seed = secret.env(\"ACTIVE_R72_TOKEN\")\nschema = { other = String(default = \"Qq7_Env_Token\") }\nother = \"x\"\n",
    );
    let cases: [&[&str]; 4] = [
        &["schema", "inspect", "--from"],
        &["inspect", "--from"],
        &["generate", "--to", "jsonschema", "--from"],
        &["generate", "--to", "typescript", "--from"],
    ];
    for args in cases {
        let out = active()
            .args(args)
            .arg(&f)
            .env("ACTIVE_R72_TOKEN", "Qq7_Env_Token")
            .output()
            .expect("run active");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout.contains("Qq7_Env_Token"), "{args:?}: {stdout}");
        assert!(!stderr.contains("Qq7_Env_Token"), "{args:?}: {stderr}");
    }
}

#[test]
fn profile_override_does_not_declassify_a_computed_selector() {
    // Independent verification 72: an unrelated --profile must not
    // expose the computed selector's material value.
    let f = fixture(
        "r72_override_union.active",
        "active_profile = env.P ?: \"p\"\na = secret(\"base\")\nprofile \"p\" { a = { k = \"Zx9-Secret-Alpha\" } }\nprofile \"q\" { marker = 1 }\ndup = \"Zx9-Secret-Alpha\"\n",
    );
    let out = active()
        .args(["eval", "--profile", "q"])
        .arg(&f)
        .env("P", "p")
        .output()
        .expect("run active");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("Zx9-Secret-Alpha"), "{stdout}");
    assert!(!stderr.contains("Zx9-Secret-Alpha"), "{stderr}");
}

#[test]
fn inspect_schema_redacts_material_under_a_profile_override() {
    // `--profile p` selects an env-resolved value; schema prose that
    // copies it must redact under the override too, not only under the
    // document's own selector.
    let value = "Zx9QwErTySeCrEtVaLuE";
    let f = fixture(
        "inspect_profile_material.active",
        "schema { f = String(description = \"Zx9QwErTySeCrEtVaLuE prose\", default = \"d\") }\n\
         base = secret(\"base-secret\")\n\
         profile \"p\" { base = env.ACTIVE_PROFILE_MATERIAL }\n\
         f = \"v\"\n",
    );
    let out = active()
        .args(["inspect", "--from"])
        .arg(&f)
        .args(["--profile", "p"])
        .env("ACTIVE_PROFILE_MATERIAL", value)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(value), "schema prose leaked: {stdout}");
    assert!(stdout.contains("***SECRET***"), "{stdout}");
}

#[test]
fn compatibility_redacts_an_environment_equal_enum_member() {
    let value = "Zx9QwErTySeCrEtVaLuE";
    let old = fixture(
        "compat_env_old.active",
        "x = secret(env.ACTIVE_COMPAT)\nschema = { role = Enum(\"Zx9QwErTySeCrEtVaLuE\", \"user\") }\nrole = \"user\"\n",
    );
    let new = fixture(
        "compat_env_new.active",
        "x = secret(env.ACTIVE_COMPAT)\nschema = { role = Enum(\"Zx9QwErTySeCrEtVaLuE\", \"user\", \"admin\") }\nrole = \"user\"\n",
    );
    let out = active()
        .arg("compatibility")
        // Compare in the NARROWING direction (new -> old drops "admin"):
        // adding a member is compatible after LANG-B-004's direction fix,
        // so only a narrowing produces the finding this test inspects for
        // redaction.
        .arg(&new)
        .arg(&old)
        .env("ACTIVE_COMPAT", value)
        .output()
        .expect("run active");
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !body.contains(value),
        "compatibility leaked a value: {body}"
    );
    assert!(
        body.contains("C04"),
        "expected a compatibility finding: {body}"
    );
}

#[test]
fn compatibility_outputs_never_echo_secret_material_or_the_note() {
    // SOLID-023 / C047 check across both CLI formats: a secret literal
    // named in a default, a pattern, and a deprecation note must never
    // appear in the report.
    let old = fixture(
        "compat_c47_old.active",
        "schema = { token = String(default = secret(\"C47CANARY\")), a = String(pattern = \"C47CANARY.*\"), x = Int(deprecated = \"C47CANARY note\") }\n",
    );
    let new = fixture(
        "compat_c47_new.active",
        "schema = { token = String(default = secret(\"C47CANARY\")), a = String(pattern = \"C47CANARYX.*\"), x = Int(deprecated = \"C47CANARY rewritten\") }\n",
    );
    for format in ["json", "text"] {
        let out = active()
            .arg("compatibility")
            .arg(&old)
            .arg(&new)
            .args(["--format", format])
            .output()
            .expect("run active");
        let body = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !body.contains("C47CANARY"),
            "{format}: compatibility leaked secret material: {body}"
        );
        assert!(
            body.contains("C047") || body.contains("C042"),
            "{format}: expected a finding: {body}"
        );
    }
}

#[test]
fn lint_redacts_an_environment_equal_deprecated_reason() {
    let value = "Zx9QwErTySeCrEtVaLuE";
    let f = fixture(
        "lint_env_deprecated.active",
        "schema = { old = String(deprecated = \"use Zx9QwErTySeCrEtVaLuE instead\") }\n\
         old = \"x\"\n\
         base = secret(\"base-secret\")\n\
         profile \"p\" { base = env.ACTIVE_LINT_MATERIAL }\n\
         active_profile = \"p\"\n",
    );
    for format in ["text", "json", "sarif"] {
        let out = active()
            .args(["lint", "--format", format])
            .arg(&f)
            .env("ACTIVE_LINT_MATERIAL", value)
            .output()
            .expect("run active");
        let body = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !body.contains(value),
            "lint {format} leaked a value: {body}"
        );
        assert!(body.contains("L005"), "lint {format}: {body}");
        assert!(body.contains("***SECRET***"), "lint {format}: {body}");
    }
}

#[test]
fn lint_can_report_include_escapes_when_the_parser_allows_them() {
    fixture_in("lint-hygiene-cli", "child.active", "shared = 1\n");
    let root = fixture_in(
        "lint-hygiene-cli/sub",
        "root.active",
        "include \"../child.active\"\n",
    );
    // Without the opt-in, the parser refuses the escape (E015).
    let refused = active()
        .arg("lint")
        .arg(&root)
        .output()
        .expect("run active");
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("E015"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    // With it, L016 reports the hygiene risk the parser would otherwise
    // make unreachable.
    let out = active()
        .args(["lint", "--allow-parent-escapes", "--format", "json"])
        .arg(&root)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let items: serde_json::Value = serde_json::from_slice(&out.stdout).expect("lint JSON");
    let arr = items.as_array().expect("array");
    assert!(arr.iter().any(|d| d["code"] == "L016"), "{items}");
}

#[test]
fn deep_expression_nesting_fails_with_e004_instead_of_overflowing() {
    // The CLI runs parsing on a 32 MB worker stack so the documented
    // 64-level expression limit is reachable in unoptimized builds
    // instead of aborting with a stack overflow. 64 levels are legal;
    // the 65th is E004 (LANG-A-003).
    let src = format!("a = {}1{}\n", "[".repeat(65), "]".repeat(65));
    let f = fixture("deep_expr.active", &src);
    let out = active().arg("check").arg(&f).output().expect("run active");
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{body}");
    assert!(body.contains("E004"), "{body}");
    assert!(!body.to_lowercase().contains("overflow"), "{body}");
}

#[test]
fn reader_version_flag_enforces_the_floor() {
    // LANG-F-006 (extends LANG-B-021): `min_reader` is enforced at read time.
    // The running library is the default reader, so a floor above it is a
    // hard T007 refusal even without a flag; `--reader-version` lets a host
    // declare its own reader version instead.
    let src = "schema = { min_reader = \"9.9.9\", host = String }\nhost = \"x\"\n";
    let f = fixture("reader_floor.active", src);
    let default_reader = active().arg("eval").arg(&f).output().expect("run");
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&default_reader.stdout),
        String::from_utf8_lossy(&default_reader.stderr)
    );
    assert!(
        !default_reader.status.success(),
        "the running reader (1.4.0) is below 9.9.9: {body}"
    );
    assert!(body.contains("T007"), "{body}");
    assert!(body.contains("requires reader 9.9.9"), "{body}");

    let refused = active()
        .arg("eval")
        .arg("--reader-version")
        .arg("1.4.0")
        .arg(&f)
        .output()
        .expect("run");
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(!refused.status.success(), "{body}");
    assert!(body.contains("T007"), "{body}");
    assert!(body.contains("requires reader 9.9.9"), "{body}");

    let ok = active()
        .arg("eval")
        .arg("--reader-version")
        .arg("9.9.9")
        .arg(&f)
        .output()
        .expect("run");
    assert!(ok.status.success(), "equal reader evaluates");

    // A floor at or below the default reader passes with no flag at all.
    let low = "schema = { min_reader = \"1.0.0\", host = String }\nhost = \"x\"\n";
    let f = fixture("reader_floor_low.active", low);
    let ok = active().arg("eval").arg(&f).output().expect("run");
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(ok.status.success(), "a satisfied floor evaluates: {body}");
}

#[test]
fn parse_input_cap_is_enforced_at_the_cli_boundary() {
    // LANG-C-011: the cap is checked before a byte is read, on every
    // command, and the stable code names it.
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let big = dir.join("oversize.active");
    let mut body = String::new();
    for i in 0..300 {
        body.push_str(&format!("k{i} = {i}\n"));
    }
    std::fs::write(&big, &body).expect("write");
    assert!(body.len() > 1024 && body.len() < 8192);

    let out = active()
        .args(["check", "--max-input-bytes", "1024"])
        .arg(&big)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "oversize input must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("E029"), "{stderr}");
    assert!(
        stderr.contains("the limit is 1024"),
        "the code names the bound: {stderr}"
    );

    // Control: the same file parses when the cap is lifted.
    let out = active()
        .args(["check", "--max-input-bytes", "0"])
        .arg(&big)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn every_failed_attempt_leaves_an_audit_with_its_class_and_peer() {
    // LANG-F-010: a rejected document used to leave no evidence at all.
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");

    // 1. Parse failure.
    let bad = dir.join("audit-parse-fail.active");
    std::fs::write(&bad, "a = [1").expect("write");
    let audit = dir.join("audit-parse-fail.out.active");
    let out = active()
        .arg("eval")
        .args(["--audit-trail"])
        .arg(&audit)
        .args(["--peer", "peer-17"])
        .arg(&bad)
        .output()
        .expect("run");
    assert!(!out.status.success(), "parse failure exits non-zero");
    let doc = std::fs::read_to_string(&audit).expect("parse-failure audit written");
    assert!(doc.contains("outcome = \"failed\""), "{doc}");
    assert!(doc.contains("failure_class = \"parse\""), "{doc}");
    assert!(doc.contains("peer = \"peer-17\""), "{doc}");
    assert!(doc.contains("result = null"), "{doc}");
    assert!(doc.contains("E001"), "{doc}");

    // 2. Budget trip.
    let big = dir.join("audit-budget-fail.active");
    let mut body = String::new();
    for i in 0..200 {
        body.push_str(&format!("k{i} = {i}\n"));
    }
    std::fs::write(&big, &body).expect("write");
    let audit = dir.join("audit-budget-fail.out.active");
    let out = active()
        .arg("eval")
        .args(["--audit-trail"])
        .arg(&audit)
        .args(["--max-nodes", "10"])
        .arg(&big)
        .output()
        .expect("run");
    assert!(!out.status.success(), "budget trip exits non-zero");
    let doc = std::fs::read_to_string(&audit).expect("budget audit written");
    assert!(doc.contains("outcome = \"failed\""), "{doc}");
    assert!(doc.contains("failure_class = \"budget\""), "{doc}");
    assert!(doc.contains("X001"), "the refusing code is audited: {doc}");

    // 3. Success with a peer: the audit carries the peer and a clean outcome.
    let ok = dir.join("audit-clean.active");
    std::fs::write(&ok, "a = 1\n").expect("write");
    let audit = dir.join("audit-clean.out.active");
    let out = active()
        .arg("eval")
        .args(["--audit-trail"])
        .arg(&audit)
        .args(["--peer", "peer-9"])
        .arg(&ok)
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = std::fs::read_to_string(&audit).expect("clean audit written");
    assert!(doc.contains("outcome = \"clean\""), "{doc}");
    assert!(doc.contains("peer = \"peer-9\""), "{doc}");
    assert!(!doc.contains("failure_class"), "{doc}");
    // The audit is itself a valid Active document.
    let check = active().arg("check").arg(&audit).output().expect("run");
    assert!(
        check.status.success(),
        "audit must re-parse: {}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[test]
fn a_failed_parse_audit_records_the_resolved_budget() {
    // spec/audit-trail.md: the audit records "the resolved resource
    // limits", and replay must be given the same limits. A parse failure
    // used to record `Budget::default()` whatever the flags said, so
    // replaying it could not reproduce the run. Negative control: this
    // test fails against the pre-fix writer (it printed the shipped
    // maxima, i.e. `total_size = 100000000`).
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let bad = dir.join("audit-parse-limit.active");
    std::fs::write(&bad, "a = [1").expect("write");

    let audit = dir.join("audit-parse-limit.out.active");
    let _ = std::fs::remove_file(&audit);
    let out = active()
        .arg("eval")
        .args(["--audit-trail"])
        .arg(&audit)
        .args(["--max-total-value-size", "1024"])
        .arg(&bad)
        .output()
        .expect("run");
    assert!(!out.status.success(), "parse failure exits non-zero");
    let doc = std::fs::read_to_string(&audit).expect("parse-failure audit written");
    assert!(doc.contains("failure_class = \"parse\""), "{doc}");
    assert!(
        doc.contains("total_size = 1024 }"),
        "the resolved per-field limit must be recorded: {doc}"
    );
    assert!(
        !doc.contains("total_size = 100000000"),
        "the shipped maximum must not replace the resolved limit: {doc}"
    );

    // An explicit `0` is the documented unlimited opt-out; it round-trips
    // as `0`, exactly like the success-path audit.
    let audit = dir.join("audit-parse-unlimited.out.active");
    let _ = std::fs::remove_file(&audit);
    let out = active()
        .arg("eval")
        .args(["--audit-trail"])
        .arg(&audit)
        .args(["--max-total-value-size", "0"])
        .arg(&bad)
        .output()
        .expect("run");
    assert!(!out.status.success());
    let doc = std::fs::read_to_string(&audit).expect("unlimited audit written");
    assert!(
        doc.contains("total_size = 0 }"),
        "an unlimited ceiling is stored as `0`: {doc}"
    );

    // A limit the audit document cannot represent is refused before any
    // work, and no audit is written.
    let audit = dir.join("audit-parse-toobig.out.active");
    let _ = std::fs::remove_file(&audit);
    let out = active()
        .arg("eval")
        .args(["--audit-trail"])
        .arg(&audit)
        .args(["--max-total-value-size", "9223372036854775808"])
        .arg(&bad)
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("exceeds i64::MAX"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!audit.exists(), "a refused limit writes no audit");

    // The resolved budget is also recorded when a named profile or a
    // sandbox preset replaced the per-field limits.
    let audit = dir.join("audit-parse-profile.out.active");
    let _ = std::fs::remove_file(&audit);
    let out = active()
        .arg("eval")
        .args(["--audit-trail"])
        .arg(&audit)
        .args(["--budget-profile", "trusted"])
        .arg(&bad)
        .output()
        .expect("run");
    assert!(!out.status.success());
    let doc = std::fs::read_to_string(&audit).expect("profile audit written");
    // Read the preset's ceiling from the library so the test cannot
    // drift from `--budget-profile trusted`.
    let trusted = active_core::Budget::trusted().max_total_value_size;
    assert!(
        doc.contains(&format!("total_size = {trusted} }}")),
        "the profile's resolved limit must be recorded: {doc}"
    );
}

#[test]
fn explain_and_patch_surface_hard_error_guidance() {
    // LANG-G-005: a hard evaluation error used to print nothing (explain)
    // or nothing at all (patch). The canned guidance now comes out in the
    // same shape soft diagnostics use, and the command still fails.
    let dir = std::env::temp_dir().join("active-cli-tests");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let f = dir.join("hard-error.active");
    std::fs::write(&f, "x = 5s + 1MiB\n").expect("write");

    let explain = active()
        .args(["explain", "--from"])
        .arg(&f)
        .output()
        .expect("run");
    assert_eq!(explain.status.code(), Some(2), "hard error keeps exit 2");
    let stdout = String::from_utf8_lossy(&explain.stdout);
    assert!(stdout.contains("T001"), "{stdout}");
    assert!(
        stdout.contains("Unit or quantity violation"),
        "the canned guidance is printed: {stdout}"
    );

    let json = active()
        .args(["explain", "--from"])
        .arg(&f)
        .args(["--format", "json"])
        .output()
        .expect("run");
    assert_eq!(json.status.code(), Some(2));
    let parsed: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("stable JSON array");
    let items = parsed.as_array().expect("array");
    assert_eq!(items.len(), 1, "{parsed}");
    assert_eq!(items[0]["code"], "T001");
    assert!(items[0]["guidance"].as_str().unwrap_or("").contains("Unit"));

    // Patch: the same document plans nothing, prints nothing on stdout,
    // and fails (pinned behaviour), now with the diagnostic on stderr.
    let patch = active()
        .args(["patch", "--from"])
        .arg(&f)
        .output()
        .expect("run");
    assert_eq!(patch.status.code(), Some(2));
    assert!(patch.stdout.is_empty(), "no plan for a hard error");
    assert!(
        String::from_utf8_lossy(&patch.stderr).contains("T001"),
        "{}",
        String::from_utf8_lossy(&patch.stderr)
    );

    // Soft control: duplicate keys are explained and the command exits 0.
    let soft = dir.join("soft-error.active");
    std::fs::write(&soft, "x = 1\nx = 2\n").expect("write");
    let explain = active()
        .args(["explain", "--from"])
        .arg(&soft)
        .output()
        .expect("run");
    assert!(explain.status.success(), "soft diagnostics still exit 0");
}

#[test]
fn eval_past_100k_paths_keeps_benign_values_at_the_cli() {
    // LANG-K-001 end to end: a 100,098-path document with zero secrets
    // must export intact through the shipped binary. Before the fix the
    // path map truncated at 100,000 and every unregistered path read as
    // secret, so eval and the lock identity carried `***SECRET***`.
    let mut src = String::new();
    for t in 0..498 {
        src.push_str(&format!("[t{t}]\n"));
        src.push_str(&format!("k0 = {t}\n"));
        for k in 1..200 {
            src.push_str(&format!("k{k} = k{} + 1\n", k - 1));
        }
    }
    let f = fixture("k001_scale.active", &src);
    let out = active()
        .args(["eval", "--budget-profile", "trusted"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8_lossy(&out.stdout);
    assert!(
        !json.contains("***SECRET***"),
        "benign values redacted past 100k paths"
    );
    assert!(json.contains("\"t0\""), "the tree is present");
    let first = active()
        .args(["lock", "--budget-profile", "trusted"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(!String::from_utf8_lossy(&first.stdout).contains("***SECRET***"));
    let again = active()
        .args(["lock", "--budget-profile", "trusted"])
        .arg(&f)
        .output()
        .expect("run active");
    assert_eq!(
        first.stdout, again.stdout,
        "the lock identity is deterministic"
    );
}

#[cfg(unix)]
#[test]
fn keygen_pins_modes_even_under_umask_zero() {
    // LANG-H-002/H-901: the secret is created 0600 in one open (no
    // write-then-chmod window) and the public half is pinned 0644, so a
    // permissive umask cannot widen either. The umask is process-global;
    // a child shell sets it before exec'ing the shipped binary.
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("keygen-umask");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let prefix = dir.join("k");
    let exe = env!("CARGO_BIN_EXE_active");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg("umask 000; exec \"$0\" keygen --out \"$1\"")
        .arg(exe)
        .arg(&prefix)
        .status()
        .expect("run sh");
    assert!(status.success(), "keygen under umask 000");
    let secret = std::fs::metadata(dir.join("k.secret"))
        .expect("secret meta")
        .permissions()
        .mode();
    let public = std::fs::metadata(dir.join("k.public"))
        .expect("public meta")
        .permissions()
        .mode();
    assert_eq!(secret & 0o777, 0o600, "secret must be owner-only");
    assert_eq!(public & 0o777, 0o644, "public must not be world-writable");
}
#[test]
fn env_references_are_case_insensitive_over_the_process_snapshot() {
    // LANG-H-003: the engine folds the process environment to uppercase,
    // so a Windows-authored `env.Path` resolves against `PATH` on Linux
    // and vice versa. A child process proves the real snapshot path.
    let f = fixture(
        "env_case.active",
        "a = env.hk_fold_probe\nb = env.HK_FOLD_PROBE\nc = env.Hk_Fold_Probe\n",
    );
    let out = active()
        .env("HK_FOLD_PROBE", "hello")
        .args(["eval"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("eval emits json");
    assert_eq!(json["a"], "hello");
    assert_eq!(json["b"], "hello");
    assert_eq!(json["c"], "hello");
}

#[cfg(unix)]
#[test]
fn a_closed_stdout_reader_does_not_panic() {
    // LANG-H-007: `active eval big | head -1` must end like a standard Unix
    // filter, not panic with exit 101. Accepted outcomes are death by
    // SIGPIPE (the usual case on Linux once the disposition is restored)
    // and the shipped fallback, a quiet exit 141 when a platform returns
    // EPIPE instead of delivering the signal (Rust panics on EPIPE from a
    // worker thread; the CLI routes every stdout write through an
    // EPIPE-tolerant writer). The document is large enough to fill the
    // pipe buffer so the child blocks while we close the read end.
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;
    let mut src = String::new();
    for i in 0..30_000 {
        src.push_str(&format!("k{i} = {i}\n"));
    }
    let f = fixture("sigpipe.active", &src);
    let mut child = active()
        .args(["eval", "--budget-profile", "trusted"])
        .arg(&f)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn active");
    {
        let stdout = child.stdout.take().expect("stdout pipe");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read one line");
        // Dropping the reader closes the pipe; the next write is EPIPE.
    }
    let out = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "a closed reader must not panic: {stderr}"
    );
    let quiet_exit = out.status.code() == Some(141);
    let killed_by_sigpipe = out.status.signal() == Some(13);
    assert!(
        quiet_exit || killed_by_sigpipe,
        "expected exit 141 or SIGPIPE death, got {:?} (stderr: {stderr})",
        out.status
    );
}

#[cfg(unix)]
#[test]
fn a_blocked_sigpipe_write_still_leaves_quietly() {
    // The other half of LANG-H-007: when a platform keeps SIGPIPE blocked
    // (the write returns EPIPE instead of killing the process, as seen on
    // macOS CI), the CLI must still end like a filter. Blocking the signal
    // in the child is the deterministic reproduction: the disposition
    // reset cannot help a blocked mask, so the EPIPE-tolerant writer is
    // the code under test.
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let mut src = String::new();
    for i in 0..30_000 {
        src.push_str(&format!("k{i} = {i}\n"));
    }
    let f = fixture("sigpipe-blocked.active", &src);
    let mut cmd = active();
    cmd.args(["eval", "--budget-profile", "trusted"])
        .arg(&f)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the closure only calls async-signal-safe libc functions
    // between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGPIPE);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn active");
    {
        let stdout = child.stdout.take().expect("stdout pipe");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read one line");
    }
    let out = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "a closed reader must not panic with SIGPIPE blocked: {stderr}"
    );
    assert_eq!(
        out.status.code(),
        Some(141),
        "expected the quiet filter status, got {:?} (stderr: {stderr})",
        out.status
    );
}

#[test]
fn fmt_check_reports_crlf_until_the_file_is_formatted() {
    // LANG-H-008: output is LF-only, CRLF input is accepted and
    // normalized, so --check flags a CRLF file exactly once.
    let f = fixture("crlf.active", "port = 8080\r\n");
    let check = active()
        .args(["fmt", "--check"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!check.status.success(), "CRLF is not canonical");
    assert!(
        String::from_utf8_lossy(&check.stdout).contains("would reformat"),
        "{}",
        String::from_utf8_lossy(&check.stdout)
    );
    let write = active()
        .args(["fmt", "--write"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        write.status.success(),
        "{}",
        String::from_utf8_lossy(&write.stderr)
    );
    let bytes = std::fs::read(&f).expect("read back");
    assert!(
        !bytes.contains(&b'\r'),
        "formatted output is LF-only: {bytes:?}"
    );
    let clean = active()
        .args(["fmt", "--check"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(clean.status.success(), "LF output is canonical");
}

#[test]
fn lock_salts_secret_env_hashes_and_reuses_them_on_relock() {
    // LANG-I-001: the lockfile must not carry a bare SHA-256 of a
    // secret-bound value, and re-locking the same output file must reuse
    // the stored salt (identical bytes).
    let f = fixture("lock_salt.active", "token = secret(env.LOCKPROBE_TOKEN)\n");
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lock-salt");
    std::fs::create_dir_all(&dir).expect("dir");
    let first = dir.join("first.lock");
    let second = dir.join("second.lock");
    let lock_into = |out: &std::path::Path| {
        let run = active()
            .env("LOCKPROBE_TOKEN", "leakprobe-alpha-9X7Q")
            .args(["lock"])
            .arg(&f)
            .arg("--output")
            .arg(out)
            .output()
            .expect("run active");
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        std::fs::read_to_string(out).expect("read lockfile")
    };
    let hash_line = |text: &str| {
        text.lines()
            .find(|line| line.starts_with("value_hash"))
            .expect("value_hash line")
            .to_string()
    };
    let a = lock_into(&first);
    let b = lock_into(&second);
    assert_ne!(
        hash_line(&a),
        hash_line(&b),
        "each fresh lockfile gets a fresh salt"
    );
    // sha256("leakprobe-alpha-9X7Q"), the exact oracle P2 demonstrated.
    assert!(
        !a.contains("bcbbbbcf6eb970d5f1b54a13dc13d6210cc732bb8ab850350c3de5635f780162"),
        "unsalted digest leaked: {a}"
    );
    let before = std::fs::read(&first).expect("read first");
    let relocked = lock_into(&first);
    assert_eq!(
        std::fs::read(&first).expect("read first again"),
        before,
        "re-lock with the stored salt is byte-identical"
    );
    assert_eq!(hash_line(&relocked), hash_line(&a));
}

#[test]
fn eval_lockfile_refuses_drift_in_the_main_or_an_include() {
    // LANG-I-002c: the spec's freshness story must run on an eval path.
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lockfile-drift");
    std::fs::create_dir_all(&dir).expect("dir");
    let lib = dir.join("inc.active");
    std::fs::write(&lib, "host = \"db\"\n").expect("write lib");
    let main = dir.join("main.active");
    std::fs::write(&main, "include \"inc.active\"\nport = 1\n").expect("write main");
    let lock = dir.join("active.lock");
    let locked = active()
        .args(["lock"])
        .arg(&main)
        .arg("--output")
        .arg(&lock)
        .output()
        .expect("run active");
    assert!(
        locked.status.success(),
        "{}",
        String::from_utf8_lossy(&locked.stderr)
    );
    let clean = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        clean.status.success(),
        "a matching lockfile must pass: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    // Changed include: fail closed, naming the file.
    std::fs::write(&lib, "host = \"evil\"\n").expect("tamper lib");
    let drifted = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(!drifted.status.success(), "include drift must fail");
    let stderr = String::from_utf8_lossy(&drifted.stderr);
    // A v2 lock governs includes through identity pins: the failure is
    // the per-edge E041, not an uncoded drift message.
    assert!(stderr.contains("E041"), "{stderr}");
    assert!(stderr.contains("inc.active"), "{stderr}");
    // Restore the include; a changed main also fails.
    std::fs::write(&lib, "host = \"db\"\n").expect("restore lib");
    std::fs::write(&main, "include \"inc.active\"\nport = 2\n").expect("tamper main");
    let drifted = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(!drifted.status.success(), "root drift must fail");
    // An unparseable lockfile is a hard error, never a pass.
    std::fs::write(&lock, "not toml [[[").expect("write garbage");
    let bad = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(!bad.status.success(), "unparseable lockfile must fail");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sign_refuses_to_overwrite_a_sidecar_without_force() {
    // LANG-I-017: the old sidecar can be the only copy; a mistaken
    // re-sign must not destroy it silently.
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("sign-force");
    std::fs::create_dir_all(&dir).expect("dir");
    let key = dir.join("k");
    assert!(active()
        .args(["keygen", "--out"])
        .arg(&key)
        .output()
        .expect("keygen")
        .status
        .success());
    let lib = dir.join("lib.active");
    std::fs::write(&lib, "host = \"db\"\n").expect("write lib");
    let sign = |extra: &[&str]| {
        let mut cmd = active();
        cmd.args(["sign", "--key"])
            .arg(dir.join("k.secret"))
            .args(["--kid", "k"])
            .args(["--as", "lib.active"])
            .args(extra)
            .arg(&lib);
        cmd.output().expect("run active")
    };
    let first = sign(&[]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let sig_path = dir.join("lib.active.sig");
    let before = std::fs::read(&sig_path).expect("sidecar");
    let second = sign(&[]);
    assert!(!second.status.success(), "a silent overwrite must fail");
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("--force"), "{stderr}");
    assert_eq!(
        std::fs::read(&sig_path).expect("sidecar"),
        before,
        "the refused sign must leave the sidecar untouched"
    );
    let forced = sign(&["--force"]);
    assert!(
        forced.status.success(),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_reports_a_healthy_checkout() {
    // INNOVATIONS L-P48: one command proves the shipped binary behaves
    // and (in a checkout) that the repository invariants hold.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let out = active()
        .args(["doctor", "--path"])
        .arg(&root)
        .args(["--format", "json"])
        .output()
        .expect("run doctor");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("doctor json");
    assert_eq!(json["ok"], true, "{json}");
    let checks = json["checks"].as_array().expect("checks");
    let by_id = |id: &str| {
        checks
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing check {id}: {json}"))
    };
    for id in [
        "version",
        "self-eval",
        "refusal",
        "budgets",
        "network-closure",
        "ffi-header",
    ] {
        assert_eq!(by_id(id)["status"], "pass", "check {id}: {json}");
    }
}

#[test]
fn doctor_fails_on_a_network_crate_in_the_evaluator_closure() {
    let dir = std::env::temp_dir().join(format!("active-doctor-{}", std::process::id()));
    let core = dir.join("active-core");
    std::fs::create_dir_all(&core).expect("temp tree");
    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"active-core\"]\n\n[workspace.package]\nversion = \"9.9.9\"\n",
    )
    .expect("workspace manifest");
    std::fs::write(
        core.join("Cargo.toml"),
        "[package]\nname = \"active-core\"\nversion.workspace = true\n\n[dependencies]\ntokio = \"1\"\n",
    )
    .expect("core manifest");
    std::fs::write(
        dir.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"active-core\"\nversion = \"9.9.9\"\ndependencies = [\n \"tokio\",\n]\n\n[[package]]\nname = \"tokio\"\nversion = \"1.0.0\"\n",
    )
    .expect("lockfile");
    let out = active()
        .args(["doctor", "--path"])
        .arg(&dir)
        .args(["--format", "json"])
        .output()
        .expect("run doctor");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success(), "doctor must exit non-zero on a fail");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("doctor json");
    assert_eq!(json["ok"], false, "{json}");
    let failed: Vec<&str> = json["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .filter(|c| c["status"] == "fail")
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert!(failed.contains(&"network-closure"), "{json}");
    assert!(failed.contains(&"version-source"), "{json}");
}

#[test]
fn doctor_fails_when_an_explicit_path_is_not_a_checkout() {
    // A named --path is a request to inspect a checkout: an empty directory
    // must fail rather than reporting ok with everything skipped.
    let dir = std::env::temp_dir().join(format!("active-doctor-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let out = active()
        .args(["doctor", "--path"])
        .arg(&dir)
        .args(["--format", "json"])
        .output()
        .expect("run doctor");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success(), "an explicit non-checkout must fail");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("doctor json");
    assert_eq!(json["ok"], false, "{json}");
    let failed: Vec<&str> = json["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .filter(|c| c["status"] == "fail")
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert!(failed.contains(&"source-tree"), "{json}");
}

// ------------------------------------------------------------------
// L-P03/L-P06: hash-pinned includes.
// ------------------------------------------------------------------

fn pin_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("include-pins")
        .join(name);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn eval_enforces_an_explicit_lockfile_pin() {
    let dir = pin_dir("enforce");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    let lock = dir.join("active-lock.toml");
    std::fs::write(&lib, "lib_value = 7\n").expect("write lib");
    std::fs::write(&main, "include \"lib.active\"\n").expect("write main");
    let hash = active_core::provenance::hash_file(lib.to_str().expect("utf8")).expect("hash");
    let main_hash = active_core::provenance::hash_file(main.to_str().expect("utf8")).expect("hash");
    std::fs::write(
        &lock,
        format!(
            "version = 2\n[main]\npath = {main_path:?}\nsha256 = \"{main_hash}\"\n[provenance]\n[[provenance.include_pins]]\nas = \"lib.active\"\nsha256 = \"{hash}\"\n",
            main_path = main.to_string_lossy().replace('\\', "/"),
        ),
    )
    .expect("write lock");
    let out = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "pinned content must evaluate: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"lib_value\": 7"));
    // Substitute the include's content; the pin refuses it even though
    // the lock carries no `provenance.includes` drift entry to trip.
    std::fs::write(&lib, "lib_value = 8\n").expect("rewrite lib");
    let out = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "substituted include must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("E041"), "E041 expected: {stderr}");
    assert!(
        stderr.contains(&hash),
        "the pinned digest must be named: {stderr}"
    );
}

#[test]
fn eval_warns_on_an_unpinned_include_under_a_lockfile() {
    let dir = pin_dir("warn");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    let lock = dir.join("active-lock.toml");
    std::fs::write(&lib, "lib_value = 7\n").expect("write lib");
    std::fs::write(&main, "include \"lib.active\"\n").expect("write main");
    let main_hash = active_core::provenance::hash_file(main.to_str().expect("utf8")).expect("hash");
    std::fs::write(
        &lock,
        format!(
            "version = 1\n[main]\npath = {main_path:?}\nsha256 = \"{main_hash}\"\n",
            main_path = main.to_string_lossy().replace('\\', "/"),
        ),
    )
    .expect("write lock");
    let out = active()
        .args(["eval", "--resilient", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "resilient warn mode must evaluate: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("W017"),
        "a loud W017 is required: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn audit_records_how_each_include_resolved() {
    let dir = pin_dir("audit");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    let audit = dir.join("receipt.active");
    std::fs::write(&lib, "lib_value = 7\n").expect("write lib");
    let hash = active_core::provenance::hash_file(lib.to_str().expect("utf8")).expect("hash");
    std::fs::write(&main, format!("include \"lib.active\" sha256:{hash}\n")).expect("write main");
    let out = active()
        .args(["eval", "--audit-trail"])
        .arg(&audit)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "audit run must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(text.contains("include_resolutions = ["), "{text}");
    assert!(text.contains("resolved = "), "{text}");
    assert!(
        text.contains(&format!("sha256 = \"sha256:{hash}\"")),
        "{text}"
    );
    assert!(text.contains("source = \"inline\""), "{text}");
    // The receipt stays valid Active.
    let check = active()
        .arg("check")
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(
        check.status.success(),
        "audit must re-validate: {}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[test]
fn trusted_eval_auto_enforces_the_sibling_lockfile() {
    let dir = pin_dir("trust");
    let prefix = dir.join("key");
    assert!(active()
        .args(["keygen", "--out"])
        .arg(&prefix)
        .output()
        .expect("run")
        .status
        .success());
    let public_hex = std::fs::read_to_string(dir.join("key.public")).expect("public");
    let trust = dir.join("trust.toml");
    std::fs::write(
        &trust,
        format!("[[keys]]\nid = \"k\"\npublic = \"{public_hex}\"\n"),
    )
    .expect("write trust");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "lib_value = 7\n").expect("write lib");
    std::fs::write(&main, "include \"lib.active\"\n").expect("write main");
    for (path, spelled) in [(&lib, Some("lib.active")), (&main, None)] {
        let mut cmd = active();
        cmd.args(["sign", "--key"])
            .arg(dir.join("key.secret"))
            .args(["--kid", "k", "--force"]);
        if let Some(as_written) = spelled {
            cmd.args(["--as", as_written]);
        }
        let out = cmd.arg(path).output().expect("run active");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let hash = active_core::provenance::hash_file(lib.to_str().expect("utf8")).expect("hash");
    let main_hash = active_core::provenance::hash_file(main.to_str().expect("utf8")).expect("hash");
    let lock = dir.join("active-lock.toml");
    let main_path = main.to_string_lossy().replace('\\', "/");
    std::fs::write(
        &lock,
        format!(
            "version = 2\n[main]\npath = {main_path:?}\nsha256 = \"{main_hash}\"\n[provenance]\n[[provenance.include_pins]]\nas = \"lib.active\"\nsha256 = \"{hash}\"\n"
        ),
    )
    .expect("write lock");
    // The sibling lockfile is picked up from --trust-keys alone.
    let out = active()
        .args(["eval", "--trust-keys"])
        .arg(&trust)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "trusted pinned eval must pass: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A lockfile that pins the root and some other spelling but not the
    // include refuses the include: enforced pins are an allow-list of
    // edges, not just bytes.
    std::fs::write(
        &lock,
        format!(
            "version = 2\n[main]\npath = {main_path:?}\nsha256 = \"{main_hash}\"\n[provenance]\n[[provenance.include_pins]]\nas = \"other.active\"\nsha256 = \"{hash}\"\n"
        ),
    )
    .expect("rewrite lock");
    // `check` and `eval` agree (L-P03): both consume the sibling lock.
    for command in ["eval", "check"] {
        let out = active()
            .args([command, "--trust-keys"])
            .arg(&trust)
            .arg(&main)
            .output()
            .expect("run active");
        assert!(
            !out.status.success(),
            "{command}: unpinned include must fail under trust"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("E041"), "{command}: {stderr}");
        assert!(stderr.contains("no lockfile pin"), "{command}: {stderr}");
    }
    // No sibling lock at all: the established signature-only behavior is
    // unchanged; a trusted document is not failed for lacking a lock.
    std::fs::remove_file(&lock).expect("remove lock");
    let out = active()
        .args(["eval", "--trust-keys"])
        .arg(&trust)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "a trusted document without a lock keeps signature-only behavior: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn trusted_eval_without_a_lock_keeps_signature_only_behavior() {
    let dir = pin_dir("trust-nolock");
    let prefix = dir.join("key");
    assert!(active()
        .args(["keygen", "--out"])
        .arg(&prefix)
        .output()
        .expect("run")
        .status
        .success());
    let public_hex = std::fs::read_to_string(dir.join("key.public")).expect("public");
    let trust = dir.join("trust.toml");
    std::fs::write(
        &trust,
        format!("[[keys]]\nid = \"k\"\npublic = \"{public_hex}\"\n"),
    )
    .expect("write trust");
    // A document with no includes has nothing to pin: no W017.
    let plain = dir.join("plain.active");
    std::fs::write(&plain, "port = 8080\n").expect("write plain");
    let out = active()
        .args(["sign", "--key"])
        .arg(dir.join("key.secret"))
        .args(["--kid", "k", "--force"])
        .arg(&plain)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = active()
        .args(["eval", "--trust-keys"])
        .arg(&trust)
        .arg(&plain)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "a trusted document with no includes needs no lock: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // All includes carry inline pins: the document is self-describing,
    // so the missing lockfile is not a warning either.
    let lib = dir.join("lib.active");
    let pinned = dir.join("pinned.active");
    std::fs::write(&lib, "lib_value = 7\n").expect("write lib");
    let hash = active_core::provenance::hash_file(lib.to_str().expect("utf8")).expect("hash");
    std::fs::write(&pinned, format!("include \"lib.active\" sha256:{hash}\n"))
        .expect("write pinned");
    for (path, spelled) in [(&lib, Some("lib.active")), (&pinned, None)] {
        let mut cmd = active();
        cmd.args(["sign", "--key"])
            .arg(dir.join("key.secret"))
            .args(["--kid", "k", "--force"]);
        if let Some(as_written) = spelled {
            cmd.args(["--as", as_written]);
        }
        let out = cmd.arg(path).output().expect("run active");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = active()
        .args(["eval", "--trust-keys"])
        .arg(&trust)
        .arg(&pinned)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "an inline-pinned trusted document needs no lock: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // An unpinned include without a lock is the pre-L-P03 world: the
    // signature still gates the bytes, and evaluation is not failed for
    // the absence of a lock.
    let unpinned = dir.join("unpinned.active");
    std::fs::write(&unpinned, "include \"lib.active\"\n").expect("write unpinned");
    let out = active()
        .args(["sign", "--key"])
        .arg(dir.join("key.secret"))
        .args(["--kid", "k", "--force"])
        .arg(&unpinned)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = active()
        .args(["eval", "--trust-keys"])
        .arg(&trust)
        .arg(&unpinned)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "signature-only trusted eval must still pass: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_lock_created_in_the_document_directory_verifies_from_elsewhere() {
    let dir = pin_dir("portable");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    let lock = dir.join("active-lock.toml");
    std::fs::write(&lib, "lib_value = 7\n").expect("write lib");
    std::fs::write(&main, "include \"lib.active\"\n").expect("write main");
    // Lock with the document directory as the working directory, so the
    // recorded main path is relative ("main.active").
    let out = active()
        .current_dir(&dir)
        .args(["lock", "--output", "active-lock.toml", "main.active"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Evaluate from another directory: relative lock paths resolve
    // against the lockfile, and pins are root-relative too (L-P03).
    let out = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "a moved working directory must not break the lock: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A lock naming another main document is refused, never checked
    // alongside it.
    let other = dir.join("other.active");
    std::fs::write(&other, "port = 1\n").expect("write other");
    let out = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&other)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "a foreign main must be refused");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("lockfile is for"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn lock_refreshes_a_stale_tree_under_trust() {
    let dir = pin_dir("refresh");
    let prefix = dir.join("key");
    assert!(active()
        .args(["keygen", "--out"])
        .arg(&prefix)
        .output()
        .expect("run")
        .status
        .success());
    let public_hex = std::fs::read_to_string(dir.join("key.public")).expect("public");
    let trust = dir.join("trust.toml");
    std::fs::write(
        &trust,
        format!("[[keys]]\nid = \"k\"\npublic = \"{public_hex}\"\n"),
    )
    .expect("write trust");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    let lock = dir.join("active-lock.toml");
    std::fs::write(&lib, "lib_value = 7\n").expect("write lib");
    std::fs::write(&main, "include \"lib.active\"\n").expect("write main");
    let sign = |path: &std::path::Path, spelled: Option<&str>| {
        let mut cmd = active();
        cmd.args(["sign", "--key"])
            .arg(dir.join("key.secret"))
            .args(["--kid", "k", "--force"]);
        if let Some(as_written) = spelled {
            cmd.args(["--as", as_written]);
        }
        let out = cmd.arg(path).output().expect("run active");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    sign(&lib, Some("lib.active"));
    sign(&main, None);
    let run_lock = || {
        active()
            .args(["lock", "--trust-keys"])
            .arg(&trust)
            .args(["--output"])
            .arg(&lock)
            .arg(&main)
            .output()
            .expect("run active")
    };
    let out = run_lock();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Change and re-sign the include; the sibling lock is now stale.
    // `lock` is a maintenance surface: it must be able to refresh it.
    std::fs::write(&lib, "lib_value = 8\n").expect("rewrite lib");
    sign(&lib, Some("lib.active"));
    let out = run_lock();
    assert!(
        out.status.success(),
        "lock must refresh a stale tree: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&lock).expect("lock written");
    let new_hash = active_core::provenance::hash_file(lib.to_str().expect("utf8")).expect("hash");
    assert!(
        text.contains(&new_hash),
        "lock did not record the new bytes"
    );
}

#[test]
fn a_lock_in_another_directory_records_relocatable_paths() {
    let base = pin_dir("relocated");
    let docs = base.join("docs");
    let locks = base.join("locks");
    std::fs::create_dir_all(&docs).expect("docs dir");
    std::fs::create_dir_all(&locks).expect("locks dir");
    std::fs::write(docs.join("lib.active"), "lib_value = 7\n").expect("write lib");
    std::fs::write(docs.join("main.active"), "include \"lib.active\"\n").expect("write main");
    // Lock from the project root into a sibling directory, naming the
    // document relatively. Both recorded paths must be relative to the
    // lockfile, not the working directory (L-P03).
    let out = active()
        .current_dir(&base)
        .args(["lock", "--output", "locks/prod.toml", "docs/main.active"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lock = locks.join("prod.toml");
    let text = std::fs::read_to_string(&lock).expect("lock written");
    assert!(
        text.contains("../docs/main.active"),
        "main must be recorded relative to the lockfile: {text}"
    );
    assert!(
        text.contains("../docs/lib.active"),
        "includes must be recorded relative to the lockfile: {text}"
    );
    // Evaluate from elsewhere; the lockframe paths resolve.
    let out = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(docs.join("main.active"))
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "the lock must verify from another cwd: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Move the whole project (document tree plus lock) and evaluate
    // there: relocatable paths and root-relative pins both survive.
    let moved = base.join("moved");
    std::fs::create_dir_all(moved.join("docs")).expect("moved docs");
    std::fs::create_dir_all(moved.join("locks")).expect("moved locks");
    std::fs::copy(docs.join("lib.active"), moved.join("docs/lib.active")).expect("copy lib");
    std::fs::copy(docs.join("main.active"), moved.join("docs/main.active")).expect("copy main");
    std::fs::copy(&lock, moved.join("locks/prod.toml")).expect("copy lock");
    let out = active()
        .args(["eval", "--lockfile"])
        .arg(moved.join("locks/prod.toml"))
        .arg(moved.join("docs/main.active"))
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "a moved project must keep its lock valid: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Substitute the moved tree's include: the pin still refuses.
    std::fs::write(moved.join("docs/lib.active"), "lib_value = 8\n").expect("substitute");
    let out = active()
        .args(["eval", "--lockfile"])
        .arg(moved.join("locks/prod.toml"))
        .arg(moved.join("docs/main.active"))
        .output()
        .expect("run active");
    assert!(!out.status.success(), "substitution must fail after a move");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("E041") || stderr.contains("lockfile drift"),
        "substitution must be refused: {stderr}"
    );
}

#[test]
fn store_add_list_gc_round_trip() {
    let dir = pin_dir("store-cli");
    let root = dir.join("store");
    let a = dir.join("a.active");
    let b = dir.join("b.active");
    std::fs::write(&a, "a = 1\n").expect("a");
    std::fs::write(&b, "b = 2\n").expect("b");
    let add = |file: &std::path::Path| {
        active()
            .args(["store", "add"])
            .arg(file)
            .arg("--store")
            .arg(&root)
            .output()
            .expect("run active")
    };
    let out = add(&a);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hash_a = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let out = add(&b);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hash_b = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_ne!(hash_a, hash_b);
    let list = || {
        let out = active()
            .args(["store", "list", "--json", "--store"])
            .arg(&root)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Vec<String>>(&out.stdout).expect("json")
    };
    assert_eq!(list().len(), 2);
    // A lockfile roots one entry: the other is collectable.
    let lock = dir.join("root.toml");
    std::fs::write(
        &lock,
        format!(
            "version = 2\n[main]\npath = {a:?}\nsha256 = \"{hash_a}\"\n[provenance]\ninclude_pins = []\n"
        ),
    )
    .expect("lock");
    let out = active()
        .args(["store", "gc", "--store"])
        .arg(&root)
        .arg("--root")
        .arg(&lock)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains(&hash_b));
    assert_eq!(list(), vec![hash_a.clone()]);
    // Dry run reports without deleting; an explicit --all is the only
    // way to request a full-store collection.
    let out = active()
        .args(["store", "gc", "--all", "--dry-run", "--store"])
        .arg(&root)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains(&hash_a));
    assert_eq!(list(), vec![hash_a.clone()]);
    // A truncated root names no hashes and must not authorize a wipe.
    let empty = dir.join("empty.lock");
    std::fs::write(&empty, "").expect("empty root");
    let out = active()
        .args(["store", "gc", "--store"])
        .arg(&root)
        .arg("--root")
        .arg(&empty)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "an empty root must fail closed");
    assert_eq!(list(), vec![hash_a]);
}

#[test]
fn eval_store_dedupes_a_repeated_include() {
    let dir = pin_dir("store-eval");
    let root = dir.join("store");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "v = 1\n").expect("lib");
    std::fs::write(
        &main,
        "include \"lib.active\" as x\ninclude \"lib.active\" as y\n",
    )
    .expect("main");
    let out = active()
        .args(["--parse-wall-ms", "0", "eval", "--store"])
        .arg(&root)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = active()
        .args(["store", "list", "--json", "--store"])
        .arg(&root)
        .output()
        .expect("run active");
    let hashes: Vec<String> = serde_json::from_slice(&out.stdout).expect("json");
    let want = active_core::provenance::hash_file(lib.to_str().expect("utf8")).expect("hash");
    assert_eq!(hashes, vec![want], "identical includes store once");
}

#[test]
fn lock_store_publishes_without_changing_the_lock_or_exit_code() {
    let dir = pin_dir("store-lock");
    let root = dir.join("store");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "lib_value = 7\n").expect("lib");
    std::fs::write(&main, "include \"lib.active\"\n").expect("main");
    let plain = active()
        .args(["--parse-wall-ms", "0", "lock"])
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        plain.status.success(),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let stored = active()
        .args(["--parse-wall-ms", "0", "lock", "--store"])
        .arg(&root)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        stored.status.success(),
        "{}",
        String::from_utf8_lossy(&stored.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&plain.stdout),
        String::from_utf8_lossy(&stored.stdout),
        "the store is a cache: lock bytes are unchanged"
    );
    let want = active_core::provenance::hash_file(lib.to_str().expect("utf8")).expect("hash");
    assert!(
        active_core::store::Store::new(&root).contains(&want),
        "lock --store publishes the include"
    );
}

#[test]
fn a_store_failure_is_informational_at_the_cli() {
    let dir = pin_dir("store-bad");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    let not_a_dir = dir.join("not-a-dir");
    std::fs::write(&lib, "lib_value = 7\n").expect("lib");
    std::fs::write(&main, "include \"lib.active\"\n").expect("main");
    std::fs::write(&not_a_dir, "occupied").expect("file");
    // Strict mode does not fail on the informational W018; the tree is
    // the same as an unstored run.
    let plain = active()
        .args(["--parse-wall-ms", "0", "eval"])
        .arg(&main)
        .output()
        .expect("run active");
    let stored = active()
        .args(["--parse-wall-ms", "0", "eval", "--store"])
        .arg(&not_a_dir)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        stored.status.success(),
        "a cache failure must not fail evaluation: {}",
        String::from_utf8_lossy(&stored.stderr)
    );
    assert_eq!(plain.stdout, stored.stdout);
    assert!(
        String::from_utf8_lossy(&stored.stderr).contains("W018"),
        "the failure is reported: {}",
        String::from_utf8_lossy(&stored.stderr)
    );
}

// ------------------------------------------------------------------
// L-P20: `active test` entry point.
// ------------------------------------------------------------------

fn canonical(path: &std::path::Path, text: &str) {
    // LF on every host: the formatter compares bytes.
    std::fs::write(path, text.replace("\r\n", "\n")).expect("write");
}

#[test]
fn test_command_passes_a_clean_project_and_walks_directories() {
    let dir = pin_dir("test-clean");
    let nested = dir.join("nested");
    std::fs::create_dir_all(&nested).expect("nested");
    canonical(&dir.join("one.active"), "port = 8080\n");
    canonical(&nested.join("two.active"), "name = \"svc\"\n");
    let out = active().arg("test").arg(&dir).output().expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("2 file(s), 0 failure(s)"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn test_command_fails_fmt_and_schema() {
    let dir = pin_dir("test-fail");
    let unformatted = dir.join("bad-fmt.active");
    canonical(&unformatted, "port=8080\n");
    let out = active()
        .arg("test")
        .arg(&unformatted)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("fmt"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let schema = dir.join("schema.active");
    canonical(&schema, "schema:\n  port = Int(min = 1)\n\nport = 0\n");
    let out = active()
        .arg("test")
        .arg(&schema)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("schema"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_command_warnings_fail_only_under_strict() {
    let dir = pin_dir("test-strict");
    let file = dir.join("unused.active");
    canonical(&file, "let unused = 1\n\nport = 8080\n");
    let out = active()
        .arg("test")
        .arg(&file)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "a lint warning is a note by default: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("L001"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = active()
        .args(["test", "--strict"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "strict fails on findings");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("lint"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_command_runs_a_conformance_manifest() {
    let dir = pin_dir("test-conformance");
    let cases = dir.join("cases");
    let expected = dir.join("expected");
    std::fs::create_dir_all(&cases).expect("cases");
    std::fs::create_dir_all(&expected).expect("expected");
    canonical(&cases.join("good.active"), "port = 8080\n");
    std::fs::write(expected.join("good.json"), "{\n  \"port\": 8080\n}\n").expect("expected");
    let manifest = dir.join("manifest.toml");
    std::fs::write(
        &manifest,
        "version = 1\n\n[[cases]]\nid = \"good\"\nfile = \"cases/good.active\"\nkind = \"clean\"\n",
    )
    .expect("manifest");
    let out = active()
        .args(["test", "--conformance"])
        .arg(&manifest)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 conformance case(s), 0 failure(s)"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // A diverging expectation must fail the same command.
    std::fs::write(expected.join("good.json"), "{\n  \"port\": 1\n}\n").expect("break");
    let out = active()
        .args(["test", "--conformance"])
        .arg(&manifest)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "a diverging value fails");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("value diverged"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_command_accepts_canonical_include_files() {
    let dir = pin_dir("test-include");
    canonical(&dir.join("lib.active"), "let host = \"db\"\n");
    canonical(
        &dir.join("main.active"),
        "include \"lib.active\"\n\nout:\n  seen = host\n",
    );
    let out = active()
        .arg("test")
        .arg(dir.join("main.active"))
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "a canonical include file must pass: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_command_honors_lint_config_and_parse_limits() {
    let dir = pin_dir("test-lint-config");
    let file = dir.join("unused.active");
    canonical(&file, "let unused = 1\n\nport = 8080\n");
    let config = dir.join(".active-lint.toml");
    std::fs::write(&config, "[severity]\nunused-lets = \"off\"\n").expect("config");
    let out = active()
        .args(["test", "--strict"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "the project config disables L001: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A malformed discovered config fails closed.
    std::fs::write(&config, "unknown = 1\n").expect("bad config");
    let out = active()
        .arg("test")
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "a bad lint config must fail");
    std::fs::remove_file(&config).expect("remove config");
    // The global parse budget flag is honored (not overridden by the
    // runner's defaults).
    let out = active()
        .args(["--max-input-bytes", "1", "test"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "the input bound is enforced");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("limit is 1"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_command_discovers_a_project_conformance_manifest() {
    let dir = pin_dir("test-auto-conformance");
    let conf = dir.join("conformance");
    std::fs::create_dir_all(conf.join("cases")).expect("cases");
    std::fs::create_dir_all(conf.join("expected")).expect("expected");
    canonical(&conf.join("cases/good.active"), "port = 8080\n");
    std::fs::write(conf.join("expected/good.json"), "{\n  \"port\": 8080\n}\n").expect("expected");
    std::fs::write(
        conf.join("manifest.toml"),
        "version = 1\n\n[[cases]]\nid = \"good\"\nfile = \"cases/good.active\"\nkind = \"clean\"\n",
    )
    .expect("manifest");
    // A non-conformance file at the root is still checked; the
    // conformance subtree is owned by the manifest.
    canonical(&dir.join("app.active"), "name = \"svc\"\n");
    let out = active().arg("test").arg(&dir).output().expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 file(s), 0 failure(s)"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 conformance case(s), 0 failure(s)"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // An empty manifest is a failure, not a vacuous pass.
    std::fs::write(conf.join("manifest.toml"), "version = 1\n").expect("empty manifest");
    let out = active().arg("test").arg(&dir).output().expect("run active");
    assert!(!out.status.success(), "a manifest without cases fails");
}

#[test]
fn test_command_compares_refused_codes_exactly() {
    let dir = pin_dir("test-refused-exact");
    let cases = dir.join("cases");
    let expected = dir.join("expected");
    let errors = dir.join("errors");
    std::fs::create_dir_all(&cases).expect("cases");
    std::fs::create_dir_all(&expected).expect("expected");
    std::fs::create_dir_all(&errors).expect("errors");
    canonical(
        &cases.join("two.active"),
        "schema:\n  port = Int(min = 1)\n  workers = Int(min = 1)\n\nport = 0\nworkers = 0\n",
    );
    std::fs::write(errors.join("two.json"), "{\n  \"codes\": [\"T003\"]\n}\n").expect("codes");
    let manifest = dir.join("manifest.toml");
    std::fs::write(
        &manifest,
        "version = 1\n\n[[cases]]\nid = \"two\"\nfile = \"cases/two.active\"\nkind = \"refused\"\n",
    )
    .expect("manifest");
    let out = active()
        .args(["test", "--conformance"])
        .arg(&manifest)
        .output()
        .expect("run active");
    assert!(
        !out.status.success(),
        "one expected T003 must not match two produced T003 diagnostics"
    );
    std::fs::write(
        errors.join("two.json"),
        "{\n  \"codes\": [\"T003\", \"T003\"]\n}\n",
    )
    .expect("exact codes");
    let out = active()
        .args(["test", "--conformance"])
        .arg(&manifest)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "exact ordered refused codes must pass: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_command_is_strict_about_schema_repairs() {
    let dir = pin_dir("test-schema-strict");
    let ty = dir.join("type.active");
    canonical(&ty, "schema:\n  port = Int\n\nport = \"8080\"\n");
    let out = active().arg("test").arg(&ty).output().expect("run active");
    assert!(!out.status.success(), "a schema type mismatch must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("T002"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let required = dir.join("required.active");
    canonical(
        &required,
        "schema:\n  srv = Table { host = String, port = Int(min = 1, default = 80) }\n\nsrv:\n  host = \"h\"\n",
    );
    let out = active()
        .arg("test")
        .arg(&required)
        .output()
        .expect("run active");
    assert!(
        !out.status.success(),
        "a missing required field must not be filled by a repair"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("T004"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_command_skips_only_the_manifest_owned_conformance_tree() {
    let dir = pin_dir("test-owned-tree");
    let conf = dir.join("conformance");
    std::fs::create_dir_all(conf.join("cases")).expect("cases");
    std::fs::create_dir_all(conf.join("expected")).expect("expected");
    canonical(&conf.join("cases/good.active"), "port = 8080\n");
    std::fs::write(conf.join("expected/good.json"), "{\n  \"port\": 8080\n}\n").expect("expected");
    std::fs::write(
        conf.join("manifest.toml"),
        "version = 1\n\n[[cases]]\nid = \"good\"\nfile = \"cases/good.active\"\nkind = \"clean\"\n",
    )
    .expect("manifest");
    // A nested, unowned conformance directory is ordinary source and
    // must be checked.
    let nested = dir.join("sub").join("conformance").join("cases");
    std::fs::create_dir_all(&nested).expect("nested");
    canonical(
        &nested.join("bad.active"),
        "active_mode = \"data\"\nschema:\n  port = Int(min = 1)\n\nport = 0\n",
    );
    let out = active().arg("test").arg(&dir).output().expect("run active");
    assert!(
        !out.status.success(),
        "an unowned nested conformance file must be checked"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("T003"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Explicitly naming the owned tree plus its manifest still runs the
    // manifest, not every vector file twice.
    let out = active()
        .args(["test", "--conformance"])
        .arg(conf.join("manifest.toml"))
        .arg(&conf)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("0 file(s), 0 failure(s)"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn eval_envelope_emits_v2_for_success_and_failures() {
    let dir = pin_dir("envelope-emit");
    let good = dir.join("good.active");
    let bad_schema = dir.join("bad-schema.active");
    let bad_parse = dir.join("bad-parse.active");
    canonical(&good, "active_mode = \"data\"\nport = 8080\n");
    canonical(&bad_schema, "schema:\n  port = Int(min = 1)\n\nport = 0\n");
    std::fs::write(&bad_parse, "port = [\n").expect("write");
    let out_json = dir.join("good.json");
    let out = active()
        .args(["eval", "--envelope"])
        .arg(&out_json)
        .arg(&good)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).expect("read")).expect("json");
    assert_eq!(envelope["version"], "2.0.0");
    assert_eq!(envelope["payload"]["port"], 8080);
    assert_eq!(envelope["receipt"]["outcome"], "clean");
    assert!(envelope["result"]
        .as_str()
        .expect("result")
        .starts_with("sha256:"));

    let out = active()
        .args(["eval", "--envelope"])
        .arg(dir.join("schema.json"))
        .arg(&bad_schema)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("schema.json")).expect("read"))
            .expect("json");
    assert_eq!(envelope["receipt"]["outcome"], "failed");
    assert_eq!(envelope["receipt"]["failure_class"], "validation");
    assert_eq!(envelope["payload"], serde_json::Value::Null);

    let out = active()
        .args(["eval", "--envelope"])
        .arg(dir.join("parse.json"))
        .arg(&bad_parse)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("parse.json")).expect("read"))
            .expect("json");
    assert_eq!(envelope["receipt"]["outcome"], "failed");
    assert_eq!(envelope["receipt"]["failure_class"], "parse");
}

/// `active()` with an isolated per-user cache MAC key, so tests never
/// read or write the operator's config directory.
fn cached(dir: &std::path::Path) -> std::process::Command {
    let mut command = active();
    command.env("ACTIVE_CACHE_KEY_FILE", dir.join("cache-key"));
    command
}

/// Recompute a plan MAC the way `active plan` does, for tamper tests
/// that simulate a local operator editing a plan.
fn plan_mac(dir: &std::path::Path, plan: &serde_json::Value) -> String {
    let key_hex = std::fs::read_to_string(dir.join("cache-key")).expect("key");
    let key_hex = key_hex.trim();
    let mut key = [0u8; 32];
    for index in 0..32 {
        let high = u8::from_str_radix(&key_hex[index * 2..index * 2 + 1], 16).expect("hex");
        let low = u8::from_str_radix(&key_hex[index * 2 + 1..index * 2 + 2], 16).expect("hex");
        key[index] = (high << 4) | low;
    }
    let mut unsigned = plan.clone();
    unsigned
        .as_object_mut()
        .expect("object")
        .remove("plan_hash");
    active_core::cache::keyed_mac(
        &key,
        "active.plan.v1",
        active_core::envelope::canonical_json(&unsigned).as_bytes(),
    )
}

#[test]
fn eval_cache_replays_clean_results_and_misses_on_change() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("cache-lp29");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "port = 8080\n").expect("write");
    let cache = dir.join("cache");

    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first = String::from_utf8(out.stdout).expect("utf8");
    assert!(first.contains("\"port\": 8080"), "{first}");

    let entries: Vec<_> = std::fs::read_dir(&cache)
        .expect("cache dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .collect();
    assert_eq!(entries.len(), 1, "one entry per input set");
    let path = entries[0].path();
    let mut entry: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
    assert_eq!(entry["receipt"]["outcome"], "clean");
    assert_eq!(entry["receipt"]["mode"], "config");
    // L-P35 review M2: with no --sandbox/--budget-profile the run resolves
    // the shipped defaults, which are strict's limits, so the receipt says
    // `strict` (it used to hardcode `agent`).
    assert_eq!(entry["receipt"]["capability"], "strict");
    assert!(entry["receipt"]["result"]
        .as_str()
        .is_some_and(|r| r.starts_with("sha256:")));
    // Replace the stored rendering with a sentinel: a second run that
    // prints the sentinel proves it was served from the entry.
    entry["json"] = serde_json::json!("{\"served\": \"cache\"}");
    std::fs::write(&path, serde_json::to_string(&entry).expect("json")).expect("write sentinel");

    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "{\"served\": \"cache\"}"
    );

    // The entry carries every rendering, so the format is not in the key.
    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .args(["--format", "yaml"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "port: 8080"
    );

    // TOML is served from the same entry.
    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .args(["--format", "toml"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "port = 8080"
    );

    // A changed source is a different key and a fresh entry.
    std::fs::write(&doc, "port = 8081\n").expect("write");
    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"port\": 8081"));
    let count = std::fs::read_dir(&cache)
        .expect("cache")
        .filter_map(|e| e.ok())
        .count();
    assert_eq!(count, 2, "the changed source added an entry");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn eval_cache_key_includes_the_environment_values_it_reads() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("cache-lp29-env");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "host = env.ACTIVE_CACHE_LP29_HOST ?: \"unset\"\n").expect("write");
    let cache = dir.join("cache");

    for value in ["alpha", "beta"] {
        let out = cached(&dir)
            .env("ACTIVE_CACHE_LP29_HOST", value)
            .args(["eval", "--cache"])
            .arg(&cache)
            .arg(&doc)
            .output()
            .expect("run active");
        assert!(out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(value),
            "value {value} came from the environment"
        );
    }
    let count = std::fs::read_dir(&cache)
        .expect("cache")
        .filter_map(|e| e.ok())
        .count();
    assert_eq!(count, 2, "each environment value is its own key");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn eval_cache_ignores_a_corrupt_entry() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("cache-lp29-corrupt");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "port = 9090\n").expect("write");
    let cache = dir.join("cache");
    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(out.status.success());
    let path = std::fs::read_dir(&cache)
        .expect("cache")
        .filter_map(|e| e.ok())
        .next()
        .expect("entry")
        .path();
    std::fs::write(&path, "not json").expect("corrupt");

    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "a bad entry must not fail the run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("ignoring cache entry"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"port\": 9090"));

    // A syntactically valid but incomplete entry is damage too: it must
    // not print empty output or claim a format has no rendering.
    let key = path
        .file_stem()
        .expect("stem")
        .to_string_lossy()
        .to_string();
    let incomplete = serde_json::json!({
        "version": active_core::cache::CACHE_VERSION,
        "key": key,
        "json": "",
        "yaml": null,
        "yaml_error": null,
        "toml": null,
        "toml_error": null,
        "export_diagnostics": [],
        "diagnostics": [],
        "receipt": {"outcome": "clean"}
    });
    for format in ["json", "yaml", "toml"] {
        // Rewrite the damage each round: the previous run repaired it.
        std::fs::write(&path, serde_json::to_string(&incomplete).expect("json")).expect("write");
        let out = cached(&dir)
            .args(["eval", "--cache"])
            .arg(&cache)
            .args(["--format", format])
            .arg(&doc)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{format}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("ignoring cache entry"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("cache entry carries no rendering"));
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn eval_cache_key_tracks_includes() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("cache-lp29-include");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let lib = dir.join("lib.active");
    std::fs::write(&lib, "x = 1\n").expect("write");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "include \"lib.active\"\n").expect("write");
    let cache = dir.join("cache");

    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"x\": 1"));

    // The include's bytes are part of the key, not just its path.
    std::fs::write(&lib, "x = 2\n").expect("write");
    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"x\": 2"));
    let count = std::fs::read_dir(&cache)
        .expect("cache")
        .filter_map(|e| e.ok())
        .count();
    assert_eq!(count, 2, "the include change added an entry");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn eval_cache_identity_is_keyed_by_the_user_key_file() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("cache-lp29-keys");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "port = 6060\n").expect("write");
    let cache = dir.join("cache");

    for key_file in ["key-a", "key-b"] {
        let out = active()
            .env("ACTIVE_CACHE_KEY_FILE", dir.join(key_file))
            .args(["eval", "--cache"])
            .arg(&cache)
            .arg(&doc)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("\"port\": 6060"));
    }
    let count = std::fs::read_dir(&cache)
        .expect("cache")
        .filter_map(|e| e.ok())
        .count();
    assert_eq!(count, 2, "each MAC key is a different cache identity");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn eval_cache_never_writes_a_material_profile_or_schema_selector() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("cache-lp29-material");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let cache = dir.join("cache");

    // The selector equals the secret's value: the printed document
    // redacts it, so the receipt must not carry it in cleartext.
    let doc = dir.join("profile.active");
    std::fs::write(
        &doc,
        "active_profile = \"deploy-2026\"\nprofile \"deploy-2026\" {\n  n = \"benign\"\n}\nk = secret.env(\"DEPLOY_TOKEN\")\n",
    )
    .expect("write");
    let out = cached(&dir)
        .env("DEPLOY_TOKEN", "deploy-2026")
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("***SECRET***"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cache entry not written"));
    assert!(!cache.exists(), "no entry carries the selector");

    // The same rule covers a material schema version.
    let doc = dir.join("schema.active");
    std::fs::write(
        &doc,
        "schema = { version = \"1.2.3\", n = Int }\nn = 1\nk = secret(\"1.2.3\")\n",
    )
    .expect("write");
    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("cache entry not written"));
    assert!(!cache.exists(), "no entry carries the schema version");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn eval_cache_steps_aside_for_run_observers() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("cache-lp29-bypass");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "port = 7070\n").expect("write");
    let cache = dir.join("cache");
    let audit = dir.join("audit.active");
    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg("--audit-trail")
        .arg(&audit)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--cache is not used"));
    assert!(!cache.exists(), "a bypassed run writes no entry");
    assert!(audit.exists(), "the audit is still written");

    // Envelope trust selects the signature policy, so it bypasses too.
    let prefix = dir.join("gate");
    assert!(active()
        .args(["keygen", "--out"])
        .arg(&prefix)
        .output()
        .expect("run")
        .status
        .success());
    let public = std::fs::read_to_string(dir.join("gate.public")).expect("public");
    let trust = dir.join("trust.toml");
    std::fs::write(
        &trust,
        format!("[[keys]]\nid = \"gate\"\npublic = \"{}\"\n", public.trim()),
    )
    .expect("write trust");
    let out = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg("--envelope-trust")
        .arg(&trust)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("--cache is not used"));
    assert!(!cache.exists(), "envelope trust writes no entry");

    // An empty root would write entry names into the working directory.
    let out = active()
        .args(["eval", "--cache="])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--cache requires a directory path")
            || stderr.contains("a value is required for '--cache"),
        "unexpected: {stderr}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_reports_values_schema_and_impact() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\nnext = port + 1\n").expect("old");
    std::fs::write(&new, "port = 9090\nnext = port + 1\n").expect("new");

    let out = active()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("behaviour: changed"), "{text}");
    assert!(text.contains("~ port: int (8080 -> 9090)"), "{text}");
    assert!(text.contains("~ next: int (8081 -> 9091)"), "{text}");
    assert!(text.contains("impact:"), "{text}");
    assert!(
        text.lines()
            .any(|line| line.trim_start().starts_with("port:") && line.contains("next")),
        "{text}"
    );

    let out = active()
        .args(["diff", "--format", "json"])
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(out.status.success());
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(document["diff"]["behaviour"], "changed");
    let values = document["diff"]["values"].as_array().expect("values");
    let paths: Vec<&str> = values
        .iter()
        .filter_map(|value| value["path"].as_str())
        .collect();
    assert!(paths.contains(&"port"), "{paths:?}");
    assert!(paths.contains(&"next"), "{paths:?}");
    let impact = document["diff"]["impact"]
        .as_array()
        .expect("impact")
        .iter()
        .find(|entry| entry["key"] == "port")
        .expect("port impact");
    assert!(impact["paths"]
        .as_array()
        .expect("paths")
        .iter()
        .any(|path| path == "next"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_calls_a_value_preserving_change_identical() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-refactor");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "a = 1\n").expect("old");
    // A comment change leaves the evaluated value unchanged.
    std::fs::write(&new, "a = 1\n# same value\n").expect("new");

    let out = active()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("behaviour: identical"), "{text}");
    assert!(text.contains("values: none"), "{text}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_reports_schema_breakage_and_notes_one_sided_schemas() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-schema");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(
        &old,
        "schema = { version = \"1.0.0\", port = Int, legacy = String }\nport = 8080\nlegacy = \"x\"\n",
    )
    .expect("old");
    std::fs::write(
        &new,
        "schema = { version = \"1.1.0\", port = Int }\nport = 8080\n",
    )
    .expect("new");
    let out = active()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("C041"), "{text}");
    assert!(text.contains("schema:"), "{text}");

    // A one-sided schema is a note, not a finding.
    let unschemed = dir.join("plain.active");
    std::fs::write(&unschemed, "port = 8080\n").expect("plain");
    let out = active()
        .args(["diff", "--format", "json"])
        .arg(&unschemed)
        .arg(&new)
        .output()
        .expect("run active");
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert!(document["diff"]["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .any(|note| note == "only the new document declares a schema"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_never_prints_secret_material() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-secret");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "k = secret(\"old-secret-value\")\n").expect("old");
    std::fs::write(&new, "k = secret(\"new-secret-value\")\n").expect("new");
    for format in ["text", "json"] {
        let out = active()
            .args(["diff", "--format", format])
            .arg(&old)
            .arg(&new)
            .output()
            .expect("run active");
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("***SECRET***"), "{text}");
        assert!(!text.contains("old-secret-value"), "{text}");
        assert!(!text.contains("new-secret-value"), "{text}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_never_confirms_a_secret_guess() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-oracle");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");

    // A locator, a plain copy of the same material, and a tainted blob:
    // all three shapes must be indistinguishable for a right and a
    // wrong guess.
    let pairs = [
        (
            "k = secret.env(\"LP52_SECRET\")\n",
            "k = secret(\"correct-horse\")\n",
        ),
        (
            "src = env.LP52_SECRET\nk = secret(src)\n",
            "k = secret(\"correct-horse\")\n",
        ),
        (
            "b = blob(\"text/plain\", secret(env.LP52_SECRET))\n",
            "b = blob(\"text/plain\", secret(\"correct-horse\"))\n",
        ),
    ];
    for (old_source, new_source) in pairs {
        std::fs::write(&old, old_source).expect("old");
        std::fs::write(&new, new_source).expect("new");
        let mut documents = Vec::new();
        let mut errors = Vec::new();
        for guess in ["correct-horse", "wrong-horse"] {
            let out = active()
                .env("LP52_SECRET", guess)
                .args(["diff", "--format", "json"])
                .arg(&old)
                .arg(&new)
                .output()
                .expect("run active");
            assert!(
                out.status.success(),
                "stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            assert!(text.contains("***SECRET***"), "{text}");
            assert!(!text.contains(guess), "a guess was echoed: {text}");
            assert!(!text.contains("blake3:"), "a blob identity leaked: {text}");
            let document: serde_json::Value = serde_json::from_str(&text).expect("json");
            documents.push(document["diff"].clone());
            errors.push(String::from_utf8_lossy(&out.stderr).to_string());
        }
        assert_eq!(
            documents[0], documents[1],
            "a diff must not distinguish a right guess from a wrong one: {old_source}"
        );
        assert_eq!(
            errors[0], errors[1],
            "stderr must not distinguish a right guess: {old_source}"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_reports_stable_codes_for_a_failed_evaluation() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-error");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "x = \"a\" + 1\n").expect("old");
    std::fs::write(&new, "x = 1\n").expect("new");
    let out = active()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("T001"), "{stderr}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_accepts_the_standard_budget_flags() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-budget");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "a = 1\n").expect("old");
    std::fs::write(&new, "a = 2\n").expect("new");
    let out = active()
        .args(["diff", "--budget-profile", "trusted"])
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_refuses_a_schema_invalid_document() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-invalid");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(
        &old,
        "schema = { port = Int(min = 1, max = 10) }\nport = 999\n",
    )
    .expect("old");
    std::fs::write(
        &new,
        "schema = { port = Int(min = 1, max = 10) }\nport = 1000\n",
    )
    .expect("new");
    let out = active()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "a diff of invalid trees must refuse");
    assert!(String::from_utf8_lossy(&out.stderr).contains("T003"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_refuses_a_parse_error() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-parse");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "x = { a = 1 ]\n").expect("old");
    std::fs::write(&new, "x = { a = 1 }\n").expect("new");
    let out = active()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("E001"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_reports_nested_dependents() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-nested");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "t = { k = 1 }\nu = t.k * 0\n").expect("old");
    std::fs::write(&new, "t = { k = 2 }\nu = t.k * 0\n").expect("new");
    let out = active()
        .args(["diff", "--format", "json"])
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    let drove = document["diff"]["values"]
        .as_array()
        .expect("values")
        .iter()
        .any(|value| value["path"] == "t.k");
    assert!(drove, "{document}");
    let impact = document["diff"]["impact"]
        .as_array()
        .expect("impact")
        .iter()
        .find(|entry| entry["key"] == "t.k")
        .expect("nested impact entry");
    assert!(impact["paths"]
        .as_array()
        .expect("paths")
        .iter()
        .any(|path| path == "u"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_redacts_a_material_path_segment() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-material-key");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "k = secret(\"hunter2key\")\nhunter2key = 1\n").expect("old");
    std::fs::write(&new, "k = secret(\"hunter2key\")\nhunter2key = 2\n").expect("new");
    for format in ["text", "json"] {
        let out = active()
            .args(["diff", "--format", format])
            .arg(&old)
            .arg(&new)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("***SECRET***"), "{text}");
        assert!(
            !text.contains("hunter2key"),
            "a material key leaked: {text}"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_redacts_material_secret_on_only_one_side() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-asymmetry");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");

    let pairs = [
        (
            "token = env.LP52_TOKEN\n",
            "token = secret(env.LP52_TOKEN)\n",
        ),
        (
            "token = secret(env.LP52_TOKEN)\n",
            "token = env.LP52_TOKEN\n",
        ),
        (
            "p = env.LP52_TOKEN\nb = blob(\"text/plain\", p)\n",
            "p = secret(env.LP52_TOKEN)\nb = blob(\"text/plain\", p)\n",
        ),
    ];
    for (old_source, new_source) in pairs {
        std::fs::write(&old, old_source).expect("old");
        std::fs::write(&new, new_source).expect("new");
        for format in ["text", "json"] {
            let out = active()
                .env("LP52_TOKEN", "correct-horse-battery")
                .args(["diff", "--format", format])
                .arg(&old)
                .arg(&new)
                .output()
                .expect("run active");
            assert!(
                out.status.success(),
                "stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(text.contains("***SECRET***"), "{text}");
            assert!(
                !text.contains("correct-horse-battery"),
                "the one-sided secret leaked: {text}"
            );
            assert!(!text.contains("blake3:"), "a blob identity leaked: {text}");
        }
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn semantic_diff_notes_uncompared_profile_bodies() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("diff-lp52-profiles");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(
        &old,
        "active_profile = \"dev\"\nprofile \"dev\" { x = 1 }\nprofile \"prod\" { x = 2 }\n",
    )
    .expect("old");
    std::fs::write(
        &new,
        "active_profile = \"dev\"\nprofile \"dev\" { x = 1 }\nprofile \"prod\" { x = 3 }\n",
    )
    .expect("new");
    let out = active()
        .args(["diff", "--format", "json"])
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(document["diff"]["behaviour"], "identical");
    assert!(document["diff"]["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .any(|note| note == "profile bodies other than the selected profile are not compared"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn plan_and_apply_produce_a_verifiable_receipt() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    let receipt = dir.join("receipt.json");

    let out = cached(&dir)
        .args(["plan", "--format", "json", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let plan_value = document["plan"].clone();
    assert_eq!(plan_value["risk"], "behavior-change");
    assert_eq!(plan_value["behaviour"], "changed");
    assert_eq!(
        std::fs::read_to_string(&old).expect("old"),
        "port = 8080\n",
        "plan must not touch the baseline"
    );
    let approve = plan_value["plan_hash"].as_str().expect("hash").to_string();
    // The approval hash is the canonical document without plan_hash.
    let mut unsigned = plan_value.clone();
    unsigned
        .as_object_mut()
        .expect("object")
        .remove("plan_hash");
    let key_hex = std::fs::read_to_string(dir.join("cache-key")).expect("key");
    let key_hex = key_hex.trim();
    let mut key = [0u8; 32];
    for index in 0..32 {
        let high = u8::from_str_radix(&key_hex[index * 2..index * 2 + 1], 16).expect("hex");
        let low = u8::from_str_radix(&key_hex[index * 2 + 1..index * 2 + 2], 16).expect("hex");
        key[index] = (high << 4) | low;
    }
    let expected = active_core::cache::keyed_mac(
        &key,
        "active.plan.v1",
        active_core::envelope::canonical_json(&unsigned).as_bytes(),
    );
    assert_eq!(approve, expected);
    assert!(approve.starts_with("mac:"));

    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", &approve, "--operator", "alice", "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&old).expect("old"), "port = 9090\n");
    let applied: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&receipt).expect("receipt")).expect("json");
    assert_eq!(applied["apply"]["applied"], true);
    assert_eq!(applied["apply"]["plan_hash"], approve);
    assert_eq!(applied["apply"]["operator"], "alice");
    assert!(applied["apply"]["receipt_hash"]
        .as_str()
        .is_some_and(|hash| hash.starts_with("mac:")));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn apply_refuses_a_wrong_approval_or_drift() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-refuse");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = document["plan"]["plan_hash"]
        .as_str()
        .expect("hash")
        .to_string();

    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", "sha256:deadbeef"])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("approval hash"));

    // Drift: the baseline changed after approval.
    std::fs::write(&old, "port = 7070\n").expect("drift");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", &approve])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("changed since the plan"));
    assert_eq!(std::fs::read_to_string(&old).expect("old"), "port = 7070\n");

    // Candidate drift is refused too.
    std::fs::write(&old, "port = 8080\n").expect("restore");
    std::fs::write(&new, "port = 9091\n").expect("candidate drift");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", &approve])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[drift]"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn plan_classifies_breaking_schema_changes() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-risk");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(
        &old,
        "schema = { version = \"1.0.0\", port = Int, legacy = String }\nport = 8080\nlegacy = \"x\"\n",
    )
    .expect("old");
    std::fs::write(
        &new,
        "schema = { version = \"1.1.0\", port = Int }\nport = 8080\n",
    )
    .expect("new");
    let out = cached(&dir)
        .arg("plan")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("risk: breaking"), "{text}");
    assert!(text.contains("accept 1 breaking schema finding"), "{text}");
    assert!(text.contains("plan hash: mac:"), "{text}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn plan_hashes_are_stable_for_the_same_inputs() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-stable");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let mut hashes = Vec::new();
    for _ in 0..2 {
        let out = cached(&dir)
            .args(["plan", "--format", "json"])
            .arg(&old)
            .arg(&new)
            .output()
            .expect("run active");
        assert!(out.status.success());
        let document: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        hashes.push(
            document["plan"]["plan_hash"]
                .as_str()
                .expect("hash")
                .to_string(),
        );
    }
    assert_eq!(hashes[0], hashes[1]);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn plan_fail_on_breaking_exits_nonzero() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-fail");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(
        &old,
        "schema = { version = \"1.0.0\", port = Int, legacy = String }\nport = 8080\nlegacy = \"x\"\n",
    )
    .expect("old");
    std::fs::write(
        &new,
        "schema = { version = \"1.1.0\", port = Int }\nport = 8080\n",
    )
    .expect("new");
    let out = cached(&dir)
        .args(["plan", "--fail-on-breaking"])
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("risk: breaking"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn apply_refuses_a_plan_that_escapes_the_root() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-escape");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let mut document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    document["plan"]["old"]["path"] = serde_json::json!("../escape.active");
    let mac = plan_mac(&dir, &document["plan"]);
    document["plan"]["plan_hash"] = serde_json::json!(mac);
    std::fs::write(
        &plan,
        serde_json::to_string_pretty(&document).expect("json"),
    )
    .expect("write");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[root]"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn apply_refuses_an_edited_narrative() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-narrative");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let mut document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    document["plan"]["risk"] = serde_json::json!("review-required");
    let mac = plan_mac(&dir, &document["plan"]);
    document["plan"]["plan_hash"] = serde_json::json!(mac);
    std::fs::write(
        &plan,
        serde_json::to_string_pretty(&document).expect("json"),
    )
    .expect("write");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[drift]"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn apply_refuses_unknown_plan_keys_and_receipt_collisions() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-shape");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let original: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = original["plan"]["plan_hash"].as_str().expect("hash");

    let mut extra = original.clone();
    extra["plan"]["extra"] = serde_json::json!(1);
    std::fs::write(&plan, serde_json::to_string_pretty(&extra).expect("json")).expect("write");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[plan-shape]"));

    std::fs::write(
        &plan,
        serde_json::to_string_pretty(&original).expect("json"),
    )
    .expect("write");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--receipt"])
        .arg(&old)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[receipt]"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn apply_refuses_an_existing_receipt_without_force() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-receipt");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    let receipt = dir.join("receipt.json");
    let first = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(first.status.success());
    std::fs::write(&old, "port = 8080\n").expect("restore");
    let second = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("--force"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn plan_and_apply_refuse_to_overwrite_an_include_or_lockfile() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-aux");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let lib = dir.join("lib.active");
    std::fs::write(&lib, "x = 1\n").expect("lib");
    let old = dir.join("old.active");
    std::fs::write(&old, "include \"lib.active\"\n").expect("old");
    let new = dir.join("new.active");
    std::fs::write(&new, "x = 1\n").expect("new");

    let out = cached(&dir)
        .args(["plan", "--output"])
        .arg(&lib)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("must not overwrite"));

    // The lockfile sibling is protected too.
    let lock = dir.join("active-lock.toml");
    std::fs::write(&lock, "# lock\n").expect("lock");
    let out = cached(&dir)
        .args(["plan", "--output"])
        .arg(&lock)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(!out.status.success());

    // apply's receipt may not replace the include, even with --force.
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--force", "--receipt"])
        .arg(&lib)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[receipt]"));
    assert_eq!(std::fs::read_to_string(&lib).expect("lib"), "x = 1\n");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn apply_reports_a_corrupt_baseline_as_baseline() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-baseline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    std::fs::write(&old, "port = \n").expect("corrupt");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[baseline]"));
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn apply_preserves_the_baseline_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-mode");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o600)).expect("mode");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve])
        .output()
        .expect("run active");
    assert!(out.status.success());
    let mode = std::fs::metadata(&old)
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn plan_refuses_a_cross_directory_replacement() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-crossdir");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let first = dir.join("a");
    let second = dir.join("b");
    std::fs::create_dir_all(&first).expect("a");
    std::fs::create_dir_all(&second).expect("b");
    let old = first.join("cfg.active");
    let new = second.join("cfg.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let out = cached(&dir)
        .arg("plan")
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("same directory"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn apply_reports_a_schema_invalid_baseline_as_baseline() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-baseline-eval");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "schema = { port = Int(max = 10) }\nport = 1\n").expect("old");
    std::fs::write(&new, "schema = { port = Int(max = 10) }\nport = 2\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    // Parse-valid, schema-invalid drift.
    std::fs::write(&old, "schema = { port = Int(max = 10) }\nport = 999\n").expect("drift");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[baseline]"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn apply_force_replaces_only_an_apply_receipt() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("plan-lp16-force");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("run active")
        .status
        .success());
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    let receipt = dir.join("receipt.json");
    std::fs::write(&receipt, "x".repeat(2 * 1024 * 1024)).expect("big receipt");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--force", "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[receipt]"));

    // A real receipt may be replaced with --force.
    std::fs::remove_file(&receipt).expect("remove");
    assert!(cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active")
        .status
        .success());
    std::fs::write(&old, "port = 8080\n").expect("restore");
    let out = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--force", "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn schema_checks_gate_eval_and_survive_formatting() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("checks-lp19");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let doc = dir.join("doc.active");
    std::fs::write(
        &doc,
        "schema {\n  check {\n    same = a.port == b.port\n  }\n}\na = { port = 1 }\nb = { port = 2 }\n",
    )
    .expect("write");
    let out = active()
        .args(["eval"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("T009"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("same"));

    let out = active()
        .args(["check"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("T009"));

    // Formatting preserves the authored dotted reference and the gate.
    for style in ["indent", "brace"] {
        let out = active()
            .args(["fmt", "--style", style, "--write"])
            .arg(&doc)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = std::fs::read_to_string(&doc).expect("read");
        assert!(text.contains("a.port == b.port"), "{text}");
        let out = active()
            .args(["eval"])
            .arg(&doc)
            .output()
            .expect("run active");
        assert!(!out.status.success(), "the gate vanished: {text}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("T009"));
    }

    // A balanced pair passes.
    std::fs::write(
        &doc,
        "schema {\n  check {\n    same = a.port == b.port\n  }\n}\na = { port = 1 }\nb = { port = 1 }\n",
    )
    .expect("write");
    let out = active()
        .args(["eval"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // An included file may not contribute a check.
    let lib = dir.join("lib.active");
    std::fs::write(&lib, "schema { check { bad = false } }\nx = 1\n").expect("lib");
    let main = dir.join("main.active");
    std::fs::write(&main, "include \"lib.active\"\n").expect("main");
    let out = active()
        .args(["check"])
        .arg(&main)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("E020"));
    std::fs::remove_dir_all(&dir).ok();
}

// ----------------------------------------------------------------------
// L-P62: propose / gate loop
// ----------------------------------------------------------------------

fn lp62_fixture(name: &str, contents: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("active-cli-lp62");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write fixture");
    path
}

const LP62_GOOD: &str = "schema:\n  port = Int\n  host = String\n\nport = 8080\n\nhost = \"x\"\n";

#[test]
fn gate_accepts_a_canonical_candidate_and_writes_a_receipt() {
    let file = lp62_fixture("good.active", LP62_GOOD);
    let receipt = std::env::temp_dir().join("active-cli-lp62/good.receipt.json");
    let _ = std::fs::remove_file(&receipt);
    let out = active()
        .args(["gate"])
        .arg(&file)
        .args(["--format", "json", "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verdict json");
    assert_eq!(report["verdict"], "accept", "{report}");
    let result = report["result"].as_str().expect("result hash");
    assert!(result.starts_with("sha256:"), "{report}");
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&receipt).expect("receipt")).expect("json");
    assert_eq!(envelope["version"], "2.0.0", "{envelope}");
    assert_eq!(envelope["receipt"]["outcome"], "clean", "{envelope}");
    assert_eq!(envelope["receipt"]["result"], result, "{envelope}");
    assert_eq!(envelope["payload"]["port"], 8080, "{envelope}");
}

#[test]
fn gate_refuses_to_clobber_a_receipt_without_force() {
    let file = lp62_fixture("clobber.active", LP62_GOOD);
    let receipt = std::env::temp_dir().join("active-cli-lp62/clobber.receipt.json");
    std::fs::write(&receipt, "keep me").expect("seed receipt");
    let refused = active()
        .args(["gate"])
        .arg(&file)
        .args(["--format", "json", "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(
        !refused.status.success(),
        "an existing receipt must not be replaced"
    );
    assert_eq!(
        std::fs::read_to_string(&receipt).expect("receipt"),
        "keep me"
    );
    let forced = active()
        .args(["gate"])
        .arg(&file)
        .args(["--format", "json", "--force", "--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(
        forced.status.success(),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    let text = std::fs::read_to_string(&receipt).expect("receipt");
    assert!(text.contains("\"version\": \"2.0.0\""), "{text}");
}

#[test]
fn gate_rejects_a_schema_failure_with_codes() {
    let file = lp62_fixture("bad.active", "schema:\n  port = Int\n\nport = \"nope\"\n");
    let out = active()
        .args(["gate"])
        .arg(&file)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(!out.status.success(), "a schema failure must reject");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verdict json");
    assert_eq!(report["verdict"], "reject", "{report}");
    let codes: Vec<String> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .flat_map(|f| f["codes"].as_array().cloned().unwrap_or_default())
        .filter_map(|c| c.as_str().map(str::to_string))
        .collect();
    assert!(codes.iter().any(|c| c.starts_with("T00")), "{report}");
    assert_eq!(report["result"], serde_json::Value::Null, "{report}");
}

#[test]
fn gate_rejects_a_non_canonical_document() {
    let file = lp62_fixture("ugly.active", "port=8080\n");
    let out = active()
        .args(["gate"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("gate: reject"), "{stdout}");
    assert!(stdout.contains("not canonical"), "{stdout}");
}

#[test]
fn gate_refuses_a_document_that_needs_healing() {
    let file = lp62_fixture("heal.active", "port = \"abc\n");
    let out = active()
        .args(["gate"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("needs repair"), "{stdout}");
}

#[test]
fn gate_and_eval_agree_on_the_blocking_codes() {
    // The differential guard: `gate`'s evaluation findings must name the
    // same codes `eval` refuses on. Format/lint are gate-only by design.
    let file = lp62_fixture("agree.active", "schema:\n  port = Int\n\nport = \"nope\"\n");
    let eval = active()
        .args(["eval"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!eval.status.success());
    let eval_stderr = String::from_utf8_lossy(&eval.stderr);
    let gate = active()
        .args(["gate"])
        .arg(&file)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    let report: serde_json::Value = serde_json::from_slice(&gate.stdout).expect("json");
    let gate_codes: Vec<String> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|f| f["check"] == "schema")
        .flat_map(|f| f["codes"].as_array().cloned().unwrap_or_default())
        .filter_map(|c| c.as_str().map(str::to_string))
        .collect();
    assert!(!gate_codes.is_empty(), "{report}");
    for code in &gate_codes {
        assert!(
            eval_stderr.contains(code.as_str()),
            "eval did not name {code}: {eval_stderr}"
        );
    }
}

#[test]
fn propose_accepts_a_valid_candidate_and_writes_only_then() {
    let file = lp62_fixture("p_good.active", LP62_GOOD);
    let output = std::env::temp_dir().join("active-cli-lp62/p_accepted.active");
    let _ = std::fs::remove_file(&output);
    let out = active()
        .args(["propose", "--request", "a server"])
        .arg("--candidate")
        .arg(&file)
        .arg("--output")
        .arg(&output)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(output.is_file(), "an accepted candidate is written");
}

#[test]
fn propose_repairs_a_rejected_candidate() {
    let file = lp62_fixture(
        "p_broken.active",
        "schema = { closed = false, port = Int(default = 8080) }\n",
    );
    let out = active()
        .args(["propose", "--request", "server"])
        .arg("--candidate")
        .arg(&file)
        .args(["--rounds", "2", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["verdict"], "accept", "{report}");
    let rounds = report["rounds"].as_array().expect("rounds");
    assert_eq!(rounds.len(), 2, "{report}");
    assert_eq!(rounds[1]["verdict"], "accept", "{report}");
}

#[test]
fn propose_never_writes_a_rejected_candidate() {
    let file = lp62_fixture("p_never.active", "port=8080\n");
    let output = std::env::temp_dir().join("active-cli-lp62/p_never_out.active");
    let _ = std::fs::remove_file(&output);
    let out = active()
        .args(["propose", "--request", "x"])
        .arg("--candidate")
        .arg(&file)
        .args(["--rounds", "1", "--output"])
        .arg(&output)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(!output.exists(), "a rejected candidate must not be written");
}

#[test]
fn propose_exhaustion_names_the_remaining_check() {
    // T003 (email format) has no safe repair: the loop must stop at the
    // bound and say why, never accept.
    let file = lp62_fixture(
        "p_exhaust.active",
        "schema:\n  contact = String(format = \"email\")\n\ncontact = \"not-an-email\"\n",
    );
    let out = active()
        .args(["propose", "--request", "contact"])
        .arg("--candidate")
        .arg(&file)
        .args(["--rounds", "2", "--format", "json"])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["verdict"], "reject", "{report}");
    assert_eq!(report["terminal"]["code"], "H008", "{report}");
    assert!(
        report["terminal"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("T003"),
        "{report}"
    );
}

#[test]
fn propose_uses_the_generator_command() {
    let file = lp62_fixture("p_gen_source.active", LP62_GOOD);
    let command = if cfg!(windows) {
        format!("type \"{}\"", file.display())
    } else {
        format!("cat \"{}\"", file.display())
    };
    let out = active()
        .args(["propose", "--request", "generate"])
        .args(["--generator", &command, "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["verdict"], "accept", "{report}");
}

#[test]
fn propose_resolves_includes_from_the_candidate_directory() {
    // H1: the verifier copy lives in the candidate's directory, so
    // includes (and lint discovery) see the candidate's project policy.
    let dir = std::env::temp_dir()
        .join("active-cli-lp62")
        .join("include-project");
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("inc.active"), "port = 8080\n").expect("include");
    let main = dir.join("main.active");
    std::fs::write(&main, "include \"inc.active\"\n\nhost = \"x\"\n").expect("main");
    let out = active()
        .args(["propose", "--request", "x"])
        .arg("--candidate")
        .arg(&main)
        .args(["--rounds", "1", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["verdict"], "accept", "{report}");
}

#[test]
fn gate_honors_the_include_trust_policy() {
    // H2: with a trust file, a tampered include must reject, matching
    // what `eval --trust-keys` refuses.
    let dir = std::env::temp_dir()
        .join("active-cli-lp62")
        .join("trust-project");
    std::fs::create_dir_all(&dir).expect("dir");
    let key = dir.join("key");
    assert!(active()
        .args(["keygen", "--out"])
        .arg(&key)
        .output()
        .expect("keygen")
        .status
        .success());
    let public = std::fs::read_to_string(dir.join("key.public")).expect("public");
    let trust = dir.join("trust.toml");
    std::fs::write(
        &trust,
        format!("[[keys]]\nid = \"k\"\npublic = \"{}\"\n", public.trim()),
    )
    .expect("trust");
    let lib = dir.join("lib.active");
    std::fs::write(&lib, "host = \"db\"\n").expect("lib");
    let main = dir.join("main.active");
    std::fs::write(&main, "include \"lib.active\"\n\nport = 8080\n").expect("main");
    for (path, spelled) in [(&lib, Some("lib.active")), (&main, None)] {
        let mut sign = active();
        sign.args(["sign", "--key"])
            .arg(dir.join("key.secret"))
            .args(["--kid", "k", "--force"]);
        if let Some(spelled) = spelled {
            sign.args(["--as", spelled]);
        }
        let signed = sign.arg(path).output().expect("sign");
        assert!(
            signed.status.success(),
            "{}",
            String::from_utf8_lossy(&signed.stderr)
        );
    }
    // Signed content verifies.
    let clean = active()
        .args(["gate"])
        .arg(&main)
        .args(["--trust-keys"])
        .arg(&trust)
        .output()
        .expect("gate");
    assert!(
        clean.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    // Tampering with the include breaks the signature: the trust policy
    // must reject, even though the document still evaluates.
    std::fs::write(&lib, "host = \"evil\"\n").expect("tamper");
    let tampered = active()
        .args(["gate"])
        .arg(&main)
        .args(["--trust-keys"])
        .arg(&trust)
        .args(["--format", "json"])
        .output()
        .expect("gate");
    assert!(!tampered.status.success(), "tampered include must reject");
    let report: serde_json::Value = serde_json::from_slice(&tampered.stdout).expect("json");
    assert_eq!(report["verdict"], "reject", "{report}");
    let codes: Vec<String> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .flat_map(|f| f["codes"].as_array().cloned().unwrap_or_default())
        .filter_map(|c| c.as_str().map(str::to_string))
        .collect();
    assert!(
        codes
            .iter()
            .any(|c| c == "E032" || c == "E041" || c == "E039"),
        "{report}"
    );
    // Without the trust policy the same document still evaluates.
    let untrusted = active().args(["gate"]).arg(&main).output().expect("gate");
    assert!(
        untrusted.status.success(),
        "content is valid without a trust policy"
    );
}

#[test]
fn propose_rejects_an_out_of_range_round_budget() {
    let file = lp62_fixture("rounds.active", LP62_GOOD);
    for rounds in ["0", "6"] {
        let out = active()
            .args(["propose", "--request", "x"])
            .arg("--candidate")
            .arg(&file)
            .args(["--rounds", rounds])
            .output()
            .expect("run active");
        assert!(
            !out.status.success(),
            "--rounds {rounds} must be a usage error"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("between 1 and 5"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn propose_rejects_an_oversized_candidate_before_reading_it() {
    let path = std::env::temp_dir().join("active-cli-lp62/oversized.active");
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(&path, vec![b' '; (8usize << 20) + 1]).expect("write");
    let out = active()
        .args(["propose", "--request", "x"])
        .arg("--candidate")
        .arg(&path)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("exceeds"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn gate_honors_lockfile_pins_like_eval() {
    // H3: with a lockfile, content that no longer matches its pin must
    // reject, matching `eval --lockfile` (signed or not).
    let dir = std::env::temp_dir()
        .join("active-cli-lp62")
        .join("lock-project");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let lib = dir.join("lib.active");
    std::fs::write(&lib, "lib_value = 7\n").expect("lib");
    let main = dir.join("main.active");
    std::fs::write(&main, "include \"lib.active\"\n\nport = 8080\n").expect("main");
    let lock = dir.join("active-lock.toml");
    let locked = active()
        .args(["lock"])
        .arg(&main)
        .args(["--output"])
        .arg(&lock)
        .output()
        .expect("lock");
    assert!(
        locked.status.success(),
        "{}",
        String::from_utf8_lossy(&locked.stderr)
    );
    // Baseline: the pinned tree verifies.
    let clean = active()
        .args(["gate"])
        .arg(&main)
        .args(["--lockfile"])
        .arg(&lock)
        .output()
        .expect("gate");
    assert!(
        clean.status.success(),
        "{}",
        String::from_utf8_lossy(&clean.stderr)
    );
    // Change the include: the pin no longer matches.
    std::fs::write(&lib, "lib_value = 8\n").expect("change");
    let gated = active()
        .args(["gate"])
        .arg(&main)
        .args(["--lockfile"])
        .arg(&lock)
        .args(["--format", "json"])
        .output()
        .expect("gate");
    assert!(!gated.status.success(), "a drifted include must reject");
    let eval = active()
        .args(["eval", "--lockfile"])
        .arg(&lock)
        .arg(&main)
        .output()
        .expect("eval");
    assert!(!eval.status.success(), "eval must reject the same drift");
    let report: serde_json::Value = serde_json::from_slice(&gated.stdout).expect("json");
    assert_eq!(report["verdict"], "reject", "{report}");
    let codes: Vec<String> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .flat_map(|f| f["codes"].as_array().cloned().unwrap_or_default())
        .filter_map(|c| c.as_str().map(str::to_string))
        .collect();
    assert!(codes.iter().any(|c| c == "E041"), "{report}");
    // Without the lock the same document evaluates.
    assert!(active()
        .args(["gate"])
        .arg(&main)
        .output()
        .expect("gate")
        .status
        .success());
}

#[test]
fn test_walks_skip_hidden_files() {
    // L-P62 L1: the propose temp candidate is a hidden file; a concurrent
    // `active test` walk must not pick it up (and must not fail on it).
    let dir = std::env::temp_dir()
        .join("active-cli-lp62")
        .join("hidden-walk");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("clean.active"), "port = 8080\n").expect("clean");
    std::fs::write(
        dir.join(".active-propose-1-1-0.active"),
        "not valid = = =\n",
    )
    .expect("hidden");
    let out = active()
        .args(["test"])
        .arg(&dir)
        .output()
        .expect("run active");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(!stdout.contains("hidden"), "{stdout}");
}

#[test]
fn propose_anchors_a_pasted_candidate_to_the_current_directory() {
    // M1: `--candidate -` has no file path; includes and lint discovery
    // anchor to the invocation directory (the spec's rule), not the
    // system temp directory.
    use std::io::Write;
    use std::process::Stdio;
    let dir = std::env::temp_dir()
        .join("active-cli-lp62")
        .join("stdin-project");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("inc.active"), "port = 8080\n").expect("include");
    let mut child = active()
        .current_dir(&dir)
        .args([
            "propose",
            "--request",
            "x",
            "--candidate",
            "-",
            "--format",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"include \"inc.active\"\n\nhost = \"x\"\n")
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["verdict"], "accept", "{report}");
}

// ----------------------------------------------------------------------
// L-T05: stdio document transport (`active serve`)
// ----------------------------------------------------------------------

fn serve_spawn(extra: &[&str]) -> std::process::Child {
    let mut command = active();
    command.arg("serve");
    for arg in extra {
        command.arg(arg);
    }
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn serve")
}

fn write_serve_frame(child: &mut std::process::Child, bytes: &[u8]) {
    use std::io::Write;
    let stdin = child.stdin.as_mut().expect("stdin");
    stdin
        .write_all(&(bytes.len() as u32).to_le_bytes())
        .expect("header");
    stdin.write_all(bytes).expect("payload");
    stdin.flush().expect("flush");
}

fn read_serve_frame(child: &mut std::process::Child) -> Option<serde_json::Value> {
    read_serve_frame_sized(child).map(|(_, value)| value)
}

fn read_serve_frame_sized(child: &mut std::process::Child) -> Option<(usize, serde_json::Value)> {
    use std::io::Read;
    let stdout = child.stdout.as_mut().expect("stdout");
    let mut header = [0u8; 4];
    stdout.read_exact(&mut header).ok()?;
    let len = u32::from_le_bytes(header) as usize;
    let mut payload = vec![0u8; len];
    stdout.read_exact(&mut payload).ok()?;
    let value = serde_json::from_slice(&payload).ok()?;
    Some((len, value))
}

#[test]
fn serve_round_trips_a_document_and_matches_eval() {
    // The envelope surface is Data-mode (`--envelope` refuses a Config
    // document); serve binds the same hash through the same builder.
    let source = "active_mode = \"data\"\nport = 8080\n";
    let file = lp62_fixture("serve_doc.active", source);
    let envelope_path = std::env::temp_dir().join("active-cli-lp62/serve_doc.envelope.json");
    let _ = std::fs::remove_file(&envelope_path);
    let eval = active()
        .args(["eval", "--envelope"])
        .arg(&envelope_path)
        .arg(&file)
        .output()
        .expect("eval");
    assert!(
        eval.status.success(),
        "{}",
        String::from_utf8_lossy(&eval.stderr)
    );
    let eval_envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("envelope"))
            .expect("json");
    let eval_result = eval_envelope["result"]
        .as_str()
        .expect("result")
        .to_string();

    let mut child = serve_spawn(&[]);
    let request = serde_json::json!({ "id": 1, "source": source, "name": "svc" });
    write_serve_frame(&mut child, request.to_string().as_bytes());
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let status = child.wait().expect("wait");
    assert!(status.success(), "serve must exit cleanly on EOF");
    assert_eq!(response["id"], 1, "{response}");
    let envelope = &response["envelope"];
    assert_eq!(envelope["version"], "2.0.0", "{response}");
    assert_eq!(envelope["payload"]["port"], 8080, "{response}");
    assert_eq!(envelope["receipt"]["outcome"], "clean", "{response}");
    assert_eq!(
        envelope["result"], eval_result,
        "serve and eval must agree: {response}"
    );
}

#[test]
fn serve_receipt_audits_closed_tables() {
    // L-P11: the receipt records every closed table with the keys present
    // at it; key names only, root named ".".
    let mut child = serve_spawn(&[]);
    let request = serde_json::json!({
        "id": 9,
        "source": "schema = { closed = true, server = Table { closed = true, host = String } }\n\
                   server = { host = \"x\" }\n",
    });
    write_serve_frame(&mut child, request.to_string().as_bytes());
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    let receipt = &response["envelope"]["receipt"];
    assert_eq!(receipt["outcome"], "clean", "{response}");
    assert_eq!(
        receipt["closed_tables"],
        serde_json::json!([
            { "path": ".", "keys": ["server"] },
            { "path": "server", "keys": ["host"] },
        ]),
        "{response}"
    );
}

#[test]
fn eval_envelope_audits_closed_tables() {
    // The second receipt builder (`eval --envelope`) carries the same
    // audit, computed over the full document even when a cone is demanded.
    let source = "active_mode = \"data\"\n\
                  schema = { server = Table { closed = true, host = String } }\n\
                  server = { host = \"x\" }\n";
    let file = lp62_fixture("envelope_closed.active", source);
    let envelope_path = std::env::temp_dir().join("active-cli-lp62/envelope_closed.json");
    let _ = std::fs::remove_file(&envelope_path);
    let out = active()
        .args(["eval", "--envelope"])
        .arg(&envelope_path)
        .arg(&file)
        .output()
        .expect("eval");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("envelope"))
            .expect("json");
    assert_eq!(
        envelope["receipt"]["closed_tables"],
        serde_json::json!([{ "path": "server", "keys": ["host"] }]),
        "{envelope}"
    );
}

#[test]
fn eval_cone_still_audits_every_closed_table_in_a_document_receipt() {
    // L-P40 review H4: a document-level receipt is a whole-document
    // promise, so `--envelope` and `--cache` force `Demand::All`. A
    // `--path` cone must not write a receipt whose `closed_tables` omits a
    // table outside the cone: pre-fix, the run walked the cone and the
    // receipt's audit (and `content_hash`) covered only `a`.
    let source = "active_mode = \"data\"\n\
                  schema = { a = Table { closed = true, k = String }, \
                             b = Table { closed = true, j = String } }\n\
                  a = { k = \"1\" }\n\
                  b = { j = \"2\" }\n";
    let file = lp62_fixture("cone_closed.active", source);
    let expected = serde_json::json!([
        { "path": "a", "keys": ["k"] },
        { "path": "b", "keys": ["j"] },
    ]);

    // Envelope receipt.
    let envelope_path = std::env::temp_dir().join("active-cli-lp62/cone_closed.json");
    let _ = std::fs::remove_file(&envelope_path);
    let out = active()
        .args(["eval", "--path", "a", "--envelope"])
        .arg(&envelope_path)
        .arg(&file)
        .output()
        .expect("eval");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("envelope"))
            .expect("json");
    assert_eq!(
        envelope["receipt"]["closed_tables"], expected,
        "the cone envelope dropped an out-of-cone closed table: {envelope}"
    );

    // Cache receipt: the stored entry carries the same whole-document audit.
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("cache-lp40-cone");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let cache = dir.join("cache");
    let out = active()
        .args(["eval", "--path", "a", "--cache"])
        .arg(&cache)
        .arg(&file)
        .output()
        .expect("eval");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let entries: Vec<_> = std::fs::read_dir(&cache)
        .expect("cache dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .collect();
    assert_eq!(entries.len(), 1, "one entry per input set");
    let entry: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(entries[0].path()).expect("read"))
            .expect("json");
    assert_eq!(
        entry["receipt"]["closed_tables"], expected,
        "the cone cache entry dropped an out-of-cone closed table: {entry}"
    );
}

#[test]
fn serve_rejects_a_schema_failure_with_codes() {
    let mut child = serve_spawn(&[]);
    let request = serde_json::json!({
        "id": 7,
        "source": "schema:\n  port = Int\n\nport = \"nope\"\n",
    });
    write_serve_frame(&mut child, request.to_string().as_bytes());
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    assert_eq!(response["id"], 7, "{response}");
    let envelope = &response["envelope"];
    assert_eq!(envelope["receipt"]["outcome"], "failed", "{response}");
    assert_eq!(
        envelope["receipt"]["failure_class"], "validation",
        "{response}"
    );
    assert_eq!(envelope["receipt"]["diagnostics"][0], "T002", "{response}");
    assert!(envelope["payload"].is_null(), "{response}");
    assert!(
        envelope["receipt"].get("closed_tables").is_none(),
        "a failed attempt has no promise to audit: {response}"
    );
}

#[test]
fn serve_refuses_an_oversize_frame_before_allocation() {
    use std::io::Write;
    // The cap is 256 bytes; the header claims 257 and no payload follows.
    // A server that trusts the prefix would block or allocate; the shipped
    // one answers a clean diagnostic from the header alone, and the error
    // frame itself fits the cap.
    let mut child = serve_spawn(&["--max-frame", "256"]);
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&257u32.to_le_bytes())
        .expect("header");
    child.stdin.as_mut().expect("stdin").flush().expect("flush");
    // Close the stream: the server must answer from the header alone. A
    // server that trusted the prefix would wait for 257 bytes that never
    // arrive and exit without a frame.
    child.stdin.take();
    let (length, response) = read_serve_frame_sized(&mut child).expect("error frame");
    let status = child.wait().expect("wait");
    assert!(status.success(), "a refused frame is a clean stop");
    assert!(length <= 256, "error frame exceeds the cap: {length} bytes");
    assert_eq!(response["error"]["code"], "E029", "{response}");
    assert!(
        response["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("256"),
        "{response}"
    );
}

#[test]
fn serve_treats_a_torn_header_as_an_error() {
    use std::io::Write;
    let mut child = serve_spawn(&[]);
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&[0u8, 0u8])
        .expect("partial header");
    child.stdin.take();
    let status = child.wait().expect("wait");
    assert!(!status.success(), "a torn header is not a clean shutdown");
}

#[test]
fn serve_answers_malformed_json_and_continues() {
    let mut child = serve_spawn(&[]);
    write_serve_frame(&mut child, b"{not json");
    let first = read_serve_frame(&mut child).expect("error frame");
    assert_eq!(first["error"]["code"], "E017", "{first}");
    assert!(first["id"].is_null(), "{first}");
    // The stream is still in sync: a valid request is answered.
    write_serve_frame(&mut child, br#"{"id":2,"source":"port = 1\n"}"#);
    let second = read_serve_frame(&mut child).expect("response");
    assert_eq!(second["id"], 2, "{second}");
    assert_eq!(
        second["envelope"]["receipt"]["outcome"], "clean",
        "{second}"
    );
    child.stdin.take();
    let _ = child.wait();
}

#[test]
fn serve_is_hermetic_and_uses_only_the_request_env() {
    let mut child = serve_spawn(&[]);
    // Includes are refused (never read from the filesystem).
    write_serve_frame(&mut child, br#"{"id":1,"source":"include \"x.active\"\n"}"#);
    let include = read_serve_frame(&mut child).expect("response");
    assert_eq!(
        include["envelope"]["receipt"]["outcome"], "failed",
        "{include}"
    );
    assert_eq!(
        include["envelope"]["receipt"]["failure_class"], "parse",
        "{include}"
    );
    assert!(
        include["envelope"]["receipt"]["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .any(|code| code == "E015"),
        "{include}"
    );
    // The request supplies the only environment the document can see.
    write_serve_frame(
        &mut child,
        br#"{"id":2,"source":"v = env.SERVE_PROBE\n","env":{"SERVE_PROBE":"from-request"}}"#,
    );
    let env = read_serve_frame(&mut child).expect("response");
    assert_eq!(env["envelope"]["payload"]["v"], "from-request", "{env}");
    child.stdin.take();
    let _ = child.wait();
}

#[test]
fn serve_refuses_a_document_over_the_parse_budget_before_parsing() {
    let mut child = serve_spawn(&[]);
    let big = " ".repeat((4 << 20) + 1);
    let request = serde_json::json!({ "id": 9, "source": big });
    write_serve_frame(&mut child, request.to_string().as_bytes());
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    let envelope = &response["envelope"];
    assert_eq!(envelope["receipt"]["outcome"], "failed", "{response}");
    assert_eq!(envelope["receipt"]["failure_class"], "parse", "{response}");
    assert_eq!(envelope["receipt"]["diagnostics"][0], "E029", "{response}");
    assert!(
        envelope["receipt"]["budget"].is_object(),
        "a pre-parse refusal still records the budget: {response}"
    );
}

#[test]
fn serve_redacts_runtime_secrets_like_eval() {
    // A secret copied through a let binding only appears in the runtime
    // seeds; redaction without them would leak it over the wire.
    let mut child = serve_spawn(&[]);
    let request = serde_json::json!({
        "id": 1,
        "source": "let token = secret.env(\"SERVE_TOKEN\")\ncopy = token\n",
        "env": { "SERVE_TOKEN": "hunter2-serve" },
    });
    write_serve_frame(&mut child, request.to_string().as_bytes());
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    let text = response.to_string();
    assert!(
        !text.contains("hunter2-serve"),
        "runtime secret leaked: {text}"
    );
    assert_eq!(
        response["envelope"]["receipt"]["outcome"], "clean",
        "{text}"
    );
    assert_eq!(
        response["envelope"]["payload"]["copy"], "***SECRET***",
        "{text}"
    );
}

#[test]
fn serve_refuses_a_material_profile_selector() {
    let mut child = serve_spawn(&[]);
    let request = serde_json::json!({
        "id": 1,
        "source": "profile \"prod\" { port = 2 }\nactive_profile = env.SERVE_PROFILE\nport = 1\n",
        "env": { "SERVE_PROFILE": "prod-secret" },
    });
    write_serve_frame(&mut child, request.to_string().as_bytes());
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    let text = response.to_string();
    assert!(!text.contains("prod-secret"), "selector leaked: {text}");
    assert_eq!(
        response["envelope"]["receipt"]["outcome"], "failed",
        "{text}"
    );
    assert!(
        response["envelope"]["receipt"].get("profile").is_none(),
        "a material selector must not be bound: {text}"
    );
    assert!(response["envelope"]["payload"].is_null(), "{text}");
}

#[test]
fn serve_drops_a_dangling_in_document_profile() {
    // The document's own `active_profile = "ghost"` names a profile that
    // does not exist: eval fails W002 and binds no selector; serve must
    // match.
    let mut child = serve_spawn(&[]);
    write_serve_frame(
        &mut child,
        br#"{"id":1,"source":"active_profile = \"ghost\"\nport = 1\n"}"#,
    );
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    assert_eq!(
        response["envelope"]["receipt"]["outcome"], "failed",
        "{response}"
    );
    assert!(
        response["envelope"]["receipt"].get("profile").is_none(),
        "a dangling in-document selector must not be bound: {response}"
    );
}

#[test]
fn serve_drops_a_dangling_profile_selector() {
    let mut child = serve_spawn(&["--profile", "ghost"]);
    write_serve_frame(&mut child, br#"{"id":1,"source":"port = 1\n"}"#);
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    // An unknown profile is an evaluation failure (W002), exactly as in
    // eval; the dangling name is not bound into the receipt.
    assert_eq!(
        response["envelope"]["receipt"]["outcome"], "failed",
        "{response}"
    );
    assert!(
        response["envelope"]["receipt"].get("profile").is_none(),
        "a dangling selector must not be bound: {response}"
    );
}

#[test]
fn serve_reports_budget_trips_with_their_code() {
    let mut child = serve_spawn(&["--max-nodes", "5"]);
    write_serve_frame(
        &mut child,
        br#"{"id":1,"source":"a = 1\nb = 2\nc = 3\nd = 4\ne = 5\nf = 6\ng = 7\nh = 8\n"}"#,
    );
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    let envelope = &response["envelope"];
    assert_eq!(envelope["receipt"]["outcome"], "failed", "{response}");
    assert_eq!(envelope["receipt"]["failure_class"], "budget", "{response}");
    let codes: Vec<String> = envelope["receipt"]["diagnostics"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|code| code.as_str().map(str::to_string))
        .collect();
    assert!(codes.iter().any(|code| code.starts_with('X')), "{response}");
}

#[test]
fn serve_rejects_malformed_request_fields_with_e017() {
    let mut child = serve_spawn(&[]);
    for (index, request) in [
        serde_json::json!({"id": [1], "source": "port = 1\n"}),
        serde_json::json!({"source": "port = 1\n", "name": 7}),
        serde_json::json!({"source": "port = 1\n", "env": "not-an-object"}),
        serde_json::json!({"source": "port = 1\n", "env": {"A": 1}}),
        serde_json::json!({"id": 1}),
    ]
    .into_iter()
    .enumerate()
    {
        write_serve_frame(&mut child, request.to_string().as_bytes());
        let response = read_serve_frame(&mut child).expect("error frame");
        assert_eq!(
            response["error"]["code"], "E017",
            "case {index}: {response}"
        );
    }
    // The stream stayed in sync: a valid request is still answered.
    write_serve_frame(&mut child, br#"{"id": 9, "source": "port = 1\n"}"#);
    let response = read_serve_frame(&mut child).expect("response");
    assert_eq!(response["id"], 9, "{response}");
    child.stdin.take();
    let _ = child.wait();
}

#[test]
fn serve_rejects_an_out_of_range_frame_cap() {
    let out = active()
        .args(["serve", "--max-frame", "10"])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("between 256"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn serve_error_frames_fit_the_cap_even_with_a_large_id() {
    // A 200-byte echoed id would make the refusal itself unframable; the
    // server drops the id before giving up.
    let mut child = serve_spawn(&["--max-frame", "256"]);
    let request = serde_json::json!({
        "id": "A".repeat(200),
        "source": "port = 1\n",
    });
    write_serve_frame(&mut child, request.to_string().as_bytes());
    let (length, response) = read_serve_frame_sized(&mut child).expect("frame");
    child.stdin.take();
    let _ = child.wait();
    assert!(length <= 256, "error frame is {length} bytes");
    // Either the normal response was refused for size (E029) or a large id
    // was echoed with a small envelope; both fit and decode.
    assert!(
        response.get("error").is_some() || response.get("envelope").is_some(),
        "{response}"
    );
}

#[test]
fn serve_torn_payload_is_an_error_with_no_frame() {
    use std::io::Write;
    let mut child = serve_spawn(&[]);
    let stdin = child.stdin.as_mut().expect("stdin");
    stdin.write_all(&10u32.to_le_bytes()).expect("header");
    stdin.write_all(b"abc").expect("partial payload");
    child.stdin.take();
    let out = child.wait_with_output().expect("wait");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "no frame may be written");
}

#[test]
fn serve_torn_header_writes_no_frame() {
    use std::io::Write;
    let mut child = serve_spawn(&[]);
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&[1u8, 2u8])
        .expect("partial header");
    child.stdin.take();
    let out = child.wait_with_output().expect("wait");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "no frame may be written");
}

#[test]
fn serve_honors_the_process_parse_limits() {
    // The operator's `--max-input-bytes` is a process-wide parse limit;
    // serve must apply it before tokenizing.
    let mut child = active()
        .args(["--max-input-bytes", "16", "serve"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn serve");
    write_serve_frame(
        &mut child,
        br#"{"id":1,"source":"port = 8080\nhost = \"example\"\n"}"#,
    );
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    assert_eq!(
        response["envelope"]["receipt"]["outcome"], "failed",
        "{response}"
    );
    assert_eq!(
        response["envelope"]["receipt"]["failure_class"], "parse",
        "{response}"
    );
    assert_eq!(
        response["envelope"]["receipt"]["diagnostics"][0], "E029",
        "{response}"
    );
}

#[test]
fn serve_never_reads_the_ambient_environment() {
    let mut child = active()
        .arg("serve")
        .env("SERVE_AMBIENT", "poison")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn serve");
    write_serve_frame(
        &mut child,
        br#"{"id":1,"source":"v = env.SERVE_AMBIENT\n"}"#,
    );
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    let text = response.to_string();
    assert!(!text.contains("poison"), "ambient value leaked: {text}");
    assert!(response["envelope"]["payload"]["v"].is_null(), "{text}");
}

#[test]
fn serve_drops_a_dangling_cli_override_instead_of_falling_back() {
    // An explicit unknown selector must not fall back to the document's
    // selector: the receipt must not claim the document's profile.
    let mut child = serve_spawn(&["--profile", "ghost"]);
    write_serve_frame(
        &mut child,
        br#"{"id":1,"source":"profile \"real\" { port = 2 }\nactive_profile = \"real\"\nport = 1\n"}"#,
    );
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let _ = child.wait();
    assert!(
        response["envelope"]["receipt"].get("profile").is_none(),
        "the override must not fall back to the document selector: {response}"
    );
}

#[test]
fn propose_leaves_no_working_copy_behind() {
    // The hidden working copy is removed on every exit path, including
    // the rejection exit (which skips Rust destructors unless dropped
    // explicitly).
    let dir = std::env::temp_dir()
        .join("active-cli-lp62")
        .join("no-stray");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let candidate = dir.join("bad.active");
    std::fs::write(&candidate, "port=8080\n").expect("candidate");
    let out = active()
        .args(["propose", "--request", "x"])
        .arg("--candidate")
        .arg(&candidate)
        .args(["--rounds", "1"])
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let strays: Vec<_> = std::fs::read_dir(&dir)
        .expect("dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with(".active-propose-"))
        .collect();
    assert!(strays.is_empty(), "working copies left behind: {strays:?}");
}

// ----------------------------------------------------------------------
// L-P05: eval --pure
// ----------------------------------------------------------------------

#[test]
fn eval_pure_refuses_an_env_read_and_names_it() {
    let file = fixture("pure_env.active", "v = env.PURITY_CLI ?: 1\n");
    let refused = active()
        .args(["eval", "--pure"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!refused.status.success(), "--pure must refuse");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("E047"), "{stderr}");
    assert!(stderr.contains("PURITY_CLI"), "{stderr}");
    // The default evaluation is unchanged.
    let plain = active()
        .args(["eval"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(
        plain.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
}

#[test]
fn eval_pure_refuses_a_profile_override() {
    let file = fixture(
        "pure_profile.active",
        "profile \"prod\" { port = 2 }\nactive_profile = \"prod\"\nport = 1\n",
    );
    let refused = active()
        .args(["eval", "--pure", "--profile", "prod"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("E047"), "{stderr}");
    assert!(stderr.contains("profile override"), "{stderr}");
    // The document's own selection is allowed under --pure.
    let own = active()
        .args(["eval", "--pure"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(
        own.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&own.stderr)
    );
}

#[test]
fn eval_pure_identity_pins_the_document() {
    let file = fixture(
        "pure_identity.active",
        "schema = { port = Int(min = 1) }\nport = 8080\n",
    );
    let plain = active()
        .args(["eval"])
        .arg(&file)
        .output()
        .expect("run active");
    let pure = active()
        .args(["eval", "--pure"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(plain.status.success());
    assert!(pure.status.success());
    assert_eq!(
        plain.stdout, pure.stdout,
        "a pure document must be identical"
    );
}

#[test]
fn eval_cache_never_serves_a_default_entry_to_a_pure_run() {
    // Round-1 high: the cache key must include the purity mode, or a
    // default run's entry would satisfy a --pure run and skip E047.
    let dir = std::env::temp_dir().join("active-cli-lp05-cache");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("cache dir");
    let file = fixture("pure_cache.active", "v = env.PURITY_CACHE ?: 1\n");
    let filled = active()
        .args(["eval", "--cache"])
        .arg(&dir)
        .arg(&file)
        .output()
        .expect("run active");
    assert!(
        filled.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&filled.stderr)
    );
    let pure = active()
        .args(["eval", "--cache"])
        .arg(&dir)
        .args(["--pure"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(
        !pure.status.success(),
        "a cached entry must not bypass --pure"
    );
    assert!(
        String::from_utf8_lossy(&pure.stderr).contains("E047"),
        "{}",
        String::from_utf8_lossy(&pure.stderr)
    );
}

#[test]
fn check_pure_refuses_ambient_input_like_eval() {
    // Round-2 medium: gate scripts use `check`; it must expose the mode
    // the engine and the FFI check call enforce.
    let file = fixture("check_pure.active", "v = env.PURITY_CHECK ?: 1\n");
    let refused = active()
        .args(["check", "--pure"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(!refused.status.success(), "check --pure must refuse");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("E047"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let plain = active()
        .args(["check"])
        .arg(&file)
        .output()
        .expect("run active");
    assert!(plain.status.success(), "check without --pure is unchanged");
}

#[test]
fn repair_commits_atomically_and_writes_an_lt06_receipt() {
    // L-P41: the output is a validated, atomic commit; the receipt is an
    // L-T06 v2 envelope carrying the applied set and source/result hashes.
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lp41-repair");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let input = dir.join("in.active");
    let output = dir.join("out.active");
    let receipt = dir.join("receipt.json");
    std::fs::write(
        &input,
        "schema = { closed = true, host = String, port = Int(default = 8080) }\nHost = \"x\"\n",
    )
    .expect("input");
    let run = active()
        .args(["repair", "--from"])
        .arg(&input)
        .args(["--output"])
        .arg(&output)
        .args(["--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let written = std::fs::read_to_string(&output).expect("output");
    assert!(written.contains("@patch("), "{written}");
    let text = std::fs::read_to_string(&receipt).expect("receipt");
    let envelope: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(envelope["version"], "2.0.0", "{text}");
    assert_eq!(envelope["receipt"]["outcome"], "clean", "{text}");
    assert_eq!(envelope["receipt"]["document_clean"], true, "{text}");
    assert!(
        envelope["receipt"]["applied"]
            .as_array()
            .is_some_and(|steps| !steps.is_empty()),
        "{text}"
    );
    let source = std::fs::read_to_string(&input).expect("input");
    assert_eq!(
        envelope["payload"]["source_sha256"],
        format!(
            "sha256:{}",
            active_core::provenance::sha256_hex(source.as_bytes())
        ),
        "{text}"
    );
    assert!(envelope["payload"]["result_sha256"].is_string(), "{text}");
    assert!(
        !text.contains("@patch(") && !text.contains("@rename("),
        "directives stay out of the receipt: {text}"
    );
    assert!(
        !text.contains("8080"),
        "values stay out of the receipt: {text}"
    );
    assert!(
        !std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().contains(".tmp")),
        "no temp file is left behind"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_refused_repair_leaves_the_destination_and_writes_a_failed_receipt() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lp41-refusal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let input = dir.join("in.active");
    let output = dir.join("out.active");
    let receipt = dir.join("receipt.json");
    std::fs::write(&input, "schema = { n = Int(min = 10) }\nn = 1\n").expect("input");
    std::fs::write(&output, "ORIGINAL").expect("output");
    let run = active()
        .args(["repair", "--from"])
        .arg(&input)
        .args(["--output"])
        .arg(&output)
        .args(["--receipt"])
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(!run.status.success(), "a refused repair exits nonzero");
    assert_eq!(
        std::fs::read_to_string(&output).expect("output"),
        "ORIGINAL",
        "the destination is byte-identical after a refusal"
    );
    let text = std::fs::read_to_string(&receipt).expect("receipt");
    let envelope: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(envelope["receipt"]["outcome"], "failed", "{text}");
    assert_eq!(envelope["receipt"]["failure_class"], "validation", "{text}");
    assert!(envelope["payload"].is_null(), "{text}");
    assert!(
        envelope["receipt"]["applied"]
            .as_array()
            .is_some_and(|steps| steps.is_empty()),
        "{text}"
    );
    assert!(
        !std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().contains(".tmp")),
        "no temp file is left behind"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_refused_apply_writes_a_refusal_receipt_and_keeps_the_baseline() {
    // L-P41: replaying a consumed plan drifts; the baseline must stay
    // byte-identical and the refusal must be auditable.
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lp41-apply-refusal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let old = dir.join("old.active");
    let new = dir.join("new.active");
    std::fs::write(&old, "port = 8080\n").expect("old");
    std::fs::write(&new, "port = 9090\n").expect("new");
    let plan = dir.join("plan.json");
    assert!(cached(&dir)
        .args(["plan", "--output"])
        .arg(&plan)
        .arg(&old)
        .arg(&new)
        .output()
        .expect("plan")
        .status
        .success());
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).expect("plan")).expect("json");
    let approve = document["plan"]["plan_hash"].as_str().expect("hash");
    let first_receipt = dir.join("first.receipt.json");
    assert!(cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--receipt"])
        .arg(&first_receipt)
        .output()
        .expect("apply")
        .status
        .success());
    let installed = std::fs::read(&old).expect("baseline");
    let refusal_receipt = dir.join("refused.receipt.json");
    let refused = cached(&dir)
        .args(["apply"])
        .arg(&plan)
        .args(["--approve", approve, "--receipt"])
        .arg(&refusal_receipt)
        .output()
        .expect("apply");
    assert!(!refused.status.success());
    assert_eq!(
        std::fs::read(&old).expect("baseline"),
        installed,
        "a refused apply leaves the baseline byte-identical"
    );
    let text = std::fs::read_to_string(&refusal_receipt).expect("refusal receipt");
    let document: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(document["refusal"]["applied"], false, "{text}");
    assert_eq!(document["refusal"]["failure_class"], "drift", "{text}");
    assert_eq!(document["refusal"]["plan_hash"], approve, "{text}");
    assert!(document["refusal"]["steps"].is_array(), "{text}");
    assert!(document["refusal"]["receipt_hash"].is_string(), "{text}");
    assert!(
        !std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().contains(".tmp")),
        "no temp file is left behind"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn repair_refuses_output_and_receipt_on_one_path() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lp41-same-path");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let input = dir.join("in.active");
    let target = dir.join("same.out");
    std::fs::write(&input, "a = 1\n").expect("input");
    let run = active()
        .args(["repair", "--from"])
        .arg(&input)
        .arg("--output")
        .arg(&target)
        .arg("--receipt")
        .arg(&target)
        .output()
        .expect("run active");
    assert!(!run.status.success());
    assert!(
        String::from_utf8_lossy(&run.stderr).contains("must be different files"),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(!target.exists(), "nothing was written");
    let receipt_as_input = active()
        .args(["repair", "--from"])
        .arg(&input)
        .arg("--receipt")
        .arg(&input)
        .output()
        .expect("run active");
    assert!(!receipt_as_input.status.success());
    assert_eq!(
        std::fs::read_to_string(&input).expect("input"),
        "a = 1\n",
        "the input is untouched"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn repair_json_output_redacts_authored_secrets() {
    // L-P41/F4: the printed plan may carry the repaired source, so it must
    // redact an authored secret literal. Only --output writes the source.
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lp41-redact");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let input = dir.join("in.active");
    std::fs::write(
        &input,
        "schema = { closed = true, host = String }\nHost = \"x\"\ntoken = secret(\"hunter2\")\n",
    )
    .expect("input");
    let run = active()
        .args(["repair", "--from"])
        .arg(&input)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        !stdout.contains("hunter2"),
        "the plan must not echo the secret: {stdout}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_parse_failure_repair_receipt_names_the_parse_class() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lp41-parse-class");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let input = dir.join("in.active");
    let receipt = dir.join("receipt.json");
    std::fs::write(&input, "port = \n").expect("input");
    let run = active()
        .args(["repair", "--from"])
        .arg(&input)
        .arg("--receipt")
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(!run.status.success());
    let text = std::fs::read_to_string(&receipt).expect("receipt");
    let envelope: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(envelope["receipt"]["outcome"], "failed", "{text}");
    assert_eq!(envelope["receipt"]["failure_class"], "parse", "{text}");
    assert!(envelope["payload"].is_null(), "{text}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_oversize_repair_input_is_refused_fast() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lp41-oversize");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let input = dir.join("big.active");
    let mut bytes = vec![b'x'; 4 * 1024 * 1024 + 1];
    bytes.push(b'\n');
    std::fs::write(&input, bytes).expect("write");
    let run = active()
        .args(["repair", "--from"])
        .arg(&input)
        .output()
        .expect("run active");
    assert!(!run.status.success());
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("exceeds"), "{stderr}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_budget_trip_repair_receipt_names_the_budget_class() {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("lp41-budget-class");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let input = dir.join("in.active");
    let receipt = dir.join("receipt.json");
    std::fs::write(&input, "a = 1\n").expect("input");
    let run = active()
        .args(["repair", "--from"])
        .arg(&input)
        .args(["--max-total-value-size", "1"])
        .arg("--receipt")
        .arg(&receipt)
        .output()
        .expect("run active");
    assert!(!run.status.success());
    let text = std::fs::read_to_string(&receipt).expect("receipt");
    let envelope: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(envelope["receipt"]["outcome"], "failed", "{text}");
    assert_eq!(envelope["receipt"]["failure_class"], "budget", "{text}");
    std::fs::remove_dir_all(&dir).ok();
}

// ------------------------------------------------------------------
// L-P28: `--sandbox-closure` manifest (spec/sandbox.md).
// ------------------------------------------------------------------

#[test]
fn sandboxed_eval_uses_the_manifest_closure() {
    let document = fixture_in("sandbox-cli", "main.active", "p = env.P ?: \"default\"\n");
    let manifest = fixture_in(
        "sandbox-cli",
        "closure.json",
        r#"{"version":1,"source_name":"main.active","includes":[],"env":[{"name":"P","set":true,"value":"closed"}]}"#,
    );
    let out = active()
        .args(["eval", "--format", "json", "--sandbox-closure"])
        .arg(&manifest)
        .arg(&document)
        .output()
        .expect("run active");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"closed\""), "{stdout}");

    let undeclared = fixture_in(
        "sandbox-cli",
        "undeclared.json",
        r#"{"version":1,"source_name":"main.active","includes":[],"env":[]}"#,
    );
    let refused = active()
        .args(["eval", "--format", "json", "--sandbox-closure"])
        .arg(&undeclared)
        .arg(&document)
        .output()
        .expect("run active");
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("E048"));

    // The closure-backed test runner is not shipped yet: the command must
    // refuse loudly instead of returning a false green.
    let tested = active()
        .args(["test", "--sandbox-closure"])
        .arg(&manifest)
        .arg(&document)
        .output()
        .expect("run active test");
    assert!(!tested.status.success(), "{tested:?}");
    assert!(String::from_utf8_lossy(&tested.stderr).contains("closure-backed test runner"));
}

#[test]
fn check_accepts_the_sandbox_closure_flag() {
    let document = fixture_in("sandbox-check", "main.active", "p = env.P ?: \"default\"\n");
    let manifest = fixture_in(
        "sandbox-check",
        "closure.json",
        r#"{"version":1,"source_name":"main.active","includes":[],"env":[{"name":"P","set":true,"value":"closed"}]}"#,
    );
    let out = active()
        .args(["check", "--sandbox-closure"])
        .arg(&manifest)
        .arg(&document)
        .output()
        .expect("run active check");
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn pure_wins_over_sandbox_for_an_undeclared_env() {
    let document = fixture_in("sandbox-pure", "main.active", "p = env.PORT\n");
    let manifest = fixture_in(
        "sandbox-pure",
        "closure.json",
        r#"{"version":1,"source_name":"main.active","includes":[],"env":[]}"#,
    );
    let out = active()
        .args(["eval", "--format", "json", "--pure", "--sandbox-closure"])
        .arg(&manifest)
        .arg(&document)
        .output()
        .expect("run active eval");
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--pure"),
        "the adapter must refuse --pure rather than drop it: {out:?}"
    );
}

#[test]
fn portability_two_ambient_environments_and_working_directories() {
    use std::fs;
    let root = std::env::temp_dir().join("active-sandbox-portability");
    let _ = fs::remove_dir_all(&root);
    let a = root.join("a");
    let b = root.join("b");
    fs::create_dir_all(&a).expect("a");
    fs::create_dir_all(&b).expect("b");
    let doc = "include \"lib.active\"\np = env.PORT\n";
    fs::write(a.join("main.active"), doc).expect("doc a");
    fs::write(b.join("main.active"), doc).expect("doc b");
    fs::write(a.join("lib.active"), "q = 1\n").expect("lib a");
    fs::write(b.join("lib.active"), "q = 1\n").expect("lib b");
    let sha = "81d1abb45f0660cfdfe35a0a3c8d404f153235b01d1d709aa5f67d3f22e36ed5";
    let manifest = root.join("closure.json");
    fs::write(
        &manifest,
        format!(
            r#"{{"version":1,"source_name":"main.active","includes":[{{"path":"lib.active","sha256":"{sha}"}}],"env":[{{"name":"PORT","set":true,"value":"8080"}}]}}"#
        ),
    )
    .expect("manifest");

    let sandboxed = |dir: &std::path::Path, ambient: &str| {
        let out = active()
            .current_dir(dir)
            .env("PORT", ambient)
            .args(["eval", "--format", "json", "--sandbox-closure"])
            .arg(&manifest)
            .arg(dir.join("main.active"))
            .output()
            .expect("sandboxed");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert_eq!(
        sandboxed(&a, "1111"),
        sandboxed(&b, "2222"),
        "the closure must make environment and cwd irrelevant"
    );

    let plain = |dir: &std::path::Path, ambient: &str| {
        let out = active()
            .current_dir(dir)
            .env("PORT", ambient)
            .args(["eval", "--format", "json"])
            .arg(dir.join("main.active"))
            .output()
            .expect("plain");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert_ne!(
        plain(&a, "1111"),
        plain(&b, "2222"),
        "the unsandboxed control must see the ambient value"
    );
}

#[test]
fn sandboxed_allowlisted_document_commands_work() {
    let document = fixture_in(
        "sandbox-allowlist",
        "main.active",
        "base = 1\nb = base + 1\n",
    );
    let manifest = fixture_in(
        "sandbox-allowlist",
        "closure.json",
        r#"{"version":1,"source_name":"main.active","includes":[],"env":[]}"#,
    );
    let run = |args: &[&str]| {
        let mut cmd = active();
        cmd.args(args)
            .arg("--sandbox-closure")
            .arg(&manifest)
            .arg(&document);
        cmd.output().expect("run active")
    };
    let convert = run(&["convert", "--to", "json"]);
    assert!(convert.status.success(), "{convert:?}");
    assert!(String::from_utf8_lossy(&convert.stdout).contains("\"b\""));
    let graph = run(&["graph", "--format", "json"]);
    assert!(graph.status.success(), "{graph:?}");
    let impact = run(&["impact", "base", "--format", "json"]);
    assert!(impact.status.success(), "{impact:?}");
    let why = run(&["why", "b", "--format", "json"]);
    assert!(why.status.success(), "{why:?}");
    let inspect = active()
        .args(["inspect", "--from"])
        .arg(&document)
        .args(["--path", "b", "--format", "json", "--sandbox-closure"])
        .arg(&manifest)
        .output()
        .expect("run active inspect");
    assert!(inspect.status.success(), "{inspect:?}");
    assert!(String::from_utf8_lossy(&inspect.stdout).contains('2'));
}

#[test]
fn evaluating_allowlisted_commands_refuse_an_out_of_closure_env() {
    // Graph/Impact are parse-only graph queries: they never read env,
    // so only the evaluating surfaces can prove the guard here.
    let document = fixture_in("sandbox-refuse", "main.active", "p = env.OTHER\n");
    let manifest = fixture_in(
        "sandbox-refuse",
        "closure.json",
        r#"{"version":1,"source_name":"main.active","includes":[],"env":[]}"#,
    );
    let mut commands: Vec<Vec<String>> = vec![
        vec!["convert".into(), "--to".into(), "json".into()],
        vec![
            "inspect".into(),
            "--from".into(),
            document.display().to_string(),
            "--path".into(),
            "p".into(),
        ],
        vec!["why".into(), "p".into()],
    ];
    for args in commands.drain(..) {
        let mut cmd = active();
        cmd.args(&args).arg("--sandbox-closure").arg(&manifest);
        if args[0] != "inspect" {
            cmd.arg(&document);
        }
        let out = cmd.output().expect("run active");
        assert!(!out.status.success(), "{args:?}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("E048"),
            "{args:?}: {out:?}"
        );
    }
}

#[test]
fn capability_flag_narrows_the_host_held_set() {
    let document = fixture_in("authority-cli", "main.active", "p = env.SECRET\n");
    let out = active()
        .env("SECRET", "x")
        .args(["eval", "--format", "json", "--capability", "evaluate"])
        .arg(&document)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("E049"),
        "{out:?}"
    );
    let allowed = active()
        .env("SECRET", "x")
        .args([
            "eval",
            "--format",
            "json",
            "--capability",
            "evaluate",
            "--capability",
            "read-secrets",
        ])
        .arg(&document)
        .output()
        .expect("run active");
    assert!(allowed.status.success(), "{allowed:?}");
    // Producer side: an envelope is a workspace write (the apply row in
    // spec/tool-result-envelope.md §51), so `--capability evaluate` alone
    // must refuse it (review H1) rather than write a file with only
    // evaluate authority.
    let data = fixture_in(
        "authority-cli",
        "data.active",
        "active_mode = \"data\"\nport = 8080\n",
    );
    let out_path = data.with_file_name("declared.json");
    // `fixture_in` reuses its directory across runs, so clear any envelope a
    // previous run left behind before asserting the refusal writes none.
    let _ = std::fs::remove_file(&out_path);
    let refused = active()
        .args(["eval", "--envelope"])
        .arg(&out_path)
        .args(["--capability", "evaluate"])
        .arg(&data)
        .output()
        .expect("run active");
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("E049"),
        "{refused:?}"
    );
    assert!(
        !out_path.exists(),
        "no envelope may be written without apply authority"
    );
    // With apply granted the run writes the envelope, and a narrowed host
    // must not claim wider authority in the envelope or its attenuation.
    let narrowed = active()
        .args(["eval", "--envelope"])
        .arg(&out_path)
        .args(["--capability", "evaluate", "--capability", "apply"])
        .arg(&data)
        .output()
        .expect("run active");
    assert!(narrowed.status.success(), "{narrowed:?}");
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).expect("read")).expect("json");
    assert_eq!(
        envelope["capabilities"],
        serde_json::json!(["apply", "evaluate"])
    );
    assert_eq!(
        envelope["receipt"]["attenuation"],
        serde_json::json!({
            "from": ["apply", "evaluate"],
            "to": ["apply", "evaluate"],
            "by": "local",
        })
    );
}

#[test]
fn the_eval_cache_is_keyed_by_held_authority() {
    // Review H1: a narrowed run must not read an entry the
    // full-authority run filled (the cache is consulted before eval).
    let dir = pin_dir("cache-authority");
    let doc = dir.join("main.active");
    std::fs::write(&doc, "p = env.SECRET\n").expect("write");
    let cache = dir.join("cache");
    let _ = std::fs::remove_dir_all(&cache);
    std::fs::create_dir_all(&cache).expect("cache dir");
    let full = cached(&dir)
        .env("SECRET", "x")
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(full.status.success(), "{full:?}");
    // Caching is a workspace write, so the narrowed run must still hold
    // `apply`; with a smaller held set than the full run it must write
    // its own entry rather than read the full-authority one (SOLID-048).
    let narrowed = cached(&dir)
        .env("SECRET", "x")
        .args(["eval", "--cache"])
        .arg(&cache)
        .args([
            "--capability",
            "apply",
            "--capability",
            "evaluate",
            "--capability",
            "read-secrets",
        ])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(narrowed.status.success(), "{narrowed:?}");
    let entries = std::fs::read_dir(&cache)
        .expect("cache dir")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .count();
    assert_eq!(
        entries, 2,
        "a different held set must not read the full-authority entry"
    );
}

#[test]
fn eval_cache_and_propose_generator_need_apply_authority() {
    // SOLID-047/048: a cache write and a generator spawn are mutations,
    // so Inspect-only (or Evaluate-only) authority must refuse before
    // either happens.
    let dir = pin_dir("authority-writes");
    let doc = dir.join("main.active");
    std::fs::write(&doc, "p = 1\n").expect("write");
    let cache = dir.join("cache");
    let _ = std::fs::remove_dir_all(&cache);
    let cached_run = active()
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .args(["--capability", "evaluate"])
        .output()
        .expect("run active");
    assert!(!cached_run.status.success(), "{cached_run:?}");
    assert!(
        String::from_utf8_lossy(&cached_run.stderr).contains("E049"),
        "{cached_run:?}"
    );
    assert!(
        !cache.exists(),
        "no cache directory may be created without apply authority"
    );

    let generated = active()
        .args([
            "propose",
            "--request",
            "p",
            "--generator",
            "echo should-not-run",
        ])
        .args(["--capability", "evaluate", "--capability", "inspect"])
        .output()
        .expect("run active");
    assert!(!generated.status.success(), "{generated:?}");
    assert!(
        String::from_utf8_lossy(&generated.stderr).contains("E049"),
        "{generated:?}"
    );
    assert!(
        !String::from_utf8_lossy(&generated.stdout).contains("should-not-run"),
        "the generator must not run without apply authority"
    );
}

#[test]
fn workspace_writes_need_apply_and_tree_reads_need_inspect() {
    // Review M5: the mapping is one table, not ad-hoc arms.
    let doc = fixture_in("authority-surfaces", "main.active", "p = 1\n");
    let write = active()
        .args(["fmt", "--write"])
        .arg(&doc)
        .args(["--capability", "inspect"])
        .output()
        .expect("run active");
    assert!(!write.status.success(), "{write:?}");
    assert!(
        String::from_utf8_lossy(&write.stderr).contains("E049"),
        "{write:?}"
    );
    let graph = active()
        .arg("graph")
        .arg(&doc)
        .args(["--capability", "evaluate"])
        .output()
        .expect("run active");
    assert!(!graph.status.success(), "{graph:?}");
    assert!(
        String::from_utf8_lossy(&graph.stderr).contains("E049"),
        "{graph:?}"
    );
    // Review H1: a proposal's receipt and a lock's store are workspace
    // writes, so a held set that suffices to read the document must still
    // refuse to write them without `apply`.
    let receipt = doc.with_file_name("receipt.json");
    let _ = std::fs::remove_file(&receipt);
    let propose = active()
        .args(["propose", "--request", "p", "--candidate"])
        .arg(&doc)
        .arg("--receipt")
        .arg(&receipt)
        .args(["--capability", "evaluate", "--capability", "inspect"])
        .output()
        .expect("run active");
    assert!(!propose.status.success(), "{propose:?}");
    assert!(
        String::from_utf8_lossy(&propose.stderr).contains("E049"),
        "{propose:?}"
    );
    assert!(
        !receipt.exists(),
        "no receipt may be written without apply authority"
    );
    let store = doc.with_file_name("store");
    let _ = std::fs::remove_file(&store);
    let lock = active()
        .arg("lock")
        .arg(&doc)
        .arg("--store")
        .arg(&store)
        .args(["--capability", "evaluate", "--capability", "inspect"])
        .output()
        .expect("run active");
    assert!(!lock.status.success(), "{lock:?}");
    assert!(
        String::from_utf8_lossy(&lock.stderr).contains("E049"),
        "{lock:?}"
    );
    assert!(
        !store.exists(),
        "no store may be written without apply authority"
    );
}

#[test]
fn sandboxed_eval_honours_the_held_authority_set() {
    // Review H5: the closure path must not silently widen `--capability`.
    let document = fixture_in("sandbox-authority", "main.active", "p = env.P\n");
    let manifest = fixture_in(
        "sandbox-authority",
        "closure.json",
        r#"{"version":1,"source_name":"main.active","includes":[],"env":[{"name":"P","set":true,"value":"closed"}]}"#,
    );
    let out = active()
        .args(["eval", "--format", "json", "--sandbox-closure"])
        .arg(&manifest)
        .args(["--capability", "evaluate"])
        .arg(&document)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("E049"),
        "{out:?}"
    );
}

#[test]
fn active_test_honours_the_held_authority_set() {
    // Review H2: `active test` evaluates every file it walks, so a
    // narrowed `--capability` set must gate secret reads there too.
    let doc = fixture_in("test-authority", "main.active", "p = env.SECRET\n");
    let full = active()
        .args(["test", "--env", "SECRET=x"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(full.status.success(), "{full:?}");
    let narrow = active()
        .args(["test", "--env", "SECRET=x", "--capability", "evaluate"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(!narrow.status.success(), "{narrow:?}");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&narrow.stdout),
        String::from_utf8_lossy(&narrow.stderr)
    );
    assert!(combined.contains("E049"), "{narrow:?}");
}

#[test]
fn serve_honours_the_held_authority_set() {
    // Review H6: `serve --capability` narrows remote-supplied documents.
    let mut child = serve_spawn(&["--capability", "evaluate"]);
    let request = serde_json::json!({
        "id": 7,
        "source": "p = env.SECRET\n",
        "name": "remote",
        "env": { "SECRET": "x" },
    });
    write_serve_frame(&mut child, request.to_string().as_bytes());
    let response = read_serve_frame(&mut child).expect("response");
    child.stdin.take();
    let status = child.wait().expect("wait");
    assert!(status.success(), "serve must exit cleanly on EOF");
    assert_eq!(response["id"], 7, "{response}");
    let envelope = &response["envelope"];
    assert_eq!(envelope["receipt"]["outcome"], "failed", "{response}");
    let diagnostics = envelope["receipt"]["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    assert!(diagnostics.iter().any(|code| code == "E049"), "{response}");
}

// ------------------------------------------------------------------
// L-P40 demand-driven cone (`eval --path` / `--whole-document`).
// ------------------------------------------------------------------

/// A demanded `--path` prints the projection of the full value; the full
/// run prints the whole document (§2.2, invariant §2.1).
#[test]
fn lp40_cone_prints_the_projection_of_the_full_value() {
    let f = fixture("lp40_cone_clean.active", "a = 1\nb = 2\n");
    let cone = active()
        .args(["eval", "--path", "a", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        cone.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cone.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&cone.stdout).trim(), "1");

    let full = active()
        .args(["eval", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    let full_text = String::from_utf8_lossy(&full.stdout);
    assert!(
        full_text.contains("\"a\": 1") && full_text.contains("\"b\": 2"),
        "{full_text}"
    );
}

/// `--whole-document` selects the whole-document walk for diagnostics but
/// still prints the cone. On a clean document the two agree; a type
/// violation in an undemanded sibling is silent under the cone and
/// reported under `--whole-document` (the compatibility door, §2.4).
#[test]
fn lp40_whole_document_flag_reports_the_whole_run_but_prints_the_cone() {
    let clean = fixture("lp40_whole_clean.active", "a = 1\nb = 2\n");
    let cone = active()
        .args(["eval", "--path", "a", "--format", "json"])
        .arg(&clean)
        .output()
        .expect("run active");
    let whole = active()
        .args([
            "eval",
            "--path",
            "a",
            "--whole-document",
            "--format",
            "json",
        ])
        .arg(&clean)
        .output()
        .expect("run active");
    assert!(cone.status.success() && whole.status.success());
    assert_eq!(
        String::from_utf8_lossy(&cone.stdout),
        String::from_utf8_lossy(&whole.stdout),
        "the printed cone is the same with and without --whole-document"
    );

    // The p1 shape: an undemanded field violates its schema type.
    let broken = fixture(
        "lp40_whole_broken.active",
        "schema = { n = Int, keep = Int }\nn = \"x\"\nkeep = 1\n",
    );
    let cone = active()
        .args(["eval", "--path", "keep", "--format", "json"])
        .arg(&broken)
        .output()
        .expect("run active");
    assert!(
        cone.status.success(),
        "the cone must not see the undemanded violation: {}",
        String::from_utf8_lossy(&cone.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&cone.stdout).trim(), "1");
    assert!(
        !String::from_utf8_lossy(&cone.stderr).contains("T002"),
        "no spurious diagnostic under the cone"
    );

    let whole = active()
        .args([
            "eval",
            "--path",
            "keep",
            "--whole-document",
            "--format",
            "json",
        ])
        .arg(&broken)
        .output()
        .expect("run active");
    assert!(
        !whole.status.success(),
        "--whole-document restores the whole-document diagnostics"
    );
    assert!(
        String::from_utf8_lossy(&whole.stderr).contains("T002"),
        "{}",
        String::from_utf8_lossy(&whole.stderr)
    );
}

/// A cone cannot hide a whole-document static shape trip (X004): the
/// static phase runs before any demand walk and fails closed (§4.1, §5).
#[test]
fn lp40_cone_cannot_hide_an_undemanded_static_shape_trip() {
    let f = fixture(
        "lp40_shape.active",
        "keep = 1\nbig = [0, 0, 0, 0, 0, 0, 0, 0]\n",
    );
    for args in [
        vec!["eval", "--format", "json"],
        vec!["eval", "--path", "keep", "--format", "json"],
    ] {
        let out = active()
            .args(&args)
            .args(["--max-array-len", "4"])
            .arg(&f)
            .output()
            .expect("run active");
        assert!(!out.status.success(), "{args:?} must refuse");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("X004"),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// A cone that never demands an amplifier does not pay for it, while the
/// full run trips X006. The `All` branch is the permanent negative
/// control: if the demand filter regressed, it is what would move (§8.1,
/// §8.3, §8.7).
#[test]
fn lp40_cone_spares_an_undemanded_amplifier_that_all_charges() {
    let f = fixture(
        "lp40_amp.active",
        "keep = 7\nloud = \"${env.BIG}${env.BIG}\"\n",
    );
    let big = "x".repeat(4096);

    let full = active()
        .args(["eval", "--max-total-value-size", "1024", "--format", "json"])
        .env("BIG", &big)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        !full.status.success(),
        "the full run must charge the amplifier"
    );
    assert!(
        String::from_utf8_lossy(&full.stderr).contains("X006"),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );

    let cone = active()
        .args([
            "eval",
            "--path",
            "keep",
            "--max-total-value-size",
            "1024",
            "--format",
            "json",
        ])
        .env("BIG", &big)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        cone.status.success(),
        "the cone must not pay for the undemanded amplifier: {}",
        String::from_utf8_lossy(&cone.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&cone.stdout).trim(), "7");
}

/// Cone diagnostics are the ordered subsequence for the closure (§8.4): the
/// undemanded subtree's warning is absent, the demanded one stays.
#[test]
fn lp40_cone_diagnostics_are_the_full_run_subsequence() {
    let f = fixture(
        "lp40_diag.active",
        "keep:\n  u: undefined_keep\noutside:\n  u: undefined_outside\n",
    );
    let full = active()
        .args(["eval", "--resilient", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(full.status.success());
    let full_err = String::from_utf8_lossy(&full.stderr);
    assert_eq!(full_err.matches("W001").count(), 2, "{full_err}");

    let cone = active()
        .args(["eval", "--path", "keep", "--resilient", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(cone.status.success());
    let cone_err = String::from_utf8_lossy(&cone.stderr);
    assert_eq!(cone_err.matches("W001").count(), 1, "{cone_err}");
    assert!(
        cone_err.contains("undefined_keep") && !cone_err.contains("undefined_outside"),
        "{cone_err}"
    );
    let cone_val: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&cone.stdout)).expect("json");
    assert!(cone_val["u"].is_null(), "{cone_val}");
}

/// A default carried by a demanded check operand is materialised under the
/// cone (§2.2.5): the p9 regression where the cone must still fill `b`.
#[test]
fn lp40_cone_carries_schema_defaults_for_demanded_check_operands() {
    let f = fixture(
        "lp40_p9.active",
        "schema = { a = Int, b = Int(default = 1), check { both = a == b } }\na = 1\n",
    );
    let full = active()
        .args(["eval", "--resilient", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );
    let full_val: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&full.stdout)).expect("json");
    assert_eq!(full_val["a"], 1);
    assert_eq!(
        full_val["b"], 1,
        "the full run fills the default: {full_val}"
    );
    assert!(String::from_utf8_lossy(&full.stderr).contains("W005"));

    let cone = active()
        .args(["eval", "--path", "a", "--resilient", "--format", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        cone.status.success(),
        "the cone must fill the demanded default: {}",
        String::from_utf8_lossy(&cone.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&cone.stdout).trim(), "1");
}

/// `budget explain --path P` reports the cone's cost model and names its
/// demand; without `--path` it names `all` (§3.2).
#[test]
fn lp40_budget_explain_path_reports_the_cone_demand() {
    let f = fixture(
        "lp40_budget.active",
        "schema = { a = Int, b = Int(default = 1), check { both = a == b } }\na = 1\n",
    );
    let full = active()
        .args(["budget", "explain", "--from"])
        .arg(&f)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );
    let full_json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&full.stdout)).expect("json");
    assert_eq!(full_json["cost_model"]["demand"], "all");

    let cone = active()
        .args(["budget", "explain", "--from"])
        .arg(&f)
        .args(["--path", "a", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        cone.status.success(),
        "{}",
        String::from_utf8_lossy(&cone.stderr)
    );
    let cone_json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&cone.stdout)).expect("json");
    assert_eq!(cone_json["cost_model"]["demand"], "a");
    assert!(cone_json["cost_model"]["classes"].is_array(), "{cone_json}");

    // `--whole-document` is the compatibility door on `budget explain`
    // (spec/partial-eval.md §1): with `--path` it is accepted and reports
    // the whole document's cost model and charge, naming `all`.
    let whole = active()
        .args(["budget", "explain", "--from"])
        .arg(&f)
        .args(["--path", "a", "--whole-document", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        whole.status.success(),
        "{}",
        String::from_utf8_lossy(&whole.stderr)
    );
    let whole_json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&whole.stdout)).expect("json");
    assert_eq!(
        whole_json["cost_model"]["demand"], "all",
        "--whole-document must report the whole document, not the cone: {whole_json}"
    );
    assert_eq!(
        whole_json["charge"], full_json["charge"],
        "--whole-document must reproduce the whole-document charge"
    );
}

/// L-P12 / review F5: `budget explain` reports the module the run
/// evaluated, so a comprehension document's node count and DP units cover
/// the materialised array. The three reported numbers must describe one
/// arena and reconcile: `usage.nodes` is the X001 scope, the class counts
/// sum to it, and the DP units sum to the charge (a literal
/// comprehension's static bound is exact).
#[test]
fn budget_explain_reports_the_expanded_comprehension_run() {
    let f = fixture(
        "lp12_budget_expand.active",
        "let base = [1, 2, 3]\nout = [ x * 2 for x in base ]\n",
    );
    let run = active()
        .args(["budget", "explain", "--from"])
        .arg(&f)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let body: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&run.stdout)).expect("json");
    let cost = &body["cost_model"];
    let used = body["usage"]["nodes"].as_u64().expect("usage.nodes");
    assert_eq!(cost["scope_nodes"].as_u64(), Some(used), "{body}");
    let classes = cost["classes"].as_array().expect("classes");
    let class_nodes: u64 = classes
        .iter()
        .map(|c| c["nodes"].as_u64().expect("nodes"))
        .sum();
    let class_units: u64 = classes
        .iter()
        .map(|c| c["charged_units"].as_u64().expect("units"))
        .sum();
    assert_eq!(
        class_nodes, used,
        "class counts must cover the arena: {body}"
    );
    assert_eq!(
        body["charge"]["total"].as_u64(),
        Some(class_units),
        "the charge must reconcile with the reported DP units: {body}"
    );
}

/// L-P12: `budget explain --path` over a comprehension reports the run the
/// walk actually took. A cone cannot be sized on the authored arena, so the
/// walk runs the whole document; the report must name `all` and reconcile
/// the cost model with the charge instead of describing a cone it never
/// used.
#[test]
fn budget_explain_path_names_the_whole_run_a_comprehension_forces() {
    let f = fixture(
        "lp12_budget_cone.active",
        "let base = [1, 2, 3]\nout = [ x * 2 for x in base ]\n",
    );
    let run = active()
        .args(["budget", "explain", "--from"])
        .arg(&f)
        .args(["--path", "out", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let body: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&run.stdout)).expect("json");
    assert_eq!(body["cost_model"]["demand"], "all", "{body}");
    let used = body["usage"]["nodes"].as_u64().expect("usage.nodes");
    assert_eq!(
        body["cost_model"]["scope_nodes"].as_u64(),
        Some(used),
        "{body}"
    );
    let units: u64 = body["cost_model"]["classes"]
        .as_array()
        .expect("classes")
        .iter()
        .map(|c| c["charged_units"].as_u64().expect("units"))
        .sum();
    assert_eq!(
        body["charge"]["total"].as_u64(),
        Some(units),
        "the charge must reconcile with the reported DP units: {body}"
    );
}

/// An explicitly unlimited limit is auditable: the audit stores the
/// documented `0` opt-out, so `--max-* 0` does not trip the
/// Active-integer guard whose own message says to pass `0`
/// (spec/audit-trail.md §1). A finite value above `i64::MAX` is still
/// refused, because it cannot be stored at all.
#[test]
fn audit_trail_stores_an_explicit_unlimited_limit_as_zero() {
    let f = fixture("lp40_audit_unlimited.active", "x = 5\n");
    let out = fixture("lp40_audit_unlimited_out.active", "");
    let run = active()
        .args(["eval"])
        .arg(&f)
        .args(["--audit-trail"])
        .arg(&out)
        .args(["--max-total-value-size", "0"])
        .output()
        .expect("run active");
    assert!(
        run.status.success(),
        "an explicit 0 must be auditable: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let body = std::fs::read_to_string(&out).expect("read audit");
    assert!(
        body.contains("total_size = 0"),
        "unlimited must be stored as the 0 opt-out: {body}"
    );

    let bad = active()
        .args(["eval"])
        .arg(&f)
        .args(["--audit-trail"])
        .arg(&out)
        .args(["--max-total-value-size", "9223372036854775808"])
        .output()
        .expect("run active");
    assert!(
        !bad.status.success(),
        "a finite value above i64::MAX is not storable and must be refused"
    );
}

/// The audit hash is a whole-document receipt even under a cone (§2.4):
/// `eval --path P --audit-trail` and `eval --audit-trail` write the same
/// bytes, so `debug --replay` can reproduce either. The fixture carries
/// an undemanded diagnostic so the audit's `diagnostics` list must also
/// be the whole document's: an audit forces `Demand::All`.
#[test]
fn lp40_audit_hash_is_whole_document_under_a_cone() {
    let f = fixture(
        "lp40_audit.active",
        "keep = undefined_keep\noutside = undefined_outside\n",
    );
    let dir = std::env::temp_dir().join("active-cli-tests");
    let full_path = dir.join("lp40_audit_full.active");
    let cone_path = dir.join("lp40_audit_cone.active");

    let full = active()
        .args(["eval", "--resilient", "--audit-trail"])
        .arg(&full_path)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );
    let cone = active()
        .args(["eval", "--resilient", "--path", "keep", "--audit-trail"])
        .arg(&cone_path)
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        cone.status.success(),
        "{}",
        String::from_utf8_lossy(&cone.stderr)
    );
    let full_audit = std::fs::read_to_string(&full_path).expect("audit");
    let cone_audit = std::fs::read_to_string(&cone_path).expect("audit");
    assert_eq!(
        full_audit, cone_audit,
        "the audit is a whole-document receipt under a cone"
    );
    assert!(
        cone_audit.contains("W001@undefined_outside"),
        "the cone audit dropped the undemanded diagnostic: {cone_audit}"
    );
}

/// `inspect --path P` reports the cone's value only (§2.4): an undemanded
/// type violation does not appear in the cone's report.
#[test]
fn lp40_inspect_path_is_cone_scoped() {
    let f = fixture(
        "lp40_inspect.active",
        "schema = { n = Int, keep = Int }\nn = \"x\"\nkeep = 1\n",
    );
    let out = active()
        .args(["inspect", "--from"])
        .arg(&f)
        .args(["--path", "keep"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("json");
    assert_eq!(json["path"], "keep");
    assert_eq!(json["value"], 1);
}

// ------------------------------------------------------------------
// L-P51: recorded traces (DEBUG.006). A trace is an L-T06 envelope;
// queries read the record and replay verifies its address.
// ------------------------------------------------------------------

fn trace_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join(format!("lp51-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("trace dir");
    dir
}

#[test]
fn trace_requires_evaluate_inspect_and_apply_before_any_work() {
    // L-P51 round 4: `--trace` is evaluate + inspect + apply. Every
    // two-capability subset must refuse at authority resolution, before
    // any trace file is written.
    let dir = trace_dir("authority");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "port = 8080\n").expect("write doc");
    for (caps, missing) in [
        (["evaluate", "inspect"], "apply"),
        (["apply", "inspect"], "evaluate"),
        (["evaluate", "apply"], "inspect"),
    ] {
        let trace = dir.join(format!("refused-{missing}.json"));
        let mut command = active();
        command
            .args(["debug", "--from"])
            .arg(&doc)
            .args(["--trace"])
            .arg(&trace);
        for cap in caps {
            command.args(["--capability", cap]);
        }
        let out = command.output().expect("run active");
        assert!(!out.status.success(), "missing {missing}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("E049") && stderr.contains(missing),
            "missing {missing}: {stderr}"
        );
        assert!(!trace.exists(), "no trace may be written without {missing}");
    }

    let trace = dir.join("allowed.json");
    let out = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args([
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
            "--capability",
            "apply",
        ])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(trace.exists(), "the fully granted run writes the trace");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lp51_trace_write_query_and_replay_by_hash() {
    let dir = trace_dir("roundtrip");
    let doc = dir.join("doc.active");
    let trace = dir.join("trace.json");
    let source = "token = secret(\"hunter2-trace\")\ncopy = token\nport = 8080\n";
    std::fs::write(&doc, source).expect("write doc");

    let written = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&written.stdout).expect("trace summary json");
    let hash = summary["trace"]["hash"].as_str().expect("hash").to_string();
    assert!(hash.starts_with("sha256:"), "{hash}");
    assert_eq!(
        summary["trace"]["source_sha256"].as_str().map(str::len),
        Some(71)
    );
    assert!(summary["trace"]["total_steps"].as_u64().unwrap_or(0) > 0);

    // Recording is deterministic: a second run produces the same address.
    let second_trace = dir.join("trace-again.json");
    let again = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&second_trace)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(again.status.success());
    let again_summary: serde_json::Value =
        serde_json::from_slice(&again.stdout).expect("second trace summary");
    assert_eq!(again_summary["trace"]["hash"], hash);

    let envelope_text = std::fs::read_to_string(&trace).expect("read trace");
    assert!(!envelope_text.contains("hunter2"), "trace leaked a secret");
    let envelope: serde_json::Value = serde_json::from_str(&envelope_text).expect("envelope");
    assert_eq!(envelope["version"], "2.0.0");
    assert_eq!(envelope["result"], hash);
    assert_eq!(envelope["receipt"]["outcome"], "clean");
    assert_eq!(envelope["receipt"]["result"], hash);

    let queried = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--at", "taint:copy", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        queried.status.success(),
        "{}",
        String::from_utf8_lossy(&queried.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&queried.stdout).expect("query json");
    assert_eq!(report["trace"]["hash"], hash);
    let cursor = report["cursor"].as_u64().expect("cursor") as usize;
    let world = report["world"].as_array().expect("world");
    assert_eq!(world.len(), cursor + 1);
    assert_eq!(world[cursor]["path"], "copy");
    assert_eq!(world[cursor]["identity"], "copy");
    assert_eq!(world[cursor]["tainted"], true);

    let replayed = active()
        .args(["debug", "--from"])
        .arg(&trace)
        .args(["--trace-replay", "--expect", &hash, "--at", "taint:copy"])
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        replayed.status.success(),
        "{}",
        String::from_utf8_lossy(&replayed.stderr)
    );
    let replay: serde_json::Value = serde_json::from_slice(&replayed.stdout).expect("replay json");
    assert_eq!(replay["trace"]["hash"], hash);
    assert_eq!(replay["cursor"].as_u64(), Some(cursor as u64));
    assert_eq!(replay["world"].as_array().map(Vec::len), Some(world.len()));

    // A bare replay prints the whole record: the steps must equal the
    // written payload exactly (hash, codes, and steps).
    let full = active()
        .args(["debug", "--from"])
        .arg(&trace)
        .args(["--trace-replay", "--expect", &hash, "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );
    let full_report: serde_json::Value =
        serde_json::from_slice(&full.stdout).expect("full replay json");
    assert_eq!(full_report["steps"], envelope["payload"]["steps"]);

    // A trace is a read-only artifact: it grants inspect, so a receiver
    // holding only inspect can replay it.
    let inspect_only = active()
        .args(["debug", "--from"])
        .arg(&trace)
        .args([
            "--trace-replay",
            "--at",
            "node:0",
            "--capability",
            "inspect",
        ])
        .output()
        .expect("run active");
    assert!(
        inspect_only.status.success(),
        "inspect-only replay: {}",
        String::from_utf8_lossy(&inspect_only.stderr)
    );
}

#[test]
fn lp51_trace_covers_array_comprehensions() {
    let dir = trace_dir("comprehension");
    let doc = dir.join("doc.active");
    let trace = dir.join("trace.json");
    std::fs::write(&doc, "doubled = [x * 2 for x in [1, 2, 3]]\n").expect("doc");
    let written = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&written.stdout).expect("summary");
    let hash = summary["trace"]["hash"].as_str().expect("hash");
    let replayed = active()
        .args(["debug", "--from"])
        .arg(&trace)
        .args(["--trace-replay", "--expect", hash])
        .output()
        .expect("run active");
    assert!(
        replayed.status.success(),
        "comprehension replay: {}",
        String::from_utf8_lossy(&replayed.stderr)
    );
}

#[test]
fn lp51_source_query_needs_evaluate_authority() {
    let dir = trace_dir("query-authority");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "port = 8080\n").expect("doc");
    let refused = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--at", "node:0", "--capability", "inspect"])
        .output()
        .expect("run active");
    assert!(!refused.status.success(), "a source query evaluates");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("E049"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let allowed = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--at", "node:0", "--capability", "evaluate"])
        .output()
        .expect("run active");
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
}

#[test]
fn lp51_trace_replay_refuses_an_edited_payload() {
    let dir = trace_dir("tamper");
    let doc = dir.join("doc.active");
    let trace = dir.join("trace.json");
    std::fs::write(&doc, "token = secret(\"hunter2-trace\")\ncopy = token\n").expect("doc");
    let written = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(written.status.success());
    let original: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&trace).expect("read")).expect("json");
    let hash = original["result"].as_str().expect("hash").to_string();

    // An unknown payload member changes the received document without
    // changing the deserialised trace; the canonical-form check must
    // refuse it so two documents cannot share one address.
    let mut extra = original.clone();
    extra["payload"]["unexpected"] = serde_json::json!(true);
    let extra_path = dir.join("extra.json");
    std::fs::write(
        &extra_path,
        serde_json::to_string_pretty(&extra).expect("json"),
    )
    .expect("write extra");
    let extra_out = active()
        .args(["debug", "--from"])
        .arg(&extra_path)
        .args(["--trace-replay", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        !extra_out.status.success(),
        "an unknown payload member must be refused"
    );
    let extra_err = String::from_utf8_lossy(&extra_out.stderr);
    assert!(extra_err.contains("canonical recorded form"), "{extra_err}");

    let mut edited = original.clone();
    edited["payload"]["steps"][0]["value"] = serde_json::json!("edited");
    let tampered = dir.join("tampered.json");
    std::fs::write(
        &tampered,
        serde_json::to_string_pretty(&edited).expect("json"),
    )
    .expect("write tampered");
    let refused = active()
        .args(["debug", "--from"])
        .arg(&tampered)
        .args(["--trace-replay", "--format", "json"])
        .output()
        .expect("run active");
    assert!(!refused.status.success(), "an edited trace must be refused");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("does not match the payload hash") || stderr.contains("does not match"),
        "{stderr}"
    );

    // The original address is also a pin: an edited payload cannot pass
    // it even if the envelope's own result field were rewritten.
    let mut rewritten = edited.clone();
    let forged = format!("sha256:{}", "0".repeat(64));
    rewritten["result"] = serde_json::json!(forged);
    let rewritten_path = dir.join("rewritten.json");
    std::fs::write(
        &rewritten_path,
        serde_json::to_string_pretty(&rewritten).expect("json"),
    )
    .expect("write");
    let pinned = active()
        .args(["debug", "--from"])
        .arg(&rewritten_path)
        .args(["--trace-replay", "--expect", &hash, "--format", "json"])
        .output()
        .expect("run active");
    assert!(!pinned.status.success(), "a wrong pin must be refused");
}

#[test]
fn lp51_trace_covers_schema_and_include_documents() {
    let dir = trace_dir("artifacts");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for (name, fixture) in [
        ("schema", root.join("../tests/schemas/lib_extra.active")),
        ("include", root.join("../tests/includes/main_basic.active")),
    ] {
        let trace = dir.join(format!("{name}.json"));
        let written = active()
            .args(["debug", "--from"])
            .arg(&fixture)
            .args(["--trace"])
            .arg(&trace)
            .args(["--format", "json"])
            .output()
            .expect("run active");
        assert!(
            written.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&written.stderr)
        );
        let envelope: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&trace).expect("read")).expect("json");
        let hash = envelope["result"].as_str().expect("hash").to_string();
        let steps = envelope["payload"]["steps"].as_array().expect("steps");
        assert!(steps.len() > 4, "{name}: {:?}", steps.len());
        let identities: std::collections::HashSet<&str> = steps
            .iter()
            .filter_map(|step| step["identity"].as_str())
            .collect();
        assert_eq!(identities.len(), steps.len(), "{name} identities unique");

        let replayed = active()
            .args(["debug", "--from"])
            .arg(&trace)
            .args(["--trace-replay", "--expect", &hash])
            .output()
            .expect("run active");
        assert!(
            replayed.status.success(),
            "{name} replay: {}",
            String::from_utf8_lossy(&replayed.stderr)
        );
    }
}

#[test]
fn lp51_trace_replays_a_value_deeper_than_the_json_default_limit() {
    let dir = trace_dir("deep");
    let doc = dir.join("deep.active");
    // The parser caps one expression at 64 levels, so build a 60-deep
    // array and wrap it in 100 table bindings: the evaluated value is
    // 160 deep (below the 256 budget) but past serde_json's 128-level
    // text default.
    let depth = 160;
    let mut source = format!("v0 = {}1{}\n", "[".repeat(60), "]".repeat(60));
    for index in 1..=100 {
        source.push_str(&format!("v{index} = {{ x = v{} }}\n", index - 1));
    }
    std::fs::write(&doc, source).expect("doc");
    let trace = dir.join("deep.json");
    let written = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    // The summary is shallow; do not re-parse the deep envelope here.
    let summary: serde_json::Value = serde_json::from_slice(&written.stdout).expect("summary json");
    let hash = summary["trace"]["hash"].as_str().expect("hash").to_string();
    let replayed = active()
        .args(["debug", "--from"])
        .arg(&trace)
        .args(["--trace-replay", "--expect", &hash])
        .output()
        .expect("run active");
    assert!(
        replayed.status.success(),
        "a {depth}-deep legal value must replay: {}",
        String::from_utf8_lossy(&replayed.stderr)
    );
}

#[test]
fn lp51_trace_write_needs_apply_authority() {
    let dir = trace_dir("apply");
    let doc = dir.join("doc.active");
    let trace = dir.join("trace.json");
    std::fs::write(&doc, "port = 8080\n").expect("doc");
    let refused = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--capability", "evaluate", "--capability", "inspect"])
        .output()
        .expect("run active");
    assert!(!refused.status.success(), "a write needs apply");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("E049"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(!trace.exists(), "no trace may be written without apply");
    // The envelope grants inspect, so the producer must hold it too.
    let no_inspect = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--capability", "evaluate", "--capability", "apply"])
        .output()
        .expect("run active");
    assert!(!no_inspect.status.success(), "the grant needs inspect");
    assert!(
        String::from_utf8_lossy(&no_inspect.stderr).contains("E049"),
        "{}",
        String::from_utf8_lossy(&no_inspect.stderr)
    );
    assert!(!trace.exists());
    let allowed = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args([
            "--capability",
            "evaluate",
            "--capability",
            "inspect",
            "--capability",
            "apply",
        ])
        .output()
        .expect("run active");
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(trace.exists(), "apply authority writes the trace");
}

#[test]
fn lp51_trace_replay_rejects_v2_shape_defects() {
    let dir = trace_dir("shape");
    let doc = dir.join("doc.active");
    let trace = dir.join("trace.json");
    std::fs::write(&doc, "port = 8080\n").expect("doc");
    let written = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(written.status.success());
    let original: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&trace).expect("read")).expect("json");

    let mut cases: Vec<(&str, serde_json::Value, &str)> = Vec::new();

    // A malformed sender key id is E043 in the shipped gate.
    let mut invalid_kid = original.clone();
    invalid_kid["sender"] = serde_json::json!({
        "id": "agent://peer",
        "key": "bad#key",
        "signature": "0".repeat(128),
    });
    invalid_kid["receipt"]["attenuation"]["by"] = serde_json::json!("agent://peer");
    cases.push(("kid", invalid_kid, "valid key id"));

    // With a sender, `by` must equal sender.id (not `local`).
    let mut wrong_by = original.clone();
    wrong_by["sender"] = serde_json::json!({ "id": "agent://peer" });
    cases.push(("by", wrong_by, "must equal sender.id"));

    // A malformed receipt profile is not the same as an absent one.
    let mut malformed_profile = original.clone();
    malformed_profile["receipt"]["profile"] = serde_json::json!(5);
    cases.push((
        "receipt-profile",
        malformed_profile,
        "profile must be a string",
    ));

    // The v2 profile and legacy capability are one closed set.
    let mut disagree = original.clone();
    disagree["profile"] = serde_json::json!("trusted");
    disagree["capability"] = serde_json::json!("strict");
    cases.push(("profile", disagree, "disagree"));

    // The envelope has a closed top-level shape.
    let mut unknown = original.clone();
    unknown["unexpected"] = serde_json::json!(true);
    cases.push(("unknown", unknown, "unknown top-level member"));

    let mut unknown_receipt = original.clone();
    unknown_receipt["receipt"]["unexpected"] = serde_json::json!(true);
    cases.push(("receipt", unknown_receipt, "unknown member"));

    for (name, envelope, expected) in cases {
        let path = dir.join(format!("{name}.json"));
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&envelope).expect("json"),
        )
        .expect("write");
        let out = active()
            .args(["debug", "--from"])
            .arg(&path)
            .args(["--trace-replay"])
            .output()
            .expect("run active");
        assert!(!out.status.success(), "{name} must be refused");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected),
            "{name}: expected `{expected}` in {stderr}"
        );
    }
}

#[test]
fn lp51_trace_does_not_leak_a_secret_used_as_a_key() {
    let dir = trace_dir("secret-key");
    let doc = dir.join("doc.active");
    let trace = dir.join("trace.json");
    std::fs::write(&doc, "hunter2KEY = 1\ntoken = secret(\"hunter2KEY\")\n").expect("doc");
    let written = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let text = std::fs::read_to_string(&trace).expect("read");
    assert!(
        !text.contains("hunter2KEY"),
        "a trace leaked a secret used as a key"
    );
}

#[test]
fn effects_why_shows_include_loser_effects_as_unknown() {
    let dir = trace_dir("why-include");
    let lib_a = dir.join("lib_a.active");
    let lib_b = dir.join("lib_b.active");
    let main = dir.join("main.active");
    // Two include sources conflict; the first wins with a plain value,
    // and the second's secret is the include loser (unknown effects).
    std::fs::write(&lib_a, "token = \"plain\"\n").expect("lib a");
    std::fs::write(&lib_b, "token = secret(\"include-secret\")\n").expect("lib b");
    std::fs::write(
        &main,
        "include \"lib_a.active\"\ninclude \"lib_b.active\"\n",
    )
    .expect("main");
    let out = active()
        .args(["why", "token"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let losers = report["losers"].as_array().expect("losers array");
    let include = losers
        .iter()
        .find(|loser| loser["kind"] == "include")
        .expect("an include loser");
    assert_eq!(include["effects"], "unknown");
    assert!(
        include["label"]
            .as_str()
            .unwrap_or("")
            .contains("lib_b.active"),
        "{include}"
    );
    assert_eq!(include["line"], 1);
    // The plain first include wins; the second's secret is not in the
    // winner's effects.
    let set = report["effects"]["set"].as_array().expect("winner set");
    assert!(
        !set.iter().any(|name| name == "contains-secret"),
        "{report}"
    );
}

#[test]
fn effects_marker_only_secret_passes_the_inspect_boundary() {
    // M1: a material value that is exactly the marker is already
    // redacted; inspect must emit it instead of a false E053 refusal.
    let dir = trace_dir("marker-only-boundary");
    let main = dir.join("main.active");
    std::fs::write(&main, "a = secret(\"***SECRET***\")\n").expect("main");
    let out = active()
        .args(["inspect", "--from"])
        .arg(&main)
        .args(["--path", "a", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    assert_eq!(report["value"], "***SECRET***", "{report}");
    let set = report["effects"]["set"].as_array().expect("effects set");
    assert!(
        set.iter().any(|name| name == "contains-secret"),
        "the marker-only value is still material: {report}"
    );
}

#[test]
fn effects_why_keeps_a_displaced_include_loser() {
    // M3: a local value that displaced an include leaf must still show
    // the include loser with unknown effects and its attribution, while
    // the local winner stays untainted.
    let dir = trace_dir("why-local-shadow");
    let lib = dir.join("lib5.active");
    let main = dir.join("main5.active");
    std::fs::write(&lib, "z = secret(\"z5secret\")\n").expect("lib");
    std::fs::write(&main, "include \"lib5.active\"\nz = \"localz\"\n").expect("main");
    let out = active()
        .args(["why", "z"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let losers = report["losers"].as_array().expect("losers array");
    assert_eq!(losers.len(), 1, "{report}");
    assert_eq!(losers[0]["kind"], "include", "{report}");
    assert_eq!(losers[0]["effects"], "unknown", "{report}");
    assert!(
        losers[0]["label"]
            .as_str()
            .unwrap_or("")
            .contains("lib5.active"),
        "{report}"
    );
    let set = report["effects"]["set"].as_array().expect("winner set");
    assert!(
        !set.iter()
            .any(|name| name == "contains-secret" || name == "came-from-include"),
        "the local winner must not inherit the displaced include: {report}"
    );
}

#[test]
fn effects_why_attributes_a_nested_include_shadow_to_its_full_path() {
    // M-1: the loser for a shadow inside a body is keyed by the document
    // path, not the bare key; a same-named root key has no loser.
    let dir = trace_dir("why-nested-shadow");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "host = secret(\"nested-shadow-secret\")\n").expect("lib");
    std::fs::write(
        &main,
        "t {\n  include \"lib.active\"\n  host = \"local\"\n}\nhost = \"root\"\n",
    )
    .expect("main");
    let out = active()
        .args(["why", "t.host"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let losers = report["losers"].as_array().expect("losers array");
    assert_eq!(losers.len(), 1, "{report}");
    assert_eq!(losers[0]["kind"], "include", "{report}");
    assert_eq!(losers[0]["effects"], "unknown", "{report}");
    assert!(
        losers[0]["label"]
            .as_str()
            .unwrap_or("")
            .contains("lib.active"),
        "{report}"
    );

    let out = active()
        .args(["why", "host"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let root: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    assert_eq!(
        root["losers"].as_array().expect("losers array").len(),
        0,
        "the root key has no include loser: {root}"
    );
    assert!(
        !root["effects"]["set"]
            .as_array()
            .expect("winner set")
            .iter()
            .any(|name| name == "came-from-include"),
        "the root winner is not include-attributed: {root}"
    );
}

#[test]
fn effects_why_alias_to_an_include_value_keeps_include_attribution() {
    // M-2: an alias to an include-provided value carries the target's
    // include bit and label; the env/secret closure stays the alias's own.
    let dir = trace_dir("why-alias-include");
    let lib = dir.join("lib2.active");
    let main = dir.join("main2.active");
    std::fs::write(&lib, "t = { b = env.T }\n").expect("lib");
    std::fs::write(&main, "include \"lib2.active\"\na = t.b\n").expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["why", "a"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let set = report["effects"]["set"].as_array().expect("winner set");
    assert!(set.iter().any(|name| name == "reads-env"), "{report}");
    assert!(
        set.iter().any(|name| name == "came-from-include"),
        "the alias keeps the target's include attribution: {report}"
    );
    assert!(
        report["effects"]["came-from-include"]
            .as_array()
            .expect("include labels")
            .iter()
            .any(|label| label.as_str().unwrap_or("").contains("lib2.active")),
        "{report}"
    );
    assert!(
        report["effects"]["reads-env"]
            .as_array()
            .expect("env names")
            .iter()
            .any(|name| name == "T"),
        "{report}"
    );
}

#[test]
fn effects_why_alias_uses_the_base_env_not_a_profile_secret() {
    // Direction A: the alias reads the base env value; the profile winner
    // at the target never flows through it. The include provenance is the
    // base target's.
    let dir = trace_dir("why-alias-base-a");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = { b = env.T }\n").expect("lib");
    std::fs::write(
        &main,
        "include \"lib.active\"\nactive_profile = \"prod\"\na = t.b\nprofile \"prod\" { t { b = secret(\"s3cr3t\") } }\n",
    )
    .expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["why", "a"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let set = report["effects"]["set"].as_array().expect("winner set");
    assert!(set.iter().any(|name| name == "reads-env"), "{report}");
    assert!(
        set.iter().any(|name| name == "came-from-include"),
        "the base include identity survives the profile override: {report}"
    );
    assert!(
        !set.iter()
            .any(|name| name == "contains-secret" || name == "came-from-profile"),
        "the profile winner does not flow through the alias: {report}"
    );
    // The include-sourced base loser at the overridden path also carries
    // its include identity.
    let out = active()
        .env("T", "envvalue")
        .args(["why", "t.b"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let winner: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let losers = winner["losers"].as_array().expect("losers");
    assert!(!losers.is_empty(), "the base loser is retained: {winner}");
    let loser_set = losers[0]["effects"]["set"].as_array().expect("loser set");
    assert!(loser_set.iter().any(|name| name == "reads-env"), "{winner}");
    assert!(
        loser_set.iter().any(|name| name == "came-from-include"),
        "the base include loser carries its identity: {winner}"
    );
    let out = active()
        .env("T", "envvalue")
        .args(["eval", "--path", "a"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("eval json");
    assert_eq!(value, serde_json::json!("envvalue"), "{value}");
}

#[test]
fn effects_why_alias_plain_base_carries_include_identity() {
    // Direction B (Bud round 4, option a): a plain base value carries the
    // include identity of its base path; the profile winner's secret does
    // not appear.
    let dir = trace_dir("why-alias-base-b");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = { b = \"plain\" }\n").expect("lib");
    std::fs::write(
        &main,
        "include \"lib.active\"\nactive_profile = \"prod\"\na = t.b\nprofile \"prod\" { t { b = secret(\"s3cr3t\") } }\n",
    )
    .expect("main");
    let out = active()
        .args(["why", "a"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let set = report["effects"]["set"].as_array().expect("winner set");
    assert_eq!(
        set,
        &vec![serde_json::json!("came-from-include")],
        "the plain base carries only its include identity: {report}"
    );
    assert!(
        report["effects"]["came-from-include"]
            .as_array()
            .expect("include labels")
            .iter()
            .any(|label| label.as_str().unwrap_or("").contains("lib.active")),
        "{report}"
    );
    assert!(
        !set.iter()
            .any(|name| name == "contains-secret" || name == "came-from-profile"),
        "the profile winner does not flow through the alias: {report}"
    );
    let out = active()
        .args(["eval", "--path", "a"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("eval json");
    assert_eq!(value, serde_json::json!("plain"), "{value}");
}

#[test]
fn effects_why_alias_keeps_include_provenance_without_a_profile() {
    // Control for direction A with the profile unselected.
    let dir = trace_dir("why-alias-base-a-noprofile");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = { b = env.T }\n").expect("lib");
    std::fs::write(&main, "include \"lib.active\"\na = t.b\n").expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["why", "a"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let set = report["effects"]["set"].as_array().expect("winner set");
    assert!(set.iter().any(|name| name == "reads-env"), "{report}");
    assert!(
        set.iter().any(|name| name == "came-from-include"),
        "{report}"
    );
}

#[test]
fn effects_why_alias_plain_base_carries_include_identity_without_a_profile() {
    // Control for direction B with the profile unselected (option a).
    let dir = trace_dir("why-alias-base-b-noprofile");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = { b = \"plain\" }\n").expect("lib");
    std::fs::write(&main, "include \"lib.active\"\na = t.b\n").expect("main");
    let out = active()
        .args(["why", "a"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    assert_eq!(
        report["effects"]["set"].as_array().expect("winner set"),
        &vec![serde_json::json!("came-from-include")],
        "{report}"
    );
}

#[test]
fn effects_inspect_alias_to_an_include_array_carries_include() {
    // M-1: the array container's include identity covers its elements.
    let dir = trace_dir("inspect-alias-array");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = [env.T]\n").expect("lib");
    std::fs::write(&main, "include \"lib.active\"\na = t\n").expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["inspect", "--from"])
        .arg(&main)
        .args(["--path", "a[0]", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    let set = report["effects"]["set"].as_array().expect("effects set");
    assert!(set.iter().any(|name| name == "reads-env"), "{report}");
    assert!(
        set.iter().any(|name| name == "came-from-include"),
        "the array element keeps its container's include identity: {report}"
    );
    assert!(
        report["effects"]["came-from-include"]
            .as_array()
            .expect("include labels")
            .iter()
            .any(|label| label.as_str().unwrap_or("").contains("lib.active")),
        "{report}"
    );
}

#[test]
fn effects_inspect_alias_to_an_include_array_of_tables_carries_include() {
    // M-1: the longest covering key still covers a nested array element.
    let dir = trace_dir("inspect-alias-array-table");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = [{ b = env.T }]\n").expect("lib");
    std::fs::write(&main, "include \"lib.active\"\na = t\n").expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["inspect", "--from"])
        .arg(&main)
        .args(["--path", "a[0].b", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    let set = report["effects"]["set"].as_array().expect("effects set");
    assert!(set.iter().any(|name| name == "reads-env"), "{report}");
    assert!(
        set.iter().any(|name| name == "came-from-include"),
        "{report}"
    );
}

#[test]
fn effects_inspect_direct_include_array_element_carries_include() {
    // M-1 direct case: the element path itself, with no alias.
    let dir = trace_dir("inspect-direct-array");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = [env.T]\n").expect("lib");
    std::fs::write(&main, "include \"lib.active\"\n").expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["inspect", "--from"])
        .arg(&main)
        .args(["--path", "t[0]", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    let set = report["effects"]["set"].as_array().expect("effects set");
    assert!(
        set.iter().any(|name| name == "came-from-include"),
        "the direct element path keeps its container's include identity: {report}"
    );
    assert!(
        report["effects"]["came-from-include"]
            .as_array()
            .expect("include labels")
            .iter()
            .any(|label| label.as_str().unwrap_or("").contains("lib.active")),
        "the direct element carries the include label: {report}"
    );
}

#[test]
fn effects_why_alias_keeps_include_provenance_under_a_patch() {
    // A patch at the target changes the value but never flows through
    // the alias's base-derived effects; the patched path itself is clean.
    let dir = trace_dir("why-alias-patched-target");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = { b = env.T }\n").expect("lib");
    std::fs::write(
        &main,
        "include \"lib.active\"\n@patch(\"t.b\", \"patched\")\na = t.b\n",
    )
    .expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["why", "a"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let set = report["effects"]["set"].as_array().expect("winner set");
    assert!(set.iter().any(|name| name == "reads-env"), "{report}");
    assert!(
        set.iter().any(|name| name == "came-from-include"),
        "{report}"
    );
    let out = active()
        .env("T", "envvalue")
        .args(["why", "t.b"])
        .arg(&main)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let patched: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    assert!(
        patched["effects"]["set"]
            .as_array()
            .expect("winner set")
            .is_empty(),
        "the patched literal has no effects: {patched}"
    );
}

#[test]
fn effects_inspect_profile_array_does_not_inherit_include() {
    // L-P45-F1: a profile winner owns the element; the include is a
    // loser and must not taint it.
    let dir = trace_dir("profile-array-no-include");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = [env.T]\n").expect("lib");
    std::fs::write(
        &main,
        "include \"lib.active\"\nactive_profile = \"prod\"\nprofile \"prod\" { t = [\"p\"] }\n",
    )
    .expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["inspect", "--from"])
        .arg(&main)
        .args(["--path", "t[0]", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    assert_eq!(
        report["effects"]["set"].as_array().expect("effects set"),
        &vec![serde_json::json!("came-from-profile")],
        "the profile winner does not inherit the include loser: {report}"
    );
}

#[test]
fn effects_inspect_profile_array_of_tables_does_not_inherit_include() {
    let dir = trace_dir("profile-array-table-no-include");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = [{ b = env.T }]\n").expect("lib");
    std::fs::write(
        &main,
        "include \"lib.active\"\nactive_profile = \"prod\"\nprofile \"prod\" { t = [{ b = \"p\" }] }\n",
    )
    .expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["inspect", "--from"])
        .arg(&main)
        .args(["--path", "t[0].b", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    assert_eq!(
        report["effects"]["set"].as_array().expect("effects set"),
        &vec![serde_json::json!("came-from-profile")],
        "{report}"
    );
}

#[test]
fn effects_inspect_profile_nested_array_does_not_inherit_include() {
    let dir = trace_dir("profile-nested-array-no-include");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    std::fs::write(&lib, "t = { arr = [env.T] }\n").expect("lib");
    std::fs::write(
        &main,
        "include \"lib.active\"\nactive_profile = \"prod\"\nprofile \"prod\" { t = { arr = [\"p\"] } }\n",
    )
    .expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["inspect", "--from"])
        .arg(&main)
        .args(["--path", "t.arr[0]", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    assert_eq!(
        report["effects"]["set"].as_array().expect("effects set"),
        &vec![serde_json::json!("came-from-profile")],
        "{report}"
    );
}

#[test]
fn effects_envelope_receipt_excludes_a_profile_won_include_array() {
    // L-P45-F1: the false include bit must not reach the v2 receipt union.
    let dir = trace_dir("receipt-profile-array");
    let lib = dir.join("lib.active");
    let main = dir.join("main.active");
    let envelope = dir.join("envelope.json");
    std::fs::write(&lib, "t = [env.T]\n").expect("lib");
    std::fs::write(
        &main,
        "active_mode = \"data\"\ninclude \"lib.active\"\nactive_profile = \"prod\"\nprofile \"prod\" { t = [\"p\"] }\n",
    )
    .expect("main");
    let out = active()
        .env("T", "envvalue")
        .args(["eval", "--envelope"])
        .arg(&envelope)
        .arg(&main)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&envelope).expect("envelope");
    let receipt: serde_json::Value = serde_json::from_slice(&bytes).expect("envelope json");
    let set = receipt["receipt"]["effects"]["set"]
        .as_array()
        .expect("receipt effects");
    assert!(
        !set.iter().any(|name| name == "came-from-include"),
        "the include loser must not reach the receipt: {receipt}"
    );
    assert!(
        set.iter().any(|name| name == "came-from-profile"),
        "{receipt}"
    );
}

#[test]
fn effects_why_shows_a_base_loser_env_effects() {
    let dir = trace_dir("why-base");
    let main = dir.join("main.active");
    std::fs::write(
        &main,
        "port = env.PORT\nactive_profile = \"prod\"\nprofile \"prod\" { port = 8080 }\n",
    )
    .expect("main");
    let out = active()
        .args(["why", "port"])
        .arg(&main)
        .args(["--format", "json"])
        .env("PORT", "9")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("why json");
    let losers = report["losers"].as_array().expect("losers array");
    let base = losers
        .iter()
        .find(|loser| loser["kind"] == "local" || loser["kind"] == "default")
        .expect("a base loser");
    let set = base["effects"]["set"].as_array().expect("loser set");
    assert!(
        set.iter().any(|name| name == "reads-env"),
        "the env-reading loser is visible: {base}"
    );
    assert_eq!(base["effects"]["reads-env"], serde_json::json!(["PORT"]));
    let winner = report["effects"]["set"].as_array().expect("winner set");
    assert!(
        !winner.iter().any(|name| name == "reads-env"),
        "the winner is not tainted: {report}"
    );
}

#[test]
fn gas_budget_explain_bill_sums_to_total() {
    let dir = trace_dir("gas-budget");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "port = 8080\nhost = \"example\"\n").expect("doc");
    let out = active()
        .args(["budget", "explain", "--from"])
        .arg(&doc)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("budget json");
    let gas = &report["gas"];
    assert_eq!(gas["unit"], "dp-unit");
    let total = gas["total"].as_u64().expect("gas total");
    assert_eq!(
        total,
        gas["parse"].as_u64().unwrap_or(0)
            + gas["resolve"].as_u64().unwrap_or(0)
            + gas["materialise"].as_u64().unwrap_or(0)
    );
    let bill = &gas["bill"];
    let ranked: u64 = bill["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|node| node["charged_units"].as_u64())
        .sum();
    assert_eq!(
        total,
        ranked
            + bill["parse"].as_u64().unwrap_or(0)
            + bill["resolve"].as_u64().unwrap_or(0)
            + bill["dynamic"].as_u64().unwrap_or(0)
            + bill["other"].as_u64().unwrap_or(0),
        "the bill sums to the total"
    );
    let text = active()
        .args(["budget", "explain", "--from"])
        .arg(&doc)
        .args(["--format", "text"])
        .output()
        .expect("run active");
    assert!(text.status.success());
    assert!(
        String::from_utf8_lossy(&text.stdout).contains("gas (dp-unit)"),
        "{}",
        String::from_utf8_lossy(&text.stdout)
    );
}

#[test]
fn gas_envelope_receipt_carries_the_reading() {
    let dir = trace_dir("gas-envelope");
    let doc = dir.join("data.active");
    let envelope_path = dir.join("envelope.json");
    std::fs::write(&doc, "active_mode = \"data\"\nport = 8080\n").expect("doc");
    let out = active()
        .args(["eval", "--envelope"])
        .arg(&envelope_path)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("read"))
            .expect("json");
    let gas = &envelope["receipt"]["gas"];
    let total = gas["total"].as_u64().expect("receipt gas total");
    assert!(total > 0, "{envelope}");
    assert_eq!(gas["bill"]["total"], total);
}

#[test]
fn gas_bill_redacts_env_secret_key_text() {
    let dir = trace_dir("gas-redaction");
    let doc = dir.join("data.active");
    let envelope_path = dir.join("envelope.json");
    std::fs::write(
        &doc,
        "active_mode = \"data\"\nk = secret(env.SECRETVAL)\nsecretvalue = 1\n",
    )
    .expect("doc");
    let out = active()
        .args(["eval", "--envelope"])
        .arg(&envelope_path)
        .arg(&doc)
        .env("SECRETVAL", "secretvalue")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("read"))
            .expect("json");
    let bill = &envelope["receipt"]["gas"]["bill"];
    assert!(
        !bill.to_string().contains("secretvalue"),
        "gas bill leaked an env-secret key: {bill}"
    );
}

#[test]
fn gas_failure_receipt_names_the_tripped_limit() {
    let dir = trace_dir("gas-overrun");
    let doc = dir.join("data.active");
    let envelope_path = dir.join("envelope.json");
    std::fs::write(
        &doc,
        "active_mode = \"data\"\nvalues = [1, 2, 3, 4, 5, 6, 7, 8]\n",
    )
    .expect("doc");
    let out = active()
        .args(["eval", "--envelope"])
        .arg(&envelope_path)
        .arg(&doc)
        .args(["--max-total-value-size", "10"])
        .output()
        .expect("run active");
    assert!(!out.status.success(), "X006 must fail the eval");
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("read"))
            .expect("json");
    assert_eq!(envelope["receipt"]["outcome"], "failed");
    let gas = &envelope["receipt"]["gas"];
    assert_eq!(gas["overrun"], true);
    assert_eq!(gas["limit_field"], "total_size");
    assert_eq!(gas["limit"], 10);
    assert_eq!(gas["bill"], "unknown");
}

#[test]
fn gas_envelope_matches_budget_explain_on_a_comprehension() {
    let dir = trace_dir("gas-expanded");
    let doc = dir.join("data.active");
    let envelope_path = dir.join("envelope.json");
    std::fs::write(
        &doc,
        "active_mode = \"data\"\nys = [x * 2 for x in [1, 2, 3]]\n",
    )
    .expect("doc");
    let written = active()
        .args(["eval", "--envelope"])
        .arg(&envelope_path)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("read"))
            .expect("json");
    let explained = active()
        .args(["budget", "explain", "--from"])
        .arg(&doc)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(explained.status.success());
    let budget: serde_json::Value = serde_json::from_slice(&explained.stdout).expect("budget json");
    for key in ["parse", "resolve"] {
        assert_eq!(
            envelope["receipt"]["gas"][key], budget["gas"][key],
            "envelope and budget explain disagree on {key}"
        );
    }
}

#[test]
fn effects_failed_envelope_reports_unknown() {
    let dir = trace_dir("effects-failed-envelope");
    let doc = dir.join("bad.active");
    let envelope_path = dir.join("envelope.json");
    std::fs::write(
        &doc,
        "active_mode = \"data\"\nschema = { port = Int }\nport = \"x\"\n",
    )
    .expect("doc");
    let out = active()
        .args(["eval", "--envelope"])
        .arg(&envelope_path)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "a schema violation fails the eval");
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("read"))
            .expect("json");
    assert_eq!(envelope["receipt"]["outcome"], "failed");
    assert_eq!(envelope["receipt"]["effects"], "unknown");
}

#[test]
fn effects_why_needs_evaluate_authority() {
    let dir = trace_dir("effects-why-auth");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "a = 1\nb = a\n").expect("doc");
    let refused = active()
        .args(["why", "b"])
        .arg(&doc)
        .args(["--capability", "inspect"])
        .output()
        .expect("run active");
    assert!(!refused.status.success(), "why evaluates for effects");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("E049"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let allowed = active()
        .args(["why", "b"])
        .arg(&doc)
        .args(["--capability", "evaluate"])
        .output()
        .expect("run active");
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
}

#[test]
fn effects_inspect_carries_env_and_secret_records() {
    let dir = trace_dir("effects-inspect");
    let env_doc = dir.join("env.active");
    std::fs::write(&env_doc, "port = env.PORT\ncopy = port\n").expect("env doc");
    let out = active()
        .args(["inspect", "--from"])
        .arg(&env_doc)
        .args(["--path", "copy", "--format", "json"])
        .env("PORT", "8080")
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    let set = report["effects"]["set"].as_array().expect("set");
    assert!(set.iter().any(|name| name == "reads-env"), "{report}");
    assert_eq!(report["effects"]["reads-env"], serde_json::json!(["PORT"]));

    let secret_doc = dir.join("secret.active");
    std::fs::write(&secret_doc, "token = secret(\"hunter2\")\ncopy = token\n").expect("doc");
    let out = active()
        .args(["inspect", "--from"])
        .arg(&secret_doc)
        .args(["--path", "copy", "--format", "json"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    let set = report["effects"]["set"].as_array().expect("set");
    assert!(set.iter().any(|name| name == "contains-secret"), "{report}");
    assert_eq!(report["value"], "***SECRET***");
}

#[test]
fn effects_envelope_receipt_carries_the_union() {
    let dir = trace_dir("effects-receipt");
    let doc = dir.join("data.active");
    let envelope_path = dir.join("envelope.json");
    std::fs::write(
        &doc,
        "active_mode = \"data\"\ntoken = secret(\"hunter2\")\ncopy = token\n",
    )
    .expect("doc");
    let out = active()
        .args(["eval", "--envelope"])
        .arg(&envelope_path)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("read"))
            .expect("envelope json");
    let set = envelope["receipt"]["effects"]["set"]
        .as_array()
        .expect("receipt effects set");
    assert!(
        set.iter().any(|name| name == "contains-secret"),
        "{envelope}"
    );
    let payload = serde_json::to_string(&envelope["payload"]).expect("payload");
    assert!(
        !payload.contains("hunter2"),
        "raw secret in payload: {payload}"
    );
}

#[test]
fn lp51_trace_replays_a_deep_multi_entry_walk() {
    // Three 200-deep chains: compact output is well under the receiver
    // cap, while pretty indentation grows with every nesting level. The
    // writer must stay compact (no pretty newlines).
    let dir = trace_dir("deep-multi");
    let doc = dir.join("deep.active");
    let mut source = String::new();
    for chain in 0..3 {
        source.push_str(&format!("c{chain}_0 = [1]\n"));
        for level in 1..=200 {
            source.push_str(&format!("c{chain}_{level} = [c{chain}_{}]\n", level - 1));
        }
    }
    std::fs::write(&doc, source).expect("doc");
    let trace = dir.join("deep.json");
    let written = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--trace"])
        .arg(&trace)
        .args(["--format", "json"])
        .output()
        .expect("run active");
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&written.stdout).expect("summary");
    let hash = summary["trace"]["hash"].as_str().expect("hash");
    let size = std::fs::metadata(&trace).expect("metadata").len();
    assert!(
        size < 258_097_152,
        "compact envelope {size} exceeds the receiver cap"
    );
    let text = std::fs::read_to_string(&trace).expect("read");
    assert!(
        !text.contains('\n'),
        "the trace envelope must be compact, not pretty-printed"
    );
    let replayed = active()
        .args(["debug", "--from"])
        .arg(&trace)
        .args(["--trace-replay", "--expect", hash])
        .output()
        .expect("run active");
    assert!(
        replayed.status.success(),
        "deep multi-entry replay: {}",
        String::from_utf8_lossy(&replayed.stderr)
    );
}

#[test]
fn lp51_trace_size_has_no_command_flag() {
    let dir = trace_dir("noflag");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "port = 8080\n").expect("doc");
    let out = active()
        .args(["debug", "--from"])
        .arg(&doc)
        .args(["--max-trace-bytes", "1"])
        .output()
        .expect("run active");
    assert_eq!(
        out.status.code(),
        Some(2),
        "the trace bound is a safety invariant, not a flag: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unexpected argument"), "{stderr}");
}

#[test]
fn graph_formats_redact_a_material_binding_name() {
    // SOLID-014: all four renderers and the why paths must show the
    // marker for a 2-byte secret used as a binding/path name.
    let f = fixture(
        "graph_secret.active",
        "let q7 = 1\na:\n  x: q7\n  q7: 2\ns = secret(\"q7\")\npublic = 3\n",
    );
    for format in ["text", "mermaid", "dot", "json"] {
        let out = active()
            .args(["graph", "--format", format])
            .arg(&f)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "{format}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(!body.contains("q7"), "{format} leaked: {body}");
        assert!(body.contains("***SECRET***"), "{format}: {body}");
    }
    let out = active()
        .args(["why", "a.x"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(!body.contains("q7"), "{body}");
    assert!(body.contains("a.***SECRET***"), "{body}");
}

#[test]
fn import_refuses_an_injected_quantity_unit() {
    // SOLID-020: a newline in the untrusted unit must not smuggle source.
    let f = fixture(
        "conv_import_unit.json",
        r#"{"ok":1,"q":{"$active.quantity":{"unit":"s\nb = 1","value":1.0}}}"#,
    );
    let out = active()
        .args(["import", "--from", "json"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(
        !out.status.success(),
        "an invalid unit must fail the import"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("E054"), "{stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("b = 1"),
        "injected source escaped: {stdout}"
    );
    // A hard import refusal withholds the source entirely.
    assert!(stdout.trim().is_empty(), "{stdout}");
}

#[test]
fn jsonschema_false_import_is_refused_at_the_cli() {
    let f = fixture("conv_false_schema.json", "false");
    let out = active()
        .args(["import", "--from", "jsonschema"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success(), "false schema must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("rejects every value"), "{stderr}");
    assert!(String::from_utf8_lossy(&out.stdout).trim().is_empty());
}
