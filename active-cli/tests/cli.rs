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

// ==================================================================
// L-P17 applied-state conformance bundles 0156-0160 (state harness)
// ==================================================================

const STATE_BUNDLE_IDS: [&str; 5] = [
    "0156-record-show",
    "0157-tampered-state",
    "0158-stale-state",
    "0159-secret-state",
    "0160-rollback-state",
];

const STATE_KID: &str = "fixture-state";

struct StTemp {
    path: PathBuf,
}

impl Drop for StTemp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn st_fresh_temp() -> StTemp {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "active-state-{}-{}-{}",
        std::process::id(),
        id,
        nanos
    ));
    std::fs::create_dir_all(&path).expect("create state temp dir");
    StTemp { path }
}

fn st_conformance_dir() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("conformance")
}

fn st_validate_rel(path: &str, what: &str) -> Result<(), String> {
    if path.is_empty() || path.contains('\\') || path.contains('\0') || path.starts_with('/') {
        return Err(format!("{what}: bad relative path spelling"));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(format!("{what}: drive-prefixed path"));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!("{what}: bad path component"));
        }
    }
    Ok(())
}

fn st_require_regular(path: &std::path::Path, what: &str) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path)
        .map_err(|error| format!("{what}: missing or unreadable: {error}"))?;
    if !meta.is_file() {
        return Err(format!("{what}: not a regular file"));
    }
    std::fs::read(path).map_err(|error| format!("{what}: unreadable: {error}"))
}

#[derive(Debug, Default)]
struct StStep {
    op: String,
    receipt: Option<String>,
    lockfile: Option<String>,
    env_file: Option<String>,
    envelope_trust: Option<String>,
    state: Option<String>,
    reason: Option<String>,
    allow_secret_hash: bool,
    mkdir: bool,
    trust_keys: bool,
    require_current: bool,
    source: Option<String>,
    destination: Option<String>,
    target: Option<String>,
    payload: Option<String>,
    expect_exit: i64,
    expect_stdout: Option<String>,
    expect_state: Option<String>,
    expect_codes: Vec<String>,
    forbid_substrings: Vec<String>,
}

struct StCase {
    kid: String,
    steps: Vec<StStep>,
}

fn st_string_field(
    table: &toml::value::Table,
    key: &str,
    what: &str,
) -> Result<Option<String>, String> {
    match table.get(key) {
        None => Ok(None),
        Some(toml::Value::String(text)) => {
            st_validate_rel(text, &format!("{what}.{key}"))?;
            Ok(Some(text.clone()))
        }
        Some(_) => Err(format!("{what}.{key} must be a string")),
    }
}

fn st_bool_field(table: &toml::value::Table, key: &str, what: &str) -> Result<bool, String> {
    match table.get(key) {
        None => Ok(false),
        Some(toml::Value::Boolean(value)) => Ok(*value),
        Some(_) => Err(format!("{what}.{key} must be a boolean")),
    }
}

fn st_string_array_field(
    table: &toml::value::Table,
    key: &str,
    what: &str,
) -> Result<Vec<String>, String> {
    match table.get(key) {
        None => Ok(Vec::new()),
        Some(toml::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    toml::Value::String(text) => out.push(text.clone()),
                    _ => return Err(format!("{what}.{key} entries must be strings")),
                }
            }
            Ok(out)
        }
        Some(_) => Err(format!("{what}.{key} must be an array of strings")),
    }
}

fn st_parse_case(path: &std::path::Path) -> Result<StCase, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("read statecase: {error}"))?;
    let value: toml::Value =
        toml::from_str(&text).map_err(|error| format!("statecase TOML: {error}"))?;
    let table = value
        .as_table()
        .ok_or_else(|| "statecase must be a TOML table".to_string())?;
    for key in table.keys() {
        if key != "kid" && key != "steps" {
            return Err(format!("unknown statecase field '{key}'"));
        }
    }
    let kid = match table.get("kid") {
        Some(toml::Value::String(kid)) if kid == STATE_KID => kid.clone(),
        Some(toml::Value::String(_)) => {
            return Err(format!("statecase kid must be exactly \"{STATE_KID}\""));
        }
        Some(_) => return Err("statecase kid must be a string".to_string()),
        None => return Err("statecase needs `kid`".to_string()),
    };
    let steps_value = table
        .get("steps")
        .ok_or_else(|| "statecase needs `steps`".to_string())?;
    let steps_array = steps_value
        .as_array()
        .ok_or_else(|| "statecase `steps` must be an array".to_string())?;
    if steps_array.is_empty() {
        return Err("statecase `steps` must be non-empty".to_string());
    }
    let mut steps = Vec::with_capacity(steps_array.len());
    for (index, item) in steps_array.iter().enumerate() {
        let what = format!("steps[{index}]");
        let step_table = item
            .as_table()
            .ok_or_else(|| format!("{what} must be a table"))?;
        let op = match step_table.get("op") {
            Some(toml::Value::String(op)) => op.clone(),
            Some(_) => return Err(format!("{what}.op must be a string")),
            None => return Err(format!("{what} needs `op`")),
        };
        let expect_fields = [
            "expect_exit",
            "expect_stdout",
            "expect_state",
            "expect_codes",
            "forbid_substrings",
        ];
        let allowed: Vec<&str> = match op.as_str() {
            "record" => {
                let mut keys = vec![
                    "op",
                    "receipt",
                    "lockfile",
                    "env_file",
                    "envelope_trust",
                    "state",
                    "reason",
                    "allow_secret_hash",
                    "mkdir",
                ];
                keys.extend(expect_fields);
                keys
            }
            "show" => {
                let mut keys = vec![
                    "op",
                    "state",
                    "trust_keys",
                    "lockfile",
                    "env_file",
                    "require_current",
                    "mkdir",
                ];
                keys.extend(expect_fields);
                keys
            }
            "write" => vec!["op", "target", "payload"],
            "tamper" | "restore" | "remove" => vec!["op", "target"],
            "copy" => vec!["op", "source", "destination"],
            other => return Err(format!("{what}.op '{other}' is not a statecase op")),
        };
        for key in step_table.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(format!("{what}: field '{key}' is not valid for op '{op}'"));
            }
        }
        let receipt = st_string_field(step_table, "receipt", &what)?;
        let lockfile = st_string_field(step_table, "lockfile", &what)?;
        let env_file = st_string_field(step_table, "env_file", &what)?;
        let envelope_trust = st_string_field(step_table, "envelope_trust", &what)?;
        let state = st_string_field(step_table, "state", &what)?;
        let source = st_string_field(step_table, "source", &what)?;
        let destination = st_string_field(step_table, "destination", &what)?;
        let target = st_string_field(step_table, "target", &what)?;
        let payload = st_string_field(step_table, "payload", &what)?;
        let expect_stdout = st_string_field(step_table, "expect_stdout", &what)?;
        let expect_state = st_string_field(step_table, "expect_state", &what)?;
        let reason = match step_table.get("reason") {
            None => None,
            Some(toml::Value::String(reason))
                if matches!(reason.as_str(), "genesis" | "apply" | "rollback") =>
            {
                Some(reason.clone())
            }
            Some(_) => {
                return Err(format!("{what}.reason must be genesis, apply, or rollback"));
            }
        };
        let mkdir_present = step_table.contains_key("mkdir");
        let mkdir = st_bool_field(step_table, "mkdir", &what)?;
        let allow_secret_hash = st_bool_field(step_table, "allow_secret_hash", &what)?;
        let trust_keys = st_bool_field(step_table, "trust_keys", &what)?;
        let require_current = st_bool_field(step_table, "require_current", &what)?;
        let expect_exit = match step_table.get("expect_exit") {
            None => 0,
            Some(toml::Value::Integer(value)) if (0..=2).contains(value) => *value,
            Some(_) => return Err(format!("{what}.expect_exit must be an integer in 0..=2")),
        };
        let expect_codes = st_string_array_field(step_table, "expect_codes", &what)?;
        let forbid_substrings = st_string_array_field(step_table, "forbid_substrings", &what)?;
        if matches!(op.as_str(), "record" | "show") && mkdir_present && lockfile.is_none() {
            return Err(format!("{what}: mkdir is only valid with lockfile"));
        }
        match op.as_str() {
            "record" if receipt.is_none() => {
                return Err(format!("{what}: record needs `receipt`"));
            }
            "write" if target.is_none() || payload.is_none() => {
                return Err(format!("{what}: write needs `target` and `payload`"));
            }
            "tamper" | "restore" | "remove" if target.is_none() => {
                return Err(format!("{what}: {op} needs `target`"));
            }
            "copy" if source.is_none() || destination.is_none() => {
                return Err(format!("{what}: copy needs `source` and `destination`"));
            }
            _ => {}
        }
        steps.push(StStep {
            op,
            receipt,
            lockfile,
            env_file,
            envelope_trust,
            state,
            reason,
            allow_secret_hash,
            mkdir,
            trust_keys,
            require_current,
            source,
            destination,
            target,
            payload,
            expect_exit,
            expect_stdout,
            expect_state,
            expect_codes,
            forbid_substrings,
        });
    }
    Ok(StCase { kid, steps })
}

fn st_lower_components(path: &str) -> Vec<String> {
    path.split('/').map(|part| part.to_lowercase()).collect()
}

fn st_contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn st_codes(stderr: &[u8]) -> std::collections::BTreeSet<String> {
    let text = String::from_utf8_lossy(stderr);
    let re = regex::Regex::new(r"(?m)^(?:.*:[0-9]+:[0-9]+: )?\[Error\] ([A-Z][0-9]{3}): ")
        .expect("anchored error pattern");
    re.captures_iter(&text)
        .map(|capture| capture[1].to_string())
        .collect()
}

fn st_initial_document_payload(bundle_id: &str) -> &'static str {
    if bundle_id == "0159-secret-state" {
        "document-secret.active"
    } else {
        "document-v1.active"
    }
}

fn st_check_payload_collisions(copied: &std::collections::BTreeSet<String>) -> Result<(), String> {
    let generated: std::collections::BTreeSet<String> = [
        "app.active",
        "trust.toml",
        "fixture.secret",
        "fixture.public",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let entries: Vec<(&String, Vec<String>)> = copied
        .iter()
        .map(|path| (path, st_lower_components(path)))
        .collect();
    for (path, components) in &entries {
        let lower = components.join("/");
        if generated.contains(&lower) {
            return Err(format!(
                "payload '{path}' collides with a runner-generated name"
            ));
        }
    }
    // A payload path nested under a runner-generated name (for example
    // `trust.toml/x`) needs that name to be a directory where the runner
    // writes a file: a collision in temp before anything is copied.
    for (path, components) in &entries {
        for generated_name in &generated {
            let generated_components: Vec<String> =
                generated_name.split('/').map(str::to_string).collect();
            let generated_prefix = generated_components.len() < components.len()
                && components.starts_with(&generated_components);
            let payload_prefix = components.len() < generated_components.len()
                && generated_components.starts_with(components);
            if generated_prefix || payload_prefix {
                return Err(format!(
                    "payload '{path}' conflicts with runner-generated name '{generated_name}' as file and directory"
                ));
            }
        }
    }
    for (index, (left_path, left_components)) in entries.iter().enumerate() {
        for (right_path, right_components) in entries.iter().skip(index + 1) {
            if left_components == right_components {
                return Err(format!(
                    "payload paths collide case-insensitively: '{left_path}' and '{right_path}'"
                ));
            }
            let left_prefix = left_components.len() < right_components.len()
                && right_components.starts_with(left_components);
            let right_prefix = right_components.len() < left_components.len()
                && left_components.starts_with(right_components);
            if left_prefix || right_prefix {
                return Err(format!(
                    "payload paths conflict as file and directory: '{left_path}' and '{right_path}'"
                ));
            }
        }
    }
    Ok(())
}

fn st_ensure_parent(path: &std::path::Path, what: &str) -> Result<(), String> {
    match path.parent() {
        Some(parent) if parent.is_dir() => Ok(()),
        _ => Err(format!(
            "{what}: destination parent directory does not exist"
        )),
    }
}

fn st_run_bundle(bundle_id: &str, case_path: &std::path::Path) -> Result<(), String> {
    let case = st_parse_case(case_path)?;
    let conformance = st_conformance_dir();
    let bundle_dir = conformance.join("state").join(bundle_id);
    let temp = st_fresh_temp();
    let temp_path = &temp.path;

    // Payload validation and collection (all before anything is copied or run).
    let initial_payload = st_initial_document_payload(bundle_id);
    let initial_bytes = st_require_regular(
        &bundle_dir.join(initial_payload),
        &format!("initial document payload {initial_payload}"),
    )?;
    let mut copied_paths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (index, step) in case.steps.iter().enumerate() {
        let what = format!("{bundle_id} step {index} ({})", step.op);
        if let Some(receipt) = &step.receipt {
            st_require_regular(&bundle_dir.join(receipt), &format!("{what} receipt"))?;
            copied_paths.insert(receipt.clone());
        }
        if let Some(payload) = &step.payload {
            st_require_regular(&bundle_dir.join(payload), &format!("{what} payload"))?;
            copied_paths.insert(payload.clone());
        }
        for (label, field) in [
            ("env_file", step.env_file.as_ref()),
            ("envelope_trust", step.envelope_trust.as_ref()),
        ] {
            if let Some(rel) = field {
                st_require_regular(&bundle_dir.join(rel), &format!("{what} {label}"))?;
                copied_paths.insert(rel.clone());
            }
        }
        if let Some(lockfile) = &step.lockfile {
            if step.mkdir {
                // mkdir=true creates a directory in temp instead of copying.
            } else {
                let source = bundle_dir.join(lockfile);
                match std::fs::symlink_metadata(&source) {
                    Ok(_) => {
                        st_require_regular(&source, &format!("{what} lockfile payload"))?;
                        copied_paths.insert(lockfile.clone());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        // The intended missing-lockfile step: literal name, no copy.
                    }
                    Err(error) => {
                        return Err(format!("{what} lockfile payload: unreadable: {error}"));
                    }
                }
            }
        }
        if let Some(expect_stdout) = &step.expect_stdout {
            st_require_regular(
                &bundle_dir.join(expect_stdout),
                &format!("{what} expect_stdout"),
            )?;
        }
        if let Some(expect_state) = &step.expect_state {
            st_require_regular(
                &bundle_dir.join(expect_state),
                &format!("{what} expect_state"),
            )?;
        }
    }
    st_check_payload_collisions(&copied_paths)?;

    // Copy the initial document to app.active.
    std::fs::write(temp_path.join("app.active"), &initial_bytes)
        .map_err(|error| format!("{bundle_id}: write app.active: {error}"))?;

    // Copy named payloads under their exact relative paths.
    for rel in &copied_paths {
        let bytes = st_require_regular(&bundle_dir.join(rel), &format!("payload {rel}"))?;
        let target = temp_path.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("{bundle_id}: create payload parent: {error}"))?;
        }
        std::fs::write(&target, &bytes)
            .map_err(|error| format!("{bundle_id}: copy payload {rel}: {error}"))?;
    }

    // Ephemeral keypair: keygen writes fixture.secret + fixture.public in
    // temp; the public half is read from fixture.public, never derived
    // from the secret and never logged.
    let keygen = Command::new(env!("CARGO_BIN_EXE_active"))
        .args(["keygen", "--out", "fixture"])
        .current_dir(temp_path)
        .output()
        .map_err(|error| format!("{bundle_id}: run keygen: {error}"))?;
    if !keygen.status.success() {
        return Err(format!(
            "{bundle_id}: keygen failed with status {:?}",
            keygen.status.code()
        ));
    }
    let public_bytes = st_require_regular(&temp_path.join("fixture.public"), "fixture.public")?;
    if public_bytes.len() != 64
        || !public_bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(format!(
            "{bundle_id}: fixture.public is not the Gate-0 64 lowercase hex format"
        ));
    }
    let public_hex =
        std::str::from_utf8(&public_bytes).map_err(|_| format!("{bundle_id}: fixture.public"))?;
    let trust_text = format!(
        "[[keys]]\nid = \"{}\"\npublic = \"{}\"\n",
        case.kid, public_hex
    );
    std::fs::write(temp_path.join("trust.toml"), trust_text.as_bytes())
        .map_err(|error| format!("{bundle_id}: write trust.toml: {error}"))?;

    // Execute steps in order.
    for (index, step) in case.steps.iter().enumerate() {
        let what = format!("{bundle_id} step {index} ({})", step.op);
        match step.op.as_str() {
            "record" | "show" => {
                if step.mkdir {
                    let lockfile = step
                        .lockfile
                        .as_ref()
                        .ok_or_else(|| format!("{what}: mkdir without lockfile"))?;
                    let dir = temp_path.join(lockfile);
                    if std::fs::symlink_metadata(&dir).is_ok() {
                        return Err(format!("{what}: mkdir target already exists"));
                    }
                    std::fs::create_dir_all(&dir)
                        .map_err(|error| format!("{what}: mkdir {lockfile}: {error}"))?;
                }
                let mut argv: Vec<String> = Vec::new();
                if step.op == "record" {
                    argv.push("state".into());
                    argv.push("record".into());
                    argv.push("app.active".into());
                    argv.push("--receipt".into());
                    argv.push(step.receipt.clone().expect("validated receipt"));
                    argv.push("--key".into());
                    argv.push("fixture.secret".into());
                    argv.push("--kid".into());
                    argv.push(case.kid.clone());
                    if let Some(state) = &step.state {
                        argv.push("--state".into());
                        argv.push(state.clone());
                    }
                    if let Some(lockfile) = &step.lockfile {
                        argv.push("--lockfile".into());
                        argv.push(lockfile.clone());
                    }
                    if let Some(env_file) = &step.env_file {
                        argv.push("--env-file".into());
                        argv.push(env_file.clone());
                    }
                    if let Some(envelope_trust) = &step.envelope_trust {
                        argv.push("--envelope-trust".into());
                        argv.push(envelope_trust.clone());
                    }
                    if let Some(reason) = &step.reason {
                        argv.push("--reason".into());
                        argv.push(reason.clone());
                    }
                    if step.allow_secret_hash {
                        argv.push("--allow-secret-hash".into());
                    }
                } else {
                    argv.push("state".into());
                    argv.push("show".into());
                    argv.push("app.active".into());
                    if let Some(state) = &step.state {
                        argv.push("--state".into());
                        argv.push(state.clone());
                    }
                    if step.trust_keys {
                        argv.push("--trust-keys".into());
                        argv.push("trust.toml".into());
                    }
                    if let Some(lockfile) = &step.lockfile {
                        argv.push("--lockfile".into());
                        argv.push(lockfile.clone());
                    }
                    if let Some(env_file) = &step.env_file {
                        argv.push("--env-file".into());
                        argv.push(env_file.clone());
                    }
                    if step.require_current {
                        argv.push("--require-current".into());
                    }
                }
                let output = Command::new(env!("CARGO_BIN_EXE_active"))
                    .args(&argv)
                    .current_dir(temp_path)
                    .output()
                    .map_err(|error| format!("{what}: run active: {error}"))?;
                let code = output.status.code().unwrap_or(-1);
                if i64::from(code) != step.expect_exit {
                    return Err(format!(
                        "{what}: exit {code}, expected {}; stdout_len={} stderr_len={}",
                        step.expect_exit,
                        output.stdout.len(),
                        output.stderr.len()
                    ));
                }
                if let Some(expect_stdout) = &step.expect_stdout {
                    let expected = std::fs::read(bundle_dir.join(expect_stdout))
                        .map_err(|error| format!("{what}: read expect_stdout: {error}"))?;
                    if output.stdout != expected {
                        return Err(format!(
                            "{what}: stdout differs from {expect_stdout} (got {} bytes, expected {} bytes)",
                            output.stdout.len(),
                            expected.len()
                        ));
                    }
                }
                let got_codes = st_codes(&output.stderr);
                let want_codes: std::collections::BTreeSet<String> =
                    step.expect_codes.iter().cloned().collect();
                if got_codes != want_codes {
                    return Err(format!(
                        "{what}: stderr code set {got_codes:?} != {want_codes:?}"
                    ));
                }
                for forbidden in &step.forbid_substrings {
                    let needle = forbidden.as_bytes();
                    if st_contains_bytes(&output.stdout, needle)
                        || st_contains_bytes(&output.stderr, needle)
                    {
                        return Err(format!("{what}: forbidden substring present in output"));
                    }
                }
                if let Some(expect_state) = &step.expect_state {
                    let expected = std::fs::read(bundle_dir.join(expect_state))
                        .map_err(|error| format!("{what}: read expect_state: {error}"))?;
                    let head_rel = step.state.as_deref().unwrap_or("app.active.state");
                    let actual = std::fs::read(temp_path.join(head_rel))
                        .map_err(|error| format!("{what}: read head {head_rel}: {error}"))?;
                    if actual != expected {
                        return Err(format!(
                            "{what}: state head differs from {expect_state} (got {} bytes, expected {} bytes)",
                            actual.len(),
                            expected.len()
                        ));
                    }
                }
            }
            "write" => {
                let target_rel = step.target.as_ref().expect("validated target");
                let payload_rel = step.payload.as_ref().expect("validated payload");
                let bytes = std::fs::read(temp_path.join(payload_rel))
                    .map_err(|error| format!("{what}: read payload {payload_rel}: {error}"))?;
                let target = temp_path.join(target_rel);
                if let Ok(meta) = std::fs::symlink_metadata(&target) {
                    if meta.is_dir() {
                        return Err(format!("{what}: write destination is a directory"));
                    }
                }
                st_ensure_parent(&target, &what)?;
                std::fs::write(&target, &bytes)
                    .map_err(|error| format!("{what}: write {target_rel}: {error}"))?;
            }
            "copy" => {
                let source_rel = step.source.as_ref().expect("validated source");
                let destination_rel = step.destination.as_ref().expect("validated destination");
                let source = temp_path.join(source_rel);
                let meta = std::fs::symlink_metadata(&source)
                    .map_err(|error| format!("{what}: copy source missing: {error}"))?;
                if !meta.is_file() {
                    return Err(format!("{what}: copy source is not a regular file"));
                }
                let bytes = std::fs::read(&source)
                    .map_err(|error| format!("{what}: read copy source: {error}"))?;
                let destination = temp_path.join(destination_rel);
                if let Ok(meta) = std::fs::symlink_metadata(&destination) {
                    if meta.is_dir() {
                        return Err(format!("{what}: copy destination is a directory"));
                    }
                }
                st_ensure_parent(&destination, &what)?;
                std::fs::write(&destination, &bytes)
                    .map_err(|error| format!("{what}: copy to {destination_rel}: {error}"))?;
            }
            "tamper" => {
                let target_rel = step.target.as_ref().expect("validated target");
                let target = temp_path.join(target_rel);
                let original = std::fs::read(&target)
                    .map_err(|error| format!("{what}: read tamper target: {error}"))?;
                let prefix = b"\"document_hash\":\"sha256:";
                let mut matches = Vec::new();
                let mut index = 0usize;
                while index + prefix.len() + 65 <= original.len() {
                    if original[index..].starts_with(prefix) {
                        let hex_start = index + prefix.len();
                        let hex = &original[hex_start..hex_start + 64];
                        if hex
                            .iter()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
                            && original[hex_start + 64] == b'"'
                        {
                            matches.push(hex_start);
                        }
                    }
                    index += 1;
                }
                if matches.len() != 1 {
                    return Err(format!(
                        "{what}: tamper requires exactly one document_hash match, found {}",
                        matches.len()
                    ));
                }
                let hex_start = matches[0];
                let mut bytes = original.clone();
                bytes[hex_start] = if bytes[hex_start] == b'0' { b'1' } else { b'0' };
                let mut orig = target.as_os_str().to_os_string();
                orig.push(".orig");
                std::fs::write(std::path::PathBuf::from(&orig), &original)
                    .map_err(|error| format!("{what}: save tamper original: {error}"))?;
                std::fs::write(&target, &bytes)
                    .map_err(|error| format!("{what}: write tampered bytes: {error}"))?;
            }
            "restore" => {
                let target_rel = step.target.as_ref().expect("validated target");
                let target = temp_path.join(target_rel);
                let mut orig = target.as_os_str().to_os_string();
                orig.push(".orig");
                let orig = std::path::PathBuf::from(orig);
                let bytes = std::fs::read(&orig)
                    .map_err(|error| format!("{what}: restore original missing: {error}"))?;
                std::fs::write(&target, &bytes)
                    .map_err(|error| format!("{what}: restore write: {error}"))?;
                std::fs::remove_file(&orig)
                    .map_err(|error| format!("{what}: restore remove original: {error}"))?;
            }
            "remove" => {
                let target_rel = step.target.as_ref().expect("validated target");
                let target = temp_path.join(target_rel);
                let meta = std::fs::symlink_metadata(&target)
                    .map_err(|error| format!("{what}: remove target missing: {error}"))?;
                if meta.is_dir() {
                    return Err(format!("{what}: remove target is a directory"));
                }
                if !meta.is_file() {
                    return Err(format!("{what}: remove target is not a regular file"));
                }
                std::fs::remove_file(&target)
                    .map_err(|error| format!("{what}: remove target: {error}"))?;
            }
            other => return Err(format!("{what}: unknown op '{other}'")),
        }
    }

    // Bundle-specific post-conditions.
    match bundle_id {
        "0156-record-show" => {
            let archive = temp_path.join("app.active.state.1");
            if std::fs::symlink_metadata(&archive).is_ok() {
                return Err("0156: genesis record must not create an archive".to_string());
            }
        }
        "0159-secret-state" => {
            for name in ["app.active.state", "app.active.state.sig"] {
                if std::fs::symlink_metadata(temp_path.join(name)).is_ok() {
                    return Err(format!("0159: refused record must not create {name}"));
                }
            }
            if let Ok(entries) = std::fs::read_dir(temp_path) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with("app.active.state.") {
                        return Err(format!(
                            "0159: refused record must not create archive {name}"
                        ));
                    }
                }
            }
        }
        "0160-rollback-state" => {
            let gen1 = std::fs::read(bundle_dir.join("expected/state-gen1.json"))
                .map_err(|error| format!("0160: read expected gen1: {error}"))?;
            let gen2 = std::fs::read(bundle_dir.join("expected/state-gen2.json"))
                .map_err(|error| format!("0160: read expected gen2: {error}"))?;
            let archive1 = std::fs::read(temp_path.join("app.active.state.1"))
                .map_err(|error| format!("0160: read archive .1: {error}"))?;
            let archive2 = std::fs::read(temp_path.join("app.active.state.2"))
                .map_err(|error| format!("0160: read archive .2: {error}"))?;
            if archive1 != gen1 {
                return Err("0160: archive .1 differs from the gen-1 head".to_string());
            }
            if archive2 != gen2 {
                return Err("0160: archive .2 differs from the gen-2 head".to_string());
            }
            let gen2_hash = format!("sha256:{}", active_core::provenance::sha256_hex(&archive2));
            let head_bytes = std::fs::read(temp_path.join("app.active.state"))
                .map_err(|error| format!("0160: read head: {error}"))?;
            let head: serde_json::Value = serde_json::from_slice(&head_bytes)
                .map_err(|error| format!("0160: parse head: {error}"))?;
            if head["previous_state"].as_str() != Some(gen2_hash.as_str()) {
                return Err("0160: previous_state must hash the gen-2 archive bytes".to_string());
            }
            let expected_gen2_hash =
                format!("sha256:{}", active_core::provenance::sha256_hex(&gen2));
            if gen2_hash != expected_gen2_hash {
                return Err("0160: archive hash disagrees with gen-2 expect_state".to_string());
            }
            if head["applied"]["reason"].as_str() != Some("rollback") {
                return Err("0160: gen-3 head reason must be rollback".to_string());
            }
            let history = head["history"]
                .as_array()
                .ok_or_else(|| "0160: history must be an array".to_string())?;
            let expected_history = [(2i64, "apply"), (1i64, "genesis")];
            if history.len() != expected_history.len() {
                return Err("0160: history length must be two".to_string());
            }
            for (entry, (generation, reason)) in history.iter().zip(expected_history.iter()) {
                if entry["generation"].as_i64() != Some(*generation)
                    || entry["reason"].as_str() != Some(*reason)
                {
                    return Err(
                        "0160: history entries must be [gen2 apply, gen1 genesis]".to_string()
                    );
                }
            }
        }
        _ => {}
    }
    Ok(())
}

#[test]
fn state_bundles_execute_all_five() {
    let conformance = st_conformance_dir();
    let manifest_text = std::fs::read_to_string(conformance.join("manifest.toml"))
        .expect("read conformance manifest");
    let manifest: toml::Value = toml::from_str(&manifest_text).expect("parse manifest TOML");
    let bundles = manifest
        .get("bundles")
        .and_then(toml::Value::as_array)
        .expect("manifest [[bundles]]");
    let mut state_bundles: Vec<(String, String)> = Vec::new();
    for bundle in bundles {
        let table = bundle.as_table().expect("bundle table");
        if table.get("surface").and_then(toml::Value::as_str) == Some("state") {
            let id = table
                .get("id")
                .and_then(toml::Value::as_str)
                .expect("bundle id")
                .to_string();
            let file = table
                .get("file")
                .and_then(toml::Value::as_str)
                .expect("bundle file")
                .to_string();
            let harness = table
                .get("harness")
                .and_then(toml::Value::as_str)
                .expect("bundle harness");
            assert_eq!(harness, "state", "bundle {id}: harness must be state");
            state_bundles.push((id, file));
        }
    }
    let ids: Vec<&str> = state_bundles.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(
        ids, STATE_BUNDLE_IDS,
        "manifest must carry exactly five state bundles in ascending order"
    );
    // Payload collision validation: a payload nested under (or equalling)
    // a runner-generated name is a bundle error before anything is copied
    // or run, while a clean payload set passes.
    let nested: std::collections::BTreeSet<String> =
        ["trust.toml/x".to_string()].into_iter().collect();
    assert!(
        st_check_payload_collisions(&nested).is_err(),
        "a payload nested under a runner-generated name must be a bundle error"
    );
    let equal: std::collections::BTreeSet<String> =
        ["app.active".to_string()].into_iter().collect();
    assert!(
        st_check_payload_collisions(&equal).is_err(),
        "a payload equalling a runner-generated name must be a bundle error"
    );
    let clean: std::collections::BTreeSet<String> =
        ["document-v1.active".to_string()].into_iter().collect();
    assert!(st_check_payload_collisions(&clean).is_ok());
    let mut executed = 0usize;
    for (id, file) in &state_bundles {
        let expected_file = format!("state/{id}.statecase");
        assert_eq!(
            file, &expected_file,
            "bundle {id}: unexpected manifest file"
        );
        let case_path = conformance.join(file);
        st_run_bundle(id, &case_path).unwrap_or_else(|error| panic!("state bundle {id}: {error}"));
        executed += 1;
    }
    assert_eq!(
        executed, 5,
        "exactly five state bundles (0156-0160) must execute"
    );
}

// ------------------------------------------------------------------
// Shared L-P17 named-test helpers
// ------------------------------------------------------------------

fn st_run(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_active"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run active binary")
}

fn st_write(dir: &std::path::Path, name: &str, contents: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write fixture");
    path
}

fn st_write_str(dir: &std::path::Path, name: &str, contents: &str) -> PathBuf {
    st_write(dir, name, contents.as_bytes())
}

fn st_sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", active_core::provenance::sha256_hex(bytes))
}

fn st_key(dir: &std::path::Path) -> String {
    let out = st_run(dir, &["keygen", "--out", "fixture"]);
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let public = std::fs::read(dir.join("fixture.public")).expect("fixture.public");
    assert_eq!(public.len(), 64, "fixture.public must be 64 hex bytes");
    assert!(
        public
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)),
        "fixture.public must be lowercase hex"
    );
    let hex = std::str::from_utf8(&public).expect("hex").to_string();
    let trust = format!("[[keys]]\nid = \"{STATE_KID}\"\npublic = \"{hex}\"\n");
    std::fs::write(dir.join("trust.toml"), trust.as_bytes()).expect("write trust");
    hex
}

fn st_state_path(dir: &std::path::Path, state: Option<&str>) -> PathBuf {
    dir.join(state.unwrap_or("app.active.state"))
}

fn st_head(dir: &std::path::Path, state: Option<&str>) -> serde_json::Value {
    let bytes = std::fs::read(st_state_path(dir, state)).expect("read state head");
    serde_json::from_slice(&bytes).expect("head JSON")
}

fn st_resign(dir: &std::path::Path, state: Option<&str>, kid: &str, extra: &[&str]) {
    let mut args: Vec<&str> = vec!["sign", "--force", "--key", "fixture.secret", "--kid", kid];
    args.extend_from_slice(extra);
    let state_rel = state.unwrap_or("app.active.state");
    args.push(state_rel);
    let out = st_run(dir, &args);
    assert!(
        out.status.success(),
        "resign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Build a v2 JSON receipt for `doc_text` with the same construction
/// tuple the gate uses (strict budget, no profile/schema unless given).
struct StReceipt {
    bytes: Vec<u8>,
    result: String,
}

fn st_make_receipt(
    doc_text: &str,
    env: &[(&str, &str)],
    profile_selector: Option<&str>,
    label: &str,
) -> StReceipt {
    let options = active_core::parser::ParseOptions::default();
    let (module, errors) = active_core::parser::parse_recovering(doc_text, "doc.active", options);
    assert!(
        errors.is_empty(),
        "receipt fixture document must parse: {:?}",
        errors
    );
    let mut engine = active_core::Engine::hermetic();
    engine.resilient = false;
    engine.envelope_gate = None;
    engine.capabilities = active_core::CapabilitySet::all();
    engine.budget = active_core::eval::Budget::strict();
    engine.profile_override = profile_selector.map(str::to_string);
    if !env.is_empty() {
        let map: std::collections::HashMap<String, String> = env
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect();
        engine = engine.with_env(map);
    }
    let (outcome, seeds) = engine.evaluate_collecting_seeds(&module);
    let (value, _diags) = match outcome {
        Ok(pair) => pair,
        Err(error) => panic!("receipt fixture document must evaluate: {error}"),
    };
    let profile = active_core::secret::SecretProfile::for_engine(&module, &engine, &seeds);
    assert!(
        !profile.truncated(),
        "receipt fixture document must not truncate the secret profile"
    );
    let redacted = active_core::convert::redact_value(&profile, &value).into_value();
    let tainted = active_core::envelope::payload_tainted(&redacted);
    let schema_version = active_core::envelope::document_schema_version(&module);
    let result = active_core::envelope::bound_content_hash(
        &redacted,
        schema_version.as_deref(),
        profile_selector,
        &active_core::eval::Budget::strict(),
        module.mode,
        Some(label),
        tainted,
    );
    let budget = serde_json::json!({
        "nodes": 100000i64,
        "depth": 256i64,
        "array_len": 100000i64,
        "keys": 100000i64,
        "wall_ms": 100i64,
        "value_size": 10000000i64,
        "total_size": 100000000i64,
    });
    let mut receipt = serde_json::Map::new();
    receipt.insert("outcome".into(), serde_json::json!("clean"));
    receipt.insert("result".into(), serde_json::json!(result));
    receipt.insert(
        "mode".into(),
        serde_json::json!(match module.mode {
            active_core::ir::Mode::Config => "config",
            active_core::ir::Mode::Data => "data",
        }),
    );
    receipt.insert("budget".into(), budget);
    if let Some(profile_selector) = profile_selector {
        receipt.insert("profile".into(), serde_json::json!(profile_selector));
    }
    if let Some(version) = &schema_version {
        receipt.insert("schema_version".into(), serde_json::json!(version));
    }
    let envelope = serde_json::json!({
        "version": "2.0.0",
        "profile": label,
        "tainted": tainted,
        "payload": serde_json::to_value(active_core::convert::value_to_json(&redacted))
            .expect("payload json"),
        "receipt": serde_json::Value::Object(receipt),
        "result": result,
    });
    let mut bytes = serde_json::to_vec_pretty(&envelope).expect("receipt bytes");
    bytes.push(b'\n');
    StReceipt { bytes, result }
}

fn st_record_args(extra: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = vec!["state".into(), "record".into(), "app.active".into()];
    if !extra.contains(&"--receipt") {
        args.push("--receipt".into());
        args.push("receipt.active".into());
    }
    args.extend([
        "--key".to_string(),
        "fixture.secret".to_string(),
        "--kid".to_string(),
        STATE_KID.to_string(),
    ]);
    args.extend(extra.iter().map(|arg| (*arg).to_string()));
    args
}

fn st_record(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let args = st_record_args(extra);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    st_run(dir, &refs)
}

fn st_show(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let mut args: Vec<&str> = vec!["state", "show", "app.active"];
    args.extend_from_slice(extra);
    st_run(dir, &args)
}

fn st_stderr_codes(output: &std::process::Output) -> std::collections::BTreeSet<String> {
    st_codes(&output.stderr)
}

fn st_stderr_lines(output: &std::process::Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(str::to_string)
        .collect()
}

/// Ordered (severity, code) pairs for the diagnostics actually printed on
/// stderr; ignores any bare error line's plain-IO form.
fn st_line_codes(lines: &[String]) -> Vec<(String, String)> {
    let re = regex::Regex::new(r"\[(Warning|Info|Hint|Error)\] ([A-Z][0-9]{3}):")
        .expect("diagnostic pattern");
    lines
        .iter()
        .filter_map(|line| {
            re.captures(line)
                .map(|c| (c[1].to_string(), c[2].to_string()))
        })
        .collect()
}

fn st_code_set(codes: &[&str]) -> std::collections::BTreeSet<String> {
    codes.iter().map(|code| (*code).to_string()).collect()
}

// ------------------------------------------------------------------
// Named tests: record recomputation and receipt mismatches
// ------------------------------------------------------------------

#[test]
fn state_record_recomputes_bound_hash() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let v1 = std::fs::read(
        st_conformance_dir()
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        st_conformance_dir()
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    st_write(dir, "app.active", &v1);
    st_write(dir, "receipt.active", &receipt_v1);
    st_key(dir);

    // Emitted bytes: stdout is canonical JSON + LF; the head is the
    // canonical re-serialisation of its parsed value.
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"state\":\"app.active.state\"}\n".as_slice()
    );
    let head_bytes = std::fs::read(dir.join("app.active.state")).expect("head");
    let parsed = active_core::state::parse_state_bytes(&head_bytes).expect("head parses");
    assert!(!parsed.version_unknown);
    assert!(active_core::state::is_canonical_state_bytes(&head_bytes));
    let artifact = parsed.artifact;
    let receipt_json: serde_json::Value =
        serde_json::from_slice(&receipt_v1).expect("receipt json");
    assert_eq!(
        artifact.applied.document_hash,
        receipt_json["result"].as_str().expect("result"),
        "record must recompute the receipt's bound hash from the document"
    );
    assert_eq!(artifact.applied.evaluation.budget_profile, "strict");
    assert_eq!(
        artifact.applied.evaluation.mode,
        active_core::ir::Mode::Config
    );
    assert!(artifact.applied.evaluation.profile.is_none());
    assert!(artifact.applied.evaluation.schema_version.is_none());
    assert!(!artifact.applied.evaluation.tainted);
    assert_eq!(artifact.applied.source_name, "app.active");
    assert_eq!(artifact.applier.kid, STATE_KID);
    assert_eq!(artifact.applier.path, "app.active.state");
    assert_eq!(artifact.applied.reason, active_core::state::Reason::Genesis);
    assert_eq!(artifact.history.len(), 0);
    assert!(!artifact.history_truncated);
    assert!(artifact.previous_state.is_none());
    assert!(artifact.receipt_sender.is_none());
    assert!(!artifact.secret_hash_allowed);

    // A changed document is recomputed and refused E044 before the lock:
    // nothing is written, no archive appears.
    st_write_str(dir, "app.active", "port = 5433\n");
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E044"]));
    // E044 refusal line: evaluation produced a profile, so the message is
    // the real authored text (redaction pass only).
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[Error] E044:"),
        "expected E044 refusal, got {stderr}"
    );
    assert_eq!(
        std::fs::read(dir.join("app.active.state")).expect("head"),
        head_bytes,
        "refused record must not touch the head"
    );
    assert!(
        std::fs::symlink_metadata(dir.join("app.active.state.1")).is_err(),
        "refused record must not write an archive"
    );
    // Restore and confirm the same record succeeds (the receipt still
    // matches the original document bytes' evaluated value).
    st_write(dir, "app.active", &v1);
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":2,\"state\":\"app.active.state\"}\n".as_slice()
    );
    let _gen2_head = std::fs::read(dir.join("app.active.state")).expect("head");
    let archive = std::fs::read(dir.join("app.active.state.1")).expect("archive");
    assert_eq!(archive, head_bytes, "archive holds the predecessor bytes");

    // Receipt budget shape E042 at step (3), before evaluation: 0,
    // negative, float, string, >i64::MAX, missing key, extra key.
    let budget_variants: Vec<(&str, serde_json::Value)> = vec![
        ("nodes", serde_json::json!(0i64)),
        ("nodes", serde_json::json!(-1i64)),
        ("nodes", serde_json::json!(1.5f64)),
        ("nodes", serde_json::json!("100000")),
        ("nodes", serde_json::json!(u64::MAX)),
        ("depth", serde_json::json!(0i64)),
        ("wall_ms", serde_json::json!(-5i64)),
        ("value_size", serde_json::json!(2.5f64)),
        ("total_size", serde_json::json!("x")),
    ];
    for (key, value) in budget_variants {
        let mut receipt = receipt_json.clone();
        receipt["receipt"]["budget"][key] = value;
        let bytes = serde_json::to_vec_pretty(&receipt).expect("bytes");
        st_write(dir, "receipt-bad.active", &bytes);
        st_write(dir, "app.active", &v1);
        let out = st_run(
            dir,
            &[
                "state",
                "record",
                "app.active",
                "--receipt",
                "receipt-bad.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{key} variant");
        assert!(out.stdout.is_empty(), "{key} variant");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E042"]),
            "{key} variant"
        );
    }
    // Missing and extra budget keys.
    let mut receipt = receipt_json.clone();
    receipt["receipt"]["budget"]
        .as_object_mut()
        .expect("budget object")
        .remove("depth");
    st_write(
        dir,
        "receipt-bad.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt-bad.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));
    let mut receipt = receipt_json.clone();
    receipt["receipt"]["budget"]["bogus"] = serde_json::json!(1i64);
    st_write(
        dir,
        "receipt-bad.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt-bad.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));

    // Budget-profile label E043 at step (3), last within the shape step:
    // absent label, outside the closed set, profile/capability
    // disagreement. The legacy capability alias alone is accepted.
    let label_variants: Vec<(&str, serde_json::Value, &str)> = vec![
        ("absent", serde_json::Value::Null, "E043"),
        ("bad-label", serde_json::json!("interactive"), "E043"),
        (
            "disagreement",
            serde_json::json!({"profile": "strict", "capability": "data"}),
            "E043",
        ),
    ];
    for (name, profile_value, code) in label_variants {
        let mut receipt = receipt_json.clone();
        match profile_value {
            serde_json::Value::Null => {
                let object = receipt.as_object_mut().expect("envelope object");
                object.remove("profile");
                object.remove("capability");
            }
            serde_json::Value::Object(map) => {
                let object = receipt.as_object_mut().expect("envelope object");
                for (key, value) in map {
                    object.insert(key.clone(), value.clone());
                }
            }
            other => {
                receipt["profile"] = other;
            }
        }
        let bytes = serde_json::to_vec_pretty(&receipt).expect("bytes");
        st_write(dir, "receipt-label.active", &bytes);
        let out = st_run(
            dir,
            &[
                "state",
                "record",
                "app.active",
                "--receipt",
                "receipt-label.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        assert_eq!(st_stderr_codes(&out), st_code_set(&[code]), "{name}");
    }
    // Legacy capability alias alone records, storing the label verbatim.
    let mut receipt = receipt_json.clone();
    let object = receipt.as_object_mut().expect("envelope object");
    object.remove("profile");
    object.insert("capability".into(), serde_json::json!("strict"));
    let bytes = serde_json::to_vec_pretty(&receipt).expect("bytes");
    st_write(dir, "receipt-alias.active", &bytes);
    st_write(dir, "app.active", &v1);
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt-alias.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
    );
    // This record extends the gen-2 state as an apply with the same
    // evaluated value.
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("app.active.state")).expect("head"))
            .expect("json");
    assert_eq!(
        head["applied"]["evaluation"]["budget_profile"]
            .as_str()
            .expect("label"),
        "strict"
    );

    // Warning order: receipt parse, document parse, document evaluation,
    // then stdout; and on a post-evaluation refusal the same diagnostics
    // precede the error line. The receipt is Active-syntax with a root
    // duplicate key (receipt-stage W011); the document has a duplicate
    // key (document parse W011) and an unresolved identifier
    // (evaluation W001).
    let warning_doc = "port = 1\nport = 1\nghost = missing_name\n";
    let warning_receipt = st_make_receipt(warning_doc, &[], None, "strict");
    let active_receipt = format!(
        "envelope = {{\n  version = \"2.0.0\",\n  profile = \"strict\",\n  tainted = false,\n  payload = {{ port = 1, ghost = null }},\n  result = \"{}\",\n  receipt = {{\n    outcome = \"clean\",\n    result = \"{}\",\n    mode = \"config\",\n    budget = {{ nodes = 100000, depth = 256, array_len = 100000, keys = 100000, wall_ms = 100, value_size = 10000000, total_size = 100000000 }}\n  }}\n}}\nextra = 1\nextra = 2\n",
        warning_receipt.result, warning_receipt.result
    );
    let fresh = st_fresh_temp();
    st_write_str(&fresh.path, "app.active", warning_doc);
    st_write_str(&fresh.path, "receipt.active", &active_receipt);
    st_key(&fresh.path);
    let out = st_record(&fresh.path, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = st_stderr_lines(&out);
    let codes: Vec<String> = st_line_codes(&lines)
        .into_iter()
        .map(|(_, code)| code)
        .collect();
    assert_eq!(
        codes,
        vec!["W011", "W011", "W001"],
        "warning production order must be receipt parse, document parse, document evaluation: {lines:?}"
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"state\":\"app.active.state\"}\n".as_slice()
    );
    // Post-evaluation refusal: mode mismatch carries the same diagnostics
    // before the error line.
    let data_receipt = st_make_receipt(warning_doc, &[], None, "strict");
    let mut data_json: serde_json::Value =
        serde_json::from_slice(&data_receipt.bytes).expect("json");
    data_json["receipt"]["mode"] = serde_json::json!("data");
    let bytes = serde_json::to_vec_pretty(&data_json).expect("bytes");
    st_write_str(
        &fresh.path,
        "receipt-data.active",
        String::from_utf8(bytes).expect("utf8").as_str(),
    );
    std::fs::remove_file(fresh.path.join("app.active.state")).expect("remove head");
    std::fs::remove_file(fresh.path.join("app.active.state.sig")).expect("remove sidecar");
    let out = st_run(
        &fresh.path,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt-data.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let lines = st_stderr_lines(&out);
    let codes: Vec<String> = st_line_codes(&lines)
        .into_iter()
        .map(|(_, code)| code)
        .collect();
    assert_eq!(
        codes,
        vec!["W011", "W001", "E044"],
        "stored diagnostics precede the post-evaluation error line: {lines:?}"
    );
}

// ------------------------------------------------------------------
// Named tests: unrelated receipts, senders, interactive label
// ------------------------------------------------------------------

#[test]
fn state_unrelated_receipt_is_e044() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let conformance = st_conformance_dir();
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    st_write(dir, "app.active", &v1);
    st_write(dir, "receipt-v1.active", &receipt_v1);
    st_key(dir);
    let receipt_json: serde_json::Value =
        serde_json::from_slice(&receipt_v1).expect("receipt json");

    let run_bad = |dir: &std::path::Path, receipt_name: &str, code: &str, needle: &str| {
        let out = st_run(
            dir,
            &[
                "state",
                "record",
                "app.active",
                "--receipt",
                receipt_name,
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{needle}");
        assert!(out.stdout.is_empty(), "{needle}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&[code]),
            "{needle}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(needle),
            "{needle}: expected the pairwise-winner message, got {stderr}"
        );
    };

    // An unrelated receipt (bound to different document bytes) is
    // refused: the recomputed bound hash does not reproduce it. The v2
    // receipt verifies against the v1 document.
    let receipt_v2 = std::fs::read(
        conformance
            .join("state")
            .join("0160-rollback-state")
            .join("receipt-v2.active"),
    )
    .expect("receipt-v2 payload");
    st_write(dir, "receipt-v2.active", &receipt_v2);
    run_bad(dir, "receipt-v2.active", "E044", "bound content hash");

    // Pairwise winners at step (6), first failure only: every later
    // check is made to fail as well, so each assertion proves the
    // earlier check wins.
    let wrong_hash = format!("sha256:{}", "0".repeat(64));
    let doc_pair = "active_profile = \"prod\"\nprofile \"prod\" { port = 9999 }\nport = 1\n";
    st_write_str(dir, "app.active", doc_pair);

    // mode beats taint, schema_version, hash, and payload.
    let mut receipt = receipt_json.clone();
    receipt["receipt"]["mode"] = serde_json::json!("data");
    receipt["tainted"] = serde_json::json!(true);
    receipt["receipt"]["schema_version"] = serde_json::json!("1.0.0");
    receipt["result"] = serde_json::json!(wrong_hash);
    receipt["receipt"]["result"] = serde_json::json!(wrong_hash);
    receipt["payload"]["port"] = serde_json::json!(9999);
    st_write(
        dir,
        "receipt-mode.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-mode.active",
        "E044",
        "receipt mode does not match",
    );

    // The document is evaluated under the RECEIPT's mode, not its own
    // parsed marker: a Data-mode document whose declared capabilities
    // omit evaluate would refuse E049 under Data evaluation, but with a
    // config-mode receipt it evaluates under config and reaches the
    // step-(6) mode mismatch E044.
    st_write_str(
        dir,
        "app.active",
        "active_mode = \"data\"\nactive_capabilities = [\"inspect\"]\nport = 5432\n",
    );
    run_bad(
        dir,
        "receipt-v1.active",
        "E044",
        "receipt mode does not match the document mode",
    );

    // taint beats schema_version, hash, and payload.
    st_write(dir, "app.active", &v1);
    let mut receipt = receipt_json.clone();
    receipt["tainted"] = serde_json::json!(true);
    receipt["receipt"]["schema_version"] = serde_json::json!("1.0.0");
    receipt["result"] = serde_json::json!(wrong_hash);
    receipt["receipt"]["result"] = serde_json::json!(wrong_hash);
    receipt["payload"]["port"] = serde_json::json!(9999);
    st_write(
        dir,
        "receipt-taint.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-taint.active",
        "E035",
        "envelope.tainted does not match",
    );

    // schema_version beats hash and payload.
    let mut receipt = receipt_json.clone();
    receipt["receipt"]["schema_version"] = serde_json::json!("1.0.0");
    receipt["result"] = serde_json::json!(wrong_hash);
    receipt["receipt"]["result"] = serde_json::json!(wrong_hash);
    receipt["payload"]["port"] = serde_json::json!(9999);
    st_write(
        dir,
        "receipt-schema.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-schema.active",
        "E044",
        "receipt schema_version does not match",
    );

    // profile-selector beats hash and payload.
    let selector_doc = "active_profile = \"prod\"\nprofile \"prod\" { port = 1 }\nport = 1\n";
    let selector_receipt = st_make_receipt(selector_doc, &[], None, "strict");
    let mut selector_json: serde_json::Value =
        serde_json::from_slice(&selector_receipt.bytes).expect("json");
    selector_json["result"] = serde_json::json!(wrong_hash);
    selector_json["receipt"]["result"] = serde_json::json!(wrong_hash);
    selector_json["payload"]["port"] = serde_json::json!(9999);
    st_write_str(dir, "app.active", selector_doc);
    st_write(
        dir,
        "receipt-selector.active",
        &serde_json::to_vec_pretty(&selector_json).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-selector.active",
        "E044",
        "receipt profile is absent but the document carries an active_profile selector",
    );

    // A computed selector (`active_profile = env.P`) is still an authored
    // document selector: a receipt minted without a `profile` member is
    // E044 exactly like the named form (with hash and payload wrong too).
    let computed_selector_doc =
        "active_profile = env.P\nprofile \"prod\" { port = 9999 }\nport = 1\n";
    let computed_receipt = st_make_receipt(computed_selector_doc, &[("P", "prod")], None, "strict");
    let mut computed_json: serde_json::Value =
        serde_json::from_slice(&computed_receipt.bytes).expect("json");
    computed_json["result"] = serde_json::json!(wrong_hash);
    computed_json["receipt"]["result"] = serde_json::json!(wrong_hash);
    computed_json["payload"]["port"] = serde_json::json!(1);
    st_write_str(dir, "app.active", computed_selector_doc);
    st_write(dir, "env.txt", b"P=prod\n");
    st_write(
        dir,
        "receipt-computed-selector.active",
        &serde_json::to_vec_pretty(&computed_json).expect("bytes"),
    );
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt-computed-selector.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--env-file",
            "env.txt",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E044"]));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(
            "receipt profile is absent but the document carries an active_profile selector"
        ),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The bound hash beats the payload comparison: both the result
    // digest and the payload are wrong, and the hash check wins.
    st_write(dir, "app.active", &v1);
    let mut receipt = receipt_json.clone();
    receipt["result"] = serde_json::json!(wrong_hash);
    receipt["receipt"]["result"] = serde_json::json!(wrong_hash);
    receipt["payload"]["port"] = serde_json::json!(9999);
    st_write(
        dir,
        "receipt-hash.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-hash.active",
        "E044",
        "envelope.result does not match the recomputed bound content hash",
    );

    // The payload comparison: the bound hash matches and only the
    // payload differs.
    let mut receipt = receipt_json.clone();
    receipt["payload"]["port"] = serde_json::json!(9999);
    st_write(
        dir,
        "receipt-payload.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-payload.active",
        "E044",
        "envelope.payload does not match the redacted evaluated value",
    );

    // The payload comparison is canonical JSON equality against the raw
    // envelope.payload: a non-canonical wire-key spelling or a blob
    // wrapper with an unknown member never round-trips into a match.
    let mut receipt = receipt_json.clone();
    receipt["payload"] = serde_json::json!({"\\port": 5432});
    st_write(
        dir,
        "receipt-payload-wirekey.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-payload-wirekey.active",
        "E044",
        "envelope.payload does not match the redacted evaluated value",
    );
    let mut receipt = receipt_json.clone();
    receipt["payload"] = serde_json::json!({
        "$active.blob": {
            "hash": format!("blake3:{}", "00".repeat(32)),
            "size": 0,
            "tainted": false,
            "media_type": "x",
            "extra": 1
        }
    });
    st_write(
        dir,
        "receipt-payload-blob-extra.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-payload-blob-extra.active",
        "E044",
        "envelope.payload does not match the redacted evaluated value",
    );

    // A receipt profile that names no document profile cannot bind: the
    // evaluator reports W002 and falls back to the base tree, and record
    // refuses profile-selector E044 rather than signing a state show
    // would immediately refuse as document-unverifiable.
    st_write(dir, "app.active", &v1);
    let mut receipt = receipt_json.clone();
    receipt["receipt"]["profile"] = serde_json::json!("ghost");
    st_write(
        dir,
        "receipt-ghost-profile.active",
        &serde_json::to_vec_pretty(&receipt).expect("bytes"),
    );
    run_bad(
        dir,
        "receipt-ghost-profile.active",
        "E044",
        "receipt profile does not resolve to a document profile",
    );
    assert!(
        std::fs::symlink_metadata(dir.join("app.active.state")).is_err(),
        "no refused record in this test may write a head"
    );

    // Receipt shape defects that need no secret access are judged at
    // step (3), after the document parse: a syntactically valid receipt
    // without an envelope table, or any non-object JSON root (array,
    // string, number, bool, null), does not beat a document parse
    // diagnostic and on a clean document is the step-(3) E042.
    let parse_doc = "x =\n";
    let doc_parse_dir = st_fresh_temp();
    st_write_str(&doc_parse_dir.path, "app.active", parse_doc);
    st_write_str(&doc_parse_dir.path, "receipt-active.active", "foo = 1\n");
    st_write(&doc_parse_dir.path, "receipt-json.active", b"[]\n");
    st_write(&doc_parse_dir.path, "receipt-json-null.active", b"null\n");
    st_key(&doc_parse_dir.path);
    for receipt_name in [
        "receipt-active.active",
        "receipt-json.active",
        "receipt-json-null.active",
    ] {
        let out = st_run(
            &doc_parse_dir.path,
            &[
                "state",
                "record",
                "app.active",
                "--receipt",
                receipt_name,
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{receipt_name}");
        assert!(out.stdout.is_empty(), "{receipt_name}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E002"]),
            "{receipt_name}: the document parse diagnostic beats the receipt shape: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // On a clean document the same three receipts are E042 at step (3).
    st_write_str(&doc_parse_dir.path, "app.active", "port = 5432\n");
    for receipt_name in [
        "receipt-active.active",
        "receipt-json.active",
        "receipt-json-null.active",
    ] {
        let out = st_run(
            &doc_parse_dir.path,
            &[
                "state",
                "record",
                "app.active",
                "--receipt",
                receipt_name,
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{receipt_name}");
        assert!(out.stdout.is_empty(), "{receipt_name}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E042"]),
            "{receipt_name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            "[Error] E042: ***SECRET***\n",
            "{receipt_name}"
        );
        assert!(
            std::fs::symlink_metadata(doc_parse_dir.path.join("app.active.state")).is_err(),
            "{receipt_name}: a shape refusal writes no head"
        );
    }

    // A record evaluation failure prints the real redacted diagnostic
    // under the runtime-seed profile, never the bare marker, and writes
    // nothing.
    st_write_str(dir, "app.active", "bad = 1 + \"x\"\n");
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt-v1.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["T001"]));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("type error"),
        "the evaluation failure keeps its real message: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        std::fs::symlink_metadata(dir.join("app.active.state")).is_err(),
        "an evaluation failure writes no head"
    );

    // An oversize receipt's E029 reports the file's actual byte length,
    // not the bounded read's cap + 1.
    let big_receipt = vec![b' '; 2048];
    st_write(dir, "receipt-big.active", &big_receipt);
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt-big.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--max-input-bytes",
            "1024",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    // The parse-stage refusal line is no-profile suppressed; the code
    // and the refusal itself are what surface (the trip message carries
    // the actual file length internally, never the cap + 1 read).
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E029"]));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        "[Error] E029: ***SECRET***\n"
    );
    assert!(std::fs::symlink_metadata(dir.join("app.active.state")).is_err());
}

#[test]
fn state_sender_is_verified() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let conformance = st_conformance_dir();
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    st_write(dir, "app.active", &v1);
    st_write(dir, "receipt-v1.active", &receipt_v1);
    st_key(dir);
    let sender_key = active_core::sign::generate_secret_key().expect("sender key");
    let sender_public = active_core::sign::public_hex(&sender_key.verifying_key());
    let sender_kid = "sender-key-1";
    let sender_id = "agent://build-17";
    let receipt_json: serde_json::Value =
        serde_json::from_slice(&receipt_v1).expect("receipt json");
    let result = receipt_json["result"].as_str().expect("result").to_string();

    let sender_receipt = |sender: serde_json::Value| -> Vec<u8> {
        let mut receipt = receipt_json.clone();
        receipt["sender"] = sender;
        serde_json::to_vec_pretty(&receipt).expect("bytes")
    };
    let signed_receipt = || -> Vec<u8> {
        let receipt_table: active_core::ir::Value = {
            let value = receipt_json["receipt"].clone();
            active_core::convert::json_value::json_to_value(&value).expect("receipt table")
        };
        let signature = active_core::envelope::sign_sender(
            &sender_key,
            sender_id,
            sender_kid,
            "2.0.0",
            &result,
            &active_core::envelope::receipt_digest(&receipt_table),
        )
        .expect("sign sender");
        sender_receipt(serde_json::json!({
            "id": sender_id,
            "key": sender_kid,
            "signature": signature,
        }))
    };

    let write_trust = |dir: &std::path::Path, body: &str| {
        st_write_str(dir, "trust.toml", body);
    };
    let trust_body = format!("[[keys]]\nid = \"{sender_kid}\"\npublic = \"{sender_public}\"\n");

    // A verified sender records; receipt_sender is the verified id copied
    // verbatim; the sender key id, public half, and signature are stored
    // nowhere in the state.
    write_trust(dir, &trust_body);
    st_write(dir, "receipt.active", &signed_receipt());
    let out = st_record(dir, &["--envelope-trust", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head_text =
        String::from_utf8_lossy(&std::fs::read(dir.join("app.active.state")).expect("head"))
            .into_owned();
    let head: serde_json::Value = serde_json::from_str(&head_text).expect("json");
    assert_eq!(
        head["applied"].get("receipt_sender"),
        None,
        "receipt_sender is a top-level member"
    );
    assert_eq!(
        head["receipt_sender"].as_str().expect("sender id"),
        sender_id
    );
    assert!(
        !head_text.contains(&sender_public),
        "public half never stored"
    );
    assert!(
        !head_text.contains("sender-key-1"),
        "sender key id never stored"
    );

    // Sender present without --envelope-trust is E045 at step (7).
    let fresh = st_fresh_temp();
    st_write(&fresh.path, "app.active", &v1);
    st_write(&fresh.path, "receipt.active", &signed_receipt());
    st_key(&fresh.path);
    let out = st_record(&fresh.path, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        st_stderr_codes(&out),
        st_code_set(&["E045"]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // An id-only sender is unverified by construction: E045 with and
    // without --envelope-trust, never recorded.
    for trust_arm in [false, true] {
        let dir_id = st_fresh_temp();
        st_write(&dir_id.path, "app.active", &v1);
        st_write(
            &dir_id.path,
            "receipt.active",
            &sender_receipt(serde_json::json!({ "id": sender_id })),
        );
        st_key(&dir_id.path);
        if trust_arm {
            write_trust(&dir_id.path, &trust_body);
        }
        let mut extra: Vec<&str> = Vec::new();
        if trust_arm {
            extra.push("--envelope-trust");
            extra.push("trust.toml");
        }
        let out = st_record(&dir_id.path, &extra);
        assert_eq!(out.status.code(), Some(1), "trust_arm={trust_arm}");
        assert!(out.stdout.is_empty());
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E045"]),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            std::fs::symlink_metadata(dir_id.path.join("app.active.state")).is_err(),
            "id-only sender must record nothing"
        );
        assert!(
            std::fs::symlink_metadata(dir_id.path.join("app.active.state.sig")).is_err(),
            "id-only sender must record nothing"
        );
    }

    // Validity failures are E045: unknown key, revoked key, bad
    // signature, signature bound to a different receipt digest.
    let unknown_trust = format!("[[keys]]\nid = \"other-key\"\npublic = \"{sender_public}\"\n");
    for (name, trust, receipt_bytes) in [
        ("unknown-key", unknown_trust.clone(), signed_receipt()),
        (
            "revoked",
            format!("revoked = [\"{sender_kid}\"]\n{trust_body}"),
            signed_receipt(),
        ),
        ("bad-signature", trust_body.clone(), {
            let mut receipt = receipt_json.clone();
            receipt["sender"] = serde_json::json!({
                "id": sender_id,
                "key": sender_kid,
                "signature": "00".repeat(64),
            });
            serde_json::to_vec_pretty(&receipt).expect("bytes")
        }),
        ("wrong-digest", trust_body.clone(), {
            let other_table: active_core::ir::Value = {
                let mut value = receipt_json["receipt"].clone();
                value["extra"] = serde_json::json!(true);
                active_core::convert::json_value::json_to_value(&value).expect("table")
            };
            let signature = active_core::envelope::sign_sender(
                &sender_key,
                sender_id,
                sender_kid,
                "2.0.0",
                &result,
                &active_core::envelope::receipt_digest(&other_table),
            )
            .expect("sign");
            sender_receipt(serde_json::json!({
                "id": sender_id,
                "key": sender_kid,
                "signature": signature,
            }))
        }),
    ] {
        let dir_case = st_fresh_temp();
        st_write(&dir_case.path, "app.active", &v1);
        st_write(&dir_case.path, "receipt.active", &receipt_bytes);
        st_key(&dir_case.path);
        write_trust(&dir_case.path, &trust);
        let out = st_record(&dir_case.path, &["--envelope-trust", "trust.toml"]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E045"]),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Shape defects are E043.
    let shape_variants: Vec<(&str, serde_json::Value)> = vec![
        ("sender-not-table", serde_json::json!("oops")),
        (
            "id-missing",
            serde_json::json!({"key": sender_kid, "signature": "00".repeat(64)}),
        ),
        ("id-empty", serde_json::json!({"id": ""})),
        ("id-whitespace", serde_json::json!({"id": "   "})),
        (
            "key-without-signature",
            serde_json::json!({"id": sender_id, "key": sender_kid}),
        ),
        (
            "signature-without-key",
            serde_json::json!({"id": sender_id, "signature": "00".repeat(64)}),
        ),
        (
            "signature-bad-hex",
            serde_json::json!({"id": sender_id, "key": sender_kid, "signature": "zz".repeat(64)}),
        ),
        (
            "signature-short",
            serde_json::json!({"id": sender_id, "key": sender_kid, "signature": "00".repeat(63)}),
        ),
    ];
    for (name, sender) in shape_variants {
        let dir_shape = st_fresh_temp();
        st_write(&dir_shape.path, "app.active", &v1);
        st_write(&dir_shape.path, "receipt.active", &sender_receipt(sender));
        st_key(&dir_shape.path);
        write_trust(&dir_shape.path, &trust_body);
        let out = st_record(&dir_shape.path, &["--envelope-trust", "trust.toml"]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E043"]),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Ordinary trust mode: a malformed entry-level agents value is never
    // type-checked and the record proceeds; a duplicate agents key is a
    // TOML parse error and is E032 at step (2a).
    for (name, body, expected_code) in [
        (
            "agents-non-array",
            format!("[[keys]]\nid = \"{sender_kid}\"\npublic = \"{sender_public}\"\nagents = \"oops\"\n"),
            None,
        ),
        (
            "agents-mixed-array",
            format!("[[keys]]\nid = \"{sender_kid}\"\npublic = \"{sender_public}\"\nagents = [1, \"a\"]\n"),
            None,
        ),
        (
            "agents-duplicate",
            format!(
                "[[keys]]\nid = \"{sender_kid}\"\npublic = \"{sender_public}\"\nagents = []\nagents = []\n"
            ),
            Some("E032"),
        ),
    ] {
        let dir_trust = st_fresh_temp();
        st_write(&dir_trust.path, "app.active", &v1);
        st_write(&dir_trust.path, "receipt.active", &signed_receipt());
        st_key(&dir_trust.path);
        write_trust(&dir_trust.path, &body);
        let out = st_record(&dir_trust.path, &["--envelope-trust", "trust.toml"]);
        match expected_code {
            None => assert!(
                out.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            ),
            Some(code) => {
                assert_eq!(out.status.code(), Some(1), "{name}");
                assert_eq!(
                    st_stderr_codes(&out),
                    st_code_set(&[code]),
                    "{name}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    // A tainted payload cannot be authorship-bound: a valid sender
    // signature over a tainted receipt refuses E043 at step (7) (live
    // envelope parity), recording nothing.
    let secret_receipt_bytes = std::fs::read(
        st_conformance_dir()
            .join("state")
            .join("0159-secret-state")
            .join("receipt-secret.active"),
    )
    .expect("receipt-secret payload");
    let secret_receipt_json: serde_json::Value =
        serde_json::from_slice(&secret_receipt_bytes).expect("json");
    let secret_table: active_core::ir::Value =
        active_core::convert::json_value::json_to_value(&secret_receipt_json["receipt"])
            .expect("receipt table");
    let secret_signature = active_core::envelope::sign_sender(
        &sender_key,
        sender_id,
        sender_kid,
        "2.0.0",
        secret_receipt_json["result"].as_str().expect("result"),
        &active_core::envelope::receipt_digest(&secret_table),
    )
    .expect("sign sender");
    let mut tainted_sender_receipt = secret_receipt_json.clone();
    tainted_sender_receipt["sender"] = serde_json::json!({
        "id": sender_id,
        "key": sender_kid,
        "signature": secret_signature,
    });
    let dir_tainted = st_fresh_temp();
    st_write(
        &dir_tainted.path,
        "app.active",
        &std::fs::read(
            st_conformance_dir()
                .join("state")
                .join("0159-secret-state")
                .join("document-secret.active"),
        )
        .expect("document-secret payload"),
    );
    st_write(
        &dir_tainted.path,
        "receipt.active",
        &serde_json::to_vec_pretty(&tainted_sender_receipt).expect("bytes"),
    );
    st_key(&dir_tainted.path);
    write_trust(&dir_tainted.path, &trust_body);
    let out = st_record(
        &dir_tainted.path,
        &["--envelope-trust", "trust.toml", "--allow-secret-hash"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        st_stderr_codes(&out),
        st_code_set(&["E043"]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(std::fs::symlink_metadata(dir_tainted.path.join("app.active.state")).is_err());

    // A verified sender id large enough that the canonical head would
    // exceed the fixed 4 MiB state read cap: record refuses E042 under
    // the lock before any archive, signing, or write (a head it could
    // not read back must never be minted). The receipt itself is over
    // the default parse cap, so --max-input-bytes admits it.
    let huge_id = "i".repeat(4 * 1024 * 1024 + 64);
    let huge_receipt = {
        let receipt_table: active_core::ir::Value = {
            let value = receipt_json["receipt"].clone();
            active_core::convert::json_value::json_to_value(&value).expect("receipt table")
        };
        let signature = active_core::envelope::sign_sender(
            &sender_key,
            &huge_id,
            sender_kid,
            "2.0.0",
            &result,
            &active_core::envelope::receipt_digest(&receipt_table),
        )
        .expect("sign sender");
        let mut receipt = receipt_json.clone();
        receipt["sender"] = serde_json::json!({
            "id": huge_id,
            "key": sender_kid,
            "signature": signature,
        });
        serde_json::to_vec_pretty(&receipt).expect("bytes")
    };
    let dir_huge = st_fresh_temp();
    st_write(&dir_huge.path, "app.active", &v1);
    st_write(&dir_huge.path, "receipt.active", &signed_receipt());
    st_key(&dir_huge.path);
    write_trust(&dir_huge.path, &trust_body);
    // A normal gen-1 predecessor so the over-cap attempt would otherwise
    // write the gen-1 archive before publishing gen 2.
    let out = st_record(&dir_huge.path, &["--envelope-trust", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gen1_head = std::fs::read(dir_huge.path.join("app.active.state")).expect("head");
    st_write(&dir_huge.path, "receipt.active", &huge_receipt);
    let out = st_run(
        &dir_huge.path,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--envelope-trust",
            "trust.toml",
            "--max-input-bytes",
            "8388608",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        st_stderr_codes(&out),
        st_code_set(&["E042"]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(dir_huge.path.join("app.active.state")).expect("head"),
        gen1_head,
        "the over-cap refusal writes no head"
    );
    assert!(
        std::fs::symlink_metadata(dir_huge.path.join("app.active.state.1")).is_err(),
        "the over-cap refusal writes no archive"
    );
}

#[test]
fn state_budget_profile_agent_label_interactive() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    st_write_str(
        dir,
        "app.active",
        "active_profile = \"prod\"\nprofile \"prod\" { port = 9999 }\nport = 5432\n",
    );
    // Canonicalise first (a separate invocation; the gate argv itself
    // carries no other flag), then the gate route with the interactive
    // budget profile and the prod selector.
    let out = st_run(dir, &["fmt", "--write", "app.active"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = st_run(
        dir,
        &[
            "gate",
            "app.active",
            "--receipt",
            "receipt.active",
            "--budget-profile",
            "interactive",
            "--profile",
            "prod",
        ],
    );
    assert!(
        out.status.success(),
        "gate must accept the interactive fixture: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt_bytes = std::fs::read(dir.join("receipt.active")).expect("receipt");
    let receipt: serde_json::Value = serde_json::from_slice(&receipt_bytes).expect("receipt json");
    assert_eq!(
        receipt["profile"].as_str().expect("label"),
        "agent",
        "an interactive run's label is agent, never interactive"
    );
    assert_eq!(
        receipt["receipt"]["profile"].as_str().expect("selector"),
        "prod"
    );
    st_key(dir);
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("app.active.state")).expect("head"))
            .expect("json");
    let evaluation = &head["applied"]["evaluation"];
    assert_eq!(
        evaluation["budget_profile"].as_str().expect("label"),
        "agent",
        "the state stores the envelope label agent verbatim"
    );
    assert_eq!(
        evaluation["profile"].as_str().expect("selector"),
        "prod",
        "evaluation.profile is the receipt's document selector"
    );
    assert_eq!(
        evaluation["budget"], receipt["receipt"]["budget"],
        "the stored budget is the interactive resolved limits"
    );
    assert_ne!(
        evaluation["budget"],
        serde_json::json!({
            "nodes": 100000i64,
            "depth": 256i64,
            "array_len": 100000i64,
            "keys": 100000i64,
            "wall_ms": 100i64,
            "value_size": 10000000i64,
            "total_size": 100000000i64,
        }),
        "interactive limits differ from strict"
    );
    // Show recomputes stale:false under the stored tuple.
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );

    // A receipt whose label is "interactive" is refused E043 at step (3)
    // (outside the closed set), before evaluation.
    let mut bad = receipt.clone();
    bad["profile"] = serde_json::json!("interactive");
    bad["capability"] = serde_json::json!("interactive");
    let bytes = serde_json::to_vec_pretty(&bad).expect("bytes");
    st_write(dir, "receipt-bad.active", &bytes);
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt-bad.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        st_stderr_codes(&out),
        st_code_set(&["E043"]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A state head storing "interactive" (or the document selector
    // "prod") in budget_profile is malformed E042 at show step (4).
    for label in ["interactive", "prod"] {
        let head_bytes = std::fs::read(dir.join("app.active.state")).expect("head");
        let needle = "\"budget_profile\":\"agent\"";
        let text = String::from_utf8(head_bytes).expect("utf8 head");
        let replacement = format!("\"budget_profile\":\"{label}\"");
        let forged_text = text.replacen(needle, &replacement, 1);
        assert_ne!(forged_text, text, "{label}: forged label must differ");
        // Write the forged bytes and re-sign so the sidecar verifies and
        // show reaches step (4).
        let forged_state = format!("forged-{label}.active.state");
        std::fs::write(dir.join(&forged_state), forged_text.as_bytes()).expect("forged head");
        let out = st_run(
            dir,
            &[
                "sign",
                "--force",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
                &forged_state,
            ],
        );
        assert!(
            out.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = st_run(
            dir,
            &[
                "state",
                "show",
                "app.active",
                "--state",
                &forged_state,
                "--trust-keys",
                "trust.toml",
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{label}");
        assert!(out.stdout.is_empty(), "{label}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E042"]),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// ------------------------------------------------------------------
// Named tests: staleness recomputation and env files
// ------------------------------------------------------------------

#[test]
fn state_show_recomputes_staleness() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let conformance = st_conformance_dir();
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    st_write(dir, "app.active", &v1);
    st_write(dir, "receipt.active", &receipt_v1);
    st_key(dir);
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Current: exact shape, exit 0.
    let show = || st_show(dir, &["--trust-keys", "trust.toml"]);
    let out = show();
    assert!(out.status.success());
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
    assert!(out.stderr.is_empty());

    // Document stale: recomputed vs stored; --require-current exits 1
    // with the same stdout.
    let v2 = std::fs::read(
        conformance
            .join("state")
            .join("0158-stale-state")
            .join("document-v2.active"),
    )
    .expect("document-v2 payload");
    st_write(dir, "app.active", &v2);
    let out = show();
    assert!(out.status.success());
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(stale_json["stale"], serde_json::json!(true));
    assert_eq!(stale_json["lockfile"], serde_json::json!("not-recorded"));
    assert_eq!(stale_json["generation"], serde_json::json!(1));
    let stored = stale_json["document_hash"]["stored"]
        .as_str()
        .expect("stored");
    let recomputed = stale_json["document_hash"]["recomputed"]
        .as_str()
        .expect("recomputed");
    let head = st_head(dir, None);
    assert_eq!(
        stored,
        head["applied"]["document_hash"].as_str().expect("hash"),
        "the stored hash is the recorded document hash"
    );
    assert_ne!(stored, recomputed);
    let require = st_show(dir, &["--trust-keys", "trust.toml", "--require-current"]);
    assert_eq!(require.status.code(), Some(1));
    assert_eq!(require.stdout, out.stdout);
    assert_eq!(require.stderr, out.stderr);

    // A moved/renamed document with matching hash stays current:
    // source_name is informational only.
    st_write(dir, "moved.active", &v1);
    let out = st_run(
        dir,
        &[
            "state",
            "show",
            "moved.active",
            "--state",
            "app.active.state",
            "--trust-keys",
            "trust.toml",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );

    // A post-record selector naming a missing profile is
    // document-unverifiable, never stale or current.
    st_write_str(
        dir,
        "app.active",
        "active_profile = \"ghost\"\nport = 5432\n",
    );
    let out = show();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"document-unverifiable\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    let lines = st_stderr_lines(&out);
    let codes: Vec<String> = st_line_codes(&lines)
        .into_iter()
        .map(|(_, code)| code)
        .collect();
    assert_eq!(codes, vec!["W002"], "{lines:?}");
    // Mandatory sub-cases (recorded separately in the checkpoint):
    // pairwise (9a)-(9e) order, lockfile and schema-version staleness,
    // stored-profile null no-override, and warning stream ordering.
    state_show_staleness_pairs_subcases();
    state_show_staleness_lockfile_schema_subcases();
    state_show_staleness_selector_subcases();
    state_show_staleness_warning_subcases();
}

fn state_show_staleness_pairs_subcases() {
    // Pairwise (9a)-(9e) sub-order fixtures. Split into its own test to
    // keep each host focused; the checkpoint folds these under
    // state_show_recomputes_staleness and state_env_file_is_required_
    // when_named as recorded separately.
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let conformance = st_conformance_dir();
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    st_write(dir, "app.active", &v1);
    st_write(dir, "receipt.active", &receipt_v1);
    st_key(dir);

    // (9c) beats (9d): an evaluation failure wins over a missing stored
    // lockfile.
    st_write_str(dir, "active.lock", "lock-v1\n");
    let out = st_record(dir, &["--lockfile", "active.lock"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    st_write_str(dir, "app.active", "bad = 1 + \"x\"\n");
    std::fs::remove_file(dir.join("active.lock")).expect("remove lockfile");
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"document-unverifiable\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    let lines = st_stderr_lines(&out);
    assert!(
        st_line_codes(&lines).is_empty(),
        "the error-severity diagnostic is not also printed as an error line: {lines:?}"
    );

    // (9d) beats (9e): a missing stored lockfile is lockfile-unreadable
    // even while the document is also stale.
    st_write(dir, "app.active", &v2_doc());
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"lockfile-unreadable\",\"state\":\"unverifiable\"}\n".as_slice()
    );

    // (9a) beats (9b): an unreadable env-file wins over a name-set
    // mismatch (needs a state whose env_names are non-empty).
    let env_temp = st_fresh_temp();
    let env_doc = "port = env.PORT\n";
    let env_receipt = st_make_receipt(env_doc, &[("PORT", "5432")], None, "strict");
    st_write_str(&env_temp.path, "app.active", env_doc);
    st_write(&env_temp.path, "receipt.active", &env_receipt.bytes);
    st_write_str(&env_temp.path, "env1", "PORT=5432\nEXTRA=unread\n");
    st_key(&env_temp.path);
    let out = st_record(&env_temp.path, &["--env-file", "env1"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&env_temp.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!(["PORT"]),
        "only read names are recorded, unread extras excluded"
    );
    // (9a): malformed env-file beats the (9b) mismatch. The file also
    // carries an unread extra name, so an implementation that skipped
    // the malformed line would collect {PORT, EXTRA} != stored {PORT}
    // and report (9b); the (9a) reason must win.
    st_write_str(
        &env_temp.path,
        "envbad",
        "PORT=5432\nEXTRA=unread\nBROKEN LINE\n",
    );
    let out = st_show(
        &env_temp.path,
        &["--trust-keys", "trust.toml", "--env-file", "envbad"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"env-file-unreadable\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Error: malformed env-file at line 3"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // (9b): no --env-file with non-empty env_names is env-set-mismatch.
    let out = st_show(&env_temp.path, &["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"env-set-mismatch\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    // (9b): a supplied set missing a name is env-set-mismatch.
    st_write_str(&env_temp.path, "env2", "OTHER=x\n");
    let out = st_show(
        &env_temp.path,
        &["--trust-keys", "trust.toml", "--env-file", "env2"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"env-set-mismatch\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    // Matching set, changed value: staleness through the recomputed
    // hash under the stored tuple.
    st_write_str(&env_temp.path, "env3", "PORT=9999\n");
    let out = st_show(
        &env_temp.path,
        &["--trust-keys", "trust.toml", "--env-file", "env3"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(stale_json["stale"], serde_json::json!(true));
    assert_eq!(stale_json["lockfile"], serde_json::json!("not-recorded"));
    // Matching set (no extra) and value: current.
    st_write_str(&env_temp.path, "envport", "PORT=5432\n");
    let out = st_show(
        &env_temp.path,
        &["--trust-keys", "trust.toml", "--env-file", "envport"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );

    // An explicit --lockfile when no lockfile was recorded is not read
    // and claims nothing.
    let bare = st_fresh_temp();
    st_write(&bare.path, "app.active", &v1);
    st_write(&bare.path, "receipt.active", &receipt_v1);
    st_key(&bare.path);
    let out = st_record(&bare.path, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = st_show(
        &bare.path,
        &["--trust-keys", "trust.toml", "--lockfile", "missing.lock"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
}

fn v2_doc() -> Vec<u8> {
    std::fs::read(
        st_conformance_dir()
            .join("state")
            .join("0158-stale-state")
            .join("document-v2.active"),
    )
    .expect("document-v2 payload")
}

fn state_show_staleness_lockfile_schema_subcases() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let conformance = st_conformance_dir();
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    st_write(dir, "app.active", &v1);
    let receipt = st_make_receipt(
        "schema {\n  version = \"1.0.0\"\n}\nport = 5432\n",
        &[],
        None,
        "strict",
    );
    st_write(dir, "receipt.active", &receipt.bytes);
    st_key(dir);
    // Record the schema-versioned document.
    st_write_str(dir, "active.lock", "lock-v1\n");
    st_write_str(
        dir,
        "app.active",
        "schema {\n  version = \"1.0.0\"\n}\nport = 5432\n",
    );
    let out = st_record(dir, &["--lockfile", "active.lock"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(dir, None);
    assert_eq!(
        head["applied"]["evaluation"]["schema_version"]
            .as_str()
            .expect("schema"),
        "1.0.0"
    );
    let lockfile_hash = head["applied"]["lockfile_hash"]
        .as_str()
        .expect("lockfile hash")
        .to_string();
    assert_eq!(lockfile_hash, st_sha256(b"lock-v1\n"));

    // A changed schema_version is stale even when the value is
    // unchanged; the document_hash object shows stored vs recomputed.
    st_write_str(
        dir,
        "app.active",
        "schema {\n  version = \"1.1.0\"\n}\nport = 5432\n",
    );
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(stale_json["stale"], serde_json::json!(true));
    assert_eq!(stale_json["lockfile"], serde_json::json!("verified"));
    assert_ne!(
        stale_json["document_hash"]["recomputed"],
        stale_json["document_hash"]["stored"]
    );

    // Restore the document; edit the lockfile: lockfile-stale only.
    st_write_str(
        dir,
        "app.active",
        "schema {\n  version = \"1.0.0\"\n}\nport = 5432\n",
    );
    st_write_str(dir, "active.lock", "lock-v2\n");
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(stale_json["stale"], serde_json::json!(true));
    assert!(
        stale_json.get("document_hash").is_none(),
        "lockfile-stale only carries no document_hash object: {stale_json}"
    );
    assert_eq!(
        stale_json["lockfile"]["recomputed"]
            .as_str()
            .expect("recomputed"),
        st_sha256(b"lock-v2\n")
    );
    assert_eq!(
        stale_json["lockfile"]["stored"].as_str().expect("stored"),
        lockfile_hash
    );

    // Both stale: both objects.
    st_write(dir, "app.active", &v2_doc());
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert!(stale_json.get("document_hash").is_some());
    assert!(stale_json["lockfile"].get("recomputed").is_some());
    assert_eq!(stale_json["stale"], serde_json::json!(true));
    let require = st_show(dir, &["--trust-keys", "trust.toml", "--require-current"]);
    assert_eq!(require.status.code(), Some(1));
    assert_eq!(require.stdout, out.stdout);

    // Explicit --lockfile hash-match wins over the stale stored
    // lockfile: stale:false.
    st_write_str(dir, "moved.lock", "lock-v1\n");
    st_write_str(
        dir,
        "app.active",
        "schema {\n  version = \"1.0.0\"\n}\nport = 5432\n",
    );
    let out = st_show(
        dir,
        &["--trust-keys", "trust.toml", "--lockfile", "moved.lock"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"verified\",\"stale\":false}\n".as_slice()
    );

    // A lockfile outside the document directory stores the canonical
    // absolute path and show resolves it as-is.
    let dir_doc = st_fresh_temp();
    let dir_lock = st_fresh_temp();
    let v1_doc = std::fs::read(
        st_conformance_dir()
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    st_write(&dir_doc.path, "app.active", &v1_doc);
    let receipt = st_make_receipt("port = 5432\n", &[], None, "strict");
    st_write(&dir_doc.path, "receipt.active", &receipt.bytes);
    st_key(&dir_doc.path);
    let outside_lock = dir_lock.path.join("outside.lock");
    std::fs::write(&outside_lock, b"lock-v1\n").expect("outside lock");
    let outside_lock_str = outside_lock.to_str().expect("utf8").to_string();
    let out = st_record(&dir_doc.path, &["--lockfile", &outside_lock_str]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_doc.path, None);
    assert_eq!(
        head["applied"]["lockfile_path"]
            .as_str()
            .expect("stored path"),
        std::fs::canonicalize(&outside_lock)
            .expect("canonical lock")
            .to_str()
            .expect("utf8 canonical")
    );
    let out = st_show(&dir_doc.path, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"verified\",\"stale\":false}\n".as_slice()
    );
    std::fs::write(&outside_lock, b"lock-v2\n").expect("edit outside lock");
    let out = st_show(&dir_doc.path, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(stale_json["stale"], serde_json::json!(true));
    assert!(stale_json["lockfile"].get("recomputed").is_some());

    // Absolute-under-document lockfile spelling stores the canonical
    // relative remainder with '/' separators.
    let dir_under = st_fresh_temp();
    let _ = st_fixture_pair(&dir_under.path);
    std::fs::create_dir_all(dir_under.path.join("sub")).expect("sub dir");
    std::fs::write(dir_under.path.join("sub/active.lock"), b"lock-v1\n").expect("sub lock");
    let sub_lock_abs =
        std::fs::canonicalize(dir_under.path.join("sub/active.lock")).expect("canonical sub lock");
    let out = st_record(
        &dir_under.path,
        &["--lockfile", sub_lock_abs.to_str().expect("utf8")],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_under.path, None);
    assert_eq!(
        head["applied"]["lockfile_path"].as_str().expect("path"),
        "sub/active.lock"
    );

    // A `..` escape from the document directory stores the canonical
    // absolute path, never a `../` spelling.
    let parent_guard = st_fresh_temp();
    let child = parent_guard.path.join("child");
    std::fs::create_dir_all(&child).expect("child dir");
    let v1_doc = std::fs::read(
        st_conformance_dir()
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        st_conformance_dir()
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    st_write(&child, "app.active", &v1_doc);
    st_write(&child, "receipt.active", &receipt_v1);
    st_key(&child);
    std::fs::write(parent_guard.path.join("outside.lock"), b"lock-v1\n").expect("outside lock");
    let out = st_run(
        &child,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--lockfile",
            "../outside.lock",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&child, None);
    let stored_path = head["applied"]["lockfile_path"]
        .as_str()
        .expect("stored path")
        .to_string();
    assert!(
        std::path::Path::new(&stored_path).is_absolute(),
        "{stored_path}"
    );
    assert!(!stored_path.contains(".."), "{stored_path}");
    assert_eq!(
        stored_path,
        std::fs::canonicalize(parent_guard.path.join("outside.lock"))
            .expect("canonical outside")
            .to_str()
            .expect("utf8")
    );

    // A stored relative lockfile resolves against the DOCUMENT directory
    // (not cwd, not the state directory), including from another cwd.
    let docdir_guard = st_fresh_temp();
    let docdir = &docdir_guard.path;
    std::fs::create_dir_all(docdir.join("sub")).expect("sub");
    st_write(&docdir.join("sub"), "app.active", &v1_doc);
    std::fs::write(docdir.join("sub/active.lock"), b"lock-v1\n").expect("sub lock");
    st_write(&docdir.join("sub"), "receipt.active", &receipt_v1);
    st_key(docdir);
    let out = st_run(
        docdir,
        &[
            "state",
            "record",
            "sub/app.active",
            "--receipt",
            "sub/receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--lockfile",
            "sub/active.lock",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(docdir, Some("sub/app.active.state"));
    assert_eq!(
        head["applied"]["lockfile_path"].as_str().expect("path"),
        "active.lock",
        "the stored lockfile path is relative to the document directory"
    );
    let out = st_run(
        docdir,
        &[
            "state",
            "show",
            "sub/app.active",
            "--trust-keys",
            "trust.toml",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"verified\",\"stale\":false}\n".as_slice()
    );
    std::fs::write(docdir.join("sub/active.lock"), b"lock-v2\n").expect("edit sub lock");
    let out = st_run(
        docdir,
        &[
            "state",
            "show",
            "sub/app.active",
            "--trust-keys",
            "trust.toml",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(stale_json["stale"], serde_json::json!(true));
    assert!(stale_json["lockfile"].get("recomputed").is_some());

    // Show evaluates under the STORED mode, never the document's current
    // mode marker: a post-record Data-mode declaration whose capabilities
    // would refuse under Data mode still recomputes under stored config.
    let dir_mode = st_fresh_temp();
    let mode_env_doc = "port = env.PORT\n";
    let mode_receipt = st_make_receipt(mode_env_doc, &[("PORT", "5432")], None, "strict");
    st_write_str(&dir_mode.path, "app.active", mode_env_doc);
    st_write(&dir_mode.path, "receipt.active", &mode_receipt.bytes);
    st_write_str(&dir_mode.path, "env", "PORT=5432\n");
    st_key(&dir_mode.path);
    let out = st_record(&dir_mode.path, &["--env-file", "env"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    st_write_str(
        &dir_mode.path,
        "app.active",
        "active_mode = \"data\"\nactive_capabilities = [\"evaluate\"]\nport = env.PORT\n",
    );
    let out = st_show(
        &dir_mode.path,
        &["--trust-keys", "trust.toml", "--env-file", "env"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(
        stale_json["stale"],
        serde_json::json!(true),
        "the stored config mode governs evaluation: {stale_json}"
    );
    assert!(stale_json.get("document_hash").is_some());

    // A non-regular lockfile (a FIFO) is refused without blocking the
    // open: record gives the plain lockfile IO line and show reports
    // lockfile-unreadable.
    #[cfg(unix)]
    {
        let fifo_guard = st_fresh_temp();
        let fifo_dir = &fifo_guard.path;
        let _ = st_fixture_pair(fifo_dir);
        let fifo = fifo_dir.join("active.lock");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if made {
            let out = st_record(fifo_dir, &["--lockfile", "active.lock"]);
            assert_eq!(out.status.code(), Some(1));
            assert!(out.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                "Error: cannot read lockfile\n"
            );
            // A regular lockfile record, then swap in the FIFO: show is
            // lockfile-unreadable without blocking.
            std::fs::remove_file(&fifo).expect("remove fifo");
            std::fs::write(&fifo, b"lock-v1\n").expect("regular lock");
            let out = st_record(fifo_dir, &["--lockfile", "active.lock"]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            std::fs::remove_file(&fifo).expect("remove regular lock");
            let remade = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|status| status.success())
                .unwrap_or(false);
            if remade {
                let out = st_show(fifo_dir, &["--trust-keys", "trust.toml"]);
                assert_eq!(out.status.code(), Some(1));
                assert_eq!(
                    out.stdout,
                    b"{\"reason\":\"lockfile-unreadable\",\"state\":\"unverifiable\"}\n".as_slice()
                );
            } else {
                eprintln!("n/a: mkfifo is not available on this platform");
            }
        } else {
            eprintln!("n/a: mkfifo is not available on this platform");
        }
    }
}

fn state_show_staleness_selector_subcases() {
    // Stored profile null is NO-OVERRIDE: a post-record selector applies
    // and the hash profile argument stays null.
    let temp = st_fresh_temp();
    let dir = &temp.path;
    st_write_str(dir, "app.active", "port = 1\n");
    let receipt = st_make_receipt("port = 1\n", &[], None, "strict");
    st_write(dir, "receipt.active", &receipt.bytes);
    st_key(dir);
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(dir, None);
    assert!(
        head["applied"]["evaluation"]["profile"].is_null(),
        "a selector-free record stores profile null"
    );
    // Add a declared selector changing a value.
    let changed = "active_profile = \"prod\"\nprofile \"prod\" { port = 9999 }\nport = 1\n";
    st_write_str(dir, "app.active", changed);
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stale_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(stale_json["stale"], serde_json::json!(true));
    // The recomputed hash is the bound hash of the changed document under
    // the stored tuple (strict budget, config mode, label strict, null
    // selector) - i.e. prod applied, never suppressed.
    let expected = st_make_receipt(changed, &[], None, "strict");
    assert_eq!(
        stale_json["document_hash"]["recomputed"]
            .as_str()
            .expect("hash"),
        expected.result
    );
    assert_ne!(
        stale_json["document_hash"]["recomputed"],
        stale_json["document_hash"]["stored"]
    );

    // A failing profile (body errors) is document-unverifiable.
    st_write_str(
        dir,
        "app.active",
        "active_profile = \"prod\"\nprofile \"prod\" { port = 1 + \"x\" }\nport = 1\n",
    );
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"document-unverifiable\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("[Error]"),
        "no error line accompanies the unverifiable JSON: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A stored non-null profile selector that the document no longer
    // defines (the engine's W002 unknown-profile diagnostic under the
    // stored override) is document-unverifiable too, even when the base
    // tree would hash-match: never current/stale.
    let dir_missing = st_fresh_temp();
    let prod_doc = "active_profile = \"prod\"\nprofile \"prod\" { port = 1 }\nport = 1\n";
    let prod_receipt = st_make_receipt(prod_doc, &[], Some("prod"), "strict");
    st_write_str(&dir_missing.path, "app.active", prod_doc);
    st_write(&dir_missing.path, "receipt.active", &prod_receipt.bytes);
    st_key(&dir_missing.path);
    let out = st_record(&dir_missing.path, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_missing.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["profile"],
        serde_json::json!("prod"),
        "the record stores the receipt's profile selector"
    );
    // Remove the prod profile while keeping the selector: the stored
    // override "prod" no longer resolves, and the base value is
    // unchanged, so a stale/current comparison would wrongly say current.
    st_write_str(
        &dir_missing.path,
        "app.active",
        "active_profile = \"prod\"\nport = 1\n",
    );
    let out = st_show(&dir_missing.path, &["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"document-unverifiable\",\"state\":\"unverifiable\"}\n".as_slice()
    );
}

fn state_show_staleness_warning_subcases() {
    // A warning-emitting document shows current/stale with the warning on
    // stderr before stdout JSON, stdout bytes unchanged; the same warning
    // plus an evaluation failure shows document-unverifiable with the
    // warning preceding it and no error line.
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let warning_doc = "port = 1\nport = 1\n";
    let receipt = st_make_receipt(warning_doc, &[], None, "strict");
    st_write_str(dir, "app.active", warning_doc);
    st_write(dir, "receipt.active", &receipt.bytes);
    st_key(dir);
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let record_lines = st_stderr_lines(&out);
    assert_eq!(
        st_line_codes(&record_lines)
            .into_iter()
            .map(|(_, code)| code)
            .collect::<Vec<_>>(),
        vec!["W011"],
        "record success stderr carries the stored warnings: {record_lines:?}"
    );
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = st_stderr_lines(&out);
    assert_eq!(
        st_line_codes(&lines)
            .into_iter()
            .map(|(_, code)| code)
            .collect::<Vec<_>>(),
        vec!["W011"],
        "{lines:?}"
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
    // Same warning plus an evaluation failure: document-unverifiable with
    // the warning preceding it and no error line.
    st_write_str(dir, "app.active", "port = 1\nport = 1\nbad = 1 + \"x\"\n");
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"document-unverifiable\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    let lines = st_stderr_lines(&out);
    let codes: Vec<String> = st_line_codes(&lines)
        .into_iter()
        .map(|(_, code)| code)
        .collect();
    assert_eq!(codes, vec!["W011"], "{lines:?}");
    // The runtime seeds are available on a failing walk, so the warning
    // is emitted in full (file/span and message), never suppressed to
    // the bare marker.
    assert!(
        lines
            .iter()
            .any(|line| line.contains("duplicate key 'port'")),
        "the warning keeps its real message: {lines:?}"
    );
}

#[test]
fn state_env_file_is_required_when_named() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let env_doc = "port = env.PORT\n";
    let env_receipt = st_make_receipt(env_doc, &[("PORT", "5432")], None, "strict");
    st_write_str(dir, "app.active", env_doc);
    st_write(dir, "receipt.active", &env_receipt.bytes);
    st_key(dir);

    // Node::Env without --env-file is E042 (step 4).
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        st_stderr_codes(&out),
        st_code_set(&["E042"]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A matching env-file with an extra unread name records only the
    // read name (read-vs-supplied).
    st_write_str(dir, "env1", "PORT=5432\nEXTRA=unread\n");
    let out = st_record(dir, &["--env-file", "env1"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(dir, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!(["PORT"])
    );
    // Show requires the supplied set to equal env_names exactly: the
    // extra unread name is env-set-mismatch.
    let out = st_show(dir, &["--trust-keys", "trust.toml", "--env-file", "env1"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"env-set-mismatch\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    st_write_str(dir, "envport", "PORT=5432\n");
    let out = st_show(
        dir,
        &["--trust-keys", "trust.toml", "--env-file", "envport"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );

    // Folding: a lowercase env-file name folds to canonical uppercase.
    let fresh = st_fresh_temp();
    st_write_str(&fresh.path, "app.active", env_doc);
    st_write(&fresh.path, "receipt.active", &env_receipt.bytes);
    st_write_str(&fresh.path, "envfold", "port=5432\n");
    st_key(&fresh.path);
    let out = st_record(&fresh.path, &["--env-file", "envfold"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&fresh.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!(["PORT"]),
        "the name folds by canonical_env_name"
    );

    // Missed lookup with a default: the missed name is in the read-set.
    let missed_doc = "port = env.MISSING_PORT ?: 8080\n";
    let missed_receipt = st_make_receipt(missed_doc, &[("OTHER", "unused")], None, "strict");
    let dir_missed = st_fresh_temp();
    st_write_str(&dir_missed.path, "app.active", missed_doc);
    st_write(&dir_missed.path, "receipt.active", &missed_receipt.bytes);
    st_write_str(&dir_missed.path, "env", "OTHER=unused\n");
    st_key(&dir_missed.path);
    let out = st_record(&dir_missed.path, &["--env-file", "env"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_missed.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!(["MISSING_PORT"]),
        "a missed lookup that fell back to a default is recorded"
    );

    // Check-predicate env lookups: a lookup validation actually performs
    // is recorded; a name present only in an unreached check predicate is
    // not. A contract check runs only when its table instance exists.
    let check_schema = "schema = { server = OneOf(Table { host = String, contract = Table { tls = Bool, check { on = env.CHK == \"yes\" } } }, Null) }";
    let reached_doc =
        format!("{check_schema}\nserver = {{ host = \"h\", tls = true }}\nport = env.PORT\n");
    let reached_receipt = st_make_receipt(
        &reached_doc,
        &[("PORT", "5432"), ("CHK", "yes")],
        None,
        "strict",
    );
    let dir_reached = st_fresh_temp();
    st_write_str(&dir_reached.path, "app.active", &reached_doc);
    st_write(&dir_reached.path, "receipt.active", &reached_receipt.bytes);
    st_write_str(&dir_reached.path, "env", "PORT=5432\nCHK=yes\n");
    st_key(&dir_reached.path);
    let out = st_record(&dir_reached.path, &["--env-file", "env"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_reached.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!(["CHK", "PORT"]),
        "a check-predicate env lookup actually performed is recorded"
    );

    let undemanded_doc = format!("{check_schema}\nserver = null\nport = env.PORT\n");
    let undemanded_receipt = st_make_receipt(
        &undemanded_doc,
        &[("PORT", "5432"), ("CHK", "yes")],
        None,
        "strict",
    );
    let dir_un = st_fresh_temp();
    st_write_str(&dir_un.path, "app.active", &undemanded_doc);
    st_write(&dir_un.path, "receipt.active", &undemanded_receipt.bytes);
    st_write_str(&dir_un.path, "env", "PORT=5432\nCHK=yes\n");
    st_key(&dir_un.path);
    let out = st_record(&dir_un.path, &["--env-file", "env"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_un.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!(["PORT"]),
        "an unreached check-predicate env node is excluded"
    );

    // Env-file grammar, valid spellings: comments, blank lines, CRLF,
    // empty value, VALUE verbatim (=, #, spaces, no trailing trim, no
    // quote processing).
    let grammar_doc = "a = env.PORT\nb = env.EMPTY\nc = env.EQ\n";
    let grammar_receipt = st_make_receipt(
        grammar_doc,
        &[("PORT", "5432"), ("EMPTY", ""), ("EQ", "a=b # c ")],
        None,
        "strict",
    );
    let dir_g = st_fresh_temp();
    st_write_str(&dir_g.path, "app.active", grammar_doc);
    st_write(&dir_g.path, "receipt.active", &grammar_receipt.bytes);
    st_write(
        &dir_g.path,
        "env",
        b"# comment\r\n\r\nPORT=5432\r\nEMPTY=\r\nEQ=a=b # c \r\n",
    );
    st_key(&dir_g.path);
    let out = st_record(&dir_g.path, &["--env-file", "env"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_g.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!(["EMPTY", "EQ", "PORT"]),
        "canonical uppercase sorted unique"
    );

    // Malformed env-file variants, each with the exact line-scoped error
    // and the sentinel nowhere.
    const SENTINEL: &str = "SECRETSENTINEL";
    let malformed: Vec<(&str, Vec<u8>, usize)> = vec![
        ("no-equals", format!("{SENTINEL} LINE\n").into_bytes(), 1),
        ("bad-name", b"1BAD=x\n".to_vec(), 1),
        ("dash-name", b"B-A-D=x\n".to_vec(), 1),
        ("space-around-equals", b"PORT =5432\n".to_vec(), 1),
        (
            "nul-value",
            format!("PORT=5432\nX=a\0{SENTINEL}\n").into_bytes(),
            2,
        ),
        (
            "nul-comment",
            format!("#\0{SENTINEL}\nPORT=5432\n").into_bytes(),
            1,
        ),
        (
            "duplicate-folded",
            format!("TOKEN=a\ntoken={SENTINEL}\n").into_bytes(),
            2,
        ),
        (
            "invalid-utf8",
            {
                let mut bytes = b"TOKEN=a\n".to_vec();
                bytes.extend_from_slice(&[0xff, 0xfe]);
                bytes.extend_from_slice(SENTINEL.as_bytes());
                bytes.push(b'\n');
                bytes
            },
            2,
        ),
    ];
    for (name, bytes, line) in malformed {
        let dir_m = st_fresh_temp();
        st_write_str(&dir_m.path, "app.active", env_doc);
        st_write(&dir_m.path, "receipt.active", &env_receipt.bytes);
        st_write(&dir_m.path, "env", &bytes);
        st_key(&dir_m.path);
        // Record refuses before evaluation with the exact line.
        let out = st_record(&dir_m.path, &["--env-file", "env"]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("Error: malformed env-file at line {line}\n"),
            "{name}"
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains(SENTINEL),
            "{name}: the sentinel must never be echoed"
        );
        assert!(
            std::fs::symlink_metadata(dir_m.path.join("app.active.state")).is_err(),
            "{name}: refused record must not write a head"
        );
        // Show is env-file-unreadable before env-set comparison, with the
        // same detail line.
        std::fs::copy(
            dir.join("app.active.state"),
            dir_m.path.join("app.active.state"),
        )
        .expect("copy head");
        std::fs::copy(
            dir.join("app.active.state.sig"),
            dir_m.path.join("app.active.state.sig"),
        )
        .expect("copy sidecar");
        std::fs::copy(dir.join("trust.toml"), dir_m.path.join("trust.toml")).expect("copy trust");
        let out = st_show(
            &dir_m.path,
            &["--trust-keys", "trust.toml", "--env-file", "env"],
        );
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert_eq!(
            out.stdout,
            b"{\"reason\":\"env-file-unreadable\",\"state\":\"unverifiable\"}\n".as_slice(),
            "{name}"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains(&format!("Error: malformed env-file at line {line}\n")),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains(SENTINEL),
            "{name}: the sentinel must never be echoed"
        );
    }

    // BOM is line 1.
    let dir_bom = st_fresh_temp();
    st_write_str(&dir_bom.path, "app.active", env_doc);
    st_write(&dir_bom.path, "receipt.active", &env_receipt.bytes);
    st_write(&dir_bom.path, "env", b"\xEF\xBB\xBFPORT=5432\n");
    st_key(&dir_bom.path);
    let out = st_record(&dir_bom.path, &["--env-file", "env"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: malformed env-file at line 1\n"
    );

    // Oversize env-file (over the fixed side-input cap): malformed with
    // no line suffix on record; env-file-unreadable with the same detail
    // on show.
    let dir_big = st_fresh_temp();
    st_write_str(&dir_big.path, "app.active", env_doc);
    st_write(&dir_big.path, "receipt.active", &env_receipt.bytes);
    st_write_str(&dir_big.path, "env", "PORT=5432\n");
    st_key(&dir_big.path);
    let out = st_record(&dir_big.path, &["--env-file", "env"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut big_env = b"PORT=5432\n".to_vec();
    big_env.resize(4 * 1024 * 1024 + 1, b'#');
    st_write(&dir_big.path, "env", &big_env);
    let out = st_record(&dir_big.path, &["--env-file", "env"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: malformed env-file\n"
    );
    let out = st_show(
        &dir_big.path,
        &["--trust-keys", "trust.toml", "--env-file", "env"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"env-file-unreadable\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: malformed env-file\n"
    );

    // Unreadable env-file on record is the plain role line.
    let dir_io = st_fresh_temp();
    st_write_str(&dir_io.path, "app.active", env_doc);
    st_write(&dir_io.path, "receipt.active", &env_receipt.bytes);
    st_key(&dir_io.path);
    let out = st_record(&dir_io.path, &["--env-file", "missing.env"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: cannot read env-file\n"
    );

    // Schema-default env lookups go through the walk's Node::Env arm and
    // are recorded (the default expression is evaluated even when the
    // field value is present).
    let default_doc = "schema { name = String(default = env.DEF) }\nname = \"x\"\n";
    let default_receipt = st_make_receipt(default_doc, &[("DEF", "hello")], None, "strict");
    let dir_default = st_fresh_temp();
    st_write_str(&dir_default.path, "app.active", default_doc);
    st_write(&dir_default.path, "receipt.active", &default_receipt.bytes);
    st_write_str(&dir_default.path, "env", "DEF=hello\n");
    st_key(&dir_default.path);
    let out = st_record(&dir_default.path, &["--env-file", "env"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_default.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!(["DEF"]),
        "a schema-default env lookup is recorded"
    );
}

// ------------------------------------------------------------------
// Named tests: secret material, flag/authority precedence
// ------------------------------------------------------------------

#[test]
fn state_never_emits_secret_material() {
    // Relative source_name collapse: ./deploy/../deploy/app.active stores
    // deploy/app.active; the state spelling stays as supplied.
    let temp = st_fresh_temp();
    let dir = &temp.path;
    std::fs::create_dir_all(dir.join("deploy")).expect("deploy dir");
    let receipt = st_make_receipt("s = secret(\"ab\")\n", &[], None, "strict");
    st_write_str(&dir.join("deploy"), "app.active", "s = secret(\"ab\")\n");
    st_write(dir, "receipt.active", &receipt.bytes);
    st_key(dir);
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "./deploy/../deploy/app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--allow-secret-hash",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"state\":\"./deploy/../deploy/app.active.state\"}\n".as_slice()
    );
    let head = st_head(dir, Some("deploy/app.active.state"));
    assert_eq!(head["applied"]["source_name"], "deploy/app.active");
    assert_eq!(
        head["applier"]["path"],
        "./deploy/../deploy/app.active.state"
    );
    assert!(dir.join("deploy/app.active.state.sig").is_file());

    // a/ and b/ stay distinct.
    for prefix in ["a", "b"] {
        std::fs::create_dir_all(dir.join(prefix)).expect("dir");
        st_write_str(&dir.join(prefix), "app.active", "s = secret(\"ab\")\n");
        let out = st_run(
            dir,
            &[
                "state",
                "record",
                &format!("{prefix}/app.active"),
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
                "--allow-secret-hash",
            ],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let head = st_head(dir, Some(&format!("{prefix}/app.active.state")));
        assert_eq!(
            head["applied"]["source_name"],
            format!("{prefix}/app.active")
        );
    }

    // Absolute-under-cwd stores the remainder.
    std::fs::create_dir_all(dir.join("sub")).expect("sub dir");
    st_write_str(&dir.join("sub"), "app.active", "s = secret(\"ab\")\n");
    let canonical_dir = std::fs::canonicalize(dir).expect("canonical dir");
    let under = canonical_dir.join("sub").join("app.active");
    let under_str = under.to_str().expect("utf8 path").to_string();
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            &under_str,
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--allow-secret-hash",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let under_head = format!("{under_str}.state");
    let head = st_head(dir, Some(&under_head));
    assert_eq!(head["applied"]["source_name"], "sub/app.active");

    // Absolute-outside-cwd stores the basename only.
    let outside = st_fresh_temp();
    std::fs::create_dir_all(outside.path.join("deep")).expect("outside dir");
    st_write_str(
        &outside.path.join("deep"),
        "app.active",
        "s = secret(\"ab\")\n",
    );
    let outside_doc =
        std::fs::canonicalize(outside.path.join("deep/app.active")).expect("canonical outside");
    let outside_str = outside_doc.to_str().expect("utf8").to_string();
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            &outside_str,
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--allow-secret-hash",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let outside_head = format!("{outside_str}.state");
    let head = st_head(dir, Some(&outside_head));
    assert_eq!(
        head["applied"]["source_name"], "app.active",
        "an absolute path outside cwd never stores its directory chain"
    );

    // A component equal to a material secret value is replaced whole.
    let dir_eq = st_fresh_temp();
    std::fs::create_dir_all(dir_eq.path.join("deploy")).expect("deploy");
    let receipt_eq = st_make_receipt("s = secret(\"deploy\")\n", &[], None, "strict");
    st_write_str(
        &dir_eq.path.join("deploy"),
        "app.active",
        "s = secret(\"deploy\")\n",
    );
    st_write(&dir_eq.path, "receipt.active", &receipt_eq.bytes);
    st_key(&dir_eq.path);
    let out = st_run(
        &dir_eq.path,
        &[
            "state",
            "record",
            "deploy/app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--allow-secret-hash",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_eq.path, Some("deploy/app.active.state"));
    assert_eq!(head["applied"]["source_name"], "***SECRET***/app.active");

    // Embedded short arm: secret ab material, document xabx.active stores
    // source_name exactly ***SECRET***; the whole component is replaced
    // and the .active suffix is retained nowhere.
    let dir_short = st_fresh_temp();
    st_write_str(&dir_short.path, "xabx.active", "s = secret(\"ab\")\n");
    st_write(&dir_short.path, "receipt.active", &receipt.bytes);
    st_key(&dir_short.path);
    let out = st_run(
        &dir_short.path,
        &[
            "state",
            "record",
            "xabx.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--allow-secret-hash",
            "--state",
            "s.state",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let short_text =
        String::from_utf8_lossy(&std::fs::read(dir_short.path.join("s.state")).expect("head"))
            .into_owned();
    let short_head: serde_json::Value = serde_json::from_str(&short_text).expect("json");
    assert_eq!(short_head["applied"]["source_name"], "***SECRET***");
    assert_eq!(short_head["applier"]["path"], "s.state");
    assert!(
        !short_text.contains("xabx"),
        "the secret-bearing document component is retained nowhere: {short_text}"
    );
    assert!(
        !short_text.contains(".active"),
        "the .active suffix is retained nowhere: {short_text}"
    );

    // Whole-string material hit (contains '/') wins over per-component
    // redaction.
    let dir_whole = st_fresh_temp();
    std::fs::create_dir_all(dir_whole.path.join("a")).expect("a dir");
    let receipt_whole = st_make_receipt("s = secret(\"a/b\")\n", &[], None, "strict");
    st_write_str(
        &dir_whole.path.join("a"),
        "b.active",
        "s = secret(\"a/b\")\n",
    );
    st_write(&dir_whole.path, "receipt.active", &receipt_whole.bytes);
    st_key(&dir_whole.path);
    let out = st_run(
        &dir_whole.path,
        &[
            "state",
            "record",
            "a/b.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--allow-secret-hash",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_whole.path, Some("a/b.active.state"));
    assert_eq!(head["applied"]["source_name"], "***SECRET***");

    // The secret value itself is never emitted to stdout, stderr, the
    // head, the sidecar, the lock file, or show's streams.
    const SENTINEL: &str = "SECRET-SENTINEL-9f3a";
    let dir_emit = st_fresh_temp();
    let emit_doc = format!("token = secret(\"{SENTINEL}\")\n");
    let receipt_emit = st_make_receipt(&emit_doc, &[], None, "strict");
    st_write_str(&dir_emit.path, "app.active", &emit_doc);
    st_write(&dir_emit.path, "receipt.active", &receipt_emit.bytes);
    st_key(&dir_emit.path);
    let out = st_record(&dir_emit.path, &["--allow-secret-hash"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!st_contains_bytes(&out.stdout, SENTINEL.as_bytes()));
    assert!(!st_contains_bytes(&out.stderr, SENTINEL.as_bytes()));
    let head_bytes = std::fs::read(dir_emit.path.join("app.active.state")).expect("head");
    assert!(!st_contains_bytes(&head_bytes, SENTINEL.as_bytes()));
    let sidecar_bytes = std::fs::read(dir_emit.path.join("app.active.state.sig")).expect("sidecar");
    assert!(!st_contains_bytes(&sidecar_bytes, SENTINEL.as_bytes()));
    let head: serde_json::Value = serde_json::from_slice(&head_bytes).expect("json");
    assert_eq!(head["secret_hash_allowed"], serde_json::json!(true));
    let out = st_show(&dir_emit.path, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
    assert!(!st_contains_bytes(&out.stdout, SENTINEL.as_bytes()));
    assert!(!st_contains_bytes(&out.stderr, SENTINEL.as_bytes()));

    // Windows root-relative and drive-relative spellings under cwd store
    // the remainder only, never the drive-relative chain.
    #[cfg(windows)]
    {
        let dir_win = st_fresh_temp();
        std::fs::create_dir_all(dir_win.path.join("sub")).expect("sub");
        st_write_str(
            &dir_win.path.join("sub"),
            "app.active",
            "s = secret(\"ab\")\n",
        );
        st_write_str(&dir_win.path, "app.active", "s = secret(\"ab\")\n");
        st_write(&dir_win.path, "receipt.active", &receipt.bytes);
        st_key(&dir_win.path);
        let canonical = std::fs::canonicalize(&dir_win.path).expect("canonical");
        let canonical_text = canonical.to_string_lossy().into_owned();
        let rest = canonical_text
            .strip_prefix(r"\\?\")
            .unwrap_or(&canonical_text);
        // Derive the drive prefix from this host's temp directory: the
        // temp tree is not guaranteed to sit on C:.
        let drive = rest
            .get(..2)
            .filter(|prefix| prefix.ends_with(':'))
            .expect("drive prefix");
        let rest = &rest[2..];
        // `rest` starts with the root separator: a root-relative spelling
        // is `\...` (no drive); a drive-absolute spelling keeps the drive.
        let root_relative = format!("{rest}\\sub\\app.active");
        let drive_absolute = format!("{drive}{rest}\\sub\\app.active");
        let drive_relative = format!("{drive}sub\\app.active");
        let bare_relative = format!("{drive}app.active");
        for (name, spelling, expected) in [
            ("root-relative", root_relative.as_str(), "sub/app.active"),
            ("drive-absolute", drive_absolute.as_str(), "sub/app.active"),
            ("drive-relative", drive_relative.as_str(), "sub/app.active"),
            ("bare-relative", bare_relative.as_str(), "app.active"),
        ] {
            let out = st_run(
                &dir_win.path,
                &[
                    "state",
                    "record",
                    spelling,
                    "--receipt",
                    "receipt.active",
                    "--key",
                    "fixture.secret",
                    "--kid",
                    STATE_KID,
                    "--allow-secret-hash",
                    "--state",
                    &format!("win-{name}.state"),
                ],
            );
            assert!(
                out.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let head = st_head(&dir_win.path, Some(&format!("win-{name}.state")));
            assert_eq!(
                head["applied"]["source_name"], expected,
                "{name}: {spelling}"
            );
        }
        // Outside-cwd arms: every absolute-class spelling resolving to a
        // document outside the record cwd stores the basename only.
        let dir_out = st_fresh_temp();
        st_write_str(&dir_out.path, "app.active", "s = secret(\"ab\")\n");
        let out_canonical = std::fs::canonicalize(&dir_out.path).expect("canonical out");
        let out_text = out_canonical.to_string_lossy().into_owned();
        let out_rest = out_text
            .strip_prefix(r"\\?\")
            .unwrap_or(&out_text)
            .to_string();
        let out_drive = out_rest
            .get(..2)
            .filter(|prefix| prefix.ends_with(':'))
            .expect("drive prefix");
        let out_no_drive = &out_rest[2..];
        let out_leaf = dir_out
            .path
            .file_name()
            .expect("out leaf")
            .to_string_lossy()
            .into_owned();
        let outside_root_relative = format!("{out_no_drive}\\app.active");
        let outside_drive_absolute = format!("{out_rest}\\app.active");
        let outside_drive_relative = format!("{out_drive}..\\{out_leaf}\\app.active");
        for (name, spelling) in [
            ("outside-root-relative", outside_root_relative.as_str()),
            ("outside-drive-absolute", outside_drive_absolute.as_str()),
            ("outside-drive-relative", outside_drive_relative.as_str()),
        ] {
            let out = st_run(
                &dir_win.path,
                &[
                    "state",
                    "record",
                    spelling,
                    "--receipt",
                    "receipt.active",
                    "--key",
                    "fixture.secret",
                    "--kid",
                    STATE_KID,
                    "--allow-secret-hash",
                    "--state",
                    &format!("win-{name}.state"),
                ],
            );
            assert!(
                out.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let head = st_head(&dir_win.path, Some(&format!("win-{name}.state")));
            assert_eq!(
                head["applied"]["source_name"], "app.active",
                "{name}: {spelling}"
            );
        }
        // NTFS ordinal ignore-case: `straße` and `STRASSE` are distinct
        // directories (the 1:1 upcase table never expands ß to SS), so a
        // document under STRASSE is outside a cwd under straße and stores
        // the basename only, never the leaked `bob` chain.
        let case_root = st_fresh_temp();
        let cwd_dir = case_root.path.join("stra\u{00df}e");
        let outside_dir = case_root.path.join("STRASSE").join("bob");
        if std::fs::create_dir_all(&cwd_dir).is_ok()
            && std::fs::create_dir_all(&outside_dir).is_ok()
        {
            st_write_str(&outside_dir, "app.active", "s = secret(\"ab\")\n");
            st_write(&cwd_dir, "receipt.active", &receipt.bytes);
            st_key(&cwd_dir);
            let spelling = format!("{}\\app.active", outside_dir.to_string_lossy());
            let out = st_run(
                &cwd_dir,
                &[
                    "state",
                    "record",
                    &spelling,
                    "--receipt",
                    "receipt.active",
                    "--key",
                    "fixture.secret",
                    "--kid",
                    STATE_KID,
                    "--allow-secret-hash",
                    "--state",
                    "win-ordinal.state",
                ],
            );
            assert!(
                out.status.success(),
                "ordinal collision arm: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let head = st_head(&cwd_dir, Some("win-ordinal.state"));
            assert_eq!(
                head["applied"]["source_name"], "app.active",
                "a distinct STRASSE directory outside cwd stores the basename only"
            );
        } else {
            eprintln!(
                "n/a: filesystem equates straße and STRASSE; cannot stage the ordinal case arm"
            );
        }

        // A UNC document spelling needs a reachable share hosting the
        // fixture, and a bare `X:` drive-relative names the per-drive
        // cwd itself (inherently under cwd); both classes are covered by
        // the pure source_name_from_canonical unit assertions instead.
        eprintln!(
            "n/a: UNC outside-cwd record arm needs a reachable share hosting the fixture; \
             bare drive-relative outside-cwd names the per-drive cwd itself (pure unit assertions cover both)"
        );
    }

    // Planted-secret malformed env-file sub-cases: the sentinel never
    // reaches stdout, stderr, the state, or the sidecar.
    let env_doc = "port = env.PORT\n";
    let env_receipt = st_make_receipt(env_doc, &[("PORT", "5432")], None, "strict");
    let planted: Vec<(&str, Vec<u8>, usize)> = vec![
        (
            "malformed-line",
            format!("{SENTINEL} LINE\n").into_bytes(),
            1,
        ),
        (
            "duplicate-name",
            format!("TOKEN=a\ntoken={SENTINEL}\n").into_bytes(),
            2,
        ),
        (
            "invalid-utf8",
            {
                let mut bytes = b"TOKEN=a\n".to_vec();
                bytes.extend_from_slice(&[0xff, 0xfe]);
                bytes.extend_from_slice(SENTINEL.as_bytes());
                bytes.push(b'\n');
                bytes
            },
            2,
        ),
    ];
    for (name, bytes, line) in planted {
        let dir_p = st_fresh_temp();
        st_write_str(&dir_p.path, "app.active", env_doc);
        st_write(&dir_p.path, "receipt.active", &env_receipt.bytes);
        st_write(&dir_p.path, "env", &bytes);
        st_key(&dir_p.path);
        let out = st_record(&dir_p.path, &["--env-file", "env"]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(!st_contains_bytes(&out.stdout, SENTINEL.as_bytes()));
        assert!(!st_contains_bytes(&out.stderr, SENTINEL.as_bytes()));
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains(&format!("Error: malformed env-file at line {line}\n")),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            std::fs::symlink_metadata(dir_p.path.join("app.active.state")).is_err(),
            "{name}"
        );
        assert!(
            std::fs::symlink_metadata(dir_p.path.join("app.active.state.sig")).is_err(),
            "{name}"
        );
    }

    // Default state spelling follows the state-path ruling (stdout and
    // applier.path keep the supplied document-derived spelling) while
    // source_name is the redacted marker.
    let dir_default_spelling = st_fresh_temp();
    st_write_str(
        &dir_default_spelling.path,
        "xabx.active",
        "s = secret(\"ab\")\n",
    );
    st_write(&dir_default_spelling.path, "receipt.active", &receipt.bytes);
    st_key(&dir_default_spelling.path);
    let out = st_run(
        &dir_default_spelling.path,
        &[
            "state",
            "record",
            "xabx.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--allow-secret-hash",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"state\":\"xabx.active.state\"}\n".as_slice()
    );
    let head = st_head(&dir_default_spelling.path, Some("xabx.active.state"));
    assert_eq!(head["applied"]["source_name"], "***SECRET***");
    assert_eq!(head["applier"]["path"], "xabx.active.state");

    // An Active-syntax receipt for a tainted document records: the
    // receipt parse does not apply the receiver's envelope taint
    // post-check (record verifies the claim against the document).
    let active_secret_doc = format!("token = secret(\"{SENTINEL}\")\n");
    let active_secret_receipt = st_make_receipt(&active_secret_doc, &[], None, "strict");
    let active_receipt_text = format!(
        "envelope = {{\n  version = \"2.0.0\",\n  profile = \"strict\",\n  tainted = true,\n  payload = {{ token = \"***SECRET***\" }},\n  result = \"{}\",\n  receipt = {{\n    outcome = \"clean\",\n    result = \"{}\",\n    mode = \"config\",\n    budget = {{ nodes = 100000, depth = 256, array_len = 100000, keys = 100000, wall_ms = 100, value_size = 10000000, total_size = 100000000 }}\n  }}\n}}\n",
        active_secret_receipt.result, active_secret_receipt.result
    );
    let dir_active_receipt = st_fresh_temp();
    st_write_str(&dir_active_receipt.path, "app.active", &active_secret_doc);
    st_write_str(
        &dir_active_receipt.path,
        "receipt.active",
        &active_receipt_text,
    );
    st_key(&dir_active_receipt.path);
    let out = st_record(&dir_active_receipt.path, &["--allow-secret-hash"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_active_receipt.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["tainted"],
        serde_json::json!(true)
    );
    assert!(!st_contains_bytes(&out.stdout, SENTINEL.as_bytes()));
    assert!(!st_contains_bytes(&out.stderr, SENTINEL.as_bytes()));
}

#[test]
fn state_secret_allowed_records_flag() {
    let conformance = st_conformance_dir();
    let secret_doc = std::fs::read(
        conformance
            .join("state")
            .join("0159-secret-state")
            .join("document-secret.active"),
    )
    .expect("document-secret payload");
    let secret_receipt = std::fs::read(
        conformance
            .join("state")
            .join("0159-secret-state")
            .join("receipt-secret.active"),
    )
    .expect("receipt-secret payload");
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");

    let record_caps = |dir: &std::path::Path, caps: &[&str], extra: &[&str]| {
        let mut args: Vec<&str> = vec![
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ];
        for cap in caps {
            args.push("--capability");
            args.push(cap);
        }
        args.extend_from_slice(extra);
        st_run(dir, &args)
    };

    // Literal-secret document + matching receipt, no --env-file:
    // without read-secrets AND without --allow-secret-hash the gate is
    // E049 naming read-secrets, creating nothing.
    let dir = st_fresh_temp();
    st_write(&dir.path, "app.active", &secret_doc);
    st_write(&dir.path, "receipt.active", &secret_receipt);
    st_key(&dir.path);
    let out = record_caps(&dir.path, &["evaluate", "apply", "sign"], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[Error] E049:") && stderr.contains("read-secrets"),
        "missing read-secrets must refuse E049 naming read-secrets, got {stderr}"
    );
    assert!(
        !stderr.contains("E042"),
        "the gate beats the secret-bearing E042: {stderr}"
    );
    for name in [
        "app.active.state",
        "app.active.state.sig",
        "app.active.state.1",
    ] {
        assert!(
            std::fs::symlink_metadata(dir.path.join(name)).is_err(),
            "refused record created {name}"
        );
    }

    // With read-secrets but without the flag: E042 as 0159 pins.
    let out = st_record(&dir.path, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));
    assert!(std::fs::symlink_metadata(dir.path.join("app.active.state")).is_err());

    // With read-secrets plus the flag: secret_hash_allowed:true.
    let out = st_record(&dir.path, &["--allow-secret-hash"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir.path, None);
    assert_eq!(head["secret_hash_allowed"], serde_json::json!(true));
    assert_eq!(
        head["applied"]["evaluation"]["tainted"],
        serde_json::json!(true)
    );
    let out = st_show(&dir.path, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
    // Show without read-secrets refuses E049 at step (8) after trust
    // passes.
    let out = st_run(
        &dir.path,
        &[
            "state",
            "show",
            "app.active",
            "--trust-keys",
            "trust.toml",
            "--capability",
            "inspect",
            "--capability",
            "evaluate",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[Error] E049:") && stderr.contains("read-secrets"),
        "{stderr}"
    );

    // --allow-secret-hash on a non-secret document records false.
    let dir_plain = st_fresh_temp();
    st_write(&dir_plain.path, "app.active", &v1);
    st_write(&dir_plain.path, "receipt.active", &receipt_v1);
    st_key(&dir_plain.path);
    let out = st_record(&dir_plain.path, &["--allow-secret-hash"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_plain.path, None);
    assert_eq!(head["secret_hash_allowed"], serde_json::json!(false));

    // Secret-bearing record with unreadable --env-file and unreadable
    // --key: without read-secrets the E049 gate proves neither file was
    // read; with read-secrets the (3b) --key IO error comes first.
    let dir_io = st_fresh_temp();
    st_write(&dir_io.path, "app.active", &secret_doc);
    st_write(&dir_io.path, "receipt.active", &secret_receipt);
    st_key(&dir_io.path);
    std::fs::remove_file(dir_io.path.join("fixture.secret")).expect("remove key");
    let out = record_caps(
        &dir_io.path,
        &["evaluate", "apply", "sign"],
        &["--env-file", "missing.env"],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[Error] E049:") && stderr.contains("read-secrets"),
        "{stderr}"
    );
    let out = record_caps(
        &dir_io.path,
        &["evaluate", "apply", "sign", "read-secrets"],
        &["--env-file", "missing.env"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: cannot read key\n",
        "with read-secrets the (3b) key read comes first"
    );
    // A readable --key holding invalid UTF-8 is a malformed key, not an
    // IO refusal.
    std::fs::write(dir_io.path.join("fixture.secret"), [0xff, 0xfe]).expect("non-utf8 key");
    let out = record_caps(
        &dir_io.path,
        &["evaluate", "apply", "sign", "read-secrets"],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: malformed key\n",
        "a non-UTF-8 key file is malformed, not unreadable"
    );
    // A readable --key over the fixed side-input cap is malformed too,
    // never an IO refusal.
    std::fs::write(
        dir_io.path.join("fixture.secret"),
        vec![b'a'; 4 * 1024 * 1024 + 1],
    )
    .expect("oversize key");
    let out = record_caps(
        &dir_io.path,
        &["evaluate", "apply", "sign", "read-secrets"],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: malformed key\n",
        "an oversized key file is malformed, not unreadable"
    );

    // An env-bearing (non-secret) document without read-secrets refuses
    // E049 at the gate before any env-file read.
    let dir_env = st_fresh_temp();
    let env_doc = "port = env.PORT\n";
    let env_receipt = st_make_receipt(env_doc, &[("PORT", "5432")], None, "strict");
    st_write_str(&dir_env.path, "app.active", env_doc);
    st_write(&dir_env.path, "receipt.active", &env_receipt.bytes);
    st_key(&dir_env.path);
    let out = record_caps(
        &dir_env.path,
        &["evaluate", "apply", "sign"],
        &["--env-file", "missing.env"],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[Error] E049:") && stderr.contains("read-secrets"),
        "{stderr}"
    );

    // A tainted envelope claim on a non-secret document gates too:
    // without read-secrets E049, with read-secrets E035 mismatch.
    let dir_taint = st_fresh_temp();
    st_write(&dir_taint.path, "app.active", &v1);
    let mut tainted_receipt: serde_json::Value = serde_json::from_slice(&receipt_v1).expect("json");
    tainted_receipt["tainted"] = serde_json::json!(true);
    st_write(
        &dir_taint.path,
        "receipt.active",
        &serde_json::to_vec_pretty(&tainted_receipt).expect("bytes"),
    );
    st_key(&dir_taint.path);
    let out = record_caps(&dir_taint.path, &["evaluate", "apply", "sign"], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        st_stderr_codes(&out),
        st_code_set(&["E049"]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = st_record(&dir_taint.path, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        st_stderr_codes(&out),
        st_code_set(&["E035"]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn state_show_authority_split_and_read_secrets_precedence() {
    let conformance = st_conformance_dir();
    let secret_doc = std::fs::read(
        conformance
            .join("state")
            .join("0159-secret-state")
            .join("document-secret.active"),
    )
    .expect("document-secret payload");
    let secret_receipt = std::fs::read(
        conformance
            .join("state")
            .join("0159-secret-state")
            .join("receipt-secret.active"),
    )
    .expect("receipt-secret payload");

    // Record authorities: missing evaluate, then apply, then sign - each
    // E049 before any file read (document and receipt are absent here).
    let dir = st_fresh_temp();
    for (caps, missing) in [
        (vec!["apply", "sign"], "evaluate"),
        (vec!["evaluate", "sign"], "apply"),
        (vec!["evaluate", "apply"], "sign"),
    ] {
        let mut args: Vec<&str> = vec![
            "state",
            "record",
            "missing.active",
            "--receipt",
            "missing.receipt",
            "--key",
            "missing.key",
            "--kid",
            STATE_KID,
        ];
        for cap in &caps {
            args.push("--capability");
            args.push(cap);
        }
        let out = st_run(&dir.path, &args);
        assert_eq!(out.status.code(), Some(1), "missing {missing}");
        assert!(out.stdout.is_empty(), "missing {missing}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("[Error] E049:") && stderr.contains(missing),
            "missing {missing}: {stderr}"
        );
        assert!(
            !stderr.contains("cannot read"),
            "authority must precede any file read: {stderr}"
        );
    }

    // Show authorities: inspect then evaluate, both before any file read.
    for (caps, missing) in [
        (vec!["inspect"], "evaluate"),
        (vec!["evaluate"], "inspect"),
        (vec!["apply"], "inspect"),
    ] {
        let mut args: Vec<&str> = vec!["state", "show", "missing.active"];
        for cap in &caps {
            args.push("--capability");
            args.push(cap);
        }
        let out = st_run(&dir.path, &args);
        assert_eq!(out.status.code(), Some(1), "show missing {missing}");
        assert!(out.stdout.is_empty(), "show missing {missing}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("[Error] E049:") && stderr.contains(missing),
            "show missing {missing}: {stderr}"
        );
    }
    // Both authorities held and no --trust-keys: no-trust-keys JSON.
    let out = st_run(
        &dir.path,
        &[
            "state",
            "show",
            "missing.active",
            "--capability",
            "inspect",
            "--capability",
            "evaluate",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"no-trust-keys\",\"state\":\"unverifiable\"}\n".as_slice()
    );

    // Tainted state (secret document): trust failures beat read-secrets.
    let dir_s = st_fresh_temp();
    st_write(&dir_s.path, "app.active", &secret_doc);
    st_write(&dir_s.path, "receipt.active", &secret_receipt);
    st_key(&dir_s.path);
    let out = st_record(&dir_s.path, &["--allow-secret-hash"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let show_no_rs = |extra: &[&str]| {
        let mut args: Vec<&str> = vec![
            "state",
            "show",
            "app.active",
            "--capability",
            "inspect",
            "--capability",
            "evaluate",
        ];
        args.extend_from_slice(extra);
        st_run(&dir_s.path, &args)
    };
    // (1) no trust keys beats read-secrets.
    let out = show_no_rs(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"no-trust-keys\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    // (2) malformed trust file E032 beats read-secrets.
    st_write_str(&dir_s.path, "bad-trust.toml", "not toml [[[");
    let out = show_no_rs(&["--trust-keys", "bad-trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
    // (3) missing sidecar E032 beats read-secrets.
    std::fs::rename(
        dir_s.path.join("app.active.state.sig"),
        dir_s.path.join("held.sig"),
    )
    .expect("hide sidecar");
    let out = show_no_rs(&["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
    std::fs::rename(
        dir_s.path.join("held.sig"),
        dir_s.path.join("app.active.state.sig"),
    )
    .expect("restore sidecar");
    // (3) revoked kid E038 beats read-secrets.
    let public = std::fs::read_to_string(dir_s.path.join("fixture.public")).expect("public");
    st_write_str(
        &dir_s.path,
        "revoked.toml",
        &format!(
            "revoked = [\"{STATE_KID}\"]\n[[keys]]\nid = \"{STATE_KID}\"\npublic = \"{public}\"\n"
        ),
    );
    let out = show_no_rs(&["--trust-keys", "revoked.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E038"]));
    // (3) unknown kid E032 beats read-secrets.
    st_write_str(
        &dir_s.path,
        "other.toml",
        &format!("[[keys]]\nid = \"other-kid\"\npublic = \"{public}\"\n"),
    );
    let out = show_no_rs(&["--trust-keys", "other.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
    // (3) role-carrying sidecar E039 beats read-secrets.
    let sidecar_text =
        std::fs::read_to_string(dir_s.path.join("app.active.state.sig")).expect("sidecar");
    st_write_str(
        &dir_s.path,
        "app.active.state.sig",
        &format!("role = \"overlay\"\n{sidecar_text}"),
    );
    let out = show_no_rs(&["--trust-keys", "trust.toml"]);
    assert_eq_code(&out, "E039");
    st_write_str(&dir_s.path, "app.active.state.sig", &sidecar_text);
    // (5) bound path mismatch E039 beats read-secrets: copied state under
    // another name with its sidecar.
    std::fs::copy(
        dir_s.path.join("app.active.state"),
        dir_s.path.join("copy.state"),
    )
    .expect("copy head");
    std::fs::copy(
        dir_s.path.join("app.active.state.sig"),
        dir_s.path.join("copy.state.sig"),
    )
    .expect("copy sidecar");
    let out = show_no_rs(&["--state", "copy.state", "--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));
    // (7) state-version-unknown beats read-secrets (tainted head). The
    // forged head keeps applier.path == app.active.state and is re-signed
    // so steps (3)-(5) pass and show reaches step (7).
    let original_head = std::fs::read(dir_s.path.join("app.active.state")).expect("head");
    let original_sidecar = std::fs::read(dir_s.path.join("app.active.state.sig")).expect("sidecar");
    let head_text = String::from_utf8(original_head.clone()).expect("utf8 head");
    let forged = head_text.replacen("\"state_version\":2", "\"state_version\":3", 1);
    assert_ne!(forged, head_text);
    st_write_str(&dir_s.path, "app.active.state", &forged);
    st_resign(&dir_s.path, None, STATE_KID, &[]);
    let out = show_no_rs(&["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"state-version-unknown\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    std::fs::write(dir_s.path.join("app.active.state"), &original_head).expect("restore head");
    std::fs::write(dir_s.path.join("app.active.state.sig"), &original_sidecar)
        .expect("restore sidecar");
    // Trust passes then read-secrets E049, even with the document missing.
    let out = show_no_rs(&["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[Error] E049:") && stderr.contains("read-secrets"),
        "{stderr}"
    );
    // With read-secrets held: current.
    let out = st_show(&dir_s.path, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
    // Missing document after trust passes and read-secrets held:
    // document-unverifiable (9c).
    std::fs::rename(
        dir_s.path.join("app.active"),
        dir_s.path.join("held.active"),
    )
    .expect("hide document");
    let out = st_show(&dir_s.path, &["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"document-unverifiable\",\"state\":\"unverifiable\"}\n".as_slice()
    );
    // Missing document and no read-secrets: still E049 before evaluation.
    let out = show_no_rs(&["--trust-keys", "trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E049"]));

    // (6) chain-missing beats read-secrets: a tainted gen-2 head whose
    // predecessor archive is missing reports chain-missing without
    // requiring read-secrets.
    let dir_c = st_fresh_temp();
    st_write(&dir_c.path, "app.active", &secret_doc);
    st_write(&dir_c.path, "receipt.active", &secret_receipt);
    st_key(&dir_c.path);
    for _ in 0..2 {
        let out = st_record(&dir_c.path, &["--allow-secret-hash"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    std::fs::remove_file(dir_c.path.join("app.active.state.1")).expect("remove archive");
    let out = st_run(
        &dir_c.path,
        &[
            "state",
            "show",
            "app.active",
            "--trust-keys",
            "trust.toml",
            "--capability",
            "inspect",
            "--capability",
            "evaluate",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stdout,
        b"{\"reason\":\"chain-missing\",\"state\":\"unverifiable\"}\n".as_slice()
    );

    // The evaluation engine runs with all ordinary capabilities: a head
    // whose env_names is empty and tainted is false needs no
    // read-secrets at step (8), so show with inspect+evaluate only
    // recomputes and reports current even when the document carries an
    // unreached Node::Env (the unselected contract check branch).
    let dir_unreached = st_fresh_temp();
    let unreached_doc = "schema = { server = OneOf(Table { host = String, contract = Table { tls = Bool, check { on = env.CHK == \"yes\" } } }, Null) }\nserver = null\nport = 1\n";
    let unreached_receipt = st_make_receipt(unreached_doc, &[("CHK", "yes")], None, "strict");
    st_write_str(&dir_unreached.path, "app.active", unreached_doc);
    st_write(
        &dir_unreached.path,
        "receipt.active",
        &unreached_receipt.bytes,
    );
    st_write_str(&dir_unreached.path, "env", "CHK=yes\n");
    st_key(&dir_unreached.path);
    let out = st_record(&dir_unreached.path, &["--env-file", "env"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = st_head(&dir_unreached.path, None);
    assert_eq!(
        head["applied"]["evaluation"]["env_names"],
        serde_json::json!([])
    );
    assert_eq!(
        head["applied"]["evaluation"]["tainted"],
        serde_json::json!(false)
    );
    let out = st_run(
        &dir_unreached.path,
        &[
            "state",
            "show",
            "app.active",
            "--trust-keys",
            "trust.toml",
            "--capability",
            "inspect",
            "--capability",
            "evaluate",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );

    // Record evaluation also runs with all ordinary capabilities: a
    // Data-mode envelope document declaring the authority capabilities
    // evaluate+inspect records under the narrowed record authorities
    // evaluate/apply/sign (the declared set is a subset of the engine's
    // ordinary set, though not of held).
    let dir_data = st_fresh_temp();
    let inner_payload = active_core::ir::Value::Table(
        [("port".to_string(), active_core::ir::Value::Int(1))]
            .into_iter()
            .collect(),
    );
    let inner_result = active_core::envelope::bound_content_hash(
        &inner_payload,
        None,
        None,
        &active_core::eval::Budget::strict(),
        active_core::ir::Mode::Data,
        Some("strict"),
        false,
    );
    let data_doc = format!(
        "active_mode = \"data\"\nenvelope = {{\n  version = \"2.0.0\",\n  profile = \"strict\",\n  capabilities = [\"evaluate\", \"inspect\"],\n  tainted = false,\n  payload = {{ port = 1 }},\n  result = \"{}\",\n  receipt = {{\n    outcome = \"clean\",\n    attenuation = {{ from = [\"evaluate\", \"inspect\"], to = [\"evaluate\", \"inspect\"], by = \"local\" }},\n    result = \"{}\",\n    mode = \"data\",\n    budget = {{ nodes = 100000, depth = 256, array_len = 100000, keys = 100000, wall_ms = 100, value_size = 10000000, total_size = 100000000 }}\n  }}\n}}\nport = 1\n",
        inner_result, inner_result
    );
    let data_receipt = st_make_receipt(&data_doc, &[], None, "strict");
    st_write_str(&dir_data.path, "app.active", &data_doc);
    st_write(&dir_data.path, "receipt.active", &data_receipt.bytes);
    st_key(&dir_data.path);
    let out = st_run(
        &dir_data.path,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--capability",
            "evaluate",
            "--capability",
            "apply",
            "--capability",
            "sign",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(st_stdout_generation(&out), 1);
}

fn assert_eq_code(output: &std::process::Output, code: &str) {
    assert_eq!(
        st_stderr_codes(output),
        st_code_set(&[code]),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn state_rejects_unknown_flag() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let conformance = st_conformance_dir();
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    st_write(dir, "app.active", &v1);
    st_write(dir, "receipt.active", &receipt_v1);
    st_key(dir);

    // Clap usage errors are exit 2.
    for args in [
        vec!["state", "record", "app.active", "--bogus"],
        vec![
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
        ],
        vec![
            "state",
            "record",
            "app.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
        vec![
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--kid",
            STATE_KID,
        ],
        vec![
            "state",
            "record",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
        vec![
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--reason",
            "bogus",
        ],
        vec!["state", "show", "app.active", "--bogus"],
        vec!["state", "show", "app.active", "extra-positional"],
        vec!["state", "bogus"],
        vec![
            "state",
            "record",
            "app.active",
            "--bogus",
            "--capability",
            "nonsense",
        ],
    ] {
        let out = st_run(dir, &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }

    // Invalid --capability (exit 1) beats missing authority; a complete
    // clap-valid invocation is required so clap does not exit 2 first.
    for args in [
        vec![
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--capability",
            "nonsense",
        ],
        vec!["state", "show", "app.active", "--capability", "nonsense"],
    ] {
        let out = st_run(dir, &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("invalid --capability"), "{stderr}");
        assert!(!stderr.contains("E049"), "{stderr}");
    }

    // Missing authority (E049) beats --sandbox-closure (clap-valid
    // invocation so the authority slot is reached).
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--capability",
            "apply",
            "--sandbox-closure",
            "missing.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[Error] E049:") && stderr.contains("evaluate"),
        "{stderr}"
    );
    let out = st_run(
        dir,
        &[
            "state",
            "show",
            "app.active",
            "--capability",
            "apply",
            "--sandbox-closure",
            "missing.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[Error] E049:") && stderr.contains("inspect"),
        "{stderr}"
    );

    // Authorities held + --sandbox-closure + aliased record output:
    // the sandbox refusal wins, nothing is written.
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--state",
            "app.active",
            "--sandbox-closure",
            "missing.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--sandbox-closure"), "{stderr}");
    assert!(!stderr.contains("aliases"), "{stderr}");
    assert!(!dir.join("app.active.state").exists());

    // Show: authorities held + --sandbox-closure + no --trust-keys: the
    // sandbox refusal wins over the no-trust-keys unverifiable JSON.
    let out = st_run(
        dir,
        &[
            "state",
            "show",
            "app.active",
            "--sandbox-closure",
            "missing.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--sandbox-closure"));

    // --sandbox-closure flag-drop scan first within its slot: the first
    // scanned flag in argv order is named.
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--lockfile",
            "missing.lock",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--sandbox-closure",
            "missing.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--sandbox-closure does not silently drop `--lockfile`"),
        "{stderr}"
    );
    // Every state flag is scanned, named in argv order.
    for (lead, flag) in [
        (vec!["--env-file", "env"], "--env-file"),
        (vec!["--state", "s.state"], "--state"),
        (vec!["--require-current"], "--require-current"),
    ] {
        let mut args: Vec<&str> = vec!["state", "show", "app.active"];
        args.extend_from_slice(&lead);
        args.extend_from_slice(&["--sandbox-closure", "missing.toml"]);
        let out = st_run(dir, &args);
        assert_eq!(out.status.code(), Some(1), "{flag}: {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!(
                "--sandbox-closure does not silently drop `{flag}`"
            )),
            "{flag}: {stderr}"
        );
    }
    for (lead, flag) in [
        (
            vec![
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
            "--receipt",
        ),
        (
            vec![
                "--key",
                "fixture.secret",
                "--receipt",
                "receipt.active",
                "--kid",
                STATE_KID,
            ],
            "--key",
        ),
        (
            vec![
                "--kid",
                STATE_KID,
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
            ],
            "--kid",
        ),
        (
            vec![
                "--expires",
                "2030-01-01",
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
            "--expires",
        ),
        (
            vec![
                "--reason",
                "apply",
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
            "--reason",
        ),
        (
            vec![
                "--allow-secret-hash",
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
            "--allow-secret-hash",
        ),
        (
            vec![
                "--state",
                "s.state",
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
            "--state",
        ),
        (
            vec![
                "--env-file",
                "env",
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
            ],
            "--env-file",
        ),
    ] {
        let mut args: Vec<&str> = vec!["state", "record", "app.active"];
        args.extend_from_slice(&lead);
        args.extend_from_slice(&["--sandbox-closure", "missing.toml"]);
        let out = st_run(dir, &args);
        assert_eq!(out.status.code(), Some(1), "{flag}: {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!(
                "--sandbox-closure does not silently drop `{flag}`"
            )),
            "{flag}: {stderr}"
        );
    }
    let out = st_run(
        dir,
        &[
            "state",
            "show",
            "app.active",
            "--sandbox-closure",
            "missing.toml",
            "--trust-keys",
            "trust.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--sandbox-closure does not silently drop `--trust-keys`"),
        "{stderr}"
    );
    // The sandbox slot precedes the identity refusal too.
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--state",
            "bad\"name.state",
            "--sandbox-closure",
            "missing.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--sandbox-closure"), "{stderr}");
    assert!(!stderr.contains("refusable"), "{stderr}");

    // The lexical identity refusal runs before any file read.
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "missing.active",
            "--receipt",
            "missing.receipt",
            "--key",
            "missing.key",
            "--kid",
            STATE_KID,
            "--state",
            "bad\"name.state",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: refusing a refusable state identity\n"
    );

    // The record aliasing check runs before any file read too: a state
    // path aliasing the document refuses without reading the receipt.
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "missing.receipt",
            "--key",
            "missing.key",
            "--kid",
            STATE_KID,
            "--state",
            "app.active",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: refusing aliased state output path: state head aliases document\n"
    );

    // Step (2a): a malformed --expires date is usage exit 2, after the
    // lockfile/envelope-trust slot and before either parse.
    let out = st_record(dir, &["--expires", "2026-13-99"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: refusing to sign with a malformed expiry (want YYYY-MM-DD)\n"
    );
    // Step (2a): an unreadable --envelope-trust file is the plain role
    // line and beats the document/receipt parses.
    let out = st_record(dir, &["--envelope-trust", "missing-trust.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: cannot read envelope-trust file\n"
    );
}

// ------------------------------------------------------------------
// Named tests: history attribution and lock mechanics
// ------------------------------------------------------------------

fn st_fixture_pair(dir: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
    let conformance = st_conformance_dir();
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let receipt_v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    st_write(dir, "app.active", &v1);
    st_write(dir, "receipt.active", &receipt_v1);
    st_key(dir);
    (v1, receipt_v1)
}

fn st_lock_path_for(dir: &std::path::Path, state_rel: &str) -> PathBuf {
    let state_path = dir.join(state_rel);
    let identity = match std::fs::canonicalize(&state_path) {
        Ok(canonical) => canonical,
        Err(_) => {
            let parent = match state_path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => dir,
            };
            let canonical_parent = std::fs::canonicalize(parent).expect("canonical parent");
            canonical_parent.join(state_path.file_name().expect("state file name"))
        }
    };
    let mut os = identity.into_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn st_hold_lock(path: &std::path::Path) -> std::fs::File {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .expect("open lock for holding");
    file.lock().expect("hold lock");
    file
}

#[test]
fn state_history_reason_is_entry_only() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let conformance = st_conformance_dir();
    let v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("document-v1.active"),
    )
    .expect("document-v1 payload");
    let v2 = v2_doc();
    let receipt_v1 = std::fs::read(
        conformance
            .join("state")
            .join("0156-record-show")
            .join("receipt-v1.active"),
    )
    .expect("receipt-v1 payload");
    let receipt_v2 = std::fs::read(
        conformance
            .join("state")
            .join("0160-rollback-state")
            .join("receipt-v2.active"),
    )
    .expect("receipt-v2 payload");
    st_write(dir, "app.active", &v1);
    st_write(dir, "receipt.active", &receipt_v1);
    st_write(dir, "receipt-v1.active", &receipt_v1);
    st_write(dir, "receipt-v2.active", &receipt_v2);
    st_key(dir);

    // gen1 genesis.
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gen1 = st_head(dir, None);
    assert_eq!(gen1["applied"]["reason"], "genesis");
    assert_eq!(gen1["history"], serde_json::json!([]));
    assert!(gen1["previous_state"].is_null());
    assert_eq!(gen1["history_truncated"], serde_json::json!(false));
    let gen1_bytes = std::fs::read(dir.join("app.active.state")).expect("gen1 head");

    // gen2 apply (default) records the predecessor's genesis entry.
    st_write(dir, "app.active", &v2);
    let out = st_record(dir, &["--receipt", "receipt-v2.active"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gen2 = st_head(dir, None);
    assert_eq!(gen2["applied"]["reason"], "apply");
    assert_eq!(
        gen2["history"],
        serde_json::json!([{
            "document_hash": gen1["applied"]["document_hash"],
            "generation": 1,
            "reason": "genesis",
        }])
    );
    assert_eq!(
        gen2["previous_state"].as_str().expect("previous"),
        st_sha256(&gen1_bytes)
    );
    let gen2_bytes = std::fs::read(dir.join("app.active.state")).expect("gen2 head");

    // gen3 rollback: the head reason is rollback; the predecessor entry
    // keeps its own apply label, never the new rollback label.
    st_write(dir, "app.active", &v1);
    let out = st_record(
        dir,
        &["--receipt", "receipt-v1.active", "--reason", "rollback"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gen3 = st_head(dir, None);
    assert_eq!(gen3["applied"]["reason"], "rollback");
    assert_eq!(
        gen3["history"],
        serde_json::json!([
            {
                "document_hash": gen2["applied"]["document_hash"],
                "generation": 2,
                "reason": "apply",
            },
            {
                "document_hash": gen1["applied"]["document_hash"],
                "generation": 1,
                "reason": "genesis",
            }
        ])
    );
    assert_eq!(
        gen3["previous_state"].as_str().expect("previous"),
        st_sha256(&gen2_bytes)
    );
    let gen3_bytes = std::fs::read(dir.join("app.active.state")).expect("gen3 head");

    // gen4 apply: gen3's rollback label is copied into gen3's own history
    // entry when it becomes the predecessor.
    st_write(dir, "app.active", &v2);
    let out = st_record(dir, &["--receipt", "receipt-v2.active"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gen4 = st_head(dir, None);
    assert_eq!(gen4["applied"]["reason"], "apply");
    assert_eq!(
        gen4["history"],
        serde_json::json!([
            {
                "document_hash": gen3["applied"]["document_hash"],
                "generation": 3,
                "reason": "rollback",
            },
            {
                "document_hash": gen2["applied"]["document_hash"],
                "generation": 2,
                "reason": "apply",
            },
            {
                "document_hash": gen1["applied"]["document_hash"],
                "generation": 1,
                "reason": "genesis",
            }
        ])
    );
    assert_eq!(
        gen4["previous_state"].as_str().expect("previous"),
        st_sha256(&gen3_bytes)
    );

    // Invalid reason combinations: exit 2 with the pinned invalid-reason
    // lines, no generation allocated.
    let dir_bad = st_fresh_temp();
    let _ = st_fixture_pair(&dir_bad.path);
    let out = st_record(&dir_bad.path, &["--reason", "apply"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        "Error: invalid-reason: apply and rollback require a predecessor\n"
    );
    assert!(std::fs::symlink_metadata(dir_bad.path.join("app.active.state")).is_err());
    let out = st_record(&dir_bad.path, &["--reason", "rollback"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        "Error: invalid-reason: apply and rollback require a predecessor\n"
    );
    let out = st_record(&dir_bad.path, &["--reason", "genesis"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(st_head(&dir_bad.path, None)["applied"]["reason"], "genesis");
    let out = st_record(&dir_bad.path, &["--reason", "genesis"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        "Error: invalid-reason: genesis requires no predecessor\n"
    );
    // The refusal above wrote nothing: the head is still gen1.
    let head = st_head(&dir_bad.path, None);
    assert_eq!(head["applied"]["generation"], 1);

    // History length and truncation: false at generations 1-9, true from
    // generation 10; min(8, generation-1) contiguous descending entries.
    let dir_hist = st_fresh_temp();
    let _ = st_fixture_pair(&dir_hist.path);
    for generation in 1i64..=10 {
        let out = st_record(&dir_hist.path, &[]);
        assert!(
            out.status.success(),
            "gen {generation}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let head = st_head(&dir_hist.path, None);
        assert_eq!(head["applied"]["generation"], generation);
        let history = head["history"].as_array().expect("history");
        let expected_len = std::cmp::min(8i64, generation - 1) as usize;
        assert_eq!(history.len(), expected_len, "gen {generation}");
        for (index, entry) in history.iter().enumerate() {
            assert_eq!(
                entry["generation"],
                generation - 1 - index as i64,
                "gen {generation} entry {index}"
            );
            let reason = entry["reason"].as_str().expect("reason");
            if entry["generation"] == 1 {
                assert_eq!(reason, "genesis");
            } else {
                assert!(matches!(reason, "apply" | "rollback"));
            }
        }
        assert_eq!(
            head["history_truncated"],
            serde_json::json!(generation - 1 > 8),
            "gen {generation}"
        );
    }
    // At gen 10 the gen-1 archive was pruned; the chain to gen 9 still
    // verifies.
    assert!(
        std::fs::symlink_metadata(dir_hist.path.join("app.active.state.1")).is_err(),
        "gen-10 record prunes the gen-1 archive"
    );
    assert!(dir_hist.path.join("app.active.state.2").is_file());
    assert!(dir_hist.path.join("app.active.state.9").is_file());
    let out = st_show(&dir_hist.path, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":10,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
}

fn st_spawn_record(dir: &std::path::Path, extra: &[&str]) -> std::process::Child {
    use std::process::Stdio;
    let args = st_record_args(extra);
    Command::new(env!("CARGO_BIN_EXE_active"))
        .args(&args)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn active")
}

fn st_stdout_generation(output: &std::process::Output) -> i64 {
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("record stdout");
    json["generation"].as_i64().expect("generation")
}

#[test]
fn state_lock_contention_wait_then_proceed() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let _ = st_fixture_pair(dir);
    let lock_path = st_lock_path_for(dir, "app.active.state");
    let hold = st_hold_lock(&lock_path);
    let mut first = st_spawn_record(dir, &[]);
    let mut second = st_spawn_record(dir, &[]);
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(
        first.try_wait().expect("poll first").is_none(),
        "the first record must wait on the held lock"
    );
    assert!(
        second.try_wait().expect("poll second").is_none(),
        "the second record must wait on the held lock"
    );
    drop(hold);
    let out_first = first.wait_with_output().expect("wait first");
    let out_second = second.wait_with_output().expect("wait second");
    for (name, out) in [("first", &out_first), ("second", &out_second)] {
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mut generations = [
        st_stdout_generation(&out_first),
        st_stdout_generation(&out_second),
    ];
    generations.sort_unstable();
    assert_eq!(
        generations,
        [1, 2],
        "the loser waited, then read the winner's predecessor: distinct contiguous generations"
    );
    let head = st_head(dir, None);
    assert_eq!(head["applied"]["generation"], 2);
    assert_eq!(
        head["history"],
        serde_json::json!([{
            "document_hash": head["applied"]["document_hash"],
            "generation": 1,
            "reason": "genesis",
        }])
    );
    assert!(dir.join("app.active.state.1").is_file());
    assert!(
        lock_path.is_file(),
        "the lock file is never deleted after release"
    );
}

#[test]
fn state_lock_contention_timeout_refuses() {
    // Timeout arm: held past 5 s = exit 1 with the exact timeout line,
    // stored diagnostics preceding it, no state change.
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let warning_doc = "port = 1\nport = 1\n";
    let receipt = st_make_receipt(warning_doc, &[], None, "strict");
    st_write_str(dir, "app.active", warning_doc);
    st_write(dir, "receipt.active", &receipt.bytes);
    st_key(dir);
    let lock_path = st_lock_path_for(dir, "app.active.state");
    std::fs::write(&lock_path, b"").expect("seed lock file");
    let lock_before = std::fs::read(&lock_path).expect("lock bytes");
    let hold = st_hold_lock(&lock_path);
    let started = std::time::Instant::now();
    let out = st_record(dir, &[]);
    let elapsed = started.elapsed();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        "app.active:2:1: [Warning] W011: duplicate key 'port'; last wins\nError: cannot acquire state lock: held by another record after 5 s\n"
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(5),
        "timeout must wait the full 5 s window: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(12),
        "timeout must not wait unboundedly: {elapsed:?}"
    );
    assert!(std::fs::symlink_metadata(dir.join("app.active.state")).is_err());
    assert!(std::fs::symlink_metadata(dir.join("app.active.state.sig")).is_err());
    assert!(std::fs::symlink_metadata(dir.join("app.active.state.1")).is_err());
    drop(hold);
    assert_eq!(
        std::fs::read(&lock_path).expect("lock bytes"),
        lock_before,
        "the lock file content is never state and never written"
    );

    // Absent-parent arm: step (9) refuses with the exact line, stored
    // diagnostics preceding it, and creates nothing.
    let dir_absent = st_fresh_temp();
    st_write_str(&dir_absent.path, "app.active", warning_doc);
    st_write(&dir_absent.path, "receipt.active", &receipt.bytes);
    st_key(&dir_absent.path);
    let out = st_record(
        &dir_absent.path,
        &["--state", "missingdir/app.active.state"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        "app.active:2:1: [Warning] W011: duplicate key 'port'; last wins\nError: cannot acquire state lock: state head parent directory does not exist\n"
    );
    assert!(
        !dir_absent.path.join("missingdir").exists(),
        "no directory, lock, archive, head, or sidecar is created"
    );
    let mut names: Vec<String> = std::fs::read_dir(&dir_absent.path)
        .expect("read dir")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "app.active",
            "fixture.public",
            "fixture.secret",
            "receipt.active",
            "trust.toml"
        ]
    );

    // Open-failure arm: a pre-existing read-only regular lock file whose
    // read+write open the platform refuses yields the exact open line;
    // recorded n/a where the platform allows the open.
    let dir_open = st_fresh_temp();
    let _ = st_fixture_pair(&dir_open.path);
    let lock_open_path = st_lock_path_for(&dir_open.path, "app.active.state");
    std::fs::write(&lock_open_path, b"lockbytes").expect("write lock");
    let mut permissions = std::fs::metadata(&lock_open_path)
        .expect("lock metadata")
        .permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&lock_open_path, permissions).expect("set readonly");
    let out = st_record(&dir_open.path, &[]);
    if out.status.code() == Some(1) {
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            "Error: cannot acquire state lock: state lock file could not be opened\n"
        );
        assert!(std::fs::symlink_metadata(dir_open.path.join("app.active.state")).is_err());
        assert!(std::fs::symlink_metadata(dir_open.path.join("app.active.state.sig")).is_err());
        assert_eq!(
            std::fs::read(&lock_open_path).expect("lock bytes"),
            b"lockbytes"
        );
        st_set_writable(&lock_open_path);
        let out = st_record(&dir_open.path, &[]);
        assert!(
            out.status.success(),
            "following clean record must proceed once writable: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 1);
    } else {
        eprintln!("n/a: platform allows read+write open of a read-only lock file");
        st_set_writable(&lock_open_path);
        assert!(out.status.success());
    }
}

#[cfg(unix)]
fn st_set_writable(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = std::fs::metadata(path)
        .expect("lock metadata")
        .permissions();
    permissions.set_mode(0o644);
    std::fs::set_permissions(path, permissions).expect("restore writable");
}

#[cfg(windows)]
fn st_set_writable(path: &std::path::Path) {
    // `Permissions::set_readonly(false)` widens write access for every user
    // on Windows (clippy::permissions_set_readonly_false); `attrib -R`
    // clears the readonly attribute on exactly this file.
    let status = std::process::Command::new("attrib")
        .arg("-R")
        .arg(path)
        .status()
        .expect("attrib -R");
    assert!(
        status.success(),
        "attrib -R must clear the readonly attribute on {}",
        path.display()
    );
}

#[cfg(not(any(unix, windows)))]
fn st_set_writable(path: &std::path::Path) {
    let mut permissions = std::fs::metadata(path)
        .expect("lock metadata")
        .permissions();
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions).expect("restore writable");
}

/// Create a hard link for a mandatory hardlink sub-case. Returns false
/// when the platform/filesystem cannot create hardlinks (the caller
/// records the n/a reason and skips that arm); any other error is a
/// test bug and panics.
fn st_try_hardlink(src: &std::path::Path, dst: &std::path::Path, what: &str) -> bool {
    match std::fs::hard_link(src, dst) {
        Ok(()) => true,
        Err(error) if st_hardlink_unsupported(&error) => false,
        Err(error) => panic!("hardlink {what}: {error}"),
    }
}

fn st_hardlink_unsupported(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    match error.raw_os_error() {
        // Unix: EPERM (vfat/FAT), EXDEV, EMLINK, EOPNOTSUPP/ENOTSUP.
        #[cfg(unix)]
        Some(code) if matches!(code, 1 | 18 | 31 | 95) => true,
        // Windows: ERROR_INVALID_FUNCTION, ERROR_ACCESS_DENIED,
        // ERROR_NOT_SUPPORTED (filesystems without hardlinks).
        #[cfg(windows)]
        Some(code) if matches!(code, 1 | 5 | 50) => true,
        _ => false,
    }
}

fn st_hardlink_n_a(what: &str) {
    eprintln!("n/a: platform/filesystem cannot create hardlinks ({what})");
}

/// Platform-visible permission identity of a file: Unix mode bits, or
/// the Windows readonly flag plus file attributes.
fn st_permission_identity(path: &std::path::Path) -> String {
    let meta = std::fs::metadata(path).expect("permission metadata");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        format!("mode:{:o}", meta.permissions().mode())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        format!(
            "readonly:{} attrs:{:x}",
            meta.permissions().readonly(),
            meta.file_attributes()
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        format!("readonly:{}", meta.permissions().readonly())
    }
}

fn st_try_symlink_file(target: &std::path::Path, link: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        false
    }
}

#[test]
fn state_lock_leftover_file_does_not_block() {
    // A leftover regular lock file with no holder does not block; it is
    // reused as the same lock file and its bytes are never written.
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let _ = st_fixture_pair(dir);
    let lock_path = st_lock_path_for(dir, "app.active.state");
    std::fs::write(&lock_path, b"leftover-bytes").expect("write leftover lock");
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(st_stdout_generation(&out), 1);
    assert_eq!(
        std::fs::read(&lock_path).expect("lock bytes"),
        b"leftover-bytes",
        "a leftover lock file is reused, never truncated or written"
    );

    // Directory lock refused with the exact non-regular line.
    let dir_dir = st_fresh_temp();
    let _ = st_fixture_pair(&dir_dir.path);
    let lock_dir = st_lock_path_for(&dir_dir.path, "app.active.state");
    std::fs::create_dir(&lock_dir).expect("lock directory");
    let out = st_record(&dir_dir.path, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        ST_LOCK_NONREGULAR_LINE
    );
    assert!(lock_dir.is_dir());
    assert!(std::fs::symlink_metadata(dir_dir.path.join("app.active.state")).is_err());
    assert!(std::fs::symlink_metadata(dir_dir.path.join("app.active.state.sig")).is_err());

    // Symlink lock refused unfollowed; target byte-identical.
    let dir_link = st_fresh_temp();
    let _ = st_fixture_pair(&dir_link.path);
    let lock_link = st_lock_path_for(&dir_link.path, "app.active.state");
    let target = dir_link.path.join("target.bin");
    std::fs::write(&target, b"target-bytes").expect("write target");
    if st_try_symlink_file(&target, &lock_link) {
        let out = st_record(&dir_link.path, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            ST_LOCK_NONREGULAR_LINE
        );
        assert_eq!(
            std::fs::read(&target).expect("target bytes"),
            b"target-bytes"
        );
        assert!(std::fs::symlink_metadata(&lock_link)
            .expect("lock link metadata")
            .file_type()
            .is_symlink());
        assert!(std::fs::symlink_metadata(dir_link.path.join("app.active.state")).is_err());
    } else {
        eprintln!("n/a: symlink creation is not permitted on this platform");
    }

    // Dangling symlink lock refused unfollowed; target never created.
    let dir_dangling = st_fresh_temp();
    let _ = st_fixture_pair(&dir_dangling.path);
    let lock_dangling = st_lock_path_for(&dir_dangling.path, "app.active.state");
    let missing_target = dir_dangling.path.join("no-such-target");
    if st_try_symlink_file(&missing_target, &lock_dangling) {
        let out = st_record(&dir_dangling.path, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            ST_LOCK_NONREGULAR_LINE
        );
        assert!(
            std::fs::symlink_metadata(&missing_target).is_err(),
            "the tool never creates the link target"
        );
        assert!(std::fs::symlink_metadata(&lock_dangling)
            .expect("dangling link metadata")
            .file_type()
            .is_symlink());
    } else {
        eprintln!("n/a: dangling symlink creation is not permitted on this platform");
    }
}

#[test]
fn state_lock_released_on_refusal() {
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let _ = st_fixture_pair(dir);
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A refusal after step (9): invalid-reason under the lock (genesis with
    // a predecessor) releases the lock, so the next record proceeds
    // without waiting.
    let out = st_record(dir, &["--reason", "genesis"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        "Error: invalid-reason: genesis requires no predecessor\n"
    );
    let started = std::time::Instant::now();
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(st_stdout_generation(&out), 2);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "the refused record must release its lock immediately"
    );

    // An alias refusal under the lock (step 11 archive-to-write) also
    // releases: the archive-to-write <state>.2 is hardlinked to the
    // document, gen-3 record refuses, the link is removed, and the next
    // record proceeds as gen 3 without waiting.
    let archive_to_write = dir.join("app.active.state.2");
    if !st_try_hardlink(
        &dir.join("app.active"),
        &archive_to_write,
        "archive-to-write to document",
    ) {
        st_hardlink_n_a("archive-to-write to document");
        return;
    }
    let head_before = std::fs::read(dir.join("app.active.state")).expect("head");
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        "Error: refusing aliased state output path: state archive aliases document\n"
    );
    assert_eq!(
        std::fs::read(dir.join("app.active.state")).expect("head"),
        head_before,
        "the refusal writes nothing"
    );
    std::fs::remove_file(&archive_to_write).expect("remove offending link");
    let started = std::time::Instant::now();
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(st_stdout_generation(&out), 3);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "the alias refusal must release its lock immediately"
    );
}

// ------------------------------------------------------------------
// Named test: lock alias spellings, hardlink matrix, archive/prune
// ------------------------------------------------------------------

const ST_HEAD_HARDLINK_LINE: &str =
    "Error: refusing aliased state output path: state head has multiple hard links\n";
#[cfg(windows)]
const ST_COMPONENT_LINE: &str =
    "Error: refusing aliased state output path: state head has a Windows alternate-data-stream or reserved-device component\n";
const ST_LOCK_NONREGULAR_LINE: &str =
    "Error: refusing aliased state output path: state lock is a symlink, reparse point, or non-regular file\n";
const ST_PRUNE_WARNING_LINE: &str =
    "Warning: could not prune old state archive(s); committed state head is valid\n";

fn st_seed_auxiliary_inputs(dir: &std::path::Path) {
    st_write_str(dir, "env", "UNUSED_ENV=1\n");
    st_write_str(dir, "active.lock", "lock-v1\n");
}

/// Build and sign a canonical predecessor state head at `generation`
/// whose applier is fixture-state/app.active.state (or `applier_path`).
fn st_write_predecessor(
    dir: &std::path::Path,
    state_rel: &str,
    applier_path: &str,
    generation: i64,
    document_hash: &str,
) -> Vec<u8> {
    let history_len = std::cmp::min(8i64, generation - 1);
    let mut history = Vec::new();
    for index in 0..history_len {
        let entry_generation = generation - 1 - index;
        history.push(serde_json::json!({
            "document_hash": document_hash,
            "generation": entry_generation,
            "reason": if entry_generation == 1 { "genesis" } else { "apply" },
        }));
    }
    let previous_state = if generation == 1 {
        serde_json::Value::Null
    } else {
        serde_json::json!(st_sha256(b"predecessor"))
    };
    let value = serde_json::json!({
        "applied": {
            "document_hash": document_hash,
            "evaluation": {
                "budget": {
                    "array_len": 100000i64,
                    "depth": 256i64,
                    "keys": 100000i64,
                    "nodes": 100000i64,
                    "total_size": 100000000i64,
                    "value_size": 10000000i64,
                    "wall_ms": 100i64,
                },
                "budget_profile": "strict",
                "env_names": [],
                "mode": "config",
                "profile": null,
                "schema_version": null,
                "tainted": false,
            },
            "generation": generation,
            "reason": if generation == 1 { "genesis" } else { "apply" },
            "receipt": st_sha256(b"predecessor-receipt"),
            "source_name": "app.active",
        },
        "applier": { "kid": STATE_KID, "path": applier_path },
        "history": history,
        "history_truncated": generation - 1 > 8,
        "previous_state": previous_state,
        "receipt_sender": null,
        "secret_hash_allowed": false,
        "state_version": 2,
    });
    let bytes = active_core::state::canonical_state_value_bytes(&value);
    std::fs::write(dir.join(state_rel), &bytes).expect("write predecessor head");
    let out = st_run(
        dir,
        &[
            "sign",
            "--force",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            state_rel,
        ],
    );
    assert!(
        out.status.success(),
        "predecessor sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bytes
}

fn st_record_with_inputs(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let mut args: Vec<&str> = vec![
        "state",
        "record",
        "app.active",
        "--receipt",
        "receipt.active",
        "--key",
        "fixture.secret",
        "--kid",
        STATE_KID,
        "--env-file",
        "env",
        "--lockfile",
        "active.lock",
        "--envelope-trust",
        "trust.toml",
    ];
    args.extend_from_slice(extra);
    st_run(dir, &args)
}

fn st_alias_matrix_case(output_role: &str, protected_role: &str) -> bool {
    let protected_name = match protected_role {
        "document" => "app.active",
        "receipt" => "receipt.active",
        "key" => "fixture.secret",
        "env-file" => "env",
        "lockfile" => "active.lock",
        "envelope-trust file" => "trust.toml",
        other => panic!("unknown protected role {other}"),
    };
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    st_seed_auxiliary_inputs(dir);
    let output_path = match output_role {
        "state head" => dir.join("app.active.state"),
        "state sidecar" => dir.join("app.active.state.sig"),
        "state lock" => st_lock_path_for(dir, "app.active.state"),
        other => panic!("unknown output role {other}"),
    };
    let what = format!("{protected_role} -> {output_role}");
    if !st_try_hardlink(&dir.join(protected_name), &output_path, &what) {
        st_hardlink_n_a(&what);
        return false;
    }
    let expected_line = match output_role {
        "state head" => ST_HEAD_HARDLINK_LINE.to_string(),
        "state sidecar" => format!(
            "Error: refusing aliased state output path: state sidecar aliases {protected_role}\n"
        ),
        "state lock" => format!(
            "Error: refusing aliased state output path: state lock aliases {protected_role}\n"
        ),
        other => panic!("unknown output role {other}"),
    };
    let snapshot: Vec<(&str, PathBuf)> = [
        "app.active",
        "receipt.active",
        "fixture.secret",
        "env",
        "active.lock",
        "trust.toml",
    ]
    .iter()
    .map(|name| (*name, dir.join(name)))
    .chain(std::iter::once(("__output", output_path.clone())))
    .collect();
    let before: Vec<Vec<u8>> = snapshot
        .iter()
        .map(|(_, path)| std::fs::read(path).expect("snapshot bytes"))
        .collect();
    let out = st_record_with_inputs(dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{output_role} aliases {protected_role}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        expected_line.as_str(),
        "{output_role} aliases {protected_role}"
    );
    for ((name, path), bytes) in snapshot.iter().zip(before.iter()) {
        assert_eq!(
            &std::fs::read(path).expect("read back"),
            bytes,
            "{output_role}/{protected_role}: {name} must stay byte-identical"
        );
    }
    // No generation was allocated and no other output appeared.
    if output_role != "state head" {
        assert!(std::fs::symlink_metadata(dir.join("app.active.state")).is_err());
    }
    if output_role != "state sidecar" {
        assert!(std::fs::symlink_metadata(dir.join("app.active.state.sig")).is_err());
    }
    assert!(std::fs::symlink_metadata(dir.join("app.active.state.1")).is_err());
    // The lock is released and a following clean record proceeds.
    std::fs::remove_file(&output_path).expect("remove offending link");
    let out = st_record_with_inputs(dir, &[]);
    assert!(
        out.status.success(),
        "{output_role}/{protected_role} following clean record: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(st_stdout_generation(&out), 1);
    true
}

fn st_lock_alias_contention_subcase() {
    // Relative vs absolute state spelling contend on one lock.
    let temp = st_fresh_temp();
    let dir = &temp.path;
    let _ = st_fixture_pair(dir);
    let lock_path = st_lock_path_for(dir, "app.active.state");
    let hold = st_hold_lock(&lock_path);
    let absolute_state = dir.join("app.active.state");
    let absolute_state_str = absolute_state.to_str().expect("utf8").to_string();
    let mut relative = st_spawn_record(dir, &["--state", "app.active.state"]);
    let mut absolute = st_spawn_record(dir, &["--state", absolute_state_str.as_str()]);
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(
        relative.try_wait().expect("poll relative").is_none(),
        "the relative spelling must contend on the held lock"
    );
    assert!(
        absolute.try_wait().expect("poll absolute").is_none(),
        "the absolute spelling must contend on the same lock"
    );
    drop(hold);
    let out_relative = relative.wait_with_output().expect("wait relative");
    let out_absolute = absolute.wait_with_output().expect("wait absolute");
    // Both spellings contend on the one OS lock: exactly one wins and
    // allocates generation 1; the loser waited, then read the winner's
    // predecessor and refuses E039 because the sidecar binds the winner's
    // supplied spelling (no fork, no second generation).
    let (winner, loser, loser_name) = if out_relative.status.success() {
        (&out_relative, &out_absolute, "absolute")
    } else {
        (&out_absolute, &out_relative, "relative")
    };
    assert!(
        winner.status.success(),
        "relative: {} / absolute: {}",
        String::from_utf8_lossy(&out_relative.stderr),
        String::from_utf8_lossy(&out_absolute.stderr)
    );
    assert_eq!(st_stdout_generation(winner), 1);
    assert_eq!(loser.status.code(), Some(1), "{loser_name}");
    assert!(loser.stdout.is_empty(), "{loser_name}");
    assert_eq!(
        st_stderr_codes(loser),
        st_code_set(&["E039"]),
        "{loser_name}: {}",
        String::from_utf8_lossy(&loser.stderr)
    );
    let head = st_head(dir, None);
    assert_eq!(head["applied"]["generation"], 1);
    let winner_spelling = {
        let json: serde_json::Value = serde_json::from_slice(&winner.stdout).expect("stdout");
        json["state"].as_str().expect("state spelling").to_string()
    };
    // A follow-up record using the winner's spelling extends contiguously.
    let out = st_record(dir, &["--state", winner_spelling.as_str()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(st_stdout_generation(&out), 2);

    // ./app.active spelling: applier.path and stdout keep the supplied
    // spelling; sidecar is derived; source_name is relativised.
    let dir_dot = st_fresh_temp();
    let _ = st_fixture_pair(&dir_dot.path);
    let out = st_run(
        &dir_dot.path,
        &[
            "state",
            "record",
            "./app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"state\":\"./app.active.state\"}\n".as_slice()
    );
    let head = st_head(&dir_dot.path, None);
    assert_eq!(head["applier"]["path"], "./app.active.state");
    assert_eq!(head["applied"]["source_name"], "app.active");
    assert!(dir_dot.path.join("app.active.state.sig").is_file());
    let out = st_run(
        &dir_dot.path,
        &[
            "state",
            "show",
            "app.active",
            "--state",
            "app.active.state",
            "--trust-keys",
            "trust.toml",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Explicit --state wins for stdout, applier.path, identity, and show
    // derivation alike.
    let dir_state = st_fresh_temp();
    let _ = st_fixture_pair(&dir_state.path);
    let out = st_record(&dir_state.path, &["--state", "other.state"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"state\":\"other.state\"}\n".as_slice()
    );
    let head = st_head(&dir_state.path, Some("other.state"));
    assert_eq!(head["applier"]["path"], "other.state");
    assert!(dir_state.path.join("other.state.sig").is_file());
    assert!(std::fs::symlink_metadata(dir_state.path.join("app.active.state")).is_err());
    let out = st_show(
        &dir_state.path,
        &["--state", "other.state", "--trust-keys", "trust.toml"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
}

fn st_hardlink_matrix_subcases() {
    let protected_roles = [
        "document",
        "receipt",
        "key",
        "env-file",
        "lockfile",
        "envelope-trust file",
    ];
    'matrix: for output_role in ["state head", "state sidecar", "state lock"] {
        for protected_role in protected_roles {
            if !st_alias_matrix_case(output_role, protected_role) {
                break 'matrix;
            }
        }
    }

    // head hardlinked to sidecar / head hardlinked to lock: the head
    // link-count refusal wins.
    for other in ["app.active.state.sig", "app.active.state.lock"] {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        st_seed_auxiliary_inputs(dir);
        let head_path = dir.join("app.active.state");
        std::fs::write(&head_path, b"dummy-head").expect("dummy head");
        let other_path = if other == "app.active.state.lock" {
            st_lock_path_for(dir, "app.active.state")
        } else {
            dir.join(other)
        };
        if !st_try_hardlink(&head_path, &other_path, "head pair") {
            st_hardlink_n_a("head pair");
            continue;
        }
        let out = st_record_with_inputs(dir, &[]);
        assert_eq!(out.status.code(), Some(1), "head <-> {other}");
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            ST_HEAD_HARDLINK_LINE,
            "head <-> {other}"
        );
        assert_eq!(
            std::fs::read(&head_path).expect("head bytes"),
            b"dummy-head"
        );
        std::fs::remove_file(&other_path).expect("remove other link");
        std::fs::remove_file(&head_path).expect("remove head link");
        let out = st_record_with_inputs(dir, &[]);
        assert!(
            out.status.success(),
            "head <-> {other} clean follow-up: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 1);
    }

    // sidecar hardlinked to lock (neither is the head).
    'sidecar_lock: {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        st_seed_auxiliary_inputs(dir);
        let sidecar = dir.join("app.active.state.sig");
        let lock = st_lock_path_for(dir, "app.active.state");
        std::fs::write(&sidecar, b"dummy-side").expect("dummy sidecar");
        if !st_try_hardlink(&sidecar, &lock, "sidecar-lock") {
            st_hardlink_n_a("sidecar-lock");
            break 'sidecar_lock;
        }
        let out = st_record_with_inputs(dir, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            "Error: refusing aliased state output path: state sidecar aliases state lock\n"
        );
        assert!(std::fs::symlink_metadata(dir.join("app.active.state")).is_err());
        std::fs::remove_file(&lock).expect("remove lock link");
        std::fs::remove_file(&sidecar).expect("remove sidecar link");
        let out = st_record_with_inputs(dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 1);
    }

    // archive-to-write hardlinked to the document: refusal at the start
    // of step (11), nothing written or pruned.
    'archive_doc: {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        let out = st_record(dir, &[]);
        assert!(out.status.success());
        let gen1_head = std::fs::read(dir.join("app.active.state")).expect("head");
        let document_bytes = std::fs::read(dir.join("app.active")).expect("doc");
        let archive_to_write = dir.join("app.active.state.1");
        if !st_try_hardlink(&dir.join("app.active"), &archive_to_write, "archive") {
            st_hardlink_n_a("archive");
            break 'archive_doc;
        }
        let out = st_record(dir, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            "Error: refusing aliased state output path: state archive aliases document\n"
        );
        assert_eq!(
            std::fs::read(dir.join("app.active.state")).expect("head"),
            gen1_head
        );
        assert_eq!(
            std::fs::read(dir.join("app.active")).expect("doc"),
            document_bytes
        );
        assert_eq!(
            std::fs::read(&archive_to_write).expect("archive link"),
            document_bytes
        );
        std::fs::remove_file(&archive_to_write).expect("remove archive link");
        let out = st_record(dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 2);
        assert_eq!(
            std::fs::read(dir.join("app.active.state.1")).expect("archive"),
            gen1_head
        );
    }

    // archive-to-write hardlinked to the head: the head hardlink refusal
    // wins at step (1).
    'archive_head: {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        let out = st_record(dir, &[]);
        assert!(out.status.success());
        let gen1_head = std::fs::read(dir.join("app.active.state")).expect("head");
        let archive_to_write = dir.join("app.active.state.1");
        if !st_try_hardlink(
            &dir.join("app.active.state"),
            &archive_to_write,
            "archive to head",
        ) {
            st_hardlink_n_a("archive to head");
            break 'archive_head;
        }
        let out = st_record(dir, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            ST_HEAD_HARDLINK_LINE
        );
        assert_eq!(
            std::fs::read(dir.join("app.active.state")).expect("head"),
            gen1_head
        );
        std::fs::remove_file(&archive_to_write).expect("remove archive link");
        let out = st_record(dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 2);
    }

    // Prune target hardlinked to the document: refusal at the start of
    // step (11), nothing written or pruned.
    'prune_doc: {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        for _ in 0..10 {
            let out = st_record(dir, &[]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let gen10_head = std::fs::read(dir.join("app.active.state")).expect("head");
        let document_bytes = std::fs::read(dir.join("app.active")).expect("doc");
        let prune_target = dir.join("app.active.state.1");
        if !st_try_hardlink(&dir.join("app.active"), &prune_target, "prune target") {
            st_hardlink_n_a("prune target");
            break 'prune_doc;
        }
        let out = st_record(dir, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            "Error: refusing aliased state output path: state archive aliases document\n"
        );
        assert_eq!(
            std::fs::read(dir.join("app.active.state")).expect("head"),
            gen10_head
        );
        assert_eq!(
            std::fs::read(&prune_target).expect("prune link"),
            document_bytes
        );
        std::fs::remove_file(&prune_target).expect("remove prune link");
        let out = st_record(dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 11);
    }

    // Positive controls: a sidecar and an archive hardlinked only to an
    // unprotected sentinel record successfully; the write replaces the
    // name and the sentinel keeps the old bytes.
    'positive: {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        let sentinel = dir.join("sentinel.bin");
        std::fs::write(&sentinel, b"old-sentinel").expect("sentinel");
        let sidecar = dir.join("app.active.state.sig");
        if !st_try_hardlink(&sentinel, &sidecar, "sentinel sidecar") {
            st_hardlink_n_a("sentinel sidecar");
            break 'positive;
        }
        let out = st_record(dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(std::fs::read(&sentinel).expect("sentinel"), b"old-sentinel");
        let sidecar_bytes = std::fs::read(&sidecar).expect("sidecar");
        assert_ne!(sidecar_bytes.as_slice(), b"old-sentinel");
        assert!(String::from_utf8_lossy(&sidecar_bytes).contains("kid = \"fixture-state\""));
        let gen1_head = std::fs::read(dir.join("app.active.state")).expect("head");
        let sentinel2 = dir.join("sentinel2.bin");
        std::fs::write(&sentinel2, b"old-sentinel2").expect("sentinel2");
        let archive = dir.join("app.active.state.1");
        if !st_try_hardlink(&sentinel2, &archive, "sentinel archive") {
            st_hardlink_n_a("sentinel archive");
            break 'positive;
        }
        let out = st_record(dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read(&sentinel2).expect("sentinel2"),
            b"old-sentinel2"
        );
        assert_eq!(std::fs::read(&archive).expect("archive"), gen1_head);
    }
}

fn st_archive_prune_timing_subcases() {
    // genesis + valid predecessor whose archive-to-write is hardlinked to
    // the document = invalid-reason exit 2, never the alias refusal.
    'timing_genesis: {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        let out = st_record(dir, &[]);
        assert!(out.status.success());
        let gen1_head = std::fs::read(dir.join("app.active.state")).expect("head");
        let document_bytes = std::fs::read(dir.join("app.active")).expect("doc");
        let archive = dir.join("app.active.state.1");
        if !st_try_hardlink(&dir.join("app.active"), &archive, "archive") {
            st_hardlink_n_a("archive");
            break 'timing_genesis;
        }
        let out = st_record(dir, &["--reason", "genesis"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            "Error: invalid-reason: genesis requires no predecessor\n"
        );
        assert_eq!(
            std::fs::read(dir.join("app.active.state")).expect("head"),
            gen1_head
        );
        assert_eq!(std::fs::read(&archive).expect("archive"), document_bytes);
    }

    // Valid predecessor with a missing/malformed sidecar beside a prune
    // target hardlinked to the document = E032, never the alias refusal.
    for missing in [true, false] {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        for _ in 0..10 {
            let out = st_record(dir, &[]);
            assert!(out.status.success());
        }
        let gen10_head = std::fs::read(dir.join("app.active.state")).expect("head");
        let document_bytes = std::fs::read(dir.join("app.active")).expect("doc");
        let prune_target = dir.join("app.active.state.1");
        if !st_try_hardlink(&dir.join("app.active"), &prune_target, "prune") {
            st_hardlink_n_a("prune");
            break;
        }
        let sidecar = dir.join("app.active.state.sig");
        if missing {
            std::fs::remove_file(&sidecar).expect("remove sidecar");
        } else {
            std::fs::write(&sidecar, b"not toml [[[").expect("malformed sidecar");
        }
        let out = st_record(dir, &[]);
        assert_eq!(out.status.code(), Some(1), "missing={missing}");
        assert!(out.stdout.is_empty());
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E032"]),
            "missing={missing}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains("aliases"),
            "the sidecar failure beats the archive alias refusal"
        );
        assert_eq!(
            std::fs::read(dir.join("app.active.state")).expect("head"),
            gen10_head
        );
        assert_eq!(std::fs::read(&prune_target).expect("prune"), document_bytes);
    }

    // apply with an absent predecessor beside an orphan canonical archive
    // hardlinked to the document = invalid-reason exit 2, orphan untouched.
    'orphan: {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        let document_bytes = std::fs::read(dir.join("app.active")).expect("doc");
        let orphan = dir.join("app.active.state.1");
        if !st_try_hardlink(&dir.join("app.active"), &orphan, "orphan") {
            st_hardlink_n_a("orphan");
            break 'orphan;
        }
        let out = st_record(dir, &["--reason", "apply"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            "Error: invalid-reason: apply and rollback require a predecessor\n"
        );
        assert_eq!(std::fs::read(&orphan).expect("orphan"), document_bytes);
        assert!(std::fs::symlink_metadata(dir.join("app.active.state")).is_err());
    }
}

fn st_prune_enumeration_subcases() {
    // Non-canonical .001 and .0 hardlinked to the document stay untouched
    // while the record succeeds and prunes the canonical .1; an absent
    // canonical path inside 1..=H-9 raises no refusal.
    'noncanonical: {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        for _ in 0..10 {
            let out = st_record(dir, &[]);
            assert!(out.status.success());
        }
        let document_bytes = std::fs::read(dir.join("app.active")).expect("doc");
        let canonical_target = dir.join("app.active.state.1");
        std::fs::write(&canonical_target, b"old-archive-1").expect("canonical target");
        let noncanonical_001 = dir.join("app.active.state.001");
        let noncanonical_0 = dir.join("app.active.state.0");
        if !st_try_hardlink(&dir.join("app.active"), &noncanonical_001, ".001") {
            st_hardlink_n_a(".001");
            break 'noncanonical;
        }
        if !st_try_hardlink(&dir.join("app.active"), &noncanonical_0, ".0") {
            st_hardlink_n_a(".0");
            break 'noncanonical;
        }
        // .2 is removed so the absent canonical path inside 1..=H-9
        // (H=11, limit 2) raises no refusal.
        std::fs::remove_file(dir.join("app.active.state.2")).expect("remove .2");
        assert!(std::fs::symlink_metadata(dir.join("app.active.state.2")).is_err());
        let out = st_record(dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 11);
        assert!(
            std::fs::symlink_metadata(&canonical_target).is_err(),
            "the canonical prune target is deleted"
        );
        assert_eq!(
            std::fs::read(&noncanonical_001).expect(".001"),
            document_bytes,
            "non-canonical .001 is left byte-identical and undeleted"
        );
        assert_eq!(
            std::fs::read(&noncanonical_0).expect(".0"),
            document_bytes,
            "non-canonical .0 is left byte-identical and undeleted"
        );
        assert!(std::fs::symlink_metadata(dir.join("app.active.state.2")).is_err());
    }

    // Signed predecessor at generation 1000000 (eight history entries,
    // contiguous descending) with an existing canonical .1: records
    // successfully, prunes exactly that target, refuses nothing for the
    // absent canonical paths between.
    {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        let receipt_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("receipt.active")).expect("receipt"))
                .expect("json");
        let document_hash = receipt_json["result"].as_str().expect("result");
        let predecessor = st_write_predecessor(
            dir,
            "app.active.state",
            "app.active.state",
            1_000_000,
            document_hash,
        );
        std::fs::write(dir.join("app.active.state.1"), b"prune-me").expect("prune target");
        let out = st_record(dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 1_000_001);
        assert!(std::fs::symlink_metadata(dir.join("app.active.state.1")).is_err());
        assert_eq!(
            std::fs::read(dir.join("app.active.state.1000000")).expect("archive"),
            predecessor
        );
        let head = st_head(dir, None);
        assert_eq!(head["applied"]["generation"], 1_000_001);
        let history = head["history"].as_array().expect("history");
        assert_eq!(history.len(), 8);
        for (index, entry) in history.iter().enumerate() {
            assert_eq!(entry["generation"], 1_000_000 - index as i64);
        }
        assert_eq!(head["history_truncated"], serde_json::json!(true));
        assert_eq!(
            head["previous_state"].as_str().expect("previous"),
            st_sha256(&predecessor)
        );
    }
}

#[cfg(windows)]
fn st_windows_component_subcases() {
    for spelling in [
        "CON",
        "CON\\app.state",
        "stream:ads\\app.state",
        "CONIN$.state",
        "COM\u{00B9}\\app.state",
    ] {
        let dir_guard = st_fresh_temp();
        let dir = &dir_guard.path;
        let _ = st_fixture_pair(dir);
        let document_before = std::fs::read(dir.join("app.active")).expect("doc");
        let out = st_record(dir, &["--state", spelling]);
        assert_eq!(out.status.code(), Some(1), "{spelling}");
        assert!(out.stdout.is_empty(), "{spelling}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            ST_COMPONENT_LINE,
            "{spelling}"
        );
        assert_eq!(
            std::fs::read(dir.join("app.active")).expect("doc"),
            document_before
        );
    }
    // The component check beats a simultaneously aliased input.
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "CON",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "--state",
            "CON",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        ST_COMPONENT_LINE
    );
}

#[cfg(unix)]
fn st_unreadable_parent_subcase() {
    use std::os::unix::fs::PermissionsExt;
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).expect("sub dir");
    std::fs::copy(dir.join("app.active"), sub.join("app.active")).expect("copy doc");
    let receipt_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("receipt.active")).expect("receipt"))
            .expect("json");
    let document_hash = receipt_json["result"].as_str().expect("result");
    let _ = st_write_predecessor(
        dir,
        "sub/app.active.state",
        "sub/app.active.state",
        10,
        document_hash,
    );
    std::fs::write(sub.join("app.active.state.1"), b"keep-me").expect("prune target");
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o311)).expect("chmod");
    let readable = std::fs::read_dir(&sub).is_ok();
    if readable {
        // Running with privileges that bypass directory read bits: n/a.
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        eprintln!("n/a: directory read bits are bypassed on this platform/user");
        return;
    }
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "sub/app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
        ],
    );
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        ST_PRUNE_WARNING_LINE,
        "with no stored diagnostics stderr is byte-exactly the prune warning"
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":11,\"state\":\"sub/app.active.state\"}\n".as_slice()
    );
    assert!(
        sub.join("app.active.state.1").is_file(),
        "the unreadable-parent scan leaves the canonical prune target in place"
    );
}

#[test]
fn state_lock_alias_spelling_contends() {
    st_lock_alias_contention_subcase();
    st_hardlink_matrix_subcases();
    st_archive_prune_timing_subcases();
    st_prune_enumeration_subcases();
    #[cfg(windows)]
    st_windows_component_subcases();
    #[cfg(unix)]
    st_unreadable_parent_subcase();
}

// ------------------------------------------------------------------
// Named test: state artifact forgery, show order, predecessor trust
// ------------------------------------------------------------------

fn st_show_signed(
    dir: &std::path::Path,
    head_bytes: &[u8],
    extra: &[&str],
) -> std::process::Output {
    std::fs::write(dir.join("app.active.state"), head_bytes).expect("write head");
    st_resign(dir, None, STATE_KID, &[]);
    let mut args: Vec<&str> = vec!["state", "show", "app.active", "--trust-keys", "trust.toml"];
    args.extend_from_slice(extra);
    st_run(dir, &args)
}

fn st_expect_e042(dir: &std::path::Path, head_bytes: &[u8], label: &str) {
    let out = st_show_signed(dir, head_bytes, &[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{label}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "{label}");
    assert_eq!(
        st_stderr_codes(&out),
        st_code_set(&["E042"]),
        "{label}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn st_expect_unverifiable(dir: &std::path::Path, head_bytes: &[u8], reason: &str, label: &str) {
    let out = st_show_signed(dir, head_bytes, &[]);
    assert_eq!(out.status.code(), Some(1), "{label}");
    assert_eq!(
        out.stdout,
        format!("{{\"reason\":\"{reason}\",\"state\":\"unverifiable\"}}\n").as_bytes(),
        "{label}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

type StMutation = Box<dyn Fn(&mut serde_json::Value)>;

fn st_forge_show(
    dir: &std::path::Path,
    base: &serde_json::Value,
    mutate: impl FnOnce(&mut serde_json::Value),
) -> std::process::Output {
    let mut value = base.clone();
    mutate(&mut value);
    let bytes = active_core::state::canonical_state_value_bytes(&value);
    st_show_signed(dir, &bytes, &[])
}

fn st_forgery_wrong_type_and_boundary_subcases() {
    // Base: gen-1 state; base2: gen-2 state with one history entry.
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    let out = st_record(dir, &[]);
    assert!(out.status.success());
    let base: serde_json::Value = st_head(dir, None);
    let gen1_head = std::fs::read(dir.join("app.active.state")).expect("head");

    let dir2_guard = st_fresh_temp();
    let dir2 = &dir2_guard.path;
    let _ = st_fixture_pair(dir2);
    for _ in 0..2 {
        let out = st_record(dir2, &[]);
        assert!(out.status.success());
    }
    let base2: serde_json::Value = st_head(dir2, None);
    assert_eq!(base2["history"].as_array().expect("history").len(), 1);

    // One wrong-type mutation per table row: top, applied, evaluation,
    // budget, applier, history entry.
    let top_mutations: Vec<(&str, StMutation)> = vec![
        (
            "top-applied-array",
            Box::new(|v| v["applied"] = serde_json::json!([])),
        ),
        (
            "top-applier-string",
            Box::new(|v| v["applier"] = serde_json::json!("x")),
        ),
        (
            "top-history-object",
            Box::new(|v| v["history"] = serde_json::json!({})),
        ),
        (
            "top-history-truncated-string",
            Box::new(|v| v["history_truncated"] = serde_json::json!("false")),
        ),
        (
            "top-previous-state-number",
            Box::new(|v| v["previous_state"] = serde_json::json!(5)),
        ),
        (
            "top-receipt-sender-object",
            Box::new(|v| v["receipt_sender"] = serde_json::json!({})),
        ),
        (
            "top-secret-hash-allowed-string",
            Box::new(|v| v["secret_hash_allowed"] = serde_json::json!("false")),
        ),
        (
            "top-unknown-member",
            Box::new(|v| v["extra"] = serde_json::json!(1)),
        ),
        (
            "top-missing-applier",
            Box::new(|v| {
                v.as_object_mut().expect("object").remove("applier");
            }),
        ),
        (
            "top-previous-state-nonnull-gen1",
            Box::new(|v| v["previous_state"] = serde_json::json!(st_sha256(b"x"))),
        ),
    ];
    for (label, mutate) in top_mutations {
        let out = st_forge_show(dir, &base, mutate);
        assert_eq!(out.status.code(), Some(1), "{label}");
        assert!(out.stdout.is_empty(), "{label}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E042"]),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let applied_mutations: Vec<(&str, StMutation)> = vec![
        (
            "applied-document-hash-bad",
            Box::new(|v| v["applied"]["document_hash"] = serde_json::json!("sha256:xyz")),
        ),
        (
            "applied-document-hash-uppercase",
            Box::new(|v| {
                v["applied"]["document_hash"] =
                    serde_json::json!(format!("sha256:{}", "AA".repeat(32)));
            }),
        ),
        (
            "applied-generation-zero",
            Box::new(|v| v["applied"]["generation"] = serde_json::json!(0)),
        ),
        (
            "applied-generation-negative",
            Box::new(|v| v["applied"]["generation"] = serde_json::json!(-1)),
        ),
        (
            "applied-generation-float",
            Box::new(|v| v["applied"]["generation"] = serde_json::json!(1.5)),
        ),
        (
            "applied-generation-string",
            Box::new(|v| v["applied"]["generation"] = serde_json::json!("1")),
        ),
        (
            "applied-generation-overflow",
            Box::new(|v| v["applied"]["generation"] = serde_json::json!(u64::MAX)),
        ),
        (
            "applied-reason-bogus",
            Box::new(|v| v["applied"]["reason"] = serde_json::json!("bogus")),
        ),
        (
            "applied-reason-apply-at-gen1",
            Box::new(|v| v["applied"]["reason"] = serde_json::json!("apply")),
        ),
        (
            "applied-receipt-bad",
            Box::new(|v| v["applied"]["receipt"] = serde_json::json!("sha256:zz")),
        ),
        (
            "applied-source-name-empty",
            Box::new(|v| v["applied"]["source_name"] = serde_json::json!("")),
        ),
        (
            "applied-source-name-number",
            Box::new(|v| v["applied"]["source_name"] = serde_json::json!(5)),
        ),
        (
            "applied-lockfile-hash-only",
            Box::new(|v| {
                v["applied"]["lockfile_hash"] = serde_json::json!(st_sha256(b"x"));
            }),
        ),
        (
            "applied-lockfile-path-only",
            Box::new(|v| v["applied"]["lockfile_path"] = serde_json::json!("a.lock")),
        ),
        (
            "applied-lockfile-hash-bad",
            Box::new(|v| {
                v["applied"]["lockfile_hash"] = serde_json::json!("sha256:bad");
                v["applied"]["lockfile_path"] = serde_json::json!("a.lock");
            }),
        ),
        (
            "applied-lockfile-path-empty",
            Box::new(|v| {
                v["applied"]["lockfile_hash"] = serde_json::json!(st_sha256(b"x"));
                v["applied"]["lockfile_path"] = serde_json::json!("");
            }),
        ),
        (
            "applied-unknown-member",
            Box::new(|v| v["applied"]["extra"] = serde_json::json!(1)),
        ),
        (
            "applied-missing-source-name",
            Box::new(|v| {
                v["applied"]
                    .as_object_mut()
                    .expect("object")
                    .remove("source_name");
            }),
        ),
    ];
    for (label, mutate) in applied_mutations {
        let out = st_forge_show(dir, &base, mutate);
        assert_eq!(out.status.code(), Some(1), "{label}");
        assert!(out.stdout.is_empty(), "{label}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E042"]),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let evaluation_mutations: Vec<(&str, StMutation)> = vec![
        (
            "evaluation-budget-string",
            Box::new(|v| v["applied"]["evaluation"]["budget"] = serde_json::json!("x")),
        ),
        (
            "evaluation-budget-profile-interactive",
            Box::new(|v| {
                v["applied"]["evaluation"]["budget_profile"] = serde_json::json!("interactive");
            }),
        ),
        (
            "evaluation-budget-profile-number",
            Box::new(|v| {
                v["applied"]["evaluation"]["budget_profile"] = serde_json::json!(1);
            }),
        ),
        (
            "evaluation-env-names-not-array",
            Box::new(|v| v["applied"]["evaluation"]["env_names"] = serde_json::json!("A")),
        ),
        (
            "evaluation-env-names-lowercase",
            Box::new(|v| {
                v["applied"]["evaluation"]["env_names"] = serde_json::json!(["port"]);
            }),
        ),
        (
            "evaluation-env-names-unsorted",
            Box::new(|v| {
                v["applied"]["evaluation"]["env_names"] = serde_json::json!(["B", "A"]);
            }),
        ),
        (
            "evaluation-env-names-duplicate",
            Box::new(|v| {
                v["applied"]["evaluation"]["env_names"] = serde_json::json!(["A", "A"]);
            }),
        ),
        (
            "evaluation-env-names-wrong-entry",
            Box::new(|v| {
                v["applied"]["evaluation"]["env_names"] = serde_json::json!(["A", 1]);
            }),
        ),
        (
            "evaluation-mode-bogus",
            Box::new(|v| v["applied"]["evaluation"]["mode"] = serde_json::json!("bogus")),
        ),
        (
            "evaluation-mode-number",
            Box::new(|v| v["applied"]["evaluation"]["mode"] = serde_json::json!(1)),
        ),
        (
            "evaluation-profile-empty",
            Box::new(|v| v["applied"]["evaluation"]["profile"] = serde_json::json!("")),
        ),
        (
            "evaluation-profile-number",
            Box::new(|v| v["applied"]["evaluation"]["profile"] = serde_json::json!(5)),
        ),
        (
            "evaluation-schema-version-empty",
            Box::new(|v| {
                v["applied"]["evaluation"]["schema_version"] = serde_json::json!("");
            }),
        ),
        (
            "evaluation-schema-version-number",
            Box::new(|v| {
                v["applied"]["evaluation"]["schema_version"] = serde_json::json!(5);
            }),
        ),
        (
            "evaluation-tainted-string",
            Box::new(|v| v["applied"]["evaluation"]["tainted"] = serde_json::json!("false")),
        ),
        (
            "evaluation-unknown-member",
            Box::new(|v| v["applied"]["evaluation"]["extra"] = serde_json::json!(1)),
        ),
        (
            "evaluation-missing-tainted",
            Box::new(|v| {
                v["applied"]["evaluation"]
                    .as_object_mut()
                    .expect("object")
                    .remove("tainted");
            }),
        ),
    ];
    for (label, mutate) in evaluation_mutations {
        let out = st_forge_show(dir, &base, mutate);
        assert_eq!(out.status.code(), Some(1), "{label}");
        assert!(out.stdout.is_empty(), "{label}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E042"]),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Budget: each of the seven limits rejects 0, negative, float, and
    // string; missing and extra keys reject too.
    for key in [
        "nodes",
        "depth",
        "array_len",
        "keys",
        "wall_ms",
        "value_size",
        "total_size",
    ] {
        for (kind, value) in [
            ("zero", serde_json::json!(0)),
            ("negative", serde_json::json!(-1)),
            ("float", serde_json::json!(1.5)),
            ("string", serde_json::json!("1")),
        ] {
            let label = format!("budget-{key}-{kind}");
            let out = st_forge_show(dir, &base, |v| {
                v["applied"]["evaluation"]["budget"][key] = value.clone();
            });
            assert_eq!(out.status.code(), Some(1), "{label}");
            assert!(out.stdout.is_empty(), "{label}");
            assert_eq!(
                st_stderr_codes(&out),
                st_code_set(&["E042"]),
                "{label}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    let out = st_forge_show(dir, &base, |v| {
        v["applied"]["evaluation"]["budget"]
            .as_object_mut()
            .expect("object")
            .remove("depth");
    });
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));
    let out = st_forge_show(dir, &base, |v| {
        v["applied"]["evaluation"]["budget"]["extra"] = serde_json::json!(1);
    });
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));

    let applier_mutations: Vec<(&str, StMutation)> = vec![
        (
            "applier-kid-empty",
            Box::new(|v| v["applier"]["kid"] = serde_json::json!("")),
        ),
        (
            "applier-kid-number",
            Box::new(|v| v["applier"]["kid"] = serde_json::json!(5)),
        ),
        (
            "applier-path-empty",
            Box::new(|v| v["applier"]["path"] = serde_json::json!("")),
        ),
        (
            "applier-path-number",
            Box::new(|v| v["applier"]["path"] = serde_json::json!(5)),
        ),
        (
            "applier-unknown-member",
            Box::new(|v| v["applier"]["extra"] = serde_json::json!(1)),
        ),
        (
            "applier-missing-path",
            Box::new(|v| {
                v["applier"].as_object_mut().expect("object").remove("path");
            }),
        ),
    ];
    for (label, mutate) in applier_mutations {
        let out = st_forge_show(dir, &base, mutate);
        assert_eq!(out.status.code(), Some(1), "{label}");
        assert!(out.stdout.is_empty(), "{label}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E042"]),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // History entry rows (gen-2 head with one gen-1 genesis entry).
    let history_mutations: Vec<(&str, StMutation)> = vec![
        (
            "history-document-hash-bad",
            Box::new(|v| v["history"][0]["document_hash"] = serde_json::json!("sha256:x")),
        ),
        (
            "history-generation-zero",
            Box::new(|v| v["history"][0]["generation"] = serde_json::json!(0)),
        ),
        (
            "history-generation-wrong-sequence",
            Box::new(|v| v["history"][0]["generation"] = serde_json::json!(2)),
        ),
        (
            "history-generation-string",
            Box::new(|v| v["history"][0]["generation"] = serde_json::json!("1")),
        ),
        (
            "history-reason-bogus",
            Box::new(|v| v["history"][0]["reason"] = serde_json::json!("bogus")),
        ),
        (
            "history-reason-not-genesis-at-gen1",
            Box::new(|v| v["history"][0]["reason"] = serde_json::json!("apply")),
        ),
        (
            "history-entry-unknown-member",
            Box::new(|v| v["history"][0]["extra"] = serde_json::json!(1)),
        ),
        (
            "history-entry-not-object",
            Box::new(|v| v["history"] = serde_json::json!([5])),
        ),
        (
            "history-length-mismatch",
            Box::new(|v| v["history"] = serde_json::json!([])),
        ),
        (
            "history-truncated-disagrees",
            Box::new(|v| v["history_truncated"] = serde_json::json!(true)),
        ),
        (
            "history-entry-missing-reason",
            Box::new(|v| {
                v["history"][0]
                    .as_object_mut()
                    .expect("object")
                    .remove("reason");
            }),
        ),
        (
            "applied-reason-genesis-at-gen2",
            Box::new(|v| v["applied"]["reason"] = serde_json::json!("genesis")),
        ),
        (
            "previous-state-null-at-gen2",
            Box::new(|v| v["previous_state"] = serde_json::Value::Null),
        ),
        (
            "previous-state-bad-sha-at-gen2",
            Box::new(|v| v["previous_state"] = serde_json::json!("sha256:bad")),
        ),
    ];
    for (label, mutate) in history_mutations {
        let out = st_forge_show(dir2, &base2, mutate);
        assert_eq!(out.status.code(), Some(1), "{label}");
        assert!(out.stdout.is_empty(), "{label}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E042"]),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Canonicality: alternate escape spellings of the same value are
    // non-canonical E042 at show step (4).
    let canonical_text = String::from_utf8(gen1_head.clone()).expect("utf8");
    let alternate_escape =
        canonical_text.replacen("\"reason\":\"genesis\"", "\"reason\":\"\\u0067enesis\"", 1);
    assert_ne!(alternate_escape, canonical_text);
    st_expect_e042(dir, alternate_escape.as_bytes(), "alternate-escape");
    let spaced = canonical_text.replacen("\"generation\":1", "\"generation\": 1", 1);
    assert_ne!(spaced, canonical_text);
    st_expect_e042(dir, spaced.as_bytes(), "non-canonical-space");
    let escaped_dot = canonical_text.replacen(
        "\"source_name\":\"app.active\"",
        "\"source_name\":\"app\\u002eactive\"",
        1,
    );
    assert_ne!(escaped_dot, canonical_text);
    st_expect_e042(dir, escaped_dot.as_bytes(), "alternate-escape-dot");

    // Retained boundary arms alone: unverifiable state-version-unknown.
    let boundary_mutations: Vec<(&str, StMutation)> = vec![
        (
            "boundary-state-version-missing",
            Box::new(|v| {
                v.as_object_mut().expect("object").remove("state_version");
            }),
        ),
        (
            "boundary-state-version-string",
            Box::new(|v| v["state_version"] = serde_json::json!("2")),
        ),
        (
            "boundary-state-version-float",
            Box::new(|v| v["state_version"] = serde_json::json!(2.0)),
        ),
        (
            "boundary-state-version-3",
            Box::new(|v| v["state_version"] = serde_json::json!(3)),
        ),
        (
            "boundary-state-version-0",
            Box::new(|v| v["state_version"] = serde_json::json!(0)),
        ),
        (
            "boundary-evaluation-missing",
            Box::new(|v| {
                v["applied"]
                    .as_object_mut()
                    .expect("object")
                    .remove("evaluation");
            }),
        ),
        (
            "boundary-evaluation-string",
            Box::new(|v| v["applied"]["evaluation"] = serde_json::json!("x")),
        ),
    ];
    for (label, mutate) in boundary_mutations {
        let mut value = base.clone();
        mutate(&mut value);
        let bytes = active_core::state::canonical_state_value_bytes(&value);
        st_expect_unverifiable(dir, &bytes, "state-version-unknown", label);
    }

    // Boundary plus an independent E042 defect: E042 wins at step (4).
    let boundary_defects: Vec<(&str, StMutation)> = vec![
        (
            "boundary-version3-plus-top-unknown",
            Box::new(|v| {
                v["state_version"] = serde_json::json!(3);
                v["extra"] = serde_json::json!(1);
            }),
        ),
        (
            "boundary-eval-missing-plus-top-unknown",
            Box::new(|v| {
                v["applied"]
                    .as_object_mut()
                    .expect("object")
                    .remove("evaluation");
                v["extra"] = serde_json::json!(1);
            }),
        ),
        (
            "boundary-version3-plus-eval-unknown",
            Box::new(|v| {
                v["state_version"] = serde_json::json!(3);
                v["applied"]["evaluation"]["extra"] = serde_json::json!(1);
            }),
        ),
        (
            "boundary-version3-plus-eval-wrong-type",
            Box::new(|v| {
                v["state_version"] = serde_json::json!(3);
                v["applied"]["evaluation"]["tainted"] = serde_json::json!("false");
            }),
        ),
    ];
    for (label, mutate) in boundary_defects {
        let mut value = base.clone();
        mutate(&mut value);
        let bytes = active_core::state::canonical_state_value_bytes(&value);
        st_expect_e042(dir, &bytes, label);
    }
    let _ = &gen1_head;
}

fn st_forgery_bound_chain_version_subcases() {
    // bound mismatch plus unknown version = E039 at (5).
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    let out = st_record(dir, &[]);
    assert!(out.status.success());
    let mut base: serde_json::Value = st_head(dir, None);
    base["state_version"] = serde_json::json!(3);
    let bytes = active_core::state::canonical_state_value_bytes(&base);
    std::fs::write(dir.join("other.state"), &bytes).expect("write other");
    let out = st_run(
        dir,
        &[
            "sign",
            "--force",
            "--key",
            "fixture.secret",
            "--kid",
            STATE_KID,
            "other.state",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = st_run(
        dir,
        &[
            "state",
            "show",
            "app.active",
            "--state",
            "other.state",
            "--trust-keys",
            "trust.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));

    // chain-missing and chain-mismatch plus unknown version: the chain
    // outcome at (6) wins over the version boundary at (7).
    for (label, expected, corrupt) in [
        ("chain-missing", "chain-missing", None),
        ("chain-mismatch", "chain-mismatch", Some(b"junk".as_slice())),
    ] {
        let dir2_guard = st_fresh_temp();
        let dir2 = &dir2_guard.path;
        let _ = st_fixture_pair(dir2);
        for _ in 0..2 {
            let out = st_record(dir2, &[]);
            assert!(out.status.success());
        }
        let mut head: serde_json::Value = st_head(dir2, None);
        head["state_version"] = serde_json::json!(3);
        let bytes = active_core::state::canonical_state_value_bytes(&head);
        std::fs::write(dir2.join("app.active.state"), &bytes).expect("write forged");
        st_resign(dir2, None, STATE_KID, &[]);
        let archive = dir2.join("app.active.state.1");
        match corrupt {
            Some(junk) => std::fs::write(&archive, junk).expect("corrupt archive"),
            None => std::fs::remove_file(&archive).expect("remove archive"),
        }
        let out = st_run(
            dir2,
            &["state", "show", "app.active", "--trust-keys", "trust.toml"],
        );
        assert_eq!(out.status.code(), Some(1), "{label}");
        assert_eq!(
            out.stdout,
            format!("{{\"reason\":\"{expected}\",\"state\":\"unverifiable\"}}\n").as_bytes(),
            "{label}"
        );
    }
}

fn st_forgery_show_order_subcases() {
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    let out = st_record(dir, &[]);
    assert!(out.status.success());
    let head_bytes = std::fs::read(dir.join("app.active.state")).expect("head");
    let sidecar_bytes = std::fs::read(dir.join("app.active.state.sig")).expect("sidecar");
    let sidecar_text = String::from_utf8(sidecar_bytes.clone()).expect("utf8 sidecar");
    let public = std::fs::read_to_string(dir.join("fixture.public")).expect("public");
    let show = |extra: &[&str]| {
        let mut args: Vec<&str> = vec!["--trust-keys", "trust.toml"];
        args.extend_from_slice(extra);
        st_show(dir, &args)
    };

    // Trust-load failures are E032 at step (2), stderr only, before any
    // sidecar/state judgement.
    for (name, body) in [
        ("bad-toml", "not toml [[["),
        ("no-keys", "revoked = []\n"),
        (
            "bad-public",
            "[[keys]]\nid = \"fixture-state\"\npublic = \"zz\"\n",
        ),
    ] {
        st_write_str(dir, "bad-trust.toml", body);
        let out = st_show(dir, &["--trust-keys", "bad-trust.toml"]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]), "{name}");
    }
    // Ordinary mode: a malformed entry-level agents value verifies
    // exactly as with that field absent.
    for (name, agents_line) in [
        ("agents-non-array", "agents = \"oops\"\n"),
        ("agents-mixed-array", "agents = [1, \"a\"]\n"),
    ] {
        st_write_str(
            dir,
            "agents-trust.toml",
            &format!("[[keys]]\nid = \"{STATE_KID}\"\npublic = \"{public}\"\n{agents_line}"),
        );
        let out = st_show(dir, &["--trust-keys", "agents-trust.toml"]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout,
            b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice(),
            "{name}"
        );
    }
    // Duplicate agents key is malformed in both modes.
    st_write_str(
        dir,
        "dup-agents.toml",
        &format!(
            "[[keys]]\nid = \"{STATE_KID}\"\npublic = \"{public}\"\nagents = []\nagents = []\n"
        ),
    );
    let out = st_show(dir, &["--trust-keys", "dup-agents.toml"]);
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));

    // revoked kid E038, unknown kid E032.
    st_write_str(
        dir,
        "revoked.toml",
        &format!(
            "revoked = [\"{STATE_KID}\"]\n[[keys]]\nid = \"{STATE_KID}\"\npublic = \"{public}\"\n"
        ),
    );
    let out = st_show(dir, &["--trust-keys", "revoked.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E038"]));
    st_write_str(
        dir,
        "unknown.toml",
        &format!("[[keys]]\nid = \"other-kid\"\npublic = \"{public}\"\n"),
    );
    let out = st_show(dir, &["--trust-keys", "unknown.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));

    // role-or-version-carrying sidecar is E039 immediately after sidecar
    // parse, before bound-path, revoked, unknown-kid, expiry, signature.
    for extra_line in ["role = \"overlay\"\n", "version = \"1.0.0\"\n"] {
        st_write_str(
            dir,
            "app.active.state.sig",
            &format!("{extra_line}{sidecar_text}"),
        );
        let out = show(&[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));
    }
    // Role-carrying sidecar with a mismatched bound path still E039.
    st_write_str(
        dir,
        "app.active.state.sig",
        &format!(
            "role = \"overlay\"\n{}",
            sidecar_text.replace("path = \"app.active.state\"", "path = \"elsewhere.state\"")
        ),
    );
    let out = show(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));
    std::fs::write(dir.join("app.active.state.sig"), &sidecar_bytes).expect("restore sidecar");

    // Malformed sidecar / missing sidecar / directory sidecar / non-UTF-8
    // sidecar: E032 with a readable head.
    for (name, action) in [
        ("malformed", 0),
        ("missing", 1),
        ("directory", 2),
        ("non-utf8", 3),
    ] {
        let sidecar_path = dir.join("app.active.state.sig");
        match action {
            0 => std::fs::write(&sidecar_path, b"not toml [[[").expect("malformed"),
            1 => std::fs::remove_file(&sidecar_path).expect("remove"),
            2 => {
                std::fs::remove_file(&sidecar_path).expect("remove");
                std::fs::create_dir(&sidecar_path).expect("dir sidecar");
            }
            _ => std::fs::write(&sidecar_path, [0xffu8, 0xfe]).expect("non-utf8"),
        }
        let out = show(&[]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]), "{name}");
        if action == 2 {
            std::fs::remove_dir(&sidecar_path).expect("remove dir sidecar");
        }
        std::fs::write(&sidecar_path, &sidecar_bytes).expect("restore sidecar");
    }

    // Expired sidecar E037; malformed expires E032; signature mismatch E032.
    st_resign(dir, None, STATE_KID, &["--expires", "2000-01-01"]);
    let out = show(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E037"]));
    st_resign(dir, None, STATE_KID, &[]);
    st_write_str(
        dir,
        "app.active.state.sig",
        &format!("expires = \"not-a-date\"\n{sidecar_text}"),
    );
    let out = show(&[]);
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
    std::fs::write(dir.join("app.active.state.sig"), &sidecar_bytes).expect("restore sidecar");
    let mut tampered = head_bytes.clone();
    let idx = tampered
        .windows(b"\"generation\":1".len())
        .position(|window| window == b"\"generation\":1")
        .expect("generation");
    tampered[idx + "\"generation\":".len()] = b'2';
    std::fs::write(dir.join("app.active.state"), &tampered).expect("tampered head");
    let out = show(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
    std::fs::write(dir.join("app.active.state"), &head_bytes).expect("restore head");

    // Missing head plus malformed sidecar = E042 (head read first).
    std::fs::remove_file(dir.join("app.active.state")).expect("remove head");
    std::fs::write(dir.join("app.active.state.sig"), b"not toml [[[").expect("bad sidecar");
    let out = show(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));
    // Oversize head plus role-carrying sidecar = E042 (head read first).
    std::fs::write(
        dir.join("app.active.state"),
        vec![b'x'; 4 * 1024 * 1024 + 1],
    )
    .expect("oversize head");
    st_write_str(
        dir,
        "app.active.state.sig",
        &format!("role = \"overlay\"\n{sidecar_text}"),
    );
    let out = show(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));
    std::fs::write(dir.join("app.active.state"), &head_bytes).expect("restore head");
    std::fs::write(dir.join("app.active.state.sig"), &sidecar_bytes).expect("restore sidecar");

    // Bound mismatch: copied state under another name and a
    // different-directory spelling both refuse E039.
    std::fs::copy(dir.join("app.active.state"), dir.join("other.state")).expect("copy head");
    std::fs::copy(
        dir.join("app.active.state.sig"),
        dir.join("other.state.sig"),
    )
    .expect("copy sidecar");
    let out = show(&["--state", "other.state"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));
    std::fs::create_dir_all(dir.join("sub")).expect("sub dir");
    std::fs::copy(
        dir.join("app.active.state"),
        dir.join("sub/app.active.state"),
    )
    .expect("copy head");
    std::fs::copy(
        dir.join("app.active.state.sig"),
        dir.join("sub/app.active.state.sig"),
    )
    .expect("copy sidecar");
    let out = show(&["--state", "sub/app.active.state"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));

    // ./-prefixed applier/sidecar spellings equal only after both-side
    // normalize_identity verify; a different-directory spelling refuses.
    let dir_dot_guard = st_fresh_temp();
    let dir_dot = &dir_dot_guard.path;
    let _ = st_fixture_pair(dir_dot);
    let out = st_record(dir_dot, &["--state", "./app.active.state"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for spelling in ["app.active.state", "./app.active.state"] {
        let out = st_show(
            dir_dot,
            &["--state", spelling, "--trust-keys", "trust.toml"],
        );
        assert!(
            out.status.success(),
            "{spelling}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout,
            b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
        );
    }
    std::fs::create_dir_all(dir_dot.join("sub")).expect("sub");
    std::fs::copy(
        dir_dot.join("app.active.state"),
        dir_dot.join("sub/app.active.state"),
    )
    .expect("copy head");
    std::fs::copy(
        dir_dot.join("app.active.state.sig"),
        dir_dot.join("sub/app.active.state.sig"),
    )
    .expect("copy sidecar");
    let out = st_show(
        dir_dot,
        &[
            "--state",
            "sub/app.active.state",
            "--trust-keys",
            "trust.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));
}

fn st_forgery_predecessor_subcases() {
    // Predecessor tamper, wrong kid, key rotation, and the invalid-reason
    // pairwise sub-cases.
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    let out = st_record(dir, &[]);
    assert!(out.status.success());
    let head_bytes = std::fs::read(dir.join("app.active.state")).expect("head");
    let sidecar_bytes = std::fs::read(dir.join("app.active.state.sig")).expect("sidecar");
    let secret_bytes = std::fs::read(dir.join("fixture.secret")).expect("secret");
    let head_value: serde_json::Value = serde_json::from_slice(&head_bytes).expect("json");

    // Tampered predecessor without re-signing refuses E032; nothing is
    // written and no generation is allocated.
    let mut tampered = head_bytes.clone();
    let doc_hash_pos = tampered
        .windows(b"\"document_hash\":\"sha256:".len())
        .position(|window| window == b"\"document_hash\":\"sha256:")
        .expect("document_hash")
        + "\"document_hash\":\"sha256:".len();
    tampered[doc_hash_pos] = if tampered[doc_hash_pos] == b'0' {
        b'1'
    } else {
        b'0'
    };
    std::fs::write(dir.join("app.active.state"), &tampered).expect("tampered predecessor");
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
    assert_eq!(
        std::fs::read(dir.join("app.active.state")).expect("head"),
        tampered
    );
    assert_eq!(
        std::fs::read(dir.join("app.active.state.sig")).expect("sidecar"),
        sidecar_bytes
    );
    assert!(std::fs::symlink_metadata(dir.join("app.active.state.1")).is_err());

    // Non-canonical predecessor bytes re-signed are E042.
    let spaced = String::from_utf8(head_bytes.clone())
        .expect("utf8")
        .replacen("\"generation\":1", "\"generation\": 1", 1);
    std::fs::write(dir.join("app.active.state"), spaced.as_bytes()).expect("spaced");
    st_resign(dir, None, STATE_KID, &[]);
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));

    // Malformed predecessor re-signed is E042.
    std::fs::write(dir.join("app.active.state"), b"{\"truncated\":").expect("malformed");
    st_resign(dir, None, STATE_KID, &[]);
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));

    // Unknown-version predecessor re-signed is E042 (record never extends
    // an unknown-version state).
    let mut unknown = head_value.clone();
    unknown["state_version"] = serde_json::json!(3);
    std::fs::write(
        dir.join("app.active.state"),
        active_core::state::canonical_state_value_bytes(&unknown),
    )
    .expect("unknown version");
    st_resign(dir, None, STATE_KID, &[]);
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));

    // Wrong-kid predecessor: unknown signing key E032 under --kid
    // fixture-state, and applier-kid mismatch E039 under --kid other-kid.
    std::fs::write(dir.join("app.active.state"), &head_bytes).expect("restore head");
    st_resign(dir, None, "other-kid", &[]);
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
    let out = st_run(
        dir,
        &[
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            "other-kid",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));

    // Key rotation with the same kid refuses E032.
    std::fs::write(dir.join("app.active.state.sig"), &sidecar_bytes).expect("restore sidecar");
    let out = st_run(dir, &["keygen", "--out", "rot"]);
    assert!(out.status.success());
    std::fs::copy(dir.join("rot.secret"), dir.join("fixture.secret")).expect("rotate key");
    let out = st_record(dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
    std::fs::write(dir.join("fixture.secret"), &secret_bytes).expect("restore key");

    // genesis + malformed predecessor = E042 (not exit 2).
    let dir_g = st_fresh_temp();
    let _ = st_fixture_pair(&dir_g.path);
    let out = st_record(&dir_g.path, &[]);
    assert!(out.status.success());
    std::fs::write(dir_g.path.join("app.active.state"), b"{\"truncated\":").expect("malformed");
    st_resign(&dir_g.path, None, STATE_KID, &[]);
    let out = st_record(&dir_g.path, &["--reason", "genesis"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));
    // genesis + unknown-version predecessor = E042.
    let g_head: serde_json::Value = {
        let dir_ok = st_fresh_temp();
        let _ = st_fixture_pair(&dir_ok.path);
        let out = st_record(&dir_ok.path, &[]);
        assert!(out.status.success());
        let mut value: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir_ok.path.join("app.active.state")).expect("head"),
        )
        .expect("json");
        value["state_version"] = serde_json::json!(3);
        let bytes = active_core::state::canonical_state_value_bytes(&value);
        std::fs::write(dir_g.path.join("app.active.state"), &bytes).expect("unknown version");
        st_resign(&dir_g.path, None, STATE_KID, &[]);
        let out = st_record(&dir_g.path, &["--reason", "genesis"]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));
        value
    };
    let _ = g_head;

    // genesis + valid head with missing/malformed sidecar = E032.
    for malformed in [false, true] {
        let dir_s = st_fresh_temp();
        let _ = st_fixture_pair(&dir_s.path);
        let out = st_record(&dir_s.path, &[]);
        assert!(out.status.success());
        let sidecar = dir_s.path.join("app.active.state.sig");
        if malformed {
            std::fs::write(&sidecar, b"not toml [[[").expect("malformed sidecar");
        } else {
            std::fs::remove_file(&sidecar).expect("missing sidecar");
        }
        let out = st_record(&dir_s.path, &["--reason", "genesis"]);
        assert_eq!(out.status.code(), Some(1), "malformed={malformed}");
        assert_eq!(
            st_stderr_codes(&out),
            st_code_set(&["E032"]),
            "malformed={malformed}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // apply/rollback + absent predecessor = invalid-reason exit 2 (control).
    let dir_a = st_fresh_temp();
    let _ = st_fixture_pair(&dir_a.path);
    for reason in ["apply", "rollback"] {
        let out = st_record(&dir_a.path, &["--reason", reason]);
        assert_eq!(out.status.code(), Some(2), "{reason}");
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            "Error: invalid-reason: apply and rollback require a predecessor\n"
        );
    }

    // Generation overflow: a predecessor at i64::MAX refuses E042 under
    // the lock before any archive, signing, or head write.
    let dir_overflow = st_fresh_temp();
    let _ = st_fixture_pair(&dir_overflow.path);
    let receipt_json: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dir_overflow.path.join("receipt.active")).expect("receipt"),
    )
    .expect("json");
    let document_hash = receipt_json["result"].as_str().expect("result");
    let max_predecessor = st_write_predecessor(
        &dir_overflow.path,
        "app.active.state",
        "app.active.state",
        i64::MAX,
        document_hash,
    );
    let out = st_record(&dir_overflow.path, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(st_stderr_codes(&out), st_code_set(&["E042"]));
    assert_eq!(
        std::fs::read(dir_overflow.path.join("app.active.state")).expect("head"),
        max_predecessor,
        "the overflow refusal writes nothing"
    );
    assert!(std::fs::symlink_metadata(
        dir_overflow
            .path
            .join(format!("app.active.state.{}", i64::MAX))
    )
    .is_err());
}

fn st_forgery_orphan_and_prune_subcases() {
    // Orphan archives with generation >= head are ignored by show and
    // record; they are never pruned or read.
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    let out = st_record(dir, &[]);
    assert!(out.status.success());
    let orphan = dir.join("app.active.state.5");
    std::fs::write(&orphan, b"orphan-archive").expect("orphan");
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
    let out = st_record(dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(&orphan).expect("orphan"), b"orphan-archive");
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":2,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );
    std::fs::write(dir.join("app.active.state.9"), b"orphan-9").expect("orphan 9");
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(out.status.success());

    // Prune boundary at generation 10: history/archives 9..2, gen-1
    // archive pruned, chain to generation 9 still verifies.
    let dir10_guard = st_fresh_temp();
    let dir10 = &dir10_guard.path;
    let _ = st_fixture_pair(dir10);
    for _ in 0..10 {
        let out = st_record(dir10, &[]);
        assert!(out.status.success());
    }
    assert!(std::fs::symlink_metadata(dir10.join("app.active.state.1")).is_err());
    for generation in 2..=9 {
        assert!(
            dir10
                .join(format!("app.active.state.{generation}"))
                .is_file(),
            "generation {generation} archive retained"
        );
    }
    let head10 = st_head(dir10, None);
    assert_eq!(head10["applied"]["generation"], 10);
    assert_eq!(head10["history"].as_array().expect("history").len(), 8);
    assert_eq!(head10["history_truncated"], serde_json::json!(true));
    let out = st_show(dir10, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":10,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
    );

    // Two failing unlinks (directory prune targets) emit the prune
    // warning exactly once after any stored diagnostics and before
    // stdout, never twice.
    let dir_fail_guard = st_fresh_temp();
    let dir_fail = &dir_fail_guard.path;
    let warning_doc = "port = 1\nport = 1\n";
    let receipt = st_make_receipt(warning_doc, &[], None, "strict");
    st_write_str(dir_fail, "app.active", warning_doc);
    st_write(dir_fail, "receipt.active", &receipt.bytes);
    st_key(dir_fail);
    let predecessor = st_write_predecessor(
        dir_fail,
        "app.active.state",
        "app.active.state",
        11,
        &receipt.result,
    );
    for generation in [1u64, 2u64] {
        let dir_target = dir_fail.join(format!("app.active.state.{generation}"));
        std::fs::create_dir(&dir_target).expect("prune directory target");
        std::fs::write(dir_target.join("child"), b"child").expect("child");
    }
    std::fs::write(dir_fail.join("app.active.state.3"), b"remove-me").expect("regular target");
    let out = st_record(dir_fail, &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        stderr,
        format!(
            "app.active:2:1: [Warning] W011: duplicate key 'port'; last wins\n{}",
            ST_PRUNE_WARNING_LINE
        ),
        "stored diagnostics then exactly one prune warning"
    );
    assert_eq!(
        stderr.matches("could not prune old state archive").count(),
        1
    );
    assert_eq!(
        out.stdout,
        b"{\"generation\":12,\"state\":\"app.active.state\"}\n".as_slice()
    );
    assert!(dir_fail.join("app.active.state.1").is_dir());
    assert!(dir_fail.join("app.active.state.2").is_dir());
    assert!(std::fs::symlink_metadata(dir_fail.join("app.active.state.3")).is_err());
    assert_eq!(
        std::fs::read(dir_fail.join("app.active.state.11")).expect("archive"),
        predecessor
    );
}

fn st_forgery_symlink_hardlink_subcases() {
    const HEAD_SYMLINK_LINE: &str =
        "Error: refusing aliased state output path: state head is a symlink or reparse point\n";
    // Hardlinked head: show via the recorded name verifies stale:false; a
    // copied sidecar under the alias name still refuses E039 (bound path).
    let dir_guard = st_fresh_temp();
    let dir = &dir_guard.path;
    let _ = st_fixture_pair(dir);
    for _ in 0..2 {
        let out = st_record(dir, &[]);
        assert!(out.status.success());
    }
    let alias = dir.join("alias.state");
    if st_try_hardlink(&dir.join("app.active.state"), &alias, "head alias") {
        let out = st_show(dir, &["--trust-keys", "trust.toml"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout,
            b"{\"generation\":2,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
        );
        // Show reads the hardlinked head through the alias name too:
        // with no alias sidecar the head read succeeds and the sidecar
        // step is E032, never a hardlink refusal.
        let out = st_show(
            dir,
            &["--state", "alias.state", "--trust-keys", "trust.toml"],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
        // A sidecar re-signed bound to the alias name passes sidecar
        // verification and refuses E039 at show step (5): the head's
        // applier.path is the recorded name, and step (5) pins
        // normalize(applier.path) == normalize(sidecar path). A hardlink
        // name with a distinct normalized identity cannot satisfy both
        // step (3) (sidecar bound to the shown name) and step (5)
        // (applier.path equal to it); the normalize-equivalent alias arm
        // below pins the case that does verify stale:false.
        st_resign(dir, Some("alias.state"), STATE_KID, &[]);
        let out = st_show(
            dir,
            &["--state", "alias.state", "--trust-keys", "trust.toml"],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));
        // A sidecar copied from the recorded name is bound to that name
        // and still refuses E039 under the alias.
        std::fs::copy(
            dir.join("app.active.state.sig"),
            dir.join("alias.state.sig"),
        )
        .expect("copy sidecar");
        let out = st_show(
            dir,
            &["--state", "alias.state", "--trust-keys", "trust.toml"],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(st_stderr_codes(&out), st_code_set(&["E039"]));
    } else {
        st_hardlink_n_a("head alias");
    }

    // Symlinked head + sidecar + generation-1 archive: show follows and
    // verifies stale:false; dangling sidecar link = E032; dangling
    // archive link = chain-missing.
    let sym_guard = st_fresh_temp();
    let sym_dir = &sym_guard.path;
    let _ = st_fixture_pair(sym_dir);
    for _ in 0..2 {
        let out = st_record(sym_dir, &[]);
        assert!(out.status.success());
    }
    let real = sym_dir.join("real");
    std::fs::create_dir_all(&real).expect("real dir");
    for name in [
        "app.active.state",
        "app.active.state.sig",
        "app.active.state.1",
    ] {
        std::fs::rename(sym_dir.join(name), real.join(name)).expect("move real file");
    }
    let mut all_linked = true;
    for name in [
        "app.active.state",
        "app.active.state.sig",
        "app.active.state.1",
    ] {
        if !st_try_symlink_file(&real.join(name), &sym_dir.join(name)) {
            all_linked = false;
            break;
        }
    }
    if all_linked {
        let out = st_show(sym_dir, &["--trust-keys", "trust.toml"]);
        assert!(
            out.status.success(),
            "show through symlinked head+sidecar+archive: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout,
            b"{\"generation\":2,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
        );
        // Dangling sidecar link = E032.
        std::fs::remove_file(sym_dir.join("app.active.state.sig")).expect("remove link");
        assert!(st_try_symlink_file(
            &sym_dir.join("missing-sidecar-target"),
            &sym_dir.join("app.active.state.sig")
        ));
        let out = st_show(sym_dir, &["--trust-keys", "trust.toml"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(st_stderr_codes(&out), st_code_set(&["E032"]));
        std::fs::remove_file(sym_dir.join("app.active.state.sig")).expect("remove dangling");
        assert!(st_try_symlink_file(
            &real.join("app.active.state.sig"),
            &sym_dir.join("app.active.state.sig")
        ));
        // Dangling archive link = chain-missing.
        std::fs::remove_file(sym_dir.join("app.active.state.1")).expect("remove archive link");
        assert!(st_try_symlink_file(
            &sym_dir.join("missing-archive-target"),
            &sym_dir.join("app.active.state.1")
        ));
        let out = st_show(sym_dir, &["--trust-keys", "trust.toml"]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            out.stdout,
            b"{\"reason\":\"chain-missing\",\"state\":\"unverifiable\"}\n".as_slice()
        );
    } else {
        eprintln!("n/a: symlink creation is not permitted on this platform");
    }

    // Record over a symlinked head refuses with the exact line; link and
    // target stay byte-identical and no generation is allocated.
    let link_head_guard = st_fresh_temp();
    let link_head = &link_head_guard.path;
    let _ = st_fixture_pair(link_head);
    let out = st_record(link_head, &[]);
    assert!(out.status.success());
    let gen1_head = std::fs::read(link_head.join("app.active.state")).expect("head");
    std::fs::rename(
        link_head.join("app.active.state"),
        link_head.join("real.state"),
    )
    .expect("move head");
    if st_try_symlink_file(
        &link_head.join("real.state"),
        &link_head.join("app.active.state"),
    ) {
        let out = st_record(link_head, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).as_ref(),
            HEAD_SYMLINK_LINE
        );
        assert_eq!(
            std::fs::read(link_head.join("real.state")).expect("target"),
            gen1_head
        );
        assert!(
            std::fs::symlink_metadata(link_head.join("app.active.state"))
                .expect("link metadata")
                .file_type()
                .is_symlink()
        );
        assert!(std::fs::symlink_metadata(link_head.join("app.active.state.1")).is_err());
    } else {
        eprintln!("n/a: symlink creation is not permitted on this platform");
    }

    // Record through each name of a hardlinked head refuses with the
    // exact hardlink line, both names byte-identical, no generation
    // allocated; removing the extra name lets the next record succeed
    // with the next contiguous generation.
    let hard_guard = st_fresh_temp();
    let hard_dir = &hard_guard.path;
    let _ = st_fixture_pair(hard_dir);
    let out = st_record(hard_dir, &[]);
    assert!(out.status.success());
    let gen1_head = std::fs::read(hard_dir.join("app.active.state")).expect("head");
    let extra = hard_dir.join("extra.state");
    if st_try_hardlink(
        &hard_dir.join("app.active.state"),
        &extra,
        "hardlinked head",
    ) {
        for extra_args in [vec![], vec!["--state", "extra.state"]] {
            let out = st_record(hard_dir, &extra_args);
            assert_eq!(out.status.code(), Some(1), "{extra_args:?}");
            assert!(out.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&out.stderr).as_ref(),
                ST_HEAD_HARDLINK_LINE,
                "{extra_args:?}"
            );
            assert_eq!(
                std::fs::read(hard_dir.join("app.active.state")).expect("head"),
                gen1_head
            );
            assert_eq!(std::fs::read(&extra).expect("extra"), gen1_head);
            assert!(std::fs::symlink_metadata(hard_dir.join("app.active.state.1")).is_err());
            assert!(std::fs::symlink_metadata(hard_dir.join("extra.state.sig")).is_err());
        }
        std::fs::remove_file(&extra).expect("remove extra name");
        let out = st_record(hard_dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(st_stdout_generation(&out), 2);
    } else {
        st_hardlink_n_a("hardlinked head");
    }

    // Sidecar and archive symlinks are replaced themselves on record; the
    // former targets stay byte-identical.
    let side_guard = st_fresh_temp();
    let side_dir = &side_guard.path;
    let _ = st_fixture_pair(side_dir);
    let out = st_record(side_dir, &[]);
    assert!(out.status.success());
    let gen1_sidecar = std::fs::read(side_dir.join("app.active.state.sig")).expect("sidecar");
    std::fs::rename(
        side_dir.join("app.active.state.sig"),
        side_dir.join("real-sig.bin"),
    )
    .expect("move sidecar");
    if st_try_symlink_file(
        &side_dir.join("real-sig.bin"),
        &side_dir.join("app.active.state.sig"),
    ) {
        let side_target_perms = st_permission_identity(&side_dir.join("real-sig.bin"));
        let out = st_record(side_dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read(side_dir.join("real-sig.bin")).expect("target"),
            gen1_sidecar,
            "the former sidecar target stays byte-identical"
        );
        assert_eq!(
            st_permission_identity(&side_dir.join("real-sig.bin")),
            side_target_perms,
            "the former sidecar target stays permission-identical"
        );
        assert!(
            !std::fs::symlink_metadata(side_dir.join("app.active.state.sig"))
                .expect("sidecar metadata")
                .file_type()
                .is_symlink()
        );
        let out = st_show(side_dir, &["--trust-keys", "trust.toml"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout,
            b"{\"generation\":2,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
        );
    } else {
        eprintln!("n/a: symlink creation is not permitted on this platform");
    }

    let archive_guard = st_fresh_temp();
    let archive_dir = &archive_guard.path;
    let _ = st_fixture_pair(archive_dir);
    let out = st_record(archive_dir, &[]);
    assert!(out.status.success());
    let gen1_head = std::fs::read(archive_dir.join("app.active.state")).expect("head");
    let archive_target = archive_dir.join("real-archive.bin");
    std::fs::write(&archive_target, b"old-archive-target").expect("archive target");
    if st_try_symlink_file(&archive_target, &archive_dir.join("app.active.state.1")) {
        let archive_target_perms = st_permission_identity(&archive_target);
        let out = st_record(archive_dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read(&archive_target).expect("target"),
            b"old-archive-target",
            "the former archive target stays byte-identical"
        );
        assert_eq!(
            st_permission_identity(&archive_target),
            archive_target_perms,
            "the former archive target stays permission-identical"
        );
        assert_eq!(
            std::fs::read(archive_dir.join("app.active.state.1")).expect("archive"),
            gen1_head
        );
        assert!(
            !std::fs::symlink_metadata(archive_dir.join("app.active.state.1"))
                .expect("archive metadata")
                .file_type()
                .is_symlink()
        );
    } else {
        eprintln!("n/a: symlink creation is not permitted on this platform");
    }

    // Concurrency arms: two records raced through the symlinked head path
    // and the target path - the symlinked-path record refuses, the target
    // record succeeds exactly once with the next contiguous generation,
    // and no forked pair appears at the link path.
    let race_guard = st_fresh_temp();
    let race_dir = &race_guard.path;
    let _ = st_fixture_pair(race_dir);
    let out = st_record(race_dir, &["--state", "real.state"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if st_try_symlink_file(
        &race_dir.join("real.state"),
        &race_dir.join("app.active.state"),
    ) {
        let sym_race = st_spawn_record(race_dir, &["--state", "app.active.state"]);
        let target_race = st_spawn_record(race_dir, &["--state", "real.state"]);
        let sym_out = sym_race.wait_with_output().expect("wait sym race");
        let target_out = target_race.wait_with_output().expect("wait target race");
        assert_eq!(sym_out.status.code(), Some(1));
        assert!(sym_out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&sym_out.stderr).as_ref(),
            HEAD_SYMLINK_LINE
        );
        assert!(
            target_out.status.success(),
            "{}",
            String::from_utf8_lossy(&target_out.stderr)
        );
        assert_eq!(st_stdout_generation(&target_out), 2);
        let head = st_head(race_dir, Some("real.state"));
        assert_eq!(head["applied"]["generation"], 2);
        assert!(std::fs::symlink_metadata(race_dir.join("app.active.state"))
            .expect("link metadata")
            .file_type()
            .is_symlink());
        assert!(std::fs::symlink_metadata(race_dir.join("app.active.state.sig")).is_err());
    } else {
        eprintln!("n/a: symlink creation is not permitted on this platform");
    }

    // Two records raced through the two names of a hardlinked head both
    // refuse, no generation is allocated, and no forked pair appears at
    // either name.
    let hard_race_guard = st_fresh_temp();
    let hard_race = &hard_race_guard.path;
    let _ = st_fixture_pair(hard_race);
    let out = st_record(hard_race, &[]);
    assert!(out.status.success());
    let gen1_head = std::fs::read(hard_race.join("app.active.state")).expect("head");
    if st_try_hardlink(
        &hard_race.join("app.active.state"),
        &hard_race.join("extra.state"),
        "raced hardlinked head",
    ) {
        let race_a = st_spawn_record(hard_race, &[]);
        let race_b = st_spawn_record(hard_race, &["--state", "extra.state"]);
        let out_a = race_a.wait_with_output().expect("wait a");
        let out_b = race_b.wait_with_output().expect("wait b");
        for (name, out) in [("a", &out_a), ("b", &out_b)] {
            assert_eq!(out.status.code(), Some(1), "{name}");
            assert!(out.stdout.is_empty(), "{name}");
            assert_eq!(
                String::from_utf8_lossy(&out.stderr).as_ref(),
                ST_HEAD_HARDLINK_LINE,
                "{name}"
            );
        }
        assert_eq!(
            std::fs::read(hard_race.join("app.active.state")).expect("head"),
            gen1_head
        );
        assert_eq!(
            std::fs::read(hard_race.join("extra.state")).expect("extra"),
            gen1_head
        );
        assert!(std::fs::symlink_metadata(hard_race.join("app.active.state.1")).is_err());
        assert!(std::fs::symlink_metadata(hard_race.join("extra.state.sig")).is_err());
    } else {
        st_hardlink_n_a("raced hardlinked head");
    }

    // Show through either name of a hardlinked head verifies stale:false
    // when the distinct hardlink name normalizes to the recorded path.
    // On Unix a filename may contain a literal backslash and
    // normalize_identity treats it as a separator, so the alias
    // `a\app.active.state` normalizes to the recorded `a/app.active.state`.
    // Windows cannot name a file with a backslash and offers no
    // normalize-equivalent distinct name, so the arm is n/a there.
    #[cfg(unix)]
    {
        let eq_guard = st_fresh_temp();
        let eq_dir = &eq_guard.path;
        let _ = st_fixture_pair(eq_dir);
        std::fs::create_dir_all(eq_dir.join("a")).expect("sub dir");
        let out = st_run(
            eq_dir,
            &[
                "state",
                "record",
                "app.active",
                "--receipt",
                "receipt.active",
                "--key",
                "fixture.secret",
                "--kid",
                STATE_KID,
                "--state",
                "a/app.active.state",
            ],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let alias = eq_dir.join("a\\app.active.state");
        if st_try_hardlink(
            &eq_dir.join("a").join("app.active.state"),
            &alias,
            "normalize-equivalent alias",
        ) {
            let out = st_run(
                eq_dir,
                &[
                    "sign",
                    "--force",
                    "--key",
                    "fixture.secret",
                    "--kid",
                    STATE_KID,
                    "a\\app.active.state",
                ],
            );
            assert!(
                out.status.success(),
                "resign normalize-equivalent alias: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let out = st_run(
                eq_dir,
                &[
                    "state",
                    "show",
                    "app.active",
                    "--state",
                    "a\\app.active.state",
                    "--trust-keys",
                    "trust.toml",
                ],
            );
            assert!(
                out.status.success(),
                "show through the normalize-equivalent alias: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                out.stdout,
                b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
            );
            let out = st_run(
                eq_dir,
                &[
                    "state",
                    "show",
                    "app.active",
                    "--state",
                    "a/app.active.state",
                    "--trust-keys",
                    "trust.toml",
                ],
            );
            assert!(
                out.status.success(),
                "show through the recorded name: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                out.stdout,
                b"{\"generation\":1,\"lockfile\":\"not-recorded\",\"stale\":false}\n".as_slice()
            );
        } else {
            st_hardlink_n_a("normalize-equivalent alias");
        }
        // A symlink to a non-regular file is the missing/unreadable
        // outcome of its step: a generation-1 archive link to the null
        // device is chain-missing, never a chain-mismatch over an empty
        // read.
        let dev_guard = st_fresh_temp();
        let dev_dir = &dev_guard.path;
        let _ = st_fixture_pair(dev_dir);
        for _ in 0..2 {
            let out = st_record(dev_dir, &[]);
            assert!(out.status.success());
        }
        std::fs::remove_file(dev_dir.join("app.active.state.1")).expect("remove archive");
        if st_try_symlink_file(
            std::path::Path::new("/dev/null"),
            &dev_dir.join("app.active.state.1"),
        ) {
            let out = st_show(dev_dir, &["--trust-keys", "trust.toml"]);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(
                out.stdout,
                b"{\"reason\":\"chain-missing\",\"state\":\"unverifiable\"}\n".as_slice(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        } else {
            eprintln!("n/a: symlink creation is not permitted on this platform");
        }
        // A FIFO at the sidecar path is unreadable (E032) without
        // blocking the open.
        let fifo_guard = st_fresh_temp();
        let fifo_dir = &fifo_guard.path;
        let _ = st_fixture_pair(fifo_dir);
        let out = st_record(fifo_dir, &[]);
        assert!(out.status.success());
        let sidecar = fifo_dir.join("app.active.state.sig");
        std::fs::remove_file(&sidecar).expect("remove sidecar");
        let made = std::process::Command::new("mkfifo")
            .arg(&sidecar)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if made {
            let out = st_show(fifo_dir, &["--trust-keys", "trust.toml"]);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(
                st_stderr_codes(&out),
                st_code_set(&["E032"]),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        } else {
            eprintln!("n/a: mkfifo is not available on this platform");
        }
    }
    #[cfg(not(unix))]
    {
        eprintln!(
            "n/a: a distinct hardlink name with a normalize-equivalent spelling needs a backslash-bearing filename (Unix only)"
        );
    }
}

#[test]
fn state_artifact_forgery_is_detected() {
    st_forgery_wrong_type_and_boundary_subcases();
    st_forgery_bound_chain_version_subcases();
    st_forgery_show_order_subcases();
    st_forgery_predecessor_subcases();
    st_forgery_orphan_and_prune_subcases();
    st_forgery_symlink_hardlink_subcases();
}
// ------------------------------------------------------------------
// L-P63 deterministic time (clock): named pins. Each host prints its
// folded sub-cases as `<host>#<slug>` under `--nocapture` so a failure
// names the exact sub-case. 31 named tests live in this block plus the
// LSP pair in active-lsp/tests/lsp.rs and the gen hosts below.
// ------------------------------------------------------------------

fn clock_stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn clock_json(out: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).expect("stdout is one JSON document")
}

#[test]
fn clock_e056_invalid_at() {
    // `<host>#<slug>`: malformed spellings are E056 invalid (exit 1),
    // quoting the caller's flag text.
    let f = fixture("clock_invalid_at.active", "a = clock.now\n");
    const EXPECTED: &str = "expected YYYY-MM-DDTHH:MM:SSZ or epoch seconds";
    const YEAR: &str = "year outside 0001-9999";
    const EPOCH: &str = "epoch seconds outside [-62135596800, 253402300799]";
    for (slug, value, reason) in [
        ("garbage", "garbage", EXPECTED),
        ("lowercase", "2026-12-08t00:00:00z", EXPECTED),
        ("offset", "2026-12-08T00:00:00+02:00", EXPECTED),
        ("fractional", "2026-12-08T00:00:00.5Z", EXPECTED),
        ("hour24", "2026-12-08T24:00:00Z", EXPECTED),
        // Only a syntactically 20-character date with year 0000 takes
        // the year reason; a five-digit year and an impossible date are
        // date-shaped failures with the expected-format reason.
        ("year-zero", "0000-01-01T00:00:00Z", YEAR),
        ("five-digit-year", "10000-01-01T00:00:00Z", EXPECTED),
        ("impossible-date", "2026-02-30T00:00:00Z", EXPECTED),
        ("epoch-high", "253402300800", EPOCH),
        ("epoch-low", "-62135596801", EPOCH),
        ("leading-zeros", "007", EXPECTED),
        ("negative-zero", "-0", EXPECTED),
        ("plus-sign", "+123", EXPECTED),
    ] {
        let out = active()
            .args(["eval"])
            .arg(&f)
            .args(["--at", value])
            .output()
            .expect("run active");
        let err = clock_stderr(&out);
        assert!(
            !out.status.success(),
            "clock_e056_invalid_at#{slug}: must fail"
        );
        assert!(
            err.contains("E056") && err.contains("is not a valid instant") && err.contains(reason),
            "clock_e056_invalid_at#{slug}: {err}"
        );
        eprintln!("clock_e056_invalid_at#{slug} ok");
    }
    // Repeated --at is a clap arity error (exit 2), settled before any file.
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "0", "--at", "1"])
        .output()
        .expect("run active");
    assert_eq!(out.status.code(), Some(2), "clock_e056_invalid_at#repeated");
    eprintln!("clock_e056_invalid_at#repeated ok");
    // C22 spellings, exact outcomes (also folded here per the ruling).
    let run = |args: &[&str]| -> std::process::Output {
        let mut cmd = active();
        cmd.args(["eval"]).arg(&f);
        cmd.args(args);
        cmd.output().expect("run active")
    };
    // `--at --` is missing-value clap exit 2 (bare -- is never consumed).
    let out = run(&["--at", "--"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "clock_e056_invalid_at#at-bare-double-dash: {}",
        clock_stderr(&out)
    );
    eprintln!("clock_e056_invalid_at#at-bare-double-dash ok");
    // `--at=--` is the value "--", E056 invalid exit 1.
    let out = run(&["--at=--"]);
    assert_eq!(out.status.code(), Some(1));
    let err = clock_stderr(&out);
    assert!(
        err.contains("E056") && err.contains("--at '--' is not a valid instant"),
        "clock_e056_invalid_at#at-equals-double-dash: {err}"
    );
    eprintln!("clock_e056_invalid_at#at-equals-double-dash ok");
    // `--at --profile` captures "--profile" as the value: E056 invalid.
    let out = run(&["--at", "--profile"]);
    let err = clock_stderr(&out);
    assert!(
        err.contains("E056") && err.contains("--at '--profile' is not a valid instant"),
        "clock_e056_invalid_at#at-consumes-profile: {err}"
    );
    eprintln!("clock_e056_invalid_at#at-consumes-profile ok");
    // `--at --profile <name>`: --at captures "--profile", <name> is a
    // stray positional (file already filled) = clap exit 2.
    let out = run(&["--at", "--profile", "name"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "clock_e056_invalid_at#at-profile-stray: {}",
        clock_stderr(&out)
    );
    eprintln!("clock_e056_invalid_at#at-profile-stray ok");
    // `--at -foo` and `--at=` and `--at ""` are E056 invalid at step (4).
    for (slug, args) in [
        ("at-dash-foo", vec!["--at", "-foo"]),
        ("at-empty-equals", vec!["--at="]),
        ("at-empty-string", vec!["--at", ""]),
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1), "clock_e056_invalid_at#{slug}");
        let err = clock_stderr(&out);
        assert!(
            err.contains("E056") && err.contains("is not a valid instant"),
            "clock_e056_invalid_at#{slug}: {err}"
        );
        eprintln!("clock_e056_invalid_at#{slug} ok");
    }
    // `--AT` and `--atx` are unknown flags: clap exit 2.
    for (slug, flag) in [("upper-AT", "--AT"), ("atx", "--atx")] {
        let out = run(&[flag, "0"]);
        assert_eq!(out.status.code(), Some(2), "clock_e056_invalid_at#{slug}");
        eprintln!("clock_e056_invalid_at#{slug} ok");
    }
    // `--at` last is a missing-value clap exit 2.
    let out = active()
        .args(["eval"])
        .arg(&f)
        .arg("--at")
        .output()
        .expect("run active");
    assert_eq!(out.status.code(), Some(2), "clock_e056_invalid_at#at-last");
    eprintln!("clock_e056_invalid_at#at-last ok");
    // --at before or after the file positional, both spellings, succeed.
    for (slug, args) in [
        (
            "before-space",
            vec!["--at".to_string(), "0".to_string(), f.display().to_string()],
        ),
        (
            "before-equals",
            vec!["--at=0".to_string(), f.display().to_string()],
        ),
        (
            "after-equals",
            vec![f.display().to_string(), "--at=0".to_string()],
        ),
    ] {
        let out = active()
            .args(["eval"])
            .args(&args)
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "clock_e056_invalid_at#{slug}: {}",
            clock_stderr(&out)
        );
        eprintln!("clock_e056_invalid_at#{slug} ok");
    }
    // check and convert accept --at on the same terms (a valid value
    // supplies the instant; a malformed one is E056 invalid before
    // evaluation).
    let clock_doc = fixture("clock_check_convert.active", "a = clock.now\n");
    let out = active()
        .args(["check"])
        .arg(&clock_doc)
        .args(["--at", "0"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "clock_e056_invalid_at#check-convert: {}",
        clock_stderr(&out)
    );
    let out = active()
        .args(["convert"])
        .arg(&clock_doc)
        .args(["--to", "json", "--at", "0"])
        .output()
        .expect("run active");
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("\"epoch_s\": 0"),
        "clock_e056_invalid_at#check-convert: {}",
        clock_stderr(&out)
    );
    for (slug, args) in [
        (
            "check-malformed-at",
            vec![
                "check".to_string(),
                clock_doc.to_string_lossy().into_owned(),
                "--at".to_string(),
                "garbage".to_string(),
            ],
        ),
        (
            "convert-malformed-at",
            vec![
                "convert".to_string(),
                clock_doc.to_string_lossy().into_owned(),
                "--to".to_string(),
                "json".to_string(),
                "--at".to_string(),
                "garbage".to_string(),
            ],
        ),
    ] {
        let out = active().args(&args).output().expect("run active");
        let err = clock_stderr(&out);
        assert!(
            !out.status.success() && err.contains("E056") && err.contains("is not a valid instant"),
            "clock_e056_invalid_at#{slug}: {err}"
        );
        eprintln!("clock_e056_invalid_at#{slug} ok");
    }
    eprintln!("clock_e056_invalid_at#check-convert ok");
    // The echo escapes quotes and apostrophes; no backticks anywhere.
    let f2 = fixture("clock_invalid_quote.active", "a = clock.now\n");
    let out = active()
        .args(["eval"])
        .arg(&f2)
        .args(["--at", "a'b\"c"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("--at 'a\\'b\\\"c' is not a valid instant"),
        "clock_e056_invalid_at#echo-escaped: {err}"
    );
    assert!(
        !err.contains('`'),
        "clock_e056_invalid_at#no-backticks: {err}"
    );
    eprintln!("clock_e056_invalid_at#echo-escaped ok");
}

#[test]
fn clock_e056_unknown_member() {
    // `<host>#<slug>`: only `now` is admitted; every other member, a
    // member after `now`, and a call postfix is E056 unknown member.
    for (slug, source) in [
        ("foo", "a = clock.foo\n"),
        ("after-now", "a = clock.now.foo\n"),
        ("call", "a = clock.now()\n"),
        ("utc", "a = clock.utc\n"),
    ] {
        let f = fixture(&format!("clock_unknown_{slug}.active"), source);
        let out = active()
            .args(["check"])
            .arg(&f)
            .output()
            .expect("run active");
        let err = clock_stderr(&out);
        assert!(!out.status.success(), "clock_e056_unknown_member#{slug}");
        assert!(
            err.contains("E056") && err.contains("unknown clock member"),
            "clock_e056_unknown_member#{slug}: {err}"
        );
        eprintln!("clock_e056_unknown_member#{slug} ok");
    }
    // Spaced spelling is the same tokens and reads the clock.
    let f = fixture("clock_spaced.active", "a = clock . now\n");
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "0"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "clock_e056_unknown_member#spaced: {}",
        clock_stderr(&out)
    );
    assert_eq!(
        clock_json(&out)["a"]["$active.instant"]["epoch_s"],
        serde_json::json!(0)
    );
    eprintln!("clock_e056_unknown_member#spaced ok");
    // E056 row exactly once, the verbatim explainer guidance, and
    // `active explain --from` surfacing that guidance on an E056 fixture.
    let docs = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docs/diagnostics.md"
    ))
    .expect("diagnostics doc");
    assert_eq!(
        docs.matches("| E056 |").count(),
        1,
        "clock_e056_unknown_member#e056-row-once"
    );
    eprintln!("clock_e056_unknown_member#e056-row-once ok");
    let explain = active_core::convert::explain_code("E056");
    assert_eq!(
        explain,
        "Deterministic time was read without a pinned instant, or the pinned instant or clock member is invalid: pass a valid --at instant and use a known clock member; clock reads are never taken from the ambient system time.",
        "clock_e056_unknown_member#e056-explain-exact"
    );
    eprintln!("clock_e056_unknown_member#e056-explain-exact ok");
    let ef = fixture("clock_e056_explain.active", "a = clock.now\n");
    let out = active()
        .args(["explain", "--from"])
        .arg(&ef)
        .output()
        .expect("run active");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        text.contains("E056") && text.contains(explain),
        "clock_e056_unknown_member#e056-explain-from: {text} / {}",
        clock_stderr(&out)
    );
    eprintln!("clock_e056_unknown_member#e056-explain-from ok");
}

#[test]
fn clock_negative_instant_diff_t001() {
    let f = fixture(
        "clock_neg_diff.active",
        "t0 = clock.now\nt1 = t0 + 10s\nd = t0 - t1\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(!out.status.success());
    assert!(
        err.contains("T001"),
        "clock_negative_instant_diff_t001: {err}"
    );
    eprintln!("clock_negative_instant_diff_t001#negative ok");
}

#[test]
fn clock_subsecond_duration_t001() {
    for (slug, expr) in [
        ("plus", "clock.now + 1500ms"),
        ("minus", "clock.now - 1500ms"),
        // Whole-second durations near u64::MAX still land outside the
        // admitted window (never wrapped into a valid instant).
        ("huge-plus", "clock.now + 18446744073709551000ms"),
        ("huge-minus", "clock.now - 18446744073709551000ms"),
    ] {
        let f = fixture(
            &format!("clock_subsecond_{slug}.active"),
            &format!("t = {expr}\n"),
        );
        let out = active()
            .args(["eval"])
            .arg(&f)
            .args(["--at", "2026-12-08T00:00:00Z"])
            .output()
            .expect("run active");
        let err = clock_stderr(&out);
        assert!(
            !out.status.success(),
            "clock_subsecond_duration_t001#{slug}"
        );
        assert!(
            err.contains("T001"),
            "clock_subsecond_duration_t001#{slug}: {err}"
        );
        eprintln!("clock_subsecond_duration_t001#{slug} ok");
    }
}

#[test]
fn clock_cross_kind_ord_t001() {
    let f = fixture("clock_cross_ord.active", "b = clock.now > 10s\n");
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(!out.status.success());
    assert!(
        err.contains("T001") && err.contains("instant"),
        "clock_cross_kind_ord_t001: {err}"
    );
    eprintln!("clock_cross_kind_ord_t001#ord ok");
}

#[test]
fn clock_cross_kind_eq_false() {
    let f = fixture("clock_cross_eq.active", "b = clock.now == 10s\n");
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    assert!(out.status.success(), "{}", clock_stderr(&out));
    assert_eq!(clock_json(&out)["b"], serde_json::json!(false));
    eprintln!("clock_cross_kind_eq_false#eq ok");
    // C21 secret arm (folded sub-case): the same Instant at a material
    // path emits the marker and at a benign path emits the wrapper.
    let mut profile = active_core::secret::SecretProfile::default();
    profile.absorb_material_paths(["t".to_string()]);
    let mut table = active_core::Value::Table(Default::default());
    if let active_core::Value::Table(fields) = &mut table {
        fields.insert("t".to_string(), active_core::Value::Instant(1796688000));
        fields.insert("safe".to_string(), active_core::Value::Instant(1796688000));
    }
    let redacted = active_core::convert::redact_value(&profile, &table);
    let redacted_json = active_core::convert::value_to_json(redacted.as_value());
    assert_eq!(redacted_json["t"], serde_json::json!("***SECRET***"));
    assert_eq!(
        redacted_json["safe"]["$active.instant"]["epoch_s"],
        1796688000
    );
    eprintln!("clock_cross_kind_eq_false#secret-material-benign ok");
    // C21 graph/viz: Clock labelled clock.now; viz taint/budget include
    // Instant without evaluating it.
    let module = active_core::parse("a = clock.now\n", "clock-graph").expect("parse");
    let labels = active_core::graph::label_map(&module);
    assert!(
        labels.values().any(|label| label == "clock.now"),
        "clock_cross_kind_eq_false#graph-label: {labels:?}"
    );
    let gf = fixture("clock_graph.active", "a = clock.now\n");
    let out = active()
        .args(["graph"])
        .arg(&gf)
        .output()
        .expect("run active");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("clock.now"),
        "clock_cross_kind_eq_false#graph-cli: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let clock_id = module
        .arena
        .iter()
        .enumerate()
        .find_map(|(index, node)| {
            matches!(node, active_core::Node::Clock).then_some(active_core::NodeId(index as u32))
        })
        .expect("Clock node");
    let a_id = active_core::graph::resolve_key(&module, "a").expect("a binding");
    assert_eq!(
        a_id, clock_id,
        "clock_cross_kind_eq_false#graph-cone: the value path a resolves to the Clock node"
    );
    assert!(
        !active_core::graph::transitive_dependents(&module, clock_id).is_empty(),
        "clock_cross_kind_eq_false#graph-cone: the Clock node has a dependent"
    );
    let chain = active_core::parse("a = clock.now\nb = a + 1s\n", "clock-chain").expect("parse");
    let chain_clock = chain
        .arena
        .iter()
        .enumerate()
        .find_map(|(index, node)| {
            matches!(node, active_core::Node::Clock).then_some(active_core::NodeId(index as u32))
        })
        .expect("Clock node");
    let impact = active_core::graph::impact_paths(&chain, chain_clock);
    assert!(
        impact.iter().any(|label| label == "b"),
        "clock_cross_kind_eq_false#graph-cone: impact through clock.now reports b: {impact:?}"
    );
    let _ = active_core::viz::taint_data(&module, &table);
    let _ = active_core::viz::budget_data(&module, &table, &active_core::Budget::strict(), &[]);
    eprintln!("clock_cross_kind_eq_false#graph-viz-instant ok");
    // C21 compat: Instant vs other is C042; bound tightening follows the
    // live Duration bound comparison (C042); a new Instant field follows
    // the C040 default rules.
    let old = active_core::parse("schema = { t = Int }\nt = 1\n", "compat-old").expect("parse");
    let new = active_core::parse("schema = { t = Instant }\nt = clock.now\n", "compat-new")
        .expect("parse");
    let findings = active_core::convert::compat::compare(&old, &new).expect("compare");
    assert!(
        findings.iter().any(|f| f.code == "C042"),
        "clock_cross_kind_eq_false#compat-type-changed: {findings:?}"
    );
    let old = active_core::parse(
        "schema = { t = Instant(min = 0) }\nt = clock.now\n",
        "compat-min-old",
    )
    .expect("parse");
    let new = active_core::parse(
        "schema = { t = Instant(min = 10) }\nt = clock.now\n",
        "compat-min-new",
    )
    .expect("parse");
    let findings = active_core::convert::compat::compare(&old, &new).expect("compare");
    assert!(
        findings
            .iter()
            .any(|f| f.code == "C042" && f.message.contains("tightened")),
        "clock_cross_kind_eq_false#compat-bound-tightened: {findings:?}"
    );
    let old = active_core::parse("schema = { a = Int }\na = 1\n", "compat-add-old").expect("parse");
    let new = active_core::parse(
        "schema = { a = Int, t = Instant }\na = 1\nt = clock.now\n",
        "compat-add-new",
    )
    .expect("parse");
    let findings = active_core::convert::compat::compare(&old, &new).expect("compare");
    assert!(
        findings.iter().any(|f| f.code == "C040"),
        "clock_cross_kind_eq_false#compat-added-field: {findings:?}"
    );
    eprintln!("clock_cross_kind_eq_false#compat-instant ok");
    // C21 doc renders the wrapper.
    let items = active_core::convert::doc::collect_items(&module, &table);
    let markdown = active_core::convert::doc::doc_to_markdown("Clock", &items);
    assert!(
        markdown.contains("$active.instant"),
        "clock_cross_kind_eq_false#doc-wrapper: {markdown}"
    );
    eprintln!("clock_cross_kind_eq_false#doc-wrapper ok");
    // C21 inspect renders the wrapper and kind Instant.
    let report = active_core::convert::value_inspect::inspect_path(&module, &table, "safe")
        .expect("inspect");
    assert_eq!(report["kind"], "Instant");
    assert_eq!(report["value"]["$active.instant"]["epoch_s"], 1796688000);
    eprintln!("clock_cross_kind_eq_false#inspect-wrapper ok");
    // C21 diff: Instant type name, structural equality, and a change.
    let a = active_core::Value::Instant(1796688000);
    let b = active_core::Value::Instant(1796688001);
    assert_eq!(active_core::diff::value_type_name(&a), "instant");
    assert!(active_core::diff::same_value(
        &a,
        &active_core::Value::Instant(1796688000)
    ));
    assert!(!active_core::diff::same_value(&a, &b));
    let mut left = active_core::Value::Table(Default::default());
    let mut right = active_core::Value::Table(Default::default());
    if let (active_core::Value::Table(l), active_core::Value::Table(r)) = (&mut left, &mut right) {
        l.insert("t".to_string(), a.clone());
        r.insert("t".to_string(), b.clone());
    }
    assert!(
        !active_core::diff::diff_values(&left, &right).is_empty(),
        "clock_cross_kind_eq_false#diff-change"
    );
    eprintln!("clock_cross_kind_eq_false#diff-instant ok");
    // C21 unify: two equal Instants agree in a table merge (no E046).
    let uf = fixture(
        "clock_unify.active",
        "a = { t = clock.now } + { t = clock.now }\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&uf)
        .args(["--at", "1796688000"])
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "clock_cross_kind_eq_false#unify-instant: {}",
        clock_stderr(&out)
    );
    assert_eq!(
        clock_json(&out)["a"]["t"]["$active.instant"]["epoch_s"],
        1796688000
    );
    eprintln!("clock_cross_kind_eq_false#unify-instant ok");
    // The identity hash is the canonical wrapper JSON.
    let mut hashed = active_core::Value::Table(Default::default());
    if let active_core::Value::Table(fields) = &mut hashed {
        fields.insert("a".to_string(), active_core::Value::Instant(100));
    }
    let wrapper: serde_json::Value =
        serde_json::from_str(r#"{"a":{"$active.instant":{"epoch_s":100}}}"#).expect("json");
    assert_eq!(
        active_core::provenance::content_hash(&hashed),
        active_core::provenance::content_hash_json(&wrapper),
        "clock_cross_kind_eq_false#content-hash-wrapper"
    );
    eprintln!("clock_cross_kind_eq_false#content-hash-wrapper ok");
    // C21 heal: resilient never coerces Int or String to Instant.
    for (slug, src) in [
        ("int", "schema = { t = Instant }\nt = 100\n"),
        ("string", "schema = { t = Instant }\nt = \"100\"\n"),
    ] {
        let f = fixture(&format!("clock_heal_{slug}.active"), src);
        let out = active()
            .args(["eval", "--resilient"])
            .arg(&f)
            .args(["--at", "1796688000"])
            .output()
            .expect("run active");
        let err = clock_stderr(&out);
        assert!(
            !out.status.success() && err.contains("T002") && !err.contains("coercible"),
            "clock_cross_kind_eq_false#heal-{slug}: {err}"
        );
        eprintln!("clock_cross_kind_eq_false#heal-{slug} ok");
    }
}

#[test]
fn clock_schema_bounds_t003() {
    // Below minimum.
    let f = fixture(
        "clock_bounds_min.active",
        "schema = { t = Instant(min = 1800000000) }\nt = clock.now\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(!out.status.success());
    assert!(
        err.contains("T003") && err.contains("below minimum"),
        "clock_schema_bounds_t003#below-minimum: {err}"
    );
    eprintln!("clock_schema_bounds_t003#below-minimum ok");
    // Out-of-window bound is an invalid pattern (T003).
    let f = fixture(
        "clock_bounds_bad.active",
        "schema = { t = Instant(min = 999999999999999) }\nt = clock.now\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(!out.status.success());
    assert!(
        err.contains("T003") && err.contains("invalid pattern in schema"),
        "clock_schema_bounds_t003#invalid-pattern: {err}"
    );
    eprintln!("clock_schema_bounds_t003#invalid-pattern ok");
    // min > max is an invalid pattern as well.
    let f = fixture(
        "clock_bounds_range.active",
        "schema = { t = Instant(min = 2000000000, max = 1000000000) }\nt = clock.now\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(!out.status.success());
    assert!(
        err.contains("T003") && err.contains("invalid pattern in schema"),
        "clock_schema_bounds_t003#min-gt-max: {err}"
    );
    eprintln!("clock_schema_bounds_t003#min-gt-max ok");
    // Above maximum.
    let f = fixture(
        "clock_bounds_max.active",
        "schema = { t = Instant(max = 1000) }\nt = clock.now\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("T003") && err.contains("above maximum"),
        "clock_schema_bounds_t003#above-maximum: {err}"
    );
    eprintln!("clock_schema_bounds_t003#above-maximum ok");
    // A non-integer bound is an invalid pattern (T003).
    let f = fixture(
        "clock_bounds_float.active",
        "schema = { t = Instant(min = 1.5) }\nt = clock.now\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("T003") && err.contains("invalid pattern in schema"),
        "clock_schema_bounds_t003#non-integer-bound: {err}"
    );
    eprintln!("clock_schema_bounds_t003#non-integer-bound ok");
    // Array<Instant> mismatch is T002 at arr[1].
    let f = fixture(
        "clock_bounds_array.active",
        "schema = { arr = Array<Instant> }\narr = [clock.now, 42]\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("T002") && err.contains("arr[1]"),
        "clock_schema_bounds_t003#array-instant-t002: {err}"
    );
    eprintln!("clock_schema_bounds_t003#array-instant-t002 ok");
}

#[test]
fn clock_import_in_window_w021() {
    let f = fixture(
        "clock_import_in.json",
        "{\"x\":{\"$active.instant\":{\"epoch_s\":100}}}\n",
    );
    let out = active()
        .args(["import"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(out.status.success(), "{}", clock_stderr(&out));
    let source = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        source.contains("x = null"),
        "clock_import_in_window_w021: {source}"
    );
    let err = clock_stderr(&out);
    assert!(err.contains("W021"), "clock_import_in_window_w021: {err}");
    eprintln!("clock_import_in_window_w021#in-window ok");
    // Array-element and nested-array positions are nested positions: the
    // wrapper is recognised, imports as null + W021 naming the element.
    for (slug, json, path_needle) in [
        (
            "array-element",
            "{\"arr\":[{\"$active.instant\":{\"epoch_s\":100}}]}",
            "arr[0]",
        ),
        (
            "nested-array",
            "{\"x\":{\"arr\":[[{\"$active.instant\":{\"epoch_s\":100}}]]}}",
            "x.arr[0][0]",
        ),
    ] {
        let f = fixture(&format!("clock_import_{slug}.json"), json);
        let out = active()
            .args(["import"])
            .arg(&f)
            .output()
            .expect("run active");
        assert!(out.status.success(), "clock_import_in_window_w021#{slug}");
        let source = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(
            source.contains("null"),
            "clock_import_in_window_w021#{slug}: {source}"
        );
        let err = clock_stderr(&out);
        assert!(
            err.contains("W021") && err.contains(path_needle),
            "clock_import_in_window_w021#{slug}: {err}"
        );
        eprintln!("clock_import_in_window_w021#{slug} ok");
    }
    // W021 row exactly once, immediately after W020; exact explainer.
    let docs = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docs/diagnostics.md"
    ))
    .expect("diagnostics doc");
    assert_eq!(
        docs.matches("| W021 |").count(),
        1,
        "clock_import_in_window_w021#w021-row-once"
    );
    let w20 = docs.find("| W020 |").expect("W020 row");
    let w21 = docs.find("| W021 |").expect("W021 row");
    assert!(w21 > w20, "clock_import_in_window_w021#w021-after-w020");
    let between = &docs[w20..w21];
    assert_eq!(
        between.matches("\n| W0").count(),
        0,
        "clock_import_in_window_w021#w021-immediately-after-w020"
    );
    eprintln!("clock_import_in_window_w021#w021-row-placement ok");
    let explain = active_core::convert::explain_code("W021");
    assert_eq!(
        explain,
        "An imported $active.instant wrapper was degraded to null, whether its epoch_s was inside or outside the admitted instant range: Instants come from a run's clock and do not round-trip through import, so check the imported timestamp's source; neither variant is refused, restored as an Instant, or silently clamped.",
        "clock_import_in_window_w021#w021-explain-exact"
    );
    eprintln!("clock_import_in_window_w021#w021-explain-exact ok");
    // active explain --from cannot carry W021 (only import degradation
    // raises it): an explain run over a valid document prints no W021.
    let clean = fixture("clock_import_explain_clean.active", "a = 1\n");
    let out = active()
        .args(["explain", "--from"])
        .arg(&clean)
        .output()
        .expect("run active");
    assert!(
        !clock_stderr(&out).contains("W021")
            && !String::from_utf8_lossy(&out.stdout).contains("W021"),
        "clock_import_in_window_w021#w021-cannot-carry"
    );
    eprintln!("clock_import_in_window_w021#w021-cannot-carry ok");
}

#[test]
fn clock_import_out_of_window_w021() {
    let f = fixture(
        "clock_import_out.json",
        "{\"x\":{\"$active.instant\":{\"epoch_s\":999999999999}}}\n",
    );
    let out = active()
        .args(["import"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(out.status.success(), "{}", clock_stderr(&out));
    let source = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        source.contains("x = null"),
        "clock_import_out_of_window_w021: {source}"
    );
    let err = clock_stderr(&out);
    assert!(
        err.contains("W021") && err.contains("outside the admitted instant range"),
        "clock_import_out_of_window_w021: {err}"
    );
    eprintln!("clock_import_out_of_window_w021#out-of-window ok");
    // A JSON integer beyond i64 (u64::MAX) is still an out-of-window epoch.
    let f = fixture(
        "clock_import_u64.json",
        "{\"x\":{\"$active.instant\":{\"epoch_s\":18446744073709551615}}}\n",
    );
    let out = active()
        .args(["import"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(out.status.success(), "clock_import_out_of_window_w021#u64");
    let source = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        source.contains("x = null"),
        "clock_import_out_of_window_w021#u64: {source}"
    );
    let err = clock_stderr(&out);
    assert!(
        err.contains("W021")
            && err.contains("18446744073709551615")
            && err.contains("outside the admitted instant range"),
        "clock_import_out_of_window_w021#u64: {err}"
    );
    eprintln!("clock_import_out_of_window_w021#u64 ok");
}

#[test]
fn clock_import_root_exception() {
    // A root-position wrapper is not a nested key value, so it degrades
    // to a plain table with W007 (the duration precedent).
    let f = fixture(
        "clock_import_root.json",
        "{\"$active.instant\":{\"epoch_s\":100}}\n",
    );
    let out = active()
        .args(["import"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(out.status.success(), "{}", clock_stderr(&out));
    let source = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        source.contains("_active_instant") && source.contains("epoch_s = 100"),
        "clock_import_root_exception: {source}"
    );
    let err = clock_stderr(&out);
    assert!(err.contains("W007"), "clock_import_root_exception: {err}");
    assert!(
        !err.contains("W021"),
        "clock_import_root_exception must not W021: {err}"
    );
    eprintln!("clock_import_root_exception#root ok");
    // Extra keys or a non-integer epoch_s are not a wrapper: plain table
    // with W007 (never W021), at nested and root positions alike.
    for (slug, json) in [
        (
            "extra-key",
            "{\"x\":{\"$active.instant\":{\"epoch_s\":100,\"extra\":1}}}",
        ),
        (
            "non-integer-epoch",
            "{\"x\":{\"$active.instant\":{\"epoch_s\":\"100\"}}}",
        ),
        (
            "float-epoch",
            "{\"x\":{\"$active.instant\":{\"epoch_s\":100.5}}}",
        ),
        // Only a JSON integer is an epoch: an exponent token, an
        // integral-valued float token, and an integer beyond u64 (which
        // serde_json also represents as f64) all degrade to plain tables.
        (
            "exponent-epoch",
            "{\"x\":{\"$active.instant\":{\"epoch_s\":1e20}}}",
        ),
        (
            "decimal-epoch",
            "{\"x\":{\"$active.instant\":{\"epoch_s\":100.0}}}",
        ),
        (
            "beyond-u64-epoch",
            "{\"x\":{\"$active.instant\":{\"epoch_s\":18446744073709551616}}}",
        ),
    ] {
        let f = fixture(&format!("clock_import_plain_{slug}.json"), json);
        let out = active()
            .args(["import"])
            .arg(&f)
            .output()
            .expect("run active");
        assert!(out.status.success(), "clock_import_root_exception#{slug}");
        let err = clock_stderr(&out);
        assert!(
            err.contains("W007") && !err.contains("W021"),
            "clock_import_root_exception#{slug}: {err}"
        );
        eprintln!("clock_import_root_exception#{slug} ok");
    }
}

#[test]
fn clock_export_toml_yaml() {
    let f = fixture("clock_export.active", "a = clock.now\n");
    for (slug, fmt, needle) in [
        ("toml", "toml", "epoch_s = 1796688000"),
        ("yaml", "yaml", "epoch_s: 1796688000"),
    ] {
        let out = active()
            .args(["convert"])
            .arg(&f)
            .args(["--at", "2026-12-08T00:00:00Z", "--to", fmt])
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "clock_export_toml_yaml#{slug}: {}",
            clock_stderr(&out)
        );
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(
            text.contains("$active.instant"),
            "clock_export_toml_yaml#{slug}: {text}"
        );
        assert!(
            text.contains(needle),
            "clock_export_toml_yaml#{slug}: {text}"
        );
        eprintln!("clock_export_toml_yaml#{slug} ok");
    }
}

/// RULING C18: byte-exact golden description for the two audit writers.
/// The expected bytes are assembled here (fixed source path, fixed
/// version, fixed default budget) and compared against the whole file
/// written by the real CLI, never via substring checks.
struct GoldenAudit<'a> {
    source: &'a str,
    mode: &'a str,
    max_nodes: u64,
    resilient: bool,
    failure_class: Option<&'a str>,
    peer: Option<&'a str>,
    evaluated_at: Option<&'a str>,
    nodes: usize,
    diagnostics: &'a [&'a str],
    result: Option<&'a str>,
    outcome: &'a str,
}

impl GoldenAudit<'_> {
    fn clean(source: &'static str, nodes: usize, result: &'static str) -> Self {
        Self {
            source,
            mode: "config",
            max_nodes: 100_000,
            resilient: false,
            failure_class: None,
            peer: None,
            evaluated_at: Some("2026-12-08T00:00:00Z"),
            nodes,
            diagnostics: &[],
            result: Some(result),
            outcome: "clean",
        }
    }

    fn header(&self, mode: &str) -> String {
        let mut out = String::new();
        out.push_str("audit = {\n  tool = \"active\",\n  version = \"");
        out.push_str(env!("CARGO_PKG_VERSION"));
        out.push_str("\",\n  source = \"");
        out.push_str(self.source);
        out.push_str("\",\n  mode = \"");
        out.push_str(mode);
        out.push_str("\",\n  budget = { nodes = ");
        out.push_str(&self.max_nodes.to_string());
        out.push_str(", depth = 256, array_len = 100000, keys = 100000, wall_ms = 100, value_size = 10000000, total_size = 100000000 },\n  parse = { resilient = ");
        out.push_str(if self.resilient { "true" } else { "false" });
        out.push_str(", allow_parent_escapes = false, materialise_blobs = false },\n");
        out
    }

    /// `write_audit_trail` golden: failure_class, peer, evaluated_at,
    /// then nodes/diagnostics/result/outcome.
    fn audit_trail(&self) -> String {
        let mut out = self.header(self.mode);
        if let Some(class) = self.failure_class {
            out.push_str(&format!("  failure_class = \"{class}\",\n"));
        }
        if let Some(peer) = self.peer {
            out.push_str(&format!("  peer = \"{peer}\",\n"));
        }
        if let Some(at) = self.evaluated_at {
            out.push_str(&format!("  evaluated_at = \"{at}\",\n"));
        }
        let codes = self
            .diagnostics
            .iter()
            .map(|code| format!("\"{code}\""))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "  nodes = {},\n  diagnostics = [{}],\n  result = {},\n  outcome = \"{}\"\n}}\n",
            self.nodes,
            codes,
            match self.result {
                Some(hash) => format!("\"sha256:{hash}\""),
                None => "null".to_string(),
            },
            self.outcome,
        ));
        out
    }

    /// `write_failed_parse_audit` golden: peer, evaluated_at, then
    /// nodes/diagnostics/result/failure_class/outcome.
    fn failed_parse(&self) -> String {
        let mut out = self.header("unknown");
        if let Some(peer) = self.peer {
            out.push_str(&format!("  peer = \"{peer}\",\n"));
        }
        if let Some(at) = self.evaluated_at {
            out.push_str(&format!("  evaluated_at = \"{at}\",\n"));
        }
        let codes = self
            .diagnostics
            .iter()
            .map(|code| format!("\"{code}\""))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "  nodes = 0,\n  diagnostics = [{}],\n  result = null,\n  failure_class = \"{}\",\n  outcome = \"failed\"\n}}\n",
            codes,
            self.failure_class.expect("failed-parse class"),
        ));
        out
    }
}

/// Fixed-cwd fixtures for the C18 goldens: relative source paths keep the
/// audit `source` member byte-identical across machines.
fn golden_audit_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("active-cli-tests").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("doc.active"), "a = 1\n").expect("write");
    std::fs::write(dir.join("clock.active"), "a = clock.now\n").expect("write");
    std::fs::write(
        dir.join("badval.active"),
        "schema = { a = Int }\na = \"x\"\n",
    )
    .expect("write");
    std::fs::write(dir.join("badparse.active"), "a = \n").expect("write");
    dir
}

#[test]
fn clock_audit_trail_evaluated_at() {
    let f = fixture("clock_audit.active", "a = clock.now\n");
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-audit");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let audit = dir.join("audit.active");
    // Epoch spelling normalizes to the same RFC-3339 record.
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "1796688000", "--audit-trail"])
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(out.status.success(), "{}", clock_stderr(&out));
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(
        text.contains("evaluated_at = \"2026-12-08T00:00:00Z\""),
        "clock_audit_trail_evaluated_at#epoch-normalizes: {text}"
    );
    eprintln!("clock_audit_trail_evaluated_at#epoch-normalizes ok");
    // RFC-3339 spelling records the identical string.
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "2026-12-08T00:00:00Z", "--audit-trail"])
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(out.status.success(), "{}", clock_stderr(&out));
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(
        text.contains("evaluated_at = \"2026-12-08T00:00:00Z\""),
        "clock_audit_trail_evaluated_at#rfc3339: {text}"
    );
    eprintln!("clock_audit_trail_evaluated_at#rfc3339 ok");
    // No --at: the field is absent entirely (no null placeholder).
    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--audit-trail"])
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(
        !text.contains("evaluated_at"),
        "clock_audit_trail_evaluated_at#absent: {text}"
    );
    eprintln!("clock_audit_trail_evaluated_at#absent ok");

    // RULING C18: byte-exact golden fixtures for write_audit_trail,
    // fixed relative source paths, peer absent and present variants.
    let gdir = golden_audit_dir("clock-audit-golden-trail");
    let golden = |args: &[&str]| -> (bool, String, String, String) {
        let audit = gdir.join("audit.active");
        let _ = std::fs::remove_file(&audit);
        let out = active()
            .current_dir(&gdir)
            .args(args)
            .args(["--audit-trail", "audit.active"])
            .output()
            .expect("run active");
        let text = std::fs::read_to_string(&audit).expect("audit written");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            clock_stderr(&out),
            text,
        )
    };
    let clean_hash = "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862";
    let resilient_hash = "bac82bcae3ff0e486fd02d6dce53dc6444bcbd21f6ab5dea0a69e86e8b723b7f";
    let at = "2026-12-08T00:00:00Z";

    // Success clean, peer absent and present.
    for peer in [None, Some("peer-1")] {
        let mut g = GoldenAudit::clean("doc.active", 2, clean_hash);
        g.peer = peer;
        let mut args = vec!["eval", "doc.active", "--at", "1796688000"];
        if let Some(p) = peer {
            args.extend(["--peer", p]);
        }
        let (ok, _, err, text) = golden(&args);
        assert!(
            ok,
            "clock_audit_trail_evaluated_at#golden-clean-{peer:?}: {err}"
        );
        assert_eq!(
            text,
            g.audit_trail(),
            "clock_audit_trail_evaluated_at#golden-clean-{peer:?}"
        );
    }
    eprintln!("clock_audit_trail_evaluated_at#golden-clean ok");

    // Validation failed with the result absent (strict), peer variants.
    for peer in [None, Some("peer-1")] {
        let g = GoldenAudit {
            source: "badval.active",
            mode: "config",
            max_nodes: 100_000,
            resilient: false,
            failure_class: Some("validation"),
            peer,
            evaluated_at: Some(at),
            nodes: 4,
            diagnostics: &["T002@a"],
            result: None,
            outcome: "failed",
        };
        let mut args = vec!["eval", "badval.active", "--at", "1796688000"];
        if let Some(p) = peer {
            args.extend(["--peer", p]);
        }
        let (ok, _, err, text) = golden(&args);
        assert!(
            !ok && err.contains("T002"),
            "...#golden-validation-absent-{peer:?}: {err}"
        );
        assert_eq!(
            text,
            g.audit_trail(),
            "clock_audit_trail_evaluated_at#golden-validation-absent-{peer:?}"
        );
    }
    eprintln!("clock_audit_trail_evaluated_at#golden-validation-absent ok");

    // Validation failed with the result present (resilient), peer variants.
    for peer in [None, Some("peer-1")] {
        let g = GoldenAudit {
            source: "badval.active",
            mode: "config",
            max_nodes: 100_000,
            resilient: true,
            failure_class: None,
            peer,
            evaluated_at: Some(at),
            nodes: 4,
            diagnostics: &["T002@a"],
            result: Some(resilient_hash),
            outcome: "failed",
        };
        let mut args = vec!["eval", "badval.active", "--resilient", "--at", "1796688000"];
        if let Some(p) = peer {
            args.extend(["--peer", p]);
        }
        let (ok, _, err, text) = golden(&args);
        assert!(
            !ok && err.contains("T002"),
            "...#golden-validation-present-{peer:?}: {err}"
        );
        assert_eq!(
            text,
            g.audit_trail(),
            "clock_audit_trail_evaluated_at#golden-validation-present-{peer:?}"
        );
    }
    eprintln!("clock_audit_trail_evaluated_at#golden-validation-present ok");

    // Fatal evaluation budget (X001), peer variants.
    for peer in [None, Some("peer-1")] {
        let g = GoldenAudit {
            source: "doc.active",
            mode: "config",
            max_nodes: 1,
            resilient: false,
            failure_class: Some("budget"),
            peer,
            evaluated_at: Some(at),
            nodes: 2,
            diagnostics: &["X001"],
            result: None,
            outcome: "failed",
        };
        let mut args = vec![
            "eval",
            "doc.active",
            "--at",
            "1796688000",
            "--max-nodes",
            "1",
        ];
        if let Some(p) = peer {
            args.extend(["--peer", p]);
        }
        let (ok, _, err, text) = golden(&args);
        assert!(
            !ok && err.contains("X001"),
            "...#golden-fatal-budget-{peer:?}: {err}"
        );
        assert_eq!(
            text,
            g.audit_trail(),
            "clock_audit_trail_evaluated_at#golden-fatal-budget-{peer:?}"
        );
    }
    eprintln!("clock_audit_trail_evaluated_at#golden-fatal-budget ok");

    // Fatal evaluation other (E056 requires, no --at): no evaluated_at.
    let g = GoldenAudit {
        source: "clock.active",
        mode: "config",
        max_nodes: 100_000,
        resilient: false,
        failure_class: Some("other"),
        peer: None,
        evaluated_at: None,
        nodes: 2,
        diagnostics: &["E056"],
        result: None,
        outcome: "failed",
    };
    let (ok, _, err, text) = golden(&["eval", "clock.active"]);
    assert!(!ok && err.contains("E056"), "...#golden-fatal-other: {err}");
    assert_eq!(
        text,
        g.audit_trail(),
        "clock_audit_trail_evaluated_at#golden-fatal-other"
    );
    eprintln!("clock_audit_trail_evaluated_at#golden-fatal-other ok");

    // Fatal projection failure after a clean evaluation: the fatal
    // writer's record (failure_class other, result null, outcome clean).
    let g = GoldenAudit {
        source: "doc.active",
        mode: "config",
        max_nodes: 100_000,
        resilient: false,
        failure_class: Some("other"),
        peer: None,
        evaluated_at: Some(at),
        nodes: 2,
        diagnostics: &[],
        result: None,
        outcome: "clean",
    };
    let (ok, _, err, text) =
        golden(&["eval", "doc.active", "--at", "1796688000", "--path", "nope"]);
    assert!(
        !ok && err.contains("unknown path"),
        "...#golden-fatal-projection: {err}"
    );
    assert_eq!(
        text,
        g.audit_trail(),
        "clock_audit_trail_evaluated_at#golden-fatal-projection"
    );
    eprintln!("clock_audit_trail_evaluated_at#golden-fatal-projection ok");

    // Unsupported --format after success: the success record, no
    // failure_class, stdout empty.
    let (ok, stdout, err, text) = golden(&[
        "eval",
        "doc.active",
        "--at",
        "1796688000",
        "--format",
        "bogus",
    ]);
    assert!(
        !ok && stdout.is_empty() && err.contains("unsupported format"),
        "...#golden-unsupported-format: {err}"
    );
    assert_eq!(
        text,
        GoldenAudit::clean("doc.active", 2, clean_hash).audit_trail(),
        "clock_audit_trail_evaluated_at#golden-unsupported-format"
    );
    eprintln!("clock_audit_trail_evaluated_at#golden-unsupported-format ok");
}

#[test]
fn clock_negative_epoch_cli() {
    let f = fixture("clock_negative.active", "a = clock.now\n");
    for (slug, flag) in [("space", "--at"), ("equals", "--at=-62135596800")] {
        let mut cmd = active();
        cmd.args(["eval"]).arg(&f);
        if slug == "space" {
            cmd.args([flag, "-62135596800"]);
        } else {
            cmd.arg(flag);
        }
        let out = cmd.output().expect("run active");
        assert!(
            out.status.success(),
            "clock_negative_epoch_cli#{slug}: {}",
            clock_stderr(&out)
        );
        assert_eq!(
            clock_json(&out)["a"]["$active.instant"]["epoch_s"],
            serde_json::json!(-62135596800_i64),
            "clock_negative_epoch_cli#{slug}"
        );
        eprintln!("clock_negative_epoch_cli#{slug} ok");
    }
}

#[test]
fn clock_contextual_ident_preserved() {
    let f = fixture("clock_contextual.active", "clock = 1\na = { clock = 1 }\n");
    let out = active()
        .args(["check"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(out.status.success(), "{}", clock_stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "OK");
    eprintln!("clock_contextual_ident_preserved#keys ok");
    // Bare `clock` as a value stays an ordinary (unresolved) identifier.
    let f = fixture("clock_bare.active", "a = clock\n");
    let out = active()
        .args(["eval"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let err = clock_stderr(&out);
    assert!(
        err.contains("W001") && err.contains("unresolved identifier 'clock'"),
        "clock_contextual_ident_preserved#bare: {err}"
    );
    assert!(
        !err.contains("E056"),
        "clock_contextual_ident_preserved#bare must not E056: {err}"
    );
    eprintln!("clock_contextual_ident_preserved#bare ok");
    // `(clock).now` is ordinary member access, not a clock-ref.
    let f = fixture("clock_grouped.active", "a = (clock).now\n");
    let out = active()
        .args(["eval"])
        .arg(&f)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let err = clock_stderr(&out);
    assert!(
        err.contains("W001") && err.contains("clock.now"),
        "clock_contextual_ident_preserved#grouped: {err}"
    );
    assert!(
        !err.contains("E056"),
        "clock_contextual_ident_preserved#grouped must not E056: {err}"
    );
    eprintln!("clock_contextual_ident_preserved#grouped ok");
    // The full preserved-form enumeration: every form keeps its ordinary
    // identifier meaning (OK, never E056).
    for (slug, src) in [
        ("let-clock", "let clock = 2\na = clock\n"),
        ("let-clock-plus", "let clock = 2\na = clock + 1\n"),
        ("x-clock", "x = { clock = 1 }\na = x.clock\n"),
        ("x-clock-y", "x = { clock = { y = 2 } }\na = x.clock.y\n"),
        ("schema-clock", "schema = { clock = Int }\nclock = 1\n"),
    ] {
        let f = fixture(&format!("clock_preserved_{slug}.active"), src);
        let out = active()
            .args(["check"])
            .arg(&f)
            .output()
            .expect("run active");
        let err = clock_stderr(&out);
        assert!(
            out.status.success() && !err.contains("E056"),
            "clock_contextual_ident_preserved#{slug}: {err}"
        );
        eprintln!("clock_contextual_ident_preserved#{slug} ok");
    }
    // Spaced token forms are the same Node::Clock.
    for (slug, src) in [
        ("spaced-dot-space", "a = clock . now\n"),
        ("spaced-dot-attached", "a = clock. now\n"),
        ("spaced-dot-before", "a = clock .now\n"),
    ] {
        let f = fixture(&format!("clock_spaced_{slug}.active"), src);
        let out = active()
            .args(["eval"])
            .arg(&f)
            .args(["--at", "0"])
            .output()
            .expect("run active");
        assert!(
            out.status.success(),
            "clock_contextual_ident_preserved#{slug}: {}",
            clock_stderr(&out)
        );
        assert_eq!(clock_json(&out)["a"]["$active.instant"]["epoch_s"], 0);
        eprintln!("clock_contextual_ident_preserved#{slug} ok");
    }
    let f = fixture("clock_now_foo.active", "a = clock.now.foo\n");
    let out = active()
        .args(["check"])
        .arg(&f)
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("E056") && err.contains("unknown clock member 'foo'"),
        "clock_contextual_ident_preserved#now-foo: {err}"
    );
    eprintln!("clock_contextual_ident_preserved#now-foo ok");
    // C21 fmt round-trip: clock.now and Instant schema types format
    // losslessly in both styles and reparse byte-stable.
    let f = fixture(
        "clock_fmt.active",
        "schema = { t = Instant, u = Array<Instant> }\na = clock.now\nt = clock.now\nu = [clock.now]\n",
    );
    for style in ["brace", "indent"] {
        let first = active()
            .args(["fmt", "--style", style])
            .arg(&f)
            .output()
            .expect("run active");
        assert!(
            first.status.success(),
            "clock_contextual_ident_preserved#fmt-{style}: {}",
            clock_stderr(&first)
        );
        let text = String::from_utf8(first.stdout).expect("utf8");
        assert!(
            text.contains("a = clock.now") && text.contains("t = Instant"),
            "clock_contextual_ident_preserved#fmt-{style}: {text}"
        );
        let formatted = fixture(&format!("clock_fmt_{style}.active"), &text);
        let second = active()
            .args(["fmt", "--style", style])
            .arg(&formatted)
            .output()
            .expect("run active");
        assert_eq!(
            second.stdout,
            text.as_bytes(),
            "clock_contextual_ident_preserved#fmt-{style}-stable"
        );
        let check = active()
            .args(["check"])
            .arg(&formatted)
            .args(["--at", "0"])
            .output()
            .expect("run active");
        assert!(
            check.status.success(),
            "clock_contextual_ident_preserved#fmt-{style}-reparse: {}",
            clock_stderr(&check)
        );
        eprintln!("clock_contextual_ident_preserved#fmt-{style} ok");
    }
}

#[test]
fn clock_gate_precedence_matrix() {
    // B1 order: clap (2) → read (E017) → parse (E0xx) → clock gate → evaluate.
    let good = fixture("clock_prec_good.active", "a = clock.now\n");
    let parse_bad = fixture("clock_prec_parse.active", "a = \n");
    let missing = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock_prec_missing.active");
    let _ = std::fs::remove_file(&missing);

    // read preempts the clock gate.
    let out = active()
        .args(["eval"])
        .arg(&missing)
        .args(["--at", "garbage"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("E017"),
        "clock_gate_precedence_matrix#read-first: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#read-first ok");

    // parse preempts the clock gate.
    let out = active()
        .args(["eval"])
        .arg(&parse_bad)
        .args(["--at", "garbage"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !err.contains("E056"),
        "clock_gate_precedence_matrix#parse-first: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#parse-first ok");

    // clock gate preempts evaluation diagnostics.
    let out = active()
        .args(["eval"])
        .arg(&good)
        .args(["--at", "garbage2"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("E056"),
        "clock_gate_precedence_matrix#gate-before-eval: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#gate-before-eval ok");

    // malformed beats requires (both would fire; only invalid reports).
    let out = active()
        .args(["eval"])
        .arg(&good)
        .args(["--at", "nope"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("is not a valid instant") && !err.contains("requires a declared instant"),
        "clock_gate_precedence_matrix#invalid-beats-requires: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#invalid-beats-requires ok");

    // (5) pre-scan gates precede the requires scan: pure E047 is never
    // masked by scan X001 or E056 (Case A in evaluate).
    let env_doc = fixture(
        "clock_prec_env.active",
        "a = env.CLOCK_PREC_NOPE\nb = clock.now\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&env_doc)
        .args(["--pure", "--max-nodes", "1"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("E047") && !err.contains("X001") && !err.contains("E056"),
        "clock_gate_precedence_matrix#pure-case-a: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#pure-case-a ok");
    // Case B pre-lookup gates (no Clock, cacheable, pure-refused): E047,
    // never the scan X001.
    let env_plain = fixture(
        "clock_prec_env_plain.active",
        "a = env.CLOCK_PREC_NOPE\nb = 1\nc = 2\nd = 3\n",
    );
    let gate_dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-gate-cache");
    let _ = std::fs::remove_dir_all(&gate_dir);
    std::fs::create_dir_all(&gate_dir).expect("dir");
    let out = cached(&gate_dir)
        .args(["eval", "--cache"])
        .arg(gate_dir.join("cache"))
        .arg(&env_plain)
        .args(["--pure", "--max-nodes", "1"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("E047") && !err.contains("X001") && !err.contains("E056"),
        "clock_gate_precedence_matrix#pure-case-b: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#pure-case-b ok");
    // Missing capability: E049 before the scan, never X001.
    let out = active()
        .args(["--capability", "inspect", "eval"])
        .arg(&good)
        .args(["--at", "0", "--max-nodes", "1"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("E049") && !err.contains("X001") && !err.contains("E056"),
        "clock_gate_precedence_matrix#capability-e049: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#capability-e049 ok");
    // Scan X001 before the Clock: max_nodes too small to reach it.
    let scan_doc = fixture(
        "clock_prec_scan.active",
        "a = 1\nb = 2\nc = 3\nd = clock.now\n",
    );
    let out = active()
        .args(["eval"])
        .arg(&scan_doc)
        .args(["--max-nodes", "2"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("X001") && !err.contains("E056"),
        "clock_gate_precedence_matrix#scan-x001-before-clock: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#scan-x001-before-clock ok");
    // H1: envelope-trust load failure is pre-capture, beats malformed
    // --at, and writes no audit record.
    let h1_dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-h1");
    let _ = std::fs::remove_dir_all(&h1_dir);
    std::fs::create_dir_all(&h1_dir).expect("dir");
    let bad_trust = h1_dir.join("bad-trust.toml");
    std::fs::write(&bad_trust, "not valid toml [[[\n").expect("write bad trust");
    let audit = h1_dir.join("audit.active");
    let out = active()
        .args(["eval"])
        .arg(&good)
        .args(["--at", "garbage", "--envelope-trust"])
        .arg(&bad_trust)
        .args(["--audit-trail"])
        .arg(&audit)
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && !err.contains("E056") && !audit.exists(),
        "clock_gate_precedence_matrix#h1-trust-beats-malformed: {err} / audit={}",
        audit.exists()
    );
    eprintln!("clock_gate_precedence_matrix#h1-trust-beats-malformed ok");
    // Control: malformed --at with no envelope-trust flag keeps its
    // post-capture E056 record.
    let out = active()
        .args(["eval"])
        .arg(&good)
        .args(["--at", "garbage", "--audit-trail"])
        .arg(&audit)
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("E056") && audit.exists(),
        "clock_gate_precedence_matrix#h1-control-e056-record: {err}"
    );
    let text = std::fs::read_to_string(&audit).expect("audit");
    assert!(
        text.contains("failure_class = \"other\"") && text.contains("diagnostics = [\"E056\"]"),
        "clock_gate_precedence_matrix#h1-control-e056-record: {text}"
    );
    eprintln!("clock_gate_precedence_matrix#h1-control-e056-record ok");
    // Side-effect order: unsupported --format with --audit-trail and an
    // envelope-build-failing document writes exactly one success record,
    // bails on the format, and never builds the envelope.
    let fmt_dir = h1_dir.join("format");
    std::fs::create_dir_all(&fmt_dir).expect("dir");
    let cfg_doc = fmt_dir.join("cfg.active");
    std::fs::write(&cfg_doc, "a = 1\n").expect("write cfg");
    let fmt_audit = fmt_dir.join("audit.active");
    let envelope_path = fmt_dir.join("envelope.json");
    let out = active()
        .args(["eval"])
        .arg(&cfg_doc)
        .args(["--format", "bogus", "--audit-trail"])
        .arg(&fmt_audit)
        .args(["--envelope"])
        .arg(&envelope_path)
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && err.contains("unsupported format")
            && fmt_audit.exists()
            && !envelope_path.exists(),
        "clock_gate_precedence_matrix#unsupported-format-audit-then-bail: {err} / stdout={} / audit={} / env={}",
        String::from_utf8_lossy(&out.stdout),
        fmt_audit.exists(),
        envelope_path.exists()
    );
    let text = std::fs::read_to_string(&fmt_audit).expect("audit");
    assert!(
        text.contains("outcome = \"clean\"") && !text.contains("failure_class"),
        "clock_gate_precedence_matrix#unsupported-format-success-record: {text}"
    );
    eprintln!("clock_gate_precedence_matrix#unsupported-format-audit-then-bail ok");
    // The unsupported-format bail leaves --store and a pre-existing
    // --envelope sentinel untouched; eval declares no --out target.
    let store_lib = fmt_dir.join("lib.active");
    std::fs::write(&store_lib, "v = 1\n").expect("write store lib");
    let store_doc = fmt_dir.join("store_doc.active");
    std::fs::write(&store_doc, "include \"lib.active\"\na = 1\n").expect("write store doc");
    let absent_store = fmt_dir.join("store_absent");
    let audit_store1 = fmt_dir.join("audit_store1.active");
    let out = active()
        .args(["eval"])
        .arg(&store_doc)
        .args(["--format", "bogus", "--audit-trail"])
        .arg(&audit_store1)
        .args(["--store"])
        .arg(&absent_store)
        .output()
        .expect("run active");
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && audit_store1.exists()
            && !absent_store.exists(),
        "clock_gate_precedence_matrix#unsupported-format-store-untouched: {} / audit={} / store={}",
        clock_stderr(&out),
        audit_store1.exists(),
        absent_store.exists()
    );
    let sentinel_store = fmt_dir.join("store_sentinel");
    std::fs::create_dir_all(&sentinel_store).expect("store dir");
    let store_sentinel_file = sentinel_store.join("sentinel.txt");
    std::fs::write(&store_sentinel_file, "SENTINEL-STORE").expect("write sentinel");
    let audit_store2 = fmt_dir.join("audit_store2.active");
    let out = active()
        .args(["eval"])
        .arg(&store_doc)
        .args(["--format", "bogus", "--audit-trail"])
        .arg(&audit_store2)
        .args(["--store"])
        .arg(&sentinel_store)
        .output()
        .expect("run active");
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && audit_store2.exists()
            && std::fs::read(&store_sentinel_file).expect("sentinel") == b"SENTINEL-STORE"
            && std::fs::read_dir(&sentinel_store).expect("dir").count() == 1,
        "clock_gate_precedence_matrix#unsupported-format-store-untouched: {}",
        clock_stderr(&out)
    );
    eprintln!("clock_gate_precedence_matrix#unsupported-format-store-untouched ok");
    let envelope_sentinel = fmt_dir.join("envelope_sentinel.json");
    std::fs::write(&envelope_sentinel, "SENTINEL-ENV").expect("write env sentinel");
    let audit_env = fmt_dir.join("audit_env_sentinel.active");
    let out = active()
        .args(["eval"])
        .arg(&cfg_doc)
        .args(["--format", "bogus", "--audit-trail"])
        .arg(&audit_env)
        .args(["--envelope"])
        .arg(&envelope_sentinel)
        .output()
        .expect("run active");
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && audit_env.exists()
            && std::fs::read(&envelope_sentinel).expect("env sentinel") == b"SENTINEL-ENV",
        "clock_gate_precedence_matrix#unsupported-format-envelope-untouched: {}",
        clock_stderr(&out)
    );
    eprintln!("clock_gate_precedence_matrix#unsupported-format-envelope-untouched ok");
    let out = active()
        .args(["eval"])
        .arg(&cfg_doc)
        .args(["--out", "x.json"])
        .output()
        .expect("run active");
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("unexpected argument '--out'"),
        "clock_gate_precedence_matrix#unsupported-format-out-na: {}",
        clock_stderr(&out)
    );
    eprintln!("clock_gate_precedence_matrix#unsupported-format-out-na ok");
    // Supported format + the same envelope-build failure: zero audit
    // records, envelope error exit 1, no stdout, no envelope file.
    let fmt_audit2 = fmt_dir.join("audit2.active");
    let out = active()
        .args(["eval"])
        .arg(&cfg_doc)
        .args(["--audit-trail"])
        .arg(&fmt_audit2)
        .args(["--envelope"])
        .arg(&envelope_path)
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && !fmt_audit2.exists()
            && !envelope_path.exists()
            && err.contains("Data-mode"),
        "clock_gate_precedence_matrix#envelope-build-failure-zero-records: {err} / audit={}",
        fmt_audit2.exists()
    );
    eprintln!("clock_gate_precedence_matrix#envelope-build-failure-zero-records ok");

    // No `?:` fallback: `clock.now ?: 1` is a trailing-token W015 (the
    // `1` is ignored), never a default; with --at the value is the
    // declared instant.
    let elvis = fixture("clock_elvis.active", "a = clock.now ?: 1\n");
    let out = active()
        .args(["eval"])
        .arg(&elvis)
        .args(["--at", "1000"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("W015") && !err.contains("E056"),
        "clock_gate_precedence_matrix#no-elvis-fallback: {err}"
    );
    assert_eq!(
        clock_json(&out)["a"]["$active.instant"]["epoch_s"],
        serde_json::json!(1000),
        "clock_gate_precedence_matrix#no-elvis-fallback"
    );
    eprintln!("clock_gate_precedence_matrix#no-elvis-fallback ok");

    // No-clock-channel subcommands: lineage, query, simulate (--today is
    // not a clock alias), and state record refuse clock.now E056 at
    // evaluation; state show reports document-unverifiable.
    let clock_doc = fixture("clock_no_channel.active", "a = clock.now\n");
    let clock_doc_text = clock_doc.to_string_lossy().into_owned();
    for (slug, args) in [
        (
            "lineage-clock-e056",
            vec![
                "lineage".to_string(),
                "a".to_string(),
                clock_doc_text.clone(),
            ],
        ),
        (
            "query-clock-e056",
            vec!["query".to_string(), "a".to_string(), clock_doc_text.clone()],
        ),
    ] {
        let out = active().args(&args).output().expect("run active");
        let err = clock_stderr(&out);
        assert!(
            !out.status.success()
                && err.contains("E056")
                && err.contains("requires a declared instant"),
            "clock_gate_precedence_matrix#{slug}: {err}"
        );
        eprintln!("clock_gate_precedence_matrix#{slug} ok");
    }
    let sim_dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-sim");
    let _ = std::fs::remove_dir_all(&sim_dir);
    std::fs::create_dir_all(&sim_dir).expect("dir");
    std::fs::write(sim_dir.join("simulation.active"), "environment = {}\n").expect("write");
    std::fs::write(sim_dir.join("document.active"), "a = clock.now\n").expect("write");
    let out = active()
        .current_dir(&sim_dir)
        .args([
            "simulate",
            "simulation.active",
            "document.active",
            "--today",
            "2027-02-15",
        ])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success()
            && err.contains("E056")
            && err.contains("requires a declared instant"),
        "clock_gate_precedence_matrix#simulate-clock-e056: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#simulate-clock-e056 ok");

    let state_dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-state");
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).expect("dir");
    std::fs::write(state_dir.join("app.active"), "a = clock.now\n").expect("write");
    let receipt_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("state-pre-clock")
        .join("receipt.active");
    std::fs::copy(&receipt_src, state_dir.join("receipt.active")).expect("copy receipt");
    let keygen = active()
        .current_dir(&state_dir)
        .args(["keygen", "--out", "fixture"])
        .output()
        .expect("run keygen");
    assert!(keygen.status.success(), "keygen");
    let out = active()
        .current_dir(&state_dir)
        .args([
            "state",
            "record",
            "app.active",
            "--receipt",
            "receipt.active",
            "--key",
            "fixture.secret",
            "--kid",
            "k1",
        ])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success()
            && err.contains("E056")
            && err.contains("requires a declared instant"),
        "clock_gate_precedence_matrix#state-record-clock-e056: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#state-record-clock-e056 ok");

    let show_dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-state-show");
    let _ = std::fs::remove_dir_all(&show_dir);
    std::fs::create_dir_all(&show_dir).expect("dir");
    let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("state-pre-clock");
    for name in ["app.active.state", "app.active.state.sig", "trust.toml"] {
        std::fs::copy(fixture_dir.join(name), show_dir.join(name)).expect("copy");
    }
    std::fs::write(show_dir.join("app.active"), "a = clock.now\n").expect("write");
    let out = active()
        .current_dir(&show_dir)
        .args(["state", "show", "app.active", "--trust-keys", "trust.toml"])
        .output()
        .expect("run active");
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).expect("state show JSON");
    assert!(
        !out.status.success()
            && body["state"] == serde_json::json!("unverifiable")
            && body["reason"] == serde_json::json!("document-unverifiable"),
        "clock_gate_precedence_matrix#state-show-clock-unverifiable: {body}"
    );
    eprintln!("clock_gate_precedence_matrix#state-show-clock-unverifiable ok");

    // Overlay: merge with clock.now in an operation value is E058 shape;
    // apply on a base document reading clock.now is E056-requires.
    let ov_clock = fixture(
        "clock_overlay_clock.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"a\"]\noperations = [{ kind = \"lww_set\", path = \"x\", value = clock.now, agent = \"a\", counter = 1 }]\n",
    );
    let out = active()
        .args(["overlay", "merge"])
        .arg(&ov_clock)
        .arg(&ov_clock)
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("E058") && err.contains("non-closed"),
        "clock_gate_precedence_matrix#overlay-merge-clock-e058: {err}"
    );
    eprintln!("clock_gate_precedence_matrix#overlay-merge-clock-e058 ok");
    let overlay_doc = "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"a\"]\noperations = [{ kind = \"lww_set\", path = \"x\", value = 1, agent = \"a\", counter = 1 }]\n";
    let parsed_overlay = active_core::overlay::parse_and_validate_overlay(
        overlay_doc,
        "overlay.active",
        active_core::ParseOptions::default(),
    )
    .expect("valid overlay");
    let base_module = active_core::parse("a = clock.now\n", "base.active").expect("parse base");
    let outcome = active_core::overlay::apply_overlay(
        &base_module,
        &parsed_overlay.module,
        &parsed_overlay.overlay,
        active_core::CapabilitySet::all(),
    );
    let error = outcome.error.expect("base clock.now must fail apply");
    assert_eq!(
        error.code(),
        "E056",
        "clock_gate_precedence_matrix#overlay-apply-base-clock-e056"
    );
    eprintln!("clock_gate_precedence_matrix#overlay-apply-base-clock-e056 ok");

    // X009 diagnostics row (exactly once, after X008) and the exact
    // explain_code("X009") guidance (L-P63 machine-view Instant ruling).
    let diag_doc = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("docs")
            .join("diagnostics.md"),
    )
    .expect("diagnostics doc");
    assert_eq!(
        diag_doc.matches("| X009 |").count(),
        1,
        "clock_gate_precedence_matrix#x009-explain-exact: X009 row exactly once"
    );
    assert!(
        diag_doc.find("| X008 |").expect("X008 row") < diag_doc.find("| X009 |").expect("X009 row"),
        "clock_gate_precedence_matrix#x009-explain-exact: X009 row after X008"
    );
    let x009_explain = "Machine view cannot represent Instant: Active Infinity has no Instant value, so no machine bytes were emitted. Use the agent view, which carries the $active.instant wrapper, or remove the Instant from the value; raising max_view_bytes does not help.";
    assert_eq!(
        active_core::convert::explain_code("X009"),
        x009_explain,
        "clock_gate_precedence_matrix#x009-explain-exact"
    );
    assert_ne!(
        active_core::convert::explain_code("X009"),
        active_core::convert::explain_code("ZZZ"),
        "clock_gate_precedence_matrix#x009-explain-exact: never the unknown-code fallback"
    );
    eprintln!("clock_gate_precedence_matrix#x009-explain-exact ok");

    // active explain --from cannot carry X009: it explains source
    // diagnostics only, so a clock.now document surfaces E056 guidance
    // and never the machine-view refusal.
    let x009_doc = fixture("clock_x009_explain.active", "a = clock.now\n");
    let out = active()
        .args(["explain", "--from"])
        .arg(&x009_doc)
        .output()
        .expect("run active");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        !text.contains("X009") && text.contains("E056"),
        "clock_gate_precedence_matrix#x009-cannot-carry: {text}"
    );
    eprintln!("clock_gate_precedence_matrix#x009-cannot-carry ok");
}

#[test]
fn clock_cache_bypass_no_at() {
    // NC-G5-2 through the cache: different --at values never share an
    // entry; a clockless run never reads a clocked entry.
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-cache");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "a = clock.now\n").expect("write");
    let cache = dir.join("cache");

    let first = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .args(["--at", "1000"])
        .output()
        .expect("run active");
    assert!(first.status.success(), "{}", clock_stderr(&first));
    let first_json = String::from_utf8_lossy(&first.stdout).to_string();
    assert!(
        first_json.contains("\"epoch_s\": 1000"),
        "clock_cache_bypass_no_at#same-at-served: {first_json}"
    );

    // Same --at: served (identical bytes).
    let repeat = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .args(["--at", "1000"])
        .output()
        .expect("run active");
    assert!(repeat.status.success(), "{}", clock_stderr(&repeat));
    assert_eq!(
        String::from_utf8_lossy(&repeat.stdout).trim(),
        first_json.trim(),
        "clock_cache_bypass_no_at#same-at-served"
    );
    eprintln!("clock_cache_bypass_no_at#same-at-served ok");

    // Different --at: a fresh evaluation with the new instant.
    let other = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .args(["--at", "2000"])
        .output()
        .expect("run active");
    assert!(other.status.success(), "{}", clock_stderr(&other));
    let other_text = String::from_utf8_lossy(&other.stdout).to_string();
    assert!(
        other_text.contains("\"epoch_s\": 2000"),
        "clock_cache_bypass_no_at#different-at-fresh: {other_text}"
    );
    eprintln!("clock_cache_bypass_no_at#different-at-fresh ok");

    // No --at: never the clocked entry; the run refuses E056.
    let clockless = cached(&dir)
        .args(["eval", "--cache"])
        .arg(&cache)
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(!clockless.status.success());
    let err = clock_stderr(&clockless);
    assert!(
        err.contains("E056"),
        "clock_cache_bypass_no_at#clockless: {err}"
    );
    eprintln!("clock_cache_bypass_no_at#clockless-refused ok");

    // Presence predicate over the composed arena (Case A/C): a Clock only
    // in an include, @patch payload, inactive profile, schema default, or
    // dead binding still counts.
    let pres_dir = dir.join("presence");
    std::fs::create_dir_all(&pres_dir).expect("presence dir");
    std::fs::write(pres_dir.join("lib.active"), "x = clock.now\n").expect("write lib");
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "include",
            "include \"lib.active\"\na = 1\n".to_string(),
            false,
        ),
        (
            "dead-binding",
            "let unused = clock.now\na = 1\n".to_string(),
            false,
        ),
        (
            "inactive-profile",
            "active_profile = \"prod\"\nprofile \"prod\" { x = 1 }\nprofile \"dev\" { x = clock.now }\na = 1\n".to_string(),
            false,
        ),
        (
            "schema-default",
            "schema = { t = Int(default = 1), u = Instant(default = clock.now) }\nt = 1\n".to_string(),
            true,
        ),
        (
            "patch-payload",
            "a = 1\n@patch(\"a\", clock.now)\n".to_string(),
            false,
        ),
        // L-P63 cache presence over an expanded comprehension body: the
        // authored element node is already in the arena, so a Clock that
        // only appears in the element is Case A without an instant and
        // Case C (clock=<epoch>) with one, never a null-clock key.
        (
            "comprehension",
            "a = [clock.now for x in [1, 2]]\n".to_string(),
            false,
        ),
    ];
    for (slug, src, resilient) in cases {
        let doc_path = pres_dir.join(format!("{slug}.active"));
        std::fs::write(&doc_path, &src).expect("write doc");
        let cache = pres_dir.join(format!("cache-{slug}"));
        let run = |at: Option<&str>, cache: &std::path::Path| -> std::process::Output {
            let mut cmd = cached(&pres_dir);
            cmd.args(["eval", "--cache"]).arg(cache).arg(&doc_path);
            if resilient {
                cmd.arg("--resilient");
            }
            if let Some(at) = at {
                cmd.args(["--at", at]);
            }
            cmd.output().expect("run active")
        };
        // No instant: Case A bypass, refuses E056-requires, no entry written.
        let out = run(None, &cache);
        assert!(
            !out.status.success() && clock_stderr(&out).contains("E056"),
            "clock_cache_bypass_no_at#{slug}-no-at: {}",
            clock_stderr(&out)
        );
        let entries: Vec<_> = std::fs::read_dir(&cache)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            entries.is_empty(),
            "clock_cache_bypass_no_at#{slug}-no-store: {entries:?}"
        );
        eprintln!("clock_cache_bypass_no_at#{slug}-case-a-bypass ok");
        // Instant 1000 stores under clock=1000.
        let out = run(Some("1000"), &cache);
        assert!(
            out.status.success(),
            "clock_cache_bypass_no_at#{slug}-at-1000: {}",
            clock_stderr(&out)
        );
        let entries: Vec<_> = std::fs::read_dir(&cache)
            .expect("cache")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "clock_cache_bypass_no_at#{slug}-one-entry"
        );
        let path = entries[0].path();
        let mut entry: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        entry["json"] = serde_json::json!("{\"served\": \"cache\"}");
        std::fs::write(&path, serde_json::to_string(&entry).expect("json")).expect("sentinel");
        let hit = run(Some("1000"), &cache);
        assert!(
            hit.status.success()
                && String::from_utf8_lossy(&hit.stdout).trim() == "{\"served\": \"cache\"}",
            "clock_cache_bypass_no_at#{slug}-same-instant-hit: {}",
            String::from_utf8_lossy(&hit.stdout)
        );
        let miss = run(Some("2000"), &cache);
        assert!(
            miss.status.success()
                && String::from_utf8_lossy(&miss.stdout).trim() != "{\"served\": \"cache\"}",
            "clock_cache_bypass_no_at#{slug}-different-instant-miss: {}",
            clock_stderr(&miss)
        );
        eprintln!("clock_cache_bypass_no_at#{slug}-clocked-key ok");
    }
    // Case D: an instant with no Clock in scope keys clock=null, so a hit
    // under a different declared instant serves (the value cannot depend
    // on it).
    let plain = pres_dir.join("plain.active");
    std::fs::write(&plain, "a = 1\n").expect("write plain");
    let cache_d = pres_dir.join("cache-case-d");
    let run_d = |at: &str| -> std::process::Output {
        let mut cmd = cached(&pres_dir);
        cmd.args(["eval", "--cache"])
            .arg(&cache_d)
            .arg(&plain)
            .args(["--at", at]);
        cmd.output().expect("run active")
    };
    let out = run_d("1000");
    assert!(
        out.status.success(),
        "clock_cache_bypass_no_at#case-d-first: {}",
        clock_stderr(&out)
    );
    let entries: Vec<_> = std::fs::read_dir(&cache_d)
        .expect("cache")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "clock_cache_bypass_no_at#case-d-one-entry"
    );
    let path = entries[0].path();
    let mut entry: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
    entry["json"] = serde_json::json!("{\"served\": \"cache\"}");
    std::fs::write(&path, serde_json::to_string(&entry).expect("json")).expect("sentinel");
    let hit = run_d("2000");
    assert!(
        hit.status.success()
            && String::from_utf8_lossy(&hit.stdout).trim() == "{\"served\": \"cache\"}",
        "clock_cache_bypass_no_at#case-d-null-key-hit: {}",
        String::from_utf8_lossy(&hit.stdout)
    );
    eprintln!("clock_cache_bypass_no_at#case-d-null-key ok");

    // NC-G5-3: the no-instant requires scan is charged X001 (with the
    // scan's span); an instant-present run is not scan-charged (its X001,
    // when the arena exceeds max_nodes, comes from the static preflight
    // with no span).
    let big = fixture("clock_scan_big.active", "a = 1\nb = 2\nc = 3\nd = 4\n");
    let out = active()
        .args(["eval"])
        .arg(&big)
        .args(["--max-nodes", "3"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("X001") && err.contains(":4:5: [Error] X001"),
        "clock_cache_bypass_no_at#nc-g5-3-clockless-x001-scan-span: {err}"
    );
    eprintln!("clock_cache_bypass_no_at#nc-g5-3-clockless-x001-scan-span ok");
    let out = active()
        .args(["eval"])
        .arg(&big)
        .args(["--at", "0", "--max-nodes", "3"])
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        err.contains("[Error] X001") && !err.contains(":4:5: [Error] X001"),
        "clock_cache_bypass_no_at#nc-g5-3-instant-no-scan-charge: {err}"
    );
    eprintln!("clock_cache_bypass_no_at#nc-g5-3-instant-no-scan-charge ok");
}

#[test]
fn clock_sandbox_closure_at_agree_disagree_absent() {
    // The v2 manifest clock_s is authoritative: agreement proceeds,
    // disagreement is E048, absence refuses a clock.now read with E056.
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-closure");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let doc = dir.join("doc.active");
    std::fs::write(&doc, "a = clock.now\n").expect("write");

    let manifest_with = |dir: &std::path::Path, clock_s: Option<i64>| {
        let mut text = String::from("{\"version\":2,\"source_name\":\"doc.active\"");
        if let Some(epoch) = clock_s {
            text.push_str(&format!(",\"clock_s\":{epoch}"));
        }
        text.push('}');
        let path = dir.join("manifest.json");
        std::fs::write(&path, text).expect("write manifest");
        path
    };

    // Agree: manifest clock_s + matching --at proceeds (the flag is not
    // dropped under closure when it agrees; the sandboxed runner reads
    // the closure clock).
    let manifest = manifest_with(&dir, Some(1000));
    let out = active()
        .args(["--sandbox-closure"])
        .arg(&manifest)
        .args(["eval"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        out.status.success(),
        "clock_sandbox_closure_at_agree_disagree_absent#agree: {}",
        clock_stderr(&out)
    );
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(text.contains("\"epoch_s\": 1000"), "#agree: {text}");
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#agree ok");

    // Absent: no clock_s anywhere; the read refuses E056.
    let manifest = manifest_with(&dir, None);
    let out = active()
        .args(["--sandbox-closure"])
        .arg(&manifest)
        .args(["eval"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        !out.status.success(),
        "clock_sandbox_closure_at_agree_disagree_absent#absent"
    );
    let err = clock_stderr(&out);
    assert!(
        err.contains("E056") || err.contains("E048"),
        "clock_sandbox_closure_at_agree_disagree_absent#absent: {err}"
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#absent ok");

    // A v1 manifest carrying clock_s is rejected as an unknown field.
    let v1 = dir.join("manifest-v1.json");
    std::fs::write(
        &v1,
        "{\"version\":1,\"source_name\":\"doc.active\",\"clock_s\":1000}",
    )
    .expect("write v1");
    let out = active()
        .args(["--sandbox-closure"])
        .arg(&v1)
        .args(["eval"])
        .arg(&doc)
        .output()
        .expect("run active");
    assert!(
        !out.status.success(),
        "clock_sandbox_closure_at_agree_disagree_absent#v1-clock_s"
    );
    let err = clock_stderr(&out);
    assert!(
        err.contains("E048") || err.contains("clock_s"),
        "clock_sandbox_closure_at_agree_disagree_absent#v1-clock_s: {err}"
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#v1-clock_s ok");

    // (2a) --at/clock_s comparison with the manifest authoritative.
    let run_closure = |manifest: &std::path::Path, at: Option<&str>| -> std::process::Output {
        let mut cmd = active();
        cmd.args(["--sandbox-closure"])
            .arg(manifest)
            .args(["eval"])
            .arg(&doc);
        if let Some(at) = at {
            cmd.args(["--at", at]);
        }
        cmd.output().expect("run active")
    };
    // Agree: matching --at proceeds with instant = clock_s.
    let manifest = manifest_with(&dir, Some(1000));
    let out = run_closure(&manifest, Some("1000"));
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("\"epoch_s\": 1000"),
        "clock_sandbox_closure_at_agree_disagree_absent#agree-at: {}",
        clock_stderr(&out)
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#agree-at ok");
    // Disagreeing --at is E048 at (2a).
    let out = run_closure(&manifest, Some("2000"));
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("E048") && err.contains("disagrees"),
        "clock_sandbox_closure_at_agree_disagree_absent#disagree: {err}"
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#disagree ok");
    // Well-formed --at with no clock_s is E048 at (2a).
    let manifest_no_clock = manifest_with(&dir, None);
    let out = run_closure(&manifest_no_clock, Some("1000"));
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("E048") && err.contains("no clock_s"),
        "clock_sandbox_closure_at_agree_disagree_absent#no-clock-s: {err}"
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#no-clock-s ok");
    // Malformed --at is not compared: valid closure falls through to (4)
    // E056 invalid; an invalid closure still beats it with E048 at (2a).
    let out = run_closure(&manifest_no_clock, Some("garbage"));
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("E056") && err.contains("is not a valid instant"),
        "clock_sandbox_closure_at_agree_disagree_absent#malformed-falls-through: {err}"
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#malformed-falls-through ok");
    let invalid_manifest = dir.join("manifest-invalid.json");
    std::fs::write(&invalid_manifest, "{\"version\":9}").expect("write invalid");
    let out = run_closure(&invalid_manifest, Some("garbage"));
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("E048") && !err.contains("E056"),
        "clock_sandbox_closure_at_agree_disagree_absent#invalid-closure-beats-malformed: {err}"
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#invalid-closure-beats-malformed ok");
    // Manifest validation wins over the document read: invalid manifest +
    // missing document = manifest E048, document never opened.
    let missing_doc = dir.join("does-not-exist.active");
    let out = active()
        .args(["--sandbox-closure"])
        .arg(&invalid_manifest)
        .args(["eval"])
        .arg(&missing_doc)
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success() && err.contains("E048") && !err.contains("cannot read"),
        "clock_sandbox_closure_at_agree_disagree_absent#manifest-beats-read: {err}"
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#manifest-beats-read ok");
    // Valid manifest + missing document (no document_b64) = E048
    // document-read failure, beating malformed --at.
    let out = run_closure(&manifest_no_clock, Some("garbage"));
    let out_missing = {
        let mut cmd = active();
        cmd.args(["--sandbox-closure"])
            .arg(&manifest_no_clock)
            .args(["eval"])
            .arg(&missing_doc)
            .args(["--at", "garbage"]);
        cmd.output().expect("run active")
    };
    let _ = out;
    let err = clock_stderr(&out_missing);
    assert!(
        !out_missing.status.success() && err.contains("E048") && !err.contains("E056"),
        "clock_sandbox_closure_at_agree_disagree_absent#valid-manifest-missing-doc: {err}"
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#valid-manifest-missing-doc ok");
    // A self-contained manifest (document_b64) + missing positional
    // document proceeds on the manifest bytes.
    let b64 = {
        // "a = clock.now\n" base64 (standard, padded).
        "YSA9IGNsb2NrLm5vdwo="
    };
    let self_contained = dir.join("manifest-b64.json");
    std::fs::write(
        &self_contained,
        format!("{{\"version\":2,\"document_b64\":\"{b64}\",\"clock_s\":1000}}"),
    )
    .expect("write self-contained");
    let out = active()
        .args(["--sandbox-closure"])
        .arg(&self_contained)
        .args(["eval"])
        .arg(&missing_doc)
        .args(["--at", "1000"])
        .output()
        .expect("run active");
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("\"epoch_s\": 1000"),
        "clock_sandbox_closure_at_agree_disagree_absent#document-b64-proceeds: {}",
        clock_stderr(&out)
    );
    eprintln!("clock_sandbox_closure_at_agree_disagree_absent#document-b64-proceeds ok");
}

#[test]
fn clock_audit_malformed_with_parse_failure() {
    // A parse failure preempts the clock gate: the audit records the
    // parse failure (failure_class "parse") with NO evaluated_at even
    // when --at was well-formed, and with a malformed --at the record
    // still carries no evaluated_at.
    let f = fixture("clock_audit_parse.active", "a = \n");
    let dir = std::env::temp_dir()
        .join("active-cli-tests")
        .join("clock-audit-parse");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let audit = dir.join("audit.active");

    let out = active()
        .args(["eval"])
        .arg(&f)
        .args(["--at", "1796688000", "--audit-trail"])
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(
        text.contains("failure_class = \"parse\""),
        "clock_audit_malformed_with_parse_failure#parse-class: {text}"
    );
    // A well-formed `--at` is recorded even on a parse failure (every
    // attempt), and the parse error still preempts the clock gate.
    assert!(
        text.contains("evaluated_at = \"2026-12-08T00:00:00Z\""),
        "clock_audit_malformed_with_parse_failure#parse-evaluated_at: {text}"
    );
    eprintln!("clock_audit_malformed_with_parse_failure#parse-failure ok");

    // Malformed --at on a parseable document: failure_class "other",
    // no evaluated_at, E056 in the record.
    let good = fixture("clock_audit_good.active", "a = clock.now\n");
    let out = active()
        .args(["eval"])
        .arg(&good)
        .args(["--at", "garbage", "--audit-trail"])
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(
        text.contains("failure_class = \"other\""),
        "clock_audit_malformed_with_parse_failure#other-class: {text}"
    );
    assert!(
        !text.contains("evaluated_at"),
        "clock_audit_malformed_with_parse_failure#malformed-no-evaluated_at: {text}"
    );
    assert!(
        text.contains("E056"),
        "clock_audit_malformed_with_parse_failure#malformed-codes: {text}"
    );
    eprintln!("clock_audit_malformed_with_parse_failure#malformed ok");

    // The malformed --at record reuses the failed-parse writer shape:
    // mode unknown, nodes 0, result null, diagnostics [E056], no
    // evaluated_at, and the failure_class line sits after result.
    let text = std::fs::read_to_string(&audit).expect("audit");
    for needle in [
        "mode = \"unknown\"",
        "nodes = 0",
        "result = null",
        "diagnostics = [\"E056\"]",
        "failure_class = \"other\"",
    ] {
        assert!(
            text.contains(needle),
            "clock_audit_malformed_with_parse_failure#malformed-shape-{needle}: {text}"
        );
    }
    assert!(
        text.find("result = null").unwrap() < text.find("failure_class").unwrap(),
        "clock_audit_malformed_with_parse_failure#class-after-result: {text}"
    );
    eprintln!("clock_audit_malformed_with_parse_failure#malformed-shape ok");

    // Read failure E017 after capture writes one record with the parse
    // writer's shape (mode unknown, nodes 0, diagnostics [E017],
    // failure_class parse), with evaluated_at iff --at was well-formed.
    let missing_doc = dir.join("clock-audit-missing.active");
    let out = active()
        .args(["eval"])
        .arg(&missing_doc)
        .args(["--at", "1796688000", "--audit-trail"])
        .arg(&audit)
        .output()
        .expect("run active");
    assert!(!out.status.success());
    let text = std::fs::read_to_string(&audit).expect("audit written");
    assert!(
        text.contains("diagnostics = [\"E017\"]")
            && text.contains("failure_class = \"parse\"")
            && text.contains("mode = \"unknown\"")
            && text.contains("nodes = 0")
            && text.contains("evaluated_at = \"2026-12-08T00:00:00Z\""),
        "clock_audit_malformed_with_parse_failure#read-failure-record: {text}"
    );
    eprintln!("clock_audit_malformed_with_parse_failure#read-failure-record ok");

    // Envelope-trust load failure before capture writes NO audit record.
    let bad_trust = dir.join("bad-trust.toml");
    std::fs::write(&bad_trust, "not valid toml [[[\n").expect("write bad trust");
    let no_audit = dir.join("no-audit.active");
    let _ = std::fs::remove_file(&no_audit);
    let out = active()
        .args(["eval"])
        .arg(&good)
        .args(["--envelope-trust"])
        .arg(&bad_trust)
        .args(["--audit-trail"])
        .arg(&no_audit)
        .output()
        .expect("run active");
    assert!(
        !out.status.success() && !no_audit.exists(),
        "clock_audit_malformed_with_parse_failure#envelope-trust-no-record: {}",
        clock_stderr(&out)
    );
    eprintln!("clock_audit_malformed_with_parse_failure#envelope-trust-no-record ok");

    // Unsupported --format after a successful evaluation writes the
    // success record before the format bail (no stdout).
    let fmt_doc = fixture("clock_audit_format.active", "a = clock.now\n");
    let fmt_audit = dir.join("format-audit.active");
    let out = active()
        .args(["eval"])
        .arg(&fmt_doc)
        .args(["--at", "1796688000", "--format", "bogus", "--audit-trail"])
        .arg(&fmt_audit)
        .output()
        .expect("run active");
    let err = clock_stderr(&out);
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && err.contains("unsupported format")
            && fmt_audit.exists(),
        "clock_audit_malformed_with_parse_failure#unsupported-format-record: {err}"
    );
    let text = std::fs::read_to_string(&fmt_audit).expect("audit");
    assert!(
        text.contains("outcome = \"clean\"")
            && text.contains("evaluated_at = \"2026-12-08T00:00:00Z\"")
            && !text.contains("failure_class"),
        "clock_audit_malformed_with_parse_failure#unsupported-format-record-shape: {text}"
    );
    eprintln!("clock_audit_malformed_with_parse_failure#unsupported-format-record ok");

    // RULING C18: byte-exact golden fixtures for
    // write_failed_parse_audit, fixed relative source paths, peer absent
    // and present variants.
    let gdir = golden_audit_dir("clock-audit-golden-parse");
    let golden = |args: &[&str]| -> (bool, String, String) {
        let audit = gdir.join("audit.active");
        let _ = std::fs::remove_file(&audit);
        let out = active()
            .current_dir(&gdir)
            .args(args)
            .args(["--audit-trail", "audit.active"])
            .output()
            .expect("run active");
        let text = std::fs::read_to_string(&audit).expect("audit written");
        (out.status.success(), clock_stderr(&out), text)
    };
    let at = "2026-12-08T00:00:00Z";

    // Read failure E017 after capture, peer variants.
    for peer in [None, Some("peer-1")] {
        let g = GoldenAudit {
            source: "missing.active",
            mode: "unknown",
            max_nodes: 100_000,
            resilient: false,
            failure_class: Some("parse"),
            peer,
            evaluated_at: Some(at),
            nodes: 0,
            diagnostics: &["E017"],
            result: None,
            outcome: "failed",
        };
        let mut args = vec!["eval", "missing.active", "--at", "1796688000"];
        if let Some(p) = peer {
            args.extend(["--peer", p]);
        }
        let (ok, err, text) = golden(&args);
        assert!(
            !ok && err.contains("E017"),
            "...#golden-read-failure-{peer:?}: {err}"
        );
        assert_eq!(
            text,
            g.failed_parse(),
            "clock_audit_malformed_with_parse_failure#golden-read-failure-{peer:?}"
        );
    }
    eprintln!("clock_audit_malformed_with_parse_failure#golden-read-failure ok");

    // Parse failure with a well-formed --at, peer variants.
    for peer in [None, Some("peer-1")] {
        let g = GoldenAudit {
            source: "badparse.active",
            mode: "unknown",
            max_nodes: 100_000,
            resilient: false,
            failure_class: Some("parse"),
            peer,
            evaluated_at: Some(at),
            nodes: 0,
            diagnostics: &["E002"],
            result: None,
            outcome: "failed",
        };
        let mut args = vec!["eval", "badparse.active", "--at", "1796688000"];
        if let Some(p) = peer {
            args.extend(["--peer", p]);
        }
        let (ok, err, text) = golden(&args);
        assert!(
            !ok && err.contains("E002"),
            "...#golden-parse-failure-{peer:?}: {err}"
        );
        assert_eq!(
            text,
            g.failed_parse(),
            "clock_audit_malformed_with_parse_failure#golden-parse-failure-{peer:?}"
        );
    }
    eprintln!("clock_audit_malformed_with_parse_failure#golden-parse-failure ok");

    // Parse failure preempts the clock gate: a malformed --at leaves no
    // evaluated_at in the parse-failure record.
    let g = GoldenAudit {
        source: "badparse.active",
        mode: "unknown",
        max_nodes: 100_000,
        resilient: false,
        failure_class: Some("parse"),
        peer: None,
        evaluated_at: None,
        nodes: 0,
        diagnostics: &["E002"],
        result: None,
        outcome: "failed",
    };
    let (ok, err, text) = golden(&["eval", "badparse.active", "--at", "garbage"]);
    assert!(
        !ok && err.contains("E002"),
        "...#golden-parse-malformed-at: {err}"
    );
    assert_eq!(
        text,
        g.failed_parse(),
        "clock_audit_malformed_with_parse_failure#golden-parse-malformed-at"
    );
    eprintln!("clock_audit_malformed_with_parse_failure#golden-parse-malformed-at ok");

    // Malformed --at: failed-parse writer, failure_class other, no
    // evaluated_at, peer variants.
    for peer in [None, Some("peer-1")] {
        let g = GoldenAudit {
            source: "clock.active",
            mode: "unknown",
            max_nodes: 100_000,
            resilient: false,
            failure_class: Some("other"),
            peer,
            evaluated_at: None,
            nodes: 0,
            diagnostics: &["E056"],
            result: None,
            outcome: "failed",
        };
        let mut args = vec!["eval", "clock.active", "--at", "garbage"];
        if let Some(p) = peer {
            args.extend(["--peer", p]);
        }
        let (ok, err, text) = golden(&args);
        assert!(
            !ok && err.contains("E056"),
            "...#golden-malformed-at-{peer:?}: {err}"
        );
        assert_eq!(
            text,
            g.failed_parse(),
            "clock_audit_malformed_with_parse_failure#golden-malformed-at-{peer:?}"
        );
    }
    eprintln!("clock_audit_malformed_with_parse_failure#golden-malformed-at ok");
}

#[test]
fn clock_renderer_refuses_clock_and_instant() {
    // L-P63 renderer ruling: canonical_value_source (Node) refuses Clock
    // E058 non-closed at any depth; canonical_evaluated_scalar_source
    // (&Value) refuses Instant E058 non-source-value at any depth. Instant
    // never enters canonical_value_source.
    let module =
        active_core::parse("a = clock.now\nb = [clock.now]\n", "clock-renderer").expect("parse");
    let clock_ids: Vec<active_core::NodeId> = module
        .arena
        .iter()
        .enumerate()
        .filter_map(|(index, node)| {
            matches!(node, active_core::Node::Clock).then_some(active_core::NodeId(index as u32))
        })
        .collect();
    assert!(
        !clock_ids.is_empty(),
        "clock_renderer_refuses_clock_and_instant#node-present"
    );
    for id in &clock_ids {
        let err = active_core::overlay::canonical_value_source(&module.arena, *id)
            .expect_err("Clock must refuse");
        assert_eq!(
            err.condition, "non-closed",
            "clock_renderer_refuses_clock_and_instant#clock-condition: {err:?}"
        );
        assert!(
            err.detail.contains("clock.now"),
            "clock_renderer_refuses_clock_and_instant#clock-detail: {err:?}"
        );
    }
    let array_id = module
        .arena
        .iter()
        .enumerate()
        .find_map(|(index, node)| {
            matches!(node, active_core::Node::Array { .. })
                .then_some(active_core::NodeId(index as u32))
        })
        .expect("array node");
    let err = active_core::overlay::canonical_value_source(&module.arena, array_id)
        .expect_err("nested Clock must refuse");
    assert_eq!(
        err.condition, "non-closed",
        "clock_renderer_refuses_clock_and_instant#clock-nested: {err:?}"
    );
    eprintln!("clock_renderer_refuses_clock_and_instant#clock-root-nested ok");
    // Instant root and nested via canonical_evaluated_scalar_source.
    let instant = active_core::Value::Instant(1796688000);
    let err = active_core::overlay::canonical_evaluated_scalar_source(&instant)
        .expect_err("Instant must refuse");
    assert_eq!(
        err.condition, "non-source-value",
        "clock_renderer_refuses_clock_and_instant#instant-condition: {err:?}"
    );
    assert!(
        err.detail.contains("instant"),
        "clock_renderer_refuses_clock_and_instant#instant-detail: {err:?}"
    );
    let nested = active_core::Value::Array(vec![active_core::Value::Instant(0)]);
    let err = active_core::overlay::canonical_evaluated_scalar_source(&nested)
        .expect_err("nested Instant must refuse");
    assert_eq!(
        err.condition, "non-scalar",
        "clock_renderer_refuses_clock_and_instant#instant-nested: {err:?}"
    );
    eprintln!("clock_renderer_refuses_clock_and_instant#instant-root-nested ok");
    // Overlay capture refuses clock.now as E058 non-closed.
    let overlay_doc = "overlay_version = 1\noverlay_kind = \"lww\"\nagents = [\"a\"]\noperations = [{ kind = \"lww_set\", path = \"x\", value = clock.now, agent = \"a\", counter = 1 }]\n";
    match active_core::overlay::parse_and_validate_overlay(
        overlay_doc,
        "overlay.active",
        active_core::ParseOptions::default(),
    ) {
        Err(active_core::overlay::OverlaySourceError::Shape(diag)) => {
            assert_eq!(
                diag.code, "E058",
                "clock_renderer_refuses_clock_and_instant#capture-refused: {diag:?}"
            );
        }
        Err(active_core::overlay::OverlaySourceError::Parse(diags)) => panic!(
            "clock_renderer_refuses_clock_and_instant#capture-refused: clock.now parses; got parse diagnostics {:?}",
            diags.iter().map(|d| d.code.clone()).collect::<Vec<_>>()
        ),
        Ok(_) => panic!(
            "clock_renderer_refuses_clock_and_instant#capture-refused: overlay with clock.now must refuse"
        ),
    }
    eprintln!("clock_renderer_refuses_clock_and_instant#capture-refused ok");
}

#[test]
fn state_pre_clock_still_verified_current() {
    // The Item 11 pre-clock fixture (recorded before any clock input
    // existed) still verifies clean: the clock did not change the
    // applied-state evaluation tuple for clockless documents.
    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("state-pre-clock");
    let temp = st_fresh_temp();
    let dir = &temp.path;
    for name in [
        "app.active",
        "app.active.state",
        "app.active.state.sig",
        "trust.toml",
    ] {
        std::fs::copy(fixture_dir.join(name), dir.join(name))
            .unwrap_or_else(|e| panic!("copy {name}: {e}"));
    }
    let out = st_show(dir, &["--trust-keys", "trust.toml"]);
    assert!(
        out.status.success(),
        "state_pre_clock_still_verified_current#show: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).expect("show JSON");
    assert_eq!(body["stale"], serde_json::json!(false));
    eprintln!("state_pre_clock_still_verified_current#verified ok");
}
