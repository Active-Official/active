//! L-P31 end-to-end vectors: publish, fetch, log verification, tamper
//! refusal, and the consumer supersession policy.
//!
//! Drives the real `active` binary against throwaway registry
//! directories, so the shipped protocol is exercised where users feel it:
//! the process exit code and the bytes on stdout.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn active() -> Command {
    Command::new(env!("CARGO_BIN_EXE_active"))
}

/// A fresh directory per test; tests run in parallel, so the name and
/// process id keep them apart.
fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("active-registry-tests")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write fixture");
    path
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// Pull one string field out of the CLI's flat JSON status object.
fn field<'a>(text: &'a str, name: &str) -> &'a str {
    let needle = format!("\"{name}\":\"");
    let start = text.find(&needle).expect("field present") + needle.len();
    let rest = &text[start..];
    let end = rest.find('"').expect("field close");
    &rest[..end]
}

fn keypair(dir: &Path, name: &str) -> (PathBuf, String) {
    let prefix = dir.join(name);
    let out = active()
        .args(["keygen", "--out", prefix.to_str().expect("utf8 path")])
        .output()
        .expect("keygen");
    assert!(out.status.success(), "{}", stderr(&out));
    let secret = prefix.with_extension("secret");
    let public = std::fs::read_to_string(prefix.with_extension("public")).expect("public");
    (secret, public.trim().to_string())
}

fn trust_file(dir: &Path, kid: &str, public: &str) -> PathBuf {
    write(
        dir,
        "trust.toml",
        &format!("[[keys]]\nid = \"{kid}\"\npublic = \"{public}\"\n"),
    )
}

fn head_of(registry: &Path) -> String {
    let out = active()
        .args([
            "log",
            "verify",
            "--registry",
            registry.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("log verify");
    assert!(out.status.success(), "{}", stderr(&out));
    field(&stdout(&out), "head").to_string()
}

fn publish(source: &Path, registry: &Path, key: &Path, time: u64) -> String {
    let out = active()
        .args([
            "publish",
            source.to_str().expect("utf8"),
            "--registry",
            registry.to_str().expect("utf8"),
            "--key",
            key.to_str().expect("utf8"),
            "--kid",
            "ops",
            "--name",
            "svc",
            "--time",
            &time.to_string(),
            "--json",
        ])
        .output()
        .expect("publish");
    assert!(out.status.success(), "publish stderr: {}", stderr(&out));
    field(&stdout(&out), "address").to_string()
}

#[test]
fn publish_fetch_and_log_verify_round_trip() {
    let dir = temp_dir("round-trip");
    let source = write(&dir, "svc.active", "port = 8080\nname = \"svc\"\n");
    let registry = dir.join("registry");
    let (secret, public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    assert!(address.starts_with("sha256:"), "{address}");

    let fetched = dir.join("fetched.json");
    let out = active()
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
            "--out",
            fetched.to_str().expect("utf8"),
            "--trust-keys",
            trust_file(&dir, "ops", &public).to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("fetch");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        std::fs::read_to_string(&fetched).expect("fetched"),
        "{\"name\":\"svc\",\"port\":8080}",
        "the canonical bytes round trip"
    );

    let log = active()
        .args([
            "log",
            "verify",
            "--registry",
            registry.to_str().expect("utf8"),
            "--trust-keys",
            trust_file(&dir, "ops", &public).to_str().expect("utf8"),
        ])
        .output()
        .expect("log verify");
    assert!(log.status.success(), "{}", stderr(&log));
}

#[test]
fn a_tampered_blob_is_refused() {
    let dir = temp_dir("tampered-blob");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    let hex = address.trim_start_matches("sha256:");
    let blob = registry.join("blobs").join(hex);
    std::fs::write(&blob, "{\"port\":9090}").expect("tamper");
    let out = active()
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success(), "a tampered payload must not fetch");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
    assert!(
        stdout(&out).is_empty(),
        "no bytes on a partial pass: {}",
        stdout(&out)
    );
}

#[test]
fn a_rewritten_log_is_refused() {
    let dir = temp_dir("tampered-log");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let _address = publish(&source, &registry, &secret, 1_000);
    let log = registry.join("log.jsonl");
    let text = std::fs::read_to_string(&log).expect("log");
    let marker = "\"hash\":\"sha256:";
    let at = text.find(marker).expect("hash") + marker.len();
    let mut rewritten = text.clone();
    rewritten.replace_range(at..at + 1, if &text[at..at + 1] == "0" { "1" } else { "0" });
    std::fs::write(&log, rewritten).expect("rewrite");
    let out = active()
        .args([
            "log",
            "verify",
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("log verify");
    assert!(!out.status.success(), "a rewritten log must not verify");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn a_superseded_version_is_refused_after_the_consumer_window() {
    let dir = temp_dir("superseded");
    let first = write(&dir, "svc.active", "port = 8080\nname = \"svc\"\n");
    let second = write(&dir, "svc2.active", "port = 9090\nname = \"svc\"\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let old = publish(&first, &registry, &secret, 1_000);
    let _new = publish(&second, &registry, &secret, 200_000);
    let head = head_of(&registry);
    let policy = write(
        &dir,
        "policy.active",
        "registry_policy = { max_superseded_days = 1 }\n",
    );

    let within = active()
        .args([
            "fetch",
            &old,
            "--registry",
            registry.to_str().expect("utf8"),
            "--policy",
            policy.to_str().expect("utf8"),
            "--time",
            &250_000u64.to_string(),
            "--expect-head",
            &head,
        ])
        .output()
        .expect("fetch");
    assert!(within.status.success(), "{}", stderr(&within));

    let after = active()
        .args([
            "fetch",
            &old,
            "--registry",
            registry.to_str().expect("utf8"),
            "--policy",
            policy.to_str().expect("utf8"),
            "--time",
            &300_000u64.to_string(),
            "--expect-head",
            &head,
        ])
        .output()
        .expect("fetch");
    assert!(!after.status.success(), "a stale version must be refused");
    assert!(stderr(&after).contains("E052"), "{}", stderr(&after));
    assert!(stdout(&after).is_empty());
}

#[test]
fn an_untrusted_publisher_is_refused() {
    let dir = temp_dir("untrusted");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let (_other_secret, other_public) = keypair(&dir, "other");
    let address = publish(&source, &registry, &secret, 1_000);
    let wrong = trust_file(&dir, "other", &other_public);
    let out = active()
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
            "--trust-keys",
            wrong.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success(), "an unknown key must not verify");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn a_missing_address_is_refused() {
    let dir = temp_dir("missing");
    let registry = dir.join("registry");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let (secret, _public) = keypair(&dir, "ops");
    let _present = publish(&source, &registry, &secret, 1_000);
    let absent = format!("sha256:{}", "0".repeat(64));
    let out = active()
        .args([
            "fetch",
            &absent,
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn the_published_address_is_the_lock_content_hash() {
    let dir = temp_dir("address-parity");
    let source = write(&dir, "svc.active", "port = 8080\nname = \"svc\"\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    let lock = active()
        .args(["lock", source.to_str().expect("utf8")])
        .output()
        .expect("lock");
    assert!(lock.status.success(), "{}", stderr(&lock));
    let text = stdout(&lock);
    let marker = "content_hash = \"";
    let start = text.find(marker).expect("lock content hash") + marker.len();
    let end = text[start..].find('"').expect("close") + start;
    assert_eq!(&text[start..end], address, "one identity across surfaces");
}

#[test]
fn published_bytes_never_contain_secret_material() {
    let dir = temp_dir("secret-safe");
    let secret_text = "hunter2-registry-probe";
    let source = write(
        &dir,
        "svc.active",
        &format!("token = secret(\"{secret_text}\")\ncopy = \"{{token}}\"\n"),
    );
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    for entry in std::fs::read_dir(registry.join("blobs")).expect("blobs") {
        let path = entry.expect("entry").path();
        let bytes = std::fs::read(&path).expect("blob");
        assert!(
            !String::from_utf8_lossy(&bytes).contains(secret_text),
            "secret material reached {}",
            path.display()
        );
    }
    let log = std::fs::read_to_string(registry.join("log.jsonl")).expect("log");
    assert!(
        !log.contains(secret_text),
        "secret material reached the log"
    );
    let out = active()
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    let body = stdout(&out);
    assert!(body.contains("***SECRET***"), "{body}");
    assert!(!body.contains(secret_text), "{body}");
}

#[test]
fn a_truncated_log_is_detected_against_a_recorded_head() {
    let dir = temp_dir("truncated");
    let first = write(&dir, "a.active", "port = 8080\n");
    let second = write(&dir, "b.active", "port = 9090\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let _a = publish(&first, &registry, &secret, 1_000);
    let _b = publish(&second, &registry, &secret, 2_000);
    let log_path = registry.join("log.jsonl");
    let log = std::fs::read_to_string(&log_path).expect("log");
    let head_line = log.lines().last().expect("head");
    let head = {
        let marker = "\"hash\":\"";
        let start = head_line.find(marker).expect("hash") + marker.len();
        let end = head_line[start..].find('"').expect("close") + start;
        &head_line[start..end]
    }
    .to_string();
    let mut lines: Vec<&str> = log.lines().collect();
    lines.pop();
    std::fs::write(&log_path, format!("{}\n", lines.join("\n"))).expect("truncate");
    // Stateless verification cannot tell a shorter history from an
    // original one; a recorded head can.
    let plain = active()
        .args([
            "log",
            "verify",
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("log verify");
    assert!(plain.status.success(), "{}", stderr(&plain));
    let pinned = active()
        .args([
            "log",
            "verify",
            "--registry",
            registry.to_str().expect("utf8"),
            "--expect-head",
            &head,
        ])
        .output()
        .expect("log verify");
    assert!(
        !pinned.status.success(),
        "a truncated log must fail the pin"
    );
    assert!(stderr(&pinned).contains("E052"), "{}", stderr(&pinned));
}

#[test]
fn fetch_refuses_a_broken_chain_after_the_fetched_entry() {
    let dir = temp_dir("late-break");
    let first = write(&dir, "a.active", "port = 8080\n");
    let second = write(&dir, "b.active", "port = 9090\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let old = publish(&first, &registry, &secret, 1_000);
    let _new = publish(&second, &registry, &secret, 2_000);
    let log_path = registry.join("log.jsonl");
    let mut lines: Vec<String> = std::fs::read_to_string(&log_path)
        .expect("log")
        .lines()
        .map(str::to_string)
        .collect();
    let marker = "\"hash\":\"sha256:";
    let at = lines[1].find(marker).expect("hash") + marker.len();
    let replacement = if &lines[1][at..at + 1] == "0" {
        "1"
    } else {
        "0"
    };
    lines[1].replace_range(at..at + 1, replacement);
    std::fs::write(&log_path, format!("{}\n", lines.join("\n"))).expect("corrupt");
    // The fetched entry is intact; the break is after it. Inclusion must
    // still verify the complete chain from genesis to the final entry.
    let out = active()
        .args([
            "fetch",
            &old,
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success(), "a broken tail must fail the fetch");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
    assert!(stdout(&out).is_empty());
}

#[test]
fn a_warning_bearing_policy_document_is_refused() {
    let dir = temp_dir("policy-warning");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    let policy = write(
        &dir,
        "policy.active",
        "registry_policy = { allowed_publishers = [\"a\"], allowed_publishers = [\"b\"] }\n",
    );
    let out = active()
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
            "--policy",
            policy.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success(), "a warning policy must be refused");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn an_uppercase_address_is_refused() {
    let dir = temp_dir("uppercase");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    let hex = address.trim_start_matches("sha256:").to_uppercase();
    let upper = format!("sha256:{hex}");
    let out = active()
        .args([
            "fetch",
            &upper,
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success(), "uppercase hex is not canonical");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn a_supersession_policy_without_a_head_is_refused() {
    let dir = temp_dir("policy-no-head");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    let policy = write(
        &dir,
        "policy.active",
        "registry_policy = { max_superseded_days = 1 }\n",
    );
    let out = active()
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
            "--policy",
            policy.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success(), "an unanchored policy must refuse");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn an_invalid_logical_name_is_an_e052_refusal() {
    let dir = temp_dir("bad-name");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let long = "n".repeat(300);
    let out = active()
        .args([
            "publish",
            source.to_str().expect("utf8"),
            "--registry",
            registry.to_str().expect("utf8"),
            "--key",
            secret.to_str().expect("utf8"),
            "--kid",
            "ops",
            "--name",
            &long,
        ])
        .output()
        .expect("publish");
    assert!(!out.status.success(), "an oversized name must be refused");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
    // A bounds violation must not leave a partial registry write.
    if registry.is_dir() {
        let blobs = registry.join("blobs");
        if blobs.is_dir() {
            assert_eq!(
                std::fs::read_dir(&blobs).expect("blobs").count(),
                0,
                "no blob may be written for a refused publication"
            );
        }
    }
}

#[test]
fn an_unusable_registry_path_is_an_e052_refusal() {
    let dir = temp_dir("bad-registry");
    let source = write(&dir, "svc.active", "port = 8080\n");
    let registry = dir.join("not-a-directory");
    std::fs::write(&registry, "occupied").expect("occupy path");
    let (secret, _public) = keypair(&dir, "ops");
    let out = active()
        .args([
            "publish",
            source.to_str().expect("utf8"),
            "--registry",
            registry.to_str().expect("utf8"),
            "--key",
            secret.to_str().expect("utf8"),
            "--kid",
            "ops",
        ])
        .output()
        .expect("publish");
    assert!(!out.status.success(), "an unusable registry must refuse");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn the_consumer_policy_file_is_default_on_and_overridable() {
    let dir = temp_dir("policy-default");
    let first = write(&dir, "a.active", "port = 8080\n");
    let second = write(&dir, "b.active", "port = 9090\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let old = publish(&first, &registry, &secret, 1_000);
    let _new = publish(&second, &registry, &secret, 200_000);
    let head = head_of(&registry);
    write(
        &dir,
        "registry-policy.active",
        "registry_policy = { max_superseded_days = 1 }\n",
    );
    let default_on = active()
        .current_dir(&dir)
        .args([
            "fetch",
            &old,
            "--registry",
            registry.to_str().expect("utf8"),
            "--time",
            &300_000u64.to_string(),
            "--expect-head",
            &head,
        ])
        .output()
        .expect("fetch");
    assert!(
        !default_on.status.success(),
        "the policy file must apply by default"
    );
    assert!(
        stderr(&default_on).contains("E052"),
        "{}",
        stderr(&default_on)
    );
    let disabled = active()
        .current_dir(&dir)
        .args([
            "fetch",
            &old,
            "--registry",
            registry.to_str().expect("utf8"),
            "--time",
            &300_000u64.to_string(),
            "--expect-head",
            &head,
            "--no-policy",
        ])
        .output()
        .expect("fetch");
    assert!(disabled.status.success(), "{}", stderr(&disabled));
    let other = write(
        &dir,
        "other-policy.active",
        "registry_policy = { max_superseded_days = 1000 }\n",
    );
    let overridden = active()
        .current_dir(&dir)
        .args([
            "fetch",
            &old,
            "--registry",
            registry.to_str().expect("utf8"),
            "--policy",
            other.to_str().expect("utf8"),
            "--time",
            &300_000u64.to_string(),
            "--expect-head",
            &head,
        ])
        .output()
        .expect("fetch");
    assert!(overridden.status.success(), "{}", stderr(&overridden));
}

#[test]
fn a_malformed_default_policy_refuses() {
    let dir = temp_dir("policy-malformed");
    let source = write(&dir, "a.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    write(
        &dir,
        "registry-policy.active",
        "registry_policy = { max_superseded_days = \"many\" }\n",
    );
    let out = active()
        .current_dir(&dir)
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(
        !out.status.success(),
        "a malformed default policy must refuse"
    );
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn a_non_file_default_policy_path_refuses() {
    let dir = temp_dir("policy-dir");
    let source = write(&dir, "a.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    std::fs::create_dir(dir.join("registry-policy.active")).expect("policy dir");
    let out = active()
        .current_dir(&dir)
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success(), "a non-file policy path must refuse");
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}

#[test]
fn a_missing_explicit_policy_file_is_an_e052_refusal() {
    let dir = temp_dir("policy-missing");
    let source = write(&dir, "a.active", "port = 8080\n");
    let registry = dir.join("registry");
    let (secret, _public) = keypair(&dir, "ops");
    let address = publish(&source, &registry, &secret, 1_000);
    let out = active()
        .args([
            "fetch",
            &address,
            "--registry",
            registry.to_str().expect("utf8"),
            "--policy",
            dir.join("nope.active").to_str().expect("utf8"),
        ])
        .output()
        .expect("fetch");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("E052"), "{}", stderr(&out));
}
