//! L-P33 CRDT overlay CLI named tests (integration: real `active`
//! binary, real files, relative argv).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use active_core::sign::{
    generate_secret_key, load_secret_key, load_trusted_keys, load_trusted_keys_mode, public_hex,
    secret_hex, sidecar_path_for, sign_bytes, verify_bytes, verify_bytes_no_role_version,
    SignBinding, TrustedKeysMode,
};
use regex::Regex;

struct TempDir {
    path: PathBuf,
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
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
        "active-crdt-cli-{}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
        nanos
    ));
    fs::create_dir_all(&path).expect("create temp dir");
    TempDir { path }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn write_file(dir: &Path, rel: &str, content: &str) -> PathBuf {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(&path, content.as_bytes()).expect("write file");
    path
}

struct Key {
    kid: String,
    secret: String,
    public: String,
}

fn make_key(dir: &Path, prefix: &str, kid: &str) -> Key {
    let signing = generate_secret_key().expect("generate key");
    let secret = secret_hex(&signing);
    let public = public_hex(&signing.verifying_key());
    write_file(dir, &format!("{prefix}.secret"), &secret);
    Key {
        kid: kid.to_string(),
        secret,
        public,
    }
}

fn keys_file(entries: &[(&str, &str, Option<&[&str]>)]) -> String {
    let mut out = String::new();
    for (index, (kid, public, agents)) in entries.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str("[[keys]]\n");
        out.push_str(&format!("id = \"{kid}\"\n"));
        out.push_str(&format!("public = \"{public}\"\n"));
        if let Some(agents) = agents {
            let list = agents
                .iter()
                .map(|a| format!("\"{a}\""))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("agents = [{list}]\n"));
        }
    }
    out
}

fn sign_bytes_with(key: &Key, binding: &SignBinding<'_>, bytes: &[u8]) -> String {
    let signing = load_secret_key(&key.secret).expect("load secret");
    sign_bytes(&signing, &key.kid, binding, bytes).expect("sign")
}

fn sign_file(key: &Key, identity: &str, file: &Path) {
    let bytes = fs::read(file).expect("read file to sign");
    let sidecar = sign_bytes_with(key, &SignBinding::path_only(identity), &bytes);
    fs::write(sidecar_path_for(file), sidecar).expect("write sidecar");
}

fn run_cli(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_active"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("run active")
}

fn run_cli_env(cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_active"))
        .args(args)
        .current_dir(cwd)
        .envs(envs.iter().copied())
        .output()
        .expect("run active")
}

fn stderr_codes(stderr: &[u8]) -> BTreeSet<String> {
    let text = String::from_utf8_lossy(stderr);
    let re = Regex::new(r"(?m)^(?:.*:[0-9]+:[0-9]+: )?\[Error\] ([A-Z][0-9]{3}): ")
        .expect("anchored error pattern");
    re.captures_iter(&text)
        .map(|capture| capture[1].to_string())
        .collect()
}

fn assert_code_set(stderr: &[u8], expected: &[&str], context: &str) {
    let got = stderr_codes(stderr);
    let want: BTreeSet<String> = expected.iter().map(|c| c.to_string()).collect();
    assert_eq!(
        got,
        want,
        "{context}: stderr={}",
        String::from_utf8_lossy(stderr)
    );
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

fn op_lww(path: &str, value: &str, agent: &str, counter: i64) -> String {
    format!(
        "{{ kind = \"lww_set\", path = \"{path}\", value = {value}, agent = \"{agent}\", counter = {counter} }}"
    )
}

fn op_gset(path: &str, value: &str, agent: &str, counter: i64) -> String {
    format!(
        "{{ kind = \"gset_add\", path = \"{path}\", value = {value}, agent = \"{agent}\", counter = {counter} }}"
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

const A_OVERLAY: &str = "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"map_put\", path = \"a\", value = 1, agent = \"agent-a\", counter = 1 }\n]\n";
const B_OVERLAY: &str = "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-b\"]\noperations = [\n  { kind = \"map_put\", path = \"b\", value = 2, agent = \"agent-b\", counter = 1 }\n]\n";
const EMPTY_OVERLAY: &str =
    "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = []\n";

// 10
#[test]
fn crdt_unsigned_non_noop_e032() {
    let temp = fresh_temp();
    let dir = &temp.path;
    let key = make_key(dir, "k", "k1");
    write_file(
        dir,
        "keys.toml",
        &keys_file(&[("k1", &key.public, Some(&["agent-a", "agent-b"]))]),
    );
    let a = write_file(dir, "a.active", A_OVERLAY);
    let b = write_file(dir, "b.active", B_OVERLAY);
    sign_file(&key, "a.active", &a);
    sign_file(&key, "b.active", &b);
    write_file(dir, "unsigned.active", B_OVERLAY);

    // Non-noop merge with an unsigned right input.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "unsigned.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "out.active",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_code_set(&out.stderr, &["E032"], "unsigned right");
    assert!(!dir.join("out.active").exists());

    // Non-noop merge without --trust-keys is E032.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--out",
            "out.active",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_code_set(&out.stderr, &["E032"], "absent trust");
    assert!(!dir.join("out.active").exists());

    // Byte-identical no-op is the only unsigned operation.
    let out = run_cli(dir, &["overlay", "merge", "a.active", "a.active"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, A_OVERLAY.as_bytes());
    assert!(out.stderr.is_empty());

    // Semantically equal but byte-different inputs are a non-noop merge.
    let alt = A_OVERLAY.replace(
        "  { kind = \"map_put\", path = \"a\", value = 1, agent = \"agent-a\", counter = 1 }\n",
        "  { kind = \"map_put\", path = \"a\", value = 1, agent = \"agent-a\", counter = 1 }\n# comment\n",
    );
    let alt_path = write_file(dir, "alt.active", &alt);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "alt.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_code_set(&out.stderr, &["E032"], "byte-different unsigned");
    sign_file(&key, "alt.active", &alt_path);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "alt.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("overlay_version = 1\noverlay_kind = \"merged\"\n"));
    assert!(out.stderr.is_empty());

    // Apply requires a signed overlay and a trust file, including an
    // operation-free overlay.
    write_file(dir, "doc.active", "a = 0\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "unsigned.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E032"], "unsigned apply");
    let out = run_cli(dir, &["overlay", "apply", "a.active", "doc.active"]);
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E032"], "apply absent trust");
    let empty = write_file(dir, "empty.active", EMPTY_OVERLAY);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "empty.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E032"], "unsigned empty apply");
    sign_file(&key, "empty.active", &empty);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "empty.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":0}\n");
    assert_eq!(out.stderr, b"{\"conflicts\":[]}\n");
}

// 11
#[test]
fn crdt_unauthorised_agent_e059() {
    let temp = fresh_temp();
    let dir = &temp.path;
    let ka = make_key(dir, "ka", "ka");
    let kb = make_key(dir, "kb", "kb");
    let kfleet = make_key(dir, "kfleet", "kfleet");
    let knone = make_key(dir, "knone", "knone");
    write_file(
        dir,
        "keys.toml",
        &keys_file(&[
            ("ka", &ka.public, Some(&["agent-a"])),
            ("kb", &kb.public, Some(&["agent-b"])),
            ("kfleet", &kfleet.public, Some(&["agent-a", "agent-b"])),
            ("knone", &knone.public, None),
        ]),
    );
    let a = write_file(dir, "a.active", A_OVERLAY);
    let b = write_file(dir, "b.active", B_OVERLAY);
    let ab_src = overlay_src(
        &["agent-a", "agent-b"],
        &[
            op_map_put("a", "1", "agent-a", 1),
            op_map_put("b", "2", "agent-b", 1),
        ],
    );
    let ab = write_file(dir, "ab.active", &ab_src);
    sign_file(&ka, "a.active", &a);
    sign_file(&kb, "b.active", &b);
    sign_file(&ka, "ab.active", &ab);

    // Left input unauthorised for agent-b.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "ab.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_code_set(&out.stderr, &["E059"], "left unauthorised");
    // Right input unauthorised for agent-b.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "ab.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E059"], "right unauthorised");

    // Apply refuses the unauthorised overlay and accepts the fleet key.
    write_file(dir, "doc.active", "a = 0\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "ab.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E059"], "apply unauthorised");
    sign_file(&kfleet, "ab.active", &ab);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "ab.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":1,\"b\":2}\n");

    // Merged output is unsigned; re-signing needs one key covering the
    // full union (no super-key).
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "merged.active",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let merged = dir.join("merged.active");
    sign_file(&ka, "merged.active", &merged);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "merged.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E059"], "merged signed by single-agent key");
    sign_file(&kfleet, "merged.active", &merged);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "merged.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));

    // A key with no agents authorises no agent; the first sorted agent
    // is named.
    let none_src = overlay_src(
        &["agent-b", "agent-a"],
        &[op_map_put("a", "1", "agent-a", 1)],
    );
    let none_file = write_file(dir, "none.active", &none_src);
    sign_file(&knone, "none.active", &none_file);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "none.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E059"], "no agents");
    assert_eq!(out.stderr, b"[Error] E059: ***SECRET***\n");
    // The merge profile is built from both parses, so the message names
    // the first sorted unauthorised agent.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "none.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E059"], "merge no agents");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("agent-a"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Malformed agents in Strict mode is E032, never E059.
    let bad_keys = keys_file(&[("ka", &ka.public, Some(&["agent-a"]))])
        .replace("agents = [\"agent-a\"]", "agents = 42");
    write_file(dir, "badkeys.toml", &bad_keys);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "badkeys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E032"], "malformed agents strict");

    // E059 row exactly once and exact explainer string.
    let diagnostics_md =
        fs::read_to_string(workspace_root().join("docs").join("diagnostics.md")).unwrap();
    let rows = diagnostics_md
        .lines()
        .filter(|line| line.starts_with("| E059 |"))
        .count();
    assert_eq!(rows, 1, "E059 diagnostics row must appear exactly once");
    let expected = "The overlay's agent is not authorised for this operation: the signing key is not authorised for a claimed agent. Re-issue the overlay under an authorised agent; an unauthorised overlay is never merged or applied.";
    assert_eq!(active_core::convert::explain_code("E059"), expected);
    assert!(!active_core::convert::explain_code("E059").contains("No canned guidance"));
}

// 18
#[test]
fn crdt_identity_is_full_path() {
    // Library-level sign refusal and identity-byte pins.
    let signing = generate_secret_key().unwrap();
    let bytes = b"identity-test";
    for bad_path in ["a\u{1}b", "a\"b", "\u{7f}", "", ".", "./"] {
        assert!(
            sign_bytes(&signing, "k", &SignBinding::path_only(bad_path), bytes).is_err(),
            "path {bad_path:?} must be refusable"
        );
    }
    assert!(sign_bytes(
        &signing,
        "k",
        &SignBinding::path_only("dir\\file.active"),
        bytes
    )
    .is_ok());
    for bad_role in ["a\\b", "a\"b", "a\u{1}b", "a\u{7f}b"] {
        assert!(sign_bytes(
            &signing,
            "k",
            &SignBinding {
                path: "a.active",
                role: Some(bad_role),
                version: None,
                expires: None,
            },
            bytes
        )
        .is_err());
        assert!(sign_bytes(
            &signing,
            "k",
            &SignBinding {
                path: "a.active",
                role: None,
                version: Some(bad_role),
                expires: None,
            },
            bytes
        )
        .is_err());
    }
    let base_sidecar = sign_bytes(
        &signing,
        "k",
        &SignBinding::path_only("a//b/./c.active"),
        bytes,
    )
    .unwrap();
    // Normalised identity: a//b/./c.active binds a/b/c.active.
    let public = public_hex(&signing.verifying_key());
    let trusted =
        load_trusted_keys(&format!("[[keys]]\nid = \"k\"\npublic = \"{public}\"\n")).unwrap();
    assert_eq!(
        verify_bytes("f", "a/b/c.active", bytes, &base_sidecar, &trusted).unwrap(),
        "k"
    );
    assert_eq!(
        verify_bytes("f", "x/y.active", bytes, &base_sidecar, &trusted)
            .unwrap_err()
            .code,
        "E039"
    );
    // Empty role/version lines are always present in identity_bytes: a
    // sidecar that spells role = "" and version = "" verifies the same
    // signature made with role/version absent.
    let with_empty_fields = base_sidecar.replace(
        "path = \"a/b/c.active\"\n",
        "path = \"a/b/c.active\"\nrole = \"\"\nversion = \"\"\n",
    );
    assert_eq!(
        verify_bytes("f", "a/b/c.active", bytes, &with_empty_fields, &trusted).unwrap(),
        "k"
    );
    // A present role changes the digest.
    let with_role = sign_bytes(
        &signing,
        "k",
        &SignBinding {
            path: "a.active",
            role: Some("reader"),
            version: None,
            expires: None,
        },
        bytes,
    )
    .unwrap();
    assert_eq!(
        verify_bytes("f", "a.active", bytes, &with_role, &trusted).unwrap(),
        "k"
    );
    let without_role = with_role.replace("role = \"reader\"\n", "");
    assert_eq!(
        verify_bytes("f", "a.active", bytes, &without_role, &trusted)
            .unwrap_err()
            .code,
        "E032"
    );
    // verify_bytes_no_role_version refuses role/version immediately after
    // sidecar parse, before bound-path, revoked, unknown-kid, expiry, and
    // signature.
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, &with_role, &trusted)
            .unwrap_err()
            .code,
        "E039"
    );
    let mut revoked = trusted.clone();
    revoked.revoked.insert("k".into());
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, &with_role, &revoked)
            .unwrap_err()
            .code,
        "E039"
    );
    let unknown_sidecar = with_role.replace("kid = \"k\"", "kid = \"ghost\"");
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, &unknown_sidecar, &trusted)
            .unwrap_err()
            .code,
        "E039"
    );
    let expired_role = sign_bytes(
        &signing,
        "k",
        &SignBinding {
            path: "a.active",
            role: Some("reader"),
            version: None,
            expires: Some("2020-01-01"),
        },
        bytes,
    )
    .unwrap();
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, &expired_role, &trusted)
            .unwrap_err()
            .code,
        "E039"
    );
    let malformed_role = "kid = \"k\"\nrole = \"r\"\nthis is not toml\n";
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, malformed_role, &trusted)
            .unwrap_err()
            .code,
        "E032"
    );
    // Refusable expected or bound path is E039 at the bound-path point
    // even when both normalise equal; ordinary verify has no new pre-check.
    let refusable_sidecar = format!(
        "kid = \"k\"\npath = \"a\\u0001b\"\nsig = \"{}\"\n",
        "0".repeat(128)
    );
    assert_eq!(
        verify_bytes_no_role_version("f", "a\u{1}b", bytes, &refusable_sidecar, &trusted)
            .unwrap_err()
            .code,
        "E039"
    );
    assert_eq!(
        verify_bytes("f", "a\u{1}b", bytes, &refusable_sidecar, &trusted)
            .unwrap_err()
            .code,
        "E032"
    );
    // Unbound sidecar E039; expires allowed by no_role_version; expired
    // E037; malformed expires E032.
    let unbound = format!("kid = \"k\"\nsig = \"{}\"\n", "0".repeat(128));
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, &unbound, &trusted)
            .unwrap_err()
            .code,
        "E039"
    );
    let expires_ok = sign_bytes(
        &signing,
        "k",
        &SignBinding {
            path: "a.active",
            role: None,
            version: None,
            expires: Some("2999-01-01"),
        },
        bytes,
    )
    .unwrap();
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, &expires_ok, &trusted).unwrap(),
        "k"
    );
    let expires_past = sign_bytes(
        &signing,
        "k",
        &SignBinding {
            path: "a.active",
            role: None,
            version: None,
            expires: Some("2020-01-01"),
        },
        bytes,
    )
    .unwrap();
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, &expires_past, &trusted)
            .unwrap_err()
            .code,
        "E037"
    );
    let expires_bad = expires_ok.replace("2999-01-01", "not-a-date");
    assert_eq!(
        verify_bytes_no_role_version("f", "a.active", bytes, &expires_bad, &trusted)
            .unwrap_err()
            .code,
        "E032"
    );

    // CLI sign refusal writes nothing, even with --force.
    let temp = fresh_temp();
    let dir = &temp.path;
    let key = make_key(dir, "k", "k1");
    write_file(
        dir,
        "keys.toml",
        &keys_file(&[("k1", &key.public, Some(&["agent-a", "agent-b"]))]),
    );
    let overlay = write_file(dir, "a.active", A_OVERLAY);
    let sidecar = sidecar_path_for(&overlay);
    fs::write(&sidecar, b"sentinel-sidecar").unwrap();
    let out = run_cli(
        dir,
        &[
            "sign",
            "--key",
            "k.secret",
            "--kid",
            "k1",
            "--as",
            "bad\u{1}path",
            "a.active",
            "--force",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&sidecar).unwrap(), b"sentinel-sidecar");
    assert_eq!(fs::read(&overlay).unwrap(), A_OVERLAY.as_bytes());
    let out = run_cli(
        dir,
        &[
            "sign", "--key", "k.secret", "--kid", "k1", "--as", "a\"b", "a.active", "--force",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&sidecar).unwrap(), b"sentinel-sidecar");

    // Ordinary verify accepts a role/version sidecar; overlay verification
    // refuses it.
    let role_sidecar = sign_bytes_with(
        &key,
        &SignBinding {
            path: "a.active",
            role: Some("reader"),
            version: Some("1"),
            expires: None,
        },
        A_OVERLAY.as_bytes(),
    );
    fs::write(&sidecar, &role_sidecar).unwrap();
    let out = run_cli(dir, &["verify", "--trust-keys", "keys.toml", "a.active"]);
    assert_eq!(out.status.code(), Some(0));
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "missing.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq_code(&out.stderr, "E039");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "a.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    // aliasing may refuse --out only; here no --out: E039 from sidecar
    assert_eq!(out.status.code(), Some(1));
    assert_eq_code(&out.stderr, "E039");

    // Copied overlay under another directory with the same basename is
    // E039 (identity is the supplied spelling, never the basename).
    fs::write(&sidecar, b"").unwrap();
    fs::remove_file(&sidecar).unwrap();
    let dir1 = write_file(dir, "dir1/o.active", A_OVERLAY);
    sign_file(&key, "dir1/o.active", &dir1);
    fs::create_dir_all(dir.join("dir2")).unwrap();
    fs::copy(&dir1, dir.join("dir2/o.active")).unwrap();
    fs::copy(sidecar_path_for(&dir1), dir.join("dir2/o.active.sig")).unwrap();
    let b = write_file(dir, "b.active", B_OVERLAY);
    sign_file(&key, "b.active", &b);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "dir2/o.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq_code(&out.stderr, "E039");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "dir2/o.active",
            "a.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq_code(&out.stderr, "E039");

    // Relative spelling works; absolute spelling is a different identity.
    let a2 = write_file(dir, "a2.active", A_OVERLAY);
    sign_file(&key, "a2.active", &a2);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a2.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let absolute = a2.to_string_lossy().into_owned();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            &absolute,
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq_code(&out.stderr, "E039");
}

fn assert_eq_code(stderr: &[u8], code: &str) {
    let codes = stderr_codes(stderr);
    assert!(
        codes.contains(code),
        "expected {code}, stderr={}",
        String::from_utf8_lossy(stderr)
    );
}

// 19
#[test]
fn crdt_trust_strict_overlay_scope_only() {
    let signing = generate_secret_key().unwrap();
    let public = public_hex(&signing.verifying_key());
    let base = format!("[[keys]]\nid = \"k\"\npublic = \"{public}\"\n");

    // Strict: closed top-level and entry fields, empty keys legal.
    assert!(load_trusted_keys_mode(&base, TrustedKeysMode::Strict).is_ok());
    assert!(load_trusted_keys_mode("keys = []\n", TrustedKeysMode::Strict).is_ok());
    assert!(load_trusted_keys_mode(&base, TrustedKeysMode::Strict)
        .unwrap()
        .agents
        .is_empty());
    assert!(
        load_trusted_keys_mode(&format!("{base}extra = 1\n"), TrustedKeysMode::Strict).is_err()
    );
    assert!(load_trusted_keys_mode(
        &format!("[[keys]]\nid = \"k\"\npublic = \"{public}\"\nextra = 1\n"),
        TrustedKeysMode::Strict
    )
    .is_err());
    assert!(load_trusted_keys_mode("keys = 42\n", TrustedKeysMode::Strict).is_err());
    assert!(load_trusted_keys_mode(
        &format!("[[keys]]\nid = \"bad#id\"\npublic = \"{public}\"\n"),
        TrustedKeysMode::Strict
    )
    .is_err());
    assert!(load_trusted_keys_mode(
        "[[keys]]\nid = \"k\"\npublic = \"zz\"\n",
        TrustedKeysMode::Strict
    )
    .is_err());
    assert!(load_trusted_keys_mode(&format!("{base}\n{base}"), TrustedKeysMode::Strict).is_err());
    assert!(load_trusted_keys_mode("[[keys]]\n", TrustedKeysMode::Strict).is_err());

    // Strict agents typing and uniqueness.
    for bad in [
        "agents = 42",
        "agents = \"x\"",
        "agents = [\"a\", 1]",
        "agents = [\"\"]",
        "agents = [\"a\", \"a\"]",
    ] {
        let text = format!("[[keys]]\nid = \"k\"\npublic = \"{public}\"\n{bad}\n");
        assert!(
            load_trusted_keys_mode(&text, TrustedKeysMode::Strict).is_err(),
            "strict must refuse {bad}"
        );
    }
    let with_agents =
        format!("[[keys]]\nid = \"k\"\npublic = \"{public}\"\nagents = [\"b\", \"a\"]\n");
    let strict = load_trusted_keys_mode(&with_agents, TrustedKeysMode::Strict).unwrap();
    let set = strict.agents.get("k").expect("agents map");
    assert_eq!(
        set.iter().map(String::as_str).collect::<Vec<_>>(),
        vec!["a", "b"]
    );
    let empty_agents = format!("[[keys]]\nid = \"k\"\npublic = \"{public}\"\nagents = []\n");
    let strict = load_trusted_keys_mode(&empty_agents, TrustedKeysMode::Strict).unwrap();
    assert!(strict.agents.get("k").unwrap().is_empty());

    // Ordinary mode: live behavior, agents never type-checked, empty
    // agents map; keys = [] stays the live error.
    for bad in [
        "agents = 42",
        "agents = \"x\"",
        "agents = [\"a\", 1]",
        "agents = []",
    ] {
        let text = format!("[[keys]]\nid = \"k\"\npublic = \"{public}\"\n{bad}\n");
        let ordinary = load_trusted_keys(&text).expect("ordinary ignores agents");
        assert!(ordinary.agents.is_empty());
        assert_eq!(
            load_trusted_keys_mode(&text, TrustedKeysMode::Ordinary)
                .unwrap()
                .agents
                .len(),
            0
        );
    }
    assert!(load_trusted_keys("keys = []\n").is_err());
    assert!(load_trusted_keys(&format!("extra = 1\n{base}")).is_ok());
    assert!(load_trusted_keys(&format!(
        "[[keys]]\nid = \"k\"\npublic = \"{public}\"\nextra = 1\n"
    ))
    .is_ok());
    // Duplicate agents key is a TOML duplicate-key malformation in both
    // modes.
    let duplicate_agents = format!(
        "[[keys]]\nid = \"k\"\npublic = \"{public}\"\nagents = [\"a\"]\nagents = [\"b\"]\n"
    );
    assert!(load_trusted_keys_mode(&duplicate_agents, TrustedKeysMode::Strict).is_err());
    assert!(load_trusted_keys(&duplicate_agents).is_err());

    // Revoked grammar: strict rejects whitespace and duplicates; ordinary
    // keeps live valid_kid and silent dedup; pre-emptive unknown kid is
    // legal and retained.
    let revoked_space = format!("revoked = [\"a b\"]\n{base}");
    assert!(load_trusted_keys_mode(&revoked_space, TrustedKeysMode::Strict).is_err());
    assert!(load_trusted_keys(&revoked_space).is_ok());
    let revoked_dup = format!("revoked = [\"r\", \"r\"]\n{base}");
    assert!(load_trusted_keys_mode(&revoked_dup, TrustedKeysMode::Strict).is_err());
    assert!(load_trusted_keys(&revoked_dup).is_ok());
    let revoked_unknown = format!("revoked = [\"ghost\"]\n{base}");
    let strict = load_trusted_keys_mode(&revoked_unknown, TrustedKeysMode::Strict).unwrap();
    assert!(strict.revoked.contains("ghost"));
    // Pinned valid Strict revoked entries.
    for good in ["release-2026", "agent://build-17", "a.b_c"] {
        let text = format!("revoked = [\"{good}\"]\n{base}");
        let strict = load_trusted_keys_mode(&text, TrustedKeysMode::Strict).unwrap();
        assert!(strict.revoked.contains(good), "{good}");
    }
    for bad in [
        "revoked = 42",
        "revoked = [1]",
        "revoked = [\"\"]",
        "revoked = [\"a b\"]",
        "revoked = [\" a\"]",
        "revoked = [\"a \"]",
        "revoked = [\"a\\\"b\"]",
        "revoked = [\"a#b\"]",
        "revoked = [\"a'b\"]",
        "revoked = [\"a\\\\b\"]",
        "revoked = [\"a\\tb\"]",
        "revoked = [\"a\\u0001b\"]",
    ] {
        let text = format!("{base}{bad}\n");
        assert!(
            load_trusted_keys_mode(&text, TrustedKeysMode::Strict).is_err(),
            "{bad}"
        );
    }
    // A whitespace-carrying revoked entry is E032 in Strict while the
    // same file loads in Ordinary as live.
    let revoked_nbsp = format!("revoked = [\"a\u{00a0}b\"]\n{base}");
    assert!(load_trusted_keys_mode(&revoked_nbsp, TrustedKeysMode::Strict).is_err());
    assert!(load_trusted_keys(&revoked_nbsp).is_ok());

    // CLI strict scope: malformed agents refuse E032; ordinary verify
    // ignores the same file; pre-emptive revocation is E038.
    let temp = fresh_temp();
    let dir = &temp.path;
    let key = make_key(dir, "k", "k1");
    let good_keys = keys_file(&[("k1", &key.public, Some(&["agent-a"]))]);
    write_file(dir, "keys.toml", &good_keys);
    write_file(
        dir,
        "badkeys.toml",
        &good_keys.replace("agents = [\"agent-a\"]", "agents = 42"),
    );
    write_file(dir, "unknown.toml", &format!("{good_keys}extra = 1\n"));
    let overlay = write_file(dir, "a.active", A_OVERLAY);
    sign_file(&key, "a.active", &overlay);
    let _doc = write_file(dir, "doc.active", "a = 0\n");
    for trust in ["badkeys.toml", "unknown.toml"] {
        let out = run_cli(
            dir,
            &[
                "overlay",
                "apply",
                "a.active",
                "doc.active",
                "--trust-keys",
                trust,
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq_code(&out.stderr, "E032");
    }
    // Ordinary verify accepts the same malformed-agents trust file.
    let out = run_cli(dir, &["verify", "--trust-keys", "badkeys.toml", "a.active"]);
    assert_eq!(out.status.code(), Some(0));
    // Pre-emptive revocation of an unknown kid refuses E038.
    write_file(
        dir,
        "revoked.toml",
        &format!("revoked = [\"k1\"]\n{good_keys}"),
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "revoked.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq_code(&out.stderr, "E038");
    // An unknown valid revoked kid loads and a merge by an unrevoked
    // signer succeeds; the revoked signer still refuses E038.
    let b_overlay = write_file(
        dir,
        "b.active",
        &overlay_src(&["agent-a"], &[op_map_put("b", "2", "agent-a", 2)]),
    );
    sign_file(&key, "b.active", &b_overlay);
    write_file(
        dir,
        "ghostrevoked.toml",
        &format!("revoked = [\"ghost\"]\n{good_keys}"),
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "ghostrevoked.toml",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Empty keys = [] is legal strict shape and authorises nothing: an
    // unknown kid is E032 (E038 only for a revoked kid).
    write_file(dir, "empty.toml", "keys = []\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "empty.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq_code(&out.stderr, "E032");
}

// 27
#[test]
fn crdt_merge_noop_validates_supplied_trust_keys() {
    let temp = fresh_temp();
    let dir = &temp.path;
    let key = make_key(dir, "k", "k1");
    write_file(
        dir,
        "keys.toml",
        &keys_file(&[("k1", &key.public, Some(&["agent-a"]))]),
    );
    write_file(
        dir,
        "emptyagents.toml",
        &keys_file(&[("k1", &key.public, Some(&[]))]),
    );
    write_file(
        dir,
        "bad.toml",
        &format!(
            "[[keys]]\nid = \"k1\"\npublic = \"{}\"\nextra = 1\n",
            key.public
        ),
    );
    let a = write_file(dir, "a.active", A_OVERLAY);
    // no sidecar: the no-op must not require signatures or authorisation.
    let out = run_cli(dir, &["overlay", "merge", "a.active", "a.active"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, A_OVERLAY.as_bytes());
    assert!(out.stderr.is_empty());
    // Valid trust file (with empty agents) does not make the no-op require
    // signatures or authorisation.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "a.active",
            "--trust-keys",
            "emptyagents.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, A_OVERLAY.as_bytes());
    // Supplied-but-malformed trust file refuses even a byte-identical
    // merge.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "a.active",
            "--trust-keys",
            "bad.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq_code(&out.stderr, "E032");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "a.active",
            "--trust-keys",
            "missing.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq_code(&out.stderr, "E032");
    // No sidecar is read before the no-op return: a directory sidecar
    // never refuses a byte-identical no-op.
    fs::create_dir(dir.join("a.active.sig")).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "a.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, A_OVERLAY.as_bytes());
    fs::remove_dir(dir.join("a.active.sig")).unwrap();
    // No-op with --out writes canon(a) and keeps stdout empty.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "a.active",
            "--out",
            "out.active",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert_eq!(
        fs::read(dir.join("out.active")).unwrap(),
        A_OVERLAY.as_bytes()
    );
    // Whitespace/order-variant semantically-equal unsigned inputs are a
    // non-noop merge and refuse E032 (no byte-identical no-op).
    let comment_variant = A_OVERLAY.replace("\noperations", "\n# comment\noperations");
    write_file(dir, "variant1.active", &comment_variant);
    // Same fields and operations in a different authored order: still
    // semantically equal, but the bytes differ, so it is a non-noop.
    let reordered = "overlay_version = 1\noverlay_kind = \"authored\"\noperations = [\n  { kind = \"map_put\", path = \"a\", value = 1, agent = \"agent-a\", counter = 1 }\n]\nagents = [\"agent-a\"]\n";
    write_file(dir, "variant2.active", reordered);
    for other in ["variant1.active", "variant2.active"] {
        let out = run_cli(dir, &["overlay", "merge", "a.active", other]);
        assert_eq_code_message(&out, 1, "E032");
        assert!(out.stdout.is_empty());
    }
    // Every apply including empty requires signed authorised input: an
    // unsigned empty apply is E032; the signed empty overlay is a clean
    // no-op with base unchanged and empty report bytes.
    write_file(dir, "doc.active", "a = 0\n");
    let empty = write_file(dir, "empty.active", EMPTY_OVERLAY);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "empty.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E032"], "unsigned empty apply");
    sign_file(&key, "empty.active", &empty);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "empty.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":0}\n");
    assert_eq!(out.stderr, b"{\"conflicts\":[]}\n");
    let _ = a;
}

// 16
#[test]
fn crdt_conflict_report_sorted_redacted() {
    let temp = fresh_temp();
    let dir = &temp.path;
    let key = make_key(dir, "k", "k1");
    write_file(
        dir,
        "keys.toml",
        &keys_file(&[(
            "k1",
            &key.public,
            Some(&["agent-a", "agent-b", "agent-xabx"]),
        )]),
    );
    let source = overlay_src(
        &["agent-a", "agent-b", "agent-xabx"],
        &[
            // path a: mixed kinds, losers sorted (agent, counter)
            op_lww("a", "\"x\"", "agent-a", 2),
            op_map_put("a", "1", "agent-b", 1),
            op_lww("a", "\"w\"", "agent-b", 3),
            // path b
            op_map_put("b", "2", "agent-a", 1),
            op_map_put("b", "3", "agent-b", 2),
            // path xabx: agent, path, and value all contain material "ab"
            op_map_put("xabx", "\"xabx\"", "agent-xabx", 3),
            op_map_put("xabx", "9", "agent-b", 4),
            // path xabx2: a second path that redacts to the same spelling
            op_map_put("xabx2", "\"xabx\"", "agent-xabx", 5),
            op_map_put("xabx2", "9", "agent-b", 6),
            // union material from the runtime seed "ab"
            op_map_put("s", "secret.env(\"LP33_AB\")", "agent-b", 7),
        ],
    );
    let overlay = write_file(dir, "ov.active", &source);
    sign_file(&key, "ov.active", &overlay);
    write_file(dir, "doc.active", "a = 0\nb = 0\nxabx = 0\nxabx2 = 0\n");
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "ov.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "out.json",
            "--report",
            "rep.json",
        ],
        &[("LP33_AB", "ab")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
    let result = fs::read(dir.join("out.json")).unwrap();
    assert_eq!(
        result,
        b"{\"a\":\"w\",\"b\":3,\"s\":\"***SECRET***\",\"xabx\":9,\"xabx2\":9}\n"
    );
    let report = fs::read(dir.join("rep.json")).unwrap();
    let expected = r#"{"conflicts":[{"path":"a","discarded":[{"agent":"agent-a","counter":2,"kind":"lww_set","value":"\"x\""},{"agent":"agent-b","counter":1,"kind":"map_put","value":"1"}]},{"path":"b","discarded":[{"agent":"agent-a","counter":1,"kind":"map_put","value":"2"}]},{"path":"***SECRET***","discarded":[{"agent":"***SECRET***","counter":3,"kind":"map_put","value":"***SECRET***"}]},{"path":"***SECRET***","discarded":[{"agent":"***SECRET***","counter":5,"kind":"map_put","value":"***SECRET***"}]}]}"#;
    assert_eq!(
        report,
        format!("{expected}\n").as_bytes(),
        "got {}",
        String::from_utf8_lossy(&report)
    );
    let report_text = String::from_utf8(report).unwrap();
    assert!(!report_text.contains("ab"), "short secret leaked");
    assert!(!report_text.contains("xabx"), "raw field leaked");

    // Empty report is exactly 17 bytes, to --report or stderr.
    let clean = write_file(
        dir,
        "clean.active",
        &overlay_src(&["agent-a"], &[op_map_put("a", "1", "agent-a", 1)]),
    );
    sign_file(&key, "clean.active", &clean);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "clean.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "out2.json",
            "--report",
            "empty.json",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        fs::read(dir.join("empty.json")).unwrap(),
        b"{\"conflicts\":[]}\n"
    );
    assert_eq!(fs::read(dir.join("empty.json")).unwrap().len(), 17);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "clean.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stderr, b"{\"conflicts\":[]}\n");

    // Authored arithmetic is never folded: the loser value is exactly
    // "1 + 2" in the report bytes.
    let unfolded = write_file(
        dir,
        "unfolded.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_map_put("p", "1 + 2", "agent-a", 1),
                op_map_put("p", "9", "agent-a", 2),
            ],
        ),
    );
    sign_file(&key, "unfolded.active", &unfolded);
    write_file(dir, "unfolded-doc.active", "p = 0\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "unfolded.active",
            "unfolded-doc.active",
            "--trust-keys",
            "keys.toml",
            "--report",
            "unfolded-report.json",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"p\":9}\n");
    let report = fs::read(dir.join("unfolded-report.json")).unwrap();
    let report_text = String::from_utf8_lossy(&report);
    assert!(report_text.contains("\"value\":\"1 + 2\""), "{report_text}");
    assert!(!report_text.contains("\"value\":\"3\""), "{report_text}");

    // Report bytes are success-only: a refusal leaves a pre-existing
    // report and --out byte-identical and emits no report bytes.
    let bad = write_file(
        dir,
        "bad.active",
        &overlay_src(&["agent-a"], &[op_lww("a", "\"bad\"", "agent-a", 1)]),
    );
    sign_file(&key, "bad.active", &bad);
    write_file(dir, "schema.active", "schema = { a = Int }\na = 0\n");
    fs::write(dir.join("sentinel-report.json"), b"sentinel-report").unwrap();
    fs::write(dir.join("sentinel-out.json"), b"sentinel-out").unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "bad.active",
            "schema.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "sentinel-out.json",
            "--report",
            "sentinel-report.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        fs::read(dir.join("sentinel-report.json")).unwrap(),
        b"sentinel-report"
    );
    assert_eq!(
        fs::read(dir.join("sentinel-out.json")).unwrap(),
        b"sentinel-out"
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains("{\"conflicts\""));

    // merge --report is a usage error (exit 2) and writes no report.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "clean.active",
            "clean.active",
            "--report",
            "merge-report.json",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(!dir.join("merge-report.json").exists());
}

// 20
#[test]
fn crdt_apply_authorities_and_secret_env() {
    let temp = fresh_temp();
    let dir = &temp.path;
    let key = make_key(dir, "k", "k1");
    write_file(
        dir,
        "keys.toml",
        &keys_file(&[("k1", &key.public, Some(&["agent-a", "agent-b"]))]),
    );
    let a = write_file(dir, "a.active", A_OVERLAY);
    let b = write_file(dir, "b.active", B_OVERLAY);
    sign_file(&key, "a.active", &a);
    sign_file(&key, "b.active", &b);
    write_file(dir, "doc.active", "a = 0\n");

    // Authority matrix: apply = evaluate (+ apply iff --out/--report).
    let out = run_cli(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":1}\n");
    assert_eq!(out.stderr, b"{\"conflicts\":[]}\n");
    for extra in [vec!["--out", "out.json"], vec!["--report", "rep.json"]] {
        let mut args = vec![
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ];
        args.extend(extra);
        let out = run_cli(dir, &args);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            out.stderr,
            b"[Error] E049: capability 'apply' is not granted\n"
        );
        assert!(!dir.join("out.json").exists());
        assert!(!dir.join("rep.json").exists());
    }
    for caps in ["inspect", "apply"] {
        let out = run_cli(
            dir,
            &[
                "--capability",
                caps,
                "overlay",
                "apply",
                "a.active",
                "doc.active",
                "--trust-keys",
                "keys.toml",
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            out.stderr,
            b"[Error] E049: capability 'evaluate' is not granted\n"
        );
    }
    // Merge: inspect (+ apply iff --out).
    let out = run_cli(
        dir,
        &[
            "--capability",
            "inspect",
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.starts_with(b"overlay_version = 1\n"));
    let out = run_cli(
        dir,
        &[
            "--capability",
            "inspect",
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "m.active",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stderr,
        b"[Error] E049: capability 'apply' is not granted\n"
    );
    assert!(!dir.join("m.active").exists());
    let out = run_cli(
        dir,
        &[
            "--capability",
            "apply",
            "overlay",
            "merge",
            "a.active",
            "a.active",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stderr,
        b"[Error] E049: capability 'inspect' is not granted\n"
    );
    // Invalid --capability is the live line before any file read.
    let out = run_cli(
        dir,
        &[
            "--capability",
            "bogus",
            "overlay",
            "apply",
            "no-such-overlay",
            "no-such-doc",
            "--trust-keys",
            "no-such-keys",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("invalid --capability:"), "{text}");
    assert!(!text.contains("cannot read"), "{text}");
    assert!(!text.contains("E049"), "{text}");
    // Reached base secret locator without read-secrets is E049, with the
    // planted value nowhere.
    write_file(
        dir,
        "base-reached.active",
        "b = secret.env(\"LP33_CLI_PIN\")\n",
    );
    let empty = write_file(dir, "empty-base-reached.active", EMPTY_OVERLAY);
    sign_file(&key, "empty-base-reached.active", &empty);
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "empty-base-reached.active",
            "base-reached.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"[Error] E049: ***SECRET***\n");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("planted"));

    // Secret environment semantics.
    let secret_overlay = write_file(
        dir,
        "secret.active",
        &overlay_src(
            &["agent-a"],
            &[op_map_put(
                "a",
                "secret.env(\"LP33_CLI_PIN\")",
                "agent-a",
                1,
            )],
        ),
    );
    sign_file(&key, "secret.active", &secret_overlay);
    write_file(dir, "plain.active", "x = 0\n");
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "secret.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":\"***SECRET***\",\"x\":0}\n");
    assert_eq!(out.stderr, b"{\"conflicts\":[]}\n");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("planted"));
    // Missing variable: empty Secret, marker only, no diagnostic.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "secret.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":\"***SECRET***\",\"x\":0}\n");
    assert_eq!(out.stderr, b"{\"conflicts\":[]}\n");
    // Reached locator without read-secrets: E049, no secret read; the
    // pre-union no-profile suppression applies.
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "secret.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"[Error] E049: ***SECRET***\n");
    // With read-secrets granted it succeeds.
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "--capability",
            "read-secrets",
            "overlay",
            "apply",
            "secret.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(0));
    // Missing base wins over the overlay read-secrets gate (base parse is
    // before overlay evaluation; read-secrets is not up-front).
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "secret.active",
            "missing-doc.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"[Error] E017: ***SECRET***\n");

    // Ordinary env reads use the hermetic empty snapshot.
    write_file(dir, "ordinary.active", "a = env.LP33_CLI_PIN\n");
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "secret.active",
            "ordinary.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    // secret.active's locator is reached -> E049 without read-secrets;
    // use the empty signed overlay instead.
    assert_eq!(out.status.code(), Some(1));
    let empty = write_file(dir, "empty.active", EMPTY_OVERLAY);
    sign_file(&key, "empty.active", &empty);
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "empty.active",
            "ordinary.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":null}\n");

    // Same-name ordinary read beside a secret locator sees Null: schema
    // `a = Null` validates, proving the ordinary read never saw the
    // planted string.
    write_file(
        dir,
        "both.active",
        "schema = { a = Null }\na = env.LP33_CLI_PIN\nb = secret.env(\"LP33_CLI_PIN\")\n",
    );
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "empty.active",
            "both.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = utf8(&out.stdout);
    assert!(stdout.contains("\"b\":\"***SECRET***\""), "{stdout}");
    assert!(!stdout.contains("planted"), "{stdout}");

    // Secret copied through a let binding is redacted via the seeds.
    write_file(
        dir,
        "letcopy.active",
        "let s = secret.env(\"LP33_CLI_PIN\")\na = s\n",
    );
    // Interpolated secret-derived text is redacted via the same seeds
    // (the whole interpolation renders the marker).
    write_file(
        dir,
        "interp.active",
        "let s = secret.env(\"LP33_CLI_PIN\") == \"ab\"\na = \"pre ${s} post\"\n",
    );
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "empty.active",
            "interp.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"{\"a\":\"***SECRET***\"}\n");
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "empty.active",
            "letcopy.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":\"***SECRET***\"}\n");

    // Unreached locators need no read-secrets: inactive profile arm and
    // undemanded binding arm.
    write_file(
        dir,
        "profile.active",
        "active_profile = \"prod\"\nprofile \"prod\" { v = 1 }\nprofile \"dev\" { v = secret.env(\"LP33_CLI_PIN\") }\na = 0\n",
    );
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "empty.active",
            "profile.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"a\":0"), "{stdout}");
    assert!(stdout.contains("\"v\":1"), "{stdout}");
    assert!(!stdout.contains("planted"), "{stdout}");
    write_file(
        dir,
        "unused.active",
        "let unused = secret.env(\"LP33_CLI_PIN\")\na = 0\n",
    );
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "empty.active",
            "unused.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":0}\n");
    write_file(
        dir,
        "unused-env.active",
        "let unused = env.LP33_CLI_PIN\na = 0\n",
    );
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "empty.active",
            "unused-env.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"{\"a\":0}\n");

    // A secret locator in a losing operation and in a tombstoned
    // operation is still evaluated (whole overlay): without read-secrets
    // it is E049 with the planted value nowhere; with read-secrets the
    // apply succeeds and the loser's authored report value stays the
    // locator source, never the planted value.
    let loser_secret = write_file(
        dir,
        "losersecret.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "secret.env(\"LP33_CLI_PIN\")", "agent-a", 1),
                op_map_put("a", "1", "agent-a", 2),
            ],
        ),
    );
    sign_file(&key, "losersecret.active", &loser_secret);
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "losersecret.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"[Error] E049: ***SECRET***\n");
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "losersecret.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"{\"a\":1,\"x\":0}\n");
    let report = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        report.contains("secret.env(\\\"LP33_CLI_PIN\\\")"),
        "{report}"
    );
    assert!(!report.contains("planted"), "{report}");
    let tomb_secret = write_file(
        dir,
        "tombsecret.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "secret.env(\"LP33_CLI_PIN\")", "agent-a", 1),
                op_remove("a", "agent-a", 2, &[("agent-a", 1)]),
            ],
        ),
    );
    sign_file(&key, "tombsecret.active", &tomb_secret);
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "tombsecret.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"[Error] E049: ***SECRET***\n");
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "tombsecret.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "planted-secret-value")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"{\"x\":0}\n");
    assert_eq!(out.stderr, b"{\"conflicts\":[]}\n");

    // Ordinary env.NAME in the overlay is shape E058 non-closed and never
    // demands read-secrets; pre-union suppression emits the marker line.
    let env_over = write_file(
        dir,
        "envover.active",
        &overlay_src(
            &["agent-a"],
            &[op_map_put("a", "env.LP33_CLI_PIN", "agent-a", 1)],
        ),
    );
    sign_file(&key, "envover.active", &env_over);
    let out = run_cli_env(
        dir,
        &[
            "--capability",
            "evaluate",
            "overlay",
            "apply",
            "envover.active",
            "plain.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_CLI_PIN", "ab")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"[Error] E058: ***SECRET***\n");

    // Predicate material sub-cases: lww/guess, nested table, array index,
    // and gset arm; results identical across PIN values, PIN nowhere.
    let pred_overlay = write_file(
        dir,
        "pred.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_map_put(
                    "guess",
                    "secret.env(\"LP33_CLI_PIN\") == \"ab\"",
                    "agent-a",
                    1,
                ),
                op_map_put(
                    "cfg",
                    "{ ok = secret.env(\"LP33_CLI_PIN\") == \"ab\", plain = 1 }",
                    "agent-a",
                    2,
                ),
                op_map_put(
                    "arr",
                    "[secret.env(\"LP33_CLI_PIN\") == \"ab\", 1]",
                    "agent-a",
                    3,
                ),
                op_gset("g", "secret.env(\"LP33_CLI_PIN\") == \"ab\"", "agent-a", 4),
            ],
        ),
    );
    sign_file(&key, "pred.active", &pred_overlay);
    write_file(dir, "predbase.active", "g = [null]\nz = 0\n");
    let mut outputs = Vec::new();
    for pin in ["ab", "xy"] {
        let out = run_cli_env(
            dir,
            &[
                "overlay",
                "apply",
                "pred.active",
                "predbase.active",
                "--trust-keys",
                "keys.toml",
            ],
            &[("LP33_CLI_PIN", pin)],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(pin));
        outputs.push(out.stdout);
    }
    assert_eq!(outputs[0], outputs[1]);
    assert_eq!(
        outputs[0],
        b"{\"arr\":[\"***SECRET***\",1],\"cfg\":{\"ok\":\"***SECRET***\",\"plain\":1},\"g\":[null,\"***SECRET***\"],\"guess\":\"***SECRET***\",\"z\":0}\n"
    );
    // lww_set winner arm and gset arms on bases [null], [true], [false],
    // and [2] (benign 2 still emits; marker in the fixed trailing slot).
    let lww_pred = write_file(
        dir,
        "lwwpred.active",
        &overlay_src(
            &["agent-a"],
            &[op_lww(
                "winner",
                "secret.env(\"LP33_CLI_PIN\") == \"ab\"",
                "agent-a",
                1,
            )],
        ),
    );
    sign_file(&key, "lwwpred.active", &lww_pred);
    let mut lww_outputs = Vec::new();
    for pin in ["ab", "xy"] {
        let out = run_cli_env(
            dir,
            &[
                "overlay",
                "apply",
                "lwwpred.active",
                "plain.active",
                "--trust-keys",
                "keys.toml",
            ],
            &[("LP33_CLI_PIN", pin)],
        );
        assert_eq!(out.status.code(), Some(0));
        assert!(!String::from_utf8_lossy(&out.stdout).contains(pin));
        lww_outputs.push(out.stdout);
    }
    assert_eq!(lww_outputs[0], lww_outputs[1]);
    assert_eq!(lww_outputs[0], b"{\"winner\":\"***SECRET***\",\"x\":0}\n");
    let gset_pred = write_file(
        dir,
        "gsetpred.active",
        &overlay_src(
            &["agent-a"],
            &[op_gset(
                "g",
                "secret.env(\"LP33_CLI_PIN\") == \"ab\"",
                "agent-a",
                1,
            )],
        ),
    );
    sign_file(&key, "gsetpred.active", &gset_pred);
    for (base_src, expected) in [
        (
            "g = [null]\nx = 0\n",
            "{\"g\":[null,\"***SECRET***\"],\"x\":0}\n",
        ),
        (
            "g = [true]\nx = 0\n",
            "{\"g\":[true,\"***SECRET***\"],\"x\":0}\n",
        ),
        (
            "g = [false]\nx = 0\n",
            "{\"g\":[false,\"***SECRET***\"],\"x\":0}\n",
        ),
        ("g = [2]\nx = 0\n", "{\"g\":[2,\"***SECRET***\"],\"x\":0}\n"),
    ] {
        write_file(dir, "gsetbase.active", base_src);
        let mut bytes = Vec::new();
        for pin in ["ab", "xy"] {
            let out = run_cli_env(
                dir,
                &[
                    "overlay",
                    "apply",
                    "gsetpred.active",
                    "gsetbase.active",
                    "--trust-keys",
                    "keys.toml",
                ],
                &[("LP33_CLI_PIN", pin)],
            );
            assert_eq!(
                out.status.code(),
                Some(0),
                "stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!String::from_utf8_lossy(&out.stdout).contains(pin));
            bytes.push(out.stdout);
        }
        assert_eq!(bytes[0], bytes[1], "base {base_src}");
        assert_eq!(bytes[0], expected.as_bytes(), "base {base_src}");
    }

    // Winner path through an existing array index: a[0].guess renders the
    // marker under both PIN values, never the predicate's Bool.
    let index_pred = write_file(
        dir,
        "indexpred.active",
        &overlay_src(
            &["agent-a"],
            &[op_map_put(
                "a[0].guess",
                "secret.env(\"LP33_CLI_PIN\") == \"ab\"",
                "agent-a",
                1,
            )],
        ),
    );
    sign_file(&key, "indexpred.active", &index_pred);
    write_file(dir, "indexbase.active", "a = [{ guess = 0, keep = 1 }]\n");
    let mut index_outputs = Vec::new();
    for pin in ["ab", "xy"] {
        let out = run_cli_env(
            dir,
            &[
                "overlay",
                "apply",
                "indexpred.active",
                "indexbase.active",
                "--trust-keys",
                "keys.toml",
            ],
            &[("LP33_CLI_PIN", pin)],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(pin));
        index_outputs.push(out.stdout);
    }
    assert_eq!(index_outputs[0], index_outputs[1]);
    assert_eq!(
        index_outputs[0],
        b"{\"a\":[{\"guess\":\"***SECRET***\",\"keep\":1}]}\n"
    );

    // Base material paths are retained under a benign overlay overwrite
    // (fail-closed): both the base secret and a base material predicate
    // still render only as the marker.
    let benign_over = write_file(
        dir,
        "benign-over.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_map_put("s", "\"benign\"", "agent-a", 1),
                op_map_put("p", "true", "agent-a", 2),
            ],
        ),
    );
    sign_file(&key, "benign-over.active", &benign_over);
    write_file(
        dir,
        "base-material.active",
        "s = secret.env(\"LP33_CLI_PIN\")\np = secret.env(\"LP33_CLI_PIN\") == \"ab\"\n",
    );
    let mut material_outputs = Vec::new();
    for pin in ["ab", "xy"] {
        let out = run_cli_env(
            dir,
            &[
                "overlay",
                "apply",
                "benign-over.active",
                "base-material.active",
                "--trust-keys",
                "keys.toml",
            ],
            &[("LP33_CLI_PIN", pin)],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(pin));
        material_outputs.push(out.stdout);
    }
    assert_eq!(material_outputs[0], material_outputs[1]);
    assert_eq!(
        material_outputs[0],
        b"{\"p\":\"***SECRET***\",\"s\":\"***SECRET***\"}\n"
    );

    // Separate strict node budgets with separate accountants: base and
    // overlay each spend over half the 100,000 strict node budget while
    // staying under it; the combined node total exceeds the limit. Wall
    // clock is disabled here only to keep debug-build timing deterministic;
    // every node ceiling stays strict.
    let strict_nodes = active_core::Budget {
        max_nodes: 100_000,
        max_wall_ms: active_core::eval::UNLIMITED,
        ..active_core::Budget::strict()
    };
    let engine_for_budget = || {
        let mut engine = active_core::Engine::hermetic();
        engine.resilient = false;
        engine.capabilities = active_core::CapabilitySet::all();
        engine.budget = strict_nodes;
        engine
    };
    let array_of_ones = |count: usize| format!("[{}]", vec!["1"; count].join(", "));
    let base_src = format!("a = {}\n", array_of_ones(50_001));
    let base_module =
        active_core::parser::parse(&base_src, "budget-base.active").expect("parse budget base");
    let overlay_src = format!(
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  {{ kind = \"map_put\", path = \"b\", value = {}, agent = \"agent-a\", counter = 1 }}\n]\n",
        array_of_ones(50_001)
    );
    let parsed_overlay = active_core::overlay::parse_and_validate_overlay(
        &overlay_src,
        "budget-overlay.active",
        active_core::parser::ParseOptions::default(),
    )
    .expect("parse budget overlay");
    let base_engine = engine_for_budget();
    let overlay_engine = engine_for_budget();
    let combined = active_core::Engine::evaluate_overlay_apply(
        &base_engine,
        &base_module,
        &overlay_engine,
        &parsed_overlay.module,
        &parsed_overlay.overlay,
    );
    assert!(
        combined.error.is_none(),
        "separate node accountants must both fit: {:?}",
        combined.error.as_ref().map(|e| e.code())
    );
    assert!(combined.result.is_some());
    assert!(base_module.arena.len() > 50_000 && base_module.arena.len() < 100_000);
    assert!(
        parsed_overlay.module.arena.len() > 50_000 && parsed_overlay.module.arena.len() < 100_000
    );
    assert!(base_module.arena.len() + parsed_overlay.module.arena.len() > 100_000);
    // Either side alone over the full strict node budget trips X001.
    let big_base_src = format!("a = {}\n", array_of_ones(100_001));
    let big_base = active_core::parser::parse(&big_base_src, "budget-big-base.active")
        .expect("parse big base");
    let tiny_overlay_src = "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = []\n";
    let tiny_overlay = active_core::overlay::parse_and_validate_overlay(
        tiny_overlay_src,
        "budget-tiny.active",
        active_core::parser::ParseOptions::default(),
    )
    .expect("parse tiny overlay");
    let base_over = active_core::Engine::evaluate_overlay_apply(
        &base_engine,
        &big_base,
        &overlay_engine,
        &tiny_overlay.module,
        &tiny_overlay.overlay,
    );
    assert_eq!(
        base_over.error.as_ref().map(|e| e.code()).as_deref(),
        Some("X001")
    );
    let tiny_base = active_core::parser::parse("x = 0\n", "budget-tiny-base.active").unwrap();
    let big_overlay_src = format!(
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  {{ kind = \"map_put\", path = \"b\", value = {}, agent = \"agent-a\", counter = 1 }}\n]\n",
        array_of_ones(100_001)
    );
    let big_overlay = active_core::overlay::parse_and_validate_overlay(
        &big_overlay_src,
        "budget-big-overlay.active",
        active_core::parser::ParseOptions::default(),
    )
    .expect("parse big overlay");
    let overlay_over = active_core::Engine::evaluate_overlay_apply(
        &base_engine,
        &tiny_base,
        &overlay_engine,
        &big_overlay.module,
        &big_overlay.overlay,
    );
    assert_eq!(
        overlay_over.error.as_ref().map(|e| e.code()).as_deref(),
        Some("X001")
    );
}

fn utf8(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("utf8 stdout")
}

// 22
#[test]
fn crdt_error_precedence_total() {
    let temp = fresh_temp();
    let dir = &temp.path;
    let key = make_key(dir, "k", "k1");
    write_file(
        dir,
        "keys.toml",
        &keys_file(&[(
            "k1",
            &key.public,
            Some(&["agent-a", "agent-b", "agent-xabx"]),
        )]),
    );
    let a = write_file(dir, "a.active", A_OVERLAY);
    let b = write_file(dir, "b.active", B_OVERLAY);
    sign_file(&key, "a.active", &a);
    sign_file(&key, "b.active", &b);
    write_file(dir, "doc.active", "a = 0\n");
    let shape_bad = write_file(
        dir,
        "lshape.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = []\nextra = 1\n",
    );
    let _ = shape_bad;
    write_file(
        dir,
        "rshape.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = []\nother = 2\n",
    );
    write_file(dir, "parse_bad.active", "overlay_version = = 1\n");
    write_file(dir, "include_bad.active", "include \"missing.active\"\n");
    write_file(
        dir,
        "badtrust.toml",
        &format!(
            "[[keys]]\nid = \"k1\"\npublic = \"{}\"\nextra = 1\n",
            key.public
        ),
    );

    // 1. clap usage exit 2 beats everything.
    let out = run_cli(
        dir,
        &[
            "overlay", "merge", "a.active", "b.active", "--report", "r.json",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!dir.join("r.json").exists());
    // Clap usage beats an invalid capability name.
    let out = run_cli(
        dir,
        &[
            "--capability",
            "bogus",
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--report",
            "r.json",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!dir.join("r.json").exists());

    // 2. invalid --capability exit 1 before authorities or file reads.
    let out = run_cli(
        dir,
        &[
            "--capability",
            "bogus",
            "overlay",
            "merge",
            "missing1",
            "missing2",
        ],
    );
    assert_eq_code_message(&out, 1, "invalid --capability:");
    // The invalid capability beats the missing apply authority, and no
    // output is attempted.
    let out = run_cli(
        dir,
        &[
            "--capability",
            "evaluate",
            "--capability",
            "bogus",
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "apply-cap-out.json",
        ],
    );
    assert_eq_code_message(&out, 1, "invalid --capability:");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!text.contains("E049"), "{text}");
    assert!(!dir.join("apply-cap-out.json").exists());

    // 3. secondary authorities before sandbox.
    let out = run_cli(
        dir,
        &[
            "--capability",
            "inspect",
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
            "--sandbox-closure",
            "missing-closure.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stderr,
        b"[Error] E049: capability 'evaluate' is not granted\n"
    );

    // 4. sandbox flag-drop/not-closure-wired before aliasing, and it never
    // loads a manifest.
    let before = fs::read(&a).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--out",
            "a.active",
            "--sandbox-closure",
            "missing-closure.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("not closure-wired"), "{text}");
    assert!(!text.contains("aliases"), "{text}");
    assert_eq!(fs::read(&a).unwrap(), before);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
            "--sandbox-closure",
            "missing-closure.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("does not silently drop `--trust-keys`"),
        "{text}"
    );

    // 5. aliasing before any file read (absent input paths).
    let out = run_cli(
        dir,
        &[
            "overlay", "merge", "missing1", "missing2", "--out", "missing1",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stderr,
        b"Error: refusing aliased output path: --out aliases left input\n"
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "missing1",
            "missing2",
            "--trust-keys",
            "keys.toml",
            "--out",
            "missing1",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stderr,
        b"Error: refusing aliased output path: --out aliases overlay input\n"
    );

    // 6. plain IO read roles; base read is E017 (suppressed pre-union).
    let out = run_cli(dir, &["overlay", "merge", "missing1", "b.active"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"Error: cannot read left input\n");
    let out = run_cli(dir, &["overlay", "merge", "a.active", "missing2"]);
    assert_eq!(out.stderr, b"Error: cannot read right input\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "missing1",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.stderr, b"Error: cannot read overlay input\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "missing-doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"[Error] E017: ***SECRET***\n");
    // A shape-bad overlay beats the missing base: E058, nothing written.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "lshape.active",
            "missing-doc.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "lshape-out.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"[Error] E058: ***SECRET***\n");
    assert!(!dir.join("lshape-out.json").exists());
    // Schema-path E058 is shape-layer and precedes signature verification:
    // an unsigned schema-path overlay is E058, never E032.
    let schema_path_overlay = write_file(
        dir,
        "schemapath.active",
        &overlay_src(&["agent-a"], &[op_map_put("schema.x", "1", "agent-a", 1)]),
    );
    let _ = schema_path_overlay;
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "schemapath.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "schemapath-out.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"[Error] E058: ***SECRET***\n");
    assert!(!dir.join("schemapath-out.json").exists());
    // A non-UTF-8 overlay input is a read failure at the same slot: the
    // roles-only plain line, never a path-echoing E017.
    fs::write(dir.join("badutf8.active"), [0xff, 0xfe, 0x00]).unwrap();
    let out = run_cli(dir, &["overlay", "merge", "badutf8.active", "missing2"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"Error: cannot read left input\n");
    let out = run_cli(dir, &["overlay", "merge", "a.active", "badutf8.active"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"Error: cannot read right input\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "badutf8.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"Error: cannot read overlay input\n");

    // 7. parse own codes (left then right) before shape; includes are E015.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "lshape.active",
            "parse_bad.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let codes = stderr_codes(&out.stderr);
    assert!(
        !codes.contains("E058"),
        "parse code must beat shape: {codes:?}"
    );
    assert!(!codes.is_empty());
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "parse_bad.active",
            "rshape.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert!(!stderr_codes(&out.stderr).contains("E058"));
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "include_bad.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E015"], "include disabled");

    // 8. shape E058 left then right, with fallback file naming.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "lshape.active",
            "rshape.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_code_set(&out.stderr, &["E058"], "left shape first");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("extra"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "rshape.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E058"], "right shape");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("other"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Root fields are judged before agents entries: a missing operations
    // field beats a duplicate agent, and an extra root field beats a
    // malformed agents entry.
    write_file(
        dir,
        "missingops.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\", \"agent-a\"]\n",
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "missingops.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("missing root field `operations`"),
        "root field before agents entries: {text}"
    );
    write_file(
        dir,
        "extrabad.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [1]\noperations = []\nextra = 1\n",
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "extrabad.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("extra root field `extra`"),
        "extra root field before agents entries: {text}"
    );

    // 9. trust order: shape before trust; trust before no-op; malformed
    // trust refuses no-op; valid trust does not read sidecars for no-op.
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "lshape.active",
            "b.active",
            "--trust-keys",
            "badtrust.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E058"], "shape before trust");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "a.active",
            "--trust-keys",
            "badtrust.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E032"], "malformed trust noop");

    // 10. sidecar sequence: role/version E039 beats revoked/unknown/
    // expiry/signature; revoked E038; unknown E032; expired E037;
    // malformed expires E032; mismatch E032.
    let role_sidecar = sign_bytes_with(
        &key,
        &SignBinding {
            path: "a.active",
            role: Some("reader"),
            version: None,
            expires: None,
        },
        A_OVERLAY.as_bytes(),
    );
    let role_file = write_file(dir, "role.active", A_OVERLAY);
    fs::write(sidecar_path_for(&role_file), &role_sidecar).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "role.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E039"], "role/version overlay sidecar");
    // Expired/revoked/unknown/mismatch each with normal overlay sidecar.
    let revoked = format!(
        "revoked = [\"k1\"]\n{}",
        keys_file(&[("k1", &key.public, Some(&["agent-a"]))])
    );
    write_file(dir, "revoked.toml", &revoked);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "revoked.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E038"], "revoked");
    let unknown_sidecar = fs::read_to_string(sidecar_path_for(&a))
        .unwrap()
        .replace("kid = \"k1\"", "kid = \"ghost\"");
    fs::write(sidecar_path_for(&a), &unknown_sidecar).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E032"], "unknown kid");
    // Restore a.active signature.
    sign_file(&key, "a.active", &a);
    let expired_sidecar = sign_bytes_with(
        &key,
        &SignBinding {
            path: "a.active",
            role: None,
            version: None,
            expires: Some("2020-01-01"),
        },
        A_OVERLAY.as_bytes(),
    );
    fs::write(sidecar_path_for(&a), &expired_sidecar).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E037"], "expired");
    let malformed_expires = expired_sidecar.replace("2020-01-01", "bad-date");
    fs::write(sidecar_path_for(&a), &malformed_expires).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E032"], "malformed expires");
    let mismatch = expired_sidecar.replace("2020-01-01", "2999-01-01");
    fs::write(sidecar_path_for(&a), &mismatch).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E032"], "signature mismatch");
    sign_file(&key, "a.active", &a);

    // 11. authorisation after signatures: an unsigned right input is E032
    // even when the left is authorised and the right claims unauthorised
    // agents; both signed then E059.
    let unauth = write_file(
        dir,
        "unauth.active",
        &overlay_src(&["agent-xabx"], &[op_map_put("x", "1", "agent-xabx", 1)]),
    );
    write_file(
        dir,
        "keys_no_x.toml",
        &keys_file(&[("k1", &key.public, Some(&["agent-a", "agent-b"]))]),
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "unauth.active",
            "--trust-keys",
            "keys_no_x.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E032"], "signature before auth");
    sign_file(&key, "unauth.active", &unauth);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "unauth.active",
            "--trust-keys",
            "keys_no_x.toml",
        ],
    );
    assert_code_set(&out.stderr, &["E059"], "auth after signature");

    // 12. merge semantic order: dot conflict before observed-dot validity.
    let conflict_left = write_file(
        dir,
        "cl.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "1", "agent-a", 1),
                op_gset("g", "1", "agent-a", 2),
            ],
        ),
    );
    sign_file(&key, "cl.active", &conflict_left);
    let conflict_right = write_file(
        dir,
        "cr.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "2", "agent-a", 1),
                op_remove("g", "agent-a", 3, &[("agent-a", 2)]),
            ],
        ),
    );
    sign_file(&key, "cr.active", &conflict_right);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "cl.active",
            "cr.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("dot conflict"), "{text}");

    // 13. E058 first-failure ordering and renderer refusal redaction.
    // Agents entry control beats payload renderer refusal.
    let agent_ctrl = write_file(
        dir,
        "agentctrl.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"bad\u{1}agent\"]\noperations = [\n  { kind = \"map_put\", path = \"a\", value = \"x\u{1}\", agent = \"bad\u{1}agent\", counter = 1 }\n]\n"
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "agentctrl.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("agents entry"), "{text}");
    assert!(!text.contains("overlay operation"), "{text}");
    let _ = agent_ctrl;
    // Observed agent control beats an earlier-sorted payload refusal.
    let observed_ctrl = write_file(
        dir,
        "obsctrl.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"map_put\", path = \"a\", value = \"x\u{1}\", agent = \"agent-a\", counter = 1 },\n  { kind = \"map_remove\", path = \"z\", agent = \"agent-a\", counter = 2, observed = [{ agent = \"bad\u{1}obs\", counter = 1 }] }\n]\n"
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "obsctrl.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("observed agent"), "{text}");
    let _ = observed_ctrl;
    // Operation agent control (not a member) beats payload refusal.
    let op_agent_ctrl = write_file(
        dir,
        "opagentctrl.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"map_put\", path = \"a\", value = \"x\u{1}\", agent = \"bad\u{1}op\", counter = 1 }\n]\n"
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "opagentctrl.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("operation agent"), "{text}");
    let _ = op_agent_ctrl;
    // Renderer refusals sorted by path: path a before path b.
    let sorted_refusals = write_file(
        dir,
        "sortedref.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\", \"agent-b\"]\noperations = [\n  { kind = \"map_put\", path = \"b\", value = \"x\u{1}\", agent = \"agent-a\", counter = 1 },\n  { kind = \"map_put\", path = \"a\", value = \"y\u{2}\", agent = \"agent-b\", counter = 2 }\n]\n"
    );
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "sortedref.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("path 'a'"), "{text}");
    let _ = sorted_refusals;

    // Apply renderer refusal with agent/path xabx and a stored H003
    // warning: pre-union no-profile suppression emits stored warning then
    // exactly the marker line; ab/xabx/condition/counter nowhere.
    let apply_refusal = write_file(
        dir,
        "applyref.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"xabx\"]\noperations = [\n  { kind = \"map_put\", path = \"w\", value = { a = 1 b = 2 }, agent = \"xabx\", counter = 1 },\n  { kind = \"map_put\", path = \"xabx\", value = \"x\u{1}\", agent = \"xabx\", counter = 7 }\n]\n"
    );
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "applyref.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_PIN", "ab")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"[Warning] H003: ***SECRET***\n[Error] E058: ***SECRET***\n",
        "got {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = apply_refusal;

    // Merge renderer refusal with secret "ab" in the merge profile: the
    // naming is emitted with xabx as x***SECRET***x and ab nowhere else.
    let mref_left = write_file(
        dir,
        "l.active",
        "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"xabx\"]\noperations = [\n  { kind = \"map_put\", path = \"xabx\", value = \"x\u{1}\", agent = \"xabx\", counter = 3 }\n]\n"
    );
    let mref_right = write_file(
        dir,
        "r.active",
        &overlay_src(
            &["agent-a"],
            &[op_map_put("r", "secret(\"ab\")", "agent-a", 1)],
        ),
    );
    let _ = (mref_left, mref_right);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "l.active",
            "r.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("x***SECRET***x"), "{text}");
    assert!(!text.contains("ab"), "short secret leaked: {text}");

    // 14. apply order: overlay evaluation refusal before tombstone
    // validity; tombstone validity before winner terminal; semantic E058
    // before schema T-codes; schema before write IO; write IO last.
    let eval_first = write_file(
        dir,
        "evalfirst.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_gset("b", "secret.env(\"LP33_PIN\")", "agent-a", 1),
                op_remove("a", "agent-a", 2, &[("agent-a", 1)]),
            ],
        ),
    );
    sign_file(&key, "evalfirst.active", &eval_first);
    write_file(dir, "bval.active", "a = 0\nb = []\n");
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "evalfirst.active",
            "bval.active",
            "--trust-keys",
            "keys.toml",
        ],
        &[("LP33_PIN", "secret-value")],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("secret-gset"), "{text}");
    assert!(text.contains("path 'b'"), "{text}");

    let tombstone_first = write_file(
        dir,
        "tombfirst.active",
        &overlay_src(
            &["agent-a"],
            &[
                op_gset("b", "1", "agent-a", 1),
                op_remove("a", "agent-a", 2, &[("agent-a", 1)]),
            ],
        ),
    );
    sign_file(&key, "tombfirst.active", &tombstone_first);
    write_file(dir, "scalarb.active", "a = 0\nb = 0\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "tombfirst.active",
            "scalarb.active",
            "--trust-keys",
            "keys.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("observed-dot-kind"), "{text}");
    assert!(!text.contains("gset path"), "{text}");

    // Semantic E058 beats schema T-codes; schema T-codes beat write IO;
    // write IO is last.
    write_file(dir, "schema.active", "schema = { a = Int }\na = 0\n");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "tombfirst.active",
            "schema.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "missing-dir/out.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("observed-dot-kind"));
    let bad_schema_overlay = write_file(
        dir,
        "badschema.active",
        &overlay_src(&["agent-a"], &[op_lww("a", "\"bad\"", "agent-a", 1)]),
    );
    sign_file(&key, "badschema.active", &bad_schema_overlay);
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "badschema.active",
            "schema.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "missing-dir/out.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("T002"), "{text}");
    assert!(!text.contains("cannot write"), "{text}");
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "missing-dir/out.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"Error: cannot write --out\n");
    // A directory --out is a write IO refusal.
    fs::create_dir(dir.join("outdir")).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "doc.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "outdir",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"Error: cannot write --out\n");

    // Hardlink alias refusal at the CLI: exit 1, empty stdout, the exact
    // one-line stderr naming the first failing pair, every byte
    // identical, and no temp file left behind.
    let hard_out = dir.join("hard-out.active");
    let _ = fs::remove_file(&hard_out);
    fs::hard_link(&a, &hard_out).unwrap();
    let a_before = fs::read(&a).unwrap();
    let hard_before = fs::read(&hard_out).unwrap();
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "hard-out.active",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"Error: refusing aliased output path: --out aliases left input\n"
    );
    assert_eq!(fs::read(&a).unwrap(), a_before);
    assert_eq!(fs::read(&hard_out).unwrap(), hard_before);
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp-"), "temp left behind: {name}");
    }
    fs::remove_file(&hard_out).unwrap();

    // Plain IO secret-path sub-cases: an unreadable overlay and an
    // unwritable --out at xabx paths with secret ab material; the exact
    // role line in its slot (stored diagnostics first where ruled), and
    // ab, xabx, the supplied path, and OS error text nowhere.
    write_file(
        dir,
        "warn-xabx.active",
        "active_profile = \"xabx\"\na = secret.env(\"LP33_PIN\")\n",
    );
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "xabx-missing.active",
            "warn-xabx.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "xabx-out.json",
            "--report",
            "xabx-report.json",
        ],
        &[("LP33_PIN", "ab")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"Error: cannot read overlay input\n");
    assert!(!dir.join("xabx-out.json").exists());
    assert!(!dir.join("xabx-report.json").exists());
    let out = run_cli_env(
        dir,
        &[
            "overlay",
            "apply",
            "a.active",
            "warn-xabx.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "xabx-missing-dir/out.json",
        ],
        &[("LP33_PIN", "ab")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("x***SECRET***x"), "{text}");
    assert!(text.ends_with("Error: cannot write --out\n"), "{text}");
    assert!(!text.contains("ab"), "{text}");
    assert!(!text.contains("xabx"), "{text}");
    assert!(!text.contains("xabx-missing-dir"), "{text}");
    assert!(!dir.join("xabx-missing-dir").exists());
    let out = run_cli(
        dir,
        &[
            "overlay",
            "merge",
            "a.active",
            "b.active",
            "--trust-keys",
            "keys.toml",
            "--out",
            "xabx-missing-dir/merged.active",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"Error: cannot write --out\n");
    assert!(!dir.join("xabx-missing-dir").exists());
}

fn assert_eq_code_message(out: &Output, code: i32, needle: &str) {
    assert_eq!(out.status.code(), Some(code));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains(needle), "stderr={text}");
}
