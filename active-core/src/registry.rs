//! L-P31: content-addressed config registry and transparency log.
//!
//! A config version is its shipped `content_hash` over the canonical,
//! redacted, payload-free tree (`spec/reproducibility.md` §3). This module
//! gives that address a store and an append-only log, and nothing else:
//!
//! - a **file-backed registry**: `blobs/<hex>` holds the canonical bytes
//!   of one addressed tree; `log.jsonl` holds publication events;
//! - a **hash-chained log** entry per publication (`seq`, `address`,
//!   optional logical `name`, `publisher`, Unix `time`, `prev`, `hash`,
//!   and a detached Ed25519 signature over the canonical body, reusing
//!   the shipped `sign` model rather than a parallel one);
//! - **verification**: the bytes must hash to the address, the entry for
//!   the address must be included in a chain that recomputes cleanly, and
//!   an optional trusted-key set authenticates the publisher;
//! - a **consumer policy** (`registry_policy` in the consumer's own
//!   document): refused supersession, publisher allow-list, and a
//!   signature requirement, always with the documented `E052` refusal.
//!
//! The registry records. It never evaluates, never decides policy, and is
//! never the only copy of a config. v1 is single-writer by construction:
//! the operator owns the log's signing key and the storage; readers are
//! unauthenticated and can verify everything the log claims.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::eval::Engine;
use crate::ir::{Module, Node, Value};
use crate::secret::{SecretProfile, SecretRedactor};
use crate::sign::{self, SignBinding, TrustedKeys, VerifyFailure};
use ed25519_dalek::SigningKey;

/// The only log format this build writes or accepts.
pub const LOG_VERSION: u32 = 1;
/// The `prev` spelling of the first entry.
pub const GENESIS: &str = "genesis";
/// Longest address text (`sha256:` plus 64 hex digits).
pub const ADDRESS_BYTES: usize = 7 + 64;
/// One log line is bounded; a hostile registry cannot exhaust memory.
pub const MAX_ENTRY_BYTES: usize = 64 * 1024;
/// A stored config is a whole canonical tree; this bound keeps one
/// fetch from exhausting memory while leaving normal documents room.
pub const MAX_PAYLOAD_BYTES: usize = 64 << 20;
/// Entries read from a registry are bounded for the same reason.
pub const MAX_LOG_ENTRIES: usize = 100_000;
/// Total log bytes read for verification; a hostile registry cannot
/// force an unbounded read.
pub const MAX_LOG_BYTES: u64 = 256 * 1024 * 1024;
/// Longest logical name accepted on the command line.
pub const MAX_NAME_BYTES: usize = 256;

/// A validated config address: `sha256:<64 lowercase hex>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(String);

impl Address {
    /// Parse an address, normalising the hex to lowercase. Anything but
    /// the shipped `sha256:` spelling with 64 hex digits is refused.
    pub fn parse(text: &str) -> Result<Self, String> {
        let hex = text
            .strip_prefix("sha256:")
            .ok_or_else(|| "a config address is `sha256:<64 lowercase hex>`".to_string())?;
        if hex.len() != 64
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || hex.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err("a config address is `sha256:<64 lowercase hex>`".to_string());
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The bare 64-hex digest, used as the blob file name.
    pub fn hex(&self) -> &str {
        &self.0["sha256:".len()..]
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The canonical bytes of an addressed value: the same writer
/// `content_hash` hashes (sorted keys, G13 floats, no blob payloads).
pub fn canonical_bytes(value: &Value) -> Vec<u8> {
    let stripped = crate::convert::strip_blob_payloads(value);
    crate::envelope::canonical_json(&crate::convert::value_to_json(&stripped)).into_bytes()
}

/// One publishable config version: its address and canonical bytes.
#[derive(Debug, Clone)]
pub struct Payload {
    pub address: Address,
    pub bytes: Vec<u8>,
}

/// The publish payload under the same canonicalisation the lock and the
/// audit use: materialise blobs when the engine normally strips them,
/// redact with the effective profile, strip payloads, then hash.
///
/// `seeds` must come from the same evaluation as `value`.
pub fn canonical_payload(
    module: &Module,
    engine: &Engine,
    value: &Value,
    seeds: &SecretRedactor,
) -> Result<Payload, String> {
    let has_blobs = module
        .arena
        .iter()
        .any(|node| matches!(node, Node::ContentAddressed { .. }));
    let redacted = if has_blobs && !engine.materialise_blobs {
        let mut canonical_engine = engine.clone();
        canonical_engine.materialise_blobs = true;
        canonical_engine.taint_probe = true;
        canonical_engine.budget = crate::eval::canonical_budget(&canonical_engine.budget);
        let (value, _, seeds) = canonical_engine
            .evaluate_with_seeds(module)
            .map_err(|e| format!("registry canonicalisation failed: {e}"))?;
        let profile = SecretProfile::for_engine(module, &canonical_engine, &seeds);
        if profile.truncated() {
            return Err(
                "secret analysis hit its bounds; refusing to publish a document whose benign \
                 values may be redacted"
                    .to_string(),
            );
        }
        crate::convert::redact_value(&profile, &value)
    } else {
        let profile = SecretProfile::for_engine(module, engine, seeds);
        if profile.truncated() {
            return Err(
                "secret analysis hit its bounds; refusing to publish a document whose benign \
                 values may be redacted"
                    .to_string(),
            );
        }
        crate::convert::redact_value(&profile, value)
    };
    let value = redacted.as_value();
    let address = Address::parse(&crate::provenance::content_hash(value))?;
    let bytes = canonical_bytes(value);
    // The address and the stored bytes are two views of one canonical
    // string; a mismatch here would make fetch unverifiable.
    if sha256_hex(&bytes) != address.hex() {
        return Err("canonical address and canonical bytes disagree".to_string());
    }
    Ok(Payload { address, bytes })
}

/// One publication event. `hash` covers the canonical body (every field
/// except `hash` and `signature`); `signature` is the shipped detached
/// sidecar over those same bytes, bound to `registry/<address>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogEntry {
    pub log_version: u32,
    pub seq: u64,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub publisher: String,
    pub time: u64,
    pub prev: String,
    pub hash: String,
    pub signature: String,
}

impl LogEntry {
    /// The canonical body that both `hash` and `signature` cover.
    pub fn body(&self) -> Vec<u8> {
        let mut map = serde_json::Map::new();
        map.insert(
            "log_version".to_string(),
            serde_json::json!(self.log_version),
        );
        map.insert("seq".to_string(), serde_json::json!(self.seq));
        map.insert("address".to_string(), serde_json::json!(self.address));
        if let Some(name) = &self.name {
            map.insert("name".to_string(), serde_json::json!(name));
        }
        map.insert("publisher".to_string(), serde_json::json!(self.publisher));
        map.insert("time".to_string(), serde_json::json!(self.time));
        map.insert("prev".to_string(), serde_json::json!(self.prev));
        crate::envelope::canonical_json(&serde_json::Value::Object(map)).into_bytes()
    }

    /// The chain hash of this entry's body.
    pub fn expected_hash(&self) -> String {
        format!("sha256:{}", sha256_hex(&self.body()))
    }

    /// The identity path a publisher's signature binds.
    pub fn signing_path(address: &str) -> String {
        format!("registry/{address}")
    }

    fn line(&self) -> Result<Vec<u8>, String> {
        let value =
            serde_json::to_value(self).map_err(|e| format!("cannot serialise a log entry: {e}"))?;
        let mut bytes = crate::envelope::canonical_json(&value).into_bytes();
        bytes.push(b'\n');
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err("log entry exceeds the size bound".to_string());
        }
        Ok(bytes)
    }
}

/// A signer for publication: the shipped key id, secret key, and the
/// publisher label recorded in the entry.
pub struct Signer<'a> {
    pub key: &'a SigningKey,
    pub kid: String,
}

/// A draft entry before the registry assigns `seq`, `prev`, `hash`, and
/// the signature.
pub struct Draft<'a> {
    pub address: &'a Address,
    pub name: Option<&'a str>,
    pub time: u64,
}

/// One file-backed registry rooted at a directory.
#[derive(Debug, Clone)]
pub struct Registry {
    root: PathBuf,
}

impl Registry {
    /// Open (or create) a registry directory. `create` is true for
    /// publish and false for read-only commands, so a typo cannot create
    /// an empty registry while pretending to fetch.
    pub fn open(root: &Path, create: bool) -> Result<Self, String> {
        if create {
            std::fs::create_dir_all(root.join("blobs"))
                .map_err(|e| format!("cannot create registry {}: {e}", root.display()))?;
            let log = root.join("log.jsonl");
            if !log.exists() {
                std::fs::write(&log, b"")
                    .map_err(|e| format!("cannot create {}: {e}", log.display()))?;
            }
        } else {
            if !root.is_dir() {
                return Err(format!("registry {} is not a directory", root.display()));
            }
            if !root.join("log.jsonl").is_file() {
                return Err(format!("registry {} has no log.jsonl", root.display()));
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn blob_path(&self, address: &Address) -> PathBuf {
        self.root.join("blobs").join(address.hex())
    }

    fn log_path(&self) -> PathBuf {
        self.root.join("log.jsonl")
    }

    /// Store canonical bytes under their address. An existing file must
    /// hold the identical bytes; a different payload at the same address
    /// is corruption, never an overwrite.
    pub fn put(&self, address: &Address, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(format!("{address}: payload exceeds the size bound"));
        }
        if sha256_hex(bytes) != address.hex() {
            return Err(format!(
                "bytes do not hash to {address}; refusing to store them"
            ));
        }
        let path = self.blob_path(address);
        match std::fs::metadata(&path) {
            Ok(metadata) => {
                if metadata.len() != bytes.len() as u64 {
                    return Err(format!(
                        "registry holds different bytes for {address}; refusing to overwrite"
                    ));
                }
                use std::io::Read;
                let file = std::fs::File::open(&path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                let mut existing = Vec::with_capacity(bytes.len());
                file.take(bytes.len() as u64 + 1)
                    .read_to_end(&mut existing)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                if existing == bytes {
                    return Ok(());
                }
                return Err(format!(
                    "registry holds different bytes for {address}; refusing to overwrite"
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("cannot inspect {}: {error}", path.display()));
            }
        }
        write_atomic_file(&path, bytes)
    }

    /// Read the canonical bytes for an address. The size is refused from
    /// metadata BEFORE allocating, and the read itself is capped, so a
    /// hostile multi-GB file cannot exhaust memory.
    pub fn get(&self, address: &Address) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let path = self.blob_path(address);
        let metadata = std::fs::metadata(&path)
            .map_err(|e| format!("cannot fetch {address} from {}: {e}", path.display()))?;
        if metadata.len() > MAX_PAYLOAD_BYTES as u64 {
            return Err(format!("{address}: stored bytes exceed the size bound"));
        }
        let file = std::fs::File::open(&path)
            .map_err(|e| format!("cannot fetch {address} from {}: {e}", path.display()))?;
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_PAYLOAD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot fetch {address} from {}: {e}", path.display()))?;
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(format!("{address}: stored bytes exceed the size bound"));
        }
        Ok(bytes)
    }

    /// Read and verify the whole chain. Any parse, version, sequence,
    /// link, or hash defect is a hard refusal naming the sequence.
    pub fn entries(&self) -> Result<Vec<LogEntry>, String> {
        let metadata = std::fs::metadata(self.log_path())
            .map_err(|e| format!("cannot read {}: {e}", self.log_path().display()))?;
        if metadata.len() > MAX_LOG_BYTES {
            return Err("log exceeds the byte bound".to_string());
        }
        use std::io::Read;
        let mut text = String::new();
        std::fs::File::open(self.log_path())
            .map_err(|e| format!("cannot read {}: {e}", self.log_path().display()))?
            .take(MAX_LOG_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read {}: {e}", self.log_path().display()))?;
        if text.len() as u64 > MAX_LOG_BYTES {
            return Err("log exceeds the byte bound".to_string());
        }
        let mut entries: Vec<LogEntry> = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.len() > MAX_ENTRY_BYTES {
                return Err(format!("log entry {} exceeds the size bound", index + 1));
            }

            let entry: LogEntry = serde_json::from_str(line)
                .map_err(|e| format!("log entry {} is malformed: {e}", index + 1))?;
            Address::parse(&entry.address).map_err(|e| format!("log entry {}: {e}", index + 1))?;
            if !sign::valid_kid(&entry.publisher) {
                return Err(format!(
                    "log entry {} has an invalid publisher id",
                    index + 1
                ));
            }
            if let Some(name) = &entry.name {
                validate_name(name).map_err(|e| format!("log entry {}: {e}", index + 1))?;
            }
            let canonical = crate::envelope::canonical_json(
                &serde_json::to_value(&entry)
                    .map_err(|e| format!("log entry {} is malformed: {e}", index + 1))?,
            );
            if canonical != line {
                return Err(format!(
                    "log entry {} is not canonical JSON; the v1 binding is one canonical entry per line",
                    index + 1
                ));
            }
            if entry.log_version != LOG_VERSION {
                return Err(format!(
                    "log entry {} has log_version {}; this build reads {LOG_VERSION}",
                    index + 1,
                    entry.log_version
                ));
            }
            if entry.seq != index as u64 {
                return Err(format!(
                    "log entry {} claims seq {}; the chain is broken",
                    index + 1,
                    entry.seq
                ));
            }
            let expected_prev = if index == 0 {
                GENESIS.to_string()
            } else {
                entries[index - 1].hash.clone()
            };
            if entry.prev != expected_prev {
                return Err(format!(
                    "log entry {} does not chain to the previous entry",
                    index + 1
                ));
            }
            if entry.hash != entry.expected_hash() {
                return Err(format!(
                    "log entry {} does not match its own hash; the log was rewritten",
                    index + 1
                ));
            }
            entries.push(entry);
            if entries.len() > MAX_LOG_ENTRIES {
                return Err("log exceeds the entry bound".to_string());
            }
        }
        Ok(entries)
    }

    /// Append one publication event. This re-reads and re-verifies the
    /// chain first, so a broken log is never extended. v1 is
    /// single-writer: the operator controls the storage and the key.
    pub fn append(&self, draft: Draft<'_>, signer: &Signer<'_>) -> Result<LogEntry, String> {
        let entries = self.entries()?;
        let seq = entries.len() as u64;
        let prev = entries
            .last()
            .map(|entry| entry.hash.clone())
            .unwrap_or_else(|| GENESIS.to_string());
        if let Some(name) = draft.name {
            validate_name(name)?;
        }
        let mut entry = LogEntry {
            log_version: LOG_VERSION,
            seq,
            address: draft.address.to_string(),
            name: draft.name.map(str::to_string),
            publisher: signer.kid.clone(),
            time: draft.time,
            prev,
            hash: String::new(),
            signature: String::new(),
        };
        let body = entry.body();
        let signing_path = LogEntry::signing_path(&entry.address);
        let binding = SignBinding::path_only(&signing_path);
        entry.signature = sign::sign_bytes(signer.key, &signer.kid, &binding, &body)?;
        entry.hash = entry.expected_hash();
        let line = entry.line()?;
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path())
            .map_err(|e| format!("cannot open {}: {e}", self.log_path().display()))?;
        file.write_all(&line)
            .map_err(|e| format!("cannot append to {}: {e}", self.log_path().display()))?;
        file.sync_data()
            .map_err(|e| format!("cannot flush {}: {e}", self.log_path().display()))?;
        Ok(entry)
    }

    /// The newest entry naming `address` (inclusion's positive answer).
    pub fn latest_for_address<'a>(entries: &'a [LogEntry], address: &str) -> Option<&'a LogEntry> {
        entries
            .iter()
            .filter(|entry| entry.address == address)
            .max_by_key(|entry| entry.seq)
    }

    /// The newest entry for one logical name.
    pub fn latest_for_name<'a>(entries: &'a [LogEntry], name: &str) -> Option<&'a LogEntry> {
        entries
            .iter()
            .filter(|entry| entry.name.as_deref() == Some(name))
            .max_by_key(|entry| entry.seq)
    }
}

/// A consumer-side policy declared in the consumer's own document under
/// `registry_policy`. Every field is optional; an absent policy imposes
/// nothing beyond the two integrity checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub max_superseded_days: Option<u64>,
    pub allowed_publishers: Option<Vec<String>>,
    pub require_signature: bool,
}

impl Policy {
    /// Read `registry_policy` from an evaluated consumer document.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        let Value::Table(root) = value else {
            return Err("the policy document must evaluate to a table".to_string());
        };
        let Some(policy) = root.get("registry_policy") else {
            return Err("the policy document has no `registry_policy` table".to_string());
        };
        let Value::Table(policy) = policy else {
            return Err("`registry_policy` must be a table".to_string());
        };
        let mut out = Policy::default();
        if let Some(days) = policy.get("max_superseded_days") {
            let Value::Int(days) = days else {
                return Err("`registry_policy.max_superseded_days` must be an integer".to_string());
            };
            if *days < 0 {
                return Err(
                    "`registry_policy.max_superseded_days` must not be negative".to_string()
                );
            }
            out.max_superseded_days = Some(*days as u64);
        }
        if let Some(publishers) = policy.get("allowed_publishers") {
            let Value::Array(items) = publishers else {
                return Err("`registry_policy.allowed_publishers` must be an array".to_string());
            };
            let mut names = Vec::with_capacity(items.len());
            for item in items {
                let Value::String(name) = item else {
                    return Err(
                        "`registry_policy.allowed_publishers` entries must be strings".to_string(),
                    );
                };
                names.push(name.clone());
            }
            out.allowed_publishers = Some(names);
        }
        if let Some(required) = policy.get("require_signature") {
            let Value::Bool(required) = required else {
                return Err("`registry_policy.require_signature` must be a boolean".to_string());
            };
            out.require_signature = *required;
        }
        Ok(out)
    }

    /// Apply the policy to one inclusion-positive fetch. `now` is Unix
    /// seconds; the caller supplies it so tests are deterministic.
    pub fn check(&self, entries: &[LogEntry], address: &str, now: u64) -> Result<(), String> {
        let mine = Registry::latest_for_address(entries, address)
            .ok_or_else(|| format!("{address} is not in the log"))?;
        if let Some(allowed) = &self.allowed_publishers {
            if !allowed.iter().any(|name| name == &mine.publisher) {
                return Err(format!(
                    "publisher '{}' is not in the consumer's allowed list",
                    mine.publisher
                ));
            }
        }
        if let (Some(days), Some(name)) = (self.max_superseded_days, mine.name.as_deref()) {
            if let Some(latest) = Registry::latest_for_name(entries, name) {
                if latest.seq > mine.seq {
                    let age = now.saturating_sub(latest.time);
                    if age > days.saturating_mul(86_400) {
                        return Err(format!(
                            "{address} (name '{name}') was superseded {} second(s) ago by entry \
                             {}; the consumer allows at most {days} day(s)",
                            age, latest.seq
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// One rule for a logical config name, used when writing and when
/// reading a log so a crafted entry cannot smuggle control characters
/// into a diagnostic.
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.len() > MAX_NAME_BYTES {
        return Err("logical name exceeds the size bound".to_string());
    }
    if name.trim().is_empty() {
        return Err("logical name must not be blank".to_string());
    }
    if name.chars().any(char::is_control) {
        return Err("logical name must not contain control characters".to_string());
    }
    Ok(())
}

/// Atomically write `bytes` to `path`: an unpredictable, exclusively
/// created temporary file in the same directory, flushed, then renamed.
/// `create_new` refuses a pre-existing symlink or hard link, so a
/// predictable name cannot be used to overwrite a victim (L-P31 review).
pub fn write_atomic_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    for attempt in 0..32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.subsec_nanos())
            .unwrap_or(0);
        let temp = parent.join(format!(
            ".{name}.tmp-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(mut file) => {
                file.write_all(bytes)
                    .map_err(|e| format!("cannot write {}: {e}", temp.display()))?;
                file.sync_all()
                    .map_err(|e| format!("cannot flush {}: {e}", temp.display()))?;
                drop(file);
                return std::fs::rename(&temp, path).map_err(|e| {
                    let _ = std::fs::remove_file(&temp);
                    format!("cannot write {}: {e}", path.display())
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!("cannot create {}: {error}", temp.display()));
            }
        }
    }
    Err("cannot create a temporary output file".to_string())
}

/// Verify the signature on the newest entry for `address` against a
/// trusted-key set. Returns the key id on success.
pub fn verify_entry_signature(
    entry: &LogEntry,
    trusted: &TrustedKeys,
) -> Result<String, VerifyFailure> {
    let path = LogEntry::signing_path(&entry.address);
    let kid = sign::verify_bytes(
        "registry log entry",
        &path,
        &entry.body(),
        &entry.signature,
        trusted,
    )?;
    // A valid signature by an allowed key does not authenticate the
    // entry's claimed publisher: the sidecar names its own kid. Require
    // the two to agree, or an attacker-signed entry could claim any
    // allow-listed publisher (L-P31 review).
    if kid != entry.publisher {
        return Err(VerifyFailure {
            code: "E032",
            message: format!(
                "registry log entry {} claims publisher '{}' but is signed by key '{}'",
                entry.seq, entry.publisher, kid
            ),
        });
    }
    Ok(kid)
}

/// Compare the log's current head with a previously recorded one. A
/// stateless verifier cannot tell a truncated log from a shorter history;
/// a consumer that recorded a head can, and must pass it.
pub fn verify_head(entries: &[LogEntry], expected: &str) -> Result<(), String> {
    if expected == GENESIS {
        return if entries.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "log head is {}, not the recorded genesis",
                entries
                    .last()
                    .map(|entry| entry.hash.as_str())
                    .unwrap_or(GENESIS)
            ))
        };
    }
    let expected = Address::parse(expected)?;
    let head = entries
        .last()
        .map(|entry| entry.hash.as_str())
        .unwrap_or(GENESIS);
    if head != expected.as_str() {
        return Err(format!(
            "log head is {head}, not the recorded {expected}; the history was rewritten or truncated"
        ));
    }
    Ok(())
}

/// Read a trusted-keys file for registry signatures.
pub fn load_trusted_keys(path: &Path) -> Result<TrustedKeys, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read trusted keys {}: {e}", path.display()))?;
    sign::load_trusted_keys(&text)
}

/// Load a publisher's secret key file.
pub fn load_secret_key(path: &Path) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read key {}: {e}", path.display()))?;
    sign::load_secret_key(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine_and_module(source: &str) -> (Engine, Module, Value, SecretRedactor, Payload) {
        let module = crate::parse(source, "registry").expect("parse");
        let engine = Engine::new();
        let (value, _, seeds) = engine.evaluate_with_seeds(&module).expect("evaluate");
        let payload =
            canonical_payload(&module, &engine, &value, &seeds).expect("canonical payload");
        (engine, module, value, seeds, payload)
    }

    fn key() -> (SigningKey, String) {
        let signing = sign::generate_secret_key().expect("key");
        let public = sign::public_hex(&signing.verifying_key());
        (signing, public)
    }

    #[test]
    fn the_address_is_the_content_hash_and_the_bytes_hash_to_it() {
        let module = crate::parse("a = 1\nb = \"x\"\n", "registry").expect("parse");
        let engine = Engine::new();
        let (value, _, seeds) = engine.evaluate_with_seeds(&module).expect("evaluate");
        let payload =
            canonical_payload(&module, &engine, &value, &seeds).expect("canonical payload");
        assert_eq!(
            payload.address.as_str(),
            crate::provenance::content_hash(&value)
        );
        assert_eq!(sha256_hex(&payload.bytes), payload.address.hex());
        assert_eq!(
            Address::parse(payload.address.as_str()).unwrap(),
            payload.address
        );
    }

    #[test]
    fn put_get_round_trips_and_refuses_a_different_payload() {
        let (_engine, _module, _value, _seeds, payload) = engine_and_module("a = 1\n");
        let root =
            std::env::temp_dir().join(format!("active-registry-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        registry.put(&payload.address, &payload.bytes).expect("put");
        assert_eq!(registry.get(&payload.address).expect("get"), payload.bytes);
        let wrong = b"{\"a\":2}".to_vec();
        assert!(registry.put(&payload.address, &wrong).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_broken_link_or_hash_is_refused() {
        let (_engine, _module, _value, _seeds, payload) = engine_and_module("a = 1\n");
        let (signing, _public) = key();
        let root =
            std::env::temp_dir().join(format!("active-registry-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        registry.put(&payload.address, &payload.bytes).expect("put");
        let signer = Signer {
            key: &signing,
            kid: "publisher".to_string(),
        };
        let first = registry
            .append(
                Draft {
                    address: &payload.address,
                    name: Some("svc"),
                    time: 10,
                },
                &signer,
            )
            .expect("append");
        assert_eq!(first.prev, GENESIS);
        assert_eq!(first.hash, first.expected_hash());
        let text = std::fs::read_to_string(root.join("log.jsonl")).expect("read");
        let tampered = text.replace(&first.hash, &"0".repeat(69));
        std::fs::write(root.join("log.jsonl"), tampered).expect("write");
        assert!(registry.entries().is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_entry_signature_verifies_against_the_bound_path() {
        let (_engine, _module, _value, _seeds, payload) = engine_and_module("a = 1\n");
        let (signing, public) = key();
        let root =
            std::env::temp_dir().join(format!("active-registry-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        let signer = Signer {
            key: &signing,
            kid: "publisher".to_string(),
        };
        let entry = registry
            .append(
                Draft {
                    address: &payload.address,
                    name: None,
                    time: 10,
                },
                &signer,
            )
            .expect("append");
        // The shipped trust file is a `[[keys]]` array of id/public.
        let trust_text = format!("[[keys]]\nid = \"publisher\"\npublic = \"{public}\"\n");
        let trusted = sign::load_trusted_keys(&trust_text).expect("trust");
        let kid = verify_entry_signature(&entry, &trusted).expect("signature");
        assert_eq!(kid, "publisher");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn put_refuses_a_payload_over_the_bound_and_whitespace_log_lines_are_refused() {
        let root =
            std::env::temp_dir().join(format!("active-registry-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        let mut oversized = vec![b'a'; MAX_PAYLOAD_BYTES + 1];
        let address = Address::parse(&format!("sha256:{}", sha256_hex(&oversized))).expect("addr");
        assert!(registry.put(&address, &oversized).is_err());
        oversized.clear();
        // A whitespace-only line is not a canonical entry.
        std::fs::write(root.join("log.jsonl"), "   \n").expect("write");
        assert!(registry.entries().is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn oversized_whitespace_log_lines_and_crafted_fields_are_refused() {
        let root =
            std::env::temp_dir().join(format!("active-registry-craft-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        // A whitespace-only line over the entry bound is refused, not
        // skipped as an empty line.
        let long_blank = format!("{}\n", " ".repeat(MAX_ENTRY_BYTES + 1));
        std::fs::write(root.join("log.jsonl"), long_blank).expect("write");
        assert!(registry.entries().is_err());
        // A crafted entry with a malformed address, publisher, or name is
        // refused at read time, not echoed into a diagnostic.
        for (address, publisher, name) in [
            ("not-an-address".to_string(), "ops".to_string(), None),
            (
                format!("sha256:{}", "a".repeat(64)),
                "bad\npublisher".to_string(),
                None,
            ),
            (
                format!("sha256:{}", "a".repeat(64)),
                "ops".to_string(),
                Some("bad\nname".to_string()),
            ),
        ] {
            let entry = LogEntry {
                log_version: LOG_VERSION,
                seq: 0,
                address,
                name,
                publisher,
                time: 10,
                prev: GENESIS.to_string(),
                hash: String::new(),
                signature: String::new(),
            };
            let mut value = serde_json::to_value(&entry).expect("json");
            let hash = entry.expected_hash();
            value["hash"] = serde_json::json!(hash);
            let line = format!("{}\n", crate::envelope::canonical_json(&value));
            std::fs::write(root.join("log.jsonl"), line).expect("write");
            assert!(registry.entries().is_err(), "crafted entry accepted");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn put_refuses_a_huge_existing_file_without_reading_it() {
        let bytes = b"{}".to_vec();
        let address = Address::parse(&format!("sha256:{}", sha256_hex(&bytes))).expect("address");
        let root =
            std::env::temp_dir().join(format!("active-registry-huge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        let file = std::fs::File::create(root.join("blobs").join(address.hex())).expect("create");
        file.set_len(MAX_PAYLOAD_BYTES as u64 + 1).expect("sparse");
        assert!(registry.put(&address, &bytes).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_empty_log_pins_to_genesis() {
        assert!(verify_head(&[], GENESIS).is_ok());
        assert!(verify_head(&[], &format!("sha256:{}", "a".repeat(64))).is_err());
    }

    #[test]
    fn an_oversized_stored_payload_is_refused_from_metadata() {
        let root =
            std::env::temp_dir().join(format!("active-registry-sparse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        let address = Address::parse(&format!("sha256:{}", "a".repeat(64))).expect("address");
        let file = std::fs::File::create(root.join("blobs").join(address.hex())).expect("create");
        file.set_len(MAX_PAYLOAD_BYTES as u64 + 1).expect("sparse");
        assert!(registry.get(&address).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uppercase_addresses_are_refused() {
        let upper = format!("sha256:{}", "A".repeat(64));
        assert!(Address::parse(&upper).is_err());
        let lower = format!("sha256:{}", "a".repeat(64));
        assert!(Address::parse(&lower).is_ok());
    }

    #[test]
    fn non_canonical_log_lines_are_refused() {
        let (_engine, _module, _value, _seeds, payload) = engine_and_module("a = 1\n");
        let (signing, _public) = key();
        let root =
            std::env::temp_dir().join(format!("active-registry-canon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        let signer = Signer {
            key: &signing,
            kid: "publisher".to_string(),
        };
        registry
            .append(
                Draft {
                    address: &payload.address,
                    name: None,
                    time: 10,
                },
                &signer,
            )
            .expect("append");
        let line = std::fs::read_to_string(root.join("log.jsonl")).expect("log");
        let value: serde_json::Value = serde_json::from_str(line.trim()).expect("json");
        let spaced = serde_json::to_string_pretty(&value).expect("pretty");
        std::fs::write(root.join("log.jsonl"), format!("{spaced}\n")).expect("write");
        assert!(registry.entries().is_err(), "spaced JSON is not canonical");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_large_payload_round_trips_under_the_payload_bound() {
        let mut table = indexmap::IndexMap::new();
        table.insert("s".to_string(), Value::String("a".repeat(1_100_000)));
        let value = Value::Table(table);
        let address = Address::parse(&crate::provenance::content_hash(&value)).expect("address");
        let bytes = canonical_bytes(&value);
        assert_eq!(sha256_hex(&bytes), address.hex());
        let root =
            std::env::temp_dir().join(format!("active-registry-large-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let registry = Registry::open(&root, true).expect("open");
        registry.put(&address, &bytes).expect("put");
        assert_eq!(registry.get(&address).expect("get"), bytes);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_signature_by_another_key_cannot_claim_an_allowed_publisher() {
        let (_engine, _module, _value, _seeds, payload) = engine_and_module("a = 1\n");
        let (signing, public) = key();
        let root =
            std::env::temp_dir().join(format!("active-registry-claim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _registry = Registry::open(&root, true).expect("open");
        let mut entry = LogEntry {
            log_version: LOG_VERSION,
            seq: 0,
            address: payload.address.to_string(),
            name: None,
            publisher: "ops".to_string(),
            time: 10,
            prev: GENESIS.to_string(),
            hash: String::new(),
            signature: String::new(),
        };
        let body = entry.body();
        let path = LogEntry::signing_path(&entry.address);
        entry.signature =
            sign::sign_bytes(&signing, "attacker", &SignBinding::path_only(&path), &body)
                .expect("sign");
        entry.hash = entry.expected_hash();
        let trust_text = format!("[[keys]]\nid = \"attacker\"\npublic = \"{public}\"\n");
        let trusted = sign::load_trusted_keys(&trust_text).expect("trust");
        let failure = verify_entry_signature(&entry, &trusted).expect_err("mismatch");
        assert!(failure.message.contains("claims publisher"), "{failure:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_superseded_version_is_refused_after_the_grace_window() {
        let (_engine, _module, _value, _seeds, payload) = engine_and_module("a = 1\n");
        let address = payload.address.to_string();
        let entries = vec![
            LogEntry {
                log_version: 1,
                seq: 0,
                address: address.clone(),
                name: Some("svc".to_string()),
                publisher: "p".to_string(),
                time: 1_000,
                prev: GENESIS.to_string(),
                hash: String::new(),
                signature: String::new(),
            },
            LogEntry {
                log_version: 1,
                seq: 1,
                address: "sha256:".to_string() + &"1".repeat(64),
                name: Some("svc".to_string()),
                publisher: "p".to_string(),
                time: 2_000,
                prev: String::new(),
                hash: String::new(),
                signature: String::new(),
            },
        ];
        let policy = Policy {
            max_superseded_days: Some(1),
            ..Policy::default()
        };
        // Within one day of the superseding event: allowed.
        assert!(policy.check(&entries, &address, 2_000 + 86_399).is_ok());
        // More than a day after it: refused.
        assert!(policy.check(&entries, &address, 2_000 + 86_401).is_err());
        // A backdated later entry is still a supersession: log order, not
        // a claimed clock, decides.
        let backdated = vec![
            entries[0].clone(),
            LogEntry {
                time: 500,
                ..entries[1].clone()
            },
        ];
        assert!(policy.check(&backdated, &address, 500 + 86_401).is_err());
    }
}
