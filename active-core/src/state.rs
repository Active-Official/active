//! L-P17 applied-state artifact format, canonical bytes, and validation.
//!
//! This module is pure: it parses, validates, and serialises the state
//! head. The CLI layer (`state_cmd.rs`) owns evaluation, trust, lock,
//! and filesystem operations.

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::envelope;
use crate::eval::Budget;
use crate::ir::Mode;

pub const STATE_VERSION: i64 = 2;
pub const MAX_STATE_HISTORY: usize = 8;
pub const STATE_READ_CAP: u64 = 4 * 1024 * 1024;
pub const STATE_LOCK_WAIT_MS: u64 = 5_000;

pub const E048_RECORD_LINE: &str =
    "[Error] E048: secret analysis truncated; refusing to record state\n";
pub const PRUNE_WARNING_LINE: &str =
    "Warning: could not prune old state archive(s); committed state head is valid\n";

pub const TIMEOUT_LOCK_LINE: &str =
    "Error: cannot acquire state lock: held by another record after 5 s\n";
pub const ABSENT_PARENT_LOCK_LINE: &str =
    "Error: cannot acquire state lock: state head parent directory does not exist\n";
pub const LOCK_OPEN_LINE: &str =
    "Error: cannot acquire state lock: state lock file could not be opened\n";
pub const LOCK_ACQUIRE_LINE: &str =
    "Error: cannot acquire state lock: state lock could not be acquired\n";
pub const LOCK_NONREGULAR_LINE: &str =
    "Error: refusing aliased state output path: state lock is a symlink, reparse point, or non-regular file\n";
pub const HEAD_SYMLINK_LINE: &str =
    "Error: refusing aliased state output path: state head is a symlink or reparse point\n";
pub const HEAD_HARDLINK_LINE: &str =
    "Error: refusing aliased state output path: state head has multiple hard links\n";
pub const HEAD_LINK_UNKNOWN_LINE: &str =
    "Error: refusing aliased state output path: cannot prove state head has a single hard link\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Genesis,
    Apply,
    Rollback,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Genesis => "genesis",
            Reason::Apply => "apply",
            Reason::Rollback => "rollback",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub document_hash: String,
    pub evaluation: Evaluation,
    pub generation: i64,
    pub lockfile_hash: Option<String>,
    pub lockfile_path: Option<String>,
    pub reason: Reason,
    pub receipt: String,
    pub source_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub budget: Budget,
    pub budget_profile: String,
    pub env_names: Vec<String>,
    pub mode: Mode,
    pub profile: Option<String>,
    pub schema_version: Option<String>,
    pub tainted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applier {
    pub kid: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub document_hash: String,
    pub generation: i64,
    pub reason: Reason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateArtifact {
    pub applied: Applied,
    pub applier: Applier,
    pub history: Vec<HistoryEntry>,
    pub history_truncated: bool,
    pub previous_state: Option<String>,
    pub receipt_sender: Option<String>,
    pub secret_hash_allowed: bool,
    pub state_version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDefect {
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateParseError {
    Malformed(StateDefect),
}

/// A parsed state head plus the retained version/evaluation boundary
/// flag. When `version_unknown` is true the artifact carries
/// placeholder evaluation values (the caller must not use them); the
/// applier, generation, and chain fields are still valid so show can
/// judge the bound and chain steps before the version step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedState {
    pub artifact: StateArtifact,
    pub version_unknown: bool,
}

fn defect(message: impl Into<String>) -> StateParseError {
    StateParseError::Malformed(StateDefect {
        message: message.into(),
    })
}

fn is_sha256(text: &str) -> bool {
    text.len() == 7 + 64
        && text.starts_with("sha256:")
        && text[7..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn object(value: &serde_json::Value) -> Option<&serde_json::Map<String, serde_json::Value>> {
    match value {
        serde_json::Value::Object(map) => Some(map),
        _ => None,
    }
}

fn exact_keys(
    map: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), StateParseError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(defect(format!("{what}: unknown member `{key}`")));
        }
    }
    Ok(())
}

fn required<'a>(
    map: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    what: &str,
) -> Result<&'a serde_json::Value, StateParseError> {
    map.get(key)
        .ok_or_else(|| defect(format!("{what}: missing member `{key}`")))
}

fn integer(value: &serde_json::Value, what: &str) -> Result<i64, StateParseError> {
    let number = value
        .as_number()
        .ok_or_else(|| defect(format!("{what}: expected an integer")))?;
    if number.is_f64() {
        return Err(defect(format!("{what}: expected an integer")));
    }
    if let Some(unsigned) = number.as_u64() {
        if unsigned > i64::MAX as u64 {
            return Err(defect(format!("{what}: integer out of range")));
        }
        return Ok(unsigned as i64);
    }
    number
        .as_i64()
        .ok_or_else(|| defect(format!("{what}: expected an integer")))
}

fn bounded_integer(
    value: &serde_json::Value,
    min: i64,
    max: i64,
    what: &str,
) -> Result<i64, StateParseError> {
    let value = integer(value, what)?;
    if value < min || value > max {
        return Err(defect(format!("{what}: integer out of range")));
    }
    Ok(value)
}

fn string<'a>(value: &'a serde_json::Value, what: &str) -> Result<&'a str, StateParseError> {
    value
        .as_str()
        .ok_or_else(|| defect(format!("{what}: expected a string")))
}

fn nonempty_string(value: &serde_json::Value, what: &str) -> Result<String, StateParseError> {
    let text = string(value, what)?;
    if text.is_empty() {
        return Err(defect(format!("{what}: expected a non-empty string")));
    }
    Ok(text.to_string())
}

fn nullable_string(
    value: &serde_json::Value,
    what: &str,
) -> Result<Option<String>, StateParseError> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(text) if !text.is_empty() => Ok(Some(text.clone())),
        _ => Err(defect(format!(
            "{what}: expected null or a non-empty string"
        ))),
    }
}

fn boolean(value: &serde_json::Value, what: &str) -> Result<bool, StateParseError> {
    value
        .as_bool()
        .ok_or_else(|| defect(format!("{what}: expected a boolean")))
}

fn parse_budget(value: &serde_json::Value) -> Result<Budget, StateParseError> {
    let map = object(value).ok_or_else(|| defect("evaluation.budget: expected an object"))?;
    exact_keys(
        map,
        &[
            "array_len",
            "depth",
            "keys",
            "nodes",
            "total_size",
            "value_size",
            "wall_ms",
        ],
        "evaluation.budget",
    )?;
    let max_array_len = bounded_integer(
        required(map, "array_len", "evaluation.budget")?,
        1,
        i64::MAX,
        "evaluation.budget.array_len",
    )? as u64;
    let max_depth = bounded_integer(
        required(map, "depth", "evaluation.budget")?,
        1,
        i64::MAX,
        "evaluation.budget.depth",
    )? as u64;
    let max_keys = bounded_integer(
        required(map, "keys", "evaluation.budget")?,
        1,
        i64::MAX,
        "evaluation.budget.keys",
    )? as u64;
    let max_nodes = bounded_integer(
        required(map, "nodes", "evaluation.budget")?,
        1,
        i64::MAX,
        "evaluation.budget.nodes",
    )? as u64;
    let max_total_value_size = bounded_integer(
        required(map, "total_size", "evaluation.budget")?,
        1,
        i64::MAX,
        "evaluation.budget.total_size",
    )? as u64;
    let max_value_size = bounded_integer(
        required(map, "value_size", "evaluation.budget")?,
        1,
        i64::MAX,
        "evaluation.budget.value_size",
    )? as u64;
    let max_wall_ms = bounded_integer(
        required(map, "wall_ms", "evaluation.budget")?,
        1,
        i64::MAX,
        "evaluation.budget.wall_ms",
    )? as u64;
    Ok(Budget {
        max_nodes,
        max_depth,
        max_array_len,
        max_keys,
        max_wall_ms,
        max_value_size,
        max_total_value_size,
    })
}

fn parse_evaluation(value: &serde_json::Value) -> Result<Evaluation, StateParseError> {
    let map = object(value).ok_or_else(|| defect("evaluation: expected an object"))?;
    exact_keys(
        map,
        &[
            "budget",
            "budget_profile",
            "env_names",
            "mode",
            "profile",
            "schema_version",
            "tainted",
        ],
        "evaluation",
    )?;
    let budget = parse_budget(required(map, "budget", "evaluation")?)?;
    let budget_profile = nonempty_string(
        required(map, "budget_profile", "evaluation")?,
        "evaluation.budget_profile",
    )?;
    if !matches!(
        budget_profile.as_str(),
        "strict" | "data" | "agent" | "trusted"
    ) {
        return Err(defect(
            "evaluation.budget_profile: expected strict, data, agent, or trusted",
        ));
    }
    let env_names_value = required(map, "env_names", "evaluation")?;
    let env_names_array = env_names_value
        .as_array()
        .ok_or_else(|| defect("evaluation.env_names: expected an array"))?;
    let mut env_names = Vec::with_capacity(env_names_array.len());
    let mut previous: Option<&str> = None;
    for entry in env_names_array {
        let name = string(entry, "evaluation.env_names entry")?;
        if name != crate::eval::canonical_env_name(name) {
            return Err(defect(
                "evaluation.env_names: entry is not canonical uppercase",
            ));
        }
        if let Some(previous) = previous {
            if previous >= name {
                return Err(defect(
                    "evaluation.env_names: entries must be strictly sorted and unique",
                ));
            }
        }
        previous = Some(name);
        env_names.push(name.to_string());
    }
    let mode = match string(required(map, "mode", "evaluation")?, "evaluation.mode")? {
        "config" => Mode::Config,
        "data" => Mode::Data,
        _ => return Err(defect("evaluation.mode: expected config or data")),
    };
    let profile = nullable_string(
        required(map, "profile", "evaluation")?,
        "evaluation.profile",
    )?;
    let schema_version = nullable_string(
        required(map, "schema_version", "evaluation")?,
        "evaluation.schema_version",
    )?;
    let tainted = boolean(
        required(map, "tainted", "evaluation")?,
        "evaluation.tainted",
    )?;
    Ok(Evaluation {
        budget,
        budget_profile,
        env_names,
        mode,
        profile,
        schema_version,
        tainted,
    })
}

fn placeholder_evaluation() -> Evaluation {
    Evaluation {
        budget: Budget::strict(),
        budget_profile: String::new(),
        env_names: Vec::new(),
        mode: Mode::Config,
        profile: None,
        schema_version: None,
        tainted: false,
    }
}

fn parse_applied(value: &serde_json::Value) -> Result<(Applied, bool), StateParseError> {
    let map = object(value).ok_or_else(|| defect("applied: expected an object"))?;
    exact_keys(
        map,
        &[
            "document_hash",
            "evaluation",
            "generation",
            "lockfile_hash",
            "lockfile_path",
            "reason",
            "receipt",
            "source_name",
        ],
        "applied",
    )?;
    let document_hash = nonempty_string(
        required(map, "document_hash", "applied")?,
        "applied.document_hash",
    )?;
    if !is_sha256(&document_hash) {
        return Err(defect(
            "applied.document_hash: expected sha256:<64 lowercase hex>",
        ));
    }
    let mut boundary = false;
    let evaluation = match map.get("evaluation") {
        Some(value) => match object(value) {
            Some(_) => parse_evaluation(value)?,
            None => {
                boundary = true;
                placeholder_evaluation()
            }
        },
        None => {
            boundary = true;
            placeholder_evaluation()
        }
    };
    let generation = bounded_integer(
        required(map, "generation", "applied")?,
        1,
        i64::MAX,
        "applied.generation",
    )?;
    let lockfile_hash = match map.get("lockfile_hash") {
        Some(value) => {
            let hash = nonempty_string(value, "applied.lockfile_hash")?;
            if !is_sha256(&hash) {
                return Err(defect(
                    "applied.lockfile_hash: expected sha256:<64 lowercase hex>",
                ));
            }
            Some(hash)
        }
        None => None,
    };
    let lockfile_path = match map.get("lockfile_path") {
        Some(value) => Some(nonempty_string(value, "applied.lockfile_path")?),
        None => None,
    };
    if lockfile_hash.is_some() != lockfile_path.is_some() {
        return Err(defect(
            "applied.lockfile_hash and applied.lockfile_path must be present together",
        ));
    }
    let reason = match string(required(map, "reason", "applied")?, "applied.reason")? {
        "genesis" => Reason::Genesis,
        "apply" => Reason::Apply,
        "rollback" => Reason::Rollback,
        _ => {
            return Err(defect(
                "applied.reason: expected genesis, apply, or rollback",
            ))
        }
    };
    if (reason == Reason::Genesis) != (generation == 1) {
        return Err(defect("applied.reason must be genesis iff generation is 1"));
    }
    let receipt = nonempty_string(required(map, "receipt", "applied")?, "applied.receipt")?;
    if !is_sha256(&receipt) {
        return Err(defect(
            "applied.receipt: expected sha256:<64 lowercase hex>",
        ));
    }
    let source_name = nonempty_string(
        required(map, "source_name", "applied")?,
        "applied.source_name",
    )?;
    Ok((
        Applied {
            document_hash,
            evaluation,
            generation,
            lockfile_hash,
            lockfile_path,
            reason,
            receipt,
            source_name,
        },
        boundary,
    ))
}

fn parse_applier(value: &serde_json::Value) -> Result<Applier, StateParseError> {
    let map = object(value).ok_or_else(|| defect("applier: expected an object"))?;
    exact_keys(map, &["kid", "path"], "applier")?;
    Ok(Applier {
        kid: nonempty_string(required(map, "kid", "applier")?, "applier.kid")?,
        path: nonempty_string(required(map, "path", "applier")?, "applier.path")?,
    })
}

fn parse_history(
    value: &serde_json::Value,
    generation: i64,
) -> Result<(Vec<HistoryEntry>, bool), StateParseError> {
    let array = value
        .as_array()
        .ok_or_else(|| defect("history: expected an array"))?;
    let mut entries = Vec::with_capacity(array.len());
    for entry in array {
        let map = object(entry).ok_or_else(|| defect("history entry: expected an object"))?;
        exact_keys(
            map,
            &["document_hash", "generation", "reason"],
            "history entry",
        )?;
        let document_hash = nonempty_string(
            required(map, "document_hash", "history entry")?,
            "history entry.document_hash",
        )?;
        if !is_sha256(&document_hash) {
            return Err(defect(
                "history entry.document_hash: expected sha256:<64 lowercase hex>",
            ));
        }
        let entry_generation = bounded_integer(
            required(map, "generation", "history entry")?,
            0,
            i64::MAX,
            "history entry.generation",
        )?;
        let reason = match string(
            required(map, "reason", "history entry")?,
            "history entry.reason",
        )? {
            "genesis" => Reason::Genesis,
            "apply" => Reason::Apply,
            "rollback" => Reason::Rollback,
            _ => {
                return Err(defect(
                    "history entry.reason: expected genesis, apply, or rollback",
                ));
            }
        };
        if (reason == Reason::Genesis) != (entry_generation == 1) {
            return Err(defect(
                "history entry.reason must be genesis iff its generation is 1",
            ));
        }
        entries.push(HistoryEntry {
            document_hash,
            generation: entry_generation,
            reason,
        });
    }
    let expected_len =
        usize::try_from((generation.saturating_sub(1)).min(MAX_STATE_HISTORY as i64)).unwrap_or(0);
    if entries.len() != expected_len {
        return Err(defect(format!(
            "history: expected {expected_len} entries, found {}",
            entries.len()
        )));
    }
    for (index, entry) in entries.iter().enumerate() {
        let expected_generation = generation.saturating_sub(1 + index as i64);
        if entry.generation != expected_generation {
            return Err(defect(
                "history: entries must be contiguous descending generations",
            ));
        }
    }
    let expected_truncated = generation.saturating_sub(1) > MAX_STATE_HISTORY as i64;
    Ok((entries, expected_truncated))
}

fn parse_value(value: &serde_json::Value) -> Result<ParsedState, StateParseError> {
    let map = object(value).ok_or_else(|| defect("state: expected an object"))?;
    exact_keys(
        map,
        &[
            "applied",
            "applier",
            "history",
            "history_truncated",
            "previous_state",
            "receipt_sender",
            "secret_hash_allowed",
            "state_version",
        ],
        "state",
    )?;
    let state_version_value = map.get("state_version");
    let mut boundary = false;
    let state_version = match state_version_value {
        Some(serde_json::Value::Number(number)) if !number.is_f64() => match number.as_i64() {
            Some(STATE_VERSION) => STATE_VERSION,
            _ => {
                boundary = true;
                0
            }
        },
        _ => {
            boundary = true;
            0
        }
    };
    let applied_value = required(map, "applied", "state")?;
    let (applied, evaluation_boundary) = parse_applied(applied_value)?;
    let boundary = boundary || evaluation_boundary;
    let applier = parse_applier(required(map, "applier", "state")?)?;
    let (history, expected_truncated) =
        parse_history(required(map, "history", "state")?, applied.generation)?;
    let history_truncated = boolean(
        required(map, "history_truncated", "state")?,
        "state.history_truncated",
    )?;
    if history_truncated != expected_truncated {
        return Err(defect(
            "state.history_truncated disagrees with the generation",
        ));
    }
    let previous_state = match required(map, "previous_state", "state")? {
        serde_json::Value::Null => None,
        value => {
            let hash = nonempty_string(value, "state.previous_state")?;
            if !is_sha256(&hash) {
                return Err(defect(
                    "state.previous_state: expected null or sha256:<64 lowercase hex>",
                ));
            }
            Some(hash)
        }
    };
    if (applied.generation == 1) != previous_state.is_none() {
        return Err(defect(
            "state.previous_state must be null iff generation is 1",
        ));
    }
    let receipt_sender = match required(map, "receipt_sender", "state")? {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) if !text.is_empty() => Some(text.clone()),
        _ => {
            return Err(defect(
                "state.receipt_sender: expected null or a non-empty string",
            ));
        }
    };
    let secret_hash_allowed = boolean(
        required(map, "secret_hash_allowed", "state")?,
        "state.secret_hash_allowed",
    )?;
    Ok(ParsedState {
        artifact: StateArtifact {
            applied,
            applier,
            history,
            history_truncated,
            previous_state,
            receipt_sender,
            secret_hash_allowed,
            state_version,
        },
        version_unknown: boundary,
    })
}

/// Parse and validate a state head. `bytes` is the exact file content.
/// The state read cap is enforced by the caller before this function.
pub fn parse_state_bytes(bytes: &[u8]) -> Result<ParsedState, StateParseError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| defect("state: bytes are not valid UTF-8"))?;
    let value =
        parse_json_no_duplicates(text).map_err(|message| defect(format!("state: {message}")))?;
    parse_value(&value)
}

fn parse_json_no_duplicates(text: &str) -> Result<serde_json::Value, String> {
    struct NoDup(serde_json::Value);

    struct NoDupVisitor;

    impl<'de> Visitor<'de> for NoDupVisitor {
        type Value = NoDup;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
            Ok(NoDup(serde_json::Value::Bool(value)))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
            Ok(NoDup(serde_json::Value::Number(value.into())))
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
            Ok(NoDup(serde_json::Value::Number(value.into())))
        }

        fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            serde_json::Number::from_f64(value)
                .map(|number| NoDup(serde_json::Value::Number(number)))
                .ok_or_else(|| E::custom("non-finite number"))
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(NoDup(serde_json::Value::String(value.to_string())))
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
            Ok(NoDup(serde_json::Value::String(value)))
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(NoDup(serde_json::Value::Null))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(NoDup(serde_json::Value::Null))
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut values = Vec::new();
            while let Some(value) = seq.next_element::<NoDup>()? {
                values.push(value.0);
            }
            Ok(NoDup(serde_json::Value::Array(values)))
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut object = serde_json::Map::new();
            while let Some((key, value)) = map.next_entry::<String, NoDup>()? {
                if object.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate object key `{key}`"
                    )));
                }
                object.insert(key, value.0);
            }
            Ok(NoDup(serde_json::Value::Object(object)))
        }
    }

    impl<'de> Deserialize<'de> for NoDup {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_any(NoDupVisitor)
        }
    }

    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = NoDup::deserialize(&mut deserializer).map_err(|error| error.to_string())?;
    deserializer.end().map_err(|error| error.to_string())?;
    Ok(value.0)
}

fn string_value(text: &str) -> serde_json::Value {
    serde_json::Value::String(text.to_string())
}

fn hex_value(text: &str) -> serde_json::Value {
    serde_json::Value::String(text.to_string())
}

fn reason_value(reason: Reason) -> serde_json::Value {
    serde_json::Value::String(reason.as_str().to_string())
}

fn history_value(entry: &HistoryEntry) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("document_hash".into(), hex_value(&entry.document_hash));
    map.insert(
        "generation".into(),
        serde_json::Value::Number(entry.generation.into()),
    );
    map.insert("reason".into(), reason_value(entry.reason));
    serde_json::Value::Object(map)
}

fn evaluation_value(evaluation: &Evaluation) -> serde_json::Value {
    let mut budget = serde_json::Map::new();
    budget.insert(
        "array_len".into(),
        serde_json::Value::Number(evaluation.budget.max_array_len.into()),
    );
    budget.insert(
        "depth".into(),
        serde_json::Value::Number(evaluation.budget.max_depth.into()),
    );
    budget.insert(
        "keys".into(),
        serde_json::Value::Number(evaluation.budget.max_keys.into()),
    );
    budget.insert(
        "nodes".into(),
        serde_json::Value::Number(evaluation.budget.max_nodes.into()),
    );
    budget.insert(
        "total_size".into(),
        serde_json::Value::Number(evaluation.budget.max_total_value_size.into()),
    );
    budget.insert(
        "value_size".into(),
        serde_json::Value::Number(evaluation.budget.max_value_size.into()),
    );
    budget.insert(
        "wall_ms".into(),
        serde_json::Value::Number(evaluation.budget.max_wall_ms.into()),
    );
    let mut map = serde_json::Map::new();
    map.insert("budget".into(), serde_json::Value::Object(budget));
    map.insert(
        "budget_profile".into(),
        string_value(&evaluation.budget_profile),
    );
    map.insert(
        "env_names".into(),
        serde_json::Value::Array(
            evaluation
                .env_names
                .iter()
                .map(|name| string_value(name))
                .collect(),
        ),
    );
    map.insert(
        "mode".into(),
        string_value(match evaluation.mode {
            Mode::Config => "config",
            Mode::Data => "data",
        }),
    );
    map.insert(
        "profile".into(),
        match &evaluation.profile {
            Some(profile) => string_value(profile),
            None => serde_json::Value::Null,
        },
    );
    map.insert(
        "schema_version".into(),
        match &evaluation.schema_version {
            Some(version) => string_value(version),
            None => serde_json::Value::Null,
        },
    );
    map.insert(
        "tainted".into(),
        serde_json::Value::Bool(evaluation.tainted),
    );
    serde_json::Value::Object(map)
}

/// The state head as a JSON value (keys are sorted by canonical_json).
pub fn state_value(artifact: &StateArtifact) -> serde_json::Value {
    let mut applied = serde_json::Map::new();
    applied.insert(
        "document_hash".into(),
        hex_value(&artifact.applied.document_hash),
    );
    applied.insert(
        "evaluation".into(),
        evaluation_value(&artifact.applied.evaluation),
    );
    applied.insert(
        "generation".into(),
        serde_json::Value::Number(artifact.applied.generation.into()),
    );
    if let Some(hash) = &artifact.applied.lockfile_hash {
        applied.insert("lockfile_hash".into(), hex_value(hash));
    }
    if let Some(path) = &artifact.applied.lockfile_path {
        applied.insert("lockfile_path".into(), string_value(path));
    }
    applied.insert("reason".into(), reason_value(artifact.applied.reason));
    applied.insert("receipt".into(), hex_value(&artifact.applied.receipt));
    applied.insert(
        "source_name".into(),
        string_value(&artifact.applied.source_name),
    );

    let mut applier = serde_json::Map::new();
    applier.insert("kid".into(), string_value(&artifact.applier.kid));
    applier.insert("path".into(), string_value(&artifact.applier.path));

    let mut map = serde_json::Map::new();
    map.insert("applied".into(), serde_json::Value::Object(applied));
    map.insert("applier".into(), serde_json::Value::Object(applier));
    map.insert(
        "history".into(),
        serde_json::Value::Array(artifact.history.iter().map(history_value).collect()),
    );
    map.insert(
        "history_truncated".into(),
        serde_json::Value::Bool(artifact.history_truncated),
    );
    map.insert(
        "previous_state".into(),
        match &artifact.previous_state {
            Some(hash) => hex_value(hash),
            None => serde_json::Value::Null,
        },
    );
    map.insert(
        "receipt_sender".into(),
        match &artifact.receipt_sender {
            Some(sender) => string_value(sender),
            None => serde_json::Value::Null,
        },
    );
    map.insert(
        "secret_hash_allowed".into(),
        serde_json::Value::Bool(artifact.secret_hash_allowed),
    );
    map.insert(
        "state_version".into(),
        serde_json::Value::Number(artifact.state_version.into()),
    );
    serde_json::Value::Object(map)
}

/// Canonical head bytes: canonical_json + one LF.
pub fn canonical_state_bytes(artifact: &StateArtifact) -> Vec<u8> {
    let mut bytes = envelope::canonical_json(&state_value(artifact)).into_bytes();
    bytes.push(b'\n');
    bytes
}

/// Canonical bytes of an arbitrary parsed state value (used for the
/// canonical re-serialisation check).
pub fn canonical_state_value_bytes(value: &serde_json::Value) -> Vec<u8> {
    let mut bytes = envelope::canonical_json(value).into_bytes();
    bytes.push(b'\n');
    bytes
}

/// Parse JSON without duplicate-key rejection off; used to compare the
/// canonical re-serialisation of a parsed head.
pub fn parse_state_json_value(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    parse_json_no_duplicates(text)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("sha256:{}", crate::provenance::sha256_hex(bytes))
}

/// Verify the head bytes are exactly the canonical re-serialisation of
/// their parsed value.
pub fn is_canonical_state_bytes(bytes: &[u8]) -> bool {
    match parse_state_json_value(bytes) {
        Ok(value) => canonical_state_value_bytes(&value) == bytes,
        Err(_) => false,
    }
}

/// One-line stderr form for state diagnostics, matching Item 10's
/// escaped format with no path interpolation.
pub fn state_error_line(code: &str, message: &str) -> String {
    format!(
        "[Error] {code}: {}\n",
        crate::diag::escape_controls(message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_round_trip_rejects_non_canonical_and_duplicates() {
        let artifact = StateArtifact {
            applied: Applied {
                document_hash: format!("sha256:{}", "11".repeat(32)),
                evaluation: Evaluation {
                    budget: Budget::strict(),
                    budget_profile: "strict".into(),
                    env_names: vec![],
                    mode: Mode::Config,
                    profile: None,
                    schema_version: None,
                    tainted: false,
                },
                generation: 1,
                lockfile_hash: None,
                lockfile_path: None,
                reason: Reason::Genesis,
                receipt: format!("sha256:{}", "22".repeat(32)),
                source_name: "app.active".into(),
            },
            applier: Applier {
                kid: "fixture-state".into(),
                path: "app.active.state".into(),
            },
            history: vec![],
            history_truncated: false,
            previous_state: None,
            receipt_sender: None,
            secret_hash_allowed: false,
            state_version: STATE_VERSION,
        };
        let bytes = canonical_state_bytes(&artifact);
        assert!(is_canonical_state_bytes(&bytes));
        let parsed = parse_state_bytes(&bytes).expect("canonical state parses");
        assert_eq!(parsed.artifact, artifact);
        assert!(!parsed.version_unknown);
        let text = String::from_utf8(bytes).unwrap();
        let non_canonical = text.replace("\"tainted\":false", "\"tainted\": false");
        assert!(!is_canonical_state_bytes(non_canonical.as_bytes()));
        let with_space = text.replace("\"applier\":{", "\"applier\": {");
        assert!(!is_canonical_state_bytes(with_space.as_bytes()));
        let duplicate = text.replace(
            "\"state_version\":2",
            "\"state_version\":2,\"state_version\":2",
        );
        assert!(matches!(
            parse_state_bytes(duplicate.as_bytes()),
            Err(StateParseError::Malformed(_))
        ));
    }
}
