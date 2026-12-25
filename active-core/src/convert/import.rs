//! Import: JSON / YAML / TOML into Active source (C-046,
//! spec/converters.md §4). Best-effort by design: every lossy corner
//! carries a diagnostic, and the emitted source always parses.
//! Redacted `"***SECRET***"` markers import as plain strings —
//! exports are one-way, never resurrected into live secrets.

use crate::diag::{Diagnostic, Severity};
use serde_json::Value as JsonValue;
use std::collections::HashSet;

/// Active source plus import notes for JSON text. Syntax failures are
/// hard errors (the source format itself is broken).
pub fn json_text_to_active(text: &str) -> Result<(String, Vec<Diagnostic>), String> {
    let value: JsonValue =
        serde_json::from_str(text).map_err(|e| hard_error("invalid JSON", &e.to_string()))?;
    Ok(json_value_to_active(&value))
}

/// Active source plus import notes for YAML text.
pub fn yaml_text_to_active(text: &str) -> Result<(String, Vec<Diagnostic>), String> {
    let yaml: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| {
        let detail = e.to_string();
        // Duplicate mapping keys are a YAML error, and the parser
        // reports them as such. Name the policy so the split with
        // JSON (whose model cannot see duplicates, so the last
        // value wins) is documented rather than surprising
        // (LANG-B-012).
        let suffix = if detail.contains("duplicate") {
            ": duplicate mapping keys are rejected by YAML import (JSON import keeps the last value, because a JSON document model has no duplicate concept)"
        } else {
            ""
        };
        hard_error("invalid YAML", &format!("{detail}{suffix}"))
    })?;
    let mut emitter = Emitter::new();
    let value = emitter.yaml_to_json(&yaml, "");
    let (source, mut diags) = emitter.finish(&value);
    diags.sort_by(|a, b| a.code.cmp(&b.code));
    Ok((source, diags))
}

/// Active source plus import notes for TOML text.
pub fn toml_text_to_active(text: &str) -> Result<(String, Vec<Diagnostic>), String> {
    let toml: toml::Value =
        toml::from_str(text).map_err(|e| hard_error("invalid TOML", &e.to_string()))?;
    let mut emitter = Emitter::new();
    let value = emitter.toml_to_json(&toml, "");
    let (source, mut diags) = emitter.finish(&value);
    diags.sort_by(|a, b| a.code.cmp(&b.code));
    Ok((source, diags))
}

/// Hard import failure without source excerpts: format parsers echo
/// the offending line, which may contain a secret — keep the reason
/// and location (first line), withhold the rest.
fn hard_error(prefix: &str, detail: &str) -> String {
    let first = detail.lines().next().unwrap_or("").trim();
    format!("{prefix}: {first} (source excerpt withheld)")
}

/// Active source plus import notes for an already-parsed JSON value.
/// Objects become nested brace blocks; anything else wraps as
/// `value = …` with a W009 note. Always parses; lossy corners are
/// diagnosed, never silent.
pub fn json_value_to_active(v: &JsonValue) -> (String, Vec<Diagnostic>) {
    Emitter::new().finish(v)
}

/// Shared emission state: import notes in document order.
struct Emitter {
    diags: Vec<Diagnostic>,
}

impl Emitter {
    fn new() -> Self {
        Self { diags: Vec::new() }
    }

    fn finish(mut self, v: &JsonValue) -> (String, Vec<Diagnostic>) {
        let mut out = String::new();
        match v {
            JsonValue::Object(map) => {
                self.emit_block(map, &mut out, 0, "");
            }
            other => {
                self.note(
                    "W009",
                    format!("top-level {} wrapped as 'value'", Self::kind_name(other)),
                );
                let inline = self.inline(other, "value");
                out.push_str(&format!("value = {inline}\n"));
            }
        }
        (out, self.diags)
    }

    fn kind_name(v: &JsonValue) -> &'static str {
        match v {
            JsonValue::Null => "null",
            JsonValue::Bool(_) => "boolean",
            JsonValue::Number(_) => "number",
            JsonValue::String(_) => "string",
            JsonValue::Array(_) => "array",
            JsonValue::Object(_) => "object",
        }
    }

    /// A document block: scalars/arrays as `key = …` lines, objects
    /// as nested `key { … }` blocks. `path` is the dotted scope for
    /// messages; duplicate sanitized keys are last-wins with a note.
    fn emit_block(
        &mut self,
        map: &serde_json::Map<String, JsonValue>,
        out: &mut String,
        indent: usize,
        path: &str,
    ) {
        let pad = "  ".repeat(indent);
        let mut seen = HashSet::new();
        for (key, val) in map {
            let (clean, renamed) = self.block_key(key, val);
            let base = clean.clone();
            let clean = disambiguate(clean, &mut seen);
            if renamed {
                self.note("W007", format!("imported key '{key}' renamed to '{base}'"));
            }
            if clean != base {
                self.note(
                    "W007",
                    format!(
                        "key '{key}' collided with an earlier sanitized key; emitted as '{clean}'"
                    ),
                );
            }
            let child = if path.is_empty() {
                clean.clone()
            } else {
                format!("{path}.{clean}")
            };
            if let Some(lit) = duration_literal(val) {
                out.push_str(&format!("{pad}{clean} = {lit}\n"));
                continue;
            }
            // L-P63: the reserved instant wrapper has no Active literal
            // (Instants come from a run's declared clock), so it imports
            // as null with a loud W021 - the $active.float precedent.
            if let Some(note) = instant_literal_note(val, &child) {
                self.note("W021", note);
                out.push_str(&format!("{pad}{clean} = null\n"));
                continue;
            }
            if bare_duration_shape(val) {
                // LANG-F-002: `{"ms": 5000}` is byte-identical for a
                // duration and a plain table. The export never produces it
                // for a duration any more, so importing it as a table is
                // the only faithful reading - say so loudly.
                self.note(
                    "W016",
                    format!(
                        "bare `{{\"ms\": N}}` object at '{}' imported as a table; \
                         durations travel as {{\"$active.duration\": {{\"ms\": N}}}} \
                         (LANG-F-002)",
                        display_path(&child)
                    ),
                );
            }
            match quantity_literal(val) {
                Ok(Some(lit)) => {
                    out.push_str(&format!("{pad}{clean} = {lit}\n"));
                    continue;
                }
                Ok(None) => {}
                Err(()) => {
                    self.error(
                        "E054",
                        format!(
                            "quantity at '{}' has a unit that is not an admitted suffix; import refused",
                            display_path(&child)
                        ),
                    );
                    continue;
                }
            }
            if let Some(tag) = nonfinite_float_literal(val) {
                // LANG-F-003: the value is tagged on the wire, but Active
                // source has no non-finite literal (LANG-B-009). Import it
                // as null and say so loudly instead of guessing a spelling.
                self.note(
                    "W010",
                    format!(
                        "non-finite float '{tag}' at '{}' imported as null (no Active literal exists)",
                        display_path(&child)
                    ),
                );
                out.push_str(&format!("{pad}{clean} = null\n"));
                continue;
            }
            match val {
                JsonValue::Object(nested) => {
                    out.push_str(&format!("{pad}{clean} {{\n"));
                    self.emit_block(nested, out, indent + 1, &child);
                    out.push_str(&format!("{pad}}}\n"));
                }
                _ => {
                    let inline = self.inline(val, &child);
                    out.push_str(&format!("{pad}{clean} = {inline}\n"));
                }
            }
        }
    }

    /// Cleaned key plus whether it changed: identifier sanitizing
    /// first, then the contextual renames (`schema` objects and
    /// `depends_on` arrays would be consumed as language metadata).
    fn block_key(&self, key: &str, val: &JsonValue) -> (String, bool) {
        let clean = sanitize_key(key);
        if let Some(renamed) = contextual_rename(&clean, val) {
            return (renamed, true);
        }
        let changed = clean != key;
        (clean, changed)
    }

    /// Inline literal for any value. Objects nest inline as
    /// `{ k = v, … }` (comma-separated, matching the dual-syntax
    /// surface). Numbers prefer Int; u64 beyond i64::MAX falls back
    /// to Float with a W010 note (precision documented in
    /// spec/converters.md §4).
    fn inline(&mut self, val: &JsonValue, path: &str) -> String {
        match val {
            JsonValue::Null => "null".to_string(),
            JsonValue::Bool(b) => b.to_string(),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    // i64::MIN has no negative literal in Active
                    // (`-` is unary on a literal that must first
                    // fit i64), so the plain digits would be E023 on
                    // the round trip. Emit `MIN+1 - 1`, which parses
                    // and evaluates exactly (LANG-B-007).
                    if i == i64::MIN {
                        return "-9223372036854775807 - 1".to_string();
                    }
                    i.to_string()
                } else if let Some(u) = n.as_u64() {
                    self.note(
                        "W010",
                        format!("integer {u} exceeds i64 range; emitted as float"),
                    );
                    // Display, never Debug: Debug switches to
                    // scientific notation (unparseable as Active),
                    // Display prints full digits; `.0` forces the
                    // Float token (precision documented in
                    // spec/converters.md §4).
                    format!("{}.0", u as f64)
                } else {
                    // Display, never Debug: Debug switches to scientific
                    // notation (`5e22`) for large/small magnitudes, which
                    // Active cannot parse (grammar has no exponents) —
                    // violating the always-parses contract. Display always
                    // emits plain decimals and round-trips. A bare `300`
                    // would lex as Int, so integers-valued floats keep
                    // their `.0`; non-finite stays null (W010, §4).
                    n.as_f64()
                        .map(|f| {
                            if !f.is_finite() {
                                "null".to_string()
                            } else {
                                let s = format!("{f}");
                                if s.contains('.') {
                                    s
                                } else {
                                    format!("{s}.0")
                                }
                            }
                        })
                        .unwrap_or("null".to_string())
                }
            }
            JsonValue::String(s) => Self::quote(s),
            JsonValue::Array(items) => {
                // L-P63: an array element is a nested position; its W021
                // path names the element (`arr[0]` form) at any depth.
                let parts: Vec<String> = items
                    .iter()
                    .enumerate()
                    .map(|(index, item)| self.inline(item, &format!("{path}[{index}]")))
                    .collect();
                format!("[{}]", parts.join(", "))
            }
            JsonValue::Object(map) => {
                if let Some(lit) = duration_literal(val) {
                    return lit;
                }
                if let Some(note) = instant_literal_note(val, path) {
                    self.note("W021", note);
                    return "null".to_string();
                }
                match quantity_literal(val) {
                    Ok(Some(lit)) => return lit,
                    Ok(None) => {}
                    Err(()) => {
                        self.error(
                            "E054",
                            "nested quantity has a unit that is not an admitted suffix; imported as null"
                                .to_string(),
                        );
                        return "null".to_string();
                    }
                }
                if nonfinite_float_literal(val).is_some() {
                    // Inline contexts cannot carry the note text; the
                    // statement path above reports the shape change.
                    self.note(
                        "W010",
                        "non-finite float imported as null (no Active literal exists)".to_string(),
                    );
                    return "null".to_string();
                }
                let mut parts = Vec::with_capacity(map.len());
                let mut seen = HashSet::new();
                for (key, item) in map {
                    let clean = sanitize_key(key);
                    let clean = contextual_rename(&clean, item).unwrap_or(clean);
                    if clean != *key {
                        self.note("W007", format!("imported key '{key}' renamed to '{clean}'"));
                    }
                    let base = clean.clone();
                    let clean = disambiguate(clean, &mut seen);
                    if clean != base {
                        self.note("W007", format!("key '{key}' collided with an earlier sanitized key; emitted as '{clean}'"));
                    }
                    let child = if path.is_empty() {
                        clean.clone()
                    } else {
                        format!("{path}.{clean}")
                    };
                    let inline = self.inline(item, &child);
                    parts.push(format!("{clean} = {inline}"));
                }
                format!("{{ {} }}", parts.join(", "))
            }
        }
    }

    /// Double-quoted Active string with the language's escapes
    /// (`\n \t \r \\ \" \0 \$`; anything else verbatim).
    fn quote(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\0' => out.push_str("\\0"),
                '$' => out.push_str("\\$"),
                _ => out.push(c),
            }
        }
        out.push('"');
        out
    }

    /// Quote for schema-emitted strings (patterns, defaults, enum members):
    /// identical to `quote` except `$` escapes only before `{`. A bare `$`
    /// is already literal in Active strings, and blanket `\$` would corrupt
    /// regex anchors (`$`) and literal dollars in defaults (found by the
    /// L-021 probe: `^[0-9]+$` arrived as `^[0-9]+\$`).
    fn quote_schema(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\0' => out.push_str("\\0"),
                '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
                _ => out.push(c),
            }
        }
        out.push('"');
        out
    }

    fn note(&mut self, code: &str, message: String) {
        self.diags.push(Self::note_static(code, message));
    }

    /// A hard import refusal (E054): the emitted source omits or nulls
    /// the value, and callers gate on an Error diagnostic.
    fn error(&mut self, code: &str, message: String) {
        let mut diagnostic = Self::note_static(code, message);
        diagnostic.severity = Severity::Error;
        self.diags.push(diagnostic);
    }

    fn note_static(code: &str, message: String) -> Diagnostic {
        Diagnostic {
            severity: Severity::Warning,
            code: code.into(),
            message,
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        }
    }

    /// YAML → JSON model: non-string keys stringify with a W007 note
    /// each; timestamps already arrive as strings.
    fn yaml_to_json(&mut self, v: &serde_yaml::Value, path: &str) -> JsonValue {
        match v {
            serde_yaml::Value::Null => JsonValue::Null,
            serde_yaml::Value::Bool(b) => JsonValue::Bool(*b),
            serde_yaml::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    JsonValue::from(i)
                } else if let Some(u) = n.as_u64() {
                    JsonValue::from(u)
                } else {
                    match n.as_f64() {
                        Some(f) if f.is_finite() => JsonValue::from(f),
                        // serde_json maps NaN/inf to null silently;
                        // announce the loss instead.
                        _ => {
                            self.note(
                                "W010",
                                format!(
                                    "non-finite YAML number at '{}' converted to null",
                                    display_path(path)
                                ),
                            );
                            JsonValue::Null
                        }
                    }
                }
            }
            serde_yaml::Value::String(s) => JsonValue::String(s.clone()),
            serde_yaml::Value::Sequence(items) => JsonValue::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| self.yaml_to_json(item, &format!("{path}[{i}]")))
                    .collect(),
            ),
            serde_yaml::Value::Mapping(map) => {
                let mut out = serde_json::Map::new();
                // Stringified keys share one namespace; a number 1 and a
                // string "1" must both survive with distinct names
                // (SOLID-105), not overwrite each other.
                let mut taken = std::collections::HashSet::new();
                for (key, val) in map {
                    let key_str = match key {
                        serde_yaml::Value::String(s) => s.clone(),
                        serde_yaml::Value::Null => {
                            self.note("W007", "YAML null key stringified to 'null'".to_string());
                            "null".to_string()
                        }
                        other => {
                            let rendered = match other {
                                serde_yaml::Value::Bool(b) => b.to_string(),
                                serde_yaml::Value::Number(n) => n.to_string(),
                                _ => "key".to_string(),
                            };
                            self.note(
                                "W007",
                                format!("YAML non-string key stringified to '{rendered}'"),
                            );
                            rendered
                        }
                    };
                    let base = key_str;
                    let key_str = disambiguate(base.clone(), &mut taken);
                    if key_str != base {
                        self.note(
                            "W007",
                            format!(
                                "YAML key '{base}' collided after stringification; \
                                 emitted as '{key_str}'"
                            ),
                        );
                    }
                    let child = if path.is_empty() {
                        key_str.clone()
                    } else {
                        format!("{path}.{key_str}")
                    };
                    out.insert(key_str, self.yaml_to_json(val, &child));
                }
                JsonValue::Object(out)
            }
            serde_yaml::Value::Tagged(tagged) => self.yaml_to_json(&tagged.value, path),
        }
    }

    /// TOML → JSON model: datetimes stringify with a W008 note each
    /// (no Active equivalent).
    fn toml_to_json(&mut self, v: &toml::Value, path: &str) -> JsonValue {
        match v {
            toml::Value::String(s) => JsonValue::String(s.clone()),
            toml::Value::Integer(i) => JsonValue::from(*i),
            toml::Value::Float(f) => {
                if f.is_finite() {
                    JsonValue::from(*f)
                } else {
                    self.note(
                        "W010",
                        format!(
                            "non-finite TOML number at '{}' converted to null",
                            display_path(path)
                        ),
                    );
                    JsonValue::Null
                }
            }
            toml::Value::Boolean(b) => JsonValue::Bool(*b),
            toml::Value::Datetime(dt) => {
                self.note(
                    "W008",
                    format!(
                        "TOML datetime at '{}' imported as string",
                        display_path(path)
                    ),
                );
                JsonValue::String(dt.to_string())
            }
            toml::Value::Array(items) => JsonValue::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| self.toml_to_json(item, &format!("{path}[{i}]")))
                    .collect(),
            ),
            toml::Value::Table(map) => {
                let mut out = serde_json::Map::new();
                for (key, val) in map {
                    let child = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    out.insert(key.clone(), self.toml_to_json(val, &child));
                }
                JsonValue::Object(out)
            }
        }
    }
}

/// Identifier-sanitize an imported key: `[A-Za-z0-9_]` kept (leading
/// digit prefixed), anything else becomes `_`; empty becomes `key`;
/// hard keyword spellings (which never parse as keys) gain a
/// trailing underscore. Contextual words (`include`, `profile`,
/// …) are left alone here — they parse as ordinary data in every
/// shape except the two `contextual_rename` covers. Returns the
/// clean name (equality with the input means untouched).
fn sanitize_key(key: &str) -> String {
    const RESERVED: &[&str] = &["let", "env", "secret", "true", "false", "null"];
    let mut clean = String::with_capacity(key.len());
    for c in key.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            clean.push(c);
        } else {
            clean.push('_');
        }
    }
    if clean.is_empty() {
        return "key".to_string();
    }
    if clean.starts_with(|c: char| c.is_ascii_digit()) {
        clean.insert(0, '_');
    }
    if RESERVED.contains(&clean.as_str()) {
        clean.push('_');
    }
    clean
}

/// Make a sanitized key unique within its object. Two distinct source
/// keys can collapse to the same ASCII shape (`café` -> `caf_`,
/// `caf_` -> `caf_`); suffixing keeps both values instead of dropping
/// one (LANG-B-008). Deterministic: source order decides the suffix.
fn disambiguate(clean: String, taken: &mut std::collections::HashSet<String>) -> String {
    if taken.insert(clean.clone()) {
        return clean;
    }
    let mut n = 2u32;
    loop {
        let candidate = format!("{clean}_{n}");
        if taken.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

/// Recognise the reserved duration wrapper (`{"$active.duration":
/// {"ms": 5000}}`) and render the canonical Active literal (`5000ms`).
/// LANG-F-001/F-002: the wrapper is what makes the mapping a fixed point -
/// the bare `{"ms": 5000}` form is indistinguishable from a table, and the
/// statement path below emits W016 when it sees one.
fn duration_literal(val: &JsonValue) -> Option<String> {
    let obj = val.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let inner = obj.get("$active.duration")?.as_object()?;
    if inner.len() != 1 {
        return None;
    }
    let ms = inner.get("ms")?.as_u64()?;
    Some(format!("{ms}ms"))
}

/// True for the ambiguous bare duration object (`{"ms": <int>}` and nothing
/// else), which LANG-F-002 requires the importer to flag.
fn bare_duration_shape(val: &JsonValue) -> bool {
    match val.as_object() {
        Some(obj) if obj.len() == 1 => obj.get("ms").and_then(|v| v.as_u64()).is_some(),
        _ => false,
    }
}

/// L-P63: recognise the reserved instant wrapper
/// (`{"$active.instant": {"epoch_s": <int>}}`) exactly like
/// [`duration_literal`] (one outer key, one inner key) and return the
/// W021 note. An out-of-window integer takes the range variant; any
/// other shape (extra keys, non-integer epoch) is not a wrapper and the
/// caller imports a plain table.
fn instant_literal_note(val: &JsonValue, path: &str) -> Option<String> {
    let obj = val.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let inner = obj.get("$active.instant")?.as_object()?;
    if inner.len() != 1 {
        return None;
    }
    let value = inner.get("epoch_s")?;
    let (shown, in_window) = if let Some(epoch) = value.as_i64() {
        (epoch.to_string(), crate::types::instant_in_window(epoch))
    } else {
        // A JSON integer beyond i64 is still an out-of-window epoch. Only
        // a JSON integer is an epoch: serde_json represents float/exponent
        // tokens (for example 100.0 or 1e20) and integers beyond u64 as
        // f64, and those are indistinguishable after parsing; all of them
        // are non-integer epochs and degrade to a plain table, matching
        // the raw integer grammar of C15.
        let epoch = value.as_u64()?;
        (epoch.to_string(), false)
    };
    if in_window {
        Some(format!(
            "instant at '{}' imported as null; Instants come from a run's clock",
            display_path(path)
        ))
    } else {
        Some(format!(
            "epoch_s {shown} at '{}' is outside the admitted instant range; imported as null",
            display_path(path)
        ))
    }
}

/// Recognise the reserved non-finite float wrapper
/// (`{"$active.float": "inf"|"-inf"|"nan"}`, LANG-F-003). Active source has
/// no literal for a non-finite float (LANG-B-009 rejects them at parse), so
/// the importer cannot round-trip the value: it records a loud W010 note and
/// imports `null` rather than guessing a numeric spelling.
fn nonfinite_float_literal(val: &JsonValue) -> Option<&str> {
    let obj = val.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let tag = obj.get("$active.float")?.as_str()?;
    match tag {
        "inf" | "-inf" | "nan" => Some(tag),
        _ => None,
    }
}

/// Recognise the reserved quantity wrapper (`{"$active.quantity":
/// {"unit": "%", "value": 0.25}}`) and render the Active literal it
/// stands for (`0.25%`). Round-trip fixed point for every unit kind
/// (LANG-B-019).
///
/// The unit is untrusted input concatenated into source, so it must be
/// exactly one suffix from the parser's admitted table (SOLID-020). The
/// emitted suffix is [`Unit::suffix`] (a constant from code), never the
/// input text; a wrapper with any other unit is `Err(())` and the caller
/// refuses the value with E054.
fn quantity_literal(val: &JsonValue) -> Result<Option<String>, ()> {
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };
    if obj.len() != 1 {
        return Ok(None);
    }
    let Some(inner) = obj.get("$active.quantity").and_then(JsonValue::as_object) else {
        return Ok(None);
    };
    let (Some(unit), Some(value)) = (
        inner.get("unit").and_then(JsonValue::as_str),
        inner.get("value").and_then(JsonValue::as_f64),
    ) else {
        return Ok(None);
    };
    let Some(unit) = crate::types::unit_from_admitted(unit) else {
        return Err(());
    };
    // `%` normalises by /100 at evaluation, so the emitted amount must be
    // the pre-normalisation percentage (0.25 -> `25%`); every other unit
    // is linear (LANG-B-019).
    let amount = if unit == crate::types::Unit::Percent {
        value * 100.0
    } else {
        value
    };
    // A quantity's amount is a Float: an integer spelling would lex as an
    // Int and can overflow i64 on the wire round trip (P38-F3).
    let text = format!("{amount}");
    let text = if text.contains('.') {
        text
    } else {
        format!("{text}.0")
    };
    Ok(Some(format!("{text}{}", unit.suffix())))
}

/// Contextual renames, applied after `sanitize_key` wherever a value
/// is emitted: a `schema` object would be consumed as a schema
/// declaration (E020) and a `depends_on` array as dependency
/// metadata (vanishing from the value) — each gains a suffix exactly
/// in those shapes. Every other shape under those names parses as
/// ordinary data (probed: `include`, `as`, `private`, `profile`,
/// scalars, and non-array `depends_on` need no renaming).
fn contextual_rename(clean: &str, val: &JsonValue) -> Option<String> {
    match (clean, val) {
        ("schema", JsonValue::Object(_)) => Some("schema_".to_string()),
        ("depends_on", JsonValue::Array(_)) => Some("depends_on_".to_string()),
        _ => None,
    }
}

fn display_path(path: &str) -> &str {
    if path.is_empty() {
        "(root)"
    } else {
        path
    }
}

// ------------------------------------------------------------------
// JSON Schema to Active schema blocks (L-021, spec/converters.md §4).
// Best-effort onboarding: every unmappable construct carries a W012
// diagnostic, and the emitted source always parses. Optional properties
// without defaults tighten to required (loud, never silent); combinators,
// references, and conditionals have no Active counterpart and are skipped
// with notes. `true` accepts everything; `false` has no counterpart and
// is refused loudly.
// ------------------------------------------------------------------

/// Active source (a `schema` block) plus import notes for a JSON Schema
/// document. Syntax failures are hard errors; semantic gaps are W012.
pub fn jsonschema_to_active(text: &str) -> Result<(String, Vec<Diagnostic>), String> {
    let schema: JsonValue = serde_json::from_str(text)
        .map_err(|e| hard_error("invalid JSON Schema", &e.to_string()))?;
    let mut conv = SchemaConverter::new();
    let out = conv.convert_root(&schema);
    if !conv.errors.is_empty() {
        // No representation exists (a reject-everything schema or a
        // malformed type). Widening to `Any` would silently accept data
        // the schema refuses, so the import fails instead (SOLID-021).
        return Err(format!(
            "JSON Schema import refused: {}",
            conv.errors.join("; ")
        ));
    }
    conv.diags.sort_by(|a, b| a.code.cmp(&b.code));
    Ok((out, conv.diags))
}

struct SchemaConverter {
    diags: Vec<Diagnostic>,
    /// Constructs with no Active counterpart that would silently widen if
    /// approximated (`false`, an empty/malformed type array).
    errors: Vec<String>,
}

impl SchemaConverter {
    fn new() -> Self {
        Self {
            diags: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn fail(&mut self, message: String) {
        self.errors.push(message);
    }

    fn note(&mut self, message: String) {
        self.note_code("W012", message);
    }

    fn note_code(&mut self, code: &str, message: String) {
        self.diags.push(Diagnostic {
            severity: Severity::Warning,
            code: code.into(),
            message,
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        });
    }

    fn convert_root(&mut self, schema: &JsonValue) -> String {
        let mut out = String::from("# Imported from JSON Schema (L-021): constructs without an Active counterpart, if any, are reported as W012 notes.\n");
        match schema {
            JsonValue::Object(obj) => {
                // A root schema block is a table contract. A root `type`
                // array (or a non-object root type) cannot be expressed
                // without widening, so refuse it (SOLID-021).
                if let Some(typ) = obj.get("type") {
                    let representable = typ.as_str().is_some_and(|name| name == "object");
                    if !representable {
                        self.fail(
                            "root JSON Schema `type` must be \"object\" for an Active schema block; a union or non-object root type has no counterpart"
                                .to_string(),
                        );
                    }
                }
                out.push_str("schema = ");
                out.push_str(&self.convert_root_object(schema));
                out.push('\n');
            }
            JsonValue::Bool(true) => {
                out.push_str("schema = {}\n");
            }
            JsonValue::Bool(false) => {
                self.fail(
                    "boolean schema `false` at '(root)' rejects every value and has no Active counterpart"
                        .to_string(),
                );
                out.push_str("schema = {}\n");
            }
            other => {
                self.note(format!(
                    "top-level schema must be an object or boolean, got {}; emitted open schema",
                    kind_word(other)
                ));
                out.push_str("schema = {}\n");
            }
        }
        out
    }

    /// Top-level object schema emits the schema BLOCK form (`schema = {
    /// ... }`); a `Table {...}` type constructor is only valid nested
    /// inside a block (probed: top-level `Table` parses as an inline-table
    /// value, not a type). Nested objects keep the `Table` form.
    fn convert_root_object(&mut self, schema: &JsonValue) -> String {
        let Some(obj) = schema.as_object() else {
            return "Table".to_string();
        };
        let props = obj.get("properties").and_then(|v| v.as_object());
        let required: Vec<&str> = obj
            .get("required")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        // Loud skips for top-level combinators/refs, same list as nodes.
        for key in [
            "allOf",
            "anyOf",
            "oneOf",
            "not",
            "$ref",
            "$defs",
            "definitions",
            "$anchor",
            "$dynamicRef",
            "$dynamicAnchor",
            "if",
            "then",
            "else",
            "dependentRequired",
            "dependentSchemas",
            "contains",
            "prefixItems",
            "unevaluatedProperties",
            "unevaluatedItems",
            "contentMediaType",
            "contentEncoding",
            "multipleOf",
            "const",
        ] {
            if obj.contains_key(key) {
                self.note(format!(
                    "JSON Schema '{key}' at '(root)' has no Active counterpart; skipped"
                ));
            }
        }
        let empty = empty_map();
        let mut fields = self.object_fields(obj, props.unwrap_or(&empty), &required, "");
        if obj.get("additionalProperties").and_then(|v| v.as_bool()) == Some(false) {
            if !fields.is_empty() {
                fields.push_str(", ");
            }
            fields.push_str("closed = true");
        }
        format!("{{ {fields} }}")
    }

    fn field_name(&mut self, key: &str) -> String {
        let clean = sanitize_key(key);
        if clean != key {
            // Same code and message shape as value imports (W007): the
            // sanitizer is one rule everywhere.
            self.note_code("W007", format!("imported key '{key}' renamed to '{clean}'"));
        }
        clean
    }

    fn convert_node(&mut self, schema: &JsonValue, path: &str) -> String {
        let obj = match schema {
            JsonValue::Object(o) => o,
            // `true` accepts everything: `Any` is exact.
            JsonValue::Bool(true) => return "Any".to_string(),
            // `false` accepts nothing; Active has no empty type, and
            // widening to `Any` would invert the contract (SOLID-021).
            JsonValue::Bool(false) => {
                self.fail(format!(
                    "boolean schema `false` at '{}' rejects every value and has no Active counterpart",
                    display_path(path)
                ));
                return "Any".to_string();
            }
            other => {
                self.note(format!(
                    "schema at '{}' must be an object or boolean, got {}; emitted Any",
                    display_path(path),
                    kind_word(other)
                ));
                return "Any".to_string();
            }
        };
        // Loud skips first: combinators, references, conditionals.
        for key in [
            "allOf",
            "anyOf",
            "oneOf",
            "not",
            "$ref",
            "$defs",
            "definitions",
            "$anchor",
            "$dynamicRef",
            "$dynamicAnchor",
            "if",
            "then",
            "else",
            "dependentRequired",
            "dependentSchemas",
            "contains",
            "prefixItems",
            "unevaluatedProperties",
            "unevaluatedItems",
            "contentMediaType",
            "contentEncoding",
        ] {
            if obj.contains_key(key) {
                self.note(format!(
                    "JSON Schema '{key}' at '{}' has no Active counterpart; skipped",
                    display_path(path)
                ));
            }
        }
        // `title`/`description` are documentation metadata, not constraints:
        // nothing to emit, nothing lost.
        // `type` may be a union array (`["string", "null"]`): map it to a
        // OneOf of the members, sharing the object's other constraints,
        // instead of silently widening to Any (SOLID-021).
        if let Some(JsonValue::Array(members)) = obj.get("type") {
            return self.convert_type_array(obj, members, path);
        }
        if let Some(value) = obj.get("type") {
            if !value.is_string() {
                self.fail(format!(
                    "JSON Schema type at '{}' must be a string or an array of strings",
                    display_path(path)
                ));
                return "Any".to_string();
            }
        }
        let props = obj.get("properties").and_then(|v| v.as_object());
        let required: Vec<&str> = obj
            .get("required")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let typ = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        // Properties win over a contradictory scalar type (JSON Schema
        // applies them to objects; flag the contradiction loudly).
        if props.is_some() && !matches!(typ, "" | "object") {
            self.note(format!(
                "properties at '{}' contradict type '{typ}'; properties win",
                display_path(path)
            ));
        }
        match typ {
            "object" => self.convert_object(obj, props.unwrap_or(&empty_map()), &required, path),
            "" if props.is_some() => {
                self.convert_object(obj, props.unwrap_or(&empty_map()), &required, path)
            }
            // `{}` or metadata-only: open `Any` accepts everything, which
            // is what an unconstrained schema means.
            "" => "Any".to_string(),
            "array" => self.convert_array(obj, path),
            "string" => self.convert_string(obj, path),
            "integer" => self.convert_int(obj, path),
            "number" => self.convert_number(obj, path),
            "boolean" => "Bool".to_string(),
            "null" => "Null".to_string(),
            other => {
                self.note(format!(
                    "unknown type '{other}' at '{}'; emitted Any",
                    display_path(path)
                ));
                "Any".to_string()
            }
        }
    }

    /// A JSON Schema `type` array is a union: each member with the object's
    /// other keywords becomes a branch (`OneOf`). An unknown member is a
    /// W012 note and is skipped; a union with no representable member
    /// accepts nothing and is refused rather than widened to `Any`.
    fn convert_type_array(
        &mut self,
        obj: &serde_json::Map<String, JsonValue>,
        members: &[JsonValue],
        path: &str,
    ) -> String {
        let mut branches: Vec<String> = Vec::new();
        for member in members {
            let Some(name) = member.as_str() else {
                self.note(format!(
                    "non-string type member at '{}' has no Active counterpart; skipped",
                    display_path(path)
                ));
                continue;
            };
            if !matches!(
                name,
                "object" | "array" | "string" | "integer" | "number" | "boolean" | "null"
            ) {
                self.note(format!(
                    "unknown type '{name}' at '{}'; member skipped",
                    display_path(path)
                ));
                continue;
            }
            let mut single = obj.clone();
            single.insert("type".to_string(), JsonValue::String(name.to_string()));
            branches.push(self.convert_node(&JsonValue::Object(single), path));
        }
        match branches.len() {
            0 => {
                self.fail(format!(
                    "JSON Schema type array at '{}' has no representable member; it accepts no value",
                    display_path(path)
                ));
                "Any".to_string()
            }
            1 => branches.pop().expect("one branch"),
            _ => format!("OneOf({})", branches.join(", ")),
        }
    }

    fn convert_object(
        &mut self,
        obj: &serde_json::Map<String, JsonValue>,
        props: &serde_json::Map<String, JsonValue>,
        required: &[&str],
        path: &str,
    ) -> String {
        let fields = self.object_fields(obj, props, required, path);
        let closed = obj.get("additionalProperties").and_then(|v| v.as_bool()) == Some(false);
        let mut out = String::from("Table { ");
        out.push_str(&fields);
        if closed {
            if !fields.is_empty() {
                out.push_str(", ");
            }
            out.push_str("closed = true");
        }
        out.push_str(" }");
        out
    }

    fn object_fields(
        &mut self,
        _obj: &serde_json::Map<String, JsonValue>,
        props: &serde_json::Map<String, JsonValue>,
        required: &[&str],
        path: &str,
    ) -> String {
        let mut parts = Vec::new();
        let mut taken: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (key, subschema) in props {
            let base = self.field_name(key);
            // Schema field names collide the same way values do
            // (LANG-B-008): suffix instead of emitting two fields with
            // the same name.
            let name = disambiguate(base.clone(), &mut taken);
            if name != base {
                self.note_code("W007", format!("schema field '{key}' collided with an earlier sanitized field; emitted as '{name}'"));
            }
            let child = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}.{name}")
            };
            let rendered = self.convert_node(subschema, &child);
            let is_required = required.contains(&key.as_str());
            let has_default = subschema
                .as_object()
                .is_some_and(|o| o.contains_key("default"));
            // Only scalar defaults have an Active schema-argument slot;
            // Table/Array (and enum/Any) type nodes carry none.
            let emitted_default = subschema
                .as_object()
                .and_then(|o| self.default_arg(o))
                .is_some();
            if has_default && !emitted_default {
                let kind = subschema
                    .as_object()
                    .and_then(|o| o.get("default"))
                    .map(kind_word)
                    .unwrap_or("value");
                let tail = if is_required {
                    ""
                } else {
                    "; the optional property tightens to required"
                };
                self.note(format!(
                    "property '{child}' default ({kind}) cannot be represented in Active; \
                     the default was dropped{tail}"
                ));
            } else if !is_required && !has_default {
                self.note(format!(
                    "optional property '{child}' without default tightens to required (Active has no optional-without-default)"
                ));
            }
            // A property literally named `schema` holding a table would be
            // consumed as a schema declaration: suffix exactly then.
            let name = if name == "schema" && rendered.starts_with("Table") {
                // The rename must join the uniqueness allocation: a
                // property already named `schema_` keeps its name, and the
                // renamed field takes the next free suffix (SOLID-104).
                taken.remove("schema");
                let preexisting = props
                    .keys()
                    .any(|other| other != key && self.field_name(other) == "schema_");
                let renamed = if preexisting || taken.contains("schema_") {
                    disambiguate("schema__1".to_string(), &mut taken)
                } else {
                    taken.insert("schema_".to_string());
                    "schema_".to_string()
                };
                self.note(format!(
                    "property 'schema' holding a table renamed to '{renamed}' \
                     (would consume as declaration)"
                ));
                renamed
            } else {
                name
            };
            parts.push(format!("{name} = {rendered}"));
        }
        // Defaults ride on the type args via convert_* below (they read
        // `default` from their own node); nothing extra to emit here.
        parts.join(", ")
    }

    fn default_arg(&self, obj: &serde_json::Map<String, JsonValue>) -> Option<String> {
        match obj.get("default") {
            Some(JsonValue::String(s)) => Some(format!("default = {}", Emitter::quote_schema(s))),
            Some(JsonValue::Bool(b)) => Some(format!("default = {b}")),
            Some(JsonValue::Number(n)) => {
                if let Some(i) = n.as_i64() {
                    Some(format!("default = {i}"))
                } else {
                    n.as_f64().map(|f| format!("default = {f}"))
                }
            }
            _ => None,
        }
    }

    fn convert_string(&mut self, obj: &serde_json::Map<String, JsonValue>, path: &str) -> String {
        let mut args = Vec::new();
        if let Some(n) = obj.get("minLength").and_then(|v| v.as_u64()) {
            args.push(format!("min_len = {n}"));
        }
        if let Some(n) = obj.get("maxLength").and_then(|v| v.as_u64()) {
            args.push(format!("max_len = {n}"));
        }
        if let Some(p) = obj.get("pattern").and_then(|v| v.as_str()) {
            args.push(format!("pattern = {}", Emitter::quote_schema(p)));
        }
        if let Some(members) = obj.get("enum").and_then(|v| v.as_array()) {
            let mut strs = Vec::new();
            let mut ok = true;
            for m in members {
                match m.as_str() {
                    Some(s) => strs.push(Emitter::quote_schema(s)),
                    None => {
                        ok = false;
                    }
                }
            }
            if ok && !strs.is_empty() {
                // Enum does take `default = "<member>"` (the generator
                // emits it), so a string default rides along instead of
                // being dropped (LANG-B-030). A non-string default still
                // has no Active spelling and drops loudly.
                match obj.get("default") {
                    Some(serde_json::Value::String(d)) => {
                        strs.push(format!("default = {}", Emitter::quote_schema(d)));
                    }
                    Some(serde_json::Value::Null) | None => {}
                    Some(_) => {
                        self.note(format!(
                            "non-string default at '{}' dropped: Enum defaults must be string members",
                            display_path(path)
                        ));
                    }
                }
                return format!("Enum({})", strs.join(", "));
            }
            self.note(format!(
                "non-string enum at '{}' has no Active counterpart; emitted String",
                display_path(path)
            ));
        }
        if obj.contains_key("const") {
            self.note(format!(
                "const at '{}' has no Active counterpart; emitted String",
                display_path(path)
            ));
        }
        let mut all = args;
        all.extend(self.default_arg(obj));
        if all.is_empty() {
            "String".to_string()
        } else {
            format!("String({})", all.join(", "))
        }
    }

    fn int_bound(
        &mut self,
        obj: &serde_json::Map<String, JsonValue>,
        path: &str,
        key: &str,
        out_key: &str,
    ) -> Option<String> {
        if let Some(n) = obj.get(key).and_then(|v| v.as_i64()) {
            return Some(format!("{out_key} = {n}"));
        }
        if obj.contains_key(key) {
            self.note(format!(
                "non-integer '{key}' at '{}' skipped (only integer bounds map)",
                display_path(path)
            ));
        }
        None
    }

    fn convert_int(&mut self, obj: &serde_json::Map<String, JsonValue>, path: &str) -> String {
        let mut args = Vec::new();
        if let Some(b) = self.int_bound(obj, path, "minimum", "min") {
            args.push(b);
        }
        if let Some(b) = self.int_bound(obj, path, "maximum", "max") {
            args.push(b);
        }
        for key in ["exclusiveMinimum", "exclusiveMaximum"] {
            if obj.contains_key(key) {
                self.note(format!(
                    "'{key}' at '{}' imported as inclusive bound (direction loosened, announced)",
                    display_path(path)
                ));
                if let Some(n) = obj.get(key).and_then(|v| v.as_i64()) {
                    args.push(format!(
                        "{} = {n}",
                        if key == "exclusiveMinimum" {
                            "min"
                        } else {
                            "max"
                        }
                    ));
                }
            }
        }
        if obj.contains_key("multipleOf") {
            self.note(format!(
                "'multipleOf' at '{}' has no Active counterpart; skipped",
                display_path(path)
            ));
        }
        if obj.contains_key("const") {
            self.note(format!(
                "const at '{}' has no Active counterpart; emitted Int",
                display_path(path)
            ));
        }
        let mut all = args;
        all.extend(self.default_arg(obj));
        if all.is_empty() {
            "Int".to_string()
        } else {
            format!("Int({})", all.join(", "))
        }
    }

    fn convert_number(&mut self, obj: &serde_json::Map<String, JsonValue>, path: &str) -> String {
        let mut args = Vec::new();
        for (key, out_key) in [("minimum", "min"), ("maximum", "max")] {
            if let Some(n) = obj.get(key).and_then(|v| v.as_f64()) {
                args.push(format!("{out_key} = {n}"));
            }
        }
        for key in ["exclusiveMinimum", "exclusiveMaximum"] {
            if obj.contains_key(key) {
                self.note(format!(
                    "'{key}' at '{}' imported as inclusive bound (direction loosened, announced)",
                    display_path(path)
                ));
                if let Some(n) = obj.get(key).and_then(|v| v.as_f64()) {
                    args.push(format!(
                        "{} = {n}",
                        if key == "exclusiveMinimum" {
                            "min"
                        } else {
                            "max"
                        }
                    ));
                }
            }
        }
        if obj.contains_key("multipleOf") {
            self.note(format!(
                "'multipleOf' at '{}' has no Active counterpart; skipped",
                display_path(path)
            ));
        }
        let mut all = args;
        all.extend(self.default_arg(obj));
        if all.is_empty() {
            "Float".to_string()
        } else {
            format!("Float({})", all.join(", "))
        }
    }

    fn convert_array(&mut self, obj: &serde_json::Map<String, JsonValue>, path: &str) -> String {
        for key in ["minItems", "maxItems"] {
            if obj.contains_key(key) {
                self.note(format!(
                    "'{key}' at '{}' has no Active counterpart; skipped",
                    display_path(path)
                ));
            }
        }
        match obj.get("items") {
            Some(items) => format!("Array<{}>", self.convert_node(items, &format!("{path}[]"))),
            None => "Array<Any>".to_string(),
        }
    }
}

fn kind_word(v: &JsonValue) -> &'static str {
    match v {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "boolean",
        JsonValue::Number(_) => "number",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

fn empty_map() -> serde_json::Map<String, JsonValue> {
    serde_json::Map::new()
}
