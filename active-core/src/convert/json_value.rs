//! Inverse of `convert::value_to_json` for the exact reserved wrappers
//! emitted by the JSON mapping (L-P17 state receipt parsing).
//!
//! This is deliberately strict: unknown reserved-looking wrappers are
//! left as ordinary tables only when they do not collide with a reserved
//! shape, and malformed reserved wrappers are errors rather than silent
//! data. It is the inverse used by state record/show for receipt bytes
//! that are a JSON object.

use crate::ir::Value;

fn json_to_value_inner(value: &serde_json::Value) -> Result<Value, String> {
    match value {
        serde_json::Value::Null => Ok(Value::Null),
        serde_json::Value::Bool(value) => Ok(Value::Bool(*value)),
        serde_json::Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                Ok(Value::Int(int))
            } else if let Some(uint) = number.as_u64() {
                if uint <= i64::MAX as u64 {
                    Ok(Value::Int(uint as i64))
                } else {
                    // An out-of-range JSON integer cannot be an Active
                    // Int; carry it as a float so shape validation (which
                    // requires integers) rejects it with its own code
                    // instead of the parse failing wholesale.
                    Ok(Value::Float(uint as f64))
                }
            } else if let Some(float) = number.as_f64() {
                Ok(Value::Float(float))
            } else {
                Err("non-finite number".to_string())
            }
        }
        serde_json::Value::String(text) => Ok(Value::String(text.clone())),
        serde_json::Value::Array(items) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(json_to_value_inner(item)?);
            }
            Ok(Value::Array(values))
        }
        serde_json::Value::Object(map) => {
            if map.len() == 1 {
                if let Some(inner) = map.get("$active.duration") {
                    let inner = inner
                        .as_object()
                        .ok_or_else(|| "duration shape".to_string())?;
                    let ms = inner
                        .get("ms")
                        .and_then(|value| value.as_u64())
                        .ok_or_else(|| "duration shape".to_string())?;
                    if inner.len() != 1 {
                        return Err("duration shape".to_string());
                    }
                    return Ok(Value::DurationMs(ms));
                }
                if let Some(inner) = map.get("$active.quantity") {
                    let inner = inner
                        .as_object()
                        .ok_or_else(|| "quantity shape".to_string())?;
                    if inner.len() != 2 {
                        return Err("quantity shape".to_string());
                    }
                    let unit = inner
                        .get("unit")
                        .and_then(|value| value.as_str())
                        .ok_or_else(|| "quantity shape".to_string())?;
                    let unit = crate::types::unit_from_admitted(unit)
                        .ok_or_else(|| "quantity shape".to_string())?;
                    let value = inner
                        .get("value")
                        .and_then(|value| value.as_f64())
                        .ok_or_else(|| "quantity shape".to_string())?;
                    return Ok(Value::Quantity(value, unit));
                }
                if let Some(inner) = map.get("$active.blob") {
                    let inner = inner.as_object().ok_or_else(|| "blob shape".to_string())?;
                    if inner.keys().any(|key| {
                        !matches!(
                            key.as_str(),
                            "hash" | "size" | "tainted" | "media_type" | "payload_b64"
                        )
                    }) {
                        return Err("blob shape".to_string());
                    }
                    let hash = inner
                        .get("hash")
                        .and_then(|value| value.as_str())
                        .ok_or_else(|| "blob shape".to_string())?;
                    let hash = hash
                        .strip_prefix("blake3:")
                        .ok_or_else(|| "blob shape".to_string())?;
                    let mut bytes = [0u8; 32];
                    // ASCII check before byte-indexed slicing: a crafted
                    // non-ASCII hash must return Err, never panic on a
                    // non-char boundary.
                    if hash.len() != 64 || !hash.is_ascii() {
                        return Err("blob shape".to_string());
                    }
                    for (index, byte) in bytes.iter_mut().enumerate() {
                        let text = &hash[index * 2..index * 2 + 2];
                        *byte =
                            u8::from_str_radix(text, 16).map_err(|_| "blob shape".to_string())?;
                    }
                    let size = inner
                        .get("size")
                        .and_then(|value| value.as_u64())
                        .ok_or_else(|| "blob shape".to_string())?;
                    let tainted = inner
                        .get("tainted")
                        .and_then(|value| value.as_bool())
                        .ok_or_else(|| "blob shape".to_string())?;
                    let media_type = inner
                        .get("media_type")
                        .and_then(|value| value.as_str())
                        .ok_or_else(|| "blob shape".to_string())?;
                    let payload = match inner.get("payload_b64") {
                        Some(value) => {
                            let text = value.as_str().ok_or_else(|| "blob shape".to_string())?;
                            use base64::Engine as _;
                            Some(
                                base64::engine::general_purpose::STANDARD
                                    .decode(text)
                                    .map_err(|_| "blob shape".to_string())?,
                            )
                        }
                        None => None,
                    };
                    return Ok(Value::Blob {
                        hash: bytes,
                        size,
                        tainted,
                        media_type: media_type.to_string(),
                        payload,
                    });
                }
                if let Some(kind) = map.get("$active.float") {
                    let kind = kind.as_str().ok_or_else(|| "float shape".to_string())?;
                    let value = match kind {
                        "nan" => f64::NAN,
                        "inf" => f64::INFINITY,
                        "-inf" => f64::NEG_INFINITY,
                        _ => return Err("float shape".to_string()),
                    };
                    return Ok(Value::Float(value));
                }
            }
            let mut values = indexmap::IndexMap::new();
            for (key, value) in map {
                let decoded = crate::ir::wire_key_decode(key);
                // Canonical wire encoding only: a key that `wire_key`
                // would spell differently is a non-canonical alias (for
                // example `\port` for `port`) and must never decode.
                if crate::ir::wire_key(&decoded) != *key {
                    return Err("non-canonical wire key".to_string());
                }
                values.insert(decoded, json_to_value_inner(value)?);
            }
            Ok(Value::Table(values))
        }
    }
}

/// Convert a JSON value in the wire shape emitted by
/// `convert::value_to_json` back into an Active value.
pub fn json_to_value(value: &serde_json::Value) -> Result<Value, String> {
    json_to_value_inner(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_to_value_rejects_non_ascii_blob_hash_without_panicking() {
        // Exactly 64 bytes so the length check passes and the ASCII guard
        // is what rejects: 21 three-byte euro signs plus one ASCII byte.
        // Slicing this string at an even byte index splits a euro sign, so
        // the unguarded two-nibble slicing would panic instead of Err.
        let hash = format!("blake3:{}{}", "\u{20ac}".repeat(21), "x");
        let hex = hash.strip_prefix("blake3:").expect("prefix");
        assert_eq!(hex.len(), 64);
        let crafted = json!({
            "$active.blob": {
                "hash": hash,
                "size": 0,
                "tainted": false,
                "media_type": "x"
            }
        });
        assert_eq!(json_to_value(&crafted).unwrap_err(), "blob shape");
    }

    #[test]
    fn json_to_value_rejects_non_canonical_wire_keys_and_blob_extras() {
        // `\port` decodes to `port`, but `wire_key("port")` is `port`:
        // the non-canonical spelling must never decode into a match.
        let non_canonical = json!({"\\port": 5432});
        assert_eq!(
            json_to_value(&non_canonical).unwrap_err(),
            "non-canonical wire key"
        );
        // The canonical encoding of a table key `\port` is `\\port`.
        let canonical = json!({"\\\\port": 5432});
        let decoded = json_to_value(&canonical).expect("canonical wire key");
        assert!(matches!(decoded, Value::Table(_)));
        let blob = |extra_key: &str, extra: serde_json::Value| {
            let mut inner = serde_json::Map::new();
            inner.insert("hash".into(), json!(format!("blake3:{}", "00".repeat(32))));
            inner.insert("size".into(), json!(0));
            inner.insert("tainted".into(), json!(false));
            inner.insert("media_type".into(), json!("x"));
            inner.insert(extra_key.into(), extra);
            json!({"$active.blob": inner})
        };
        assert_eq!(
            json_to_value(&blob("extra", json!(1))).unwrap_err(),
            "blob shape"
        );
        assert_eq!(
            json_to_value(&blob("payload_b64", json!(7))).unwrap_err(),
            "blob shape"
        );
    }

    #[test]
    fn json_to_value_round_trips_emitted_wrappers_and_secret_key_tables() {
        use crate::ir::Value;
        let table = Value::Table(
            [(
                "$active.secret".to_string(),
                Value::String("plain".to_string()),
            )]
            .into_iter()
            .collect(),
        );
        let encoded = crate::convert::value_to_json(&table);
        // A data key that spells `$active.secret` stays a table; the
        // inverse never decodes it into a Secret (value_to_json emits
        // secrets as plain marker strings, not wrappers).
        let decoded = json_to_value(&encoded).expect("table");
        assert!(matches!(decoded, Value::Table(_)));
        assert_eq!(crate::convert::value_to_json(&decoded), encoded);

        let duration = Value::DurationMs(5_000);
        let decoded = json_to_value(&crate::convert::value_to_json(&duration)).expect("duration");
        assert!(matches!(decoded, Value::DurationMs(5_000)));

        let secret = Value::Secret(zeroize::Zeroizing::new("hidden".to_string()));
        let secret_json = crate::convert::value_to_json(&secret);
        assert_eq!(secret_json, json!("***SECRET***"));
        let decoded = json_to_value(&secret_json).expect("marker string");
        assert!(matches!(decoded, Value::String(text) if text == "***SECRET***"));
    }
}
