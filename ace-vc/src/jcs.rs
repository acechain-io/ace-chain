//! Deterministic JSON canonicalization for Data Integrity proofs.
//!
//! Follows RFC 8785 (JCS), restricted to the values that serialize identically
//! here and in the browser (`ace-portal/src/lib/vc/jcs.ts`): numbers must be
//! integers within +/-(2^53 - 1), and object keys sort by UTF-16 code units.
//! Shared vectors: `tests/jcs_vectors.json`.
use crate::error::{VcError, VcResult};
use serde_json::Value;

/// Largest integer magnitude an IEEE-754 double (and so a JS number) holds exactly.
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// RFC 8785 property order: compare keys as UTF-16 code unit sequences.
pub fn cmp_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

pub fn canonicalize(value: &Value) -> VcResult<String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> VcResult<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            // `1.0` and `-0` are the integers 1 and 0, as they are to JSON.parse.
            let i = match (n.as_i64(), n.as_f64()) {
                (Some(i), _) => Some(i),
                (None, Some(f)) if f.fract() == 0.0 && f.abs() <= MAX_SAFE_INTEGER as f64 => {
                    Some(f as i64)
                }
                _ => None,
            };
            match i {
                Some(i) if i.unsigned_abs() <= MAX_SAFE_INTEGER as u64 => out.push_str(&i.to_string()),
                _ => {
                    return Err(VcError::Serialization(
                        "JSON numbers in ACE VC canonicalization must be integers within +/-(2^53 - 1)"
                            .into(),
                    ))
                }
            }
        }
        Value::String(s) => {
            out.push('"');
            for ch in s.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\u{08}' => out.push_str("\\b"),
                    '\u{0C}' => out.push_str("\\f"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| cmp_utf16(a, b));
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(&Value::String((*key).clone()), out)?;
                out.push(':');
                write_canonical(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Fixed vectors shared with `ace-portal/src/lib/vc/jcs.test.ts`.
    #[test]
    fn matches_shared_vectors() {
        let raw = include_str!("../tests/jcs_vectors.json");
        let vectors: Vec<Value> = serde_json::from_str(raw).unwrap();
        for v in &vectors {
            // serde_json refuses lone surrogates while parsing; that is a rejection too.
            let got = serde_json::from_str::<Value>(v["input"].as_str().unwrap())
                .map_err(|e| VcError::Serialization(e.to_string()))
                .and_then(|input| canonicalize(&input));
            match v.get("canonical").and_then(Value::as_str) {
                Some(expected) => assert_eq!(got.unwrap(), expected, "{}", v["name"]),
                None => assert!(got.is_err(), "{} must be rejected", v["name"]),
            }
        }
    }

    #[test]
    fn sorts_object_keys() {
        assert_eq!(
            canonicalize(&json!({"b": 1, "a": 2})).unwrap(),
            r#"{"a":2,"b":1}"#
        );
    }
}
