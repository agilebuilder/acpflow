use crate::{Error, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap},
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub seq: i64,
    pub event_id: String,
    pub prev_hash: String,
    pub hash: String,
    pub content_hash: String,
    pub ts: String,
    pub flow_instance_id: String,
    pub node_instance_id: Option<String>,
    pub kind: String,
    pub payload: Value,
}
#[derive(Debug, Clone)]
pub struct NewEvent {
    pub event_id: String,
    pub flow_instance_id: String,
    pub node_instance_id: Option<String>,
    pub kind: String,
    pub payload: Value,
}
impl Event {
    pub fn calculate_hash(&self) -> Result<String> {
        let canonical = canonical_encode(
            &json!({"seq":self.seq,"event_id":self.event_id,"prev_hash":self.prev_hash,"content_hash":self.content_hash,"ts":self.ts,"flow_instance_id":self.flow_instance_id,"node_instance_id":self.node_instance_id,"kind":self.kind,"payload":self.payload}),
        )?;
        Ok(digest(canonical.as_bytes()))
    }
    pub fn same_content(&self, new: &NewEvent) -> bool {
        self.event_id == new.event_id
            && self.flow_instance_id == new.flow_instance_id
            && self.node_instance_id == new.node_instance_id
            && self.kind == new.kind
            && new.content_hash().is_ok_and(|h| h == self.content_hash)
    }
}
impl NewEvent {
    pub fn content_hash(&self) -> Result<String> {
        Ok(digest(
            canonical_encode(&(
                &self.event_id,
                &self.flow_instance_id,
                &self.node_instance_id,
                &self.kind,
                &self.payload,
            ))?
            .as_bytes(),
        ))
    }
}
pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
/// Hash encoding is independent of serde_json map-order features.
pub fn canonical_encode<T: Serialize>(value: &T) -> Result<String> {
    fn ordered(value: Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .collect::<std::collections::BTreeMap<_, _>>()
                    .into_iter()
                    .map(|(key, value)| (key, ordered(value)))
                    .collect(),
            ),
            Value::Array(values) => Value::Array(values.into_iter().map(ordered).collect()),
            other => other,
        }
    }
    serde_json::to_string(&ordered(
        serde_json::to_value(value).map_err(|_| Error::Storage)?,
    ))
    .map_err(|_| Error::Storage)
}
pub fn timestamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| format!("{}.{:03}Z", d.as_secs(), d.subsec_millis()))
        .unwrap_or_else(|_| "0.000Z".into())
}
pub fn encode<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|_| Error::Storage)
}
pub fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|_| Error::Corrupt)
}

/// Original snapshots are state, not log payloads. Text in the audit interface
/// is deliberately opaque; structured facts and counters remain inspectable.
pub fn redact(value: &Value, secrets: &[String]) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    let sensitive = is_secret_key(key)
                        || matches!(
                            key.as_str(),
                            "text"
                                | "last_message"
                                | "rawInput"
                                | "rawOutput"
                                | "input_snapshot"
                                | "prompt"
                                | "template"
                        );
                    (
                        key.clone(),
                        if sensitive {
                            Value::String("[REDACTED]".into())
                        } else {
                            redact(value, secrets)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(values.iter().map(|v| redact(v, secrets)).collect()),
        Value::String(s) => Value::String(redact_text(s, secrets)),
        _ => value.clone(),
    }
}

/// Patterns adapted from ACPFlow2's redaction.rs (Apache-2.0).
/// Modified here to handle escaped quoted values and to merge matches on the
/// original text: replacing a short known secret first can damage a PEM header,
/// and replacing it afterwards can rewrite an already generated mask.
fn redact_text(text: &str, secrets: &[String]) -> String {
    static PATTERNS: OnceLock<[(Regex, usize); 4]> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        [
            (
                Regex::new(r"(?i)(bearer\s+)([A-Za-z0-9._~+/=-]+)").unwrap(),
                2,
            ),
            (
                Regex::new(r#"(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret)(\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)"#).unwrap(),
                3,
            ),
            (
                Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----").unwrap(),
                0,
            ),
            (Regex::new(r"\bsk-[A-Za-z0-9_-]{8,}\b").unwrap(), 0),
        ]
    });
    type Matches<'a> = Box<dyn Iterator<Item = (usize, usize)> + 'a>;
    let mut scans: Vec<Matches<'_>> = Vec::new();
    let mut pending = BinaryHeap::new();
    for (pattern, group) in patterns {
        let group = *group;
        let mut scan = pattern.captures_iter(text).filter_map(move |captures| {
            captures
                .get(group)
                .map(|value| (value.start(), value.end()))
        });
        if let Some((start, end)) = scan.next() {
            pending.push(Reverse((start, end, scans.len())));
            scans.push(Box::new(scan));
        }
    }
    let unique: BTreeSet<_> = secrets
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    for secret in unique {
        let mut scan = text
            .match_indices(secret)
            .map(|(start, value)| (start, start + value.len()));
        if let Some((start, end)) = scan.next() {
            pending.push(Reverse((start, end, scans.len())));
            scans.push(Box::new(scan));
        }
    }
    if pending.is_empty() {
        return text.to_owned();
    }
    // Keep only the next match from each scan, not every match in a large log.
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut current = None;
    while let Some(Reverse((next_start, next_end, scan))) = pending.pop() {
        if let Some((start, end)) = current {
            if next_start <= end {
                current = Some((start, end.max(next_end)));
            } else {
                result.push_str(&text[cursor..start]);
                result.push_str("[REDACTED]");
                cursor = end;
                current = Some((next_start, next_end));
            }
        } else {
            current = Some((next_start, next_end));
        }
        if let Some((start, end)) = scans[scan].next() {
            pending.push(Reverse((start, end, scan)));
        }
    }
    if let Some((start, end)) = current {
        result.push_str(&text[cursor..start]);
        result.push_str("[REDACTED]");
        result.push_str(&text[end..]);
    }
    result
}
pub(crate) fn is_secret_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase().replace('-', "_");
    [
        "secret",
        "password",
        "credential",
        "api_key",
        "apikey",
        "authorization",
        "access_token",
        "refresh_token",
        "auth_token",
        "private_key",
        "accesskey",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "privatekey",
        "session_id",
        "sessionid",
        "resume_token",
        "resumetoken",
    ]
    .iter()
    .any(|p| key.contains(p))
        || key == "token"
}
pub fn secret_values(value: &Value) -> Vec<String> {
    fn walk(value: &Value, secret: bool, out: &mut Vec<String>) {
        match value {
            Value::Object(m) => {
                for (k, v) in m {
                    walk(v, secret || is_secret_key(k), out)
                }
            }
            Value::Array(v) => {
                for v in v {
                    walk(v, secret, out)
                }
            }
            Value::String(s) if secret && !s.is_empty() => out.push(s.clone()),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, false, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_hash_input_ignores_object_insertion_order() {
        let a: Value = serde_json::from_str(r#"{"b":{"z":1,"a":2},"a":3}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":3,"b":{"a":2,"z":1}}"#).unwrap();
        assert_eq!(canonical_encode(&a).unwrap(), canonical_encode(&b).unwrap());
    }
}
