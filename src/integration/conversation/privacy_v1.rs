//! Permanently pinned v1 projection sanitizer. Do not alias a latest redactor.
//! Copied from the accepted Apache-2.0 event policy; future policy changes use a
//! new version instead of reinterpreting already frozen conversations.
use regex::Regex;
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap},
    sync::OnceLock,
};
pub(super) fn redact(value: &Value, secrets: &[String]) -> Value {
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
pub(super) fn secret_values(value: &Value) -> Vec<String> {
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
