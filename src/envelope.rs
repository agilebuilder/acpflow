use crate::{Result, schema::CompiledSchema};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    EndTurn,
    MaxTokens,
    MaxTurns,
    Refused,
    Cancelled,
    Error,
}

impl StopReason {
    /// Maps ACP wire values; unknown future values never become a successful end_turn.
    pub fn from_acp(reason: &str) -> Self {
        match reason {
            "end_turn" => Self::EndTurn,
            "max_tokens" => Self::MaxTokens,
            "max_turn_requests" | "max_turns" => Self::MaxTurns,
            "refusal" | "refused" => Self::Refused,
            "cancelled" => Self::Cancelled,
            _ => Self::Error,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: String,
    pub kind: String,
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub envelope_version: String,
    pub node_id: String,
    pub attempt: u32,
    pub reattempted: bool,
    pub text: String,
    pub stop_reason: StopReason,
    pub structured: Value,
    pub structured_provenance: Option<String>,
    pub artifacts: Vec<Artifact>,
    pub usage: Usage,
    pub events_ref: String,
    pub started_at: String,
    pub finished_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractionStatus {
    NotRequested,
    Valid,
    Failed,
}

/// Text-only readText projection. Thoughts and tool text never enter final text.
#[derive(Default)]
pub struct TextAccumulator {
    text: String,
}
impl TextAccumulator {
    pub fn agent_message_chunk(&mut self, text: &str) {
        self.text.push_str(text);
    }
    pub fn finish(self) -> String {
        self.text
    }
}

/// A CommonMark-style fence may use backticks or tildes and up to three spaces.
/// The last JSON fence is authoritative, even when malformed/unclosed.
pub fn last_json_block(text: &str) -> Option<String> {
    let mut open: Option<(u8, usize, bool, String)> = None;
    let mut last = None;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let spaces = trimmed.bytes().take_while(|b| *b == b' ').count();
        let content = if spaces <= 3 {
            &trimmed[spaces..]
        } else {
            trimmed
        };
        if let Some((marker, count, is_json, buffer)) = &mut open {
            let closing = spaces <= 3
                && content.bytes().take_while(|b| b == marker).count() >= *count
                && content
                    .trim_start_matches(char::from(*marker))
                    .trim()
                    .is_empty();
            if closing {
                if *is_json {
                    last = Some(buffer.clone());
                }
                open = None;
            } else {
                buffer.push_str(line);
            }
        } else if spaces <= 3 {
            let marker = content.as_bytes().first().copied().unwrap_or(0);
            if marker != b'`' && marker != b'~' {
                continue;
            }
            let count = content.bytes().take_while(|b| *b == marker).count();
            if count < 3 {
                continue;
            }
            let info = content[count..].trim();
            if marker == b'`' && info.contains('`') {
                continue;
            }
            let is_json = info.eq_ignore_ascii_case("json");
            if is_json {
                last = None;
            }
            open = Some((marker, count, is_json, String::new()));
        }
    }
    last
}

pub fn extract_json_final(text: &str, schema: &CompiledSchema) -> (Value, ExtractionStatus) {
    let Some(block) = last_json_block(text) else {
        return (Value::Null, ExtractionStatus::Failed);
    };
    match serde_json::from_str::<Value>(&block) {
        Ok(value) if schema.is_valid(&value) => (value, ExtractionStatus::Valid),
        _ => (Value::Null, ExtractionStatus::Failed),
    }
}

impl Envelope {
    pub fn code(meta: EnvelopeMeta, structured: Value, reason: StopReason) -> Result<Self> {
        let mut envelope = Self::normalize(
            meta,
            String::new(),
            reason,
            Usage {
                input_tokens: Some(0),
                output_tokens: Some(0),
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
            },
            None,
        )?;
        envelope.structured = structured;
        envelope.structured_provenance = (reason == StopReason::EndTurn).then(|| "code".into());
        Ok(envelope)
    }
    pub fn normalize(
        meta: EnvelopeMeta,
        text: String,
        stop_reason: StopReason,
        usage: Usage,
        schema: Option<&CompiledSchema>,
    ) -> Result<Self> {
        if meta.attempt == 0 {
            return Err(crate::Error::Definition("attempt must be positive".into()));
        }
        let (structured, status) = schema
            .map(|s| extract_json_final(&text, s))
            .unwrap_or((Value::Null, ExtractionStatus::NotRequested));
        Ok(Self {
            envelope_version: "1".into(),
            node_id: meta.node_id,
            attempt: meta.attempt,
            reattempted: meta.attempt > 1,
            text,
            stop_reason,
            structured,
            structured_provenance: (status == ExtractionStatus::Valid).then(|| "json_final".into()),
            artifacts: Vec::new(),
            usage,
            events_ref: meta.events_ref,
            started_at: meta.started_at,
            finished_at: meta.finished_at,
        })
    }
    pub fn extraction_status(&self, structured_requested: bool) -> ExtractionStatus {
        if !structured_requested {
            ExtractionStatus::NotRequested
        } else if self.structured_provenance.as_deref() == Some("json_final") {
            ExtractionStatus::Valid
        } else {
            ExtractionStatus::Failed
        }
    }
    pub fn as_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|_| crate::Error::Definition("envelope cannot be encoded".into()))
    }
}

pub struct EnvelopeMeta {
    pub node_id: String,
    pub attempt: u32,
    pub events_ref: String,
    pub started_at: String,
    pub finished_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn last_block_wins_and_a_bad_last_block_never_reuses_earlier_success() {
        let dir = tempfile::tempdir().unwrap();
        let schema=CompiledSchema::inline(json!({"type":"object","required":["verdict"],"properties":{"verdict":{"enum":["ready"]}}}),dir.path()).unwrap();
        let valid = "```json\n{\"verdict\":\"ready\"}\n```\n";
        assert_eq!(
            extract_json_final(valid, &schema).1,
            ExtractionStatus::Valid
        );
        for suffix in [
            "```json\nnot-json\n```",
            "```json\n{}\n```",
            "```json\n{}",
            "```json\nnull\n```",
        ] {
            assert_eq!(
                extract_json_final(&format!("{valid}{suffix}"), &schema),
                (Value::Null, ExtractionStatus::Failed)
            );
        }
    }
    #[test]
    fn respects_fence_boundaries_and_unicode_chunks() {
        let mut text = TextAccumulator::default();
        text.agent_message_chunk("回答：\r\n  ~~~json\r\n{");
        text.agent_message_chunk("\"中文\":true}\r\n  ~~~\r\n```text\n```json\nignore\n```\n");
        assert_eq!(
            last_json_block(&text.finish()).unwrap().trim(),
            "{\"中文\":true}"
        );
        assert!(last_json_block("plain {\"x\":1}").is_none());
        assert!(last_json_block("    ```json\n{}\n    ```").is_none());
    }
    #[test]
    fn stop_mapping_and_usage_unknowns_are_conservative() {
        assert_eq!(
            StopReason::from_acp("max_turn_requests"),
            StopReason::MaxTurns
        );
        assert_eq!(StopReason::from_acp("refusal"), StopReason::Refused);
        assert_eq!(StopReason::from_acp("future"), StopReason::Error);
        assert_eq!(Usage::default().input_tokens, None);
    }
}
