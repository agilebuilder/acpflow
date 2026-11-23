//! Read-only token aggregation of actual turns, including descendant executions.
use crate::{Error, Result, envelope::Usage, event::Event, store::Store};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize)]
pub struct TokenTotal {
    pub known_sum: u64,
    pub complete: bool,
    pub unknown_turns: u64,
    pub source: &'static str,
}
#[derive(Debug, Clone, Serialize)]
pub struct TokenTotals {
    pub input_tokens: TokenTotal,
    pub output_tokens: TokenTotal,
    pub cache_read_tokens: TokenTotal,
    pub cache_write_tokens: TokenTotal,
    pub turns: u64,
}
fn total(values: impl Iterator<Item = (Option<u64>, bool)>) -> Result<TokenTotal> {
    let mut result = TokenTotal {
        complete: true,
        source: "acp_reported_usage",
        ..Default::default()
    };
    for (value, complete) in values {
        if let Some(value) = value {
            result.known_sum = result.known_sum.checked_add(value).ok_or(Error::Corrupt)?;
        }
        if !complete {
            result.complete = false;
            result.unknown_turns += 1;
        }
    }
    Ok(result)
}
pub(crate) fn aggregate(events: impl Iterator<Item = Event>) -> Result<TokenTotals> {
    // A response replaces the snapshot for this actual dispatch; repeated
    // reports and replay never create another billable turn.
    let mut turns = BTreeMap::<(String, String, u64, String), (Usage, Usage)>::new();
    for event in events {
        let Some(turn) = event.payload["turn_id"].as_str() else {
            continue;
        };
        let Some(node) = event.node_instance_id else {
            continue;
        };
        let Some(attempt) = event.payload["attempt"].as_u64() else {
            continue;
        };
        let key = (event.flow_instance_id, node, attempt, turn.to_owned());
        if event.kind == "prompt_dispatch" {
            turns.entry(key).or_default();
        } else if event.kind == "usage_update"
            && matches!(
                event.payload["source"].as_str(),
                Some("prompt_response" | "interrupted_prompt")
            )
            && let Some(usage) = turns.get_mut(&key)
        {
            let reported: Usage = serde_json::from_value(event.payload["usage"].clone())
                .map_err(|_| Error::Corrupt)?;
            usage.0.input_tokens = reported.input_tokens.or(usage.0.input_tokens);
            usage.0.output_tokens = reported.output_tokens.or(usage.0.output_tokens);
            usage.0.cache_read_tokens = reported.cache_read_tokens.or(usage.0.cache_read_tokens);
            usage.0.cache_write_tokens = reported.cache_write_tokens.or(usage.0.cache_write_tokens);
            usage.1 = reported;
        }
    }
    Ok(TokenTotals {
        input_tokens: total(
            turns
                .values()
                .map(|u| (u.0.input_tokens, u.1.input_tokens.is_some())),
        )?,
        output_tokens: total(
            turns
                .values()
                .map(|u| (u.0.output_tokens, u.1.output_tokens.is_some())),
        )?,
        cache_read_tokens: total(
            turns
                .values()
                .map(|u| (u.0.cache_read_tokens, u.1.cache_read_tokens.is_some())),
        )?,
        cache_write_tokens: total(
            turns
                .values()
                .map(|u| (u.0.cache_write_tokens, u.1.cache_write_tokens.is_some())),
        )?,
        turns: turns.len() as u64,
    })
}
impl Store {
    /// Counts actual child turns once, never parent envelope display totals.
    /// All attempts and late audit-only usage remain part of the result.
    pub fn flow_metering(&self, flow: &str) -> Result<TokenTotals> {
        self.consistent_read(|store| {
            crate::recovery::scan(store)?;
            store.flow(flow)?;
            let mut flows = store.descendant_flows(flow)?;
            flows.push(flow.to_owned());
            let mut events = Vec::new();
            for id in flows {
                events.extend(store.events(Some(&id))?);
            }
            events.sort_by_key(|e| e.seq);
            aggregate(events.into_iter())
        })
    }
    pub fn fan_out_metering(&self, parent_node: &str, attempt: u32) -> Result<TokenTotals> {
        self.consistent_read(|store| {
            crate::recovery::scan(store)?;
            let mut events = Vec::new();
            for id in store.fan_out_children(parent_node, attempt)? {
                events.extend(store.events(Some(&id))?);
            }
            events.sort_by_key(|e| e.seq);
            aggregate(events.into_iter())
        })
    }
}

pub(crate) fn reported_usage(totals: &TokenTotals) -> Usage {
    Usage {
        input_tokens: totals
            .input_tokens
            .complete
            .then_some(totals.input_tokens.known_sum),
        output_tokens: totals
            .output_tokens
            .complete
            .then_some(totals.output_tokens.known_sum),
        cache_read_tokens: totals
            .cache_read_tokens
            .complete
            .then_some(totals.cache_read_tokens.known_sum),
        cache_write_tokens: totals
            .cache_write_tokens
            .complete
            .then_some(totals.cache_write_tokens.known_sum),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn event(kind: &str, turn: &str, usage: serde_json::Value) -> Event {
        Event {
            seq: 0,
            event_id: String::new(),
            prev_hash: String::new(),
            hash: String::new(),
            content_hash: String::new(),
            ts: String::new(),
            flow_instance_id: "flow".into(),
            node_instance_id: Some("node".into()),
            kind: kind.into(),
            payload: json!({"attempt":1,"turn_id":turn,"source":"prompt_response","usage":usage}),
        }
    }
    #[test]
    fn incomplete_final_preserves_observed_component_as_partial() {
        let result=aggregate(vec![event("prompt_dispatch","one",json!(null)),event("usage_update","one",json!({"input_tokens":8,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null})),event("usage_update","one",json!({"input_tokens":null,"output_tokens":3,"cache_read_tokens":null,"cache_write_tokens":null}))].into_iter()).unwrap();
        assert_eq!(result.input_tokens.known_sum, 8);
        assert!(!result.input_tokens.complete);
        assert_eq!(result.input_tokens.unknown_turns, 1);
        assert_eq!(result.output_tokens.known_sum, 3);
        assert!(result.output_tokens.complete);
    }
    #[test]
    fn repeated_reports_replace_and_unknown_turns_preserve_known_subtotal() {
        let usage = json!({"input_tokens":8,"output_tokens":3,"cache_read_tokens":null,"cache_write_tokens":0});
        let result = aggregate(
            vec![
                event("prompt_dispatch", "one", json!(null)),
                event("usage_update", "one", usage.clone()),
                event("usage_update", "one", usage),
                event("prompt_dispatch", "two", json!(null)),
            ]
            .into_iter(),
        )
        .unwrap();
        assert_eq!(result.turns, 2);
        assert_eq!(result.input_tokens.known_sum, 8);
        assert!(!result.input_tokens.complete);
        assert_eq!(result.input_tokens.unknown_turns, 1);
        assert_eq!(result.cache_read_tokens.unknown_turns, 2);
    }
}
