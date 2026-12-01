//! Test oracle for closed lease retries followed by one permanent decision.
//! It observes durable classification, not an unrecorded reader-frame boundary.
use acpflow::event::Event;
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    pub episodes: u64,
    pub owned: u64,
}

pub fn audit(
    events: &[Event],
    reason: &str,
    zero_owned_prefix: bool,
) -> Result<Summary, &'static str> {
    records(
        events
            .iter()
            .map(|e| (e.kind.as_str(), e.node_instance_id.as_deref(), &e.payload)),
        reason,
        zero_owned_prefix,
    )
}

pub fn records<'a>(
    events: impl IntoIterator<Item = (&'a str, Option<&'a str>, &'a Value)>,
    reason: &str,
    zero_owned_prefix: bool,
) -> Result<Summary, &'static str> {
    let mut active: Option<(String, u64)> = None;
    let mut node = None;
    let mut nonces = BTreeSet::new();
    let mut terminal = false;
    let mut failures = 0;
    let mut summary = Summary {
        episodes: 0,
        owned: 0,
    };
    for (kind, instance, payload) in events {
        if terminal && (kind.starts_with("Code") || matches!(kind, "NodeStart" | "Start")) {
            return Err("new start or code control after terminal decision");
        }
        if kind.starts_with("Code") || kind == "NodeFailed" {
            let instance = instance.ok_or("missing node")?;
            if node.is_some_and(|expected| expected != instance) {
                return Err("different node");
            }
            node = Some(instance);
        }
        let change = &payload["code_control"]["change"];
        match kind {
            "CodeEpisodeStarted" => {
                if terminal || active.is_some() {
                    return Err("start after terminal or before close");
                }
                let nonce = change["nonce"].as_str().ok_or("missing nonce")?;
                if nonce.len() != 32
                    || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
                    || !nonces.insert(nonce.to_owned())
                {
                    return Err("invalid or repeated nonce");
                }
                active = Some((nonce.into(), 0));
                summary.episodes += 1;
            }
            "CodeWorkerOwned" => {
                let (nonce, owned) = active.as_mut().ok_or("ownership outside episode")?;
                if *owned != 0 || change["identity"]["nonce"].as_str() != Some(nonce.as_str()) {
                    return Err("duplicate or mismatched ownership");
                }
                *owned = 1;
                summary.owned += 1;
            }
            "CodeEpisodeClosed" => {
                let (nonce, owned) = active.take().ok_or("close without episode")?;
                if change["nonce"].as_str() != Some(nonce.as_str()) {
                    return Err("mismatched close");
                }
                let decision = &change["decision"];
                match decision["decision"].as_str() {
                    Some("retry")
                        if !terminal
                            && (!zero_owned_prefix || owned == 0)
                            && decision.get("reason").is_none() => {}
                    Some("failed")
                        if !terminal
                            && owned == 1
                            && decision["reason"].as_str() == Some(reason) =>
                    {
                        terminal = true
                    }
                    _ => return Err("unexpected terminal or owned retry"),
                }
            }
            "NodeFailed" => {
                if !terminal || active.is_some() || payload["reason"].as_str() != Some(reason) {
                    return Err("failure without matching terminal decision");
                }
                failures += 1;
                if failures != 1 {
                    return Err("multiple failures");
                }
            }
            "NodeComplete" | "NodeCancelled" | "RetryScheduled" | "CodeEpisodeRecovered" => {
                return Err("unexpected success, retry or recovery");
            }
            "CodeSliceReserved" | "CodeSliceSettled" if terminal || active.is_none() => {
                return Err("credit outside live episode");
            }
            _ => {}
        }
    }
    if active.is_some() || !terminal || failures != 1 {
        return Err("missing terminal closure");
    }
    Ok(summary)
}

#[cfg(test)]
mod independent_terminal_controls {
    use super::*;
    use serde_json::json;

    type Entry = (&'static str, Option<&'static str>, Value);
    const FIRST: &str = "11111111111111111111111111111111";
    const LAST: &str = "22222222222222222222222222222222";

    fn control(kind: &'static str, change: Value) -> Entry {
        (
            kind,
            Some("only-node"),
            json!({"code_control":{"change":change}}),
        )
    }
    fn start(nonce: &str) -> Entry {
        control("CodeEpisodeStarted", json!({"nonce":nonce}))
    }
    fn own(nonce: &str) -> Entry {
        control("CodeWorkerOwned", json!({"identity":{"nonce":nonce}}))
    }
    fn close(nonce: &str, decision: Value) -> Entry {
        control(
            "CodeEpisodeClosed",
            json!({"nonce":nonce,"decision":decision}),
        )
    }
    fn complete_trace() -> Vec<Entry> {
        vec![
            start(FIRST),
            close(FIRST, json!({"decision":"retry"})),
            start(LAST),
            own(LAST),
            close(LAST, json!({"decision":"failed","reason":"worker"})),
            ("NodeFailed", Some("only-node"), json!({"reason":"worker"})),
        ]
    }
    fn inspect(entries: &[Entry], zero_owned_prefix: bool) -> Result<Summary, &'static str> {
        records(
            entries
                .iter()
                .map(|(kind, node, value)| (*kind, *node, value)),
            "worker",
            zero_owned_prefix,
        )
    }

    #[test]
    fn independent_accepts_only_the_declared_prefix_ownership_scope() {
        let mut trace = complete_trace();
        assert_eq!(
            inspect(&trace, true).unwrap(),
            Summary {
                episodes: 2,
                owned: 1
            }
        );
        trace.insert(1, own(FIRST));
        assert!(inspect(&trace, true).is_err());
        assert_eq!(
            inspect(&trace, false).unwrap(),
            Summary {
                episodes: 2,
                owned: 2
            }
        );
    }

    #[test]
    fn independent_rejects_every_dispatch_or_outcome_after_terminal_failure() {
        for suffix in [
            start("33333333333333333333333333333333"),
            ("RetryScheduled", Some("only-node"), json!({})),
            ("NodeComplete", Some("only-node"), json!({})),
            ("NodeStart", Some("only-node"), json!({})),
            ("NodeFailed", Some("only-node"), json!({"reason":"worker"})),
            control("CodeSliceSettled", json!({})),
            close(LAST, json!({"decision":"retry"})),
        ] {
            let mut trace = complete_trace();
            trace.push(suffix);
            assert!(
                inspect(&trace, false).is_err(),
                "accepted post-terminal {}",
                trace.last().unwrap().0
            );
        }
    }

    #[test]
    fn independent_rejects_missing_or_mismatched_episode_lineage() {
        let original = complete_trace();
        let mut missing = original.clone();
        missing.remove(1);
        assert!(inspect(&missing, true).is_err());
        let mut duplicate = original.clone();
        duplicate.insert(2, original[1].clone());
        assert!(inspect(&duplicate, true).is_err());
        let mut wrong_nonce = original.clone();
        wrong_nonce[4] = close(FIRST, json!({"decision":"failed","reason":"worker"}));
        assert!(inspect(&wrong_nonce, true).is_err());
        let mut repeated_nonce = original.clone();
        repeated_nonce[2] = start(FIRST);
        assert!(inspect(&repeated_nonce, true).is_err());
        for node in [None, Some("foreign-node")] {
            let mut trace = original.clone();
            trace[3].1 = node;
            assert!(inspect(&trace, true).is_err());
        }
    }

    #[test]
    fn independent_rejects_wrong_permanent_reason_success_and_partial_terminal() {
        for decision in [
            json!({"decision":"failed","reason":"js_error"}),
            json!({"decision":"success"}),
            json!({"decision":"retry","reason":"worker"}),
        ] {
            let mut trace = complete_trace();
            trace[4] = close(LAST, decision);
            assert!(inspect(&trace, false).is_err());
        }
        let mut no_failure = complete_trace();
        no_failure.pop();
        assert!(inspect(&no_failure, false).is_err());
        let mut wrong_failure = complete_trace();
        wrong_failure[5].2 = json!({"reason":"js_error"});
        assert!(inspect(&wrong_failure, false).is_err());
    }

    #[test]
    fn independent_rejects_duplicate_foreign_or_absent_terminal_ownership() {
        let mut duplicate = complete_trace();
        duplicate.insert(4, own(LAST));
        assert!(inspect(&duplicate, false).is_err());
        let mut foreign = complete_trace();
        foreign[3] = own(FIRST);
        assert!(inspect(&foreign, false).is_err());
        let mut absent = complete_trace();
        absent.remove(3);
        assert!(inspect(&absent, false).is_err());
    }

    #[test]
    fn independent_rejects_a_permanent_reason_attached_to_retry_prefix() {
        for reason in [Value::Null, json!("worker"), json!("js_error")] {
            let mut trace = complete_trace();
            trace[1] = close(FIRST, json!({"decision":"retry","reason":reason}));
            assert!(inspect(&trace, false).is_err());
        }
    }
}

#[cfg(test)]
mod independent_classified_scope_dec02 {
    use super::records;
    use serde_json::{Value, json};

    type Item = (&'static str, Option<&'static str>, Value);

    fn event(kind: &'static str, nonce: u8, node: &'static str) -> Item {
        let nonce = format!("{nonce:032x}");
        let change = match kind {
            "CodeEpisodeStarted" => json!({"nonce":nonce}),
            "CodeWorkerOwned" => json!({"identity":{"nonce":nonce}}),
            "CodeEpisodeClosed" => json!({"nonce":nonce,"decision":{"decision":"retry"}}),
            _ => json!({}),
        };
        (kind, Some(node), json!({"code_control":{"change":change}}))
    }

    fn sample() -> Vec<Item> {
        let mut result = vec![
            event("CodeEpisodeStarted", 3, "subject"),
            event("CodeWorkerOwned", 3, "subject"),
            event("CodeEpisodeClosed", 3, "subject"),
            event("CodeEpisodeStarted", 4, "subject"),
            event("CodeWorkerOwned", 4, "subject"),
            event("CodeEpisodeClosed", 4, "subject"),
        ];
        result[5].2["code_control"]["change"]["decision"] =
            json!({"decision":"failed","reason":"worker"});
        result.push(("NodeFailed", Some("subject"), json!({"reason":"worker"})));
        result
    }

    fn accepted(trace: &[Item]) -> bool {
        records(
            trace
                .iter()
                .map(|(kind, node, payload)| (*kind, *node, payload)),
            "worker",
            false,
        )
        .is_ok()
    }

    #[test]
    fn classified_prefix_can_own_but_is_not_a_frame_receipt() {
        let trace = sample();
        let summary = records(
            trace
                .iter()
                .map(|(kind, node, payload)| (*kind, *node, payload)),
            "worker",
            false,
        )
        .unwrap();
        assert_eq!((summary.episodes, summary.owned), (2, 2));
        assert!(
            records(
                trace
                    .iter()
                    .map(|(kind, node, payload)| (*kind, *node, payload)),
                "worker",
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn classified_permanent_decision_forbids_every_new_control_before_node_failure() {
        // Insert directly after durable permanent closure, not merely after NodeFailed.
        for kind in [
            "CodeEpisodeStarted",
            "CodeWorkerOwned",
            "CodeEpisodeClosed",
            "CodeSliceReserved",
            "CodeSliceSettled",
            "CodeEpisodeRecovered",
            "NodeStart",
            "Start",
            "RetryScheduled",
            "NodeComplete",
            "NodeCancelled",
        ] {
            let mut trace = sample();
            trace.insert(6, event(kind, 5, "subject"));
            assert!(!accepted(&trace), "post-permanent control accepted: {kind}");
        }
    }

    #[test]
    fn classified_prefix_cannot_reuse_nonce_or_transfer_to_another_node() {
        let mut reused = sample();
        for (position, item) in reused.iter_mut().enumerate().skip(3).take(3) {
            let kind = item.0;
            let replacement = event(kind, 3, "subject");
            if position == 5 {
                item.2["code_control"]["change"]["nonce"] =
                    replacement.2["code_control"]["change"]["nonce"].clone();
            } else {
                *item = replacement;
            }
        }
        assert!(!accepted(&reused));
        for position in 0..7 {
            for node in [None, Some("different-subject")] {
                let mut trace = sample();
                trace[position].1 = node;
                assert!(!accepted(&trace), "foreign lineage accepted at {position}");
            }
        }
    }

    #[test]
    fn classified_prefix_cannot_hide_a_known_permanent_reason_in_retry() {
        for reason in [
            Value::Null,
            json!("worker"),
            json!("js_error"),
            json!("schema"),
        ] {
            let mut trace = sample();
            trace[2].2["code_control"]["change"]["decision"]["reason"] = reason;
            assert!(!accepted(&trace));
        }
        let mut missing_failure = sample();
        missing_failure.pop();
        assert!(!accepted(&missing_failure));
        let mut wrong_failure = sample();
        wrong_failure[6].2["reason"] = json!("js_error");
        assert!(!accepted(&wrong_failure));
    }

    #[test]
    fn classified_prefix_cannot_overlap_or_omit_ownership_at_terminal() {
        let mut overlap = sample();
        overlap.remove(2);
        assert!(!accepted(&overlap));
        let mut missing_terminal_owner = sample();
        missing_terminal_owner.remove(4);
        assert!(!accepted(&missing_terminal_owner));
        let mut duplicated_owner = sample();
        duplicated_owner.insert(5, event("CodeWorkerOwned", 4, "subject"));
        assert!(!accepted(&duplicated_owner));
        let mut wrong_close = sample();
        wrong_close[5].2["code_control"]["change"]["nonce"] =
            json!("00000000000000000000000000000009");
        assert!(!accepted(&wrong_close));
    }
}
