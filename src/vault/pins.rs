//! Cleanup-gated reference release. Release is a replayable control fact, never
//! a consequence of a TTL, an empty pool or a terminal status alone.
use crate::{
    Error, Result,
    event::{Event, NewEvent},
    store::{self, Store, sql},
};
use rusqlite::params;
use std::collections::BTreeSet;

fn references(flow: &store::FlowInstance) -> BTreeSet<String> {
    flow.definition
        .secret_bindings
        .as_ref()
        .into_iter()
        .flat_map(|b| b.nodes.values())
        .flat_map(|refs| refs.values().cloned())
        .collect()
}
fn closed(events: &[Event], cutoff: i64) -> Result<bool> {
    let mut terminal = false;
    let mut launches = BTreeSet::new();
    // The native journal authenticates Closed even when appended as a terminal
    // audit event. That flag forbids business dispatch, not native cleanup.
    for event in events.iter().filter(|event| {
        event.seq <= cutoff
            && (event.payload["_engine_audit_only"] != true || event.kind == "AgentLaunchClosed")
    }) {
        match event.kind.as_str() {
            "CancelRequested" | "FlowFailed" | "FlowOutputsEvaluated" | "FlowOutputFailed" => {
                terminal = true
            }
            "AgentLaunchStarted" => {
                launches.insert(
                    event.payload["agent_control"]["record"]["nonce"]
                        .as_str()
                        .ok_or(Error::Corrupt)?
                        .to_owned(),
                );
            }
            "AgentLaunchClosed"
                if !launches.remove(
                    event.payload["agent_control"]["nonce"]
                        .as_str()
                        .ok_or(Error::Corrupt)?,
                ) =>
            {
                return Err(Error::Corrupt);
            }
            _ => {}
        }
    }
    Ok(terminal && launches.is_empty() && crate::code::journal::cleanup_complete(events, cutoff)?)
}
pub(crate) fn released(flow: &store::FlowInstance, events: &[Event]) -> Result<bool> {
    let entries = events
        .iter()
        .filter(|event| event.kind == "SecretPinsReleased")
        .collect::<Vec<_>>();
    if entries.is_empty() {
        return Ok(false);
    }
    if entries.len() != 1 {
        return Err(Error::Corrupt);
    }
    let release = entries[0];
    let expected = NewEvent {
        event_id: format!("{}:SecretPinsReleased", flow.id),
        flow_instance_id: flow.id.clone(),
        node_instance_id: None,
        kind: "SecretPinsReleased".into(),
        payload: serde_json::json!({"revisions":references(flow)}),
    };
    if references(flow).is_empty()
        || !flow.status.terminal()
        || !release.same_content(&expected)
        || release.payload["_engine_audit_only"] == true
        || !closed(events, release.seq - 1)?
    {
        return Err(Error::Corrupt);
    }
    Ok(true)
}
/// Derive the original release event inside an already authenticated cleanup
/// transaction. No caller chooses revisions, rows or a terminal state.
#[cfg(feature = "integration")]
pub(crate) fn cleanup_release(
    connection: &rusqlite::Connection,
    flow_id: &str,
) -> Result<Option<NewEvent>> {
    let flow = store::get_flow(connection, flow_id)?;
    let refs = references(&flow);
    super::bindings::verify(connection, &flow)?;
    if refs.is_empty() || !flow.status.terminal() {
        return Ok(None);
    }
    let events = store::events_for(connection, flow_id)?;
    if released(&flow, &events)? {
        return Ok(None);
    }
    if !closed(&events, events.last().map_or(0, |e| e.seq))? {
        return Err(Error::Busy);
    }
    Ok(Some(NewEvent {
        event_id: format!("{flow_id}:SecretPinsReleased"),
        flow_instance_id: flow_id.into(),
        node_instance_id: None,
        kind: "SecretPinsReleased".into(),
        payload: serde_json::json!({"revisions": refs}),
    }))
}
impl Store {
    pub(crate) fn release_secret_pins(&mut self, flow_id: &str) -> Result<()> {
        let flow = self.flow(flow_id)?;
        let refs = references(&flow);
        if refs.is_empty() {
            return Ok(());
        }
        self.verify_chain()?;
        let events = self.events(Some(flow_id))?;
        crate::code::journal::verify(self, flow_id, &events)?;
        if released(&flow, &events)? {
            return Ok(());
        }
        let event = NewEvent {
            event_id: format!("{flow_id}:SecretPinsReleased"),
            flow_instance_id: flow_id.into(),
            node_instance_id: None,
            kind: "SecretPinsReleased".into(),
            payload: serde_json::json!({"revisions":refs}),
        };
        self.apply_events(
            |tx| {
                let flow = store::get_flow(tx, flow_id)?;
                let events = store::events_for(tx, flow_id)?;
                super::bindings::verify(tx, &flow)?;
                if !flow.status.terminal() || !closed(&events, events.last().map_or(0, |e| e.seq))?
                {
                    return Err(Error::Busy);
                }
                Ok(vec![event])
            },
            Some(Vec::new()),
            |tx, _| {
                sql(tx.execute(
                    "UPDATE secret_pins SET released=1 WHERE flow_instance_id=?1",
                    params![flow_id],
                ))?;
                Ok(false)
            },
        )?;
        Ok(())
    }
}
