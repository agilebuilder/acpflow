//! Authorized projection pages, derived from the Engine log rather than copied.
use super::facade::{Caller, Integration, OperationSnapshot};
use crate::{
    Error,
    event::{self, Event},
};
use serde::Serialize;

pub const MAX_PAGE_ITEMS: usize = 128;
pub const PROJECTION_VERSION: u8 = 1;

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("invalid cursor or page size")]
    InvalidCursor,
    #[error("cursor is ahead of its source")]
    CursorAhead,
    #[error("cursor precedes the retained projection window")]
    CursorExpired(Box<ExpiredPage>),
    #[error("retained projection history is unavailable")]
    HistoryUnavailable,
    #[error("replay page exceeds its byte limit")]
    OutputTooLarge,
    #[error("source access refused")]
    Source(#[from] Error),
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub store_id: String,
    pub flow_id: String,
    pub event_id: String,
    pub seq: String,
    pub node_id: String,
    pub attempt: u32,
    pub status: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayPage {
    pub v: u8,
    pub projection_version: u8,
    pub items: Vec<Progress>,
    pub cursor: String,
    pub caught_up: bool,
    pub snapshot: OperationSnapshot,
}
/// Current replacement authority plus an explicit, owned restart position.
/// This is a read result, never a new operation or an outbox acknowledgement.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpiredPage {
    pub v: u8,
    pub operation_id: String,
    pub after: Option<String>,
    pub retained_floor: String,
    pub restart: String,
    pub snapshot: OperationSnapshot,
}
impl std::fmt::Debug for ExpiredPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExpiredPage([authorized view omitted])")
    }
}

/// Shared with the live ACP projection: no raw payload, fingerprint or audit row.
pub(crate) fn progress(store: &str, event: &Event) -> crate::Result<Option<Progress>> {
    if event.payload["_engine_audit_only"] == true {
        return Ok(None);
    }
    let status = match event.kind.as_str() {
        "NodeStart" => "in_progress",
        "NodeComplete" => "completed",
        "NodeFailed" | "NodeCancelled" => "failed",
        _ => return Ok(None),
    };
    let node = event.node_instance_id.as_ref().ok_or(Error::Corrupt)?;
    let attempt = event
        .event_id
        .rsplit(':')
        .nth(1)
        .ok_or(Error::Corrupt)?
        .parse::<u32>()
        .map_err(|_| Error::Corrupt)?;
    if attempt == 0 {
        return Err(Error::Corrupt);
    }
    Ok(Some(Progress {
        store_id: store.into(),
        flow_id: event.flow_instance_id.clone(),
        event_id: event.event_id.clone(),
        seq: event.seq.to_string(),
        node_id: node.clone(),
        attempt,
        status,
    }))
}
pub(crate) fn cursor(caller: &Caller, operation: &str, seq: i64) -> crate::Result<String> {
    // A scope/position checksum, not a credential or an authorization grant.
    let digest = event::digest(
        event::canonical_encode(&(
            "projection:1",
            &caller.installation,
            &caller.principal,
            operation,
            seq,
        ))?
        .as_bytes(),
    );
    Ok(format!("rp1_{digest}_{seq}"))
}
fn position(caller: &Caller, operation: &str, value: &str) -> Option<i64> {
    if value.len() > 88 || !value.starts_with("rp1_") {
        return None;
    }
    let (_, tail) = value.rsplit_once('_')?;
    let seq = tail.parse::<i64>().ok().filter(|v| *v >= 0)?;
    (cursor(caller, operation, seq).ok()?.as_str() == value).then_some(seq)
}

impl Integration {
    /// Read-only: a page never drives, decides, attaches or acknowledges outbox.
    /// Current snapshot/usage are a separate authority, never replay increments.
    pub fn events(
        &self,
        caller: &Caller,
        operation: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ReplayPage, ReplayError> {
        self.events_inner(caller, operation, after, limit, None)
    }
    #[cfg(windows)]
    pub(crate) fn events_released(
        &self,
        caller: &Caller,
        operation: &str,
        after: Option<&str>,
        limit: usize,
        gate: (Option<i64>, i64, bool),
    ) -> Result<ReplayPage, ReplayError> {
        self.events_inner(caller, operation, after, limit, Some(gate))
    }
    fn events_inner(
        &self,
        caller: &Caller,
        operation: &str,
        after: Option<&str>,
        limit: usize,
        gate: Option<(Option<i64>, i64, bool)>,
    ) -> Result<ReplayPage, ReplayError> {
        self.store.consistent_read(|store| {
            let mut snapshot=self.snapshot(caller,operation)?;
            if gate.is_some_and(|(_, _, released)| !released) { snapshot.output=None; }
            if !(1..=MAX_PAGE_ITEMS).contains(&limit) {return Ok(Err(ReplayError::InvalidCursor));}
            let root=&snapshot.operation.flow_id;
            let source=store.events(Some(root))?;
            let freezes:Vec<_>=source.iter().filter(|e|e.kind=="IntegrationProjectionFrozen").collect();
            let binding=source.iter().find(|e|e.kind=="IntegrationOperationBound").ok_or(Error::Corrupt)?;
            if freezes.len()!=1 || freezes[0].event_id!=format!("{root}:integration-projection:1")
                || freezes[0].node_instance_id.is_some() || freezes[0].seq!=binding.seq+1
                || freezes[0].payload!=serde_json::json!({"version":1,"operation_id":operation,"projection_version":1}) {
                return Ok(Err(ReplayError::HistoryUnavailable));
            }
            let mut flows=std::collections::BTreeSet::from([root.clone()]);
            flows.extend(store.descendant_flows(root)?);
            let source=store.events(None)?.into_iter().filter(|e|flows.contains(&e.flow_instance_id)).collect::<Vec<_>>();
            let highest=source.last().ok_or(Error::Corrupt)?.seq;
            let supplied=after;
            let after=match after {
                None=>0,
                Some(value)=>match position(caller,operation,value) {Some(v)=>v,None=>return Ok(Err(ReplayError::InvalidCursor))},
            };
            if after>highest {return Ok(Err(ReplayError::CursorAhead));}
            if after!=0 && !source.iter().any(|e|e.seq==after) {return Ok(Err(ReplayError::InvalidCursor));}
            let floor=match gate.map_or_else(|| self.retained_floor(caller,operation,root), |(_,floor,_)| Ok(floor)) {
                Ok(value)=>value,
                Err(super::conversation::ConversationError::HistoryUnavailable)=>return Ok(Err(ReplayError::HistoryUnavailable)),
                Err(super::conversation::ConversationError::OutputTooLarge)=>return Ok(Err(ReplayError::OutputTooLarge)),
                Err(super::conversation::ConversationError::Source(cause))=>return Err(cause),
            };
            if after<floor {
                let expired=ExpiredPage{v:1,operation_id:operation.into(),after:supplied.map(str::to_owned),retained_floor:floor.to_string(),restart:cursor(caller,operation,floor)?,snapshot};
                if serde_json::to_vec(&expired).map_err(|_|Error::Corrupt)?.len()+1>super::wire::MAX_BYTES {return Ok(Err(ReplayError::OutputTooLarge));}
                return Ok(Err(ReplayError::CursorExpired(Box::new(expired))));
            }
            let barrier=gate.and_then(|(barrier,_,_)|barrier);
            if barrier.is_some_and(|before|after>=before) { return Ok(Err(ReplayError::CursorAhead)); }
            let mut scanned=after;let mut items=Vec::new();
            for event in source.iter().filter(|e|e.seq>after).take_while(|e|barrier.is_none_or(|before|e.seq<before)) {
                scanned=event.seq;
                if let Some(projected)=progress(&caller.installation,event)? {items.push(projected);}
                if items.len()==limit {break;}
            }
            let page=ReplayPage{v:1,projection_version:PROJECTION_VERSION,items,cursor:cursor(caller,operation,scanned)?,caught_up:barrier.is_none() && scanned==highest,snapshot};
            if serde_json::to_vec(&page).map_err(|_|Error::Corrupt)?.len()+1>super::wire::MAX_BYTES {return Ok(Err(ReplayError::OutputTooLarge));}
            Ok(Ok(page))
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event() -> Event {
        Event {
            seq: 17,
            event_id: "flow:node:1:NodeComplete".into(),
            prev_hash: "PRIVATE_HASH".into(),
            hash: "PRIVATE_HASH".into(),
            content_hash: "PRIVATE_HASH".into(),
            ts: "17Z".into(),
            flow_instance_id: "flow".into(),
            node_instance_id: Some("flow:node".into()),
            kind: "NodeComplete".into(),
            payload: serde_json::json!({"raw":"PRIVATE_BODY","stderr":"PRIVATE_BODY","argv":["PRIVATE_BODY"]}),
        }
    }
    #[test]
    fn progress_never_copies_raw_or_hash_fields() {
        let projected = progress("store", &event()).unwrap().unwrap();
        let text = serde_json::to_string(&projected).unwrap();
        assert!(!text.contains("PRIVATE_"));
        assert_eq!(projected.status, "completed");
        assert_eq!(projected.seq, "17");
    }
    #[test]
    fn audit_only_row_never_becomes_live_or_replayed_progress() {
        let mut event = event();
        event.payload["_engine_audit_only"] = serde_json::json!(true);
        assert!(progress("store", &event).unwrap().is_none());
    }
}
