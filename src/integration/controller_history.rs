//! Exact controller history inside the caller's authenticated SQL snapshot.
//! Reading this history creates no execution or native-cleanup authority.
use super::{facade::ControllerPhase, request::MAX_EPOCH};
use crate::{
    Error, Result,
    event::Event,
    store::{self, sql},
};
use rusqlite::Connection;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bound {
    version: u64,
    operation_id: String,
    revision: String,
    principal_id: String,
    session_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stopped {
    version: u64,
    operation_id: String,
    controller_epoch: u64,
    reason: String,
    #[serde(
        rename = "_engine_audit_only",
        default,
        deserialize_with = "present_bool"
    )]
    audit_only: Option<bool>,
}
fn present_bool<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attached {
    version: u64,
    operation_id: String,
    previous_epoch: u64,
    controller_epoch: u64,
    principal_id: String,
    session_id: String,
    detached_event_id: String,
}
pub(crate) struct Current {
    pub epoch: u64,
    pub session: String,
    pub phase: ControllerPhase,
}
struct Interval {
    epoch: u64,
    session: String,
    start: i64,
    end: Option<i64>,
}
struct History {
    current: Current,
    intervals: Vec<Interval>,
}
fn close_interval(intervals: &mut [Interval], epoch: u64, seq: i64) -> Result<()> {
    let interval = intervals.last_mut().ok_or(Error::Corrupt)?;
    if interval.epoch != epoch || seq <= interval.start {
        return Err(Error::Corrupt);
    }
    // Terminal flow history can end business eligibility before its later
    // administrative Quiescing/Detached transition. Never extend it again.
    if interval.end.is_none() {
        interval.end = Some(seq);
    }
    Ok(())
}
struct Replay<'a> {
    root: &'a str,
    operation: &'a str,
    principal: &'a str,
    creation_session: &'a str,
    revision: &'a str,
    current: Option<Current>,
    detached: Option<String>,
    terminal: bool,
    intervals: Vec<Interval>,
    last_seq: i64,
    unadmitted_pending: Option<i64>,
    unadmitted_marker: Option<i64>,
}
fn payload<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T> {
    // Deserialize the original SQL JSON directly: Value would erase duplicate
    // object keys before the closed payload structs could reject them.
    serde_json::from_str(raw).map_err(|_| Error::Corrupt)
}
impl Replay<'_> {
    fn step(&mut self, event: &Event, raw: &str) -> Result<()> {
        if event.seq <= self.last_seq || event.flow_instance_id != self.root {
            return Err(Error::Corrupt);
        }
        if let Some(marker) = self.unadmitted_pending {
            if event.kind != "IntegrationDriverDetached" || marker.checked_add(1) != Some(event.seq)
            {
                return Err(Error::Corrupt);
            }
        }
        self.last_seq = event.seq;
        let control = matches!(
            event.kind.as_str(),
            "IntegrationOperationBound"
                | "IntegrationDriverQuiescing"
                | "IntegrationDriverDetached"
                | "IntegrationDriverAttached"
                | "IntegrationDriverUnadmittedFamily"
        );
        if !control {
            if event.kind.starts_with("IntegrationDriver") {
                return Err(Error::Corrupt);
            }
            if event.payload["_engine_audit_only"] != true
                && matches!(
                    event.kind.as_str(),
                    "CancelRequested" | "FlowFailed" | "FlowOutputsEvaluated" | "FlowOutputFailed"
                )
                && !self.terminal
            {
                if let Some(owner) = &self.current {
                    close_interval(&mut self.intervals, owner.epoch, event.seq)?;
                }
                self.terminal = true;
            }
            return Ok(());
        }
        if event.node_instance_id.is_some() {
            return Err(Error::Corrupt);
        }
        if event.kind == "IntegrationOperationBound" {
            let bound: Bound = payload(raw)?;
            if self.current.is_some()
                || self.terminal
                || bound.version != 1
                || event.event_id != format!("{}:integration-bound", self.root)
                || bound.operation_id != self.operation
                || bound.principal_id != self.principal
                || bound.session_id != self.creation_session
                || bound.revision != self.revision
            {
                return Err(Error::Corrupt);
            }
            self.intervals.push(Interval {
                epoch: 1,
                session: bound.session_id.clone(),
                start: event.seq,
                end: None,
            });
            self.current = Some(Current {
                epoch: 1,
                session: bound.session_id,
                phase: ControllerPhase::Active,
            });
            return Ok(());
        }
        let current = self.current.as_mut().ok_or(Error::Corrupt)?;
        if event.kind == super::family_unadmitted_record::KIND {
            let record = super::family_unadmitted_record::Record::parse(raw)?;
            if self.terminal
                || current.phase != ControllerPhase::Quiescing
                || current.epoch != 1
                || self.unadmitted_marker.is_some()
                || record.operation_id != self.operation
                || record.flow_id != self.root
                || record.principal_id != self.principal
                || record.session_id != current.session
                || record.revision != self.revision
                || event.event_id != format!("{}:unadmitted-family:1", self.root)
            {
                return Err(Error::Corrupt);
            }
            self.unadmitted_pending = Some(event.seq);
            self.unadmitted_marker = Some(event.seq);
            return Ok(());
        }
        if event.kind == "IntegrationDriverAttached" {
            let attached: Attached = payload(raw)?;
            if self.terminal
                || current.phase != ControllerPhase::Detached
                || attached.version != 1
                || attached.operation_id != self.operation
                || attached.principal_id != self.principal
                || attached.session_id.is_empty()
                || attached.session_id.len() > 128
                || !attached
                    .session_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                || attached.previous_epoch != current.epoch
                || current.epoch >= MAX_EPOCH
                || attached.controller_epoch != current.epoch + 1
                || event.event_id
                    != format!(
                        "{}:controller-attached:{}",
                        self.root, attached.controller_epoch
                    )
                || self.detached.as_deref() != Some(attached.detached_event_id.as_str())
            {
                return Err(Error::Corrupt);
            }
            self.intervals.push(Interval {
                epoch: attached.controller_epoch,
                session: attached.session_id.clone(),
                start: event.seq,
                end: None,
            });
            current.epoch = attached.controller_epoch;
            current.session = attached.session_id;
            current.phase = ControllerPhase::Active;
            self.detached = None;
            return Ok(());
        }
        let stopped: Stopped = payload(raw)?;
        if stopped.version != 1
            || stopped.operation_id != self.operation
            || stopped.controller_epoch != current.epoch
            || stopped.audit_only != self.terminal.then_some(true)
        {
            return Err(Error::Corrupt);
        }
        if event.kind == "IntegrationDriverQuiescing" {
            if current.phase != ControllerPhase::Active
                || stopped.reason != "detach_driver"
                || event.event_id != format!("{}:controller-quiescing:{}", self.root, current.epoch)
            {
                return Err(Error::Corrupt);
            }
            close_interval(&mut self.intervals, current.epoch, event.seq)?;
            current.phase = ControllerPhase::Quiescing;
        } else {
            let legacy_terminal = self.terminal
                && stopped.reason == "terminal_shutdown"
                && matches!(
                    current.phase,
                    ControllerPhase::Active | ControllerPhase::Quiescing
                );
            let nonterminal = !self.terminal
                && stopped.reason == "detach_driver"
                && current.phase == ControllerPhase::Quiescing;
            if !(legacy_terminal || nonterminal)
                || event.event_id != format!("{}:controller-closed:{}", self.root, current.epoch)
            {
                return Err(Error::Corrupt);
            }
            close_interval(&mut self.intervals, current.epoch, event.seq)?;
            current.phase = ControllerPhase::Detached;
            self.detached = Some(event.event_id.clone());
            self.unadmitted_pending = None;
        }
        Ok(())
    }
}

/// The caller must authenticate the chain/admission in the same read or write
/// snapshot. Deliberately do not recursively invoke Agent journal verification.
fn history(connection: &Connection, operation: &str) -> Result<History> {
    if !connection.is_autocommit() {
        return history_snapshot(connection, operation);
    }
    let tx = sql(connection.unchecked_transaction())?;
    let history = history_snapshot(&tx, operation)?;
    sql(tx.commit())?;
    Ok(history)
}

fn history_snapshot(connection: &Connection, operation: &str) -> Result<History> {
    let (root, principal, creation_session, revision): (String,String,String,String) = sql(connection.query_row(
        "SELECT flow_id,principal_id,session_id,revision FROM integration_operations WHERE operation_id=?1", [operation],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))))?;
    let mut replay = Replay {
        root: &root,
        operation,
        principal: &principal,
        creation_session: &creation_session,
        revision: &revision,
        current: None,
        detached: None,
        terminal: false,
        intervals: Vec::new(),
        last_seq: 0,
        unadmitted_pending: None,
        unadmitted_marker: None,
    };
    let events = store::events_for(connection, &root)?;
    if events.first().is_none_or(|e| e.kind != "Start") {
        return Err(Error::Corrupt);
    }
    let bound_index = 1 + usize::from(
        events
            .get(1)
            .is_some_and(|e| e.kind == "SecretBindingsFrozen"),
    );
    if events
        .get(bound_index)
        .is_none_or(|e| e.kind != "IntegrationOperationBound")
    {
        return Err(Error::Corrupt);
    }
    for event in events {
        let raw: String = if matches!(
            event.kind.as_str(),
            "IntegrationOperationBound"
                | "IntegrationDriverQuiescing"
                | "IntegrationDriverDetached"
                | "IntegrationDriverAttached"
                | "IntegrationDriverUnadmittedFamily"
        ) {
            sql(connection.query_row(
                "SELECT payload FROM event_log WHERE seq=?1",
                [event.seq],
                |r| r.get(0),
            ))?
        } else {
            String::new()
        };
        replay.step(&event, &raw)?;
    }
    if replay.unadmitted_pending.is_some() {
        return Err(Error::Corrupt);
    }
    if let Some(marker) = replay.unadmitted_marker {
        let historical = super::family_unadmitted_history::at_d(connection, &root)?;
        if historical.cutoff() != marker.checked_add(1).ok_or(Error::Corrupt)? {
            return Err(Error::Corrupt);
        }
    }
    let current = replay.current.ok_or(Error::Corrupt)?;
    let projected: (String,String,i64,String) = sql(connection.query_row(
        "SELECT principal_id,session_id,epoch,phase FROM integration_controllers WHERE operation_id=?1",[operation],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))))?;
    let phase: ControllerPhase = serde_json::from_value(serde_json::Value::String(projected.3))
        .map_err(|_| Error::Corrupt)?;
    let epoch = u64::try_from(projected.2).map_err(|_| Error::Corrupt)?;
    if projected.0 != principal
        || projected.1 != current.session
        || epoch != current.epoch
        || phase != current.phase
    {
        return Err(Error::Corrupt);
    }
    Ok(History {
        current,
        intervals: replay.intervals,
    })
}

pub(crate) fn read(connection: &Connection, operation: &str) -> Result<Current> {
    Ok(history(connection, operation)?.current)
}

/// Historical metadata only, under the caller's authenticated SQL snapshot.
/// This cannot mint a native identity, Started receipt, grant or send permit.
pub(crate) fn birth_owner(
    connection: &Connection,
    operation: &str,
    epoch: u64,
    seq: i64,
) -> Result<Current> {
    let history = history(connection, operation)?;
    let exists: bool = sql(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM event_log WHERE seq=?1)",
        [seq],
        |row| row.get(0),
    ))?;
    if !exists {
        return Err(Error::Corrupt);
    }
    let interval = history
        .intervals
        .iter()
        .find(|window| window.epoch == epoch)
        .ok_or(Error::Corrupt)?;
    if seq <= interval.start || interval.end.is_some_and(|end| seq >= end) {
        return Err(Error::Corrupt);
    }
    Ok(Current {
        epoch,
        session: interval.session.clone(),
        phase: ControllerPhase::Active,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_control_payload_refuses_duplicate_null_unknown_and_noninteger_epoch() {
        for raw in [
            r#"{"version":1,"operation_id":"o","controller_epoch":1,"reason":"detach_driver","version":1}"#,
            r#"{"version":1,"operation_id":"o","controller_epoch":null,"reason":"detach_driver"}"#,
            r#"{"version":1,"operation_id":"o","controller_epoch":1,"reason":"detach_driver","extra":true}"#,
            r#"{"version":1,"operation_id":"o","controller_epoch":1.0,"reason":"detach_driver"}"#,
            r#"{"version":1,"operation_id":"o","controller_epoch":1,"reason":"detach_driver","_engine_audit_only":null}"#,
        ] {
            assert!(payload::<Stopped>(raw).is_err());
        }
        assert!(
            payload::<Stopped>(
                r#"{"version":1,"operation_id":"o","controller_epoch":1,"reason":"detach_driver"}"#
            )
            .is_ok()
        );
    }
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../tests/support/m3_birth_history_independent.rs"]
mod independent;
