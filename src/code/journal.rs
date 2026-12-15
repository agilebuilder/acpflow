//! Code control events and protected ledger projection share Store's transaction.
#[cfg(test)]
#[path = "../../tests/support/independent_renew_batch.rs"]
mod independent_renew_batch;

use super::{
    frozen::FrozenInputs,
    ledger::{Ledger, Slice, WorkerIdentity},
};
use crate::{
    Error, Result,
    definition::Node,
    event::{self, Event, NewEvent},
    state::{FlowStatus, NodeStatus},
    store::{Store, get_flow, get_flow_status, get_node, sql},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
enum Decision {
    Success {
        output_hash: String,
    },
    Failed {
        reason: super::CodeError,
        output_hash: String,
    },
    Cancelled {
        output_hash: String,
    },
    Retry,
}
impl Decision {
    fn terminal(&self) -> bool {
        !matches!(self, Self::Retry)
    }
    fn output_hash(&self) -> Option<&str> {
        match self {
            Self::Success { output_hash }
            | Self::Failed { output_hash, .. }
            | Self::Cancelled { output_hash } => Some(output_hash),
            Self::Retry => None,
        }
    }
    fn node_kind(&self) -> Option<&'static str> {
        match self {
            Self::Success { .. } => Some("NodeComplete"),
            Self::Failed { .. } => Some("NodeFailed"),
            Self::Cancelled { .. } => Some("NodeCancelled"),
            Self::Retry => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Initialize {
        limit_ms: u64,
    },
    Reserve {
        slice: Slice,
    },
    StartEpisode {
        nonce: String,
        slices: Vec<Slice>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lifetime: Option<super::lifetime::Identity>,
    },
    CloseEpisode {
        nonce: String,
        elapsed_ms: u64,
        request_hash: String,
        decision: Decision,
    },
    RecoverEpisode {
        nonce: String,
        decision: Decision,
    },
    Own {
        identity: WorkerIdentity,
    },
    Settle {
        seq: u64,
        milliseconds: u64,
        reaped: bool,
    },
    Recover,
}
impl Action {
    fn event_id(&self, id: &str, attempt: u32, revision: u64) -> String {
        match self {
            Self::CloseEpisode { nonce, .. } | Self::RecoverEpisode { nonce, .. } => {
                format!("{id}:{attempt}:{}:{nonce}", self.kind())
            }
            _ => format!("{id}:{attempt}:{}:{revision}", self.kind()),
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Self::Initialize { .. } => "CodeInitialized",
            Self::Reserve { .. } => "CodeSliceReserved",
            Self::StartEpisode { .. } => "CodeEpisodeStarted",
            Self::CloseEpisode { .. } => "CodeEpisodeClosed",
            Self::RecoverEpisode { .. } => "CodeEpisodeRecovered",
            Self::Own { .. } => "CodeWorkerOwned",
            Self::Settle { .. } | Self::Recover => "CodeSliceSettled",
        }
    }
    fn apply(&self, previous: Option<Ledger>) -> Result<Ledger> {
        if let Self::Initialize { limit_ms } = self {
            if previous.is_some() {
                return Err(Error::Transition);
            }
            return Ledger::new(*limit_ms);
        }
        let mut ledger = previous.ok_or(Error::Corrupt)?;
        match self {
            Self::StartEpisode {
                nonce,
                slices,
                lifetime,
            } => {
                if ledger.start_episode_with_lifetime(nonce, lifetime.clone())? != *slices {
                    return Err(Error::Conflict);
                }
            }
            Self::CloseEpisode {
                nonce,
                elapsed_ms,
                decision,
                ..
            } => {
                ledger.close_episode(nonce, *elapsed_ms, decision.terminal())?;
            }
            Self::RecoverEpisode { nonce, decision } => {
                if ledger.episode.as_ref().map(|e| &e.nonce) != Some(nonce) {
                    return Err(Error::Conflict);
                }
                ledger.recover()?;
                ledger.sealed = decision.terminal();
                ledger.validate()?;
            }
            Self::Reserve { slice } => {
                if ledger.reserve(&slice.nonce)? != *slice {
                    return Err(Error::Conflict);
                }
            }
            Self::Own { identity } => ledger.own(identity.clone())?,
            Self::Settle {
                seq,
                milliseconds,
                reaped,
            } => ledger.settle(*seq, *milliseconds, *reaped)?,
            Self::Recover => ledger.recover()?,
            Self::Initialize { .. } => unreachable!(),
        }
        Ok(ledger)
    }
}
type Finish = (u64, String, super::CodeResult<serde_json::Value>);
struct FinishPlan {
    events: Vec<NewEvent>,
    output: Option<String>,
    #[cfg(feature = "integration")]
    ledger: Option<Ledger>,
}
fn build_finish(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    nonce: &str,
    finish: &Option<Finish>,
) -> Result<FinishPlan> {
    use super::CodeError;
    use crate::envelope::{Envelope, StopReason};
    let kind = if finish.is_none() {
        "CodeEpisodeRecovered"
    } else {
        "CodeEpisodeClosed"
    };
    let node = get_node(tx, id)?;
    let close_id = format!("{}:{}:{kind}:{nonce}", node.id, node.attempt);

    if let Some(existing) = crate::store::find_event(tx, &close_id)? {
        let previous: Action =
            serde_json::from_value(existing.payload["code_control"]["change"].clone())
                .map_err(|_| Error::Corrupt)?;
        match (&previous, &finish) {
            (Action::CloseEpisode { request_hash, .. }, Some((_, requested, _)))
                if request_hash == requested =>
            {
                return Ok(FinishPlan {
                    events: vec![],
                    output: None,
                    #[cfg(feature = "integration")]
                    ledger: None,
                });
            }
            (Action::RecoverEpisode { .. }, None) => {
                return Ok(FinishPlan {
                    events: vec![],
                    output: None,
                    #[cfg(feature = "integration")]
                    ledger: None,
                });
            }
            _ => return Err(Error::Conflict),
        }
    }
    let node = get_node(tx, id)?;
    let before = row(tx, id, node.attempt)?.ok_or(Error::Corrupt)?;
    if before.ledger.episode.as_ref().map(|e| e.nonce.as_str()) != Some(nonce) {
        return Err(Error::Conflict);
    }
    let flow_status = get_flow_status(tx, &node.flow_instance_id)?;
    let cancelled = matches!(flow_status, FlowStatus::Cancelled | FlowStatus::Failed);
    if !cancelled && (flow_status != FlowStatus::Running || node.status != NodeStatus::Running) {
        return Err(Error::Transition);
    }
    let mut after = before.ledger.clone();
    if let Some((elapsed, _, _)) = &finish {
        after.close_episode(nonce, *elapsed, false)?;
    } else {
        after.recover()?;
    }
    let outcome = if cancelled {
        Err(CodeError::Cancelled)
    } else if let Some((_, _, outcome)) = &finish {
        outcome.clone()
    } else if after.available()? == 0 {
        Err(CodeError::Timeout)
    } else {
        Err(CodeError::LeaseLost)
    };
    let outcome = if matches!(outcome, Err(CodeError::LeaseLost)) && after.available()? == 0 {
        Err(CodeError::Timeout)
    } else {
        outcome
    };
    let stop = match &outcome {
        Ok(_) => StopReason::EndTurn,
        Err(CodeError::Cancelled) => StopReason::Cancelled,
        _ => StopReason::Error,
    };
    let output = if matches!(outcome, Err(CodeError::LeaseLost)) {
        None
    } else {
        Some(Envelope::code(
            super::envelope_meta(&node, event::timestamp()),
            outcome
                .as_ref()
                .ok()
                .cloned()
                .unwrap_or(serde_json::Value::Null),
            stop,
        )?)
    };
    let output = output
        .map(|output| {
            crate::store::envelope_codec(
                tx,
                &node.flow_instance_id,
                output,
                (stop == StopReason::Error).then_some(crate::state::ErrorClass::Permanent),
            )
        })
        .transpose()?;
    let encoded = output.as_ref().map(event::encode).transpose()?;
    let output_hash = encoded.as_ref().map(|o| event::digest(o.as_bytes()));
    let decision = match &outcome {
        Ok(_) => Decision::Success {
            output_hash: output_hash.clone().ok_or(Error::Corrupt)?,
        },
        Err(CodeError::LeaseLost) => Decision::Retry,
        Err(CodeError::Cancelled) => Decision::Cancelled {
            output_hash: output_hash.clone().ok_or(Error::Corrupt)?,
        },
        Err(reason) => Decision::Failed {
            reason: *reason,
            output_hash: output_hash.clone().ok_or(Error::Corrupt)?,
        },
    };
    after.sealed = decision.terminal();
    after.validate()?;
    let change = match &finish {
        Some((elapsed, request_hash, _)) => Action::CloseEpisode {
            nonce: nonce.into(),
            elapsed_ms: *elapsed,
            request_hash: request_hash.clone(),
            decision: decision.clone(),
        },
        None => Action::RecoverEpisode {
            nonce: nonce.into(),
            decision: decision.clone(),
        },
    };
    let control = json!({"revision":before.revision+1,"before_hash":hash(&before.ledger)?,"after_hash":hash(&after)?,"change":change});
    let mut events = vec![NewEvent {
        event_id: close_id.clone(),
        flow_instance_id: node.flow_instance_id.clone(),
        node_instance_id: Some(id.into()),
        kind: kind.into(),
        payload: json!({"code_control":control}),
    }];
    if let Some(node_kind) = decision.node_kind() {
        let mut payload = match &decision {
            Decision::Success { .. } => json!({"envelope":output,"output_hash":output_hash}),
            Decision::Failed { reason, .. } => {
                json!({"error_class":"permanent","code":"code_error","reason":reason,"output_hash":output_hash})
            }
            _ => json!({"output_hash":output_hash}),
        };
        if node_kind == "NodeFailed"
            && crate::store::get_flow(tx, &node.flow_instance_id)?
                .definition
                .engine_semantics
                .is_some()
        {
            payload["failure_fact_version"] = json!(1);
        }
        // Envelope is protected state, never copied into the machine
        // control event. Projection uses this request-local value.
        events.push(NewEvent {
            event_id: format!("{id}:{}:{node_kind}", node.attempt),
            flow_instance_id: node.flow_instance_id,
            node_instance_id: Some(id.into()),
            kind: node_kind.into(),
            payload,
        });
    }
    // The protected envelope is carried transiently by the builder,
    // not stored in control metadata or outbox.
    Ok(FinishPlan {
        events,
        output: encoded,
        #[cfg(feature = "integration")]
        ledger: Some(after),
    })
}
fn project_finish(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    events: &[Event],
    output: &mut Option<String>,
) -> Result<bool> {
    let node = get_node(tx, id)?;
    let before = row(tx, id, node.attempt)?.ok_or(Error::Corrupt)?;
    let control = &events[0].payload["code_control"];
    if control["before_hash"] != hash(&before.ledger)? || control["revision"] != before.revision + 1
    {
        return Err(Error::Conflict);
    }
    let action: Action =
        serde_json::from_value(control["change"].clone()).map_err(|_| Error::Corrupt)?;
    let after = action.apply(Some(before.ledger))?;
    if control["after_hash"] != hash(&after)? {
        return Err(Error::Corrupt);
    }
    let updated = sql(tx.execute("UPDATE code_runs SET ledger_json=?3,revision=?4,last_event_seq=?5 WHERE node_instance_id=?1 AND attempt=?2 AND revision=?6", params![id, node.attempt, event::encode(&after)?, i64::try_from(before.revision + 1).map_err(|_| Error::Corrupt)?, events[0].seq, i64::try_from(before.revision).map_err(|_| Error::Corrupt)?]))?;
    if updated != 1 {
        return Err(Error::Conflict);
    }
    let decision = match &action {
        Action::CloseEpisode { decision, .. } | Action::RecoverEpisode { decision, .. } => decision,
        _ => return Err(Error::Corrupt),
    };
    if let Some(terminal) = events.get(1) {
        let encoded = output.take().ok_or(Error::Corrupt)?;
        if decision.output_hash() != Some(event::digest(encoded.as_bytes()).as_str()) {
            return Err(Error::Corrupt);
        }
        let (status, class) = match decision {
            Decision::Success { .. } => ("succeeded", None),
            Decision::Failed { .. } => ("failed", Some("permanent")),
            Decision::Cancelled { .. } => ("cancelled", None),
            _ => return Err(Error::Corrupt),
        };
        sql(tx.execute("UPDATE node_instances SET status=?2,error_class=?3,output_envelope=?4,finished_at=?5,last_event_seq=?6 WHERE id=?1",params![id,status,class,encoded,terminal.ts,terminal.seq]))?;
        if terminal.kind == "NodeFailed" {
            crate::failure::record_fact(tx, &node, &encoded, terminal)?;
        }
    }
    Ok(false)
}

/// A no-op requires the exact authenticated ledger receipt, not mere absence
/// of an episode. The caller also authenticates the complete frozen projection.
#[cfg(feature = "integration")]
pub(crate) fn settled_receipt(store: &Store, id: &str) -> Result<bool> {
    let node = store.node(id)?;
    let Some(current) = row(&store.connection, id, node.attempt)? else {
        return Ok(true);
    };
    if current.ledger.episode.is_some() {
        return Ok(false);
    }
    if current.ledger.owner.is_some() || !current.ledger.reserved.is_empty() {
        return Err(Error::Busy);
    }
    let event = store
        .events(Some(&node.flow_instance_id))?
        .into_iter()
        .find(|event| event.seq == current.last_seq)
        .ok_or(Error::Corrupt)?;
    let control = &event.payload["code_control"];
    if event.node_instance_id.as_deref() != Some(id)
        || control["revision"] != current.revision
        || control["after_hash"] != hash(&current.ledger)?
    {
        return Err(Error::Corrupt);
    }
    let action: Action =
        serde_json::from_value(control["change"].clone()).map_err(|_| Error::Corrupt)?;
    match action {
        Action::Initialize { .. }
            if current.ledger.episode_count == 0 && current.ledger.spent_ms == 0 =>
        {
            Ok(true)
        }
        Action::CloseEpisode { .. } | Action::RecoverEpisode { .. } => Ok(true),
        _ => Err(Error::Busy),
    }
}

/// Native proof is never serialized or minted from a task-registry observation.
/// Its actual flow lock and lifetime guard remain borrowed/owned through COMMIT.
#[cfg(feature = "integration")]
pub(crate) struct ExitProof<'lock> {
    node: String,
    attempt: u32,
    revision: u64,
    ledger: Ledger,
    _lock: ExitLock<'lock>,
    _lifetime: Option<super::lifetime::Guard>,
}
#[cfg(feature = "integration")]
enum ExitLock<'lock> {
    Borrowed(&'lock crate::store::DriverLock),
    Shared(std::sync::Arc<crate::store::DriverLock>),
}
#[cfg(feature = "integration")]
impl ExitLock<'_> {
    fn get(&self) -> &crate::store::DriverLock {
        match self {
            Self::Borrowed(lock) => lock,
            Self::Shared(lock) => lock,
        }
    }
}
#[cfg(feature = "integration")]
impl<'lock> ExitProof<'lock> {
    pub(crate) fn confirm(
        store: &Store,
        id: &str,
        lock: &'lock crate::store::DriverLock,
    ) -> Result<Self> {
        Self::confirm_lock(store, id, ExitLock::Borrowed(lock))
    }
    pub(crate) fn confirm_shared(
        store: &Store,
        id: &str,
        lock: std::sync::Arc<crate::store::DriverLock>,
    ) -> Result<ExitProof<'static>> {
        let proof = ExitProof::confirm(store, id, lock.as_ref())?;
        let ExitProof {
            node,
            attempt,
            revision,
            ledger,
            _lifetime,
            ..
        } = proof;
        Ok(ExitProof {
            node,
            attempt,
            revision,
            ledger,
            _lock: ExitLock::Shared(lock),
            _lifetime,
        })
    }
    fn confirm_lock(store: &Store, id: &str, lock: ExitLock<'lock>) -> Result<Self> {
        let (attempt, before) = store.consistent_read(|store| {
            let node = store.node(id)?;
            if !lock
                .get()
                .proves(store.database_path(), &node.flow_instance_id)
            {
                return Err(Error::PermissionDenied);
            }
            crate::recovery::validate_snapshot(store, &store.flow(&node.flow_instance_id)?)?;
            Ok((
                node.attempt,
                row(&store.connection, id, node.attempt)?.ok_or(Error::Corrupt)?,
            ))
        })?;
        let episode = before.ledger.episode.as_ref().ok_or(Error::Transition)?;
        if let Some(owner) = &before.ledger.owner {
            super::confirm_worker_exit(owner)?;
        }
        let lifetime = if let Some(identity) = &episode.lifetime {
            Some(super::lifetime::confirm(
                &store.code_lifetime_path(&episode.nonce)?,
                identity,
            )?)
        } else {
            // Match the existing legacy policy: an exact recorded native owner
            // is required when no authenticated lifetime object was persisted.
            if before.ledger.owner.is_none() {
                return Err(super::CodeError::Worker.into());
            }
            None
        };
        Ok(Self {
            node: id.into(),
            attempt,
            revision: before.revision,
            ledger: before.ledger,
            _lock: lock,
            _lifetime: lifetime,
        })
    }
    pub(crate) fn plan(&self, tx: &rusqlite::Transaction<'_>) -> Result<RecoveryPlan<'_, 'lock>> {
        let node = get_node(tx, &self.node)?;
        let current = row(tx, &self.node, node.attempt)?.ok_or(Error::Corrupt)?;
        if node.attempt != self.attempt
            || current.revision != self.revision
            || current.ledger != self.ledger
        {
            return Err(Error::Conflict);
        }
        let nonce = self
            .ledger
            .episode
            .as_ref()
            .ok_or(Error::Corrupt)?
            .nonce
            .as_str();
        let plan = build_finish(tx, &self.node, nonce, &None)?;
        if plan.events.is_empty() || plan.ledger.is_none() {
            return Err(Error::Corrupt);
        }
        Ok(RecoveryPlan { proof: self, plan })
    }
}
#[cfg(feature = "integration")]
pub(crate) enum RecoveredNode<'a> {
    Timeout(&'a str),
    Cancelled(&'a str),
}
#[cfg(feature = "integration")]
pub(crate) struct RecoveryPlan<'proof, 'lock> {
    proof: &'proof ExitProof<'lock>,
    plan: FinishPlan,
}
#[cfg(feature = "integration")]
impl RecoveryPlan<'_, '_> {
    pub(crate) fn node(&self) -> (&str, u32) {
        (&self.proof.node, self.proof.attempt)
    }
    pub(crate) fn events(&self) -> &[NewEvent] {
        &self.plan.events
    }
    pub(crate) fn ledger(&self) -> Result<(&Ledger, u64)> {
        Ok((
            self.plan.ledger.as_ref().ok_or(Error::Corrupt)?,
            self.proof.revision.checked_add(1).ok_or(Error::Corrupt)?,
        ))
    }
    pub(crate) fn terminal(&self) -> Result<Option<RecoveredNode<'_>>> {
        let action: Action =
            serde_json::from_value(self.plan.events[0].payload["code_control"]["change"].clone())
                .map_err(|_| Error::Corrupt)?;
        match action {
            Action::RecoverEpisode {
                decision: Decision::Retry,
                ..
            } if self.plan.events.len() == 1 && self.plan.output.is_none() => Ok(None),
            Action::RecoverEpisode {
                decision:
                    Decision::Failed {
                        reason: super::CodeError::Timeout,
                        ..
                    },
                ..
            } => Ok(Some(RecoveredNode::Timeout(
                self.plan.output.as_deref().ok_or(Error::Corrupt)?,
            ))),
            Action::RecoverEpisode {
                decision: Decision::Cancelled { .. },
                ..
            } => Ok(Some(RecoveredNode::Cancelled(
                self.plan.output.as_deref().ok_or(Error::Corrupt)?,
            ))),
            _ => Err(Error::Corrupt),
        }
    }
    pub(crate) fn project(&self, tx: &rusqlite::Transaction<'_>, events: &[Event]) -> Result<()> {
        if events.len() != self.plan.events.len()
            || events
                .iter()
                .zip(&self.plan.events)
                .any(|(actual, expected)| !actual.same_content(expected))
        {
            return Err(Error::Corrupt);
        }
        let mut output = self.plan.output.clone();
        project_finish(tx, &self.proof.node, events, &mut output)?;
        Ok(())
    }
}

struct Row {
    ledger: Ledger,
    revision: u64,
    last_seq: i64,
}
fn row(connection: &Connection, id: &str, attempt: u32) -> Result<Option<Row>> {
    let raw:Option<(String,i64,i64)>=sql(connection.query_row("SELECT ledger_json,revision,last_event_seq FROM code_runs WHERE node_instance_id=?1 AND attempt=?2",params![id,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional())?;
    raw.map(|(json, revision, last_seq)| {
        let ledger: Ledger = event::decode(&json)?;
        ledger.validate()?;
        if revision <= 0 {
            return Err(Error::Corrupt);
        }
        Ok(Row {
            ledger,
            revision: revision as u64,
            last_seq,
        })
    })
    .transpose()
}
fn hash(ledger: &Ledger) -> Result<String> {
    Ok(event::digest(event::encode(ledger)?.as_bytes()))
}
pub(crate) fn active(connection: &Connection, id: &str, attempt: u32) -> Result<bool> {
    Ok(row(connection, id, attempt)?.is_some_and(|r| r.ledger.episode.is_some()))
}
/// Reconstruct cleanup responsibility at a historical event boundary. A terminal
/// flow alone cannot release a reserved slice, native owner or active episode.
pub(crate) fn cleanup_complete(events: &[Event], cutoff: i64) -> Result<bool> {
    let mut ledgers = BTreeMap::<String, Ledger>::new();
    for event in events.iter().filter(|e| {
        e.seq <= cutoff
            && matches!(
                e.kind.as_str(),
                "CodeInitialized"
                    | "CodeSliceReserved"
                    | "CodeWorkerOwned"
                    | "CodeSliceSettled"
                    | "CodeEpisodeStarted"
                    | "CodeEpisodeClosed"
                    | "CodeEpisodeRecovered"
            )
    }) {
        let id = event.node_instance_id.as_ref().ok_or(Error::Corrupt)?;
        let change: Action =
            serde_json::from_value(event.payload["code_control"]["change"].clone())
                .map_err(|_| Error::Corrupt)?;
        if event.kind != change.kind() {
            return Err(Error::Corrupt);
        }
        let next = change
            .apply(ledgers.remove(id))
            .map_err(|_| Error::Corrupt)?;
        if event.payload["code_control"]["after_hash"] != hash(&next)? {
            return Err(Error::Corrupt);
        }
        ledgers.insert(id.clone(), next);
    }
    Ok(ledgers.values().all(|ledger| {
        ledger.episode.is_none() && ledger.owner.is_none() && ledger.reserved.is_empty()
    }))
}
fn write_row(
    connection: &Connection,
    id: &str,
    attempt: u32,
    ledger: &Ledger,
    revision: u64,
    seq: i64,
) -> Result<()> {
    sql(connection.execute("INSERT INTO code_runs(node_instance_id,attempt,ledger_json,revision,last_event_seq) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(node_instance_id,attempt) DO UPDATE SET ledger_json=excluded.ledger_json,revision=excluded.revision,last_event_seq=excluded.last_event_seq",params![id,attempt,event::encode(ledger)?,i64::try_from(revision).map_err(|_|Error::Corrupt)?,seq]))?;
    Ok(())
}
impl Store {
    pub(crate) fn start_code_episode(
        &mut self,
        id: &str,
        nonce: &str,
        lifetime: super::lifetime::Identity,
    ) -> Result<Vec<Slice>> {
        let mut ledger = self.code_ledger(id)?.ok_or(Error::Corrupt)?;
        let slices = ledger.start_episode_with_lifetime(nonce, Some(lifetime.clone()))?;
        self.code_change(
            id,
            Action::StartEpisode {
                nonce: nonce.into(),
                slices: slices.clone(),
                lifetime: Some(lifetime),
            },
        )?;
        Ok(slices)
    }
    /// Called only after OS identity/reaping confirmation. The builder reads
    /// cancellation and chooses the ledger and output under the same write lock.
    pub(crate) fn close_code_episode(
        &mut self,
        id: &str,
        nonce: &str,
        elapsed_ms: u64,
        result: super::CodeResult<serde_json::Value>,
    ) -> Result<super::CodeResult<serde_json::Value>> {
        let request_hash = event::digest(event::encode(&(nonce, elapsed_ms, &result))?.as_bytes());
        self.finish_code_episode(id, nonce, Some((elapsed_ms, request_hash, result)))
    }
    pub(crate) fn recover_code_episode(
        &mut self,
        id: &str,
    ) -> Result<super::CodeResult<serde_json::Value>> {
        let ledger = self.code_ledger(id)?.ok_or(Error::Corrupt)?;
        let nonce = ledger
            .episode
            .as_ref()
            .ok_or(Error::Transition)?
            .nonce
            .clone();
        self.finish_code_episode(id, &nonce, None)
    }
    fn finish_code_episode(
        &mut self,
        id: &str,
        nonce: &str,
        finish: Option<(u64, String, super::CodeResult<serde_json::Value>)>,
    ) -> Result<super::CodeResult<serde_json::Value>> {
        use super::CodeError;
        let recovery = finish.is_none();
        let kind = if recovery {
            "CodeEpisodeRecovered"
        } else {
            "CodeEpisodeClosed"
        };
        let node = self.node(id)?;
        let close_id = format!("{}:{}:{kind}:{nonce}", node.id, node.attempt);
        let built_output = std::cell::RefCell::new(None::<String>);
        self.apply_events(
            |tx| {
                let plan = build_finish(tx, id, nonce, &finish)?;
                *built_output.borrow_mut() = plan.output;
                Ok(plan.events)
            },
            None,
            |tx, events| project_finish(tx, id, events, &mut built_output.borrow_mut()),
        )?;
        let node = self.node(id)?;
        Ok(match node.status {
            NodeStatus::Succeeded => Ok(node.output_envelope.ok_or(Error::Corrupt)?.structured),
            NodeStatus::Failed => {
                let event =
                    crate::store::find_event(&self.connection, &close_id)?.ok_or(Error::Corrupt)?;
                let action: Action =
                    serde_json::from_value(event.payload["code_control"]["change"].clone())
                        .map_err(|_| Error::Corrupt)?;
                match action {
                    Action::CloseEpisode {
                        decision: Decision::Failed { reason, .. },
                        ..
                    }
                    | Action::RecoverEpisode {
                        decision: Decision::Failed { reason, .. },
                        ..
                    } => Err(reason),
                    _ => return Err(Error::Corrupt),
                }
            }
            NodeStatus::Cancelled => Err(CodeError::Cancelled),
            NodeStatus::Running => Err(CodeError::LeaseLost),
            _ => return Err(Error::Corrupt),
        })
    }
    pub(crate) fn fail_code(
        &mut self,
        id: &str,
        reason: super::CodeError,
    ) -> Result<crate::store::ApplyOutcome> {
        let node = self.node(id)?;
        if self.code_ledger(id)?.is_some_and(|l| l.episode.is_some()) {
            return Err(Error::Transition);
        }
        let flow = self.flow(&node.flow_instance_id)?;
        if !flow
            .definition
            .definition
            .nodes
            .iter()
            .any(|n| matches!(n,Node::Code(c)if c.id==node.node_id))
        {
            return Err(Error::Transition);
        }
        let output = crate::envelope::Envelope::code(
            super::envelope_meta(&node, event::timestamp()),
            serde_json::Value::Null,
            crate::envelope::StopReason::Error,
        )?;
        let output = crate::store::envelope_codec(
            &self.connection,
            &node.flow_instance_id,
            output,
            Some(crate::state::ErrorClass::Permanent),
        )?;
        let encoded = event::encode(&output)?;
        let mut new = NewEvent {
            event_id: format!("{}:{}:NodeFailed", node.id, node.attempt),
            flow_instance_id: node.flow_instance_id,
            node_instance_id: Some(node.id.clone()),
            kind: "NodeFailed".into(),
            payload: json!({"error_class":"permanent","code":"code_error","reason":reason,"output_hash":event::digest(encoded.as_bytes())}),
        };
        if flow.definition.engine_semantics.is_some() {
            new.payload["failure_fact_version"] = json!(1);
        }
        self.apply(new,None,|tx,event|{
            let node=get_node(tx,id)?;
            if get_flow(tx,&node.flow_instance_id)?.status.terminal(){return Ok(false);}
            if node.status!=NodeStatus::Running{return Err(Error::Transition);}
            sql(tx.execute("UPDATE node_instances SET status='failed',error_class='permanent',output_envelope=?2,finished_at=?3,last_event_seq=?4 WHERE id=?1",params![id,encoded,event.ts,event.seq]))?;
            crate::failure::record_fact(tx,&node,&encoded,event)?;
            Ok(false)
        })
    }
    pub fn code_ledger(&self, id: &str) -> Result<Option<Ledger>> {
        let node = self.node(id)?;
        row(&self.connection, id, node.attempt).map(|r| r.map(|r| r.ledger))
    }
    pub(crate) fn initialize_code(&mut self, id: &str) -> Result<()> {
        let node = self.node(id)?;
        if self.code_ledger(id)?.is_some() {
            return Ok(());
        }
        let flow = self.flow(&node.flow_instance_id)?;
        let code = flow
            .definition
            .definition
            .nodes
            .iter()
            .find_map(|n| match n {
                Node::Code(c) if c.id == node.node_id => Some(c),
                _ => None,
            })
            .ok_or(Error::Transition)?;
        let frozen: FrozenInputs =
            event::decode(node.input_snapshot.as_deref().ok_or(Error::Transition)?)?;
        frozen.validate(code)?;
        if frozen.preparation_error.is_some() {
            return Err(Error::Transition);
        }
        self.code_change(
            id,
            Action::Initialize {
                limit_ms: code.limits.timeout_ms,
            },
        )
    }
    pub(crate) fn reserve_code(&mut self, id: &str, nonce: &str) -> Result<Slice> {
        let mut ledger = self.code_ledger(id)?.ok_or(Error::Corrupt)?;
        if ledger.episode.is_none() {
            return Err(Error::Transition);
        }
        let slice = ledger.reserve(nonce)?;
        self.code_change(
            id,
            Action::Reserve {
                slice: slice.clone(),
            },
        )?;
        Ok(slice)
    }
    pub(crate) fn own_code(&mut self, id: &str, identity: WorkerIdentity) -> Result<()> {
        self.code_change(id, Action::Own { identity })
    }
    pub(crate) fn renew_code_window(
        &mut self,
        id: &str,
        nonce: &str,
        expired: &[Slice],
    ) -> Result<super::CodeResult<Option<Slice>>> {
        use super::CodeError;
        if expired.len() > 2 {
            return Err(Error::Transition);
        }
        let result = std::cell::RefCell::new(None);
        let applied = self.apply_events(
            |tx| {
                let node = get_node(tx, id)?;
                let status = get_flow_status(tx, &node.flow_instance_id)?;
                if matches!(status, FlowStatus::Cancelled | FlowStatus::Failed) {
                    *result.borrow_mut() = Some(Err(CodeError::Cancelled));
                    return Ok(vec![]);
                }
                if status != FlowStatus::Running || node.status != NodeStatus::Running {
                    return Err(Error::Transition);
                }
                let before = row(tx, id, node.attempt)?.ok_or(Error::Corrupt)?;
                before.ledger.validate()?;
                if before.ledger.sealed
                    || before.ledger.episode.as_ref().map(|e| e.nonce.as_str()) != Some(nonce)
                    || expired.iter().enumerate().any(|(index, slice)| {
                        slice.nonce != nonce || before.ledger.reserved.get(index) != Some(slice)
                    })
                {
                    return Err(Error::Conflict);
                }
                let mut preview = before.ledger.clone();
                let mut actions = Vec::new();
                for slice in expired {
                    preview.settle(slice.seq, slice.milliseconds, false)?;
                    actions.push(Action::Settle {
                        seq: slice.seq,
                        milliseconds: slice.milliseconds,
                        reaped: false,
                    });
                }
                let next = if preview.reserved.len() < 2 && preview.available()? > 0 {
                    let slice = preview.reserve(nonce)?;
                    actions.push(Action::Reserve {
                        slice: slice.clone(),
                    });
                    Some(slice)
                } else {
                    None
                };
                let mut ledger = before.ledger;
                let mut revision = before.revision;
                let mut events = Vec::new();
                for action in actions {
                    let before_hash = hash(&ledger)?;
                    let after = action.apply(Some(ledger))?;
                    revision = revision.checked_add(1).ok_or(Error::Corrupt)?;
                    events.push(NewEvent {
                        event_id: action.event_id(id, node.attempt, revision),
                        flow_instance_id: node.flow_instance_id.clone(),
                        node_instance_id: Some(id.into()),
                        kind: action.kind().into(),
                        payload: json!({"code_control": {
                            "revision":revision,"before_hash":before_hash,
                            "after_hash":hash(&after)?,"change":action
                        }}),
                    });
                    ledger = after;
                }
                *result.borrow_mut() = Some(Ok(next));
                Ok(events)
            },
            None,
            |tx, events| {
                let node = get_node(tx, id)?;
                let status = get_flow_status(tx, &node.flow_instance_id)?;
                if matches!(status, FlowStatus::Cancelled | FlowStatus::Failed) {
                    return Err(CodeError::Cancelled.into());
                }
                if status != FlowStatus::Running || node.status != NodeStatus::Running {
                    return Err(Error::Transition);
                }
                for event in events {
                    let before = row(tx, id, node.attempt)?.ok_or(Error::Corrupt)?;
                    let control = &event.payload["code_control"];
                    let revision = before.revision.checked_add(1).ok_or(Error::Corrupt)?;
                    if control["before_hash"] != hash(&before.ledger)?
                        || control["revision"] != revision
                        || before.ledger.episode.as_ref().map(|e| e.nonce.as_str()) != Some(nonce)
                    {
                        return Err(Error::Conflict);
                    }
                    let action: Action = serde_json::from_value(control["change"].clone())
                        .map_err(|_| Error::Corrupt)?;
                    if !matches!(
                        action,
                        Action::Settle { reaped: false, .. } | Action::Reserve { .. }
                    ) || event.kind != action.kind()
                    {
                        return Err(Error::Corrupt);
                    }
                    let after = action.apply(Some(before.ledger))?;
                    if control["after_hash"] != hash(&after)? {
                        return Err(Error::Corrupt);
                    }
                    write_row(tx, id, node.attempt, &after, revision, event.seq)?;
                }
                Ok(false)
            },
        );
        match applied {
            Err(crate::Error::Code(CodeError::Cancelled)) => Ok(Err(CodeError::Cancelled)),
            Err(error) => Err(error),
            Ok(_) => result.into_inner().ok_or(Error::Corrupt),
        }
    }
    pub(crate) fn settle_code(
        &mut self,
        id: &str,
        seq: u64,
        milliseconds: u64,
        reaped: bool,
    ) -> Result<()> {
        self.code_change(
            id,
            Action::Settle {
                seq,
                milliseconds,
                reaped,
            },
        )
    }
    fn code_change(&mut self, id: &str, action: Action) -> Result<()> {
        let node = self.node(id)?;
        let before = row(&self.connection, id, node.attempt)?;
        let before_hash = before.as_ref().map(|r| hash(&r.ledger)).transpose()?;
        let revision = before.as_ref().map_or(1, |r| r.revision + 1);
        let after = action.apply(before.map(|r| r.ledger))?;
        let control = json!({"revision":revision,"before_hash":before_hash,"after_hash":hash(&after)?,"change":action});
        let new = NewEvent {
            event_id: format!("{}:{}:{}:{revision}", node.id, node.attempt, action.kind()),
            flow_instance_id: node.flow_instance_id,
            node_instance_id: Some(node.id.clone()),
            kind: action.kind().into(),
            payload: json!({"code_control":control}),
        };
        self.apply(new,None,|tx,event|{
            let node=get_node(tx,id)?;
            let status=get_flow_status(tx,&node.flow_instance_id)?;
            let settling=matches!(action,Action::Settle{..}|Action::Recover);
            if !settling && (node.status!=NodeStatus::Running||status!=FlowStatus::Running){
                // Cancellation can commit between the supervisor's advisory
                // sample and this authorization transaction. Keep the episode
                // and reservations for confirmed-exit recovery; only classify
                // this durable stop, never normalize an arbitrary transition.
                if matches!(status,FlowStatus::Cancelled|FlowStatus::Failed){
                    return Err(super::CodeError::Cancelled.into());
                }
                return Err(Error::Transition);
            }
            let current=row(tx,id,node.attempt)?;
            if current.as_ref().map(|r|hash(&r.ledger)).transpose()?!=before_hash || current.as_ref().map_or(1,|r|r.revision+1)!=revision{return Err(Error::Conflict);}
            let encoded=event::encode(&after)?;
            sql(tx.execute("INSERT INTO code_runs(node_instance_id,attempt,ledger_json,revision,last_event_seq) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(node_instance_id,attempt) DO UPDATE SET ledger_json=excluded.ledger_json,revision=excluded.revision,last_event_seq=excluded.last_event_seq",params![id,node.attempt,encoded,i64::try_from(revision).map_err(|_|Error::Corrupt)?,event.seq]))?;
            Ok(false)
        })?;
        Ok(())
    }
}

pub(crate) fn verify(store: &Store, flow_id: &str, events: &[Event]) -> Result<()> {
    let flow = store.flow(flow_id)?;
    if !flow
        .definition
        .definition
        .nodes
        .iter()
        .any(|n| matches!(n, Node::Code(_)))
    {
        if events.iter().any(|e| {
            matches!(
                e.kind.as_str(),
                "CodeInitialized"
                    | "CodeSliceReserved"
                    | "CodeWorkerOwned"
                    | "CodeSliceSettled"
                    | "CodeEpisodeStarted"
                    | "CodeEpisodeClosed"
                    | "CodeEpisodeRecovered"
            )
        }) {
            return Err(Error::Corrupt);
        }
        if store.schema_version >= 4 {
            let count: i64 = sql(store.connection.query_row("SELECT COUNT(*) FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1",[flow_id],|r|r.get(0)))?;
            if count != 0 {
                return Err(Error::Corrupt);
            }
        }
        return Ok(());
    }
    // A node may have many slice events and a large output envelope. Decode
    // each row once per verification, never across reads or transactions.
    let nodes = store.nodes(flow_id)?;
    let by_id: BTreeMap<_, _> = nodes.iter().map(|node| (node.id.as_str(), node)).collect();
    let mut expected: BTreeMap<(String, u32), (Ledger, u64, i64)> = BTreeMap::new();
    for event in events.iter().filter(|e| {
        matches!(
            e.kind.as_str(),
            "CodeInitialized"
                | "CodeSliceReserved"
                | "CodeWorkerOwned"
                | "CodeSliceSettled"
                | "CodeEpisodeStarted"
                | "CodeEpisodeClosed"
                | "CodeEpisodeRecovered"
        )
    }) {
        let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
        let node = by_id.get(id).ok_or(Error::Corrupt)?;
        let code = flow
            .definition
            .definition
            .nodes
            .iter()
            .find_map(|n| match n {
                Node::Code(c) if c.id == node.node_id => Some(c),
                _ => None,
            })
            .ok_or(Error::Corrupt)?;
        let control = &event.payload["code_control"];
        let change: Action =
            serde_json::from_value(control["change"].clone()).map_err(|_| Error::Corrupt)?;
        let key = (id.to_string(), node.attempt);
        let previous = expected.remove(&key);
        let revision = previous.as_ref().map_or(1, |(_, r, _)| r + 1);
        let expected_before = previous
            .as_ref()
            .map(|(ledger, _, _)| hash(ledger))
            .transpose()?;
        if event.kind != change.kind()
            || event.event_id != change.event_id(id, node.attempt, revision)
            || control["revision"] != revision
            || control["before_hash"]
                != serde_json::to_value(expected_before).map_err(|_| Error::Corrupt)?
        {
            return Err(Error::Corrupt);
        }
        let next = change
            .apply(previous.map(|(l, _, _)| l))
            .map_err(|_| Error::Corrupt)?;
        if next.limit_ms != code.limits.timeout_ms || control["after_hash"] != hash(&next)? {
            return Err(Error::Corrupt);
        }
        if let Action::CloseEpisode { decision, .. } | Action::RecoverEpisode { decision, .. } =
            &change
        {
            if let Some(kind) = decision.node_kind() {
                let terminal = events
                    .iter()
                    .find(|e| e.seq == event.seq + 1)
                    .ok_or(Error::Corrupt)?;
                if terminal.kind != kind
                    || terminal.event_id != format!("{id}:{}:{kind}", node.attempt)
                    || terminal.node_instance_id.as_deref() != Some(id)
                    || terminal.payload["output_hash"].as_str() != decision.output_hash()
                {
                    return Err(Error::Corrupt);
                }
            } else if next.available()? == 0 {
                return Err(Error::Corrupt);
            }
        }
        expected.insert(key, (next, revision, event.seq));
    }
    let mut query=sql(store.connection.prepare("SELECT c.node_instance_id,c.attempt FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1"))?;
    let keys = sql(query.query_map([flow_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
    }))?
    .collect::<std::result::Result<Vec<_>, _>>()
    .map_err(|_| Error::Storage)?;
    if keys.len() != expected.len() {
        return Err(Error::Corrupt);
    }
    for (id, attempt) in keys {
        let (ledger, revision, last) = expected
            .remove(&(id.clone(), attempt))
            .ok_or(Error::Corrupt)?;
        let actual = row(&store.connection, &id, attempt)?.ok_or(Error::Corrupt)?;
        if actual.ledger != ledger || actual.revision != revision || actual.last_seq != last {
            return Err(Error::Corrupt);
        }
    }
    for node in &nodes {
        if let Some(code) = flow
            .definition
            .definition
            .nodes
            .iter()
            .find_map(|n| match n {
                Node::Code(c) if c.id == node.node_id => Some(c),
                _ => None,
            })
            && let Some(snapshot) = &node.input_snapshot
        {
            let frozen: FrozenInputs = event::decode(snapshot)?;
            if flow.status.terminal()
                || matches!(
                    node.status,
                    NodeStatus::Succeeded
                        | NodeStatus::Failed
                        | NodeStatus::Cancelled
                        | NodeStatus::Skipped
                )
            {
                frozen.validate_audit(code)?;
            } else {
                frozen.validate(code)?;
            }
            let current = flow.definition.code_executor.as_deref() == Some(super::EXECUTOR_VERSION);
            if !current && node.status != NodeStatus::Succeeded {
                continue;
            }
            let ledger = row(&store.connection, &node.id, node.attempt)?;
            if node.status == NodeStatus::Succeeded && ledger.is_none() {
                return Err(Error::Corrupt);
            }
            if current && let Some(Row { ledger, .. }) = ledger {
                if node.status == NodeStatus::Succeeded && !ledger.sealed {
                    return Err(Error::Corrupt);
                }
                if ledger.sealed
                    && !matches!(
                        node.status,
                        NodeStatus::Succeeded | NodeStatus::Failed | NodeStatus::Cancelled
                    )
                {
                    return Err(Error::Corrupt);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn failure_reaped(
    connection: &Connection,
    node: &crate::store::NodeInstance,
) -> Result<bool> {
    Ok(row(connection, &node.id, node.attempt)?.is_none_or(|r| {
        r.ledger.owner.is_none() && r.ledger.episode.is_none() && r.ledger.reserved.is_empty()
    }))
}

#[cfg(test)]
mod dispatch_cancellation_regression {
    use super::*;

    #[test]
    fn committed_cancel_rejects_late_ownership_without_losing_cleanup() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("flow.yaml");
        std::fs::write(&path, "acpflow_version: '1'\nflow: {id: cancel-race, contract_version: '1'}\nruntimes: {}\nnodes:\n  - id: calc\n    type: code\n    input: {source: flow.input}\n    code: 'while(true){}'\nedges:\n  - {id: enter, from: start, to: calc}\n  - {id: finish, from: calc, to: end}\n").unwrap();
        let definition = crate::definition::LoadedDefinition::load(&path).unwrap();
        let code = match &definition.definition.nodes[0] {
            Node::Code(code) => code,
            _ => unreachable!(),
        };
        let frozen = FrozenInputs::prepare(
            code,
            json!({}),
            directory.path(),
            &super::super::DenySecrets,
        );
        let mut store = Store::open(&directory.path().join("state.db")).unwrap();
        store
            .create_flow("race", &definition, &json!({}), directory.path())
            .unwrap();
        let node = "race:calc";
        store
            .start_node(node, &event::encode(&frozen).unwrap())
            .unwrap();
        store.initialize_code(node).unwrap();
        let nonce = "83a216e43c7049d9a2ab5a6ed5d5922c";
        let guard =
            super::super::lifetime::create(&store.code_lifetime_path(nonce).unwrap()).unwrap();
        store
            .start_code_episode(node, nonce, guard.identity.clone())
            .unwrap();
        store
            .terminate("race", FlowStatus::Cancelled, "external_cancel")
            .unwrap();
        let before = store.code_ledger(node).unwrap().unwrap();
        let sequence = store.latest_sequence().unwrap();
        // Synthetic identity: this checks only the durable authorization boundary,
        // never claims that a real process was created or reaped.
        assert!(matches!(
            store.own_code(
                node,
                WorkerIdentity {
                    nonce: nonce.into(),
                    pid: 424242,
                    creation: "synthetic".into(),
                }
            ),
            Err(Error::Code(super::super::CodeError::Cancelled))
        ));
        assert_eq!(store.code_ledger(node).unwrap().unwrap(), before);
        assert_eq!(store.latest_sequence().unwrap(), sequence);
        assert!(before.episode.is_some());
        assert!(!before.reserved.is_empty());
        assert!(!before.sealed);
        assert_eq!(store.node(node).unwrap().status, NodeStatus::Running);
        assert!(
            !store
                .events(Some("race"))
                .unwrap()
                .iter()
                .any(|e| e.kind == "CodeEpisodeClosed")
        );
    }
}
