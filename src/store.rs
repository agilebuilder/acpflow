use crate::{
    Error, Result,
    definition::{FrozenDefinition, LoadedDefinition},
    envelope::Envelope,
    event::{self, Event, NewEvent},
    state::{ErrorClass, FlowStatus, NodeStatus},
};
#[cfg(feature = "integration")]
pub(crate) const MAX_SCHEMA_VERSION: i32 = 11;
#[cfg(not(feature = "integration"))]
pub(crate) const MAX_SCHEMA_VERSION: i32 = 9;
use fs2::FileExt;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowInstance {
    pub id: String,
    pub def_id: String,
    pub def_version: String,
    pub contract_version: String,
    pub definition: FrozenDefinition,
    pub input: Value,
    pub workspace: PathBuf,
    pub status: FlowStatus,
    pub current_node_ids: Vec<String>,
    pub started_at: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInstance {
    pub id: String,
    pub flow_instance_id: String,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iteration: Option<u32>,
    pub attempt: u32,
    pub status: NodeStatus,
    pub input_snapshot: Option<String>,
    pub output_envelope: Option<Envelope>,
    #[serde(skip)]
    raw_output_envelope: Option<String>,
    pub resume_token: Option<String>,
    pub error_class: Option<ErrorClass>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub progress_snapshot: Option<crate::progress::ProgressSnapshot>,
}
impl NodeInstance {
    /// Hash/export the committed bytes, never a re-serialized logical view.
    pub fn raw_output_envelope(&self) -> Option<&str> {
        self.raw_output_envelope.as_deref()
    }
    pub fn output_hash(&self) -> Option<String> {
        self.raw_output_envelope()
            .map(|raw| event::digest(raw.as_bytes()))
    }
    pub(crate) fn event_node_key(&self) -> String {
        match (&self.region_id, self.iteration) {
            (Some(region), Some(iteration)) => {
                crate::loop_region::physical(region, iteration, &self.node_id)
            }
            _ => self.node_id.clone(),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub inserted: bool,
    pub drive: bool,
}
pub struct DriverLock {
    _file: File,
    #[cfg(feature = "integration")]
    path: PathBuf,
    #[cfg(feature = "integration")]
    id: String,
}
#[cfg(feature = "integration")]
impl DriverLock {
    pub(crate) fn proves(&self, path: &Path, id: &str) -> bool {
        self.path == path && self.id == id
    }
}

#[cfg(feature = "test-hooks")]
type ProjectionHook = Box<dyn FnOnce(&Transaction<'_>) + Send>;

pub struct Store {
    pub(crate) connection: Connection,
    path: PathBuf,
    read_only: bool,
    read_authentication: RefCell<Option<ReadAuthentication>>,
    pub(crate) schema_version: i32,
    pub(crate) agent_privacy: crate::agent_process::privacy::Contexts,
    #[cfg(feature = "integration")]
    pub(crate) integration_context: crate::integration::guard::Context,
    #[cfg(feature = "integration")]
    pub(crate) integration_cleanup: crate::integration::cleanup::Context,
    #[cfg(feature = "integration")]
    pub(crate) integration_birth: crate::integration::birth::Context,
    #[cfg(feature = "test-hooks")]
    before_projection: Option<ProjectionHook>,
}
/// Successful authentication belongs only to one immutable SQLite snapshot.
#[derive(Default)]
struct ReadAuthentication {
    chain_verified: bool,
    events: Option<Vec<Event>>,
    recovery: Option<Vec<(String, crate::recovery::RecoveryAction)>>,
}
struct ReadAuthenticationScope<'a>(&'a RefCell<Option<ReadAuthentication>>);
impl Drop for ReadAuthenticationScope<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().take();
    }
}
pub(crate) fn sql<T>(value: rusqlite::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Storage)
}
// Switching a fresh file into WAL can fail immediately when two connections
// upgrade their bootstrap read locks; SQLite need not invoke busy_timeout here.
fn configure_wal(connection: &Connection) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break Err(Error::Storage);
        }
        sql(connection.busy_timeout(remaining))?;
        match connection.execute_batch("PRAGMA journal_mode=WAL;") {
            Ok(()) => break Ok(()),
            Err(rusqlite::Error::SqliteFailure(code, _))
                if matches!(
                    code.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break Err(Error::Storage),
        }
    };
    sql(connection.busy_timeout(Duration::from_secs(5)))?;
    result
}
fn id_valid(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub fn node_instance_id(flow: &str, node: &str) -> String {
    format!("{flow}:{node}")
}

const EVENT_COLUMNS: &str =
    "seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload";
pub(crate) fn event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    let payload: String = row.get(9)?;
    Ok(Event {
        seq: row.get(0)?,
        event_id: row.get(1)?,
        prev_hash: row.get(2)?,
        hash: row.get(3)?,
        content_hash: row.get(4)?,
        ts: row.get(5)?,
        flow_instance_id: row.get(6)?,
        node_instance_id: row.get(7)?,
        kind: row.get(8)?,
        payload: serde_json::from_str(&payload).map_err(|_| rusqlite::Error::InvalidQuery)?,
    })
}
/// Authenticate persisted machine evidence within the caller's existing SQL
/// snapshot. Kept separate from Agent replay to avoid recursive verification.
/// Pure global hash-chain replay. No admission, question, Agent journal or
/// controller-history replay is called here, so historical control readers can
/// authenticate their existing snapshot without recursively re-entering them.
pub(crate) fn verified_event_chain(connection: &Connection) -> Result<Vec<Event>> {
    let mut event_query = sql(connection.prepare(&format!(
        "SELECT {EVENT_COLUMNS} FROM event_log ORDER BY seq"
    )))?;
    let events = sql(event_query.query_map([], event_row))?
        .collect::<rusqlite::Result<Vec<Event>>>()
        .map_err(|_| Error::Corrupt)?;
    let mut previous = event::GENESIS.to_owned();
    for (index, event) in events.iter().enumerate() {
        if event.seq != index as i64 + 1
            || event.prev_hash != previous
            || event.calculate_hash()? != event.hash
        {
            return Err(Error::Corrupt);
        }
        previous = event.hash.clone();
    }
    Ok(events)
}

pub(crate) fn verified_events(connection: &Connection, version: i32) -> Result<Vec<Event>> {
    if !(1..=MAX_SCHEMA_VERSION).contains(&version)
        || sql(connection.query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0)))? != version
    {
        return Err(Error::Corrupt);
    }

    #[cfg(feature = "integration")]
    if version >= 10 {
        crate::integration::storage::preflight(connection)?;
    }
    if version >= 8 {
        let invalid: i64 = sql(connection.query_row(
            "SELECT COUNT(*) FROM pragma_foreign_key_check",
            [],
            |r| r.get(0),
        ))?;
        if invalid != 0 {
            return Err(Error::Corrupt);
        }
    }
    let events = verified_event_chain(connection)?;
    let mut stmt =
        sql(connection.prepare("SELECT id,last_event_seq,last_event_hash FROM flow_instances"))?;
    let anchors = sql(stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
        ))
    }))?;
    let mut flow_ids = std::collections::BTreeSet::new();
    for anchor in anchors {
        let (id, seq, hash) = sql(anchor)?;
        flow_ids.insert(id.clone());
        let latest = events
            .iter()
            .rev()
            .find(|e| e.flow_instance_id == id)
            .ok_or(Error::Corrupt)?;
        if latest.seq != seq || latest.hash != hash {
            return Err(Error::Corrupt);
        }
    }
    if events
        .iter()
        .any(|e| !flow_ids.contains(&e.flow_instance_id))
    {
        return Err(Error::Corrupt);
    }
    if version >= 3 {
        crate::outbox::verify(connection)?;
    }
    let mut foreign_keys = sql(connection.prepare("PRAGMA foreign_key_check"))?;
    if sql(foreign_keys.query([]))?
        .next()
        .map_err(|_| Error::Storage)?
        .is_some()
    {
        return Err(Error::Corrupt);
    }
    crate::agent_process::privacy::verify_events(connection, &events)?;
    Ok(events)
}

pub(crate) fn find_event(connection: &Connection, id: &str) -> Result<Option<Event>> {
    sql(connection
        .query_row(
            &format!("SELECT {EVENT_COLUMNS} FROM event_log WHERE event_id=?1"),
            [id],
            event_row,
        )
        .optional())
}
fn flow_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FlowInstance> {
    fn json<T: serde::de::DeserializeOwned>(
        r: &rusqlite::Row<'_>,
        index: usize,
    ) -> rusqlite::Result<T> {
        let text: String = r.get(index)?;
        serde_json::from_str(&text).map_err(|_| rusqlite::Error::InvalidQuery)
    }
    Ok(FlowInstance {
        id: row.get(0)?,
        def_id: row.get(1)?,
        def_version: row.get(2)?,
        definition: json(row, 3)?,
        input: json(row, 4)?,
        workspace: PathBuf::from(row.get::<_, String>(5)?),
        status: serde_json::from_value(Value::String(row.get(6)?))
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        current_node_ids: json(row, 7)?,
        started_at: row.get(8)?,
        contract_version: row.get(9)?,
    })
}
pub(crate) fn get_flow(connection: &Connection, id: &str) -> Result<FlowInstance> {
    sql(connection.query_row("SELECT id,def_id,def_version,definition_snapshot,input,workspace,status,current_node_ids,started_at,contract_version FROM flow_instances WHERE id=?1",[id],flow_row))
}
pub(crate) fn get_flow_status(connection: &Connection, id: &str) -> Result<FlowStatus> {
    let status: String = sql(connection.query_row(
        "SELECT status FROM flow_instances WHERE id=?1",
        [id],
        |row| row.get(0),
    ))?;
    serde_json::from_value(Value::String(status)).map_err(|_| Error::Corrupt)
}
pub(crate) fn get_drivable_flow(connection: &Connection, id: &str) -> Result<FlowInstance> {
    let flow = get_flow(connection, id)?;
    if !flow.status.terminal() && flow.status != FlowStatus::Running {
        return Err(Error::Transition);
    }
    Ok(flow)
}
fn node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeInstance> {
    let output: Option<String> = row.get(6)?;
    let class: Option<String> = row.get(8)?;
    let progress: Option<String> = row.get(11)?;
    let physical: String = row.get(2)?;
    let occurrence =
        crate::loop_region::occurrence(&physical).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let (region_id, iteration, node_id) = match occurrence {
        Some((region, iteration, node)) => (Some(region), Some(iteration), node),
        None => (None, None, physical),
    };
    Ok(NodeInstance {
        id: row.get(0)?,
        flow_instance_id: row.get(1)?,
        node_id,
        region_id,
        iteration,
        attempt: row.get(3)?,
        status: serde_json::from_value(Value::String(row.get(4)?))
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        input_snapshot: row.get(5)?,
        output_envelope: output
            .as_ref()
            .map(|s| serde_json::from_str(s).map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()?,
        raw_output_envelope: output,
        resume_token: row.get(7)?,
        error_class: class
            .map(|s| {
                serde_json::from_value(Value::String(s)).map_err(|_| rusqlite::Error::InvalidQuery)
            })
            .transpose()?,
        started_at: row.get(9)?,
        finished_at: row.get(10)?,
        progress_snapshot: progress
            .map(|s| serde_json::from_str(&s).map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()?,
    })
}
pub(crate) fn get_node(connection: &Connection, id: &str) -> Result<NodeInstance> {
    sql(connection.query_row("SELECT id,flow_instance_id,node_id,attempt,status,input_snapshot,output_envelope,resume_token,error_class,started_at,finished_at,progress_snapshot FROM node_instances WHERE id=?1",[id],node_row))
}

pub(crate) fn append_uncommitted(
    tx: &Transaction<'_>,
    new: &NewEvent,
    create_secrets: Option<&[String]>,
) -> Result<Event> {
    let event = prepare_uncommitted(tx, new, create_secrets, None)?;
    insert_prepared(tx, &event)?;
    Ok(event)
}
pub(crate) fn prepare_uncommitted(
    tx: &Transaction<'_>,
    new: &NewEvent,
    create_secrets: Option<&[String]>,
    previous_entry: Option<&Event>,
) -> Result<Event> {
    if new.event_id.is_empty()
        || new.event_id.len() > 512
        || new.kind.is_empty()
        || !new.payload.is_object()
    {
        return Err(Error::Transition);
    }
    if let Some(id) = &new.node_instance_id {
        let node = get_node(tx, id)?;
        if node.flow_instance_id != new.flow_instance_id {
            return Err(Error::Transition);
        }
        if [
            "NodeStart",
            "NodeComplete",
            "NodeCancelled",
            "NodeFailed",
            "RetryScheduled",
            "SessionReady",
            "EdgeSelected",
        ]
        .contains(&new.kind.as_str())
        {
            let expected = format!("{}:{}:{}", node.id, node.attempt, new.kind);
            let valid = if new.kind == "SessionReady" {
                new.event_id.starts_with(&(expected + ":"))
            } else {
                new.event_id == expected
            };
            if !valid {
                return Err(Error::Conflict);
            }
        }
    }
    let code_control = matches!(
        new.kind.as_str(),
        "CodeInitialized"
            | "CodeSliceReserved"
            | "CodeWorkerOwned"
            | "CodeSliceSettled"
            | "CodeEpisodeStarted"
            | "CodeEpisodeClosed"
            | "CodeEpisodeRecovered"
    );
    // These internal events contain only typed machine control metadata,
    // restored exactly below. Do not decode the entire frozen schema/input
    // on every 25ms renewal; it can starve its own authorization window.
    let (audit_only, secrets) = if code_control {
        (
            get_flow_status(tx, &new.flow_instance_id)?.terminal()
                && !matches!(
                    new.kind.as_str(),
                    "CodeEpisodeClosed" | "CodeEpisodeRecovered"
                ),
            Vec::new(),
        )
    } else {
        let audit_only = create_secrets.is_none()
            && new.kind != "NodeCancelled"
            && get_flow(tx, &new.flow_instance_id)?.status.terminal();
        let secrets = match create_secrets {
            Some(s) => s.to_vec(),
            None => event::secret_values(&get_flow(tx, &new.flow_instance_id)?.input),
        };
        (audit_only, secrets)
    };
    let previous: Option<(i64, String)> = if let Some(previous) = previous_entry {
        Some((previous.seq, previous.hash.clone()))
    } else {
        sql(tx
            .query_row(
                "SELECT seq,hash FROM event_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional())?
    };
    let (seq, prev_hash) = previous
        .map(|(n, h)| (n + 1, h))
        .unwrap_or((1, event::GENESIS.into()));
    let protected = crate::agent_process::privacy::protected_node(tx, new)?.is_some();
    if protected
        && new.payload[crate::agent_process::privacy::SCOPE_KEY]
            != crate::agent_process::privacy::SCOPE
    {
        return Err(Error::Corrupt);
    }
    // Protected payloads have already passed their single normalization boundary
    // BEFORE idempotency. A second redaction can rewrite an existing mask.
    let mut payload = if protected {
        new.payload.clone()
    } else {
        event::redact(&new.payload, &secrets)
    };
    // These values are engine-generated control metadata, not model text.
    // Masking a short credential must not corrupt a digest or a route ID.
    let control_keys: &[&str] = match new.kind.as_str() {
        "SecretPinsReleased" => &["revisions"],
        "AgentSecretGuardStarted" => &["references_hash"],
        "Start" => &[
            "def_version",
            "input_hash",
            "snapshot_hash",
            "workspace_hash",
            "entry",
        ],
        "NodeStart" => &["input_hash", "preparation_failed"],
        "FlowOutputsEvaluated" => &[
            "output_hash",
            "sources_hash",
            "sources",
            "usage_through_seq",
        ],
        "FlowOutputFailed" => &[
            "code",
            "usage_through_seq",
            "rejected_output_hash",
            "rejected_finished_at",
        ],
        "FanOutChildStarted" => &["index", "child_flow_id", "plain_binding"],
        "FanOutFailed" => &["error_class"],
        "FanOutWaiting" | "FanOutResumed" => &["generation"],
        "LoopSessionTransfer" => &[
            "role_key",
            "runtime_fingerprint",
            "old_node_id",
            "old_attempt",
            "old_owner_hash",
            "new_owner_hash",
            "hint_hash",
        ],
        "recovery_summary" => &["loop_iteration", "loop_input_hash", "input_hash"],
        "LoopNextIteration" | "LoopRoundClosed" => &[
            "region_id",
            "iteration",
            "next_iteration",
            "exit_gate_result",
            "edge_id",
            "round_hash",
            "plan_hash",
            "input_hash",
        ],
        "NodeComplete" | "NodeCancelled" => &["output_hash"],
        "NodeFailed" => &[
            "error_class",
            "output_hash",
            "failure_fact_version",
            "secret_preparation_failed",
        ],
        "NodeFailedRouted" | "NodeFailureDefaulted" => &[
            "failed_event_id",
            "original_output_hash",
            "error_class",
            "effective_hash",
            "edge_id",
        ],
        "CancelRequested" | "FlowFailed" => &["code_cancel_version", "deferred_code_ids"],
        "RetryScheduled" => &["next_attempt"],
        "EdgeSelected" => &["to"],
        "SessionReady" => &[
            "generation",
            "owner_hash",
            "role_history_version",
            "agent_launch_nonce",
        ],
        "LoopSessionRebuilt" => &[
            "role_key",
            "runtime_fingerprint",
            "old_owner",
            "fences",
            "new_owner_hash",
        ],
        "node_progress" | "session_update" => &["progress_hash", "attempt", "turn_id"],
        "usage_update" => &["attempt", "turn_id", "source"],
        "prompt_dispatch" => &["attempt", "turn_id"],
        #[cfg(feature = "integration")]
        "IntegrationConversationBound" => &[
            "version",
            "operation_id",
            "revision",
            "principal_id",
            "caller_session",
            "origin_session",
            "conversation_id",
            "conversation_version",
            "sanitizer_version",
            "history_items",
            "history_bytes",
        ],
        #[cfg(feature = "integration")]
        "IntegrationContinueAccepted" => &[
            "version",
            "operation_id",
            "conversation_id",
            "controller_epoch",
            "continuation",
        ],
        #[cfg(feature = "integration")]
        "IntegrationOperationBound" => &[
            "version",
            "operation_id",
            "revision",
            "principal_id",
            "session_id",
        ],
        #[cfg(feature = "integration")]
        crate::integration::family_unadmitted_record::KIND => {
            crate::integration::family_unadmitted_record::validate_new_event(new)?;
            crate::integration::family_unadmitted_record::CONTROL_KEYS
        }
        #[cfg(feature = "integration")]
        "IntegrationDriverDetached" | "IntegrationDriverQuiescing" => {
            &["version", "operation_id", "controller_epoch", "reason"]
        }
        #[cfg(feature = "integration")]
        "IntegrationDriverAttached" => &[
            "version",
            "operation_id",
            "previous_epoch",
            "controller_epoch",
            "principal_id",
            "session_id",
            "detached_event_id",
        ],
        #[cfg(feature = "integration")]
        "QuestionRequested" | "QuestionAnswered" | "QuestionResumed" | "QuestionConsumed" => &[
            "version",
            "request_id",
            "request_kind",
            "generation",
            "controller_epoch",
            "record_commitment",
            "outcome",
            "has_data",
        ],
        "HumanRequested" => &["request_id", "request_hash", "request_kind", "generation"],
        "HumanInput" => &["request_id", "approved", "decision_hash", "has_comment"],
        "HumanResumed" | "PermissionConsumed" => &["request_id"],
        "CodeInitialized"
        | "CodeSliceReserved"
        | "CodeWorkerOwned"
        | "CodeSliceSettled"
        | "CodeEpisodeStarted"
        | "CodeEpisodeClosed"
        | "CodeEpisodeRecovered" => &["code_control"],
        "AgentLaunchStarted"
        | "AgentLaunchOwned"
        | "AgentLaunchAuthorized"
        | "AgentLaunchRevoked"
        | "AgentLaunchClosed" => &["agent_control"],
        _ => &[],
    };
    for key in control_keys {
        if let Some(value) = new.payload.get(key) {
            payload[*key] = value.clone();
        }
    }
    // Only the closed diagnostic DTO is exempt. No free-form field, sibling
    // body or same-named Agent/session_update metadata gains an exemption.
    if new.kind == "agent_connection_diagnostic" {
        let mut original = new.payload.clone();
        if let Some(map) = original.as_object_mut() {
            map.remove("attempt");
            map.remove("turn_id");
        }
        if let Some(control) = crate::acp::diagnostic::control_payload(&original) {
            for (key, value) in control.as_object().ok_or(Error::Storage)? {
                payload[key] = value.clone();
            }
            if let Some(attempt) = new.payload.get("attempt").and_then(Value::as_u64)
                && attempt > 0
                && attempt <= u32::MAX as u64
            {
                payload["attempt"] = json!(attempt);
            }
            if let Some(turn) = new.payload.get("turn_id").and_then(Value::as_str)
                && uuid::Uuid::parse_str(turn).is_ok_and(|id| id.to_string() == turn)
            {
                payload["turn_id"] = json!(turn);
            }
        }
    } else if new.kind == "process_exit"
        && let Some(control) = new
            .payload
            .get("connection_diagnostic")
            .and_then(crate::acp::diagnostic::control_payload)
    {
        payload["connection_diagnostic"] = control;
    }
    // Restore only the engine's exact nested routing references. Free text
    // beside these fields, and same-named Agent/schema metadata, stays masked.
    if new.kind == "EdgeSelected"
        && let Some(original) = new.payload.get("decision").and_then(Value::as_object)
        && let Some(decision) = payload.get_mut("decision").and_then(Value::as_object_mut)
    {
        for key in ["failure_event", "edge", "loop_edge"] {
            if let Some(value) = original.get(key) {
                decision.insert(key.into(), value.clone());
            }
        }
    }
    if audit_only && let Some(object) = payload.as_object_mut() {
        object.insert("_engine_audit_only".into(), Value::Bool(true));
    }
    let mut event = Event {
        seq,
        event_id: new.event_id.clone(),
        prev_hash,
        hash: String::new(),
        content_hash: new.content_hash()?,
        ts: event::timestamp(),
        flow_instance_id: new.flow_instance_id.clone(),
        node_instance_id: new.node_instance_id.clone(),
        kind: new.kind.clone(),
        payload,
    };
    event.hash = event.calculate_hash()?;
    Ok(event)
}
pub(crate) fn insert_prepared(tx: &Transaction<'_>, event: &Event) -> Result<()> {
    let previous: Option<(i64, String)> = sql(tx
        .query_row(
            "SELECT seq,hash FROM event_log ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional())?;
    let (seq, hash) = previous
        .map(|(seq, hash)| (seq + 1, hash))
        .unwrap_or((1, event::GENESIS.into()));
    if event.seq != seq || event.prev_hash != hash || event.calculate_hash()? != event.hash {
        return Err(Error::Conflict);
    }
    sql(tx.execute("INSERT INTO event_log(seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",params![event.seq,event.event_id,event.prev_hash,event.hash,event.content_hash,event.ts,event.flow_instance_id,event.node_instance_id,event.kind,event::encode(&event.payload)?]))?;
    Ok(())
}

impl Store {
    pub(crate) fn database_path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn code_lifetime_path(&self, nonce: &str) -> Result<PathBuf> {
        crate::code::lifetime::path(&self.path, nonce)
    }
    /// Open only an existing integration database. No create or legacy migration.
    #[cfg(feature = "integration")]
    pub(crate) fn open_existing_integration(path: &Path) -> Result<Self> {
        let connection = sql(Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        ))?;
        crate::integration::guard2::register_read_functions(&connection)?;
        sql(connection.busy_timeout(Duration::from_secs(5)))?;
        sql(connection
            .execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;"))?;
        let version: i32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if !matches!(version, 10 | 11) {
            return Err(Error::Transition);
        }
        crate::code::compat::preflight(&connection, true)?;
        crate::integration::guard::verify(&connection)?;
        sql(connection.execute_batch("COMMIT"))?;
        let (integration_context, integration_cleanup, integration_birth) =
            crate::integration::guard::register(&connection)?;
        let store = Self {
            connection,
            path: path.canonicalize().map_err(|_| Error::Storage)?,
            read_only: false,
            read_authentication: RefCell::default(),
            schema_version: version,
            agent_privacy: Default::default(),
            integration_context,
            integration_cleanup,
            #[cfg(feature = "integration")]
            integration_birth,
            #[cfg(feature = "test-hooks")]
            before_projection: None,
        };
        store.verify_chain()?;
        Ok(store)
    }
    pub fn open(path: &Path) -> Result<Self> {
        if path.exists() {
            let probe = sql(Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ))?;
            #[cfg(feature = "integration")]
            crate::integration::guard2::register_read_functions(&probe)?;
            sql(probe.busy_timeout(Duration::from_secs(5)))?;
            crate::code::compat::preflight(&probe, true)?;
        }
        crate::engine::fault_hook("code-migration-prechecked", "database");
        let connection = sql(Connection::open(path))?;
        #[cfg(feature = "integration")]
        crate::integration::guard2::register_read_functions(&connection)?;
        sql(connection.busy_timeout(Duration::from_secs(5)))?;
        sql(connection.execute_batch("PRAGMA foreign_keys=ON;"))?;
        configure_wal(&connection)?;
        sql(connection.execute_batch("PRAGMA synchronous=FULL;"))?;
        sql(connection.execute_batch("BEGIN IMMEDIATE"))?;
        let version: i32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if version > MAX_SCHEMA_VERSION {
            return Err(Error::Corrupt);
        }
        crate::code::compat::preflight(&connection, true)?;
        if version == 0 {
            sql(connection.execute_batch(include_str!("../migrations/001_initial.sql")))?;
        }
        if version < 2 {
            sql(connection.execute_batch(include_str!("../migrations/002_progress.sql")))?;
        }
        if version < 3 {
            sql(connection.execute_batch(include_str!("../migrations/003_m2_core.sql")))?;
        }
        if version < 4 {
            sql(connection.execute_batch(include_str!("../migrations/004_code.sql")))?;
        }
        if version < 5 {
            sql(connection.execute_batch(include_str!("../migrations/005_code_episodes.sql")))?;
        }
        if version < 6 {
            sql(connection.execute_batch(include_str!("../migrations/006_fan_out.sql")))?;
        }
        if version < 7 {
            sql(connection.execute_batch(include_str!("../migrations/007_loop_region.sql")))?;
        }
        if version < 8 {
            sql(connection
                .execute_batch(include_str!("../migrations/008_failure_outputs_vault.sql")))?;
        }
        if version < 9 {
            sql(connection.execute_batch(include_str!(
                "../migrations/009_failure_facts_session_history.sql"
            )))?;
        }
        sql(connection.execute_batch("COMMIT"))?;
        #[cfg(feature = "integration")]
        let (integration_context, integration_cleanup, integration_birth) =
            crate::integration::guard::register(&connection)?;
        let result = Self {
            connection,
            path: path.canonicalize().map_err(|_| Error::Storage)?,
            read_only: false,
            read_authentication: RefCell::default(),
            schema_version: version.max(9),
            agent_privacy: Default::default(),
            #[cfg(feature = "integration")]
            integration_context,
            #[cfg(feature = "integration")]
            integration_cleanup,
            #[cfg(feature = "integration")]
            integration_birth,
            #[cfg(feature = "test-hooks")]
            before_projection: None,
        };
        result.verify_chain()?;
        Ok(result)
    }
    /// Observer commands must not upgrade an old executor's database just to
    /// display its history. OS read-only mode also guards accidental SQL writes.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let store = Self::read_only_connection(path)?;
        store.verify_chain()?;
        Ok(store)
    }

    /// Authenticate the complete event/Agent journal and invoke one reader in
    /// the same OS-read-only SQLite snapshot. No unverified Store escapes.
    /// Owned return values may outlive the snapshot; Store borrows may not.
    /// Callers still validate recovery, projections and their selected root.
    /// The trusted callback is not a sandbox for other database or file access.
    pub fn with_read_only_snapshot<T>(
        path: &Path,
        read: impl FnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        let store = Self::read_only_connection(path)?;
        store.consistent_read(|store| {
            crate::code::compat::preflight(&store.connection, false)?;
            store.verify_chain()?;
            read(store)
        })
    }

    fn read_only_connection(path: &Path) -> Result<Self> {
        let connection = sql(Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ))?;
        #[cfg(feature = "integration")]
        crate::integration::guard2::register_read_functions(&connection)?;
        sql(connection.busy_timeout(Duration::from_secs(5)))?;
        let version: i32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if !(1..=MAX_SCHEMA_VERSION).contains(&version) {
            return Err(Error::Corrupt);
        }
        crate::code::compat::preflight(&connection, false)?;
        #[cfg(feature = "integration")]
        let (integration_context, integration_cleanup, integration_birth) =
            crate::integration::guard::register(&connection)?;
        let store = Self {
            connection,
            path: path.canonicalize().map_err(|_| Error::Storage)?,
            read_only: true,
            read_authentication: RefCell::default(),
            schema_version: version,
            agent_privacy: Default::default(),
            #[cfg(feature = "integration")]
            integration_context,
            #[cfg(feature = "integration")]
            integration_cleanup,
            #[cfg(feature = "integration")]
            integration_birth,
            #[cfg(feature = "test-hooks")]
            before_projection: None,
        };
        Ok(store)
    }
    pub fn lock_flow(&self, id: &str) -> Result<DriverLock> {
        #[cfg(feature = "integration")]
        {
            crate::code::compat::preflight(&self.connection, true)?;
            if self.schema_version >= 10 {
                crate::integration::guard::check(&self.connection, id)?;
            }
        }
        Self::maintenance_lock(&self.path, id)
    }
    /// Private pure-OS lock in the exact driver namespace. Maintenance callers
    /// get no controller, mutation authority, epoch or Vault capability.
    pub(crate) fn maintenance_lock(path: &Path, id: &str) -> Result<DriverLock> {
        if !id_valid(id) {
            return Err(Error::Transition);
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let dir = parent
            .join("locks")
            .join(event::digest(path.to_string_lossy().as_bytes()));
        std::fs::create_dir_all(&dir).map_err(|_| Error::Storage)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join(format!("{}.lock", event::digest(id.as_bytes()))))
            .map_err(|_| Error::Storage)?;
        file.try_lock_exclusive().map_err(|_| Error::Busy)?;
        Ok(DriverLock {
            _file: file,
            #[cfg(feature = "integration")]
            path: path.to_owned(),
            #[cfg(feature = "integration")]
            id: id.to_owned(),
        })
    }
    #[cfg(feature = "test-hooks")]
    pub fn before_projection(&mut self, hook: impl FnOnce(&Transaction<'_>) + Send + 'static) {
        self.before_projection = Some(Box::new(hook));
    }

    pub fn flow(&self, id: &str) -> Result<FlowInstance> {
        get_flow(&self.connection, id)
    }
    pub(crate) fn flow_status(&self, id: &str) -> Result<FlowStatus> {
        get_flow_status(&self.connection, id)
    }
    pub fn latest_sequence(&self) -> Result<i64> {
        sql(self
            .connection
            .query_row("SELECT COALESCE(MAX(seq),0) FROM event_log", [], |r| {
                r.get(0)
            }))
    }
    pub fn events_after(&self, seq: i64) -> Result<Vec<Event>> {
        let mut stmt = sql(self.connection.prepare(&format!(
            "SELECT {EVENT_COLUMNS} FROM event_log WHERE seq>?1 ORDER BY seq"
        )))?;
        sql(sql(stmt.query_map([seq], event_row))?.collect())
    }
    pub fn node(&self, id: &str) -> Result<NodeInstance> {
        if self.schema_version < 2 {
            return sql(self.connection.query_row("SELECT id,flow_instance_id,node_id,attempt,status,input_snapshot,output_envelope,resume_token,error_class,started_at,finished_at,NULL FROM node_instances WHERE id=?1",[id],node_row));
        }
        get_node(&self.connection, id)
    }
    pub fn flows(&self) -> Result<Vec<FlowInstance>> {
        let mut stmt=sql(self.connection.prepare("SELECT id,def_id,def_version,definition_snapshot,input,workspace,status,current_node_ids,started_at,contract_version FROM flow_instances ORDER BY id"))?;
        sql(sql(stmt.query_map([], flow_row))?.collect())
    }
    pub fn nodes(&self, flow: &str) -> Result<Vec<NodeInstance>> {
        let progress = if self.schema_version < 2 {
            "NULL"
        } else {
            "progress_snapshot"
        };
        let mut stmt=sql(self.connection.prepare(&format!("SELECT id,flow_instance_id,node_id,attempt,status,input_snapshot,output_envelope,resume_token,error_class,started_at,finished_at,{progress} FROM node_instances WHERE flow_instance_id=?1 ORDER BY id")))?;
        sql(sql(stmt.query_map([flow], node_row))?.collect())
    }
    pub fn events(&self, flow: Option<&str>) -> Result<Vec<Event>> {
        if let Some(events) = self
            .read_authentication
            .borrow()
            .as_ref()
            .filter(|authentication| authentication.chain_verified)
            .and_then(|authentication| authentication.events.as_ref())
        {
            let Some(flow) = flow else {
                return Ok(events.clone());
            };
            // Keep the original SQL selection and ordering semantics while
            // reusing payloads authenticated in this exact read snapshot.
            let mut statement = sql(self
                .connection
                .prepare("SELECT seq FROM event_log WHERE flow_instance_id=?1 ORDER BY seq"))?;
            let sequences = sql(statement.query_map([flow], |row| row.get::<_, i64>(0)))?;
            return sequences
                .map(|sequence| {
                    let sequence = sql(sequence)?;
                    let index = sequence
                        .checked_sub(1)
                        .and_then(|index| usize::try_from(index).ok())
                        .ok_or(Error::Corrupt)?;
                    events
                        .get(index)
                        .filter(|event| event.seq == sequence)
                        .cloned()
                        .ok_or(Error::Corrupt)
                })
                .collect();
        }
        let query = if flow.is_some() {
            format!("SELECT {EVENT_COLUMNS} FROM event_log WHERE flow_instance_id=?1 ORDER BY seq")
        } else {
            format!("SELECT {EVENT_COLUMNS} FROM event_log ORDER BY seq")
        };
        let mut stmt = sql(self.connection.prepare(&query))?;
        if let Some(flow) = flow {
            sql(sql(stmt.query_map([flow], event_row))?.collect())
        } else {
            sql(sql(stmt.query_map([], event_row))?.collect())
        }
    }
    pub fn verify_chain(&self) -> Result<()> {
        self.consistent_read(|store| {
            if store
                .read_authentication
                .borrow()
                .as_ref()
                .is_some_and(|authentication| authentication.chain_verified)
            {
                return Ok(());
            }
            store.verify_chain_snapshot()?;
            if let Some(authentication) = store.read_authentication.borrow_mut().as_mut() {
                authentication.chain_verified = true;
            }
            Ok(())
        })
    }
    pub fn consistent_read<T>(&self, read: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        if !self.connection.is_autocommit() {
            return read(self);
        }
        let transaction = sql(self.connection.unchecked_transaction())?;
        // A writable Store may change its projections through internal APIs.
        // Only an OS-read-only connection can reuse successful authentication.
        *self.read_authentication.borrow_mut() = self.read_only.then(ReadAuthentication::default);
        let authentication = ReadAuthenticationScope(&self.read_authentication);
        let result = read(self)?;
        drop(authentication);
        sql(transaction.commit())?;
        Ok(result)
    }
    pub(crate) fn authenticated_recovery(
        &self,
    ) -> Option<Vec<(String, crate::recovery::RecoveryAction)>> {
        self.read_authentication
            .borrow()
            .as_ref()
            .and_then(|authentication| authentication.recovery.clone())
    }
    pub(crate) fn retain_authenticated_recovery(
        &self,
        actions: &[(String, crate::recovery::RecoveryAction)],
    ) {
        if let Some(authentication) = self.read_authentication.borrow_mut().as_mut() {
            authentication.recovery = Some(actions.to_vec());
        }
    }
    fn verify_chain_snapshot(&self) -> Result<()> {
        let events = verified_events(&self.connection, self.schema_version)?;
        crate::agent_process::journal::verify_events(&self.connection, &events)?;
        if let Some(authentication) = self.read_authentication.borrow_mut().as_mut() {
            authentication.events = Some(events);
        }
        Ok(())
    }

    /// Append + projection commit is the only write boundary. External actions
    /// may run only after a successful return with drive=true.
    pub(crate) fn apply(
        &mut self,
        new: NewEvent,
        create_secrets: Option<Vec<String>>,
        project: impl FnOnce(&Transaction<'_>, &Event) -> Result<bool>,
    ) -> Result<ApplyOutcome> {
        self.apply_events(
            |_| Ok(vec![new]),
            create_secrets,
            |tx, events| project(tx, &events[0]),
        )
    }
    /// Prepare, append, project and enqueue the whole batch under one write
    /// transaction. In particular cancellation is read before choosing results.
    pub(crate) fn apply_events(
        &mut self,
        build: impl FnOnce(&Transaction<'_>) -> Result<Vec<NewEvent>>,
        create_secrets: Option<Vec<String>>,
        project: impl FnOnce(&Transaction<'_>, &[Event]) -> Result<bool>,
    ) -> Result<ApplyOutcome> {
        #[cfg(feature = "test-hooks")]
        let hook = self.before_projection.take();
        #[cfg(feature = "test-hooks")]
        crate::code::diagnostics::transaction_point(
            crate::code::diagnostics::Point::BeginEnter,
            0,
            0,
        );
        let tx_result = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate);
        #[cfg(feature = "test-hooks")]
        crate::code::diagnostics::transaction_point(
            crate::code::diagnostics::Point::BeginReturn,
            u64::from(tx_result.is_ok()),
            0,
        );
        let tx = sql(tx_result)?;
        #[cfg(feature = "integration")]
        {
            let version: i32 = sql(tx.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
            if version != self.schema_version {
                return Err(Error::Corrupt);
            }
            if version >= 10 {
                crate::integration::storage::preflight(&tx)?;
            }
        }
        let batch = build(&tx)?
            .into_iter()
            .map(|event| crate::agent_process::privacy::prepare(&tx, event, &self.agent_privacy))
            .collect::<Result<Vec<_>>>()?;
        #[cfg(feature = "integration")]
        if self.schema_version >= 10 {
            for event in &batch {
                crate::integration::guard::check(&tx, &event.flow_instance_id)?;
            }
        }
        if batch.is_empty() {
            return Ok(ApplyOutcome {
                inserted: false,
                drive: false,
            });
        }
        let fan_out_start = (batch.len() == 2
            || (batch.len() == 3
                && batch[2].kind == "SecretBindingsFrozen"
                && batch[2].flow_instance_id == batch[1].flow_instance_id
                && batch[2].node_instance_id.is_none()))
            && batch[0].kind == "FanOutChildStarted"
            && batch[1].kind == "Start"
            && batch[0].payload["child_flow_id"] == batch[1].flow_instance_id
            && batch[1].node_instance_id.is_none();
        if !fan_out_start
            && batch
                .iter()
                .any(|e| e.flow_instance_id != batch[0].flow_instance_id)
        {
            return Err(Error::Transition);
        }
        let mut duplicates = 0;
        let mut ids = std::collections::BTreeSet::new();
        for new in &batch {
            if new.event_id.is_empty()
                || new.event_id.len() > 512
                || new.kind.is_empty()
                || !new.payload.is_object()
            {
                return Err(Error::Transition);
            }
            if !ids.insert(&new.event_id) {
                return Err(Error::Conflict);
            }
            if let Some(existing) = find_event(&tx, &new.event_id)? {
                if !existing.same_content(new) {
                    return Err(Error::Conflict);
                }
                duplicates += 1;
            }
        }
        if duplicates != 0 {
            return if duplicates == batch.len() {
                Ok(ApplyOutcome {
                    inserted: false,
                    drive: false,
                })
            } else {
                Err(Error::Conflict)
            };
        }
        #[cfg(feature = "integration")]
        if self.schema_version == 11 {
            for new in &batch {
                if new.kind == "NodeComplete" {
                    let node =
                        get_node(&tx, new.node_instance_id.as_deref().ok_or(Error::Corrupt)?)?;
                    crate::integration::question_storage::ensure_free(&tx, &node.id, node.attempt)?;
                }
            }
        }
        let events = batch
            .iter()
            .map(|new| {
                #[cfg(feature = "integration")]
                self.integration_birth.before_event(&tx, new)?;
                append_uncommitted(&tx, new, create_secrets.as_deref())
            })
            .collect::<Result<Vec<_>>>()?;
        #[cfg(feature = "test-hooks")]
        if let Some(hook) = hook {
            hook(&tx);
        }
        let drive = project(&tx, &events)?;
        #[cfg(feature = "integration")]
        if self.schema_version == 11 {
            for event in &events {
                crate::integration::question_storage::invalidate(&tx, event)?;
            }
        }
        for event in &events {
            crate::outbox::enqueue(&tx, event)?;
            sql(tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1", params![event.flow_instance_id,event.seq,event.hash,event.ts]))?;
        }
        #[cfg(feature = "test-hooks")]
        crate::code::diagnostics::transaction_point(
            crate::code::diagnostics::Point::CommitEnter,
            0,
            0,
        );
        if let Some(first) = events.first()
            && let Some(node) = &first.node_instance_id
        {
            match first.kind.as_str() {
                "CodeEpisodeStarted" => {
                    crate::engine::fault_hook("code-episode-start-precommit", node)
                }
                "CodeEpisodeClosed" => {
                    crate::engine::fault_hook("code-episode-close-precommit", node)
                }
                "CodeEpisodeRecovered" => {
                    crate::engine::fault_hook("code-episode-recover-precommit", node)
                }
                _ => {}
            }
        }
        let committed = tx.commit();
        #[cfg(feature = "test-hooks")]
        crate::code::diagnostics::transaction_point(
            crate::code::diagnostics::Point::CommitReturn,
            if committed.is_ok() { 1 } else { 2 },
            0,
        );
        sql(committed)?;
        if events
            .first()
            .is_some_and(|e| e.kind == "CodeEpisodeClosed")
            && events.iter().any(|e| e.kind == "NodeComplete")
            && let Some(node) = events[0].node_instance_id.as_deref()
        {
            crate::engine::fault_hook("code-success-close-postcommit", node);
        }
        if let Some(first) = events.first()
            && let Some(node) = &first.node_instance_id
        {
            match first.kind.as_str() {
                "CodeEpisodeStarted" => {
                    crate::engine::fault_hook("code-episode-start-postcommit", node)
                }
                "CodeEpisodeClosed" => {
                    crate::engine::fault_hook("code-episode-close-postcommit", node)
                }
                "CodeEpisodeRecovered" => {
                    crate::engine::fault_hook("code-episode-recover-postcommit", node)
                }
                _ => {}
            }
        }
        Ok(ApplyOutcome {
            inserted: true,
            drive,
        })
    }

    pub fn create_flow(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        input: &Value,
        workspace: &Path,
    ) -> Result<ApplyOutcome> {
        self.create_flow_with_policy(id, definition, input, workspace, None)
    }
    /// A read-only hint, never creation authentication or the final decision.
    /// The transaction below must still authenticate any intervening winner.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn has_flow_creation(&self, id: &str) -> Result<bool> {
        sql(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM flow_instances WHERE id=?1)",
            [id],
            |row| row.get(0),
        ))
    }
    pub fn create_flow_with_policy(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        input: &Value,
        workspace: &Path,
        policy: Option<crate::permission::ExecutionPolicy>,
    ) -> Result<ApplyOutcome> {
        self.create_flow_prepared(id, definition, input, workspace, policy, |_| Ok(()))
    }
    /// Preparation is fresh-only and transaction-scoped. Existing creations
    /// authenticate and reuse their frozen bytes without consulting new names.
    pub(crate) fn create_flow_prepared(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        input: &Value,
        workspace: &Path,
        policy: Option<crate::permission::ExecutionPolicy>,
        prepare: impl FnOnce(&mut FrozenDefinition) -> Result<()>,
    ) -> Result<ApplyOutcome> {
        self.create_flow_transaction(
            id,
            definition,
            input,
            workspace,
            policy,
            prepare,
            #[cfg(feature = "integration")]
            None,
        )
    }
    #[cfg(feature = "integration")]
    pub(crate) fn create_integration_flow(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        input: &Value,
        workspace: &Path,
        policy: crate::permission::ExecutionPolicy,
        admission: &crate::integration::admission::Admission<'_>,
    ) -> Result<ApplyOutcome> {
        self.create_flow_transaction(
            id,
            definition,
            input,
            workspace,
            Some(policy),
            |snapshot| {
                snapshot.agent_vm_profiles = admission.catalog.agent_vm_profiles.clone();
                snapshot.agent_executor = admission.catalog.agent_executor.clone();
                snapshot.plain_agent_custody = admission.catalog.plain_agent_custody.clone();
                snapshot.integration_worker = admission.catalog.integration_worker.clone();
                crate::agent_process::plain_bindings::validate_scope(snapshot, workspace)?;
                Ok(())
            },
            Some(admission),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn create_flow_transaction(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        input: &Value,
        workspace: &Path,
        policy: Option<crate::permission::ExecutionPolicy>,
        prepare: impl FnOnce(&mut FrozenDefinition) -> Result<()>,
        #[cfg(feature = "integration")] admission: Option<
            &crate::integration::admission::Admission<'_>,
        >,
    ) -> Result<ApplyOutcome> {
        if !id_valid(id) {
            return Err(Error::Transition);
        }
        LoadedDefinition::from_frozen(definition.freeze()).map_err(|_| Error::Corrupt)?;
        definition.validate_input(input)?;
        let entry = definition
            .definition
            .edges
            .iter()
            .find(|e| e.from == "start")
            .ok_or(Error::Transition)?
            .to
            .clone();
        let mut snapshot = definition.freeze();
        snapshot.execution_policy = policy;
        let input_json = event::encode(input)?;
        let workspace = workspace.to_str().ok_or(Error::Storage)?.to_owned();
        let physical_entry = crate::loop_region::initial_key(&definition.definition, &entry);
        let instance = node_instance_id(id, &physical_entry);
        let planned = std::cell::RefCell::new(None);
        self.apply_events(|tx| {
            #[cfg(feature="integration")]
            if let Some(admission)=admission { admission.prepare(tx)?; }
            // Authenticate the existing creation before consulting mutable names.
            let existing: bool = sql(tx.query_row("SELECT EXISTS(SELECT 1 FROM flow_instances WHERE id=?1)",[id],|r|r.get(0)))?;
            if existing {
                let flow = get_flow(tx,id)?;
                let events = events_for(tx,id)?;
                let start = events.first().filter(|e|e.kind=="Start").ok_or(Error::Corrupt)?;
                if start.payload["snapshot_hash"] != event::digest(event::encode(&flow.definition)?.as_bytes()) { return Err(Error::Corrupt); }
                crate::vault::bindings::verify(tx,&flow)?;
                snapshot.secret_bindings = flow.definition.secret_bindings.clone();
                snapshot.engine_semantics = flow.definition.engine_semantics.clone();
                snapshot.code_executor = flow.definition.code_executor.clone();
                snapshot.agent_executor = flow.definition.agent_executor.clone();
                snapshot.event_privacy = flow.definition.event_privacy.clone();
                snapshot.agent_vm_profiles = flow.definition.agent_vm_profiles.clone();
                snapshot.plain_agent_custody = flow.definition.plain_agent_custody.clone();
                snapshot.integration_worker = flow.definition.integration_worker.clone();
            } else {
                crate::vault::bindings::freeze(tx,&mut snapshot)?;
                prepare(&mut snapshot)?;
                LoadedDefinition::from_frozen(snapshot.clone()).map_err(|_| Error::Corrupt)?;
                // No fresh protected flow may commit a foreign executor. In
                // particular, Mac callers must use explicit profile preparation
                // rather than the legacy default producer.
                if snapshot.agent_executor.as_deref().is_some_and(|protocol|
                    !crate::agent_process::native_supported_protocol(protocol)) {
                    return Err(crate::code::CodeError::IncompatibleExecutor.into());
                }
            }
            let frozen = event::encode(&snapshot)?;
            let mut events = vec![NewEvent {
                event_id: format!("{id}:start"),flow_instance_id:id.into(),node_instance_id:None,kind:"Start".into(),
                payload:json!({"def_version":definition.def_version,"input_hash":event::digest(input_json.as_bytes()),"snapshot_hash":event::digest(frozen.as_bytes()),"entry":entry,"workspace_hash":event::digest(workspace.as_bytes())}),
            }];
            if let Some(event) = crate::vault::bindings::frozen_event(id,&snapshot)? { events.push(event); }
            #[cfg(feature="integration")]
            if let Some(admission)=admission { events.push(admission.event()); events.push(admission.projection_event()); if let Some(event)=admission.conversation_event() {events.push(event);} }
            #[cfg(feature="integration")]
            if let Some(admission)=admission { crate::integration::conversation::preflight_start(admission,input,snapshot.secret_bindings.is_some(),tx,&events)?; }
            *planned.borrow_mut() = Some((frozen,snapshot.clone()));
            Ok(events)
        },Some(event::secret_values(input)),|tx,events|{
            let event = &events[0];
            let planned = planned.borrow();
            let (frozen,snapshot) = planned.as_ref().ok_or(Error::Corrupt)?;
            sql(tx.execute("INSERT INTO flow_instances(id,def_id,def_version,contract_version,definition_snapshot,input,workspace,status,current_node_ids,started_at,updated_at,last_event_seq,last_event_hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10,?11,?12)",params![id,definition.definition.flow.id,definition.def_version,definition.definition.flow.contract_version,frozen,input_json,workspace,FlowStatus::Running.as_str(),event::encode(&vec![&instance])?,event.ts,event.seq,event.hash]))?;
            crate::vault::bindings::insert(tx,id,snapshot)?;
            insert_pending(tx,id,&physical_entry,&instance,event.seq)?;Ok(true)
        })
    }

    pub fn start_node(&mut self, id: &str, input: &str) -> Result<ApplyOutcome> {
        self.start_node_mode(id, input, false)
    }
    pub(crate) fn start_preparation_failure(&mut self, id: &str) -> Result<ApplyOutcome> {
        self.start_node_mode(id, "{}", true)
    }
    fn start_node_mode(
        &mut self,
        id: &str,
        input: &str,
        preparation_failed: bool,
    ) -> Result<ApplyOutcome> {
        let node = self.node(id)?;
        let mut new = node_event(
            &node,
            "NodeStart",
            json!({"input_hash":event::digest(input.as_bytes())}),
        );
        if preparation_failed {
            new.payload["preparation_failed"] = json!(true);
        }
        self.apply(new,None,|tx,event|{
            let node=get_node(tx,id)?;let flow=get_drivable_flow(tx, &node.flow_instance_id)?;
            if flow.status.terminal(){return Ok(false);}
            if !flow.current_node_ids.contains(&node.id)||node.status!=NodeStatus::Pending{return Err(Error::Transition);}
            if node.input_snapshot.as_ref().is_some_and(|s|s!=input){return Err(Error::Conflict);}
            sql(tx.execute("UPDATE node_instances SET status=?2,input_snapshot=?3,started_at=?4,last_event_seq=?5 WHERE id=?1",params![id,NodeStatus::Running.as_str(),input,event.ts,event.seq]))?;Ok(true)
        })
    }
    pub fn set_session(
        &mut self,
        id: &str,
        session: &str,
        generation: u64,
    ) -> Result<ApplyOutcome> {
        self.set_session_for_launch(id, session, generation, None)
    }
    pub(crate) fn set_session_for_launch(
        &mut self,
        id: &str,
        session: &str,
        generation: u64,
        nonce: Option<&str>,
    ) -> Result<ApplyOutcome> {
        let node = self.node(id)?;
        if let Some(outcome) = self.set_loop_session_rebuilt(&node, session, generation, nonce)? {
            return Ok(outcome);
        }
        let mut payload = json!({"session_id":session,"generation":generation});
        if let Some(nonce) = nonce {
            payload["agent_launch_nonce"] = json!(nonce);
        }
        if self
            .flow(&node.flow_instance_id)?
            .definition
            .engine_semantics
            .is_some()
        {
            payload["role_history_version"] = json!(1);
        }
        if self
            .flow(&node.flow_instance_id)?
            .definition
            .execution_policy
            .is_some()
        {
            payload["owner_hash"] = json!(self.session_owner(&node)?);
        }
        let mut new = node_event(&node, "SessionReady", payload);
        new.event_id.push_str(&format!(":{generation}"));
        self.apply_events(
            |tx| {
                let node = get_node(tx, id)?;
                crate::agent_process::journal::validate_session_link(tx, &node, nonce)?;
                Ok(vec![new])
            },
            None,
            |tx, events| {
                let event = &events[0];
                let node = get_node(tx, id)?;
                if get_drivable_flow(tx, &node.flow_instance_id)?
                    .status
                    .terminal()
                {
                    return Ok(false);
                }
                if node.status != NodeStatus::Running {
                    return Err(Error::Transition);
                }
                sql(tx.execute(
                    "UPDATE node_instances SET resume_token=?2,last_event_seq=?3 WHERE id=?1",
                    params![id, session, event.seq],
                ))?;
                crate::loop_region::register_session(tx, &node, session, event)?;
                Ok(false)
            },
        )
    }
    pub(crate) fn session_owner(&self, node: &NodeInstance) -> Result<String> {
        session_owner_for(&self.connection, node)
    }
    pub fn complete_node(&mut self, id: &str, output: &Envelope) -> Result<ApplyOutcome> {
        let node = self.node(id)?;
        if output.error_class.is_some()
            || output.stop_reason == crate::envelope::StopReason::CodeError
            || output.structured_provenance.as_deref() == Some("degraded")
        {
            return Err(Error::Transition);
        }
        let output = envelope_codec(
            &self.connection,
            &node.flow_instance_id,
            output.clone(),
            None,
        )?;
        let output = &output;
        if self
            .flow(&node.flow_instance_id)?
            .definition
            .definition
            .nodes
            .iter()
            .any(|n| matches!(n,crate::definition::Node::Code(c)if c.id==node.node_id))
        {
            let ledger = self.code_ledger(id)?.ok_or(Error::Corrupt)?;
            if ledger.owner.is_some()
                || !ledger.sealed
                || !ledger.reserved.is_empty()
                || !output.text.is_empty()
                || output.stop_reason != crate::envelope::StopReason::EndTurn
                || output.structured_provenance.as_deref() != Some("code")
                || !output.artifacts.is_empty()
                || output.usage
                    != (crate::envelope::Usage {
                        input_tokens: Some(0),
                        output_tokens: Some(0),
                        cache_read_tokens: Some(0),
                        cache_write_tokens: Some(0),
                    })
            {
                return Err(Error::Transition);
            }
        }
        let approval = self
            .flow(&node.flow_instance_id)?
            .definition
            .definition
            .nodes
            .iter()
            .any(|n| matches!(n,crate::definition::Node::Approval(a) if a.id==node.node_id));
        if approval {
            let request = self.node_request(id)?.ok_or(Error::Transition)?;
            let approved = request.approved.ok_or(Error::Transition)?;
            let expected = serde_json::json!({"decision":if approved{"approved"}else{"rejected"},"approved":approved,"request_id":request.request_id});
            let zero = crate::envelope::Usage {
                input_tokens: Some(0),
                output_tokens: Some(0),
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
            };
            if request.status != "decided"
                || output.structured != expected
                || !output.text.is_empty()
                || output.structured_provenance.as_deref() != Some("human_input")
                || output.stop_reason != crate::envelope::StopReason::EndTurn
                || !output.artifacts.is_empty()
                || output.usage != zero
            {
                return Err(Error::Transition);
            }
        }
        if output.node_id != node.node_id
            || output.attempt != node.attempt
            || output.reattempted != (node.attempt > 1)
        {
            return Err(Error::Transition);
        }
        let output_json = event::encode(output)?;
        let new = node_event(
            &node,
            "NodeComplete",
            json!({"envelope":output,"output_hash":event::digest(output_json.as_bytes())}),
        );
        self.apply(new,None,|tx,event|{
            let node=get_node(tx,id)?;
            if get_drivable_flow(tx, &node.flow_instance_id)?.status.terminal(){return Ok(false);}
            if !node.status.allows(NodeStatus::Succeeded,false){return Err(Error::Transition);}
            sql(tx.execute("UPDATE node_instances SET status=?2,output_envelope=?3,finished_at=?4,last_event_seq=?5 WHERE id=?1",params![id,NodeStatus::Succeeded.as_str(),output_json,event.ts,event.seq]))?;Ok(false)
        })
    }
    pub fn fail_node(&mut self, id: &str, class: ErrorClass, code: &str) -> Result<ApplyOutcome> {
        self.fail_node_inner(id, class, code, false)
    }
    pub(crate) fn fail_agent_preparation(&mut self, id: &str) -> Result<ApplyOutcome> {
        self.fail_node_inner(id, ErrorClass::Permanent, "secret_preparation", true)
    }
    fn fail_node_inner(
        &mut self,
        id: &str,
        class: ErrorClass,
        code: &str,
        preparation: bool,
    ) -> Result<ApplyOutcome> {
        let node = self.node(id)?;
        let protected = std::cell::RefCell::new(None::<String>);
        self.apply_events(|tx| {
            let current = get_node(tx, id)?;
            let flow = get_drivable_flow(tx, &current.flow_instance_id)?;
            if flow.status.terminal() { return Ok(vec![]); }
            let mut payload = json!({"error_class":class,"code":code});
            if preparation {
                if !flow.definition.definition.nodes.iter().any(|n|matches!(n,crate::definition::Node::Agent(a) if a.id==current.node_id && !a.secrets.is_empty())) {return Err(Error::Transition);}
                // The exemption is deliberately conservative: after any native
                // authorization this flow must recover its complete value guard.
                if !events_for(tx,&flow.id)?.iter().any(|e|matches!(e.kind.as_str(),"AgentSecretGuardStarted"|"AgentLaunchAuthorized")) {
                    payload["secret_preparation_failed"]=json!(true);
                }
            }
            if flow.definition.engine_semantics.as_deref() == Some(crate::outputs::SEMANTICS) {
                if flow.definition.definition.nodes.iter().any(|n| matches!(n,crate::definition::Node::Code(c) if c.id == current.node_id)) {
                    return Err(Error::Transition);
                }
                let events = events_for(tx, &flow.id)?.into_iter().filter(|e| e.node_instance_id.as_deref() == Some(id) && e.payload["attempt"].as_u64() == Some(u64::from(current.attempt)));
                let totals = crate::metering::aggregate(events)?;
                let usage = crate::metering::reported_usage(&totals);
                let mut output = Envelope::normalize(crate::envelope::EnvelopeMeta {
                    node_id:current.node_id.clone(),attempt:current.attempt,events_ref:format!("eventlog://{}/{id}:{}:NodeFailed",flow.id,current.attempt),
                    started_at:current.started_at.clone().ok_or(Error::Transition)?,finished_at:event::timestamp(),
                },String::new(),crate::envelope::StopReason::Error,usage,None)?;
                output.mark_m2_14(Some(class));
                let raw = event::encode(&output)?;
                payload["output_hash"] = json!(event::digest(raw.as_bytes()));
                payload["failure_fact_version"] = json!(1);
                *protected.borrow_mut() = Some(raw);
            }
            Ok(vec![node_event(&node, "NodeFailed", payload)])
        },None,|tx,events| {
            let event = &events[0];
            let current=get_node(tx,id)?;
            if get_drivable_flow(tx, &current.flow_instance_id)?.status.terminal(){return Ok(false);}
            if !current.status.allows(NodeStatus::Failed,false){return Err(Error::Transition);}
            let raw = protected.borrow_mut().take();
            sql(tx.execute("UPDATE node_instances SET status='failed',error_class=?2,output_envelope=COALESCE(?3,output_envelope),finished_at=?4,last_event_seq=?5 WHERE id=?1",params![id,class.as_str(),raw,event.ts,event.seq]))?;
            if let Some(raw) = raw { crate::failure::record_fact(tx,&current,&raw,event)?; }
            Ok(false)
        })
    }
    pub fn retry_node(&mut self, id: &str, max_attempts: u32) -> Result<ApplyOutcome> {
        let node = self.node(id)?;
        let new = node_event(
            &node,
            "RetryScheduled",
            json!({"next_attempt":node.attempt.checked_add(1).ok_or(Error::Transition)?}),
        );
        self.apply(new,None,|tx,event|{
            let node=get_node(tx,id)?;
            if get_drivable_flow(tx, &node.flow_instance_id)?.status.terminal(){return Ok(false);}
            let flow=get_drivable_flow(tx, &node.flow_instance_id)?;
            let configured=flow.definition.definition.nodes.iter().find_map(|n|match n{crate::definition::Node::Agent(a)if a.id==node.node_id=>Some(a.limits.retry.max_attempts),_=>None}).unwrap_or(1);
            if !node.status.allows(NodeStatus::Pending,node.error_class==Some(ErrorClass::Transient))||node.attempt>=max_attempts.min(configured){return Err(Error::Transition);}
            sql(tx.execute("UPDATE node_instances SET status=?2,attempt=attempt+1,resume_token=NULL,error_class=NULL,output_envelope=NULL,finished_at=NULL,last_event_seq=?3 WHERE id=?1",params![id,NodeStatus::Pending.as_str(),event.seq]))?;Ok(true)
        })
    }
    pub fn advance(&mut self, id: &str, next: &str, decision: Value) -> Result<ApplyOutcome> {
        self.advance_guarded(id, next, decision, &[])
    }
    pub(crate) fn advance_guarded(
        &mut self,
        id: &str,
        next: &str,
        decision: Value,
        known_secrets: &[String],
    ) -> Result<ApplyOutcome> {
        let node = self.node(id)?;
        if self
            .flow(&node.flow_instance_id)?
            .definition
            .engine_semantics
            .is_some()
            && next == "end"
        {
            return self.finish_with_outputs(id, decision, known_secrets);
        }
        let new = node_event(
            &node,
            "EdgeSelected",
            json!({"to":next,"decision":decision}),
        );
        self.apply(new, None, |tx, event| {
            let node = get_node(tx, id)?;
            let flow = get_drivable_flow(tx, &node.flow_instance_id)?;
            if flow.status.terminal() {
                return Ok(false);
            }
            if !flow.current_node_ids.contains(&node.id) {
                return Err(Error::Transition);
            }
            let completion = find_event(tx, &format!("{}:{}:NodeComplete", node.id, node.attempt))?
                .ok_or(Error::Transition)?;
            node.output_envelope.as_ref().ok_or(Error::Corrupt)?;
            if completion.payload["output_hash"] != node.output_hash().ok_or(Error::Corrupt)? {
                return Err(Error::Corrupt);
            }
            if node.status != NodeStatus::Succeeded {
                sql(tx.execute(
                    "UPDATE node_instances SET status=?2,last_event_seq=?3 WHERE id=?1",
                    params![id, NodeStatus::Succeeded.as_str(), event.seq],
                ))?;
            }
            let loaded = LoadedDefinition::from_frozen_audit(flow.definition)?;
            if !loaded.definition.edges.iter().any(|e| {
                e.from == node.node_id && e.to == next && !loaded.definition.failure_edge(e)
            }) {
                return Err(Error::Transition);
            }
            if next == "end" {
                sql(tx.execute(
                    "UPDATE flow_instances SET status=?2,current_node_ids='[]' WHERE id=?1",
                    params![flow.id, FlowStatus::Succeeded.as_str()],
                ))?;
                Ok(false)
            } else {
                let physical = crate::loop_region::next_key(tx, &flow.id, next)?;
                let next_id = node_instance_id(&flow.id, &physical);
                insert_pending(tx, &flow.id, &physical, &next_id, event.seq)?;
                sql(tx.execute(
                    "UPDATE flow_instances SET current_node_ids=?2 WHERE id=?1",
                    params![flow.id, event::encode(&vec![&next_id])?],
                ))?;
                Ok(true)
            }
        })
    }
    pub fn terminate(
        &mut self,
        id: &str,
        status: FlowStatus,
        reason: &str,
    ) -> Result<ApplyOutcome> {
        if !matches!(status, FlowStatus::Failed | FlowStatus::Cancelled) {
            return Err(Error::Transition);
        }
        if self.flow(id)?.definition.code_executor.as_deref() == Some(crate::code::EXECUTOR_VERSION)
        {
            return self.terminate_code_flow(id, status, reason);
        }
        let kind = if status == FlowStatus::Cancelled {
            "CancelRequested"
        } else {
            "FlowFailed"
        };
        let new = NewEvent {
            event_id: format!("{id}:{kind}"),
            flow_instance_id: id.into(),
            node_instance_id: None,
            kind: kind.into(),
            payload: if self.flow(id)?.definition.code_executor.is_some() {
                json!({"reason":reason,"code_cancel_version":1})
            } else {
                json!({"reason":reason})
            },
        };
        self.apply(new,None,|tx,event|{
            let flow=get_flow(tx,id)?;if flow.status.terminal(){return Ok(false);}
            if !flow.status.allows(status){return Err(Error::Transition);}
            if flow.definition.code_executor.is_some() {
                let code_ids=flow.definition.definition.nodes.iter().filter_map(|n|match n{crate::definition::Node::Code(c)=>Some(c.id.as_str()),_=>None}).collect::<std::collections::BTreeSet<_>>();
                let mut query=sql(tx.prepare("SELECT id FROM node_instances WHERE flow_instance_id=?1 AND status IN ('pending','running')"))?;
                let ids=sql(query.query_map([id],|r|r.get::<_,String>(0)))?.collect::<std::result::Result<Vec<_>,_>>().map_err(|_|Error::Storage)?;
                for instance_id in ids {
                    let instance=get_node(tx,&instance_id)?;
                    if code_ids.contains(instance.node_id.as_str()) {
                        let output=envelope_codec(tx,&instance.flow_instance_id,Envelope::code(crate::code::envelope_meta(&instance,event.ts.clone()),Value::Null,crate::envelope::StopReason::Cancelled)?,None)?;
                        sql(tx.execute("UPDATE node_instances SET output_envelope=?2 WHERE id=?1",params![instance_id,event::encode(&output)?]))?;
                    }
                }
            }
            sql(tx.execute("UPDATE node_instances SET status=?2 WHERE flow_instance_id=?1 AND status IN (?3,?4,?5)",params![id,NodeStatus::Cancelled.as_str(),NodeStatus::Pending.as_str(),NodeStatus::Running.as_str(),NodeStatus::AwaitingHuman.as_str()]))?;
            sql(tx.execute("UPDATE human_requests SET status='cancelled' WHERE node_instance_id IN (SELECT id FROM node_instances WHERE flow_instance_id=?1) AND status IN ('pending','decided')",[id]))?;
            sql(tx.execute("UPDATE flow_instances SET status=?2,current_node_ids='[]' WHERE id=?1",params![id,status.as_str()]))?;Ok(false)
        })
    }
    fn terminate_code_flow(
        &mut self,
        id: &str,
        status: FlowStatus,
        reason: &str,
    ) -> Result<ApplyOutcome> {
        let kind = if status == FlowStatus::Cancelled {
            "CancelRequested"
        } else {
            "FlowFailed"
        };
        self.apply_events(|tx| {
            let flow = get_flow(tx, id)?;
            if flow.status.terminal() { return Ok(vec![]); }
            if !flow.status.allows(status) { return Err(Error::Transition); }
            let code_ids = flow.definition.definition.nodes.iter().filter_map(|n| match n { crate::definition::Node::Code(c) => Some(c.id.as_str()), _ => None }).collect::<std::collections::BTreeSet<_>>();
            let mut query = sql(tx.prepare("SELECT id,attempt,node_id FROM node_instances WHERE flow_instance_id=?1 AND status='running'"))?;
            let candidates = sql(query.query_map([id], |r| Ok((r.get::<_,String>(0)?,r.get::<_,u32>(1)?,r.get::<_,String>(2)?))))?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Storage)?;
            let mut deferred = Vec::new();
            for (instance, attempt, node_id) in candidates {
                if code_ids.contains(node_id.as_str()) && crate::code::journal::active(tx, &instance, attempt)? { deferred.push(instance); }
            }
            Ok(vec![NewEvent { event_id:format!("{id}:{kind}"),flow_instance_id:id.into(),node_instance_id:None,kind:kind.into(),payload:json!({"reason":reason,"code_cancel_version":2,"deferred_code_ids":deferred}) }])
        }, None, |tx, events| {
            let event = &events[0];
            let flow = get_flow(tx, id)?;
            let deferred: Vec<String> = serde_json::from_value(event.payload["deferred_code_ids"].clone()).map_err(|_|Error::Corrupt)?;
            let code_ids = flow.definition.definition.nodes.iter().filter_map(|n| match n { crate::definition::Node::Code(c) => Some(c.id.as_str()), _ => None }).collect::<std::collections::BTreeSet<_>>();
            let mut query = sql(tx.prepare("SELECT id FROM node_instances WHERE flow_instance_id=?1 AND status IN ('pending','running','awaiting_human')"))?;
            let candidates = sql(query.query_map([id],|r|r.get::<_,String>(0)))?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Storage)?;
            for instance in candidates {
                if deferred.contains(&instance) { continue; }
                let node = get_node(tx,&instance)?;
                if code_ids.contains(node.node_id.as_str()) {
                    let output = envelope_codec(tx,&node.flow_instance_id,Envelope::code(crate::code::envelope_meta(&node,event.ts.clone()),Value::Null,crate::envelope::StopReason::Cancelled)?,None)?;
                    sql(tx.execute("UPDATE node_instances SET output_envelope=?2 WHERE id=?1",params![instance,event::encode(&output)?]))?;
                }
                sql(tx.execute("UPDATE node_instances SET status='cancelled' WHERE id=?1",[&instance]))?;
            }
            sql(tx.execute("UPDATE human_requests SET status='cancelled' WHERE node_instance_id IN (SELECT id FROM node_instances WHERE flow_instance_id=?1) AND status IN ('pending','decided')",[id]))?;
            sql(tx.execute("UPDATE flow_instances SET status=?2,current_node_ids='[]' WHERE id=?1",params![id,status.as_str()]))?;
            Ok(false)
        })
    }
    pub fn record(&mut self, event: NewEvent) -> Result<ApplyOutcome> {
        if ![
            "session_update",
            "usage_update",
            "node_progress",
            "process_spawned",
            "process_exit",
            "agent_connection_diagnostic",
            "session_resume",
            "prompt_dispatch",
            "recovery",
            "cancel_sent",
            "recovery_summary",
            "host_permission_error",
        ]
        .contains(&event.kind.as_str())
        {
            return Err(Error::Transition);
        }
        self.apply(event, None, |tx, event| {
            if let Some(id) = &event.node_instance_id {
                let node = get_node(tx, id)?;
                if node.flow_instance_id != event.flow_instance_id {
                    return Err(Error::Transition);
                }
            }
            Ok(false)
        })
    }
    pub fn completed_outputs(&self, flow: &str) -> Result<BTreeMap<String, Envelope>> {
        self.consistent_read(|store| {
            crate::recovery::validate_snapshot(store, &store.flow(flow)?)?;
            let events = store.events(Some(flow))?;
            let mut outputs = BTreeMap::new();
            let instances = store.nodes(flow)?;
            let latest_iteration = instances.iter().filter_map(|n| n.iteration).max();
            for node in instances
                .into_iter()
                .filter(|n| n.region_id.is_none() || n.iteration == latest_iteration)
            {
                if let Some(output) =
                    crate::failure::logical_output(&store.connection, &node, false)?
                {
                    crate::recovery::validate_node_snapshot(&events, &node)?;
                    outputs.insert(node.node_id, output);
                }
            }
            Ok(outputs)
        })
    }
    pub fn record_progress(
        &mut self,
        mut event: NewEvent,
        progress: &crate::progress::ProgressSnapshot,
    ) -> Result<ApplyOutcome> {
        if !matches!(event.kind.as_str(), "node_progress" | "session_update")
            || event.node_instance_id.is_none()
            || !event.payload.is_object()
        {
            return Err(Error::Transition);
        }
        let progress = self.protected_progress(&event, progress)?;
        let original = event::encode(&progress)?;
        event.payload["progress_hash"] = Value::String(event::digest(original.as_bytes()));
        self.apply(event, None, |tx, event| {
            let id = event.node_instance_id.as_ref().ok_or(Error::Transition)?;
            let node = get_node(tx, id)?;
            if node.flow_instance_id != event.flow_instance_id {
                return Err(Error::Transition);
            }
            if event.payload["_engine_audit_only"] != true {
                if node.status != NodeStatus::Running {
                    return Err(Error::Transition);
                }
                sql(tx.execute(
                    "UPDATE node_instances SET progress_snapshot=?2,last_event_seq=?3 WHERE id=?1",
                    params![id, original, event.seq],
                ))?;
            }
            Ok(false)
        })
    }
}
pub(crate) fn insert_pending(
    tx: &Transaction<'_>,
    flow: &str,
    node: &str,
    id: &str,
    seq: i64,
) -> Result<()> {
    sql(tx.execute("INSERT INTO node_instances(id,flow_instance_id,node_id,attempt,status,last_event_seq) VALUES(?1,?2,?3,1,?4,?5)",params![id,flow,node,NodeStatus::Pending.as_str(),seq]))?;
    crate::loop_region::register_pending(tx, flow, node, id)?;
    Ok(())
}
pub(crate) fn node_event(node: &NodeInstance, kind: &str, payload: Value) -> NewEvent {
    NewEvent {
        event_id: format!("{}:{}:{kind}", node.id, node.attempt),
        flow_instance_id: node.flow_instance_id.clone(),
        node_instance_id: Some(node.id.clone()),
        kind: kind.into(),
        payload,
    }
}

/// Select the codec from the original frozen instance, never from the current binary alone.
pub(crate) fn envelope_codec(
    connection: &Connection,
    flow: &str,
    mut output: Envelope,
    class: Option<ErrorClass>,
) -> Result<Envelope> {
    if get_flow(connection, flow)?
        .definition
        .engine_semantics
        .as_deref()
        == Some(crate::outputs::SEMANTICS)
    {
        output.mark_m2_14(class);
    }
    Ok(output)
}

pub(crate) fn events_for(connection: &Connection, flow: &str) -> Result<Vec<Event>> {
    let mut query = sql(connection.prepare(&format!(
        "SELECT {EVENT_COLUMNS} FROM event_log WHERE flow_instance_id=?1 ORDER BY seq"
    )))?;
    sql(sql(query.query_map([flow], event_row))?.collect())
}

pub(crate) fn session_owner_for(connection: &Connection, node: &NodeInstance) -> Result<String> {
    let database_id: String = sql(connection.query_row(
        "SELECT database_id FROM engine_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    ))?;
    let flow = get_flow(connection, &node.flow_instance_id)?;
    let original = event::digest(
        event::canonical_encode(&(
            "session-owner:v1",
            database_id,
            &flow.id,
            &node.id,
            node.attempt,
            &flow.definition.runtimes,
            &flow.workspace,
        ))?
        .as_bytes(),
    );
    if let Some(agent) = flow
        .definition
        .definition
        .nodes
        .iter()
        .find_map(|kind| match kind {
            crate::definition::Node::Agent(agent) if agent.id == node.node_id => Some(agent),
            _ => None,
        })
    {
        crate::agent_process::privacy::bind_fingerprint(&flow.definition, agent, &original)
    } else {
        Ok(original)
    }
}
