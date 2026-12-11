//! Frozen conversation membership and deterministic canonical view version1.
use super::{Conversation, privacy_v1};
use crate::integration::{
    facade::{Caller, Integration, OperationSnapshot, OperationView},
    guard::Authority,
};
use crate::{
    Error, Result,
    event::{self, Event, NewEvent},
    store::{Store, sql},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    items: u16,
    bytes: u64,
}
impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            items: 1024,
            bytes: 8 * 1024 * 1024,
        }
    }
}
impl RetentionPolicy {
    /// Trusted operator bound, never a field of a wire start/load request.
    pub fn new(items: u16, bytes: u64) -> Result<Self> {
        if items == 0 || items > 1024 || bytes == 0 || bytes > 8 * 1024 * 1024 {
            return Err(Error::Configuration);
        }
        Ok(Self { items, bytes })
    }
    pub fn max_items(self) -> u16 {
        self.items
    }
    pub fn max_bytes(self) -> u64 {
        self.bytes
    }
}
#[derive(Debug, thiserror::Error)]
pub enum ConversationError {
    #[error("retained conversation history is unavailable")]
    HistoryUnavailable,
    #[error("canonical frame exceeds its byte limit")]
    OutputTooLarge,
    #[error("conversation access refused")]
    Source(#[from] Error),
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationItem {
    pub operation_id: String,
    pub flow_id: String,
    pub event_id: String,
    pub seq: String,
    pub ordinal: u8,
    pub notification: Value,
}
impl ConversationItem {
    pub fn encoded_bytes(&self) -> crate::Result<Vec<u8>> {
        let mut bytes = event::canonical_encode(
            &json!({"jsonrpc":"2.0","method":"session/update","params":self.notification}),
        )?
        .into_bytes();
        bytes.push(b'\n');
        Ok(bytes)
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationHistory {
    pub v: u8,
    pub conversation_id: String,
    pub conversation_version: u8,
    pub complete: bool,
    pub items: Vec<ConversationItem>,
    pub source_watermark: String,
    pub operation_watermarks: BTreeMap<String, String>,
    pub excluded_through: BTreeMap<String, String>,
    pub current: Option<OperationSnapshot>,
}
impl ConversationHistory {
    /// A retained suffix must never masquerade as a complete native load.
    pub fn require_complete(&self) -> std::result::Result<&[ConversationItem], ConversationError> {
        if !self.complete {
            return Err(ConversationError::HistoryUnavailable);
        }
        Ok(&self.items)
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Marker {
    version: u8,
    operation_id: String,
    revision: String,
    principal_id: String,
    caller_session: String,
    origin_session: String,
    conversation_id: String,
    conversation_version: u8,
    sanitizer_version: u8,
    history_items: u16,
    history_bytes: u64,
}
impl Marker {
    fn retention(&self) -> Result<RetentionPolicy> {
        RetentionPolicy::new(self.history_items, self.history_bytes).map_err(|_| Error::Corrupt)
    }
}
fn markers(db: &Connection) -> Result<Vec<(Event, Marker)>> {
    let mut query=sql(db.prepare("SELECT seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload FROM event_log WHERE kind='IntegrationConversationBound' ORDER BY seq"))?;
    let rows = sql(query.query_map([], crate::store::event_row))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Corrupt)?;
    rows.into_iter()
        .map(|e| {
            let marker: Marker =
                serde_json::from_value(e.payload.clone()).map_err(|_| Error::Corrupt)?;
            Ok((e, marker))
        })
        .collect()
}
pub(super) fn marker_for(db: &Connection, flow: &str) -> Result<Option<Marker>> {
    let rows = markers(db)?
        .into_iter()
        .filter(|(e, _)| e.flow_instance_id == flow)
        .collect::<Vec<_>>();
    if rows.len() > 1 {
        return Err(Error::Corrupt);
    }
    Ok(rows.into_iter().next().map(|(_, m)| m))
}
pub(super) fn conversation_id(db: &Connection, flow: &str) -> Result<Option<String>> {
    Ok(marker_for(db, flow)?.map(|marker| marker.conversation_id))
}
pub(super) fn policy(db: &Connection, id: &str) -> Result<Option<RetentionPolicy>> {
    let mut policy = None;
    for (_, m) in markers(db)?
        .into_iter()
        .filter(|(_, m)| m.conversation_id == id)
    {
        let next = m.retention()?;
        if policy.is_some_and(|old| old != next) {
            return Err(Error::Corrupt);
        }
        policy = Some(next);
    }
    Ok(policy)
}
pub(super) fn check_owner(db: &Connection, caller: &Caller, context: &Conversation) -> Result<()> {
    let owner: Option<String> = sql(db
        .query_row(
            "SELECT principal_id FROM integration_sessions WHERE session_id=?1",
            [&context.origin_session],
            |r| r.get(0),
        )
        .optional())?;
    if owner.as_deref() != Some(&caller.principal) {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}
pub(super) fn members(db: &Connection, context: &Conversation) -> Result<Vec<String>> {
    let mut ids = BTreeSet::new();
    {
        let mut q=sql(db.prepare("SELECT operation_id FROM integration_operations WHERE principal_id=?1 AND session_id=?2"))?;
        for id in sql(
            q.query_map(params![context.principal, context.origin_session], |r| {
                r.get::<_, String>(0)
            }),
        )? {
            ids.insert(sql(id)?);
        }
    }
    for (_, m) in markers(db)?
        .into_iter()
        .filter(|(_, m)| m.conversation_id == context.id)
    {
        if m.principal_id != context.principal || m.origin_session != context.origin_session {
            return Err(Error::Corrupt);
        }
        ids.insert(m.operation_id);
    }
    let mut ordered = Vec::new();
    for id in ids {
        let seq:i64=sql(db.query_row("SELECT e.seq FROM integration_operations o JOIN event_log e ON e.flow_instance_id=o.flow_id AND e.kind='IntegrationOperationBound' WHERE o.operation_id=?1",[&id],|r|r.get(0)))?;
        ordered.push((seq, id));
    }
    ordered.sort();
    Ok(ordered.into_iter().map(|(_, id)| id).collect())
}
pub(super) fn binding(context: &Conversation, a: &Authority, revision: &str) -> NewEvent {
    NewEvent {
        event_id: format!("{}:integration-conversation:1", a.flow),
        flow_instance_id: a.flow.clone(),
        node_instance_id: None,
        kind: "IntegrationConversationBound".into(),
        payload: json!({"version":1,"operation_id":a.operation,"revision":revision,"principal_id":a.principal,"caller_session":a.session,"origin_session":context.origin_session,"conversation_id":context.id,"conversation_version":1,"sanitizer_version":1,"history_items":context.policy.items,"history_bytes":context.policy.bytes}),
    }
}
pub(super) fn verify(db: &Connection) -> Result<()> {
    let records = markers(db)?;
    let mut operations = BTreeSet::new();
    let mut policies = BTreeMap::new();
    for (e, m) in &records {
        if m.version != 1
            || m.conversation_version != 1
            || m.sanitizer_version != 1
            || e.node_instance_id.is_some()
            || e.event_id != format!("{}:integration-conversation:1", e.flow_instance_id)
            || super::origin(&m.conversation_id).map_err(|_| Error::Corrupt)? != m.origin_session
            || !operations.insert(m.operation_id.clone())
        {
            return Err(Error::Corrupt);
        }
        let policy = m.retention()?;
        if policies
            .insert(m.conversation_id.clone(), policy)
            .is_some_and(|old| old != policy)
        {
            return Err(Error::Corrupt);
        }
        let row:Option<(String,String,String,String,String,i64)>=sql(db.query_row("SELECT o.flow_id,o.principal_id,o.session_id,o.revision,s.principal_id,p.seq FROM integration_operations o JOIN integration_sessions s ON s.session_id=?2 JOIN event_log p ON p.flow_instance_id=o.flow_id AND p.kind='IntegrationProjectionFrozen' WHERE o.operation_id=?1",params![m.operation_id,m.origin_session],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional())?;
        let Some((flow, principal, session, revision, owner, projection_seq)) = row else {
            return Err(Error::Corrupt);
        };
        if flow != e.flow_instance_id
            || principal != m.principal_id
            || owner != principal
            || session != m.caller_session
            || revision != m.revision
            || e.seq != projection_seq + 1
        {
            return Err(Error::Corrupt);
        }
    }
    let mut q=sql(db.prepare("SELECT flow_instance_id,event_id,node_instance_id,payload FROM event_log WHERE kind='IntegrationContinueAccepted' ORDER BY seq"))?;
    let rows = sql(q.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, String>(3)?,
        ))
    }))?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(|_| Error::Corrupt)?;
    let mut counts = BTreeMap::<String, u64>::new();
    for (flow, id, node, raw) in rows {
        let (_, m) = records
            .iter()
            .find(|(e, _)| e.flow_instance_id == flow)
            .ok_or(Error::Corrupt)?;
        let p: Continue = serde_json::from_str(&raw).map_err(|_| Error::Corrupt)?;
        let n = counts.entry(flow.clone()).or_default();
        *n = n.checked_add(1).ok_or(Error::Corrupt)?;
        let epoch: i64 = sql(db.query_row(
            "SELECT epoch FROM integration_controllers WHERE operation_id=?1",
            [&m.operation_id],
            |r| r.get(0),
        ))?;
        if node.is_some()
            || p.version != 1
            || p.operation_id != m.operation_id
            || p.conversation_id != m.conversation_id
            || p.continuation != *n
            || p.controller_epoch == 0
            || p.controller_epoch > u64::try_from(epoch).map_err(|_| Error::Corrupt)?
            || id
                != format!(
                    "{flow}:integration-continue:{}:{}",
                    p.controller_epoch, p.continuation
                )
        {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Continue {
    version: u8,
    operation_id: String,
    conversation_id: String,
    controller_epoch: u64,
    continuation: u64,
}
#[cfg(windows)]
fn question_continued(db: &Connection, a: &Authority, node: &str, request: &str) -> Result<bool> {
    let epoch = i64::try_from(a.epoch).map_err(|_| Error::Corrupt)?;
    let resumed: Option<i64> = sql(db.query_row("SELECT MAX(seq) FROM event_log WHERE kind='QuestionResumed' AND node_instance_id=?1 AND json_extract(payload,'$.request_id')=?2 AND json_extract(payload,'$.controller_epoch')=?3",rusqlite::params![node,request,epoch],|r|r.get(0)))?;
    let resumed = resumed.ok_or(Error::Transition)?;
    sql(db.query_row("SELECT EXISTS(SELECT 1 FROM event_log WHERE flow_instance_id=?1 AND kind='IntegrationContinueAccepted' AND seq>?2 AND json_extract(payload,'$.controller_epoch')=?3)",rusqlite::params![a.flow,resumed,epoch],|r|r.get(0)))
}

pub(super) fn accept_continue(store: &mut Store, a: &Authority) -> Result<()> {
    if marker_for(&store.connection, &a.flow)?.is_none() {
        return Ok(());
    }
    store.apply_events(|tx| {
        let flow=crate::store::get_flow(tx,&a.flow)?;
        let status=flow.status;
        if status.terminal() {return Ok(Vec::new());}
        #[cfg(windows)]
        let family_wait=super::super::family_question::read(tx,&a.flow)?;
        if status!=crate::state::FlowStatus::Running {
            #[cfg(windows)]
            let family_answered = status==crate::state::FlowStatus::WaitingHuman
                && family_wait.as_ref().is_some_and(|wait| wait.answered);
            #[cfg(not(windows))]
            let family_answered = false;
            if !family_answered {return Err(Error::AwaitingHuman);}
        }
        #[cfg(windows)]
        if let Some(wait)=family_wait {
            if !wait.answered {return Err(Error::AwaitingHuman);}
            // Reconcile a known durable resume and an uncertain marker write
            // without appending a second acceptance for this physical wait.
            if question_continued(tx,a,&wait.node.id,&wait.request)? {return Ok(Vec::new());}
        }
        #[cfg(windows)]
        if super::super::family_setup::loop_shape(&flow.definition) {
            let id=flow.current_node_ids.first().ok_or(Error::Corrupt)?;
            let node=crate::store::get_node(tx,id)?;
            let (count,request):(i64,Option<String>)=sql(tx.query_row("SELECT COUNT(*),MAX(request_id) FROM integration_questions WHERE node_instance_id=?1 AND attempt=?2 AND status='answered'",rusqlite::params![id,node.attempt],|r|Ok((r.get(0)?,r.get(1)?))))?;
            if count>1 {return Err(Error::Busy);}
            if count==1 && question_continued(tx,a,id,&request.ok_or(Error::Corrupt)?)? {return Ok(Vec::new());}
        }
        let m=marker_for(tx,&a.flow)?.ok_or(Error::Corrupt)?;
        let n:i64=sql(tx.query_row("SELECT COUNT(*) FROM event_log WHERE flow_instance_id=?1 AND kind='IntegrationContinueAccepted'",[&a.flow],|r|r.get(0)))?;
        let n=n.checked_add(1).ok_or(Error::Corrupt)?;
        Ok(vec![NewEvent{event_id:format!("{}:integration-continue:{}:{n}",a.flow,a.epoch),flow_instance_id:a.flow.clone(),node_instance_id:None,kind:"IntegrationContinueAccepted".into(),payload:json!({"version":1,"operation_id":a.operation,"conversation_id":m.conversation_id,"controller_epoch":a.epoch,"continuation":n})}])
    },None,|_,_|Ok(false))?;
    Ok(())
}
fn text(kind: &str, content: Value) -> Value {
    json!({"sessionUpdate":kind,"content":{"type":"text","text":event::canonical_encode(&content).expect("validated JSON")}})
}
fn start_update(workflow: &str, revision: &str, input: &Value, protected: bool) -> Value {
    let input = if protected {
        json!("[INPUT OMITTED: protected context]")
    } else {
        privacy_v1::redact(input, &privacy_v1::secret_values(input))
    };
    text(
        "user_message_chunk",
        json!({"v":1,"action":"start","workflow":workflow,"revision":revision,"input":input}),
    )
}
fn frame(
    caller: &Caller,
    context: &Conversation,
    operation: &str,
    e: &Event,
    mut update: Value,
) -> ConversationItem {
    update["_meta"] = json!({"acpflow/integration":{"v":1,"conversationVersion":1,"storeId":caller.installation,"conversationId":context.id,"operationId":operation,"flowId":e.flow_instance_id,"eventId":e.event_id,"seq":e.seq.to_string(),"ordinal":0}});
    ConversationItem {
        operation_id: operation.into(),
        flow_id: e.flow_instance_id.clone(),
        event_id: e.event_id.clone(),
        seq: e.seq.to_string(),
        ordinal: 0,
        notification: json!({"sessionId":context.id,"update":update}),
    }
}
pub(super) fn preflight_start(
    admission: &crate::integration::admission::Admission<'_>,
    input: &Value,
    protected: bool,
    db: &Connection,
    events: &[NewEvent],
) -> Result<()> {
    let Some(context) = admission.conversation else {
        return Ok(());
    };
    let (index, new) = events
        .iter()
        .enumerate()
        .find(|(_, e)| e.kind == "IntegrationConversationBound")
        .ok_or(Error::Corrupt)?;
    let tail: i64 = sql(
        db.query_row("SELECT COALESCE(MAX(seq),0) FROM event_log", [], |r| {
            r.get(0)
        }),
    )?;
    let seq = tail
        .checked_add(i64::try_from(index).map_err(|_| Error::Corrupt)?)
        .and_then(|v| v.checked_add(1))
        .ok_or(Error::Corrupt)?;
    let e = Event {
        seq,
        event_id: new.event_id.clone(),
        flow_instance_id: new.flow_instance_id.clone(),
        node_instance_id: None,
        kind: new.kind.clone(),
        payload: new.payload.clone(),
        prev_hash: String::new(),
        hash: String::new(),
        content_hash: String::new(),
        ts: String::new(),
    };
    let item = frame(
        admission.caller,
        context,
        &admission.authority.operation,
        &e,
        start_update(admission.workflow, admission.revision, input, protected),
    );
    if item.encoded_bytes()?.len() > crate::integration::wire::MAX_BYTES {
        return Err(Error::IntegrationOutputTooLarge);
    }
    Ok(())
}
fn canonical(
    store: &Store,
    caller: &Caller,
    context: &Conversation,
    op: &OperationView,
    flow: &crate::store::FlowInstance,
    e: &Event,
    terminal: Option<&Value>,
) -> Result<Option<ConversationItem>> {
    if e.payload["_engine_audit_only"] == true {
        return Ok(None);
    }
    let update = match e.kind.as_str() {
        "IntegrationConversationBound" => start_update(
            &op.workflow,
            &op.revision,
            &flow.input,
            flow.definition.secret_bindings.is_some(),
        ),
        "IntegrationContinueAccepted" => text(
            "user_message_chunk",
            json!({"v":1,"action":"continue","operationId":op.operation_id,"controllerEpoch":e.payload["controller_epoch"]}),
        ),
        "NodeStart" | "NodeComplete" | "NodeFailed" | "NodeCancelled" => {
            let progress = crate::integration::replay::progress(&caller.installation, e)?
                .ok_or(Error::Corrupt)?;
            let id = format!("{}:{}", progress.node_id, progress.attempt);
            if e.kind == "NodeStart" {
                json!({"sessionUpdate":"tool_call","toolCallId":id,"title":"Workflow node","kind":"other","status":progress.status})
            } else {
                json!({"sessionUpdate":"tool_call_update","toolCallId":id,"status":progress.status})
            }
        }
        "HumanRequested" | "QuestionRequested" | "HumanInput" | "QuestionAnswered" => {
            let question = e.kind.starts_with("Question");
            let id = e.payload["request_id"].as_str().ok_or(Error::Corrupt)?;
            let (kind, node, attempt, generation) = if question {
                let (node,attempt,generation):(String,u32,u32)=sql(store.connection.query_row("SELECT node_instance_id,attempt,generation FROM integration_questions WHERE request_id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
                ("question".to_owned(), node, attempt, generation)
            } else {
                let request = store.human_request(id)?.ok_or(Error::Corrupt)?;
                (
                    request.kind,
                    request.node_instance_id,
                    request.attempt,
                    request.generation,
                )
            };
            let pending = e.kind.ends_with("Requested");
            let mut notice = json!({"v":1,"notice":if pending {"input_required"}else{"input_recorded"},"kind":kind,"requestId":id,"nodeId":node,"attempt":attempt,"generation":generation});
            if !pending {
                notice["outcome"] = if question {
                    e.payload["outcome"].clone()
                } else if e.payload["approved"] == true {
                    json!("approved")
                } else {
                    json!("rejected")
                };
                notice["hasData"] = if question {
                    e.payload["has_data"].clone()
                } else {
                    json!(false)
                };
            }
            text("agent_message_chunk", notice)
        }
        "FlowOutputsEvaluated" | "FlowOutputFailed" | "FlowFailed" | "CancelRequested"
            if e.flow_instance_id == op.flow_id =>
        {
            let Some(result) = terminal else {
                return Ok(None);
            };
            text("agent_message_chunk", result.clone())
        }
        _ => return Ok(None),
    };
    Ok(Some(frame(caller, context, &op.operation_id, e, update)))
}
fn history(
    api: &Integration,
    store: &Store,
    caller: &Caller,
    context: &Conversation,
    released: Option<&BTreeSet<String>>,
) -> std::result::Result<ConversationHistory, ConversationError> {
    caller.check(&store.connection, None)?;
    context.check(caller)?;
    crate::recovery::scan(store)?;
    crate::integration::storage::preflight(&store.connection)?;
    check_owner(&store.connection, caller, context)?;
    let mut operations = Vec::new();
    let mut roots = BTreeMap::new();
    let mut flows = BTreeMap::new();
    for id in members(&store.connection, context)? {
        let view = api.inspect(caller, &id)?;
        let marker = marker_for(&store.connection, &view.flow_id)?
            .ok_or(ConversationError::HistoryUnavailable)?;
        if marker.conversation_id != context.id || marker.retention()? != context.policy {
            return Err(Error::Corrupt.into());
        }
        roots.insert(view.flow_id.clone(), view.operation_id.clone());
        for child in store.descendant_flows(&view.flow_id)? {
            roots.insert(child, view.operation_id.clone());
        }
        flows.insert(view.operation_id.clone(), store.flow(&view.flow_id)?);
        operations.push(view);
    }
    let source = store.events(None)?;
    let mut watermark = source.last().map_or(0, |e| e.seq);
    let mut barrier: Option<i64> = None;
    let mut terminals = BTreeMap::new();
    for op in operations.iter().filter(|op| op.status.terminal()) {
        // Exactly the authoritative root terminal source, never a child failure
        // or a mutable snapshot attached to an arbitrary historical position.
        let sealed: Option<String> = sql(store
            .connection
            .query_row(
                "SELECT event_id FROM flow_results WHERE flow_instance_id=?1",
                [&op.flow_id],
                |r| r.get(0),
            )
            .optional())?;
        let candidates: Vec<_> = source
            .iter()
            .filter(|e| {
                e.flow_instance_id == op.flow_id
                    && match op.status {
                        crate::state::FlowStatus::Succeeded => {
                            e.kind == "FlowOutputsEvaluated"
                                && sealed.as_deref() == Some(&e.event_id)
                        }
                        crate::state::FlowStatus::Failed => {
                            matches!(e.kind.as_str(), "FlowFailed" | "FlowOutputFailed")
                        }
                        crate::state::FlowStatus::Cancelled => e.kind == "CancelRequested",
                        _ => false,
                    }
            })
            .collect();
        if candidates.len() != 1 {
            return Err(ConversationError::HistoryUnavailable);
        }
        if released.is_some_and(|ids| !ids.contains(&op.operation_id)) {
            let seq = candidates[0].seq;
            barrier = Some(barrier.map_or(seq, |old| old.min(seq)));
            continue;
        }
        let snapshot = api.snapshot(caller, &op.operation_id)?;
        terminals.insert(candidates[0].event_id.clone(),
            json!({"v":1,"operationId":op.operation_id,"status":op.status,"output":snapshot.output}));
    }
    if let Some(before) = barrier {
        watermark = watermark.min(before - 1);
    }
    let mut items = VecDeque::new();
    let mut bytes = 0usize;
    let mut excluded = BTreeMap::new();
    let mut highs = BTreeMap::new();
    for e in source
        .iter()
        .filter(|e| e.seq <= watermark && roots.contains_key(&e.flow_instance_id))
    {
        let id = &roots[&e.flow_instance_id];
        highs.insert(id.clone(), e.seq.to_string());
        let op = operations
            .iter()
            .find(|o| &o.operation_id == id)
            .ok_or(Error::Corrupt)?;
        if let Some(item) = canonical(
            store,
            caller,
            context,
            op,
            &flows[id],
            e,
            terminals.get(&e.event_id),
        )? {
            let size = item.encoded_bytes()?.len();
            if size > crate::integration::wire::MAX_BYTES {
                return Err(ConversationError::OutputTooLarge);
            }
            bytes = bytes.checked_add(size).ok_or(Error::Corrupt)?;
            items.push_back((item, size));
            while items.len() > usize::from(context.policy.items)
                || bytes as u64 > context.policy.bytes
            {
                let (old, size) = items.pop_front().ok_or(Error::Corrupt)?;
                bytes -= size;
                excluded.insert(old.operation_id, old.seq);
            }
        }
    }
    let mut current = operations
        .last()
        .map(|o| api.snapshot(caller, &o.operation_id))
        .transpose()?;
    if let Some(snapshot) = current.as_mut()
        && released.is_some_and(|ids| !ids.contains(&snapshot.operation.operation_id))
    {
        snapshot.output = None;
    }
    Ok(ConversationHistory {
        v: 1,
        conversation_id: context.id.clone(),
        conversation_version: 1,
        complete: excluded.is_empty() && barrier.is_none(),
        items: items.into_iter().map(|(item, _)| item).collect(),
        source_watermark: watermark.to_string(),
        operation_watermarks: highs,
        excluded_through: excluded,
        current,
    })
}
impl Integration {
    /// Read-only canonical retained suffix. Call require_complete before claiming
    /// a native full load; current usage is a replacement snapshot, not a replay sum.
    pub fn conversation_history(
        &self,
        caller: &Caller,
        context: &Conversation,
    ) -> std::result::Result<ConversationHistory, ConversationError> {
        self.store
            .consistent_read(|store| Ok(history(self, store, caller, context, None)))?
    }
}

pub(super) fn history_released(
    api: &Integration,
    store: &Store,
    caller: &Caller,
    context: &Conversation,
    released: &BTreeSet<String>,
) -> std::result::Result<ConversationHistory, ConversationError> {
    history(api, store, caller, context, Some(released))
}
