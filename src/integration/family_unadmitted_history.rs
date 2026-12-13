//! Admission-only relational validation. These values are DATA, never a live
//! no-dispatch witness, Q/D issuer, native proof, or attachment permission.
use super::family_unadmitted_record::{Binding, KIND, Record};
use crate::{
    Error, Result,
    code::integration_worker::{IntegrationWorker, LINUX_FAMILY_MODE},
    event::{self, Event},
    state::FlowStatus,
    store::{self, FlowInstance, sql},
};
use rusqlite::{Connection, params};
use serde::Deserialize;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Admitted,
    Quiescing,
    Detached,
}

pub(super) struct Prefix {
    pub flow: FlowInstance,
    pub installation: String,
    pub operation: String,
    pub workflow: String,
    pub revision: String,
    pub principal: String,
    pub session: String,
    pub admission: Event,
    pub q: Option<Event>,
    pub stage: Stage,
}

/// Deliberately no public constructor, Serialize or conversion to a live proof.
pub(super) struct HistoryOnlyUnadmittedAtD {
    cutoff: i64,
}
impl HistoryOnlyUnadmittedAtD {
    pub(super) fn cutoff(&self) -> i64 {
        self.cutoff
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    def_version: String,
    input_hash: String,
    snapshot_hash: String,
    entry: String,
    workspace_hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Projection {
    version: u8,
    operation_id: String,
    projection_version: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stopped {
    version: u8,
    operation_id: String,
    controller_epoch: u64,
    reason: String,
}

fn raw(db: &Connection, event: &Event) -> Result<String> {
    sql(db.query_row(
        "SELECT payload FROM event_log WHERE seq=?1 AND event_id=?2",
        params![event.seq, event.event_id],
        |row| row.get(0),
    ))
}
fn decode<T: serde::de::DeserializeOwned>(db: &Connection, event: &Event) -> Result<T> {
    serde_json::from_str(&raw(db, event)?).map_err(|_| Error::Corrupt)
}

/// Authenticate the immutable admission and CURRENT unchanged admission-only
/// projection in the caller's existing snapshot. Later activity is not inferred
/// away at a historical cutoff: changed projections refuse this exception.
pub(super) fn inspect(db: &Connection, root: &str) -> Result<Prefix> {
    if db.is_autocommit() {
        return Err(Error::Busy);
    }
    if sql(db.query_row("PRAGMA user_version", [], |row| row.get::<_, i32>(0)))? != 11
        || super::guard::version(db)? != 2
    {
        return Err(Error::Corrupt);
    }
    super::guard::verify(db)?;
    let foreign_keys: i64 = sql(db.query_row(
        "SELECT count(*) FROM pragma_foreign_key_check",
        [],
        |row| row.get(0),
    ))?;
    if foreign_keys != 0 {
        return Err(Error::Corrupt);
    }
    // This helper has NO question/Agent/controller replay. In particular do not
    // call Store::verify_chain/recovery here: Agent replay can reach this reader.
    let all = store::verified_event_chain(db)?;
    super::admission::verify(db)?;
    crate::outbox::verify(db)?;
    let flow = store::get_flow(db, root)?;
    let worker = flow
        .definition
        .integration_worker
        .as_ref()
        .ok_or(Error::Corrupt)?;
    if worker.mode != LINUX_FAMILY_MODE
        || flow.definition.agent_executor.as_deref() != Some(crate::agent_process::LINUX_PROTOCOL)
        || flow.status != FlowStatus::Running
        || flow.definition.definition.loop_region.is_some()
    {
        return Err(Error::Corrupt);
    }
    IntegrationWorker::validate_frozen(&flow.definition)?;
    crate::agent_process::plain_bindings::validate_scope(&flow.definition, &flow.workspace)?;
    if super::cleanup::family(db, root)? != [root.to_owned()] {
        return Err(Error::Corrupt);
    }
    let (operation, workflow, revision, principal, session): (String,String,String,String,String) = sql(db.query_row(
        "SELECT operation_id,workflow_id,revision,principal_id,session_id FROM integration_operations WHERE flow_id=?1", [root],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))))?;
    let installation = sql(db.query_row(
        "SELECT installation_id FROM integration_installation WHERE singleton=1",
        [],
        |row| row.get(0),
    ))?;
    let events = all
        .into_iter()
        .filter(|event| event.flow_instance_id == root)
        .collect::<Vec<_>>();
    let mut kinds = vec!["Start"];
    if flow.definition.secret_bindings.is_some() {
        kinds.push("SecretBindingsFrozen");
    }
    kinds.extend(["IntegrationOperationBound", "IntegrationProjectionFrozen"]);
    if events
        .get(kinds.len())
        .is_some_and(|event| event.kind == "IntegrationConversationBound")
    {
        // admission::verify above validates its exact immutable conversation
        // association. This grants no new public transport selection.
        kinds.push("IntegrationConversationBound");
    }
    let admission_len = kinds.len();
    let stage = match events.last().map(|event| event.kind.as_str()) {
        Some("IntegrationProjectionFrozen" | "IntegrationConversationBound") => Stage::Admitted,
        Some("IntegrationDriverQuiescing") => {
            kinds.push("IntegrationDriverQuiescing");
            Stage::Quiescing
        }
        Some("IntegrationDriverDetached") => {
            kinds.extend([
                "IntegrationDriverQuiescing",
                KIND,
                "IntegrationDriverDetached",
            ]);
            Stage::Detached
        }
        _ => return Err(Error::Corrupt),
    };
    if events.len() != kinds.len()
        || events
            .iter()
            .zip(&kinds)
            .any(|(event, kind)| event.kind != *kind || event.node_instance_id.is_some())
    {
        return Err(Error::Corrupt);
    }
    let start_event = &events[0];
    let start: Start = decode(db, start_event)?;
    let entry = flow
        .definition
        .definition
        .edges
        .iter()
        .find(|edge| edge.from == "start")
        .ok_or(Error::Corrupt)?
        .to
        .clone();
    let entry_id = store::node_instance_id(root, &entry);
    let (snapshot, input, workspace, started_at): (String, String, String, String) = sql(db
        .query_row(
            "SELECT definition_snapshot,input,workspace,started_at FROM flow_instances WHERE id=?1",
            [root],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ))?;
    if start_event.event_id != format!("{root}:start")
        || start.def_version != flow.def_version
        || start.entry != entry
        || start.snapshot_hash != event::digest(snapshot.as_bytes())
        || start.input_hash != event::digest(input.as_bytes())
        || start.workspace_hash != event::digest(workspace.as_bytes())
        || started_at != start_event.ts
        || flow.current_node_ids != [entry_id.clone()]
    {
        return Err(Error::Corrupt);
    }
    let node_count: i64 = sql(db.query_row(
        "SELECT count(*) FROM node_instances WHERE flow_instance_id=?1",
        [root],
        |row| row.get(0),
    ))?;
    let initial_count:i64=sql(db.query_row("SELECT count(*) FROM node_instances WHERE flow_instance_id=?1 AND id=?2 AND node_id=?3 AND attempt=1 AND status='pending' AND last_event_seq=?4 AND input_snapshot IS NULL AND output_envelope IS NULL AND progress_snapshot IS NULL AND resume_token IS NULL AND error_class IS NULL AND started_at IS NULL AND finished_at IS NULL",params![root,entry_id,entry,start_event.seq],|row|row.get(0)))?;
    if node_count != 1 || initial_count != 1 {
        return Err(Error::Corrupt);
    }
    zero_duties(db, root, &operation)?;
    crate::vault::bindings::verify(db, &flow)?;
    let bound_index = 1 + usize::from(flow.definition.secret_bindings.is_some());
    let admission = events[bound_index].clone();
    let projection_event = &events[bound_index + 1];
    let projection: Projection = decode(db, projection_event)?;
    if projection.version != 1
        || projection.projection_version != 1
        || projection.operation_id != operation
        || projection_event.event_id != format!("{root}:integration-projection:1")
    {
        return Err(Error::Corrupt);
    }
    let q = if stage != Stage::Admitted {
        Some(events[admission_len].clone())
    } else {
        None
    };
    if let Some(q) = &q {
        let stopped: Stopped = decode(db, q)?;
        if stopped.version != 1
            || stopped.operation_id != operation
            || stopped.controller_epoch != 1
            || stopped.reason != "detach_driver"
            || q.event_id != format!("{root}:controller-quiescing:1")
        {
            return Err(Error::Corrupt);
        }
    }
    let (controller_principal,controller_session,epoch,phase):(String,String,i64,String)=sql(db.query_row("SELECT principal_id,session_id,epoch,phase FROM integration_controllers WHERE operation_id=?1",[&operation],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))))?;
    let expected_phase = match stage {
        Stage::Admitted => "active",
        Stage::Quiescing => "quiescing",
        Stage::Detached => "detached",
    };
    if controller_principal != principal
        || controller_session != session
        || epoch != 1
        || phase != expected_phase
    {
        return Err(Error::Corrupt);
    }
    let prefix = Prefix {
        flow,
        installation,
        operation,
        workflow,
        revision,
        principal,
        session,
        admission,
        q,
        stage,
    };
    if stage == Stage::Detached {
        let marker = &events[admission_len + 1];
        let detached = &events[admission_len + 2];
        let record = Record::parse(&raw(db, marker)?)?;
        record.match_references(
            &prefix.binding()?,
            &prefix.admission,
            &raw(db, &prefix.admission)?,
            prefix.q.as_ref().ok_or(Error::Corrupt)?,
            &raw(db, prefix.q.as_ref().ok_or(Error::Corrupt)?)?,
            marker,
            detached,
            &raw(db, detached)?,
        )?;
    }
    Ok(prefix)
}

impl Prefix {
    pub(super) fn binding(&self) -> Result<Binding<'_>> {
        Ok(Binding {
            installation: &self.installation,
            operation: &self.operation,
            flow: &self.flow.id,
            workflow: &self.workflow,
            revision: &self.revision,
            principal: &self.principal,
            session: &self.session,
            worker: self
                .flow
                .definition
                .integration_worker
                .as_ref()
                .ok_or(Error::Corrupt)?,
        })
    }
}

pub(super) fn at_d(db: &Connection, root: &str) -> Result<HistoryOnlyUnadmittedAtD> {
    let prefix = inspect(db, root)?;
    if prefix.stage != Stage::Detached {
        return Err(Error::Corrupt);
    }
    let cutoff = sql(db.query_row(
        "SELECT seq FROM event_log WHERE event_id=?1",
        [format!("{root}:controller-closed:1")],
        |row| row.get(0),
    ))?;
    Ok(HistoryOnlyUnadmittedAtD { cutoff })
}

fn zero_duties(db: &Connection, root: &str, operation: &str) -> Result<()> {
    let questions: bool = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM integration_questions WHERE operation_id=?1)",
        [operation],
        |row| row.get(0),
    ))?;
    if questions {
        return Err(Error::Corrupt);
    }
    for table in [
        "code_runs",
        "human_requests",
        "integration_questions",
        "integration_interaction_slots",
        "node_failure_facts",
        "failure_resolutions",
        "loop_role_reset_fences",
    ] {
        let exists:bool=sql(db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {table} t JOIN node_instances n ON n.id=t.node_instance_id WHERE n.flow_instance_id=?1)"),[root],|row|row.get(0)))?;
        if exists {
            return Err(Error::Corrupt);
        }
    }
    for query in [
        "SELECT EXISTS(SELECT 1 FROM integration_question_answers a JOIN integration_questions q ON q.request_id=a.request_id JOIN node_instances n ON n.id=q.node_instance_id WHERE q.operation_id=?2 OR n.flow_instance_id=?1)",
        "SELECT EXISTS(SELECT 1 FROM fan_out_children c JOIN node_instances n ON n.id=c.parent_node_id WHERE n.flow_instance_id=?1 OR c.child_flow_id=?1)",
        "SELECT EXISTS(SELECT 1 FROM fan_out_failures c JOIN node_instances n ON n.id=c.parent_node_id WHERE n.flow_instance_id=?1)",
        "SELECT EXISTS(SELECT 1 FROM loop_rounds WHERE flow_instance_id=?1)",
        "SELECT EXISTS(SELECT 1 FROM loop_role_owners o JOIN node_instances n ON n.id=o.owner_node_id WHERE o.flow_instance_id=?1 OR n.flow_instance_id=?1)",
        "SELECT EXISTS(SELECT 1 FROM loop_session_history o JOIN node_instances n ON n.id=o.owner_node_id WHERE o.flow_instance_id=?1 OR n.flow_instance_id=?1)",
        "SELECT EXISTS(SELECT 1 FROM flow_results WHERE flow_instance_id=?1)",
    ] {
        let exists: bool = if query.contains("?2") {
            sql(db.query_row(query, params![root, operation], |row| row.get(0)))?
        } else {
            sql(db.query_row(query, [root], |row| row.get(0)))?
        };
        if exists {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
