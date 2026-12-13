//! Explicit schema11 question storage. All mutations retain controller guards.
use super::{
    facade::Bundle,
    guard,
    question::QuestionPolicy,
    question_record::{AnswerOutcome, QuestionAnswer, QuestionSource, RecordBinding},
};
use crate::{
    Error, Result,
    event::{self, Event, NewEvent},
    store::{Store, get_flow, get_node, sql},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(crate) const MIGRATION: &str = include_str!("../../migrations/011_integration_questions.sql");
fn triggers(format: i64) -> Vec<(String, String)> {
    let mut result = vec![];
    for (table, flow) in [
        (
            "integration_questions",
            "(SELECT flow_instance_id FROM node_instances WHERE id={row}.node_instance_id)",
        ),
        (
            "integration_question_answers",
            "(SELECT n.flow_instance_id FROM integration_questions q JOIN node_instances n ON n.id=q.node_instance_id WHERE q.request_id={row}.request_id)",
        ),
        (
            "integration_interaction_slots",
            "(SELECT flow_instance_id FROM node_instances WHERE id={row}.node_instance_id)",
        ),
    ] {
        for timing in ["INSERT", "UPDATE", "DELETE"] {
            let name = format!("{table}_guard_{}", timing.to_ascii_lowercase());
            let flow = flow.replace("{row}", if timing == "INSERT" { "NEW" } else { "OLD" });
            let owned = if format == 2 {
                format!(
                    "EXISTS(SELECT 1 FROM integration_operations o JOIN integration_catalog c ON c.workflow_id=o.workflow_id AND c.revision=o.revision WHERE o.flow_id={} AND json_extract(c.bundle,'$.profile')='interactive_v1')",
                    super::guard2::root(&flow)
                )
            } else {
                format!(
                    "EXISTS(SELECT 1 FROM integration_operations o JOIN integration_catalog c ON c.workflow_id=o.workflow_id AND c.revision=o.revision WHERE o.flow_id={flow} AND json_extract(c.bundle,'$.profile')='interactive_v1')"
                )
            };
            if format == 2 {
                result.push((name.clone(),format!("CREATE TRIGGER {name} BEFORE {timing} ON {table} BEGIN SELECT CASE WHEN ({owned}) IS NOT 1 OR {} IS NOT 1 THEN RAISE(ABORT,'integration authority required') END; END",super::guard2::call(&flow))));
            } else {
                result.push((name.clone(),format!("CREATE TRIGGER {name} BEFORE {timing} ON {table} BEGIN SELECT CASE WHEN NOT ({owned} AND {}=1) THEN RAISE(ABORT,'integration authority required') END; END",guard::call(&flow))));
            }
        }
    }
    for (table, columns) in [
        (
            "integration_questions",
            "request_id,operation_id,node_instance_id,attempt,question_id,logical_id,generation,source_key,source_json,source_commitment,requested_seq",
        ),
        (
            "integration_question_answers",
            "request_id,answer_key,answer_json,answer_commitment,answered_seq",
        ),
    ] {
        for timing in [format!("UPDATE OF {columns}"), "DELETE".into()] {
            let suffix = if timing == "DELETE" {
                "delete"
            } else {
                "update"
            };
            let name = format!("{table}_immutable_{suffix}");
            result.push((name.clone(),format!("CREATE TRIGGER {name} BEFORE {timing} ON {table} BEGIN SELECT RAISE(ABORT,'immutable question record'); END")));
        }
    }
    result.push(("integration_slots_identity".into(),"CREATE TRIGGER integration_slots_identity BEFORE UPDATE OF node_instance_id,attempt,kind,request_id,generation ON integration_interaction_slots BEGIN SELECT RAISE(ABORT,'immutable interaction identity'); END".into()));
    result
}
pub(crate) fn install(db: &Connection) -> Result<()> {
    for (_, statement) in triggers(guard::version(db)?) {
        sql(db.execute_batch(&statement))?;
    }
    Ok(())
}
pub(super) fn upgrade_guard2(db: &Connection) -> Result<()> {
    for (name, _) in triggers(1)
        .into_iter()
        .filter(|(name, _)| name.contains("_guard_"))
    {
        sql(db.execute_batch(&format!("DROP TRIGGER {name}")))?;
    }
    for (_, statement) in triggers(2)
        .into_iter()
        .filter(|(name, _)| name.contains("_guard_"))
    {
        sql(db.execute_batch(&statement))?;
    }
    Ok(())
}
fn verify_schema(db: &Connection) -> Result<()> {
    for statement in MIGRATION
        .split(';')
        .map(str::trim)
        .filter(|s| s.starts_with("CREATE TABLE"))
    {
        let name = statement.split_whitespace().nth(2).ok_or(Error::Corrupt)?;
        let actual: Option<String> = sql(db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
                [name],
                |r| r.get(0),
            )
            .optional())?;
        if actual.as_deref() != Some(statement) {
            return Err(Error::Corrupt);
        }
    }
    for (name, expected) in triggers(guard::version(db)?) {
        let actual: Option<String> = sql(db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?1",
                [name],
                |r| r.get(0),
            )
            .optional())?;
        if actual.as_deref() != Some(expected.as_str()) {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
pub(crate) fn owned(db: &Connection, node: &str) -> Result<bool> {
    let version: i32 = sql(db.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    if version != 11 {
        return Ok(false);
    }
    if guard::version(db)? == 2 {
        let flow: String = sql(db.query_row(
            "SELECT flow_instance_id FROM node_instances WHERE id=?1",
            [node],
            |row| row.get(0),
        ))?;
        let valid: bool = sql(db.query_row(
            &format!("SELECT {}", super::guard2::valid("?1")),
            [&flow],
            |row| row.get(0),
        ))?;
        if !valid {
            return Err(Error::Corrupt);
        }
        return sql(db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM integration_operations o JOIN integration_catalog c ON c.workflow_id=o.workflow_id AND c.revision=o.revision WHERE o.flow_id={} AND json_extract(c.bundle,'$.profile')='interactive_v1')",super::guard2::root("?1")),[&flow],|row|row.get(0)));
    }
    sql(db.query_row("SELECT EXISTS(SELECT 1 FROM node_instances n JOIN integration_operations o ON o.flow_id=n.flow_instance_id JOIN integration_catalog c ON c.workflow_id=o.workflow_id AND c.revision=o.revision WHERE n.id=?1 AND json_extract(c.bundle,'$.profile')='interactive_v1')",[node],|r|r.get(0)))
}
pub(crate) fn claim(
    db: &Connection,
    node: &str,
    attempt: u32,
    kind: &str,
    id: &str,
    generation: u32,
) -> Result<()> {
    if !owned(db, node)? {
        return Ok(());
    }
    guard::check(db, &get_node(db, node)?.flow_instance_id)?;
    let exists:bool=sql(db.query_row("SELECT EXISTS(SELECT 1 FROM integration_interaction_slots WHERE node_instance_id=?1 AND attempt=?2)",params![node,attempt],|r|r.get(0)))?;
    if exists {
        return Err(Error::Conflict);
    }
    sql(db.execute(
        "INSERT INTO integration_interaction_slots VALUES(?1,?2,?3,?4,?5,'pending')",
        params![node, attempt, kind, id, generation],
    ))?;
    Ok(())
}
pub(crate) fn phase(
    db: &Connection,
    node: &str,
    attempt: u32,
    kind: &str,
    id: &str,
    generation: u32,
) -> Result<()> {
    if !owned(db, node)? {
        return Ok(());
    }
    let changed=sql(db.execute("UPDATE integration_interaction_slots SET phase='answered' WHERE node_instance_id=?1 AND attempt=?2 AND kind=?3 AND request_id=?4 AND generation=?5 AND phase='pending'",params![node,attempt,kind,id,generation]))?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}
pub(crate) fn release(
    db: &Connection,
    node: &str,
    attempt: u32,
    kind: &str,
    id: &str,
    generation: u32,
) -> Result<()> {
    if !owned(db, node)? {
        return Ok(());
    }
    let changed=sql(db.execute("DELETE FROM integration_interaction_slots WHERE node_instance_id=?1 AND attempt=?2 AND kind=?3 AND request_id=?4 AND generation=?5 AND phase='answered'",params![node,attempt,kind,id,generation]))?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}
pub(crate) fn ensure_free(db: &Connection, node: &str, attempt: u32) -> Result<()> {
    if !owned(db, node)? {
        return Ok(());
    }
    let exists:bool=sql(db.query_row("SELECT EXISTS(SELECT 1 FROM integration_interaction_slots WHERE node_instance_id=?1 AND attempt=?2)",params![node,attempt],|r|r.get(0)))?;
    if exists {
        return Err(Error::Conflict);
    }
    Ok(())
}

struct Row {
    id: String,
    operation: String,
    node: String,
    attempt: u32,
    question: String,
    logical: String,
    generation: u32,
    key: Vec<u8>,
    text: String,
    tag: String,
    requested: i64,
    epoch: i64,
    status: String,
    consumed: Option<i64>,
    invalidated: Option<i64>,
}
fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        operation: r.get(1)?,
        node: r.get(2)?,
        attempt: r.get(3)?,
        question: r.get(4)?,
        logical: r.get(5)?,
        generation: r.get(6)?,
        key: r.get(7)?,
        text: r.get(8)?,
        tag: r.get(9)?,
        requested: r.get(10)?,
        epoch: r.get(11)?,
        status: r.get(12)?,
        consumed: r.get(13)?,
        invalidated: r.get(14)?,
    })
}
fn get(db: &Connection, id: &str) -> Result<Row> {
    sql(db.query_row(
        "SELECT * FROM integration_questions WHERE request_id=?1",
        [id],
        row,
    ))
}
fn context(
    db: &Connection,
    node: &str,
    question: &str,
    logical: &str,
    generation: u32,
) -> Result<(QuestionPolicy, RecordBinding, i64)> {
    if !owned(db, node)? {
        return Err(Error::PermissionDenied);
    }
    let node = get_node(db, node)?;
    let flow = get_flow(db, &node.flow_instance_id)?;
    #[cfg(windows)]
    let catalog_flow =
        super::family_snapshot::catalog_root(db, &flow.id)?.unwrap_or_else(|| flow.id.clone());
    #[cfg(not(windows))]
    let catalog_flow = flow.id.clone();
    let (installation,operation,workflow,revision,epoch):(String,String,String,String,i64)=sql(db.query_row("SELECT i.installation_id,o.operation_id,o.workflow_id,o.revision,c.epoch FROM integration_operations o JOIN integration_controllers c ON c.operation_id=o.operation_id CROSS JOIN integration_installation i WHERE i.singleton=1 AND o.flow_id=?1",[&catalog_flow],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))))?;
    let bundle = Bundle::read(db, &workflow, &revision)?;
    let policy =
        QuestionPolicy::parse(event::encode(&bundle.questions.ok_or(Error::Corrupt)?)?.as_bytes())
            .map_err(|_| Error::Corrupt)?;
    let agent = flow
        .definition
        .definition
        .nodes
        .iter()
        .find_map(|n| match n {
            crate::definition::Node::Agent(a) if a.id == node.node_id => Some(a),
            _ => None,
        })
        .ok_or(Error::Transition)?;
    let runtime = flow
        .definition
        .runtimes
        .get(&agent.runtime)
        .ok_or(Error::Corrupt)?;
    let binding = RecordBinding {
        installation,
        operation,
        flow: flow.id,
        node_instance: node.id,
        node: node.node_id,
        attempt: node.attempt,
        question: question.into(),
        logical: logical.into(),
        generation,
        catalog_revision: revision,
        runtime_binding: event::digest(
            event::canonical_encode(&(&agent.runtime, runtime))?.as_bytes(),
        ),
        workspace_binding: event::digest(flow.workspace.to_string_lossy().as_bytes()),
    };
    Ok((policy, binding, epoch))
}
fn identity(b: &RecordBinding) -> Result<String> {
    Ok(format!(
        "question:{}",
        event::digest(
            event::canonical_encode(&(
                "question:v1",
                &b.node_instance,
                b.attempt,
                &b.question,
                &b.logical,
                b.generation
            ))?
            .as_bytes()
        )
    ))
}
fn control(row: &Row, kind: &str, payload: Value) -> Result<NewEvent> {
    Ok(NewEvent {
        event_id: format!("{}:{}:{kind}:{}", row.node, row.attempt, row.id),
        flow_instance_id: get_binding_flow(&row.text)?,
        node_instance_id: Some(row.node.clone()),
        kind: kind.into(),
        payload,
    })
}
fn get_binding_flow(text: &str) -> Result<String> {
    // Used only after authenticate() or from a just sealed canonical source.
    let value: Value = serde_json::from_str(text).map_err(|_| Error::Corrupt)?;
    value["binding"]["flow"]
        .as_str()
        .map(str::to_owned)
        .ok_or(Error::Corrupt)
}
fn known_values(db: &Connection, node: &str, provided: &[String]) -> Result<Vec<String>> {
    let node = get_node(db, node)?;
    let mut known = event::secret_values(&get_flow(db, &node.flow_instance_id)?.input);
    known.extend_from_slice(provided);
    known.sort();
    known.dedup();
    Ok(known)
}
fn authenticate(db: &Connection, row: &Row, known: &[String]) -> Result<QuestionSource> {
    let combined_known = known_values(db, &row.node, known)?;
    let known = combined_known.as_slice();
    let node = get_node(db, &row.node)?;
    // Historical attempts retain their original binding, not the current turn.
    let (policy, mut binding, _) =
        context(db, &row.node, &row.question, &row.logical, row.generation)?;
    binding.attempt = row.attempt;
    if row.operation != binding.operation || row.node != node.id || identity(&binding)? != row.id {
        return Err(Error::Corrupt);
    }
    QuestionSource::restore(&policy, &binding, &row.key, &row.text, &row.tag, known)
        .map_err(|_| Error::Corrupt)
}
fn answer(
    db: &Connection,
    row: &Row,
    source: &QuestionSource,
    known: &[String],
) -> Result<Option<(QuestionAnswer, i64)>> {
    let combined_known = known_values(db, &row.node, known)?;
    let known = combined_known.as_slice();
    let data:Option<(Vec<u8>,String,String,i64)>=sql(db.query_row("SELECT answer_key,answer_json,answer_commitment,answered_seq FROM integration_question_answers WHERE request_id=?1",[&row.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional())?;
    data.map(|(key, text, tag, seq)| {
        Ok((
            QuestionAnswer::restore(source, &key, &text, &tag, known)
                .map_err(|_| Error::Corrupt)?,
            seq,
        ))
    })
    .transpose()
}

/// Private Engine-facing question state. It is not a wire response or grant.
pub struct StoredQuestion {
    pub request_id: String,
    pub generation: u32,
    pub status: String,
    pub source: QuestionSource,
}
/// Authenticated private source identity, not a dispatch permission.
#[cfg(any(windows, target_os = "linux"))]
#[derive(PartialEq, Eq)]
pub(crate) struct ResumedQuestionBinding {
    request: String,
    epoch: u64,
    source: super::question_record::RecordBinding,
}
#[cfg(any(windows, target_os = "linux"))]
impl ResumedQuestionBinding {
    #[cfg(windows)]
    pub(crate) fn node_id(&self) -> &str {
        &self.source.node_instance
    }
    pub(crate) fn matches_node(&self, node: &crate::store::NodeInstance) -> bool {
        self.source.node_instance == node.id
            && self.source.flow == node.flow_instance_id
            && self.source.attempt == node.attempt
    }
}
impl Store {
    /// Resolve only an authenticated operation's physical source. This returns
    /// data, not a live known-values set, controller or dispatch permission.
    pub(crate) fn question_physical_flow(
        &self,
        id: &str,
        operation: &str,
        root: &str,
    ) -> Result<String> {
        self.consistent_read(|store| {
            store.verify_chain()?;
            verify(&store.connection)?;
            let question = get(&store.connection, id)?;
            if question.operation != operation {
                return Err(Error::PermissionDenied);
            }
            let flow = store.node(&question.node)?.flow_instance_id;
            if flow != root {
                #[cfg(windows)]
                if super::family_snapshot::catalog_root(&store.connection, &flow)?.as_deref()
                    == Some(root)
                {
                    return Ok(flow);
                }
                return Err(Error::PermissionDenied);
            }
            Ok(flow)
        })
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn resumed_question_binding(
        &self,
        id: &str,
        known: &[String],
    ) -> Result<ResumedQuestionBinding> {
        self.consistent_read(|store| {
            store.verify_chain()?;
            verify(&store.connection)?;
            let row = get(&store.connection, id)?;
            let source = authenticate(&store.connection, &row, known)?;
            let binding = source.binding();
            let epoch = u64::try_from(row.epoch).map_err(|_| Error::Corrupt)?;
            guard::check(&store.connection, &binding.flow)?;
            let authority = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone()
                .ok_or(Error::PermissionDenied)?;
            let node = store.node(&binding.node_instance)?;
            if row.status != "answered"
                || epoch != authority.epoch
                || binding.operation != authority.operation
                || (binding.flow != authority.flow
                    && super::family_snapshot::catalog_root(&store.connection, &binding.flow)?
                        .as_deref()
                        != Some(authority.flow.as_str()))
                || node.attempt != binding.attempt
                || node.status != crate::state::NodeStatus::Running
                || store.flow(&binding.flow)?.status != crate::state::FlowStatus::Running
                || !store.events(Some(&binding.flow))?.iter().any(|event| {
                    event.kind == "QuestionResumed"
                        && event.node_instance_id.as_deref() == Some(binding.node_instance.as_str())
                        && event.payload["request_id"] == id
                        && event.payload["generation"].as_u64()
                            == Some(u64::from(binding.generation))
                        && event.payload["controller_epoch"].as_u64() == Some(authority.epoch)
                })
            {
                return Err(Error::PermissionDenied);
            }
            Ok(ResumedQuestionBinding {
                request: id.into(),
                epoch,
                source: binding.clone(),
            })
        })
    }
    pub(crate) fn answered_question(&self, node: &str) -> Result<Option<String>> {
        if !owned(&self.connection, node)? {
            return Ok(None);
        }
        let current = self.node(node)?;
        sql(self.connection.query_row("SELECT request_id FROM integration_questions WHERE node_instance_id=?1 AND attempt=?2 AND status='answered'",params![node,current.attempt],|r|r.get(0)).optional())
    }
    /// Called only for a compatible Runtime. Wire handshake validation is an
    /// additional requirement of the adapter, not supplied by this method.
    pub fn request_question(
        &mut self,
        node: &str,
        question: &str,
        logical: &str,
        message: &str,
        schema: &Value,
        known: &[String],
    ) -> Result<StoredQuestion> {
        if self.schema_version != 11 {
            return Err(Error::Transition);
        }
        let combined_known = known_values(&self.connection, node, known)?;
        let known = combined_known.as_slice();
        let (current,existing)=self.consistent_read(|store| {
        store.verify_chain()?;
        guard::check(&store.connection, &store.node(node)?.flow_instance_id)?;
        let current = store.node(node)?;
        let flow=store.flow(&current.flow_instance_id)?;
        if !matches!(current.status,crate::state::NodeStatus::Running|crate::state::NodeStatus::AwaitingHuman) || !matches!(flow.status,crate::state::FlowStatus::Running|crate::state::FlowStatus::WaitingHuman) {return Err(Error::Conflict);}
        let old:Option<String>=sql(store.connection.query_row("SELECT request_id FROM integration_questions WHERE node_instance_id=?1 AND attempt=?2 AND question_id=?3 AND logical_id=?4",params![node,current.attempt,question,logical],|r|r.get(0)).optional())?;
        if let Some(id) = old {
            let old = get(&store.connection, &id)?;
            let source = authenticate(&store.connection, &old, known)?;
            if old.status == "invalidated"
                || source.message() != message
                || event::canonical_encode(source.schema())? != event::canonical_encode(schema)?
            {
                return Err(Error::Conflict);
            }
            if old.status == "consumed" {
                ensure_free(&store.connection, node, current.attempt)?;
            }
            return Ok((current, Some(StoredQuestion {
                request_id: id,
                generation: old.generation,
                status: old.status,
                source,
            })));
        }
        if current.status!=crate::state::NodeStatus::Running || flow.status!=crate::state::FlowStatus::Running {return Err(Error::Conflict);}
        ensure_free(&store.connection,node,current.attempt)?;
        Ok((current,None))
        })?;
        if let Some(existing) = existing {
            return Ok(existing);
        }
        let generation:u32=sql(self.connection.query_row("SELECT COALESCE(MAX(generation),0) FROM integration_questions WHERE node_instance_id=?1 AND attempt=?2",params![node,current.attempt],|r|r.get(0)))?;
        let generation = generation.checked_add(1).ok_or(Error::Transition)?;
        let (policy, binding, epoch) =
            context(&self.connection, node, question, logical, generation)?;
        let source = QuestionSource::seal(&policy, binding, message, schema, known)
            .map_err(|_| Error::PermissionDenied)?;
        let id = identity(source.binding())?;
        let row = Row {
            id: id.clone(),
            operation: source.binding().operation.clone(),
            node: node.into(),
            attempt: current.attempt,
            question: question.into(),
            logical: logical.into(),
            generation,
            key: source.key_for_protected_storage().to_vec(),
            text: source.json_for_protected_storage().into(),
            tag: source.commitment().into(),
            requested: 0,
            epoch,
            status: "pending".into(),
            consumed: None,
            invalidated: None,
        };
        let new = control(
            &row,
            "QuestionRequested",
            json!({"version":1,"request_id":id,"request_kind":"question","generation":generation,"controller_epoch":epoch,"record_commitment":row.tag}),
        )?;
        self.apply(new,None,|tx,event|{
            let node=get_node(tx,&row.node)?;let flow=get_flow(tx,&node.flow_instance_id)?;
            if node.attempt!=row.attempt || node.status!=crate::state::NodeStatus::Running || flow.status!=crate::state::FlowStatus::Running || !flow.current_node_ids.contains(&node.id){return Err(Error::Conflict);}
            claim(tx,&node.id,node.attempt,"question",&id,generation)?;
            sql(tx.execute("INSERT INTO integration_questions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'pending',NULL,NULL)",params![id,row.operation,row.node,row.attempt,row.question,row.logical,generation,row.key,row.text,row.tag,event.seq,epoch]))?;
            sql(tx.execute("UPDATE node_instances SET status='awaiting_human',last_event_seq=?2 WHERE id=?1",params![node.id,event.seq]))?;
            sql(tx.execute("UPDATE flow_instances SET status='waiting_human' WHERE id=?1",[flow.id]))?;Ok(false)
        })?;
        Ok(StoredQuestion {
            request_id: id,
            generation,
            status: "pending".into(),
            source,
        })
    }
    /// Trusted current-controller storage path. The shared facade additionally
    /// authenticates caller/action/generation and serializes with driver yield.
    pub fn answer_question(
        &mut self,
        id: &str,
        outcome: AnswerOutcome,
        data: Option<Value>,
        known: &[String],
    ) -> Result<()> {
        if self.schema_version != 11 {
            return Err(Error::Transition);
        }
        let (row, candidate, duplicate) = self.consistent_read(|store| {
            store.verify_chain()?;
            let row = get(&store.connection, id)?;
            let combined_known = known_values(&store.connection, &row.node, known)?;
            let known = combined_known.as_slice();
            let source = authenticate(&store.connection, &row, known)?;
            guard::check(&store.connection, &source.binding().flow)?;
            let candidate = QuestionAnswer::seal(&source, outcome, data, known)
                .map_err(|_| Error::PermissionDenied)?;
            if let Some((old, _)) = answer(&store.connection, &row, &source, known)? {
                return if old.json_for_protected_storage() == candidate.json_for_protected_storage()
                {
                    Ok((row, candidate, true))
                } else {
                    Err(Error::Conflict)
                };
            }
            Ok((row, candidate, false))
        })?;
        if duplicate {
            return Ok(());
        }
        let new = control(
            &row,
            "QuestionAnswered",
            json!({"version":1,"request_id":id,"request_kind":"question","generation":row.generation,"controller_epoch":row.epoch,"outcome":outcome,"has_data":candidate.data().is_some(),"record_commitment":candidate.commitment()}),
        )?;
        self.apply(new, None, |tx, event| {
            let node = get_node(tx, &row.node)?;
            let flow = get_flow(tx, &node.flow_instance_id)?;
            if row.status != "pending"
                || node.attempt != row.attempt
                || node.status != crate::state::NodeStatus::AwaitingHuman
                || flow.status != crate::state::FlowStatus::WaitingHuman
            {
                return Err(Error::Conflict);
            }
            phase(tx, &row.node, row.attempt, "question", id, row.generation)?;
            sql(tx.execute(
                "INSERT INTO integration_question_answers VALUES(?1,?2,?3,?4,?5)",
                params![
                    id,
                    candidate.key_for_protected_storage().as_slice(),
                    candidate.json_for_protected_storage(),
                    candidate.commitment(),
                    event.seq
                ],
            ))?;
            sql(tx.execute(
                "UPDATE integration_questions SET status='answered' WHERE request_id=?1",
                [id],
            ))?;
            sql(tx.execute(
                "UPDATE node_instances SET status='running',last_event_seq=?2 WHERE id=?1",
                params![row.node, event.seq],
            ))?;
            sql(tx.execute(
                "UPDATE flow_instances SET status='running' WHERE id=?1",
                [flow.id],
            ))?;
            Ok(false)
        })?;
        Ok(())
    }
    pub fn resume_question(&mut self, id: &str, known: &[String]) -> Result<()> {
        if self.schema_version != 11 {
            return Err(Error::Transition);
        }
        let (row, source) = self.consistent_read(|store| {
            store.verify_chain()?;
            let row = get(&store.connection, id)?;
            let source = authenticate(&store.connection, &row, known)?;
            guard::check(&store.connection, &source.binding().flow)?;
            Ok((row, source))
        })?;
        let new = control(
            &row,
            "QuestionResumed",
            json!({"version":1,"request_id":id,"request_kind":"question","generation":row.generation,"controller_epoch":row.epoch}),
        )?;
        self.apply(new, None, |tx, _| {
            let node = get_node(tx, &row.node)?;
            if row.status != "answered"
                || node.attempt != row.attempt
                || node.status != crate::state::NodeStatus::Running
                || get_flow(tx, &source.binding().flow)?.status != crate::state::FlowStatus::Running
            {
                return Err(Error::Conflict);
            }
            Ok(false)
        })?;
        Ok(())
    }
    /// The handoff fact is once-only; an uncertain transport may read the same
    /// consumed answer again, with current authority and no occupied newer slot.
    pub fn consume_question(&mut self, id: &str, known: &[String]) -> Result<QuestionAnswer> {
        if self.schema_version != 11 {
            return Err(Error::Transition);
        }
        let (row,answer,consumed)=self.consistent_read(|store| {
        store.verify_chain()?;
        let row = get(&store.connection, id)?;
        let source = authenticate(&store.connection, &row, known)?;
        guard::check(&store.connection, &source.binding().flow)?;
        let (answer, _) = answer(&store.connection, &row, &source, known)?.ok_or(Error::Conflict)?;
        let node = store.node(&row.node)?;
        if node.attempt != row.attempt
            || node.status != crate::state::NodeStatus::Running
            || store.flow(&source.binding().flow)?.status != crate::state::FlowStatus::Running
        {
            return Err(Error::Conflict);
        }
        if row.status == "consumed" {
            ensure_free(&store.connection, &row.node, row.attempt)?;
            return Ok((row,answer,true));
        }
        let resumed:bool=sql(store.connection.query_row("SELECT EXISTS(SELECT 1 FROM event_log WHERE kind='QuestionResumed' AND json_extract(payload,'$.request_id')=?1)",[id],|r|r.get(0)))?;
        if row.status != "answered" || !resumed {
            return Err(Error::Conflict);
        }
        Ok((row,answer,false))
        })?;
        if consumed {
            return Ok(answer);
        }
        let new = control(
            &row,
            "QuestionConsumed",
            json!({"version":1,"request_id":id,"request_kind":"question","generation":row.generation,"controller_epoch":row.epoch}),
        )?;
        self.apply(new,None,|tx,event|{
            release(tx,&row.node,row.attempt,"question",id,row.generation)?;
            sql(tx.execute("UPDATE integration_questions SET status='consumed',consumed_seq=?2 WHERE request_id=?1",params![id,event.seq]))?;Ok(false)
        })?;
        Ok(answer)
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuestionView {
    pub v: u8,
    pub operation_id: String,
    pub controller_epoch: u64,
    pub request_id: String,
    pub node_id: String,
    pub attempt: u32,
    pub generation: u32,
    pub status: String,
    pub kind: &'static str,
    pub content_notice: &'static str,
    pub authorization_scope: Value,
    pub message: String,
    pub schema: Value,
}
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuestionReceipt {
    pub v: u8,
    pub operation_id: String,
    pub request_id: String,
    pub node_id: String,
    pub attempt: u32,
    pub generation: u32,
    pub kind: &'static str,
    pub outcome: AnswerOutcome,
    pub has_data: bool,
    pub answered_at: String,
    pub continuation_required: bool,
}
impl super::facade::Integration {
    /// Authorized non-secret form projection; never returns a submitted answer,
    /// private key/tag or acquires a controller.
    pub fn questions(
        &self,
        caller: &super::facade::Caller,
        operation: &str,
    ) -> Result<Vec<QuestionView>> {
        self.store.consistent_read(|store|{
            crate::recovery::scan(store)?;
            let view=super::interaction::authorized(store,caller,operation)?;
            if Bundle::read(&store.connection,&view.workflow,&view.revision)?.profile!="interactive_v1"{return Err(Error::PermissionDenied);}
            let rows={let mut q=sql(store.connection.prepare("SELECT * FROM integration_questions WHERE operation_id=?1 AND status IN ('pending','answered') ORDER BY requested_seq"))?;
                sql(q.query_map([operation],row))?.collect::<std::result::Result<Vec<_>,_>>().map_err(|_|Error::Corrupt)?};
            rows.into_iter().map(|row|{
                let physical=store.node(&row.node)?.flow_instance_id;
                let known=event::secret_values(&store.flow(&physical)?.input);
                let source=authenticate(&store.connection,&row,&known)?;
                Ok(QuestionView{v:1,operation_id:operation.into(),controller_epoch:view.controller_epoch,request_id:row.id,node_id:row.node,attempt:row.attempt,generation:row.generation,status:row.status,kind:"question",content_notice:"untrusted_business_content",authorization_scope:json!({"kind":"non_secret_question","grants":false}),message:source.message().into(),schema:source.schema().clone()})
            }).collect()
        })
    }
}
fn receipt(
    store: &Store,
    caller: &super::facade::Caller,
    command: &super::request::Request,
    known: &[String],
) -> Result<Option<QuestionReceipt>> {
    use super::request::{Command, QuestionOutcome};
    let Command::AnswerQuestion {
        operation_id,
        controller_epoch,
        request_id,
        generation,
        outcome,
        data,
        ..
    } = command.command()
    else {
        return Err(Error::Transition);
    };
    store.consistent_read(|store|{
        crate::recovery::scan(store)?;
        let view=super::interaction::authorized(store,caller,operation_id)?;
        if view.controller_epoch!=*controller_epoch{return Err(Error::Conflict);}
        if Bundle::read(&store.connection,&view.workflow,&view.revision)?.profile!="interactive_v1"{return Err(Error::PermissionDenied);}
        let exists:bool=sql(store.connection.query_row("SELECT EXISTS(SELECT 1 FROM integration_questions WHERE request_id=?1 AND operation_id=?2)",params![request_id,operation_id],|r|r.get(0)))?;
        if !exists{return Err(Error::PermissionDenied);}
        let row=get(&store.connection,request_id)?;
        if row.generation!=*generation{return Err(Error::Conflict);}
        let source=authenticate(&store.connection,&row,known)?;
        let Some((answer,seq))=answer(&store.connection,&row,&source,known)? else{return Ok(None);};
        let expected=match outcome{QuestionOutcome::Accept=>AnswerOutcome::Accept,QuestionOutcome::Decline=>AnswerOutcome::Decline,QuestionOutcome::Cancel=>AnswerOutcome::Cancel};
        if answer.outcome()!=expected || answer.data()!=data.as_ref(){return Err(Error::Conflict);}
        let time:String=sql(store.connection.query_row("SELECT ts FROM event_log WHERE seq=?1",[seq],|r|r.get(0)))?;
        let continuation_required=row.status=="answered" && view.status==crate::state::FlowStatus::Running;
        #[cfg(windows)]
        let continuation_required=match super::family_question::read(&store.connection,&view.flow_id)? {
            Some(wait)=>wait.answered && wait.request==row.id,
            None=>continuation_required,
        };
        Ok(Some(QuestionReceipt{v:1,operation_id:operation_id.clone(),request_id:row.id,node_id:row.node,attempt:row.attempt,generation:row.generation,kind:"question",outcome:answer.outcome(),has_data:answer.data().is_some(),answered_at:time,continuation_required}))
    })
}
impl super::control::Control {
    /// A durable answer records no execution. A repeated immutable receipt is a
    /// read; new answers require the actual driver's paused/yielded barrier.
    pub fn answer_question(
        &self,
        caller: &super::facade::Caller,
        request: &super::request::Request,
    ) -> Result<QuestionReceipt> {
        use super::request::{Command, QuestionOutcome};
        let Command::AnswerQuestion {
            operation_id,
            controller_epoch,
            request_id,
            outcome,
            data,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        let a = &self.authority;
        if !a.questions
            || operation_id != &a.operation
            || caller.installation != a.installation
            || caller.principal != a.principal
            || caller.session != a.session
        {
            return Err(Error::PermissionDenied);
        }
        if *controller_epoch != a.epoch {
            return Err(Error::Conflict);
        }
        let mut store = self.store()?;
        let binding = self.engine.lock().map_err(|_| Error::Storage)?;
        let engine = binding.engine.as_ref().and_then(std::sync::Weak::upgrade);
        let physical = store.question_physical_flow(request_id, operation_id, &a.flow)?;
        let known = if let Some(engine) = &engine {
            if physical == a.flow {
                engine.question_known_for_flow(&physical)?
            } else {
                #[cfg(windows)]
                {
                    engine.family_question_known(a, &physical)?
                }
                #[cfg(not(windows))]
                {
                    return Err(Error::PermissionDenied);
                }
            }
        } else {
            event::secret_values(&store.flow(&physical)?.input)
        };
        if let Some(receipt) = receipt(&store, caller, request, &known)? {
            return Ok(receipt);
        }
        if binding.phase != super::control::DrivePhase::Paused || engine.is_none() {
            return Err(Error::Busy);
        }
        #[cfg(windows)]
        if physical != a.flow {
            store.consistent_read(|store| {
                let wait = super::family_question::read(&store.connection, &a.flow)?
                    .ok_or(Error::Conflict)?;
                if wait.request != *request_id || wait.answered || wait.member.flow != physical {
                    return Err(Error::Conflict);
                }
                Ok(())
            })?;
        }
        let outcome = match outcome {
            QuestionOutcome::Accept => AnswerOutcome::Accept,
            QuestionOutcome::Decline => AnswerOutcome::Decline,
            QuestionOutcome::Cancel => AnswerOutcome::Cancel,
        };
        store.answer_question(request_id, outcome, data.clone(), &known)?;
        receipt(&store, caller, request, &known)?.ok_or(Error::Corrupt)
    }
}

pub(crate) fn invalidate(db: &Connection, event: &Event) -> Result<()> {
    let ids: Vec<String> = match event.kind.as_str() {
        "NodeFailed" | "NodeCancelled" => event.node_instance_id.iter().cloned().collect(),
        "FlowFailed" | "CancelRequested" => {
            let mut statement =
                sql(db.prepare("SELECT id FROM node_instances WHERE flow_instance_id=?1"))?;
            sql(statement.query_map([&event.flow_instance_id], |r| r.get(0)))?
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| Error::Storage)?
        }
        _ => return Ok(()),
    };
    for id in ids {
        if owned(db, &id)? {
            sql(db.execute("UPDATE integration_questions SET status='invalidated',invalidated_seq=?2 WHERE node_instance_id=?1 AND status IN ('pending','answered')",params![id,event.seq]))?;
            sql(db.execute(
                "DELETE FROM integration_interaction_slots WHERE node_instance_id=?1",
                [id],
            ))?;
        }
    }
    Ok(())
}

pub(crate) fn verify(db: &Connection) -> Result<()> {
    verify_schema(db)?;
    verify_records(db)
}
fn verify_records(db: &Connection) -> Result<()> {
    let rows = {
        let mut q = sql(db.prepare("SELECT * FROM integration_questions ORDER BY requested_seq"))?;
        sql(q.query_map([], row))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| Error::Corrupt)?
    };
    let mut expected_slots = BTreeMap::new();
    let mut generations = BTreeMap::new();
    let mut expected_events = 0i64;
    let mut expected_answers = 0i64;
    for row in rows {
        let node = get_node(db, &row.node)?;
        let flow = get_flow(db, &node.flow_instance_id)?;
        let known = event::secret_values(&flow.input);
        let source = authenticate(db, &row, &known)?;
        let generation = generations
            .entry((row.node.clone(), row.attempt))
            .or_insert(0u32);
        *generation = generation.checked_add(1).ok_or(Error::Corrupt)?;
        if row.generation != *generation {
            return Err(Error::Corrupt);
        }
        let events = crate::store::events_for(db, &flow.id)?;
        let get_event = |kind: &str| -> Result<Option<&Event>> {
            let matches = events
                .iter()
                .filter(|e| e.kind == kind && e.payload["request_id"] == row.id)
                .collect::<Vec<_>>();
            if matches.len() > 1 {
                return Err(Error::Corrupt);
            }
            Ok(matches.first().copied())
        };
        let check = |event: &Event, expected: NewEvent| -> Result<()> {
            if event.event_id != expected.event_id
                || event.flow_instance_id != expected.flow_instance_id
                || event.node_instance_id != expected.node_instance_id
                || event.payload != expected.payload
            {
                return Err(Error::Corrupt);
            }
            Ok(())
        };
        let requested = get_event("QuestionRequested")?.ok_or(Error::Corrupt)?;
        check(
            requested,
            control(
                &row,
                "QuestionRequested",
                json!({"version":1,"request_id":row.id,"request_kind":"question","generation":row.generation,"controller_epoch":row.epoch,"record_commitment":row.tag}),
            )?,
        )?;
        if requested.seq != row.requested {
            return Err(Error::Corrupt);
        }
        expected_events += 1;
        let answer = answer(db, &row, &source, &known)?;
        let answered = get_event("QuestionAnswered")?;
        match (&answer, answered) {
            (Some((answer, seq)), Some(event)) => {
                if *seq != event.seq || event.seq <= requested.seq {
                    return Err(Error::Corrupt);
                }
                check(
                    event,
                    control(
                        &row,
                        "QuestionAnswered",
                        json!({"version":1,"request_id":row.id,"request_kind":"question","generation":row.generation,"controller_epoch":row.epoch,"outcome":answer.outcome(),"has_data":answer.data().is_some(),"record_commitment":answer.commitment()}),
                    )?,
                )?;
                expected_events += 1;
                expected_answers += 1;
            }
            (None, None) => {}
            _ => return Err(Error::Corrupt),
        }
        let resumed = get_event("QuestionResumed")?;
        if let Some(event) = resumed {
            if !answered.is_some_and(|answer| answer.seq < event.seq) {
                return Err(Error::Corrupt);
            }
            check(
                event,
                control(
                    &row,
                    "QuestionResumed",
                    json!({"version":1,"request_id":row.id,"request_kind":"question","generation":row.generation,"controller_epoch":row.epoch}),
                )?,
            )?;
            expected_events += 1;
        }
        let consumed = get_event("QuestionConsumed")?;
        if let Some(event) = consumed {
            if !resumed.is_some_and(|resume| resume.seq < event.seq)
                || Some(event.seq) != row.consumed
            {
                return Err(Error::Corrupt);
            }
            check(
                event,
                control(
                    &row,
                    "QuestionConsumed",
                    json!({"version":1,"request_id":row.id,"request_kind":"question","generation":row.generation,"controller_epoch":row.epoch}),
                )?,
            )?;
            expected_events += 1;
        } else if row.consumed.is_some() {
            return Err(Error::Corrupt);
        }
        let invalidation = events.iter().find(|e| {
            e.seq > requested.seq
                && match e.kind.as_str() {
                    "CancelRequested" | "FlowFailed" => true,
                    "NodeFailed" | "NodeCancelled" => {
                        e.event_id == format!("{}:{}:{}", row.node, row.attempt, e.kind)
                    }
                    _ => false,
                }
        });
        let expected_status = if let Some(consumed) = consumed {
            if invalidation.is_some_and(|e| e.seq < consumed.seq) || row.invalidated.is_some() {
                return Err(Error::Corrupt);
            }
            "consumed"
        } else if let Some(event) = invalidation {
            if row.invalidated != Some(event.seq)
                || answered.is_some_and(|a| a.seq > event.seq)
                || resumed.is_some_and(|r| r.seq > event.seq)
            {
                return Err(Error::Corrupt);
            }
            "invalidated"
        } else {
            if row.invalidated.is_some() {
                return Err(Error::Corrupt);
            }
            if answered.is_some() {
                "answered"
            } else {
                "pending"
            }
        };
        if row.status != expected_status {
            return Err(Error::Corrupt);
        }
        if matches!(expected_status, "pending" | "answered") {
            let (node_state, flow_state) = if expected_status == "pending" {
                (
                    crate::state::NodeStatus::AwaitingHuman,
                    crate::state::FlowStatus::WaitingHuman,
                )
            } else {
                (
                    crate::state::NodeStatus::Running,
                    crate::state::FlowStatus::Running,
                )
            };
            if node.attempt != row.attempt || node.status != node_state || flow.status != flow_state
            {
                return Err(Error::Corrupt);
            }
            if expected_slots
                .insert(
                    (row.node.clone(), row.attempt),
                    (
                        "question".to_owned(),
                        row.id,
                        row.generation,
                        if expected_status == "pending" {
                            "pending"
                        } else {
                            "answered"
                        }
                        .to_owned(),
                    ),
                )
                .is_some()
            {
                return Err(Error::Corrupt);
            }
        }
    }
    let actual_events:i64=sql(db.query_row("SELECT count(*) FROM event_log WHERE kind IN ('QuestionRequested','QuestionAnswered','QuestionResumed','QuestionConsumed')",[],|r|r.get(0)))?;
    let actual_answers: i64 = sql(db.query_row(
        "SELECT count(*) FROM integration_question_answers",
        [],
        |r| r.get(0),
    ))?;
    if actual_events != expected_events || actual_answers != expected_answers {
        return Err(Error::Corrupt);
    }
    let humans: Vec<(String, String, u32, String, u32, String)> = {
        let mut q=sql(db.prepare("SELECT request_id,node_instance_id,attempt,kind,generation,status FROM human_requests WHERE status IN ('pending','decided')"))?;
        sql(q.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        }))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::Corrupt)?
    };
    for (id, node_id, attempt, kind, generation, status) in humans {
        if !owned(db, &node_id)? {
            continue;
        }
        let node = get_node(db, &node_id)?;
        let flow = get_flow(db, &node.flow_instance_id)?;
        if node.attempt != attempt
            || flow.status.terminal()
            || matches!(
                node.status,
                crate::state::NodeStatus::Failed | crate::state::NodeStatus::Cancelled
            )
        {
            continue;
        }
        let resumed:bool=sql(db.query_row("SELECT EXISTS(SELECT 1 FROM event_log WHERE kind='HumanResumed' AND json_extract(payload,'$.request_id')=?1)",[&id],|r|r.get(0)))?;
        if kind == "approval" && resumed {
            continue;
        }
        if expected_slots
            .insert(
                (node_id, attempt),
                (
                    kind,
                    id,
                    generation,
                    if status == "pending" {
                        "pending"
                    } else {
                        "answered"
                    }
                    .into(),
                ),
            )
            .is_some()
        {
            return Err(Error::Corrupt);
        }
    }
    let actual_slots = {
        let mut q=sql(db.prepare("SELECT node_instance_id,attempt,kind,request_id,generation,phase FROM integration_interaction_slots"))?;
        sql(q.query_map([], |r| {
            Ok((
                (r.get::<_, String>(0)?, r.get::<_, u32>(1)?),
                (
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, u32>(4)?,
                    r.get::<_, String>(5)?,
                ),
            ))
        }))?
        .collect::<std::result::Result<BTreeMap<_, _>, _>>()
        .map_err(|_| Error::Corrupt)?
    };
    if actual_slots != expected_slots {
        return Err(Error::Corrupt);
    }
    Ok(())
}
