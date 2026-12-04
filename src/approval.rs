//! Durable human requests. Protected details never become an event payload.
use crate::{
    Error, Result,
    event::{self, NewEvent},
    store::{ApplyOutcome, Store, get_flow, get_node, sql},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct HumanRequest {
    pub request_id: String,
    pub node_instance_id: String,
    pub attempt: u32,
    pub kind: String,
    pub generation: u32,
    pub details: Value,
    pub request_hash: String,
    pub status: String,
    pub approved: Option<bool>,
    pub comment: Option<String>,
    pub decision_hash: Option<String>,
    pub requested_at: String,
    pub decided_at: Option<String>,
}

#[derive(Serialize)]
pub struct RequestSummary {
    pub request_id: String,
    pub node_instance_id: String,
    pub flow_instance_id: String,
    pub kind: String,
    pub status: String,
    pub generation: u32,
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HumanRequest> {
    let details: String = r.get(5)?;
    Ok(HumanRequest {
        request_id: r.get(0)?,
        node_instance_id: r.get(1)?,
        attempt: r.get(2)?,
        kind: r.get(3)?,
        generation: r.get(4)?,
        details: serde_json::from_str(&details).map_err(|_| rusqlite::Error::InvalidQuery)?,
        request_hash: r.get(6)?,
        status: r.get(7)?,
        approved: r.get(8)?,
        comment: r.get(9)?,
        decision_hash: r.get(10)?,
        requested_at: r.get(11)?,
        decided_at: r.get(12)?,
    })
}
const COLUMNS: &str = "request_id,node_instance_id,attempt,kind,generation,request_json,request_hash,status,decision,comment,decision_hash,requested_at,decided_at";
pub(crate) fn get(db: &Connection, id: &str) -> Result<Option<HumanRequest>> {
    sql(db
        .query_row(
            &format!("SELECT {COLUMNS} FROM human_requests WHERE request_id=?1"),
            [id],
            row,
        )
        .optional())
}

fn identity(node: &str, attempt: u32, kind: &str, generation: u32) -> Result<String> {
    Ok(format!(
        "{kind}:{}",
        event::digest(
            event::canonical_encode(&("human:v1", node, attempt, kind, generation))?.as_bytes()
        )
    ))
}
fn control(request: &HumanRequest, kind: &str, payload: Value) -> NewEvent {
    NewEvent {
        event_id: format!(
            "{}:{}:{kind}:{}",
            request.node_instance_id, request.attempt, request.request_id
        ),
        flow_instance_id: String::new(),
        node_instance_id: Some(request.node_instance_id.clone()),
        kind: kind.into(),
        payload,
    }
}

pub(crate) struct DecisionBinding<'a> {
    pub flow: &'a str,
    pub kind: &'a str,
    pub generation: u32,
}
struct Vote<'a> {
    approved: bool,
    comment: &'a str,
    hash: String,
}
fn decision_event(request: &HumanRequest, flow: String, vote: &Vote<'_>) -> NewEvent {
    let mut new = control(
        request,
        "HumanInput",
        json!({"request_id":request.request_id,"approved":vote.approved,"decision_hash":vote.hash,"has_comment":!vote.comment.is_empty()}),
    );
    new.flow_instance_id = flow;
    new
}
fn check_binding(
    request: &HumanRequest,
    node: &crate::store::NodeInstance,
    binding: &DecisionBinding<'_>,
) -> Result<()> {
    if node.flow_instance_id != binding.flow
        || request.kind != binding.kind
        || request.generation != binding.generation
        || request.node_instance_id != node.id
        || request.attempt != node.attempt
    {
        return Err(Error::Conflict);
    }
    Ok(())
}
fn project_decision(
    tx: &Connection,
    event: &crate::event::Event,
    request: &HumanRequest,
    vote: &Vote<'_>,
    binding: Option<&DecisionBinding<'_>>,
) -> Result<bool> {
    let current = get(tx, &request.request_id)?.ok_or(Error::Corrupt)?;
    let node = get_node(tx, &request.node_instance_id)?;
    let flow = get_flow(tx, &node.flow_instance_id)?;
    if let Some(binding) = binding {
        check_binding(&current, &node, binding)?;
    }
    if flow.status != crate::state::FlowStatus::WaitingHuman
        || node.status != crate::state::NodeStatus::AwaitingHuman
        || current.status != "pending"
        || current.attempt != node.attempt
    {
        return Err(Error::Conflict);
    }
    #[cfg(feature = "integration")]
    crate::integration::question_storage::phase(
        tx,
        &request.node_instance_id,
        request.attempt,
        &request.kind,
        &request.request_id,
        request.generation,
    )?;
    sql(tx.execute("UPDATE human_requests SET status='decided',decision=?2,comment=?3,decision_hash=?4,decided_at=?5 WHERE request_id=?1",params![request.request_id,vote.approved,vote.comment,vote.hash,event.ts]))?;
    sql(tx.execute(
        "UPDATE node_instances SET status='running',last_event_seq=?2 WHERE id=?1",
        params![node.id, event.seq],
    ))?;
    sql(tx.execute(
        "UPDATE flow_instances SET status='running' WHERE id=?1",
        [flow.id],
    ))?;
    Ok(false)
}

impl Store {
    pub fn human_request(&self, id: &str) -> Result<Option<HumanRequest>> {
        get(&self.connection, id)
    }

    pub fn node_request(&self, node: &str) -> Result<Option<HumanRequest>> {
        let instance = self.node(node)?;
        sql(self.connection.query_row(&format!("SELECT {COLUMNS} FROM human_requests WHERE node_instance_id=?1 AND attempt=?2 ORDER BY generation DESC LIMIT 1"),params![node,instance.attempt],row).optional())
    }

    pub fn pending_approvals(&self, flow: Option<&str>) -> Result<Vec<RequestSummary>> {
        self.consistent_read(|store|{
            crate::recovery::scan(store)?;
            let mut scope=flow.map(|id|vec![id.to_owned()]);
            if let (Some(id),Some(scope))=(flow,scope.as_mut()) { scope.extend(store.descendant_flows(id)?); }
            let mut stmt=sql(store.connection.prepare("SELECT h.request_id,h.node_instance_id,n.flow_instance_id,h.kind,h.status,h.generation FROM human_requests h JOIN node_instances n ON n.id=h.node_instance_id WHERE h.status='pending' ORDER BY h.requested_at,h.request_id"))?;
            let requests:Vec<RequestSummary>=sql(sql(stmt.query_map([],|r|Ok(RequestSummary{request_id:r.get(0)?,node_instance_id:r.get(1)?,flow_instance_id:r.get(2)?,kind:r.get(3)?,status:r.get(4)?,generation:r.get(5)?})))?.collect())?;
            Ok(requests.into_iter().filter(|r|scope.as_ref().is_none_or(|ids|ids.contains(&r.flow_instance_id))).collect())
        })
    }

    pub fn request_human(
        &mut self,
        node: &str,
        kind: &str,
        details: &Value,
    ) -> Result<HumanRequest> {
        if !matches!(kind, "approval" | "permission") || !details.is_object() {
            return Err(Error::Transition);
        }
        let instance = self.node(node)?;
        let definition = self.flow(&instance.flow_instance_id)?.definition;
        let valid_kind = definition.definition.nodes.iter().any(|n| match n {
            crate::definition::Node::Approval(a) => a.id == instance.node_id && kind == "approval",
            crate::definition::Node::Agent(a) => a.id == instance.node_id && kind == "permission",
            _ => false,
        });
        if !valid_kind {
            return Err(Error::Transition);
        }
        if kind == "approval" && *details != json!({"body":instance.input_snapshot}) {
            return Err(Error::Conflict);
        }
        if let Some(old) = self.node_request(node)? {
            if old.kind == kind
                && old.details == *details
                && matches!(old.status.as_str(), "pending" | "decided")
            {
                return Ok(old);
            }
            if old.status == "pending" || (old.status == "decided" && kind != "permission") {
                return Err(Error::Conflict);
            }
        }
        let generation = if kind == "approval" {
            1
        } else {
            self.node_request(node)?
                .map(|r| r.generation.checked_add(1).ok_or(Error::Transition))
                .transpose()?
                .unwrap_or(1)
        };
        let id = identity(node, instance.attempt, kind, generation)?;
        let request_hash = event::digest(event::canonical_encode(details)?.as_bytes());
        let new = NewEvent {
            event_id: format!("{node}:{}:HumanRequested:{id}", instance.attempt),
            flow_instance_id: instance.flow_instance_id.clone(),
            node_instance_id: Some(node.into()),
            kind: "HumanRequested".into(),
            payload: json!({"request_id":id,"request_hash":request_hash,"request_kind":kind,"generation":generation}),
        };
        self.apply(new,None,|tx,event|{
            let current=get_node(tx,node)?;
            let flow=get_flow(tx,&current.flow_instance_id)?;
            if flow.status.terminal(){return Err(Error::Transition);}
            if current.status!=crate::state::NodeStatus::Running || flow.status!=crate::state::FlowStatus::Running || !flow.current_node_ids.contains(&current.id){return Err(Error::Transition);}
            if kind=="permission" {
                sql(tx.execute("UPDATE human_requests SET status='superseded' WHERE node_instance_id=?1 AND attempt=?2 AND kind='permission' AND status='decided'",params![node,current.attempt]))?;
            }
            #[cfg(feature = "integration")]
            crate::integration::question_storage::claim(tx,node,current.attempt,kind,&id,generation)?;
            sql(tx.execute("INSERT INTO human_requests(request_id,node_instance_id,attempt,kind,generation,request_json,request_hash,status,requested_at) VALUES(?1,?2,?3,?4,?5,?6,?7,'pending',?8)",params![id,node,current.attempt,kind,generation,event::encode(details)?,request_hash,event.ts]))?;
            sql(tx.execute("UPDATE node_instances SET status='awaiting_human',last_event_seq=?2 WHERE id=?1",params![node,event.seq]))?;
            sql(tx.execute("UPDATE flow_instances SET status='waiting_human' WHERE id=?1",[flow.id]))?;
            Ok(false)
        })?;
        self.human_request(&id)?.ok_or(Error::Corrupt)
    }

    pub fn decide(
        &mut self,
        node: &str,
        request_id: Option<&str>,
        approved: bool,
        comment: &str,
    ) -> Result<ApplyOutcome> {
        if comment.len() > 4096 {
            return Err(Error::Configuration);
        }
        let instance = self.node(node)?;
        let _driver = self.lock_flow(&instance.flow_instance_id)?;
        self.decide_inner(node, request_id, approved, comment)
    }

    pub(crate) fn decide_from_host(
        &mut self,
        node: &str,
        request_id: &str,
        approved: bool,
    ) -> Result<ApplyOutcome> {
        self.decide_inner(node, Some(request_id), approved, "")
    }

    fn decide_inner(
        &mut self,
        node: &str,
        request_id: Option<&str>,
        approved: bool,
        comment: &str,
    ) -> Result<ApplyOutcome> {
        let instance = self.node(node)?;
        crate::recovery::scan(self)?;
        let request = match request_id {
            Some(id) => self.human_request(id)?,
            None => self.node_request(node)?,
        }
        .ok_or(Error::Conflict)?;
        if request.node_instance_id != node || (request_id.is_none() && request.kind != "approval")
        {
            return Err(Error::Conflict);
        }
        let hash = event::digest(event::canonical_encode(&(approved, comment))?.as_bytes());
        if let Some(existing) = &request.decision_hash {
            return if existing == &hash {
                Ok(ApplyOutcome {
                    inserted: false,
                    drive: false,
                })
            } else {
                Err(Error::Conflict)
            };
        }
        let vote = Vote {
            approved,
            comment,
            hash,
        };
        let new = decision_event(&request, instance.flow_instance_id, &vote);
        self.apply(new, None, |tx, event| {
            project_decision(tx, event, &request, &vote, None)
        })
    }

    /// Typed integration decision. Identity/kind/generation are read again in
    /// the same write transaction, including an idempotent event lookup. The
    /// connection-private controller guard is enforced by apply_events/triggers.
    #[cfg(feature = "integration")]
    pub(crate) fn decide_bound(
        &mut self,
        node: &str,
        id: &str,
        approved: bool,
        comment: &str,
        binding: DecisionBinding<'_>,
    ) -> Result<ApplyOutcome> {
        if comment.len() > 4096 {
            return Err(Error::Configuration);
        }
        crate::recovery::scan(self)?;
        let vote = Vote {
            approved,
            comment,
            hash: event::digest(event::canonical_encode(&(approved, comment))?.as_bytes()),
        };
        let planned = std::cell::RefCell::new(None::<HumanRequest>);
        self.apply_events(
            |tx| {
                let current = get(tx, id)?.ok_or(Error::Conflict)?;
                let node = get_node(tx, node)?;
                check_binding(&current, &node, &binding)?;
                if current
                    .decision_hash
                    .as_ref()
                    .is_some_and(|hash| hash != &vote.hash)
                {
                    return Err(Error::Conflict);
                }
                let new = decision_event(&current, node.flow_instance_id, &vote);
                *planned.borrow_mut() = Some(current);
                Ok(vec![new])
            },
            None,
            |tx, events| {
                project_decision(
                    tx,
                    &events[0],
                    planned.borrow().as_ref().ok_or(Error::Corrupt)?,
                    &vote,
                    Some(&binding),
                )
            },
        )
    }

    /// Explicit local details view; no observer/event is emitted by a read.
    pub fn approval_details(&self, id: &str) -> Result<Value> {
        crate::recovery::scan(self)?;
        let request = self.human_request(id)?.ok_or(Error::Conflict)?;
        let node = self.node(&request.node_instance_id)?;
        let flow = self.flow(&node.flow_instance_id)?;
        let secrets = event::secret_values(&flow.input);
        let scope = if request.kind == "permission" {
            json!({"session":"current","turn":"current","max_writes_per_path":1,"paths":event::redact(&request.details["paths"],&secrets),"content_binding":"when_declared_and_path_matches"})
        } else {
            json!({"kind":"workflow_approval"})
        };
        Ok(
            json!({"request_id":id,"kind":request.kind,"status":request.status,"content_notice":"untrusted_business_content","authorization_scope":scope,"details":event::redact(&request.details,&secrets)}),
        )
    }

    pub fn resume_human(&mut self, request: &HumanRequest) -> Result<ApplyOutcome> {
        let mut new = control(
            request,
            "HumanResumed",
            json!({"request_id":request.request_id}),
        );
        new.flow_instance_id = self.node(&request.node_instance_id)?.flow_instance_id;
        self.apply(new, None, |tx, _| {
            let node = get_node(tx, &request.node_instance_id)?;
            if get_flow(tx, &node.flow_instance_id)?.status != crate::state::FlowStatus::Running
                || node.status != crate::state::NodeStatus::Running
            {
                return Err(Error::Transition);
            }
            #[cfg(feature = "integration")]
            if request.kind == "approval" {
                crate::integration::question_storage::release(
                    tx,
                    &request.node_instance_id,
                    request.attempt,
                    &request.kind,
                    &request.request_id,
                    request.generation,
                )?;
            }
            Ok(false)
        })
    }

    pub fn consume_permission(&mut self, request: &HumanRequest) -> Result<()> {
        let mut new = control(
            request,
            "PermissionConsumed",
            json!({"request_id":request.request_id}),
        );
        new.flow_instance_id = self.node(&request.node_instance_id)?.flow_instance_id;
        let outcome = self.apply(new, None, |tx, _| {
            let current = get(tx, &request.request_id)?.ok_or(Error::Corrupt)?;
            let node = get_node(tx, &current.node_instance_id)?;
            if current.status != "decided"
                || current.approved != Some(true)
                || current.kind != "permission"
                || node.status != crate::state::NodeStatus::Running
                || get_flow(tx, &node.flow_instance_id)?.status != crate::state::FlowStatus::Running
            {
                return Err(Error::Conflict);
            }
            #[cfg(feature = "integration")]
            crate::integration::question_storage::release(
                tx,
                &current.node_instance_id,
                current.attempt,
                &current.kind,
                &current.request_id,
                current.generation,
            )?;
            sql(tx.execute(
                "UPDATE human_requests SET status='consumed' WHERE request_id=?1",
                [&current.request_id],
            ))?;
            Ok(false)
        })?;
        if !outcome.inserted {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn active_elapsed(&self, node: &str) -> Result<std::time::Duration> {
        let instance = self.node(node)?;
        let mut start = instance.started_at.clone().ok_or(Error::Corrupt)?;
        let mut paused = false;
        let mut elapsed = 0f64;
        fn seconds(s: &str) -> Result<f64> {
            s.trim_end_matches('Z')
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .ok_or(Error::Corrupt)
        }
        for entry in self
            .events(Some(&instance.flow_instance_id))?
            .iter()
            .filter(|e| {
                e.node_instance_id.as_deref() == Some(node)
                    && e.seq > 0
                    && e.payload["_engine_audit_only"] != true
            })
        {
            if entry.kind == "NodeStart" {
                start = entry.ts.clone();
                elapsed = 0.0;
                paused = false;
            }
            if matches!(entry.kind.as_str(), "HumanRequested" | "QuestionRequested") {
                if !paused {
                    elapsed += (seconds(&entry.ts)? - seconds(&start)?).max(0.0);
                }
                paused = true;
            }
            if matches!(entry.kind.as_str(), "HumanResumed" | "QuestionResumed") {
                start = entry.ts.clone();
                paused = false;
            }
        }
        if !paused {
            elapsed += (seconds(&event::timestamp())? - seconds(&start)?).max(0.0);
        }
        Ok(std::time::Duration::from_secs_f64(elapsed))
    }
}

pub(crate) fn verify(store: &Store, flow: &str) -> Result<()> {
    let events = store.events(Some(flow))?;
    if store.schema_version < 3 {
        return if events.iter().any(|e| {
            matches!(
                e.kind.as_str(),
                "HumanRequested" | "HumanInput" | "HumanResumed" | "PermissionConsumed"
            )
        }) {
            Err(Error::Corrupt)
        } else {
            Ok(())
        };
    }
    let mut stmt=sql(store.connection.prepare(&format!("SELECT {} FROM human_requests WHERE node_instance_id IN (SELECT id FROM node_instances WHERE flow_instance_id=?1)",COLUMNS)))?;
    let requests: Vec<HumanRequest> = sql(sql(stmt.query_map([flow], row))?.collect())?;
    let count = events
        .iter()
        .filter(|e| e.kind == "HumanRequested" && e.payload["_engine_audit_only"] != true)
        .count();
    if count != requests.len() {
        return Err(Error::Corrupt);
    }
    for request in requests {
        let node = store.node(&request.node_instance_id)?;
        let definition = store.flow(flow)?.definition;
        let valid_kind = definition.definition.nodes.iter().any(|n| match n {
            crate::definition::Node::Approval(a) => {
                a.id == node.node_id
                    && request.kind == "approval"
                    && request.generation == 1
                    && request.details == json!({"body":node.input_snapshot})
            }
            crate::definition::Node::Agent(a) => {
                a.id == node.node_id && request.kind == "permission"
            }
            _ => false,
        });
        if !valid_kind {
            return Err(Error::Corrupt);
        }
        if identity(
            &request.node_instance_id,
            request.attempt,
            &request.kind,
            request.generation,
        )? != request.request_id
            || event::digest(event::canonical_encode(&request.details)?.as_bytes())
                != request.request_hash
        {
            return Err(Error::Corrupt);
        }
        let requested = events
            .iter()
            .find(|e| e.kind == "HumanRequested" && e.payload["request_id"] == request.request_id)
            .ok_or(Error::Corrupt)?;
        if requested.payload["request_hash"] != request.request_hash
            || requested.ts != request.requested_at
            || requested.node_instance_id.as_deref() != Some(&request.node_instance_id)
            || requested.payload["generation"] != request.generation
            || requested.payload["request_kind"] != request.kind
        {
            return Err(Error::Corrupt);
        }
        let decided = events.iter().find(|e| {
            e.kind == "HumanInput"
                && e.payload["request_id"] == request.request_id
                && e.payload["_engine_audit_only"] != true
        });
        match (
            request.approved,
            request.comment.as_deref(),
            request.decision_hash.as_deref(),
            request.decided_at.as_deref(),
            decided,
        ) {
            (Some(approved), Some(comment), Some(hash), Some(time), Some(event))
                if hash
                    == event::digest(event::canonical_encode(&(approved, comment))?.as_bytes())
                    && event.payload["decision_hash"] == hash
                    && event.payload["approved"] == approved
                    && event.ts == time
                    && matches!(
                        request.status.as_str(),
                        "decided" | "consumed" | "superseded" | "cancelled"
                    ) => {}
            (None, None, None, None, None)
                if matches!(request.status.as_str(), "pending" | "cancelled") => {}
            _ => return Err(Error::Corrupt),
        }
        if request.status == "cancelled" && !store.flow(flow)?.status.terminal() {
            return Err(Error::Corrupt);
        }
        let consumed = events.iter().any(|e| {
            e.kind == "PermissionConsumed"
                && e.payload["request_id"] == request.request_id
                && e.payload["_engine_audit_only"] != true
        });
        if (request.status == "consumed") != consumed {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
