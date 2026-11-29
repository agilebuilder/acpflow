use super::FailureAction;
use crate::{
    Error, Result,
    definition::{Definition, Edge, LoadedDefinition, Node},
    envelope::{Envelope, RawEnvelope},
    event::{self, Event, NewEvent},
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::{self, FlowInstance, NodeInstance, Store, sql},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailureResolution {
    pub node_instance_id: String,
    pub attempt: u32,
    pub action: String,
    pub edge_id: Option<String>,
    pub failed_event_id: String,
    pub original_output_hash: String,
    pub effective_envelope: Option<String>,
    pub effective_hash: Option<String>,
    pub event_id: String,
}
pub(crate) fn read(
    connection: &Connection,
    node: &NodeInstance,
) -> Result<Option<FailureResolution>> {
    if store::get_flow(connection, &node.flow_instance_id)?
        .definition
        .engine_semantics
        .is_none()
    {
        return Ok(None);
    }
    sql(connection.query_row("SELECT action,edge_id,failed_event_id,original_output_hash,effective_envelope,effective_hash,event_id FROM failure_resolutions WHERE node_instance_id=?1 AND attempt=?2",params![node.id,node.attempt],|r|Ok(FailureResolution {
        node_instance_id:node.id.clone(),attempt:node.attempt,action:r.get(0)?,edge_id:r.get(1)?,failed_event_id:r.get(2)?,original_output_hash:r.get(3)?,effective_envelope:r.get(4)?,effective_hash:r.get(5)?,event_id:r.get(6)?,
    })).optional())
}

pub(crate) fn record_fact(
    tx: &Transaction<'_>,
    node: &NodeInstance,
    raw: &str,
    event: &Event,
) -> Result<()> {
    if store::get_flow(tx, &node.flow_instance_id)?
        .definition
        .engine_semantics
        .is_none()
    {
        return Ok(());
    }
    let envelope = RawEnvelope::parse(raw.to_owned())?;
    if event.kind != "NodeFailed"
        || event.payload["output_hash"] != envelope.original_hash()
        || envelope.parsed().node_id != node.node_id
        || envelope.parsed().attempt != node.attempt
    {
        return Err(Error::Corrupt);
    }
    sql(tx.execute("INSERT INTO node_failure_facts(node_instance_id,attempt,failed_event_id,envelope,envelope_hash) VALUES(?1,?2,?3,?4,?5)",params![node.id,node.attempt,event.event_id,raw,envelope.original_hash()]))?;
    Ok(())
}

pub(crate) fn logical_output(
    connection: &Connection,
    node: &NodeInstance,
    routed_input: bool,
) -> Result<Option<Envelope>> {
    if node.status == NodeStatus::Succeeded {
        return Ok(node.output_envelope.clone());
    }
    if node.status != NodeStatus::Failed {
        return Ok(None);
    }
    let Some(resolution) = read(connection, node)? else {
        return Ok(None);
    };
    match resolution.action.as_str() {
        "default_output" => {
            let raw = resolution.effective_envelope.ok_or(Error::Corrupt)?;
            if resolution.effective_hash.as_deref() != Some(event::digest(raw.as_bytes()).as_str())
            {
                return Err(Error::Corrupt);
            }
            Ok(Some(RawEnvelope::parse(raw)?.parsed().clone()))
        }
        "route" if routed_input => Ok(node.output_envelope.clone()),
        "route" => Ok(None),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn scoped_values(
    connection: &Connection,
    current: &NodeInstance,
    routed_input: bool,
) -> Result<BTreeMap<String, Envelope>> {
    let mut query =
        sql(connection
            .prepare("SELECT id FROM node_instances WHERE flow_instance_id=?1 ORDER BY id"))?;
    let ids = sql(query.query_map([&current.flow_instance_id], |r| r.get::<_, String>(0)))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Storage)?;
    let latest: Option<u32> = sql(connection.query_row(
        "SELECT MAX(iteration) FROM loop_rounds WHERE flow_instance_id=?1",
        [&current.flow_instance_id],
        |r| r.get(0),
    ))?;
    let mut outputs = BTreeMap::new();
    for id in ids {
        let node = store::get_node(connection, &id)?;
        if current.region_id.is_some() {
            if current.region_id != node.region_id || current.iteration != node.iteration {
                continue;
            }
        } else if node.region_id.is_some() && node.iteration != latest {
            continue;
        }
        if let Some(output) = logical_output(connection, &node, routed_input)? {
            outputs.insert(node.node_id, output);
        }
    }
    Ok(outputs)
}

impl Store {
    pub fn failure_resolution(&self, node_id: &str) -> Result<Option<FailureResolution>> {
        self.consistent_read(|store| {
            let node = store.node(node_id)?;
            store.verify_chain()?;
            crate::recovery::validate_snapshot(store, &store.flow(&node.flow_instance_id)?)?;
            read(&store.connection, &node)
        })
    }

    /// Apply the frozen policy only after retries and physical cleanup. Secret
    /// guards come from values already resolved by the executor, never a new
    /// implicit provider lookup inside the storage transaction.
    pub fn resolve_failure(&mut self, node_id: &str, known_secrets: &[String]) -> Result<bool> {
        let initial = self.node(node_id)?;
        self.consistent_read(|store| {
            store.verify_chain()?;
            crate::recovery::validate_snapshot(store, &store.flow(&initial.flow_instance_id)?)
        })?;
        if read(&self.connection, &initial)?.is_some() {
            return Ok(true);
        }
        let built = std::cell::RefCell::new(None::<ResolutionPlan>);
        let handled = std::cell::Cell::new(false);
        self.apply_events(|tx| {
            let node=store::get_node(tx,node_id)?;
            let flow=store::get_flow(tx,&node.flow_instance_id)?;
            if flow.status.terminal(){handled.set(true);return Ok(vec![]);}
            if flow.status!=FlowStatus::Running || flow.current_node_ids!=vec![node.id.clone()] || node.status!=NodeStatus::Failed {return Err(Error::Transition);}
            if flow.definition.engine_semantics.as_deref()!=Some(crate::outputs::SEMANTICS) {return Ok(vec![]);}
            let loaded=LoadedDefinition::from_frozen_audit(flow.definition.clone())?;
            let spec=loaded.definition.nodes.iter().find(|n|n.id()==node.node_id).ok_or(Error::Corrupt)?;
            let class=node.error_class.ok_or(Error::Corrupt)?;
            if matches!(spec,Node::Agent(a) if class==ErrorClass::Transient && node.attempt<a.limits.retry.max_attempts) {return Err(Error::Transition);}
            let Some(action)=spec.failure_policy().and_then(|p|p.select(class)) else {return Ok(vec![]);};
            if matches!(spec,Node::Code(_)) && !crate::code::journal::failure_reaped(tx,&node)? {return Err(Error::Transition);}
            let failed=store::find_event(tx,&format!("{}:{}:NodeFailed",node.id,node.attempt))?.ok_or(Error::Corrupt)?;
            let original=RawEnvelope::parse(node.raw_output_envelope().ok_or(Error::Corrupt)?.to_owned())?;
            if failed.payload["output_hash"]!=original.original_hash(){return Err(Error::Corrupt);}
            let base:i64=sql(tx.query_row("SELECT COALESCE(MAX(seq),0) FROM event_log",[],|r|r.get(0)))?;
            let kind=if matches!(action,FailureAction::Route(_)){"NodeFailedRouted"}else{"NodeFailureDefaulted"};
            let resolution_id=format!("{}:{}:{kind}",node.id,node.attempt);
            let effective=if matches!(action,FailureAction::DefaultOutput(_)){
                let effective=action.degraded_envelope(&original,class,matches!(spec,Node::Code(_)),format!("eventlog://{}/{resolution_id}",flow.id))?;
                let values=known_secrets.iter().map(String::as_str).collect();
                let encoded=event::encode(&effective.parsed().structured)?;
                if crate::code::contains_secret(&effective.parsed().structured,&values)||known_secrets.iter().any(|s|encoded.contains(s)){return Err(crate::code::CodeError::SecretOutput.into());}
                Some(effective)
            }else{None};
            let mut loop_plan=None;
            let mut failed_reason=None;
            let edge=match action {
                FailureAction::Route(id)=>Some(loaded.definition.edges.iter().find(|e|&e.id==id&&e.from==node.node_id).ok_or(Error::Corrupt)?.clone()),
                FailureAction::DefaultOutput(_)=>{
                    let logical=effective.as_ref().ok_or(Error::Corrupt)?.parsed();
                    if loaded.definition.loop_region.as_ref().is_some_and(|r|node.region_id.as_deref()==Some(&r.id)&&r.last().is_ok_and(|id|id==node.node_id)) {
                        match crate::loop_region::plan_advance(tx,&node,scoped_values(tx,&node,false)?,logical){
                            Ok(plan)=>{let edge=plan.edge.as_ref().map(|id|loaded.definition.edges.iter().find(|e|&e.id==id).cloned().ok_or(Error::Corrupt)).transpose()?;loop_plan=Some(plan);edge}
                            Err(Error::MissingOutput)=>{failed_reason=Some("loop_exit_evaluation");None}
                            Err(Error::Code(crate::code::CodeError::InputLimit))=>{failed_reason=Some("loop_input_limit");None}
                            Err(e)=>return Err(e),
                        }
                    }else{
                        match normal_edge(&loaded.definition,spec,logical){Ok(edge)=>Some(edge.clone()),Err(Error::Definition(_))=>{failed_reason=Some("failure_output_routing");None},Err(e)=>return Err(e)}
                    }
                }
            };
            let resolution=FailureResolution{node_instance_id:node.id.clone(),attempt:node.attempt,action:if effective.is_some(){"default_output"}else{"route"}.into(),edge_id:edge.as_ref().map(|e|e.id.clone()),failed_event_id:failed.event_id,original_output_hash:original.original_hash(),effective_envelope:effective.as_ref().map(|e|e.original_json().to_owned()),effective_hash:effective.as_ref().map(RawEnvelope::original_hash),event_id:resolution_id.clone()};
            let mut events=vec![store::node_event(&node,kind,json!({"failed_event_id":resolution.failed_event_id,"original_output_hash":resolution.original_output_hash,"error_class":class,"effective_hash":resolution.effective_hash,"edge_id":resolution.edge_id}))];
            let mut terminal=None;
            let mut next=None;
            if let Some(plan)=&loop_plan{events.push(plan.event.clone());}
            if let Some(reason)=failed_reason {
                events.push(NewEvent{event_id:format!("{}:FlowFailed",flow.id),flow_instance_id:flow.id.clone(),node_instance_id:None,kind:"FlowFailed".into(),payload:json!({"reason":reason,"code_cancel_version":2,"deferred_code_ids":[]})});
            }else if let Some(edge)=&edge {
                let mut decision=json!({"failure_event":resolution_id,"edge":edge.id});
                if loop_plan.is_some(){decision["loop_edge"]=json!(edge.id);}
                events.push(store::node_event(&node,"EdgeSelected",json!({"to":edge.to,"decision":decision})));
                if edge.to=="end" {
                    let pending=effective.as_ref().map(|e|crate::outputs::PendingOutput{node:node.clone(),raw:e.original_json().to_owned(),event_id:resolution_id,seq:base+1});
                    let plan=crate::outputs::prepare_terminal(tx,&flow,base+i64::try_from(events.len()).map_err(|_|Error::Corrupt)?-1,pending.as_ref(),known_secrets)?;
                    events.push(plan.event.clone()); terminal=Some(plan);
                }else{
                    let physical=crate::loop_region::next_key(tx,&flow.id,&edge.to)?;
                    next=Some((physical.clone(),store::node_instance_id(&flow.id,&physical)));
                }
            }
            *built.borrow_mut()=Some(ResolutionPlan{resolution,loop_plan,terminal,next,failed:failed_reason.is_some()});handled.set(true);
            Ok(events)
        },None,|tx,events|{
            let borrow=built.borrow();let plan=borrow.as_ref().ok_or(Error::Corrupt)?;
            let r=&plan.resolution;
            sql(tx.execute("INSERT INTO failure_resolutions(node_instance_id,attempt,action,edge_id,failed_event_id,original_output_hash,effective_envelope,effective_hash,event_id) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![r.node_instance_id,r.attempt,r.action,r.edge_id,r.failed_event_id,r.original_output_hash,r.effective_envelope,r.effective_hash,r.event_id]))?;
            let node=store::get_node(tx,node_id)?;
            crate::loop_region::mark_failed_role(tx,&node,&r.failed_event_id)?;
            if let Some(loop_plan)=&plan.loop_plan{loop_plan.project(tx,events[1].seq)?;}
            if let Some(terminal)=&plan.terminal{return terminal.project(tx,events.last().ok_or(Error::Corrupt)?);}
            if plan.failed {
                sql(tx.execute("UPDATE flow_instances SET status='failed',current_node_ids='[]' WHERE id=?1",[&node.flow_instance_id]))?;
            }else if let Some((physical,id))=&plan.next {
                store::insert_pending(tx,&node.flow_instance_id,physical,id,events.last().ok_or(Error::Corrupt)?.seq)?;
                sql(tx.execute("UPDATE flow_instances SET current_node_ids=?2 WHERE id=?1",params![node.flow_instance_id,event::encode(&vec![id])?]))?;
            }
            Ok(!plan.failed)
        })?;
        Ok(handled.get())
    }
}

struct ResolutionPlan {
    resolution: FailureResolution,
    loop_plan: Option<crate::loop_region::AdvancePlan>,
    terminal: Option<crate::outputs::TerminalPlan>,
    next: Option<(String, String)>,
    failed: bool,
}

pub(crate) fn normal_edge<'a>(
    definition: &'a Definition,
    node: &Node,
    envelope: &Envelope,
) -> Result<&'a Edge> {
    let id = match node {
        Node::Gate(_) => Some(
            envelope.structured["edge"]
                .as_str()
                .ok_or_else(|| Error::Definition("invalid gate fallback output".into()))?,
        ),
        Node::Approval(a) => Some(
            if envelope.structured["approved"]
                .as_bool()
                .ok_or_else(|| Error::Definition("invalid approval fallback output".into()))?
            {
                a.approve_edge.as_str()
            } else {
                a.reject_edge.as_str()
            },
        ),
        _ => None,
    };
    definition
        .edges
        .iter()
        .find(|e| {
            e.from == node.id() && !definition.failure_edge(e) && id.is_none_or(|id| e.id == id)
        })
        .ok_or_else(|| Error::Definition("invalid normal edge after failure".into()))
}

pub(crate) fn verify(store: &Store, flow: &FlowInstance) -> Result<()> {
    if store.schema_version < 9 {
        return Ok(());
    }
    let events = store.events(Some(&flow.id))?;
    let mut expected = BTreeMap::new();
    for event in events.iter().filter(|e| {
        e.kind == "NodeFailed"
            && e.payload["_engine_audit_only"] != true
            && e.payload["failure_fact_version"] == 1
    }) {
        let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
        let attempt: u32 = event
            .event_id
            .strip_prefix(&format!("{id}:"))
            .and_then(|s| s.strip_suffix(":NodeFailed"))
            .and_then(|s| s.parse().ok())
            .ok_or(Error::Corrupt)?;
        expected.insert((id.to_owned(), attempt), event);
    }
    let mut query = sql(store.connection.prepare("SELECT f.node_instance_id,f.attempt,f.failed_event_id,f.envelope,f.envelope_hash FROM node_failure_facts f JOIN node_instances n ON n.id=f.node_instance_id WHERE n.flow_instance_id=?1"))?;
    let facts = sql(query.query_map([&flow.id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    }))?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(|_| Error::Corrupt)?;
    if facts.len() != expected.len() {
        return Err(Error::Corrupt);
    }
    for (id, attempt, event_id, raw, hash) in facts {
        let event = expected.get(&(id.clone(), attempt)).ok_or(Error::Corrupt)?;
        let node = store.node(&id)?;
        let parsed = RawEnvelope::parse(raw.clone())?;
        let class: ErrorClass = serde_json::from_value(event.payload["error_class"].clone())
            .map_err(|_| Error::Corrupt)?;
        if event_id != event.event_id
            || hash != parsed.original_hash()
            || event.payload["output_hash"] != hash
            || parsed.parsed().node_id != node.node_id
            || parsed.parsed().attempt != attempt
            || parsed.parsed().error_class != Some(class)
        {
            return Err(Error::Corrupt);
        }
    }
    let resolutions = events
        .iter()
        .filter(|e| {
            matches!(e.kind.as_str(), "NodeFailedRouted" | "NodeFailureDefaulted")
                && e.payload["_engine_audit_only"] != true
        })
        .collect::<Vec<_>>();
    let mut query=sql(store.connection.prepare("SELECT r.node_instance_id,r.attempt FROM failure_resolutions r JOIN node_instances n ON n.id=r.node_instance_id WHERE n.flow_instance_id=?1"))?;
    let rows = sql(query.query_map([&flow.id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
    }))?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(|_| Error::Corrupt)?;
    if rows.len() != resolutions.len() {
        return Err(Error::Corrupt);
    }
    let loaded = LoadedDefinition::from_frozen_audit(flow.definition.clone())?;
    for event in resolutions {
        let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
        let node = store.node(id)?;
        let r = read(&store.connection, &node)?.ok_or(Error::Corrupt)?;
        let failed = events
            .iter()
            .find(|e| e.event_id == format!("{id}:{}:NodeFailed", node.attempt))
            .ok_or(Error::Corrupt)?;
        let original =
            RawEnvelope::parse(node.raw_output_envelope().ok_or(Error::Corrupt)?.to_owned())?;
        let class: ErrorClass = serde_json::from_value(failed.payload["error_class"].clone())
            .map_err(|_| Error::Corrupt)?;
        let spec = loaded
            .definition
            .nodes
            .iter()
            .find(|n| n.id() == node.node_id)
            .ok_or(Error::Corrupt)?;
        let action = spec
            .failure_policy()
            .and_then(|p| p.select(class))
            .ok_or(Error::Corrupt)?;
        if node.status != NodeStatus::Failed
            || r.attempt != node.attempt
            || r.event_id != event.event_id
            || event.event_id != format!("{id}:{}:{}", node.attempt, event.kind)
            || failed.seq >= event.seq
            || failed.payload["output_hash"] != original.original_hash()
            || r.failed_event_id != failed.event_id
            || r.original_output_hash != original.original_hash()
            || event.payload["failed_event_id"] != r.failed_event_id
            || event.payload["original_output_hash"] != r.original_output_hash
            || event.payload["error_class"]
                != serde_json::to_value(class).map_err(|_| Error::Corrupt)?
            || event.payload["effective_hash"]
                != serde_json::to_value(&r.effective_hash).map_err(|_| Error::Corrupt)?
            || event.payload["edge_id"]
                != serde_json::to_value(&r.edge_id).map_err(|_| Error::Corrupt)?
            || matches!(spec,Node::Agent(a) if class==ErrorClass::Transient&&node.attempt<a.limits.retry.max_attempts)
        {
            return Err(Error::Corrupt);
        }
        let next = events
            .iter()
            .find(|e| e.seq == event.seq + 1)
            .ok_or(Error::Corrupt)?;
        match action {
            FailureAction::Route(edge) => {
                if event.kind != "NodeFailedRouted"
                    || r.action != "route"
                    || r.edge_id.as_ref() != Some(edge)
                    || r.effective_envelope.is_some()
                    || r.effective_hash.is_some()
                {
                    return Err(Error::Corrupt);
                }
            }
            FailureAction::DefaultOutput(_) => {
                let expected = action.degraded_envelope(
                    &original,
                    class,
                    matches!(spec, Node::Code(_)),
                    format!(
                        "eventlog://{}/{id}:{}:NodeFailureDefaulted",
                        flow.id, node.attempt
                    ),
                )?;
                if event.kind != "NodeFailureDefaulted"
                    || r.action != "default_output"
                    || r.effective_envelope.as_deref() != Some(expected.original_json())
                    || r.effective_hash.as_deref() != Some(expected.original_hash().as_str())
                {
                    return Err(Error::Corrupt);
                }
                if loaded
                    .definition
                    .loop_region
                    .as_ref()
                    .is_some_and(|region| {
                        node.region_id.as_deref() == Some(&region.id)
                            && region.last().is_ok_and(|id| id == node.node_id)
                    })
                {
                    if !matches!(
                        next.kind.as_str(),
                        "LoopNextIteration" | "LoopRoundClosed" | "FlowFailed"
                    ) {
                        return Err(Error::Corrupt);
                    }
                    if next.kind == "LoopNextIteration" && r.edge_id.is_some() {
                        return Err(Error::Corrupt);
                    }
                    if next.kind == "LoopRoundClosed"
                        && next.payload["edge_id"] != event.payload["edge_id"]
                    {
                        return Err(Error::Corrupt);
                    }
                } else {
                    match normal_edge(&loaded.definition, spec, expected.parsed()) {
                        Ok(edge) => {
                            if r.edge_id.as_deref() != Some(&edge.id) {
                                return Err(Error::Corrupt);
                            }
                        }
                        Err(Error::Definition(_)) => {
                            if next.kind != "FlowFailed"
                                || next.payload["reason"] != "failure_output_routing"
                                || r.edge_id.is_some()
                            {
                                return Err(Error::Corrupt);
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        let selected = if next.kind == "LoopRoundClosed" {
            events
                .iter()
                .find(|e| e.seq == next.seq + 1)
                .ok_or(Error::Corrupt)?
        } else {
            next
        };
        if let Some(edge_id) = &r.edge_id {
            let edge = loaded
                .definition
                .edges
                .iter()
                .find(|e| &e.id == edge_id)
                .ok_or(Error::Corrupt)?;
            if selected.kind != "EdgeSelected"
                || selected.node_instance_id.as_deref() != Some(id)
                || selected.payload["to"] != edge.to
                || selected.payload["decision"]["failure_event"] != event.event_id
                || selected.payload["decision"]["edge"] != edge.id
            {
                return Err(Error::Corrupt);
            }
        }
    }

    Ok(())
}
