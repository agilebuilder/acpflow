use super::{LoopRegion, physical};
use crate::{
    Error, Result,
    definition::Node,
    event,
    gate::Expression,
    state::{FlowStatus, NodeStatus},
    store::{self, NodeInstance, Store, sql},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlanNode {
    pub state: String,
    pub instance_id: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Round {
    pub flow_instance_id: String,
    pub region_id: String,
    pub iteration: u32,
    pub input: Value,
    pub status: String,
    pub plan: BTreeMap<String, PlanNode>,
    pub result_node_id: Option<String>,
    pub exit_gate_result: Option<bool>,
    pub edge_id: Option<String>,
}
impl Round {
    fn new(flow: &str, region: &LoopRegion, iteration: u32, input: Value) -> Self {
        Self {
            flow_instance_id: flow.into(),
            region_id: region.id.clone(),
            iteration,
            input,
            status: "active".into(),
            plan: region
                .body
                .iter()
                .map(|id| {
                    (
                        id.trim_start_matches("nodes.").to_owned(),
                        PlanNode {
                            state: "pending".into(),
                            instance_id: None,
                        },
                    )
                })
                .collect(),
            result_node_id: None,
            exit_gate_result: None,
            edge_id: None,
        }
    }
    fn select(&mut self, node: &str, id: &str) -> Result<()> {
        let plan = self.plan.get_mut(node).ok_or(Error::Corrupt)?;
        if plan.state == "selected" && plan.instance_id.as_deref() == Some(id) {
            return Ok(());
        }
        if self.status != "active" || plan.state != "pending" {
            return Err(Error::Corrupt);
        }
        plan.state = "selected".into();
        plan.instance_id = Some(id.into());
        Ok(())
    }
    fn close(&mut self, node: &NodeInstance, status: &str, exit: bool, edge: Option<String>) {
        for plan in self.plan.values_mut() {
            if plan.state == "pending" {
                plan.state = "not_selected".into();
            }
        }
        self.status = status.into();
        self.result_node_id = Some(node.id.clone());
        self.exit_gate_result = Some(exit);
        self.edge_id = edge;
    }
}
fn read(
    connection: &Connection,
    flow: &str,
    region: &str,
    iteration: u32,
) -> Result<Option<Round>> {
    let text: Option<String>=sql(connection.query_row("SELECT snapshot FROM loop_rounds WHERE flow_instance_id=?1 AND region_id=?2 AND iteration=?3",params![flow,region,iteration],|r|r.get(0)).optional())?;
    text.map(|s| serde_json::from_str(&s).map_err(|_| Error::Corrupt))
        .transpose()
}
fn write(tx: &Transaction<'_>, round: &Round) -> Result<()> {
    sql(tx.execute("INSERT INTO loop_rounds VALUES(?1,?2,?3,?4) ON CONFLICT(flow_instance_id,region_id,iteration) DO UPDATE SET snapshot=excluded.snapshot",params![round.flow_instance_id,round.region_id,round.iteration,event::encode(round)?]))?;
    Ok(())
}
pub(crate) fn register_pending(
    tx: &Transaction<'_>,
    flow_id: &str,
    key: &str,
    id: &str,
) -> Result<()> {
    let Some((region_id, iteration, node_id)) = super::occurrence(key)? else {
        return Ok(());
    };
    let flow = store::get_flow(tx, flow_id)?;
    let region = flow
        .definition
        .definition
        .loop_region
        .as_ref()
        .filter(|r| r.id == region_id && r.contains(&node_id))
        .ok_or(Error::Corrupt)?;
    let mut round = match read(tx, flow_id, &region_id, iteration)? {
        Some(round) => round,
        None if iteration == 1 && node_id == region.first()? => {
            Round::new(flow_id, region, 1, flow.input)
        }
        None => return Err(Error::Corrupt),
    };
    round.select(&node_id, id)?;
    write(tx, &round)
}
pub(crate) fn next_key(connection: &Connection, flow_id: &str, next: &str) -> Result<String> {
    let flow = store::get_flow(connection, flow_id)?;
    let Some(region) = flow
        .definition
        .definition
        .loop_region
        .as_ref()
        .filter(|r| r.contains(next))
    else {
        return Ok(next.into());
    };
    let latest: Option<u32> = sql(connection.query_row(
        "SELECT MAX(iteration) FROM loop_rounds WHERE flow_instance_id=?1 AND region_id=?2",
        params![flow_id, region.id],
        |r| r.get(0),
    ))?;
    let iteration = latest.unwrap_or(1);
    if let Some(round) = read(connection, flow_id, &region.id, iteration)? {
        if round.status != "active" {
            return Err(Error::Transition);
        }
    } else if next != region.first()? {
        return Err(Error::Corrupt);
    }
    Ok(physical(&region.id, iteration, next))
}

pub(crate) enum LoopAdvance {
    Continue,
    Route(String),
}
impl Store {
    pub fn loop_round(&self, node: &NodeInstance) -> Result<Option<Round>> {
        match (&node.region_id, node.iteration) {
            (Some(region), Some(iteration)) => {
                read(&self.connection, &node.flow_instance_id, region, iteration)
            }
            (None, None) => Ok(None),
            _ => Err(Error::Corrupt),
        }
    }
    pub(crate) fn scoped_outputs(
        &self,
        node: &NodeInstance,
    ) -> Result<BTreeMap<String, crate::envelope::Envelope>> {
        let all = self.completed_outputs(&node.flow_instance_id)?;
        if node.region_id.is_none() {
            return Ok(all);
        }
        let mut outputs = BTreeMap::new();
        for instance in self.nodes(&node.flow_instance_id)? {
            if instance.region_id == node.region_id
                && instance.iteration == node.iteration
                && instance.status == NodeStatus::Succeeded
                && let Some(output) = instance.output_envelope
            {
                outputs.insert(instance.node_id, output);
            }
        }
        Ok(outputs)
    }
    pub(crate) fn scoped_input(&self, node: &NodeInstance) -> Result<Value> {
        if node.region_id.is_some() {
            return self
                .loop_round(node)?
                .map(|r| r.input)
                .ok_or(Error::Corrupt);
        }
        Ok(self.flow(&node.flow_instance_id)?.input)
    }
    pub(crate) fn advance_loop(&mut self, node: &NodeInstance) -> Result<Option<LoopAdvance>> {
        let flow = self.flow(&node.flow_instance_id)?;
        let Some(region) = flow.definition.definition.loop_region.as_ref().filter(|r| {
            node.region_id.as_deref() == Some(&r.id) && r.last().is_ok_and(|id| id == node.node_id)
        }) else {
            return Ok(None);
        };
        let before = self.loop_round(node)?.ok_or(Error::Corrupt)?;
        if before.status != "active" {
            return before
                .edge_id
                .map(LoopAdvance::Route)
                .map(Some)
                .ok_or(Error::Corrupt);
        }
        for plan in before.plan.values().filter(|p| p.state == "selected") {
            if self
                .node(plan.instance_id.as_deref().ok_or(Error::Corrupt)?)?
                .status
                != NodeStatus::Succeeded
            {
                return Err(Error::Transition);
            }
        }
        let outputs = self.scoped_outputs(node)?;
        let nodes = outputs
            .iter()
            .map(|(id, e)| Ok((id.clone(), json!({"output":e.as_value()?}))))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let context = json!({"flow":{"input":before.input},"nodes":nodes});
        let exit = Expression::parse(&region.exit_gate)?.matches(&context);
        let repeat = !exit && before.iteration < region.max_iterations;
        let mut after = before.clone();
        let mut next_round = None;
        let edge = if repeat {
            None
        } else if !exit {
            Some(region.on_exhausted.clone())
        } else {
            let definition_node = flow
                .definition
                .definition
                .nodes
                .iter()
                .find(|n| n.id() == node.node_id)
                .ok_or(Error::Corrupt)?;
            let edge = if let Node::Approval(a) = definition_node {
                if node
                    .output_envelope
                    .as_ref()
                    .ok_or(Error::Corrupt)?
                    .structured["approved"]
                    .as_bool()
                    .ok_or(Error::Corrupt)?
                {
                    &a.approve_edge
                } else {
                    &a.reject_edge
                }
            } else {
                let exits = flow
                    .definition
                    .definition
                    .edges
                    .iter()
                    .filter(|e| e.from == node.node_id)
                    .collect::<Vec<_>>();
                &exits
                    .iter()
                    .find(|e| e.id != region.on_exhausted)
                    .or_else(|| exits.first())
                    .ok_or(Error::Corrupt)?
                    .id
            };
            Some(edge.to_owned())
        };
        after.close(
            node,
            if repeat {
                "continued"
            } else if exit {
                "exited"
            } else {
                "exhausted"
            },
            exit,
            edge.clone(),
        );
        if repeat {
            let input = node
                .output_envelope
                .as_ref()
                .ok_or(Error::Corrupt)?
                .as_value()?;
            if event::encode(&input)?.len() > 1024 * 1024 {
                self.terminate(&flow.id, FlowStatus::Failed, "loop_input_limit")?;
                return Ok(Some(LoopAdvance::Continue));
            }
            let mut next = Round::new(
                &flow.id,
                region,
                before.iteration.checked_add(1).ok_or(Error::Corrupt)?,
                input,
            );
            let key = physical(&region.id, next.iteration, region.first()?);
            let id = store::node_instance_id(&flow.id, &key);
            next.select(region.first()?, &id)?;
            next_round = Some((next, key, id));
        }
        let kind = if repeat {
            "LoopNextIteration"
        } else {
            "LoopRoundClosed"
        };
        let mut payload = json!({"region_id":region.id,"iteration":before.iteration,"exit_gate_result":exit,"edge_id":edge,"round_hash":event::digest(event::encode(&after)?.as_bytes()),"plan_hash":event::digest(event::encode(&after.plan)?.as_bytes())});
        if let Some((next, _, _)) = &next_round {
            payload["next_iteration"] = json!(next.iteration);
            payload["input_hash"] = json!(event::digest(event::encode(&next.input)?.as_bytes()));
        }
        let new = store::node_event(node, kind, payload);
        self.apply_events(
            |tx| {
                let current_flow = store::get_flow(tx, &flow.id)?;
                if current_flow.status.terminal() {
                    return Ok(vec![]);
                }
                if current_flow.status != FlowStatus::Running
                    || current_flow.current_node_ids != vec![node.id.clone()]
                    || store::get_node(tx, &node.id)?.status != NodeStatus::Succeeded
                    || read(tx, &flow.id, &region.id, before.iteration)?.as_ref() != Some(&before)
                {
                    return Err(Error::Conflict);
                }
                let completion =
                    store::find_event(tx, &format!("{}:{}:NodeComplete", node.id, node.attempt))?
                        .ok_or(Error::Corrupt)?;
                if completion.payload["output_hash"]
                    != event::digest(
                        event::encode(node.output_envelope.as_ref().ok_or(Error::Corrupt)?)?
                            .as_bytes(),
                    )
                {
                    return Err(Error::Corrupt);
                }
                Ok(vec![new])
            },
            None,
            |tx, event| {
                write(tx, &after)?;
                if let Some((next, key, id)) = &next_round {
                    write(tx, next)?;
                    store::insert_pending(tx, &flow.id, key, id, event[0].seq)?;
                    sql(tx.execute(
                        "UPDATE flow_instances SET current_node_ids=?2 WHERE id=?1",
                        params![flow.id, event::encode(&vec![id])?],
                    ))?;
                }
                Ok(repeat)
            },
        )?;
        Ok(Some(match edge {
            Some(edge) => LoopAdvance::Route(edge),
            None => LoopAdvance::Continue,
        }))
    }
}

/// Reconstruct all round snapshots from committed control events. The mutable
/// round table is a projection, never an independent authorization source.
pub(crate) fn verify(store: &Store, flow_id: &str) -> Result<()> {
    if store.schema_version < 7 {
        return Ok(());
    }
    let flow = store.flow(flow_id)?;
    let instances = store.nodes(flow_id)?;
    let events = store.events(Some(flow_id))?;
    let mut expected = BTreeMap::<u32, Round>::new();
    if let Some(region) = &flow.definition.definition.loop_region {
        let entry = flow
            .definition
            .definition
            .edges
            .iter()
            .find(|e| e.from == "start")
            .ok_or(Error::Corrupt)?;
        if region.contains(&entry.to) {
            let mut round = Round::new(flow_id, region, 1, flow.input.clone());
            round.select(
                &entry.to,
                &store::node_instance_id(flow_id, &physical(&region.id, 1, &entry.to)),
            )?;
            expected.insert(1, round);
        }
        let mut completed = BTreeMap::new();
        for event in events
            .iter()
            .filter(|e| e.payload["_engine_audit_only"] != true)
        {
            if event.kind == "NodeComplete" {
                let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
                let node = instances
                    .iter()
                    .find(|n| n.id == id)
                    .ok_or(Error::Corrupt)?;
                let output = node.output_envelope.as_ref().ok_or(Error::Corrupt)?;
                if event.payload["output_hash"] != event::digest(event::encode(output)?.as_bytes())
                {
                    return Err(Error::Corrupt);
                }
                completed.insert(id.to_owned(), output.clone());
            } else if event.kind == "EdgeSelected" {
                let next = event.payload["to"].as_str().ok_or(Error::Corrupt)?;
                let source = instances
                    .iter()
                    .find(|n| Some(n.id.as_str()) == event.node_instance_id.as_deref())
                    .ok_or(Error::Corrupt)?;
                if source.region_id.as_deref() == Some(&region.id)
                    && source.node_id == region.last()?
                {
                    let round = expected
                        .get(&source.iteration.ok_or(Error::Corrupt)?)
                        .ok_or(Error::Corrupt)?;
                    let edge = flow
                        .definition
                        .definition
                        .edges
                        .iter()
                        .find(|e| Some(e.id.as_str()) == round.edge_id.as_deref())
                        .ok_or(Error::Corrupt)?;
                    if round.status == "active"
                        || edge.to != next
                        || event.payload["decision"]["loop_edge"] != edge.id
                    {
                        return Err(Error::Corrupt);
                    }
                }
                if region.contains(next) {
                    let iteration = source.iteration.unwrap_or(1);
                    let round = expected
                        .entry(iteration)
                        .or_insert_with(|| Round::new(flow_id, region, 1, flow.input.clone()));
                    if round.iteration != iteration
                        || source.region_id.is_none() && next != region.first()?
                    {
                        return Err(Error::Corrupt);
                    }
                    round.select(
                        next,
                        &store::node_instance_id(flow_id, &physical(&region.id, iteration, next)),
                    )?;
                }
            } else if matches!(event.kind.as_str(), "LoopNextIteration" | "LoopRoundClosed") {
                let source = instances
                    .iter()
                    .find(|n| Some(n.id.as_str()) == event.node_instance_id.as_deref())
                    .ok_or(Error::Corrupt)?;
                let iteration = source.iteration.ok_or(Error::Corrupt)?;
                let before = expected.get(&iteration).ok_or(Error::Corrupt)?.clone();
                if source.region_id.as_deref() != Some(&region.id)
                    || source.node_id != region.last()?
                    || before.status != "active"
                {
                    return Err(Error::Corrupt);
                }
                let mut outputs = BTreeMap::new();
                for (node, plan) in before.plan.iter().filter(|(_, p)| p.state == "selected") {
                    let output = completed
                        .get(plan.instance_id.as_deref().ok_or(Error::Corrupt)?)
                        .ok_or(Error::Corrupt)?;
                    outputs.insert(node.clone(), json!({"output":output.as_value()?}));
                }
                let context = json!({"flow":{"input":before.input},"nodes":outputs});
                let exit = Expression::parse(&region.exit_gate)?.matches(&context);
                let repeat = !exit && iteration < region.max_iterations;
                let edge = if repeat {
                    None
                } else if !exit {
                    Some(region.on_exhausted.clone())
                } else {
                    let node = flow
                        .definition
                        .definition
                        .nodes
                        .iter()
                        .find(|n| n.id() == source.node_id)
                        .ok_or(Error::Corrupt)?;
                    Some(if let Node::Approval(approval) = node {
                        if source
                            .output_envelope
                            .as_ref()
                            .ok_or(Error::Corrupt)?
                            .structured["approved"]
                            .as_bool()
                            .ok_or(Error::Corrupt)?
                        {
                            approval.approve_edge.clone()
                        } else {
                            approval.reject_edge.clone()
                        }
                    } else {
                        let exits = flow
                            .definition
                            .definition
                            .edges
                            .iter()
                            .filter(|e| e.from == source.node_id)
                            .collect::<Vec<_>>();
                        exits
                            .iter()
                            .find(|e| e.id != region.on_exhausted)
                            .or_else(|| exits.first())
                            .ok_or(Error::Corrupt)?
                            .id
                            .clone()
                    })
                };
                let mut after = before;
                after.close(
                    source,
                    if repeat {
                        "continued"
                    } else if exit {
                        "exited"
                    } else {
                        "exhausted"
                    },
                    exit,
                    edge.clone(),
                );
                if event.kind
                    != if repeat {
                        "LoopNextIteration"
                    } else {
                        "LoopRoundClosed"
                    }
                    || event.payload["region_id"] != region.id
                    || event.payload["iteration"] != iteration
                    || event.payload["exit_gate_result"] != exit
                    || event.payload["edge_id"] != json!(edge)
                    || event.payload["round_hash"]
                        != event::digest(event::encode(&after)?.as_bytes())
                    || event.payload["plan_hash"]
                        != event::digest(event::encode(&after.plan)?.as_bytes())
                {
                    return Err(Error::Corrupt);
                }
                expected.insert(iteration, after);
                if repeat {
                    let input = source
                        .output_envelope
                        .as_ref()
                        .ok_or(Error::Corrupt)?
                        .as_value()?;
                    if event::encode(&input)?.len() > 1024 * 1024
                        || event.payload["input_hash"]
                            != event::digest(event::encode(&input)?.as_bytes())
                        || event.payload["next_iteration"] != iteration + 1
                    {
                        return Err(Error::Corrupt);
                    }
                    let mut next = Round::new(flow_id, region, iteration + 1, input);
                    next.select(
                        region.first()?,
                        &store::node_instance_id(
                            flow_id,
                            &physical(&region.id, iteration + 1, region.first()?),
                        ),
                    )?;
                    if expected.insert(iteration + 1, next).is_some() {
                        return Err(Error::Corrupt);
                    }
                }
            }
        }
        for node in instances.iter().filter(|n| n.region_id.is_some()) {
            if node.region_id.as_deref() != Some(&region.id) {
                return Err(Error::Corrupt);
            }
            let round = expected
                .get(&node.iteration.ok_or(Error::Corrupt)?)
                .ok_or(Error::Corrupt)?;
            let plan = round.plan.get(&node.node_id).ok_or(Error::Corrupt)?;
            if plan.state != "selected" || plan.instance_id.as_deref() != Some(&node.id) {
                return Err(Error::Corrupt);
            }
        }
    } else if instances
        .iter()
        .any(|n| n.region_id.is_some() || n.iteration.is_some())
    {
        return Err(Error::Corrupt);
    }
    let mut query=sql(store.connection.prepare("SELECT region_id,iteration,snapshot FROM loop_rounds WHERE flow_instance_id=?1 ORDER BY iteration"))?;
    let actual = sql(query.query_map([flow_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, String>(2)?,
        ))
    }))?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(|_| Error::Corrupt)?;
    if actual.len() != expected.len() {
        return Err(Error::Corrupt);
    }
    for (region, iteration, text) in actual {
        let round = expected.get(&iteration).ok_or(Error::Corrupt)?;
        if region != round.region_id || text != event::encode(round)? {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
