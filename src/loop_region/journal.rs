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
    pub(crate) fn input_outputs(
        &self,
        node: &NodeInstance,
    ) -> Result<BTreeMap<String, crate::envelope::Envelope>> {
        self.consistent_read(|store| {
            crate::recovery::validate_snapshot(store, &store.flow(&node.flow_instance_id)?)?;
            crate::failure::scoped_values(&store.connection, node, true)
        })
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
        if !flow
            .definition
            .definition
            .loop_region
            .as_ref()
            .is_some_and(|r| {
                node.region_id.as_deref() == Some(&r.id)
                    && r.last().is_ok_and(|id| id == node.node_id)
            })
        {
            return Ok(None);
        }
        let before = self.loop_round(node)?.ok_or(Error::Corrupt)?;
        if before.status != "active" {
            return before
                .edge_id
                .map(LoopAdvance::Route)
                .map(Some)
                .ok_or(Error::Corrupt);
        }
        let built = std::cell::RefCell::new(None::<AdvancePlan>);
        let chosen = std::cell::RefCell::new(None::<String>);
        self.apply_events(
            |tx| {
                let flow = store::get_flow(tx, &node.flow_instance_id)?;
                if flow.status.terminal() {
                    return Ok(vec![]);
                }
                let current = store::get_node(tx, &node.id)?;
                if flow.status != FlowStatus::Running
                    || flow.current_node_ids != vec![node.id.clone()]
                {
                    return Err(Error::Conflict);
                }
                let completion = store::find_event(
                    tx,
                    &format!("{}:{}:NodeComplete", current.id, current.attempt),
                )?
                .ok_or(Error::Corrupt)?;
                if completion.payload["output_hash"]
                    != current.output_hash().ok_or(Error::Corrupt)?
                {
                    return Err(Error::Corrupt);
                }
                let output = current.output_envelope.as_ref().ok_or(Error::Corrupt)?;
                let outputs = crate::failure::scoped_values(tx, &current, false)?;
                let plan = plan_advance(tx, &current, outputs, output)?;
                *chosen.borrow_mut() = plan.edge.clone();
                let event = plan.event.clone();
                *built.borrow_mut() = Some(plan);
                Ok(vec![event])
            },
            None,
            |tx, events| {
                built
                    .borrow()
                    .as_ref()
                    .ok_or(Error::Corrupt)?
                    .project(tx, events[0].seq)
            },
        )?;
        Ok(Some(match chosen.into_inner() {
            Some(edge) => LoopAdvance::Route(edge),
            None => LoopAdvance::Continue,
        }))
    }
}

pub(crate) struct AdvancePlan {
    pub(crate) event: crate::event::NewEvent,
    pub(crate) edge: Option<String>,
    after: Round,
    next: Option<(Round, String, String)>,
}
impl AdvancePlan {
    pub(crate) fn project(&self, tx: &Transaction<'_>, seq: i64) -> Result<bool> {
        write(tx, &self.after)?;
        if let Some((next, key, id)) = &self.next {
            write(tx, next)?;
            store::insert_pending(tx, &self.after.flow_instance_id, key, id, seq)?;
            sql(tx.execute(
                "UPDATE flow_instances SET current_node_ids=?2 WHERE id=?1",
                params![self.after.flow_instance_id, event::encode(&vec![id])?],
            ))?;
        }
        Ok(self.next.is_some())
    }
}
pub(crate) fn plan_advance(
    connection: &Connection,
    node: &NodeInstance,
    mut outputs: BTreeMap<String, crate::envelope::Envelope>,
    logical: &crate::envelope::Envelope,
) -> Result<AdvancePlan> {
    let flow = store::get_flow(connection, &node.flow_instance_id)?;
    let region = flow
        .definition
        .definition
        .loop_region
        .as_ref()
        .filter(|r| {
            node.region_id.as_deref() == Some(&r.id) && r.last().is_ok_and(|id| id == node.node_id)
        })
        .ok_or(Error::Corrupt)?;
    let before = read(
        connection,
        &flow.id,
        &region.id,
        node.iteration.ok_or(Error::Corrupt)?,
    )?
    .ok_or(Error::Corrupt)?;
    if before.status != "active" {
        return Err(Error::Conflict);
    }
    for plan in before.plan.values().filter(|p| p.state == "selected") {
        let id = plan.instance_id.as_deref().ok_or(Error::Corrupt)?;
        if id == node.id {
            continue;
        }
        let selected = store::get_node(connection, id)?;
        if selected.status != NodeStatus::Succeeded
            && crate::failure::journal_read(connection, &selected)?.is_none()
        {
            return Err(Error::Transition);
        }
    }
    outputs.insert(node.node_id.clone(), logical.clone());
    let nodes = outputs
        .iter()
        .map(|(id, e)| Ok((id.clone(), json!({"output":e.as_value()?}))))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let context = json!({"flow":{"input":before.input},"nodes":nodes});
    let expression = Expression::parse(&region.exit_gate)?;
    let exit = if flow.definition.engine_semantics.is_some() {
        expression.evaluate(&context).ok_or(Error::MissingOutput)?
    } else {
        expression.matches(&context)
    };
    let repeat = !exit && before.iteration < region.max_iterations;
    let edge = if repeat {
        None
    } else if !exit {
        Some(region.on_exhausted.clone())
    } else {
        let spec = flow
            .definition
            .definition
            .nodes
            .iter()
            .find(|n| n.id() == node.node_id)
            .ok_or(Error::Corrupt)?;
        Some(match spec {
            Node::Approval(a) => {
                if logical.structured["approved"]
                    .as_bool()
                    .ok_or(Error::MissingOutput)?
                {
                    a.approve_edge.clone()
                } else {
                    a.reject_edge.clone()
                }
            }
            _ => {
                let exits = flow
                    .definition
                    .definition
                    .edges
                    .iter()
                    .filter(|e| {
                        e.from == node.node_id && !flow.definition.definition.failure_edge(e)
                    })
                    .collect::<Vec<_>>();
                exits
                    .iter()
                    .find(|e| e.id != region.on_exhausted)
                    .or_else(|| exits.first())
                    .ok_or(Error::Corrupt)?
                    .id
                    .clone()
            }
        })
    };
    let mut after = before.clone();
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
    let next = if repeat {
        let input = logical.as_value()?;
        if event::encode(&input)?.len() > 1024 * 1024 {
            return Err(crate::code::CodeError::InputLimit.into());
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
        Some((next, key, id))
    } else {
        None
    };
    let mut payload = json!({"region_id":region.id,"iteration":before.iteration,"exit_gate_result":exit,"edge_id":edge,"round_hash":event::digest(event::encode(&after)?.as_bytes()),"plan_hash":event::digest(event::encode(&after.plan)?.as_bytes())});
    if let Some((next, _, _)) = &next {
        payload["next_iteration"] = json!(next.iteration);
        payload["input_hash"] = json!(event::digest(event::encode(&next.input)?.as_bytes()));
    }
    let event = store::node_event(
        node,
        if repeat {
            "LoopNextIteration"
        } else {
            "LoopRoundClosed"
        },
        payload,
    );
    Ok(AdvancePlan {
        event,
        edge,
        after,
        next,
    })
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
        let mut routed = std::collections::BTreeSet::new();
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
                if event.payload["output_hash"] != node.output_hash().ok_or(Error::Corrupt)? {
                    return Err(Error::Corrupt);
                }
                completed.insert(id.to_owned(), output.clone());
            } else if event.kind == "NodeFailureDefaulted" {
                let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
                let node = instances
                    .iter()
                    .find(|n| n.id == id)
                    .ok_or(Error::Corrupt)?;
                completed.insert(
                    id.to_owned(),
                    crate::failure::logical_output(&store.connection, node, false)?
                        .ok_or(Error::Corrupt)?,
                );
            } else if event.kind == "NodeFailedRouted" {
                routed.insert(event.node_instance_id.clone().ok_or(Error::Corrupt)?);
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
                    let id = plan.instance_id.as_deref().ok_or(Error::Corrupt)?;
                    if let Some(output) = completed.get(id) {
                        outputs.insert(node.clone(), json!({"output":output.as_value()?}));
                    } else if !routed.contains(id) {
                        return Err(Error::Corrupt);
                    }
                }
                let context = json!({"flow":{"input":before.input},"nodes":outputs});
                let expression = Expression::parse(&region.exit_gate)?;
                let exit = if flow.definition.engine_semantics.is_some() {
                    expression.evaluate(&context).ok_or(Error::Corrupt)?
                } else {
                    expression.matches(&context)
                };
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
                        if completed.get(&source.id).ok_or(Error::Corrupt)?.structured["approved"]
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
                            .filter(|e| {
                                e.from == source.node_id
                                    && !flow.definition.definition.failure_edge(e)
                            })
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
                    let input = completed
                        .get(&source.id)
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

#[cfg(test)]
mod admission_boundary_tests {
    use super::*;
    use crate::{definition::LoadedDefinition, envelope::Envelope};

    // Construct a valid durable completed tail through Store's existing API.
    // No worker, clock, runtime RPC, allowance adjustment or sleep is involved.
    fn completed_tail(bytes: usize) -> (tempfile::TempDir, Store, NodeInstance, Envelope) {
        let dir = tempfile::tempdir().unwrap();
        let definition_path = dir.path().join("flow.yaml");
        let document = json!({
            "acpflow_version":"1", "flow":{"id":"boundary","contract_version":"1"},
            "runtimes":{"r":{"command":"unused-runtime","args":[]}},
            "nodes":[{"id":"tail","type":"agent","runtime":"r",
                "input":{"template":"unused"},"output_contract":{"structured":"none"}}],
            "edges":[{"id":"begin","from":"start","to":"tail"},
                {"id":"normal","from":"tail","to":"end"},
                {"id":"spent","from":"tail","to":"end"}],
            "loop_region":{"id":"repeat","max_iterations":2,"exit_gate":"false == true",
                "body":["nodes.tail"],"on_exhausted":"spent"}
        });
        std::fs::write(&definition_path, serde_yaml::to_string(&document).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&definition_path).unwrap();
        let mut store = Store::open(&dir.path().join("state.db")).unwrap();
        store
            .create_flow("boundary", &definition, &json!({"n":0}), dir.path())
            .unwrap();
        let id = store.flow("boundary").unwrap().current_node_ids[0].clone();
        store.start_node(&id, "\"unused\"").unwrap();
        let node = store.node(&id).unwrap();
        let mut envelope: Envelope = serde_json::from_value(json!({
            "envelope_version":"1", "node_id":"tail", "attempt":1,
            "reattempted":false, "text":"", "stop_reason":"end_turn", "error_class":null,
            "structured":null, "structured_provenance":null, "artifacts":[],
            "usage":{"input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0},
            "events_ref":format!("eventlog://boundary/{}/1",node.event_node_key()),
            "started_at":node.started_at, "finished_at":node.started_at
        }))
        .unwrap();
        let overhead = event::encode(&envelope.as_value().unwrap()).unwrap().len();
        envelope.text = "x".repeat(bytes.checked_sub(overhead).unwrap());
        store.complete_node(&id, &envelope).unwrap();
        let node = store.node(&id).unwrap();
        assert_eq!(node.status, NodeStatus::Succeeded);
        let persisted = node.output_envelope.as_ref().unwrap().clone();
        assert_eq!(
            event::encode(&persisted.as_value().unwrap()).unwrap().len(),
            bytes
        );
        (dir, store, node, persisted)
    }

    #[test]
    fn exact_one_mib_admits_only_the_previous_envelope() {
        let (_dir, mut store, node, envelope) = completed_tail(1024 * 1024);
        assert!(matches!(
            store.advance_loop(&node).unwrap(),
            Some(LoopAdvance::Continue)
        ));
        let nodes = store.nodes("boundary").unwrap();
        assert_eq!(nodes.len(), 2);
        let next = nodes.iter().find(|n| n.iteration == Some(2)).unwrap();
        assert_eq!(next.status, NodeStatus::Pending);
        assert_eq!(
            store.loop_round(next).unwrap().unwrap().input,
            envelope.as_value().unwrap()
        );
        assert_eq!(
            store
                .events(Some("boundary"))
                .unwrap()
                .iter()
                .filter(|e| e.kind == "LoopNextIteration")
                .count(),
            1
        );
    }

    #[test]
    fn one_byte_over_one_mib_cannot_commit_a_next_round() {
        let (_dir, mut store, node, envelope) = completed_tail(1024 * 1024 + 1);
        let before = store.events(Some("boundary")).unwrap();
        let round = store.loop_round(&node).unwrap().unwrap();
        assert!(matches!(
            store.advance_loop(&node),
            Err(Error::Code(crate::code::CodeError::InputLimit))
        ));
        let after = store.events(Some("boundary")).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after.last().unwrap().hash, before.last().unwrap().hash);
        assert_eq!(store.nodes("boundary").unwrap().len(), 1);
        assert_eq!(store.loop_round(&node).unwrap().unwrap(), round);
        assert_eq!(
            store
                .node(&node.id)
                .unwrap()
                .output_envelope
                .unwrap()
                .as_value()
                .unwrap(),
            envelope.as_value().unwrap()
        );
        assert!(!after.iter().any(|e| e.kind == "LoopNextIteration"));
    }
}
