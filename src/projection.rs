//! Compare stored projections with committed control events. Audit-only events
//! cannot authorize new execution, and metadata drift must never change a route.
use crate::{
    Error, Result,
    definition::{LoadedDefinition, Node},
    event::{self, Event, NewEvent},
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::{FlowInstance, NodeInstance, node_instance_id},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

struct Expected<'a> {
    node_id: String,
    status: NodeStatus,
    attempt: u32,
    input_hash: Option<&'a Value>,
    output_hash: Option<&'a Value>,
    code_cancel: Option<&'a Event>,
    class: Option<ErrorClass>,
    session: Option<&'a Event>,
    started_at: Option<String>,
    finished_at: Option<String>,
}
impl Expected<'_> {
    fn pending(node_id: &str) -> Self {
        Self {
            node_id: node_id.into(),
            status: NodeStatus::Pending,
            attempt: 1,
            input_hash: None,
            output_hash: None,
            code_cancel: None,
            class: None,
            session: None,
            started_at: None,
            finished_at: None,
        }
    }
}

pub(crate) fn validate(
    loaded: &LoadedDefinition,
    flow: &FlowInstance,
    nodes: &[NodeInstance],
    events: &[Event],
) -> Result<()> {
    if flow.def_id != loaded.definition.flow.id
        || flow.contract_version != loaded.definition.flow.contract_version
    {
        return Err(Error::Corrupt);
    }
    let first = events
        .first()
        .filter(|e| e.kind == "Start")
        .ok_or(Error::Corrupt)?;
    if flow.started_at != first.ts {
        return Err(Error::Corrupt);
    }
    let entry = &loaded
        .definition
        .edges
        .iter()
        .find(|e| e.from == "start")
        .ok_or(Error::Corrupt)?
        .to;
    let first_key = crate::loop_region::initial_key(&loaded.definition, entry);
    let first_id = node_instance_id(&flow.id, &first_key);
    let mut loop_iteration = loaded
        .definition
        .loop_region
        .as_ref()
        .filter(|r| r.contains(entry))
        .map(|_| 1u32);
    let mut loop_closed = false;
    let mut resolved = BTreeMap::<String, String>::new();
    let mut expected = BTreeMap::from([(first_id.clone(), Expected::pending(entry))]);
    let mut cursor = Some(first_id);
    let mut flow_status = FlowStatus::Running;
    for event in events.iter().skip(1) {
        // The binding verifier checks exact content, position and SQL projection.
        if event.kind == "SecretBindingsFrozen" {
            continue;
        }
        if event.payload["_engine_audit_only"] == true {
            continue;
        }
        if flow_status.terminal()
            && matches!(
                event.kind.as_str(),
                "CodeEpisodeClosed"
                    | "CodeEpisodeRecovered"
                    | "AgentLaunchClosed"
                    | "SecretPinsReleased"
            )
        {
            continue;
        }
        if flow_status.terminal() && event.kind != "NodeCancelled" {
            return Err(Error::Corrupt);
        }
        if matches!(
            event.kind.as_str(),
            "FlowOutputsEvaluated" | "FlowOutputFailed"
        ) {
            if flow.definition.engine_semantics.as_deref() != Some(crate::outputs::SEMANTICS)
                || cursor.is_some()
                || flow_status != FlowStatus::Running
                || event.node_instance_id.is_some()
                || event.event_id != format!("{}:{}", flow.id, event.kind)
            {
                return Err(Error::Corrupt);
            }
            flow_status = if event.kind == "FlowOutputsEvaluated" {
                FlowStatus::Succeeded
            } else {
                FlowStatus::Failed
            };
            continue;
        }
        if matches!(event.kind.as_str(), "CancelRequested" | "FlowFailed") {
            flow_status = if event.kind == "CancelRequested" {
                FlowStatus::Cancelled
            } else {
                FlowStatus::Failed
            };
            cursor = None;
            let deferred: Vec<String> = if event.payload["code_cancel_version"] == 2 {
                serde_json::from_value(event.payload["deferred_code_ids"].clone())
                    .map_err(|_| Error::Corrupt)?
            } else {
                Vec::new()
            };
            if deferred
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != deferred.len()
                || deferred.iter().any(|id| {
                    !expected.get(id).is_some_and(|n| {
                        n.status == NodeStatus::Running
                            && loaded
                                .definition
                                .nodes
                                .iter()
                                .any(|node| matches!(node,Node::Code(c) if c.id == n.node_id))
                    })
                })
            {
                return Err(Error::Corrupt);
            }
            for (id, node) in expected.iter_mut() {
                if deferred.contains(id) {
                    continue;
                }
                if matches!(
                    node.status,
                    NodeStatus::Pending | NodeStatus::Running | NodeStatus::AwaitingHuman
                ) {
                    node.status = NodeStatus::Cancelled;
                    if loaded
                        .definition
                        .nodes
                        .iter()
                        .any(|n| matches!(n,Node::Code(c)if c.id==node.node_id))
                    {
                        if event.payload["code_cancel_version"] != 1
                            && event.payload["code_cancel_version"] != 2
                        {
                            return Err(Error::Corrupt);
                        }
                        node.code_cancel = Some(event);
                    }
                }
            }
            continue;
        }
        let Some(id) = event.node_instance_id.as_deref() else {
            continue;
        };
        let node = expected.get_mut(id).ok_or(Error::Corrupt)?;
        let scoped = format!("{id}:{}:{}", node.attempt, event.kind);
        match event.kind.as_str() {
            "NodeCancelled" => {
                if event.event_id != scoped
                    || node.status != NodeStatus::Running
                    || !loaded
                        .definition
                        .nodes
                        .iter()
                        .any(|n| matches!(n,Node::Code(c) if c.id == node.node_id))
                {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::Cancelled;
                node.output_hash = Some(&event.payload["output_hash"]);
                node.finished_at = Some(event.ts.clone());
                node.code_cancel = None;
            }
            "FanOutWaiting" | "FanOutResumed" => {
                let waiting = event.kind == "FanOutWaiting";
                if node.status != NodeStatus::Running
                    || cursor.as_deref() != Some(id)
                    || flow_status
                        != if waiting {
                            FlowStatus::Running
                        } else {
                            FlowStatus::WaitingHuman
                        }
                    || !loaded.definition.nodes.iter().any(
                        |n| matches!(n,Node::Agent(a) if a.id==node.node_id && a.fan_out.is_some()),
                    )
                {
                    return Err(Error::Corrupt);
                }
                flow_status = if waiting {
                    FlowStatus::WaitingHuman
                } else {
                    FlowStatus::Running
                };
            }
            "HumanRequested" => {
                if node.status != NodeStatus::Running
                    || flow_status != FlowStatus::Running
                    || cursor.as_deref() != Some(id)
                    || event.event_id
                        != format!(
                            "{scoped}:{}",
                            event.payload["request_id"].as_str().ok_or(Error::Corrupt)?
                        )
                {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::AwaitingHuman;
                flow_status = FlowStatus::WaitingHuman;
            }
            "HumanInput" => {
                if node.status != NodeStatus::AwaitingHuman
                    || flow_status != FlowStatus::WaitingHuman
                    || cursor.as_deref() != Some(id)
                    || event.event_id
                        != format!(
                            "{scoped}:{}",
                            event.payload["request_id"].as_str().ok_or(Error::Corrupt)?
                        )
                {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::Running;
                flow_status = FlowStatus::Running;
            }
            #[cfg(feature = "integration")]
            "QuestionRequested" => {
                if node.status != NodeStatus::Running
                    || flow_status != FlowStatus::Running
                    || cursor.as_deref() != Some(id)
                    || event.event_id
                        != format!(
                            "{scoped}:{}",
                            event.payload["request_id"].as_str().ok_or(Error::Corrupt)?
                        )
                {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::AwaitingHuman;
                flow_status = FlowStatus::WaitingHuman;
            }
            #[cfg(feature = "integration")]
            "QuestionAnswered" => {
                if node.status != NodeStatus::AwaitingHuman
                    || flow_status != FlowStatus::WaitingHuman
                    || cursor.as_deref() != Some(id)
                    || event.event_id
                        != format!(
                            "{scoped}:{}",
                            event.payload["request_id"].as_str().ok_or(Error::Corrupt)?
                        )
                {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::Running;
                flow_status = FlowStatus::Running;
            }
            "NodeStart" => {
                if event.event_id != scoped
                    || node.status != NodeStatus::Pending
                    || cursor.as_deref() != Some(id)
                {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::Running;
                node.input_hash = Some(&event.payload["input_hash"]);
                node.started_at = Some(event.ts.clone());
            }
            "SessionReady" => {
                if node.status != NodeStatus::Running
                    || !event.event_id.starts_with(&(scoped + ":"))
                {
                    return Err(Error::Corrupt);
                }
                node.session = Some(event);
            }
            "NodeComplete" => {
                if event.event_id != scoped || node.status != NodeStatus::Running {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::Succeeded;
                node.output_hash = Some(&event.payload["output_hash"]);
                node.finished_at = Some(event.ts.clone());
            }
            "NodeFailed" => {
                if event.event_id != scoped || node.status != NodeStatus::Running {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::Failed;
                if event.payload["failure_fact_version"] == 1
                    || loaded
                        .definition
                        .nodes
                        .iter()
                        .any(|n| matches!(n,Node::Code(c)if c.id==node.node_id))
                {
                    if !event.payload["output_hash"].is_string() {
                        return Err(Error::Corrupt);
                    }
                    node.output_hash = Some(&event.payload["output_hash"]);
                }
                node.class = Some(
                    serde_json::from_value(event.payload["error_class"].clone())
                        .map_err(|_| Error::Corrupt)?,
                );
                node.finished_at = Some(event.ts.clone());
            }
            "NodeFailedRouted" | "NodeFailureDefaulted" => {
                if flow.definition.engine_semantics.is_none()
                    || node.status != NodeStatus::Failed
                    || cursor.as_deref() != Some(id)
                    || event.event_id != scoped
                    || event.payload["failed_event_id"]
                        != format!("{id}:{}:NodeFailed", node.attempt)
                    || node.output_hash != Some(&event.payload["original_output_hash"])
                    || resolved.insert(id.to_owned(), event.kind.clone()).is_some()
                {
                    return Err(Error::Corrupt);
                }
            }
            "RetryScheduled" => {
                let max = loaded
                    .definition
                    .nodes
                    .iter()
                    .find_map(|n| match n {
                        Node::Agent(a) if a.id == node.node_id => Some(a.limits.retry.max_attempts),
                        _ => None,
                    })
                    .unwrap_or(1);
                if event.event_id != scoped
                    || node.status != NodeStatus::Failed
                    || node.class != Some(ErrorClass::Transient)
                    || node.attempt >= max
                {
                    return Err(Error::Corrupt);
                }
                node.attempt = node.attempt.checked_add(1).ok_or(Error::Corrupt)?;
                if event.payload["next_attempt"] != node.attempt {
                    return Err(Error::Corrupt);
                }
                node.status = NodeStatus::Pending;
                node.output_hash = None;
                node.class = None;
                node.session = None;
                node.finished_at = None;
            }
            "LoopNextIteration" | "LoopRoundClosed" => {
                let region = loaded
                    .definition
                    .loop_region
                    .as_ref()
                    .ok_or(Error::Corrupt)?;
                let iteration = loop_iteration.ok_or(Error::Corrupt)?;
                if event.event_id != scoped
                    || cursor.as_deref() != Some(id)
                    || !(node.status == NodeStatus::Succeeded
                        || resolved
                            .get(id)
                            .is_some_and(|kind| kind == "NodeFailureDefaulted"))
                    || region.last()? != node.node_id
                    || loop_closed
                    || event.payload["region_id"] != region.id
                    || event.payload["iteration"] != iteration
                {
                    return Err(Error::Corrupt);
                }
                let exit = event.payload["exit_gate_result"]
                    .as_bool()
                    .ok_or(Error::Corrupt)?;
                if event.kind == "LoopNextIteration" {
                    if exit
                        || iteration >= region.max_iterations
                        || event.payload["next_iteration"] != iteration + 1
                    {
                        return Err(Error::Corrupt);
                    }
                    let key =
                        crate::loop_region::physical(&region.id, iteration + 1, region.first()?);
                    let next_id = node_instance_id(&flow.id, &key);
                    if expected
                        .insert(next_id.clone(), Expected::pending(region.first()?))
                        .is_some()
                    {
                        return Err(Error::Corrupt);
                    }
                    cursor = Some(next_id);
                    loop_iteration = Some(iteration + 1);
                } else {
                    if !exit && iteration != region.max_iterations {
                        return Err(Error::Corrupt);
                    }
                    loop_closed = true;
                }
            }
            "EdgeSelected" => {
                if event.event_id != scoped
                    || !(node.status == NodeStatus::Succeeded || resolved.contains_key(id))
                    || cursor.as_deref() != Some(id)
                {
                    return Err(Error::Corrupt);
                }
                let next = event.payload["to"].as_str().ok_or(Error::Corrupt)?;
                if !loaded
                    .definition
                    .edges
                    .iter()
                    .any(|e| e.from == node.node_id && e.to == next)
                {
                    return Err(Error::Corrupt);
                }
                if next == "end" {
                    cursor = None;
                    if flow.definition.engine_semantics.is_none() {
                        flow_status = FlowStatus::Succeeded;
                    }
                } else {
                    let key = if let Some(region) = loaded
                        .definition
                        .loop_region
                        .as_ref()
                        .filter(|r| r.contains(next))
                    {
                        let iteration = if let Some(iteration) = loop_iteration {
                            iteration
                        } else {
                            if next != region.first()? {
                                return Err(Error::Corrupt);
                            }
                            loop_iteration = Some(1);
                            loop_closed = false;
                            1
                        };
                        if loop_closed {
                            return Err(Error::Corrupt);
                        }
                        crate::loop_region::physical(&region.id, iteration, next)
                    } else {
                        loop_iteration = None;
                        loop_closed = false;
                        next.to_owned()
                    };
                    let next_id = node_instance_id(&flow.id, &key);
                    if expected
                        .insert(next_id.clone(), Expected::pending(next))
                        .is_some()
                    {
                        return Err(Error::Corrupt);
                    }
                    cursor = Some(next_id);
                }
            }
            _ => {}
        }
    }
    if flow.status != flow_status {
        return Err(Error::Corrupt);
    }
    if flow.current_node_ids != cursor.iter().cloned().collect::<Vec<_>>()
        || nodes.len() != expected.len()
    {
        return Err(Error::Corrupt);
    }
    for node in nodes {
        let state = expected.get(&node.id).ok_or(Error::Corrupt)?;
        let key = match (&node.region_id, node.iteration) {
            (Some(region), Some(iteration)) => {
                crate::loop_region::physical(region, iteration, &node.node_id)
            }
            (None, None) => node.node_id.clone(),
            _ => return Err(Error::Corrupt),
        };
        if node.id != node_instance_id(&flow.id, &key)
            || state.node_id != node.node_id
            || node.flow_instance_id != flow.id
            || node.attempt != state.attempt
            || node.error_class != state.class
            || node.started_at != state.started_at
            || node.finished_at != state.finished_at
        {
            return Err(Error::Corrupt);
        }
        let repair = state.status == NodeStatus::Succeeded
            && node.status == NodeStatus::Running
            && cursor.as_deref() == Some(&node.id);
        if node.status != state.status && !repair {
            return Err(Error::Corrupt);
        }
        match (&node.input_snapshot, state.input_hash) {
            (Some(input), Some(hash)) if *hash == event::digest(input.as_bytes()) => {}
            (None, None) => {}
            _ => return Err(Error::Corrupt),
        }
        match (&node.output_envelope, state.output_hash) {
            (Some(output), None) if state.code_cancel.is_some() => {
                let cancelled = state.code_cancel.unwrap();
                let expected = crate::envelope::Envelope::code(
                    crate::code::envelope_meta(node, cancelled.ts.clone()),
                    Value::Null,
                    crate::envelope::StopReason::Cancelled,
                )?;
                let mut expected = expected;
                if flow.definition.engine_semantics.is_some() {
                    expected.mark_m2_14(None);
                }
                if event::encode(&expected)? != event::encode(output)?
                    || node.raw_output_envelope() != Some(event::encode(&expected)?.as_str())
                {
                    return Err(Error::Corrupt);
                }
            }
            (Some(output), Some(hash))
                if output.node_id == node.node_id
                    && output.attempt == node.attempt
                    && node.output_hash().is_some_and(|actual| *hash == actual) => {}
            (None, None) if state.code_cancel.is_none() => {}
            _ => return Err(Error::Corrupt),
        }
        match (&node.resume_token, state.session) {
            (Some(token), Some(event)) => {
                let mut original = NewEvent {
                    event_id: event.event_id.clone(),
                    flow_instance_id: flow.id.clone(),
                    node_instance_id: Some(node.id.clone()),
                    kind: "SessionReady".into(),
                    payload: json!({"session_id":token,"generation":event.payload["generation"]}),
                };
                if flow.definition.execution_policy.is_some() {
                    original.payload["owner_hash"] = event.payload["owner_hash"].clone();
                }
                if event.payload["role_history_version"] == 1 {
                    original.payload["role_history_version"] = json!(1);
                }
                if let Some(nonce) = event.payload.get("agent_launch_nonce") {
                    original.payload["agent_launch_nonce"] = nonce.clone();
                }
                if original.content_hash()? != event.content_hash {
                    return Err(Error::Corrupt);
                }
            }
            (None, None) => {}
            _ => return Err(Error::Corrupt),
        }
    }
    Ok(())
}
