use crate::{
    Error, Result,
    definition::LoadedDefinition,
    event,
    state::{FlowStatus, NodeStatus},
    store::{FlowInstance, NodeInstance, Store},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    Schedule {
        node_instance_id: String,
    },
    Resume {
        node_instance_id: String,
        attempt: u32,
    },
    Advance {
        node_instance_id: String,
    },
    RetryOrFail {
        node_instance_id: String,
    },
    Wait,
}

pub fn scan(store: &Store) -> Result<Vec<(String, RecoveryAction)>> {
    store.consistent_read(|store| {
        if let Some(actions) = store.authenticated_recovery() {
            return Ok(actions);
        }
        let actions = scan_snapshot(store)?;
        store.retain_authenticated_recovery(&actions);
        Ok(actions)
    })
}
fn scan_snapshot(store: &Store) -> Result<Vec<(String, RecoveryAction)>> {
    store.verify_chain()?;
    let mut actions = Vec::new();
    for flow in store.flows()? {
        validate_snapshot(store, &flow)?;
        if flow.status.terminal() {
            continue;
        }
        if matches!(
            flow.status,
            FlowStatus::WaitingHuman | FlowStatus::WaitingSignal
        ) {
            actions.push((flow.id, RecoveryAction::Wait));
            continue;
        }
        if flow.current_node_ids.len() != 1 {
            return Err(Error::Corrupt);
        }
        let node = store.node(&flow.current_node_ids[0])?;
        if node.flow_instance_id != flow.id {
            return Err(Error::Corrupt);
        }
        actions.push((flow.id.clone(), node_action(store, &node)?));
    }
    Ok(actions)
}
pub(crate) fn validate_snapshot(store: &Store, flow: &FlowInstance) -> Result<()> {
    store.consistent_read(|store| validate_flow_in_transaction(store, flow))
}

fn validate_flow_in_transaction(store: &Store, flow: &FlowInstance) -> Result<()> {
    store.verify_secret_bindings(flow)?;
    // All validators consume the same ordered SQL selection. Never retain
    // decoded rows across transactions, writes or publication frames.
    let events = store.events(Some(&flow.id))?;
    crate::failure::verify(store, flow, &events)?;
    crate::outputs::verify(store, flow, &events)?;
    crate::approval::verify(store, &flow.id, &events)?;
    crate::fan_out::verify(store, &flow.id, &events)?;
    crate::loop_region::verify(store, &flow.id, &events)?;
    let loaded =
        LoadedDefinition::from_frozen_audit(flow.definition.clone()).map_err(
            |error| match error {
                Error::Code(crate::code::CodeError::IncompatibleExecutor) => error,
                _ => Error::Corrupt,
            },
        )?;
    if loaded.def_version != flow.def_version {
        return Err(Error::Corrupt);
    }
    crate::code::journal::verify(store, &flow.id, &events)?;
    let start = events
        .iter()
        .find(|e| e.kind == "Start")
        .ok_or(Error::Corrupt)?;
    if start.payload["input_hash"] != event::digest(event::encode(&flow.input)?.as_bytes())
        || start.payload["snapshot_hash"]
            != event::digest(event::encode(&flow.definition)?.as_bytes())
        || start.payload["workspace_hash"]
            != event::digest(flow.workspace.to_str().ok_or(Error::Corrupt)?.as_bytes())
    {
        return Err(Error::Corrupt);
    }
    let nodes = store.nodes(&flow.id)?;
    if flow.definition.execution_policy.is_some() {
        for node in &nodes {
            if let Some(session) = events.iter().rev().find(|e| {
                e.kind == "SessionReady"
                    && e.node_instance_id.as_deref() == Some(&node.id)
                    && e.event_id
                        .starts_with(&format!("{}:{}:SessionReady:", node.id, node.attempt))
                    && e.payload["_engine_audit_only"] != true
            }) && session.payload["owner_hash"] != store.session_owner(node)?
            {
                return Err(Error::Corrupt);
            }
        }
    }
    crate::projection::validate(&loaded, flow, &nodes, &events)?;
    crate::loop_region::verify_sessions(store, &flow.id, &events)?;
    let ids: std::collections::BTreeSet<_> = nodes.iter().map(|n| n.id.as_str()).collect();
    for event in &events {
        if let Some(id) = event.node_instance_id.as_deref()
            && !ids.contains(id)
        {
            return Err(Error::Corrupt);
        }
    }
    for node in nodes {
        let latest_progress = events.iter().rev().find(|e| {
            matches!(e.kind.as_str(), "node_progress" | "session_update")
                && e.node_instance_id.as_deref() == Some(&node.id)
                && e.payload["_engine_audit_only"] != true
                && e.payload.get("progress_hash").is_some()
        });
        match (&node.progress_snapshot, latest_progress) {
            (Some(progress), Some(event))
                if event.payload["progress_hash"]
                    == event::digest(event::encode(progress)?.as_bytes()) => {}
            (None, None) => {}
            _ => return Err(Error::Corrupt),
        }
        let completed = events.iter().any(|e| {
            e.kind == "NodeComplete"
                && e.event_id == format!("{}:{}:NodeComplete", node.id, node.attempt)
                && e.payload["_engine_audit_only"] != true
        });
        if completed && node.status != NodeStatus::Succeeded {
            let needs_repair = flow.current_node_ids.contains(&node.id)
                && node.status == NodeStatus::Running
                && !events.iter().any(|e| {
                    e.kind == "EdgeSelected" && e.node_instance_id.as_deref() == Some(&node.id)
                });
            if !needs_repair {
                return Err(Error::Corrupt);
            }
        }
        if flow.status.terminal()
            && matches!(node.status, NodeStatus::Cancelled | NodeStatus::Failed)
        {
            continue;
        }
        validate_node_snapshot(&events, &node)?;
    }
    Ok(())
}
pub(crate) fn validate_node_snapshot(
    events: &[crate::event::Event],
    node: &NodeInstance,
) -> Result<()> {
    if let Some(input) = &node.input_snapshot {
        let start = events
            .iter()
            .rev()
            .find(|e| e.kind == "NodeStart" && e.node_instance_id.as_deref() == Some(&node.id))
            .ok_or(Error::Corrupt)?;
        if start.payload["input_hash"] != event::digest(input.as_bytes()) {
            return Err(Error::Corrupt);
        }
    } else if node.status != NodeStatus::Pending || node.attempt != 1 {
        return Err(Error::Corrupt);
    }
    let complete = events.iter().find(|e| {
        e.event_id == format!("{}:{}:NodeComplete", node.id, node.attempt)
            && e.kind == "NodeComplete"
            && e.payload["_engine_audit_only"] != true
    });
    if let Some(complete) = complete {
        node.output_envelope.as_ref().ok_or(Error::Corrupt)?;
        if complete.payload["output_hash"] != node.output_hash().ok_or(Error::Corrupt)? {
            return Err(Error::Corrupt);
        }
    } else if node.status == NodeStatus::Succeeded {
        return Err(Error::Corrupt);
    }
    Ok(())
}
pub(crate) fn node_action(store: &Store, node: &NodeInstance) -> Result<RecoveryAction> {
    let events = store.events(Some(&node.flow_instance_id))?;
    if let Some(input) = &node.input_snapshot {
        let previous_start = events
            .iter()
            .rev()
            .find(|e| e.kind == "NodeStart" && e.node_instance_id.as_deref() == Some(&node.id))
            .ok_or(Error::Corrupt)?;
        if previous_start.payload["input_hash"] != event::digest(input.as_bytes()) {
            return Err(Error::Corrupt);
        }
    } else if node.status != NodeStatus::Pending || node.attempt != 1 {
        return Err(Error::Corrupt);
    }
    let complete = events.iter().find(|e| {
        e.kind == "NodeComplete"
            && e.node_instance_id.as_deref() == Some(&node.id)
            && e.payload["envelope"]["attempt"] == node.attempt
    });
    if let Some(event) = complete {
        node.output_envelope.as_ref().ok_or(Error::Corrupt)?;
        if event.payload["output_hash"] != node.output_hash().ok_or(Error::Corrupt)? {
            return Err(Error::Corrupt);
        }
        return Ok(RecoveryAction::Advance {
            node_instance_id: node.id.clone(),
        });
    }
    match node.status {
        NodeStatus::Pending => Ok(RecoveryAction::Schedule {
            node_instance_id: node.id.clone(),
        }),
        NodeStatus::Running => {
            let input = node.input_snapshot.as_ref().ok_or(Error::Corrupt)?;
            let start = events
                .iter()
                .find(|e| {
                    e.kind == "NodeStart"
                        && e.node_instance_id.as_deref() == Some(&node.id)
                        && e.event_id == format!("{}:{}:NodeStart", node.id, node.attempt)
                })
                .ok_or(Error::Corrupt)?;
            if start.payload["input_hash"] != event::digest(input.as_bytes()) {
                return Err(Error::Corrupt);
            }
            Ok(RecoveryAction::Resume {
                node_instance_id: node.id.clone(),
                attempt: node.attempt,
            })
        }
        NodeStatus::Failed => Ok(RecoveryAction::RetryOrFail {
            node_instance_id: node.id.clone(),
        }),
        NodeStatus::AwaitingHuman => Ok(RecoveryAction::Wait),
        _ => Err(Error::Corrupt),
    }
}
