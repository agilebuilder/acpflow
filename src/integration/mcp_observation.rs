//! Authenticate detached marked operations without execution or cleanup rights.
//! MCP requires terminal business state; native cleanup may acknowledge history.
use super::facade::{Caller, Integration};
use crate::{Error, Result};
use serde_json::Value;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/support/m3_linux_mcp_observation_independent.rs"]
mod independent;

pub(super) fn marked(api: &Integration, caller: &Caller, operation: &str) -> Result<bool> {
    api.store.consistent_read(|store| {
        caller.check(&store.connection, None)?;
        let view = super::facade::read_view(&store.connection, caller, operation)?;
        caller.check(&store.connection, Some((&view.workflow, &view.revision)))?;
        Ok(store
            .flow(&view.flow_id)?
            .definition
            .plain_agent_custody
            .is_some())
    })
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn completed(_: &Integration, _: &Caller, _: &str) -> Result<Option<Value>> {
    Err(Error::PermissionDenied)
}

#[cfg(any(windows, target_os = "linux"))]
pub(super) fn completed(
    api: &Integration,
    caller: &Caller,
    operation: &str,
) -> Result<Option<Value>> {
    let Some(snapshot) = completed_snapshot(api, caller, operation)? else {
        return Ok(None);
    };
    if snapshot.operation.status == crate::state::FlowStatus::Succeeded {
        super::mcp::success(
            operation,
            &snapshot.operation.flow_id,
            snapshot.output.ok_or(Error::Corrupt)?.structured,
        )
        .map(Some)
    } else {
        super::mcp::failure(operation, "operation_failed").map(Some)
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn completed_snapshot(
    api: &Integration,
    caller: &Caller,
    operation: &str,
) -> Result<Option<super::facade::OperationSnapshot>> {
    use crate::store::Store;
    // Authenticate before disclosing registry/lock state. These preliminary
    // reads are never used as completion evidence below.
    api.inspect(caller, operation)?;
    let path = api.store.database_path();
    if super::marked_owner::unreleased(path, operation)? {
        return Ok(None);
    }
    let _lock = match Store::maintenance_lock(path, operation) {
        Ok(lock) => lock,
        Err(Error::Busy) => return Ok(None),
        Err(error) => return Err(error),
    };
    if super::marked_owner::unreleased(path, operation)? {
        return Ok(None);
    }
    api.store
        .consistent_read(|store| completed_in_snapshot(api, caller, operation, store))
}

/// Caller already holds the operation's read exclusion and a fresh transaction.
/// This backend check does not acquire locks, format transport data or finalize.
#[cfg(any(windows, target_os = "linux"))]
pub(super) fn completed_in_snapshot(
    api: &Integration,
    caller: &Caller,
    operation: &str,
    store: &crate::store::Store,
) -> Result<Option<super::facade::OperationSnapshot>> {
    detached_in_snapshot(api, caller, operation, store, Observation::Terminal)
}

#[cfg(any(windows, target_os = "linux"))]
enum Observation {
    Terminal,
    PlainCleanup,
}

/// Historical acknowledgment only; the caller holds actual operation/root read
/// exclusion. This creates neither ColdComplete nor a native receipt.
#[cfg(any(windows, target_os = "linux"))]
pub(super) fn plain_cleanup_in_snapshot(
    api: &Integration,
    caller: &Caller,
    operation: &str,
    store: &crate::store::Store,
) -> Result<Option<super::facade::OperationSnapshot>> {
    detached_in_snapshot(api, caller, operation, store, Observation::PlainCleanup)
}

#[cfg(any(windows, target_os = "linux"))]
fn detached_in_snapshot(
    api: &Integration,
    caller: &Caller,
    operation: &str,
    store: &crate::store::Store,
    observation: Observation,
) -> Result<Option<super::facade::OperationSnapshot>> {
    use super::facade::{Bundle, ControllerPhase};
    use crate::{
        agent_process::plain_protocol,
        state::{FlowStatus, NodeStatus},
        store::{self, sql},
    };

    // snapshot authenticates recovery, admission, current scope and sealed
    // output in this same transaction. Keep the real driver lock until the
    // final result has been copied out of the transaction.
    let snapshot = api.snapshot(caller, operation)?;
    let view = &snapshot.operation;
    let history = super::controller_history::read(&store.connection, operation)?;
    if view.controller_phase != ControllerPhase::Detached
        || history.phase != ControllerPhase::Detached
        || history.epoch != view.controller_epoch
        || (matches!(observation, Observation::Terminal) && !view.status.terminal())
    {
        return Ok(None);
    }
    let flow = store.flow(&view.flow_id)?;
    #[cfg(target_os = "linux")]
    if matches!(observation, Observation::Terminal) {
        // Route only the exact Linux family mode to the complete family
        // verifier below. Other worker modes remain denied on this platform;
        // the existing sole-Plain-Agent path keeps its original shape check.
        match flow.definition.integration_worker.as_ref() {
            Some(worker) if worker.mode == crate::code::integration_worker::LINUX_FAMILY_MODE => {}
            Some(_) => return Err(Error::PermissionDenied),
            None => {
                super::native::matches_plain_shape(&flow.definition)?;
            }
        }
    }
    if super::family_setup::loop_shape(&flow.definition)
        || flow
            .definition
            .integration_worker
            .as_ref()
            .is_some_and(|worker| worker.is_family_mode())
    {
        if matches!(observation, Observation::PlainCleanup) {
            #[cfg(target_os = "linux")]
            if flow
                .definition
                .integration_worker
                .as_ref()
                .is_some_and(|worker| {
                    worker.mode == crate::code::integration_worker::LINUX_FAMILY_MODE
                })
            {
                // A selector is not evidence: require the complete immutable
                // admission-only record and unchanged projection below. This
                // acknowledges resource history only, never business output.
                let marker = store::find_event(
                    &store.connection,
                    &format!("{}:unadmitted-family:1", flow.id),
                )?;
                if marker.is_some() {
                    if super::marked_owner::unreleased(store.database_path(), operation)?
                        || super::cleanup::unconfirmed_code(store.database_path(), operation)?
                    {
                        return Ok(None);
                    }
                    let history =
                        super::family_unadmitted_history::at_d(&store.connection, &flow.id)?;
                    let detached = store::find_event(
                        &store.connection,
                        &format!("{}:controller-closed:1", flow.id),
                    )?
                    .ok_or(Error::Corrupt)?;
                    if history.cutoff() != detached.seq {
                        return Err(Error::Corrupt);
                    }
                    return Ok(Some(snapshot));
                }
            }
            return Err(Error::PermissionDenied);
        }
        return completed_family(store, snapshot, operation, history.epoch);
    }
    let bundle = Bundle::read(&store.connection, &view.workflow, &view.revision)?;
    if bundle.profile != "interactive_v1"
        || bundle.workspace != flow.workspace
        || crate::event::canonical_encode(&bundle.definition)?
            != crate::event::canonical_encode(&flow.definition)?
        || super::guard::version(&store.connection)? != 2
        || !store.descendant_flows(&flow.id)?.is_empty()
    {
        return Err(Error::PermissionDenied);
    }
    super::native::matches_plain_shape(&flow.definition)?;
    crate::agent_process::plain_bindings::validate_scope(&flow.definition, &flow.workspace)?;
    let obligations: bool = sql(store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1) OR EXISTS(SELECT 1 FROM secret_pins WHERE flow_instance_id=?1)",
            [&flow.id], |row| row.get(0)))?;
    if obligations && flow.definition.integration_worker.is_none() {
        return Err(Error::PermissionDenied);
    }
    let closed = store::find_event(
        &store.connection,
        &format!("{}:controller-closed:{}", flow.id, history.epoch),
    )?
    .ok_or(Error::Corrupt)?;
    if closed.kind != "IntegrationDriverDetached"
        || closed.node_instance_id.is_some()
        || closed.payload["operation_id"].as_str() != Some(operation)
        || closed.payload["controller_epoch"].as_u64() != Some(history.epoch)
    {
        return Err(Error::Corrupt);
    }
    if flow.definition.integration_worker.is_some()
        && !mixed_code_complete(store, &flow, operation, closed.seq)?
    {
        return Ok(None);
    }
    // controller_history checks the historical session against the current
    // projection. A newly authenticated observer may use another session.
    let projected_session: String = sql(store.connection.query_row(
        "SELECT session_id FROM integration_controllers WHERE operation_id=?1",
        [operation],
        |row| row.get(0),
    ))?;
    if projected_session != history.session {
        return Err(Error::Corrupt);
    }
    let expected_protocol = if cfg!(target_os = "linux") {
        let descriptor = flow
            .definition
            .plain_agent_custody
            .as_ref()
            .ok_or(Error::Corrupt)?;
        if descriptor.nodes.values().any(|binding| {
            binding.executor != crate::agent_process::plain_model::Executor::LinuxCgroup
        }) {
            return Err(Error::PermissionDenied);
        }
        plain_protocol::LINUX_PROTOCOL
    } else {
        plain_protocol::WINDOWS_PROTOCOL
    };
    let launches = store.agent_launches(&flow.id)?;
    for launch in &launches {
        let purpose = launch.purpose.as_ref().ok_or(Error::Corrupt)?;
        let node = store.node(&launch.birth_node_id)?;
        if purpose.operation_id != operation
            || purpose.root_flow_id != flow.id
            || purpose.birth_flow_id != flow.id
            || purpose.physical_node_id != node.id
            || node.flow_instance_id != flow.id
            || launch.birth_attempt != purpose.attempt
            || purpose.attempt > node.attempt
            || purpose.controller_epoch > history.epoch
        {
            return Err(Error::Corrupt);
        }
        let request = super::plain_history::request(&store.connection, purpose, &launch.nonce)?;
        if request.request_hash != launch.request_hash
            || request.protocol != expected_protocol
            || launch.revoked
        {
            return Err(Error::Corrupt);
        }
        if !launch.closed {
            return Ok(None);
        }
        // A failed pre-Ready launch can legitimately close. Its typed Close
        // event/journal, not a fabricated Ready, authenticates retirement.
        if let Some(ready) = &launch.ready {
            let ready = ready.plain()?;
            if ready.protocol != expected_protocol
                || ready.nonce != launch.nonce
                || ready.purpose != *purpose
            {
                return Err(Error::Corrupt);
            }
        }
        let event = store::find_event(
            &store.connection,
            &format!("agent:{}:AgentLaunchClosed", launch.nonce),
        )?
        .ok_or(Error::Corrupt)?;
        if event.kind != "AgentLaunchClosed"
            || event.seq >= closed.seq
            || event.flow_instance_id != flow.id
            || event.node_instance_id.as_deref() != Some(node.id.as_str())
        {
            return Err(Error::Corrupt);
        }
    }
    // Recovery validates real node transitions and frozen admission; journal
    // replay covers every Started record. Under Starting-before-spawn, an
    // Agent never dispatched (skipped/cancelled/prelaunch failed) has no
    // native responsibility. Never accept an unexplained successful Agent.
    for node in store.nodes(&flow.id)? {
        if flow.definition.definition.nodes.iter().any(|definition|
                matches!(definition, crate::definition::Node::Agent(agent) if agent.id == node.node_id))
                && !launches.iter().any(|launch| launch.birth_node_id == node.id)
                && !matches!(node.status, NodeStatus::Skipped | NodeStatus::Cancelled | NodeStatus::Failed | NodeStatus::Pending)
            { return Err(Error::Corrupt); }
    }
    if view.status == FlowStatus::Succeeded && snapshot.output.is_none() {
        return Err(Error::Corrupt);
    }
    Ok(Some(snapshot))
}

/// Pure family observation. It cannot configure a host or resume an obligation.
#[cfg(any(windows, target_os = "linux"))]
fn completed_family(
    store: &crate::store::Store,
    snapshot: super::facade::OperationSnapshot,
    operation: &str,
    epoch: u64,
) -> Result<Option<super::facade::OperationSnapshot>> {
    use crate::{
        definition::Node,
        state::NodeStatus,
        store::{self, sql},
    };
    let root = &snapshot.operation.flow_id;
    let linux = store
        .flow(root)?
        .definition
        .integration_worker
        .as_ref()
        .is_some_and(|worker| worker.mode == crate::code::integration_worker::LINUX_FAMILY_MODE);
    let plain_protocol = if linux {
        crate::agent_process::plain_protocol::LINUX_PROTOCOL
    } else {
        crate::agent_process::plain_protocol::WINDOWS_PROTOCOL
    };
    let secret_protocol = if linux {
        crate::agent_process::LINUX_PROTOCOL
    } else {
        crate::agent_process::PROTOCOL
    };
    let root_flow = store.flow(root)?;
    let loop_mode = super::family_setup::loop_shape(&root_flow.definition);
    let ids = if loop_mode {
        super::loop_snapshot::validate(store, root)?
    } else {
        super::family_snapshot::validate(store, root)?
    };
    if super::cleanup::unconfirmed_code(store.database_path(), operation)? {
        return Ok(None);
    }
    let closed = store::find_event(
        &store.connection,
        &format!("{root}:controller-closed:{epoch}"),
    )?
    .ok_or(Error::Corrupt)?;
    if closed.kind != "IntegrationDriverDetached"
        || closed.node_instance_id.is_some()
        || closed.payload["operation_id"].as_str() != Some(operation)
        || closed.payload["controller_epoch"].as_u64() != Some(epoch)
    {
        return Err(Error::Corrupt);
    }
    for id in &ids {
        let flow = store.flow(id)?;
        let active_pins: bool = sql(store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM secret_pins WHERE flow_instance_id=?1 AND released=0)",
            [id],
            |row| row.get(0),
        ))?;
        if active_pins {
            return Ok(None);
        }
        if id == root && !loop_mode && !mixed_code_complete(store, &flow, operation, closed.seq)? {
            return Ok(None);
        }
        if id != root || loop_mode {
            let code_rows: bool = sql(store.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1)",
                [id], |row| row.get(0),
            ))?;
            if code_rows
                || store
                    .events(Some(id))?
                    .iter()
                    .any(|event| event.kind.starts_with("Code"))
            {
                return Err(Error::Corrupt);
            }
        }
        let launches = store.agent_launches(id)?;
        for launch in &launches {
            let node = store.node(&launch.birth_node_id)?;
            let agent = flow
                .definition
                .definition
                .nodes
                .iter()
                .find_map(|spec| match spec {
                    Node::Agent(agent) if agent.id == node.node_id => Some(agent),
                    _ => None,
                })
                .ok_or(Error::Corrupt)?;
            if node.flow_instance_id != *id
                || launch.birth_attempt == 0
                || launch.birth_attempt > node.attempt
                || agent.fan_out.is_some()
            {
                return Err(Error::Corrupt);
            }
            if !launch.closed {
                return Ok(None);
            }
            if agent.secrets.is_empty() {
                let purpose = launch.purpose.as_ref().ok_or(Error::Corrupt)?;
                purpose.validate()?;
                if purpose.operation_id != operation
                    || purpose.root_flow_id != *root
                    || purpose.birth_flow_id != *id
                    || purpose.physical_node_id != node.id
                    || purpose.controller_epoch > epoch
                    || purpose.attempt != launch.birth_attempt
                    || launch.revoked
                {
                    return Err(Error::Corrupt);
                }
                let request =
                    super::plain_history::request(&store.connection, purpose, &launch.nonce)?;
                if request.request_hash != launch.request_hash || request.protocol != plain_protocol
                {
                    return Err(Error::Corrupt);
                }
                if let Some(ready) = &launch.ready {
                    let ready = ready.plain()?;
                    if ready.purpose != *purpose || ready.nonce != launch.nonce {
                        return Err(Error::Corrupt);
                    }
                }
            } else {
                if launch.purpose.is_some() || id != root {
                    return Err(Error::Corrupt);
                }
                if let Some(ready) = &launch.ready {
                    let ready = ready.legacy()?;
                    if ready.nonce != launch.nonce || ready.protocol != secret_protocol {
                        return Err(Error::Corrupt);
                    }
                }
            }
            let retired = store::find_event(
                &store.connection,
                &format!("agent:{}:AgentLaunchClosed", launch.nonce),
            )?
            .ok_or(Error::Corrupt)?;
            if retired.kind != "AgentLaunchClosed"
                || retired.seq >= closed.seq
                || retired.flow_instance_id != *id
                || retired.node_instance_id.as_deref() != Some(node.id.as_str())
            {
                return Err(Error::Corrupt);
            }
        }
        for node in store.nodes(id)? {
            let covered = if loop_mode {
                loop_native_coverage(store, &flow, &node, &launches)?
            } else {
                launches
                    .iter()
                    .any(|launch| launch.birth_node_id == node.id)
            };
            if flow.definition.definition.nodes.iter().any(|spec|
                matches!(spec, Node::Agent(agent) if agent.id == node.node_id && agent.fan_out.is_none()))
                && !covered
                && !matches!(node.status, NodeStatus::Skipped | NodeStatus::Cancelled | NodeStatus::Failed | NodeStatus::Pending)
            {
                return Err(Error::Corrupt);
            }
        }
    }
    if snapshot.operation.status == crate::state::FlowStatus::Succeeded && snapshot.output.is_none()
    {
        return Err(Error::Corrupt);
    }
    Ok(Some(snapshot))
}

/// Authenticate an existing role-transfer prefix, never create a new origin or
/// interpret transfer metadata as dispatch authority. Both roles use the same
/// existing private role-owner history, nonce and frozen fingerprint checks.
#[cfg(any(windows, target_os = "linux"))]
fn loop_native_coverage(
    store: &crate::store::Store,
    flow: &crate::store::FlowInstance,
    node: &crate::store::NodeInstance,
    launches: &[crate::agent_process::journal::LaunchRecord],
) -> Result<bool> {
    let events = store.events(Some(&flow.id))?;
    for launch in launches {
        let ready = events.iter().rev().find(|event| {
            event.kind == "SessionReady"
                && event.node_instance_id.as_deref() == Some(node.id.as_str())
                && event
                    .event_id
                    .starts_with(&format!("{}:{}:SessionReady:", node.id, node.attempt))
                && event.payload["agent_launch_nonce"].as_str() == Some(launch.nonce.as_str())
        });
        let Some(ready) = ready else {
            continue;
        };
        if launch.birth_node_id == node.id && launch.birth_attempt == node.attempt {
            return Ok(true);
        }
        let born = store.node(&launch.birth_node_id)?;
        if crate::loop_region::native_role_link(
            &store.connection,
            &events,
            crate::loop_region::NativeRoleBinding {
                born: &born,
                birth_attempt: launch.birth_attempt,
                current: node,
                attempt: node.attempt,
                nonce: &launch.nonce,
            },
            ready.seq,
        )
        .is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Pure mixed ledger check. No worker open, settlement, retry or cleanup grant.
#[cfg(any(windows, target_os = "linux"))]
fn mixed_code_complete(
    store: &crate::store::Store,
    flow: &crate::store::FlowInstance,
    operation: &str,
    cutoff: i64,
) -> Result<bool> {
    use crate::{definition::Node, state::NodeStatus, store::sql};
    if super::cleanup::unconfirmed_code(store.database_path(), operation)? {
        return Ok(false);
    }
    let mode = flow
        .definition
        .integration_worker
        .as_ref()
        .map(|worker| worker.mode.as_str());
    let family = matches!(
        mode,
        Some(
            crate::code::integration_worker::FAMILY_MODE
                | crate::code::integration_worker::LINUX_FAMILY_MODE
        )
    );
    let pins: bool = sql(store.connection.query_row(
        if family {
            "SELECT EXISTS(SELECT 1 FROM secret_pins WHERE flow_instance_id=?1 AND released=0)"
        } else {
            "SELECT EXISTS(SELECT 1 FROM secret_pins WHERE flow_instance_id=?1)"
        },
        [&flow.id],
        |r| r.get(0),
    ))?;
    if pins {
        return Err(Error::PermissionDenied);
    }
    let logical = flow
        .definition
        .definition
        .nodes
        .iter()
        .find_map(|n| match n {
            Node::Code(c) => Some(c),
            _ => None,
        })
        .ok_or(Error::Corrupt)?;
    let nodes = store.nodes(&flow.id)?;
    let Some(code) = nodes.iter().find(|n| n.node_id == logical.id) else {
        // Nodes are materialized on dispatch. A legal marked branch may finish
        // before Code; absence is not settlement of any executed work.
        if !matches!(
            mode,
            Some(
                crate::code::integration_worker::MODE
                    | crate::code::integration_worker::FAMILY_MODE
                    | crate::code::integration_worker::LINUX_FAMILY_MODE
            )
        ) || !flow.status.terminal()
        {
            return Err(Error::Corrupt);
        }
        let events = store.events(Some(&flow.id))?;
        if events.iter().any(|event| {
            event.kind.starts_with("Code")
                || (event.kind.starts_with("AgentLaunch") && event.seq >= cutoff)
        }) {
            return Err(Error::Corrupt);
        }
        // Journal replay also requires the physical Code ledger set to equal
        // the empty event-derived set; an absent node never hides a ledger.
        crate::code::journal::verify(store, &flow.id, &events)?;
        return crate::code::journal::cleanup_complete(&events, cutoff - 1);
    };
    let mut q = sql(store.connection.prepare("SELECT c.node_instance_id,c.attempt,c.last_event_seq FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1"))?;
    let rows = sql(q.query_map([&flow.id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, i64>(2)?,
        ))
    }))?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(|_| Error::Corrupt)?;
    if rows.iter().any(|(id, attempt, seq)| {
        id != &code.id || *attempt == 0 || *attempt > code.attempt || *seq >= cutoff
    }) {
        return Err(Error::Corrupt);
    }
    if rows.is_empty()
        && !matches!(
            code.status,
            NodeStatus::Skipped | NodeStatus::Cancelled | NodeStatus::Failed | NodeStatus::Pending
        )
    {
        return Err(Error::Corrupt);
    }
    let events = store.events(Some(&flow.id))?;
    for event in &events {
        if event.kind.starts_with("AgentLaunch") && event.seq >= cutoff {
            return Err(Error::Corrupt);
        }
        if event.kind.starts_with("Code")
            && (event.seq >= cutoff || event.node_instance_id.as_deref() != Some(code.id.as_str()))
        {
            return Err(Error::Corrupt);
        }
    }
    crate::code::journal::verify(store, &flow.id, &events)?;
    Ok(crate::code::journal::settled_receipt(store, &code.id)?
        && crate::code::journal::cleanup_complete(&events, cutoff - 1)?)
}
