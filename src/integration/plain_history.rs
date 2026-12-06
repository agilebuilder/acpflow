//! Historical plain birth binding. Never consult live caller rights or recurse
//! through journal replay: retiring a revoked owner must still read its history.
use crate::{
    Error, Result,
    agent_process::{plain_bindings, plain_model, plain_protocol},
    definition::Node,
    store::{self, sql},
};
use rusqlite::Connection;

pub(crate) fn request(
    connection: &Connection,
    purpose: &plain_protocol::PlainOriginBinding,
    nonce: &str,
) -> Result<plain_protocol::PlainAuthorization> {
    purpose.validate()?;
    if purpose.controller_epoch != 1 || super::guard::version(connection)? != 2 {
        return Err(Error::Corrupt);
    }
    let flow = store::get_flow(connection, &purpose.birth_flow_id)?;
    let node = store::get_node(connection, &purpose.physical_node_id)?;
    if node.flow_instance_id != flow.id
        || node.id != store::node_instance_id(&flow.id, &node.event_node_key())
        || purpose.attempt > node.attempt
    {
        return Err(Error::Corrupt);
    }
    let root: Option<String> = sql(connection.query_row(
        &format!("SELECT {}", super::guard2::root("?1")),
        [&flow.id],
        |row| row.get(0),
    ))?;
    let association: (String, String) = sql(connection.query_row(
        "SELECT flow_id,session_id FROM integration_operations WHERE operation_id=?1",
        [&purpose.operation_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ))?;
    if root.as_deref() != Some(purpose.root_flow_id.as_str())
        || association.0 != purpose.root_flow_id
    {
        return Err(Error::Corrupt);
    }
    let bound = store::find_event(connection, &format!("{}:integration-bound", association.0))?
        .ok_or(Error::Corrupt)?;
    if bound.kind != "IntegrationOperationBound"
        || bound.node_instance_id.is_some()
        || bound.payload["operation_id"].as_str() != Some(purpose.operation_id.as_str())
        || bound.payload["session_id"].as_str() != Some(association.1.as_str())
    {
        return Err(Error::Corrupt);
    }
    plain_bindings::validate_scope(&flow.definition, &flow.workspace)?;
    let agent = flow
        .definition
        .definition
        .nodes
        .iter()
        .find_map(|value| match value {
            Node::Agent(agent)
                if agent.id == node.node_id
                    && agent.secrets.is_empty()
                    && agent.fan_out.is_none() =>
            {
                Some(agent)
            }
            _ => None,
        })
        .ok_or(Error::Corrupt)?;
    let frozen = flow
        .definition
        .plain_agent_custody
        .as_ref()
        .ok_or(Error::Corrupt)?;
    let descriptor = frozen.nodes.get(&agent.id).ok_or(Error::Corrupt)?.clone();
    let deployment = frozen
        .deployments
        .get(&descriptor.deployment_sha256)
        .ok_or(Error::Corrupt)?
        .clone();
    let runtime = flow
        .definition
        .runtimes
        .get(&agent.runtime)
        .ok_or(Error::Corrupt)?
        .clone();
    let snapshot: String = sql(connection.query_row(
        "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
        [&flow.id],
        |row| row.get(0),
    ))?;
    let start =
        store::find_event(connection, &format!("{}:start", flow.id))?.ok_or(Error::Corrupt)?;
    if start.kind != "Start"
        || start.node_instance_id.is_some()
        || start.payload["snapshot_hash"].as_str()
            != Some(crate::event::digest(snapshot.as_bytes()).as_str())
        || purpose.definition_hash != plain_model::definition_fingerprint(&snapshot)?
        || purpose.descriptor_hash != descriptor.fingerprint()?
    {
        return Err(Error::Corrupt);
    }
    let protocol = match descriptor.executor {
        plain_model::Executor::WindowsJob => plain_protocol::WINDOWS_PROTOCOL,
        plain_model::Executor::LinuxCgroup => plain_protocol::LINUX_PROTOCOL,
    };
    let mut request = plain_protocol::PlainAuthorization {
        v: 1,
        protocol: protocol.into(),
        nonce: nonce.into(),
        origin: purpose.clone(),
        descriptor,
        deployment,
        original_runtime: runtime.clone(),
        execution_runtime: runtime,
        execution_workspace: flow.workspace.to_str().ok_or(Error::Corrupt)?.into(),
        request_hash: String::new(),
    };
    request.request_hash = request.fingerprint()?;
    request.validate()?;
    Ok(request)
}

#[cfg(windows)]
pub(crate) fn current(
    connection: &Connection,
    caller: &super::facade::Caller,
    purpose: &plain_protocol::PlainOriginBinding,
) -> Result<()> {
    caller.check(connection, None)?;
    let view = super::facade::read_view(connection, caller, &purpose.operation_id)?;
    caller.check(connection, Some((&view.workflow, &view.revision)))?;
    let session: String = sql(connection.query_row(
        "SELECT session_id FROM integration_controllers WHERE operation_id=?1",
        [&purpose.operation_id],
        |row| row.get(0),
    ))?;
    let creation_session: String = sql(connection.query_row(
        "SELECT session_id FROM integration_operations WHERE operation_id=?1",
        [&purpose.operation_id],
        |row| row.get(0),
    ))?;
    let flow = store::get_flow(connection, &purpose.birth_flow_id)?;
    let node = store::get_node(connection, &purpose.physical_node_id)?;
    if session != caller.session
        || creation_session != caller.session
        || view.flow_id != purpose.root_flow_id
        || view.controller_epoch != purpose.controller_epoch
        || view.controller_phase != super::facade::ControllerPhase::Active
        || view.status != crate::state::FlowStatus::Running
        || flow.status != crate::state::FlowStatus::Running
        || node.status != crate::state::NodeStatus::Running
        || node.attempt != purpose.attempt
        || !flow.current_node_ids.contains(&node.id)
    {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}
