//! Exact loop data validation; no host, execution or cleanup capability.
use crate::{
    Error, Result,
    definition::{FrozenDefinition, Node, Permission},
    state::{FlowStatus, NodeStatus},
    store::Store,
};
use std::path::Path;

#[cfg(windows)]
pub(crate) fn recognizes(frozen: &FrozenDefinition) -> bool {
    shape(frozen).is_ok()
}

pub(crate) fn shape(frozen: &FrozenDefinition) -> Result<()> {
    let region = frozen
        .definition
        .loop_region
        .as_ref()
        .ok_or(Error::PermissionDenied)?;
    let descriptor = frozen
        .plain_agent_custody
        .as_ref()
        .ok_or(Error::PermissionDenied)?;
    if frozen.integration_worker.is_some()
        || frozen.code_executor.is_some()
        || frozen.agent_executor.as_deref() != Some(crate::agent_process::PROTOCOL)
        || descriptor.nodes.len() != 1
    {
        return Err(Error::PermissionDenied);
    }
    crate::loop_region::validate(&frozen.definition)?;
    let mut plain = 0;
    let mut secret = 0;
    for node in &frozen.definition.nodes {
        match node {
            Node::Agent(agent) => {
                if !region.contains(&agent.id)
                    || agent.fan_out.is_some()
                    || matches!(agent.permission, Permission::AutoApprove)
                {
                    return Err(Error::PermissionDenied);
                }
                if agent.secrets.is_empty() {
                    if !descriptor.nodes.contains_key(&agent.id) {
                        return Err(Error::PermissionDenied);
                    }
                    plain += 1;
                } else {
                    if descriptor.nodes.contains_key(&agent.id) {
                        return Err(Error::PermissionDenied);
                    }
                    secret += 1;
                }
            }
            Node::Code(_) => return Err(Error::PermissionDenied),
            Node::Gate(_) | Node::Approval(_) => {}
        }
    }
    if plain != 1
        || secret != 1
        || descriptor.deployments.values().any(|deployment| {
            !matches!(
                deployment,
                crate::agent_process::plain_model::Deployment::WindowsJob { .. }
            )
        })
    {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}

pub(crate) fn questions(
    frozen: &FrozenDefinition,
    policy: Option<&serde_json::Value>,
) -> Result<()> {
    shape(frozen)?;
    if let Some(policy) = policy {
        let plain = frozen
            .plain_agent_custody
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        if policy
            .get("nodes")
            .and_then(serde_json::Value::as_object)
            .ok_or(Error::Corrupt)?
            .keys()
            .any(|id| !plain.nodes.contains_key(id))
        {
            return Err(Error::PermissionDenied);
        }
    }
    Ok(())
}

pub(crate) fn validate(store: &Store, root: &str) -> Result<Vec<String>> {
    store.consistent_read(|store| {
        if super::guard::version(&store.connection)? != 2
            || !store.descendant_flows(root)?.is_empty()
        {
            return Err(Error::PermissionDenied);
        }
        store.verify_chain()?;
        super::admission::verify(&store.connection)?;
        crate::agent_process::journal::verify_events(&store.connection, &store.events(None)?)?;
        let flow = store.flow(root)?;
        shape(&flow.definition)?;
        let (workflow, revision): (String, String) =
            crate::store::sql(store.connection.query_row(
                "SELECT workflow_id,revision FROM integration_operations WHERE flow_id=?1",
                [root],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ))?;
        let bundle = super::facade::Bundle::read(&store.connection, &workflow, &revision)?;
        questions(&bundle.definition, bundle.questions.as_ref())?;
        let mut expected = bundle.definition.clone();
        expected.secret_bindings = flow.definition.secret_bindings.clone();
        if bundle.profile != "interactive_v1"
            || bundle.workspace != flow.workspace
            || crate::event::canonical_encode(&expected)?
                != crate::event::canonical_encode(&flow.definition)?
        {
            return Err(Error::PermissionDenied);
        }
        crate::agent_process::plain_bindings::validate_scope(&flow.definition, &flow.workspace)?;
        crate::recovery::validate_snapshot(store, &flow)?;
        Ok(vec![root.into()])
    })
}

pub(crate) fn occurrence(
    store: &Store,
    root: &str,
    supplied: &crate::store::NodeInstance,
    agent: &crate::definition::AgentNode,
    workspace: &Path,
) -> Result<()> {
    store.consistent_read(|store| {
        validate(store, root)?;
        let flow = store.flow(root)?;
        let actual = store.node(&supplied.id)?;
        let region = flow
            .definition
            .definition
            .loop_region
            .as_ref()
            .ok_or(Error::Corrupt)?;
        let iteration = actual.iteration.ok_or(Error::PermissionDenied)?;
        let physical = crate::loop_region::physical(&region.id, iteration, &actual.node_id);
        let declared = flow
            .definition
            .definition
            .nodes
            .iter()
            .find_map(|node| match node {
                Node::Agent(agent) if agent.id == actual.node_id => Some(agent),
                _ => None,
            })
            .ok_or(Error::PermissionDenied)?;
        if flow.status != FlowStatus::Running
            || flow.current_node_ids != [actual.id.clone()]
            || actual.flow_instance_id != root
            || supplied.flow_instance_id != root
            || iteration == 0
            || iteration > region.max_iterations
            || actual.region_id.as_deref() != Some(region.id.as_str())
            || !region.contains(&actual.node_id)
            || actual.id != crate::store::node_instance_id(root, &physical)
            || crate::loop_region::occurrence(&physical)?
                != Some((region.id.clone(), iteration, actual.node_id.clone()))
            || actual.node_id != supplied.node_id
            || actual.region_id != supplied.region_id
            || actual.iteration != supplied.iteration
            || actual.attempt != supplied.attempt
            || actual.status != NodeStatus::Running
            || supplied.status != NodeStatus::Running
            || actual.started_at.is_none()
            || actual.started_at != supplied.started_at
            || actual.input_snapshot != supplied.input_snapshot
            || workspace != flow.workspace
            || crate::event::canonical_encode(declared)? != crate::event::canonical_encode(agent)?
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    })
}
