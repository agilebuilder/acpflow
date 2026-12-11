//! Pure family data validation, never execution or cleanup authority.
use super::facade::Bundle;
use crate::{
    Error, Result,
    code::integration_worker::{FAMILY_MODE, IntegrationWorker},
    definition::{LoadedDefinition, Node},
    event,
    store::{Store, sql},
};

pub(super) fn validate(store: &Store, root: &str) -> Result<Vec<String>> {
    store.consistent_read(|store| validate_in_snapshot(store, root))
}

fn validate_in_snapshot(store: &Store, root: &str) -> Result<Vec<String>> {
    if super::guard::version(&store.connection)? != 2 {
        return Err(Error::PermissionDenied);
    }
    store.verify_chain()?;
    crate::agent_process::journal::verify_events(&store.connection, &store.events(None)?)?;
    super::admission::verify(&store.connection)?;
    let (workflow, revision): (String, String) = sql(store.connection.query_row(
        "SELECT workflow_id,revision FROM integration_operations WHERE flow_id=?1",
        [root],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ))?;
    let bundle = Bundle::read(&store.connection, &workflow, &revision)?;
    if bundle.profile != "interactive_v1" {
        return Err(Error::PermissionDenied);
    }
    let parent = store.flow(root)?;
    if !parent
        .definition
        .integration_worker
        .as_ref()
        .is_some_and(|worker| worker.mode == FAMILY_MODE)
        || parent.workspace != bundle.workspace
        || parent.definition.agent_executor.as_deref() != Some(crate::agent_process::PROTOCOL)
    {
        return Err(Error::PermissionDenied);
    }
    IntegrationWorker::validate_frozen(&parent.definition)?;
    crate::agent_process::plain_bindings::validate_scope(&parent.definition, &parent.workspace)?;
    crate::recovery::validate_snapshot(store, &parent)?;
    let original = LoadedDefinition::from_frozen_audit(parent.definition.clone())?;
    let collector = original
        .definition
        .nodes
        .iter()
        .find_map(|node| match node {
            Node::Agent(agent) if agent.fan_out.is_some() => Some(agent),
            _ => None,
        })
        .ok_or(Error::Corrupt)?;
    let ids = super::cleanup::family(&store.connection, root)?;
    for id in ids.iter().filter(|id| id.as_str() != root) {
        let child = store.flow(id)?;
        let parent_node = store.fan_out_parent(id)?.ok_or(Error::Corrupt)?;
        let owner = store.node(&parent_node)?;
        if owner.flow_instance_id != root
            || owner.node_id != collector.id
            || owner.region_id.is_some()
        {
            return Err(Error::PermissionDenied);
        }
        let authenticated_root: Option<String> = sql(store.connection.query_row(
            &format!("SELECT {}", super::guard2::root("?1")),
            [id],
            |row| row.get(0),
        ))?;
        if authenticated_root.as_deref() != Some(root) {
            return Err(Error::PermissionDenied);
        }
        let (attempt, index): (i64, i64) = sql(store.connection.query_row(
            "SELECT parent_attempt,item_index FROM fan_out_children WHERE parent_node_id=?1 AND child_flow_id=?2",
            rusqlite::params![parent_node, id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ))?;
        let index = usize::try_from(index).map_err(|_| Error::Corrupt)?;
        let mut birth = owner.clone();
        birth.attempt = u32::try_from(attempt).map_err(|_| Error::Corrupt)?;
        if birth.attempt == 0 || crate::fan_out::child_id(&birth, index) != *id {
            return Err(Error::Corrupt);
        }
        let batch = crate::fan_out::FrozenBatch::read(&birth)?;
        let limit = collector.fan_out.as_ref().ok_or(Error::Corrupt)?.max_items;
        if batch.invalid || batch.items.len() > limit || index >= batch.items.len() {
            return Err(Error::Corrupt);
        }
        let (derived, expected) = crate::fan_out::expected_child(&parent, &original, collector)?;
        let prompt = batch.prompts.get(index).ok_or(Error::Corrupt)?;
        let expected_input = serde_json::json!({"prompt": prompt, "context": parent.input});
        if event::canonical_encode(&expected)? != event::canonical_encode(&child.definition)?
            || child.def_version != derived.def_version
            || child.input != expected_input
            || child.workspace != parent.workspace
        {
            return Err(Error::Corrupt);
        }
        crate::recovery::validate_snapshot(store, &child)?;
    }
    Ok(ids)
}
