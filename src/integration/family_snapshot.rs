//! Pure family data validation, never execution or cleanup authority.
use super::facade::Bundle;
use crate::{
    Error, Result,
    code::integration_worker::{FAMILY_MODE, IntegrationWorker, LINUX_FAMILY_MODE},
    definition::{LoadedDefinition, Node},
    event,
    store::{Store, get_flow, get_node, sql},
};
use rusqlite::Connection;

/// Immutable derivation data, never an execution, callback or cleanup grant.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Member {
    pub root: String,
    pub flow: String,
    pub collector: String,
    pub parent_attempt: u32,
    pub index: usize,
}

/// Data-only verification deliberately does not replay private questions. Their
/// authentication uses this derivation and must not recursively authenticate
/// its own records through full recovery validation.
pub(crate) fn member(db: &Connection, root: &str, id: &str) -> Result<Member> {
    if id == root || super::guard::version(db)? != 2 {
        return Err(Error::PermissionDenied);
    }
    let authenticated_root: Option<String> = sql(db.query_row(
        &format!("SELECT {}", super::guard2::root("?1")),
        [id],
        |row| row.get(0),
    ))?;
    if authenticated_root.as_deref() != Some(root) {
        return Err(Error::PermissionDenied);
    }
    let parent = get_flow(db, root)?;
    let worker = parent
        .definition
        .integration_worker
        .as_ref()
        .ok_or(Error::PermissionDenied)?;
    let protocol = match worker.mode.as_str() {
        FAMILY_MODE => crate::agent_process::PROTOCOL,
        LINUX_FAMILY_MODE => crate::agent_process::LINUX_PROTOCOL,
        _ => return Err(Error::PermissionDenied),
    };
    if parent.definition.agent_executor.as_deref() != Some(protocol) {
        return Err(Error::PermissionDenied);
    }
    IntegrationWorker::validate_frozen(&parent.definition)?;
    crate::agent_process::plain_bindings::validate_scope(&parent.definition, &parent.workspace)?;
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
    let (parent_node, attempt, index): (String, i64, i64) = sql(db.query_row(
        "SELECT parent_node_id,parent_attempt,item_index FROM fan_out_children WHERE child_flow_id=?1",
        [id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ))?;
    let mut birth = get_node(db, &parent_node)?;
    if birth.flow_instance_id != root || birth.node_id != collector.id || birth.region_id.is_some()
    {
        return Err(Error::PermissionDenied);
    }
    birth.attempt = u32::try_from(attempt).map_err(|_| Error::Corrupt)?;
    let index = usize::try_from(index).map_err(|_| Error::Corrupt)?;
    if birth.attempt == 0 || crate::fan_out::child_id(&birth, index) != id {
        return Err(Error::Corrupt);
    }
    let batch = crate::fan_out::FrozenBatch::read(&birth)?;
    let limit = collector.fan_out.as_ref().ok_or(Error::Corrupt)?.max_items;
    if batch.invalid || batch.items.len() > limit || index >= batch.items.len() {
        return Err(Error::Corrupt);
    }
    let (derived, expected) = crate::fan_out::expected_child(&parent, &original, collector)?;
    let child = get_flow(db, id)?;
    let prompt = batch.prompts.get(index).ok_or(Error::Corrupt)?;
    let expected_input = serde_json::json!({"prompt":prompt,"context":parent.input});
    if event::canonical_encode(&expected)? != event::canonical_encode(&child.definition)?
        || child.def_version != derived.def_version
        || child.input != expected_input
        || child.workspace != parent.workspace
    {
        return Err(Error::Corrupt);
    }
    Ok(Member {
        root: root.into(),
        flow: id.into(),
        collector: parent_node,
        parent_attempt: birth.attempt,
        index,
    })
}

/// Locate only the positive family child's catalog. Root and legacy contexts
/// keep their original lookup and this result cannot authorize a write.
pub(super) fn catalog_root(db: &Connection, flow: &str) -> Result<Option<String>> {
    if super::guard::version(db)? != 2 {
        return Ok(None);
    }
    let root: Option<String> = sql(db.query_row(
        &format!("SELECT {}", super::guard2::root("?1")),
        [flow],
        |row| row.get(0),
    ))?;
    let Some(root) = root.filter(|root| root != flow) else {
        return Ok(None);
    };
    if !get_flow(db, &root)?
        .definition
        .integration_worker
        .as_ref()
        .is_some_and(|worker| worker.mode == FAMILY_MODE)
    {
        return Ok(None);
    }
    member(db, &root, flow)?;
    Ok(Some(root))
}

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
    let protocol = match parent
        .definition
        .integration_worker
        .as_ref()
        .map(|worker| worker.mode.as_str())
    {
        Some(FAMILY_MODE) => crate::agent_process::PROTOCOL,
        Some(LINUX_FAMILY_MODE) => crate::agent_process::LINUX_PROTOCOL,
        _ => return Err(Error::PermissionDenied),
    };
    if parent.workspace != bundle.workspace
        || parent.definition.agent_executor.as_deref() != Some(protocol)
    {
        return Err(Error::PermissionDenied);
    }
    IntegrationWorker::validate_frozen(&parent.definition)?;
    crate::agent_process::plain_bindings::validate_scope(&parent.definition, &parent.workspace)?;
    crate::recovery::validate_snapshot(store, &parent)?;
    let ids = super::cleanup::family(&store.connection, root)?;
    for id in ids.iter().filter(|id| id.as_str() != root) {
        member(&store.connection, root, id)?;
        crate::recovery::validate_snapshot(store, &store.flow(id)?)?;
    }
    Ok(ids)
}
