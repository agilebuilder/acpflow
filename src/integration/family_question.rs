//! Consistent family wait data, never a controller or dispatch permission.
use crate::{
    Error, Result,
    state::{FlowStatus, NodeStatus},
    store::{get_flow, get_node, sql},
};
use rusqlite::Connection;

pub(crate) struct Wait {
    pub member: super::family_snapshot::Member,
    pub node: crate::store::NodeInstance,
    pub request: String,
    pub answered: bool,
}

/// Caller supplies a fresh consistent snapshot (or its guarded write transaction).
/// Authentication of the actual caller/owner remains with the enclosing API.
pub(crate) fn read(db: &Connection, root: &str) -> Result<Option<Wait>> {
    let flow = get_flow(db, root)?;
    if !flow
        .definition
        .integration_worker
        .as_ref()
        .is_some_and(|w| w.mode == crate::code::integration_worker::FAMILY_MODE)
    {
        return Ok(None);
    }
    if !matches!(flow.status, FlowStatus::Running | FlowStatus::WaitingHuman) {
        return Ok(None);
    }
    let Some(coordinator) = flow.current_node_ids.first() else {
        return Ok(None);
    };
    let parent = get_node(db, coordinator)?;
    if !flow.definition.definition.nodes.iter().any(|n|matches!(n,crate::definition::Node::Agent(a) if a.id==parent.node_id && a.fan_out.is_some())) { return Ok(None); }
    if flow.current_node_ids.len() != 1 || parent.status != NodeStatus::Running {
        return Err(Error::Conflict);
    }
    super::question_storage::verify(db)?;
    let rows = {
        let mut query=sql(db.prepare("SELECT q.request_id,q.node_instance_id,q.status,q.attempt,q.generation FROM integration_questions q JOIN integration_operations o ON o.operation_id=q.operation_id WHERE o.flow_id=?1 AND q.status IN ('pending','answered') ORDER BY q.requested_seq"))?;
        sql(query.query_map([root], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, u32>(3)?,
                row.get::<_, u32>(4)?,
            ))
        }))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Corrupt)?
    };
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() != 1 {
        return Err(Error::Busy);
    }
    let (request, node, status, attempt, generation) =
        rows.into_iter().next().ok_or(Error::Corrupt)?;
    let node = get_node(db, &node)?;
    let member = super::family_snapshot::member(db, root, &node.flow_instance_id)?;
    let child = get_flow(db, &node.flow_instance_id)?;
    let answered = status == "answered";
    if member.collector != parent.id
        || member.parent_attempt != parent.attempt
        || node.attempt != attempt
        || node.region_id.is_some()
        || child.current_node_ids != [node.id.clone()]
        || node.status
            != if answered {
                NodeStatus::Running
            } else {
                NodeStatus::AwaitingHuman
            }
        || child.status
            != if answered {
                FlowStatus::Running
            } else {
                FlowStatus::WaitingHuman
            }
    {
        return Err(Error::Conflict);
    }
    let slots = {
        let mut query=sql(db.prepare(&format!("SELECT s.node_instance_id,s.attempt,s.kind,s.request_id,s.generation,s.phase FROM integration_interaction_slots s JOIN node_instances n ON n.id=s.node_instance_id WHERE {}=?1",super::guard2::root("n.flow_instance_id"))))?;
        sql(query.query_map([root], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, u32>(4)?,
                row.get::<_, String>(5)?,
            ))
        }))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Corrupt)?
    };
    if slots.len() != 1
        || slots[0]
            != (
                node.id.clone(),
                attempt,
                "question".into(),
                request.clone(),
                generation,
                if answered { "answered" } else { "pending" }.into(),
            )
    {
        return Err(Error::Busy);
    }
    Ok(Some(Wait {
        member,
        node,
        request,
        answered,
    }))
}
