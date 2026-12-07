//! Purpose-specific session links. Historical validation never uses live rights.
use super::*;
use crate::store::sql;

pub(super) fn record_link(
    connection: &Connection,
    node: &store::NodeInstance,
    attempt: u32,
    record: &LaunchRecord,
    transferred: bool,
    events: &[crate::event::Event],
    through: i64,
) -> Result<()> {
    let purpose = record.purpose.as_ref().ok_or(Error::Corrupt)?;
    if !record.authorized
        || ((record.closed || record.revoked) && !transferred)
        || purpose.physical_node_id != record.birth_node_id
        || purpose.attempt != record.birth_attempt
        || purpose.birth_flow_id != node.flow_instance_id
        || !requires_plain_session_link(connection, node)?
    {
        return Err(Error::Corrupt);
    }
    if record.birth_node_id == node.id {
        if record.birth_attempt != attempt || transferred {
            return Err(Error::Corrupt);
        }
    } else {
        let born = store::get_node(connection, &record.birth_node_id)?;
        let link: crate::loop_region::NativeRoleLink = crate::loop_region::native_role_link(
            connection,
            events,
            crate::loop_region::NativeRoleBinding {
                born: &born,
                birth_attempt: record.birth_attempt,
                current: node,
                attempt,
                nonce: &record.nonce,
            },
            through,
        )?;
        if !link.matches(
            &node.flow_instance_id,
            (&record.birth_node_id, record.birth_attempt),
            (&node.id, attempt),
            &record.nonce,
        ) {
            return Err(Error::Corrupt);
        }
    }
    let request = crate::integration::plain_history::request(connection, purpose, &record.nonce)?;
    validate_plain_origin(&record.origin, &request)?;
    let ready = record.ready.as_ref().ok_or(Error::Corrupt)?.plain()?;
    validate_plain_ready(record, ready)?;
    if record.request_hash != request.request_hash {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// Additional write-time checks only. Replay uses the event-prefix record above,
/// never today's permission/controller state or the final node status.
pub(super) fn current(
    connection: &Connection,
    node: &store::NodeInstance,
    record: &LaunchRecord,
) -> Result<()> {
    let purpose = record.purpose.as_ref().ok_or(Error::Corrupt)?;
    crate::integration::guard::check(connection, &node.flow_instance_id)?;
    let (epoch, phase): (i64, String) = sql(connection.query_row(
        "SELECT epoch,phase FROM integration_controllers WHERE operation_id=?1",
        [&purpose.operation_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ))?;
    let flow = store::get_flow(connection, &node.flow_instance_id)?;
    if u64::try_from(epoch).ok() != Some(purpose.controller_epoch)
        || phase != "active"
        || flow.status != FlowStatus::Running
        || node.status != NodeStatus::Running
        || !flow.current_node_ids.contains(&node.id)
    {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}
