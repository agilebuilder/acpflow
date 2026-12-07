//! Purpose-specific session links. Historical validation never uses live rights.
use super::*;
use crate::store::sql;

pub(super) fn record_link(
    connection: &Connection,
    node: &store::NodeInstance,
    attempt: u32,
    record: &LaunchRecord,
    transferred: bool,
) -> Result<()> {
    let purpose = record.purpose.as_ref().ok_or(Error::Corrupt)?;
    // A later checkpoint must validate the complete typed role-transfer chain;
    // equal Runtime/role strings or a boolean transfer do not authorize reuse.
    if transferred
        || !record.authorized
        || record.closed
        || record.revoked
        || record.birth_node_id != node.id
        || record.birth_attempt != attempt
        || purpose.physical_node_id != node.id
        || purpose.attempt != attempt
        || purpose.birth_flow_id != node.flow_instance_id
        || !requires_plain_session_link(connection, node)?
    {
        return Err(Error::Corrupt);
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
