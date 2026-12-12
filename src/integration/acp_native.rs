//! Per-operation ACP publication policy on every entry. No cleanup authority.
use super::{
    conversation::Conversation,
    facade::{Caller, Integration},
};
use crate::{Error, Result, store::Store};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn read<T>(
    api: &Integration,
    caller: &Caller,
    operations: &[String],
    context: Option<&Conversation>,
    read: impl FnOnce(&BTreeSet<String>) -> Result<T>,
) -> Result<T> {
    read_policy(api, caller, operations, context, false, read)
}
#[cfg(target_os = "linux")]
pub(super) fn read_linux_plain<T>(
    api: &Integration,
    caller: &Caller,
    operations: &[String],
    context: Option<&Conversation>,
    read: impl FnOnce(&BTreeSet<String>) -> Result<T>,
) -> Result<T> {
    read_policy(api, caller, operations, context, true, read)
}
fn read_policy<T>(
    api: &Integration,
    caller: &Caller,
    operations: &[String],
    context: Option<&Conversation>,
    _linux: bool,
    read: impl FnOnce(&BTreeSet<String>) -> Result<T>,
) -> Result<T> {
    let ids: BTreeSet<_> = operations.iter().cloned().collect();
    // Native execution configuration is not a read permission. Authenticate
    // and classify the actual frozen operations on every carrier entry.
    let mut marked = BTreeSet::new();
    for id in &ids {
        api.inspect(caller, id)?;
        if super::mcp_observation::marked(api, caller, id)? {
            marked.insert(id.clone());
        }
    }
    #[cfg(not(windows))]
    if !marked.is_empty() && !(_linux && cfg!(target_os = "linux")) {
        return Err(Error::PermissionDenied);
    }
    let mut locks = BTreeMap::new();
    for id in &marked {
        #[cfg(any(windows, target_os = "linux"))]
        if super::marked_owner::unreleased(api.store.database_path(), id)? {
            continue;
        }
        match Store::maintenance_lock(api.store.database_path(), id) {
            Ok(lock) => {
                locks.insert(id.clone(), lock);
            }
            Err(Error::Busy) => {}
            Err(cause) => return Err(cause),
        }
    }
    // All exclusions precede the fresh transaction. Revalidate membership and
    // type there; metadata can only restrict publication, never confer cleanup.
    api.store.consistent_read(|store| {
        if let Some(context) = context {
            let current: BTreeSet<_> = api
                .conversation_operations(caller, context)?
                .into_iter()
                .map(|operation| operation.operation_id)
                .collect();
            if current != ids {
                return Err(Error::Busy);
            }
        }
        let mut visible = BTreeSet::new();
        for id in &ids {
            let view = api.inspect(caller, id)?;
            if store
                .flow(&view.flow_id)?
                .definition
                .plain_agent_custody
                .is_none()
            {
                // Preserve ordinary unmarked legacy business-read semantics.
                // This set is publication policy, never a native release token.
                visible.insert(id.clone());
                continue;
            }
            #[cfg(not(windows))]
            {
                if !_linux {
                    return Err(Error::PermissionDenied);
                }
                #[cfg(target_os = "linux")]
                {
                    let flow = store.flow(&view.flow_id)?;
                    if flow.definition.integration_worker.is_some() {
                        return Err(Error::PermissionDenied);
                    }
                    super::native::matches_plain_shape(&flow.definition)?;
                }
            }
            #[cfg(any(windows, target_os = "linux"))]
            if locks.contains_key(id)
                && !super::marked_owner::unreleased(api.store.database_path(), id)?
                && super::mcp_observation::completed_in_snapshot(api, caller, id, store)?.is_some()
            {
                visible.insert(id.clone());
            }
        }
        read(&visible)
    })
}

/// Authoritative terminal source, not a status/receipt invented by the carrier.
pub(super) fn barrier(api: &Integration, caller: &Caller, operation: &str) -> Result<Option<i64>> {
    use crate::state::FlowStatus;
    let view = api.inspect(caller, operation)?;
    if !view.status.terminal() {
        return Ok(None);
    }
    let sealed: Option<String> = {
        use rusqlite::OptionalExtension;
        crate::store::sql(
            api.store
                .connection
                .query_row(
                    "SELECT event_id FROM flow_results WHERE flow_instance_id=?1",
                    [&view.flow_id],
                    |row| row.get(0),
                )
                .optional(),
        )?
    };
    let events = api.store.events(Some(&view.flow_id))?;
    let candidates: Vec<_> = events
        .iter()
        .filter(|event| match view.status {
            FlowStatus::Succeeded => {
                event.kind == "FlowOutputsEvaluated"
                    && sealed.as_deref() == Some(event.event_id.as_str())
            }
            FlowStatus::Failed => matches!(event.kind.as_str(), "FlowFailed" | "FlowOutputFailed"),
            FlowStatus::Cancelled => event.kind == "CancelRequested",
            _ => false,
        })
        .collect();
    if candidates.len() != 1 {
        return Err(Error::Corrupt);
    }
    Ok(Some(candidates[0].seq))
}
