//! Read exclusions for the private Windows ACP projection. No cleanup authority.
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
    let ids: BTreeSet<_> = operations.iter().cloned().collect();
    // Authenticate all members before disclosing retained custody or locks.
    for id in &ids {
        api.inspect(caller, id)?;
    }
    let mut locks = BTreeMap::new();
    for id in &ids {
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
    // No prior read transaction encloses lock acquisition. All closures below
    // see one fresh Store snapshot while every acquired exclusion stays alive.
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
        let mut released = BTreeSet::new();
        for id in &ids {
            // Reauthenticate even members whose original exclusion was busy.
            api.inspect(caller, id)?;
            if locks.contains_key(id)
                && !super::marked_owner::unreleased(api.store.database_path(), id)?
                && super::mcp_observation::completed_in_snapshot(api, caller, id, store)?.is_some()
            {
                released.insert(id.clone());
            }
        }
        read(&released)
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
