//! Purpose-separated fresh authorization and final known-commit send barrier.
use super::*;
use crate::{
    agent_process::plain_custody::{PlainAccepted, PlainLaunchPermit, PlainSendingCommitted},
    integration::{facade::Caller, guard::Authority},
};
use std::sync::{Arc, atomic::Ordering};

#[cfg(all(test, windows))]
std::thread_local! {
    static LOSE_AUTHORIZE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LOSE_SENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(all(test, windows))]
pub(crate) fn lose_plain_authorize_observation() {
    LOSE_AUTHORIZE.with(|flag| flag.set(true));
}
#[cfg(all(test, windows))]
pub(crate) fn lose_plain_sending_observation() {
    LOSE_SENDING.with(|flag| flag.set(true));
}

fn context(
    store: &Store,
    authority: &Arc<Authority>,
    caller: &Caller,
    accepted: &PlainAccepted,
) -> Result<()> {
    let purpose = &accepted.ready().purpose;
    if !authority.live.load(Ordering::Acquire)
        || authority.installation != caller.installation
        || authority.principal != caller.principal
        || authority.session != caller.session
        || authority.operation != purpose.operation_id
        || authority.flow != purpose.root_flow_id
        || authority.epoch != purpose.controller_epoch
        || !store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, authority))
    {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}
fn exact(
    connection: &Connection,
    accepted: &PlainAccepted,
    hash: &str,
) -> Result<(Replay, LaunchRecord)> {
    let ready = accepted.ready();
    let purpose = &ready.purpose;
    let request = crate::integration::plain_history::request(connection, purpose, &ready.nonce)?;
    let history = replay(connection, &purpose.birth_flow_id)?;
    let record = history
        .records
        .get(&ready.nonce)
        .ok_or(Error::Transition)?
        .clone();
    validate_plain_origin(&record.origin, &request)?;
    validate_plain_ready(&record, ready)?;
    let (pid, birth) = accepted.controller();
    if record.ready.as_ref().ok_or(Error::Transition)?.plain()? != ready
        || record.request_hash != hash
        || request.request_hash != hash
        || record.origin.parent_pid != pid
        || record.origin.parent_creation != birth
    {
        return Err(Error::Conflict);
    }
    Ok((history, record))
}
impl Store {
    pub(crate) fn authorize_plain_launch(
        &mut self,
        authority: &Arc<Authority>,
        caller: &Caller,
        accepted: Arc<PlainAccepted>,
        hash: &str,
        check_scope: impl FnOnce() -> Result<()>,
    ) -> Result<Option<PlainLaunchPermit>> {
        let _gate = authority.callback_gate.lock().map_err(|_| Error::Storage)?;
        let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation
            .as_ref()
            .is_some_and(|lock| lock.proves(self.database_path(), &authority.operation))
        {
            return Err(Error::PermissionDenied);
        }
        context(self, authority, caller, &accepted)?;
        let ready = accepted.ready();
        let result = self.apply_events(
            |tx| {
                crate::integration::guard::check(tx, &ready.purpose.birth_flow_id)?;
                crate::integration::plain_history::current(tx, caller, &ready.purpose)?;
                let (history, record) = exact(tx, &accepted, hash)?;
                if record.authorized || record.revoked || record.closed {
                    return Ok(vec![]);
                }
                if !history.eligible(&record.birth_node_id, record.birth_attempt) {
                    return Err(Error::Transition);
                }
                check_scope()?;
                Ok(vec![
                    Change::Authorize {
                        nonce: record.nonce,
                    }
                    .new_event(&ready.purpose.birth_flow_id, &record.birth_node_id)?,
                ])
            },
            None,
            |_, _| Ok(false),
        )?;
        #[cfg(all(test, windows))]
        if result.inserted && LOSE_AUTHORIZE.with(|flag| flag.replace(false)) {
            return Err(Error::Storage);
        }
        Ok(result.inserted.then(|| PlainLaunchPermit {
            accepted,
            request_hash: hash.into(),
        }))
    }

    pub(crate) fn with_plain_send_authority(
        &self,
        authority: &Arc<Authority>,
        caller: &Caller,
        permit: &PlainLaunchPermit,
        mark: impl FnOnce() -> Result<()>,
    ) -> Result<PlainSendingCommitted> {
        if !self.connection.is_autocommit() {
            return Err(Error::Transition);
        }
        let _gate = authority.callback_gate.lock().map_err(|_| Error::Storage)?;
        let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation
            .as_ref()
            .is_some_and(|lock| lock.proves(self.database_path(), &authority.operation))
        {
            return Err(Error::PermissionDenied);
        }
        context(self, authority, caller, &permit.accepted)?;
        let tx = store::sql(rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        ))?;
        let ready = permit.accepted.ready();
        crate::integration::guard::check(&tx, &ready.purpose.birth_flow_id)?;
        crate::integration::plain_history::current(&tx, caller, &ready.purpose)?;
        let (history, record) = exact(&tx, &permit.accepted, &permit.request_hash)?;
        if !record.authorized
            || record.revoked
            || record.closed
            || !history.eligible(&record.birth_node_id, record.birth_attempt)
        {
            return Err(Error::AgentCancelled);
        }
        // Memory-only, short Scope mark. No frame I/O while this tx is open.
        mark()?;
        store::sql(tx.commit())?;
        #[cfg(all(test, windows))]
        if LOSE_SENDING.with(|flag| flag.replace(false)) {
            return Err(Error::Storage);
        }
        Ok(PlainSendingCommitted {
            accepted: permit.accepted.clone(),
            request_hash: permit.request_hash.clone(),
        })
    }
}
