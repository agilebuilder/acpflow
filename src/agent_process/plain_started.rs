//! Plain pre-spawn write barrier. Kept under journal so no untyped API can
//! manufacture a Started receipt from an arbitrary serialized launch record.
use super::*;
use crate::agent_process::plain_custody::{PlainPrepared, PlainStartedCommitted};
use std::sync::atomic::Ordering;

#[cfg(test)]
std::thread_local! {
    static LOSE_COMMIT_OBSERVATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Deterministic test injection: the real commit completes, but the caller
/// receives no success observation or receipt. Never compiled in production.
#[cfg(test)]
pub(crate) fn lose_next_commit_observation() {
    LOSE_COMMIT_OBSERVATION.with(|flag| flag.set(true));
}

impl Store {
    pub(crate) fn start_plain_prepared(
        &mut self,
        caller: &crate::integration::facade::Caller,
        prepared: &mut PlainPrepared,
    ) -> Result<Option<PlainStartedCommitted>> {
        let database = dunce::canonicalize(self.database_path()).map_err(|_| Error::Storage)?;
        if database != prepared.database {
            return Err(Error::PermissionDenied);
        }
        let authority = self
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::PermissionDenied)?;
        let _gate = authority.callback_gate.lock().map_err(|_| Error::Storage)?;
        let purpose = &prepared.request.origin;
        if !authority.live.load(Ordering::Acquire)
            || authority.installation != caller.installation
            || authority.principal != caller.principal
            || authority.session != caller.session
            || authority.operation != purpose.operation_id
            || authority.flow != purpose.root_flow_id
            || authority.epoch != purpose.controller_epoch
            || !authority
                .lock
                .lock()
                .map_err(|_| Error::Storage)?
                .as_ref()
                .is_some_and(|lock| lock.proves(self.database_path(), &purpose.operation_id))
        {
            return Err(Error::PermissionDenied);
        }
        // Once any write is attempted, an uncertain COMMIT is never converted
        // into a fresh receipt by a subsequent read or duplicate call.
        let prior_attempt = prepared.attempted;
        prepared.attempted = true;
        let result = self.apply_events(
            |tx| {
                crate::integration::plain_history::current(tx, caller, purpose)?;
                let request = crate::integration::plain_history::request(
                    tx,
                    purpose,
                    &prepared.request.nonce,
                )?;
                prepared.request.validate()?;
                if request.request_hash != prepared.request.request_hash
                    || prepared.origin.0.purpose.as_ref() != Some(purpose)
                {
                    return Err(Error::Conflict);
                }
                validate_plain_origin(&prepared.origin.0, &request)?;
                let history = replay(tx, &purpose.birth_flow_id)?;
                if history.records.contains_key(&request.nonce) {
                    return Err(Error::Conflict);
                }
                if prior_attempt {
                    return Err(Error::Transition);
                }
                if !history.eligible(&purpose.physical_node_id, purpose.attempt)
                    || history
                        .records
                        .values()
                        .any(|old| old.birth_node_id == purpose.physical_node_id && !old.closed)
                {
                    return Err(Error::Transition);
                }
                let record = LaunchRecord {
                    nonce: request.nonce,
                    birth_node_id: purpose.physical_node_id.clone(),
                    birth_attempt: purpose.attempt,
                    request_hash: request.request_hash,
                    origin: prepared.origin.0.clone(),
                    ready: None,
                    authorized: false,
                    revoked: false,
                    closed: false,
                    purpose: Some(purpose.clone()),
                };
                Ok(vec![
                    Change::Start {
                        record: Box::new(record),
                    }
                    .new_event(&purpose.birth_flow_id, &purpose.physical_node_id)?,
                ])
            },
            None,
            |_, _| Ok(false),
        )?;
        #[cfg(test)]
        if result.inserted && LOSE_COMMIT_OBSERVATION.with(|flag| flag.replace(false)) {
            return Err(Error::Storage);
        }
        Ok(result.inserted.then(|| PlainStartedCommitted {
            _owner: prepared.token.clone(),
            nonce: prepared.request.nonce.clone(),
            request_hash: prepared.request.request_hash.clone(),
        }))
    }
}
