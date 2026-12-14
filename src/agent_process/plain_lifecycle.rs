//! Purpose-separated typed ownership/retirement facts, never send authority.
use super::*;
use crate::{
    agent_process::plain_custody::{PlainAccepted, PlainCleanupReceipt},
    integration::guard::Authority,
};
use std::sync::{Arc, atomic::Ordering};

#[cfg(all(test, windows))]
std::thread_local! {
    static LOSE_CLOSE_OBSERVATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(all(test, windows))]
pub(crate) fn lose_plain_close_observation() {
    LOSE_CLOSE_OBSERVATION.with(|flag| flag.set(true));
}

pub(crate) enum PlainFact<'a> {
    Own(&'a PlainAccepted),
    Close(&'a PlainCleanupReceipt),
}
impl PlainFact<'_> {
    pub(crate) fn binding(&self) -> Result<&super::super::plain_protocol::PlainOriginBinding> {
        match self {
            Self::Own(proof) => Ok(&proof.ready().purpose),
            Self::Close(proof) => proof.origin().purpose.as_ref().ok_or(Error::Corrupt),
        }
    }
    pub(crate) fn event(&self, connection: &Connection, flow: &str) -> Result<(bool, NewEvent)> {
        match self {
            Self::Own(proof) => {
                let ready = proof.ready();
                ready.validate()?;
                let history = replay(connection, flow)?;
                let record = history.records.get(&ready.nonce).ok_or(Error::Transition)?;
                validate_plain_ready(record, ready)?;
                let (pid, birth) = proof.controller();
                if pid != record.origin.parent_pid
                    || birth != record.origin.parent_creation
                    || record.closed
                    || record.revoked
                {
                    return Err(Error::Corrupt);
                }
                let previous = record
                    .ready
                    .as_ref()
                    .map(super::super::plain_protocol::StoredReady::plain)
                    .transpose()?;
                if previous.is_some_and(|old| old != ready) {
                    return Err(Error::Conflict);
                }
                // Already-owned custody remains recordable during retirement
                // after authorization. Never manufacture a first Own afterward.
                if record.authorized && previous.is_none() {
                    return Err(Error::Corrupt);
                }
                Ok((
                    previous.is_some(),
                    Change::Own {
                        nonce: ready.nonce.clone(),
                        ready: Box::new(super::super::plain_protocol::StoredReady::Plain(
                            Box::new(ready.clone()),
                        )),
                    }
                    .new_event(flow, &record.birth_node_id)?,
                ))
            }
            Self::Close(proof) => {
                let history = replay(connection, flow)?;
                let record = history
                    .records
                    .get(&proof.origin().nonce)
                    .ok_or(Error::Transition)?;
                let ready = record
                    .ready
                    .as_ref()
                    .map(super::super::plain_protocol::StoredReady::plain)
                    .transpose()?;
                if record.origin() != proof.origin()
                    || ready != proof.ready()
                    || record.purpose.is_none()
                    || record.origin.macos.is_some()
                {
                    return Err(Error::Corrupt);
                }
                let hash = ready
                    .map(super::super::plain_protocol::PlainReady::close_hash)
                    .transpose()?;
                Ok((
                    record.closed,
                    Change::Close {
                        nonce: record.nonce.clone(),
                        ready_hash: hash,
                        callbacks: proof.callbacks().into(),
                    }
                    .new_event(flow, &record.birth_node_id)?,
                ))
            }
        }
    }
}
impl Store {
    pub(crate) fn own_plain_launch(
        &mut self,
        authority: &Arc<Authority>,
        flow: &str,
        proof: &PlainAccepted,
    ) -> Result<()> {
        let _gate = authority.callback_gate.lock().map_err(|_| Error::Storage)?;
        let fact = PlainFact::Own(proof);
        let binding = fact.binding()?;
        if binding.operation_id != authority.operation
            || binding.root_flow_id != authority.flow
            || binding.controller_epoch != authority.epoch
        {
            return Err(Error::PermissionDenied);
        }
        if !authority.live.load(Ordering::Acquire) {
            return crate::integration::cleanup::plain_fact(self, authority, flow, &fact);
        }
        if !self
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, authority))
        {
            return Err(Error::PermissionDenied);
        }
        let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation
            .as_ref()
            .is_some_and(|lock| lock.proves(self.database_path(), &authority.operation))
        {
            return Err(Error::PermissionDenied);
        }
        self.apply_events(
            |tx| {
                let (old, event) = fact.event(tx, flow)?;
                Ok(if old { vec![] } else { vec![event] })
            },
            None,
            |_, _| Ok(false),
        )?;
        Ok(())
    }
    pub(crate) fn close_plain_launch(
        &mut self,
        authority: &Arc<Authority>,
        flow: &str,
        proof: &PlainCleanupReceipt,
    ) -> Result<()> {
        let _gate = authority.callback_gate.lock().map_err(|_| Error::Storage)?;
        let fact = PlainFact::Close(proof);
        let binding = fact.binding()?;
        if binding.operation_id != authority.operation
            || binding.root_flow_id != authority.flow
            || binding.controller_epoch != authority.epoch
            || binding.birth_flow_id != flow
        {
            return Err(Error::PermissionDenied);
        }
        if !authority.live.load(Ordering::Acquire) {
            return crate::integration::cleanup::plain_fact(self, authority, flow, &fact);
        }
        if !self
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, authority))
        {
            return Err(Error::PermissionDenied);
        }
        let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation
            .as_ref()
            .is_some_and(|lock| lock.proves(self.database_path(), &authority.operation))
        {
            return Err(Error::PermissionDenied);
        }
        let result = self.apply_events(
            |tx| {
                // Retiring an ended birth does not require its node to remain
                // Running. Current operation permissions still guard this write.
                crate::integration::guard::check(tx, flow)?;
                let (old, event) = fact.event(tx, flow)?;
                if old {
                    let actual = store::find_event(tx, &event.event_id)?.ok_or(Error::Corrupt)?;
                    if !actual.same_content(&event) {
                        return Err(Error::Corrupt);
                    }
                    return Ok(vec![]);
                }
                Ok(vec![event])
            },
            None,
            |_, _| Ok(false),
        )?;
        #[cfg(all(test, windows))]
        if result.inserted && LOSE_CLOSE_OBSERVATION.with(|flag| flag.replace(false)) {
            return Err(Error::Storage);
        }
        #[cfg(not(all(test, windows)))]
        let _ = result;
        Ok(())
    }
}
