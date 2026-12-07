//! Actual retained Plain connections. Reservations survive cancellation only
//! for admission accounting; native responsibility lives in the owner registry.
use super::*;
use crate::{
    agent_process::plain_custody::PlainOwner,
    integration::facade::{Caller, Integration},
};

struct Reservation {
    inner: Arc<Inner>,
    key: (String, String),
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.inner.plain_pending.lock() {
            pending.remove(&self.key);
        }
    }
}
impl Pool {
    pub(crate) async fn get_or_spawn_plain(
        &self,
        key: (&str, &str),
        integration: &mut Integration,
        caller: &Caller,
        physical_node: &str,
        sink: EventSink,
    ) -> Result<Arc<Session>> {
        let key = (key.0.to_owned(), key.1.to_owned());
        let (reservation, old) = {
            let mut entries = self.inner.entries.lock().await;
            let mut pending = self
                .inner
                .plain_pending
                .lock()
                .map_err(|_| Error::Storage)?;
            if pending.contains(&key) {
                return Err(Error::Busy);
            }
            if let Some(entry) = entries.get(&key) {
                let context = entry
                    .session
                    .plain_custody
                    .as_ref()
                    .ok_or(Error::Conflict)?;
                if entry.fingerprint != context.fingerprint {
                    return Err(Error::Conflict);
                }
                if entry.session.healthy() {
                    context.validate_cached(integration, caller, physical_node)?;
                    return Ok(entry.session.clone());
                }
                context.validate_retirement(integration, caller, physical_node)?;
            }
            let old = entries.remove(&key);
            if self.inner.capacity == 0 || entries.len() + pending.len() >= self.inner.capacity {
                // No await and no removal occurs for a capacity refusal.
                if let Some(old) = old {
                    entries.insert(key, old);
                }
                return Err(Error::Busy);
            }
            pending.insert(key.clone());
            (
                Reservation {
                    inner: self.inner.clone(),
                    key: key.clone(),
                },
                old,
            )
        };
        if let Some(old) = old {
            old.session.close().await;
            old.session
                .plain_custody
                .as_ref()
                .ok_or(Error::Corrupt)?
                .retire(integration)
                .await?;
        }
        // A miss/reset/TTL can leave a retained obligation outside Pool. Close
        // only this exact logical role before attempting a replacement origin.
        integration.retire_plain_role(caller, physical_node).await?;
        let slot = self
            .inner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        let nonce = uuid::Uuid::new_v4().to_string();
        let operation = integration
            .store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .ok_or(Error::PermissionDenied)?
            .operation
            .clone();
        let metadata =
            integration.plain_request_metadata(caller, &operation, physical_node, &nonce)?;
        let owner = PlainOwner::prepare_for_engine(integration, caller, &metadata)?;
        let session = integration
            .connect_plain_agent(caller, owner, sink, self.inner.slots.clone())
            .await?;
        drop(slot);
        let context = session.plain_custody.as_ref().ok_or(Error::Corrupt)?;
        context.validate_cached(integration, caller, physical_node)?;
        let flow_id = Some(metadata.wire_metadata().origin.birth_flow_id.clone());
        let mut entries = self.inner.entries.lock().await;
        if entries.contains_key(&key) {
            return Err(Error::Conflict);
        }
        entries.insert(
            key,
            Entry {
                session: session.clone(),
                fingerprint: context.fingerprint.clone(),
                flow_id,
            },
        );
        drop(entries);
        drop(reservation);
        Ok(session)
    }
}
