use super::{
    client,
    session::{EventSink, Session},
};
use crate::{
    Error, Result,
    definition::{Permission, Runtime},
};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
use tokio::sync::Mutex;

struct Entry {
    session: Arc<Session>,
    fingerprint: String,
}
struct Inner {
    entries: Mutex<BTreeMap<(String, String), Entry>>,
    capacity: usize,
    slots: Arc<tokio::sync::Semaphore>,
}
#[derive(Clone)]
pub struct Pool {
    inner: Arc<Inner>,
}
impl Default for Pool {
    fn default() -> Self {
        Self::new(16)
    }
}
impl Pool {
    pub fn new(capacity: usize) -> Self {
        let inner = Arc::new(Inner {
            entries: Mutex::new(BTreeMap::new()),
            capacity,
            slots: Arc::new(tokio::sync::Semaphore::new(capacity)),
        });
        let weak = Arc::downgrade(&inner);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                reap(&inner, false).await;
            }
        });
        Self { inner }
    }
    pub async fn get_or_spawn(
        &self,
        key: (&str, &str),
        runtime: &Runtime,
        workspace: &Path,
        deny: &[String],
        permission: &Permission,
        sink: EventSink,
    ) -> Result<Arc<Session>> {
        reap(&self.inner, false).await;
        let fingerprint = crate::event::encode(&(runtime, workspace, deny, permission))?;
        let key = (key.0.to_string(), key.1.to_string());
        let mut entries = self.inner.entries.lock().await;
        if let Some(entry) = entries.get(&key) {
            if entry.fingerprint != fingerprint {
                return Err(Error::Conflict);
            }
            if entry.session.healthy() {
                return Ok(entry.session.clone());
            }
            if let Some(old) = entries.remove(&key) {
                old.session.close().await;
            }
        }
        if entries.len() >= self.inner.capacity {
            let idle = entries.iter().find_map(|(k, e)| {
                if Arc::strong_count(&e.session) == 1 || e.session.claim_suspended_eviction() {
                    Some(k.clone())
                } else {
                    None
                }
            });
            if let Some(key) = idle {
                if let Some(old) = entries.remove(&key) {
                    old.session.close().await;
                }
            } else {
                return Err(Error::Busy);
            }
        }
        if self.inner.capacity == 0 {
            return Err(Error::Busy);
        }
        let slot = self
            .inner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        let session = Arc::new(
            client::spawn(
                runtime,
                workspace,
                deny,
                permission,
                sink,
                self.inner.slots.clone(),
            )
            .await?,
        );
        drop(slot);
        entries.insert(
            key,
            Entry {
                session: session.clone(),
                fingerprint,
            },
        );
        Ok(session)
    }
    /// Remove one execution's connection and wait for its OS child to be reaped.
    pub(crate) async fn close_key(&self, key: (&str, &str)) {
        let mut entries = self.inner.entries.lock().await;
        if let Some(entry) = entries.remove(&(key.0.to_owned(), key.1.to_owned())) {
            entry.session.close().await;
        }
    }
    pub async fn reap_idle(&self) {
        reap(&self.inner, false).await;
    }
    pub async fn pids(&self) -> Vec<u32> {
        self.inner
            .entries
            .lock()
            .await
            .values()
            .map(|e| e.session.pid())
            .collect()
    }
    pub async fn shutdown(&self) {
        reap(&self.inner, true).await;
    }
}
async fn reap(inner: &Inner, all: bool) {
    let mut entries = inner.entries.lock().await;
    let keys: Vec<_> = entries
        .iter()
        .filter(|(_, e)| {
            all || (!e.session.healthy())
                || (e.session.idle_expired()
                    && (Arc::strong_count(&e.session) == 1 || e.session.claim_suspended_eviction()))
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in keys {
        if let Some(entry) = entries.remove(&key) {
            entry.session.close().await;
        }
    }
}
