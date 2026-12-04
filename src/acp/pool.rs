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
    flow_id: Option<String>,
}
struct Launch<'a> {
    runtime: &'a Runtime,
    workspace: &'a Path,
    deny: &'a [String],
    permission: &'a Permission,
    sink: EventSink,
    context: Option<Arc<super::injected::Context>>,
}
struct Inner {
    entries: Mutex<BTreeMap<(String, String), Entry>>,
    capacity: usize,
    slots: Arc<tokio::sync::Semaphore>,
}
#[derive(Clone)]
pub struct Pool {
    inner: Arc<Inner>,
    #[cfg(feature = "integration")]
    questions: bool,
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
        Self {
            inner,
            #[cfg(feature = "integration")]
            questions: false,
        }
    }
    #[cfg(feature = "integration")]
    pub(crate) fn with_questions(capacity: usize) -> Self {
        let mut pool = Self::new(capacity);
        pool.questions = true;
        pool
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
        self.get_or_spawn_request(
            key,
            Launch {
                runtime,
                workspace,
                deny,
                permission,
                sink,
                context: None,
            },
        )
        .await
    }
    pub(crate) async fn get_or_spawn_injected(
        &self,
        key: (&str, &str),
        context: Arc<super::injected::Context>,
        sink: EventSink,
    ) -> Result<Arc<Session>> {
        self.get_or_spawn_request(
            key,
            Launch {
                runtime: &context.runtime,
                workspace: &context.workspace,
                deny: &context.deny,
                permission: &context.permission,
                sink,
                context: Some(context.clone()),
            },
        )
        .await
    }
    async fn get_or_spawn_request(
        &self,
        key: (&str, &str),
        launch: Launch<'_>,
    ) -> Result<Arc<Session>> {
        let Launch {
            runtime,
            workspace,
            deny,
            permission,
            sink,
            context,
        } = launch;
        reap(&self.inner, false).await;
        let fingerprint = if let Some(context) = &context {
            context.fingerprint(runtime, workspace, deny, permission)?
        } else {
            crate::event::encode(&(runtime, workspace, deny, permission))?
        };
        #[cfg(feature = "integration")]
        let fingerprint = if self.questions {
            crate::event::canonical_encode(&("questions:v1", fingerprint))?
        } else {
            fingerprint
        };
        let key = (key.0.to_string(), key.1.to_string());
        let mut entries = self.inner.entries.lock().await;
        if let Some(entry) = entries.get(&key) {
            if entry.fingerprint != fingerprint {
                return Err(Error::Conflict);
            }
            if entry.session.healthy() {
                #[cfg(target_os = "macos")]
                if let Some(mac) = context.as_ref().and_then(|c| c.mac.as_ref()) {
                    let guard = entry.session.privacy.as_ref().ok_or(Error::Corrupt)?;
                    let verified = super::macos_injected::validate_cached(
                        entry
                            .session
                            .native_nonce
                            .as_deref()
                            .ok_or(Error::Corrupt)?,
                        mac,
                        guard,
                    )
                    .await;
                    if let Err(error) = verified {
                        if let Some(old) = entries.remove(&key) {
                            old.session.close().await;
                        }
                        return Err(error);
                    }
                }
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
        #[cfg(feature = "integration")]
        let question_session = if self.questions {
            Some(
                client::spawn_questions(
                    runtime,
                    workspace,
                    deny,
                    permission,
                    sink.clone(),
                    self.inner.slots.clone(),
                    context.clone(),
                )
                .await?,
            )
        } else {
            None
        };
        #[cfg(not(feature = "integration"))]
        let question_session: Option<Session> = None;
        let session = Arc::new(if let Some(session) = question_session {
            session
        } else if let Some(context) = &context {
            client::spawn_injected(context.clone(), sink, self.inner.slots.clone()).await?
        } else {
            client::spawn(
                runtime,
                workspace,
                deny,
                permission,
                sink,
                self.inner.slots.clone(),
            )
            .await?
        });
        drop(slot);
        entries.insert(
            key,
            Entry {
                session: session.clone(),
                fingerprint,
                flow_id: context.as_ref().map(|context| context.flow_id.clone()),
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
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) async fn has_native(&self, nonce: &str) -> bool {
        self.inner.entries.lock().await.values().any(|entry| {
            entry.session.native_nonce.as_deref() == Some(nonce) && entry.session.healthy()
        })
    }
    pub(crate) async fn close_flow(&self, flow: &str) {
        let mut entries = self.inner.entries.lock().await;
        let keys = entries
            .iter()
            .filter(|(_, entry)| entry.flow_id.as_deref() == Some(flow))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in keys {
            if let Some(entry) = entries.remove(&key) {
                entry.session.close().await;
            }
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
