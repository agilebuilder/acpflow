//! A connection lifetime fence. Closing the gate precedes waiting for every
//! already-entered callback, including spawned permission-host work, to finish.
use super::EventSink;
use crate::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock},
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct State {
    closed: bool,
    active: usize,
}
pub(crate) struct Scope {
    state: Mutex<State>,
    changed: watch::Sender<usize>,
    nonce: String,
    origin: Mutex<Option<Arc<crate::agent_process::LaunchOrigin>>>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    accepted: Mutex<Option<Arc<crate::agent_process::Accepted>>>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    retirement: tokio::sync::Mutex<()>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    native_retained: Mutex<Vec<super::native_retained::Retained>>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    native_owner: Mutex<Option<Arc<crate::integration::guard::Authority>>>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    native_inflight: std::sync::atomic::AtomicUsize,
    cancel: Option<CancellationToken>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    runtime_stop: Mutex<Option<CancellationToken>>,
}
pub(crate) struct Lease(Arc<Scope>);
pub(crate) struct Drained {
    origin: Option<Arc<crate::agent_process::LaunchOrigin>>,
    kind: &'static str,
}
impl Drained {
    pub(crate) fn origin(&self) -> Result<&crate::agent_process::LaunchOrigin> {
        self.origin.as_deref().ok_or(Error::Transition)
    }
    pub(crate) fn kind(&self) -> &'static str {
        self.kind
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn plain_parent_exited(
        record: &crate::agent_process::journal::LaunchRecord,
    ) -> Result<Self> {
        Ok(Self {
            origin: Some(crate::agent_process::plain_custody::dead_plain_callback_origin(record)?),
            kind: "parent_exited",
        })
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn parent_exited(
        record: &crate::agent_process::journal::LaunchRecord,
    ) -> Result<Self> {
        Ok(Self {
            origin: Some(crate::agent_process::dead_callback_origin(record)?),
            kind: "parent_exited",
        })
    }
}
impl Scope {
    #[cfg(not(target_os = "macos"))]
    pub(crate) fn new(nonce: String) -> Result<Arc<Self>> {
        Self::create(nonce, None)
    }
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn new_mac(nonce: String, cancel: CancellationToken) -> Result<Arc<Self>> {
        Self::create(nonce, Some(cancel))
    }
    fn create(nonce: String, cancel: Option<CancellationToken>) -> Result<Arc<Self>> {
        let (changed, _) = watch::channel(0);
        let scope = Arc::new(Self {
            state: Mutex::default(),
            changed,
            nonce: nonce.clone(),
            origin: Mutex::new(None),
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            accepted: Mutex::new(None),
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            retirement: tokio::sync::Mutex::new(()),
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            native_retained: Mutex::new(Vec::new()),
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            native_owner: Mutex::new(None),
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            native_inflight: std::sync::atomic::AtomicUsize::new(0),
            cancel,
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            runtime_stop: Mutex::new(None),
        });
        let mut registry = registry().lock().map_err(|_| Error::Storage)?;
        if registry.contains_key(&nonce) {
            return Err(Error::Conflict);
        }
        registry.insert(nonce, scope.clone());
        Ok(scope)
    }
    pub(crate) fn discard_unbound(&self) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Storage)?;
        if state.active == 0 && self.origin.lock().map_err(|_| Error::Storage)?.is_none() {
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            if self.native_busy()
                || !self
                    .native_retained
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .is_empty()
            {
                return Err(Error::Busy);
            }
            if let Some(cancel) = &self.cancel {
                cancel.cancel();
            }
            state.closed = true;
            registry()
                .lock()
                .map_err(|_| Error::Storage)?
                .remove(&self.nonce);
        }
        Ok(())
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn registered(nonce: &str) -> Result<Option<Arc<Self>>> {
        Ok(registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .get(nonce)
            .cloned())
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn accepted(&self) -> Result<Option<Arc<crate::agent_process::Accepted>>> {
        Ok(self.accepted.lock().map_err(|_| Error::Storage)?.clone())
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) async fn retire(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.retirement.lock().await
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn bind_native_owner(
        &self,
        authority: Arc<crate::integration::guard::Authority>,
    ) -> Result<()> {
        let mut owner = self.native_owner.lock().map_err(|_| Error::Storage)?;
        if owner
            .as_ref()
            .is_some_and(|old| !Arc::ptr_eq(old, &authority))
        {
            return Err(Error::Conflict);
        }
        *owner = Some(authority);
        Ok(())
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn native_enter(&self) {
        self.native_inflight
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn native_leave(&self) {
        self.native_inflight
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn native_busy(&self) -> bool {
        self.native_inflight
            .load(std::sync::atomic::Ordering::Acquire)
            != 0
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn park_native(&self, entry: super::native_retained::Retained) {
        // Recover only to preserve custody. Poison never authorizes cleanup.
        self.native_retained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(entry);
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn take_native(&self) -> Result<Vec<super::native_retained::Retained>> {
        Ok(std::mem::take(
            &mut *self.native_retained.lock().map_err(|_| Error::Storage)?,
        ))
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn receive_native_control(&self) -> Result<crate::agent_process::Control> {
        self.while_open(|| {
            let mut entries = self.native_retained.lock().map_err(|_| Error::Storage)?;
            let index = entries
                .iter()
                .position(super::native_retained::Retained::produced_control)
                .ok_or(Error::Transition)?;
            entries.remove(index).into_control()
        })
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn receive_native_credential(
        &self,
    ) -> Result<crate::agent_process::credential::Guard> {
        self.while_open(|| {
            let mut entries = self.native_retained.lock().map_err(|_| Error::Storage)?;
            let index = entries
                .iter()
                .position(super::native_retained::Retained::produced_credential)
                .ok_or(Error::Transition)?;
            entries.remove(index).into_credential()
        })
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn retained_scopes(
        authority: &Arc<crate::integration::guard::Authority>,
    ) -> Result<Vec<Arc<Self>>> {
        let scopes = registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut found = Vec::new();
        for scope in scopes {
            if scope
                .native_owner
                .lock()
                .map_err(|_| Error::Storage)?
                .as_ref()
                .is_some_and(|owner| Arc::ptr_eq(owner, authority))
            {
                found.push(scope);
            }
        }
        Ok(found)
    }
    pub(crate) fn unregister(&self) -> Result<()> {
        self.unregister_inner(0)
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn unregister_custody(&self) -> Result<()> {
        self.unregister_inner(1)
    }
    fn unregister_inner(&self, _owned_custody: usize) -> Result<()> {
        let state = self.state.lock().map_err(|_| Error::Storage)?;
        if !state.closed || state.active != 0 {
            return Err(Error::Transition);
        }
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if self
            .native_inflight
            .load(std::sync::atomic::Ordering::Acquire)
            > _owned_custody
        {
            return Err(Error::Busy);
        }
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if !self
            .native_retained
            .lock()
            .map_err(|_| Error::Storage)?
            .is_empty()
        {
            return Err(Error::Busy);
        }
        registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .remove(&self.nonce);
        Ok(())
    }
    pub(crate) fn bind(&self, origin: Arc<crate::agent_process::LaunchOrigin>) -> Result<()> {
        if origin.nonce() != self.nonce {
            return Err(Error::Corrupt);
        }
        let state = self.state.lock().map_err(|_| Error::Storage)?;
        if state.closed
            || self
                .cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(Error::AgentCancelled);
        }
        let mut bound = self.origin.lock().map_err(|_| Error::Storage)?;
        if bound.is_some() {
            return Err(Error::Transition);
        }
        *bound = Some(origin);
        Ok(())
    }
    pub(crate) fn enter(self: &Arc<Self>) -> Result<Lease> {
        let mut state = self.state.lock().map_err(|_| Error::Storage)?;
        if state.closed
            || self
                .cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(Error::AgentCancelled);
        }
        state.active = state.active.checked_add(1).ok_or(Error::Storage)?;
        self.changed.send_replace(state.active);
        Ok(Lease(self.clone()))
    }
    pub(crate) fn sink(self: &Arc<Self>, sink: EventSink) -> EventSink {
        let scope = self.clone();
        Arc::new(move |kind, payload| {
            let _lease = scope.enter()?;
            sink(kind, payload)
        })
    }
    /// No new callback can enter after this operation begins. A timeout by the
    /// caller is an unconfirmed cleanup; it must never release a database pin.
    pub(crate) fn seal(&self) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Storage)?;
        if let Some(cancel) = &self.cancel {
            cancel.cancel();
        }
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if let Some(stop) = self
            .runtime_stop
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
        {
            stop.cancel();
        }
        state.closed = true;
        self.changed.send_replace(state.active);
        Ok(())
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn bind_runtime_stop(&self, stop: CancellationToken) -> Result<()> {
        let state = self.state.lock().map_err(|_| Error::Storage)?;
        let mut slot = self.runtime_stop.lock().map_err(|_| Error::Storage)?;
        if state.closed {
            stop.cancel();
            return Err(Error::AgentCancelled);
        }
        if slot.is_some() {
            return Err(Error::Conflict);
        }
        *slot = Some(stop);
        Ok(())
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn write_fence(
        &self,
        path: &std::path::Path,
    ) -> Result<Option<crate::integration::guard::WriteFence>> {
        Ok(self
            .native_owner
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .map(|authority| crate::integration::guard::WriteFence {
                authority: authority.clone(),
                path: path.to_owned(),
            }))
    }
    pub(crate) async fn drain(&self) -> Result<Drained> {
        let mut receiver = self.changed.subscribe();
        self.seal()?;
        loop {
            if *receiver.borrow_and_update() == 0 {
                return Ok(Drained {
                    origin: self.origin.lock().map_err(|_| Error::Storage)?.clone(),
                    kind: "scope",
                });
            }
            receiver.changed().await.map_err(|_| Error::Storage)?;
        }
    }
    /// Invoked only while holding the send gate and the final Store transaction.
    /// No IO/await occurs while the state lock serializes seal with markSending.
    #[cfg(any(
        target_os = "macos",
        test,
        all(any(windows, target_os = "linux"), feature = "integration")
    ))]
    pub(crate) fn while_open<T>(&self, mark: impl FnOnce() -> Result<T>) -> Result<T> {
        let state = self.state.lock().map_err(|_| Error::Storage)?;
        if state.closed
            || self
                .cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(Error::AgentCancelled);
        }
        mark()
    }
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn bound_origin(&self) -> Result<Arc<crate::agent_process::LaunchOrigin>> {
        self.while_open(|| {
            self.origin
                .lock()
                .map_err(|_| Error::Storage)?
                .clone()
                .ok_or(Error::Transition)
        })
    }
}
fn registry() -> &'static Mutex<BTreeMap<String, Arc<Scope>>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<String, Arc<Scope>>>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}
impl Drop for Lease {
    fn drop(&mut self) {
        // A poisoned scope never becomes a successful drain: the last published
        // count remains nonzero, and subsequent drain() rejects the poisoned lock.
        if let Ok(mut state) = self.0.state.lock() {
            state.active -= 1;
            self.0.changed.send_replace(state.active);
        }
    }
}
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
impl Lease {
    pub(crate) fn retain_accepted(
        &self,
        accepted: crate::agent_process::Accepted,
    ) -> Result<Arc<crate::agent_process::Accepted>> {
        if accepted.ready().nonce != self.0.nonce {
            return Err(Error::Corrupt);
        }
        let mut slot = self.0.accepted.lock().map_err(|_| Error::Storage)?;
        if slot.is_some() {
            return Err(Error::Conflict);
        }
        let accepted = Arc::new(accepted);
        *slot = Some(accepted.clone());
        Ok(accepted)
    }
}
#[cfg(target_os = "macos")]
impl Lease {
    pub(crate) fn scope(&self) -> Arc<Scope> {
        self.0.clone()
    }
    pub(crate) fn bound_origin(&self) -> Result<Arc<crate::agent_process::LaunchOrigin>> {
        self.0.bound_origin()
    }
    pub(crate) fn seal(&self) -> Result<()> {
        self.0.seal()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn sealed_gate_waits_for_existing_work_and_rejects_late_writes() {
        let scope = Scope::new("00000000-0000-4000-8000-000000000001".into()).unwrap();
        let lease = scope.enter().unwrap();
        let waiting = scope.clone();
        let mut drain = tokio::spawn(async move { waiting.drain().await });
        // The state transition itself is the oracle, never elapsed sleep time.
        while !scope.state.lock().unwrap().closed {
            tokio::task::yield_now().await;
        }
        assert!(matches!(scope.enter(), Err(Error::AgentCancelled)));
        assert!(!drain.is_finished());
        drop(lease);
        (&mut drain).await.unwrap().unwrap();
        let sink = scope.sink(Arc::new(|_, _| panic!("sealed sink was called")));
        assert!(matches!(
            sink("late", serde_json::json!({})),
            Err(Error::AgentCancelled)
        ));
    }
}
