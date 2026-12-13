//! Private marked-Controller producer qualification, not public MCP admission.
//! The registry, not a reply waiter, retains accepted native responsibility.
use super::{
    cleanup::authorized_detach::quiescing::Progress,
    control::Control,
    facade::{Caller, Controller},
    mcp_form::Broker,
};
use crate::{Error, Result, engine::Engine, store::Store};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    future::Future,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify},
    task::JoinHandle,
};

type Key = (PathBuf, String, u64);
type Registry = BTreeMap<Key, Vec<Arc<Owner>>>;
fn registry() -> &'static Mutex<Registry> {
    static VALUE: OnceLock<Mutex<Registry>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
}

/// Read-only conservative custody check. Absence is never closure evidence.
pub(in crate::integration) fn unreleased(path: &Path, operation: &str) -> Result<bool> {
    let all = registry().lock().map_err(|_| Error::Storage)?;
    Ok(all.iter().any(|((database, id, _), entries)| {
        database == path && id == operation && entries.iter().any(|owner| !owner.released())
    }))
}

/// Enumerate only the exact authenticated Session's actual incurred entries.
/// Includes conservative registration collisions, never synthesized owners.
pub(in crate::integration) fn incurred(caller: &Arc<Caller>) -> Vec<Arc<Owner>> {
    registry()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .values()
        .flatten()
        .filter(|owner| Arc::ptr_eq(&owner.caller, caller) && !owner.released())
        .cloned()
        .collect()
}

fn owner_progress(
    controller: &Controller,
    store: &Store,
    authority: &Arc<super::guard::Authority>,
) -> Result<Progress> {
    #[cfg(any(windows, target_os = "linux"))]
    if let Some(family) = controller.family_owner_capability() {
        let ids = super::cleanup::family(&store.connection, &authority.flow)?;
        family.matches_family(store, authority, &ids)?;
        return Ok(Progress::family(family));
    }
    let host = controller.marked_owner_capability()?;
    host.matches_store(store)?;
    host.matches_definition(&store.flow(&authority.flow)?.definition)?;
    Ok(Progress::marked(host))
}

struct Fence {
    entry: Arc<()>,
    authority: Arc<super::guard::Authority>,
    store: Store,
    progress: Progress,
}
impl Fence {
    fn quiesce(&mut self) -> Result<()> {
        if self.authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        self.progress.advance(&self.store, &self.authority)
    }
    fn seal(&self, joined: &Joined) -> Result<Quiesced> {
        if !Arc::ptr_eq(&self.entry, &joined.entry)
            || !Arc::ptr_eq(&self.authority, &joined.authority)
            || self.store.database_path() != joined.path
            || !self.progress.confirmed()
            || self.authority.live.load(Ordering::Acquire)
        {
            return Err(Error::PermissionDenied);
        }
        joined
            .engine
            .check_integration_owner(&self.authority, &joined.path)?;
        Ok(Quiesced {
            kind: match self
                .store
                .flow(&self.authority.flow)?
                .definition
                .integration_worker
            {
                None => CompletionKind::Plain,
                Some(worker) if worker.mode == crate::code::integration_worker::MODE => {
                    CompletionKind::Code
                }
                Some(worker) if worker.is_family_mode() => CompletionKind::Family,
                _ => return Err(Error::PermissionDenied),
            },
            authority: self.authority.clone(),
            engine: joined.engine.clone(),
            path: joined.path.clone(),
        })
    }
}

// Produced only after awaiting this owner's actual admitted business task.
// It is async join evidence, never native closure or Detached by itself.
struct Joined {
    entry: Arc<()>,
    authority: Arc<super::guard::Authority>,
    engine: Arc<Engine>,
    path: PathBuf,
}
// Duty selection from the Q-validated mode; never a standalone join proof.
enum CompletionKind {
    Plain,
    Code,
    Family,
}
/// Actual joined producer plus confirmed original-connection Q, not native D.
/// Contains no SQLite reference across an await.
pub(in crate::integration) struct Quiesced {
    kind: CompletionKind,
    authority: Arc<super::guard::Authority>,
    engine: Arc<Engine>,
    path: PathBuf,
}
impl Quiesced {
    pub(in crate::integration) fn mixed(&self) -> bool {
        matches!(&self.kind, CompletionKind::Code | CompletionKind::Family)
    }
    pub(in crate::integration) fn check(
        &self,
        authority: &Arc<super::guard::Authority>,
        path: &Path,
    ) -> Result<Arc<Engine>> {
        if !Arc::ptr_eq(authority, &self.authority)
            || path != self.path
            || authority.live.load(Ordering::Acquire)
        {
            return Err(Error::PermissionDenied);
        }
        self.engine.check_integration_owner(authority, path)?;
        Ok(self.engine.clone())
    }
}
struct Body {
    #[cfg(target_os = "linux")]
    initial_family: Option<super::family_unadmitted::InitialWitness>,
    #[cfg(target_os = "linux")]
    family_origin: Option<Arc<super::family_unadmitted::OriginalFamilyUnadmitted>>,
    #[cfg(target_os = "linux")]
    family_cleanup: Option<super::cleanup::unadmitted_family::Source>,
    #[cfg(any(windows, target_os = "linux"))]
    worker_pin: Option<Arc<super::mixed_worker::PinnedWorker>>,
    held: Option<Controller>,
    engine: Option<Arc<Engine>>,
    fence: Option<Fence>,
    task: Option<JoinHandle<Result<Value>>>,
    joined: Option<Joined>,
    business: Option<Result<Value>>,
    unadmitted: Option<Unadmitted>,
    unadmitted_cleanup: Option<Arc<super::cleanup::ColdRecovery>>,
    unadmitted_step: UnadmittedStep,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnadmittedStep {
    Fence,
    Code,
    Plain,
    Finish,
    Complete,
}
/// Positive custody of this actual Owner before any producer was admitted.
/// Not a task join, native closure, or a Detached receipt.
pub(in crate::integration) struct Unadmitted {
    _entry: Arc<()>,
    authority: Arc<super::guard::Authority>,
    path: PathBuf,
    store: Option<Store>,
}
impl Unadmitted {
    pub(in crate::integration) fn resources(
        &self,
    ) -> Result<(&Store, &Arc<super::guard::Authority>)> {
        let store = self.store.as_ref().ok_or(Error::Busy)?;
        if !self.matches(store, &self.authority) {
            return Err(Error::PermissionDenied);
        }
        Ok((store, &self.authority))
    }
    pub(in crate::integration) fn take_store(&mut self) -> Result<Store> {
        self.store.take().ok_or(Error::Busy)
    }
    pub(in crate::integration) fn matches(
        &self,
        store: &Store,
        authority: &Arc<super::guard::Authority>,
    ) -> bool {
        Arc::ptr_eq(&self.authority, authority)
            && self.path == store.database_path()
            && !authority.live.load(Ordering::Acquire)
    }
}
pub(crate) struct Owner {
    entry: Arc<()>,
    key: Key,
    caller: Arc<Caller>,
    control: Control,
    body: AsyncMutex<Body>,
    worker: AsyncMutex<Option<JoinHandle<Result<()>>>>,
    stopping: AtomicBool,
    stop: Notify,
    released: AtomicBool,
    cleanup_failed: AtomicBool,
    output: Mutex<Option<Value>>,
}
impl Owner {
    /// Preserve the actual Controller before any fallible preparation or await.
    #[allow(unused_mut)]
    pub(crate) fn register(mut controller: Controller, caller: Arc<Caller>) -> Result<Arc<Self>> {
        #[cfg(target_os = "linux")]
        let initial_family = controller.initial_family.take();
        #[cfg(target_os = "linux")]
        let entry = initial_family
            .as_ref()
            .map(|witness| witness.entry())
            .unwrap_or_else(|| Arc::new(()));
        #[cfg(not(target_os = "linux"))]
        let entry = Arc::new(());
        #[cfg(any(windows, target_os = "linux"))]
        let worker_pin = controller.worker_pin.clone();
        let control = controller.control();
        let key = (
            control.path.clone(),
            control.authority.operation.clone(),
            control.authority.epoch,
        );
        let owner = Arc::new(Self {
            entry,
            key,
            caller,
            control,
            body: AsyncMutex::new(Body {
                #[cfg(target_os = "linux")]
                initial_family,
                #[cfg(target_os = "linux")]
                family_origin: None,
                #[cfg(target_os = "linux")]
                family_cleanup: None,
                #[cfg(any(windows, target_os = "linux"))]
                worker_pin,
                held: Some(controller),
                engine: None,
                fence: None,
                task: None,
                joined: None,
                business: None,
                unadmitted: None,
                unadmitted_cleanup: None,
                unadmitted_step: UnadmittedStep::Fence,
            }),
            worker: AsyncMutex::new(None),
            stopping: AtomicBool::new(false),
            stop: Notify::new(),
            released: AtomicBool::new(false),
            cleanup_failed: AtomicBool::new(false),
            output: Mutex::new(None),
        });
        let collision = {
            // Recover poisoned bookkeeping solely to retain incurred resources.
            let mut all = registry().lock().unwrap_or_else(|error| error.into_inner());
            let entries = all.entry(owner.key.clone()).or_default();
            let collision = !entries.is_empty();
            entries.push(owner.clone());
            collision
        };
        if collision {
            owner.control.revoke_callbacks();
            return Err(Error::Conflict);
        }
        Ok(owner)
    }
    pub(crate) fn control(&self) -> Control {
        self.control.clone()
    }
    pub(crate) fn released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }
    pub(crate) fn request_stop(&self) {
        self.control.revoke_callbacks();
        self.stopping.store(true, Ordering::Release);
        self.stop.notify_one();
    }
    /// Explicit continuation of incurred cleanup only. The original connection,
    /// Q receipt, joined producer and Engine remain the sole authority; this
    /// never launches the broker again or restores business/callback rights.
    pub(crate) async fn confirm_cleanup(self: &Arc<Self>) -> Result<()> {
        let mut worker = self.worker.lock().await;
        if self.released() {
            return Ok(());
        }
        if let Some(task) = worker.as_mut() {
            if !task.is_finished() {
                return Err(Error::Busy);
            }
            let joined = task.await;
            worker.take();
            if joined.is_err() {
                return Err(Error::Busy);
            }
        }
        {
            let body = self.body.lock().await;
            if body.joined.is_none()
                || body.fence.is_none()
                || body.engine.is_none()
                || body.held.is_some()
                || self.control.authority.live.load(Ordering::Acquire)
            {
                return Err(Error::Busy);
            }
        }
        let owned = self.clone();
        *worker = Some(tokio::spawn(async move { owned.run_cleanup().await }));
        Ok(())
    }
    /// Keep the existing MCP producer as a wrapper over the same retained owner.
    pub(crate) async fn start_broker(self: &Arc<Self>, broker: Broker) -> Result<()> {
        if broker.caller.installation != self.caller.installation
            || broker.caller.principal != self.caller.principal
            || broker.caller.session != self.caller.session
        {
            return Err(Error::PermissionDenied);
        }
        self.start_producer(Arc::new(|_| Ok(())), None, move |live, path| {
            super::mcp_form::drive(live, path, broker)
        })
        .await
    }
    /// Prepare once, then admit only the actual transport producer. The private
    /// closure is not wire-selected; custody and cleanup remain in this Owner.
    pub(crate) async fn start_producer<F, Fut>(
        self: &Arc<Self>,
        observer: crate::engine::Observer,
        worker_path: Option<&Path>,
        producer: F,
    ) -> Result<()>
    where
        F: FnOnce(super::live::LiveController, PathBuf) -> Fut,
        Fut: Future<Output = Result<Value>> + Send + 'static,
    {
        let mut worker = self.worker.lock().await;
        if worker.is_some() || self.released() || self.stopping.load(Ordering::Acquire) {
            return Err(Error::Busy);
        }
        let mut body = self.body.lock().await;
        if body.task.is_some() || body.joined.is_some() {
            return Err(Error::Busy);
        }
        if self.caller.installation != self.control.authority.installation
            || self.caller.principal != self.control.authority.principal
            || self.caller.session != self.control.authority.session
        {
            return Err(Error::PermissionDenied);
        }
        #[cfg(any(windows, target_os = "linux"))]
        if let Some(pin) = &body.worker_pin {
            let controller = body.held.as_ref().ok_or(Error::Busy)?;
            pin.check(
                &controller
                    .open_store()?
                    .flow(&self.control.authority.flow)?
                    .definition,
                worker_path,
            )?;
        } else if worker_path.is_some() {
            return Err(Error::PermissionDenied);
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        if worker_path.is_some() {
            return Err(Error::PermissionDenied);
        }
        #[cfg(target_os = "linux")]
        if let Some(witness) = &body.initial_family {
            witness.check(
                body.held.as_ref().ok_or(Error::Busy)?,
                &self.caller,
                &self.entry,
            )?;
        }
        if body.fence.is_none() {
            let controller = body.held.as_ref().ok_or(Error::Corrupt)?;
            let store = controller.open_store()?;
            let progress = owner_progress(controller, &store, &self.control.authority)?;
            body.fence = Some(Fence {
                entry: self.entry.clone(),
                authority: self.control.authority.clone(),
                store,
                progress,
            });
        }
        let Body { held, engine, .. } = &mut *body;
        let live =
            Controller::into_live_retained_held(held, &self.caller, observer, worker_path, engine)?;
        // The strong Engine slot is installed before this actual task is admitted.
        let path = self.control.path.clone();
        // Both original admission mutexes remain held. Consume BEFORE even
        // invoking the producer closure: panic/error/failed spawn cannot turn
        // empty task slots back into never-admitted authority.
        #[cfg(target_os = "linux")]
        if let Some(witness) = &mut body.initial_family {
            witness.consume()?;
        }
        body.task = Some(tokio::spawn(producer(live, path)));
        let owned = self.clone();
        *worker = Some(tokio::spawn(async move { owned.run_cleanup().await }));
        Ok(())
    }
    /// One explicit lifetime close. Only a failure incurred before this trigger
    /// permits continuation; a new failure in this close is never retried here.
    pub(crate) async fn close_once(self: &Arc<Self>) -> Result<()> {
        let previous_failure = self.cleanup_failed.load(Ordering::Acquire);
        self.request_stop();
        match self.close_unadmitted().await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) => {
                self.cleanup_failed.store(true, Ordering::Release);
                return Err(error);
            }
        }
        if previous_failure && !self.released() {
            self.confirm_cleanup().await?;
        }
        let _ = self.wait().await;
        if self.released() {
            Ok(())
        } else {
            Err(Error::Busy)
        }
    }
    async fn close_unadmitted(self: &Arc<Self>) -> Result<bool> {
        let worker = self.worker.lock().await;
        let mut body = self.body.lock().await;
        if self.released() {
            return Ok(true);
        }
        if worker.is_some() || body.task.is_some() || body.joined.is_some() || body.held.is_none() {
            return Ok(false);
        }
        if !self.stopping.load(Ordering::Acquire)
            || self.control.authority.live.load(Ordering::Acquire)
        {
            return Err(Error::PermissionDenied);
        }
        #[cfg(target_os = "linux")]
        if body.family_origin.is_some()
            || body
                .held
                .as_ref()
                .is_some_and(|held| held.family_owner_capability().is_some())
        {
            return self.close_unadmitted_family(&mut body).await;
        }
        // No task has been admitted under these same admission locks. A
        // prepared Engine is nevertheless retained and actually stopped.
        if let Some(engine) = &body.engine {
            engine.stop_owned_execution().await?;
        }
        if body.unadmitted_cleanup.is_none() {
            if body.unadmitted.is_none() {
                let held = body.held.as_ref().ok_or(Error::Busy)?;
                let actual = held.control();
                if !Arc::ptr_eq(&actual.authority, &self.control.authority)
                    || actual.path != self.control.path
                    || held.family_owner_capability().is_some()
                    || held.marked_owner_capability().is_err()
                {
                    return Err(Error::PermissionDenied);
                }
                body.unadmitted = Some(Unadmitted {
                    _entry: self.entry.clone(),
                    authority: self.control.authority.clone(),
                    path: self.control.path.clone(),
                    store: Some(self.control.store()?),
                });
            }
            let recovery = super::cleanup::ColdRecovery::adopt_unadmitted(&mut body.unadmitted)?;
            body.unadmitted_cleanup = Some(recovery);
        }
        let recovery = body.unadmitted_cleanup.as_ref().ok_or(Error::Busy)?.clone();
        if body.unadmitted_step == UnadmittedStep::Fence {
            recovery.fence()?;
            body.unadmitted_step = UnadmittedStep::Code;
        }
        if body.unadmitted_step == UnadmittedStep::Code {
            recovery.recover_code()?;
            body.unadmitted_step = UnadmittedStep::Plain;
        }
        if body.unadmitted_step == UnadmittedStep::Plain {
            recovery.recover_plain()?;
            body.unadmitted_step = UnadmittedStep::Finish;
        }
        if body.unadmitted_step == UnadmittedStep::Finish {
            recovery.finish()?;
            body.unadmitted_step = UnadmittedStep::Complete;
        }
        // Full original-connection Q, native Closed and D above, not the
        // absence of a producer, authorize releasing this actual Owner.
        self.released.store(true, Ordering::Release);
        body.held.take();
        body.fence.take();
        body.engine.take();
        #[cfg(any(windows, target_os = "linux"))]
        body.worker_pin.take();
        #[cfg(target_os = "linux")]
        body.initial_family.take();
        body.unadmitted_cleanup.take();
        let mut all = registry().lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entries) = all.get_mut(&self.key) {
            entries.retain(|owner| !Arc::ptr_eq(owner, self));
            if entries.is_empty() {
                all.remove(&self.key);
            }
        }
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    async fn close_unadmitted_family(self: &Arc<Self>, body: &mut Body) -> Result<bool> {
        // The outer method still holds BOTH original admission mutexes and has
        // checked no producer/cleanup task was admitted. The positive original
        // witness, not those empty slots, is the issuer below.
        if body.family_origin.is_none() {
            let Body {
                initial_family,
                held,
                engine,
                ..
            } = body;
            let original = super::family_unadmitted::OriginalFamilyUnadmitted::seal(
                initial_family,
                held.as_ref().ok_or(Error::Busy)?,
                &self.caller,
                &self.entry,
                engine.as_ref(),
            )
            .await?;
            // Strong custody precedes even a fallible open of the Q writer.
            body.family_origin = Some(original);
        }
        if body.family_cleanup.is_none() {
            let original = body.family_origin.as_ref().ok_or(Error::Busy)?.clone();
            let store = self.control.store()?;
            body.family_cleanup = Some(super::cleanup::unadmitted_family::Source::new(
                original, store,
            ));
        }
        body.family_cleanup.as_mut().ok_or(Error::Busy)?.advance()?;
        // advance returns success ONLY after actual joins and confirmed typed D.
        // Drop every independent strong pin/proof/Engine reference before the
        // release publication; retained released handles must not own the image.
        body.family_cleanup.take();
        body.family_origin.take();
        body.initial_family.take();
        body.held.take();
        body.fence.take();
        body.engine.take();
        body.worker_pin.take();
        self.released.store(true, Ordering::Release);
        let mut all = registry().lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entries) = all.get_mut(&self.key) {
            entries.retain(|owner| !Arc::ptr_eq(owner, self));
            if entries.is_empty() {
                all.remove(&self.key);
            }
        }
        Ok(true)
    }
    async fn run_cleanup(self: &Arc<Self>) -> Result<()> {
        let result = self.complete().await;
        self.cleanup_failed
            .store(result.is_err(), Ordering::Release);
        result
    }
    async fn complete(self: &Arc<Self>) -> Result<()> {
        let mut body = self.body.lock().await;
        if body.joined.is_none() {
            let task = body.task.as_mut().ok_or(Error::Busy)?;
            let natural = if self.stopping.load(Ordering::Acquire) {
                None
            } else {
                tokio::select! { value = task => Some(value), _ = self.stop.notified() => None }
            };
            self.control.revoke_callbacks();
            if let Some(value) = natural {
                body.business = Some(value.unwrap_or(Err(Error::Busy)));
                body.task.take();
            } else {
                // The callback fence precedes cancellation of the actual
                // producer. Join it so its drive lock is not held across Q.
                // Native responsibility remains in the retained Engine/registry;
                // no abort/join is native closure or Detached proof.
                let task = body.task.as_mut().ok_or(Error::Busy)?;
                task.abort();
                let value = task.await;
                body.business = Some(value.unwrap_or(Err(Error::Busy)));
                body.task.take();
            }
            body.joined = Some(Joined {
                entry: self.entry.clone(),
                authority: self.control.authority.clone(),
                engine: body.engine.clone().ok_or(Error::Busy)?,
                path: self.control.path.clone(),
            });
        }
        self.control.revoke_callbacks();
        // The producer has actually joined above. Descendant futures and
        // blocking Code retain independent join owners, so join those too
        // before Q tries to acquire their flow locks. This is not native/D proof.
        body.engine
            .as_ref()
            .ok_or(Error::Busy)?
            .stop_owned_execution()
            .await?;
        body.fence.as_mut().ok_or(Error::Busy)?.quiesce()?;
        let proof = body
            .fence
            .as_ref()
            .ok_or(Error::Busy)?
            .seal(body.joined.as_ref().ok_or(Error::Busy)?)?;
        self.control.finish_joined_marked(proof).await?;
        if let Some(Ok(value)) = &body.business {
            *self.output.lock().map_err(|_| Error::Storage)? = Some(value.clone());
        }
        // Only actual result-bearing native D permits release of these resources.
        self.released.store(true, Ordering::Release);
        body.fence.take();
        #[cfg(any(windows, target_os = "linux"))]
        body.worker_pin.take();
        #[cfg(target_os = "linux")]
        body.initial_family.take();
        body.engine.take();
        body.joined.take();
        let mut all = registry().lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entries) = all.get_mut(&self.key) {
            entries.retain(|owner| !Arc::ptr_eq(owner, self));
            if entries.is_empty() {
                all.remove(&self.key);
            }
        }
        Ok(())
    }
    /// Borrow the retained handle: abandoning this waiter cannot abandon work.
    pub(crate) async fn wait(&self) -> Result<Value> {
        let mut worker = self.worker.lock().await;
        if let Some(task) = worker.as_mut() {
            let joined = task.await;
            worker.take();
            joined.map_err(|_| Error::Busy)??;
        }
        if !self.released() {
            return Err(Error::Busy);
        }
        self.output
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::Busy)
    }
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../tests/support/m3_terminal_none_independent.rs"]
mod terminal_none_independent;

#[cfg(all(test, target_os = "linux", feature = "test-hooks"))]
#[path = "../../tests/support/m3_linux_family_b2_independent.rs"]
mod linux_family_b2_independent;

#[cfg(all(test, target_os = "linux", feature = "test-hooks"))]
#[path = "../../tests/support/m3_linux_family_mixed_independent.rs"]
mod linux_family_mixed_independent;
