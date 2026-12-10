//! Positive same-process custody. Replies and service lifetimes never own it.
use super::Job;
use crate::{
    Error, Result,
    engine::Engine,
    integration::{
        control::Control,
        facade::{Caller, Controller},
        request::Command,
    },
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot},
    task::JoinHandle,
};

type Key = (PathBuf, String, u64);
type Registry = BTreeMap<Key, Vec<Arc<Driver>>>;
fn registry() -> &'static Mutex<Registry> {
    static VALUE: OnceLock<Mutex<Registry>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
}
// Produced only by an actual owning drive whose terminal cleanup returned Ok.
// Signals and status projections cannot manufacture this completion.
enum DriverEnd {
    Detached,
    ManagedTerminal,
    Interrupted,
}
/// Only this module seals it after awaiting the actual admitted task.
/// It proves async ownership/join, never native vacancy or D.
pub(in crate::integration) struct NoCodeJoined {
    entry: Arc<()>,
    authority: Arc<crate::integration::guard::Authority>,
    engine: Arc<Engine>,
    path: PathBuf,
}
impl NoCodeJoined {
    pub(in crate::integration) fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }
    pub(in crate::integration) fn check(
        &self,
        entry: &Arc<()>,
        authority: &Arc<crate::integration::guard::Authority>,
        path: &Path,
        engine: &Arc<Engine>,
    ) -> Result<()> {
        if !Arc::ptr_eq(entry, &self.entry)
            || !Arc::ptr_eq(authority, &self.authority)
            || !Arc::ptr_eq(engine, &self.engine)
            || path != self.path
            || authority.live.load(Ordering::Acquire)
        {
            return Err(Error::PermissionDenied);
        }
        self.engine.check_integration_owner(authority, path)
    }
}
#[derive(Default)]
struct Transitions {
    pending: bool,
    running: bool,
    #[cfg(all(test, windows, feature = "test-hooks"))]
    completed: usize,
}
#[cfg(all(test, windows, feature = "test-hooks"))]
#[derive(Default)]
struct Faults {
    q: Option<crate::integration::cleanup::authorized_detach::QuiescingFault>,
    d: Option<crate::integration::cleanup::DetachCommitFault>,
}
struct Body {
    detach: crate::integration::cleanup::authorized_detach::Slot,
    held: Option<Controller>,
    engine: Option<Arc<Engine>>,
    task: Option<JoinHandle<DriverEnd>>,
    joined: Option<DriverEnd>,
    receive: Option<mpsc::Receiver<Job>>,
    managed: bool,
    joined_owner: Option<NoCodeJoined>,
}
pub(super) struct Driver {
    identity: Arc<()>,
    pub(super) caller: Arc<Caller>,
    pub(super) control: Control,
    pub(super) commands: mpsc::Sender<Job>,
    key: Key,
    body: AsyncMutex<Body>,
    worker: Mutex<Option<JoinHandle<()>>>,
    signal: Notify,
    stopped: Notify,
    stopping: AtomicBool,
    business_ended: AtomicBool,
    finished: AtomicBool,
    released: AtomicBool,
    result: Mutex<Option<Result<()>>>,
    transitions: Mutex<Transitions>,
    ready: AtomicBool,
    yielded: Notify,
    terminal_reply: Mutex<Option<oneshot::Sender<Result<()>>>>,
    #[cfg(all(test, windows, feature = "test-hooks"))]
    faults: Mutex<Faults>,
}
struct EndSignal(Arc<Driver>);
impl Drop for EndSignal {
    fn drop(&mut self) {
        self.0.business_ended.store(true, Ordering::Release);
        let mut state = self.0.transitions.lock().unwrap_or_else(|e| e.into_inner());
        if !self.0.stopping.load(Ordering::Acquire) {
            state.pending = true;
            self.0.finished.store(false, Ordering::Release);
        }
        drop(state);
        self.0.signal.notify_one();
        self.0.yielded.notify_waiters();
    }
}
impl Driver {
    pub(super) fn register(controller: Controller, caller: Arc<Caller>) -> Result<Arc<Self>> {
        let control = controller.control();
        let key = (
            control.path.clone(),
            controller.operation_id().to_owned(),
            controller.epoch(),
        );
        let (commands, receive) = mpsc::channel(8);
        let identity = Arc::new(());
        let detach = crate::integration::cleanup::authorized_detach::Slot::new(
            identity.clone(),
            control.authority.clone(),
        );
        // This receiver is installed before any task may be admitted.
        let driver = Arc::new(Self {
            identity,
            caller,
            control,
            commands,
            key,
            body: AsyncMutex::new(Body {
                detach,
                held: Some(controller),
                engine: None,
                task: None,
                joined: None,
                receive: Some(receive),
                managed: false,
                joined_owner: None,
            }),
            worker: Mutex::new(None),
            signal: Notify::new(),
            stopped: Notify::new(),
            stopping: AtomicBool::new(false),
            business_ended: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            released: AtomicBool::new(false),
            result: Mutex::new(None),
            transitions: Mutex::default(),
            ready: AtomicBool::new(false),
            yielded: Notify::new(),
            terminal_reply: Mutex::new(None),
            #[cfg(all(test, windows, feature = "test-hooks"))]
            faults: Mutex::default(),
        });
        let collision = {
            // Recover poisoned bookkeeping only to preserve actual resources.
            // This map never provides a business or native-close capability.
            let mut all = registry().lock().unwrap_or_else(|e| e.into_inner());
            let owners = all.entry(driver.key.clone()).or_default();
            let collision = !owners.is_empty();
            owners.push(driver.clone());
            collision
        };
        let owned = driver.clone();
        let worker = tokio::spawn(async move {
            owned.transition().await;
        });
        *driver.worker.lock().unwrap_or_else(|e| e.into_inner()) = Some(worker);
        if collision {
            driver.request_stop();
            return Err(Error::Conflict);
        }
        Ok(driver)
    }
    /// Queued work must retain this actual caller and repeat the check on consumption.
    pub(super) fn admit_request(
        &self,
        caller: &Caller,
        request: &crate::integration::request::Request,
    ) -> Result<()> {
        self.control.check_queued_request(caller, request)
    }
    pub(super) fn released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }
    // Staged private acceptance only. Public commands remain unsupported until
    // the same body owns retained Q/D attempts and the complete join protocol.
    #[cfg(all(test, windows, feature = "test-hooks"))]
    async fn accept_detach(
        self: &Arc<Self>,
        caller: &Caller,
        request: &crate::integration::request::Request,
    ) -> Result<()> {
        let mut body = self.body.lock().await;
        let registered = registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .get(&self.key)
            .is_some_and(|owners| owners.iter().any(|owner| Arc::ptr_eq(owner, self)));
        if !registered || self.released() {
            return Err(Error::PermissionDenied);
        }
        body.detach.accept(
            &self.identity,
            &self.control.authority,
            &self.control.path,
            caller,
            request,
        )
    }
    fn arm_stop(&self) {
        let mut state = self.transitions.lock().unwrap_or_else(|e| e.into_inner());
        self.stopping.store(true, Ordering::Release);
        state.pending = true;
        self.finished.store(false, Ordering::Release);
        drop(state);
        self.signal.notify_one();
    }
    // Public transport stays gated until paused acquisition/consumer evidence.
    pub(super) async fn begin_detach(
        self: &Arc<Self>,
        caller: &Caller,
        request: &crate::integration::request::Request,
    ) -> Result<()> {
        let mut body = self.body.lock().await;
        let registered = registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .get(&self.key)
            .is_some_and(|owners| owners.len() == 1 && Arc::ptr_eq(&owners[0], self));
        if !registered || self.released() {
            return Err(Error::Transition);
        }
        if !body.managed || body.engine.is_none() {
            return Err(Error::Busy);
        }
        if body
            .detach
            .responsible(&self.identity, &self.control.authority)
        {
            body.detach
                .observe_detach(caller, request, &self.control.path)?;
            self.arm_stop();
            return Ok(());
        }
        body.detach.accept_armed(
            &self.identity,
            &self.control.authority,
            &self.control.path,
            caller,
            request,
            || self.arm_stop(),
        )
    }
    #[cfg(all(test, windows, feature = "test-hooks"))]
    async fn wait_ready(&self) -> Result<()> {
        loop {
            let wait = self.yielded.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            if self.ready.load(Ordering::Acquire) {
                return Ok(());
            }
            if self.business_ended.load(Ordering::Acquire) {
                return Err(Error::Busy);
            }
            wait.await;
        }
    }
    #[cfg(all(test, windows, feature = "test-hooks"))]
    async fn wait_transition_running(&self) {
        loop {
            let wait = self.stopped.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            if self.transitions.lock().unwrap().running {
                return;
            }
            wait.await;
        }
    }
    /// Completion on this actual retained managed owner, never a phase-only read.
    pub(super) async fn completed_detach(
        &self,
        caller: &Caller,
        request: &crate::integration::request::Request,
    ) -> Result<bool> {
        let body = self.body.lock().await;
        body.detach
            .observe_detach(caller, request, &self.control.path)?;
        Ok(body.managed
            && self.released()
            && body.task.is_none()
            && body.engine.is_none()
            && self
                .result
                .lock()
                .map_err(|_| Error::Storage)?
                .as_ref()
                .is_some_and(Result::is_ok))
    }
    /// Resume only installation of the same positively retained Controller.
    pub(super) async fn resume_acquired_installation(
        self: &Arc<Self>,
        caller: &Caller,
        request: &crate::integration::request::Request,
        worker: Option<&Path>,
    ) -> Result<bool> {
        let Command::Attach {
            operation_id,
            controller_epoch,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        let authority = &self.control.authority;
        if authority.epoch <= 1
            || operation_id != &authority.operation
            || controller_epoch.checked_add(1) != Some(authority.epoch)
        {
            return Ok(false);
        }
        {
            let body = self.body.lock().await;
            if self.released()
                || self.stopping.load(Ordering::Acquire)
                || body.held.is_none()
                || body.task.is_some()
                || body.joined.is_some()
            {
                return Ok(false);
            }
            self.control
                .check_current_caller(caller, operation_id, authority.epoch)?;
            let registered = registry()
                .lock()
                .map_err(|_| Error::Storage)?
                .get(&self.key)
                .is_some_and(|owners| owners.len() == 1 && Arc::ptr_eq(&owners[0], self));
            if !registered
                || !body.detach.eligible_owner(
                    &self.identity,
                    authority,
                    &self.control.path,
                    caller,
                )?
            {
                return Err(Error::PermissionDenied);
            }
        }
        self.launch_acquired("approval_v1", Arc::new(|_| Ok(())), worker)?;
        Ok(true)
    }
    pub(super) fn launch(
        self: &Arc<Self>,
        profile: &str,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
    ) -> Result<()> {
        self.launch_mode(profile, observer, worker, false)
    }
    /// Install a genuinely acquired controller without driving any business
    /// work. Only a later explicit current-epoch Continue enters the Engine.
    pub(super) fn launch_acquired(
        self: &Arc<Self>,
        profile: &str,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
    ) -> Result<()> {
        self.launch_mode(profile, observer, worker, true)
    }
    fn launch_mode(
        self: &Arc<Self>,
        profile: &str,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
        acquired: bool,
    ) -> Result<()> {
        let actual = &self.control.authority;
        if (acquired && actual.epoch <= 1) || (!acquired && actual.epoch != 1) {
            return Err(Error::Transition);
        }
        // This private slice has no native/Code recovery qualification. Refuse
        // other profiles before consuming or constructing from the Controller.
        if acquired && profile != "approval_v1" {
            return Err(Error::PermissionDenied);
        }
        if self.caller.installation != actual.installation
            || self.caller.principal != actual.principal
            || self.caller.session != actual.session
        {
            return Err(Error::PermissionDenied);
        }
        let view = crate::integration::facade::Integration::open(&self.control.path)?
            .inspect(&self.caller, &actual.operation)?;
        if view.controller_epoch != actual.epoch {
            return Err(Error::Conflict);
        }
        let mut body = self.body.try_lock().map_err(|_| Error::Busy)?;
        if self.stopping.load(Ordering::Acquire)
            || !self.control.authority.live.load(Ordering::Acquire)
        {
            return Err(Error::PermissionDenied);
        }
        if body.task.is_some() || body.joined.is_some() {
            return Err(Error::Busy);
        }
        let (begin, start) = oneshot::channel();
        if profile == "read_only_v1" {
            let engine = body
                .held
                .as_mut()
                .ok_or(Error::Busy)?
                .make_engine(observer, worker)?;
            body.engine = Some(engine.clone());
            let mut controller = body.held.take().ok_or(Error::Corrupt)?;
            // Noninteractive profiles have no control-queue consumer.
            body.receive = None;
            let ended = EndSignal(self.clone());
            let driver = self.clone();
            body.task = Some(tokio::spawn(async move {
                let _ended = ended;
                if start.await.is_err() || driver.stopping.load(Ordering::Acquire) {
                    return DriverEnd::Interrupted;
                }
                match controller.drive_prepared(engine).await {
                    Ok(outcome) if outcome.status.terminal() => DriverEnd::Detached,
                    _ => DriverEnd::Interrupted,
                }
            }));
        } else {
            if body.receive.is_none() {
                return Err(Error::Busy);
            }
            let managed = profile == "approval_v1"
                && body.detach.eligible_owner(
                    &self.identity,
                    actual,
                    &self.control.path,
                    &self.caller,
                )?;
            if acquired && !managed {
                return Err(Error::PermissionDenied);
            }
            let mut live = if managed {
                let Body { held, engine, .. } = &mut *body;
                Controller::into_live_retained_held(held, &self.caller, observer, worker, engine)?
            } else {
                let live =
                    Controller::into_live_held(&mut body.held, &self.caller, observer, worker)?;
                body.engine = Some(live.retained_engine());
                live
            };
            body.managed = managed;
            let mut receive = body.receive.take().ok_or(Error::Corrupt)?;
            let ended = EndSignal(self.clone());
            let driver = self.clone();
            body.task = Some(tokio::spawn(async move {
                let _ended = ended;
                if start.await.is_err() || driver.stopping.load(Ordering::Acquire) {
                    return DriverEnd::Interrupted;
                }
                if acquired {
                    // into_live_retained_held verified the actual new epoch and
                    // installed Paused before its Controller left positive custody.
                    // Neither installation nor a decision calls drive_initial.
                    driver.ready.store(true, Ordering::Release);
                    driver.yielded.notify_waiters();
                } else {
                    match live.drive_initial().await {
                        Ok(outcome) if outcome.status.terminal() => {
                            return if managed {
                                DriverEnd::ManagedTerminal
                            } else {
                                DriverEnd::Detached
                            };
                        }
                        Ok(_) => {
                            driver.ready.store(true, Ordering::Release);
                            driver.yielded.notify_waiters();
                        }
                        Err(_) => return DriverEnd::Interrupted,
                    }
                }
                while let Some(job) = receive.recv().await {
                    // Denied input is not a failure of this actual owner. Do not
                    // let a foreign/stale request fence a legitimate live driver.
                    if let Err(error) = driver.admit_request(&job.caller, &job.request) {
                        let _ = job.reply.send(Err(error));
                        continue;
                    }
                    let result = if matches!(job.request.command(), Command::Cancel { .. }) {
                        live.finish_cancelled().await
                    } else {
                        live.continue_operation(&job.caller, &job.request).await
                    };
                    let refused = matches!(
                        &result,
                        Err(Error::AwaitingHuman
                            | Error::Conflict
                            | Error::Busy
                            | Error::Transition)
                    );
                    if result.is_err() && !refused {
                        if managed {
                            live.control().revoke_callbacks();
                        } else {
                            let _ = live.control().quarantine();
                        }
                    }
                    let detached = result
                        .as_ref()
                        .is_ok_and(|outcome| outcome.status.terminal());
                    let revoked = !driver.control.authority.live.load(Ordering::Acquire);
                    if detached && managed {
                        let mut reply = driver
                            .terminal_reply
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if reply.is_none() {
                            *reply = Some(job.reply);
                        }
                        return DriverEnd::ManagedTerminal;
                    }
                    let _ = job.reply.send(result.map(|_| ()));
                    if detached {
                        return if managed {
                            DriverEnd::ManagedTerminal
                        } else {
                            DriverEnd::Detached
                        };
                    }
                    if revoked {
                        return DriverEnd::Interrupted;
                    }
                }
                DriverEnd::Interrupted
            }));
        }
        // Registry, Engine and actual JoinHandle are held before this admission.
        begin.send(()).map_err(|_| Error::Busy)?;
        Ok(())
    }
    pub(super) fn request_stop(self: &Arc<Self>) {
        self.control.revoke_callbacks();
        let mut state = self.transitions.lock().unwrap_or_else(|e| e.into_inner());
        if !self.stopping.swap(true, Ordering::AcqRel) && !state.pending && !state.running {
            state.pending = true;
            self.finished.store(false, Ordering::Release);
        }
        drop(state);
        self.signal.notify_one();
    }
    pub(super) async fn wait_stopped(&self) {
        loop {
            let wait = self.stopped.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            if self.finished.load(Ordering::Acquire) {
                return;
            }
            wait.await;
        }
    }
    async fn transition(self: Arc<Self>) {
        loop {
            let wait = self.signal.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            let run = {
                let mut state = self.transitions.lock().unwrap_or_else(|e| e.into_inner());
                if state.pending {
                    state.pending = false;
                    state.running = true;
                    true
                } else {
                    false
                }
            };
            if !run {
                wait.await;
                continue;
            }
            #[cfg(all(test, windows, feature = "test-hooks"))]
            self.stopped.notify_waiters();
            let result = self.join_and_stop().await;
            if let Some(reply) = self
                .terminal_reply
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let ack = if result.is_ok() && self.released() {
                    Ok(())
                } else {
                    Err(Error::Busy)
                };
                let _ = reply.send(ack);
            }
            *self.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
            {
                let mut state = self.transitions.lock().unwrap_or_else(|e| e.into_inner());
                state.running = false;
                if self.released() {
                    state.pending = false;
                }
                #[cfg(all(test, windows, feature = "test-hooks"))]
                {
                    state.completed += 1;
                }
                self.finished.store(!state.pending, Ordering::Release);
            }
            self.stopped.notify_waiters();
            if self.released() {
                return;
            }
            // Only a new explicit request/first owned stop queues another
            // attempt. EndSignal while stopping and polling cannot retry.
        }
    }
    async fn join_and_stop(self: &Arc<Self>) -> Result<()> {
        let mut body = self.body.lock().await;
        if let Some(task) = body.task.as_mut() {
            if self.stopping.load(Ordering::Acquire) {
                task.abort();
            }
            let joined = match task.await {
                Ok(end) => end,
                Err(_) => DriverEnd::Interrupted,
            };
            body.joined = Some(joined);
            body.task = None;
        }
        if matches!(body.joined, Some(DriverEnd::Detached)) {
            self.forget()?;
            body.engine = None;
            return Ok(());
        }
        self.stopping.store(true, Ordering::Release);
        self.control.revoke_callbacks();
        if body.managed {
            let engine = body.engine.as_ref().ok_or(Error::Busy)?.clone();
            if body.joined_owner.is_none() {
                if body.joined.is_none() {
                    return Err(Error::Busy);
                }
                body.joined_owner = Some(NoCodeJoined {
                    entry: self.identity.clone(),
                    authority: self.control.authority.clone(),
                    engine: engine.clone(),
                    path: self.control.path.clone(),
                });
            }
            if !body
                .detach
                .quiescing(&self.identity, &self.control.authority)
            {
                let Body {
                    detach,
                    joined_owner,
                    ..
                } = &mut *body;
                detach.prepare_joined(
                    &self.identity,
                    &self.control.authority,
                    &self.control.path,
                    joined_owner.as_ref().ok_or(Error::Busy)?,
                )?;
                engine.stop_quarantined_driver().await?;
                #[cfg(all(test, windows, feature = "test-hooks"))]
                if let Some(fault) = self.faults.lock().unwrap().q.take() {
                    crate::integration::cleanup::authorized_detach::quiescing_fault_for(
                        &self.control.authority.operation,
                        fault,
                    );
                }
                detach.quiesce(&self.identity, &self.control.authority)?;
            }
            #[cfg(all(test, windows, feature = "test-hooks"))]
            if let Some(fault) = self.faults.lock().unwrap().d.take() {
                crate::integration::cleanup::detach_commit_fault_for(
                    &self.control.authority.operation,
                    fault,
                );
            }
            {
                let Body {
                    joined_owner,
                    detach,
                    ..
                } = &mut *body;
                let done = self
                    .control
                    .finish_joined_no_code(
                        joined_owner.as_ref().ok_or(Error::Busy)?,
                        detach,
                        &self.identity,
                    )
                    .await?;
                detach.complete_detached(&self.identity, &self.control.authority, &done)?;
            }
            body.joined_owner = None;
            body.engine = None;
            self.forget()?;
            return Ok(());
        }
        let _ = self.control.quarantine();
        // All resources remain inside the registered entry across this await.
        // Stopping alone is not Detached and never releases this registration.
        self.control
            .stop_retained_runtime(body.engine.clone())
            .await
    }
    fn forget(self: &Arc<Self>) -> Result<()> {
        let mut all = registry().lock().unwrap_or_else(|e| e.into_inner());
        let owners = all.get_mut(&self.key).ok_or(Error::Busy)?;
        if !owners.iter().any(|owner| Arc::ptr_eq(owner, self)) {
            return Err(Error::Busy);
        }
        owners.retain(|owner| !Arc::ptr_eq(owner, self));
        if owners.is_empty() {
            all.remove(&self.key);
        }
        self.released.store(true, Ordering::Release);
        Ok(())
    }
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_sidecar_driver_independent.rs"]
mod independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_detach_acceptance_independent.rs"]
mod detach_independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_authorized_q_independent.rs"]
mod q_independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_live_owner_independent.rs"]
mod live_independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_paused_acquisition_independent.rs"]
mod paused_independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_request_caller_independent.rs"]
mod request_caller_independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_http_recovery_independent.rs"]
mod http_recovery_independent;
