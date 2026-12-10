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
    Interrupted,
}
struct Body {
    detach: crate::integration::cleanup::authorized_detach::Slot,
    held: Option<Controller>,
    engine: Option<Arc<Engine>>,
    task: Option<JoinHandle<DriverEnd>>,
    joined: Option<DriverEnd>,
    receive: Option<mpsc::Receiver<Job>>,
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
}
struct EndSignal(Arc<Driver>);
impl Drop for EndSignal {
    fn drop(&mut self) {
        self.0.business_ended.store(true, Ordering::Release);
        self.0.signal.notify_one();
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
            }),
            worker: Mutex::new(None),
            signal: Notify::new(),
            stopped: Notify::new(),
            stopping: AtomicBool::new(false),
            business_ended: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            released: AtomicBool::new(false),
            result: Mutex::new(None),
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
    pub(super) fn released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }
    // Staged private acceptance only. Public commands remain unsupported until
    // the same body owns retained Q/D attempts and the complete join protocol.
    #[cfg_attr(
        not(all(test, windows, feature = "test-hooks")),
        expect(
            dead_code,
            reason = "public detach awaits retained Q/D actor integration"
        )
    )]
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
    pub(super) fn launch(
        self: &Arc<Self>,
        profile: &str,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
    ) -> Result<()> {
        let actual = &self.control.authority;
        // This is the initial-admission path. Acquired owners require a distinct
        // paused installation followed by explicit Continue in the next slice.
        if actual.epoch != 1 {
            return Err(Error::Transition);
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
            let mut live =
                Controller::into_live_held(&mut body.held, &self.caller, observer, worker)?;
            body.engine = Some(live.retained_engine());
            let mut receive = body.receive.take().ok_or(Error::Corrupt)?;
            let ended = EndSignal(self.clone());
            let driver = self.clone();
            body.task = Some(tokio::spawn(async move {
                let _ended = ended;
                if start.await.is_err() || driver.stopping.load(Ordering::Acquire) {
                    return DriverEnd::Interrupted;
                }
                match live.drive_initial().await {
                    Ok(outcome) if outcome.status.terminal() => return DriverEnd::Detached,
                    Ok(_) => {}
                    Err(_) => return DriverEnd::Interrupted,
                }
                while let Some(job) = receive.recv().await {
                    let result = if matches!(job.request.command(), Command::Cancel { .. }) {
                        live.finish_cancelled().await
                    } else {
                        live.continue_operation(&driver.caller, &job.request).await
                    };
                    let refused = matches!(
                        &result,
                        Err(Error::AwaitingHuman
                            | Error::Conflict
                            | Error::Busy
                            | Error::Transition)
                    );
                    if result.is_err() && !refused {
                        let _ = live.control().quarantine();
                    }
                    let detached = result
                        .as_ref()
                        .is_ok_and(|outcome| outcome.status.terminal());
                    let revoked = !driver.control.authority.live.load(Ordering::Acquire);
                    let _ = job.reply.send(result.map(|_| ()));
                    if detached {
                        return DriverEnd::Detached;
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
        self.stopping.store(true, Ordering::Release);
        let _ = self.control.quarantine();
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
            if self.stopping.load(Ordering::Acquire) || self.business_ended.load(Ordering::Acquire)
            {
                break;
            }
            wait.await;
        }
        let result = self.join_and_stop().await;
        *self.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
        self.finished.store(true, Ordering::Release);
        self.stopped.notify_waiters();
        // Failure leaves this exact body/Engine/Controller in positive custody.
        // There is no automatic retry, new native proof or business activation.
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
            body.engine = None;
            return Ok(());
        }
        self.stopping.store(true, Ordering::Release);
        let _ = self.control.quarantine();
        // All resources remain inside the registered entry across this await.
        // Stopping alone is not Detached and never releases this registration.
        self.control
            .stop_retained_runtime(body.engine.clone())
            .await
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
