//! Retained native producers. Acquired epochs never perform an initial drive;
//! the trusted local epoch1 entry is private and explicitly separate.
use super::{
    facade::{Caller, Integration, OperationView},
    interaction::DecisionResult,
    live::LiveController,
    marked_owner::Owner,
    request::{Command, Request},
};
use crate::{Error, Result, engine::Outcome};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};

struct Job {
    caller: Caller,
    request: Request,
    reply: oneshot::Sender<Result<Outcome>>,
}
pub(super) struct Attached {
    pub(super) owner: Arc<Owner>,
    commands: mpsc::Sender<Job>,
    receive: Arc<Mutex<Option<mpsc::Receiver<Job>>>>,
    #[cfg(target_os = "linux")]
    initial: bool,
    #[cfg(target_os = "linux")]
    initial_started: std::sync::atomic::AtomicBool,
}
impl Attached {
    pub(super) fn new(owner: Arc<Owner>) -> Arc<Self> {
        Self::create(owner, false)
    }
    #[cfg(target_os = "linux")]
    pub(super) fn new_initial(owner: Arc<Owner>) -> Result<Arc<Self>> {
        if owner.control().authority.epoch != 1 {
            return Err(Error::PermissionDenied);
        }
        Ok(Self::create(owner, true))
    }
    fn create(owner: Arc<Owner>, _initial: bool) -> Arc<Self> {
        let (commands, receive) = mpsc::channel(8);
        Arc::new(Self {
            owner,
            commands,
            receive: Arc::new(Mutex::new(Some(receive))),
            #[cfg(target_os = "linux")]
            initial: _initial,
            #[cfg(target_os = "linux")]
            initial_started: std::sync::atomic::AtomicBool::new(false),
        })
    }
    pub(super) async fn start(&self) -> Result<()> {
        let receive = self.receive.clone();
        let control = self.owner.control();
        // The receiver stays positively owned if preparation returns an error;
        // only the actually admitted producer takes it after Engine setup.
        self.owner
            .start_producer(Arc::new(|_| Ok(())), None, move |live, _| {
                let receive = receive
                    .lock()
                    .map_err(|_| Error::Storage)
                    .and_then(|mut value| value.take().ok_or(Error::Conflict));
                async move { run(live, control, receive?).await }
            })
            .await
    }
    pub(super) fn controller(self: &Arc<Self>) -> NativeController {
        NativeController {
            attached: self.clone(),
        }
    }
}

/// A local opaque lifetime, not a wire/controller constructor. Only explicit
/// Continue drives work; dropping this handle revokes its actual producer.
pub struct NativeController {
    attached: Arc<Attached>,
}
fn copy_actual_caller(caller: &Caller) -> Caller {
    Caller {
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        session: caller.session.clone(),
    }
}
impl NativeController {
    /// Distinct epoch1 path; acquired controllers still never drive_initial.
    #[cfg(target_os = "linux")]
    pub(super) async fn drive_initial(&self, caller: &Caller) -> Result<Outcome> {
        let owner = &self.attached.owner;
        let control = owner.control();
        if !self.attached.initial
            || control.authority.epoch != 1
            || caller.installation != control.authority.installation
            || caller.principal != control.authority.principal
            || caller.session != control.authority.session
        {
            return Err(Error::PermissionDenied);
        }
        if self
            .attached
            .initial_started
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(Error::Conflict);
        }
        struct InitialWait {
            owner: Arc<Owner>,
            completed: bool,
        }
        impl Drop for InitialWait {
            fn drop(&mut self) {
                if !self.completed {
                    self.owner.request_stop();
                }
            }
        }
        let mut custody = InitialWait {
            owner: owner.clone(),
            completed: false,
        };
        Integration::open(&control.path)?.snapshot(caller, &control.authority.operation)?;
        let commands = self.attached.receive.clone();
        let for_producer = control.clone();
        let (reply, receive) = oneshot::channel();
        owner
            .start_producer(Arc::new(|_| Ok(())), None, move |mut live, _| {
                let commands = commands
                    .lock()
                    .map_err(|_| Error::Storage)
                    .and_then(|mut value| value.take().ok_or(Error::Conflict));
                async move {
                    let commands = commands?;
                    let result = live.drive_initial().await;
                    let terminal = result
                        .as_ref()
                        .is_ok_and(|outcome| outcome.status.terminal());
                    let fatal = result.as_ref().err().is_some_and(|error| {
                        !matches!(
                            error,
                            Error::AwaitingHuman
                                | Error::Busy
                                | Error::Conflict
                                | Error::Transition
                                | Error::PermissionDenied
                        )
                    });
                    // Lost initial response cannot leave an unobserved new drive
                    // authority alive. The actual Owner joins and retires it.
                    if reply.send(result).is_err() {
                        return Err(Error::Busy);
                    }
                    if terminal {
                        return Ok(json!({"v":1,"producer":"native_initial_terminal"}));
                    }
                    if fatal {
                        return Err(Error::Busy);
                    }
                    run(live, for_producer, commands).await
                }
            })
            .await?;
        let outcome = match receive.await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => {
                // A delivered nonfatal initial result is not response loss.
                // The producer's fatal classification owns actual error cleanup.
                custody.completed = true;
                return Err(error);
            }
            Err(_) => return Err(Error::Busy),
        };
        if outcome.status.terminal() {
            owner.wait().await?;
        }
        Integration::open(&control.path)?.snapshot(caller, &control.authority.operation)?;
        custody.completed = true;
        Ok(outcome)
    }
    pub fn epoch(&self) -> u64 {
        self.attached.owner.control().authority.epoch
    }
    pub fn decide(&self, caller: &Caller, request: &Request) -> Result<DecisionResult> {
        self.attached.owner.control().decide(caller, request)
    }
    /// A durable answer on the original paused controller; never a drive.
    pub fn answer_question(
        &self,
        caller: &Caller,
        request: &Request,
    ) -> Result<super::QuestionReceipt> {
        self.attached
            .owner
            .control()
            .answer_question(caller, request)
    }
    pub async fn continue_operation(&self, caller: &Caller, request: &Request) -> Result<Outcome> {
        if !matches!(request.command(), Command::Continue { .. }) {
            return Err(Error::Transition);
        }
        self.submit(caller, request).await
    }
    /// Durable cancellation receipt only. Await close separately for native D.
    pub fn cancel(&self, caller: &Caller, request: &Request) -> Result<OperationView> {
        if !matches!(request.command(), Command::Cancel { .. }) {
            return Err(Error::Transition);
        }
        let view = self.attached.owner.control().cancel(caller, request)?;
        self.attached.owner.request_stop();
        Ok(view)
    }
    async fn submit(&self, caller: &Caller, request: &Request) -> Result<Outcome> {
        let control = self.attached.owner.control();
        control.check_queued_request(caller, request)?;
        let (reply, receive) = oneshot::channel();
        self.attached
            .commands
            .try_send(Job {
                // Preserve the provided authenticated identity; never execute a
                // foreign request as the owner captured during installation.
                caller: copy_actual_caller(caller),
                request: request.clone(),
                reply,
            })
            .map_err(|_| Error::Busy)?;
        // Only a genuinely queued local command incurs response-loss custody.
        // A delivered refusal is an observed result, not a cancellation trigger.
        #[cfg(target_os = "linux")]
        struct LocalReply {
            owner: Option<Arc<Owner>>,
            replied: bool,
        }
        #[cfg(target_os = "linux")]
        impl Drop for LocalReply {
            fn drop(&mut self) {
                if !self.replied {
                    if let Some(owner) = &self.owner {
                        owner.request_stop();
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        let mut waiting = LocalReply {
            owner: self.attached.initial.then(|| self.attached.owner.clone()),
            replied: false,
        };
        let response = receive.await;
        #[cfg(target_os = "linux")]
        {
            waiting.replied = response.is_ok();
        }
        let outcome = response.map_err(|_| Error::Busy)??;
        if outcome.status.terminal() {
            // Internal producer completion is not a public terminal receipt.
            // The actual Owner must join and finish native/Q/D first.
            self.attached.owner.wait().await?;
        }
        Integration::open(&control.path)?.snapshot(caller, &control.authority.operation)?;
        Ok(outcome)
    }
    /// Accepted lifetime cleanup only; this does not cancel business status.
    pub async fn close(&self) -> Result<()> {
        self.attached.owner.close_once().await
    }
    pub fn released(&self) -> bool {
        self.attached.owner.released()
    }
}
impl Drop for NativeController {
    fn drop(&mut self) {
        self.attached.owner.request_stop();
    }
}
async fn run(
    mut live: LiveController,
    control: super::control::Control,
    mut receive: mpsc::Receiver<Job>,
) -> Result<Value> {
    // This queue never drives initial work. Acquired construction starts
    // Paused; the local initial path enters only after its sole initial result.
    // An empty command queue cannot grant an automatic Continue.
    while let Some(job) = receive.recv().await {
        if let Err(error) = control.check_queued_request(&job.caller, &job.request) {
            let _ = job.reply.send(Err(error));
            continue;
        }
        let result = live.continue_operation(&job.caller, &job.request).await;
        let terminal = result
            .as_ref()
            .is_ok_and(|outcome| outcome.status.terminal());
        let fatal = result.as_ref().err().is_some_and(|error| {
            !matches!(
                error,
                Error::AwaitingHuman
                    | Error::Busy
                    | Error::Conflict
                    | Error::Transition
                    | Error::PermissionDenied
            )
        });
        let _ = job.reply.send(result);
        if terminal {
            return Ok(json!({"v":1,"producer":"native_acquired_terminal"}));
        }
        if fatal {
            return Err(Error::Busy);
        }
    }
    Err(Error::Busy)
}
