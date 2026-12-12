//! One actual retained producer for an explicitly acquired native controller.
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
}
impl Attached {
    pub(super) fn new(owner: Arc<Owner>) -> Arc<Self> {
        let (commands, receive) = mpsc::channel(8);
        Arc::new(Self {
            owner,
            commands,
            receive: Arc::new(Mutex::new(Some(receive))),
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
    pub fn epoch(&self) -> u64 {
        self.attached.owner.control().authority.epoch
    }
    pub fn decide(&self, caller: &Caller, request: &Request) -> Result<DecisionResult> {
        self.attached.owner.control().decide(caller, request)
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
        let outcome = receive.await.map_err(|_| Error::Busy)??;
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
    // Acquired construction verified epoch>1 and installed Paused. There is
    // deliberately no drive_initial here, including on an empty command queue.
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
