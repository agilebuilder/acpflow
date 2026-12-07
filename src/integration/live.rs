//! One still-authorized controller with explicit, in-process continuation.
//! Retaining this object is not detach, attach, load or crash recovery.
use super::{
    control::{Control, DrivePhase},
    facade::{Caller, Controller, Integration, OperationView},
    request::{Command, Request},
};
use crate::{
    Error, Result,
    engine::{Engine, Outcome},
    state::FlowStatus,
    store::Store,
};
use std::{path::Path, sync::Arc};

pub struct LiveController {
    controller: Controller,
    engine: Arc<Engine>,
    initial_called: bool,
    permission_queue: Option<tokio::sync::mpsc::Receiver<crate::permission::HostRequest>>,
}
impl Controller {
    /// Preserve this Engine/pool through business-approval waits. Work does not
    /// start until drive_initial, and a decision alone never resumes it.
    pub fn into_live(
        mut self,
        caller: &Caller,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
    ) -> Result<LiveController> {
        let view = identity(&self, caller, self.operation_id(), self.epoch())?;
        let api = Integration::open(&self.path)?;
        let profile = api.catalog_profile(caller, &view.workflow, &view.revision)?;
        if !matches!(
            profile.as_str(),
            "approval_v1" | "permission_v1" | "interactive_v1"
        ) {
            return Err(Error::PermissionDenied);
        }
        let (host, permission_queue) =
            if matches!(profile.as_str(), "permission_v1" | "interactive_v1") {
                let (sender, receive) = tokio::sync::mpsc::channel(8);
                (
                    Some(
                        Arc::new(PendingHost(sender)) as Arc<dyn crate::permission::PermissionHost>
                    ),
                    Some(receive),
                )
            } else {
                (None, None)
            };
        let engine = self.make_engine_with_host(observer, worker, host)?;
        Ok(LiveController {
            controller: self,
            engine,
            initial_called: false,
            permission_queue,
        })
    }
}
fn identity(
    controller: &Controller,
    caller: &Caller,
    operation: &str,
    epoch: u64,
) -> Result<OperationView> {
    let a = &controller.authority;
    if operation != a.operation
        || caller.installation != a.installation
        || caller.principal != a.principal
        || caller.session != a.session
    {
        return Err(Error::PermissionDenied);
    }
    if epoch != a.epoch {
        return Err(Error::Conflict);
    }
    let view = Integration::open(&controller.path)?.inspect(caller, operation)?;
    if view.controller_epoch != epoch {
        return Err(Error::Conflict);
    }
    Ok(view)
}
impl LiveController {
    /// Keep the runtime alive independently before its owning driver is spawned.
    pub(crate) fn retained_engine(&self) -> Arc<Engine> {
        self.engine.clone()
    }
    pub(crate) fn paused(&self) -> bool {
        self.controller
            .engine
            .lock()
            .is_ok_and(|state| state.phase == DrivePhase::Paused)
    }
    pub fn control(&self) -> Control {
        self.controller.control()
    }
    pub fn operation_id(&self) -> &str {
        self.controller.operation_id()
    }
    pub fn flow_id(&self) -> &str {
        self.controller.flow_id()
    }
    pub async fn drive_initial(&mut self) -> Result<Outcome> {
        if self.initial_called {
            return Err(Error::Busy);
        }
        self.initial_called = true;
        self.run().await
    }
    /// Resume only a decided, current approval or finish an already terminal
    /// cancellation. Every resulting Engine write retains the same epoch guard.
    pub async fn continue_operation(
        &mut self,
        caller: &Caller,
        request: &Request,
    ) -> Result<Outcome> {
        let Command::Continue {
            operation_id,
            controller_epoch,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        let view = identity(&self.controller, caller, operation_id, *controller_epoch)?;
        if !self.initial_called {
            return Err(Error::Busy);
        }
        {
            let mut binding = self.controller.engine.lock().map_err(|_| Error::Storage)?;
            if binding.phase == DrivePhase::Closed {
                if !view.status.terminal() {
                    return Err(Error::Corrupt);
                }
                let store = Store::open_existing_integration(&self.controller.path)?;
                return Ok(Outcome {
                    id: view.flow_id.clone(),
                    status: view.status,
                    output: store.flow_output(&view.flow_id)?,
                });
            }
            if binding.phase != DrivePhase::Paused {
                return Err(Error::Busy);
            }
            let mut store = self.controller.open_store()?;
            let question = store.consistent_read(|store| {
                crate::recovery::scan(store)?;
                let flow = store.flow(self.flow_id())?;
                if flow.status.terminal() {
                    return Ok(None);
                }
                if flow.status != FlowStatus::Running {
                    return Err(Error::AwaitingHuman);
                }
                let node = flow.current_node_ids.first().ok_or(Error::Corrupt)?;
                if self.controller.authority.questions
                    && let Some(id) = store.answered_question(node)?
                {
                    return Ok(Some(id));
                }
                let pending = store.node_request(node)?.ok_or(Error::Transition)?;
                if !matches!(pending.kind.as_str(), "approval" | "permission")
                    || (pending.kind == "permission" && !self.controller.authority.tool_permissions)
                    || pending.status != "decided"
                    || pending.attempt != store.node(node)?.attempt
                {
                    return Err(Error::Transition);
                }
                Ok(None)
            })?;
            if let Some(id) = question {
                store
                    .resume_question(&id, &self.engine.question_known_for_flow(self.flow_id())?)?;
            }
            super::conversation::accept_continue(&mut store, &self.controller.authority)?;
            binding.phase = DrivePhase::Driving;
        }
        self.run().await
    }
    /// Owner cleanup after an explicit durable cancellation during a wait.
    /// This does not turn an observer/transport loss into cancellation.
    pub async fn finish_cancelled(&mut self) -> Result<Outcome> {
        {
            let mut binding = self.controller.engine.lock().map_err(|_| Error::Storage)?;
            if binding.phase != DrivePhase::Paused {
                return Err(Error::Busy);
            }
            if self.controller.open_store()?.flow(self.flow_id())?.status != FlowStatus::Cancelled {
                return Err(Error::Transition);
            }
            binding.phase = DrivePhase::Driving;
        }
        self.run().await
    }
    async fn run(&mut self) -> Result<Outcome> {
        // Hints carry no decision authority; the authenticated durable view is
        // reread by the outer broker. Drain bounded stale hints at each yield.
        if let Some(queue) = &mut self.permission_queue {
            while queue.try_recv().is_ok() {}
        }
        let outcome = self.engine.drive(self.flow_id()).await;
        if let Some(queue) = &mut self.permission_queue {
            while queue.try_recv().is_ok() {}
        }
        match &outcome {
            Ok(o) if o.status.terminal() => {
                if let Err(error) = self
                    .controller
                    .finish_owned_terminal(self.engine.clone())
                    .await
                {
                    self.uncertain();
                    return Err(error);
                }
                self.controller
                    .engine
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .phase = DrivePhase::Closed;
            }
            Ok(o) if o.status == FlowStatus::WaitingHuman => {
                self.controller
                    .engine
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .phase = DrivePhase::Paused;
            }
            _ => {
                self.uncertain();
                self.engine.shutdown().await;
            }
        }
        outcome
    }
    fn uncertain(&self) {
        if let Ok(mut state) = self.controller.engine.lock() {
            state.phase = DrivePhase::Uncertain;
        }
        let _ = self.control().quarantine();
    }
}
impl Drop for LiveController {
    fn drop(&mut self) {
        // Unknown cleanup is retained as unavailable; no Detached/OS lock
        // release or resurrected authority is inferred from this drop.
        let _ = self.control().quarantine();
    }
}

struct PendingHost(tokio::sync::mpsc::Sender<crate::permission::HostRequest>);
impl crate::permission::PermissionHost for PendingHost {
    fn request(&self, request: crate::permission::HostRequest) -> crate::permission::HostFuture {
        let id = request.request_id.clone();
        let queued = self.0.try_send(request).map_err(|_| Error::Busy);
        Box::pin(async move {
            queued?;
            Ok(crate::permission::HostReply {
                request_id: id,
                decision: crate::permission::HostDecision::Pending,
            })
        })
    }
}
