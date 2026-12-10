//! A live controller with explicit initial or acquired continuation.
//! Construction never drives work; native recovery retains its separate gates.
use super::{
    control::{Control, DrivePhase},
    facade::{Caller, Controller, ControllerPhase, Integration, OperationView},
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
    resumed: bool,
    permission_queue: Option<tokio::sync::mpsc::Receiver<crate::permission::HostRequest>>,
    retained_owner: bool,
}
/// One original live question dispatch, never a serialized/cold recovery grant.
#[cfg(windows)]
pub(crate) struct RetainedQuestionContinue {
    engine: std::sync::Weak<Engine>,
    host: Arc<super::native::PlainAgentHost>,
    authority: Arc<super::guard::Authority>,
    database: std::path::PathBuf,
    request: String,
    binding: super::question_storage::ResumedQuestionBinding,
}
#[cfg(windows)]
impl RetainedQuestionContinue {
    pub(crate) fn verify(
        &self,
        engine: &Engine,
        host: &Arc<super::native::PlainAgentHost>,
        authority: &Arc<super::guard::Authority>,
        store: &Store,
        node: Option<&crate::store::NodeInstance>,
        known: &[String],
    ) -> Result<()> {
        let current = store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .clone();
        if !std::ptr::eq(self.engine.as_ptr(), engine)
            || self.engine.upgrade().is_none()
            || !Arc::ptr_eq(&self.host, host)
            || !Arc::ptr_eq(&self.authority, authority)
            || !current
                .as_ref()
                .is_some_and(|owner| Arc::ptr_eq(owner, authority))
            || !authority.live.load(std::sync::atomic::Ordering::Acquire)
            || self.database != store.database_path()
            || node.is_some_and(|node| !self.binding.matches_node(node))
            || store.resumed_question_binding(&self.request, known)? != self.binding
        {
            return Err(Error::PermissionDenied);
        }
        host.matches_store(store)?;
        host.matches_definition(&store.flow(&authority.flow)?.definition)
    }
}
impl Controller {
    /// Preserve this Engine/pool through business-approval waits. The initial
    /// owner uses drive_initial; an acquired owner needs explicit Continue.
    /// Construction and a decision alone never start or resume work.
    pub fn into_live(
        self,
        caller: &Caller,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
    ) -> Result<LiveController> {
        Self::into_live_held(&mut Some(self), caller, observer, worker)
    }
    /// A registered owner keeps its original Controller on preparation failure.
    /// Nothing is dispatched here; take it only after preparation succeeds.
    pub(crate) fn into_live_held(
        held: &mut Option<Self>,
        caller: &Caller,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
    ) -> Result<LiveController> {
        Self::into_live_held_inner(held, caller, observer, worker, None)
    }
    /// A registered owner supplies its real strong-Engine slot; no fallible
    /// preparation may consume its original Controller.
    pub(crate) fn into_live_retained_held(
        held: &mut Option<Self>,
        caller: &Caller,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
        engine_slot: &mut Option<Arc<Engine>>,
    ) -> Result<LiveController> {
        Self::into_live_held_inner(held, caller, observer, worker, Some(engine_slot))
    }
    fn into_live_held_inner(
        held: &mut Option<Self>,
        caller: &Caller,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
        engine_slot: Option<&mut Option<Arc<Engine>>>,
    ) -> Result<LiveController> {
        let controller = held.as_mut().ok_or(Error::Corrupt)?;
        let view = identity(
            controller,
            caller,
            controller.operation_id(),
            controller.epoch(),
        )?;
        let resumed = controller.authority.epoch > 1;
        if resumed {
            let store = controller.open_store()?;
            let owner =
                super::controller_history::read(&store.connection, controller.operation_id())?;
            if owner.epoch != controller.epoch()
                || owner.session != caller.session
                || owner.phase != ControllerPhase::Active
            {
                return Err(Error::PermissionDenied);
            }
        }
        let api = Integration::open(&controller.path)?;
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
        let engine = controller.make_engine_with_host(observer, worker, host)?;
        let retained_owner = engine_slot.is_some();
        if let Some(slot) = engine_slot {
            *slot = Some(engine.clone());
        }
        if resumed {
            // The old driver was proven stopped before acquisition. No new
            // driver has run: decisions may be recorded, but only an explicit
            // current-epoch Continue may start the newly constructed Engine.
            controller.engine.lock().map_err(|_| Error::Storage)?.phase = DrivePhase::Paused;
        }
        Ok(LiveController {
            controller: held.take().ok_or(Error::Corrupt)?,
            engine,
            initial_called: resumed,
            resumed,
            permission_queue,
            retained_owner,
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
    /// Explicitly resume a decided interaction or a fresh acquired Running
    /// checkpoint, or finish terminal cancellation under the same epoch guard.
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
                let pending = match store.node_request(node)? {
                    Some(pending) => pending,
                    // A freshly acquired Running checkpoint can be between
                    // nodes or before its first drive. It has no decision to
                    // consume, but still needs this explicit Continue request.
                    None if self.resumed => return Ok(None),
                    None => return Err(Error::Transition),
                };
                if !matches!(pending.kind.as_str(), "approval" | "permission")
                    || (pending.kind == "permission" && !self.controller.authority.tool_permissions)
                    || pending.status != "decided"
                    || pending.attempt != store.node(node)?.attempt
                {
                    return Err(Error::Transition);
                }
                Ok(None)
            })?;
            let known = if question.is_some() {
                self.engine.question_known_for_flow(self.flow_id())?
            } else {
                Vec::new()
            };
            if let Some(id) = &question {
                store.resume_question(id, &known)?;
            }
            super::conversation::accept_continue(&mut store, &self.controller.authority)?;
            #[cfg(windows)]
            if let Some(id) = question
                && self.retained_owner
                && self.engine.has_marked_question_host()
            {
                if self.resumed
                    || !binding
                        .engine
                        .as_ref()
                        .and_then(std::sync::Weak::upgrade)
                        .is_some_and(|engine| Arc::ptr_eq(&engine, &self.engine))
                {
                    return Err(Error::PermissionDenied);
                }
                let proof = RetainedQuestionContinue {
                    engine: Arc::downgrade(&self.engine),
                    host: self.controller.marked_owner_capability()?,
                    authority: self.controller.authority.clone(),
                    database: self.controller.path.clone(),
                    binding: store.resumed_question_binding(&id, &known)?,
                    request: id,
                };
                // Both existing durable operations returned known success.
                // This does not relock the binding mutex held by Continue.
                self.engine.install_marked_question_continue(proof)?;
            }
            self.resumed = false;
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
                if self.retained_owner {
                    // Business completion is not D. The actor joins this real
                    // task and completes retained Q/D before resource release.
                    self.controller
                        .engine
                        .lock()
                        .map_err(|_| Error::Storage)?
                        .phase = DrivePhase::Uncertain;
                    return outcome;
                }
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
        if self.retained_owner {
            self.control().revoke_callbacks();
        } else {
            let _ = self.control().quarantine();
        }
    }
}
impl Drop for LiveController {
    fn drop(&mut self) {
        // Unknown cleanup is retained as unavailable; no Detached/OS lock
        // release or resurrected authority is inferred from this drop.
        if self.retained_owner {
            self.control().revoke_callbacks();
        } else {
            let _ = self.control().quarantine();
        }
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
