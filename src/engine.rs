mod fan_out;
#[cfg(test)]
#[path = "../tests/support/independent_renew_parent.rs"]
mod independent_renew_parent;

#[cfg(test)]
#[path = "../tests/support/independent_startup_admission.rs"]
mod independent_startup_admission;

#[cfg(test)]
#[path = "../tests/support/independent_active_cancel_engine.rs"]
mod independent_active_cancel_engine;

#[cfg(all(test, windows))]
#[path = "../tests/support/independent_active_cancel_lifecycle.rs"]
mod independent_active_cancel_lifecycle;

use crate::{
    Error, Result,
    acp::{EventSink, Pool, SessionReady},
    definition::{AgentNode, LoadedDefinition, Node},
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    event::{self, Event, NewEvent},
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::{NodeInstance, Store},
    template,
    workspace::Workspace,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

/// Receives committed, redacted events in sequence order. Do not reenter Store.
pub type Observer = Arc<dyn Fn(&Event) -> Result<()> + Send + Sync>;
struct State {
    store: Mutex<Store>,
    observer: Observer,
    #[cfg(feature = "test-hooks")]
    code_trace: Option<Arc<crate::code::diagnostics::Trace>>,
    #[cfg(all(windows, feature = "test-hooks"))]
    vm_progress: Option<Arc<crate::code::vm_progress::Capture>>,
}
#[derive(Clone, Copy)]
enum CodeOperation {
    Snapshot,
    Reserve,
    Own,
    Settle,
    CancelStatus,
}
#[cfg(feature = "test-hooks")]
impl CodeOperation {
    fn diagnostic(self) -> crate::code::diagnostics::Operation {
        use crate::code::diagnostics::Operation;
        match self {
            Self::Snapshot => Operation::Snapshot,
            Self::Reserve => Operation::Reserve,
            Self::Own => Operation::Own,
            Self::Settle => Operation::Settle,
            Self::CancelStatus => Operation::CancelStatus,
        }
    }
}
struct CodeJournal {
    state: Arc<State>,
    id: String,
    local_stop: CancellationToken,
    flow_id: String,
    startup_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}
struct CodeCancellation(CancellationToken);
impl Drop for CodeCancellation {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
impl crate::code::supervisor::Journal for CodeJournal {
    #[cfg(feature = "test-hooks")]
    fn worker_created(&mut self) -> Result<()> {
        fault_hook("code-worker-created", &self.id);
        Ok(())
    }
    fn lifetime_path(&self, nonce: &str) -> Result<Option<std::path::PathBuf>> {
        self.state.read_code(CodeOperation::Snapshot, |store| {
            store.code_lifetime_path(nonce).map(Some)
        })
    }
    fn begin_with_lifetime(
        &mut self,
        nonce: &str,
        lifetime: Option<&crate::code::lifetime::Identity>,
    ) -> Result<Vec<crate::code::ledger::Slice>> {
        let lifetime = lifetime.ok_or(Error::Corrupt)?.clone();
        let slices = self.state.write_code(CodeOperation::Reserve, |store| {
            store.start_code_episode(&self.id, nonce, lifetime)
        })?;
        fault_hook("code-episode-started", &self.id);
        Ok(slices)
    }
    fn finish(
        &mut self,
        finish: crate::code::supervisor::EpisodeFinish,
    ) -> Result<crate::code::CodeResult<Value>> {
        if finish.result.is_ok() {
            fault_hook("code-success-reaped-before-close", &self.id);
        }
        fault_hook("code-reaped-before-close", &self.id);
        if matches!(finish.result, Err(crate::code::CodeError::Cancelled))
            && self.local_stop.is_cancelled()
            && self.state.read_code(CodeOperation::CancelStatus, |store| {
                store.flow_status(&self.flow_id)
            })? == FlowStatus::Running
        {
            // A dropped driver abandons its candidate; it does not request a
            // business cancellation. Its reaped episode is conservatively
            // recovered, and this abandoned task never dispatches again.
            let _ = self.state.write_code(CodeOperation::Settle, |store| {
                store.recover_code_episode(&self.id)
            })?;
            return Err(crate::code::CodeError::Cancelled.into());
        }
        self.state.write_code(CodeOperation::Settle, |store| {
            store.close_code_episode(&self.id, &finish.nonce, finish.elapsed_ms, finish.result)
        })
    }
    fn snapshot(&self) -> Result<crate::code::ledger::Ledger> {
        self.state.read_code(CodeOperation::Snapshot, |store| {
            store.code_ledger(&self.id)?.ok_or(Error::Corrupt)
        })
    }
    fn reserve(&mut self, nonce: &str) -> Result<crate::code::ledger::Slice> {
        let slice = self.state.write_code(CodeOperation::Reserve, |store| {
            store.reserve_code(&self.id, nonce)
        })?;
        fault_hook("code-slice-reserved", &self.id);
        Ok(slice)
    }
    fn own(&mut self, identity: crate::code::ledger::WorkerIdentity) -> Result<()> {
        self.state.write_code(CodeOperation::Own, |store| {
            store.own_code(&self.id, identity)
        })?;
        fault_hook("code-worker-owned", &self.id);
        Ok(())
    }
    fn settle(&mut self, seq: u64, milliseconds: u64, reaped: bool) -> Result<()> {
        self.state.write_code(CodeOperation::Settle, |store| {
            store.settle_code(&self.id, seq, milliseconds, reaped)
        })
    }
    fn renew_window(
        &mut self,
        nonce: &str,
        expired: &[crate::code::ledger::Slice],
    ) -> Result<crate::code::CodeResult<Option<crate::code::ledger::Slice>>> {
        let result = self.state.write_code(CodeOperation::Reserve, |store| {
            store.renew_code_window(&self.id, nonce, expired)
        })?;
        if matches!(result, Ok(Some(_))) {
            fault_hook("code-slice-reserved", &self.id);
        }
        Ok(result)
    }
    fn dispatched(&mut self) -> Result<()> {
        // Do not retain admission across a hook, callback or VM execution.
        drop(self.startup_permit.take());
        fault_hook("code-payload-dispatched", &self.id);
        Ok(())
    }
    #[cfg(feature = "test-hooks")]
    fn after_reaped_settlement(&mut self) -> Result<()> {
        fault_hook("code-finalization-check", &self.id);
        Ok(())
    }
}
impl State {
    fn poll_active_code_cancelled(
        &self,
        flow_id: &str,
        local_stop: &CancellationToken,
    ) -> Result<bool> {
        if local_stop.is_cancelled() {
            return Ok(true);
        }
        // A skipped advisory read is not proof of Running and grants no work.
        Ok(self.try_code_cancelled(flow_id)?.unwrap_or(false))
    }
    /// None means the advisory durable read was not obtained. It never
    /// authorizes work: start/renew/close retain their transactional checks.
    fn try_code_cancelled(&self, flow_id: &str) -> Result<Option<bool>> {
        #[cfg(feature = "test-hooks")]
        let span = self
            .code_trace
            .as_ref()
            .map(|trace| trace.span(crate::code::diagnostics::Operation::CancelStatus));
        let store = match self.store.try_lock() {
            Ok(store) => store,
            Err(std::sync::TryLockError::WouldBlock) => {
                #[cfg(feature = "test-hooks")]
                if let Some(span) = &span {
                    span.point(crate::code::diagnostics::Point::TryReadBusy, 0, 0);
                }
                return Ok(None);
            }
            Err(std::sync::TryLockError::Poisoned(poison)) => {
                // A poisoned acquisition still owns a guard until dropped.
                #[cfg(feature = "test-hooks")]
                if let Some(span) = &span {
                    span.point(crate::code::diagnostics::Point::Acquired, 0, 0);
                }
                drop(poison);
                #[cfg(feature = "test-hooks")]
                if let Some(span) = &span {
                    span.point(crate::code::diagnostics::Point::Released, 0, 0);
                }
                return Err(Error::Corrupt);
            }
        };
        #[cfg(feature = "test-hooks")]
        if let Some(span) = &span {
            span.point(crate::code::diagnostics::Point::Acquired, 0, 0);
            span.point(crate::code::diagnostics::Point::OperationBegin, 0, 0);
        }
        let result = store
            .flow_status(flow_id)
            .map(|status| status != FlowStatus::Running);
        #[cfg(feature = "test-hooks")]
        if let Some(span) = &span {
            span.point(
                crate::code::diagnostics::Point::OperationEnd,
                u64::from(result.is_ok()),
                0,
            );
        }
        drop(store);
        #[cfg(feature = "test-hooks")]
        if let Some(span) = &span {
            span.point(
                crate::code::diagnostics::Point::Released,
                u64::from(result.is_ok()),
                0,
            );
        }
        result.map(Some)
    }
    fn confirm_code_exit(
        &self,
        ledger: &crate::code::ledger::Ledger,
    ) -> Result<Option<crate::code::lifetime::Guard>> {
        let episode = ledger.episode.as_ref().ok_or(Error::Corrupt)?;
        if let Some(owner) = &ledger.owner {
            crate::code::confirm_worker_exit(owner)?;
        }
        if let Some(identity) = &episode.lifetime {
            let path = self.read_code(CodeOperation::Snapshot, |store| {
                store.code_lifetime_path(&episode.nonce)
            })?;
            return crate::code::lifetime::confirm(&path, identity).map(Some);
        }
        // Old incomplete v5 candidates have no lifetime evidence. A known exact
        // owner may still be reaped; no owner remains an explicit refusal.
        if ledger.owner.is_none() {
            return Err(crate::code::CodeError::Worker.into());
        }
        Ok(None)
    }
    fn read_code<T>(
        &self,
        _kind: CodeOperation,
        operation: impl FnOnce(&Store) -> Result<T>,
    ) -> Result<T> {
        #[cfg(feature = "test-hooks")]
        if let Some(trace) = &self.code_trace {
            use crate::code::diagnostics::Point;
            let span = trace.span(_kind.diagnostic());
            let store = self.store.lock().unwrap();
            span.point(Point::Acquired, 0, 0);
            span.point(Point::OperationBegin, 0, 0);
            let result = operation(&store);
            span.point(Point::OperationEnd, u64::from(result.is_ok()), 0);
            drop(store);
            span.point(Point::Released, u64::from(result.is_ok()), 0);
            return result;
        }
        operation(&self.store.lock().unwrap())
    }
    fn write_code<T>(
        &self,
        _kind: CodeOperation,
        operation: impl FnOnce(&mut Store) -> Result<T>,
    ) -> Result<T> {
        #[cfg(feature = "test-hooks")]
        if let Some(trace) = &self.code_trace {
            use crate::code::diagnostics::Point;
            let span = trace.span(_kind.diagnostic());
            let mut store = self.store.lock().unwrap();
            span.point(Point::Acquired, 0, 0);
            let result = (|| {
                let before = store.latest_sequence()?;
                span.point(Point::LatestSequence, 0, 0);
                span.point(Point::OperationBegin, 0, 0);
                let result = {
                    let _context = span.scope();
                    operation(&mut store)
                };
                span.point(Point::OperationEnd, u64::from(result.is_ok()), 0);
                let result = result?;
                let events = store.events_after(before);
                span.point(Point::EventsRead, u64::from(events.is_ok()), 0);
                let events = events?;
                let count = events.len() as u64;
                let observed = (|| {
                    for event in events {
                        (self.observer)(&event)?;
                    }
                    Ok::<(), Error>(())
                })();
                span.point(Point::ObserverEnd, u64::from(observed.is_ok()), count);
                observed?;
                Ok(result)
            })();
            drop(store);
            span.point(Point::Released, u64::from(result.is_ok()), 0);
            return result;
        }
        self.write(operation)
    }
    fn write<T>(&self, operation: impl FnOnce(&mut Store) -> Result<T>) -> Result<T> {
        let mut store = self.store.lock().unwrap();
        let before = store.latest_sequence()?;
        let result = operation(&mut store)?;
        for event in store.events_after(before)? {
            (self.observer)(&event)?;
        }
        Ok(result)
    }
}
#[derive(Clone)]
pub struct Engine {
    state: Arc<State>,
    pool: Pool,
    active: Arc<Mutex<BTreeMap<String, CancellationToken>>>,
    policy: crate::permission::ExecutionPolicy,
    host: Option<Arc<dyn crate::permission::PermissionHost>>,
    host_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    code_provider: Arc<dyn crate::code::SecretProvider>,
    code_worker: std::path::PathBuf,
    code_slots: Arc<tokio::sync::Semaphore>,
    code_startup: Arc<tokio::sync::Semaphore>,
}
pub struct Outcome {
    pub id: String,
    pub status: FlowStatus,
    pub output: Option<Envelope>,
}
impl Engine {
    pub fn new(store: Store, observer: Observer) -> Self {
        Self {
            state: Arc::new(State {
                store: Mutex::new(store),
                observer,
                #[cfg(feature = "test-hooks")]
                code_trace: None,
                #[cfg(all(windows, feature = "test-hooks"))]
                vm_progress: None,
            }),
            pool: Pool::default(),
            active: Arc::new(Mutex::new(BTreeMap::new())),
            policy: crate::permission::ExecutionPolicy::default(),
            host: None,
            host_tasks: Arc::new(Mutex::new(Vec::new())),
            code_provider: Arc::new(crate::code::DenySecrets),
            code_worker: std::env::current_exe()
                .ok()
                .and_then(|p| {
                    p.parent().map(|p| {
                        p.join(if cfg!(windows) {
                            "acpflow-code-worker.exe"
                        } else {
                            "acpflow-code-worker"
                        })
                    })
                })
                .unwrap_or_default(),
            code_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            code_startup: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
    pub fn with_policy(mut self, policy: crate::permission::ExecutionPolicy) -> Self {
        self.policy = policy;
        self
    }
    pub fn with_host(mut self, host: Arc<dyn crate::permission::PermissionHost>) -> Self {
        self.host = Some(host);
        self
    }
    pub fn with_secret_provider(mut self, provider: Arc<dyn crate::code::SecretProvider>) -> Self {
        self.code_provider = provider;
        self
    }
    pub fn with_code_worker(mut self, path: impl AsRef<Path>) -> Self {
        self.code_worker = path.as_ref().into();
        self
    }
    /// Numeric diagnostics only. Configure before any task shares this State.
    #[cfg(feature = "test-hooks")]
    pub fn with_code_trace(mut self, trace: Arc<crate::code::diagnostics::Trace>) -> Result<Self> {
        Arc::get_mut(&mut self.state)
            .ok_or(Error::Configuration)?
            .code_trace = Some(trace);
        Ok(self)
    }
    #[cfg(all(windows, feature = "test-hooks"))]
    pub fn with_code_vm_progress(
        mut self,
        capture: Arc<crate::code::vm_progress::Capture>,
    ) -> Result<Self> {
        Arc::get_mut(&mut self.state)
            .ok_or(Error::Configuration)?
            .vm_progress = Some(capture);
        Ok(self)
    }
    pub fn with_code_concurrency(mut self, capacity: usize) -> Result<Self> {
        if !(1..=16).contains(&capacity) {
            return Err(Error::Definition("code concurrency must be 1..16".into()));
        }
        self.code_slots = Arc::new(tokio::sync::Semaphore::new(capacity));
        Ok(self)
    }
    pub fn create(
        &self,
        id: &str,
        definition: &LoadedDefinition,
        input: &Value,
        workspace: &Path,
    ) -> Result<()> {
        definition.validate_input(input)?;
        std::fs::create_dir_all(workspace).map_err(|_| Error::Workspace)?;
        let workspace = dunce::canonicalize(workspace).map_err(|_| Error::Workspace)?;
        self.state.write(|store| {
            store.create_flow_with_policy(
                id,
                definition,
                input,
                &workspace,
                Some(self.policy.clone()),
            )
        })?;
        Ok(())
    }
    pub fn cancel(&self, id: &str) -> Result<()> {
        self.state
            .write(|store| store.terminate(id, FlowStatus::Cancelled, "external_cancel"))?;
        let descendants = self.state.store.lock().unwrap().descendant_flows(id)?;
        for child in &descendants {
            self.state
                .write(|store| store.terminate(child, FlowStatus::Cancelled, "parent_cancel"))?;
        }
        let active = self.active.lock().unwrap();
        for flow in std::iter::once(id).chain(descendants.iter().map(String::as_str)) {
            if let Some(token) = active.get(flow) {
                token.cancel();
            }
        }
        Ok(())
    }
    pub async fn shutdown(&self) {
        let tasks = std::mem::take(&mut *self.host_tasks.lock().unwrap());
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        self.pool.shutdown().await;
    }
    pub fn drive<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Outcome>> + Send + 'a>> {
        Box::pin(async move {
            if self
                .state
                .store
                .lock()
                .unwrap()
                .fan_out_parent(id)?
                .is_some()
            {
                return Err(Error::Transition);
            }
            self.drive_inner(id).await
        })
    }
    fn drive_child<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Outcome>> + Send + 'a>> {
        Box::pin(self.drive_inner(id))
    }
    async fn drive_inner(&self, id: &str) -> Result<Outcome> {
        let drive_lock = Arc::new(self.state.store.lock().unwrap().lock_flow(id)?);
        {
            let store = self.state.store.lock().unwrap();
            crate::recovery::scan(&store)?;
        }
        let token = CancellationToken::new();
        self.active.lock().unwrap().insert(id.into(), token.clone());
        let _registration = Registration {
            active: self.active.clone(),
            id: id.into(),
        };
        loop {
            let flow = self.state.store.lock().unwrap().flow(id)?;
            if flow.status.terminal() {
                self.close_terminal_code_episodes(id, &drive_lock).await?;
                return self.outcome(id);
            }
            if flow.status == FlowStatus::WaitingHuman {
                let coordinator = flow
                    .current_node_ids
                    .first()
                    .map(|id| self.state.store.lock().unwrap().node(id))
                    .transpose()?;
                if let Some(coordinator) = coordinator.filter(|n| n.status==NodeStatus::Running && flow.definition.definition.nodes.iter().any(|d|matches!(d,Node::Agent(a) if a.id==n.node_id && a.fan_out.is_some()))) {
                self.state.write(|store|store.fan_out_waiting(&coordinator,false))?;
                continue;
            }
            }
            if matches!(
                flow.status,
                FlowStatus::WaitingHuman | FlowStatus::WaitingSignal
            ) {
                return Ok(Outcome {
                    id: id.into(),
                    status: flow.status,
                    output: None,
                });
            }
            let node_id = flow.current_node_ids.first().ok_or(Error::Corrupt)?;
            let mut instance = self.state.store.lock().unwrap().node(node_id)?;
            let definition = LoadedDefinition::from_frozen_audit(flow.definition.clone())?;
            let node = definition
                .definition
                .nodes
                .iter()
                .find(|n| n.id() == instance.node_id)
                .ok_or(Error::Corrupt)?;
            let action =
                crate::recovery::node_action(&self.state.store.lock().unwrap(), &instance)?;
            if matches!(action, crate::recovery::RecoveryAction::Advance { .. }) {
                self.advance(&definition, node, &instance)?;
                continue;
            }
            if instance.status == NodeStatus::Failed {
                let limit = match node {
                    Node::Agent(a) => a.limits.retry.max_attempts,
                    _ => 1,
                };
                if instance.error_class == Some(ErrorClass::Transient) && instance.attempt < limit {
                    self.state
                        .write(|store| store.retry_node(&instance.id, limit))?;
                    continue;
                }
                self.state.write(|store| {
                    store.terminate(id, FlowStatus::Failed, "node_failure_exhausted")
                })?;
                continue;
            }
            let recovering = instance.status == NodeStatus::Running;
            if instance.status == NodeStatus::Pending {
                self.retry_wait(&instance, &token).await?;
                if self.state.store.lock().unwrap().flow(id)?.status != FlowStatus::Running {
                    continue;
                }
                let input = match self.input(&definition, node, &instance, &flow.input) {
                    Ok(input) => input,
                    Err(error @ (Error::Corrupt | Error::Storage)) => return Err(error),
                    Err(_) => {
                        self.state.write(|store| {
                            store.terminate(id, FlowStatus::Failed, "input_resolution")
                        })?;
                        continue;
                    }
                };
                let started = self
                    .state
                    .write(|store| store.start_node(&instance.id, &input))?;
                if !started.drive {
                    continue;
                }
                instance = self.state.store.lock().unwrap().node(&instance.id)?;
            }
            if instance.status != NodeStatus::Running {
                return Err(Error::Transition);
            }
            let result = match node {
                Node::Code(code) => {
                    self.code(
                        &definition,
                        code,
                        &instance,
                        token.clone(),
                        drive_lock.clone(),
                    )
                    .await
                }
                Node::Approval(_) => {
                    let stored_request = self
                        .state
                        .store
                        .lock()
                        .unwrap()
                        .node_request(&instance.id)?;
                    let request = match stored_request {
                        Some(request) => request,
                        None => self.state.write(|store| {
                            store.request_human(
                                &instance.id,
                                "approval",
                                &json!({"body":instance.input_snapshot}),
                            )
                        })?,
                    };
                    if request.status == "pending" {
                        continue;
                    }
                    if request.status != "decided" {
                        return Err(Error::Corrupt);
                    }
                    let approved = request.approved.ok_or(Error::Corrupt)?;
                    let mut metadata = meta(&instance);
                    metadata.finished_at = request.decided_at.ok_or(Error::Corrupt)?;
                    let mut envelope = Envelope::normalize(
                        metadata,
                        String::new(),
                        StopReason::EndTurn,
                        zero_usage(),
                        None,
                    )?;
                    envelope.structured = json!({"decision":if approved {"approved"} else {"rejected"},"approved":approved,"request_id":request.request_id});
                    envelope.structured_provenance = Some("human_input".into());
                    Ok(envelope)
                }
                Node::Agent(agent) if agent.fan_out.is_some() => {
                    self.fan_out(&definition, agent, &instance, token.clone())
                        .await
                }
                Node::Agent(agent) => {
                    let execution = self.agent(
                        &definition,
                        agent,
                        &instance,
                        &flow.workspace,
                        recovering,
                        token.clone(),
                    );
                    tokio::pin!(execution);
                    loop {
                        tokio::select! {
                            result=&mut execution=>break result,
                            _=tokio::time::sleep(Duration::from_millis(100))=>{
                                if self.state.store.lock().unwrap().flow(id)?.status.terminal(){token.cancel();}
                            }
                        }
                    }
                }
                Node::Gate(gate) => {
                    let outputs = self.state.store.lock().unwrap().scoped_outputs(&instance)?;
                    let input = self.state.store.lock().unwrap().scoped_input(&instance)?;
                    definition
                        .route_scoped(gate, &outputs, Some(&input))
                        .and_then(|decision| {
                            let mut envelope = Envelope::normalize(
                                meta(&instance),
                                String::new(),
                                StopReason::EndTurn,
                                zero_usage(),
                                None,
                            )?;
                            envelope.structured =
                                serde_json::to_value(decision).map_err(|_| Error::Storage)?;
                            Ok(envelope)
                        })
                }
            };
            if matches!(node, Node::Code(_))
                && self.state.store.lock().unwrap().node(&instance.id)?.status
                    != NodeStatus::Running
            {
                // The code journal already committed the node outcome together
                // with its ledger; never recreate a different output timestamp.
                continue;
            }
            if self.state.store.lock().unwrap().flow(id)?.status != FlowStatus::Running {
                continue;
            }
            match result {
                Err(Error::AwaitingHuman) if matches!(node, Node::Agent(a) if a.fan_out.is_some()) =>
                {
                    self.state
                        .write(|store| store.fan_out_waiting(&instance, true))?;
                    return Ok(Outcome {
                        id: id.into(),
                        status: FlowStatus::WaitingHuman,
                        output: None,
                    });
                }
                Err(Error::AwaitingHuman) => continue,
                Ok(envelope) => {
                    self.state
                        .write(|store| store.complete_node(&instance.id, &envelope))?;
                    if matches!(node, Node::Gate(_)) {
                        fault_hook("gate-complete", &instance.node_id);
                    }
                }
                Err(error) => {
                    if matches!(node, Node::Code(_)) {
                        if self
                            .state
                            .store
                            .lock()
                            .unwrap()
                            .code_ledger(&instance.id)?
                            .is_some_and(|l| l.episode.is_some())
                        {
                            return Err(error);
                        }
                        let machine = match error {
                            Error::Code(reason) => reason,
                            Error::Storage | Error::Corrupt | Error::Conflict => {
                                return Err(error);
                            }
                            _ => crate::code::CodeError::Worker,
                        };
                        self.state
                            .write(|store| store.fail_code(&instance.id, machine))?;
                        continue;
                    }
                    let class = match error {
                        Error::Agent | Error::AgentTimeout => ErrorClass::Transient,
                        Error::Storage | Error::Corrupt | Error::Conflict => return Err(error),
                        _ => ErrorClass::Permanent,
                    };
                    let code = match error {
                        Error::MissingFallback => "missing_fallback",
                        Error::AgentTimeout => "timeout",
                        Error::AgentCancelled => "cancelled",
                        Error::Agent => "agent_connection",
                        _ => "contract",
                    };
                    self.state
                        .write(|store| store.fail_node(&instance.id, class, code))?;
                }
            }
        }
    }
    fn input(
        &self,
        definition: &LoadedDefinition,
        node: &Node,
        instance: &NodeInstance,
        _input: &Value,
    ) -> Result<String> {
        if let Some(input) = &instance.input_snapshot {
            return Ok(input.clone());
        }
        let outputs = self.state.store.lock().unwrap().scoped_outputs(instance)?;
        let scoped_input = self.state.store.lock().unwrap().scoped_input(instance)?;
        let input = &scoped_input;
        match node {
            Node::Code(code) => {
                let value = if code.input.source == "flow.input" {
                    Some(input.clone())
                } else {
                    let reference = template::output_ref(&code.input.source)?;
                    outputs
                        .get(&reference.node_id)
                        .map(Envelope::as_value)
                        .transpose()?
                };
                let frozen = match value {
                    Some(value) => {
                        let flow = self
                            .state
                            .store
                            .lock()
                            .unwrap()
                            .flow(&instance.flow_instance_id)?;
                        crate::code::frozen::FrozenInputs::prepare(
                            code,
                            value,
                            &flow.workspace,
                            self.code_provider.as_ref(),
                        )
                    }
                    None => crate::code::frozen::FrozenInputs::failed(
                        code,
                        crate::code::CodeError::InputMissing,
                    ),
                };
                event::encode(&frozen)
            }
            Node::Agent(agent) => {
                let values = outputs
                    .iter()
                    .map(|(id, e)| Ok((id.clone(), e.as_value()?)))
                    .collect::<Result<_>>()?;
                if agent.fan_out.is_some() {
                    return match crate::fan_out::FrozenBatch::prepare(
                        agent,
                        &template::Context {
                            flow_input: input,
                            completed: &values,
                        },
                    ) {
                        Ok(input) => Ok(input),
                        Err(Error::Template) => crate::fan_out::FrozenBatch::failed(),
                        Err(error) => Err(error),
                    };
                }
                definition.prepare_input(
                    agent,
                    &template::Context {
                        flow_input: input,
                        completed: &values,
                    },
                )
            }
            Node::Gate(gate) => {
                if gate.input.source == "flow.input" {
                    return event::encode(input);
                }
                let reference = template::output_ref(&gate.input.source)?;
                let upstream = outputs
                    .get(&reference.node_id)
                    .ok_or(Error::MissingOutput)?
                    .as_value()?;
                event::encode(
                    &template::lookup(&upstream, &reference.fields)
                        .cloned()
                        .unwrap_or(Value::Null),
                )
            }
            Node::Approval(approval) => {
                let values = outputs
                    .iter()
                    .map(|(id, e)| Ok((id.clone(), e.as_value()?)))
                    .collect::<Result<_>>()?;
                template::render(
                    &approval.input.template,
                    &template::Context {
                        flow_input: input,
                        completed: &values,
                    },
                )
            }
        }
    }
    async fn retry_wait(&self, node: &NodeInstance, cancel: &CancellationToken) -> Result<()> {
        if node.attempt == 1 {
            return Ok(());
        }
        let scheduled = self
            .state
            .store
            .lock()
            .unwrap()
            .events(Some(&node.flow_instance_id))?
            .into_iter()
            .rev()
            .find(|e| {
                e.kind == "RetryScheduled"
                    && e.node_instance_id.as_deref() == Some(&node.id)
                    && e.payload["next_attempt"] == node.attempt
            })
            .ok_or(Error::Corrupt)?;
        let delay = remaining(
            &format!("{}s", 1u64 << (node.attempt - 1).min(5)),
            &scheduled.ts,
        )?;
        let wait = tokio::time::sleep(delay);
        tokio::pin!(wait);
        loop {
            tokio::select! {
                _=&mut wait=>break,
                _=cancel.cancelled()=>break,
                _=tokio::time::sleep(Duration::from_millis(100))=>{if self.state.store.lock().unwrap().flow(&node.flow_instance_id)?.status.terminal(){break;}}
            }
        }
        Ok(())
    }
    fn advance(
        &self,
        definition: &LoadedDefinition,
        node: &Node,
        instance: &NodeInstance,
    ) -> Result<()> {
        if let Some(action) = self.state.write(|store| store.advance_loop(instance))? {
            match action {
                crate::loop_region::LoopAdvance::Continue => return Ok(()),
                crate::loop_region::LoopAdvance::Route(id) => {
                    let edge = definition
                        .definition
                        .edges
                        .iter()
                        .find(|e| e.id == id && e.from == instance.node_id)
                        .ok_or(Error::Corrupt)?;
                    self.state.write(|store| {
                        store.advance(&instance.id, &edge.to, json!({"loop_edge":id}))
                    })?;
                    return Ok(());
                }
            }
        }
        let envelope = instance.output_envelope.as_ref().ok_or(Error::Corrupt)?;
        let (edge, decision) = match node {
            Node::Agent(_) | Node::Code(_) => (
                definition
                    .definition
                    .edges
                    .iter()
                    .find(|e| e.from == instance.node_id)
                    .ok_or(Error::Corrupt)?,
                json!({"sequential":true}),
            ),
            Node::Gate(_) => {
                let id = envelope.structured["edge"].as_str().ok_or(Error::Corrupt)?;
                (
                    definition
                        .definition
                        .edges
                        .iter()
                        .find(|e| e.id == id && e.from == instance.node_id)
                        .ok_or(Error::Corrupt)?,
                    envelope.structured.clone(),
                )
            }
            Node::Approval(approval) => {
                let selected = if envelope.structured["approved"]
                    .as_bool()
                    .ok_or(Error::Corrupt)?
                {
                    &approval.approve_edge
                } else {
                    &approval.reject_edge
                };
                (
                    definition
                        .definition
                        .edges
                        .iter()
                        .find(|e| &e.id == selected && e.from == instance.node_id)
                        .ok_or(Error::Corrupt)?,
                    json!({"approval":envelope.structured["decision"],"request_id":envelope.structured["request_id"]}),
                )
            }
        };
        self.state
            .write(|store| store.advance(&instance.id, &edge.to, decision))?;
        Ok(())
    }
    fn outcome(&self, id: &str) -> Result<Outcome> {
        let store = self.state.store.lock().unwrap();
        let flow = store.flow(id)?;
        let agents: Vec<_> = flow
            .definition
            .definition
            .nodes
            .iter()
            .filter_map(|n| match n {
                Node::Agent(a) => Some(a.id.as_str()),
                Node::Code(c) => Some(c.id.as_str()),
                _ => None,
            })
            .collect();
        let mut output = None;
        for event in store
            .events(Some(id))?
            .iter()
            .rev()
            .filter(|e| e.kind == "NodeComplete" && e.payload["_engine_audit_only"] != true)
        {
            if let Some(id) = &event.node_instance_id {
                let node = store.node(id)?;
                let is_approval = flow
                    .definition
                    .definition
                    .nodes
                    .iter()
                    .any(|n| matches!(n,Node::Approval(a) if a.id==node.node_id));
                if agents.contains(&node.node_id.as_str()) {
                    output = node.output_envelope;
                    break;
                }
                if is_approval && output.is_none() {
                    output = node.output_envelope;
                }
            }
        }
        if flow.status == FlowStatus::Succeeded && output.is_none() {
            return Err(Error::Corrupt);
        }
        Ok(Outcome {
            id: id.into(),
            status: flow.status,
            output,
        })
    }
    async fn close_terminal_code_episodes(
        &self,
        flow_id: &str,
        drive_lock: &Arc<crate::store::DriverLock>,
    ) -> Result<()> {
        let ids = self
            .state
            .store
            .lock()
            .unwrap()
            .nodes(flow_id)?
            .into_iter()
            .map(|n| n.id)
            .collect::<Vec<_>>();
        for id in ids {
            let ledger = self.state.store.lock().unwrap().code_ledger(&id)?;
            if let Some(ledger) = ledger
                && ledger.episode.is_some()
            {
                let state = self.state.clone();
                let drive_lock = drive_lock.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let _drive_lock = drive_lock;
                    let _lifetime = state.confirm_code_exit(&ledger)?;
                    let _ = state.write(|store| store.recover_code_episode(&id))?;
                    Ok(())
                })
                .await
                .map_err(|_| Error::Code(crate::code::CodeError::Worker))??;
            }
        }
        Ok(())
    }
    async fn code(
        &self,
        definition: &LoadedDefinition,
        code: &crate::definition::CodeNode,
        node: &NodeInstance,
        cancel: CancellationToken,
        drive_lock: Arc<crate::store::DriverLock>,
    ) -> Result<Envelope> {
        let cancel = cancel.child_token();
        let _cancellation = CodeCancellation(cancel.clone());
        let frozen: crate::code::frozen::FrozenInputs =
            event::decode(node.input_snapshot.as_deref().ok_or(Error::Corrupt)?)?;
        frozen.validate(code)?;
        if let Some(error) = frozen.preparation_error {
            return Err(error.into());
        }
        loop {
            let permit = tokio::select! {
                permit=self.code_slots.clone().acquire_owned()=>permit.map_err(|_|Error::Code(crate::code::CodeError::Worker))?,
                _=cancel.cancelled()=>return Err(crate::code::CodeError::Cancelled.into()),
            };
            // No worker or execution clock exists while admission is queued.
            // Always acquire the ordinary pool before this startup-only gate.
            let startup_permit = tokio::select! {
                permit=self.code_startup.clone().acquire_owned()=>permit.map_err(|_|Error::Code(crate::code::CodeError::Worker))?,
                _=cancel.cancelled()=>return Err(crate::code::CodeError::Cancelled.into()),
            };
            let state = self.state.clone();
            let id = node.id.clone();
            let flow_id = node.flow_instance_id.clone();
            let worker = self.code_worker.clone();
            let provider = self.code_provider.clone();
            let source = code.code.clone();
            let schema = definition.schemas.get(&code.id).map(|s| s.snapshot.clone());
            let frozen = frozen.clone();
            let episode_cancel = cancel.clone();
            let dispatch_lock = drive_lock.clone();
            let result =
                tokio::task::spawn_blocking(move || -> Result<crate::code::CodeResult<Value>> {
                    let _dispatch_lock = dispatch_lock;
                    let _permit = permit;
                    if episode_cancel.is_cancelled()
                        || state.read_code(CodeOperation::CancelStatus, |store| {
                            store.flow_status(&flow_id)
                        })? != FlowStatus::Running
                    {
                        return Ok(Err(crate::code::CodeError::Cancelled));
                    }
                    state.write(|store| store.initialize_code(&id))?;
                    let previous = state.read_code(CodeOperation::Snapshot, |store| {
                        store.code_ledger(&id)?.ok_or(Error::Corrupt)
                    })?;
                    if previous.episode.is_some() {
                        let _lifetime = state.confirm_code_exit(&previous)?;
                        let recovered = state.write(|store| store.recover_code_episode(&id))?;
                        if !matches!(recovered, Err(crate::code::CodeError::LeaseLost)) {
                            return Ok(recovered);
                        }
                    }
                    fault_hook("code-before-dispatch", &id);
                    let secrets =
                        crate::code::resolve_secrets(&frozen.secret_refs, provider.as_ref())?;
                    let request = crate::code::supervisor::Request {
                        source,
                        input: frozen.input,
                        secrets,
                        artifacts: frozen
                            .artifacts
                            .into_iter()
                            .map(|(name, a)| (name, a.content))
                            .collect(),
                        limits: frozen.limits,
                    };
                    let mut journal = CodeJournal {
                        state: state.clone(),
                        id: id.clone(),
                        local_stop: episode_cancel.clone(),
                        flow_id: flow_id.clone(),
                        startup_permit: Some(startup_permit),
                    };
                    let supervisor = crate::code::supervisor::Supervisor::new(worker);
                    #[cfg(feature = "test-hooks")]
                    let supervisor = match &state.code_trace {
                        Some(trace) => supervisor.with_trace(trace.clone()),
                        None => supervisor,
                    };
                    #[cfg(all(windows, feature = "test-hooks"))]
                    let supervisor = match &state.vm_progress {
                        Some(capture) => supervisor.with_vm_progress(capture.clone()),
                        None => supervisor,
                    };
                    let active_state = state.clone();
                    let active_flow = flow_id.clone();
                    let active_cancel = episode_cancel.clone();
                    let supervisor = supervisor.with_active_cancel_poll(move || {
                        // Busy is an unobserved sample, not proof of Running.
                        // Durable authorization and final cancellation remain
                        // guarded by the existing journal transactions.
                        active_state.poll_active_code_cancelled(&active_flow, &active_cancel)
                    });
                    let result = supervisor.execute_episode_with_schema(
                        request,
                        schema,
                        &mut journal,
                        || {
                            Ok(episode_cancel.is_cancelled()
                                || state.read_code(CodeOperation::CancelStatus, |store| {
                                    store.flow_status(&flow_id)
                                })? != FlowStatus::Running)
                        },
                    )?;
                    fault_hook("code-after-settlement", &id);
                    Ok(result)
                })
                .await
                .map_err(|_| Error::Code(crate::code::CodeError::Worker))??;
            match result {
                Err(crate::code::CodeError::LeaseLost) => continue,
                Err(error) => return Err(error.into()),
                Ok(_) => {
                    return self
                        .state
                        .store
                        .lock()
                        .unwrap()
                        .node(&node.id)?
                        .output_envelope
                        .ok_or(Error::Corrupt);
                }
            }
        }
    }
    async fn agent(
        &self,
        definition: &LoadedDefinition,
        agent: &AgentNode,
        node: &NodeInstance,
        workspace: &Path,
        recovering: bool,
        cancel: CancellationToken,
    ) -> Result<Envelope> {
        let runtime = definition
            .runtimes
            .get(&agent.runtime)
            .ok_or(Error::Configuration)?;
        let flow = self
            .state
            .store
            .lock()
            .unwrap()
            .flow(&node.flow_instance_id)?;
        let policy = flow.definition.execution_policy.clone();
        let transport_permission = match (&agent.permission, &policy) {
            (crate::definition::Permission::AutoApprove, _) => {
                crate::definition::Permission::AutoApprove
            }
            (crate::definition::Permission::RequireApproval, _) => {
                crate::definition::Permission::RequireApproval
            }
            (_, Some(p)) if p.permission_policy == crate::permission::PermissionPolicy::Auto => {
                crate::definition::Permission::AutoApprove
            }
            (_, Some(_)) => crate::definition::Permission::RequireApproval,
            _ => crate::definition::Permission::Inherit,
        };
        let pending = self.state.store.lock().unwrap().node_request(&node.id)?;
        if let Some(request) = &pending
            && request.status == "decided"
        {
            if request.approved == Some(false) {
                return Err(Error::PermissionDenied);
            }
            self.state.write(|store| store.resume_human(request))?;
        }
        let grant = if node.region_id.is_some() {
            self.state.write(|store| store.loop_session_grant(node))?
        } else {
            crate::loop_region::Grant {
                affinity: node.id.clone(),
                hint: node.resume_token.clone(),
                reset: false,
                transferred: false,
            }
        };
        if grant.reset {
            self.pool.close_key((&agent.runtime, &grant.affinity)).await;
        }
        let use_resume = recovering || grant.transferred;
        let sink = self.sink(node, workspace, &agent.workdir_policy.deny)?;
        sink(
            "usage_update",
            json!({"usage":Usage::default(),"source":"pending_turn"}),
        )?;
        let state = self.state.clone();
        let instance = node.id.clone();
        let flow_id = node.flow_instance_id.clone();
        let ready: SessionReady = Arc::new(move |id| {
            state.write(|store| {
                if store.flow(&flow_id)?.status != FlowStatus::Running {
                    return Err(Error::AgentCancelled);
                }
                let generation = store.latest_sequence()? as u64 + 1;
                let outcome = store.set_session(&instance, id, generation)?;
                if store.flow(&flow_id)?.status != FlowStatus::Running {
                    return Err(Error::AgentCancelled);
                }
                Ok(outcome)
            })?;
            Ok(())
        });
        let timeout = humantime::parse_duration(&agent.limits.timeout)
            .map_err(|_| Error::Configuration)?
            .saturating_sub(self.state.store.lock().unwrap().active_elapsed(&node.id)?);
        if timeout.is_zero() {
            return Err(Error::AgentTimeout);
        }
        let started = tokio::time::Instant::now();
        let operation = async {
            let session = loop {
                match self
                    .pool
                    .get_or_spawn(
                        (&agent.runtime, &grant.affinity),
                        runtime,
                        workspace,
                        &agent.workdir_policy.deny,
                        &transport_permission,
                        sink.clone(),
                    )
                    .await
                {
                    Ok(session) => break session,
                    Err(Error::Busy) => tokio::time::sleep(Duration::from_millis(50)).await,
                    Err(error) => return Err(error),
                }
            };
            let mut input = node.input_snapshot.clone().ok_or(Error::Corrupt)?;
            let result = session
                .open(
                    if use_resume {
                        grant.hint.as_deref()
                    } else {
                        None
                    },
                    sink.clone(),
                    ready.clone(),
                )
                .await;
            match result {
                Ok(_) => {}
                Err(Error::SessionUnavailable) => {
                    sink(
                        "recovery",
                        json!({"strategy":"rebuild","attempt":node.attempt}),
                    )?;
                    session.open(None, sink.clone(), ready).await?;
                    if let Some(iteration) = node.iteration {
                        let round = self
                            .state
                            .store
                            .lock()
                            .unwrap()
                            .loop_round(node)?
                            .ok_or(Error::Corrupt)?;
                        let previous = if iteration > 1 {
                            Some(&round.input)
                        } else {
                            None
                        };
                        input.push_str("\n<!-- acpflow-loop-rebuild:v1 -->\n");
                        input.push_str(
                            &json!({"iteration":iteration,"previous_envelope":previous})
                                .to_string(),
                        );
                        sink(
                            "recovery_summary",
                            json!({"loop_iteration":iteration,"loop_input_hash":event::digest(event::encode(&round.input)?.as_bytes()),"input_hash":event::digest(node.input_snapshot.as_deref().ok_or(Error::Corrupt)?.as_bytes())}),
                        )?;
                    }
                    if let Some(progress) = &node.progress_snapshot {
                        input.push_str(&progress.injection()?);
                        sink(
                            "recovery_summary",
                            json!({"summary":progress,"input_hash":event::digest(node.input_snapshot.as_deref().unwrap_or_default().as_bytes())}),
                        )?;
                    }
                }
                Err(e) => return Err(e),
            }
            if recovering {
                sink(
                    "recovery",
                    json!({"attempt":node.attempt,"same_attempt":true}),
                )?;
            }
            if pending.as_ref().is_some_and(|r| r.status == "decided") {
                input.push_str("\n<!-- acpflow-permission-continuation:v1 -->\n继续被冻结输入描述的任务。若仍需工具权限，请重新通过 ACP permission 请求提出，所有操作仍由协议权限策略判断。不要将本提示视为任何工具授权。\n");
            }
            if let Some(policy) = policy.clone() {
                session.set_permission_handler(
                    self.permission_handler(node, agent, policy, runtime, workspace)?,
                );
            }
            Ok((session, input))
        };
        let (session, input) = tokio::select! {
            result=operation=>result?,
            _=tokio::time::sleep(timeout)=>return Err(Error::AgentTimeout),
            _=cancel.cancelled()=>return Err(Error::AgentCancelled),
        };
        let turn = session
            .prompt(
                &input,
                sink,
                cancel,
                timeout.saturating_sub(started.elapsed()),
            )
            .await?;
        Envelope::normalize(
            meta(node),
            turn.text,
            turn.stop_reason,
            self.attempt_usage(node)?,
            definition.schemas.get(&agent.id),
        )
    }
    fn attempt_usage(&self, node: &NodeInstance) -> Result<Usage> {
        let events = self
            .state
            .store
            .lock()
            .unwrap()
            .events(Some(&node.flow_instance_id))?;
        let mut turns = BTreeMap::<String, Usage>::new();
        for entry in events.iter().filter(|e| {
            e.node_instance_id.as_deref() == Some(&node.id) && e.payload["attempt"] == node.attempt
        }) {
            if let Some(turn) = entry.payload["turn_id"].as_str() {
                if entry.kind == "prompt_dispatch" {
                    turns.entry(turn.into()).or_default();
                }
                if entry.kind == "usage_update"
                    && matches!(
                        entry.payload["source"].as_str(),
                        Some("prompt_response" | "interrupted_prompt")
                    )
                {
                    turns.insert(
                        turn.into(),
                        serde_json::from_value(entry.payload["usage"].clone())
                            .map_err(|_| Error::Corrupt)?,
                    );
                }
            }
        }
        let mut total = zero_usage();
        for turn in turns.values() {
            total.input_tokens = total
                .input_tokens
                .zip(turn.input_tokens)
                .and_then(|(a, b)| a.checked_add(b));
            total.output_tokens = total
                .output_tokens
                .zip(turn.output_tokens)
                .and_then(|(a, b)| a.checked_add(b));
            total.cache_read_tokens = total
                .cache_read_tokens
                .zip(turn.cache_read_tokens)
                .and_then(|(a, b)| a.checked_add(b));
            total.cache_write_tokens = total
                .cache_write_tokens
                .zip(turn.cache_write_tokens)
                .and_then(|(a, b)| a.checked_add(b));
        }
        if turns.is_empty() {
            return Err(Error::Corrupt);
        }
        Ok(total)
    }
    fn permission_handler(
        &self,
        node: &NodeInstance,
        agent: &AgentNode,
        policy: crate::permission::ExecutionPolicy,
        runtime: &crate::definition::Runtime,
        workspace: &Path,
    ) -> Result<crate::permission::PermissionHandler> {
        use crate::permission::{HostDecision, PermissionAction, PermissionPolicy};
        let effective = match agent.permission {
            crate::definition::Permission::AutoApprove => PermissionPolicy::Auto,
            crate::definition::Permission::RequireApproval => PermissionPolicy::Human,
            crate::definition::Permission::Inherit => policy.permission_policy,
        };
        let state = self.state.clone();
        let node = node.clone();
        let runtime_fingerprint =
            event::digest(event::canonical_encode(&(runtime, workspace))?.as_bytes());
        let host: Arc<dyn crate::permission::PermissionHost> = self
            .host
            .clone()
            .unwrap_or_else(|| Arc::new(crate::permission::MockHost(policy.simulated_host)));
        let host_tasks = self.host_tasks.clone();
        Ok(Arc::new(move |details| {
            if effective == PermissionPolicy::Auto {
                return Ok(PermissionAction::Allow);
            }
            let existing = state.store.lock().unwrap().node_request(&node.id)?;
            if let Some(request) = existing
                && request.status == "decided"
                && request.details == *details
            {
                if request.approved != Some(true) {
                    return Ok(PermissionAction::Deny);
                }
                state.write(|store| store.consume_permission(&request))?;
                return Ok(PermissionAction::Allow);
            }
            let request =
                state.write(|store| store.request_human(&node.id, "permission", details))?;
            if effective == PermissionPolicy::Host {
                let host_request = crate::permission::HostRequest {
                    version: 1,
                    request_id: request.request_id.clone(),
                    flow_instance_id: node.flow_instance_id.clone(),
                    node_instance_id: node.id.clone(),
                    runtime_fingerprint: runtime_fingerprint.clone(),
                    operation: details["kind"].as_str().unwrap_or("unknown").into(),
                    paths: details["paths"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect(),
                    option_kinds: details["option_kinds"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect(),
                };
                let state = state.clone();
                let host = host.clone();
                let node = node.clone();
                let task = tokio::spawn(async move {
                    let outcome =
                        tokio::time::timeout(Duration::from_secs(3), host.request(host_request))
                            .await;
                    let failure = match outcome {
                        Ok(Ok(reply)) if reply.request_id == request.request_id => {
                            if reply.decision != HostDecision::Pending {
                                let _ = state.write(|store| {
                                    store.decide_from_host(
                                        &node.id,
                                        &request.request_id,
                                        reply.decision == HostDecision::Approve,
                                    )
                                });
                            }
                            return;
                        }
                        Ok(Ok(_)) => "host_response_mismatch",
                        Ok(Err(_)) => "host_unavailable",
                        Err(_) => "host_timeout",
                    };
                    let _ = state.write(|store| {
                        store.record(NewEvent {
                            event_id: format!("{}:host-error", request.request_id),
                            flow_instance_id: node.flow_instance_id,
                            node_instance_id: Some(node.id),
                            kind: "host_permission_error".into(),
                            payload: json!({"request_id":request.request_id,"code":failure}),
                        })
                    });
                });
                let mut tasks = host_tasks.lock().unwrap();
                tasks.retain(|task| !task.is_finished());
                tasks.push(task);
            }
            Ok(PermissionAction::Suspend)
        }))
    }
    fn sink(&self, node: &NodeInstance, workspace: &Path, deny: &[String]) -> Result<EventSink> {
        let state = self.state.clone();
        let node = node.clone();
        let run = uuid::Uuid::new_v4().to_string();
        let counter = AtomicU64::new(0);
        let policy = Workspace::new(workspace, deny)?;
        let dispatched = std::sync::atomic::AtomicBool::new(false);
        Ok(Arc::new(move |kind, mut payload| {
            payload["attempt"] = json!(node.attempt);
            payload["turn_id"] = json!(run);
            let pause = kind == "session_update"
                && dispatched.load(Ordering::Acquire)
                && matches!(
                    payload
                        .pointer("/update/sessionUpdate")
                        .and_then(Value::as_str),
                    Some("agent_message_chunk" | "tool_call" | "tool_call_update")
                );
            let event = NewEvent {
                event_id: format!(
                    "{}:{}:{run}:{}",
                    node.id,
                    node.attempt,
                    counter.fetch_add(1, Ordering::Relaxed)
                ),
                flow_instance_id: node.flow_instance_id.clone(),
                node_instance_id: Some(node.id.clone()),
                kind: kind.into(),
                payload,
            };
            state.write(|store| {
                let current = store.node(&node.id)?;
                if (kind == "node_progress"
                    || (kind == "session_update" && dispatched.load(Ordering::Acquire)))
                    && current.status == NodeStatus::Running
                    && current.attempt == node.attempt
                {
                    let mut progress = current.progress_snapshot.unwrap_or_default();
                    if kind == "session_update" {
                        progress.update(&event.payload["update"], &policy);
                    }
                    store.record_progress(event, &progress)
                } else {
                    store.record(event)
                }
            })?;
            if kind == "prompt_dispatch" {
                dispatched.store(true, Ordering::Release);
            }
            if pause {
                fault_hook("agent-update", &node.node_id);
            }
            Ok(())
        }))
    }
}
struct Registration {
    active: Arc<Mutex<BTreeMap<String, CancellationToken>>>,
    id: String,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.active.lock().unwrap().remove(&self.id);
    }
}
fn meta(node: &NodeInstance) -> EnvelopeMeta {
    EnvelopeMeta {
        node_id: node.node_id.clone(),
        attempt: node.attempt,
        events_ref: format!(
            "eventlog://{}/{}/{}",
            node.flow_instance_id,
            node.event_node_key(),
            node.attempt
        ),
        started_at: node.started_at.clone().unwrap_or_default(),
        finished_at: event::timestamp(),
    }
}
fn zero_usage() -> Usage {
    Usage {
        input_tokens: Some(0),
        output_tokens: Some(0),
        cache_read_tokens: Some(0),
        cache_write_tokens: Some(0),
    }
}
fn remaining(limit: &str, started: &str) -> Result<Duration> {
    let duration = humantime::parse_duration(limit).map_err(|_| Error::Configuration)?;
    let start = started
        .trim_end_matches('Z')
        .parse::<f64>()
        .map_err(|_| Error::Corrupt)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Corrupt)?
        .as_secs_f64();
    Ok(duration.saturating_sub(Duration::from_secs_f64((now - start).max(0.0))))
}
pub(crate) fn fault_hook(boundary: &str, node: &str) {
    #[cfg(feature = "test-hooks")]
    if std::env::var("ACPFLOW_TEST_PAUSE").ok().as_deref() == Some(&format!("{boundary}:{node}")) {
        if let Some(path) = std::env::var_os("ACPFLOW_TEST_MARKER") {
            let _ = std::fs::write(path, b"paused");
        }
        loop {
            if std::env::var_os("ACPFLOW_TEST_RELEASE")
                .is_some_and(|path| Path::new(&path).exists())
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let _ = (boundary, node);
}
