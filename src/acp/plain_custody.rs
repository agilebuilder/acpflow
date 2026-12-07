//! Retained, purpose-bound plain ACP connection. A stopped task is not Closed.
use super::{EventSink, Session, callback_scope::Scope, diagnostic::Diagnostic};
use crate::{
    Error, Result,
    agent_process::plain_custody::{PlainIo, PlainOwner, PlainTransportRead, PlainTransportWrite},
    definition::{Node, Permission, Runtime},
    integration::{
        facade::{Caller, Integration},
        guard::WriteFence,
    },
};
use std::{
    collections::BTreeMap,
    future::Future,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

type Streams = (PlainTransportWrite, PlainTransportRead);
#[derive(Default)]
struct Worker {
    started: bool,
    handle: Option<tokio::task::JoinHandle<()>>,
    joined: Option<bool>,
}
pub(crate) struct Context {
    pub runtime: Runtime,
    pub workspace: PathBuf,
    pub deny: Vec<String>,
    pub permission: Permission,
    pub scope: Arc<Scope>,
    pub write_fence: WriteFence,
    pub questions: bool,
    pub nonce: String,
    pub fingerprint: String,
    pub stop: CancellationToken,
    pub stopped: CancellationToken,
    pub dead: Arc<AtomicBool>,
    owner: Arc<PlainOwner>,
    streams: Mutex<Option<Streams>>,
    worker: tokio::sync::Mutex<Worker>,
    cleanup: tokio::sync::Mutex<()>,
    diagnostic: Mutex<Option<Diagnostic>>,
    sink: EventSink,
    retiring: AtomicBool,
    closed: AtomicBool,
    exit_attempted: AtomicBool,
}
fn registry() -> &'static Mutex<BTreeMap<String, Arc<Context>>> {
    static VALUE: OnceLock<Mutex<BTreeMap<String, Arc<Context>>>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
}
impl Context {
    fn register(
        integration: &Integration,
        caller: &Caller,
        owner: Arc<PlainOwner>,
        sink: EventSink,
    ) -> Result<Arc<Self>> {
        if !owner.matches_controller(integration)? {
            return Err(Error::PermissionDenied);
        }
        let request = owner.request();
        let metadata = integration.plain_request_metadata(
            caller,
            &request.origin.operation_id,
            &request.origin.physical_node_id,
            &request.nonce,
        )?;
        if crate::event::canonical_encode(metadata.wire_metadata())?
            != crate::event::canonical_encode(request)?
        {
            return Err(Error::Conflict);
        }
        let flow = integration.store.flow(&request.origin.birth_flow_id)?;
        let node = integration.store.node(&request.origin.physical_node_id)?;
        let agent = flow
            .definition
            .definition
            .nodes
            .iter()
            .find_map(|value| match value {
                Node::Agent(agent) if agent.id == node.node_id && agent.secrets.is_empty() => {
                    Some(agent)
                }
                _ => None,
            })
            .ok_or(Error::PermissionDenied)?;
        let permission = match (&agent.permission, &flow.definition.execution_policy) {
            (Permission::AutoApprove, _) => Permission::AutoApprove,
            (Permission::RequireApproval, _) => Permission::RequireApproval,
            (_, Some(policy))
                if policy.permission_policy == crate::permission::PermissionPolicy::Auto =>
            {
                Permission::AutoApprove
            }
            (_, Some(_)) => Permission::RequireApproval,
            _ => Permission::Inherit,
        };
        owner.scope().while_open(|| Ok(()))?;
        let authority = integration
            .store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::PermissionDenied)?;
        let context = Arc::new(Self {
            runtime: request.execution_runtime.clone(),
            workspace: PathBuf::from(&request.execution_workspace),
            deny: agent.workdir_policy.deny.clone(),
            fingerprint: crate::event::canonical_encode(&(
                "plain-custody-acp/v1",
                request,
                &permission,
                &agent.workdir_policy.deny,
            ))?,
            permission,
            scope: owner.scope(),
            write_fence: WriteFence {
                authority: authority.clone(),
                path: integration.store.database_path().to_owned(),
            },
            questions: authority.questions,
            nonce: request.nonce.clone(),
            stop: CancellationToken::new(),
            stopped: CancellationToken::new(),
            dead: Arc::new(AtomicBool::new(false)),
            owner,
            streams: Mutex::default(),
            worker: tokio::sync::Mutex::default(),
            cleanup: tokio::sync::Mutex::new(()),
            diagnostic: Mutex::default(),
            sink,
            retiring: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            exit_attempted: AtomicBool::new(false),
        });
        let mut retained = registry().lock().map_err(|_| Error::Storage)?;
        if retained.contains_key(&context.nonce) {
            return Err(Error::Conflict);
        }
        retained.insert(context.nonce.clone(), context.clone());
        Ok(context)
    }
    async fn launch(&self, integration: &mut Integration, caller: &Caller) -> Result<()> {
        // Owner and Context are already strongly registered at this first await.
        let io = PlainIo::prepare().await?;
        if self.retiring.load(Ordering::Acquire) {
            return Err(Error::AgentCancelled);
        }
        self.owner.start_with_io(integration, caller, io)?;
        self.owner.record_owned(integration)?;
        let permit = self
            .owner
            .authorize(integration, caller)?
            .ok_or(Error::Transition)?;
        self.owner.send(integration, caller, permit)?;
        let streams = self.owner.take_transport(integration, caller)?;
        let mut retained = self.streams.lock().map_err(|_| Error::Storage)?;
        if self.retiring.load(Ordering::Acquire) {
            return Err(Error::AgentCancelled);
        }
        *retained = Some(streams);
        Ok(())
    }
    pub(crate) async fn wait_helper(&self) -> Result<()> {
        self.owner.wait_helper().await
    }
    pub(crate) fn pid(&self) -> Result<u32> {
        self.owner.pid()
    }
    pub(crate) fn take_streams(&self) -> Result<Streams> {
        if self.retiring.load(Ordering::Acquire) {
            return Err(Error::AgentCancelled);
        }
        self.streams
            .lock()
            .map_err(|_| Error::Storage)?
            .take()
            .ok_or(Error::Transition)
    }
    pub(crate) fn start_worker(
        &self,
        future: impl Future<Output = ()> + Send + 'static,
    ) -> Result<()> {
        // No await between creation and publication of the actual JoinHandle.
        // A rejected, unpolled future owns/drops its streams, never a lost task.
        let mut worker = self.worker.try_lock().map_err(|_| Error::Busy)?;
        if worker.started || self.retiring.load(Ordering::Acquire) {
            return Err(Error::Transition);
        }
        worker.started = true;
        worker.handle = Some(tokio::spawn(future));
        Ok(())
    }
    pub(super) fn finished(&self, diagnostic: Diagnostic) -> Result<()> {
        let recorded = self
            .diagnostic
            .lock()
            .map(|mut value| {
                *value = Some(diagnostic);
            })
            .map_err(|_| Error::Storage);
        // Stop is legal inside the worker; joining/draining/Closed is not.
        self.retiring.store(true, Ordering::Release);
        self.stop.cancel();
        let stopped = self.owner.stop_origin();
        recorded?;
        stopped
    }
    pub(crate) async fn stop_and_join(&self) -> Result<()> {
        self.retiring.store(true, Ordering::Release);
        self.stop.cancel();
        let stopped = self.owner.stop_origin();
        let joined = self.join_worker().await;
        stopped?;
        joined
    }
    async fn join_worker(&self) -> Result<()> {
        let mut worker = self.worker.lock().await;
        if let Some(joined) = worker.joined {
            return if joined { Ok(()) } else { Err(Error::Storage) };
        }
        if let Some(handle) = worker.handle.as_mut() {
            // Borrow the retained handle: caller cancellation cannot detach it.
            let result = tokio::time::timeout(Duration::from_secs(30), handle)
                .await
                .map_err(|_| Error::Busy)?;
            worker.joined = Some(result.is_ok());
            worker.handle.take();
            self.dead.store(true, Ordering::Release);
            self.stopped.cancel();
            if result.is_err() {
                return Err(Error::Storage);
            }
        }
        Ok(())
    }
    async fn retire(&self, integration: &mut Integration) -> Result<()> {
        if !self.owner.matches_controller(integration)? {
            return Err(Error::PermissionDenied);
        }
        let _cleanup = self.cleanup.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        self.stop_and_join().await?;
        // Unused leased endpoints must die before asking Scope for a receipt.
        self.streams.lock().map_err(|_| Error::Storage)?.take();
        self.owner.retire_origin(integration).await?;
        if let Some(diagnostic) = self.diagnostic.lock().map_err(|_| Error::Storage)?.as_ref()
            && !self.exit_attempted.swap(true, Ordering::AcqRel)
        {
            super::client::emit_exit(true, self.owner.pid()?, diagnostic, &self.sink);
        }
        registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .remove(&self.nonce);
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}
impl Integration {
    /// Trusted Rust connection on an actual known-Started adopted owner only.
    /// No public marked Start, deserialized receipt or empty Secret grant.
    pub async fn connect_plain_agent(
        &mut self,
        caller: &Caller,
        owner: Arc<PlainOwner>,
        sink: EventSink,
        slots: Arc<tokio::sync::Semaphore>,
    ) -> Result<Arc<Session>> {
        let context = Context::register(self, caller, owner, sink.clone())?;
        let result = async {
            context.launch(self, caller).await?;
            super::client::spawn_plain_custody(context.clone(), sink, slots).await
        }
        .await;
        match result {
            Ok(session) if !context.stop.is_cancelled() => Ok(Arc::new(session)),
            Ok(_) => {
                let _ = context.retire(self).await;
                Err(Error::AgentCancelled)
            }
            Err(error) => {
                let _ = context.retire(self).await;
                Err(error)
            }
        }
    }
    /// Includes initialization cancelled before return and sessions never pooled.
    /// This is a result-bearing cleanup, not an operation-wide quarantine.
    pub async fn retire_plain_agent_connections(&mut self) -> Result<()> {
        // Validate the private controller capability even when no contexts exist.
        let owners = PlainOwner::retained(self)?;
        let all = registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut contexts = Vec::new();
        for context in all {
            if context.owner.matches_controller(self)? {
                contexts.push(context);
            }
        }
        let mut failure = None;
        // Stop the whole selected set before joining/draining any one origin.
        for context in &contexts {
            context.retiring.store(true, Ordering::Release);
            context.stop.cancel();
            if let Err(error) = context.owner.stop_origin() {
                failure.get_or_insert(error);
            }
        }
        for context in contexts {
            if let Err(error) = context.retire(self).await {
                failure.get_or_insert(error);
            }
        }
        for owner in owners {
            // Never bypass a failed/unfinished supervisor with direct retirement.
            let supervised = registry()
                .lock()
                .map_err(|_| Error::Storage)?
                .contains_key(&owner.request().nonce);
            if !supervised && let Err(error) = owner.retire_origin(self).await {
                failure.get_or_insert(error);
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
