//! Production VM transport. The registry retains original native ownership
//! until confirmed closure, including cancellation and uncertain cleanup.
use super::{
    callback_scope::Scope,
    macos_send::{DeferredAgentValues, MacSendGate, PrivacyGuard},
};
use crate::{
    Error, Result,
    agent_process::{
        Accepted, LaunchOrigin, LaunchPermit, Ready,
        journal::LaunchRecord,
        macos_attempt::LaunchAttempt,
        macos_files::{DeploymentFiles, SystemExec},
        macos_launch::{OwnedVm, Prepared},
        macos_model::RequestMetadata,
        macos_recovery::{CheckedClose, CloseReceipt, RetainedExit},
    },
    store::Store,
};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::io::AsyncWrite;
use tokio::net::{
    UnixStream,
    unix::{OwnedReadHalf, OwnedWriteHalf},
};

/// SDK/write-future destruction must not shutdown the original endpoint before
/// durable Revoked. The Cell's original std anchors own physical closure.
pub(crate) struct DeferredWrite(Option<OwnedWriteHalf>);
impl DeferredWrite {
    pub(crate) fn new(writer: OwnedWriteHalf) -> Self {
        Self(Some(writer))
    }
}
impl Drop for DeferredWrite {
    fn drop(&mut self) {
        if let Some(writer) = self.0.take() {
            writer.forget();
        }
    }
}
impl AsyncWrite for DeferredWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut().0.as_mut() {
            Some(writer) => Pin::new(writer).poll_write(cx, bytes),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().0.as_mut() {
            Some(writer) => Pin::new(writer).poll_flush(cx),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub(crate) trait Journal: Send + Sync {
    fn store(&self) -> &Mutex<Store>;
    fn start(&self, origin: &LaunchOrigin) -> Result<()>;
    fn own(&self, accepted: &Accepted) -> Result<()>;
    fn authorize(&self, nonce: &str) -> Result<Option<LaunchPermit>>;
    fn record(&self, nonce: &str) -> Result<Option<LaunchRecord>>;
    fn revoke(&self, nonce: &str) -> Result<()>;
    fn close(&self, checked: &CheckedClose<'_>) -> Result<()>;
    fn start_guard(&self) -> Result<()>;
    fn install(&self, guard: &PrivacyGuard) -> Result<()>;
}
pub(crate) struct Config {
    pub(crate) flow: String,
    pub(crate) node: String,
    pub(crate) runtime: String,
    pub(crate) vault_uuid: String,
    pub(crate) request: RequestMetadata,
    pub(crate) files: Arc<DeploymentFiles>,
    pub(crate) root: PathBuf,
    pub(crate) launcher: PathBuf,
    pub(crate) deferred: DeferredAgentValues,
}
pub(crate) struct Context {
    config: ConfigMetadata,
    journal: Arc<dyn Journal>,
    gate: Arc<MacSendGate>,
    deferred: Mutex<Option<DeferredAgentValues>>,
    privacy: Mutex<Option<Arc<PrivacyGuard>>>,
}
struct ConfigMetadata {
    flow: String,
    node: String,
    runtime: String,
    vault_uuid: String,
    request: RequestMetadata,
    files: Arc<DeploymentFiles>,
    root: PathBuf,
    launcher: PathBuf,
}
impl Context {
    pub(crate) fn new(config: Config, journal: Arc<dyn Journal>) -> Result<Arc<Self>> {
        let gate = Arc::new(MacSendGate::new(config.request.clone())?);
        Ok(Arc::new(Self {
            config: ConfigMetadata {
                flow: config.flow,
                node: config.node,
                runtime: config.runtime,
                vault_uuid: config.vault_uuid,
                request: config.request,
                files: config.files,
                root: config.root,
                launcher: config.launcher,
            },
            journal,
            gate,
            deferred: Mutex::new(Some(config.deferred)),
            privacy: Mutex::new(None),
        }))
    }
    pub(crate) fn scope(&self) -> Arc<Scope> {
        self.gate.scope()
    }
    pub(crate) fn fingerprint(&self) -> Result<String> {
        crate::event::canonical_encode(&(
            "agent-mac-env/v1",
            crate::agent_process::privacy::FORMAT,
            &self.config.request.executor,
            &self.config.runtime,
            &self.config.vault_uuid,
            &self.config.request.profile_sha256,
            &self.config.request.runtime_sha256,
            &self.config.request.host_scope_sha256,
            &self.config.request.references,
        ))
    }
    pub(crate) fn nonce(&self) -> &str {
        &self.config.request.nonce
    }
}
enum Owner {
    Pending(Box<LaunchAttempt>),
    Owned(Box<OwnedVm>),
}
struct Control {
    reader: OwnedReadHalf,
    writer: Option<DeferredWrite>,
}
struct Anchors {
    control: std::os::unix::net::UnixStream,
    acp: std::os::unix::net::UnixStream,
}
struct Resources {
    owner: Owner,
    anchors: Option<Anchors>,
    control: Option<Control>,
    acp: Option<UnixStream>,
    retirement: Option<Arc<RetainedExit>>,
    receipt: Option<CloseReceipt>,
}
struct Cell {
    context: Arc<Context>,
    resources: tokio::sync::Mutex<Option<Resources>>,
    failure: Mutex<Option<Error>>,
}
fn registry() -> &'static Mutex<BTreeMap<String, Arc<Cell>>> {
    static CELLS: OnceLock<Mutex<BTreeMap<String, Arc<Cell>>>> = OnceLock::new();
    CELLS.get_or_init(Mutex::default)
}
struct SpawnFence {
    cell: Arc<Cell>,
    armed: bool,
}
impl Drop for SpawnFence {
    fn drop(&mut self) {
        if self.armed {
            schedule(self.cell.clone());
        }
    }
}
fn schedule(cell: Arc<Cell>) {
    let _ = cell.context.gate.seal();
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            let _ = cleanup(cell).await;
        });
    } else {
        // The strong registry entry precedes this fallback. Failure to create
        // a reaper runtime cannot drop native authority or certify closure.
        let _ = std::thread::Builder::new()
            .name("acpflow-mac-cleanup".into())
            .spawn(move || {
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    let _ = runtime.block_on(cleanup(cell));
                }
            });
    }
}
pub(crate) struct Native {
    cell: Arc<Cell>,
    acp: Option<UnixStream>,
    pid: u32,
    armed: bool,
}
impl Native {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }
    pub(crate) fn take_stream(&mut self) -> Result<UnixStream> {
        self.acp.take().ok_or(Error::Transition)
    }
    pub(crate) fn privacy(&self) -> Result<Arc<PrivacyGuard>> {
        self.cell
            .context
            .privacy
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::Corrupt)
    }
    pub(crate) async fn wait(&mut self) -> Result<()> {
        loop {
            {
                let mut guard = self.cell.resources.lock().await;
                let Some(resources) = guard.as_mut() else {
                    return Ok(());
                };
                if let Owner::Owned(vm) = &mut resources.owner
                    && vm.poll_exit()?.is_some()
                {
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    pub(crate) async fn finish(mut self) -> Result<()> {
        let result = cleanup(self.cell.clone()).await;
        self.armed = false;
        result
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        if self.armed {
            schedule(self.cell.clone());
        }
    }
}

pub(crate) async fn spawn(context: Arc<Context>) -> Result<Native> {
    let cell = Arc::new(Cell {
        context: context.clone(),
        resources: tokio::sync::Mutex::new(None),
        failure: Mutex::new(None),
    });
    {
        let mut entries = registry().lock().map_err(|_| Error::Storage)?;
        if entries.contains_key(context.nonce()) {
            return Err(Error::Conflict);
        }
        entries.insert(context.nonce().into(), cell.clone());
    }
    let mut fence = SpawnFence {
        cell: cell.clone(),
        armed: true,
    };
    let prepared_cell = cell.clone();
    let started = tokio::task::spawn_blocking(move || {
        let ctx = &prepared_cell.context;
        let mut guard = prepared_cell.resources.blocking_lock();
        let factory = ctx.gate.enter_callback()?;
        let prepared = Prepared::new(
            &ctx.config.root,
            ctx.config.files.configuration_path(),
            &ctx.config.runtime,
            ctx.config.files.clone(),
            ctx.config.request.clone(),
        )?;
        ctx.gate
            .bind(Arc::new(LaunchOrigin::copy_metadata(prepared.origin())))?;
        let attempt = prepared.into_attempt(factory)?;
        *guard = Some(Resources {
            owner: Owner::Pending(Box::new(attempt)),
            anchors: None,
            control: None,
            acp: None,
            retirement: None,
            receipt: None,
        });
        let Owner::Pending(attempt) = &mut guard.as_mut().ok_or(Error::Corrupt)?.owner else {
            return Err(Error::Corrupt);
        };
        let vm = attempt.launch(
            &ctx.config.launcher,
            |origin| ctx.journal.start(origin),
            |ready| ctx.journal.own(ready),
        )?;
        guard.as_mut().ok_or(Error::Corrupt)?.owner = Owner::Owned(Box::new(vm));
        Ok(())
    })
    .await
    .map_err(|_| Error::Storage)?;
    if let Err(error) = started {
        fence.armed = false;
        return failed_start(cell, error).await;
    }
    let startup = async {
        let mut locked = cell.resources.lock().await;
        let resources = locked.as_mut().ok_or(Error::Corrupt)?;
        let Owner::Owned(vm) = &mut resources.owner else {
            return Err(Error::Corrupt);
        };
        let (control, acp) = vm.take_streams()?;
        // Establish ownership before the first fallible clone/conversion.
        resources.anchors = Some(Anchors { control, acp });
        let anchors = resources.anchors.as_ref().ok_or(Error::Corrupt)?;
        let control = anchors.control.try_clone().map_err(|_| Error::Storage)?;
        let acp = anchors.acp.try_clone().map_err(|_| Error::Storage)?;
        control.set_nonblocking(true).map_err(|_| Error::Storage)?;
        acp.set_nonblocking(true).map_err(|_| Error::Storage)?;
        let mut control = UnixStream::from_std(control).map_err(|_| Error::Storage)?;
        let expected: Ready = vm.ready().clone();
        let intermediary = SystemExec::sandbox_exec()?;
        context
            .gate
            .receive_ready(vm, &intermediary, &mut control, || {
                let record = context
                    .journal
                    .record(context.nonce())?
                    .ok_or(Error::Corrupt)?;
                if record.revoked || record.closed || record.legacy_ready()? != Some(&expected) {
                    return Err(Error::AgentCancelled);
                }
                Ok(())
            })
            .await?;
        let (reader, writer) = control.into_split();
        let writer = DeferredWrite::new(writer);
        resources.control = Some(Control {
            reader,
            writer: None,
        });
        resources.acp = Some(UnixStream::from_std(acp).map_err(|_| Error::Storage)?);
        let permit = context
            .journal
            .authorize(context.nonce())?
            .ok_or(Error::AgentCancelled)?;
        let deferred = context
            .deferred
            .lock()
            .map_err(|_| Error::Storage)?
            .take()
            .ok_or(Error::Transition)?;
        let guarded = context.clone();
        let installed = context.clone();
        let data = context
            .gate
            .resolve(
                permit,
                deferred,
                move || guarded.journal.start_guard(),
                move |privacy| {
                    installed.journal.install(privacy)?;
                    *installed.privacy.lock().map_err(|_| Error::Storage)? = Some(privacy.clone());
                    Ok(())
                },
                vm,
            )
            .await?;
        let (writer, _) = context
            .gate
            .send(
                context.journal.store(),
                (&context.config.flow, &context.config.node),
                data,
                writer,
                vm,
            )
            .await?;
        let control = resources.control.as_mut().ok_or(Error::Corrupt)?;
        control.writer = Some(writer);
        context
            .gate
            .receive_granted(vm, &mut control.reader)
            .await?;
        Ok((resources.acp.take().ok_or(Error::Corrupt)?, vm.ready().pid))
    }
    .await;
    match startup {
        Ok((acp, pid)) => {
            fence.armed = false;
            Ok(Native {
                cell,
                acp: Some(acp),
                pid,
                armed: true,
            })
        }
        Err(error) => {
            fence.armed = false;
            failed_start(cell, error).await
        }
    }
}
async fn failed_start(cell: Arc<Cell>, error: Error) -> Result<Native> {
    *cell.failure.lock().map_err(|_| Error::Storage)? = Some(error);
    if cleanup(cell.clone()).await.is_err() {
        // This is a control failure, never pool-capacity Busy: a consumed
        // nonce must not enter Engine's capacity retry loop or on_failure.
        return Err(Error::Storage);
    }
    Err(cell
        .failure
        .lock()
        .map_err(|_| Error::Storage)?
        .take()
        .unwrap_or(Error::Storage))
}
async fn drained(context: &Context) -> Result<super::macos_send::MacDrained> {
    tokio::time::timeout(Duration::from_secs(30), context.gate.drain())
        .await
        .map_err(|_| Error::Busy)?
}

pub(crate) async fn validate_cached(
    nonce: &str,
    next: &Arc<Context>,
    guard: &Arc<PrivacyGuard>,
) -> Result<()> {
    let cell = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(nonce)
        .cloned()
        .ok_or(Error::Corrupt)?;
    if cell.context.fingerprint()? != next.fingerprint()?
        || guard.vault_uuid() != next.config.vault_uuid
        || guard.references() != &next.config.request.references
    {
        return Err(Error::Conflict);
    }
    cell.context.gate.require_granted().await?;
    let record = cell.context.journal.record(nonce)?.ok_or(Error::Corrupt)?;
    if record.closed || record.revoked {
        return Err(Error::AgentCancelled);
    }
    let locked = cell.resources.lock().await;
    let Owner::Owned(vm) = &locked.as_ref().ok_or(Error::Corrupt)?.owner else {
        return Err(Error::Corrupt);
    };
    vm.reauthenticate_profile()?;
    vm.verify_vm()?;
    next.journal.install(guard)
}
pub(crate) async fn cleanup_registered(nonce: &str) -> Result<bool> {
    let found = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(nonce)
        .cloned();
    if let Some(cell) = found {
        cleanup(cell).await?;
        Ok(true)
    } else {
        Ok(false)
    }
}
pub(crate) fn active(nonce: &str) -> Result<bool> {
    let found = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(nonce)
        .cloned();
    let Some(cell) = found else {
        return Ok(false);
    };
    if cell.context.scope().while_open(|| Ok(())).is_err() {
        return Ok(false);
    }
    let store = cell
        .context
        .journal
        .store()
        .lock()
        .map_err(|_| Error::Storage)?;
    Ok(
        store.node(&cell.context.config.node)?.status == crate::state::NodeStatus::Running
            && store.flow(&cell.context.config.flow)?.status == crate::state::FlowStatus::Running,
    )
}
struct ColdCell {
    journal: Arc<dyn Journal>,
    serial: tokio::sync::Mutex<()>,
    proof: Mutex<Option<Arc<RetainedExit>>>,
    receipt: Mutex<Option<CloseReceipt>>,
}
type ColdKey = (PathBuf, String, String);
fn cold_registry() -> &'static Mutex<BTreeMap<ColdKey, Arc<ColdCell>>> {
    static CELLS: OnceLock<Mutex<BTreeMap<ColdKey, Arc<ColdCell>>>> = OnceLock::new();
    CELLS.get_or_init(Mutex::default)
}
pub(crate) async fn cleanup_cold(flow: &str, nonce: &str, journal: Arc<dyn Journal>) -> Result<()> {
    let key = (
        journal
            .store()
            .lock()
            .map_err(|_| Error::Storage)?
            .database_path()
            .to_path_buf(),
        flow.to_owned(),
        nonce.to_owned(),
    );
    let cell = {
        let mut registry = cold_registry().lock().map_err(|_| Error::Storage)?;
        registry
            .entry(key.clone())
            .or_insert_with(|| {
                Arc::new(ColdCell {
                    journal,
                    serial: tokio::sync::Mutex::new(()),
                    proof: Mutex::new(None),
                    receipt: Mutex::new(None),
                })
            })
            .clone()
    };
    let _serial = cell.serial.lock().await;
    cell.journal.revoke(nonce)?;
    let record = cell.journal.record(nonce)?.ok_or(Error::Corrupt)?;
    if !record.closed {
        if cell.proof.lock().map_err(|_| Error::Storage)?.is_none() {
            let retained = cell.clone();
            let source = record.clone();
            tokio::task::spawn_blocking(move || {
                let proof = crate::agent_process::macos_recovery::revoke(&source)?;
                // Persist the guard in the strong cell before completing the
                // worker: dropping its awaiting future cannot drop this proof.
                *retained.proof.lock().map_err(|_| Error::Storage)? =
                    Some(Arc::new(RetainedExit::Cold(proof)));
                Ok::<(), Error>(())
            })
            .await
            .map_err(|_| Error::Storage)??;
        }
        if cell.receipt.lock().map_err(|_| Error::Storage)?.is_none() {
            let proof = cell
                .proof
                .lock()
                .map_err(|_| Error::Storage)?
                .as_ref()
                .ok_or(Error::Corrupt)?
                .clone();
            let drained = super::macos_send::MacDrained::parent_exited(&record)?;
            let receipt = CloseReceipt::retained(&record, proof, drained)?;
            *cell.receipt.lock().map_err(|_| Error::Storage)? = Some(receipt);
        }
        let receipts = cell.receipt.lock().map_err(|_| Error::Storage)?;
        if let Err(error) = receipts
            .as_ref()
            .ok_or(Error::Corrupt)?
            .commit(|checked| cell.journal.close(checked))
            && !cell.journal.record(nonce)?.is_some_and(|r| r.closed)
        {
            return Err(error);
        }
    }
    if let Some(proof) = cell.proof.lock().map_err(|_| Error::Storage)?.as_ref() {
        proof.verify()?;
    }
    let mut registry = cold_registry().lock().map_err(|_| Error::Storage)?;
    if registry
        .get(&key)
        .is_some_and(|original| Arc::ptr_eq(original, &cell))
    {
        registry.remove(&key);
    }
    Ok(())
}
async fn cleanup(cell: Arc<Cell>) -> Result<()> {
    let ctx = &cell.context;
    ctx.gate.seal()?;
    // Producer completion precedes the final journal decision. A late Started
    // must never follow a cached no-record/Revoked observation.
    let mut locked = tokio::time::timeout(Duration::from_secs(30), cell.resources.lock())
        .await
        .map_err(|_| Error::Busy)?;
    ctx.gate
        .revoke(|| {
            if ctx.journal.record(ctx.nonce())?.is_some() {
                ctx.journal.revoke(ctx.nonce())?;
            }
            Ok(())
        })
        .await?;
    let record = ctx.journal.record(ctx.nonce())?;
    if record.as_ref().is_some_and(|r| r.revoked || r.closed)
        && let Some(resources) = locked.as_mut()
    {
        resources.control.take();
        resources.acp.take();
        resources.anchors.take();
    }
    if record.is_none() {
        if let Some(resources) = locked.as_mut() {
            let Owner::Pending(attempt) = &mut resources.owner else {
                return Err(Error::Corrupt);
            };
            if resources.retirement.is_none() {
                resources.retirement = Some(Arc::new(RetainedExit::Pending(
                    attempt.discard_unstarted()?,
                )));
            }
        }
        drained(ctx).await?;
        if let Some(resources) = locked.as_ref() {
            resources
                .retirement
                .as_ref()
                .ok_or(Error::Corrupt)?
                .verify()?;
        }
        if ctx.journal.record(ctx.nonce())?.is_some() {
            return Err(Error::Corrupt);
        }
        ctx.scope().unregister()?;
    } else {
        let record = record.ok_or(Error::Corrupt)?;
        if !record.closed {
            let resources = locked.as_mut().ok_or(Error::Corrupt)?;
            if resources.retirement.is_none() {
                let proof = match &mut resources.owner {
                    Owner::Pending(attempt) => RetainedExit::Pending(attempt.retire(&record)?),
                    Owner::Owned(vm) => RetainedExit::Live(vm.retire()?),
                };
                resources.retirement = Some(Arc::new(proof));
            }
            if resources.receipt.is_none() {
                let drained = drained(ctx).await?;
                let proof = resources.retirement.as_ref().ok_or(Error::Corrupt)?.clone();
                resources.receipt = Some(CloseReceipt::retained(&record, proof, drained)?);
            }
            if let Err(error) = resources
                .receipt
                .as_ref()
                .ok_or(Error::Corrupt)?
                .commit(|checked| ctx.journal.close(checked))
                && !ctx.journal.record(ctx.nonce())?.is_some_and(|r| r.closed)
            {
                return Err(error);
            }
        }
        if let Some(resources) = locked.as_ref() {
            resources
                .retirement
                .as_ref()
                .ok_or(Error::Corrupt)?
                .verify()?;
        }
        ctx.gate
            .release_closed(ctx.journal.store(), &ctx.config.flow)
            .await?;
    }
    locked.take();
    let mut entries = registry().lock().map_err(|_| Error::Storage)?;
    if entries
        .get(ctx.nonce())
        .is_some_and(|original| Arc::ptr_eq(original, &cell))
    {
        entries.remove(ctx.nonce());
    }
    Ok(())
}
