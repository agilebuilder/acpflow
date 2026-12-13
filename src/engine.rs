mod fan_out;
#[cfg(all(test, feature = "integration"))]
#[path = "../tests/support/independent_owned_code.rs"]
mod independent_owned_code;
#[cfg(test)]
#[path = "../tests/support/independent_renew_parent.rs"]
mod independent_renew_parent;
mod owned_code;
#[cfg(feature = "integration")]
mod owned_family;
#[cfg(all(test, feature = "integration"))]
#[path = "../tests/support/m3_pre_q_owned_independent.rs"]
mod pre_q_owned_independent;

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

fn remember_secret(
    known: &Mutex<BTreeMap<String, Vec<String>>>,
    id: &str,
    value: &str,
) -> Result<()> {
    let mut known = known.lock().unwrap();
    let values = known.entry(id.to_owned()).or_default();
    if !values.iter().any(|v| v == value) {
        if values.len() >= 64 {
            return Err(crate::code::CodeError::InvalidSecret.into());
        }
        values.push(value.to_owned());
    }
    Ok(())
}

/// Receives committed, redacted events in sequence order. Do not reenter Store.
pub type Observer = Arc<dyn Fn(&Event) -> Result<()> + Send + Sync>;
/// Coordinate this Engine's own readers before the vault's nonblocking OS
/// operation lock. External contention remains a control-plane Busy; internal
/// fan-out must not compete with itself or turn that Busy into node failure.
struct SerializedResolver {
    inner: Arc<dyn crate::vault::Resolver>,
    gate: Mutex<()>,
}
impl crate::vault::Resolver for SerializedResolver {
    fn matches_database(&self, path: &Path) -> Result<()> {
        self.inner.matches_database(path)
    }
    fn resolve(
        &self,
        reference: &crate::vault::SecretReference,
    ) -> crate::vault::VaultResult<zeroize::Zeroizing<Vec<u8>>> {
        let _guard = self
            .gate
            .lock()
            .map_err(|_| crate::vault::VaultError::Control(Error::Storage))?;
        self.inner.resolve(reference)
    }
}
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
struct PermissionConnection<'a> {
    workspace: &'a Path,
    callbacks: Option<Arc<crate::acp::callback_scope::Scope>>,
}
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
struct NativeJournal {
    state: Arc<State>,
    flow: String,
    node: String,
    #[cfg(target_os = "macos")]
    known: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    authority: Option<Arc<crate::integration::guard::Authority>>,
}
#[cfg(target_os = "macos")]
impl crate::acp::macos_injected::Journal for NativeJournal {
    fn store(&self) -> &Mutex<Store> {
        &self.state.store
    }
    fn start(&self, origin: &crate::agent_process::LaunchOrigin) -> Result<()> {
        self.state
            .write(|store| store.start_agent_launch(&self.node, origin))?;
        fault_hook("agent-launch-started", &self.node);
        Ok(())
    }
    fn own(&self, accepted: &crate::agent_process::Accepted) -> Result<()> {
        self.state
            .write(|store| store.own_agent_launch(&self.flow, accepted))?;
        fault_hook("agent-launch-owned", &self.node);
        Ok(())
    }
    fn authorize(&self, nonce: &str) -> Result<Option<crate::agent_process::LaunchPermit>> {
        let permit = self
            .state
            .write(|store| store.authorize_agent_launch(&self.flow, nonce))?;
        if permit.is_some() {
            fault_hook("agent-launch-authorized", &self.node);
        }
        Ok(permit)
    }
    fn record(&self, nonce: &str) -> Result<Option<crate::agent_process::journal::LaunchRecord>> {
        Ok(self
            .state
            .store
            .lock()
            .map_err(|_| Error::Storage)?
            .agent_launches(&self.flow)?
            .into_iter()
            .find(|record| record.nonce == nonce))
    }
    fn revoke(&self, nonce: &str) -> Result<()> {
        self.state
            .write(|store| store.revoke_mac_agent_launch(&self.flow, nonce))?;
        fault_hook("agent-launch-revoked", &self.node);
        Ok(())
    }
    fn close(
        &self,
        checked: &crate::agent_process::macos_recovery::CheckedClose<'_>,
    ) -> Result<()> {
        self.state
            .write(|store| store.close_mac_agent_launch(&self.flow, checked))?;
        fault_hook("agent-launch-closed", &self.node);
        Ok(())
    }
    fn start_guard(&self) -> Result<()> {
        self.state
            .write(|store| store.start_agent_secret_guard(&self.node))
    }
    fn install(&self, guard: &crate::acp::macos_send::PrivacyGuard) -> Result<()> {
        self.state
            .store
            .lock()
            .map_err(|_| Error::Storage)?
            .install_mac_agent_privacy(&self.node, guard)?;
        // The complete guard is installed as one set; no per-value global
        // remember operation occurs during the resolver's partial builder.
        self.known
            .lock()
            .map_err(|_| Error::Storage)?
            .insert(self.node.clone(), guard.values().to_vec());
        Ok(())
    }
}
#[cfg(any(windows, target_os = "linux"))]
impl crate::acp::injected::Journal for NativeJournal {
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn controlled(&self) -> bool {
        self.authority.is_some()
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn send(
        &self,
        scope: &crate::acp::callback_scope::Scope,
        control: &mut crate::agent_process::Control,
        permit: crate::agent_process::LaunchPermit,
        payload: &crate::agent_process::Authorization,
    ) -> Result<()> {
        control.prepare_send(&permit, payload)?;
        fault_hook("agent-native-before-send-mark", &self.flow);
        let gate_result = {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            store.with_agent_send_authority(&self.flow, &self.node, &permit, || {
                scope.while_open(|| control.mark_sending())
            })
        };
        #[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
        if matches!(gate_result, Err(Error::PermissionDenied)) {
            // Fixed test boundary only after every Store/transaction/gate guard
            // has dropped. Native kill cannot substitute for this refusal.
            fault_hook("agent-native-send-gate-refused", &self.flow);
        }
        #[cfg(all(test, windows, feature = "test-hooks"))]
        if matches!(gate_result, Err(Error::AgentCancelled)) {
            // Separate the actual closed-Scope/current-state result from the
            // Authority PermissionDenied observation. Both precede any cleanup.
            fault_hook("agent-native-send-scope-refused", &self.flow);
            pause_scope_send_refusal(&self.flow);
        }
        gate_result?;
        #[cfg(all(test, windows, feature = "test-hooks"))]
        fault_hook("agent-native-before-send-ipc", &self.flow);
        // Only a known committed Sending transition can perform actual IPC.
        // The producer Lease and actual Control remain owned across this IO.
        control.send_marked(payload)
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn fence_local(&self) {
        if let Some(authority) = &self.authority {
            authority.live.store(false, Ordering::Release);
        }
    }
    fn start(&self, origin: &crate::agent_process::LaunchOrigin) -> Result<()> {
        self.state
            .write(|store| store.start_agent_launch(&self.node, origin))?;
        #[cfg(target_os = "linux")]
        fault_hook("agent-launch-started", &self.node);
        Ok(())
    }
    fn own(&self, accepted: &crate::agent_process::Accepted) -> Result<()> {
        self.state
            .write(|store| store.own_agent_launch(&self.flow, accepted))?;
        #[cfg(target_os = "linux")]
        fault_hook("agent-launch-owned", &self.node);
        Ok(())
    }
    fn authorize(&self, nonce: &str) -> Result<Option<crate::agent_process::LaunchPermit>> {
        let permit = self
            .state
            .write(|store| store.authorize_agent_launch(&self.flow, nonce))?;
        #[cfg(target_os = "linux")]
        if permit.is_some() {
            fault_hook("agent-launch-authorized", &self.node);
        }
        Ok(permit)
    }
    fn record(&self, nonce: &str) -> Result<Option<crate::agent_process::journal::LaunchRecord>> {
        Ok(self
            .state
            .store
            .lock()
            .unwrap()
            .agent_launches(&self.flow)?
            .into_iter()
            .find(|record| record.nonce == nonce))
    }
    #[cfg(target_os = "linux")]
    fn revoke(&self, nonce: &str) -> Result<()> {
        self.state
            .write(|store| store.revoke_agent_launch(&self.flow, nonce))?;
        fault_hook("agent-launch-revoked", &self.node);
        Ok(())
    }
    fn closed(&self, receipt: &crate::agent_process::CleanupReceipt) -> Result<()> {
        self.state
            .write(|store| store.close_agent_launch(&self.flow, receipt))?;
        #[cfg(target_os = "linux")]
        fault_hook("agent-launch-closed", &self.node);
        Ok(())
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
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
#[derive(Default)]
struct RetainedQuestionSlot(Mutex<Option<crate::integration::live::RetainedQuestionContinue>>);
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
impl Clone for RetainedQuestionSlot {
    fn clone(&self) -> Self {
        // Engine already supports Clone. A value clone is a new Engine identity,
        // never a transfer/copy of the original retained dispatch permission.
        Self::default()
    }
}
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
#[derive(Default)]
struct RetainedFamilyQuestionSlot(
    Mutex<Option<crate::integration::live::RetainedFamilyQuestionContinue>>,
);
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
impl Clone for RetainedFamilyQuestionSlot {
    fn clone(&self) -> Self {
        Self::default()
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
    vault: Option<Arc<dyn crate::vault::Resolver>>,
    known_secrets: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
    code_worker: std::path::PathBuf,
    #[cfg(all(target_os = "linux", feature = "integration"))]
    code_worker_image: Option<Arc<crate::code::linux_worker_image::PinnedWorkerImage>>,
    agent_launcher: std::path::PathBuf,
    #[cfg(any(target_os = "macos", test))]
    agent_vm_profiles: Option<std::path::PathBuf>,
    #[cfg(target_os = "linux")]
    agent_cgroup_root: Option<std::path::PathBuf>,
    code_slots: Arc<tokio::sync::Semaphore>,
    code_startup: Arc<tokio::sync::Semaphore>,
    owned_code: Arc<owned_code::OwnedCode>,
    #[cfg(feature = "integration")]
    owned_family: Arc<owned_family::OwnedFamily>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    plain_custody_checkpoint: bool,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    plain_question_host: Option<Arc<crate::integration::native::PlainAgentHost>>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    family_agent_host: Option<Arc<crate::integration::family_setup::FamilySetup>>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    plain_question_continue: RetainedQuestionSlot,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    family_question_continue: RetainedFamilyQuestionSlot,
    #[cfg(feature = "integration")]
    native_authority: Option<Arc<crate::integration::guard::Authority>>,
}
pub struct Outcome {
    pub id: String,
    pub status: FlowStatus,
    pub output: Option<Envelope>,
}
impl Engine {
    pub fn new(store: Store, observer: Observer) -> Self {
        #[cfg(feature = "integration")]
        let native_authority = store
            .integration_context
            .lock()
            .ok()
            .and_then(|value| value.clone());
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
            vault: None,
            known_secrets: Arc::new(Mutex::new(BTreeMap::new())),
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
            #[cfg(all(target_os = "linux", feature = "integration"))]
            code_worker_image: None,
            agent_launcher: std::env::current_exe()
                .ok()
                .and_then(|path| {
                    path.parent().map(|parent| {
                        parent.join(if cfg!(windows) {
                            "acpflow-agent-launcher.exe"
                        } else {
                            "acpflow-agent-launcher"
                        })
                    })
                })
                .unwrap_or_default(),
            #[cfg(target_os = "linux")]
            agent_cgroup_root: None,
            #[cfg(any(target_os = "macos", test))]
            agent_vm_profiles: None,
            code_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            code_startup: Arc::new(tokio::sync::Semaphore::new(1)),
            owned_code: Arc::default(),
            #[cfg(feature = "integration")]
            owned_family: Arc::default(),
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            plain_custody_checkpoint: false,
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            plain_question_host: None,
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            family_agent_host: None,
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            plain_question_continue: RetainedQuestionSlot::default(),
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            family_question_continue: RetainedFamilyQuestionSlot::default(),
            #[cfg(feature = "integration")]
            native_authority,
        }
    }
    /// Actual typed Controller branch; no public wire or catalog switch.
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn with_family_agent_host(
        mut self,
        host: Arc<crate::integration::family_setup::FamilySetup>,
    ) -> Result<Self> {
        if self.plain_question_host.is_some() || self.family_agent_host.is_some() {
            return Err(Error::Conflict);
        }
        let authority = self
            .native_authority
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        if !authority.questions {
            return Err(Error::PermissionDenied);
        }
        {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            host.matches_engine(&store, authority)?;
        }
        self.family_agent_host = Some(host);
        self.plain_custody_checkpoint = true;
        Ok(self)
    }
    #[cfg(all(target_os = "linux", feature = "integration"))]
    pub(crate) fn with_family_worker_image(
        mut self,
        image: Arc<crate::code::linux_worker_image::PinnedWorkerImage>,
    ) -> Result<Self> {
        if self.family_agent_host.is_none() || self.code_worker_image.is_some() {
            return Err(Error::PermissionDenied);
        }
        let authority = self
            .native_authority
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            self.family_agent_host
                .as_ref()
                .ok_or(Error::PermissionDenied)?
                .matches_engine(&store, authority)?;
            image.check(
                &store.flow(&authority.flow)?.definition,
                Some(&self.code_worker),
            )?;
        }
        self.code_worker_image = Some(image);
        Ok(self)
    }
    /// The legacy single-root host keeps its original matching policy.
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn with_plain_agent_host(
        mut self,
        host: Arc<crate::integration::native::PlainAgentHost>,
    ) -> Result<Self> {
        if self.family_agent_host.is_some() {
            return Err(Error::Conflict);
        }
        {
            let authority = self
                .native_authority
                .as_ref()
                .ok_or(Error::PermissionDenied)?;
            if !authority.questions {
                return Err(Error::PermissionDenied);
            }
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            host.matches_store(&store)?;
            let flow = store.flow(&authority.flow)?;
            host.matches_definition(&flow.definition)?;
        }
        self.plain_custody_checkpoint = true;
        self.plain_question_host = Some(host);
        Ok(self)
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn has_marked_question_host(&self) -> bool {
        self.plain_question_host.is_some()
            || self
                .family_agent_host
                .as_ref()
                .is_some_and(|host| host.is_loop())
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn root_question_host(&self) -> Result<crate::integration::live::RootQuestionHostRef<'_>> {
        use crate::integration::live::RootQuestionHostRef;
        match (&self.plain_question_host, &self.family_agent_host) {
            (Some(host), None) => Ok(RootQuestionHostRef::Plain(host)),
            #[cfg(windows)]
            (None, Some(host)) if host.is_loop() => Ok(RootQuestionHostRef::Loop(host)),
            _ => Err(Error::PermissionDenied),
        }
    }
    /// Read the physical source using this actual retained family's known set.
    /// This does not unlock values, restore live authority or admit dispatch.
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn family_question_known(
        &self,
        authority: &Arc<crate::integration::guard::Authority>,
        flow: &str,
    ) -> Result<Vec<String>> {
        let host = self
            .family_agent_host
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        if !self
            .native_authority
            .as_ref()
            .is_some_and(|a| Arc::ptr_eq(a, authority))
        {
            return Err(Error::PermissionDenied);
        }
        {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            let context = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone();
            if !context.as_ref().is_some_and(|a| Arc::ptr_eq(a, authority)) {
                return Err(Error::PermissionDenied);
            }
            host.matches_member_data(&store, authority, flow)?;
        }
        self.question_known_for_flow(flow)
    }
    #[cfg(all(windows, feature = "integration"))]
    pub(crate) fn install_family_question_continue(
        &self,
        proof: crate::integration::live::RetainedFamilyQuestionContinue,
    ) -> Result<()> {
        let host = self
            .family_agent_host
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        let authority = self
            .native_authority
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        let known = self.family_question_known(authority, proof.flow())?;
        {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            proof.verify(self, host, authority, &store, None, &known)?;
        }
        let mut slot = self
            .family_question_continue
            .0
            .lock()
            .map_err(|_| Error::Storage)?;
        if slot.is_some() {
            return Err(Error::Busy);
        }
        *slot = Some(proof);
        Ok(())
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn consume_family_question_continue(&self, node: &NodeInstance) -> Result<()> {
        let proof = self
            .family_question_continue
            .0
            .lock()
            .map_err(|_| Error::Storage)?
            .take()
            .ok_or(Error::PermissionDenied)?;
        let host = self
            .family_agent_host
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        let authority = self
            .native_authority
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        let known = self.family_question_known(authority, proof.flow())?;
        let store = self.state.store.lock().map_err(|_| Error::Storage)?;
        proof.verify(self, host, authority, &store, Some(node), &known)
    }
    /// Value clones never receive the one-use slot. A resumed child is instead
    /// driven by the actual retained Arc, whose identity the witness verifies.
    #[cfg(all(windows, feature = "integration"))]
    fn retained_family_driver(&self) -> Result<Option<Arc<Self>>> {
        if self.family_agent_host.is_none() {
            return Ok(None);
        }
        self.family_question_continue
            .0
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .map(|proof| proof.original(self))
            .transpose()
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) fn install_marked_question_continue(
        &self,
        proof: crate::integration::live::RetainedQuestionContinue,
    ) -> Result<()> {
        let host = self.root_question_host()?;
        let authority = self
            .native_authority
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        let known = self.question_known_for_flow(&authority.flow)?;
        {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            proof.verify(self, host, authority, &store, None, &known)?;
        }
        let mut slot = self
            .plain_question_continue
            .0
            .lock()
            .map_err(|_| Error::Storage)?;
        if slot.is_some() {
            return Err(Error::Busy);
        }
        *slot = Some(proof);
        Ok(())
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn consume_marked_question_continue(&self, node: &NodeInstance) -> Result<()> {
        // Burn before validation: an invalid or failed dispatch cannot replay it.
        let proof = self
            .plain_question_continue
            .0
            .lock()
            .map_err(|_| Error::Storage)?
            .take()
            .ok_or(Error::PermissionDenied)?;
        let host = self.root_question_host()?;
        let authority = self
            .native_authority
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        let known = self.question_known_for_flow(&authority.flow)?;
        let store = self.state.store.lock().map_err(|_| Error::Storage)?;
        proof.verify(self, host, authority, &store, Some(node), &known)
    }
    /// Internal checkpoint only. Public marked admission remains gated.
    #[cfg(all(windows, feature = "integration", test))]
    pub(crate) fn with_plain_custody_checkpoint(mut self) -> Self {
        self.plain_custody_checkpoint = true;
        self
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn plain_integration(
        &self,
    ) -> Result<(
        crate::integration::facade::Integration,
        crate::integration::facade::Caller,
    )> {
        let (path, authority) = {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            let authority = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone()
                .ok_or(Error::PermissionDenied)?;
            (store.database_path().to_owned(), authority)
        };
        let caller = crate::integration::facade::Caller {
            installation: authority.installation.clone(),
            principal: authority.principal.clone(),
            session: authority.session.clone(),
        };
        let api = crate::integration::facade::Integration::open(&path)?;
        *api.store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)? = Some(authority);
        Ok((api, caller))
    }
    #[cfg(feature = "integration")]
    pub(crate) fn with_question_interactions(mut self) -> Self {
        self.pool = Pool::with_questions(16);
        self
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
    pub fn with_vault(self, vault: Arc<crate::vault::UnlockedVault>) -> Result<Self> {
        self.with_vault_resolver(vault)
    }
    pub fn with_vault_resolver(mut self, vault: Arc<dyn crate::vault::Resolver>) -> Result<Self> {
        let path = self.state.store.lock().unwrap().database_path().to_owned();
        vault.matches_database(&path)?;
        self.vault = Some(Arc::new(SerializedResolver {
            inner: vault,
            gate: Mutex::new(()),
        }));
        Ok(self)
    }
    pub fn with_agent_launcher(mut self, path: impl AsRef<Path>) -> Self {
        self.agent_launcher = path.as_ref().into();
        self
    }
    /// Explicit host configuration. Loading is deferred so missing assets never
    /// prevent cold revocation of an already owned original VM.
    pub fn with_agent_vm_profiles(self, path: impl AsRef<Path>) -> Result<Self> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let path = path.as_ref();
            let text = path.to_str().ok_or(Error::Configuration)?;
            if !path.is_absolute()
                || text.chars().count() > 4096
                || text.contains('\0')
                || text[1..]
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..")
            {
                return Err(Error::Configuration);
            }
            let mut engine = self;
            engine.agent_vm_profiles = Some(path.to_owned());
            Ok(engine)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = path;
            Err(Error::Configuration)
        }
    }
    /// Explicit administrator-delegated domain. Configuration performs no IO;
    /// only an Agent with frozen secret bindings requires this capability.
    pub fn with_agent_cgroup_root(self, path: impl AsRef<Path>) -> Self {
        #[cfg(target_os = "linux")]
        {
            let mut engine = self;
            engine.agent_cgroup_root = Some(path.as_ref().into());
            engine
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            self
        }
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
    #[cfg(any(target_os = "macos", test))]
    fn fresh_profile_snapshot(
        &self,
        id: &str,
        definition: &LoadedDefinition,
        load: impl FnOnce(&Path) -> Result<crate::agent_process::macos_model::ProfileSet>,
    ) -> Result<Option<crate::agent_process::macos_model::ProfileSet>> {
        if !definition
            .definition
            .nodes
            .iter()
            .any(|node| matches!(node, Node::Agent(agent) if !agent.secrets.is_empty()))
        {
            return Ok(None);
        }
        let existing = {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            store.has_flow_creation(id)?
        };
        if existing {
            return Ok(None);
        }
        let path = self
            .agent_vm_profiles
            .as_deref()
            .ok_or(Error::Configuration)?;
        // No State/Store guard survives this call. The final transaction is
        // still fresh-only and ignores this snapshot if another creator wins.
        Ok(Some(load(path)?))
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
        #[cfg(target_os = "macos")]
        let profiles = self.fresh_profile_snapshot(id, definition, |path| {
            crate::agent_process::macos_files::DeploymentFiles::load(path)?.profile_snapshot()
        })?;
        self.state.write(|store| {
            store.create_flow_prepared(
                id,
                definition,
                input,
                &workspace,
                Some(self.policy.clone()),
                |snapshot| {
                    #[cfg(target_os = "macos")]
                    if snapshot
                        .definition
                        .nodes
                        .iter()
                        .any(|node| matches!(node, Node::Agent(agent) if !agent.secrets.is_empty()))
                    {
                        crate::agent_process::macos_bindings::freeze_new(
                            snapshot,
                            profiles.as_ref().ok_or(Error::Configuration)?,
                        )?;
                    }
                    #[cfg(not(target_os = "macos"))]
                    let _ = snapshot;
                    Ok(())
                },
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
    /// Integration-only local stop after business authority has been fenced.
    /// The transport must first stop its async driver. No durable cancellation,
    /// native closure, ledger settlement or controller release is inferred.
    #[cfg(feature = "integration")]
    pub(crate) fn check_integration_owner(
        &self,
        authority: &Arc<crate::integration::guard::Authority>,
        path: &Path,
    ) -> Result<()> {
        let store = self.state.store.lock().map_err(|_| Error::Storage)?;
        let owner = store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?;
        if store.database_path() != path
            || !owner
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, authority))
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
    #[cfg(feature = "integration")]
    fn close_owned_admission(&self) -> Result<()> {
        let mut failure = self.owned_code.request_stop().err();
        if let Err(error) = self.owned_family.request_stop() {
            failure.get_or_insert(error);
        }
        #[cfg(any(windows, target_os = "linux"))]
        if let Some(authority) = &self.native_authority {
            match crate::acp::callback_scope::Scope::retained_scopes(authority) {
                Ok(scopes) => {
                    for scope in scopes {
                        if let Err(error) = scope.seal() {
                            failure.get_or_insert(error);
                        }
                    }
                }
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
            #[cfg(any(windows, target_os = "linux"))]
            if let Err(error) = crate::acp::plain_custody::request_stop_retained(authority) {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
    /// Join actual owned work before acquiring family flow locks for Q.
    /// This neither shuts down the native pool nor settles durable liabilities.
    #[cfg(all(feature = "integration", any(windows, target_os = "linux", test)))]
    pub(crate) async fn stop_owned_execution(&self) -> Result<()> {
        let admission = self.close_owned_admission();
        let joined = self.join_owned_execution().await;
        admission.and(joined)
    }
    #[cfg(all(feature = "integration", target_os = "linux"))]
    pub(crate) fn check_unadmitted_joined(
        &self,
        authority: &Arc<crate::integration::guard::Authority>,
        path: &Path,
    ) -> Result<()> {
        self.check_integration_owner(authority, path)?;
        if !self.owned_code.closed_empty()?
            || !self.owned_family.closed_empty()?
            || !self.active.lock().map_err(|_| Error::Storage)?.is_empty()
            || !self
                .host_tasks
                .lock()
                .map_err(|_| Error::Storage)?
                .is_empty()
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
    #[cfg(feature = "integration")]
    async fn join_owned_execution(&self) -> Result<()> {
        let (joined, family) = tokio::join!(
            self.owned_code.interrupt_and_join(),
            self.owned_family.join()
        );
        family.and(joined)
    }
    #[cfg(feature = "integration")]
    pub(crate) async fn stop_quarantined_driver(&self) -> Result<()> {
        // Preserve the post-Q ordering: close admission before either join or
        // pool shutdown. Poll shutdown even while owned work is still joining.
        let admission = self.close_owned_admission();
        let (joined, ()) = tokio::join!(self.join_owned_execution(), self.shutdown());
        admission.and(joined)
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
        // Until its separate dispatcher is qualified, marked metadata must not
        // fall through to an ordinary pool or derived/fan-out/loop entry path.
        if self
            .state
            .store
            .lock()
            .map_err(|_| Error::Storage)?
            .flow(id)?
            .definition
            .plain_agent_custody
            .is_some()
        {
            #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
            return Err(Error::PermissionDenied);
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            if !self.plain_custody_checkpoint {
                return Err(Error::PermissionDenied);
            }
        }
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
                self.close_terminal_descendants(id).await?;
                self.close_terminal_code_episodes(id, &drive_lock).await?;
                if flow.definition.agent_executor.is_some()
                    || flow.definition.plain_agent_custody.is_some()
                {
                    self.pool.close_flow(id).await;
                    self.cleanup_native_records(id, false).await?;
                }
                self.state.write(|store| store.release_secret_pins(id))?;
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
            #[cfg(target_os = "macos")]
            if instance.status == NodeStatus::Failed {
                self.mac_retire_before_business_recovery(id, matches!(node, Node::Agent(_)))
                    .await?;
            }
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
                if matches!(node,Node::Code(c) if !c.secrets.is_empty()) {
                    let selected = node
                        .failure_policy()
                        .and_then(|p| instance.error_class.and_then(|class| p.select(class)));
                    if matches!(
                        selected,
                        Some(crate::failure::FailureAction::DefaultOutput(_))
                    ) {
                        let frozen: crate::code::frozen::FrozenInputs = event::decode(
                            instance.input_snapshot.as_deref().ok_or(Error::Corrupt)?,
                        )?;
                        if frozen.preparation_error.is_none() && !frozen.secret_refs.is_empty() {
                            match crate::vault::bindings::resolve_code(
                                &frozen,
                                self.code_provider.as_ref(),
                                self.vault.as_deref(),
                                |value| remember_secret(&self.known_secrets, &instance.id, value),
                            )? {
                                Ok(_) => {}
                                Err(_) => {
                                    self.state.write(|store| {
                                        store.terminate(
                                            id,
                                            FlowStatus::Failed,
                                            "failure_guard_unavailable",
                                        )
                                    })?;
                                    continue;
                                }
                            }
                        }
                    }
                }
                if let Node::Agent(agent) = node
                    && !agent.secrets.is_empty()
                {
                    let selected = node
                        .failure_policy()
                        .and_then(|p| instance.error_class.and_then(|class| p.select(class)));
                    if matches!(
                        selected,
                        Some(crate::failure::FailureAction::DefaultOutput(_))
                    ) {
                        let preparation = self
                            .state
                            .store
                            .lock()
                            .unwrap()
                            .events(Some(id))?
                            .iter()
                            .any(|event| {
                                event.event_id
                                    == format!("{}:{}:NodeFailed", instance.id, instance.attempt)
                                    && event.payload["secret_preparation_failed"] == true
                            });
                        if !preparation
                            && self
                                .resolve_agent_values(&flow.definition, agent, &instance.id)?
                                .is_err()
                        {
                            self.state.write(|store| {
                                store.terminate(id, FlowStatus::Failed, "failure_guard_unavailable")
                            })?;
                            continue;
                        }
                    }
                }
                if matches!(
                    node.failure_policy()
                        .and_then(|p| instance.error_class.and_then(|class| p.select(class))),
                    Some(crate::failure::FailureAction::DefaultOutput(_))
                ) && !self.restore_prior_value_guards(id)?
                {
                    self.state.write(|store| {
                        store.terminate(id, FlowStatus::Failed, "failure_guard_unavailable")
                    })?;
                    continue;
                }
                let known = self.known_for_flow(id)?;
                match self
                    .state
                    .write(|store| store.resolve_failure(&instance.id, &known))
                {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(Error::Code(crate::code::CodeError::SecretOutput)) => {
                        self.state.write(|store| {
                            store.terminate(id, FlowStatus::Failed, "failure_output_rejected")
                        })?;
                        continue;
                    }
                    Err(error) => return Err(error),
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
                    Err(
                        error @ (Error::Corrupt
                        | Error::Storage
                        | Error::Busy
                        | Error::SecretInput
                        | Error::SecretUnlock
                        | Error::Conflict
                        | Error::Code(crate::code::CodeError::IncompatibleExecutor)),
                    ) => return Err(error),
                    Err(_) => {
                        if flow.definition.engine_semantics.is_some() {
                            self.state
                                .write(|store| store.start_preparation_failure(&instance.id))?;
                        } else {
                            self.state.write(|store| {
                                store.terminate(id, FlowStatus::Failed, "input_resolution")
                            })?;
                        }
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
            if flow.definition.engine_semantics.is_some()
                && self
                    .state
                    .store
                    .lock()
                    .unwrap()
                    .events(Some(id))?
                    .iter()
                    .any(|e| {
                        e.event_id == format!("{}:{}:NodeStart", instance.id, instance.attempt)
                            && e.payload["preparation_failed"] == true
                    })
            {
                self.state.write(|store| {
                    store.fail_node(&instance.id, ErrorClass::Permanent, "input_resolution")
                })?;
                continue;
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
                    // Schema11's answered approval slot must be released by the
                    // existing durable resume event before NodeComplete. Old
                    // standalone/integration histories retain their event path.
                    #[cfg(feature = "integration")]
                    self.state.write(|store| {
                        if store.schema_version == 11
                            && crate::integration::question_storage::owned(
                                &store.connection,
                                &instance.id,
                            )?
                        {
                            store.resume_human(&request)?;
                        }
                        Ok(())
                    })?;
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
                    let outputs = self.state.store.lock().unwrap().input_outputs(&instance)?;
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
                // A committed fact does not turn a storage/control/observer
                // failure into a business handler in this drive. Resume may
                // subsequently continue from the authenticated committed fact.
                match result {
                    Err(Error::Code(crate::code::CodeError::IncompatibleExecutor)) => {
                        return Err(crate::code::CodeError::IncompatibleExecutor.into());
                    }
                    Err(Error::Storage) => {
                        let store = self.state.store.lock().unwrap();
                        // Preserve M1/1.3's confirmed-commit recovery: a failing
                        // observer is not an SQL abort. Only authenticated,
                        // sealed success may continue; no failure handler or
                        // newly generated envelope substitutes for uncertainty.
                        crate::recovery::scan(&store)?;
                        if store.node(&instance.id)?.status != NodeStatus::Succeeded
                            || !store.code_ledger(&instance.id)?.is_some_and(|ledger| {
                                ledger.sealed
                                    && ledger.episode.is_none()
                                    && ledger.owner.is_none()
                                    && ledger.reserved.is_empty()
                            })
                        {
                            return Err(Error::Storage);
                        }
                    }
                    Err(error) if !matches!(error, Error::Code(_)) => return Err(error),
                    _ => {}
                }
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
                    if matches!(
                        error,
                        Error::Code(
                            crate::code::CodeError::ProviderMissing
                                | crate::code::CodeError::InvalidSecret
                        )
                    ) && self.state.store.lock().unwrap().node(&instance.id)?.status
                        == NodeStatus::Failed
                    {
                        continue;
                    }
                    if matches!(
                        error,
                        Error::Code(crate::code::CodeError::IncompatibleExecutor)
                    ) {
                        return Err(error);
                    }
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
                            Error::Storage
                            | Error::Corrupt
                            | Error::Conflict
                            | Error::Busy
                            | Error::SecretInput
                            | Error::SecretUnlock => {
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
                        Error::Storage
                        | Error::Corrupt
                        | Error::Conflict
                        | Error::Busy
                        | Error::SecretInput
                        | Error::SecretUnlock => {
                            return Err(error);
                        }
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
        let outputs = self.state.store.lock().unwrap().input_outputs(instance)?;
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
                let mut frozen = match value {
                    Some(value) => {
                        let flow = self
                            .state
                            .store
                            .lock()
                            .unwrap()
                            .flow(&instance.flow_instance_id)?;
                        self.state
                            .store
                            .lock()
                            .unwrap()
                            .verify_secret_bindings(&flow)?;
                        match &flow.definition.secret_bindings {
                            Some(bindings) if !code.secrets.is_empty() => {
                                crate::code::frozen::FrozenInputs::prepare_vault(
                                    code,
                                    value,
                                    &flow.workspace,
                                    bindings,
                                )?
                            }
                            _ => crate::code::frozen::FrozenInputs::prepare(
                                code,
                                value,
                                &flow.workspace,
                                self.code_provider.as_ref(),
                            ),
                        }
                    }
                    None => crate::code::frozen::FrozenInputs::failed(
                        code,
                        crate::code::CodeError::InputMissing,
                    ),
                };
                if !code.secrets.is_empty() {
                    let flow = self
                        .state
                        .store
                        .lock()
                        .unwrap()
                        .flow(&instance.flow_instance_id)?;
                    frozen.vault_uuid = flow
                        .definition
                        .secret_bindings
                        .as_ref()
                        .map(|b| b.vault_uuid.clone());
                }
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
    fn known_for_flow(&self, id: &str) -> Result<Vec<String>> {
        let mut flows = self.state.store.lock().unwrap().descendant_flows(id)?;
        flows.push(id.to_owned());
        let known = self.known_secrets.lock().unwrap();
        Ok(known
            .iter()
            .filter(|(node, _)| {
                node.split_once(':')
                    .is_some_and(|(flow, _)| flows.iter().any(|id| id == flow))
            })
            .flat_map(|(_, values)| values.iter().cloned())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect())
    }
    #[cfg(feature = "integration")]
    pub(crate) fn question_known_for_flow(&self, id: &str) -> Result<Vec<String>> {
        let mut known = self.known_for_flow(id)?;
        known.extend(event::secret_values(
            &self
                .state
                .store
                .lock()
                .map_err(|_| Error::Storage)?
                .flow(id)?
                .input,
        ));
        known.sort();
        known.dedup();
        Ok(known)
    }
    #[cfg(target_os = "linux")]
    fn agent_domain(&self) -> Result<Arc<crate::agent_process::linux_fs::Domain>> {
        let root = self
            .agent_cgroup_root
            .as_deref()
            .ok_or(crate::code::CodeError::IncompatibleExecutor)?;
        Ok(Arc::new(
            crate::agent_process::linux_fs::Domain::open(root)
                .map_err(|_| crate::code::CodeError::IncompatibleExecutor)?,
        ))
    }
    fn resolve_agent_values(
        &self,
        frozen: &crate::definition::FrozenDefinition,
        agent: &AgentNode,
        node: &str,
    ) -> Result<crate::code::CodeResult<BTreeMap<String, String>>> {
        // Cold failure routing and restoring guards may also reveal values.
        // They require the same capability as initial dispatch; no unlock path
        // may bypass containment preflight merely because it will not spawn.
        #[cfg(target_os = "linux")]
        let _domain = self.agent_domain()?;
        #[cfg(target_os = "macos")]
        {
            let Some(resolver) = self.vault.clone() else {
                return Ok(Err(crate::code::CodeError::ProviderMissing));
            };
            let configured = self
                .agent_vm_profiles
                .as_deref()
                .ok_or(Error::Configuration)?;
            let files = crate::agent_process::macos_files::DeploymentFiles::load(configured)?;
            let restored = match crate::acp::macos_send::RestorePrivacyGuard::load(
                frozen, agent, resolver, &files,
            ) {
                Ok(restored) => restored,
                Err(Error::Code(error)) => return Ok(Err(error)),
                Err(error) => return Err(error),
            };
            {
                let mut store = self.state.store.lock().map_err(|_| Error::Storage)?;
                restored.install(&mut store, node)?;
            }
            self.known_secrets
                .lock()
                .map_err(|_| Error::Storage)?
                .insert(node.into(), restored.values().to_vec());
            // This branch is recovery/redaction only. It cannot provide an
            // environment map to a new process or produce a send capability.
            Ok(Ok(BTreeMap::new()))
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = (frozen, agent, node);
            Err(crate::code::CodeError::IncompatibleExecutor.into())
        }
        #[cfg(any(windows, target_os = "linux"))]
        crate::vault::bindings::resolve_agent(frozen, agent, self.vault.as_deref(), |value| {
            remember_secret(&self.known_secrets, node, value)
        })
    }
    fn restore_prior_value_guards(&self, id: &str) -> Result<bool> {
        // Snapshot metadata under Store; never unlock/decrypt under its mutex.
        let snapshots = {
            let store = self.state.store.lock().unwrap();
            let mut ids = store.descendant_flows(id)?;
            ids.push(id.into());
            ids.into_iter()
                .map(|id| {
                    Ok((
                        store.flow(&id)?,
                        store.nodes(&id)?,
                        store.events(Some(&id))?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?
        };
        for (flow, nodes, events) in snapshots {
            for node in &nodes {
                let result = match flow
                    .definition
                    .definition
                    .nodes
                    .iter()
                    .find(|n| n.id() == node.node_id)
                {
                    Some(Node::Agent(agent))
                        if !agent.secrets.is_empty()
                            && events.iter().any(|event| {
                                matches!(
                                    event.kind.as_str(),
                                    "AgentSecretGuardStarted" | "AgentLaunchAuthorized"
                                ) && event.node_instance_id.as_deref() == Some(&node.id)
                            }) =>
                    {
                        Some(self.resolve_agent_values(&flow.definition, agent, &node.id)?)
                    }
                    Some(Node::Code(code))
                        if !code.secrets.is_empty()
                            && events.iter().any(|event| {
                                event.kind == "CodeInitialized"
                                    && event.node_instance_id.as_deref() == Some(&node.id)
                            }) =>
                    {
                        let frozen: crate::code::frozen::FrozenInputs =
                            event::decode(node.input_snapshot.as_deref().ok_or(Error::Corrupt)?)?;
                        if frozen.preparation_error.is_none() && !frozen.secret_refs.is_empty() {
                            Some(crate::vault::bindings::resolve_code(
                                &frozen,
                                self.code_provider.as_ref(),
                                self.vault.as_deref(),
                                |value| remember_secret(&self.known_secrets, &node.id, value),
                            )?)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(result) = result {
                    let Ok(mut values) = result else {
                        return Ok(false);
                    };
                    for value in values.values_mut() {
                        zeroize::Zeroize::zeroize(value);
                    }
                }
            }
        }
        Ok(true)
    }
    fn advance(
        &self,
        definition: &LoadedDefinition,
        node: &Node,
        instance: &NodeInstance,
    ) -> Result<()> {
        let known = self.known_for_flow(&instance.flow_instance_id)?;
        let loop_action = match self.state.write(|store| store.advance_loop(instance)) {
            Ok(action) => action,
            Err(Error::MissingOutput) => {
                self.state.write(|store| {
                    store.terminate(
                        &instance.flow_instance_id,
                        FlowStatus::Failed,
                        "loop_exit_evaluation",
                    )
                })?;
                return Ok(());
            }
            Err(Error::Code(crate::code::CodeError::InputLimit)) => {
                self.state.write(|store| {
                    store.terminate(
                        &instance.flow_instance_id,
                        FlowStatus::Failed,
                        "loop_input_limit",
                    )
                })?;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if let Some(action) = loop_action {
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
                        store.advance_guarded(
                            &instance.id,
                            &edge.to,
                            json!({"loop_edge":id}),
                            &known,
                        )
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
                    .find(|e| e.from == instance.node_id && !definition.definition.failure_edge(e))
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
            .write(|store| store.advance_guarded(&instance.id, &edge.to, decision, &known))?;
        Ok(())
    }
    fn outcome(&self, id: &str) -> Result<Outcome> {
        let store = self.state.store.lock().unwrap();
        let flow = store.flow(id)?;
        if flow.definition.engine_semantics.as_deref() == Some(crate::outputs::SEMANTICS) {
            return Ok(Outcome {
                id: id.into(),
                status: flow.status,
                output: store.flow_output(id)?,
            });
        }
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
    /// Parent termination is durable even if its former coordinator died before
    /// cancelling/reaping children. Re-enter only terminal child drivers, with
    /// their own locks and normal Code/native/pin closure proofs.
    async fn close_terminal_descendants(&self, flow_id: &str) -> Result<()> {
        let descendants = self
            .state
            .store
            .lock()
            .map_err(|_| Error::Storage)?
            .descendant_flows(flow_id)?;
        for child in &descendants {
            let terminal = self
                .state
                .store
                .lock()
                .map_err(|_| Error::Storage)?
                .flow(child)?
                .status
                .terminal();
            if !terminal {
                self.cancel(child)?;
            }
        }
        for child in &descendants {
            if !self.drive_child(child).await?.status.terminal() {
                return Err(Error::Corrupt);
            }
        }
        Ok(())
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
                self.owned_code
                    .run(move || -> Result<()> {
                        let _drive_lock = drive_lock;
                        let _lifetime = state.confirm_code_exit(&ledger)?;
                        let _ = state.write(|store| store.recover_code_episode(&id))?;
                        Ok(())
                    })
                    .await?;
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
        #[cfg(all(target_os = "linux", feature = "integration"))]
        if self.family_agent_host.is_some() && self.code_worker_image.is_none() {
            // A family cannot silently fall back to the legacy pathname worker.
            return Err(Error::PermissionDenied);
        }
        let cancel = cancel.child_token();
        let _cancellation = CodeCancellation(cancel.clone());
        let frozen: crate::code::frozen::FrozenInputs =
            event::decode(node.input_snapshot.as_deref().ok_or(Error::Corrupt)?)?;
        frozen.validate(code)?;
        {
            let store = self.state.store.lock().unwrap();
            let flow = store.flow(&node.flow_instance_id)?;
            if flow
                .definition
                .integration_worker
                .as_ref()
                .is_some_and(|worker| {
                    worker.mode == crate::code::integration_worker::LINUX_FAMILY_MODE
                })
            {
                #[cfg(all(target_os = "linux", feature = "integration"))]
                {
                    let authority = self
                        .native_authority
                        .as_ref()
                        .ok_or(Error::PermissionDenied)?;
                    if authority.flow != flow.id {
                        return Err(Error::PermissionDenied);
                    }
                    self.family_agent_host
                        .as_ref()
                        .ok_or(Error::PermissionDenied)?
                        .matches_engine(&store, authority)?;
                    self.code_worker_image
                        .as_ref()
                        .ok_or(Error::PermissionDenied)?
                        .check(&flow.definition, Some(&self.code_worker))?;
                }
                #[cfg(not(all(target_os = "linux", feature = "integration")))]
                return Err(Error::PermissionDenied);
            }
            store.verify_secret_bindings(&flow)?;
            crate::vault::bindings::validate_code_source(&flow.definition, code, &frozen)?;
        }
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
            #[cfg(all(target_os = "linux", feature = "integration"))]
            let worker_image = self.code_worker_image.clone();
            let provider = self.code_provider.clone();
            let vault = self.vault.clone();
            let known_secrets = self.known_secrets.clone();
            let source = code.code.clone();
            let schema = definition.schemas.get(&code.id).map(|s| s.snapshot.clone());
            let frozen = frozen.clone();
            let episode_cancel = cancel.clone();
            let dispatch_lock = drive_lock.clone();
            let owned_code = self.owned_code.clone();
            let result = self
                .owned_code
                .run(move || -> Result<crate::code::CodeResult<Value>> {
                    let _dispatch_lock = dispatch_lock;
                    let _permit = permit;
                    if episode_cancel.is_cancelled()
                        || owned_code.stopped()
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
                    let secrets = match crate::vault::bindings::resolve_code(
                        &frozen,
                        provider.as_ref(),
                        vault.as_deref(),
                        |value| remember_secret(&known_secrets, &id, value),
                    )? {
                        Ok(values) => values,
                        Err(error) => return Ok(Err(error)),
                    };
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
                    #[cfg(all(target_os = "linux", feature = "integration"))]
                    let supervisor = match worker_image {
                        Some(image) => supervisor.with_worker_image(image)?,
                        None => supervisor,
                    };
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
                    let active_owned_code = owned_code.clone();
                    let supervisor = supervisor.with_active_cancel_poll(move || {
                        // Busy is an unobserved sample, not proof of Running.
                        // Durable authorization and final cancellation remain
                        // guarded by the existing journal transactions.
                        if active_owned_code.stopped() {
                            return Ok(true);
                        }
                        active_state.poll_active_code_cancelled(&active_flow, &active_cancel)
                    });
                    let result = supervisor.execute_episode_with_schema(
                        request,
                        schema,
                        &mut journal,
                        || {
                            Ok(episode_cancel.is_cancelled()
                                || owned_code.stopped()
                                || state.read_code(CodeOperation::CancelStatus, |store| {
                                    store.flow_status(&flow_id)
                                })? != FlowStatus::Running)
                        },
                    )?;
                    fault_hook("code-after-settlement", &id);
                    Ok(result)
                })
                .await?;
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
    #[cfg(any(windows, target_os = "linux"))]
    async fn cleanup_native_records(&self, flow: &str, keep_cached: bool) -> Result<()> {
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        {
            let mut store = self.state.store.lock().map_err(|_| Error::Storage)?;
            let authority = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone();
            if let Some(authority) = authority
                && !authority.live.load(std::sync::atomic::Ordering::Acquire)
            {
                crate::agent_process::plain_custody::resume_cold_records(&mut store, &authority)?;
            }
        }
        let database = self.state.store.lock().unwrap().database_path().to_owned();
        let records = self.state.store.lock().unwrap().agent_launches(flow)?;
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if self
            .state
            .store
            .lock()
            .map_err(|_| Error::Storage)?
            .flow(flow)?
            .definition
            .plain_agent_custody
            .is_some()
        {
            let mut preserved = std::collections::BTreeSet::new();
            if keep_cached {
                for record in &records {
                    if self.pool.has_native(&record.nonce).await {
                        preserved.insert(record.nonce.clone());
                    }
                }
            }
            let (mut api, _) = self.plain_integration()?;
            api.retire_plain_agent_flow(flow, &preserved).await?;
        }
        for record in records {
            if keep_cached && self.pool.has_native(&record.nonce).await {
                continue;
            }
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            if let Some(scope) = crate::acp::callback_scope::Scope::registered(&record.nonce)? {
                // Wrap every saved responsibility before the first await. A
                // cancelled retry returns all uncompleted entries to the scope.
                if let Some(custody) = crate::acp::native_retained::Custody::take(scope)? {
                    custody.finish().await?;
                }
            }
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            let record = self
                .state
                .store
                .lock()
                .map_err(|_| Error::Storage)?
                .agent_launches(flow)?
                .into_iter()
                .find(|current| current.nonce == record.nonce)
                .ok_or(Error::Corrupt)?;
            if record.closed {
                #[cfg(target_os = "linux")]
                {
                    #[cfg(feature = "integration")]
                    if record.purpose.is_some() {
                        let _ =
                            crate::agent_process::plain_custody::cleanup_closed_resource(&record);
                    } else {
                        let _ = crate::agent_process::cleanup_closed_record(&record);
                    }
                    #[cfg(not(feature = "integration"))]
                    let _ = crate::agent_process::cleanup_closed_record(&record);
                }
                continue;
            }
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            if record.purpose.is_some() {
                let mut store = self.state.store.lock().map_err(|_| Error::Storage)?;
                let authority = store
                    .integration_context
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .clone()
                    .ok_or(Error::PermissionDenied)?;
                crate::agent_process::plain_custody::retire_cold_record(
                    &mut store,
                    &authority,
                    flow,
                    &record.nonce,
                )?;
                continue;
            }
            if let Some(scope) = crate::acp::callback_scope::Scope::registered(&record.nonce)? {
                scope.seal()?;
            }
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            let retirement_scope = crate::acp::callback_scope::Scope::registered(&record.nonce)?;
            #[cfg(target_os = "linux")]
            self.state
                .write(|store| store.revoke_agent_launch(flow, &record.nonce))?;
            #[cfg(target_os = "linux")]
            let record = self
                .state
                .store
                .lock()
                .unwrap()
                .agent_launches(flow)?
                .into_iter()
                .find(|current| current.nonce == record.nonce)
                .ok_or(Error::Corrupt)?;
            crate::agent_process::revoke_record(&record)?;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            loop {
                let current = self
                    .state
                    .store
                    .lock()
                    .unwrap()
                    .agent_launches(flow)?
                    .into_iter()
                    .find(|current| current.nonce == record.nonce)
                    .ok_or(Error::Corrupt)?;
                if current.closed {
                    break;
                }
                #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
                let callback_scope = retirement_scope.clone();
                #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
                let callback_scope = crate::acp::callback_scope::Scope::registered(&record.nonce)?;
                let proof = if let Some(scope) = callback_scope.as_ref() {
                    tokio::time::timeout_at(deadline, scope.drain())
                        .await
                        .map_err(|_| Error::Busy)?
                } else {
                    crate::acp::callback_scope::Drained::parent_exited(&current)
                };
                #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
                let _retirement = match callback_scope.as_ref() {
                    Some(scope) => Some(
                        tokio::time::timeout_at(deadline, scope.retire())
                            .await
                            .map_err(|_| Error::Busy)?,
                    ),
                    None => None,
                };
                #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
                let current = self
                    .state
                    .store
                    .lock()
                    .unwrap()
                    .agent_launches(flow)?
                    .into_iter()
                    .find(|current| current.nonce == record.nonce)
                    .ok_or(Error::Corrupt)?;
                #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
                if current.closed {
                    break;
                }
                #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
                let current = if proof.is_ok() && current.ready.is_none() {
                    if let Some(scope) = callback_scope.as_ref()
                        && let Some(accepted) = scope.accepted()?
                    {
                        self.state
                            .write(|store| store.own_agent_launch(flow, &accepted))?;
                        self.state
                            .store
                            .lock()
                            .unwrap()
                            .agent_launches(flow)?
                            .into_iter()
                            .find(|record| record.nonce == current.nonce)
                            .ok_or(Error::Corrupt)?
                    } else {
                        current
                    }
                } else {
                    current
                };
                match proof.and_then(|proof| {
                    crate::agent_process::CleanupReceipt::confirm(&database, &current, proof)
                }) {
                    Ok(receipt) => {
                        self.state
                            .write(|store| store.close_agent_launch(flow, &receipt))?;
                        receipt.committed();
                        if let Some(scope) =
                            crate::acp::callback_scope::Scope::registered(&record.nonce)?
                        {
                            scope.unregister()?;
                        }
                        break;
                    }
                    Err(Error::Busy) if tokio::time::Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(25)).await
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }
    /// Original M2 native proof/kill/drain path, after the owner stopped its
    /// business driver and durably fenced. This is not Detached or pin release.
    #[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
    pub(crate) async fn cleanup_quarantined_secret(
        &self,
        authority: &Arc<crate::integration::guard::Authority>,
    ) -> Result<()> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            let mut store = self.state.store.lock().map_err(|_| Error::Storage)?;
            crate::agent_process::plain_custody::resume_cold_records(&mut store, authority)?;
        }
        let flows = {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            let current = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone()
                .ok_or(Error::PermissionDenied)?;
            if !Arc::ptr_eq(&current, authority) {
                return Err(Error::PermissionDenied);
            }
            let flow = store.flow(&authority.flow)?;
            if !crate::integration::native::has_secrets(&flow.definition)
                && flow.definition.plain_agent_custody.is_none()
            {
                return Ok(());
            }
            crate::integration::cleanup::native_flows(&store, authority)?
        };
        let mut failure = None;
        #[cfg(any(windows, target_os = "linux"))]
        {
            let result = async {
                let (mut api, _) = self.plain_integration()?;
                api.retire_plain_agent_connections().await
            }
            .await;
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        // Try the entire responsibility union even if one origin cannot settle.
        // An error is retained; no failed proof becomes Closed or Detached.
        match crate::acp::callback_scope::Scope::retained_scopes(authority) {
            Ok(scopes) => {
                for scope in scopes {
                    let result = async {
                        if let Some(custody) =
                            crate::acp::native_retained::Custody::take(scope.clone())?
                        {
                            custody.finish().await?;
                        } else {
                            scope.seal()?;
                            tokio::time::timeout(Duration::from_secs(30), scope.drain())
                                .await
                                .map_err(|_| Error::Busy)??;
                            scope.unregister()?;
                        }
                        Ok::<(), Error>(())
                    }
                    .await;
                    if let Err(error) = result {
                        failure.get_or_insert(error);
                    }
                }
            }
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
        for flow in flows {
            if let Err(error) = self.cleanup_native_records(&flow, false).await {
                failure.get_or_insert(error);
            }
        }
        {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            if let Err(error) = crate::agent_process::plain_custody::ensure_cold_records_confirmed(
                &store, authority,
            ) {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
    #[cfg(target_os = "macos")]
    async fn cleanup_native_records(&self, flow: &str, keep_cached: bool) -> Result<()> {
        self.cleanup_mac_native_records(flow, keep_cached, keep_cached)
            .await
    }
    #[cfg(target_os = "macos")]
    async fn cleanup_mac_native_records(
        &self,
        flow: &str,
        keep_current_pool: bool,
        keep_registered: bool,
    ) -> Result<()> {
        let records = self
            .state
            .store
            .lock()
            .map_err(|_| Error::Storage)?
            .agent_launches(flow)?;
        for record in records {
            if record.closed {
                continue;
            }
            if (keep_current_pool && self.pool.has_native(&record.nonce).await)
                || (keep_registered && crate::acp::macos_injected::active(&record.nonce)?)
            {
                continue;
            }
            if crate::acp::macos_injected::cleanup_registered(&record.nonce).await? {
                continue;
            }
            let journal = Arc::new(NativeJournal {
                state: self.state.clone(),
                flow: flow.into(),
                node: record.birth_node_id.clone(),
                known: self.known_secrets.clone(),
            });
            crate::acp::macos_injected::cleanup_cold(flow, &record.nonce, journal).await?;
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    async fn cleanup_native_records(&self, flow: &str, keep_cached: bool) -> Result<()> {
        let _ = keep_cached;
        if self
            .state
            .store
            .lock()
            .unwrap()
            .agent_launches(flow)?
            .iter()
            .any(|record| !record.closed)
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    async fn mac_retire_before_business_recovery(
        &self,
        id: &str,
        failed_agent: bool,
    ) -> Result<()> {
        let mut flows = self
            .state
            .store
            .lock()
            .map_err(|_| Error::Storage)?
            .descendant_flows(id)?;
        flows.push(id.into());
        for flow in flows {
            // A failed Code/gate/approval does not invalidate a successful
            // Agent role. Only this Engine's healthy root-flow cache may stay;
            // cold or merely globally registered owners must still retire
            // before any business guard can resolve a value.
            let keep_current_pool = !failed_agent && flow == id;
            if !keep_current_pool {
                self.pool.close_flow(&flow).await;
            }
            self.cleanup_mac_native_records(&flow, keep_current_pool, false)
                .await?;
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    async fn mac_agent_context(
        &self,
        frozen: &crate::definition::FrozenDefinition,
        agent: &AgentNode,
        node: &NodeInstance,
        workspace: &Path,
        permission: &crate::definition::Permission,
    ) -> Result<Option<Arc<crate::acp::injected::Context>>> {
        if agent.secrets.is_empty() {
            return Ok(None);
        }
        use crate::agent_process::{macos_files::DeploymentFiles, macos_model};
        self.cleanup_native_records(&node.flow_instance_id, true)
            .await?;
        let path = self.agent_vm_profiles.clone().ok_or(Error::Configuration)?;
        let files = tokio::task::spawn_blocking(move || DeploymentFiles::load(&path).map(Arc::new))
            .await
            .map_err(|_| Error::Storage)??;
        let profile = files.profile(&agent.runtime)?;
        let original = frozen
            .runtimes
            .get(&agent.runtime)
            .ok_or(Error::Corrupt)?
            .clone();
        let binding = frozen
            .agent_vm_profiles
            .as_ref()
            .and_then(|m| m.get(&agent.runtime))
            .ok_or(Error::Corrupt)?;
        if binding.runtime_sha256 != macos_model::runtime_fingerprint(&agent.runtime, &original)?
            || binding.profile_sha256 != profile.fingerprint()?
            || binding.manifest_sha256 != profile.guest.manifest_sha256
        {
            return Err(Error::Configuration);
        }
        let scope = macos_model::host_scope(frozen, agent, workspace)?;
        if serde_json::to_value(&scope.permission).map_err(|_| Error::Corrupt)?
            != serde_json::to_value(permission).map_err(|_| Error::Corrupt)?
        {
            return Err(Error::Corrupt);
        }
        let nonce =
            uuid::Uuid::from_bytes(crate::vault::crypto::salt().map_err(|_| Error::Storage)?)
                .to_string();
        let request = macos_model::RequestMetadata {
            executor: macos_model::EXECUTOR.into(),
            nonce: nonce.clone(),
            profile_sha256: binding.profile_sha256.clone(),
            runtime_sha256: binding.runtime_sha256.clone(),
            host_scope_sha256: scope.fingerprint()?,
            guest_runtime: profile.guest.runtime(&original)?,
            guest_workspace: "/workspace".into(),
            references: scope.references.clone(),
        };
        request.matches(&agent.runtime, &original, profile, &scope)?;
        let deferred = crate::acp::macos_send::DeferredAgentValues::new(
            frozen,
            agent,
            request.clone(),
            self.vault
                .clone()
                .ok_or(crate::code::CodeError::ProviderMissing)?,
        )?;
        let database = self
            .state
            .store
            .lock()
            .map_err(|_| Error::Storage)?
            .database_path()
            .to_path_buf();
        let root = database
            .parent()
            .ok_or(Error::Configuration)?
            .join(".acpflow-agent-vm");
        {
            use std::os::unix::fs::DirBuilderExt;
            match std::fs::DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(Error::Storage),
            }
        }
        let vault_uuid = scope.vault_uuid;
        let references = scope.references;
        let mac = crate::acp::macos_injected::Context::new(
            crate::acp::macos_injected::Config {
                flow: node.flow_instance_id.clone(),
                node: node.id.clone(),
                runtime: agent.runtime.clone(),
                vault_uuid: vault_uuid.clone(),
                request,
                files,
                root,
                launcher: self.agent_launcher.clone(),
                deferred,
            },
            Arc::new(NativeJournal {
                state: self.state.clone(),
                flow: node.flow_instance_id.clone(),
                node: node.id.clone(),
                known: self.known_secrets.clone(),
            }),
        )?;
        Ok(Some(Arc::new(crate::acp::injected::Context {
            flow_id: node.flow_instance_id.clone(),
            nonce,
            scope: mac.scope(),
            mac: Some(mac),
            runtime: original,
            workspace: workspace.into(),
            deny: agent.workdir_policy.deny.clone(),
            permission: permission.clone(),
            vault_uuid,
            references,
            values: BTreeMap::new(),
        })))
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
        #[cfg(not(any(
            windows,
            target_os = "linux",
            all(target_os = "macos", target_arch = "aarch64")
        )))]
        if !agent.secrets.is_empty() {
            // Unsupported hosts fail before unlocking or creating a process.
            return Err(crate::code::CodeError::IncompatibleExecutor.into());
        }
        #[cfg(target_os = "linux")]
        let cgroup = if agent.secrets.is_empty() {
            None
        } else {
            Some(self.agent_domain()?)
        };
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
        if !agent.secrets.is_empty()
            && flow.definition.event_privacy.as_deref()
                != Some(crate::agent_process::privacy::FORMAT)
        {
            return Err(crate::code::CodeError::IncompatibleExecutor.into());
        }
        let policy = flow.definition.execution_policy.clone();
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        let plain_dispatch = {
            if let Some(family) = &self.family_agent_host {
                let authority = self
                    .native_authority
                    .as_ref()
                    .ok_or(Error::PermissionDenied)?;
                let store = self.state.store.lock().map_err(|_| Error::Storage)?;
                family.matches_dispatch(&store, authority, node, agent, workspace)?;
                // Recovering Plain dispatch below additionally burns the exact
                // original-owner child witness before any Runtime call.
            }
            let family_marked = if let Some(authority) = &self.native_authority {
                self.state
                    .store
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .flow(&authority.flow)?
                    .definition
                    .plain_agent_custody
                    .is_some()
            } else {
                flow.definition.plain_agent_custody.is_some()
            };
            if family_marked && !self.plain_custody_checkpoint {
                return Err(Error::PermissionDenied);
            }
            match &flow.definition.plain_agent_custody {
                Some(descriptor) if descriptor.nodes.contains_key(&agent.id) => {
                    if !agent.secrets.is_empty() || agent.fan_out.is_some() {
                        return Err(Error::PermissionDenied);
                    }
                    if recovering {
                        if self
                            .family_agent_host
                            .as_ref()
                            .is_some_and(|host| !host.is_loop())
                        {
                            self.consume_family_question_continue(node)?;
                        } else {
                            self.consume_marked_question_continue(node)?;
                        }
                    }
                    true
                }
                _ if !agent.secrets.is_empty() => false,
                _ if family_marked => return Err(Error::PermissionDenied),
                _ => false,
            }
        };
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
        #[cfg(target_os = "macos")]
        let context = match self
            .mac_agent_context(
                &flow.definition,
                agent,
                node,
                workspace,
                &transport_permission,
            )
            .await
        {
            Ok(context) => context,
            Err(error) => {
                self.pool.close_key((&agent.runtime, &grant.affinity)).await;
                self.cleanup_native_records(&node.flow_instance_id, true)
                    .await?;
                self.state
                    .write(|store| store.fail_agent_preparation(&node.id))?;
                return Err(error);
            }
        };
        #[cfg(not(target_os = "macos"))]
        let context = if !agent.secrets.is_empty() {
            self.cleanup_native_records(&node.flow_instance_id, true)
                .await?;
            if self.vault.is_some() {
                // Persist guard responsibility BEFORE a provider may reveal
                // even the first of several values. A later missing value or
                // bootstrap failure must not erase that responsibility on cold
                // recovery merely because native authorization never occurred.
                self.state
                    .write(|store| store.start_agent_secret_guard(&node.id))?;
            }
            let values = match self.resolve_agent_values(&flow.definition, agent, &node.id)? {
                Ok(values) => values,
                Err(error) => {
                    self.pool.close_key((&agent.runtime, &grant.affinity)).await;
                    self.cleanup_native_records(&node.flow_instance_id, true)
                        .await?;
                    self.state
                        .write(|store| store.fail_agent_preparation(&node.id))?;
                    return Err(error.into());
                }
            };
            self.state
                .store
                .lock()
                .unwrap()
                .install_agent_privacy(&node.id, &values)?;
            let binding = flow
                .definition
                .secret_bindings
                .as_ref()
                .ok_or(Error::Corrupt)?;
            let nonce =
                uuid::Uuid::from_bytes(crate::vault::crypto::salt().map_err(|_| Error::Storage)?)
                    .to_string();
            let scope = crate::acp::callback_scope::Scope::new(nonce.clone())?;
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            let journal_authority = {
                let store = self.state.store.lock().map_err(|_| Error::Storage)?;
                store
                    .integration_context
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .clone()
            };
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            if let Some(authority) = journal_authority.as_ref() {
                scope.bind_native_owner(authority.clone())?;
            }
            Some(Arc::new(crate::acp::injected::Context {
                flow_id: node.flow_instance_id.clone(),
                #[cfg(target_os = "linux")]
                cgroup: cgroup.ok_or(Error::Corrupt)?,
                nonce,
                scope,
                #[cfg(any(windows, target_os = "linux"))]
                database: self.state.store.lock().unwrap().database_path().to_owned(),
                #[cfg(any(windows, target_os = "linux"))]
                launcher: self.agent_launcher.clone(),
                runtime: runtime.clone(),
                workspace: workspace.into(),
                deny: agent.workdir_policy.deny.clone(),
                permission: transport_permission.clone(),
                vault_uuid: binding.vault_uuid.clone(),
                references: binding.nodes.get(&agent.id).ok_or(Error::Corrupt)?.clone(),
                values,
                #[cfg(any(windows, target_os = "linux"))]
                journal: Arc::new(NativeJournal {
                    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
                    authority: journal_authority,
                    state: self.state.clone(),
                    flow: node.flow_instance_id.clone(),
                    node: node.id.clone(),
                }),
            }))
        } else {
            None
        };
        let use_resume = !grant.reset && (recovering || grant.transferred);
        let sink = self.sink(node, workspace, &agent.workdir_policy.deny)?;
        sink(
            "usage_update",
            json!({"usage":Usage::default(),"source":"pending_turn"}),
        )?;
        let timeout = humantime::parse_duration(&agent.limits.timeout)
            .map_err(|_| Error::Configuration)?
            .saturating_sub(self.state.store.lock().unwrap().active_elapsed(&node.id)?);
        if timeout.is_zero() {
            return Err(Error::AgentTimeout);
        }
        let started = tokio::time::Instant::now();
        let operation = async {
            let session = loop {
                #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
                let plain = if plain_dispatch {
                    let (mut api, caller) = self.plain_integration()?;
                    Some(
                        self.pool
                            .get_or_spawn_plain(
                                (&agent.runtime, &grant.affinity),
                                &mut api,
                                &caller,
                                &node.id,
                                sink.clone(),
                            )
                            .await,
                    )
                } else {
                    None
                };
                #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
                let plain: Option<Result<Arc<crate::acp::Session>>> = None;
                let spawned = if let Some(result) = plain {
                    result
                } else if let Some(context) = &context {
                    self.pool
                        .get_or_spawn_injected(
                            (&agent.runtime, &grant.affinity),
                            context.clone(),
                            sink.clone(),
                        )
                        .await
                } else {
                    self.pool
                        .get_or_spawn(
                            (&agent.runtime, &grant.affinity),
                            runtime,
                            workspace,
                            &agent.workdir_policy.deny,
                            &transport_permission,
                            sink.clone(),
                        )
                        .await
                };
                match spawned {
                    Ok(session) => break session,
                    Err(Error::Busy) => tokio::time::sleep(Duration::from_millis(50)).await,
                    Err(error) => return Err(error),
                }
            };
            let native_nonce = session.native_nonce.clone();
            let known = if native_nonce.is_some() {
                self.known_for_flow(&node.flow_instance_id)?
            } else {
                vec![]
            };
            let state = self.state.clone();
            let instance = node.id.clone();
            let flow_id = node.flow_instance_id.clone();
            let ready: SessionReady = Arc::new(move |id| {
                state.write(|store| {
                    if store.flow(&flow_id)?.status != FlowStatus::Running {
                        return Err(Error::AgentCancelled);
                    }
                    let generation = store.latest_sequence()? as u64 + 1;
                    if crate::code::contains_secret(
                        &json!(id),
                        &known.iter().map(String::as_str).collect(),
                    ) {
                        return Err(Error::Corrupt);
                    }
                    let outcome = store.set_session_for_launch(
                        &instance,
                        id,
                        generation,
                        native_nonce.as_deref(),
                    )?;
                    if store.flow(&flow_id)?.status != FlowStatus::Running {
                        return Err(Error::AgentCancelled);
                    }
                    Ok(outcome)
                })?;
                fault_hook("agent-session-ready", &instance);
                if state
                    .store
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .flow(&flow_id)?
                    .status
                    != FlowStatus::Running
                {
                    return Err(Error::AgentCancelled);
                }
                Ok(())
            });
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
                #[cfg(feature = "integration")]
                {
                    let store = self.state.store.lock().map_err(|_| Error::Storage)?;
                    let authority = store
                        .integration_context
                        .lock()
                        .map_err(|_| Error::Storage)?
                        .clone();
                    session
                        .capture
                        .lock()
                        .map_err(|_| Error::Storage)?
                        .integration_write_fence =
                        authority.map(|authority| crate::integration::guard::WriteFence {
                            authority,
                            path: store.database_path().to_owned(),
                        });
                }
                session.set_permission_handler(self.permission_handler(
                    node,
                    agent,
                    policy,
                    runtime,
                    PermissionConnection {
                        workspace,
                        callbacks: session.callbacks.clone(),
                    },
                )?);
            }
            #[cfg(feature = "integration")]
            session.set_question_handler(self.question_handler(node)?);
            Ok((session, input))
        };
        let result = async {
            let (session, input) = tokio::select! {
                result=operation=>result?,
                _=tokio::time::sleep(timeout)=>return Err(Error::AgentTimeout),
                _=cancel.cancelled()=>return Err(Error::AgentCancelled),
            };
            let turn = session
                .prompt(
                    &input,
                    sink.clone(),
                    cancel,
                    timeout.saturating_sub(started.elapsed()),
                )
                .await?;
            let envelope = Envelope::normalize(
                meta(node),
                turn.text,
                turn.stop_reason,
                self.attempt_usage(node)?,
                definition.schemas.get(&agent.id),
            )?;
            if context.is_some() {
                let known = self.known_for_flow(&node.flow_instance_id)?;
                let check = json!([&envelope.text, &envelope.structured]);
                if crate::code::contains_secret(&check, &known.iter().map(String::as_str).collect())
                    || known
                        .iter()
                        .any(|value| event::encode(&check).is_ok_and(|text| text.contains(value)))
                {
                    return Err(crate::code::CodeError::SecretOutput.into());
                }
            }
            Ok(envelope)
        }
        .await;
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        let retained_plain = plain_dispatch;
        #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
        let retained_plain = false;
        if (context.is_some() || retained_plain)
            && result
                .as_ref()
                .is_err_and(|error| !matches!(error, Error::AwaitingHuman))
        {
            self.pool.close_key((&agent.runtime, &grant.affinity)).await;
            self.cleanup_native_records(&node.flow_instance_id, true)
                .await?;
        }
        result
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
    #[cfg(feature = "integration")]
    fn question_handler(
        &self,
        node: &NodeInstance,
    ) -> Result<Option<crate::integration::inner_question::Handler>> {
        let enabled = {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            let context = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone();
            if let Some(authority) = context.filter(|a| a.questions) {
                #[cfg(not(windows))]
                {
                    authority.flow == node.flow_instance_id
                }
                #[cfg(windows)]
                {
                    if authority.flow == node.flow_instance_id {
                        #[cfg(windows)]
                        if let Some(host) = self
                            .family_agent_host
                            .as_ref()
                            .filter(|host| host.is_loop())
                        {
                            let flow = store.flow(&authority.flow)?;
                            let agent = flow
                                .definition
                                .definition
                                .nodes
                                .iter()
                                .find_map(|spec| match spec {
                                    Node::Agent(agent) if agent.id == node.node_id => Some(agent),
                                    _ => None,
                                })
                                .ok_or(Error::PermissionDenied)?;
                            if !agent.secrets.is_empty() {
                                false
                            } else {
                                host.matches_dispatch(
                                    &store,
                                    &authority,
                                    node,
                                    agent,
                                    &flow.workspace,
                                )?;
                                true
                            }
                        } else {
                            true
                        }
                        #[cfg(not(windows))]
                        {
                            true
                        }
                    } else if let Some(host) = &self.family_agent_host {
                        let flow = store.flow(&node.flow_instance_id)?;
                        let agent = flow
                            .definition
                            .definition
                            .nodes
                            .iter()
                            .find_map(|spec| match spec {
                                Node::Agent(agent) if agent.id == node.node_id => Some(agent),
                                _ => None,
                            })
                            .ok_or(Error::PermissionDenied)?;
                        host.matches_dispatch(&store, &authority, node, agent, &flow.workspace)?;
                        true
                    } else {
                        false
                    }
                }
            } else {
                false
            }
        };
        if !enabled {
            return Ok(None);
        }
        let state = self.state.clone();
        let node = node.clone();
        let known = self.question_known_for_flow(&node.flow_instance_id)?;
        Ok(Some(Arc::new(move |form| {
            use crate::integration::inner_question::Action;
            let question = state.write(|store| {
                store.request_question(
                    &node.id,
                    &form.question,
                    &form.logical,
                    &form.message,
                    &form.schema,
                    &known,
                )
            })?;
            if question.status == "pending" {
                return Ok(Action::Pending);
            }
            let answer =
                state.write(|store| store.consume_question(&question.request_id, &known))?;
            Ok(Action::Answer {
                outcome: answer.outcome(),
                data: answer.data().cloned(),
            })
        })))
    }
    fn permission_handler(
        &self,
        node: &NodeInstance,
        agent: &AgentNode,
        policy: crate::permission::ExecutionPolicy,
        runtime: &crate::definition::Runtime,
        connection: PermissionConnection<'_>,
    ) -> Result<crate::permission::PermissionHandler> {
        use crate::permission::{HostDecision, PermissionAction, PermissionPolicy};
        let effective = match agent.permission {
            crate::definition::Permission::AutoApprove => PermissionPolicy::Auto,
            crate::definition::Permission::RequireApproval => PermissionPolicy::Human,
            crate::definition::Permission::Inherit => policy.permission_policy,
        };
        let state = self.state.clone();
        let node = node.clone();
        let original =
            event::digest(event::canonical_encode(&(runtime, connection.workspace))?.as_bytes());
        let frozen = self
            .state
            .store
            .lock()
            .unwrap()
            .flow(&node.flow_instance_id)?
            .definition;
        let runtime_fingerprint =
            crate::agent_process::privacy::bind_fingerprint(&frozen, agent, &original)?;
        let known = if connection.callbacks.is_some() {
            self.known_for_flow(&node.flow_instance_id)?
        } else {
            vec![]
        };
        let callbacks = connection.callbacks;
        let host: Arc<dyn crate::permission::PermissionHost> = self
            .host
            .clone()
            .unwrap_or_else(|| Arc::new(crate::permission::MockHost(policy.simulated_host)));
        let host_tasks = self.host_tasks.clone();
        #[cfg(feature = "integration")]
        let integration_readonly = {
            let store = self.state.store.lock().map_err(|_| Error::Storage)?;
            let authority = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?;
            authority
                .as_ref()
                .is_some_and(|a| a.flow == node.flow_instance_id && !a.tool_permissions)
        };
        Ok(Arc::new(move |details| {
            #[cfg(feature = "integration")]
            if integration_readonly {
                return Ok(PermissionAction::Deny);
            }
            if effective == PermissionPolicy::Auto {
                return Ok(PermissionAction::Allow);
            }
            if crate::code::contains_secret(details, &known.iter().map(String::as_str).collect())
                || known
                    .iter()
                    .any(|value| event::encode(details).is_ok_and(|text| text.contains(value)))
            {
                return Err(Error::Corrupt);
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
                let host_lease = callbacks.as_ref().map(|scope| scope.enter()).transpose()?;
                let task = tokio::spawn(async move {
                    let _host_lease = host_lease;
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

/// Fixed test-only result barrier: the original before-mark release must not
/// also release an observed Scope refusal before its caller can quarantine.
#[cfg(all(test, windows, feature = "test-hooks"))]
fn pause_scope_send_refusal(flow: &str) {
    if std::env::var("ACPFLOW_TEST_SCOPE_SEND_REFUSAL_FLOW")
        .ok()
        .as_deref()
        != Some(flow)
    {
        return;
    }
    let marker = std::env::var_os("ACPFLOW_TEST_SCOPE_SEND_REFUSAL_MARKER")
        .expect("scope-refusal test marker required");
    let release = std::env::var_os("ACPFLOW_TEST_SCOPE_SEND_REFUSAL_RELEASE")
        .expect("scope-refusal test release required");
    std::fs::write(marker, b"AgentCancelled").expect("scope-refusal test marker write");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !Path::new(&release).exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "scope-refusal test release deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod root_profile_preparation_tests {
    use super::*;
    use crate::agent_process::macos_model::{PROFILE_FORMAT, ProfileSet};
    fn fixture(secret: bool) -> (tempfile::TempDir, LoadedDefinition, Engine) {
        let root = tempfile::tempdir().unwrap();
        let names = if secret { vec!["PUBLIC_KEY"] } else { vec![] };
        let source = json!({
            "acpflow_version":"1", "flow":{"id":"profile_preparation","contract_version":"1"},
            "runtimes":{"r":{"command":"never-executed","secret_env_allowlist":names}},
            "nodes":[{"id":"a","type":"agent","runtime":"r","secrets":names,
                "input":{"template":"public"},"output_contract":{"structured":"none"}}],
            "edges":[{"id":"enter","from":"start","to":"a"},{"id":"leave","from":"a","to":"end"}]
        });
        let path = root.path().join("flow.json");
        std::fs::write(&path, serde_json::to_vec(&source).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&path).unwrap();
        let engine = Engine::new(
            Store::open(&root.path().join("flow.sqlite3")).unwrap(),
            Arc::new(|_| Ok(())),
        );
        (root, definition, engine)
    }
    #[tokio::test]
    async fn root_plain_preparation_never_requires_a_profile_or_calls_loader() {
        let (_root, definition, engine) = fixture(false);
        assert!(
            engine
                .fresh_profile_snapshot("plain", &definition, |_| {
                    panic!("no profile loader for a flow without injected Agent values")
                })
                .unwrap()
                .is_none()
        );
    }
    #[tokio::test]
    async fn root_profile_loader_runs_outside_the_store_mutex() {
        let (root, definition, mut engine) = fixture(true);
        engine.agent_vm_profiles = Some(root.path().join("not-opened-by-this-model.json"));
        let expected = ProfileSet {
            format: PROFILE_FORMAT.into(),
            runtimes: BTreeMap::new(),
        };
        let result = engine
            .fresh_profile_snapshot("new-flow", &definition, |path| {
                assert_eq!(path, engine.agent_vm_profiles.as_deref().unwrap());
                let _store = engine
                    .state
                    .store
                    .try_lock()
                    .expect("loader must not hold Store");
                Ok(expected.clone())
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }
}
