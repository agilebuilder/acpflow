//! Operator setup and the common caller-scoped integration facade.
//! No serde request, supplied principal name or operation ID creates authority.
use super::{
    admission, guard,
    request::{Command, Request},
};
use crate::{
    Error, Result,
    definition::{FrozenDefinition, LoadedDefinition, Node, Permission},
    event,
    permission::ExecutionPolicy,
    state::FlowStatus,
    store::{Store, sql},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bundle {
    pub definition: FrozenDefinition,
    pub workspace: PathBuf,
    pub(crate) profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) questions: Option<Value>,
}
impl Bundle {
    pub(crate) fn read(connection: &Connection, workflow: &str, revision: &str) -> Result<Self> {
        Self::read_checked(connection, workflow, revision, false)
    }
    // Authenticate an already-persisted catalog/birth association. This returns
    // static metadata only and cannot grant Start, dispatch or a fresh epoch.
    pub(crate) fn read_historical(
        connection: &Connection,
        workflow: &str,
        revision: &str,
    ) -> Result<Self> {
        Self::read_checked(connection, workflow, revision, true)
    }
    #[cfg(all(test, windows))]
    pub(crate) fn read_plain_family_checkpoint(
        connection: &Connection,
        workflow: &str,
        revision: &str,
    ) -> Result<Self> {
        Self::read_checked(connection, workflow, revision, true)
    }
    fn read_checked(
        connection: &Connection,
        workflow: &str,
        revision: &str,
        family_checkpoint: bool,
    ) -> Result<Self> {
        let raw: String = sql(connection.query_row(
            "SELECT bundle FROM integration_catalog WHERE workflow_id=?1 AND revision=?2",
            params![workflow, revision],
            |r| r.get(0),
        ))?;
        let bundle: Self = serde_json::from_str(&raw).map_err(|_| Error::Corrupt)?;
        if !matches!(
            bundle.profile.as_str(),
            "read_only_v1" | "approval_v1" | "permission_v1" | "interactive_v1"
        ) || bundle.revision()? != revision
        {
            return Err(Error::Corrupt);
        }
        if bundle.profile == "interactive_v1"
            && sql(connection.query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0)))? != 11
        {
            return Err(Error::Corrupt);
        }
        bundle.loaded_checked(family_checkpoint)?;
        Ok(bundle)
    }
    fn revision(&self) -> Result<String> {
        Ok(event::digest(event::canonical_encode(self)?.as_bytes()))
    }
    fn loaded(&self) -> Result<LoadedDefinition> {
        self.loaded_checked(false)
    }
    fn loaded_checked(&self, family_checkpoint: bool) -> Result<LoadedDefinition> {
        // A known family marker enables static catalog validation only. Actual
        // execution still requires its separate positive owner capability.
        let loop_mode = super::family_setup::loop_shape(&self.definition);
        let family_checkpoint = loop_mode
            || (family_checkpoint && self.definition.plain_agent_custody.is_some())
            || self
                .definition
                .integration_worker
                .as_ref()
                .is_some_and(|worker| worker.is_family_mode());
        let loaded = LoadedDefinition::from_frozen(self.definition.clone())?;
        if loop_mode {
            if self.profile != "interactive_v1" {
                return Err(Error::PermissionDenied);
            }
            #[cfg(windows)]
            super::loop_snapshot::questions(&self.definition, self.questions.as_ref())?;
        }
        if self.definition.integration_worker.is_some() && self.profile != "interactive_v1" {
            return Err(Error::PermissionDenied);
        }
        crate::agent_process::plain_bindings::validate_scope(&self.definition, &self.workspace)?;
        if self.definition.secret_bindings.is_some()
            || (super::native::has_secrets(&self.definition)
                && !super::native::secret_only(&self.definition)
                && !family_checkpoint)
        {
            return Err(Error::PermissionDenied);
        }
        match (self.profile.as_str(), &self.questions) {
            ("interactive_v1", Some(value)) => {
                let policy =
                    super::question::QuestionPolicy::parse(event::encode(value)?.as_bytes())
                        .map_err(|_| Error::Corrupt)?;
                policy.validate_nodes(&loaded).map_err(|_| Error::Corrupt)?;
                if self
                    .definition
                    .integration_worker
                    .as_ref()
                    .is_some_and(|worker| {
                        worker.mode == crate::code::integration_worker::LINUX_FAMILY_MODE
                    })
                    && !policy.is_empty()
                {
                    return Err(Error::PermissionDenied);
                }
            }
            ("interactive_v1", None) | (_, Some(_)) => return Err(Error::Corrupt),
            _ => {}
        }
        if family_checkpoint
            && loaded.definition.nodes.iter().any(|node| match node {
                Node::Agent(agent) => {
                    agent.secrets.is_empty()
                        && !self
                            .definition
                            .plain_agent_custody
                            .as_ref()
                            .is_some_and(|descriptor| descriptor.nodes.contains_key(&agent.id))
                }
                _ => false,
            })
        {
            return Err(Error::PermissionDenied);
        }
        if (!family_checkpoint && loaded.definition.loop_region.is_some())
            || loaded.definition.nodes.iter().any(|node| match node {
                Node::Agent(a) => {
                    (!family_checkpoint && a.fan_out.is_some())
                        || matches!(a.permission, Permission::AutoApprove)
                }
                Node::Code(c) => !c.secrets.is_empty(),
                Node::Approval(_) => !matches!(
                    self.profile.as_str(),
                    "approval_v1" | "permission_v1" | "interactive_v1"
                ),
                Node::Gate(_) => false,
            })
        {
            return Err(Error::PermissionDenied);
        }
        Ok(loaded)
    }
}
/// Read once from a protected local profile. Never serialize/log it or pass it
/// through argv/env; transport bootstrap is responsible for file ACL validation.
pub struct Credential(Zeroizing<[u8; 32]>);
impl Credential {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
    pub fn expose_for_protected_storage(&self) -> &[u8; 32] {
        &self.0
    }
}
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential([omitted])")
    }
}
/// Server-minted session capability, intentionally not Deserialize/Serialize.
pub struct Caller {
    pub(crate) installation: String,
    pub(crate) principal: String,
    pub(crate) session: String,
}
impl fmt::Debug for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Caller([omitted])")
    }
}
impl Caller {
    pub(crate) fn check(&self, connection: &Connection, scope: Option<(&str, &str)>) -> Result<()> {
        let allowed:bool=sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM integration_installation i,integration_principals p JOIN integration_sessions s ON s.principal_id=p.principal_id WHERE i.singleton=1 AND i.installation_id=?1 AND p.principal_id=?2 AND p.enabled=1 AND s.session_id=?3 AND s.phase='active')",params![self.installation,self.principal,self.session],|r|r.get(0)))?;
        if !allowed {
            return Err(Error::PermissionDenied);
        }
        if let Some((workflow, revision)) = scope {
            let allowed:bool=sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM integration_scopes WHERE principal_id=?1 AND workflow_id=?2 AND revision=?3)",params![self.principal,workflow,revision],|r|r.get(0)))?;
            if !allowed {
                return Err(Error::PermissionDenied);
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationView {
    pub operation_id: String,
    pub flow_id: String,
    pub workflow: String,
    pub revision: String,
    pub status: FlowStatus,
    pub controller_epoch: u64,
    pub controller_phase: ControllerPhase,
}
/// Safe final/public projection. No event hashes, artifacts or runtime details.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicOutput {
    pub text: String,
    pub structured: Value,
    pub stop_reason: crate::envelope::StopReason,
    pub error_class: Option<crate::state::ErrorClass>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationSnapshot {
    pub v: u8,
    pub operation: OperationView,
    pub output: Option<PublicOutput>,
    pub usage: crate::metering::TokenTotals,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControllerPhase {
    Fenced,
    Active,
    Quiescing,
    Detached,
}
/// Holds the sole OS controller lock. Dropping this handle revokes subsequent
/// callback writes; no active detach/reattach/recovery capability is advertised.
pub struct Controller {
    pub(crate) authority: Arc<guard::Authority>,
    pub(crate) path: PathBuf,
    pub(crate) engine: super::control::EngineBinding,
    started: bool,
    #[cfg(any(windows, target_os = "linux"))]
    pub(in crate::integration) worker_pin: Option<Arc<super::mixed_worker::PinnedWorker>>,
    native_host: Option<Arc<super::native::SecretAgentHost>>,
    plain_host: Option<Arc<super::native::PlainAgentHost>>,
    family_setup: Option<Arc<super::family_setup::FamilySetup>>,
    #[cfg(target_os = "linux")]
    pub(in crate::integration) initial_family: Option<super::family_unadmitted::InitialWitness>,
}
impl Controller {
    #[cfg(target_os = "linux")]
    pub(in crate::integration) fn assert_never_driven_prefix(&self) -> Result<()> {
        let binding = self.engine.lock().map_err(|_| Error::Storage)?;
        if self.started
            || binding.engine.is_some()
            || binding.phase != super::control::DrivePhase::Ready
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub(in crate::integration) fn family_owner_capability(
        &self,
    ) -> Option<Arc<super::family_setup::FamilySetup>> {
        self.family_setup.clone()
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub(in crate::integration) fn marked_owner_capability(
        &self,
    ) -> Result<Arc<super::native::PlainAgentHost>> {
        self.plain_host.clone().ok_or(Error::PermissionDenied)
    }
    pub fn operation_id(&self) -> &str {
        &self.authority.operation
    }
    pub fn flow_id(&self) -> &str {
        &self.authority.flow
    }
    pub fn epoch(&self) -> u64 {
        self.authority.epoch
    }
    pub fn control(&self) -> super::control::Control {
        super::control::Control {
            authority: self.authority.clone(),
            path: self.path.clone(),
            engine: self.engine.clone(),
        }
    }
    /// Own one real Engine turn and await its process shutdown before releasing
    /// a terminal controller. Pending/uncertain work remains fenced; this is not
    /// active detach, attach or crash recovery.
    pub async fn drive(
        &mut self,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
    ) -> Result<crate::engine::Outcome> {
        let engine = self.make_engine(observer, worker)?;
        self.drive_prepared(engine).await
    }
    /// Internal owner has retained this exact Engine before its task is admitted.
    pub(crate) async fn drive_prepared(
        &mut self,
        engine: Arc<crate::engine::Engine>,
    ) -> Result<crate::engine::Outcome> {
        let bound = self
            .engine
            .lock()
            .map_err(|_| Error::Storage)?
            .engine
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .ok_or(Error::Busy)?;
        if !self.started || !Arc::ptr_eq(&bound, &engine) {
            return Err(Error::PermissionDenied);
        }
        engine.check_integration_owner(&self.authority, &self.path)?;
        let outcome = engine.drive(&self.authority.flow).await;
        if outcome.as_ref().is_ok_and(|o| o.status.terminal()) {
            self.finish_owned_terminal(engine.clone()).await?;
        } else {
            engine.shutdown().await;
        }
        self.engine.lock().map_err(|_| Error::Storage)?.phase = match &outcome {
            Ok(o) if o.status.terminal() => super::control::DrivePhase::Closed,
            Ok(o) if o.status == FlowStatus::WaitingHuman => super::control::DrivePhase::Paused,
            _ => super::control::DrivePhase::Uncertain,
        };
        outcome
    }
    pub(crate) fn make_engine(
        &mut self,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
    ) -> Result<Arc<crate::engine::Engine>> {
        self.make_engine_with_host(observer, worker, None, None)
    }
    pub(crate) fn make_engine_with_host(
        &mut self,
        observer: crate::engine::Observer,
        worker: Option<&Path>,
        host: Option<Arc<dyn crate::permission::PermissionHost>>,
        retained: Option<&mut Option<Arc<crate::engine::Engine>>>,
    ) -> Result<Arc<crate::engine::Engine>> {
        if (self.plain_host.is_some() || self.family_setup.is_some()) && retained.is_none() {
            return Err(Error::PermissionDenied);
        }
        if self.authority.tool_permissions && host.is_none() {
            return Err(Error::PermissionDenied);
        }
        if self.started {
            return Err(Error::Busy);
        }
        let store = self.open_store()?;
        #[cfg(any(windows, target_os = "linux"))]
        let worker = if let Some(pin) = &self.worker_pin {
            pin.check(&store.flow(&self.authority.flow)?.definition, worker)?;
            Some(pin.path())
        } else {
            if store
                .flow(&self.authority.flow)?
                .definition
                .integration_worker
                .is_some()
            {
                return Err(Error::PermissionDenied);
            }
            worker
        };
        #[cfg(not(any(windows, target_os = "linux")))]
        if store
            .flow(&self.authority.flow)?
            .definition
            .integration_worker
            .is_some()
        {
            return Err(Error::PermissionDenied);
        }
        let engine = crate::engine::Engine::new(store, observer);
        #[cfg(any(windows, target_os = "linux"))]
        let engine = if let Some(family) = &self.family_setup {
            family.secret_host().configure(engine)?
        } else if let Some(host) = &self.native_host {
            host.configure(engine)?
        } else {
            engine
        };
        #[cfg(not(any(windows, target_os = "linux")))]
        let engine = if let Some(host) = &self.native_host {
            host.configure(engine)?
        } else {
            engine
        };
        let engine = if let Some(host) = &self.plain_host {
            host.configure(engine)?
        } else {
            engine
        };
        #[cfg(any(windows, target_os = "linux"))]
        let engine = if let Some(family) = &self.family_setup {
            family.configure(engine)?
        } else {
            engine
        };
        let engine = if self.authority.questions {
            engine.with_question_interactions()
        } else {
            engine
        };
        let engine = if let Some(worker) = worker {
            engine.with_code_worker(worker)
        } else {
            engine
        };
        #[cfg(target_os = "linux")]
        let engine = if let Some(pin) = &self.worker_pin {
            engine.with_family_worker_image(pin.image())?
        } else {
            engine
        };
        let engine = if let Some(host) = host {
            engine.with_host(host)
        } else {
            engine
        };
        let engine = Arc::new(engine);
        let mut binding = self.engine.lock().map_err(|_| Error::Storage)?;
        // Commit construction only after all fallible no-dispatch preparation.
        self.started = true;
        binding.engine = Some(Arc::downgrade(&engine));
        binding.phase = super::control::DrivePhase::Driving;
        if let Some(slot) = retained {
            *slot = Some(engine.clone());
        }
        Ok(engine)
    }
    pub(crate) fn finish_terminal(&mut self) -> Result<()> {
        let mut store = self.open_store()?;
        store.consistent_read(|store| {
            crate::recovery::scan(store)?;
            let mut processes = std::collections::BTreeMap::<(Option<String>, u64), i64>::new();
            for event in store.events(Some(&self.authority.flow))? {
                if matches!(event.kind.as_str(), "process_spawned" | "process_exit") {
                    let pid = event.payload["pid"].as_u64().ok_or(Error::Corrupt)?;
                    *processes.entry((event.node_instance_id, pid)).or_default() +=
                        if event.kind == "process_spawned" {
                            1
                        } else {
                            -1
                        };
                }
            }
            if processes.values().any(|count| *count != 0) {
                return Err(Error::Busy);
            }
            Ok(())
        })?;
        let operation = &self.authority.operation;
        let epoch = self.authority.epoch;
        let flow = &self.authority.flow;
        store.apply(crate::event::NewEvent{event_id:format!("{flow}:controller-closed:{epoch}"),flow_instance_id:flow.clone(),node_instance_id:None,kind:"IntegrationDriverDetached".into(),payload:serde_json::json!({"version":1,"operation_id":operation,"controller_epoch":epoch,"reason":"terminal_shutdown"})},None,|tx,_|{
            if !crate::store::get_flow(tx,flow)?.status.terminal(){return Err(Error::Transition)}
            let quiesced=sql(tx.execute("UPDATE integration_controllers SET phase='quiescing' WHERE operation_id=?1 AND epoch=?2 AND phase='active'",params![operation,epoch as i64]))?;
            if quiesced!=1{return Err(Error::Conflict)}
            let updated=sql(tx.execute("UPDATE integration_controllers SET phase='detached' WHERE operation_id=?1 AND epoch=?2 AND phase='quiescing'",params![operation,epoch as i64]))?;
            if updated!=1{return Err(Error::Conflict)}
            Ok(false)
        })?;
        self.authority.live.store(false, Ordering::Release);
        self.authority
            .lock
            .lock()
            .map_err(|_| Error::Storage)?
            .take();
        Ok(())
    }
    pub(crate) async fn finish_owned_terminal(
        &mut self,
        engine: Arc<crate::engine::Engine>,
    ) -> Result<()> {
        if super::guard::version(&self.control().store()?.connection)? == 2 {
            self.control().finish_owned_terminal(engine).await
        } else {
            engine.shutdown().await;
            self.finish_terminal()
        }
    }
    pub fn open_store(&self) -> Result<Store> {
        if !self.authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        let store = Store::open_existing_integration(&self.path)?;
        let installation: String = sql(store.connection.query_row(
            "SELECT installation_id FROM integration_installation WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        if installation != self.authority.installation {
            return Err(Error::PermissionDenied);
        }
        *store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)? = Some(self.authority.clone());
        guard::check(&store.connection, &self.authority.flow)?;
        Ok(store)
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        self.authority.live.store(false, Ordering::Release);
    }
}
/// Trusted staging handle; no transport capability or native recovery claim.
/// Failed/unknown confirmation retains its actual lock and no business rights.
#[doc(hidden)]
pub struct DetachedAcquisition {
    pending: Arc<super::cleanup::acquisition::Pending>,
}
impl DetachedAcquisition {
    #[cfg(any(windows, target_os = "linux"))]
    pub(in crate::integration) fn confirm_native(
        pending: &Arc<super::cleanup::acquisition::Pending>,
        caller: Arc<Caller>,
        host: Arc<super::native::PlainAgentHost>,
    ) -> Result<Arc<super::marked_owner::Owner>> {
        let (authority, path) = super::cleanup::acquisition::confirm(pending, &caller)?;
        // No await, formatting or fallible Engine preparation between actual
        // confirmation and positive ownership of this exact Controller.
        let controller = Controller {
            authority,
            path,
            engine: Arc::default(),
            started: false,
            #[cfg(any(windows, target_os = "linux"))]
            worker_pin: None,
            native_host: None,
            plain_host: Some(host),
            family_setup: None,
            #[cfg(target_os = "linux")]
            initial_family: None,
        };
        super::marked_owner::Owner::register(controller, caller)
    }
    #[cfg(all(test, windows, feature = "test-hooks"))]
    pub(crate) fn pending_for_test(&self) -> &Arc<super::cleanup::acquisition::Pending> {
        &self.pending
    }
    pub fn confirm(&self, caller: &Caller) -> Result<Controller> {
        let (authority, path) = super::cleanup::acquisition::confirm(&self.pending, caller)?;
        Ok(Controller {
            authority,
            path,
            engine: Arc::default(),
            started: false,
            #[cfg(any(windows, target_os = "linux"))]
            worker_pin: None,
            native_host: None,
            plain_host: None,
            family_setup: None,
            #[cfg(target_os = "linux")]
            initial_family: None,
        })
    }
}
pub struct StartReceipt {
    pub view: OperationView,
    pub controller: Option<Controller>,
}
type RetainStart<'a> = dyn FnMut(Controller, StartRetention, &mut Store) -> Result<()> + 'a;
enum StartRetention {
    Known,
    Failed,
}

/// Trusted local setup. Possession of a Store in the same process is an owner
/// API, not a sandbox against a malicious Rust embedder or same-OS owner.
pub struct Integration {
    pub(crate) store: Store,
    #[cfg(any(windows, target_os = "linux"))]
    recovery_host: Option<Arc<super::native::PlainAgentHost>>,
    native_host: Option<Arc<super::native::SecretAgentHost>>,
    plain_host: Option<Arc<super::native::PlainAgentHost>>,
    plain_selection: Option<Arc<super::native::PlainAgentSelection>>,
    integration_worker: Option<crate::code::integration_worker::IntegrationWorker>,
    family_setup: Option<Arc<super::family_setup::FamilySetup>>,
    family_host: Option<Arc<super::family_setup::FamilySetup>>,
}
impl Integration {
    pub fn setup(mut store: Store) -> Result<Self> {
        store.enable_integration()?;
        Ok(Self {
            store,
            #[cfg(any(windows, target_os = "linux"))]
            recovery_host: None,
            native_host: None,
            plain_host: None,
            plain_selection: None,
            integration_worker: None,
            family_setup: None,
            family_host: None,
        })
    }
    pub fn open(path: &Path) -> Result<Self> {
        let store = Store::open_existing_integration(path)?;
        guard::verify(&store.connection)?;
        Ok(Self {
            store,
            #[cfg(any(windows, target_os = "linux"))]
            recovery_host: None,
            native_host: None,
            plain_host: None,
            plain_selection: None,
            integration_worker: None,
            family_setup: None,
            family_host: None,
        })
    }
    // Keep reverse installation orders closed on the new Linux recovery route.
    fn reject_linux_recovery_overlap(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if self.recovery_host.is_some() {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
    /// Trusted local Linux cleanup selection bound to its protected declaration.
    /// This is not Start permission or a transport-selectable mode.
    #[cfg(target_os = "linux")]
    pub fn with_linux_plain_recovery_host(
        mut self,
        selection: super::native::PlainAgentSelection,
    ) -> Result<Self> {
        if self.native_host.is_some()
            || self.plain_host.is_some()
            || self.plain_selection.is_some()
            || self.family_setup.is_some()
            || self.family_host.is_some()
            || self.integration_worker.is_some()
            || self.recovery_host.is_some()
        {
            return Err(Error::PermissionDenied);
        }
        self.recovery_host = Some(Arc::new(selection.linux_recovery_host(&self.store)?));
        Ok(self)
    }
    /// Private qualification compatibility; real checks use the ordinary path.
    #[cfg(all(test, target_os = "linux", feature = "test-hooks"))]
    pub(crate) fn with_linux_plain_recovery_host_qualification(
        self,
        selection: super::native::PlainAgentSelection,
    ) -> Result<Self> {
        self.with_linux_plain_recovery_host(selection)
    }
    /// Explicit trusted Windows deployment selection for cold cleanup only.
    /// This does not enable Start, Attach or automatic business continuation.
    #[cfg(windows)]
    pub fn with_windows_plain_recovery_host(
        mut self,
        selection: super::native::PlainAgentSelection,
    ) -> Result<Self> {
        if self.native_host.is_some()
            || self.plain_host.is_some()
            || self.plain_selection.is_some()
            || self.family_setup.is_some()
            || self.family_host.is_some()
            || self.integration_worker.is_some()
            || self.recovery_host.is_some()
        {
            return Err(Error::PermissionDenied);
        }
        self.recovery_host = Some(Arc::new(selection.recovery_host(&self.store)?));
        Ok(self)
    }
    /// Accept incurred cleanup after actual creator loss. Caller and immutable
    /// deployment are checked before inspecting locks or taking custody.
    #[cfg(any(windows, target_os = "linux"))]
    pub fn begin_native_cleanup(
        &self,
        caller: &Caller,
        request: &Request,
    ) -> Result<super::NativeRecovery> {
        let host = self.recovery_host.as_ref().ok_or(Error::PermissionDenied)?;
        super::native_recovery::begin(self, caller, request, host.clone())
    }
    /// Local owner capability only. Caller tokens and catalog references cannot
    /// construct it, unlock a Vault, or select a native helper over a transport.
    pub fn with_secret_agent_host(mut self, host: super::native::SecretAgentHost) -> Result<Self> {
        self.reject_linux_recovery_overlap()?;
        if self.family_setup.is_some() {
            return Err(Error::PermissionDenied);
        }
        host.matches(self.store.database_path())?;
        if guard::version(&self.store.connection)? != 2 {
            return Err(Error::PermissionDenied);
        }
        self.native_host = Some(Arc::new(host));
        Ok(self)
    }
    /// Trusted catalog setup only; no transport command can select this mode.
    pub fn with_plain_agent_selection(
        mut self,
        selection: super::native::PlainAgentSelection,
    ) -> Result<Self> {
        self.reject_linux_recovery_overlap()?;
        if self.family_setup.is_some() {
            return Err(Error::PermissionDenied);
        }
        if guard::version(&self.store.connection)? != 2 {
            return Err(Error::PermissionDenied);
        }
        self.plain_selection = Some(Arc::new(selection));
        Ok(self)
    }
    /// Trusted local-owner catalog setup only. It never unlocks a Vault or
    /// accepts configuration from RPC. This metadata-only selection cannot
    /// Start a family; execution requires the distinct owning-host selection.
    pub fn with_same_process_family_setup(
        mut self,
        plain: super::native::PlainAgentSelection,
        secrets: super::native::SecretAgentHost,
        worker: crate::code::integration_worker::IntegrationWorker,
    ) -> Result<Self> {
        self.reject_linux_recovery_overlap()?;
        if self.family_setup.is_some()
            || self.native_host.is_some()
            || self.plain_host.is_some()
            || self.plain_selection.is_some()
            || self.integration_worker.is_some()
        {
            return Err(Error::PermissionDenied);
        }
        self.family_setup = Some(Arc::new(super::family_setup::FamilySetup::new(
            &self.store,
            plain,
            secrets,
            worker,
        )?));
        Ok(self)
    }
    /// Explicit trusted local execution selection. Metadata-only setup remains
    /// a separate operation; no request/profile can construct this capability.
    /// The original Owner must retain the Engine before admitting its producer.
    pub fn with_same_process_family_host(
        self,
        plain: super::native::PlainAgentSelection,
        secrets: super::native::SecretAgentHost,
        worker: crate::code::integration_worker::IntegrationWorker,
    ) -> Result<Self> {
        let mut api = self.with_same_process_family_setup(plain, secrets, worker)?;
        api.family_host = api.family_setup.clone();
        Ok(api)
    }
    /// Trusted loop catalog selection only; this does not admit execution.
    pub fn with_same_process_loop_setup(
        mut self,
        plain: super::native::PlainAgentSelection,
        secrets: super::native::SecretAgentHost,
    ) -> Result<Self> {
        if self.family_setup.is_some()
            || self.native_host.is_some()
            || self.plain_host.is_some()
            || self.plain_selection.is_some()
            || self.integration_worker.is_some()
        {
            return Err(Error::PermissionDenied);
        }
        self.family_setup = Some(Arc::new(super::family_setup::FamilySetup::new_loop(
            &self.store,
            plain,
            secrets,
        )?));
        Ok(self)
    }
    /// Explicit original loop owner. No request or profile constructs this host.
    pub fn with_same_process_loop_host(
        self,
        plain: super::native::PlainAgentSelection,
        secrets: super::native::SecretAgentHost,
    ) -> Result<Self> {
        let mut api = self.with_same_process_loop_setup(plain, secrets)?;
        api.family_host = api.family_setup.clone();
        Ok(api)
    }
    pub(crate) fn with_plain_code_selection(
        mut self,
        selection: super::native::PlainAgentSelection,
        worker: crate::code::integration_worker::IntegrationWorker,
    ) -> Result<Self> {
        worker.validate()?;
        if worker.mode != crate::code::integration_worker::MODE {
            return Err(Error::PermissionDenied);
        }
        self = self.with_plain_agent_selection(selection)?;
        self.integration_worker = Some(worker);
        Ok(self)
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn with_plain_agent_host(
        mut self,
        host: super::native::PlainAgentHost,
    ) -> Result<Self> {
        self.reject_linux_recovery_overlap()?;
        if self.family_setup.is_some() {
            return Err(Error::PermissionDenied);
        }
        host.matches_store(&self.store)?;
        self.plain_host = Some(Arc::new(host));
        Ok(self)
    }
    #[cfg(target_os = "linux")]
    pub(super) fn linux_mcp_supported(&self, bundle: &Bundle) -> Result<bool> {
        if bundle.profile != "interactive_v1" || bundle.definition.integration_worker.is_some() {
            return Ok(false);
        }
        let Some(value) = &bundle.questions else {
            return Ok(false);
        };
        let Ok(policy) = super::question::QuestionPolicy::parse(event::encode(value)?.as_bytes())
        else {
            return Ok(false);
        };
        if policy.validate_nodes(&bundle.loaded()?).is_err() {
            return Ok(false);
        }
        if super::native::matches_plain_shape(&bundle.definition).is_err() {
            return Ok(false);
        }
        let Some(host) = &self.plain_host else {
            return Ok(false);
        };
        host.matches_store(&self.store)?;
        host.matches_definition(&bundle.definition)?;
        Ok(true)
    }
    pub(crate) fn plain_mcp_supported(&self, bundle: &Bundle) -> Result<bool> {
        // Local Linux Start is a distinct retained consumer. Its host does not
        // qualify MCP's Windows-only producer/publication path after Start.
        if !cfg!(windows) {
            return Ok(false);
        }
        if bundle.profile != "interactive_v1"
            || bundle.definition.plain_agent_custody.is_none()
            || bundle.definition.integration_worker.is_some()
        {
            return Ok(false);
        }
        let Some(host) = &self.plain_host else {
            return Ok(false);
        };
        host.matches_store(&self.store)?;
        host.matches_definition(&bundle.definition)?;
        Ok(true)
    }
    #[cfg(all(test, windows))]
    pub(crate) fn with_plain_agent_host_checkpoint(
        self,
        host: super::native::PlainAgentHost,
    ) -> Result<Self> {
        self.with_plain_agent_host(host)
    }
    fn native_owner(
        &self,
        frozen: &FrozenDefinition,
        profile: &str,
        workspace: &Path,
    ) -> Result<Option<Arc<super::native::SecretAgentHost>>> {
        if super::family_setup::loop_shape(frozen)
            || frozen
                .integration_worker
                .as_ref()
                .is_some_and(|worker| worker.is_family_mode())
        {
            let setup = self.family_host.as_ref().ok_or(Error::PermissionDenied)?;
            setup.matches_root(&self.store, frozen, workspace)?;
            if profile != "interactive_v1" {
                return Err(Error::PermissionDenied);
            }
            #[cfg(any(windows, target_os = "linux"))]
            return Ok(Some(setup.secret_host()));
            #[cfg(not(any(windows, target_os = "linux")))]
            return Err(Error::PermissionDenied);
        }
        // Only the installation-bound local capability enables this private
        // shape. Recognition never permits fallback to the old host pool.
        if frozen.plain_agent_custody.is_some() {
            let host = self.plain_host.as_ref().ok_or(Error::PermissionDenied)?;
            host.matches_store(&self.store)?;
            host.matches_definition(frozen)?;
            let schema: i32 =
                sql(self
                    .store
                    .connection
                    .query_row("PRAGMA user_version", [], |row| row.get(0)))?;
            if profile != "interactive_v1" || schema != 11 {
                return Err(Error::PermissionDenied);
            }
            return Ok(None);
        }
        if !super::native::has_secrets(frozen) {
            return Ok(None);
        }
        if !super::native::secret_only(frozen) || guard::version(&self.store.connection)? != 2 {
            return Err(Error::PermissionDenied);
        }
        let owner = self.native_host.clone().ok_or(Error::PermissionDenied)?;
        if frozen.agent_executor.as_deref() != Some(owner.protocol()) {
            return Err(Error::PermissionDenied);
        }
        owner.matches(self.store.database_path())?;
        Ok(Some(owner))
    }
    pub fn register_workflow(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        workspace: &Path,
    ) -> Result<String> {
        self.register_profile(id, definition, workspace, "read_only_v1")
    }
    /// Trusted Rust setup for workflow-approval nodes only. Tool permissions,
    /// questions, secrets and recovery remain unavailable in this profile.
    pub fn register_approval_workflow(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        workspace: &Path,
    ) -> Result<String> {
        self.register_profile(id, definition, workspace, "approval_v1")
    }
    /// Trusted setup for current, once-only host permissions and approvals.
    pub fn register_permission_workflow(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        workspace: &Path,
    ) -> Result<String> {
        self.register_profile(id, definition, workspace, "permission_v1")
    }
    /// Trusted question policy registration after explicit schema11 opt-in.
    pub fn register_interactive_workflow(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        workspace: &Path,
        questions: &super::question::QuestionPolicy,
    ) -> Result<String> {
        if self.store.schema_version != 11 {
            return Err(Error::Transition);
        }
        questions
            .validate_nodes(definition)
            .map_err(|_| Error::Configuration)?;
        self.register_profile_questions(
            id,
            definition,
            workspace,
            "interactive_v1",
            Some(serde_json::to_value(questions).map_err(|_| Error::Configuration)?),
        )
    }
    fn register_profile(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        workspace: &Path,
        profile: &str,
    ) -> Result<String> {
        self.register_profile_questions(id, definition, workspace, profile, None)
    }
    fn register_profile_questions(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        workspace: &Path,
        profile: &str,
        questions: Option<Value>,
    ) -> Result<String> {
        self.register_profile_questions_checked(
            id, definition, workspace, profile, questions, false,
        )
    }
    #[cfg(all(test, windows))]
    pub(crate) fn register_plain_family_checkpoint(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        workspace: &Path,
    ) -> Result<String> {
        if self.plain_selection.is_none() {
            return Err(Error::PermissionDenied);
        }
        self.register_profile_questions_checked(
            id,
            definition,
            workspace,
            "permission_v1",
            None,
            true,
        )
    }
    fn register_profile_questions_checked(
        &mut self,
        id: &str,
        definition: &LoadedDefinition,
        workspace: &Path,
        profile: &str,
        questions: Option<Value>,
        family_checkpoint: bool,
    ) -> Result<String> {
        // Reuse the exact public command's workflow syntax.
        Request::try_from(Command::Start {
            v: 1,
            workflow: id.into(),
            revision: "0".repeat(64),
            input: Value::Null,
            idempotency_key: "setup".into(),
        })
        .map_err(|_| Error::Transition)?;
        let mut frozen = definition.freeze();
        frozen.execution_policy = Some(ExecutionPolicy {
            permission_policy: if matches!(profile, "permission_v1" | "interactive_v1") {
                crate::permission::PermissionPolicy::Host
            } else {
                crate::permission::PermissionPolicy::Human
            },
            ..ExecutionPolicy::default()
        });
        let workspace = workspace.canonicalize().map_err(|_| Error::Workspace)?;
        if let Some(setup) = &self.family_setup {
            setup.freeze(&self.store, &mut frozen, &workspace)?;
        } else if let Some(selection) = &self.plain_selection {
            selection.freeze(&mut frozen, &workspace)?;
            frozen.integration_worker = self.integration_worker.clone();
        }
        let bundle = Bundle {
            definition: frozen,
            workspace,
            profile: profile.into(),
            questions,
        };
        bundle.loaded_checked(family_checkpoint)?;
        if family_checkpoint && super::native::has_secrets(&bundle.definition) {
            if guard::version(&self.store.connection)? != 2 {
                return Err(Error::PermissionDenied);
            }
            self.native_host
                .as_ref()
                .ok_or(Error::PermissionDenied)?
                .matches(self.store.database_path())?;
        }
        if bundle.definition.plain_agent_custody.is_none() {
            self.native_owner(&bundle.definition, &bundle.profile, &bundle.workspace)?;
        }
        if !bundle.workspace.is_dir() {
            return Err(Error::Workspace);
        }
        let revision = bundle.revision()?;
        if bundle.definition.integration_worker.is_some() {
            if bundle
                .definition
                .integration_worker
                .as_ref()
                .is_some_and(|worker| worker.is_family_mode())
            {
                self.family_setup
                    .as_ref()
                    .ok_or(Error::PermissionDenied)?
                    .matches_root(&self.store, &bundle.definition, &bundle.workspace)?;
            } else {
                super::native::matches_plain_shape(&bundle.definition)?;
            }
            let ids = {
                let mut q = sql(self.store.connection.prepare(
                    "SELECT operation_id FROM integration_operations ORDER BY operation_id",
                ))?;
                sql(q.query_map([], |r| r.get::<_, String>(0)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|_| Error::Storage)?
            };
            let _locks = ids
                .iter()
                .map(|id| Store::maintenance_lock(self.store.database_path(), id))
                .collect::<Result<Vec<_>>>()?;
            let tx = sql(self
                .store
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate))?;
            let active: bool = sql(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM integration_controllers WHERE phase!='detached')",
                [],
                |r| r.get(0),
            ))?;
            if active {
                return Err(Error::Busy);
            }
            sql(tx.execute(
                "INSERT OR IGNORE INTO integration_catalog VALUES(?1,?2,?3)",
                params![id, revision, event::canonical_encode(&bundle)?],
            ))?;
            Bundle::read_checked(&tx, id, &revision, false)?;
            sql(tx.commit())?;
        } else {
            sql(self.store.connection.execute(
                "INSERT OR IGNORE INTO integration_catalog VALUES(?1,?2,?3)",
                params![id, revision, event::canonical_encode(&bundle)?],
            ))?;
            Bundle::read_checked(&self.store.connection, id, &revision, family_checkpoint)?;
        }
        Ok(revision)
    }
    pub(crate) fn catalog_profile(
        &self,
        caller: &Caller,
        workflow: &str,
        revision: &str,
    ) -> Result<String> {
        self.store.consistent_read(|store| {
            caller.check(&store.connection, Some((workflow, revision)))?;
            Ok(Bundle::read(&store.connection, workflow, revision)?.profile)
        })
    }
    pub fn create_principal(&mut self) -> Result<(String, Credential)> {
        self.create_principal_with_state(true)
    }
    pub(crate) fn create_disabled_principal(&mut self) -> Result<(String, Credential)> {
        self.create_principal_with_state(false)
    }
    pub(crate) fn activate_profile_principal(&mut self, principal: &str) -> Result<()> {
        let changed = sql(self.store.connection.execute(
            "UPDATE integration_principals SET enabled=1 WHERE principal_id=?1 AND enabled=0",
            [principal],
        ))?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn create_principal_with_state(&mut self, enabled: bool) -> Result<(String, Credential)> {
        let id = format!("pr_{}", uuid::Uuid::new_v4().simple());
        let mut token = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *token).map_err(|_| Error::Storage)?;
        let mut salt = [0; 32];
        getrandom::fill(&mut salt).map_err(|_| Error::Storage)?;
        let salt = event::digest(&salt);
        let verifier = credential_hash(&salt, &token);
        sql(self.store.connection.execute(
            "INSERT INTO integration_principals VALUES(?1,?2,?3,?4)",
            params![id, salt, verifier, enabled],
        ))?;
        Ok((id, Credential(token)))
    }
    pub fn allow_workflow(
        &mut self,
        principal: &str,
        workflow: &str,
        revision: &str,
    ) -> Result<()> {
        sql(self.store.connection.execute(
            "INSERT OR IGNORE INTO integration_scopes VALUES(?1,?2,?3)",
            params![principal, workflow, revision],
        ))?;
        Ok(())
    }
    pub fn revoke_principal(&mut self, principal: &str) -> Result<()> {
        sql(self.store.connection.execute(
            "UPDATE integration_principals SET enabled=0 WHERE principal_id=?1",
            [principal],
        ))?;
        Ok(())
    }
    pub fn authenticate(&mut self, principal: &str, credential: &Credential) -> Result<Caller> {
        let tx = sql(self
            .store
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        verify_credential(&tx, principal, credential)?;
        let installation = sql(tx.query_row(
            "SELECT installation_id FROM integration_installation WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        let session = format!("ses_{}", uuid::Uuid::new_v4().simple());
        sql(tx.execute(
            "INSERT INTO integration_sessions VALUES(?1,?2,'active')",
            params![session, principal],
        ))?;
        sql(tx.commit())?;
        Ok(Caller {
            installation,
            principal: principal.into(),
            session,
        })
    }
    /// Internal staging for an already proven nonterminal Detached checkpoint.
    /// Native workflows remain gated pending per-platform recovery qualification.
    /// Attach itself never prompts, decides, unlocks a Vault or continues work.
    #[doc(hidden)]
    pub fn begin_detached_acquisition(
        &self,
        caller: &Caller,
        request: &Request,
    ) -> Result<DetachedAcquisition> {
        let Command::Attach { operation_id, .. } = request.command() else {
            return Err(Error::Transition);
        };
        let flow = self.inspect(caller, operation_id)?.flow_id;
        if self
            .store
            .flow(&flow)?
            .definition
            .definition
            .nodes
            .iter()
            .any(|node| matches!(node, Node::Agent(_)))
        {
            return Err(Error::PermissionDenied);
        }
        Ok(DetachedAcquisition {
            pending: super::cleanup::acquisition::begin(&self.store, caller, request)?,
        })
    }
    pub fn inspect(&self, caller: &Caller, operation: &str) -> Result<OperationView> {
        self.store.consistent_read(|store| {
            crate::recovery::scan(store)?;
            caller.check(&store.connection, None)?;
            let view = read_view(&store.connection, caller, operation)?;
            caller.check(&store.connection, Some((&view.workflow, &view.revision)))?;
            Ok(view)
        })
    }
    /// Read sealed outputs and actual-turn totals in the same authenticated
    /// snapshot. Never re-evaluate output expressions or count replay as usage.
    pub fn snapshot(&self, caller: &Caller, operation: &str) -> Result<OperationSnapshot> {
        self.store.consistent_read(|store| {
            crate::recovery::scan(store)?;
            caller.check(&store.connection, None)?;
            let view = read_view(&store.connection, caller, operation)?;
            caller.check(&store.connection, Some((&view.workflow, &view.revision)))?;
            let output = if view.status.terminal() {
                store.flow_output(&view.flow_id)?.map(|e| PublicOutput {
                    text: e.text,
                    structured: e.structured,
                    stop_reason: e.stop_reason,
                    error_class: e.error_class,
                })
            } else {
                None
            };
            let usage = store.metering_view(&view.flow_id)?.flow_totals;
            Ok(OperationSnapshot {
                v: 1,
                operation: view,
                output,
                usage,
            })
        })
    }
    pub fn start(&mut self, caller: &Caller, request: &Request) -> Result<StartReceipt> {
        self.start_common(caller, request, None)
    }
    /// Read-only replay under the original frozen fingerprint. Capacity-limited
    /// adapters may observe an existing key without admitting another driver.
    pub(crate) fn replay_start(
        &self,
        caller: &Caller,
        request: &Request,
    ) -> Result<Option<OperationView>> {
        let Command::Start {
            workflow,
            revision,
            input,
            idempotency_key,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        self.store.consistent_read(|store| {
            caller.check(&store.connection, Some((workflow, revision)))?;
            let bundle = Bundle::read(&store.connection, workflow, revision)?;
            bundle.loaded()?.validate_input(input)?;
            let fingerprint = admission::fingerprint(
                workflow,
                &bundle,
                input,
                &caller.principal,
                idempotency_key,
            )?;
            self.replay(caller, idempotency_key, &fingerprint)
        })
    }
    /// Explicit conversation admission. Idempotency remains principal/key based;
    /// an existing operation is read, never rebound to this conversation.
    pub fn start_in_conversation(
        &mut self,
        caller: &Caller,
        conversation: &super::conversation::Conversation,
        request: &Request,
    ) -> Result<StartReceipt> {
        conversation.check(caller)?;
        self.start_common(caller, request, Some(conversation))
    }
    fn start_common(
        &mut self,
        caller: &Caller,
        request: &Request,
        conversation: Option<&super::conversation::Conversation>,
    ) -> Result<StartReceipt> {
        self.start_common_retained(caller, request, conversation, None, None)
    }
    /// Private local admission: preserve the original Controller before every
    /// fallible post-create cleanup/read. Replay supplies no new producer.
    #[cfg(target_os = "linux")]
    pub(super) fn start_local_owned(
        &mut self,
        caller: &Arc<Caller>,
        request: &Request,
        original: &Arc<Mutex<Integration>>,
    ) -> Result<(OperationView, Option<Arc<super::marked_owner::Owner>>)> {
        self.start_local_owned_context(caller, request, original, None)
    }
    #[cfg(target_os = "linux")]
    pub(super) fn start_local_owned_context(
        &mut self,
        caller: &Arc<Caller>,
        request: &Request,
        original: &Arc<Mutex<Integration>>,
        conversation: Option<&super::conversation::Conversation>,
    ) -> Result<(OperationView, Option<Arc<super::marked_owner::Owner>>)> {
        if let Some(conversation) = conversation {
            conversation.check(caller)?;
        }
        let mut held = None;
        let result = {
            let mut retain =
                |controller: Controller, disposition: StartRetention, store: &mut Store| {
                    if matches!(disposition, StartRetention::Failed) {
                        super::unconfirmed_start::retain_failed(
                            controller,
                            caller.clone(),
                            original.clone(),
                            store,
                        );
                        return Ok(());
                    }
                    let operation = controller.control().authority.operation.clone();
                    match super::marked_owner::Owner::register(controller, caller.clone()) {
                        Ok(owner) => {
                            held = Some(owner);
                            Ok(())
                        }
                        Err(error) => {
                            // Registration conservatively retains collisions. Only
                            // this actual operation's incurred entries are fenced.
                            for owner in super::marked_owner::incurred(caller) {
                                if owner.control().authority.operation == operation {
                                    owner.request_stop();
                                }
                            }
                            Err(error)
                        }
                    }
                };
            self.start_common_retained(
                caller,
                request,
                conversation,
                Some(&mut retain),
                Some(caller.clone()),
            )
        };
        match result {
            Ok(receipt) => Ok((receipt.view, held)),
            Err(error) => {
                if let Some(owner) = &held {
                    owner.request_stop();
                }
                Err(error)
            }
        }
    }
    fn start_common_retained(
        &mut self,
        caller: &Caller,
        request: &Request,
        conversation: Option<&super::conversation::Conversation>,
        retainer: Option<&mut RetainStart<'_>>,
        _initial_caller: Option<Arc<Caller>>,
    ) -> Result<StartReceipt> {
        let Command::Start {
            workflow,
            revision,
            input,
            idempotency_key,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        caller.check(&self.store.connection, Some((workflow, revision)))?;
        let bundle = Bundle::read(&self.store.connection, workflow, revision)?;
        let definition = bundle.loaded()?;
        definition.validate_input(input)?;
        let fingerprint =
            admission::fingerprint(workflow, &bundle, input, &caller.principal, idempotency_key)?;
        if let Some(view) = self.replay(caller, idempotency_key, &fingerprint)? {
            return Ok(StartReceipt {
                view,
                controller: None,
            });
        }
        // Authenticated idempotent replay above remains read-only. A NEW Linux
        // family must retain its actual initial resources before any CREATE.
        #[cfg(target_os = "linux")]
        let initial_family = bundle
            .definition
            .integration_worker
            .as_ref()
            .is_some_and(|worker| {
                worker.mode == crate::code::integration_worker::LINUX_FAMILY_MODE
            });
        #[cfg(target_os = "linux")]
        if initial_family
            && (retainer.is_none()
                || !_initial_caller
                    .as_ref()
                    .is_some_and(|actual| std::ptr::eq(actual.as_ref(), caller)))
        {
            return Err(Error::PermissionDenied);
        }
        let native_host =
            self.native_owner(&bundle.definition, &bundle.profile, &bundle.workspace)?;
        #[cfg(any(windows, target_os = "linux"))]
        let worker_pin = bundle
            .definition
            .integration_worker
            .as_ref()
            .map(super::mixed_worker::PinnedWorker::open)
            .transpose()?
            .map(Arc::new);
        let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
        let flow = format!("f_{}", uuid::Uuid::new_v4().simple());
        let authority = Arc::new(guard::Authority {
            installation: caller.installation.clone(),
            principal: caller.principal.clone(),
            session: caller.session.clone(),
            operation: operation.clone(),
            flow: flow.clone(),
            epoch: 1,
            live: AtomicBool::new(true),
            tool_permissions: matches!(bundle.profile.as_str(), "permission_v1" | "interactive_v1"),
            questions: bundle.profile == "interactive_v1",
            callback_gate: Mutex::new(()),
            lock: Mutex::new(Some(self.store.lock_flow(&operation)?)),
        });
        #[allow(unused_mut)]
        let mut controller = Controller {
            authority: authority.clone(),
            path: self.store.database_path().to_owned(),
            engine: Arc::default(),
            started: false,
            #[cfg(any(windows, target_os = "linux"))]
            worker_pin,
            native_host,
            plain_host: if bundle.definition.plain_agent_custody.is_some() {
                self.plain_host.clone()
            } else {
                None
            },
            family_setup: if super::family_setup::loop_shape(&bundle.definition)
                || bundle
                    .definition
                    .integration_worker
                    .as_ref()
                    .is_some_and(|worker| worker.is_family_mode())
            {
                self.family_host.clone()
            } else {
                None
            },
            #[cfg(target_os = "linux")]
            initial_family: None,
        };
        #[cfg(target_os = "linux")]
        if initial_family {
            controller.initial_family =
                Some(super::family_unadmitted::InitialWitness::before_create(
                    &controller,
                    _initial_caller.ok_or(Error::PermissionDenied)?,
                )?);
        }
        let admission = admission::Admission {
            catalog: &bundle.definition,
            caller,
            workflow,
            revision,
            key: idempotency_key,
            fingerprint: &fingerprint,
            authority: &authority,
            conversation,
        };
        *self
            .store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)? = Some(authority.clone());
        let outcome = self.store.create_integration_flow(
            &flow,
            &definition,
            input,
            &bundle.workspace,
            bundle
                .definition
                .execution_policy
                .clone()
                .ok_or(Error::Corrupt)?,
            &admission,
        );
        if let Some(retain) = retainer {
            // Keep failed creation in the original no-producer prefix, distinct
            // from an admitted Owner. Readback never mints a fresh producer.
            let disposition = if outcome.is_ok() {
                StartRetention::Known
            } else {
                StartRetention::Failed
            };
            let retained = retain(controller, disposition, &mut self.store);
            let cleared = self
                .store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)
                .map(|mut context| {
                    context.take();
                });
            retained?;
            cleared?;
            match outcome {
                Ok(_) => {}
                Err(Error::Conflict) => {
                    return self
                        .replay(caller, idempotency_key, &fingerprint)?
                        .map(|view| StartReceipt {
                            view,
                            controller: None,
                        })
                        .ok_or(Error::Conflict);
                }
                Err(error) => return Err(error),
            }
            return Ok(StartReceipt {
                view: self.inspect(caller, &operation)?,
                controller: None,
            });
        }
        self.store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .take();
        match outcome {
            Ok(_) => Ok(StartReceipt {
                view: self.inspect(caller, &operation)?,
                controller: Some(controller),
            }),
            Err(Error::Conflict) => self
                .replay(caller, idempotency_key, &fingerprint)?
                .map(|view| StartReceipt {
                    view,
                    controller: None,
                })
                .ok_or(Error::Conflict),
            Err(error) => Err(error),
        }
    }
    fn replay(
        &self,
        caller: &Caller,
        key: &str,
        fingerprint: &str,
    ) -> Result<Option<OperationView>> {
        let found:Option<(String,String)>=sql(self.store.connection.query_row("SELECT operation_id,request_fingerprint FROM integration_operations WHERE principal_id=?1 AND idempotency_key=?2",params![caller.principal,key],|r|Ok((r.get(0)?,r.get(1)?))).optional())?;
        match found {
            Some((id, protected)) if protected == fingerprint => {
                self.inspect(caller, &id).map(Some)
            }
            Some(_) => Err(Error::Conflict),
            None => Ok(None),
        }
    }
}
pub(crate) fn verify_credential(
    connection: &Connection,
    principal: &str,
    credential: &Credential,
) -> Result<()> {
    let stored:Option<(String,String,i64)>=sql(connection.query_row("SELECT credential_salt,credential_verifier,enabled FROM integration_principals WHERE principal_id=?1",[principal],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional())?;
    let (salt, verifier, enabled) = stored.ok_or(Error::PermissionDenied)?;
    if enabled != 1
        || !bool::from(
            credential_hash(&salt, &credential.0)
                .as_bytes()
                .ct_eq(verifier.as_bytes()),
        )
    {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}
fn credential_hash(salt: &str, token: &[u8; 32]) -> String {
    let mut input = Zeroizing::new(Vec::with_capacity(salt.len() + token.len()));
    input.extend_from_slice(salt.as_bytes());
    input.extend_from_slice(token);
    event::digest(&input)
}
pub(crate) fn read_view(
    connection: &Connection,
    caller: &Caller,
    operation: &str,
) -> Result<OperationView> {
    recorded_view(connection, &caller.principal, operation)
}

/// Data projection only. This does not check or create current Caller rights.
/// Incurred-cleanup resolvers authenticate their private original custody first.
pub(crate) fn recorded_view(
    connection: &Connection,
    principal: &str,
    operation: &str,
) -> Result<OperationView> {
    type ViewRow = (String, String, String, String, i64, String);
    let row:Option<ViewRow>=sql(connection.query_row("SELECT o.flow_id,o.workflow_id,o.revision,f.status,c.epoch,c.phase FROM integration_operations o JOIN flow_instances f ON f.id=o.flow_id JOIN integration_controllers c ON c.operation_id=o.operation_id WHERE o.operation_id=?1 AND o.principal_id=?2",params![operation,principal],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional())?;
    let (flow_id, workflow, revision, status, controller_epoch, controller_phase) =
        row.ok_or(Error::PermissionDenied)?;
    Ok(OperationView {
        operation_id: operation.into(),
        flow_id,
        workflow,
        revision,
        status: serde_json::from_value(Value::String(status)).map_err(|_| Error::Corrupt)?,
        controller_epoch: u64::try_from(controller_epoch).map_err(|_| Error::Corrupt)?,
        controller_phase: serde_json::from_value(Value::String(controller_phase))
            .map_err(|_| Error::Corrupt)?,
    })
}

#[cfg(all(test, windows))]
#[path = "marked_owner_independent.rs"]
mod marked_owner_independent;

#[cfg(all(test, target_os = "linux"))]
#[path = "linux_plain_engine_independent.rs"]
mod linux_plain_engine_independent;

#[cfg(all(test, target_os = "linux"))]
#[path = "linux_plain_continuation_independent.rs"]
mod linux_plain_continuation_independent;
