//! Mac production authorization ordering. No execution permit is reconstructed
//! here; only a freshly committed LaunchPermit can enter resolution.
use super::{
    EventSink,
    callback_scope::{Drained, Lease, Scope},
};
use crate::{
    Error, Result,
    agent_process::{
        LaunchOrigin, LaunchPermit,
        macos_model::{self, RequestMetadata},
        macos_wire::{self, GuestAuthorization, Message, SecretValue},
    },
    definition::{AgentNode, FrozenDefinition},
    store::Store,
    vault::{Resolver, SecretReference, VaultError},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::io::AsyncWrite;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

type Values = BTreeMap<String, SecretValue>;
type Install = Box<dyn FnOnce(&Arc<PrivacyGuard>) -> Result<()> + Send>;

/// One complete, immutable redaction set, reusable by a cached Session. No
/// serialization, Debug, Clone or partial installation is provided.
pub struct PrivacyGuard {
    vault_uuid: String,
    references: BTreeMap<String, String>,
    values: Zeroizing<Vec<String>>,
}
impl PrivacyGuard {
    pub fn vault_uuid(&self) -> &str {
        &self.vault_uuid
    }
    pub fn references(&self) -> &BTreeMap<String, String> {
        &self.references
    }
    pub fn values(&self) -> &[String] {
        &self.values
    }
}

/// Construction only freezes names and provider capability, never value bytes.
pub struct DeferredAgentValues {
    request: RequestMetadata,
    vault_uuid: String,
    resolver: Arc<dyn Resolver>,
}
impl DeferredAgentValues {
    pub fn new(
        frozen: &FrozenDefinition,
        agent: &AgentNode,
        request: RequestMetadata,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self> {
        request.validate()?;
        let binding = frozen.secret_bindings.as_ref().ok_or(Error::Corrupt)?;
        let refs = binding.nodes.get(&agent.id).ok_or(Error::Corrupt)?;
        let runtime = frozen.runtimes.get(&agent.runtime).ok_or(Error::Corrupt)?;
        if frozen.agent_executor.as_deref() != Some(macos_model::EXECUTOR)
            || frozen.event_privacy.as_deref() != Some(crate::agent_process::privacy::FORMAT)
            || !crate::agent_process::valid_nonce(&binding.vault_uuid)
            || refs != &request.references
            || agent.secrets.len() != refs.len()
            || agent.secrets.iter().collect::<BTreeSet<_>>() != refs.keys().collect()
            || macos_model::runtime_fingerprint(&agent.runtime, runtime)? != request.runtime_sha256
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            request,
            vault_uuid: binding.vault_uuid.clone(),
            resolver,
        })
    }
    fn resolve(self, cancel: &CancellationToken) -> Result<(Values, Arc<PrivacyGuard>)> {
        resolve_declared(
            self.vault_uuid,
            self.request.references,
            self.resolver,
            cancel,
        )
    }
}
/// Redaction recovery has no request, VM, gate or execution permit. Current
/// platform and frozen deployment capability still precede provider IO.
pub struct RestorePrivacyGuard {
    privacy: Arc<PrivacyGuard>,
}
impl RestorePrivacyGuard {
    #[cfg(target_os = "macos")]
    pub fn load(
        frozen: &FrozenDefinition,
        agent: &AgentNode,
        resolver: Arc<dyn Resolver>,
        files: &crate::agent_process::macos_files::DeploymentFiles,
    ) -> Result<Self> {
        let _native = crate::agent_process::macos_native::Native::open()?;
        crate::agent_process::macos_bindings::validate_shape(frozen)?;
        if frozen.agent_executor.as_deref() != Some(macos_model::EXECUTOR)
            || frozen.event_privacy.as_deref() != Some(crate::agent_process::privacy::FORMAT)
        {
            return Err(Error::Corrupt);
        }
        let binding = frozen.secret_bindings.as_ref().ok_or(Error::Corrupt)?;
        let refs = binding.nodes.get(&agent.id).ok_or(Error::Corrupt)?;
        let runtime = frozen.runtimes.get(&agent.runtime).ok_or(Error::Corrupt)?;
        let binding_profile = frozen
            .agent_vm_profiles
            .as_ref()
            .and_then(|m| m.get(&agent.runtime))
            .ok_or(Error::Corrupt)?;
        let profile = files.profile(&agent.runtime)?;
        if binding_profile.runtime_sha256
            != macos_model::runtime_fingerprint(&agent.runtime, runtime)?
            || binding_profile.profile_sha256 != profile.fingerprint()?
            || binding_profile.manifest_sha256 != profile.guest.manifest_sha256
        {
            return Err(Error::Corrupt);
        }
        files.validate_code(&agent.runtime)?;
        crate::vault::bindings::validate_allowlist(&runtime.secret_env_allowlist)?;
        if !crate::agent_process::valid_nonce(&binding.vault_uuid)
            || refs.is_empty()
            || refs.len() > 64
            || agent.secrets.len() != refs.len()
            || agent.secrets.iter().collect::<BTreeSet<_>>() != refs.keys().collect()
            || refs.iter().any(|(name, revision)| {
                !runtime.secret_env_allowlist.contains(name)
                    || !crate::agent_process::valid_nonce(revision)
            })
        {
            return Err(Error::Corrupt);
        }
        let (_values, privacy) = resolve_declared(
            binding.vault_uuid.clone(),
            refs.clone(),
            resolver,
            &CancellationToken::new(),
        )?;
        Ok(Self { privacy })
    }
    pub fn install(&self, store: &mut Store, node: &str) -> Result<()> {
        store.install_mac_agent_privacy(node, &self.privacy)
    }
    pub fn values(&self) -> &[String] {
        self.privacy.values()
    }
}
fn resolve_declared(
    vault_uuid: String,
    references: BTreeMap<String, String>,
    resolver: Arc<dyn Resolver>,
    cancel: &CancellationToken,
) -> Result<(Values, Arc<PrivacyGuard>)> {
    let mut values = Values::new();
    for (name, revision) in &references {
        if cancel.is_cancelled() {
            return Err(Error::AgentCancelled);
        }
        let reference = SecretReference {
            vault_uuid: vault_uuid.clone(),
            name: name.clone(),
            revision: revision.clone(),
        };
        let bytes = match resolver.resolve(&reference) {
            Ok(bytes) => bytes,
            Err(VaultError::Control(error)) => return Err(error),
            Err(_) => return Err(crate::code::CodeError::ProviderMissing.into()),
        };
        let value = std::str::from_utf8(&bytes).map_err(|_| Error::Corrupt)?;
        if value.chars().count() < 8 || value.len() > 16 * 1024 {
            return Err(Error::Corrupt);
        }
        if value.contains('\0') {
            return Err(crate::code::CodeError::InvalidSecret.into());
        }
        values.insert(name.clone(), SecretValue::new(value.to_owned()));
    }
    if cancel.is_cancelled() {
        return Err(Error::AgentCancelled);
    }
    let mut remembered = Zeroizing::new(Vec::with_capacity(values.len()));
    remembered.extend(values.values().map(|v| v.expose().to_owned()));
    let guard = Arc::new(PrivacyGuard {
        vault_uuid,
        references,
        values: remembered,
    });
    Ok((values, guard))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Unsent,
    Resolving,
    Resolved,
    Sending,
    Sent,
    #[cfg(target_os = "macos")]
    Granted,
    Revoking,
    Revoked,
}
pub struct CallbackLease {
    _lease: Lease,
}
#[cfg(target_os = "macos")]
impl CallbackLease {
    pub(crate) fn scope(&self) -> Arc<Scope> {
        self._lease.scope()
    }
    pub(crate) fn origin(&self) -> Result<Arc<LaunchOrigin>> {
        self._lease.bound_origin()
    }
    pub(crate) fn seal(&self) -> Result<()> {
        self._lease.seal()
    }
}
pub struct MacDrained {
    proof: Drained,
}
impl MacDrained {
    #[cfg(target_os = "macos")]
    pub(crate) fn origin(&self) -> Result<&LaunchOrigin> {
        self.proof.origin()
    }
    #[cfg(target_os = "macos")]
    pub fn parent_exited(record: &crate::agent_process::journal::LaunchRecord) -> Result<Self> {
        Ok(Self {
            proof: Drained::parent_exited(record)?,
        })
    }
    pub fn nonce(&self) -> Result<&str> {
        Ok(self.proof.origin()?.nonce())
    }
    pub fn kind(&self) -> &'static str {
        self.proof.kind()
    }
}
struct SealOnDrop {
    scope: Arc<Scope>,
    armed: bool,
}
impl Drop for SealOnDrop {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.scope.seal();
        }
    }
}

/// Opaque single-use values; dropping an abandoned result seals the same scope.
pub struct ResolvedAgentValues {
    permit: LaunchPermit,
    values: Values,
    privacy: Arc<PrivacyGuard>,
    _factory: Lease,
    fence: SealOnDrop,
}
pub struct MacSendGate {
    request: RequestMetadata,
    request_sha256: String,
    scope: Arc<Scope>,
    cancel: CancellationToken,
    phase: tokio::sync::Mutex<Phase>,
    exchange: Mutex<Option<macos_wire::Exchange>>,
}
impl MacSendGate {
    #[cfg(target_os = "macos")]
    pub(crate) fn scope(&self) -> Arc<Scope> {
        self.scope.clone()
    }
    #[cfg(target_os = "macos")]
    pub(crate) async fn require_granted(&self) -> Result<()> {
        if *self.phase.lock().await != Phase::Granted {
            return Err(Error::Transition);
        }
        self.scope.while_open(|| Ok(()))
    }
    /// Keep the original private cancellation token and real factory lease
    /// across startup; no public token clone or live-state boolean is accepted.
    #[cfg(target_os = "macos")]
    pub async fn receive_ready(
        &self,
        vm: &mut crate::agent_process::macos_launch::OwnedVm,
        intermediary: &crate::agent_process::macos_files::SystemExec,
        reader: &mut tokio::net::UnixStream,
        mut verify_owned: impl FnMut() -> Result<()>,
    ) -> Result<Message> {
        let mut fence = SealOnDrop {
            scope: self.scope.clone(),
            armed: true,
        };
        let result = async {
            let _factory = self.scope.enter()?;
            if self.scope.bound_origin()?.mac_origin()? != vm.origin().mac_origin()?
                || vm.origin().mac_request()? != &self.request
            {
                return Err(Error::Corrupt);
            }
            let deadline = vm.startup_deadline().ok_or(Error::Transition)?;
            verify_owned()?;
            let (message, exchange) = vm.receive_ready(intermediary, reader, &self.cancel).await?;
            // The callback holds Store only synchronously. Scope's short lock
            // must never wrap that callback or reverse the Store/Scope order.
            verify_owned()?;
            self.scope.while_open(|| Ok(()))?;
            if std::time::Instant::now() >= deadline {
                return Err(Error::AgentTimeout);
            }
            let mut original = self.exchange.lock().map_err(|_| Error::Storage)?;
            if original.is_some() {
                return Err(Error::Transition);
            }
            *original = Some(exchange);
            Ok(message)
        }
        .await;
        if result.is_ok() {
            fence.armed = false;
        }
        result
    }
    pub fn new(request: RequestMetadata) -> Result<Self> {
        let request_sha256 = request.fingerprint()?;
        let cancel = CancellationToken::new();
        let scope = Scope::new_mac(request.nonce.clone(), cancel.clone())?;
        Ok(Self {
            request,
            request_sha256,
            scope,
            cancel,
            phase: tokio::sync::Mutex::new(Phase::Unsent),
            exchange: Mutex::new(None),
        })
    }
    pub fn bind(&self, origin: Arc<LaunchOrigin>) -> Result<()> {
        if origin.mac_request()? != &self.request {
            return Err(Error::Conflict);
        }
        self.scope.bind(origin)
    }
    pub fn enter_callback(&self) -> Result<CallbackLease> {
        Ok(CallbackLease {
            _lease: self.scope.enter()?,
        })
    }
    pub fn sink(&self, sink: EventSink) -> EventSink {
        self.scope.sink(sink)
    }
    /// No token setter/clone is exposed: every cancellation takes Scope's state
    /// lock, sets this same token, then seals, including generic drain/drop paths.
    pub fn seal(&self) -> Result<()> {
        self.scope.seal()
    }
    pub async fn drain(&self) -> Result<MacDrained> {
        Ok(MacDrained {
            proof: self.scope.drain().await?,
        })
    }

    /// start_guard durably records provider responsibility before the first
    /// value. install publishes one complete guard atomically, never per-value.
    /// Both callbacks are synchronous; the factory lease spans their real end.
    #[cfg(not(target_os = "macos"))]
    pub async fn resolve(
        &self,
        permit: LaunchPermit,
        deferred: DeferredAgentValues,
        start_guard: impl FnOnce() -> Result<()> + Send + 'static,
        install: impl FnOnce(&Arc<PrivacyGuard>) -> Result<()> + Send + 'static,
    ) -> Result<ResolvedAgentValues> {
        self.resolve_via(permit, deferred, start_guard, install)
            .await
    }
    #[cfg(target_os = "macos")]
    pub async fn resolve(
        &self,
        permit: LaunchPermit,
        deferred: DeferredAgentValues,
        start_guard: impl FnOnce() -> Result<()> + Send + 'static,
        install: impl FnOnce(&Arc<PrivacyGuard>) -> Result<()> + Send + 'static,
        vm: &crate::agent_process::macos_launch::OwnedVm,
    ) -> Result<ResolvedAgentValues> {
        let mut fence = SealOnDrop {
            scope: self.scope.clone(),
            armed: true,
        };
        let result = async {
            if self.exchange.lock().map_err(|_| Error::Storage)?.is_none()
                || permit.ready() != vm.ready()
                || self.scope.bound_origin()?.mac_origin()? != vm.origin().mac_origin()?
                || vm.origin().mac_request()? != &self.request
            {
                return Err(Error::Corrupt);
            }
            vm.reauthenticate_profile()?;
            vm.verify_vm()?;
            self.resolve_via(permit, deferred, start_guard, install)
                .await
        }
        .await;
        if result.is_ok() {
            fence.armed = false;
        }
        result
    }
    async fn resolve_via(
        &self,
        permit: LaunchPermit,
        deferred: DeferredAgentValues,
        start_guard: impl FnOnce() -> Result<()> + Send + 'static,
        install: impl FnOnce(&Arc<PrivacyGuard>) -> Result<()> + Send + 'static,
    ) -> Result<ResolvedAgentValues> {
        let factory = {
            let mut phase = self.phase.lock().await;
            let entry = (|| {
                if *phase != Phase::Unsent || self.cancel.is_cancelled() {
                    return Err(Error::AgentCancelled);
                }
                permit.validate_mac_request(&self.request)?;
                if deferred.request != self.request
                    || self.scope.bound_origin()?.mac_request()? != &self.request
                {
                    return Err(Error::Conflict);
                }
                self.scope.enter()
            })();
            let lease = match entry {
                Ok(lease) => lease,
                Err(error) => {
                    if *phase != Phase::Revoked {
                        *phase = Phase::Revoking;
                    }
                    self.scope.seal()?;
                    return Err(error);
                }
            };
            *phase = Phase::Resolving;
            lease
        };
        let mut fence = SealOnDrop {
            scope: self.scope.clone(),
            armed: true,
        };
        let cancel = self.cancel.clone();
        let scope = self.scope.clone();
        let install: Install = Box::new(install);
        let result = tokio::task::spawn_blocking(move || {
            if cancel.is_cancelled() {
                return Err(Error::AgentCancelled);
            }
            start_guard()?;
            let (values, privacy) = deferred.resolve(&cancel)?;
            if cancel.is_cancelled() {
                return Err(Error::AgentCancelled);
            }
            install(&privacy)?;
            Ok(ResolvedAgentValues {
                permit,
                values,
                privacy,
                _factory: factory,
                fence: SealOnDrop { scope, armed: true },
            })
        })
        .await
        .map_err(|_| Error::Storage)
        .and_then(|r| r);
        let mut phase = self.phase.lock().await;
        match result {
            Ok(data) if *phase == Phase::Resolving && !self.cancel.is_cancelled() => {
                *phase = Phase::Resolved;
                fence.armed = false;
                Ok(data)
            }
            Ok(_) => {
                if *phase != Phase::Revoked {
                    *phase = Phase::Revoking;
                }
                Err(Error::AgentCancelled)
            }
            Err(error) => {
                if *phase != Phase::Revoked {
                    *phase = Phase::Revoking;
                }
                Err(error)
            }
        }
    }

    /// Lock order is gate -> one real Store transaction -> Scope state.
    /// Own the writer so cancellation/error drops its private writing endpoint.
    /// Successful writes return it for a later Revoke; no ACK is awaited here.
    #[cfg(not(target_os = "macos"))]
    pub async fn send<W: AsyncWrite + Unpin + Send + 'static>(
        &self,
        store: &Mutex<Store>,
        flow: &str,
        node: &str,
        data: ResolvedAgentValues,
        writer: W,
    ) -> Result<(W, Arc<PrivacyGuard>)> {
        self.send_via(data, writer, |permit, phase| {
            let locked = store.lock().map_err(|_| Error::Storage)?;
            locked.with_agent_send_authority(flow, node, permit, || {
                self.scope.while_open(|| {
                    *phase = Phase::Sending;
                    Ok(())
                })
            })
        })
        .await
    }
    /// The production send path requires the original physical VM and the
    /// same strict exchange created by its one successful GuestReady.
    #[cfg(target_os = "macos")]
    pub async fn send<W: AsyncWrite + Unpin + Send + 'static>(
        &self,
        store: &Mutex<Store>,
        owner: (&str, &str),
        data: ResolvedAgentValues,
        writer: W,
        vm: &crate::agent_process::macos_launch::OwnedVm,
    ) -> Result<(W, Arc<PrivacyGuard>)> {
        if self.exchange.lock().map_err(|_| Error::Storage)?.is_none() {
            self.scope.seal()?;
            return Err(Error::Transition);
        }
        let (flow, node) = owner;
        self.send_via(data, writer, |permit, phase| {
            if permit.ready() != vm.ready()
                || self.scope.bound_origin()?.mac_origin()? != vm.origin().mac_origin()?
                || vm.origin().mac_request()? != &self.request
            {
                return Err(Error::Corrupt);
            }
            // Native and filesystem checks precede the short Store lock.
            vm.reauthenticate_profile()?;
            vm.verify_vm()?;
            let locked = store.lock().map_err(|_| Error::Storage)?;
            locked.with_agent_send_authority(flow, node, permit, || {
                self.scope.while_open(|| {
                    *phase = Phase::Sending;
                    Ok(())
                })
            })
        })
        .await
    }
    /// Writing Grant is not an acknowledgement. No gate or Store lock is held
    /// while the original private endpoint awaits its single Granted reply.
    #[cfg(target_os = "macos")]
    pub async fn receive_granted(
        &self,
        vm: &crate::agent_process::macos_launch::OwnedVm,
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> Result<()> {
        let mut fence = SealOnDrop {
            scope: self.scope.clone(),
            armed: true,
        };
        let result = async {
            let _factory = self.scope.enter()?;
            if *self.phase.lock().await != Phase::Sent {
                return Err(Error::Transition);
            }
            if self.scope.bound_origin()?.mac_origin()? != vm.origin().mac_origin()?
                || vm.origin().mac_request()? != &self.request
            {
                return Err(Error::Corrupt);
            }
            vm.reauthenticate_profile()?;
            vm.verify_vm()?;
            let message = tokio::select! {
                biased;
                _=self.cancel.cancelled()=>return Err(Error::AgentCancelled),
                message=macos_wire::read_frame_async(reader)=>message?,
            };
            self.scope.while_open(|| Ok(()))?;
            vm.reauthenticate_profile()?;
            vm.verify_vm()?;
            self.exchange
                .lock()
                .map_err(|_| Error::Storage)?
                .as_mut()
                .ok_or(Error::Transition)?
                .observe_guest(&message)?;
            match message {
                Message::Granted { .. } => {}
                Message::Failed { code, .. } => return Err(Error::GuestControl(code)),
                _ => return Err(Error::Transition),
            }
            let mut phase = self.phase.lock().await;
            if *phase != Phase::Sent {
                return Err(Error::Transition);
            }
            self.scope.while_open(|| {
                *phase = Phase::Granted;
                Ok(())
            })
        }
        .await;
        if result.is_ok() {
            fence.armed = false;
        }
        result
    }
    async fn send_via<W, F>(
        &self,
        mut data: ResolvedAgentValues,
        mut writer: W,
        authority: F,
    ) -> Result<(W, Arc<PrivacyGuard>)>
    where
        W: AsyncWrite + Unpin + Send + 'static,
        F: FnOnce(&LaunchPermit, &mut Phase) -> Result<()> + Send,
    {
        let mut phase = self.phase.lock().await;
        if *phase != Phase::Resolved || self.cancel.is_cancelled() {
            if *phase != Phase::Revoked {
                *phase = Phase::Revoking;
            }
            self.scope.seal()?;
            return Err(Error::AgentCancelled);
        }
        if let Err(error) = data.permit.validate_mac_request(&self.request) {
            *phase = Phase::Revoking;
            self.scope.seal()?;
            return Err(error);
        }
        if let Err(error) = authority(&data.permit, &mut phase) {
            *phase = Phase::Revoking;
            self.scope.seal()?;
            return Err(error);
        }
        let message = Message::Grant {
            protocol: macos_model::GUEST_PROTOCOL.into(),
            nonce: self.request.nonce.clone(),
            profile_sha256: self.request.profile_sha256.clone(),
            seq: 0,
            runtime_sha256: self.request.runtime_sha256.clone(),
            host_scope_sha256: self.request.host_scope_sha256.clone(),
            request_sha256: self.request_sha256.clone(),
            authorization: Box::new(GuestAuthorization {
                protocol: macos_model::EXECUTOR.into(),
                nonce: self.request.nonce.clone(),
                runtime: self.request.guest_runtime.clone(),
                workspace: PathBuf::from("/workspace"),
                references: self.request.references.clone(),
                values: std::mem::take(&mut data.values),
            }),
        };
        let observed = (|| {
            if let Some(exchange) = self.exchange.lock().map_err(|_| Error::Storage)?.as_mut() {
                exchange.grant_attempt(&message)?;
            }
            Ok(())
        })();
        if let Err(error) = observed {
            *phase = Phase::Revoking;
            self.scope.seal()?;
            return Err(error);
        }
        let sent = tokio::select! {
            biased;
            _=self.cancel.cancelled()=>Err(Error::AgentCancelled),
            sent=macos_wire::write_frame_async(&mut writer,&message)=>sent,
        };
        match sent {
            Ok(()) => {
                *phase = Phase::Sent;
                data.fence.armed = false;
                Ok((writer, data.privacy.clone()))
            }
            Err(error) => {
                *phase = Phase::Revoking;
                Err(error)
            }
        }
    }
    /// Never call while holding Store. Unknown/failed commit keeps Revoking and
    /// the token sealed; this function cannot create a native cleanup receipt.
    pub async fn revoke(&self, revoke: impl FnOnce() -> Result<()>) -> Result<()> {
        self.scope.seal()?;
        let mut phase = self.phase.lock().await;
        if *phase == Phase::Revoked {
            return Ok(());
        }
        *phase = Phase::Revoking;
        revoke()?;
        *phase = Phase::Revoked;
        Ok(())
    }
    pub async fn release_closed(&self, store: &Mutex<Store>, flow: &str) -> Result<()> {
        let phase = self.phase.lock().await;
        if *phase != Phase::Revoked || !self.cancel.is_cancelled() {
            return Err(Error::Transition);
        }
        let locked = store.lock().map_err(|_| Error::Storage)?;
        let records = locked.agent_launches(flow)?;
        let record = records
            .iter()
            .find(|r| r.nonce == self.request.nonce)
            .ok_or(Error::Transition)?;
        if !record.closed || record.request_hash != self.request.fingerprint()? {
            return Err(Error::Transition);
        }
        self.scope.unregister()
    }
}
impl Drop for MacSendGate {
    fn drop(&mut self) {
        let _ = self.scope.seal();
        let _ = self.scope.discard_unbound();
    }
}
