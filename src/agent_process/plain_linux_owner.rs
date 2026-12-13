//! Resource ownership for the separate plain helper. Registry entries retain
//! incurred obligations; neither registry emptiness nor Drop is a Close proof.
use super::{
    PlainIo, PlainLaunchPermit, PlainParentRead, PlainParentWrite, PlainPrepared,
    PlainStartedCommitted,
};
use crate::{
    Error, Result,
    acp::callback_scope::{Drained, Lease, Scope},
    agent_process::{
        self, LaunchOrigin, credential, linux_control as platform,
        plain_linux_asset::{PinnedChild, PinnedLauncher},
        plain_protocol,
    },
    integration::{
        facade::{Caller, Integration},
        guard::Authority,
    },
};
use std::{
    collections::BTreeMap,
    fs::File,
    path::Path,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock, atomic::Ordering},
    task::{Context, Poll},
};

#[path = "plain_linux_cold.rs"]
mod cold;
pub(crate) use cold::retire_cold_record_with_lease;
pub(crate) use cold::{
    dead_plain_callback_origin, ensure_cold_records_confirmed, resume_cold_records,
    retire_cold_record,
};

struct Resources {
    known_started: bool,
    preparing: bool,
    control: agent_process::Control,
    credential: Option<credential::Guard>,
    child: Option<PinnedChild>,
    io: Option<PlainIo>,
    sent: bool,
    launcher: Option<Arc<PinnedLauncher>>,
    startup_deadline: Option<std::time::Instant>,
    spawn_attempted: bool,
    authorization_attempted: bool,
    send_attempted: bool,
    retiring: bool,
    closed: bool,
    proof: Option<PlainCleanupReceipt>,
}
struct Core {
    origin: Arc<LaunchOrigin>,
    request: plain_protocol::PlainAuthorization,
    database: PathBuf,
    authority: Arc<Authority>,
    scope: Arc<Scope>,
    resources: Arc<Mutex<Resources>>,
    accepted: Mutex<Option<Arc<PlainAccepted>>>,
    retirement: tokio::sync::Mutex<()>,
}
fn registry() -> &'static Mutex<BTreeMap<String, Arc<Core>>> {
    static VALUE: OnceLock<Mutex<BTreeMap<String, Arc<Core>>>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
}
/// A live kernel-checked plain identity. No parser, Clone or public constructor.
/// Its resource reference is independent of the old secret Context lifetime.
pub struct PlainAccepted {
    checked: platform::CheckedPlainReady,
    _resources: Arc<Mutex<Resources>>,
}
impl PlainAccepted {
    pub fn ready(&self) -> &plain_protocol::PlainReady {
        &self.checked.ready
    }
    pub(in crate::agent_process) fn controller(&self) -> (u32, &str) {
        (
            self.checked.controller_pid,
            &self.checked.controller_creation,
        )
    }
}
pub(crate) struct PlainCleanupReceipt {
    origin: agent_process::Origin,
    ready: Option<plain_protocol::PlainReady>,
    _vacancy: credential::Guard,
    _drained: Drained,
    cell: Arc<agent_process::linux_fs::Cell>,
}
impl PlainCleanupReceipt {
    pub(in crate::agent_process) fn origin(&self) -> &agent_process::Origin {
        &self.origin
    }
    pub(in crate::agent_process) fn ready(&self) -> Option<&plain_protocol::PlainReady> {
        self.ready.as_ref()
    }
    pub(in crate::agent_process) fn callbacks(&self) -> &'static str {
        self._drained.kind()
    }
}
/// Trusted Rust custody lifecycle, separate from public Engine admission.
pub struct PlainOwner(Arc<Core>);
impl PlainOwner {
    pub fn adopt(
        integration: &Integration,
        caller: &Caller,
        mut prepared: PlainPrepared,
        committed: PlainStartedCommitted,
    ) -> Result<Self> {
        if !Arc::ptr_eq(&prepared.token, &committed._owner)
            || prepared.request.nonce != committed.nonce
            || prepared.request.request_hash != committed.request_hash
            || !prepared.attempted
            || dunce::canonicalize(integration.store.database_path()).map_err(|_| Error::Storage)?
                != prepared.database
        {
            return Err(Error::PermissionDenied);
        }
        let record = integration
            .store
            .agent_launches(&prepared.request.origin.birth_flow_id)?
            .into_iter()
            .find(|record| record.nonce == committed.nonce)
            .ok_or(Error::Transition)?;
        if record.origin() != &prepared.origin.0
            || record.request_hash != committed.request_hash
            || record.ready.is_some()
            || record.closed
            || record.authorized
            || record.revoked
        {
            return Err(Error::Conflict);
        }
        Self::retain_prepared(integration, caller, &mut prepared, true)
    }
    /// Internal Engine preparation retains native liability before the write.
    /// An unknown Started outcome never enables spawn, even if readback finds it.
    pub(crate) fn prepare_for_engine(
        integration: &mut Integration,
        caller: &Caller,
        metadata: &crate::integration::plain_metadata::PlainRequestMetadata,
    ) -> Result<Arc<Self>> {
        let mut prepared = PlainPrepared::prepare(integration.store.database_path(), metadata)?;
        let owner = Arc::new(Self::retain_prepared(
            integration,
            caller,
            &mut prepared,
            false,
        )?);
        // The write is synchronous. Cleanup cannot pass this lock before the
        // commit has returned and its known/unknown observation is recorded.
        let mut resources = owner.0.resources.lock().map_err(|_| Error::Storage)?;
        let result = (|| {
            let receipt = integration
                .commit_plain_prepared(caller, &mut prepared)?
                .ok_or(Error::Transition)?;
            if !Arc::ptr_eq(&prepared.token, &receipt._owner)
                || prepared.request.nonce != receipt.nonce
                || prepared.request.request_hash != receipt.request_hash
            {
                return Err(Error::Corrupt);
            }
            resources.known_started = true;
            Ok(())
        })();
        resources.preparing = !integration.store.connection.is_autocommit();
        if resources.preparing {
            resources.known_started = false;
            return Err(Error::Busy);
        }
        drop(resources);
        result?;
        Ok(owner)
    }
    fn retain_prepared(
        integration: &Integration,
        caller: &Caller,
        prepared: &mut PlainPrepared,
        known_started: bool,
    ) -> Result<Self> {
        if dunce::canonicalize(integration.store.database_path()).map_err(|_| Error::Storage)?
            != prepared.database
            || prepared._control.is_none()
            || prepared._credential.is_none()
        {
            return Err(Error::PermissionDenied);
        }
        let authority = integration
            .store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::PermissionDenied)?;
        let purpose = &prepared.request.origin;
        if authority.installation != caller.installation
            || authority.principal != caller.principal
            || authority.session != caller.session
            || authority.operation != purpose.operation_id
            || authority.flow != purpose.root_flow_id
            || authority.epoch != purpose.controller_epoch
        {
            return Err(Error::PermissionDenied);
        }
        // Reserve the owner registry before creating/binding a callback Scope;
        // a failed reservation must not strand a newly bound Scope.
        let mut owners = registry().lock().map_err(|_| Error::Storage)?;
        if owners.contains_key(&prepared.request.nonce) {
            return Err(Error::Conflict);
        }
        // Metadata copy only; the original endpoint and credential move once.
        let origin = Arc::new(LaunchOrigin(prepared.origin.0.clone()));
        let scope = Scope::new(prepared.request.nonce.clone())?;
        if let Err(error) = scope.bind(origin.clone()) {
            let _ = scope.discard_unbound();
            return Err(error);
        }
        let core = Arc::new(Core {
            origin,
            request: prepared.request.clone(),
            database: prepared.database.clone(),
            authority,
            scope,
            resources: Arc::new(Mutex::new(Resources {
                known_started,
                preparing: !known_started,
                control: prepared._control.take().ok_or(Error::Transition)?,
                credential: prepared._credential.take(),
                child: None,
                io: None,
                sent: false,
                launcher: None,
                startup_deadline: None,
                spawn_attempted: false,
                authorization_attempted: false,
                send_attempted: false,
                retiring: false,
                closed: false,
                proof: None,
            })),
            accepted: Mutex::default(),
            retirement: tokio::sync::Mutex::new(()),
        });
        owners.insert(core.request.nonce.clone(), core.clone());
        Ok(Self(core))
    }
    /// Retain both directions before creating the helper. This explicit path
    /// never falls back to null stdio. A later failure retains IO and custody.
    pub fn start_with_io(
        &self,
        integration: &Integration,
        caller: &Caller,
        io: PlainIo,
    ) -> Result<Arc<PlainAccepted>> {
        self.start_inner(integration, caller, Some(io))
    }
    /// One-use streams after actual successful sending. Each stream retains a
    /// Scope lease until destroyed; cancellation alone cannot certify its exit.
    pub fn take_transport(
        &self,
        integration: &Integration,
        caller: &Caller,
    ) -> Result<(PlainTransportWrite, PlainTransportRead)> {
        self.database(integration)?;
        let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
        let _gate = self
            .0
            .authority
            .callback_gate
            .lock()
            .map_err(|_| Error::Storage)?;
        if !self.0.authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        let operation = self.0.authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation.as_ref().is_some_and(|lock| {
            lock.proves(
                integration.store.database_path(),
                &self.0.authority.operation,
            )
        }) {
            return Err(Error::PermissionDenied);
        }
        integration.store.consistent_read(|store| {
            crate::integration::plain_history::current(
                &store.connection,
                caller,
                &self.0.request.origin,
            )?;
            if !store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .as_ref()
                .is_some_and(|authority| Arc::ptr_eq(authority, &self.0.authority))
            {
                return Err(Error::PermissionDenied);
            }
            Ok(())
        })?;

        if !resources.sent || resources.retiring || resources.closed {
            return Err(Error::Transition);
        }
        let write_lease = self.0.scope.enter()?;
        let read_lease = self.0.scope.enter()?;
        let (write, read) = resources
            .io
            .as_mut()
            .ok_or(Error::Transition)?
            .take_parent_streams()?;
        Ok((
            PlainTransportWrite {
                inner: write,
                _lease: write_lease,
            },
            PlainTransportRead {
                inner: read,
                _lease: read_lease,
            },
        ))
    }
    /// Create only the pinned trusted helper; no payload or third-party Runtime.
    /// Failure retains the owner and any child for explicit typed retirement.
    pub fn start(&self, integration: &Integration, caller: &Caller) -> Result<Arc<PlainAccepted>> {
        self.start_inner(integration, caller, None)
    }
    fn start_inner(
        &self,
        integration: &Integration,
        caller: &Caller,
        io: Option<PlainIo>,
    ) -> Result<Arc<PlainAccepted>> {
        self.database(integration)?;
        let pinned = Arc::new(PinnedLauncher::open(self.0.request.deployment.launcher())?);
        let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
        if !resources.known_started
            || resources.spawn_attempted
            || resources.retiring
            || resources.closed
            || resources.io.is_some()
        {
            return Err(Error::Transition);
        }
        // Claim the mode and its endpoints under the same lock as spawn. A
        // competing null start cannot borrow IO reserved by this invocation.
        resources.io = io;
        if let Some(io) = &resources.io {
            io.check_pristine()?;
        }
        {
            let _gate = self
                .0
                .authority
                .callback_gate
                .lock()
                .map_err(|_| Error::Storage)?;
            if !self.0.authority.live.load(Ordering::Acquire) {
                return Err(Error::PermissionDenied);
            }
            let operation = self.0.authority.lock.lock().map_err(|_| Error::Storage)?;
            if !operation.as_ref().is_some_and(|lock| {
                lock.proves(
                    integration.store.database_path(),
                    &self.0.authority.operation,
                )
            }) {
                return Err(Error::PermissionDenied);
            }
            integration.store.consistent_read(|store| {
                crate::integration::plain_history::current(
                    &store.connection,
                    caller,
                    &self.0.request.origin,
                )?;
                let authority = store
                    .integration_context
                    .lock()
                    .map_err(|_| Error::Storage)?;
                if !authority
                    .as_ref()
                    .is_some_and(|authority| Arc::ptr_eq(authority, &self.0.authority))
                {
                    return Err(Error::PermissionDenied);
                }
                Ok(())
            })?;
            self.0.scope.while_open(|| Ok(()))?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let (input, output) = if let Some(io) = resources.io.as_mut() {
                io.take_child_stdio()?
            } else {
                (
                    File::open("/dev/null").map_err(|_| Error::Storage)?,
                    File::options()
                        .write(true)
                        .open("/dev/null")
                        .map_err(|_| Error::Storage)?,
                )
            };
            resources.spawn_attempted = true;
            resources.startup_deadline = Some(deadline);
            resources.launcher = Some(pinned.clone());
            let child = pinned.spawn(
                &resources.control,
                &self.0.origin,
                Path::new(&self.0.request.execution_workspace),
                input,
                output,
                &resources.credential.as_ref().ok_or(Error::Transition)?.file,
            )?;
            resources.child = Some(child);
        }
        let pid = resources.child.as_ref().ok_or(Error::Transition)?.id();
        let deadline = resources.startup_deadline.ok_or(Error::Transition)?;
        let Resources {
            control,
            credential,
            ..
        } = &mut *resources;
        let checked = control.accept_plain(
            pid,
            &credential.as_ref().ok_or(Error::Transition)?.file,
            &self.0.origin,
            deadline,
        )?;
        let accepted = Arc::new(PlainAccepted {
            checked,
            _resources: self.0.resources.clone(),
        });
        *self.0.accepted.lock().map_err(|_| Error::Storage)? = Some(accepted.clone());
        Ok(accepted)
    }
    pub fn record_owned(&self, integration: &mut Integration) -> Result<()> {
        self.database(integration)?;
        let accepted = self
            .0
            .accepted
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::Transition)?;
        integration.store.own_plain_launch(
            &self.0.authority,
            &self.0.request.origin.birth_flow_id,
            &accepted,
        )
    }
    /// Issue at most one fresh known-commit permission for this actual owner.
    /// Any failed or uncertain attempt remains consumed; retain and retire it.
    pub fn authorize(
        &self,
        integration: &mut Integration,
        caller: &Caller,
    ) -> Result<Option<PlainLaunchPermit>> {
        self.database(integration)?;
        let accepted = self
            .0
            .accepted
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::Transition)?;
        let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
        if resources.retiring || resources.closed {
            return Err(Error::Transition);
        }
        if resources.authorization_attempted {
            return Ok(None);
        }
        resources.authorization_attempted = true;
        if !accepted.checked.helper_alive()? || accepted.checked.tree_empty()? {
            return Err(Error::AgentCancelled);
        }
        integration.store.authorize_plain_launch(
            &self.0.authority,
            caller,
            accepted,
            &self.0.request.request_hash,
            || self.0.scope.while_open(|| Ok(())),
        )
    }
    /// Consume this owner's permission; private IPC follows only a fresh final
    /// committed Sending gate. No caller-supplied replacement payload is used.
    pub fn send(
        &self,
        integration: &Integration,
        caller: &Caller,
        permit: PlainLaunchPermit,
    ) -> Result<()> {
        self.database(integration)?;
        let accepted = self
            .0
            .accepted
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::Transition)?;
        let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
        if resources.retiring || resources.closed || resources.send_attempted {
            return Err(Error::Transition);
        }
        resources.send_attempted = true;
        if !Arc::ptr_eq(&accepted, &permit.accepted)
            || permit.request_hash != self.0.request.request_hash
        {
            return Err(Error::Conflict);
        }
        if !accepted.checked.helper_alive()? || accepted.checked.tree_empty()? {
            return Err(Error::AgentCancelled);
        }
        resources
            .control
            .prepare_plain_send(&permit, &self.0.request)?;
        let committed = integration.store.with_plain_send_authority(
            &self.0.authority,
            caller,
            &permit,
            || {
                self.0
                    .scope
                    .while_open(|| resources.control.mark_plain_sending())
            },
        )?;
        let deadline = resources.startup_deadline.ok_or(Error::Transition)?;
        resources
            .control
            .send_plain(&self.0.request, committed, deadline)?;
        resources.sent = true;
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn seal_scope_for_test(&self) -> Result<()> {
        self.0.scope.seal()
    }
    #[cfg(test)]
    pub(crate) fn disconnect_for_test(&self) -> Result<()> {
        self.0
            .resources
            .lock()
            .map_err(|_| Error::Storage)?
            .control
            .revoke()
    }
    #[cfg(test)]
    pub(crate) fn write_invalid_frame_for_test(&self, value: &serde_json::Value) -> Result<()> {
        let bytes = serde_json::to_vec(value).map_err(|_| Error::Corrupt)?;
        // This negative-test seam cannot send a valid matching authorization.
        if plain_protocol::PlainAuthorization::parse(&bytes).is_ok_and(|request| {
            request.origin == self.0.request.origin
                && request.nonce == self.0.request.nonce
                && request.protocol == self.0.request.protocol
        }) {
            return Err(Error::PermissionDenied);
        }
        self.0
            .resources
            .lock()
            .map_err(|_| Error::Storage)?
            .control
            .write_invalid_plain_frame_for_test(value)
    }
    /// Stop admission and the exact owned transport/tree without a Store write.
    /// This is not a drain/Closed receipt. Retained proofs/resources remain owned.
    pub fn stop_origin(&self) -> Result<()> {
        {
            let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
            if resources.closed {
                return Ok(());
            }
            if resources.preparing {
                return Err(Error::Busy);
            }
            resources.retiring = true;
        }
        self.0.scope.seal()?;
        let accepted = self.0.accepted.lock().map_err(|_| Error::Storage)?.clone();
        {
            let resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
            // Stop blocked producers before asking their leases to drain.
            // Keep all ownership on any error; Closed remains unavailable.
            let io_result = resources
                .io
                .as_ref()
                .map(|io| io.revoker().revoke())
                .transpose();
            let control_result = resources.control.revoke();
            if let Some(accepted) = &accepted {
                accepted.checked.terminate_tree()?;
            }
            // The original cell owns an unready helper too; no numeric PID kill.
            control_result?;
            io_result?;
        }
        Ok(())
    }
    /// Fence admission, retire the exact child/tree and persist only typed
    /// cleanup. A failed/unknown write keeps its proof in the retained owner.
    pub async fn retire(&self, integration: &mut Integration) -> Result<()> {
        self.retire_inner(integration, true).await
    }
    /// Close this origin only, preserving the operation and sibling authority.
    /// A globally fenced operation still uses its original cleanup-only writer.
    pub async fn retire_origin(&self, integration: &mut Integration) -> Result<()> {
        self.retire_inner(integration, false).await
    }
    async fn retire_inner(
        &self,
        integration: &mut Integration,
        fence_operation: bool,
    ) -> Result<()> {
        self.database(integration)?;
        let _retirement = self.0.retirement.lock().await;
        {
            let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
            if resources.closed {
                return Ok(());
            }
            if resources.preparing {
                return Err(Error::Busy);
            }
            resources.retiring = true;
        }
        self.0.scope.seal()?;
        let fence_result = if fence_operation {
            (|| {
                let _gate = self
                    .0
                    .authority
                    .callback_gate
                    .lock()
                    .map_err(|_| Error::Storage)?;
                self.0.authority.live.store(false, Ordering::Release);
                crate::integration::cleanup::fence(&mut integration.store, &self.0.authority)
            })()
        } else {
            Ok(())
        };
        // Native stop must not be skipped by an ordinary database/guard error.
        // Without a durable Fence, still retain all liability and forbid Closed.
        self.stop_origin()?;
        fence_result?;
        let accepted = self.0.accepted.lock().map_err(|_| Error::Storage)?.clone();
        let record = integration
            .store
            .agent_launches(&self.0.request.origin.birth_flow_id)?
            .into_iter()
            .find(|record| record.nonce == self.0.request.nonce);
        let never_committed = record.is_none();
        if never_committed {
            let resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
            if resources.known_started || resources.spawn_attempted || accepted.is_some() {
                return Err(Error::Transition);
            }
        }
        let already_closed = record.as_ref().is_some_and(|record| record.closed);
        if accepted.is_some() && !already_closed {
            self.record_owned(integration)?;
        }
        let drained =
            tokio::time::timeout(std::time::Duration::from_secs(30), self.0.scope.drain())
                .await
                .map_err(|_| Error::Busy)??;
        // Never block a Tokio worker in Child::wait or hold the resource mutex
        // across an await. Retain the owner/proofs on any timeout or query error.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let child_exited = {
                let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
                match resources.child.as_mut() {
                    Some(child) => child.try_wait().map_err(|_| Error::Storage)?.is_some(),
                    None => true,
                }
            };
            let tree_empty = match &accepted {
                Some(accepted) => accepted.checked.tree_empty()?,
                None => self
                    .0
                    .resources
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .control
                    .plain_tree_empty()?,
            };
            if child_exited && tree_empty {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
        drop(resources.credential.take());
        if resources.proof.is_none() {
            let record = integration
                .store
                .agent_launches(&self.0.request.origin.birth_flow_id)?
                .into_iter()
                .find(|record| record.nonce == self.0.request.nonce);
            if record.is_none() != never_committed
                || record
                    .as_ref()
                    .is_some_and(|record| record.origin() != &self.0.origin.0)
                || drained.origin()?.0 != self.0.origin.0
            {
                return Err(Error::Corrupt);
            }
            let ready = record
                .as_ref()
                .and_then(|record| record.ready.as_ref())
                .map(plain_protocol::StoredReady::plain)
                .transpose()?
                .cloned();
            let path = &self
                .0
                .origin
                .0
                .linux
                .as_ref()
                .ok_or(Error::Corrupt)?
                .credential_path;
            let vacancy = credential::vacant_path(Path::new(path), &self.0.origin.0.credential)?;
            if credential::identity(&vacancy.file)? != self.0.origin.0.credential
                || match &accepted {
                    Some(accepted) => !accepted.checked.tree_empty()?,
                    None => !platform::confirm_plain_exit(&self.0.origin, ready.as_ref())?,
                }
            {
                return Err(Error::Busy);
            }
            resources.proof = Some(PlainCleanupReceipt {
                cell: resources
                    .control
                    .confirm_plain_cell(&self.0.origin, ready.as_ref())?,
                origin: self.0.origin.0.clone(),
                ready,
                _vacancy: vacancy,
                _drained: drained,
            });
        }
        if !never_committed {
            integration.store.close_plain_launch(
                &self.0.authority,
                &self.0.request.origin.birth_flow_id,
                resources.proof.as_ref().ok_or(Error::Transition)?,
            )?;
        }
        if never_committed {
            resources.control.retire_plain_unstarted(&self.0.origin)?;
        } else {
            let closed = integration
                .store
                .agent_launches(&self.0.request.origin.birth_flow_id)?
                .into_iter()
                .find(|record| record.nonce == self.0.request.nonce)
                .ok_or(Error::Transition)?;
            resources.control.retire_plain_closed(&closed)?;
            // Known Closed already proved no process/value. Resource-only empty
            // directory removal failure is maintenance, never a new receipt.
            if let Some(proof) = resources.proof.as_ref() {
                let _ = proof.cell.remove_empty();
            }
        }
        self.0.scope.unregister()?;
        resources.closed = true;
        drop(resources.io.take());
        drop(resources.launcher.take());
        drop(resources.proof.take());
        registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .remove(&self.0.request.nonce);
        Ok(())
    }
    pub(crate) fn request(&self) -> &plain_protocol::PlainAuthorization {
        &self.0.request
    }
    pub(crate) fn scope(&self) -> Arc<Scope> {
        self.0.scope.clone()
    }
    pub(crate) fn ensure_started(&self) -> Result<()> {
        let resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
        if resources.known_started
            && !resources.preparing
            && !resources.retiring
            && !resources.closed
        {
            Ok(())
        } else {
            Err(Error::PermissionDenied)
        }
    }
    pub(crate) fn matches_controller(&self, integration: &Integration) -> Result<bool> {
        if dunce::canonicalize(integration.store.database_path()).map_err(|_| Error::Storage)?
            != self.0.database
        {
            return Ok(false);
        }
        let current = integration
            .store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?;
        Ok(current
            .as_ref()
            .is_some_and(|value| Arc::ptr_eq(value, &self.0.authority)))
    }
    pub(crate) fn retained(integration: &Integration) -> Result<Vec<Arc<Self>>> {
        let database =
            dunce::canonicalize(integration.store.database_path()).map_err(|_| Error::Storage)?;
        let authority = integration
            .store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .clone()
            .ok_or(Error::PermissionDenied)?;
        // Clone immutable bindings only under the registry lock. Never acquire
        // a resource/worker mutex here or retain this lock across an await.
        Ok(registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .values()
            .filter(|core| core.database == database && Arc::ptr_eq(&core.authority, &authority))
            .map(|core| Arc::new(Self(core.clone())))
            .collect())
    }
    pub(crate) fn request_stop_retained(authority: &Arc<Authority>) -> Result<()> {
        let owners = registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .values()
            .filter(|core| Arc::ptr_eq(&core.authority, authority))
            .cloned()
            .collect::<Vec<_>>();
        let mut failure = None;
        for owner in owners {
            if let Err(error) = Self(owner).stop_origin() {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
    /// Negative guard only; empty bookkeeping is never a native or D proof.
    pub(crate) fn ensure_no_retained(authority: &Arc<Authority>) -> Result<()> {
        if registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .values()
            .any(|core| Arc::ptr_eq(&core.authority, authority))
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub(crate) async fn wait_helper(&self) -> Result<()> {
        loop {
            let exited = {
                let mut resources = self.0.resources.lock().map_err(|_| Error::Storage)?;
                match resources.child.as_mut() {
                    Some(child) => child.try_wait().map_err(|_| Error::Storage)?.is_some(),
                    None => return Err(Error::Transition),
                }
            };
            if exited {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
    pub(crate) fn pid(&self) -> Result<u32> {
        self.0
            .accepted
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .map(|value| value.ready().native.pid)
            .ok_or(Error::Transition)
    }
    pub(crate) fn process_observation(&self) -> Result<serde_json::Value> {
        let accepted = self.0.accepted.lock().map_err(|_| Error::Storage)?;
        let ready = accepted.as_ref().ok_or(Error::Transition)?.ready();
        Ok(serde_json::json!({
            "pid": ready.native.pid,
            "plain_launch": {
                "version": 1,
                "nonce": ready.nonce,
                "protocol": ready.protocol,
                "creation": ready.native.creation,
                "purpose": ready.purpose,
            }
        }))
    }
    fn database(&self, integration: &Integration) -> Result<()> {
        if dunce::canonicalize(integration.store.database_path()).map_err(|_| Error::Storage)?
            != self.0.database
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
}

/// Leased read endpoint. No inner-handle/lease extraction or cloning.
pub struct PlainTransportRead {
    inner: PlainParentRead,
    _lease: Lease,
}
/// Leased write endpoint. Destruction, not shutdown, releases the producer.
pub struct PlainTransportWrite {
    inner: PlainParentWrite,
    _lease: Lease,
}
impl tokio::io::AsyncRead for PlainTransportRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}
impl tokio::io::AsyncWrite for PlainTransportWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(all(test, target_os = "linux", feature = "integration"))]
#[path = "../../tests/support/m3_linux_plain_parent_native_independent.rs"]
mod independent;
