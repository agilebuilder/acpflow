//! A sealed service-owned control handle, distinct from an incoming request.
use super::{
    facade::{Caller, Integration, OperationView},
    guard,
    request::{Command, Request},
};
use crate::{
    Error, Result,
    engine::Engine,
    event::NewEvent,
    store::{Store, sql},
};
use rusqlite::params;
use serde_json::json;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, Weak, atomic::Ordering},
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum DrivePhase {
    #[default]
    Ready,
    Driving,
    Paused,
    Closed,
    Uncertain,
}
#[derive(Default)]
pub(crate) struct EngineState {
    pub engine: Option<Weak<Engine>>,
    pub phase: DrivePhase,
}
pub(crate) type EngineBinding = Arc<Mutex<EngineState>>;
#[derive(Clone)]
pub struct Control {
    pub(crate) authority: Arc<guard::Authority>,
    pub(crate) path: PathBuf,
    pub(crate) engine: EngineBinding,
}
/// Actual same-process stop, not a serialized receipt or cold recovery proof.
/// Only the complete owner-bound stop path below can construct this value.
pub(super) struct StoppedDriver {
    authority: Arc<guard::Authority>,
    engine: Arc<Engine>,
    path: PathBuf,
}
impl StoppedDriver {
    pub(super) fn authority(&self) -> &Arc<guard::Authority> {
        &self.authority
    }
    pub(super) fn path(&self) -> &std::path::Path {
        &self.path
    }
    pub(super) fn check(&self) -> Result<()> {
        if self.authority.live.load(Ordering::Acquire) {
            return Err(Error::Transition);
        }
        self.engine
            .check_integration_owner(&self.authority, &self.path)
    }
}
impl Control {
    /// Private owner-lifetime fence. No SQL acknowledgement or native proof.
    pub(crate) fn revoke_callbacks(&self) {
        let _gate = self.authority.callback_gate.lock();
        self.authority.live.store(false, Ordering::Release);
    }
    pub(crate) fn store(&self) -> Result<Store> {
        let store = Store::open_existing_integration(&self.path)?;
        *store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)? = Some(self.authority.clone());
        Ok(store)
    }
    /// Read-only admission and consumption check for queued business commands.
    /// Transport caller identity is never replaced with registered owner identity.
    pub(crate) fn check_queued_request(&self, caller: &Caller, request: &Request) -> Result<()> {
        let (operation, epoch) = match request.command() {
            Command::Continue {
                operation_id,
                controller_epoch,
                ..
            }
            | Command::Cancel {
                operation_id,
                controller_epoch,
                ..
            } => (operation_id, controller_epoch),
            _ => return Err(Error::Transition),
        };
        self.check_current_caller(caller, operation, *epoch)
    }
    /// Authenticate this actual owner without substituting a Caller identity.
    pub(crate) fn check_current_caller(
        &self,
        caller: &Caller,
        operation: &str,
        epoch: u64,
    ) -> Result<()> {
        let authority = &self.authority;
        if operation != authority.operation
            || caller.installation != authority.installation
            || caller.principal != authority.principal
            || caller.session != authority.session
        {
            return Err(Error::PermissionDenied);
        }
        if epoch != authority.epoch {
            return Err(Error::Conflict);
        }
        let _gate = authority.callback_gate.lock().map_err(|_| Error::Storage)?;
        if !authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        self.store()?.consistent_read(|store| {
            caller.check(&store.connection, None)?;
            guard::check(&store.connection, &authority.flow)
        })
    }
    /// Explicit durable user cancellation. Receipt status does not claim native
    /// cleanup. Wrong caller/session/epoch never reaches the owning Engine.
    pub fn cancel(&self, caller: &Caller, request: &Request) -> Result<OperationView> {
        let Command::Cancel {
            operation_id,
            controller_epoch,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        if operation_id != &self.authority.operation
            || *controller_epoch != self.authority.epoch
            || caller.installation != self.authority.installation
            || caller.principal != self.authority.principal
            || caller.session != self.authority.session
        {
            return Err(Error::PermissionDenied);
        }
        // Serialize registration with pre-drive cancellation. Once installed,
        // Engine.cancel reaches both its write transaction and live token map.
        let _callback_gate = self
            .authority
            .callback_gate
            .lock()
            .map_err(|_| Error::Storage)?;
        let binding = self.engine.lock().map_err(|_| Error::Storage)?;
        let view = Integration::open(&self.path)?.inspect(caller, operation_id)?;
        if view.controller_epoch != *controller_epoch {
            return Err(Error::Conflict);
        }
        if view.status.terminal() {
            return Ok(view);
        }
        if !self.authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        let cancelled = if let Some(engine) = binding.engine.as_ref().and_then(Weak::upgrade) {
            engine.cancel(&self.authority.flow)
        } else {
            self.store()?
                .terminate(
                    &self.authority.flow,
                    crate::state::FlowStatus::Cancelled,
                    "integration_explicit_cancel",
                )
                .map(|_| ())
        };
        let latest = Integration::open(&self.path)?.inspect(caller, operation_id)?;
        if let Err(error) = cancelled
            && (!latest.status.terminal() || latest.controller_epoch != *controller_epoch)
        {
            return Err(error);
        }
        Ok(latest)
    }

    /// Owner transport-lifetime revocation only. This does not cancel the flow,
    /// prove native cleanup, publish Detached, release its lock or allow resume.
    pub fn quarantine(&self) -> Result<()> {
        struct RevokeOnExit<'a>(&'a guard::Authority);
        impl Drop for RevokeOnExit<'_> {
            fn drop(&mut self) {
                self.0.live.store(false, Ordering::Release);
            }
        }
        let _revoke = RevokeOnExit(&self.authority);
        let result = (|| {
            let _callback_gate = self
                .authority
                .callback_gate
                .lock()
                .map_err(|_| Error::Storage)?;
            // Revoke before releasing the callback gate on every exit, including
            // a failed Store open or unwind. The outer guard covers lock failure.
            let _revoke_before_gate = RevokeOnExit(&self.authority);
            let owns_lock = {
                self.authority
                    .lock
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .is_some()
            };
            if owns_lock {
                if !self.authority.live.load(Ordering::Acquire)
                    && super::cleanup::retained_code_fence(&self.path, &self.authority)?
                {
                    return Ok(());
                }
                let mut store = self.store()?;
                if super::guard::version(&store.connection)? == 2 {
                    self.authority.live.store(false, Ordering::Release);
                    #[cfg(windows)]
                    crate::agent_process::plain_custody::resume_cold_records(
                        &mut store,
                        &self.authority,
                    )?;
                    return super::cleanup::fence(&mut store, &self.authority);
                }
            }
            if !self.authority.live.load(Ordering::Acquire) {
                return Ok(());
            }
            let mut store = self.store()?;
            let a = &self.authority;
            store.apply(NewEvent{event_id:format!("{}:controller-quiescing:{}",a.flow,a.epoch),flow_instance_id:a.flow.clone(),node_instance_id:None,kind:"IntegrationDriverQuiescing".into(),payload:json!({"version":1,"operation_id":a.operation,"controller_epoch":a.epoch,"reason":"detach_driver"})},None,|tx,_|{
                let updated=sql(tx.execute("UPDATE integration_controllers SET phase='quiescing' WHERE operation_id=?1 AND principal_id=?2 AND session_id=?3 AND epoch=?4 AND phase='active'",params![a.operation,a.principal,a.session,a.epoch as i64]))?;
                if updated!=1{return Err(Error::Conflict)}
                Ok(false)
            })?;
            Ok(())
        })();
        // Even an unavailable/corrupt DB cannot preserve callback authority.
        self.authority.live.store(false, Ordering::Release);
        result
    }
    /// Retain the Engine before aborting a driver that may own its last strong
    /// reference. This handle confers no business or cleanup-write authority.
    pub(crate) fn quarantined_engine(&self) -> Result<Option<Arc<Engine>>> {
        if self.authority.live.load(Ordering::Acquire) {
            return Err(Error::Transition);
        }
        let binding = self.engine.lock().map_err(|_| Error::Storage)?;
        match binding.engine.as_ref() {
            None => Ok(None),
            Some(engine) => engine.upgrade().map(Some).ok_or(Error::Busy),
        }
    }
    /// Local task interruption/join and Runtime shutdown after revocation.
    /// The owner must stop its async driver first. Success is not native close,
    /// ledger settlement, Detached, lock release or restored authority.
    /// A previously bound Engine that has already been lost returns Busy;
    /// absence of its live handle cannot prove its blocking work was joined.
    pub async fn stop_runtime_after_quarantine(&self) -> Result<()> {
        self.stop_retained_runtime(self.quarantined_engine()?).await
    }
    pub(crate) async fn stop_retained_runtime(&self, engine: Option<Arc<Engine>>) -> Result<()> {
        if self.authority.live.load(Ordering::Acquire) {
            return Err(Error::Transition);
        }
        // Resume the exact positive attempt before opening another writer or
        // reacquiring a family lock already retained by Code cleanup.
        if let Some(result) = super::cleanup::resume_code(&self.path, &self.authority)? {
            return result;
        }
        #[cfg(windows)]
        crate::agent_process::plain_custody::resume_cold_records(
            &mut self.store()?,
            &self.authority,
        )?;
        if let Some(engine) = engine {
            engine.stop_quarantined_driver().await?;
            // An earlier fence may have been Busy on this driver's flow lock.
            // Native journal cleanup requires its durable quiescing receipt.
            self.quarantine()?;
            #[cfg(any(windows, target_os = "linux"))]
            engine.cleanup_quarantined_secret(&self.authority).await?;
        } else {
            // The async driver has already stopped and its blocking Code joins
            // returned. Retry a fence that previously met its flow lock.
            self.quarantine()?;
        }
        // An Engine handle must not skip settlement of its joined Code work.
        // Native cleanup and Code ledger recovery prove distinct obligations.
        let mut store = self.store()?;
        if super::guard::version(&store.connection)? == 2 {
            super::cleanup::recover_code(&mut store, &self.authority)?;
        }
        Ok(())
    }
    async fn finish_owned_detach(&self, engine: Arc<Engine>) -> Result<()> {
        let owned = self
            .engine
            .lock()
            .map_err(|_| Error::Storage)?
            .engine
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or(Error::Busy)?;
        if !Arc::ptr_eq(&owned, &engine) {
            return Err(Error::PermissionDenied);
        }
        engine.check_integration_owner(&self.authority, &self.path)?;
        if let Some(result) = super::cleanup::resume_stopped_driver(&self.authority, &self.path)? {
            return result;
        }
        super::cleanup::retain_detach_owner(self.authority.clone(), engine.clone(), &self.path)?;
        self.quarantine()?;
        self.stop_retained_runtime(Some(engine.clone())).await?;
        super::cleanup::finish_stopped_driver(StoppedDriver {
            authority: self.authority.clone(),
            engine,
            path: self.path.clone(),
        })
    }
    #[cfg(any(windows, all(test, target_os = "linux")))]
    pub(in crate::integration) async fn finish_joined_marked(
        &self,
        proof: super::marked_owner::Quiesced,
    ) -> Result<()> {
        let engine = proof.check(&self.authority, &self.path)?;
        let owned = self
            .engine
            .lock()
            .map_err(|_| Error::Storage)?
            .engine
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or(Error::Busy)?;
        if !Arc::ptr_eq(&owned, &engine) {
            return Err(Error::PermissionDenied);
        }
        let mixed = proof.mixed();
        super::cleanup::retain_detach_owner(self.authority.clone(), engine.clone(), &self.path)?;
        if mixed && let Some(result) = super::cleanup::resume_code(&self.path, &self.authority)? {
            result?;
        }
        if let Some(result) = super::cleanup::resume_stopped_driver(&self.authority, &self.path)? {
            return result;
        }
        // Q is confirmed on the native producer's original retained connection.
        // The following joins and native Closed checks remain separate proofs.
        engine.stop_quarantined_driver().await?;
        engine.cleanup_quarantined_secret(&self.authority).await?;
        if mixed {
            super::cleanup::recover_code(&mut self.store()?, &self.authority)?;
        }
        super::cleanup::finish_stopped_driver(StoppedDriver {
            authority: self.authority.clone(),
            engine,
            path: self.path.clone(),
        })
    }
    pub(in crate::integration) async fn finish_joined_no_code(
        &self,
        joined: &super::sidecar::driver::NoCodeJoined,
        slot: &mut super::cleanup::authorized_detach::Slot,
        entry: &Arc<()>,
    ) -> Result<DetachedOwner> {
        let engine = joined.engine();
        joined.check(entry, &self.authority, &self.path, engine)?;
        if !slot.quiescing(entry, &self.authority) {
            return Err(Error::Transition);
        }
        let actual = self
            .engine
            .lock()
            .map_err(|_| Error::Storage)?
            .engine
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or(Error::Busy)?;
        if !Arc::ptr_eq(&actual, engine) {
            return Err(Error::PermissionDenied);
        }
        if let Some(result) = super::cleanup::resume_stopped_driver(&self.authority, &self.path)? {
            result?;
        } else {
            super::cleanup::retain_detach_owner(
                self.authority.clone(),
                engine.clone(),
                &self.path,
            )?;
            // Q is confirmed on its original Store; never substitute a new
            // ephemeral quarantine writer for that retained attempt.
            engine.stop_quarantined_driver().await?;
            super::cleanup::finish_stopped_driver(StoppedDriver {
                authority: self.authority.clone(),
                engine: engine.clone(),
                path: self.path.clone(),
            })?;
        }
        Ok(DetachedOwner {
            authority: self.authority.clone(),
            engine: engine.clone(),
            path: self.path.clone(),
        })
    }
    pub(crate) async fn finish_owned_terminal(&self, engine: Arc<Engine>) -> Result<()> {
        if !self.store()?.flow(&self.authority.flow)?.status.terminal() {
            return Err(Error::Transition);
        }
        self.finish_owned_detach(engine).await
    }
    #[cfg(all(test, windows, feature = "test-hooks"))]
    pub(crate) async fn detach_owned_checkpoint(&self, engine: Arc<Engine>) -> Result<()> {
        self.finish_owned_detach(engine).await
    }
}

/// Only actual owning finalization/confirmation creates this release.
pub(in crate::integration) struct DetachedOwner {
    authority: Arc<guard::Authority>,
    engine: Arc<Engine>,
    path: PathBuf,
}
impl DetachedOwner {
    pub(in crate::integration) fn check(
        &self,
        authority: &Arc<guard::Authority>,
        path: &std::path::Path,
    ) -> Result<()> {
        if !Arc::ptr_eq(authority, &self.authority)
            || path != self.path
            || authority.live.load(Ordering::Acquire)
        {
            return Err(Error::PermissionDenied);
        }
        self.engine.check_integration_owner(authority, path)
    }
}
