//! Generative initial custody only. No SQL/history/readback can construct it.
//! Only the original Owner can transfer this into stopped no-producer custody.
use super::{
    facade::{Caller, Controller},
    family_setup::FamilySetup,
    guard::Authority,
    mixed_worker::PinnedWorker,
};
use crate::{Error, Result};
use std::{path::PathBuf, sync::Arc};

/// Actual stopped initial custody, never created by a history record or tuple.
pub(super) struct OriginalFamilyUnadmitted {
    witness: InitialWitness,
    prepared_engine: Option<Arc<crate::engine::Engine>>,
}
impl OriginalFamilyUnadmitted {
    /// The caller holds BOTH original Owner admission mutexes. Keep the witness
    /// in its retained slot through every fallible check and actual stop/join.
    pub(super) async fn seal(
        slot: &mut Option<InitialWitness>,
        controller: &Controller,
        caller: &Arc<Caller>,
        entry: &Arc<()>,
        engine: Option<&Arc<crate::engine::Engine>>,
    ) -> Result<Arc<Self>> {
        let witness = slot.as_ref().ok_or(Error::PermissionDenied)?;
        witness.check(controller, caller, entry)?;
        if controller
            .authority
            .live
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(Error::PermissionDenied);
        }
        check_native_registries(&controller.authority)?;
        if let Some(engine) = engine {
            let same = {
                let binding = controller.engine.lock().map_err(|_| Error::Storage)?;
                binding
                    .engine
                    .as_ref()
                    .and_then(std::sync::Weak::upgrade)
                    .is_some_and(|actual| Arc::ptr_eq(&actual, engine))
            };
            if !same {
                return Err(Error::PermissionDenied);
            }
            engine.check_integration_owner(&controller.authority, &controller.path)?;
            engine.stop_owned_execution().await?;
            engine.check_unadmitted_joined(&controller.authority, &controller.path)?;
        } else {
            controller.assert_never_driven_prefix()?;
        }
        check_native_registries(&controller.authority)?;
        // No fallible preparation follows this one-way transfer. The caller
        // installs the returned strong scope before opening its original writer.
        Ok(Arc::new(Self {
            witness: slot.take().ok_or(Error::Corrupt)?,
            prepared_engine: engine.cloned(),
        }))
    }

    pub(super) fn authority(&self) -> &Arc<Authority> {
        &self.witness.authority
    }
    pub(super) fn origin_id(&self) -> &str {
        &self.witness.origin_id
    }

    /// Pure relational checks may run on the retained writer OR its read-only
    /// confirmation view. This method itself never issues a write permission.
    pub(super) fn matches(
        &self,
        store: &crate::store::Store,
        authority: &Authority,
        ids: &[String],
    ) -> Result<super::family_unadmitted_history::Prefix> {
        if self.witness.consumed
            || !std::ptr::eq(self.witness.authority.as_ref(), authority)
            || authority.live.load(std::sync::atomic::Ordering::Acquire)
            || self.witness.path != store.database_path()
            || ids != [authority.flow.clone()]
        {
            return Err(Error::PermissionDenied);
        }
        check_native_registries(&self.witness.authority)?;
        if let Some(engine) = &self.prepared_engine {
            engine.check_unadmitted_joined(&self.witness.authority, &self.witness.path)?;
        }
        let prefix = super::family_unadmitted_history::inspect(&store.connection, &authority.flow)?;
        if prefix.installation != authority.installation
            || prefix.operation != authority.operation
            || prefix.principal != authority.principal
            || prefix.session != authority.session
        {
            return Err(Error::PermissionDenied);
        }
        self.witness.pin.check(&prefix.flow.definition, None)?;
        self.witness
            .setup
            .matches_root(store, &prefix.flow.definition, &prefix.flow.workspace)?;
        Ok(prefix)
    }
}

fn check_native_registries(authority: &Arc<Authority>) -> Result<()> {
    if !crate::acp::callback_scope::Scope::retained_scopes(authority)?.is_empty() {
        return Err(Error::Busy);
    }
    crate::acp::plain_custody::ensure_no_retained(authority)
}

pub(super) struct InitialWitness {
    origin_id: String,
    entry: Arc<()>,
    caller: Arc<Caller>,
    authority: Arc<Authority>,
    path: PathBuf,
    engine: super::control::EngineBinding,
    pin: Arc<PinnedWorker>,
    setup: Arc<FamilySetup>,
    consumed: bool,
}
impl InitialWitness {
    /// Called once on the actual initial Controller BEFORE durable CREATE.
    pub(super) fn before_create(controller: &Controller, caller: Arc<Caller>) -> Result<Self> {
        controller.assert_never_driven_prefix()?;
        let authority = &controller.authority;
        if authority.epoch != 1
            || authority.installation != caller.installation
            || authority.principal != caller.principal
            || authority.session != caller.session
        {
            return Err(Error::PermissionDenied);
        }
        let mut origin = [0_u8; 32];
        getrandom::fill(&mut origin).map_err(|_| Error::Storage)?;
        Ok(Self {
            origin_id: origin.iter().map(|byte| format!("{byte:02x}")).collect(),
            entry: Arc::new(()),
            caller,
            authority: authority.clone(),
            path: controller.path.clone(),
            engine: controller.engine.clone(),
            pin: controller
                .worker_pin
                .clone()
                .ok_or(Error::PermissionDenied)?,
            setup: controller
                .family_owner_capability()
                .ok_or(Error::PermissionDenied)?,
            consumed: false,
        })
    }
    pub(super) fn entry(&self) -> Arc<()> {
        self.entry.clone()
    }
    pub(super) fn check(
        &self,
        controller: &Controller,
        caller: &Arc<Caller>,
        entry: &Arc<()>,
    ) -> Result<()> {
        if self.consumed
            || self.origin_id.len() != 64
            || !Arc::ptr_eq(&self.entry, entry)
            || !Arc::ptr_eq(&self.caller, caller)
            || !Arc::ptr_eq(&self.authority, &controller.authority)
            || self.path != controller.path
            || !Arc::ptr_eq(&self.engine, &controller.engine)
            || !controller
                .worker_pin
                .as_ref()
                .is_some_and(|pin| Arc::ptr_eq(&self.pin, pin))
            || !controller
                .family_owner_capability()
                .as_ref()
                .is_some_and(|setup| Arc::ptr_eq(&self.setup, setup))
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
    pub(super) fn consume(&mut self) -> Result<()> {
        if self.consumed {
            return Err(Error::PermissionDenied);
        }
        self.consumed = true;
        Ok(())
    }
}
