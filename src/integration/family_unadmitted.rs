//! Generative initial custody only. No SQL/history/readback can construct it.
//! Typed unadmitted Q/D issuance is intentionally not implemented by this token.
use super::{
    facade::{Caller, Controller},
    family_setup::FamilySetup,
    guard::Authority,
    mixed_worker::PinnedWorker,
};
use crate::{Error, Result};
use std::{path::PathBuf, sync::Arc};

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
