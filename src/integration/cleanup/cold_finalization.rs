//! Complete cold family proof, distinct from the real same-process stop proof.
use super::*;
use crate::integration::cleanup::detached::{self, Confirmation, FinalReceipt};

/// Proof of an authenticated *whole* already-closed family under retained
/// resources, not a wire/native receipt or a boolean supplied by a host.
struct ColdComplete {
    authority: Arc<Authority>,
    path: PathBuf,
    ids: Vec<String>,
}
impl ColdComplete {
    fn confirm(owner: &ColdOwner) -> Result<Self> {
        owner.check()?;
        let ids = owner.identity.ids();
        owner
            .store
            .consistent_read(|store| detached::closed_snapshot(store, &owner.authority, &ids))?;
        Ok(Self {
            authority: owner.authority.clone(),
            path: owner.store.database_path().to_owned(),
            ids,
        })
    }
    fn check_resources(&self, owner: &ColdOwner) -> Result<()> {
        owner.check_resources()?;
        if !Arc::ptr_eq(&self.authority, &owner.authority)
            || self.path != owner.store.database_path()
            || self.ids != owner.identity.ids()
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
}

pub(super) struct Progress {
    proof: ColdComplete,
    receipt: Option<FinalReceipt>,
    done: bool,
}
impl Recovery {
    /// Finish incurred cleanup only. No Controller, unlock, fresh epoch or
    /// business continuation is returned. Open obligations must first retire.
    pub(in crate::integration) fn finish(self: &Arc<Self>) -> Result<()> {
        let mut body = self.body.lock().map_err(|_| Error::Storage)?;
        if body.finalization.as_ref().is_some_and(|p| p.done) {
            return Ok(());
        }
        body.owner.check_resources()?;
        if !body.confirmed {
            return Err(Error::Transition);
        }
        if body.code.is_some() {
            return Err(Error::Busy);
        }
        #[cfg(any(windows, all(test, target_os = "linux")))]
        if body.plain.is_some() {
            return Err(Error::Busy);
        }
        self.retain()?;
        if body.finalization.is_none() {
            let proof = ColdComplete::confirm(&body.owner)?;
            body.finalization = Some(Progress {
                proof,
                receipt: None,
                done: false,
            });
        }
        let Body {
            owner,
            finalization,
            ..
        } = &mut *body;
        let progress = finalization.as_mut().ok_or(Error::Busy)?;
        progress.proof.check_resources(owner)?;
        if progress.receipt.is_none() {
            // A proven rolled-back attempt never authorizes a same-call second
            // write. Every explicit new attempt rechecks the entire family.
            progress.proof = ColdComplete::confirm(owner)?;
            detached::prepare(
                &owner.store,
                &owner.authority,
                &progress.proof.ids,
                &mut progress.receipt,
            )?;
        }
        let receipt = progress.receipt.as_mut().ok_or(Error::Busy)?;
        if !receipt.known_commit {
            match detached::confirm(&owner.store, &owner.authority, &progress.proof.ids, receipt)? {
                Confirmation::Committed => receipt.known_commit = true,
                Confirmation::Unchanged => {
                    progress.receipt = None;
                    return Err(Error::Busy);
                }
            }
        }
        // Exact known/confirmed durable Detached is the only release path.
        // The proof and original connection remain owned through this boundary.
        super::super::super::code_recovery::release_completed(&owner.store, &owner.authority)?;
        owner.lease.as_ref().ok_or(Error::Busy)?.forget()?;
        let mut operation = owner.authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation
            .as_ref()
            .is_some_and(|lock| lock.proves(owner.store.database_path(), &owner.identity.operation))
        {
            return Err(Error::Busy);
        }
        operation.take();
        owner.locks.clear();
        owner.lease = None;
        progress.done = true;
        self.forget()?;
        Ok(())
    }
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_cold_finalization_independent.rs"]
mod independent;
