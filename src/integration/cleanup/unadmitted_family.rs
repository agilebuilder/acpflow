//! Original no-producer source. The registered Owner retains this exact writer,
//! stopped custody, Q progress and D receipt across every error/unknown result.
use super::authorized_detach::quiescing::{Progress, UnadmittedFamilyComplete};
use super::*;
use crate::integration::family_unadmitted::OriginalFamilyUnadmitted;

pub(in crate::integration) struct Source {
    original: Arc<OriginalFamilyUnadmitted>,
    store: Store,
    q: Progress,
    complete: Option<UnadmittedFamilyComplete>,
    receipt: Option<detached::FinalReceipt>,
    finished: bool,
}
impl Source {
    /// Infallible transfer; the caller installs this before any validation/write.
    pub(in crate::integration) fn new(
        original: Arc<OriginalFamilyUnadmitted>,
        store: Store,
    ) -> Self {
        Self {
            q: Progress::family_unadmitted(original.clone()),
            original,
            store,
            complete: None,
            receipt: None,
            finished: false,
        }
    }
    pub(in crate::integration) fn advance(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        let authority = self.original.authority();
        self.q.advance(&self.store, authority)?;
        if self.complete.is_none() {
            self.complete = Some(self.q.seal_family_unadmitted(
                &self.store,
                authority,
                &self.original,
            )?);
        }
        let proof = self.complete.as_ref().ok_or(Error::Busy)?;
        proof.lease().check_resources(&self.store, authority)?;
        if self.receipt.is_none() {
            detached::prepare_unadmitted(&self.store, proof, &mut self.receipt)?;
        }
        if !self.receipt.as_ref().ok_or(Error::Busy)?.known_commit {
            match detached::confirm_unadmitted(
                &self.store,
                proof,
                self.receipt.as_ref().ok_or(Error::Busy)?,
            )? {
                detached::Confirmation::Committed => {
                    self.receipt.as_mut().ok_or(Error::Busy)?.known_commit = true
                }
                detached::Confirmation::Unchanged => {
                    self.receipt = None;
                    // Proven rollback permits only a LATER explicit trigger;
                    // this call never loops/replans or opens another writer.
                    return Err(Error::Busy);
                }
            }
        }
        proof.lease().forget()?;
        let mut lock = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !lock
            .as_ref()
            .is_some_and(|lock| lock.proves(self.store.database_path(), &authority.operation))
        {
            return Err(Error::PermissionDenied);
        }
        lock.take();
        self.finished = true;
        Ok(())
    }
}
