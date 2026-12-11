//! Actual worker handles retained independently of the live driver wrapper.
use crate::{Error, Result, code::integration_worker::IntegrationWorker};
use std::path::Path;

pub(crate) struct PinnedWorker {
    binding: IntegrationWorker,
    asset: crate::agent_process::PinnedExecutable,
}
impl PinnedWorker {
    pub(crate) fn open(binding: &IntegrationWorker) -> Result<Self> {
        binding.validate()?;
        Ok(Self {
            binding: binding.clone(),
            asset: crate::agent_process::PinnedExecutable::open(&binding.asset)?,
        })
    }
    pub(crate) fn path(&self) -> &Path {
        self.asset.path()
    }
    pub(crate) fn check(
        &self,
        frozen: &crate::definition::FrozenDefinition,
        requested: Option<&Path>,
    ) -> Result<()> {
        if frozen.integration_worker.as_ref() != Some(&self.binding)
            || requested.is_some_and(|p| p != self.path())
        {
            return Err(Error::PermissionDenied);
        }
        IntegrationWorker::validate_frozen(frozen)
    }
}
