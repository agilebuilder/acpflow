//! Actual worker handles retained independently of the live driver wrapper.
use crate::{Error, Result, code::integration_worker::IntegrationWorker};
use std::path::Path;

pub(crate) struct PinnedWorker {
    binding: IntegrationWorker,
    #[cfg(windows)]
    asset: crate::agent_process::PinnedExecutable,
    #[cfg(target_os = "linux")]
    image: std::sync::Arc<crate::code::linux_worker_image::PinnedWorkerImage>,
}
impl PinnedWorker {
    pub(crate) fn open(binding: &IntegrationWorker) -> Result<Self> {
        binding.validate()?;
        Ok(Self {
            binding: binding.clone(),
            #[cfg(windows)]
            asset: crate::agent_process::PinnedExecutable::open(&binding.asset)?,
            #[cfg(target_os = "linux")]
            image: crate::code::linux_worker_image::PinnedWorkerImage::open(binding)?,
        })
    }
    pub(crate) fn path(&self) -> &Path {
        #[cfg(windows)]
        {
            self.asset.path()
        }
        #[cfg(target_os = "linux")]
        {
            self.image.path()
        }
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn image(
        &self,
    ) -> std::sync::Arc<crate::code::linux_worker_image::PinnedWorkerImage> {
        self.image.clone()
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
        #[cfg(target_os = "linux")]
        self.image.check(frozen, requested)?;
        IntegrationWorker::validate_frozen(frozen)
    }
}
