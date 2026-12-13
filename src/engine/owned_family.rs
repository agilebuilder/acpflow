//! Retain actual fan-out driver completion beyond the coordinator's JoinSet.
use crate::{Error, Result};
use std::{future::Future, sync::Mutex};
use tokio::task::JoinSet;
use tokio_util::task::TaskTracker;

#[derive(Default)]
pub(super) struct OwnedFamily {
    stopped: Mutex<bool>,
    tasks: TaskTracker,
}
impl OwnedFamily {
    #[cfg(all(feature = "integration", target_os = "linux"))]
    pub(super) fn closed_empty(&self) -> Result<bool> {
        Ok(*self.stopped.lock().map_err(|_| Error::Storage)?
            && self.tasks.is_closed()
            && self.tasks.is_empty())
    }
    pub(super) fn spawn<T: Send + 'static>(
        &self,
        coordinator: &mut JoinSet<T>,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<()> {
        let stopped = self.stopped.lock().map_err(|_| Error::Storage)?;
        if *stopped {
            return Err(Error::AgentCancelled);
        }
        // Registration and admission closure serialize. JoinSet still owns
        // outcomes/abort; the tracker survives its drop and owns completion.
        coordinator.spawn(self.tasks.track_future(work));
        Ok(())
    }
    pub(super) fn request_stop(&self) -> Result<()> {
        let mut stopped = self.stopped.lock().map_err(|_| Error::Storage)?;
        *stopped = true;
        self.tasks.close();
        Ok(())
    }
    pub(super) async fn join(&self) -> Result<()> {
        self.request_stop()?;
        // TaskTracker guarantees the tracked futures' destructors have run.
        // This is driver completion, never native/Code/pin settlement proof.
        self.tasks.wait().await;
        Ok(())
    }
}
