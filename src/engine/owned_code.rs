//! Own blocking Code joins independently of their cancellable async callers.
use crate::{Error, Result};
use std::sync::Mutex;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Default)]
pub(super) struct OwnedCode {
    stopped: Mutex<bool>,
    joins: TaskTracker,
    stop: CancellationToken,
}

impl OwnedCode {
    pub(super) fn stopped(&self) -> bool {
        self.stop.is_cancelled()
    }
    #[cfg(all(feature = "integration", target_os = "linux"))]
    pub(super) fn closed_empty(&self) -> Result<bool> {
        Ok(*self.stopped.lock().map_err(|_| Error::Storage)?
            && self.stop.is_cancelled()
            && self.joins.is_closed()
            && self.joins.is_empty())
    }

    pub(super) async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let receive = {
            // Closing admission and registering the join owner are indivisible.
            let stopped = self.stopped.lock().map_err(|_| Error::Storage)?;
            if *stopped || self.stop.is_cancelled() {
                return Err(Error::Busy);
            }
            let blocking = tokio::task::spawn_blocking(work);
            let (send, receive) = tokio::sync::oneshot::channel();
            self.joins.spawn(async move {
                // The tracking token outlives the actual blocking JoinHandle,
                // including panic. Dropping the caller cannot detach this join.
                let result = blocking
                    .await
                    .map_err(|_| Error::Code(crate::code::CodeError::Worker))
                    .and_then(|result| result);
                let _ = send.send(result);
            });
            receive
        };
        receive
            .await
            .map_err(|_| Error::Code(crate::code::CodeError::Worker))?
    }

    #[cfg(feature = "integration")]
    pub(super) fn request_stop(&self) -> Result<()> {
        // Revocation still reaches running work if a later bookkeeping lock
        // is poisoned. A failed join remains unconfirmed and retains its owner.
        self.stop.cancel();
        {
            let mut stopped = self.stopped.lock().map_err(|_| Error::Storage)?;
            *stopped = true;
            self.joins.close();
        }
        Ok(())
    }
    #[cfg(feature = "integration")]
    pub(super) async fn interrupt_and_join(&self) -> Result<()> {
        self.request_stop()?;
        // Cancellation-safe: a timeout drops only this wait, never its owners.
        // This proves task completion, not native closure or durable settlement.
        self.joins.wait().await;
        Ok(())
    }
}
