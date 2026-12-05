//! Actual Linux resources remain owned before every fallible/cancellable edge.
use super::{
    callback_scope::Scope,
    injected::{Context, Journal},
};
use crate::{
    Error, Result,
    agent_process::{self, CleanupReceipt},
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::process::Child;

pub(crate) struct Retained {
    journal: Arc<dyn Journal>,
    database: PathBuf,
    nonce: String,
    child: Option<Child>,
    control: Option<agent_process::Control>,
    credential: Option<agent_process::credential::Guard>,
    receipt: Option<Arc<CleanupReceipt>>,
    produced: bool,
}
impl Retained {
    pub(crate) fn produced_control(&self) -> bool {
        self.produced && self.control.is_some()
    }
    pub(crate) fn produced_credential(&self) -> bool {
        self.produced && self.credential.is_some()
    }
    pub(crate) fn into_control(mut self) -> Result<agent_process::Control> {
        self.control.take().ok_or(Error::Corrupt)
    }
    pub(crate) fn into_credential(mut self) -> Result<agent_process::credential::Guard> {
        self.credential.take().ok_or(Error::Corrupt)
    }
}
/// A blocking producer owns this before touching the real Control. Its result is
/// published to Scope before its Lease drops, even when nobody receives it.
pub(crate) struct ControlCarrier {
    context: Arc<Context>,
    control: Option<agent_process::Control>,
}
impl ControlCarrier {
    pub(crate) fn new(context: Arc<Context>, control: agent_process::Control) -> Self {
        Self {
            context,
            control: Some(control),
        }
    }
    pub(crate) fn control(&mut self) -> Result<&mut agent_process::Control> {
        self.control.as_mut().ok_or(Error::Corrupt)
    }
    pub(crate) fn receive(mut self) -> Result<agent_process::Control> {
        self.control.take().ok_or(Error::Corrupt)
    }
    pub(crate) fn publish(mut self) {
        let control = self.control.take();
        self.context
            .scope
            .park_native(entry(&self.context, None, control, None, true));
    }
}
impl Drop for ControlCarrier {
    fn drop(&mut self) {
        if let Some(control) = self.control.take() {
            self.context.journal.fence_local();
            self.context
                .scope
                .park_native(entry(&self.context, None, Some(control), None, false));
        }
    }
}
/// One Drop body orders actual resource retention before the producer Lease,
/// including panic unwinding; closure capture field order is not relied upon.
pub(crate) struct ControlProducer {
    carrier: Option<ControlCarrier>,
    lease: Option<super::callback_scope::Lease>,
}
impl ControlProducer {
    pub(crate) fn new(carrier: ControlCarrier, lease: super::callback_scope::Lease) -> Self {
        Self {
            carrier: Some(carrier),
            lease: Some(lease),
        }
    }
    pub(crate) fn control(&mut self) -> Result<&mut agent_process::Control> {
        self.carrier.as_mut().ok_or(Error::Corrupt)?.control()
    }
    pub(crate) fn retain(
        &self,
        accepted: agent_process::Accepted,
    ) -> Result<Arc<agent_process::Accepted>> {
        self.lease
            .as_ref()
            .ok_or(Error::Corrupt)?
            .retain_accepted(accepted)
    }
    pub(crate) fn publish(&mut self) -> Result<()> {
        self.carrier.take().ok_or(Error::Corrupt)?.publish();
        Ok(())
    }
}
impl Drop for ControlProducer {
    fn drop(&mut self) {
        drop(self.carrier.take());
        drop(self.lease.take());
    }
}
fn entry(
    context: &Context,
    child: Option<Child>,
    control: Option<agent_process::Control>,
    credential: Option<agent_process::credential::Guard>,
    produced: bool,
) -> Retained {
    Retained {
        journal: context.journal.clone(),
        database: context.database.clone(),
        nonce: context.nonce.clone(),
        child,
        control,
        credential,
        receipt: None,
        produced,
    }
}
pub(crate) fn publish_credential(context: &Context, credential: agent_process::credential::Guard) {
    context
        .scope
        .park_native(entry(context, None, None, Some(credential), true));
}
pub(crate) struct Custody {
    scope: Arc<Scope>,
    entries: Vec<Retained>,
}
impl Custody {
    pub(crate) fn new(
        scope: Arc<Scope>,
        journal: Arc<dyn Journal>,
        database: PathBuf,
        nonce: String,
        child: Option<Child>,
        control: Option<agent_process::Control>,
        credential: Option<agent_process::credential::Guard>,
    ) -> Self {
        scope.native_enter();
        Self {
            scope,
            entries: vec![Retained {
                journal,
                database,
                nonce,
                child,
                control,
                credential,
                receipt: None,
                produced: false,
            }],
        }
    }
    pub(crate) fn take(scope: Arc<Scope>) -> Result<Option<Self>> {
        let entries = scope.take_native()?;
        if entries.is_empty() {
            return if scope.native_busy() {
                Err(Error::Busy)
            } else {
                Ok(None)
            };
        }
        scope.native_enter();
        Ok(Some(Self { scope, entries }))
    }
    fn absorb(&mut self) -> Result<()> {
        self.entries.extend(self.scope.take_native()?);
        let first = self.entries.first().ok_or(Error::Corrupt)?;
        if self.entries.iter().any(|entry| {
            entry.nonce != first.nonce
                || entry.database != first.database
                || !Arc::ptr_eq(&entry.journal, &first.journal)
        }) {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    async fn release_resources(&mut self) -> Result<()> {
        for entry in &mut self.entries {
            if let Some(control) = entry.control.as_mut() {
                let current = entry.journal.record(&entry.nonce)?;
                if let Some(record) = current.as_ref().filter(|record| record.closed) {
                    control.retire_closed(record)?;
                } else if let Err(error) = control.revoke() {
                    // Another real closer may have committed and removed the
                    // cell between our read and kill. Authenticate, never ignore.
                    if let Some(record) = entry
                        .journal
                        .record(&entry.nonce)?
                        .filter(|record| record.closed)
                    {
                        control.retire_closed(&record)?;
                    } else {
                        return Err(error);
                    }
                }
            }
            if let Some(child) = entry.child.as_mut() {
                if child.try_wait().map_err(|_| Error::Storage)?.is_none() {
                    child.start_kill().map_err(|_| Error::Storage)?;
                }
                tokio::time::timeout(Duration::from_secs(30), child.wait())
                    .await
                    .map_err(|_| Error::Busy)?
                    .map_err(|_| Error::Storage)?;
            }
            // Keep the original Cell pin until durable close or authenticated
            // absence plus exact empty-cell removal has completed.
            drop(entry.credential.take());
        }
        Ok(())
    }
    pub(crate) async fn finish(mut self) -> Result<()> {
        self.scope.seal()?;
        self.absorb()?;
        let entry = self.entries.first().ok_or(Error::Corrupt)?;
        let journal = entry.journal.clone();
        let nonce = entry.nonce.clone();
        let first = journal.record(&nonce)?;
        let closed = first.as_ref().is_some_and(|record| record.closed);
        if first.is_some() && !closed {
            journal.revoke(&nonce)?;
        }
        // No kill (including Control::Drop) occurs before durable Revoked.
        crate::engine::fault_hook("agent-native-before-kill", &nonce);
        self.release_resources().await?;
        let _drained = tokio::time::timeout(Duration::from_secs(30), self.scope.drain())
            .await
            .map_err(|_| Error::Busy)??;
        // Producers publish actual resources before releasing their Lease.
        self.absorb()?;
        self.release_resources().await?;
        let _retirement = tokio::time::timeout(Duration::from_secs(30), self.scope.retire())
            .await
            .map_err(|_| Error::Busy)?;
        if let Some(record) = journal.record(&nonce)? {
            if !record.closed {
                if record.ready.is_none()
                    && let Some(accepted) = self.scope.accepted()?
                {
                    journal.own(&accepted)?;
                }
                let record = journal.record(&nonce)?.ok_or(Error::Corrupt)?;
                if self.entries.iter().all(|entry| entry.receipt.is_none()) {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
                    loop {
                        let proof = self.scope.drain().await?;
                        match CleanupReceipt::confirm(&self.entries[0].database, &record, proof) {
                            Ok(receipt) => {
                                self.entries[0].receipt = Some(Arc::new(receipt));
                                break;
                            }
                            Err(Error::Busy) if tokio::time::Instant::now() < deadline => {
                                tokio::time::sleep(Duration::from_millis(25)).await
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
            }
            for entry in &self.entries {
                if let Some(receipt) = &entry.receipt {
                    journal.closed(receipt)?;
                    receipt.committed();
                }
            }
        }
        match journal.record(&nonce)? {
            Some(record) if record.closed => {
                for entry in &mut self.entries {
                    if let Some(control) = entry.control.as_mut() {
                        control.retire_closed(&record)?;
                    }
                }
            }
            None => {
                for entry in &mut self.entries {
                    if let Some(control) = entry.control.as_mut() {
                        control.retire_unstarted()?;
                    }
                }
            }
            Some(_) => return Err(Error::Busy),
        }
        self.scope.unregister_custody()?;
        self.entries.clear();
        Ok(())
    }
}
impl Drop for Custody {
    fn drop(&mut self) {
        for entry in self.entries.drain(..) {
            // Empty handles are not a proof of completed responsibility.
            let _ = self.scope.seal();
            entry.journal.fence_local();
            self.scope.park_native(entry);
        }
        self.scope.native_leave();
    }
}
