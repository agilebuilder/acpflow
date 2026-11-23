//! A production producer retains its original resources across a failed launch.
//! No error or missing Ready is interpreted as a proof that spawn did not occur.
use super::{
    LaunchOrigin, Ready,
    journal::LaunchRecord,
    macos_credential::{DirectoryCap, EmptyGuard, Presence},
    macos_launch::{OwnedVm, Prepared},
    macos_model::Mode,
    macos_native::Native,
    macos_records::Witness,
};
use crate::{Error, Result, acp::macos_send::CallbackLease};
use std::{
    path::Path,
    process::Child,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(PartialEq, Eq)]
pub(super) enum SpawnState {
    BeforeSpawn,
    Unknown,
    Child,
    Transferred,
}
pub(super) struct NativeOwner {
    pub(super) scope: Arc<crate::acp::callback_scope::Scope>,
    pub(super) origin: LaunchOrigin,
    pub(super) directory: DirectoryCap,
    pub(super) native: Native,
    pub(super) state: SpawnState,
    pub(super) child: Option<Child>,
    pub(super) ready: Option<Ready>,
}
pub struct LaunchAttempt {
    prepared: Option<Prepared>,
    owner: NativeOwner,
    factory: Option<CallbackLease>,
}
impl LaunchAttempt {
    pub(super) fn new(
        prepared: Prepared,
        directory: DirectoryCap,
        native: Native,
        factory: CallbackLease,
    ) -> Result<Self> {
        if factory.origin()?.0 != prepared.origin().0 {
            return Err(Error::Corrupt);
        }
        let owner = NativeOwner {
            scope: factory.scope(),
            origin: LaunchOrigin(prepared.origin().0.clone()),
            directory,
            native,
            state: SpawnState::BeforeSpawn,
            child: None,
            ready: None,
        };
        Ok(Self {
            prepared: Some(prepared),
            owner,
            factory: Some(factory),
        })
    }
    pub fn origin(&self) -> &LaunchOrigin {
        &self.owner.origin
    }
    /// A single producer call. On error this object still owns the original
    /// Child, if one was returned; it cannot attempt another spawn.
    pub fn launch(
        &mut self,
        launcher: &Path,
        started: impl FnOnce(&LaunchOrigin) -> Result<()>,
        owned: impl FnOnce(&super::Accepted) -> Result<()>,
    ) -> Result<OwnedVm> {
        let prepared = self.prepared.take().ok_or(Error::Transition)?;
        let result = prepared.launch_tracking(launcher, started, owned, Some(&mut self.owner));
        if result.is_ok() {
            self.factory.take();
        }
        result
    }
    fn finish_failed_producer(&mut self) -> Result<()> {
        if let Some(factory) = self.factory.as_ref() {
            factory.seal()?;
        }
        // No producer remains: the Prepared is consumed and launch is one-shot.
        self.prepared.take();
        self.factory.take();
        Ok(())
    }
    /// No Started fact exists: only the original never-spawned producer may
    /// discard its local responsibility. This is not a journal Closed receipt.
    pub(crate) fn discard_unstarted(&mut self) -> Result<PendingExitProof> {
        if self.owner.state != SpawnState::BeforeSpawn
            || self.owner.child.is_some()
            || self.owner.ready.is_some()
        {
            return Err(Error::Corrupt);
        }
        self.finish_failed_producer()?;
        let mac = self.owner.origin.mac_origin()?;
        if self.owner.directory.read_witness(mac.witness)?.is_some() {
            return Err(Error::Corrupt);
        }
        let vacancy = match self.owner.directory.observe(mac.credential)? {
            Presence::Vacant(guard) => guard,
            Presence::Held => return Err(Error::Busy),
        };
        let proof = PendingExitProof {
            origin: LaunchOrigin(self.owner.origin.0.clone()),
            ready: None,
            directory: DirectoryCap::recover(self.owner.directory.identity())?,
            witness: None,
            vacancy,
        };
        proof.verify()?;
        Ok(proof)
    }
    /// Requires a confirmed Revoked record before normal native retirement.
    /// The caller then obtains the original Scope's drain and closing receipt.
    pub fn retire(&mut self, record: &LaunchRecord) -> Result<PendingExitProof> {
        if !record.revoked
            || record.closed
            || record.authorized
            || record.origin() != &self.owner.origin.0
            || record
                .ready
                .as_ref()
                .is_some_and(|r| Some(r) != self.owner.ready.as_ref())
        {
            return Err(Error::Corrupt);
        }
        self.finish_failed_producer()?;
        let mac = self.owner.origin.mac_origin()?;
        mac.validate(Mode::Production)?;
        if self.owner.native.own()?.birth != mac.controller {
            return Err(Error::Corrupt);
        }
        match self.owner.state {
            SpawnState::Unknown => return Err(Error::Busy),
            SpawnState::Transferred => return Err(Error::Transition),
            SpawnState::BeforeSpawn => {
                if record.ready.is_some()
                    || self.owner.ready.is_some()
                    || self.owner.directory.read_witness(mac.witness)?.is_some()
                {
                    return Err(Error::Corrupt);
                }
            }
            SpawnState::Child => {
                let child = self.owner.child.as_mut().ok_or(Error::Corrupt)?;
                if let Some(witness) = self.owner.directory.read_witness(mac.witness)? {
                    witness.matches(mac, Mode::Production)?;
                    if child.id() != witness.birth.pid {
                        return Err(Error::Corrupt);
                    }
                }
                if child.try_wait().map_err(|_| Error::Storage)?.is_none() {
                    // An unreaped original Child is the live child capability;
                    // this never addresses an arbitrary or recovered bare PID.
                    if child.kill().is_err()
                        && child.try_wait().map_err(|_| Error::Storage)?.is_none()
                    {
                        return Err(Error::Storage);
                    }
                }
                let deadline = Instant::now() + Duration::from_secs(30);
                while child.try_wait().map_err(|_| Error::Storage)?.is_none() {
                    if Instant::now() >= deadline {
                        return Err(Error::Busy);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        let witness = self.owner.directory.read_witness(mac.witness)?;
        if let Some(witness) = &witness {
            witness.matches(mac, Mode::Production)?;
            if self
                .owner
                .child
                .as_ref()
                .is_none_or(|child| child.id() != witness.birth.pid)
                || self.owner.native.current(&witness.birth)?.is_some()
            {
                return Err(Error::Busy);
            }
        }
        let vacancy = match self.owner.directory.observe(mac.credential)? {
            Presence::Vacant(guard) => guard,
            Presence::Held => return Err(Error::Busy),
        };
        let proof = PendingExitProof {
            origin: LaunchOrigin(self.owner.origin.0.clone()),
            ready: self.owner.ready.clone(),
            directory: DirectoryCap::recover(self.owner.directory.identity())?,
            witness,
            vacancy,
        };
        proof.verify()?;
        Ok(proof)
    }
}
impl Drop for LaunchAttempt {
    fn drop(&mut self) {
        if self.owner.state == SpawnState::Transferred {
            return;
        }
        if let Some(factory) = self.factory.as_ref() {
            let _ = factory.seal();
        }
        if let Some(mut child) = self.owner.child.take() {
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
            }
            // Retain the actual Child until reaped even on an abandoned control
            // path. This cannot mint a receipt or turn unknown cleanup into Closed.
            retain_until_wait(child, self.factory.take());
        }
    }
}

struct AbandonedChild {
    child: Option<Child>,
    factory: Option<CallbackLease>,
}
type Escrow = Arc<Mutex<AbandonedChild>>;
fn escrows() -> &'static Mutex<Vec<Escrow>> {
    static RETAINED: OnceLock<Mutex<Vec<Escrow>>> = OnceLock::new();
    RETAINED.get_or_init(Mutex::default)
}
fn retain_until_wait(child: Child, factory: Option<CallbackLease>) {
    let retained = Arc::new(Mutex::new(AbandonedChild {
        child: Some(child),
        factory,
    }));
    // Establish retention BEFORE attempting to create a reaper thread. Spawn,
    // poison or wait errors keep the original capability and lease unknown.
    match escrows().lock() {
        Ok(mut entries) => entries.push(retained.clone()),
        Err(_) => {
            std::mem::forget(retained);
            return;
        }
    }
    let _ = std::thread::Builder::new()
        .name("acpflow-agent-retire".into())
        .spawn(move || {
            let Ok(mut state) = retained.lock() else {
                return;
            };
            let Some(child) = state.child.as_mut() else {
                return;
            };
            if child.wait().is_err() {
                return;
            }
            state.child.take();
            state.factory.take();
            drop(state);
            if let Ok(mut entries) = escrows().lock() {
                entries.retain(|entry| !Arc::ptr_eq(entry, &retained));
            }
        });
}

/// Only the ended original producer can construct live Pending exit evidence.
/// It remains distinct from a Ready-bearing OwnedVm and cold parent_exited.
pub struct PendingExitProof {
    pub(super) origin: LaunchOrigin,
    pub(super) ready: Option<Ready>,
    directory: DirectoryCap,
    witness: Option<Witness>,
    vacancy: EmptyGuard,
}
impl PendingExitProof {
    pub fn verify(&self) -> Result<()> {
        let mac = self.origin.mac_origin()?;
        mac.validate(Mode::Production)?;
        let native = Native::open()?;
        if native.own()?.birth != mac.controller
            || self.directory.identity() != &mac.directory
            || self.vacancy.identity() != mac.credential
        {
            return Err(Error::Corrupt);
        }
        DirectoryCap::recover(self.directory.identity())?;
        self.vacancy.verify(&self.directory)?;
        match (&self.witness, self.directory.read_witness(mac.witness)?) {
            (None, None) if self.ready.is_none() => {}
            (Some(original), Some(current)) => {
                current.matches(mac, Mode::Production)?;
                if current.birth != original.birth || native.current(&original.birth)?.is_some() {
                    return Err(Error::Corrupt);
                }
            }
            _ => return Err(Error::Corrupt),
        }
        Ok(())
    }
}
