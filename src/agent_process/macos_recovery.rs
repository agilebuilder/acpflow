//! Cold native revocation without a deployment profile, Vault or a new guest.
//! ExitProof retains the original exclusive object; it is not a Closed event.
use super::{
    Container, LaunchOrigin,
    journal::LaunchRecord,
    macos_credential::{DirectoryCap, EmptyGuard, Presence},
    macos_model::Mode,
    macos_native::Native,
    macos_records::Witness,
};
use crate::{Error, Result};
use std::time::{Duration, Instant};

/// Live retirement retains the same exclusive credential after the original
/// Child has been waited. It cannot stand in for a dead-controller proof.
pub struct LiveExitProof {
    origin: LaunchOrigin,
    ready: super::Ready,
    directory: DirectoryCap,
    vacancy: EmptyGuard,
}

impl LiveExitProof {
    pub(super) fn after_wait(
        origin: &LaunchOrigin,
        ready: &super::Ready,
        child: &mut std::process::Child,
        vacancy: EmptyGuard,
    ) -> Result<Self> {
        let mac = origin.mac_origin()?;
        let Container::MacosHvf { witness, .. } = &ready.container else {
            return Err(Error::Corrupt);
        };
        if child.id() != witness.pid || child.try_wait().map_err(|_| Error::Storage)?.is_none() {
            return Err(Error::Busy);
        }
        let proof = Self {
            origin: LaunchOrigin(origin.0.clone()),
            ready: ready.clone(),
            directory: DirectoryCap::recover(&mac.directory)?,
            vacancy,
        };
        proof.verify()?;
        Ok(proof)
    }

    pub fn verify(&self) -> Result<()> {
        let mac = self.origin.mac_origin()?;
        mac.validate(Mode::Production)?;
        let native = Native::open()?;
        if native.own()?.birth != mac.controller {
            return Err(Error::Corrupt);
        }
        DirectoryCap::recover(self.directory.identity())?;
        if self.directory.identity() != &mac.directory || self.vacancy.identity() != mac.credential
        {
            return Err(Error::Corrupt);
        }
        self.vacancy.verify(&self.directory)?;
        let witness = self
            .directory
            .read_witness(mac.witness)?
            .ok_or(Error::Corrupt)?;
        witness.matches(mac, Mode::Production)?;
        if self.ready.protocol != super::macos_model::EXECUTOR
            || self.ready.nonce != self.origin.nonce()
            || self.ready.pid != witness.birth.pid
            || self.ready.creation != witness.birth.creation()
            || self.ready.credential != self.origin.0.credential
            || self.ready.container
                != (Container::MacosHvf {
                    profile_sha256: mac.request.profile_sha256.clone(),
                    witness: witness.birth.clone(),
                    credential: mac.credential,
                })
        {
            return Err(Error::Corrupt);
        }
        if native.current(&witness.birth)?.is_some() {
            return Err(Error::Busy);
        }
        Ok(())
    }
}

pub struct ExitProof {
    origin: LaunchOrigin,
    ready: Option<super::Ready>,
    directory: DirectoryCap,
    witness: Option<Witness>,
    vacancy: EmptyGuard,
}

pub(crate) fn dead_callback_origin(record: &LaunchRecord) -> Result<std::sync::Arc<LaunchOrigin>> {
    record.legacy_ready()?;
    let origin = LaunchOrigin(record.origin().clone());
    controller_dead(&Native::open()?, &origin)?;
    Ok(std::sync::Arc::new(origin))
}

enum Retirement {
    Live(LiveExitProof),
    Cold(ExitProof),
    Pending(Box<super::macos_attempt::PendingExitProof>),
    Shared(std::sync::Arc<RetainedExit>),
}
/// Shared references retain the SAME original guard across drain, commit and
/// uncertain readback. They never copy a physical proof or an execution permit.
pub(crate) enum RetainedExit {
    Live(LiveExitProof),
    Cold(ExitProof),
    Pending(super::macos_attempt::PendingExitProof),
}
impl RetainedExit {
    pub(crate) fn verify(&self) -> Result<()> {
        match self {
            Self::Live(exit) => exit.verify(),
            Self::Cold(exit) => exit.verify(),
            Self::Pending(exit) => exit.verify(),
        }
    }
}

/// An exit AND callback-drain receipt, held through the real closing transaction.
/// Construction never changes the journal or releases a frozen revision pin.
pub struct CloseReceipt {
    origin: super::Origin,
    ready: Option<super::Ready>,
    callbacks: &'static str,
    _retirement: Retirement,
}
/// Borrowed only during the verified closing callback; it cannot be retained
/// as an authorization or reconstructed from a serialized receipt.
pub struct CheckedClose<'a> {
    receipt: &'a CloseReceipt,
}
impl CheckedClose<'_> {
    pub(super) fn origin(&self) -> &super::Origin {
        &self.receipt.origin
    }
    pub(crate) fn ready(&self) -> &Option<super::Ready> {
        &self.receipt.ready
    }
    pub(crate) fn callbacks(&self) -> &'static str {
        self.receipt.callbacks
    }
}
impl CloseReceipt {
    pub(crate) fn retained(
        record: &LaunchRecord,
        exit: std::sync::Arc<RetainedExit>,
        drained: crate::acp::macos_send::MacDrained,
    ) -> Result<Self> {
        record.legacy_ready()?;
        exit.verify()?;
        if !record.revoked || record.closed || drained.origin()?.0 != *record.origin() {
            return Err(Error::Corrupt);
        }
        match exit.as_ref() {
            RetainedExit::Live(proof)
                if record.origin() == &proof.origin.0
                    && record.legacy_ready()? == Some(&proof.ready)
                    && drained.kind() == "scope" => {}
            RetainedExit::Cold(proof)
                if record.origin() == &proof.origin.0
                    && record.legacy_ready()?.cloned() == proof.ready
                    && drained.kind() == "parent_exited" => {}
            RetainedExit::Pending(proof)
                if record.origin() == &proof.origin.0
                    && !record.authorized
                    && record
                        .legacy_ready()?
                        .is_none_or(|ready| Some(ready) == proof.ready.as_ref())
                    && drained.kind() == "scope" => {}
            _ => return Err(Error::Corrupt),
        }
        Ok(Self {
            origin: record.origin().clone(),
            ready: record.legacy_ready()?.cloned(),
            callbacks: drained.kind(),
            _retirement: Retirement::Shared(exit),
        })
    }
    pub fn pending(
        record: &LaunchRecord,
        exit: super::macos_attempt::PendingExitProof,
        drained: crate::acp::macos_send::MacDrained,
    ) -> Result<Self> {
        record.legacy_ready()?;
        exit.verify()?;
        if !record.revoked
            || record.closed
            || record.authorized
            || record.origin() != &exit.origin.0
            || record
                .legacy_ready()?
                .is_some_and(|ready| Some(ready) != exit.ready.as_ref())
            || drained.origin()?.0 != exit.origin.0
            || drained.kind() != "scope"
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            origin: exit.origin.0.clone(),
            ready: record.legacy_ready()?.cloned(),
            callbacks: drained.kind(),
            _retirement: Retirement::Pending(Box::new(exit)),
        })
    }
    pub fn live(
        record: &LaunchRecord,
        exit: LiveExitProof,
        drained: crate::acp::macos_send::MacDrained,
    ) -> Result<Self> {
        record.legacy_ready()?;
        exit.verify()?;
        if !record.revoked
            || record.closed
            || record.origin() != &exit.origin.0
            || record.legacy_ready()? != Some(&exit.ready)
            || drained.origin()?.0 != exit.origin.0
            || drained.kind() != "scope"
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            origin: exit.origin.0.clone(),
            ready: Some(exit.ready.clone()),
            callbacks: drained.kind(),
            _retirement: Retirement::Live(exit),
        })
    }
    pub fn cold(
        record: &LaunchRecord,
        exit: ExitProof,
        drained: crate::acp::macos_send::MacDrained,
    ) -> Result<Self> {
        record.legacy_ready()?;
        exit.verify()?;
        if !record.revoked
            || record.closed
            || record.origin() != &exit.origin.0
            || record.legacy_ready()?.cloned() != exit.ready
            || drained.origin()?.0 != exit.origin.0
            || drained.kind() != "parent_exited"
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            origin: exit.origin.0.clone(),
            ready: exit.ready.clone(),
            callbacks: drained.kind(),
            _retirement: Retirement::Cold(exit),
        })
    }
    /// Recheck native evidence BEFORE the callback acquires a Store mutex.
    /// Only this callback can borrow the token accepted by the closing API.
    pub fn commit<T>(
        &self,
        commit: impl for<'check> FnOnce(&CheckedClose<'check>) -> Result<T>,
    ) -> Result<T> {
        self.verify()?;
        commit(&CheckedClose { receipt: self })
    }
    /// Native checks run before taking Store locks. The retained OFD remains
    /// held while Store authenticates the original history and commits Closed.
    pub fn verify(&self) -> Result<()> {
        match &self._retirement {
            Retirement::Live(exit) => exit.verify(),
            Retirement::Cold(exit) => exit.verify(),
            Retirement::Pending(exit) => exit.verify(),
            Retirement::Shared(exit) => exit.verify(),
        }
    }
}

fn controller_dead(native: &Native, origin: &LaunchOrigin) -> Result<()> {
    origin.0.validate()?;
    let mac = origin.0.macos.as_ref().ok_or(Error::Corrupt)?;
    if native.current(&mac.controller)?.is_some() {
        return Err(Error::Busy);
    }
    if crate::acp::callback_scope::Scope::registered(&origin.0.nonce)?.is_some() {
        return Err(Error::Busy);
    }
    Ok(())
}

impl ExitProof {
    pub fn origin(&self) -> &LaunchOrigin {
        &self.origin
    }
    /// Reauthenticate the held original objects and exact native absences.
    /// A caller must additionally authenticate its current journal and callback
    /// proof in the same closing operation; no pin or object is removed here.
    pub fn verify(&self) -> Result<()> {
        let native = Native::open()?;
        controller_dead(&native, &self.origin)?;
        let mac = self.origin.0.macos.as_ref().ok_or(Error::Corrupt)?;
        DirectoryCap::recover(self.directory.identity())?;
        if self.vacancy.identity() != mac.credential {
            return Err(Error::Corrupt);
        }
        self.vacancy.verify(&self.directory)?;
        match (&self.witness, self.directory.read_witness(mac.witness)?) {
            (None, None) => {}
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

/// This is the cold branch only. An original live controller must seal/drain
/// its own Scope and use its actual Child wait; it cannot claim parent_exited.
pub fn revoke(record: &LaunchRecord) -> Result<ExitProof> {
    record.legacy_ready()?;
    if !record.revoked || record.closed {
        return Err(Error::Transition);
    }
    let origin = LaunchOrigin(record.origin().clone());
    let native = Native::open()?;
    controller_dead(&native, &origin)?;
    let mac = origin.0.macos.as_ref().ok_or(Error::Corrupt)?;
    let directory = DirectoryCap::recover(&mac.directory)?;
    let witness = directory.read_witness(mac.witness)?;
    if let Some(ready) = record.legacy_ready()? {
        let observed = witness.as_ref().ok_or(Error::Corrupt)?;
        if ready.protocol != super::macos_model::EXECUTOR
            || ready.nonce != origin.0.nonce
            || ready.pid != observed.birth.pid
            || ready.creation != observed.birth.creation()
            || ready.credential != origin.0.credential
            || ready.container
                != (Container::MacosHvf {
                    profile_sha256: mac.request.profile_sha256.clone(),
                    witness: observed.birth.clone(),
                    credential: mac.credential,
                })
        {
            return Err(Error::Corrupt);
        }
    } else if record.authorized {
        return Err(Error::Corrupt);
    }
    if let Some(observed) = &witness {
        observed.matches(mac, Mode::Production)?;
        let _ = native.terminate(&observed.birth)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if native.current(&observed.birth)?.is_none() {
                break;
            }
            if Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    // For empty Pending this is the original no-VM/no-value branch: the old
    // controller is dead, there is no committed Ready or original witness,
    // and no original inherited OFD survives. Never invent a launcher birth.
    let vacancy = match directory.observe(mac.credential)? {
        Presence::Vacant(guard) => guard,
        Presence::Held => return Err(Error::Busy),
    };
    let proof = ExitProof {
        origin,
        ready: record.legacy_ready()?.cloned(),
        directory,
        witness,
        vacancy,
    };
    proof.verify()?;
    Ok(proof)
}

#[cfg(all(test, target_arch = "aarch64"))]
mod root_close_receipt_tests {
    use super::*;
    use std::{cell::Cell, os::unix::fs::PermissionsExt};

    #[test]
    fn root_invalid_retirement_never_enters_the_store_callback() {
        // Deliberately invalid private evidence exercises the final public
        // commit gate. This is a negative test, not a fabricated exit success.
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::current_dir().unwrap().canonicalize().unwrap())
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/support/fixtures/macos_profile_v1.json"
        ))
        .unwrap();
        let mut request: super::super::macos_model::RequestMetadata =
            serde_json::from_value(value["request_metadata"].clone()).unwrap();
        request.nonce = uuid::Uuid::new_v4().to_string();
        let native = Native::open().unwrap();
        let controller = native.own().unwrap().birth;
        let directory = DirectoryCap::create(root.path(), &request.nonce).unwrap();
        let vacancy = directory.create_credential().unwrap();
        let witness = directory.create_witness().unwrap();
        let mac = super::super::macos_model::MacOrigin {
            mode: Mode::Production,
            boot: controller.boot.clone(),
            controller: controller.clone(),
            directory: directory.identity().clone(),
            credential: vacancy.identity(),
            witness: witness.identity(),
            request_sha256: request.fingerprint().unwrap(),
            request,
        };
        let origin = LaunchOrigin(super::super::Origin {
            purpose: None,
            nonce: mac.request.nonce.clone(),
            parent_pid: controller.pid,
            parent_creation: controller.creation(),
            linux: None,
            credential: super::super::Credential::Macos {
                device: mac.credential.device,
                inode: mac.credential.inode,
            },
            macos: Some(Box::new(mac.clone())),
        });
        let ready = super::super::Ready {
            protocol: super::super::macos_model::EXECUTOR.into(),
            nonce: origin.nonce().into(),
            pid: controller.pid,
            creation: controller.creation(),
            credential: origin.0.credential.clone(),
            container: Container::MacosHvf {
                profile_sha256: mac.request.profile_sha256.clone(),
                witness: controller,
                credential: mac.credential,
            },
        };
        let receipt = CloseReceipt {
            origin: origin.0.clone(),
            ready: Some(ready.clone()),
            callbacks: "scope",
            _retirement: Retirement::Live(LiveExitProof {
                origin,
                ready,
                directory,
                vacancy,
            }),
        };
        let entered = Cell::new(false);
        let result = receipt.commit(|_| {
            entered.set(true);
            Ok(())
        });
        assert!(matches!(result, Err(Error::Corrupt)));
        assert!(!entered.get());
    }
}
