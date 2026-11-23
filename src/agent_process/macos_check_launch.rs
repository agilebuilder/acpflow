//! Qualification-only native launch. No production Origin, Vault resolver,
//! LaunchPermit, Grant or successful capability receipt is created here.
use super::{
    Ready,
    macos_credential::{DirectoryCap, EmptyGuard},
    macos_files::{CheckFiles, CodeIdentity},
    macos_launch::{self, NativeProcess, PendingNative},
    macos_model::{self, HostScope, MacOrigin, Mode, RequestMetadata},
    macos_native::Native,
};
use crate::{
    Error, Result,
    definition::{Permission, Runtime},
};
use std::{collections::BTreeMap, os::unix::net::UnixStream, path::Path, sync::Arc};

pub struct CheckPrepared {
    pending: PendingNative,
    proof: StaticProof,
}
pub struct CheckVm {
    origin: MacOrigin,
    process: NativeProcess,
    proof: StaticProof,
}
/// Single-owner, in-process evidence. No external constructor, serde or Clone;
/// retained files can only come from the same real full validation.
struct StaticProof {
    files: Arc<CheckFiles>,
    runtime: String,
    nonce: String,
    runtime_sha256: String,
    identity: CodeIdentity,
}
impl StaticProof {
    fn matches(&self, origin: &MacOrigin, image_uuid: &str) -> Result<()> {
        if self.nonce != origin.request.nonce
            || self.runtime_sha256 != origin.request.runtime_sha256
            || self.identity.profile_sha256 != origin.request.profile_sha256
            || self.identity.image_uuid != image_uuid
            || self
                .files
                .profile(&self.runtime)?
                .core()
                .check_fingerprint()?
                != self.identity.profile_sha256
            || macos_model::runtime_fingerprint(&self.runtime, &origin.request.guest_runtime)?
                != self.runtime_sha256
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    fn verify_continuity(&self, origin: &MacOrigin, image_uuid: &str) -> Result<()> {
        self.matches(origin, image_uuid)?;
        self.files.verify_continuity()
    }
    fn revalidate_full(&self, origin: &MacOrigin, image_uuid: &str) -> Result<()> {
        self.matches(origin, image_uuid)?;
        let current = self.files.validate_code(&self.runtime)?;
        if current.profile_sha256 != self.identity.profile_sha256
            || current.image_uuid != self.identity.image_uuid
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
impl CheckPrepared {
    /// Generate public check references internally. The nil Vault UUID is a
    /// namespace marker, never an instruction to look up a local Vault.
    pub fn new(root: &Path, runtime_name: &str, files: Arc<CheckFiles>) -> Result<Self> {
        let identity = files.validate_code(runtime_name)?;
        let profile = files.profile(runtime_name)?;
        let native = Native::open()?;
        let controller = native.own()?.birth;
        let nonce = uuid::Uuid::new_v4().to_string();
        let directory = DirectoryCap::create(root, &nonce)?;
        let credential = directory.create_credential()?;
        let witness = directory.create_witness()?;
        let scratch = macos_launch::private_scratch(&directory)?;
        let runtime = Runtime {
            command: profile.guest.command.clone(),
            args: profile.guest.args.clone(),
            idle_ttl: "60s".into(),
            secret_env_allowlist: profile.guest.allowed_env.clone(),
        };
        let references: BTreeMap<_, _> = profile
            .guest
            .allowed_env
            .iter()
            .map(|name| (name.clone(), uuid::Uuid::new_v4().to_string()))
            .collect();
        let scope = HostScope {
            runtime: runtime.clone(),
            workspace: scratch.path.clone(),
            deny: Vec::new(),
            permission: Permission::AutoApprove,
            vault_uuid: uuid::Uuid::nil().to_string(),
            references: references.clone(),
            privacy_format: super::privacy::FORMAT.into(),
        };
        let request = RequestMetadata {
            executor: macos_model::EXECUTOR.into(),
            nonce,
            profile_sha256: identity.profile_sha256.clone(),
            runtime_sha256: macos_model::runtime_fingerprint(runtime_name, &runtime)?,
            host_scope_sha256: scope.fingerprint()?,
            guest_runtime: runtime,
            guest_workspace: "/workspace".into(),
            references,
        };
        let origin = MacOrigin {
            mode: Mode::Qualification,
            boot: controller.boot.clone(),
            controller,
            directory: directory.identity().clone(),
            credential: credential.identity(),
            witness: witness.identity(),
            request_sha256: request.fingerprint()?,
            request,
        };
        origin.validate(Mode::Qualification)?;
        let proof = StaticProof {
            files: files.clone(),
            runtime: runtime_name.into(),
            nonce: origin.request.nonce.clone(),
            runtime_sha256: origin.request.runtime_sha256.clone(),
            identity,
        };
        let pending = PendingNative {
            origin,
            directory,
            credential,
            witness,
            configuration: files.configuration_path().into(),
            runtime: runtime_name.into(),
            scratch,
            image_uuid: proof.identity.image_uuid.clone(),
            native,
        };
        Ok(Self { pending, proof })
    }
    pub fn origin(&self) -> &MacOrigin {
        &self.pending.origin
    }
    /// The caller's separate check journal commits Pending/Owned. These
    /// callbacks cannot supply a production Accepted or produce a LaunchPermit.
    pub fn launch(
        self,
        launcher: &Path,
        started: impl FnOnce(&MacOrigin) -> Result<()>,
        owned: impl FnOnce(&Ready) -> Result<()>,
    ) -> Result<CheckVm> {
        self.pending.origin.validate(Mode::Qualification)?;
        self.proof
            .revalidate_full(&self.pending.origin, &self.pending.image_uuid)?;
        started(&self.pending.origin)?;
        let origin = self.pending.origin.clone();
        let process = self.pending.launch(launcher, Mode::Qualification, owned)?;
        Ok(CheckVm {
            origin,
            process,
            proof: self.proof,
        })
    }
}
impl CheckVm {
    /// Internal single-use startup, reachable only through its real check
    /// journal's fresh Owned/scope/cancellation checks. No external live flags.
    pub(super) async fn receive_ready(
        &mut self,
        intermediary: &super::macos_files::SystemExec,
        reader: &mut tokio::net::UnixStream,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<super::macos_wire::Message> {
        let startup = self.process.startup.take().ok_or(Error::Transition)?;
        intermediary.reauthenticate()?;
        let mut authority = macos_launch::StartupNative {
            native: &self.process.native,
            ready: &self.process.ready,
            child: &mut self.process.child,
            directory: &self.process.directory,
            image_uuid: &self.process.image_uuid,
            intermediary,
            cancel,
        };
        super::macos_startup::receive(startup, &mut authority, reader, cancel).await
    }

    /// Physical identity alone is not static authorization. Keep this separate
    /// so loss of a profile never prevents precise native retirement. Full code
    /// validation preceded X; this checks its retained object continuity only.
    pub fn reauthenticate_profile(&self) -> Result<()> {
        self.proof
            .verify_continuity(&self.origin, &self.process.image_uuid)
    }
    pub(super) fn verify_retired(&self, guard: &EmptyGuard) -> Result<()> {
        if guard.identity() != self.origin.credential {
            return Err(Error::Corrupt);
        }
        guard.verify(&self.process.directory)?;
        let super::Container::MacosHvf { witness, .. } = &self.process.ready.container else {
            return Err(Error::Corrupt);
        };
        if self.process.native.current(witness)?.is_some() {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub fn origin(&self) -> &MacOrigin {
        &self.origin
    }
    pub fn ready(&self) -> &Ready {
        &self.process.ready
    }
    pub fn verify_vm(&self) -> Result<()> {
        self.origin.validate(Mode::Qualification)?;
        macos_launch::verify_native(
            &self.process.native,
            &self.process.ready,
            &self.process.directory,
            &self.process.image_uuid,
        )
    }
    pub fn take_streams(&mut self) -> Result<(UnixStream, UnixStream)> {
        if self.process.control.is_none() || self.process.acp.is_none() {
            return Err(Error::Conflict);
        }
        Ok((
            self.process.control.take().ok_or(Error::Conflict)?,
            self.process.acp.take().ok_or(Error::Conflict)?,
        ))
    }
    /// Native retirement only; the separate journal must record Revoked first
    /// and confirm its own Closed before writing any successful qualification.
    pub fn terminate(&mut self) -> Result<EmptyGuard> {
        self.origin.validate(Mode::Qualification)?;
        let guard = macos_launch::terminate_native(
            &self.process.native,
            &self.process.ready,
            &mut self.process.child,
            &self.process.directory,
            self.origin.credential,
        )?;
        guard.verify(&self.process.directory)?;
        Ok(guard)
    }
}
impl Drop for CheckVm {
    fn drop(&mut self) {
        macos_launch::drop_native(
            &self.process.native,
            &self.process.ready,
            &mut self.process.child,
        );
    }
}
