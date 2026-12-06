//! Native, value-free Mac launcher handoff. Dispatch registration is separate.
//! An owned VM is not a Closed receipt and cannot release a flow's secret pins.
use super::{
    Accepted, Container, Credential, LaunchOrigin, Origin, Ready,
    macos_credential::{DirectoryCap, EmptyGuard, Presence, WitnessFile},
    macos_files::{CodeIdentity, DeploymentFiles},
    macos_model::{MacOrigin, Mode, RequestMetadata},
    macos_native::Native,
    macos_records::Witness,
};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

// Fixed inherited descriptors: none is a disk socket or discoverable listener.
const CREDENTIAL: RawFd = 3;
const WITNESS: RawFd = 4;
const BOOTSTRAP: RawFd = 5;
const CONTROL: RawFd = 6;
const ACP: RawFd = 7;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    origin: MacOrigin,
    configuration: PathBuf,
    runtime: String,
    scratch: super::macos_model::Directory,
}

pub struct Prepared {
    origin: LaunchOrigin,
    directory: DirectoryCap,
    credential: EmptyGuard,
    witness: WitnessFile,
    proof: StaticProof,
    configuration: PathBuf,
    scratch: super::macos_model::Directory,
    native: Native,
}

/// Production-only evidence, continuously owned from full validation to the
/// original VM's retirement. No constructor, Clone or serde is exposed.
struct StaticProof {
    files: Arc<DeploymentFiles>,
    runtime: String,
    origin: MacOrigin,
    identity: CodeIdentity,
}
impl StaticProof {
    fn matches(&self, origin: &MacOrigin, image_uuid: &str) -> Result<()> {
        origin.validate(Mode::Production)?;
        if self.origin != *origin
            || self.identity.profile_sha256 != origin.request.profile_sha256
            || self.identity.image_uuid != image_uuid
            || self.files.profile(&self.runtime)?.fingerprint()? != self.identity.profile_sha256
        {
            return Err(Error::Corrupt);
        }
        // This is the original host Runtime digest. The real journal checks it
        // against the frozen definition; recomputing it from guest_runtime here
        // would incorrectly conflate the host and guest namespaces.
        Ok(())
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
    fn verify_continuity(&self, origin: &MacOrigin, image_uuid: &str) -> Result<()> {
        self.matches(origin, image_uuid)?;
        self.files.verify_continuity()
    }
}

pub struct OwnedVm {
    origin: LaunchOrigin,
    directory: DirectoryCap,
    native: Native,
    ready: Ready,
    child: Child,
    image_uuid: String,
    startup: Option<super::macos_startup::Startup>,
    control: Option<UnixStream>,
    acp: Option<UnixStream>,
    proof: StaticProof,
}

pub(super) fn private_scratch(directory: &DirectoryCap) -> Result<super::macos_model::Directory> {
    DirectoryCap::recover(directory.identity())?;
    let path = Path::new(&directory.identity().path).join("scratch");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| Error::Storage)?;
    let metadata = path.symlink_metadata().map_err(|_| Error::Storage)?;
    let identity = super::macos_model::Directory {
        path: path.to_str().ok_or(Error::Configuration)?.into(),
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    DirectoryCap::recover(&identity)?;
    Ok(identity)
}

impl Prepared {
    /// Static capability before creating responsibility objects; no values.
    pub fn new(
        root: &Path,
        configuration: &Path,
        runtime: &str,
        files: Arc<DeploymentFiles>,
        request: RequestMetadata,
    ) -> Result<Self> {
        request.validate()?;
        let native = Native::open()?;
        let controller = native.own()?.birth;
        let identity = files.validate_code(runtime)?;
        let profile = files.profile(runtime)?;
        if identity.profile_sha256 != request.profile_sha256
            || configuration != files.configuration_path()
            || request.guest_runtime.command != profile.guest.command
            || request.guest_runtime.args != profile.guest.args
            || request.guest_runtime.secret_env_allowlist != profile.guest.allowed_env
        {
            return Err(Error::Configuration);
        }
        let directory = DirectoryCap::create(root, &request.nonce)?;
        let credential = directory.create_credential()?;
        let witness = directory.create_witness()?;
        let scratch = private_scratch(&directory)?;
        let mac = MacOrigin {
            mode: Mode::Production,
            boot: controller.boot.clone(),
            controller: controller.clone(),
            directory: directory.identity().clone(),
            credential: credential.identity(),
            witness: witness.identity(),
            request_sha256: request.fingerprint()?,
            request,
        };
        let proof = StaticProof {
            files,
            runtime: runtime.into(),
            origin: mac.clone(),
            identity,
        };
        let origin = Origin {
            purpose: None,
            nonce: mac.request.nonce.clone(),
            parent_pid: controller.pid,
            parent_creation: controller.creation(),
            credential: Credential::Macos {
                device: mac.credential.device,
                inode: mac.credential.inode,
            },
            linux: None,
            macos: Some(Box::new(mac)),
        };
        origin.validate()?;
        Ok(Self {
            origin: LaunchOrigin(origin),
            directory,
            credential,
            witness,
            proof,
            configuration: configuration.into(),
            scratch,
            native,
        })
    }

    pub fn origin(&self) -> &LaunchOrigin {
        &self.origin
    }

    /// Establish a retained production owner before Started. A genuine lease
    /// from the already-bound original Scope fences this one producer.
    pub fn into_attempt(
        self,
        factory: crate::acp::macos_send::CallbackLease,
    ) -> Result<super::macos_attempt::LaunchAttempt> {
        let directory = DirectoryCap::recover(self.directory.identity())?;
        let native = self.native.clone();
        super::macos_attempt::LaunchAttempt::new(self, directory, native, factory)
    }

    /// Commit Started before spawn, then commit native Owned before allowing X.
    /// A failed/unknown journal callback never issues X or sends any value.
    pub fn launch(
        self,
        launcher: &Path,
        started: impl FnOnce(&LaunchOrigin) -> Result<()>,
        owned: impl FnOnce(&Accepted) -> Result<()>,
    ) -> Result<OwnedVm> {
        self.launch_tracking(launcher, started, owned, None)
    }
    pub(super) fn launch_tracking(
        self,
        launcher: &Path,
        started: impl FnOnce(&LaunchOrigin) -> Result<()>,
        owned: impl FnOnce(&Accepted) -> Result<()>,
        mut tracking: Option<&mut super::macos_attempt::NativeOwner>,
    ) -> Result<OwnedVm> {
        self.origin.0.validate()?;
        self.proof
            .revalidate_full(self.origin.mac_origin()?, &self.proof.identity.image_uuid)?;
        if let Some(owner) = tracking.as_deref_mut() {
            owner.scope.while_open(|| Ok(()))?;
        }
        started(&self.origin)?;
        let mac = self
            .origin
            .0
            .macos
            .as_ref()
            .ok_or(Error::Corrupt)?
            .as_ref()
            .clone();
        let controller_pid = mac.controller.pid;
        let controller_creation = mac.controller.creation();
        let process = PendingNative {
            origin: mac,
            directory: self.directory,
            credential: self.credential,
            witness: self.witness,
            configuration: self.configuration,
            runtime: self.proof.runtime.clone(),
            scratch: self.scratch,
            image_uuid: self.proof.identity.image_uuid.clone(),
            native: self.native,
        }
        .launch_tracking(
            launcher,
            Mode::Production,
            |ready| {
                owned(&Accepted {
                    ready: ready.clone(),
                    controller_pid,
                    controller_creation,
                })
            },
            tracking,
        )?;
        Ok(OwnedVm {
            origin: self.origin,
            directory: process.directory,
            native: process.native,
            ready: process.ready,
            child: process.child,
            image_uuid: process.image_uuid,
            startup: process.startup,
            control: process.control,
            acp: process.acp,
            proof: self.proof,
        })
    }
}

fn credential_value(object: super::macos_model::Object) -> Credential {
    Credential::Macos {
        device: object.device,
        inode: object.inode,
    }
}
/// Shared native machinery, not an authority to resolve or transmit values.
pub(super) struct PendingNative {
    pub(super) origin: MacOrigin,
    pub(super) directory: DirectoryCap,
    pub(super) credential: EmptyGuard,
    pub(super) witness: WitnessFile,
    pub(super) configuration: PathBuf,
    pub(super) runtime: String,
    pub(super) scratch: super::macos_model::Directory,
    pub(super) image_uuid: String,
    pub(super) native: Native,
}
pub(super) struct NativeProcess {
    pub(super) directory: DirectoryCap,
    pub(super) native: Native,
    pub(super) ready: Ready,
    pub(super) child: Child,
    pub(super) image_uuid: String,
    pub(super) startup: Option<super::macos_startup::Startup>,
    pub(super) control: Option<UnixStream>,
    pub(super) acp: Option<UnixStream>,
}
// In production the actual Child enters the retained owner immediately after
// spawn, including during callbacks/unwind; only successful transfer takes it.
struct ActiveChild<'a> {
    tracked: Option<&'a mut super::macos_attempt::NativeOwner>,
    plain: Option<Child>,
}
impl<'a> ActiveChild<'a> {
    fn new(child: Child, tracked: Option<&'a mut super::macos_attempt::NativeOwner>) -> Self {
        if let Some(owner) = tracked {
            owner.child = Some(child);
            owner.state = super::macos_attempt::SpawnState::Child;
            Self {
                tracked: Some(owner),
                plain: None,
            }
        } else {
            Self {
                tracked: None,
                plain: Some(child),
            }
        }
    }
    fn child(&mut self) -> Result<&mut Child> {
        self.tracked
            .as_deref_mut()
            .map_or(&mut self.plain, |owner| &mut owner.child)
            .as_mut()
            .ok_or(Error::Corrupt)
    }
    fn ready(&mut self, ready: &Ready) {
        if let Some(owner) = self.tracked.as_deref_mut() {
            owner.ready = Some(ready.clone());
        }
    }
    fn transfer(mut self) -> Result<Child> {
        if let Some(owner) = self.tracked {
            let child = owner.child.take().ok_or(Error::Corrupt)?;
            owner.state = super::macos_attempt::SpawnState::Transferred;
            Ok(child)
        } else {
            self.plain.take().ok_or(Error::Corrupt)
        }
    }
}
impl PendingNative {
    pub(super) fn launch(
        self,
        launcher: &Path,
        mode: Mode,
        owned: impl FnOnce(&Ready) -> Result<()>,
    ) -> Result<NativeProcess> {
        self.launch_tracking(launcher, mode, owned, None)
    }
    fn launch_tracking(
        self,
        launcher: &Path,
        mode: Mode,
        owned: impl FnOnce(&Ready) -> Result<()>,
        mut tracking: Option<&mut super::macos_attempt::NativeOwner>,
    ) -> Result<NativeProcess> {
        self.origin.validate(mode)?;
        if self.origin.controller != self.native.own()?.birth
            || self.origin.directory != *self.directory.identity()
            || self.origin.credential != self.credential.identity()
            || self.origin.witness != self.witness.identity()
            || self.scratch.path != format!("{}/scratch", self.origin.directory.path)
            || self.directory.read_witness(self.origin.witness)?.is_some()
        {
            return Err(Error::Corrupt);
        }
        self.credential.verify(&self.directory)?;
        DirectoryCap::recover(&self.scratch)?;
        let (mut parent, bootstrap) = UnixStream::pair().map_err(|_| Error::Storage)?;
        let (control, guest_control) = UnixStream::pair().map_err(|_| Error::Storage)?;
        let (acp, guest_acp) = UnixStream::pair().map_err(|_| Error::Storage)?;
        parent
            .set_read_timeout(Some(Duration::from_secs(30)))
            .and_then(|_| parent.set_write_timeout(Some(Duration::from_secs(30))))
            .map_err(|_| Error::Storage)?;
        let source = [
            self.credential.raw_fd(),
            self.witness.raw_fd(),
            bootstrap.as_raw_fd(),
            guest_control.as_raw_fd(),
            guest_acp.as_raw_fd(),
        ];
        let mut command = Command::new(launcher);
        if mode == Mode::Qualification {
            command.arg("--vm-check");
        }
        command
            .args([
                "--nonce",
                &self.origin.request.nonce,
                "--parent",
                &self.origin.controller.pid.to_string(),
            ])
            .env_clear()
            .current_dir(&self.scratch.path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Duplicate all sources above the fixed range before replacing any FD.
        // F_SETFD is per descriptor: parent references remain CLOEXEC.
        unsafe {
            command.pre_exec(move || {
                let mut copies = [-1; 5];
                for (index, fd) in source.iter().enumerate() {
                    copies[index] = libc::fcntl(*fd, libc::F_DUPFD_CLOEXEC, 64);
                    if copies[index] < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for (fd, copy) in [CREDENTIAL, WITNESS, BOOTSTRAP, CONTROL, ACP]
                    .into_iter()
                    .zip(copies)
                {
                    if libc::dup2(copy, fd) != fd {
                        return Err(std::io::Error::last_os_error());
                    }
                    libc::close(copy);
                }
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        if let Some(owner) = tracking.as_deref_mut() {
            owner.scope.while_open(|| Ok(()))?;
            owner.state = super::macos_attempt::SpawnState::Unknown;
        }
        let child = command.spawn().map_err(|_| Error::Storage)?;
        let mut active = ActiveChild::new(child, tracking.take());
        // Command's pre_exec closure owns integer metadata only. Drop every
        // parent OFD/socket copy before observing Held; never LOCK_UN the OFD.
        drop(command);
        drop(bootstrap);
        drop(guest_control);
        drop(guest_acp);
        drop(self.credential);
        drop(self.witness);
        let native = self.native;
        let result = (|| {
            super::write_frame(
                &mut parent,
                &Bootstrap {
                    origin: self.origin.clone(),
                    configuration: self.configuration,
                    runtime: self.runtime,
                    scratch: self.scratch,
                },
            )?;
            let ready: Ready = super::read_frame(&mut parent)?;
            let mac = &self.origin;
            let witness = self
                .directory
                .read_witness(mac.witness)?
                .ok_or(Error::Corrupt)?;
            witness.matches(mac, mode)?;
            if ready.pid != active.child()?.id()
                || ready.pid != witness.birth.pid
                || ready.creation != witness.birth.creation()
                || ready.protocol != super::macos_model::EXECUTOR
                || ready.nonce != mac.request.nonce
                || ready.credential != credential_value(self.origin.credential)
                || ready.container
                    != (Container::MacosHvf {
                        profile_sha256: mac.request.profile_sha256.clone(),
                        witness: witness.birth.clone(),
                        credential: mac.credential,
                    })
            {
                return Err(Error::Corrupt);
            }
            let observed = native.current(&witness.birth)?.ok_or(Error::Corrupt)?;
            if observed.birth != witness.birth
                || !matches!(self.directory.observe(mac.credential)?, Presence::Held)
            {
                return Err(Error::Corrupt);
            }
            active.ready(&ready);
            owned(&ready)?;
            let startup = super::macos_startup::Startup::after_owned();
            parent.write_all(b"X").map_err(|_| Error::Storage)?;
            Ok((ready, startup))
        })();
        drop(parent);
        match result {
            Ok((ready, startup)) => {
                let child = active.transfer()?;
                Ok(NativeProcess {
                    directory: self.directory,
                    native,
                    ready,
                    child,
                    image_uuid: self.image_uuid,
                    startup: Some(startup),
                    control: Some(control),
                    acp: Some(acp),
                })
            }
            Err(error) => {
                if active.tracked.is_some() {
                    return Err(error);
                }
                // An unreaped std Child is the exact original child; its PID
                // cannot be reused before wait. This is not cold PID control.
                let _ = active.child()?.kill();
                let _ = active.child()?.wait();
                Err(error)
            }
        }
    }
}

impl OwnedVm {
    /// Value-free, single-use startup. The caller must own the real journal's
    /// fresh Owned state and its original Scope cancellation token.
    pub(crate) async fn receive_ready(
        &mut self,
        intermediary: &super::macos_files::SystemExec,
        reader: &mut tokio::net::UnixStream,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<(super::macos_wire::Message, super::macos_wire::Exchange)> {
        self.origin.mac_origin()?.validate(Mode::Production)?;
        let startup = self.startup.take().ok_or(Error::Transition)?;
        let deadline = startup.deadline();
        intermediary.reauthenticate()?;
        let mut authority = StartupNative {
            native: &self.native,
            ready: &self.ready,
            child: &mut self.child,
            directory: &self.directory,
            image_uuid: &self.image_uuid,
            intermediary,
            cancel,
        };
        let message =
            super::macos_startup::receive(startup, &mut authority, reader, cancel).await?;
        self.reauthenticate_profile()?;
        self.verify_vm()?;
        let profile = self.proof.files.profile(&self.proof.runtime)?;
        let mut exchange = super::macos_wire::Exchange::new(
            self.origin.mac_request()?.clone(),
            profile.guest.manifest_sha256.clone(),
            profile.guest.bootstrap_sha256.clone(),
            profile.network,
        )?;
        exchange.observe_guest(&message)?;
        if cancel.is_cancelled() {
            return Err(Error::AgentCancelled);
        }
        if Instant::now() >= deadline {
            return Err(Error::AgentTimeout);
        }
        if let super::macos_wire::Message::Failed { code, .. } = message {
            return Err(Error::GuestControl(code));
        }
        Ok((message, exchange))
    }
    /// Only continuity checks occur after GuestReady. Missing/replaced assets
    /// refuse new authorization but do not gate precise native retirement.
    pub fn reauthenticate_profile(&self) -> Result<()> {
        self.proof
            .verify_continuity(self.origin.mac_origin()?, &self.image_uuid)
    }
    /// Original X-bound startup clock; reading it grants no authority or retry.
    pub fn startup_deadline(&self) -> Option<Instant> {
        self.startup
            .as_ref()
            .map(super::macos_startup::Startup::deadline)
    }

    pub fn origin(&self) -> &LaunchOrigin {
        &self.origin
    }
    pub fn ready(&self) -> &Ready {
        &self.ready
    }
    pub(crate) fn poll_exit(&mut self) -> Result<Option<std::process::ExitStatus>> {
        self.child.try_wait().map_err(|_| Error::Storage)
    }
    /// Following public GuestReady, require the current QEMU exec generation,
    /// its admitted image UUID and the original OFD, before authorization.
    pub fn verify_vm(&self) -> Result<()> {
        verify_native(&self.native, &self.ready, &self.directory, &self.image_uuid)
    }
    pub fn take_streams(&mut self) -> Result<(UnixStream, UnixStream)> {
        if self.control.is_none() || self.acp.is_none() {
            return Err(Error::Conflict);
        }
        Ok((
            self.control.take().ok_or(Error::Conflict)?,
            self.acp.take().ok_or(Error::Conflict)?,
        ))
    }
    /// Exact original child wait plus original-object exclusivity. Callers
    /// still need Revoked, Scope/drain and a committed Closed transaction.
    pub fn terminate(&mut self) -> Result<EmptyGuard> {
        let mac = self.origin.0.macos.as_ref().ok_or(Error::Corrupt)?;
        terminate_native(
            &self.native,
            &self.ready,
            &mut self.child,
            &self.directory,
            mac.credential,
        )
    }
    /// Native retirement only. No Closed event, callback drain or pin release
    /// is implied by a successful original Child wait and OFD acquisition.
    pub fn retire(&mut self) -> Result<super::macos_recovery::LiveExitProof> {
        let vacancy = self.terminate()?;
        super::macos_recovery::LiveExitProof::after_wait(
            &self.origin,
            &self.ready,
            &mut self.child,
            vacancy,
        )
    }
}
impl Drop for OwnedVm {
    fn drop(&mut self) {
        drop_native(&self.native, &self.ready, &mut self.child);
    }
}
/// Only the owner of the actual, unreaped Child can construct this adapter.
/// The checker supplies its own private journal cancellation token; a future
/// production caller must use its original bound Scope and fresh Store state.
pub(super) struct StartupNative<'a> {
    pub(super) native: &'a Native,
    pub(super) ready: &'a Ready,
    pub(super) child: &'a mut Child,
    pub(super) directory: &'a DirectoryCap,
    pub(super) image_uuid: &'a str,
    pub(super) intermediary: &'a super::macos_files::SystemExec,
    pub(super) cancel: &'a tokio_util::sync::CancellationToken,
}
impl super::macos_startup::Authority for StartupNative<'_> {
    fn guard(&mut self) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(Error::AgentCancelled);
        }
        if self.child.try_wait().map_err(|_| Error::Storage)?.is_some() {
            return Err(Error::Transition);
        }
        let Container::MacosHvf {
            credential,
            witness,
            ..
        } = &self.ready.container
        else {
            return Err(Error::Corrupt);
        };
        if self.child.id() != witness.pid {
            return Err(Error::Corrupt);
        }
        if !matches!(self.directory.observe(*credential)?, Presence::Held) {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    fn sample(&mut self) -> Result<super::macos_startup::Sample> {
        use super::macos_startup::Sample;
        let Container::MacosHvf { witness, .. } = &self.ready.container else {
            return Err(Error::Corrupt);
        };
        let current = self.native.current(witness)?.ok_or(Error::Corrupt)?;
        if !current.birth.same_process(witness) {
            return Err(Error::Corrupt);
        }
        if current.birth.version == witness.version {
            Ok(Sample::Initial)
        } else if current.image_uuid == self.image_uuid {
            Ok(Sample::Final)
        } else if current.image_uuid == self.intermediary.image_uuid() {
            Ok(Sample::Intermediary)
        } else {
            Err(Error::Corrupt)
        }
    }
    fn verify_final(&mut self) -> Result<()> {
        verify_native(self.native, self.ready, self.directory, self.image_uuid)
    }
}

pub(super) fn verify_native(
    native: &Native,
    ready: &Ready,
    directory: &DirectoryCap,
    image_uuid: &str,
) -> Result<()> {
    let Container::MacosHvf {
        witness,
        credential,
        ..
    } = &ready.container
    else {
        return Err(Error::Corrupt);
    };
    let current = native.current(witness)?.ok_or(Error::Corrupt)?;
    if current.birth.version == witness.version
        || current.image_uuid != image_uuid
        || !matches!(directory.observe(*credential)?, Presence::Held)
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
pub(super) fn terminate_native(
    native: &Native,
    ready: &Ready,
    child: &mut Child,
    directory: &DirectoryCap,
    credential: super::macos_model::Object,
) -> Result<EmptyGuard> {
    let Container::MacosHvf { witness, .. } = &ready.container else {
        return Err(Error::Corrupt);
    };
    let _ = native.terminate(witness)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().map_err(|_| Error::Storage)?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Error::Busy);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if native.current(witness)?.is_some() {
        return Err(Error::Busy);
    }
    match directory.observe(credential)? {
        Presence::Vacant(guard) => Ok(guard),
        Presence::Held => Err(Error::Busy),
    }
}
pub(super) fn drop_native(native: &Native, ready: &Ready, child: &mut Child) {
    if let Container::MacosHvf { witness, .. } = &ready.container {
        let _ = native.terminate(witness);
    }
    // A normal exec can invalidate the sampled audit token. The unreaped
    // actual Child is still an exact live-child capability; never discard
    // it merely because the native observation raced. ECHILD/unknown does
    // not authorize a PID fallback, and no cold path uses this branch.
    match child.try_wait() {
        Ok(None) => {
            let _ = child.kill();
        }
        _ => return,
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => break,
        }
    }
    // Failure stays unknown in the journal. Never synthesize Closed here.
}
pub(super) fn entry() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let parsed = (|| {
        let first = args.next()?;
        let (mode, label) = if first == "--vm-check" {
            (Mode::Qualification, args.next()?)
        } else {
            (Mode::Production, first)
        };
        if label != "--nonce" {
            return None;
        }
        let nonce = args.next()?.into_string().ok()?;
        if args.next()? != "--parent" {
            return None;
        }
        let parent = args.next()?.to_str()?.parse::<u32>().ok()?;
        if args.next().is_some() || !super::valid_nonce(&nonce) || parent == 0 {
            return None;
        }
        Some((nonce, parent, mode))
    })();
    match parsed {
        Some((nonce, parent, mode)) if child(&nonce, parent, mode).is_ok() => {
            std::process::ExitCode::SUCCESS
        }
        _ => std::process::ExitCode::FAILURE,
    }
}

/// Internal launcher entry; no third-party code before the durable Owned X.
pub(super) fn child(nonce: &str, parent: u32, mode: Mode) -> Result<()> {
    let native = Native::open()?;
    if unsafe { libc::getppid() } as u32 != parent {
        return Err(Error::Corrupt);
    }
    for fd in [CREDENTIAL, WITNESS, BOOTSTRAP, CONTROL, ACP] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(Error::Storage);
        }
    }
    for fd in [BOOTSTRAP, CONTROL, ACP] {
        connected_stream(fd)?;
    }
    let mut bootstrap = unsafe { UnixStream::from_raw_fd(BOOTSTRAP) };
    bootstrap
        .set_read_timeout(Some(Duration::from_secs(30)))
        .and_then(|_| bootstrap.set_write_timeout(Some(Duration::from_secs(30))))
        .map_err(|_| Error::Storage)?;
    let meta: Bootstrap = super::read_frame(&mut bootstrap)?;
    meta.origin.validate(mode)?;
    let mac = &meta.origin;
    if mac.request.nonce != nonce
        || mac.controller.pid != parent
        || meta.scratch.path != format!("{}/scratch", mac.directory.path)
        || native
            .current(&mac.controller)?
            .is_none_or(|p| p.birth != mac.controller)
    {
        return Err(Error::Corrupt);
    }
    let directory = DirectoryCap::recover(&mac.directory)?;
    let credential = unsafe { File::from_raw_fd(CREDENTIAL) };
    // Verify the inherited original object and Held status; do not acquire or
    // release the inherited OFD lock, which must survive both exec transitions.
    let credential_metadata = credential.metadata().map_err(|_| Error::Storage)?;
    if !credential_metadata.is_file()
        || credential_metadata.len() != 0
        || credential_metadata.nlink() != 1
        || credential_metadata.mode() & 0o7777 != 0o600
        || credential_metadata.uid() != unsafe { libc::geteuid() }
        || credential_metadata.dev() != mac.credential.device
        || credential_metadata.ino() != mac.credential.inode
        || !matches!(directory.observe(mac.credential)?, Presence::Held)
    {
        return Err(Error::Corrupt);
    }
    let mut witness =
        WitnessFile::from_inherited(unsafe { File::from_raw_fd(WITNESS) }, mac.witness)?;
    let birth = native.own()?.birth;
    let record = Witness {
        format: "acpflow-macos-witness/v1".into(),
        nonce: nonce.into(),
        profile_sha256: mac.request.profile_sha256.clone(),
        request_sha256: mac.request_sha256.clone(),
        birth: birth.clone(),
        credential: mac.credential,
    };
    record.matches(mac, mode)?;
    witness.write_once(&record)?;
    drop(witness);
    super::write_frame(
        &mut bootstrap,
        &Ready {
            protocol: super::macos_model::EXECUTOR.into(),
            nonce: nonce.into(),
            pid: birth.pid,
            creation: birth.creation(),
            credential: credential_value(mac.credential),
            container: Container::MacosHvf {
                profile_sha256: mac.request.profile_sha256.clone(),
                witness: birth,
                credential: mac.credential,
            },
        },
    )?;
    let mut permission = [0];
    bootstrap
        .read_exact(&mut permission)
        .map_err(|_| Error::Storage)?;
    if permission != *b"X" {
        return Err(Error::Corrupt);
    }
    drop(bootstrap);
    let (core, profile_sha256) = match mode {
        Mode::Production => {
            let files = DeploymentFiles::load(&meta.configuration)?;
            let identity = files.validate_code(&meta.runtime)?;
            (
                files.profile(&meta.runtime)?.core(),
                identity.profile_sha256,
            )
        }
        Mode::Qualification => {
            let files = super::macos_files::CheckFiles::load(&meta.configuration)?;
            let identity = files.validate_code(&meta.runtime)?;
            (
                files.profile(&meta.runtime)?.core(),
                identity.profile_sha256,
            )
        }
    };
    if profile_sha256 != mac.request.profile_sha256 {
        return Err(Error::Configuration);
    }
    DirectoryCap::recover(&meta.scratch)?;
    let plan = super::macos_command::build(
        &core,
        &meta.scratch,
        nonce,
        &mac.request.profile_sha256,
        CONTROL,
        ACP,
    )?;
    let policy_path = Path::new(&mac.directory.path).join("policy.sb");
    let mut policy = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&policy_path)
        .map_err(|_| Error::Storage)?;
    policy
        .write_all(plan.policy.as_bytes())
        .and_then(|_| policy.sync_all())
        .map_err(|_| Error::Storage)?;
    drop(policy);
    // Prevent leakage of any parent FD. Fixed OFDs/control/ACP alone survive;
    // close-on-exec closes every other descriptor at the atomic exec boundary.
    // Inspect our own descriptor numbers only, never foreign argv/env, names
    // or paths. Mark rather than close to preserve Rust owner/drop correctness.
    for entry in std::fs::read_dir("/dev/fd").map_err(|_| Error::Storage)? {
        let entry = entry.map_err(|_| Error::Storage)?;
        let fd = entry
            .file_name()
            .to_str()
            .ok_or(Error::Corrupt)?
            .parse::<i32>()
            .map_err(|_| Error::Corrupt)?;
        if fd >= 3
            && ![CREDENTIAL, CONTROL, ACP].contains(&fd)
            && unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
        {
            return Err(Error::Storage);
        }
    }
    for fd in [CREDENTIAL, CONTROL, ACP] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
            return Err(Error::Storage);
        }
    }
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command
        .arg("-f")
        .arg(policy_path)
        .arg(plan.executable)
        .args(plan.arguments)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .env("HOME", &meta.scratch.path)
        .env("TMPDIR", &meta.scratch.path)
        .env("QEMU_MODULE_DIR", &meta.scratch.path)
        .current_dir(&meta.scratch.path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _error = command.exec();
    Err(Error::Storage)
}

fn connected_stream(fd: RawFd) -> Result<()> {
    let mut kind = 0i32;
    let mut length = std::mem::size_of_val(&kind) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut kind as *mut i32).cast(),
            &mut length,
        )
    } != 0
        || kind != libc::SOCK_STREAM
        || length as usize != std::mem::size_of_val(&kind)
    {
        return Err(Error::Corrupt);
    }
    let mut address = std::mem::MaybeUninit::<libc::sockaddr_un>::zeroed();
    let mut length = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    if unsafe { libc::getpeername(fd, address.as_mut_ptr().cast(), &mut length) } != 0 {
        return Err(Error::Corrupt);
    }
    let address = unsafe { address.assume_init() };
    let prefix = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    if address.sun_family != libc::AF_UNIX as libc::sa_family_t
        || address.sun_len as u32 != length
        || ![prefix, std::mem::size_of::<libc::sockaddr>()].contains(&(length as usize))
        || address.sun_path[..length as usize - prefix]
            .iter()
            .any(|b| *b != 0)
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}

#[cfg(test)]
mod root_production_proof_tests {
    use super::*;
    use crate::{
        agent_process::{macos_files, macos_model},
        definition::{Permission, Runtime},
    };
    use std::{cell::Cell, collections::BTreeMap, os::unix::fs::PermissionsExt};

    // Explicit real sealed code/receipt, without Vault, a real journal,
    // successful child, Runtime or VM. The callback below is only a test marker.
    fn fixture() -> (tempfile::TempDir, Prepared, PathBuf) {
        let root = PathBuf::from(std::env::var_os("ACPF_MAC_P2_ROOT").unwrap());
        let input = PathBuf::from(std::env::var_os("ACPF_MAC_P2_PROFILE").unwrap());
        let case = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(root)
            .unwrap();
        let configuration = case.path().join("profile.json");
        std::fs::write(&configuration, std::fs::read(input).unwrap()).unwrap();
        let files = Arc::new(DeploymentFiles::load(&configuration).unwrap());
        let name = "claude-musl106";
        let profile = files.profile(name).unwrap();
        let original = Runtime {
            command: "/host-only/public-runtime".into(),
            args: vec!["host-audit-only".into()],
            idle_ttl: "60s".into(),
            secret_env_allowlist: profile.guest.allowed_env.clone(),
        };
        let guest = Runtime {
            command: profile.guest.command.clone(),
            args: profile.guest.args.clone(),
            idle_ttl: original.idle_ttl.clone(),
            secret_env_allowlist: profile.guest.allowed_env.clone(),
        };
        let references: BTreeMap<_, _> = profile
            .guest
            .allowed_env
            .iter()
            .map(|key| (key.clone(), uuid::Uuid::new_v4().to_string()))
            .collect();
        let host = macos_model::HostScope {
            runtime: original.clone(),
            workspace: case.path().to_str().unwrap().into(),
            deny: Vec::new(),
            permission: Permission::AutoApprove,
            vault_uuid: uuid::Uuid::new_v4().to_string(),
            references: references.clone(),
            privacy_format: super::super::privacy::FORMAT.into(),
        };
        let original_digest = macos_model::runtime_fingerprint(name, &original).unwrap();
        assert_ne!(
            original_digest,
            macos_model::runtime_fingerprint(name, &guest).unwrap()
        );
        let request = RequestMetadata {
            executor: macos_model::EXECUTOR.into(),
            nonce: uuid::Uuid::new_v4().to_string(),
            profile_sha256: profile.fingerprint().unwrap(),
            runtime_sha256: original_digest,
            host_scope_sha256: host.fingerprint().unwrap(),
            guest_runtime: guest,
            guest_workspace: "/workspace".into(),
            references,
        };
        macos_files::reset_static_work();
        let prepared = Prepared::new(case.path(), &configuration, name, files, request).unwrap();
        (case, prepared, configuration)
    }

    #[test]
    #[ignore = "requires explicit qualified Mac static deployment inputs"]
    fn root_production_full_validation_precedes_started_and_missing_launcher() {
        let (case, prepared, _) = fixture();
        let first = macos_files::static_work();
        assert!(first.0 > 0);
        assert_eq!(first.1, 1);
        prepared
            .proof
            .verify_continuity(
                prepared.origin.mac_origin().unwrap(),
                &prepared.proof.identity.image_uuid,
            )
            .unwrap();
        assert_eq!(macos_files::static_work(), first);
        let started = Cell::new(false);
        let result = prepared.launch(
            &case.path().join("missing-launcher"),
            |_| {
                let work = macos_files::static_work();
                assert!(work.0 > first.0);
                assert_eq!(work.1, 2);
                started.set(true);
                Ok(())
            },
            |_| panic!("no successful child or native Owned is expected"),
        );
        assert!(result.is_err());
        assert!(started.get());
        assert_eq!(macos_files::static_work().1, 2);
    }

    fn pending_record(
        origin: &LaunchOrigin,
        ready: Option<Ready>,
    ) -> super::super::journal::LaunchRecord {
        // Synthetic journal metadata only: these tests do not commit Store Closed.
        serde_json::from_value(serde_json::json!({
            "nonce":origin.nonce(), "birth_node_id":"root-public-pending-node", "birth_attempt":1,
            "request_hash":origin.mac_origin().unwrap().request_sha256,
            "origin":origin.0, "ready":ready, "authorized":false, "revoked":true, "closed":false,
        }))
        .unwrap()
    }
    fn pending_fixture() -> (
        PathBuf,
        super::super::macos_attempt::LaunchAttempt,
        Arc<crate::acp::macos_send::MacSendGate>,
    ) {
        let (case, prepared, _) = fixture();
        let gate = Arc::new(
            crate::acp::macos_send::MacSendGate::new(
                prepared.origin().mac_request().unwrap().clone(),
            )
            .unwrap(),
        );
        gate.bind(Arc::new(LaunchOrigin(prepared.origin().0.clone())))
            .unwrap();
        let factory = gate.enter_callback().unwrap();
        let attempt = prepared.into_attempt(factory).unwrap();
        (case.keep(), attempt, gate)
    }
    async fn pending_component_receipt(
        gate: &crate::acp::macos_send::MacSendGate,
        record: &super::super::journal::LaunchRecord,
        proof: super::super::macos_attempt::PendingExitProof,
    ) {
        let drained = gate.drain().await.unwrap();
        let receipt =
            super::super::macos_recovery::CloseReceipt::pending(record, proof, drained).unwrap();
        let checked = Cell::new(false);
        receipt
            .commit(|_| {
                checked.set(true);
                Ok(())
            })
            .unwrap();
        assert!(checked.get());
        drop(receipt);
        // Test-only registry cleanup; no claim that a real Store Closed committed.
        crate::acp::callback_scope::Scope::registered(&record.nonce)
            .unwrap()
            .unwrap()
            .unregister()
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires explicit qualified Mac static deployment inputs"]
    async fn root_pending_before_spawn_requires_revocation_and_can_retire() {
        let (case, mut attempt, gate) = pending_fixture();
        assert!(matches!(
            attempt.launch(
                &case.join("missing"),
                |_| Err(Error::Storage),
                |_| panic!("no Owned")
            ),
            Err(Error::Storage)
        ));
        let mut record = pending_record(attempt.origin(), None);
        record.revoked = false;
        assert!(matches!(attempt.retire(&record), Err(Error::Corrupt)));
        record.revoked = true;
        gate.revoke(|| Ok(())).await.unwrap();
        let proof = attempt.retire(&record).unwrap();
        pending_component_receipt(&gate, &record, proof).await;
    }
    #[tokio::test]
    #[ignore = "requires explicit qualified Mac static deployment inputs"]
    async fn root_pending_spawn_error_is_unknown_even_after_scope_drain() {
        let (case, mut attempt, gate) = pending_fixture();
        assert!(matches!(
            attempt.launch(&case.join("missing"), |_| Ok(()), |_| panic!("no Owned")),
            Err(Error::Storage)
        ));
        let record = pending_record(attempt.origin(), None);
        gate.revoke(|| Ok(())).await.unwrap();
        assert!(matches!(attempt.retire(&record), Err(Error::Busy)));
        assert_eq!(gate.drain().await.unwrap().kind(), "scope");
        crate::acp::callback_scope::Scope::registered(&record.nonce)
            .unwrap()
            .unwrap()
            .unregister()
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires explicit qualified Mac static deployment inputs"]
    async fn root_pending_actual_child_without_ready_is_waited_and_retained() {
        let (_case, mut attempt, gate) = pending_fixture();
        assert!(
            attempt
                .launch(
                    Path::new("/usr/bin/true"),
                    |_| Ok(()),
                    |_| panic!("no Owned")
                )
                .is_err()
        );
        let record = pending_record(attempt.origin(), None);
        gate.revoke(|| Ok(())).await.unwrap();
        let proof = attempt.retire(&record).unwrap();
        pending_component_receipt(&gate, &record, proof).await;
    }
    #[tokio::test]
    #[ignore = "requires explicit qualified Mac static deployment inputs"]
    async fn root_pending_owned_callback_unwind_keeps_original_child() {
        let (_case, mut attempt, gate) = pending_fixture();
        let launcher = PathBuf::from(
            std::env::var_os("ACPF_MAC_P3_LAUNCHER").expect("explicit frozen launcher"),
        );
        assert!(launcher.is_absolute());
        let observed = std::cell::RefCell::new(None);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            attempt.launch(
                &launcher,
                |_| Ok(()),
                |accepted| {
                    observed.replace(Some(accepted.ready().clone()));
                    panic!("root deliberate owned callback unwind before X");
                },
            )
        }));
        assert!(unwind.is_err());
        let ready = observed
            .into_inner()
            .expect("original native Ready before unwind");
        let record = pending_record(attempt.origin(), Some(ready));
        gate.revoke(|| Ok(())).await.unwrap();
        let proof = attempt.retire(&record).unwrap();
        pending_component_receipt(&gate, &record, proof).await;
    }

    #[test]
    #[ignore = "requires explicit qualified Mac static deployment inputs"]
    fn root_production_proof_rejects_other_origin_and_never_refreshes_config() {
        let (_case, prepared, configuration) = fixture();
        let original = prepared.origin.mac_origin().unwrap();
        let image = &prepared.proof.identity.image_uuid;
        prepared.proof.matches(original, image).unwrap();
        let mut other = original.clone();
        other.request.nonce = uuid::Uuid::new_v4().to_string();
        other.request_sha256 = other.request.fingerprint().unwrap();
        other.validate(Mode::Production).unwrap();
        assert!(prepared.proof.matches(&other, image).is_err());
        let mut other = original.clone();
        other.mode = Mode::Qualification;
        assert!(prepared.proof.matches(&other, image).is_err());
        let work = macos_files::static_work();
        let replacement = configuration.with_extension("replacement");
        std::fs::write(&replacement, std::fs::read(&configuration).unwrap()).unwrap();
        std::fs::rename(replacement, &configuration).unwrap();
        for _ in 0..2 {
            assert!(prepared.proof.verify_continuity(original, image).is_err());
        }
        assert_eq!(macos_files::static_work(), work);
    }
}
