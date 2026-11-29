//! Official, fake-only qualification runner. No production permit or resolver
//! can enter this module. The output capability is consumed after real Closed.
use super::{
    macos_check_journal::{CheckClosed, CheckJournal},
    macos_check_launch::{CheckPrepared, CheckVm},
    macos_check_output::Output,
    macos_files::{CheckFiles, SystemExec},
    macos_model::{self, Asset, Checks, MacOrigin, Mode, ProfileCore},
    macos_wire,
};
use crate::{Error, Result};
use agent_client_protocol::{
    Agent, ByteStreams, Client,
    schema::ProtocolVersion,
    v1::{ConnectionTo, schema::*},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio_util::{
    compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt},
    sync::CancellationToken,
};

struct Running {
    journal: Arc<CheckJournal>,
    stop: CancellationToken,
    vm: Option<CheckVm>,
    anchors: Option<(
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    )>,
    control: Option<tokio::net::UnixStream>,
    acp: Option<tokio::net::UnixStream>,
    driver: Option<tokio::task::JoinHandle<()>>,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.journal.seal();
        self.stop.cancel();
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
        drop(self.control.take());
        drop(self.acp.take());
        drop(self.anchors.take());
        drop(self.vm.take());
    }
}
struct ScopedIo<T> {
    inner: T,
    journal: Arc<CheckJournal>,
    stop: CancellationToken,
}
impl<T> Drop for ScopedIo<T> {
    fn drop(&mut self) {
        let _ = self.journal.seal();
        self.stop.cancel();
    }
}
impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ScopedIo<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}
impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ScopedIo<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let _ = this.journal.seal();
        this.stop.cancel();
        std::pin::Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
#[derive(Clone)]
struct RunIdentity {
    origin: MacOrigin,
    core_sha256: String,
    runtime: String,
}
impl RunIdentity {
    fn validate(&self, core: &ProfileCore) -> Result<()> {
        self.origin.validate(Mode::Qualification)?;
        if core.fingerprint()? != self.core_sha256
            || core.check_fingerprint()? != self.origin.request.profile_sha256
            || self.origin.request.fingerprint()? != self.origin.request_sha256
            || macos_model::runtime_fingerprint(&self.runtime, &self.origin.request.guest_runtime)?
                != self.origin.request.runtime_sha256
            || self.origin.request.guest_runtime.command != core.guest.command
            || self.origin.request.guest_runtime.args != core.guest.args
            || self.origin.request.guest_runtime.secret_env_allowlist != core.guest.allowed_env
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
struct ProtocolSucceeded {
    identity: RunIdentity,
}
fn validate_responses(
    initialized: &InitializeResponse,
    session: &NewSessionResponse,
) -> Result<()> {
    if initialized.protocol_version != ProtocolVersion::V1
        || session.session_id.to_string().is_empty()
    {
        return Err(Error::Agent);
    }
    Ok(())
}
impl ProtocolSucceeded {
    fn from_responses(
        identity: RunIdentity,
        initialized: &InitializeResponse,
        session: &NewSessionResponse,
    ) -> Result<Self> {
        validate_responses(initialized, session)?;
        identity.origin.validate(Mode::Qualification)?;
        Ok(Self { identity })
    }
}
pub(super) struct CompletedCheck {
    protocol: ProtocolSucceeded,
    core: ProfileCore,
    closed: CheckClosed,
}
impl CompletedCheck {
    fn new(protocol: ProtocolSucceeded, core: ProfileCore, closed: CheckClosed) -> Result<Self> {
        protocol.identity.validate(&core)?;
        closed.matches(&protocol.identity.origin, &protocol.identity.core_sha256)?;
        Ok(Self {
            protocol,
            core,
            closed,
        })
    }
    pub(super) fn case_directory(&self) -> &Path {
        Path::new(&self.protocol.identity.origin.directory.path)
    }
    pub(super) fn qualification(&self) -> Result<macos_model::Qualification> {
        self.protocol.identity.validate(&self.core)?;
        self.closed.matches(
            &self.protocol.identity.origin,
            &self.protocol.identity.core_sha256,
        )?;
        Ok(macos_model::Qualification {
            format: "acpflow-macos-capability/v1".into(),
            checker: "acpflow-vm-check/v1".into(),
            profile_core_sha256: self.protocol.identity.core_sha256.clone(),
            bootstrap_sha256: self.core.guest.bootstrap_sha256.clone(),
            guest_manifest_sha256: self.core.guest.manifest_sha256.clone(),
            guest_abi: "linux-aarch64".into(),
            cpus: self.core.cpus,
            memory_mib: self.core.memory_mib,
            network: self.core.network,
            checks: Checks {
                code_closure: true,
                continuous_credential: true,
                private_channels: true,
                runtime_initialize: true,
                runtime_new_session: true,
                network_backend: true,
            },
        })
    }
}
fn stream(stream: std::os::unix::net::UnixStream) -> Result<tokio::net::UnixStream> {
    stream.set_nonblocking(true).map_err(|_| Error::Storage)?;
    tokio::net::UnixStream::from_std(stream).map_err(|_| Error::Storage)
}
impl Running {
    async fn protocol(
        &mut self,
        intermediary: &SystemExec,
        identity: RunIdentity,
    ) -> Result<ProtocolSucceeded> {
        let vm = self.vm.as_mut().ok_or(Error::Transition)?;
        // Retain original sockets in the owner before any fallible conversion.
        // An error closing a converted clone cannot drop the original channel.
        self.anchors = Some(vm.take_streams()?);
        let anchors = self.anchors.as_ref().ok_or(Error::Transition)?;
        self.control = Some(stream(anchors.0.try_clone().map_err(|_| Error::Storage)?)?);
        self.acp = Some(stream(anchors.1.try_clone().map_err(|_| Error::Storage)?)?);
        let control = self.control.as_mut().ok_or(Error::Transition)?;
        let ready = self
            .journal
            .receive_ready(vm, intermediary, control)
            .await?;
        let permit = self.journal.authorize(vm, &ready)?;
        permit.send_borrowed(vm, control).await?;
        let granted = macos_wire::read_frame_async(control).await?;
        self.journal.accept_granted(&granted)?;
        let factory = self.journal.enter()?;
        let acp = self.acp.take().ok_or(Error::Transition)?;
        let (read, write) = acp.into_split();
        let read = ScopedIo {
            inner: read,
            journal: self.journal.clone(),
            stop: self.stop.clone(),
        };
        let write = ScopedIo {
            inner: write,
            journal: self.journal.clone(),
            stop: self.stop.clone(),
        };
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let callback = self.journal.clone();
        let foreground_stop = self.stop.clone();
        let driver_stop = self.stop.clone();
        self.driver = Some(tokio::spawn(async move {
            let _factory = factory;
            let connection = Client
                .v1()
                .on_receive_notification(
                    async move |_: SessionNotification, _cx| {
                        let _lease = callback
                            .enter()
                            .map_err(|_| agent_client_protocol::Error::invalid_params())?;
                        Ok(())
                    },
                    agent_client_protocol::on_receive_notification!(),
                )
                .connect_with(
                    ByteStreams::new(write.compat_write(), read.compat()),
                    move |cx: ConnectionTo<Agent>| async move {
                        let result = async {
                            let initialized = tokio::time::timeout(
                                Duration::from_secs(30),
                                cx.send_request(
                                    InitializeRequest::new(ProtocolVersion::V1)
                                        .client_capabilities(ClientCapabilities::new()),
                                )
                                .block_task(),
                            )
                            .await
                            .map_err(|_| Error::AgentTimeout)?
                            .map_err(|_| Error::Agent)?;
                            if initialized.protocol_version != ProtocolVersion::V1 {
                                return Err(Error::Agent);
                            }
                            let session = tokio::time::timeout(
                                Duration::from_secs(30),
                                cx.send_request(NewSessionRequest::new(PathBuf::from(
                                    "/workspace",
                                )))
                                .block_task(),
                            )
                            .await
                            .map_err(|_| Error::AgentTimeout)?
                            .map_err(|_| Error::Agent)?;
                            ProtocolSucceeded::from_responses(identity, &initialized, &session)
                        }
                        .await;
                        let _ = done_tx.send(result);
                        foreground_stop.cancelled().await;
                        Ok(())
                    },
                );
            tokio::select! { _ = connection => {}, _ = driver_stop.cancelled() => {} }
        }));
        let sdk = async {
            tokio::time::timeout(Duration::from_secs(65), done_rx)
                .await
                .map_err(|_| Error::AgentTimeout)?
                .map_err(|_| Error::Agent)?
        };
        let failed = async {
            // No idle heartbeat: readiness begins the existing frame deadline.
            control.readable().await.map_err(|_| Error::Storage)?;
            let frame = macos_wire::read_frame_async(control).await?;
            let code = self.journal.runtime_failed(&frame)?;
            Err(Error::GuestControl(code))
        };
        tokio::select! { biased; result = failed => result, result = sdk => result }
    }
    async fn finish(&mut self) -> Result<CheckClosed> {
        // On ordinary errors all channels/tasks are still owned here. Commit
        // Revoked before initiating shutdown. Unknown commits still seal first.
        let revoked = self.journal.revoke().await;
        self.stop.cancel();
        drop(self.control.take());
        drop(self.acp.take());
        drop(self.anchors.take());
        let joined = match self.driver.take() {
            Some(mut handle) => {
                match tokio::time::timeout(Duration::from_secs(30), &mut handle).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(_)) => Err(Error::Agent),
                    Err(_) => {
                        handle.abort();
                        let _ = handle.await;
                        Err(Error::Busy)
                    }
                }
            }
            None => Ok(()),
        };
        let vm = self.vm.as_mut().ok_or(Error::Transition)?;
        let retired = vm.terminate();
        revoked?;
        joined?;
        self.journal.close(vm, retired?).await
    }
}

/// No out file is created until all actual checks and original retirement have
/// passed. A publication-unknown result never automatically configures a profile.
pub async fn run(candidate: &Path, runtime: &str, out: &Path) -> Result<Asset> {
    if !cfg!(target_arch = "aarch64") {
        return Err(Error::Configuration);
    }
    let files = Arc::new(CheckFiles::load(candidate)?);
    let core = files.profile(runtime)?.core();
    files.validate_code(runtime)?;
    let intermediary = SystemExec::sandbox_exec()?;
    let output = Output::new(out)?;
    let prepared = CheckPrepared::new(output.check_root(), runtime, files.clone())?;
    let origin = prepared.origin().clone();
    let identity = RunIdentity {
        origin: origin.clone(),
        core_sha256: core.fingerprint()?,
        runtime: runtime.into(),
    };
    identity.validate(&core)?;
    let journal = Arc::new(CheckJournal::create(&origin, &core)?);
    let factory = journal.enter()?;
    intermediary.reauthenticate()?;
    let executable = std::env::current_exe().map_err(|_| Error::Configuration)?;
    let launcher = executable
        .parent()
        .ok_or(Error::Configuration)?
        .join("acpflow-agent-launcher");
    let vm = match prepared.launch(
        &launcher,
        |origin| journal.start(origin),
        |ready| journal.own(ready),
    ) {
        Ok(vm) => vm,
        Err(error) => {
            let _ = journal.revoke().await;
            drop(factory);
            return Err(error);
        }
    };
    let mut running = Running {
        journal: journal.clone(),
        stop: CancellationToken::new(),
        vm: Some(vm),
        anchors: None,
        control: None,
        acp: None,
        driver: None,
    };
    let result = running.protocol(&intermediary, identity).await;
    // The real outer factory must leave before Closed can drain the same scope.
    drop(factory);
    let closed = running.finish().await?;
    let protocol = result?;
    files.validate_code(runtime)?;
    let completed = CompletedCheck::new(protocol, core, closed)?;
    output.publish(completed)
}

#[cfg(test)]
mod root_sdk_response_tests {
    use super::*;
    #[test]
    fn root_sdk_success_requires_v1_and_nonempty_session() {
        let good = InitializeResponse::new(ProtocolVersion::V1);
        let session = NewSessionResponse::new(SessionId::new("public-session"));
        validate_responses(&good, &session).unwrap();
        assert!(
            validate_responses(&InitializeResponse::new(ProtocolVersion::V0), &session).is_err()
        );
        assert!(validate_responses(&good, &NewSessionResponse::new(SessionId::new(""))).is_err());
    }
}
