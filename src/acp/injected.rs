//! Internal injected-process transport. Values travel only on the private native
//! control channel, and cleanup is not complete until both native and callback
//! evidence have been committed by the engine journal.
use super::callback_scope::Scope;
#[cfg(any(windows, target_os = "linux"))]
use crate::{
    Error,
    agent_process::{
        self, Accepted, Authorization, CleanupReceipt, LaunchOrigin, LaunchPermit,
        journal::LaunchRecord,
    },
};
use crate::{
    Result,
    definition::{Permission, Runtime},
};
#[cfg(any(windows, target_os = "linux"))]
use std::time::Duration;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
#[cfg(any(windows, target_os = "linux"))]
use tokio::process::{Child, Command};
use zeroize::Zeroize;

#[cfg(any(windows, target_os = "linux"))]
pub(crate) trait Journal: Send + Sync {
    fn start(&self, origin: &LaunchOrigin) -> Result<()>;
    fn own(&self, accepted: &Accepted) -> Result<()>;
    fn authorize(&self, nonce: &str) -> Result<Option<LaunchPermit>>;
    fn record(&self, nonce: &str) -> Result<Option<LaunchRecord>>;
    fn closed(&self, receipt: &CleanupReceipt) -> Result<()>;
    #[cfg(target_os = "linux")]
    fn revoke(&self, nonce: &str) -> Result<()>;
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn controlled(&self) -> bool {
        false
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn send(
        &self,
        _scope: &Scope,
        _control: &mut agent_process::Control,
        _permit: LaunchPermit,
        _payload: &Authorization,
    ) -> Result<()> {
        Err(Error::PermissionDenied)
    }
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    fn fence_local(&self) {}
}
pub(crate) struct Context {
    #[cfg(target_os = "macos")]
    pub(crate) mac: Option<Arc<super::macos_injected::Context>>,
    pub(crate) flow_id: String,
    pub(crate) nonce: String,
    pub(crate) scope: Arc<Scope>,
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) database: PathBuf,
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) launcher: PathBuf,
    pub(crate) runtime: Runtime,
    pub(crate) workspace: PathBuf,
    pub(crate) deny: Vec<String>,
    pub(crate) permission: Permission,
    pub(crate) vault_uuid: String,
    pub(crate) references: BTreeMap<String, String>,
    pub(crate) values: BTreeMap<String, String>,
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) journal: Arc<dyn Journal>,
    #[cfg(target_os = "linux")]
    pub(crate) cgroup: Arc<agent_process::linux_fs::Domain>,
}
impl Drop for Context {
    fn drop(&mut self) {
        for value in self.values.values_mut() {
            value.zeroize();
        }
        let _ = self.scope.discard_unbound();
    }
}
impl Context {
    pub(crate) fn fingerprint(
        &self,
        runtime: &Runtime,
        workspace: &Path,
        deny: &[String],
        permission: &Permission,
    ) -> Result<String> {
        let base = crate::event::canonical_encode(&(
            "agent-env/v1",
            crate::agent_process::privacy::FORMAT,
            runtime,
            workspace,
            deny,
            permission,
            &self.vault_uuid,
            &self.references,
            &runtime.secret_env_allowlist,
        ))?;
        #[cfg(target_os = "macos")]
        if let Some(mac) = &self.mac {
            return crate::event::canonical_encode(&(base, mac.fingerprint()?));
        }
        #[cfg(target_os = "linux")]
        return crate::event::canonical_encode(&(base, &self.cgroup.root));
        #[cfg(not(target_os = "linux"))]
        Ok(base)
    }
    #[cfg(any(windows, target_os = "linux"))]
    async fn cleanup(
        &self,
        mut child: Option<Child>,
        control: Option<agent_process::Control>,
        credential: Option<agent_process::credential::Guard>,
    ) -> Result<()> {
        self.scope.seal()?;
        #[cfg(target_os = "linux")]
        if self.journal.record(&self.nonce)?.is_some() {
            self.journal.revoke(&self.nonce)?;
        }
        if let Some(control) = control {
            control.revoke()?;
        }
        if let Some(child) = child.as_mut() {
            #[cfg(any(windows, target_os = "linux"))]
            if child.try_wait().map_err(|_| Error::Storage)?.is_none() {
                child.start_kill().map_err(|_| Error::Storage)?;
            }
            tokio::time::timeout(Duration::from_secs(30), child.wait())
                .await
                .map_err(|_| Error::Busy)?
                .map_err(|_| Error::Storage)?;
        }
        drop(credential);
        let drained = tokio::time::timeout(Duration::from_secs(30), self.scope.drain())
            .await
            .map_err(|_| Error::Busy)??;
        // A retirement waiter must not retain the credential needed by the
        // winner's vacancy proof. Native kill/wait/drop and drain come first.
        #[cfg(all(windows, feature = "integration"))]
        let _retirement = tokio::time::timeout(Duration::from_secs(30), self.scope.retire())
            .await
            .map_err(|_| Error::Busy)?;
        #[cfg(all(windows, feature = "integration"))]
        if let Some(accepted) = self.scope.accepted()?
            && self
                .journal
                .record(&self.nonce)?
                .is_some_and(|record| !record.closed && record.ready.is_none())
        {
            self.journal.own(&accepted)?;
        }
        // A failure before Started COMMIT has no external execution authority.
        let Some(record) = self.journal.record(&self.nonce)? else {
            self.scope.unregister()?;
            return Ok(());
        };
        #[cfg(windows)]
        let receipt = CleanupReceipt::confirm(&self.database, &record, drained)?;
        #[cfg(target_os = "linux")]
        let receipt = {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            loop {
                // A drain is monotone; obtain another proof from the same sealed
                // scope while waiting for asynchronous kernel tree teardown.
                let proof = self.scope.drain().await?;
                match CleanupReceipt::confirm(&self.database, &record, proof) {
                    Ok(receipt) => break receipt,
                    Err(Error::Busy) if tokio::time::Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(25)).await
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        #[cfg(target_os = "linux")]
        let _ = drained;
        self.journal.closed(&receipt)?;
        receipt.committed();
        self.scope.unregister()
    }
}
#[cfg(any(windows, target_os = "linux"))]
pub(crate) struct Native {
    context: Arc<Context>,
    child: Option<Child>,
    control: Option<agent_process::Control>,
    credential: Option<agent_process::credential::Guard>,
    armed: bool,
}
#[cfg(any(windows, target_os = "linux"))]
impl Native {
    pub(crate) fn child(&mut self) -> Result<&mut Child> {
        self.child.as_mut().ok_or(Error::Transition)
    }
    pub(crate) async fn finish(mut self) -> Result<()> {
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if self.context.journal.controlled() {
            let custody = super::native_retained::Custody::new(
                self.context.scope.clone(),
                self.context.journal.clone(),
                self.context.database.clone(),
                self.context.nonce.clone(),
                self.child.take(),
                self.control.take(),
                self.credential.take(),
            );
            self.armed = false;
            self.context.scope.native_leave();
            return custody.finish().await;
        }
        self.armed = false;
        self.context
            .cleanup(
                self.child.take(),
                self.control.take(),
                self.credential.take(),
            )
            .await
    }
}
#[cfg(any(windows, target_os = "linux"))]
impl Drop for Native {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if self.context.journal.controlled() {
            let custody = super::native_retained::Custody::new(
                self.context.scope.clone(),
                self.context.journal.clone(),
                self.context.database.clone(),
                self.context.nonce.clone(),
                self.child.take(),
                self.control.take(),
                self.credential.take(),
            );
            self.context.scope.native_leave();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = custody.finish().await;
                });
            }
            // Without a Runtime, dropping custody parks the actual resources.
            return;
        }
        let context = self.context.clone();
        let (child, control, credential) = (
            self.child.take(),
            self.control.take(),
            self.credential.take(),
        );
        // Abandoning an initialization future still schedules real reclamation.
        // Runtime/process death leaves the durable record for cold recovery.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = context.cleanup(child, control, credential).await;
            });
        }
    }
}
/// Controlled native producers publish actual resources before their leases
/// end. Ordinary M2 retains the existing path below.
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
async fn spawn_controlled(context: Arc<Context>) -> Result<Native> {
    use super::native_retained::{ControlCarrier, ControlProducer, CredentialProducer};
    let mut native = Native {
        context: context.clone(),
        child: None,
        control: None,
        credential: None,
        armed: true,
    };
    context.scope.native_enter();
    let _factory = context.scope.enter()?;
    let creation = context.scope.enter()?;
    let factory_context = context.clone();
    tokio::task::spawn_blocking(move || {
        let mut producer = CredentialProducer::new(factory_context.clone(), creation);
        producer.create()?;
        crate::engine::fault_hook("agent-native-credential-created", &factory_context.flow_id);
        producer.publish()?;
        drop(producer);
        crate::engine::fault_hook(
            "agent-native-credential-published",
            &factory_context.flow_id,
        );
        drop(factory_context);
        Ok::<_, Error>(())
    })
    .await
    .map_err(|_| Error::Storage)??;
    native.credential = Some(context.scope.receive_native_credential()?);
    #[cfg(target_os = "linux")]
    let control = agent_process::Control::new(&context.nonce, context.cgroup.clone())?;
    #[cfg(windows)]
    let control = agent_process::Control::new(&context.nonce)?;
    let mut carrier = ControlCarrier::new(context.clone(), control);
    let origin = Arc::new(carrier.control()?.prepare(
        #[cfg(target_os = "linux")]
        native.credential.as_ref().ok_or(Error::Storage)?,
        #[cfg(windows)]
        &native.credential.as_ref().ok_or(Error::Storage)?.file,
    )?);
    context.scope.bind(origin.clone())?;
    crate::engine::fault_hook("agent-native-pre-started", &context.flow_id);
    context.journal.start(&origin)?;
    native.control = Some(carrier.receive()?);
    let mut command = Command::new(&context.launcher);
    command
        .args([
            "--nonce",
            &context.nonce,
            "--parent",
            &std::process::id().to_string(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::from(
            native
                .credential
                .as_ref()
                .ok_or(Error::Storage)?
                .file
                .try_clone()
                .map_err(|_| Error::Storage)?,
        ))
        .kill_on_drop(false);
    #[cfg(target_os = "linux")]
    native
        .control
        .as_ref()
        .ok_or(Error::Storage)?
        .configure(&mut command)?;
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    let child = command.spawn().map_err(|_| Error::Agent)?;
    let pid = child.id().ok_or(Error::Storage)?;
    native.child = Some(child);
    let credential = native
        .credential
        .as_ref()
        .ok_or(Error::Storage)?
        .file
        .try_clone()
        .map_err(|_| Error::Storage)?;
    let acceptance = context.scope.enter()?;
    let carrier = ControlCarrier::new(
        context.clone(),
        native.control.take().ok_or(Error::Storage)?,
    );
    let mut producer = ControlProducer::new(carrier, acceptance);
    let accepted_flow = context.flow_id.clone();
    let accepted = tokio::task::spawn_blocking(move || {
        let accepted = producer.control()?.accept_verified(pid, &credential)?;
        crate::engine::fault_hook("agent-native-accepted", &accepted_flow);
        let accepted = producer.retain(accepted)?;
        producer.publish()?;
        Ok::<_, Error>(accepted)
    })
    .await
    .map_err(|_| Error::Storage)??;
    native.control = Some(context.scope.receive_native_control()?);
    context.journal.own(&accepted)?;
    let permit = context
        .journal
        .authorize(&context.nonce)?
        .ok_or(Error::AgentCancelled)?;
    let payload = Authorization {
        protocol: agent_process::current_protocol().into(),
        nonce: context.nonce.clone(),
        runtime: context.runtime.clone(),
        workspace: context.workspace.clone(),
        references: context.references.clone(),
        values: context.values.clone(),
    };
    let authorization = context.scope.enter()?;
    let carrier = ControlCarrier::new(
        context.clone(),
        native.control.take().ok_or(Error::Storage)?,
    );
    let mut producer = ControlProducer::new(carrier, authorization);
    let sending_context = context.clone();
    tokio::task::spawn_blocking(move || {
        sending_context.journal.send(
            &sending_context.scope,
            producer.control()?,
            permit,
            &payload,
        )?;
        producer.publish()
    })
    .await
    .map_err(|_| Error::Storage)??;
    native.control = Some(context.scope.receive_native_control()?);
    Ok(native)
}
#[cfg(any(windows, target_os = "linux"))]
pub(crate) async fn spawn(context: Arc<Context>) -> Result<Native> {
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    if context.journal.controlled() {
        return spawn_controlled(context).await;
    }
    let mut native = Native {
        context: context.clone(),
        child: None,
        control: None,
        credential: None,
        armed: true,
    };
    let _factory = context.scope.enter()?;
    let database = context.database.clone();
    let nonce = context.nonce.clone();
    let creation = context.scope.enter()?;
    let credential = tokio::task::spawn_blocking(move || {
        let _creation = creation;
        agent_process::credential::create(&database, &nonce)
    })
    .await
    .map_err(|_| Error::Storage)??;
    native.credential = Some(credential);
    #[cfg(windows)]
    let control = agent_process::Control::new(&context.nonce)?;
    #[cfg(target_os = "linux")]
    let mut control = agent_process::Control::new(&context.nonce, context.cgroup.clone())?;
    #[cfg(windows)]
    let origin =
        Arc::new(control.prepare(&native.credential.as_ref().ok_or(Error::Storage)?.file)?);
    #[cfg(target_os = "linux")]
    let origin = Arc::new(control.prepare(native.credential.as_ref().ok_or(Error::Storage)?)?);
    context.scope.bind(origin.clone())?;
    context.journal.start(&origin)?;
    native.control = Some(control);
    let mut command = Command::new(&context.launcher);
    command
        .args([
            "--nonce",
            &context.nonce,
            "--parent",
            &std::process::id().to_string(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::from(
            native
                .credential
                .as_ref()
                .ok_or(Error::Storage)?
                .file
                .try_clone()
                .map_err(|_| Error::Storage)?,
        ))
        .kill_on_drop(cfg!(windows));
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    #[cfg(target_os = "linux")]
    native
        .control
        .as_ref()
        .ok_or(Error::Storage)?
        .configure(&mut command)?;
    let child = command.spawn().map_err(|_| Error::Agent)?;
    let pid = child.id().ok_or(Error::Storage)?;
    native.child = Some(child);
    let mut control = native.control.take().ok_or(Error::Storage)?;
    let credential = native
        .credential
        .as_ref()
        .ok_or(Error::Storage)?
        .file
        .try_clone()
        .map_err(|_| Error::Storage)?;
    let acceptance = context.scope.enter()?;
    #[cfg(all(windows, feature = "integration"))]
    let accepted_flow = context.flow_id.clone();
    let (control, accepted) = tokio::task::spawn_blocking(move || {
        let accepted = control.accept_verified(pid, &credential)?;
        #[cfg(all(windows, feature = "integration"))]
        crate::engine::fault_hook("agent-native-accepted", &accepted_flow);
        #[cfg(all(windows, feature = "integration"))]
        let accepted = acceptance.retain_accepted(accepted)?;
        drop(acceptance);
        Ok::<_, Error>((control, accepted))
    })
    .await
    .map_err(|_| Error::Storage)??;
    native.control = Some(control);
    context.journal.own(&accepted)?;
    let permit = context
        .journal
        .authorize(&context.nonce)?
        .ok_or(Error::AgentCancelled)?;
    let payload = Authorization {
        protocol: agent_process::current_protocol().into(),
        nonce: context.nonce.clone(),
        runtime: context.runtime.clone(),
        workspace: context.workspace.clone(),
        references: context.references.clone(),
        values: context.values.clone(),
    };
    let mut control = native.control.take().ok_or(Error::Storage)?;
    let authorization = context.scope.enter()?;
    let control = tokio::task::spawn_blocking(move || {
        let _authorization = authorization;
        control.authorize_committed(permit, &payload)?;
        Ok::<_, Error>(control)
    })
    .await
    .map_err(|_| Error::Storage)??;
    native.control = Some(control);
    Ok(native)
}
