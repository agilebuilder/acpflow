//! Separate, pre-spawn plain ownership. No secret Context, helper, payload or
//! native Accepted/Authorized identity is manufactured by this staging API.
use super::{Control, LaunchOrigin, credential, plain_protocol::PlainAuthorization};
use crate::{Error, Result, integration::plain_metadata::PlainRequestMetadata};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg_attr(windows, path = "plain_windows_owner.rs")]
#[cfg_attr(target_os = "linux", path = "plain_linux_owner.rs")]
mod owner;
#[cfg(target_os = "linux")]
pub use super::plain_linux_io::{PlainIo, PlainIoRevoker, PlainParentRead, PlainParentWrite};
#[cfg(windows)]
pub use super::plain_windows_io::{PlainIo, PlainIoRevoker, PlainParentRead, PlainParentWrite};
#[cfg(any(windows, all(test, target_os = "linux")))]
pub(crate) use owner::retire_cold_record_with_lease;
pub use owner::{PlainAccepted, PlainOwner, PlainTransportRead, PlainTransportWrite};
pub(crate) use owner::{
    PlainCleanupReceipt, dead_plain_callback_origin, ensure_cold_records_confirmed,
    resume_cold_records, retire_cold_record,
};

/// Configuration integrity only. Actual spawn retains its own fresh exact pin.
pub(crate) fn check_launcher(asset: &super::plain_model::Asset) -> Result<()> {
    #[cfg(windows)]
    let _pinned = super::plain_windows_asset::PinnedLauncher::open(asset)?;
    #[cfg(target_os = "linux")]
    let _pinned = super::plain_linux_asset::PinnedLauncher::open(asset)?;
    Ok(())
}

/// Resource-only retry after authenticated durable Closed. Never kills or
/// creates a process, emits a fact, releases a pin, or opens a launcher asset.
#[cfg(target_os = "linux")]
pub(crate) fn cleanup_closed_resource(record: &super::journal::LaunchRecord) -> Result<()> {
    if !record.closed
        || record.purpose.is_none()
        || record.purpose != record.origin().purpose
        || record.nonce != record.origin().nonce
    {
        return Err(Error::Corrupt);
    }
    let origin = LaunchOrigin(record.origin().clone());
    let ready = record
        .ready
        .as_ref()
        .map(super::plain_protocol::StoredReady::plain)
        .transpose()?;
    let cell = super::linux_control::plain_recorded_cell(&origin)?;
    if !super::linux_control::confirm_plain_exit(&origin, ready)? {
        return Err(Error::Busy);
    }
    cell.remove_empty()
}

/// One fresh committed authorization bound to actual live native custody.
/// Parsing/readback cannot construct it; consuming it never authorizes twice.
pub struct PlainLaunchPermit {
    pub(in crate::agent_process) accepted: Arc<PlainAccepted>,
    pub(in crate::agent_process) request_hash: String,
}
pub(crate) struct PlainSendingCommitted {
    pub(in crate::agent_process) accepted: Arc<PlainAccepted>,
    pub(in crate::agent_process) request_hash: String,
}

/// Actual private endpoint and continuously held empty lifetime credential.
/// The endpoint cannot receive a helper or authorize a payload through this API.
/// Preparing resources is distinct from committing responsibility for them.
pub struct PlainPrepared {
    pub(super) origin: LaunchOrigin,
    pub(super) request: PlainAuthorization,
    pub(super) database: PathBuf,
    pub(super) attempted: bool,
    pub(super) token: Arc<()>,
    _control: Option<Control>,
    _credential: Option<credential::Guard>,
}
impl PlainPrepared {
    /// Windows pre-spawn resources only. Asset pinning, helper spawn, actual
    /// native acceptance and send authority remain separate qualified stages.
    #[cfg(windows)]
    pub fn prepare(database: &Path, metadata: &PlainRequestMetadata) -> Result<Self> {
        let request = metadata.wire_metadata().clone();
        request.validate()?;
        if request.protocol != super::plain_protocol::WINDOWS_PROTOCOL {
            return Err(Error::Configuration);
        }
        let database = dunce::canonicalize(database).map_err(|_| Error::Storage)?;
        let control = Control::new(&request.nonce)?;
        let credential = credential::create(&database, &request.nonce)?;
        let mut origin = control.prepare(&credential.file)?;
        origin.0.purpose = Some(request.origin.clone());
        Ok(Self {
            origin,
            request,
            database,
            attempted: false,
            token: Arc::new(()),
            _control: Some(control),
            _credential: Some(credential),
        })
    }
    /// Linux pre-spawn resources only; public Host/Engine admission stays closed.
    #[cfg(target_os = "linux")]
    pub fn prepare(database: &Path, metadata: &PlainRequestMetadata) -> Result<Self> {
        let request = metadata.wire_metadata().clone();
        request.validate()?;
        if request.protocol != super::plain_protocol::LINUX_PROTOCOL {
            return Err(Error::Configuration);
        }
        let super::plain_model::Deployment::LinuxCgroup { cgroup_root, .. } = &request.deployment
        else {
            return Err(Error::Configuration);
        };
        request.deployment.validate_local()?;
        let database = dunce::canonicalize(database).map_err(|_| Error::Storage)?;
        let domain = Arc::new(super::linux_fs::Domain::open(Path::new(cgroup_root))?);
        let credential = credential::create(&database, &request.nonce)?;
        let mut control = Control::new(&request.nonce, domain)?;
        let origin = control.prepare_plain(&credential, request.origin.clone())?;
        Ok(Self {
            origin,
            request,
            database,
            attempted: false,
            token: Arc::new(()),
            _control: Some(control),
            _credential: Some(credential),
        })
    }
}

/// A fresh known-success Started commit, never a helper/send permit. Private
/// construction and owner token prevent parsing or cloning a second authority.
pub struct PlainStartedCommitted {
    pub(super) _owner: Arc<()>,
    pub(super) nonce: String,
    pub(super) request_hash: String,
}
impl PlainStartedCommitted {
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
    pub fn request_hash(&self) -> &str {
        &self.request_hash
    }
}

impl crate::integration::facade::Integration {
    /// Trusted Rust staging only. Requires this connection's real active driver
    /// Authority. It does not admit a public marked workflow or launch a helper.
    pub fn commit_plain_prepared(
        &mut self,
        caller: &crate::integration::facade::Caller,
        prepared: &mut PlainPrepared,
    ) -> Result<Option<PlainStartedCommitted>> {
        self.store.start_plain_prepared(caller, prepared)
    }
}
