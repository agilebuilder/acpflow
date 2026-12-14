//! Agent process bootstrap. The engine must commit a launch responsibility before
//! spawning this helper and commit the returned native identity before authorizing
//! a payload. Each native backend has a distinct, durable protocol identity.
use crate::{Error, Result, definition::Runtime};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
pub(crate) mod credential;
#[cfg(target_os = "linux")]
#[path = "agent_process/credential_linux.rs"]
pub(crate) mod credential;
/// Test access to the existing native vacancy primitive; no receipt is minted.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "integration",
    feature = "test-hooks"
))]
pub(crate) fn test_plain_credential_vacancy(
    path: &std::path::Path,
    expected: &Credential,
) -> Result<credential::Guard> {
    credential::vacant_path(path, expected)
}
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_control;
#[cfg(target_os = "linux")]
pub(crate) mod linux_fs;
#[cfg(all(target_os = "linux", feature = "integration"))]
mod plain_linux;
#[cfg(all(target_os = "linux", feature = "integration"))]
pub(crate) mod plain_linux_asset;
#[cfg(all(target_os = "linux", feature = "integration"))]
pub(crate) mod plain_linux_io;
#[cfg(target_os = "linux")]
pub use linux_control::Control;
pub mod journal;
#[cfg(target_os = "macos")]
pub mod macos_attempt;
pub(crate) mod macos_bindings;
#[cfg(target_os = "macos")]
pub mod macos_check_journal;
#[cfg(target_os = "macos")]
pub mod macos_check_launch;
#[cfg(target_os = "macos")]
mod macos_check_output;
#[cfg(target_os = "macos")]
pub mod macos_check_run;
pub mod macos_command;
#[cfg(target_os = "macos")]
pub mod macos_credential;
#[cfg(target_os = "macos")]
pub mod macos_files;
#[cfg(any(target_os = "macos", test))]
pub mod macos_image;
#[cfg(target_os = "macos")]
pub mod macos_launch;
/// Mac deployment metadata. Dispatch remains disabled until its native backend
/// and guest transport complete their separate validation gates.
pub mod macos_model;
#[cfg(target_os = "macos")]
pub mod macos_native;
pub mod macos_records;
#[cfg(target_os = "macos")]
pub mod macos_recovery;
#[cfg(any(target_os = "macos", test))]
mod macos_startup;
pub mod macos_wire;
pub(crate) mod plain_bindings;
#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
pub mod plain_custody;
pub mod plain_model;
pub mod plain_protocol;
#[cfg(all(feature = "integration", windows))]
mod plain_windows_asset;
#[cfg(all(feature = "integration", windows))]
pub(crate) use plain_windows_asset::PinnedLauncher as PinnedExecutable;
#[cfg(all(feature = "integration", windows))]
mod plain_windows_io;
pub mod privacy;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_control;
#[cfg(windows)]
pub use windows_control::{Control, confirm_exit};

pub const PROTOCOL: &str = "agent-launch-v1";
pub const LINUX_PROTOCOL: &str = "agent-launch-v2/linux-cgroup-v1";
pub const fn current_protocol() -> &'static str {
    if cfg!(target_os = "linux") {
        LINUX_PROTOCOL
    } else {
        PROTOCOL
    }
}
pub(crate) fn known_protocol(value: &str) -> bool {
    matches!(value, PROTOCOL | LINUX_PROTOCOL | macos_model::EXECUTOR)
}
/// Persisted format recognition does not authorize execution on this host.
/// Keep the legacy default producer separate from native recovery capability.
pub(crate) fn native_supported_protocol(value: &str) -> bool {
    match value {
        PROTOCOL => cfg!(windows),
        LINUX_PROTOCOL => cfg!(target_os = "linux"),
        macos_model::EXECUTOR => cfg!(all(target_os = "macos", target_arch = "aarch64")),
        _ => false,
    }
}
const FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Native facts sampled by the controller before spawning the trusted helper.
/// Construction is deliberately restricted to platform code.
pub struct LaunchOrigin(Origin);
impl LaunchOrigin {
    /// Copy public identity metadata inside the trusted engine. This does not
    /// copy a Child, descriptor, physical proof or execution permit.
    #[cfg(target_os = "macos")]
    pub(crate) fn copy_metadata(origin: &Self) -> Self {
        Self(origin.0.clone())
    }
    pub(crate) fn nonce(&self) -> &str {
        &self.0.nonce
    }
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn mac_request(&self) -> Result<&macos_model::RequestMetadata> {
        Ok(&self.mac_origin()?.request)
    }
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn mac_origin(&self) -> Result<&macos_model::MacOrigin> {
        self.0.validate()?;
        self.0.macos.as_deref().ok_or(Error::Corrupt)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    nonce: String,
    parent_pid: u32,
    parent_creation: String,
    credential: Credential,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linux: Option<LinuxOrigin>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "required_mac_origin"
    )]
    macos: Option<Box<macos_model::MacOrigin>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "plain_protocol::required_binding"
    )]
    purpose: Option<plain_protocol::PlainOriginBinding>,
}
fn required_mac_origin<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<macos_model::MacOrigin>>, D::Error> {
    Box::<macos_model::MacOrigin>::deserialize(d).map(Some)
}

/// Metadata only: no key values or value fingerprints. Linux objects are kept
/// until a confirmed Closed event; absence before confirmation is not exit proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxIdentity {
    pub boot: String,
    pub mount: u64,
    pub device: u64,
    pub inode: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxRoot {
    pub path: String,
    pub identity: LinuxIdentity,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinuxOrigin {
    root: LinuxRoot,
    group: LinuxIdentity,
    uid: u32,
    credential_path: String,
}
impl Origin {
    fn protocol(&self) -> &'static str {
        if self.purpose.is_some() {
            if self.linux.is_some() {
                plain_protocol::LINUX_PROTOCOL
            } else {
                plain_protocol::WINDOWS_PROTOCOL
            }
        } else if self.macos.is_some() {
            macos_model::EXECUTOR
        } else if self.linux.is_some() {
            LINUX_PROTOCOL
        } else {
            PROTOCOL
        }
    }
}
pub(crate) fn linux_group_name(nonce: &str) -> Result<String> {
    if !valid_nonce(nonce) {
        return Err(Error::Corrupt);
    }
    Ok(format!(
        "case-{}",
        uuid::Uuid::parse_str(nonce)
            .map_err(|_| Error::Corrupt)?
            .simple()
    ))
}

/// A live Ready authenticated by the native control endpoint.
pub struct Accepted {
    ready: Ready,
    controller_pid: u32,
    controller_creation: String,
}
impl Accepted {
    pub fn ready(&self) -> &Ready {
        &self.ready
    }
}

/// Native evidence is held across the closing transaction. Neither a terminal
/// flow nor an empty connection cache can construct this receipt.
#[cfg(any(windows, target_os = "linux"))]
pub(crate) struct CleanupReceipt {
    origin: Origin,
    ready: Option<Ready>,
    callbacks: &'static str,
    _vacancy: credential::Guard,
    #[cfg(target_os = "linux")]
    cell: linux_fs::Cell,
}
#[cfg(any(windows, target_os = "linux"))]
impl CleanupReceipt {
    #[cfg(windows)]
    pub(crate) fn confirm(
        database: &std::path::Path,
        record: &journal::LaunchRecord,
        drained: crate::acp::callback_scope::Drained,
    ) -> Result<Self> {
        record.legacy_ready()?;
        let origin = record.origin();
        if &drained.origin()?.0 != origin {
            return Err(Error::Corrupt);
        }
        let vacancy = credential::vacant(database, &record.nonce)?;
        #[cfg(windows)]
        use windows_control as platform;
        if platform::credential_identity(&vacancy.file)? != origin.credential {
            return Err(Error::Corrupt);
        }
        if !platform::confirm_origin_exit(origin, record.legacy_ready()?)? {
            return Err(Error::Busy);
        }
        Ok(Self {
            origin: origin.clone(),
            ready: record.legacy_ready()?.cloned(),
            callbacks: drained.kind(),
            _vacancy: vacancy,
        })
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn confirm(
        _database: &std::path::Path,
        record: &journal::LaunchRecord,
        drained: crate::acp::callback_scope::Drained,
    ) -> Result<Self> {
        record.legacy_ready()?;
        let origin = record.origin();
        if &drained.origin()?.0 != origin || !record.revoked {
            return Err(Error::Corrupt);
        }
        let path = &origin.linux.as_ref().ok_or(Error::Corrupt)?.credential_path;
        let vacancy = credential::vacant_path(std::path::Path::new(path), &origin.credential)?;
        let cell = linux_control::confirm_origin(origin)?;
        crate::engine::fault_hook("agent-launch-empty", &record.birth_node_id);
        Ok(Self {
            origin: origin.clone(),
            ready: record.legacy_ready()?.cloned(),
            callbacks: drained.kind(),
            _vacancy: vacancy,
            cell,
        })
    }
    pub(crate) fn committed(&self) {
        // Only after confirmed Closed. Failure to remove an EMPTY native
        // resource is deferred cleanup; it cannot undo a committed business fact.
        #[cfg(target_os = "linux")]
        let _ = self.cell.remove_empty();
    }
}
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn dead_callback_origin(
    record: &journal::LaunchRecord,
) -> Result<std::sync::Arc<LaunchOrigin>> {
    record.legacy_ready()?;
    #[cfg(target_os = "linux")]
    use linux_control as platform;
    #[cfg(windows)]
    use windows_control as platform;
    if !platform::parent_exited(record.origin())? {
        return Err(Error::Busy);
    }
    Ok(std::sync::Arc::new(LaunchOrigin(record.origin().clone())))
}
#[cfg(windows)]
pub(crate) fn revoke_record(record: &journal::LaunchRecord) -> Result<()> {
    record.legacy_ready()?;
    windows_control::revoke_verified(record.legacy_ready()?)
}
#[cfg(target_os = "macos")]
pub(crate) fn dead_callback_origin(
    record: &journal::LaunchRecord,
) -> Result<std::sync::Arc<LaunchOrigin>> {
    macos_recovery::dead_callback_origin(record)
}
#[cfg(target_os = "linux")]
pub(crate) fn revoke_record(record: &journal::LaunchRecord) -> Result<()> {
    record.legacy_ready()?;
    if !record.revoked {
        return Err(Error::Transition);
    }
    linux_control::revoke_origin(record.origin())
}
#[cfg(target_os = "linux")]
pub(crate) fn cleanup_closed_record(record: &journal::LaunchRecord) -> Result<()> {
    record.legacy_ready()?;
    if !record.closed {
        return Err(Error::Transition);
    }
    // Resource-only retry: never kill, re-create, authorize or alter a business
    // fact. Missing/replaced/undelegated objects remain a maintenance concern.
    linux_control::confirm_origin(record.origin())?.remove_empty()
}

/// Produced only after a new authorization event has committed. It cannot be
/// deserialized or reconstructed from an event following an uncertain commit.
pub struct LaunchPermit {
    ready: Ready,
    request_hash: String,
}
impl LaunchPermit {
    pub fn ready(&self) -> &Ready {
        &self.ready
    }
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn validate_mac_request(
        &self,
        request: &macos_model::RequestMetadata,
    ) -> Result<()> {
        request.validate()?;
        let Container::MacosHvf { profile_sha256, .. } = &self.ready.container else {
            return Err(Error::Corrupt);
        };
        if self.ready.protocol != macos_model::EXECUTOR
            || self.ready.nonce != request.nonce
            || profile_sha256 != &request.profile_sha256
            || self.request_hash != request.fingerprint()?
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn validate_payload(&self, payload: &Authorization) -> Result<()> {
        payload.validate(&self.ready.nonce)?;
        if payload.protocol != self.ready.protocol
            || request_hash(&payload.runtime, &payload.workspace, &payload.references)?
                != self.request_hash
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

pub(crate) fn request_hash(
    runtime: &Runtime,
    workspace: &std::path::Path,
    references: &BTreeMap<String, String>,
) -> Result<String> {
    Ok(crate::event::digest(
        crate::event::canonical_encode(&(runtime, workspace, references))?.as_bytes(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub protocol: String,
    pub nonce: String,
    pub pid: u32,
    pub creation: String,
    pub container: Container,
    pub credential: Credential,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case", deny_unknown_fields)]
pub enum Container {
    WindowsJob {
        name: String,
    },
    UnixGroup {
        group: u32,
    },
    LinuxCgroup {
        root: LinuxRoot,
        group: LinuxIdentity,
        name: String,
    },
    MacosHvf {
        profile_sha256: String,
        witness: macos_model::Birth,
        credential: macos_model::Object,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case", deny_unknown_fields)]
pub enum Credential {
    Windows {
        volume: u32,
        index: u64,
    },
    Unix {
        device: u64,
        inode: u64,
    },
    Linux {
        device: u64,
        inode: u64,
        changed_ns: u64,
    },
    Macos {
        device: u64,
        inode: u64,
    },
}

/// Secret-bearing data has neither Debug nor Clone. Only private IPC carries it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub protocol: String,
    pub nonce: String,
    pub runtime: Runtime,
    pub workspace: PathBuf,
    pub references: BTreeMap<String, String>,
    pub values: BTreeMap<String, String>,
}
impl Drop for Authorization {
    fn drop(&mut self) {
        for value in self.values.values_mut() {
            value.zeroize();
        }
    }
}
impl Authorization {
    pub fn validate(&self, nonce: &str) -> Result<()> {
        if !known_protocol(&self.protocol)
            || self.nonce != nonce
            || !valid_nonce(nonce)
            || !self.workspace.is_absolute()
            || self.runtime.command.trim().is_empty()
            || self.runtime.command.contains('\0')
            || self.runtime.args.iter().any(|a| a.contains('\0'))
            || self.values.is_empty()
            || self.values.len() > 64
            || self.references.keys().ne(self.values.keys())
            || self
                .references
                .values()
                .any(|reference| !valid_nonce(reference))
        {
            return Err(Error::Corrupt);
        }
        crate::vault::bindings::validate_allowlist(&self.runtime.secret_env_allowlist)?;
        let names: Vec<_> = self.values.keys().cloned().collect();
        crate::vault::bindings::validate_allowlist(&names)?;
        if self.values.iter().any(|(name, value)| {
            !self.runtime.secret_env_allowlist.contains(name)
                || value.contains('\0')
                || value.chars().count() < 8
                || value.len() > 16 * 1024
        }) {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
pub(crate) fn valid_nonce(nonce: &str) -> bool {
    uuid::Uuid::parse_str(nonce).is_ok_and(|id| id.to_string() == nonce)
}

/// Length-prefix framing never accepts an unbounded allocation from a peer.
pub fn read_frame<T: serde::de::DeserializeOwned>(reader: &mut impl Read) -> Result<T> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).map_err(|_| Error::Storage)?;
    let size = u32::from_le_bytes(header) as usize;
    if size == 0 || size > FRAME_BYTES {
        return Err(Error::Corrupt);
    }
    let mut bytes = Zeroizing::new(vec![0; size]);
    reader.read_exact(&mut bytes).map_err(|_| Error::Storage)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Corrupt)
}
pub fn write_frame(writer: &mut impl Write, value: &impl Serialize) -> Result<()> {
    // A bounded writer avoids allocating an oversized JSON frame first.
    struct Frame(Zeroizing<Vec<u8>>);
    impl Write for Frame {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self
                .0
                .len()
                .checked_add(bytes.len())
                .is_none_or(|len| len > FRAME_BYTES)
            {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut frame = Frame(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut frame, value).map_err(|_| Error::Corrupt)?;
    let size = u32::try_from(frame.0.len()).map_err(|_| Error::Corrupt)?;
    writer
        .write_all(&size.to_le_bytes())
        .and_then(|_| writer.write_all(&frame.0))
        .and_then(|_| writer.flush())
        .map_err(|_| Error::Storage)
}

/// Internal executable entry. It never prints a secret or a diagnostic payload.
#[cfg(target_os = "macos")]
pub fn launcher_main() -> std::process::ExitCode {
    macos_launch::entry()
}
#[cfg(not(target_os = "macos"))]
pub fn launcher_main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let parsed = (|| {
        let first = args.next()?;
        let plain = first.to_str()? == "--plain";
        let nonce_flag = if plain { args.next()? } else { first };
        if nonce_flag.to_str()? != "--nonce" {
            return None;
        }
        let nonce = args.next()?.into_string().ok()?;
        if args.next()?.to_str()? != "--parent" {
            return None;
        }
        let parent = args.next()?.to_str()?.parse::<u32>().ok()?;
        if args.next().is_some() || !valid_nonce(&nonce) || parent == 0 {
            return None;
        }
        Some((nonce, parent, plain))
    })();
    let Some((nonce, parent, plain)) = parsed else {
        return std::process::ExitCode::FAILURE;
    };
    #[cfg(windows)]
    let result = if plain {
        #[cfg(feature = "integration")]
        {
            windows::run_plain(&nonce, parent)
        }
        #[cfg(not(feature = "integration"))]
        {
            Err(Error::Configuration)
        }
    } else {
        windows::run(&nonce, parent)
    };
    #[cfg(target_os = "linux")]
    let result = if plain {
        #[cfg(feature = "integration")]
        {
            plain_linux::run(&nonce, parent)
        }
        #[cfg(not(feature = "integration"))]
        {
            Err(Error::Configuration)
        }
    } else {
        linux::run(&nonce, parent)
    };
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let result: Result<()> = {
        let _ = (nonce, parent, plain);
        Err(Error::Configuration)
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}
