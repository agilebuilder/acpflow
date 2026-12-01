//! Fixed image metadata, parsed before any Grant/value or Runtime creation.
use crate::{
    Error, Result,
    definition::Runtime,
    macos_model::{self, Network},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::File, io::Read, path::Path};
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    pub executable: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub guest_abi: String,
    pub protocol: String,
    pub bootstrap: Asset,
    pub command: String,
    pub args: Vec<String>,
    pub allowed_env: Vec<String>,
    pub network: Network,
    pub files: Vec<Asset>,
}
/// POSIX lexical rules are platform-independent, matching the host profile;
/// do not let Windows Path components reinterpret a guest backslash filename.
pub fn absolute(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\0')
        && (path == "/"
            || path[1..]
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != ".."))
        && path.chars().count() <= 4096
}
impl Asset {
    fn validate(&self) -> Result<()> {
        if absolute(&self.path)
            && (self.bytes > 0 || !self.executable)
            && self.bytes <= 2 * 1024 * 1024 * 1024
            && macos_model::valid_digest(&self.sha256)
        {
            Ok(())
        } else {
            Err(Error::Configuration)
        }
    }
}
/// Dependency order from the fixed guest kernel's verified module closure.
/// Neither Grant nor Runtime arguments may select a module path or parameters.
pub const NETWORK_MODULE_PATHS: [&str; 3] = [
    "/usr/lib/acpflow-network/failover.ko",
    "/usr/lib/acpflow-network/net_failover.ko",
    "/usr/lib/acpflow-network/virtio_net.ko",
];
impl Manifest {
    pub fn network_modules(&self) -> Result<Vec<&Asset>> {
        self.validate()?;
        if matches!(self.network, Network::None) {
            return Ok(Vec::new());
        }
        NETWORK_MODULE_PATHS
            .iter()
            .map(|path| {
                self.files
                    .iter()
                    .find(|asset| {
                        asset.path == *path
                            && !asset.executable
                            && asset.bytes > 0
                            && asset.bytes <= 16 * 1024 * 1024
                    })
                    .ok_or(Error::Configuration)
            })
            .collect()
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let this: Self = macos_model::parse_metadata(bytes)?;
        this.validate()?;
        Ok(this)
    }
    pub fn validate(&self) -> Result<()> {
        self.bootstrap.validate()?;
        if self.format != "acpflow.vm-guest-manifest/v1"
            || self.guest_abi != "linux-aarch64"
            || self.protocol != macos_model::GUEST_PROTOCOL
            || !self.bootstrap.executable
            || !absolute(&self.command)
            || self.args.len() > 256
            || self
                .args
                .iter()
                .any(|s| s.contains('\0') || s.chars().count() > 65536)
            || self.allowed_env.is_empty()
            || !self.allowed_env.windows(2).all(|n| n[0] < n[1])
            || self.files.is_empty()
            || self.files.len() > 65536
            || !self.files.windows(2).all(|f| f[0].path < f[1].path)
        {
            return Err(Error::Configuration);
        }
        crate::vault::bindings::validate_allowlist(&self.allowed_env)?;
        for file in &self.files {
            file.validate()?;
        }
        if !self
            .files
            .iter()
            .any(|f| f.path == self.command && f.executable)
            || self.files.iter().any(|f| f.path == self.bootstrap.path)
            || self
                .files
                .iter()
                .map(|f| &f.path)
                .collect::<BTreeSet<_>>()
                .len()
                != self.files.len()
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    pub fn matches_runtime(&self, runtime: &Runtime) -> Result<()> {
        if self.command != runtime.command
            || self.args != runtime.args
            || self.allowed_env != runtime.secret_env_allowlist
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    /// Every declared file must be regular and every path component real. Image
    /// preparation resolves dependencies into regular files rather than mutable
    /// loader search or guest-supplied links. No host filesystem is mounted here.
    #[cfg(target_os = "linux")]
    pub fn verify_closure(&self) -> Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        self.validate()?;
        for asset in std::iter::once(&self.bootstrap).chain(&self.files) {
            let mut current = std::path::PathBuf::from("/");
            for part in Path::new(&asset.path).components().skip(1) {
                current.push(part.as_os_str());
                let meta = std::fs::symlink_metadata(&current).map_err(|_| Error::Storage)?;
                if meta.file_type().is_symlink() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                    return Err(Error::Corrupt);
                }
            }
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&asset.path)
                .map_err(|_| Error::Storage)?;
            let before = file.metadata().map_err(|_| Error::Storage)?;
            if !before.is_file()
                || before.len() != asset.bytes
                || before.nlink() != 1
                || asset.executable && before.mode() & 0o111 == 0
            {
                return Err(Error::Corrupt);
            }
            let mut hash = Sha256::new();
            let mut buffer = [0u8; 64 * 1024];
            let mut count = 0u64;
            loop {
                let n = file.read(&mut buffer).map_err(|_| Error::Storage)?;
                if n == 0 {
                    break;
                }
                count = count.checked_add(n as u64).ok_or(Error::Corrupt)?;
                if count > asset.bytes {
                    return Err(Error::Corrupt);
                }
                hash.update(&buffer[..n]);
            }
            let after = file.metadata().map_err(|_| Error::Storage)?;
            if count != asset.bytes
                || format!("{:x}", hash.finalize()) != asset.sha256
                || before.dev() != after.dev()
                || before.ino() != after.ino()
                || before.len() != after.len()
                || before.mtime() != after.mtime()
                || before.mtime_nsec() != after.mtime_nsec()
            {
                return Err(Error::Corrupt);
            }
        }
        let actual = hash_file(Path::new("/proc/self/exe"))?;
        if actual != self.bootstrap.sha256 {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
/// No secret data enters this helper: only the fixed bootstrap/manifest files.
pub fn hash_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|_| Error::Storage)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer).map_err(|_| Error::Storage)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}
