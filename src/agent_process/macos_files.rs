//! Trusted deployment file loading only. Hashes are not signatures or execution
//! permits. Native code-closure/signature and live VM checks remain mandatory.
use super::macos_model::{Asset, CONFIG_BYTES, ProfileSet, Qualification, RuntimeProfile};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{File, Metadata},
    io::{Read, Seek, SeekFrom},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

#[cfg(test)]
std::thread_local! {
    static STATIC_WORK: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}
#[cfg(test)]
pub(super) fn reset_static_work() {
    STATIC_WORK.with(|count| count.set((0, 0)));
}
#[cfg(test)]
pub(super) fn static_work() -> (u64, u64) {
    STATIC_WORK.with(std::cell::Cell::get)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    size: u64,
    mode: u32,
    uid: u32,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}
fn identity(m: &Metadata) -> Identity {
    Identity {
        dev: m.dev(),
        ino: m.ino(),
        size: m.size(),
        mode: m.mode(),
        uid: m.uid(),
        mtime: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        ctime: m.ctime(),
        ctime_nsec: m.ctime_nsec(),
    }
}
fn owned(m: &Metadata) -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || (m.uid() != 0 && m.uid() != uid) || m.mode() & 0o22 != 0 {
        Err(Error::Configuration)
    } else {
        Ok(())
    }
}
fn opened(fd: RawFd) -> Result<File> {
    if fd < 0 {
        Err(Error::Configuration)
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn checked_directory(f: &File) -> Result<()> {
    let m = f.metadata().map_err(|_| Error::Configuration)?;
    owned(&m)?;
    if m.is_dir() {
        Ok(())
    } else {
        Err(Error::Configuration)
    }
}
fn secure_open(path: &Path) -> Result<File> {
    secure_open_owned(path, false)
}
fn secure_open_owned(path: &Path, system: bool) -> Result<File> {
    secure_path(path, system, false)
}
pub(super) fn secure_directory(path: &Path) -> Result<File> {
    secure_path(path, false, true)
}
fn secure_path(path: &Path, system: bool, directory: bool) -> Result<File> {
    let text = path.to_str().ok_or(Error::Configuration)?;
    if !path.is_absolute()
        || text.starts_with("//")
        || text.contains('\0')
        || text == "/"
        || text[1..]
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(Error::Configuration);
    }
    let mut current = opened(unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    })?;
    checked_directory(&current)?;
    if system && current.metadata().map_err(|_| Error::Configuration)?.uid() != 0 {
        return Err(Error::Configuration);
    }
    let parts: Vec<_> = path.components().collect();
    for (index, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            if matches!(part, Component::RootDir) {
                continue;
            }
            return Err(Error::Configuration);
        };
        let name = CString::new(name.as_bytes()).map_err(|_| Error::Configuration)?;
        let last = index == parts.len() - 1;
        let flags = libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if last && !directory {
                0
            } else {
                libc::O_DIRECTORY
            };
        current = opened(unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) })?;
        if !last {
            checked_directory(&current)?;
            if system && current.metadata().map_err(|_| Error::Configuration)?.uid() != 0 {
                return Err(Error::Configuration);
            }
        }
    }
    let m = current.metadata().map_err(|_| Error::Configuration)?;
    owned(&m)?;
    if (if directory { !m.is_dir() } else { !m.is_file() })
        || m.ino() == 0
        || (system && (m.uid() != 0 || (!directory && m.nlink() != 1)))
    {
        return Err(Error::Configuration);
    }
    Ok(current)
}
fn hash(file: &mut File, expected: &Asset) -> Result<Identity> {
    #[cfg(test)]
    STATIC_WORK.with(|count| {
        let (hashes, signatures) = count.get();
        count.set((hashes + 1, signatures));
    });
    let before = file.metadata().map_err(|_| Error::Configuration)?;
    owned(&before)?;
    if !before.is_file() || before.len() != expected.bytes {
        return Err(Error::Configuration);
    }
    let id = identity(&before);
    file.seek(SeekFrom::Start(0))
        .map_err(|_| Error::Configuration)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut remaining = expected.bytes;
    while remaining > 0 {
        let take = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| Error::Configuration)?;
        let read = file
            .read(&mut buffer[..take])
            .map_err(|_| Error::Configuration)?;
        if read == 0 {
            return Err(Error::Configuration);
        }
        hasher.update(&buffer[..read]);
        remaining -= read as u64;
    }
    if file
        .read(&mut buffer[..1])
        .map_err(|_| Error::Configuration)?
        != 0
        || identity(&file.metadata().map_err(|_| Error::Configuration)?) != id
        || format!("{:x}", hasher.finalize()) != expected.sha256
    {
        return Err(Error::Configuration);
    }
    Ok(id)
}
struct OpenAsset {
    expected: Asset,
    id: Identity,
    file: File,
}
impl OpenAsset {
    fn open(expected: &Asset, executable: bool) -> Result<Self> {
        expected.validate()?;
        let mut file = secure_open(Path::new(&expected.path))?;
        let id = hash(&mut file, expected)?;
        if executable && id.mode & 0o111 == 0 {
            return Err(Error::Configuration);
        }
        Ok(Self {
            expected: expected.clone(),
            id,
            file,
        })
    }
    fn reauthenticate(&self) -> Result<()> {
        // Check both the retained object and the current path. Neither a replaced
        // inode with equal bytes nor changed bytes behind the old FD is accepted.
        let mut current = secure_open(Path::new(&self.expected.path))?;
        if identity(&self.file.metadata().map_err(|_| Error::Configuration)?) != self.id
            || hash(&mut current, &self.expected)? != self.id
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    /// Continuity of an already fully hashed object, under the trusted local
    /// filesystem timestamp/TCB contract. Never refresh the captured identity.
    fn verify_continuity(&self) -> Result<()> {
        let current = secure_open(Path::new(&self.expected.path))?;
        if identity(&self.file.metadata().map_err(|_| Error::Configuration)?) != self.id
            || identity(&current.metadata().map_err(|_| Error::Configuration)?) != self.id
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    fn read_small(&mut self) -> Result<Vec<u8>> {
        if self.expected.bytes > CONFIG_BYTES as u64 {
            return Err(Error::Configuration);
        }
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|_| Error::Configuration)?;
        let mut bytes = Vec::new();
        (&mut self.file)
            .take((CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Configuration)?;
        if bytes.len() as u64 != self.expected.bytes {
            return Err(Error::Configuration);
        }
        self.reauthenticate()?;
        Ok(bytes)
    }
}
/// Retained identity of the fixed Apple-owned exec intermediary. This is only
/// static evidence: callers must still prove the original process birth, UID
/// and OFD before treating its UUID as a permitted preparation state.
/// It cannot authorize a VM or replace the final VMM/GuestReady checks.
pub struct SystemExec {
    asset: OpenAsset,
    image_uuid: String,
}
impl SystemExec {
    pub fn sandbox_exec() -> Result<Self> {
        let path = "/usr/bin/sandbox-exec";
        let mut file = secure_open_owned(Path::new(path), true)?;
        let before = identity(&file.metadata().map_err(|_| Error::Configuration)?);
        if before.size == 0 || before.size > 16 * 1024 * 1024 || before.mode & 0o111 == 0 {
            return Err(Error::Configuration);
        }
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 65536];
        let mut remaining = before.size;
        while remaining > 0 {
            let count = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| Error::Configuration)?;
            let read = file
                .read(&mut buffer[..count])
                .map_err(|_| Error::Configuration)?;
            if read == 0 {
                return Err(Error::Configuration);
            }
            digest.update(&buffer[..read]);
            remaining -= read as u64;
        }
        if file
            .read(&mut buffer[..1])
            .map_err(|_| Error::Configuration)?
            != 0
            || identity(&file.metadata().map_err(|_| Error::Configuration)?) != before
        {
            return Err(Error::Configuration);
        }
        let expected = Asset {
            path: path.into(),
            bytes: before.size,
            sha256: format!("{:x}", digest.finalize()),
        };
        let id = hash(&mut file, &expected)?;
        if id != before {
            return Err(Error::Configuration);
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|_| Error::Configuration)?;
        let image = super::macos_image::read(&mut file, expected.bytes, |name| {
            let dependency = dependency_path(name, Path::new(path), Path::new(path))?;
            if dependency.starts_with("/usr/lib") || dependency.starts_with("/System/Library") {
                Ok(())
            } else {
                Err(Error::Configuration)
            }
        })?;
        let image_uuid = image.uuid.ok_or(Error::Configuration)?;
        if image.file_type != 2 || image_uuid.bytes().all(|byte| byte == b'0') {
            return Err(Error::Configuration);
        }
        let result = Self {
            asset: OpenAsset { expected, id, file },
            image_uuid,
        };
        result.reauthenticate()?;
        Ok(result)
    }
    pub fn image_uuid(&self) -> &str {
        &self.image_uuid
    }
    /// Check the retained object, the protected current path and Apple anchor.
    pub fn reauthenticate(&self) -> Result<()> {
        let mut current = secure_open_owned(Path::new(&self.asset.expected.path), true)?;
        let held = self
            .asset
            .file
            .metadata()
            .map_err(|_| Error::Configuration)?;
        if held.uid() != 0
            || held.nlink() != 1
            || identity(&held) != self.asset.id
            || hash(&mut current, &self.asset.expected)? != self.asset.id
        {
            return Err(Error::Configuration);
        }
        verify_signature_requirement(&self.asset.expected.path, Some("anchor apple"))?;
        self.asset.reauthenticate()?;
        // Re-open the entire root-owned chain after the path-based verifier.
        let mut current = secure_open_owned(Path::new(&self.asset.expected.path), true)?;
        if hash(&mut current, &self.asset.expected)? != self.asset.id {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}

/// Retained public files and static code checks. This type cannot spawn,
/// resolve keys, create a LaunchPermit or attest live VM capability.
pub struct DeploymentFiles {
    profiles: ProfileSet,
    config_path: String,
    config_id: Identity,
    config: File,
    assets: BTreeMap<String, OpenAsset>,
}
/// Validated on-disk code identity only, never permission to launch or use keys.
pub struct CodeIdentity {
    pub profile_sha256: String,
    pub image_uuid: String,
}

/// A vm-check candidate snapshot with no production qualification or permit.
pub struct CheckFiles {
    profiles: super::macos_model::CheckCandidateSet,
    config_path: String,
    config_id: Identity,
    config: File,
    assets: BTreeMap<String, OpenAsset>,
}
impl CheckFiles {
    pub fn load(path: &Path) -> Result<Self> {
        let mut config = secure_open(path)?;
        let before = identity(&config.metadata().map_err(|_| Error::Configuration)?);
        if before.size == 0 || before.size > CONFIG_BYTES as u64 {
            return Err(Error::Configuration);
        }
        let mut bytes = Vec::new();
        (&mut config)
            .take((CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Configuration)?;
        if bytes.len() as u64 != before.size
            || identity(&config.metadata().map_err(|_| Error::Configuration)?) != before
        {
            return Err(Error::Configuration);
        }
        let profiles = super::macos_model::CheckCandidateSet::parse(&bytes)?;
        let mut assets = BTreeMap::<String, OpenAsset>::new();
        for profile in profiles.runtimes.values() {
            for (asset, executable) in profile
                .code
                .iter()
                .map(|a| (a, a.path == profile.vmm.path))
                .chain([(&profile.kernel, false), (&profile.initramfs, false)])
                .chain(profile.qualification.iter().map(|a| (a, false)))
            {
                if let Some(previous) = assets.get(&asset.path) {
                    if previous.expected.sha256 != asset.sha256
                        || previous.expected.bytes != asset.bytes
                    {
                        return Err(Error::Configuration);
                    }
                    // A path declared executable must meet that constraint even
                    // if an earlier role opened this same object as data.
                    if executable && previous.id.mode & 0o111 == 0 {
                        return Err(Error::Configuration);
                    }
                } else {
                    assets.insert(asset.path.clone(), OpenAsset::open(asset, executable)?);
                }
            }
        }
        let result = Self {
            profiles,
            config_path: path.to_str().ok_or(Error::Configuration)?.into(),
            config_id: before,
            config,
            assets,
        };
        result.reauthenticate()?;
        Ok(result)
    }
    pub fn profile(&self, runtime: &str) -> Result<&super::macos_model::CheckCandidateProfile> {
        self.profiles
            .runtimes
            .get(runtime)
            .ok_or(Error::Configuration)
    }
    pub fn configuration_path(&self) -> &Path {
        Path::new(&self.config_path)
    }
    pub fn reauthenticate(&self) -> Result<()> {
        let current = secure_open(Path::new(&self.config_path))?;
        if identity(&self.config.metadata().map_err(|_| Error::Configuration)?) != self.config_id
            || identity(&current.metadata().map_err(|_| Error::Configuration)?) != self.config_id
        {
            return Err(Error::Configuration);
        }
        for asset in self.assets.values() {
            asset.reauthenticate()?;
        }
        Ok(())
    }
    /// Only usable through a private proof created by full code validation.
    /// This does not hash, verify signatures, or establish a new snapshot.
    pub(super) fn verify_continuity(&self) -> Result<()> {
        let current = secure_open(Path::new(&self.config_path))?;
        if identity(&self.config.metadata().map_err(|_| Error::Configuration)?) != self.config_id
            || identity(&current.metadata().map_err(|_| Error::Configuration)?) != self.config_id
        {
            return Err(Error::Configuration);
        }
        for asset in self.assets.values() {
            asset.verify_continuity()?;
        }
        Ok(())
    }
    pub fn validate_code(&self, runtime: &str) -> Result<CodeIdentity> {
        self.reauthenticate()?;
        let core = self.profile(runtime)?.core();
        let image_uuid = inspect_code(&core, &self.assets)?;
        self.reauthenticate()?;
        Ok(CodeIdentity {
            profile_sha256: core.check_fingerprint()?,
            image_uuid,
        })
    }
}

fn dependency_path(name: &str, owner: &Path, executable: &Path) -> Result<PathBuf> {
    let (base, tail) = if let Some(tail) = name.strip_prefix("@loader_path/") {
        (Some(owner.parent().ok_or(Error::Configuration)?), tail)
    } else if let Some(tail) = name.strip_prefix("@executable_path/") {
        (Some(executable.parent().ok_or(Error::Configuration)?), tail)
    } else if let Some(tail) = name.strip_prefix('/') {
        (Some(Path::new("/")), tail)
    } else {
        return Err(Error::Configuration);
    };
    if tail
        .split('/')
        .any(|part| part.is_empty() || matches!(part, "." | ".."))
        || tail.contains('\\')
    {
        return Err(Error::Configuration);
    }
    let path = base.ok_or(Error::Configuration)?.join(tail);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(Error::Configuration);
    }
    Ok(path)
}

fn verify_signature(path: &str) -> Result<()> {
    verify_signature_requirement(path, None)
}
fn verify_signature_requirement(path: &str, requirement: Option<&str>) -> Result<()> {
    use std::{
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let mut command = Command::new("/usr/bin/codesign");
    command.args(["--verify", "--strict"]);
    if let Some(requirement) = requirement {
        command.arg(format!("-R={requirement}"));
    }
    let mut child = command
        .arg(path)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Configuration)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(Error::Configuration)
                };
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Configuration);
            }
        }
    }
}
impl DeploymentFiles {
    /// Continuity of the retained full production validation, not a new
    /// signature/hash pass and never an independent authorization capability.
    pub(super) fn verify_continuity(&self) -> Result<()> {
        let current = secure_open(Path::new(&self.config_path))?;
        if identity(&self.config.metadata().map_err(|_| Error::Configuration)?) != self.config_id
            || identity(&current.metadata().map_err(|_| Error::Configuration)?) != self.config_id
        {
            return Err(Error::Configuration);
        }
        for asset in self.assets.values() {
            asset.verify_continuity()?;
        }
        Ok(())
    }
    /// Capture public data before entering a Store transaction. Dispatch still
    /// independently authenticates its own retained deployment files.
    pub(crate) fn profile_snapshot(&self) -> Result<ProfileSet> {
        // load already hashed every retained asset. Preserve that exact
        // snapshot rather than hashing the same objects again to copy metadata.
        self.verify_continuity()?;
        Ok(self.profiles.clone())
    }
    pub(crate) fn configuration_path(&self) -> &Path {
        Path::new(&self.config_path)
    }
    pub fn load(path: &Path) -> Result<Self> {
        let mut config = secure_open(path)?;
        let before = identity(&config.metadata().map_err(|_| Error::Configuration)?);
        if before.size == 0 || before.size > CONFIG_BYTES as u64 {
            return Err(Error::Configuration);
        }
        let mut bytes = Vec::new();
        (&mut config)
            .take((CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Configuration)?;
        if bytes.len() as u64 != before.size
            || identity(&config.metadata().map_err(|_| Error::Configuration)?) != before
        {
            return Err(Error::Configuration);
        }
        let profiles = ProfileSet::parse(&bytes)?;
        let mut assets = BTreeMap::<String, OpenAsset>::new();
        for profile in profiles.runtimes.values() {
            for (asset, executable) in profile
                .code
                .iter()
                .map(|a| (a, a.path == profile.vmm.path))
                .chain([
                    (&profile.kernel, false),
                    (&profile.initramfs, false),
                    (&profile.qualification, false),
                ])
            {
                if let Some(old) = assets.get(&asset.path) {
                    if old.expected.sha256 != asset.sha256 || old.expected.bytes != asset.bytes {
                        return Err(Error::Configuration);
                    }
                    if executable && old.id.mode & 0o111 == 0 {
                        return Err(Error::Configuration);
                    }
                } else {
                    assets.insert(asset.path.clone(), OpenAsset::open(asset, executable)?);
                }
            }
            let receipt = assets
                .get_mut(&profile.qualification.path)
                .ok_or(Error::Configuration)?
                .read_small()?;
            let qualification: Qualification = super::macos_model::parse_metadata(&receipt)?;
            qualification.matches(&profile.core())?;
        }
        let result = Self {
            profiles,
            config_path: path.to_str().ok_or(Error::Configuration)?.into(),
            config_id: before,
            config,
            assets,
        };
        // OpenAsset::open fully authenticated each asset. Check that none of
        // those original objects changed while the remaining assets loaded.
        result.verify_continuity()?;
        Ok(result)
    }
    pub fn profile(&self, runtime: &str) -> Result<&RuntimeProfile> {
        self.profiles
            .runtimes
            .get(runtime)
            .ok_or(Error::Configuration)
    }
    /// Inspect every declared host image and dependency before resolving values.
    /// Re-check retained files and current paths after the system verifier too.
    pub fn validate_code(&self, runtime: &str) -> Result<CodeIdentity> {
        self.reauthenticate()?;
        let profile = self.profile(runtime)?;
        let image_uuid = inspect_code(&profile.core(), &self.assets)?;
        // This full validation still hashes every asset and verifies every
        // code signature. The final fence checks the same retained objects,
        // including changes made during a verifier call, without rehashing.
        self.verify_continuity()?;
        Ok(CodeIdentity {
            profile_sha256: profile.fingerprint()?,
            image_uuid,
        })
    }
    pub fn reauthenticate(&self) -> Result<()> {
        let current = secure_open(Path::new(&self.config_path))?;
        if identity(&self.config.metadata().map_err(|_| Error::Configuration)?) != self.config_id
            || identity(&current.metadata().map_err(|_| Error::Configuration)?) != self.config_id
        {
            return Err(Error::Configuration);
        }
        for asset in self.assets.values() {
            asset.reauthenticate()?;
        }
        Ok(())
    }
}

fn inspect_code(
    core: &super::macos_model::ProfileCore,
    assets: &BTreeMap<String, OpenAsset>,
) -> Result<String> {
    #[cfg(test)]
    STATIC_WORK.with(|count| {
        let (hashes, signatures) = count.get();
        count.set((hashes, signatures + 1));
    });
    core.validate()?;
    let executable = Path::new(&core.vmm.path);
    let declared: std::collections::BTreeSet<_> = core
        .code
        .iter()
        .map(|a| Path::new(&a.path))
        .chain(std::iter::once(executable))
        .collect();
    let mut image_uuid = None;
    for asset in std::iter::once(&core.vmm).chain(core.code.iter()) {
        let retained = assets.get(&asset.path).ok_or(Error::Configuration)?;
        let mut reader = secure_open(Path::new(&asset.path))?;
        if identity(&reader.metadata().map_err(|_| Error::Configuration)?) != retained.id {
            return Err(Error::Configuration);
        }
        let image = super::macos_image::read(&mut reader, asset.bytes, |name| {
            let path = dependency_path(name, Path::new(&asset.path), executable)?;
            if path.starts_with("/usr/lib") || path.starts_with("/System/Library") {
                // These roots belong to the sealed system volume/dyld cache;
                // non-system dependencies must be declared retained objects.
                Ok(())
            } else if declared.contains(path.as_path()) {
                Ok(())
            } else {
                Err(Error::Configuration)
            }
        })?;
        if asset.path == core.vmm.path {
            if image.file_type != 2 {
                return Err(Error::Configuration);
            }
            let uuid = image.uuid.ok_or(Error::Configuration)?;
            if uuid.bytes().all(|b| b == b'0') {
                return Err(Error::Configuration);
            }
            image_uuid = Some(uuid);
        } else if !matches!(image.file_type, 6 | 8) {
            return Err(Error::Configuration);
        }
        retained.verify_continuity()?;
        verify_signature(&asset.path)?;
    }
    image_uuid.ok_or(Error::Configuration)
}

#[cfg(test)]
#[path = "macos_files_independent_tests.rs"]
mod independent_snapshot_tests;

#[cfg(test)]
mod root_continuity_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fixture() -> (tempfile::TempDir, OpenAsset) {
        let parent = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        let directory = tempfile::tempdir_in(parent).unwrap();
        let path = directory.path().join("asset");
        std::fs::write(&path, b"original").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let asset = Asset {
            path: path.to_str().unwrap().into(),
            bytes: 8,
            sha256: format!("{:x}", Sha256::digest(b"original")),
        };
        let opened = OpenAsset::open(&asset, false).unwrap();
        (directory, opened)
    }

    #[test]
    fn root_continuity_accepts_original_and_never_refreshes_replacement() {
        let (directory, asset) = fixture();
        reset_static_work();
        asset.verify_continuity().unwrap();
        assert_eq!(static_work(), (0, 0));
        asset.reauthenticate().unwrap();
        assert_eq!(static_work(), (1, 0));
        let path = Path::new(&asset.expected.path);
        let retained = directory.path().join("retained");
        std::fs::rename(path, &retained).unwrap();
        std::fs::write(path, b"original").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(asset.verify_continuity().is_err());
        assert!(asset.verify_continuity().is_err());
        assert_eq!(asset.file.metadata().unwrap().ino(), asset.id.ino);
    }

    #[test]
    fn root_continuity_rejects_symlink_and_missing_even_with_retained_fd() {
        let (directory, asset) = fixture();
        let path = Path::new(&asset.expected.path);
        let retained = directory.path().join("retained");
        std::fs::rename(path, &retained).unwrap();
        assert!(asset.verify_continuity().is_err());
        symlink(&retained, path).unwrap();
        assert!(asset.verify_continuity().is_err());
    }

    #[test]
    fn root_continuity_rejects_permission_and_parent_changes() {
        let (directory, asset) = fixture();
        let path = Path::new(&asset.expected.path);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(asset.verify_continuity().is_err());
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(asset.verify_continuity().is_err());
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn root_continuity_rejects_changed_data_and_original_fd_metadata() {
        let (_directory, mut asset) = fixture();
        let path = Path::new(&asset.expected.path);
        std::fs::write(path, b"modified").unwrap();
        // Force a deterministic observable metadata change rather than depending
        // on two writes receiving different filesystem clock ticks.
        let changed_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(123456789);
        asset
            .file
            .set_times(std::fs::FileTimes::new().set_modified(changed_time))
            .unwrap();
        assert!(asset.verify_continuity().is_err());
        assert!(asset.reauthenticate().is_err());
        // A new proof requires full validation; it cannot adopt the new digest.
        asset.expected.sha256 = format!("{:x}", Sha256::digest(b"modified"));
        assert!(asset.verify_continuity().is_err());
    }
}
