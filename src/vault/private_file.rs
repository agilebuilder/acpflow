//! Owner-only, bounded vault files. No operation exposes a path in its errors.
use super::crypto::{self, Result, Unavailable};
use std::{
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
};

#[cfg(unix)]
#[path = "private_file_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "private_file_windows.rs"]
mod platform;

pub const MAX_BYTES: usize = 64 * 1024;

fn temporary_name() -> Result<std::ffi::OsString> {
    // Unlike Uuid::new_v4, the entropy path returns an error instead of panicking.
    let random = crypto::salt()?;
    Ok(format!(".vault-{}.tmp", uuid::Uuid::from_bytes(random).simple()).into())
}

/// An anchored, already private directory and one leaf name. Creating this
/// capability does not create or unlock a keyring and does not touch SQLite.
pub struct PrivateFile {
    directory: platform::Directory,
    name: std::ffi::OsString,
}

fn checked_namespace(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || path.file_name().is_none()
    {
        return Err(Unavailable);
    }
    #[cfg(windows)]
    {
        // Alternate streams and device paths are not vault file namespaces.
        let text = path.to_str().ok_or(Unavailable)?;
        if text.starts_with(r"\\") || text.get(2..).is_none_or(|s| s.contains(':')) {
            return Err(Unavailable);
        }
        for component in path.components() {
            if let Component::Normal(name) = component {
                let name = name.to_str().ok_or(Unavailable)?;
                let stem = name.split('.').next().unwrap_or("").to_uppercase();
                if name.ends_with(['.', ' '])
                    || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                    || ["COM", "LPT"].iter().any(|p| {
                        stem.strip_prefix(p).is_some_and(|s| {
                            s.len() == 1 && matches!(s.as_bytes()[0], b'1'..=b'9')
                                || matches!(s, "¹" | "²" | "³")
                        })
                    })
                {
                    return Err(Unavailable);
                }
            }
        }
    }
    // Rebuild parsed components before the native handle/path comparison.
    Ok(path.components().collect())
}

fn checked(path: &Path) -> Result<PathBuf> {
    let path = checked_namespace(path)?;
    for ancestor in path.parent().ok_or(Unavailable)?.ancestors() {
        match std::fs::symlink_metadata(ancestor.join(".git")) {
            Ok(_) => return Err(Unavailable),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(Unavailable),
        }
    }
    Ok(path)
}

impl PrivateFile {
    /// The parent must already be owner-only. Use `create_directory` to make a
    /// new private parent; inherited or permissive directories are not repaired.
    pub fn new(path: &Path) -> Result<Self> {
        let path = checked(path)?;
        Ok(Self {
            directory: platform::Directory::open(path.parent().ok_or(Unavailable)?, true)?,
            name: path.file_name().ok_or(Unavailable)?.to_owned(),
        })
    }

    /// Create exactly one directory, with private permissions from creation.
    /// Its existing ancestors must be real directories, never links/reparse points.
    pub fn create_directory(path: &Path) -> Result<()> {
        let path = checked(path)?;
        platform::Directory::open(path.parent().ok_or(Unavailable)?, false)?
            .create_directory(path.file_name().ok_or(Unavailable)?)
    }
    pub fn read(&self) -> Result<Vec<u8>> {
        self.read_if_exists()?.ok_or(Unavailable)
    }

    /// Absence is distinct from unsafe metadata, access failures and I/O errors.
    /// Callers must never turn an Err into a business-level missing-secret result.
    pub fn read_if_exists(&self) -> Result<Option<Vec<u8>>> {
        let Some(file) = self.directory.open_optional(&self.name)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Unavailable)?;
        if bytes.len() > MAX_BYTES {
            return Err(Unavailable);
        }
        Ok(Some(bytes))
    }

    /// The lock file is permanent: unlinking it could split the lock namespace.
    /// The guard must outlive every file/DB operation of the caller's transaction.
    pub fn lock(&self) -> Result<OperationLock<'_>> {
        let mut name = self.name.clone();
        name.push(".lock");
        let file = self.directory.open_file(&name, true)?;
        if file.metadata().map_err(|_| Unavailable)?.len() != 0 {
            return Err(Unavailable);
        }
        fs2::FileExt::lock_exclusive(&file).map_err(|_| Unavailable)?;
        Ok(OperationLock { file, owner: self })
    }

    pub(crate) fn try_lock(&self) -> std::result::Result<OperationLock<'_>, NamespaceError> {
        let mut name = self.name.clone();
        name.push(".lock");
        let file = self.directory.open_file(&name, true)?;
        if file.metadata().map_err(|_| Unavailable)?.len() != 0 {
            return Err(Unavailable.into());
        }
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(OperationLock { file, owner: self }),
            Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                Err(NamespaceError::Busy)
            }
            Err(_) => Err(NamespaceError::Unavailable),
        }
    }

    /// Caller holds the operation lock. A failed post-rename sync is an error
    /// even though the new file may already be visible; callers must reconcile.
    pub fn write(&self, bytes: &[u8], replace: bool, lock: &OperationLock<'_>) -> Result<()> {
        if bytes.len() > MAX_BYTES || !std::ptr::eq(lock.owner, self) {
            return Err(Unavailable);
        }
        self.directory.write(&self.name, bytes, replace)
    }
    /// Internal SQLite-backup destination only. Pin a newly created protected
    /// empty file before SQLite grows it; ordinary key reads/writes stay bounded.
    #[cfg(feature = "integration")]
    pub(crate) fn pin_empty_database(&self, lock: &OperationLock<'_>) -> Result<File> {
        if !std::ptr::eq(lock.owner, self) {
            return Err(Unavailable);
        }
        let file = self.directory.open_file(&self.name, false)?;
        if file.metadata().map_err(|_| Unavailable)?.len() != 0 {
            return Err(Unavailable);
        }
        Ok(file)
    }
}

/// Empty process-lifetime metadata, not a key-file capability. Workflow DBs may
/// live in repositories. This interface accepts no bytes and only returns
/// readonly handles; Vault PrivateFile continues to reject repository paths.
#[cfg(windows)]
pub(crate) struct ProcessCredential {
    directory: platform::Directory,
    name: std::ffi::OsString,
}

#[cfg(windows)]
impl ProcessCredential {
    fn open(path: &Path) -> Result<Self> {
        let path = checked_namespace(path)?;
        Ok(Self {
            directory: platform::Directory::open(path.parent().ok_or(Unavailable)?, true)?,
            name: path.file_name().ok_or(Unavailable)?.to_owned(),
        })
    }

    pub(crate) fn create(path: &Path) -> Result<(File, Vec<File>)> {
        let path = checked_namespace(path)?;
        let parent = path.parent().ok_or(Unavailable)?;
        // Exact AlreadyExists is followed by the same native owner/alias/ACL
        // checks and sync. Fan-out may concurrently create the shared home.
        platform::Directory::open(parent.parent().ok_or(Unavailable)?, false)?
            .ensure_child(parent.file_name().ok_or(Unavailable)?)?;
        let namespace = Self::open(&path)?;
        namespace.directory.write(&namespace.name, &[], false)?;
        let file = namespace
            .directory
            .open_optional(&namespace.name)?
            .ok_or(Unavailable)?;
        namespace.readonly(file)
    }

    pub(crate) fn vacant(path: &Path) -> Result<Option<(File, Vec<File>)>> {
        let namespace = Self::open(path)?;
        let Some(file) = namespace.directory.exclusive_readonly(&namespace.name)? else {
            return Ok(None);
        };
        namespace.readonly(file).map(Some)
    }

    fn readonly(&self, file: File) -> Result<(File, Vec<File>)> {
        if file.metadata().map_err(|_| Unavailable)?.len() != 0 {
            return Err(Unavailable);
        }
        Ok((file, self.directory.hold()?))
    }
}

pub struct OperationLock<'a> {
    file: File,
    owner: &'a PrivateFile,
}

/// Internal metadata locks use a fixed OS-user namespace, not a key-file path.
/// This capability intentionally provides no read/write API for secret bytes.
pub(crate) struct NamespaceLock {
    file: File,
    _directory: platform::Directory,
}
pub(crate) enum NamespaceError {
    Busy,
    Unavailable,
}
impl From<Unavailable> for NamespaceError {
    fn from(_: Unavailable) -> Self {
        Self::Unavailable
    }
}
impl NamespaceLock {
    pub(crate) fn acquire(home: &Path, leaf: &str) -> std::result::Result<Self, NamespaceError> {
        if !home.is_absolute()
            || home.components().any(|c| matches!(c, Component::ParentDir))
            || leaf.is_empty()
            || leaf.len() > 128
            || !leaf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(Unavailable.into());
        }
        let directory = platform::Directory::open(home, false)?
            .ensure_child(std::ffi::OsStr::new(".acpflow-vault-locks"))?;
        let file = directory.open_file(std::ffi::OsStr::new(leaf), true)?;
        if file.metadata().map_err(|_| Unavailable)?.len() != 0 {
            return Err(Unavailable.into());
        }
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => (),
            Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                return Err(NamespaceError::Busy);
            }
            Err(_) => return Err(NamespaceError::Unavailable),
        }
        Ok(Self {
            file,
            _directory: directory,
        })
    }
}
impl Drop for NamespaceLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}
impl Drop for OperationLock<'_> {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// Keep an owner-only native descriptor alive for the complete creation call.
#[cfg(windows)]
pub(crate) fn with_owner_security<T>(
    access: u32,
    create: impl FnOnce(&windows_sys::Win32::Security::SECURITY_ATTRIBUTES) -> crate::Result<T>,
) -> crate::Result<T> {
    platform::with_owner_security(access, create)
}
