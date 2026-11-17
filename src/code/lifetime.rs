//! An empty, kernel-readonly reference held from before start COMMIT through
//! process exit. Missing, replaced or inaccessible evidence never means exited.
use crate::{Error, Result, event};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case", deny_unknown_fields)]
enum FileIdentity {
    Windows { volume: u32, index: u64 },
    Unix { device: u64, inode: u64 },
}
/// Protected machine evidence; contains neither a host path nor business data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    path_hash: String,
    file: FileIdentity,
}
impl Identity {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.path_hash.len() != 64
            || !self
                .path_hash
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
pub(crate) struct Guard {
    pub(crate) file: File,
    pub(crate) identity: Identity,
}
impl Guard {
    pub(crate) fn inherited(&self) -> Result<File> {
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            let descriptor =
                unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            if descriptor < 0 {
                return Err(Error::Storage);
            }
            Ok(unsafe { File::from_raw_fd(descriptor) })
        }
        #[cfg(not(unix))]
        self.file.try_clone().map_err(|_| Error::Storage)
    }
}
fn path_hash(path: &Path) -> String {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let bytes = path
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        event::digest(&bytes)
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        event::digest(path.as_os_str().as_bytes())
    }
    #[cfg(not(any(windows, unix)))]
    {
        event::digest(path.to_string_lossy().as_bytes())
    }
}
pub(crate) fn path(database: &Path, nonce: &str) -> Result<PathBuf> {
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(Error::Corrupt);
    }
    Ok(database
        .parent()
        .ok_or(Error::Storage)?
        .join(".acpflow-code-lifetimes")
        .join(format!("{}-{nonce}.lock", path_hash(database))))
}
fn regular(file: &File) -> Result<()> {
    let metadata = file.metadata().map_err(|_| Error::Storage)?;
    if !metadata.is_file() || metadata.len() != 0 {
        return Err(Error::Corrupt);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
fn identify(file: &File, path: &Path) -> Result<Identity> {
    regular(file)?;
    #[cfg(windows)]
    let identity = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(Error::Storage);
        }
        FileIdentity::Windows {
            volume: info.dwVolumeSerialNumber,
            index: u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
        }
    };
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        let info = file.metadata().map_err(|_| Error::Storage)?;
        FileIdentity::Unix {
            device: info.dev(),
            inode: info.ino(),
        }
    };
    #[cfg(not(any(windows, unix)))]
    return Err(Error::Storage);
    #[cfg(any(windows, unix))]
    Ok(Identity {
        path_hash: path_hash(path),
        file: identity,
    })
}
fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options
}
fn directory(path: &Path) -> Result<&Path> {
    let directory = path.parent().ok_or(Error::Storage)?;
    let metadata = std::fs::symlink_metadata(directory).map_err(|_| Error::Storage)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || directory.canonicalize().map_err(|_| Error::Storage)? != directory
    {
        return Err(Error::Storage);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(Error::Storage);
        }
    }
    Ok(directory)
}
/// Returns None only for an explicit sharing/lock conflict. All other errors
/// fail closed, including absence, permissions, symlinks and wrong identity.
fn try_open(path: &Path) -> Result<Option<File>> {
    let file = match options().open(path) {
        Ok(file) => file,
        #[cfg(windows)]
        Err(error) if error.raw_os_error() == Some(32) => return Ok(None),
        Err(_) => return Err(Error::Storage),
    };
    regular(&file)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return if std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK) {
                Ok(None)
            } else {
                Err(Error::Storage)
            };
        }
    }
    Ok(Some(file))
}
pub(crate) fn create(path: &Path) -> Result<Guard> {
    let directory = path.parent().ok_or(Error::Storage)?;
    #[cfg(unix)]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(directory) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(Error::Storage),
    }
    self::directory(path)?;
    let mut create = OpenOptions::new();
    create.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        create.share_mode(0);
    }
    let created = create.open(path).map_err(|_| Error::Storage)?;
    // Persist the empty inode before DB can claim this evidence exists. No
    // writable reference is ever inherited by the worker.
    created.sync_all().map_err(|_| Error::Storage)?;
    let expected = identify(&created, path)?;
    drop(created);
    let file = try_open(path)?.ok_or(Error::Storage)?;
    if identify(&file, path)? != expected {
        return Err(Error::Corrupt);
    }
    #[cfg(unix)]
    {
        File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(|_| Error::Storage)?;
    }
    Ok(Guard {
        file,
        identity: expected,
    })
}
pub(crate) fn confirm(path: &Path, expected: &Identity) -> Result<Guard> {
    expected.validate()?;
    if expected.path_hash != path_hash(path) {
        return Err(Error::Corrupt);
    }
    // Parent driver lock prevents another live creator for this flow; the old
    // creator held the same object before COMMIT and through native creation.
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        // Revalidate on recovery, not only when initially creating evidence.
        // A junction back to the original directory preserves file ID, but
        // must not authorize a close before a later create rejects that alias.
        directory(path)?;
        if let Some(file) = try_open(path)? {
            if identify(&file, path)? != *expected {
                return Err(Error::Corrupt);
            }
            return Ok(Guard {
                file,
                identity: expected.clone(),
            });
        }
        if Instant::now() >= until {
            return Err(Error::Code(super::CodeError::Worker));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn readonly_reference_survives_parent_guard_and_only_last_close_releases() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("state.db");
        File::create(&database).unwrap();
        let database = database.canonicalize().unwrap();
        let path = path(&database, "00000000000000000000000000000001").unwrap();
        let guard = create(&path).unwrap();
        let identity = guard.identity.clone();
        let mut inherited = guard.inherited().unwrap();
        assert!(inherited.write_all(b"no").is_err());
        assert!(try_open(&path).unwrap().is_none());
        drop(guard);
        assert!(try_open(&path).unwrap().is_none());
        drop(inherited);
        let recovered = confirm(&path, &identity).unwrap();
        assert_eq!(recovered.file.metadata().unwrap().len(), 0);
    }

    #[test]
    fn missing_or_replaced_evidence_is_rejected_without_recreation() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("state.db");
        File::create(&database).unwrap();
        let database = database.canonicalize().unwrap();
        let first = path(&database, "00000000000000000000000000000001").unwrap();
        let second = path(&database, "00000000000000000000000000000002").unwrap();
        let guard = create(&first).unwrap();
        let identity = guard.identity.clone();
        let replacement = create(&second).unwrap();
        assert_ne!(replacement.identity.file, identity.file);
        drop(guard);
        drop(replacement);
        std::fs::remove_file(&first).unwrap();
        assert!(confirm(&first, &identity).is_err());
        assert!(!first.exists());
        std::fs::rename(second, &first).unwrap();
        assert!(confirm(&first, &identity).is_err());
        assert!(first.exists());
    }
}
