//! Empty readonly lifetime references. These APIs accept no secret bytes and
//! permit workflow databases inside repositories; key-file rules are separate.
use super::{Credential, linux_fs, valid_nonce};
use crate::{Error, Result};
use std::{
    ffi::CString,
    fs::File,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

pub(crate) struct Guard {
    pub(crate) file: File,
    pub(super) path: PathBuf,
    _anchors: Vec<File>,
}
pub(super) fn identity(file: &File) -> Result<Credential> {
    let stat = file.metadata().map_err(|_| Error::Storage)?;
    if !stat.is_file()
        || stat.nlink() != 1
        || stat.len() != 0
        || stat.uid() != unsafe { libc::geteuid() }
        || stat.mode() & 0o7777 != 0o400
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE
            != libc::O_RDONLY
    {
        return Err(Error::Corrupt);
    }
    let seconds = u64::try_from(stat.ctime()).map_err(|_| Error::Corrupt)?;
    let nanos = u64::try_from(stat.ctime_nsec()).map_err(|_| Error::Corrupt)?;
    if nanos >= 1_000_000_000 {
        return Err(Error::Corrupt);
    }
    let changed_ns = seconds
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(nanos))
        .ok_or(Error::Corrupt)?;
    Ok(Credential::Linux {
        device: stat.dev(),
        inode: stat.ino(),
        changed_ns,
    })
}
fn namespace(path: &Path) -> Result<(File, Vec<File>)> {
    let (directory, anchors) = linux_fs::directory(path)?;
    let metadata = directory.metadata().map_err(|_| Error::Storage)?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != 0o700 {
        return Err(Error::Corrupt);
    }
    Ok((directory, anchors))
}
fn open(path: &Path, exclusive: bool) -> Result<Guard> {
    let (directory, mut anchors) = namespace(path.parent().ok_or(Error::Configuration)?)?;
    let file = linux_fs::open_at(
        &directory,
        path.file_name().ok_or(Error::Configuration)?,
        libc::O_RDONLY,
    )?;
    identity(&file)?;
    if unsafe {
        libc::flock(
            file.as_raw_fd(),
            (if exclusive {
                libc::LOCK_EX
            } else {
                libc::LOCK_SH
            }) | libc::LOCK_NB,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        return Err(if error.kind() == std::io::ErrorKind::WouldBlock {
            Error::Busy
        } else {
            Error::Storage
        });
    }
    anchors.push(directory);
    Ok(Guard {
        file,
        path: path.to_owned(),
        _anchors: anchors,
    })
}
pub(crate) fn create(database: &Path, nonce: &str) -> Result<Guard> {
    if !valid_nonce(nonce) || !database.is_absolute() {
        return Err(Error::Corrupt);
    }
    let database = database.canonicalize().map_err(|_| Error::Storage)?;
    let parent = database.parent().ok_or(Error::Configuration)?;
    let (directory, _anchors) = linux_fs::directory(parent)?;
    let home = CString::new(".acpflow-agent-lifetimes").map_err(|_| Error::Corrupt)?;
    if unsafe { libc::mkdirat(directory.as_raw_fd(), home.as_ptr(), 0o700) } != 0
        && std::io::Error::last_os_error().kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(Error::Storage);
    }
    let home_path = parent.join(".acpflow-agent-lifetimes");
    let (home, _home_anchors) = namespace(&home_path)?;
    let leaf = format!(
        "{}-{nonce}.cred",
        crate::event::digest(database.as_os_str().as_bytes())
    );
    let name = CString::new(leaf.as_bytes()).map_err(|_| Error::Configuration)?;
    let fd = unsafe {
        libc::openat(
            home.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o400,
        )
    };
    if fd < 0 {
        return Err(Error::Storage);
    }
    let created = unsafe { File::from_raw_fd(fd) };
    created.sync_all().map_err(|_| Error::Storage)?;
    drop(created);
    home.sync_all().map_err(|_| Error::Storage)?;
    directory.sync_all().map_err(|_| Error::Storage)?;
    open(&home_path.join(leaf), false)
}
pub(super) fn vacant_path(path: &Path, expected: &Credential) -> Result<Guard> {
    let guard = open(path, true)?;
    if &identity(&guard.file)? != expected {
        return Err(Error::Corrupt);
    }
    Ok(guard)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readonly_empty_reference_fences_vacancy_and_rejects_aliases() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("workflow.db");
        std::fs::write(&database, []).unwrap();
        let nonce = uuid::Uuid::new_v4().to_string();
        let guard = create(&database, &nonce).unwrap();
        let expected = identity(&guard.file).unwrap();
        let path = guard.path.clone();
        assert!(matches!(vacant_path(&path, &expected), Err(Error::Busy)));
        assert_eq!(
            unsafe { libc::write(guard.file.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            -1
        );
        drop(guard);
        let vacancy = vacant_path(&path, &expected).unwrap();
        drop(vacancy);
        let alias = path.with_extension("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(matches!(vacant_path(&path, &expected), Err(Error::Corrupt)));
    }
    #[test]
    fn metadata_replacement_and_symbolic_names_are_not_vacancy() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("workflow.db");
        std::fs::write(&database, []).unwrap();
        let guard = create(&database, &uuid::Uuid::new_v4().to_string()).unwrap();
        let expected = identity(&guard.file).unwrap();
        let path = guard.path.clone();
        drop(guard);
        let original = path.with_extension("original");
        std::fs::rename(&path, &original).unwrap();
        std::os::unix::fs::symlink(&original, &path).unwrap();
        assert!(vacant_path(&path, &expected).is_err());
    }
}
