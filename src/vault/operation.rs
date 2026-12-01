//! One OS-user lock namespace per vault, independent of keyring backup paths.
//! These guards coordinate operations; they do not authorize a database epoch.
//! Contention returns Busy immediately, never a business-level missing secret.
use crate::{Error, Result};
use std::{
    fs::File,
    path::{Path, PathBuf},
};

/// Hold this guard through the complete vault operation. Acquire it before a
/// key-file lock or a short SQLite transaction, outside State's store mutex.
pub struct OperationGuard {
    _lock: super::private_file::NamespaceLock,
    _database: Option<File>,
}

/// Existing-vault operations use its persisted UUID even when a keyring backup
/// is supplied from a different directory. No key-file location enters the key.
pub fn acquire_vault(vault_uuid: &str) -> Result<OperationGuard> {
    let uuid = uuid::Uuid::parse_str(vault_uuid).map_err(|_| Error::Corrupt)?;
    if uuid.is_nil() || uuid.to_string() != vault_uuid {
        return Err(Error::Corrupt);
    }
    acquire(&format!("vault-{uuid}.lock"), None)
}

/// Before vault_meta exists, serialize initialization by the opened DB's native
/// file identity. Hard-link and path aliases cannot split this initialization lock.
/// Store::open must already have created/migrated the database.
pub fn acquire_database(database: &Path) -> Result<OperationGuard> {
    let (identity, file) = database_identity(database)?;
    acquire(
        &format!("init-{}.lock", crate::event::digest(identity.as_bytes())),
        Some(file),
    )
}

fn acquire(name: &str, database: Option<File>) -> Result<OperationGuard> {
    let home = user_home()?;
    let lock =
        super::private_file::NamespaceLock::acquire(&home, name).map_err(|error| match error {
            super::private_file::NamespaceError::Busy => Error::Busy,
            super::private_file::NamespaceError::Unavailable => Error::Storage,
        })?;
    Ok(OperationGuard {
        _lock: lock,
        _database: database,
    })
}

#[cfg(windows)]
fn user_home() -> Result<PathBuf> {
    use std::os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle},
    };
    use windows_sys::Win32::{
        Security::TOKEN_QUERY,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
        UI::Shell::GetUserProfileDirectoryW,
    };
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(Error::Storage);
    }
    let token = unsafe { File::from_raw_handle(token) };
    let mut length = 0;
    unsafe {
        GetUserProfileDirectoryW(token.as_raw_handle(), std::ptr::null_mut(), &mut length);
    }
    if !(1..=32768).contains(&length) {
        return Err(Error::Storage);
    }
    let mut buffer = vec![0u16; length as usize];
    if unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), buffer.as_mut_ptr(), &mut length) }
        == 0
    {
        return Err(Error::Storage);
    }
    let end = buffer.iter().position(|c| *c == 0).ok_or(Error::Storage)?;
    let home = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..end]));
    if !home.is_absolute() {
        return Err(Error::Storage);
    }
    Ok(home)
}

#[cfg(unix)]
fn user_home() -> Result<PathBuf> {
    use std::{ffi::CStr, os::unix::ffi::OsStrExt};
    let uid = unsafe { libc::geteuid() };
    let mut size = 16384;
    loop {
        let mut buffer = vec![0u8; size];
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        let error = unsafe {
            libc::getpwuid_r(
                uid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if error == libc::ERANGE && size < 1024 * 1024 {
            size *= 2;
            continue;
        }
        if error != 0 || result.is_null() {
            return Err(Error::Storage);
        }
        let entry = unsafe { entry.assume_init() };
        if entry.pw_uid != uid || entry.pw_dir.is_null() {
            return Err(Error::Storage);
        }
        let bytes = unsafe { CStr::from_ptr(entry.pw_dir) }.to_bytes();
        let home = PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
        if !home.is_absolute() {
            return Err(Error::Storage);
        }
        return Ok(home);
    }
}

#[cfg(windows)]
pub(crate) fn database_identity(path: &Path) -> Result<(String, File)> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::*;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(Error::Storage);
    }
    Ok((
        format!(
            "windows:{}:{}:{}",
            info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
        ),
        file,
    ))
}
#[cfg(unix)]
pub(crate) fn database_identity(path: &Path) -> Result<(String, File)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let metadata = file.metadata().map_err(|_| Error::Storage)?;
    if !metadata.is_file() {
        return Err(Error::Storage);
    }
    Ok((format!("unix:{}:{}", metadata.dev(), metadata.ino()), file))
}
