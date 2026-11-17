//! Read declared files through the same opened handle that was validated.
use super::{CodeError, CodeResult};
use std::{
    fs::File,
    io::Read,
    path::{Component, Path},
};

pub(super) fn relative(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    let normalized = text.replace('\\', "/");
    let path = Path::new(&normalized);
    !text.is_empty()
        && !text.contains(['\0', ':'])
        && !path.is_absolute()
        && path.components().all(|c| matches!(c, Component::Normal(_)))
}
pub(super) fn read(root: &Path, path: &Path) -> CodeResult<String> {
    if !relative(path) {
        return Err(CodeError::InvalidArtifact);
    }
    let portable = path
        .to_str()
        .ok_or(CodeError::InvalidArtifact)?
        .replace('\\', "/");
    let path = Path::new(&portable);
    let workspace =
        crate::workspace::Workspace::new(root, &[]).map_err(|_| CodeError::InvalidArtifact)?;
    workspace
        .check(path)
        .map_err(|_| CodeError::InvalidArtifact)?;
    let mut file = open(workspace.root(), path)?;
    let before = file.metadata().map_err(|_| CodeError::InvalidArtifact)?;
    if !before.is_file() || before.len() > 256 * 1024 {
        return Err(CodeError::InvalidArtifact);
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(256 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| CodeError::InvalidArtifact)?;
    let after = file.metadata().map_err(|_| CodeError::InvalidArtifact)?;
    if bytes.len() > 256 * 1024
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(CodeError::InvalidArtifact);
    }
    String::from_utf8(bytes).map_err(|_| CodeError::InvalidArtifact)
}

#[cfg(windows)]
fn open(root: &Path, path: &Path) -> CodeResult<File> {
    use std::{
        fs::OpenOptions,
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
        },
        path::PathBuf,
    };
    use windows_sys::Win32::Storage::FileSystem::*;
    // Keep the granted root open without delete sharing. Reparse points are
    // rejected, and the final handle's resolved path is checked before reading.
    let directory = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root)
        .map_err(|_| CodeError::InvalidArtifact)?;
    if directory
        .metadata()
        .map_err(|_| CodeError::InvalidArtifact)?
        .file_attributes()
        & FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        return Err(CodeError::InvalidArtifact);
    }
    let mut candidate = root.to_path_buf();
    for part in path.components() {
        candidate.push(part);
        let metadata =
            std::fs::symlink_metadata(&candidate).map_err(|_| CodeError::InvalidArtifact)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(CodeError::InvalidArtifact);
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN)
        .open(&candidate)
        .map_err(|_| CodeError::InvalidArtifact)?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(CodeError::InvalidArtifact);
    }
    let mut buffer = vec![0u16; 32768];
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(CodeError::InvalidArtifact);
    }
    let actual = PathBuf::from(
        String::from_utf16(&buffer[..length]).map_err(|_| CodeError::InvalidArtifact)?,
    );
    if !dunce::simplified(&actual)
        .to_string_lossy()
        .eq_ignore_ascii_case(&candidate.to_string_lossy())
    {
        return Err(CodeError::InvalidArtifact);
    }
    Ok(file)
}
#[cfg(unix)]
fn open(root: &Path, path: &Path) -> CodeResult<File> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
    };
    fn at(parent: &File, name: &std::ffi::OsStr, directory: bool) -> CodeResult<File> {
        let name = CString::new(name.as_bytes()).map_err(|_| CodeError::InvalidArtifact)?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if directory {
                libc::O_DIRECTORY
            } else {
                libc::O_NONBLOCK
            };
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(CodeError::InvalidArtifact);
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    let mut directory = File::open("/").map_err(|_| CodeError::InvalidArtifact)?;
    for part in root.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => directory = at(&directory, name, true)?,
            _ => return Err(CodeError::InvalidArtifact),
        }
    }
    let parts = path.components().collect::<Vec<_>>();
    for (index, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return Err(CodeError::InvalidArtifact);
        };
        if index + 1 == parts.len() {
            return at(&directory, name, false);
        }
        directory = at(&directory, name, true)?;
    }
    Err(CodeError::InvalidArtifact)
}
#[cfg(not(any(windows, unix)))]
fn open(_: &Path, _: &Path) -> CodeResult<File> {
    Err(CodeError::InvalidArtifact)
}
