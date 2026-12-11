//! Windows executable pin. Never resolve and reopen a hashed pathname: retain
//! the exact validated file and non-reparse ancestor handles through creation.
use super::plain_model::{Asset, Deployment};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::*;

pub(crate) struct PinnedLauncher {
    path: PathBuf,
    _file: File,
    _ancestors: Vec<File>,
}
fn information(file: &File) -> Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(Error::Storage);
    }
    Ok(info)
}
fn exact(file: &File, expected: &Path) -> Result<()> {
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
        return Err(Error::Corrupt);
    }
    let actual = PathBuf::from(String::from_utf16(&buffer[..length]).map_err(|_| Error::Corrupt)?);
    if !dunce::simplified(&actual)
        .to_string_lossy()
        .replace('/', "\\")
        .eq_ignore_ascii_case(
            &dunce::simplified(expected)
                .to_string_lossy()
                .replace('/', "\\"),
        )
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
impl PinnedLauncher {
    pub(crate) fn open(asset: &Asset) -> Result<Self> {
        Deployment::WindowsJob {
            launcher: asset.clone(),
        }
        .validate_local()?;
        let path = Path::new(&asset.path);
        // Give CreateProcess an explicit existing .exe; never permit implicit
        // extension selection, PATH lookup, a shell or a different image.
        if !path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
        {
            return Err(Error::Configuration);
        }
        let parent = path.parent().ok_or(Error::Configuration)?;
        let mut ancestors = Vec::new();
        let mut current = PathBuf::new();
        for part in parent.components() {
            current.push(part);
            if !current.has_root() {
                continue;
            }
            let file = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&current)
                .map_err(|_| Error::Storage)?;
            let info = information(&file)?;
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            {
                return Err(Error::Corrupt);
            }
            exact(&file, &current)?;
            // No DELETE sharing: retain every ancestor, not merely the leaf's
            // parent. Directory WRITE sharing is intentional and not denied.
            ancestors.push(file);
        }
        if ancestors.is_empty() {
            return Err(Error::Configuration);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN)
            .open(path)
            .map_err(|_| Error::Storage)?;
        let before = information(&file)?;
        if before.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || before.nNumberOfLinks != 1
            || ((u64::from(before.nFileSizeHigh) << 32) | u64::from(before.nFileSizeLow))
                != asset.bytes
        {
            return Err(Error::Corrupt);
        }
        exact(&file, path)?;
        let mut hash = Sha256::new();
        let mut bytes = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            let count = match file.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Storage),
            };
            if count == 0 {
                break;
            }
            bytes = bytes.checked_add(count as u64).ok_or(Error::Corrupt)?;
            if bytes > asset.bytes {
                return Err(Error::Corrupt);
            }
            hash.update(&buffer[..count]);
        }
        let after = information(&file)?;
        if bytes != asset.bytes
            || format!("{:x}", hash.finalize()) != asset.sha256
            || before.dwVolumeSerialNumber != after.dwVolumeSerialNumber
            || before.nFileIndexHigh != after.nFileIndexHigh
            || before.nFileIndexLow != after.nFileIndexLow
            || before.nFileSizeHigh != after.nFileSizeHigh
            || before.nFileSizeLow != after.nFileSizeLow
            || before.ftLastWriteTime.dwHighDateTime != after.ftLastWriteTime.dwHighDateTime
            || before.ftLastWriteTime.dwLowDateTime != after.ftLastWriteTime.dwLowDateTime
            || after.nNumberOfLinks != 1
            || after.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                != 0
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            path: path.to_owned(),
            _file: file,
            _ancestors: ancestors,
        })
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}
