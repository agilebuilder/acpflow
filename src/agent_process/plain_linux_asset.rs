//! Exact-byte Linux Plain launcher image. This constructor alone neither
//! spawns nor admits a helper; parent/Started/native custody remains separate.
use super::plain_model::{Asset, Deployment};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Component, Path},
};

pub(crate) struct PinnedLauncher {
    _source: File,
    _image: File,
    _ancestors: Vec<File>,
}
fn open_at(parent: i32, name: &std::ffi::CStr, flags: i32) -> Result<File> {
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd <= libc::STDERR_FILENO {
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
        return Err(Error::Storage);
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn native_elf(header: &[u8]) -> bool {
    if header.len() < 64
        || &header[..4] != b"\x7fELF"
        || header[4] != 2
        || header[5] != 1
        || header[6] != 1
    {
        return false;
    }
    let machine = if cfg!(target_arch = "x86_64") {
        62
    } else if cfg!(target_arch = "aarch64") {
        183
    } else {
        return false;
    };
    matches!(u16::from_le_bytes([header[16], header[17]]), 2 | 3)
        && u16::from_le_bytes([header[18], header[19]]) == machine
}
impl PinnedLauncher {
    pub(crate) fn open(asset: &Asset) -> Result<Self> {
        // The delegated cgroup is independently selected/validated by the real
        // parent later; a syntactic local root here creates no native domain.
        Deployment::LinuxCgroup {
            launcher: asset.clone(),
            cgroup_root: "/".into(),
        }
        .validate_local()?;
        let path = Path::new(&asset.path);
        if asset.path.starts_with("//")
            || asset.path.ends_with('/')
            || asset
                .path
                .split('/')
                .skip(1)
                .any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err(Error::Configuration);
        }
        let parts = path.components().collect::<Vec<_>>();
        if !matches!(parts.first(), Some(Component::RootDir)) || parts.len() < 2 {
            return Err(Error::Configuration);
        }
        let root = open_at(libc::AT_FDCWD, c"/", libc::O_PATH | libc::O_DIRECTORY)?;
        let mut ancestors = vec![root];
        for component in &parts[1..parts.len() - 1] {
            let Component::Normal(name) = component else {
                return Err(Error::Configuration);
            };
            let name = CString::new(name.as_encoded_bytes()).map_err(|_| Error::Configuration)?;
            ancestors.push(open_at(
                ancestors.last().ok_or(Error::Storage)?.as_raw_fd(),
                &name,
                libc::O_PATH | libc::O_DIRECTORY,
            )?);
        }
        let Component::Normal(name) = parts.last().ok_or(Error::Configuration)? else {
            return Err(Error::Configuration);
        };
        let name = CString::new(name.as_encoded_bytes()).map_err(|_| Error::Configuration)?;
        // NONBLOCK avoids blocking on an untrusted FIFO before fstat refusal.
        let mut source = open_at(
            ancestors.last().ok_or(Error::Storage)?.as_raw_fd(),
            &name,
            libc::O_RDONLY | libc::O_NONBLOCK,
        )?;
        let before = source.metadata().map_err(|_| Error::Storage)?;
        if !before.is_file()
            || before.nlink() != 1
            || before.len() != asset.bytes
            || before.mode() & 0o111 == 0
        {
            return Err(Error::Corrupt);
        }
        let fd = unsafe {
            libc::memfd_create(
                c"acpflow-plain-launcher".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING | libc::MFD_EXEC,
            )
        };
        if fd <= libc::STDERR_FILENO {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            return Err(Error::Storage);
        }
        let mut image = unsafe { File::from_raw_fd(fd) };
        if unsafe { libc::fchmod(image.as_raw_fd(), 0o500) } != 0 {
            return Err(Error::Storage);
        }
        let mut copied = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            let count = match source.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Storage),
            };
            if count == 0 {
                break;
            }
            copied = copied.checked_add(count as u64).ok_or(Error::Corrupt)?;
            if copied > asset.bytes {
                return Err(Error::Corrupt);
            }
            image
                .write_all(&buffer[..count])
                .map_err(|_| Error::Storage)?;
        }
        let after = source.metadata().map_err(|_| Error::Storage)?;
        if copied != asset.bytes
            || before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.len() != after.len()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || after.nlink() != 1
            || after.mode() & 0o111 == 0
        {
            return Err(Error::Corrupt);
        }
        let seals = libc::F_SEAL_WRITE
            | libc::F_SEAL_GROW
            | libc::F_SEAL_SHRINK
            | libc::F_SEAL_SEAL
            | libc::F_SEAL_EXEC;
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
            return Err(Error::Storage);
        }
        let observed = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        if observed < 0 || observed & seals != seals {
            return Err(Error::Corrupt);
        }
        image.seek(SeekFrom::Start(0)).map_err(|_| Error::Storage)?;
        let mut hash = Sha256::new();
        let mut read = 0u64;
        let mut header = Vec::with_capacity(64);
        loop {
            let count = match image.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Storage),
            };
            if count == 0 {
                break;
            }
            read = read.checked_add(count as u64).ok_or(Error::Corrupt)?;
            if read > asset.bytes {
                return Err(Error::Corrupt);
            }
            let take = (64 - header.len()).min(count);
            header.extend_from_slice(&buffer[..take]);
            hash.update(&buffer[..count]);
        }
        if read != asset.bytes
            || format!("{:x}", hash.finalize()) != asset.sha256
            || !native_elf(&header)
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            _source: source,
            _image: image,
            _ancestors: ancestors,
        })
    }
}

#[cfg(test)]
#[path = "../../tests/support/m3_linux_plain_asset_independent.rs"]
mod independent;
