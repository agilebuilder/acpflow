use super::*;
use std::{
    ffi::{CString, OsStr},
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
};

fn name(value: &OsStr) -> Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| Unavailable)
}
fn file(fd: i32) -> Result<File> {
    if fd < 0 {
        Err(Unavailable)
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn validate(file: &File, directory: bool) -> Result<()> {
    let metadata = file.metadata().map_err(|_| Unavailable)?;
    if metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        return Err(Unavailable);
    }
    Ok(())
}
pub(super) struct Directory(File);
impl Directory {
    pub(super) fn open(path: &Path, private: bool) -> Result<Self> {
        let mut directory = File::open("/").map_err(|_| Unavailable)?;
        for component in path.components() {
            match component {
                Component::RootDir => (),
                Component::Normal(part) => {
                    let part = name(part)?;
                    directory = file(unsafe {
                        libc::openat(
                            directory.as_raw_fd(),
                            part.as_ptr(),
                            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                        )
                    })?;
                }
                _ => return Err(Unavailable),
            }
        }
        if private {
            validate(&directory, true)?;
        }
        Ok(Self(directory))
    }
    pub(super) fn create_directory(self, part: &OsStr) -> Result<()> {
        let part = name(part)?;
        if unsafe { libc::mkdirat(self.0.as_raw_fd(), part.as_ptr(), 0o700) } != 0 {
            return Err(Unavailable);
        }
        let directory = file(unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                part.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        })?;
        validate(&directory, true)?;
        self.0.sync_all().map_err(|_| Unavailable)
    }
    pub(super) fn ensure_child(self, part: &OsStr) -> Result<Self> {
        let part = name(part)?;
        if unsafe { libc::mkdirat(self.0.as_raw_fd(), part.as_ptr(), 0o700) } != 0
            && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
        {
            return Err(Unavailable);
        }
        let directory = file(unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                part.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        })?;
        validate(&directory, true)?;
        self.0.sync_all().map_err(|_| Unavailable)?;
        Ok(Self(directory))
    }
    fn file(&self, part: &OsStr, flags: i32) -> Result<File> {
        self.try_file(part, flags)?.ok_or(Unavailable)
    }
    fn try_file(&self, part: &OsStr, flags: i32) -> Result<Option<File>> {
        let part = name(part)?;
        let descriptor = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                part.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                0o600,
            )
        };
        if descriptor < 0 {
            if flags & libc::O_CREAT == 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
            {
                return Ok(None);
            }
            return Err(Unavailable);
        }
        let file = file(descriptor)?;
        validate(&file, false)?;
        if file.metadata().map_err(|_| Unavailable)?.len() > MAX_BYTES as u64 {
            return Err(Unavailable);
        }
        Ok(Some(file))
    }
    pub(super) fn open_optional(&self, part: &OsStr) -> Result<Option<File>> {
        self.try_file(part, libc::O_RDONLY)
    }
    pub(super) fn open_file(&self, part: &OsStr, create: bool) -> Result<File> {
        self.file(
            part,
            if create {
                libc::O_RDWR | libc::O_CREAT
            } else {
                libc::O_RDONLY
            },
        )
    }
    pub(super) fn write(&self, part: &OsStr, bytes: &[u8], replace: bool) -> Result<()> {
        if replace {
            self.open_file(part, false)?;
        }
        let temporary = temporary_name()?;
        let source = name(&temporary)?;
        let target = name(part)?;
        let result = (|| {
            let mut file = self.file(&temporary, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?;
            file.write_all(bytes).map_err(|_| Unavailable)?;
            file.sync_all().map_err(|_| Unavailable)?;
            #[cfg(target_os = "macos")]
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } != 0 {
                return Err(Unavailable);
            }
            drop(file);
            let descriptor = self.0.as_raw_fd();
            let status = if replace {
                unsafe { libc::renameat(descriptor, source.as_ptr(), descriptor, target.as_ptr()) }
            } else {
                rename_new(descriptor, &source, &target)
            };
            if status != 0 {
                return Err(Unavailable);
            }
            self.0.sync_all().map_err(|_| Unavailable)
        })();
        // Removal is relative to the same anchored directory, never a path walk.
        unsafe {
            libc::unlinkat(self.0.as_raw_fd(), source.as_ptr(), 0);
        }
        result
    }
}

#[cfg(target_os = "linux")]
fn rename_new(directory: i32, source: &CString, target: &CString) -> i32 {
    unsafe {
        libc::renameat2(
            directory,
            source.as_ptr(),
            directory,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    }
}
#[cfg(target_os = "macos")]
fn rename_new(directory: i32, source: &CString, target: &CString) -> i32 {
    unsafe {
        libc::renameatx_np(
            directory,
            source.as_ptr(),
            directory,
            target.as_ptr(),
            libc::RENAME_EXCL,
        )
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_new(_: i32, _: &CString, _: &CString) -> i32 {
    -1
}
