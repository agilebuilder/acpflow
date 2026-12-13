//! Private exact native Code image. Capturing a file is not a Start grant.
use super::{
    CodeLimits,
    integration_worker::{IntegrationWorker, LINUX_FAMILY_MODE},
};
use crate::{
    Error, Result,
    agent_process::plain_model::{Asset, Deployment},
    definition::FrozenDefinition,
};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::{Component, Path},
    process::{Child, Command, Stdio},
    sync::Arc,
};

struct Image {
    _source: File,
    _image: File,
    _ancestors: Vec<File>,
}
pub(crate) struct PinnedWorkerImage {
    binding: IntegrationWorker,
    image: Image,
}
struct Arguments {
    _strings: Vec<CString>,
    pointers: Vec<*const libc::c_char>,
}
// SAFETY: all pointers refer only to immutable heap-stable CString buffers owned
// by the same object. The spawn closure retains its Arc through the handshake;
// no borrowed buffer, pointer or mutation is exposed.
unsafe impl Send for Arguments {}
unsafe impl Sync for Arguments {}

impl PinnedWorkerImage {
    pub(crate) fn open(binding: &IntegrationWorker) -> Result<Arc<Self>> {
        binding.validate()?;
        if binding.mode != LINUX_FAMILY_MODE {
            return Err(Error::PermissionDenied);
        }
        let image = Image::open(&binding.asset)?;
        Ok(Arc::new(Self {
            binding: binding.clone(),
            image,
        }))
    }
    /// Metadata path only. Execution below never reopens it.
    pub(crate) fn path(&self) -> &Path {
        Path::new(&self.binding.asset.path)
    }
    pub(crate) fn check(&self, frozen: &FrozenDefinition, requested: Option<&Path>) -> Result<()> {
        if frozen.integration_worker.as_ref() != Some(&self.binding)
            || requested.is_some_and(|path| path != self.path())
        {
            return Err(Error::PermissionDenied);
        }
        IntegrationWorker::validate_frozen(frozen)
    }
    /// Code-only spawn bridge. The Supervisor and original family Owner retain
    /// this SAME image across preparation, unknown outcomes and complete D.
    /// Only Code's existing three numeric arguments and lifetime FD are used.
    pub(super) fn spawn(
        self: &Arc<Self>,
        limits: &CodeLimits,
        lifetime: Option<&File>,
    ) -> std::io::Result<Child> {
        let strings = [
            self.binding.asset.path.clone(),
            limits.memory_mb.to_string(),
            limits.stack_kb.to_string(),
            limits.timeout_ms.to_string(),
        ]
        .into_iter()
        .map(CString::new)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let mut pointers = strings
            .iter()
            .map(|value| value.as_ptr())
            .collect::<Vec<_>>();
        pointers.push(std::ptr::null());
        let arguments = Arc::new(Arguments {
            _strings: strings,
            pointers,
        });
        let pin = self.clone();
        let inherited = lifetime.map(AsRawFd::as_raw_fd);
        // Command performs the existing pipe/stdio setup before pre_exec. That
        // final closure executes the sealed descriptor, never this source path.
        let mut command = Command::new(self.path());
        command
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // SAFETY: only async-signal-safe fcntl/execveat and errno retrieval run
        // after fork. Buffers/FDs are prepared and strongly retained beforehand.
        unsafe {
            command.pre_exec(move || {
                if let Some(fd) = inherited {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                let environment = [std::ptr::null::<libc::c_char>()];
                libc::syscall(
                    libc::SYS_execveat,
                    pin.image._image.as_raw_fd(),
                    c"".as_ptr(),
                    arguments.pointers.as_ptr(),
                    environment.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
                Err(std::io::Error::last_os_error())
            });
        }
        command.spawn()
    }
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
impl Image {
    fn open(asset: &Asset) -> Result<Self> {
        // Image capture only. The actual family owner separately validates
        // native cgroups; this syntactic root delegates no domain.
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
                c"acpflow-code-worker-image".as_ptr(),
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
