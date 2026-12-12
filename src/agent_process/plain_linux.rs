//! Linux Plain helper only. Parent-side journal/permit ownership is separate.
use super::{
    Container, Credential, Error, Origin, Ready, Result, credential, linux_control as native,
    linux_fs::Cell,
    plain_model::Deployment,
    plain_protocol::{LINUX_PROTOCOL, PlainAuthorization, PlainPrepare, PlainReady},
};
use std::{
    fs::File,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    process::{Command, Stdio},
    sync::Arc,
};

struct Reaper(Arc<Cell>);
impl Reaper {
    fn terminate(&self) -> ! {
        let _ = self.0.kill();
        std::process::exit(73)
    }
}
impl Drop for Reaper {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn stdio_identity(credential: &File) -> Result<()> {
    if credential.as_raw_fd() != libc::STDERR_FILENO {
        return Err(Error::Corrupt);
    }
    let lifetime = credential.metadata().map_err(|_| Error::Storage)?;
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0
            || flags & libc::O_PATH != 0
            || (fd == libc::STDIN_FILENO && flags & libc::O_ACCMODE == libc::O_WRONLY)
            || (fd == libc::STDOUT_FILENO && flags & libc::O_ACCMODE == libc::O_RDONLY)
        {
            return Err(Error::Corrupt);
        }
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
            return Err(Error::Storage);
        }
        let stat = unsafe { stat.assume_init() };
        if stat.st_dev == lifetime.dev() && stat.st_ino == lifetime.ino() {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

/// Drop only the helper's inherited transport copies after Runtime inheritance.
/// The empty fd2 remains continuously held; no Rust stdio owner is constructed.
fn release_stdio(credential: &File) -> Result<()> {
    stdio_identity(credential)?;
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(Error::Storage);
    }
    let null = unsafe { OwnedFd::from_raw_fd(fd) };
    if null.as_raw_fd() <= libc::STDERR_FILENO {
        return Err(Error::Corrupt);
    }
    for destination in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
        if unsafe { libc::dup2(null.as_raw_fd(), destination) } != destination {
            return Err(Error::Storage);
        }
    }
    Ok(())
}

pub(super) fn run(nonce: &str, parent: u32) -> Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(Error::Storage);
    }
    // This descriptor carries no value. Runtime stderr is replaced with null.
    let credential = unsafe { File::from_raw_fd(libc::STDERR_FILENO) };
    let identity: Credential = credential::identity(&credential)?;
    stdio_identity(&credential)?;
    let mut control =
        UnixStream::connect_addr(&native::address(nonce)?).map_err(|_| Error::Storage)?;
    native::peer(&control, parent)?;
    native::timeouts(&control)?;
    let prepare = PlainPrepare::read_frame(&mut control)?;
    if prepare.protocol != LINUX_PROTOCOL
        || prepare.nonce != nonce
        || prepare.origin.parent_pid != parent
        || prepare.origin.parent_creation != native::birth(parent)?
        || prepare.origin.credential != identity
    {
        return Err(Error::Corrupt);
    }
    // Only the native validation view omits purpose. The actual original
    // purpose remains bound to Ready and the sole authorization frame below.
    let mut origin: Origin = prepare.origin;
    let purpose = origin.purpose.take().ok_or(Error::Corrupt)?;
    let cell = Arc::new(native::recorded_cell(&origin)?);
    let reaper = Reaper(cell.clone());
    if !cell.member(std::process::id())? {
        return Err(Error::Corrupt);
    }
    let ready = PlainReady {
        v: 1,
        protocol: LINUX_PROTOCOL.into(),
        nonce: nonce.into(),
        purpose,
        native: Ready {
            protocol: LINUX_PROTOCOL.into(),
            nonce: nonce.into(),
            pid: std::process::id(),
            creation: native::birth(std::process::id())?,
            credential: identity.clone(),
            container: Container::LinuxCgroup {
                root: cell.domain.root.clone(),
                group: cell.identity.clone(),
                name: super::linux_group_name(nonce)?,
            },
        },
    };
    ready.write_frame(&mut control)?;
    let payload = PlainAuthorization::read_frame(&mut control)?;
    payload.deployment.validate_local()?;
    if payload.protocol != ready.protocol
        || payload.nonce != ready.nonce
        || payload.origin != ready.purpose
        || !matches!(&payload.deployment, Deployment::LinuxCgroup { cgroup_root, .. }
            if cgroup_root == &cell.domain.root.path)
        || credential::identity(&credential)? != identity
        || native::birth(parent)? != origin.parent_creation
        || !cell.member(std::process::id())?
    {
        return Err(Error::Corrupt);
    }
    stdio_identity(&credential)?;
    // A bounded initialization exchange becomes EOF-driven lifetime custody.
    // No grant values, additional acknowledgment or post-send retry is added.
    control.set_read_timeout(None).map_err(|_| Error::Storage)?;
    let monitor = Reaper(cell.clone());
    let monitor = std::thread::Builder::new()
        .name("plain-agent-owner-liveness".into())
        .spawn(move || {
            let mut byte = [0u8; 1];
            let _ = control.read(&mut byte);
            monitor.terminate();
        })
        .map_err(|_| Error::Storage)?;
    let mut command = Command::new(&payload.execution_runtime.command);
    command
        .args(&payload.execution_runtime.args)
        .current_dir(&payload.execution_workspace)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| Error::Agent)?;
    drop(command);
    release_stdio(&credential)?;
    drop(payload);
    // Membership was inherited from the positively verified helper at fork;
    // a PID query after spawn would race a legitimate fast Runtime exit.
    let _ = child.wait().map_err(|_| Error::Storage)?;
    drop(child);
    // Natural Runtime exit is transport EOF, not durable native Closed.
    // Original control, helper and empty credential survive until retirement.
    let _ = monitor.join();
    reaper.terminate()
}

#[cfg(test)]
#[path = "../../tests/support/m3_linux_plain_stdio_independent.rs"]
mod independent_stdio;
