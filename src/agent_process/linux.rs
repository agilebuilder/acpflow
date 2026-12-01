//! Trusted Linux bootstrap. No third-party process exists before a committed
//! grant; all descendants inherit the already joined cgroup v2 membership.
use super::*;
use super::{linux_control as native, linux_fs::Cell};
use std::{
    fs::File,
    os::{fd::FromRawFd, unix::net::UnixStream},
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
pub(super) fn run(nonce: &str, parent: u32) -> Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(Error::Storage);
    }
    // stderr is the inherited EMPTY readonly lifetime reference, never an output
    // sink. Keep it alive in the helper; third-party stderr is /dev/null.
    let credential = unsafe { File::from_raw_fd(libc::STDERR_FILENO) };
    let identity = credential::identity(&credential)?;
    let mut control =
        UnixStream::connect_addr(&native::address(nonce)?).map_err(|_| Error::Storage)?;
    native::peer(&control, parent)?;
    native::timeouts(&control)?;
    let origin: Origin = read_frame(&mut control)?;
    origin.validate()?;
    if origin.nonce != nonce
        || origin.parent_pid != parent
        || origin.parent_creation != native::birth(parent)?
        || origin.credential != identity
    {
        return Err(Error::Corrupt);
    }
    let cell = Arc::new(native::recorded_cell(&origin)?);
    let reaper = Reaper(cell.clone());
    if !cell.member(std::process::id())? {
        return Err(Error::Corrupt);
    }
    write_frame(
        &mut control,
        &Ready {
            protocol: LINUX_PROTOCOL.into(),
            nonce: nonce.into(),
            pid: std::process::id(),
            creation: native::birth(std::process::id())?,
            credential: identity,
            container: Container::LinuxCgroup {
                root: cell.domain.root.clone(),
                group: cell.identity.clone(),
                name: linux_group_name(nonce)?,
            },
        },
    )?;
    let payload: Authorization = read_frame(&mut control)?;
    payload.validate(nonce)?;
    if payload.protocol != LINUX_PROTOCOL {
        return Err(Error::Corrupt);
    }
    // After the bounded grant exchange, liveness is EOF-driven, not a timer.
    control.set_read_timeout(None).map_err(|_| Error::Storage)?;
    let monitor = Reaper(cell.clone());
    let monitor = std::thread::Builder::new()
        .name("agent-owner-liveness".into())
        .spawn(move || {
            let mut byte = [0u8; 1];
            let _ = control.read(&mut byte);
            monitor.terminate();
        })
        .map_err(|_| Error::Storage)?;
    let mut command = Command::new(&payload.runtime.command);
    command
        .args(&payload.runtime.args)
        .current_dir(&payload.workspace)
        .envs(&payload.values)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| Error::Agent)?;
    drop(command);
    drop(payload);
    if !cell.member(child.id())? {
        reaper.terminate();
    }
    let _ = child.wait().map_err(|_| Error::Storage)?;
    // Deliver genuine transport EOF so the driver retires this nonce durably.
    // Keep the creator and credential alive until that retirement kills the
    // cell. Normal Agent exit alone is never a native tree-exit proof.
    unsafe {
        libc::close(libc::STDOUT_FILENO);
    }
    let _ = monitor.join();
    reaper.terminate()
}
