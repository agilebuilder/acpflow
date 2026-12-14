//! Linux controller. Native membership is established before trusted exec;
//! private IPC authenticates PID/UID before exchanging bootstrap metadata.
use super::linux_fs::{Cell, Domain};
use super::*;
#[cfg(feature = "integration")]
#[path = "plain_linux_control.rs"]
mod plain;
#[cfg(feature = "integration")]
pub(super) use plain::{
    CheckedPlainReady, confirm_plain_exit, plain_parent_exited, plain_recorded_cell,
};
use std::{
    fs::File,
    os::{
        fd::AsRawFd,
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener, UnixStream},
    },
    sync::Arc,
    time::Duration,
};

pub(super) fn address(nonce: &str) -> Result<SocketAddr> {
    if !valid_nonce(nonce) {
        return Err(Error::Corrupt);
    }
    SocketAddr::from_abstract_name(format!("acpflow-agent-{nonce}")).map_err(|_| Error::Storage)
}
pub(super) fn peer(stream: &UnixStream, expected: u32) -> Result<()> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut size,
        )
    } != 0
        || size as usize != std::mem::size_of::<libc::ucred>()
    {
        return Err(Error::Storage);
    }
    let credentials = unsafe { credentials.assume_init() };
    if credentials.pid <= 0
        || credentials.pid as u32 != expected
        || credentials.uid != unsafe { libc::geteuid() }
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
pub(super) fn timeouts(stream: &UnixStream) -> Result<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(30))))
        .map_err(|_| Error::Storage)
}
fn process(pid: u32) -> Result<Option<(String, bool)>> {
    let text = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Busy),
    };
    // comm may contain spaces and parentheses. Never read argv or environment.
    let (_, rest) = text.rsplit_once(") ").ok_or(Error::Corrupt)?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    let ticks = fields
        .get(19)
        .ok_or(Error::Corrupt)?
        .parse::<u64>()
        .map_err(|_| Error::Corrupt)?;
    if ticks == 0 {
        return Err(Error::Corrupt);
    }
    Ok(Some((
        format!("linux:{}:{ticks}", super::linux_fs::boot()?),
        matches!(fields.first(), Some(&"Z" | &"X")),
    )))
}
pub(super) fn birth(pid: u32) -> Result<String> {
    process(pid)?
        .filter(|(_, dead)| !dead)
        .map(|(birth, _)| birth)
        .ok_or(Error::Busy)
}
pub(super) fn parent_exited(origin: &Origin) -> Result<bool> {
    origin.validate()?;
    if origin.linux.is_none() {
        return Err(Error::Corrupt);
    }
    Ok(process(origin.parent_pid)?
        .is_none_or(|(birth, dead)| dead || birth != origin.parent_creation))
}
pub(super) fn recorded_cell(origin: &Origin) -> Result<Cell> {
    origin.validate()?;
    let linux = origin.linux.as_ref().ok_or(Error::Corrupt)?;
    Arc::new(Domain::recorded(&linux.root, linux.uid)?).cell(&origin.nonce, Some(&linux.group))
}
pub(super) fn revoke_origin(origin: &Origin) -> Result<()> {
    recorded_cell(origin)?.kill()
}
pub(super) fn confirm_origin(origin: &Origin) -> Result<Cell> {
    let cell = recorded_cell(origin)?;
    if !cell.empty()? {
        return Err(Error::Busy);
    }
    Ok(cell)
}
pub struct Control {
    listener: UnixListener,
    cell: Arc<Cell>,
    nonce: String,
    origin: Option<Origin>,
    stream: Option<UnixStream>,
    ready: Option<Ready>,
    #[cfg(feature = "integration")]
    plain_ready: Option<super::plain_protocol::PlainReady>,
    authorized: bool,
    #[cfg(feature = "integration")]
    retired_closed: bool,
    #[cfg(feature = "integration")]
    sending: bool,
}
impl Control {
    pub(crate) fn new(nonce: &str, domain: Arc<Domain>) -> Result<Self> {
        let listener = UnixListener::bind_addr(&address(nonce)?).map_err(|_| Error::Storage)?;
        let cell = Arc::new(domain.create(nonce)?);
        Ok(Self {
            listener,
            cell,
            nonce: nonce.into(),
            origin: None,
            stream: None,
            ready: None,
            #[cfg(feature = "integration")]
            plain_ready: None,
            authorized: false,
            #[cfg(feature = "integration")]
            retired_closed: false,
            #[cfg(feature = "integration")]
            sending: false,
        })
    }
    pub(crate) fn prepare(
        &mut self,
        credential: &super::credential::Guard,
    ) -> Result<LaunchOrigin> {
        if self.origin.is_some() {
            return Err(Error::Transition);
        }
        let origin = Origin {
            purpose: None,
            macos: None,
            nonce: self.nonce.clone(),
            parent_pid: std::process::id(),
            parent_creation: birth(std::process::id())?,
            credential: super::credential::identity(&credential.file)?,
            linux: Some(LinuxOrigin {
                root: self.cell.domain.root.clone(),
                group: self.cell.identity.clone(),
                uid: unsafe { libc::geteuid() },
                credential_path: credential.path.to_str().ok_or(Error::Configuration)?.into(),
            }),
        };
        origin.validate()?;
        self.origin = Some(origin.clone());
        Ok(LaunchOrigin(origin))
    }
    pub(crate) fn configure(&self, command: &mut tokio::process::Command) -> Result<()> {
        let join = self.cell.join_handle()?;
        // pre_exec uses only async-signal-safe syscalls and stack storage. The
        // descriptor is already opened/validated in the parent and CLOEXEC.
        unsafe {
            command.pre_exec(move || {
                let mut buffer = [0u8; 20];
                let mut value = libc::getpid() as u32;
                let mut index = buffer.len();
                loop {
                    index -= 1;
                    buffer[index] = b'0' + (value % 10) as u8;
                    value /= 10;
                    if value == 0 {
                        break;
                    }
                }
                let count = buffer.len() - index;
                if libc::write(join.as_raw_fd(), buffer[index..].as_ptr().cast(), count)
                    != count as isize
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(())
    }
    pub fn accept_verified(&mut self, expected_pid: u32, credential: &File) -> Result<Accepted> {
        #[cfg(feature = "integration")]
        if self.plain_ready.is_some()
            || self
                .origin
                .as_ref()
                .is_some_and(|origin| origin.purpose.is_some())
        {
            return Err(Error::Transition);
        }
        if self.ready.is_some() || self.authorized {
            return Err(Error::Transition);
        }
        let mut poll = libc::pollfd {
            fd: self.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 30_000) } != 1 {
            return Err(Error::Busy);
        }
        let (mut stream, _) = self.listener.accept().map_err(|_| Error::Storage)?;
        peer(&stream, expected_pid)?;
        timeouts(&stream)?;
        if !self.cell.member(expected_pid)? {
            return Err(Error::Corrupt);
        }
        let origin = self.origin.as_ref().ok_or(Error::Transition)?;
        if super::credential::identity(credential)? != origin.credential {
            return Err(Error::Corrupt);
        }
        write_frame(&mut stream, origin)?;
        let ready: Ready = read_frame(&mut stream)?;
        if ready.protocol != LINUX_PROTOCOL
            || ready.nonce != self.nonce
            || ready.pid != expected_pid
            || ready.creation != birth(expected_pid)?
            || ready.credential != origin.credential
            || ready.container
                != (Container::LinuxCgroup {
                    root: self.cell.domain.root.clone(),
                    group: self.cell.identity.clone(),
                    name: linux_group_name(&self.nonce)?,
                })
            || !self.cell.member(expected_pid)?
        {
            return Err(Error::Corrupt);
        }
        self.stream = Some(stream);
        self.ready = Some(ready.clone());
        Ok(Accepted {
            ready,
            controller_pid: origin.parent_pid,
            controller_creation: origin.parent_creation.clone(),
        })
    }
    pub fn authorize_committed(
        &mut self,
        permit: LaunchPermit,
        payload: &Authorization,
    ) -> Result<()> {
        permit.validate_payload(payload)?;
        if self.ready.as_ref() != Some(permit.ready()) || self.authorized {
            return Err(Error::Conflict);
        }
        self.cell.verify()?;
        write_frame(self.stream.as_mut().ok_or(Error::Transition)?, payload)?;
        self.authorized = true;
        Ok(())
    }
    #[cfg(feature = "integration")]
    pub(crate) fn prepare_send(
        &self,
        permit: &LaunchPermit,
        payload: &Authorization,
    ) -> Result<()> {
        permit.validate_payload(payload)?;
        if self.ready.as_ref() != Some(permit.ready()) || self.authorized || self.sending {
            return Err(Error::Conflict);
        }
        self.cell.verify()
    }
    /// Memory-only linearization under the existing final Store/Scope gates.
    #[cfg(feature = "integration")]
    pub(crate) fn mark_sending(&mut self) -> Result<()> {
        if self.authorized
            || self.sending
            || self
                .origin
                .as_ref()
                .is_some_and(|origin| origin.purpose.is_some())
        {
            return Err(Error::Conflict);
        }
        self.sending = true;
        Ok(())
    }
    #[cfg(feature = "integration")]
    pub(crate) fn send_marked(&mut self, payload: &Authorization) -> Result<()> {
        if !self.sending
            || self.authorized
            || self
                .origin
                .as_ref()
                .is_some_and(|origin| origin.purpose.is_some())
        {
            return Err(Error::Transition);
        }
        write_frame(self.stream.as_mut().ok_or(Error::Transition)?, payload)?;
        self.authorized = true;
        Ok(())
    }
    #[cfg(feature = "integration")]
    pub(crate) fn retire_unstarted(&mut self) -> Result<()> {
        // Only the actual pre-authorization Control may clean its own pinned
        // empty Cell when the authenticated journal proves Started absent.
        if self.authorized
            || self.sending
            || self
                .origin
                .as_ref()
                .is_some_and(|origin| origin.purpose.is_some())
        {
            return Err(Error::Transition);
        }
        if self.retired_closed {
            return Ok(());
        }
        self.cell.remove_empty()?;
        self.retired_closed = true;
        Ok(())
    }
    #[cfg(feature = "integration")]
    pub(crate) fn retire_closed(&mut self, record: &super::journal::LaunchRecord) -> Result<()> {
        let recorded = record.legacy_ready()?;
        if !record.closed
            || self.origin.as_ref() != Some(record.origin())
            || self
                .ready
                .as_ref()
                .is_some_and(|ready| recorded != Some(ready))
        {
            return Err(Error::Corrupt);
        }
        // The authenticated journal fact already proved this same cell empty.
        // Resource-only release must not kill a missing or replaced cell.
        self.retired_closed = true;
        Ok(())
    }
    pub fn revoke(&self) -> Result<()> {
        #[cfg(feature = "integration")]
        if self.retired_closed {
            return Ok(());
        }
        self.cell.kill()
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        #[cfg(feature = "integration")]
        if self.retired_closed {
            return;
        }
        let _ = self.cell.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn socket_peer_uses_kernel_identity_and_native_birth_reads_only_stat() {
        let nonce = uuid::Uuid::new_v4().to_string();
        let listener = UnixListener::bind_addr(&address(&nonce).unwrap()).unwrap();
        let client = UnixStream::connect_addr(&address(&nonce).unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        peer(&client, std::process::id()).unwrap();
        peer(&server, std::process::id()).unwrap();
        assert!(matches!(peer(&server, 0), Err(Error::Corrupt)));
        assert!(birth(std::process::id()).unwrap().starts_with("linux:"));
        assert!(birth(0).is_err());
    }
}
