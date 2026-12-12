//! Plain-purpose Linux control only. Checked Ready is a native observation,
//! not a Started/Authorized/Sending receipt or authority to deliver Runtime.
use super::*;
use crate::agent_process::{
    credential::Guard,
    plain_protocol::{self, PlainOriginBinding, PlainPrepare, PlainReady},
};
use std::{io, os::unix::process::CommandExt, time::Instant};

pub(in crate::agent_process) struct CheckedPlainReady {
    pub(in crate::agent_process) ready: PlainReady,
    pub(in crate::agent_process) controller_pid: u32,
    pub(in crate::agent_process) controller_creation: String,
    cell: Arc<Cell>,
}
impl CheckedPlainReady {
    pub(in crate::agent_process) fn helper_alive(&self) -> Result<bool> {
        Ok(process(self.ready.native.pid)?
            .is_some_and(|(birth, dead)| !dead && birth == self.ready.native.creation))
    }
    pub(in crate::agent_process) fn tree_empty(&self) -> Result<bool> {
        self.cell.empty()
    }
    pub(in crate::agent_process) fn terminate_tree(&self) -> Result<()> {
        self.cell.kill()
    }
}
pub(in crate::agent_process) fn plain_recorded_cell(origin: &LaunchOrigin) -> Result<Cell> {
    PlainPrepare::new(origin)?.validate()?;
    if origin.0.protocol() != plain_protocol::LINUX_PROTOCOL {
        return Err(Error::Corrupt);
    }
    let linux = origin.0.linux.as_ref().ok_or(Error::Corrupt)?;
    Arc::new(Domain::recorded(&linux.root, linux.uid)?).cell(&origin.0.nonce, Some(&linux.group))
}
pub(in crate::agent_process) fn plain_parent_exited(origin: &LaunchOrigin) -> Result<bool> {
    PlainPrepare::new(origin)?.validate()?;
    if origin.0.protocol() != plain_protocol::LINUX_PROTOCOL {
        return Err(Error::Corrupt);
    }
    Ok(process(origin.0.parent_pid)?
        .is_none_or(|(birth, dead)| dead || birth != origin.0.parent_creation))
}

fn ready_origin(origin: &LaunchOrigin, ready: &PlainReady) -> Result<()> {
    let prepare = PlainPrepare::new(origin)?;
    ready.validate()?;
    let linux = origin.0.linux.as_ref().ok_or(Error::Corrupt)?;
    if prepare.protocol != plain_protocol::LINUX_PROTOCOL
        || ready.protocol != prepare.protocol
        || ready.nonce != origin.0.nonce
        || Some(&ready.purpose) != origin.0.purpose.as_ref()
        || ready.native.pid == origin.0.parent_pid
        || ready.native.credential != origin.0.credential
        || ready.native.container
            != (Container::LinuxCgroup {
                root: linux.root.clone(),
                group: linux.group.clone(),
                name: linux_group_name(&origin.0.nonce)?,
            })
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
pub(in crate::agent_process) fn confirm_plain_exit(
    origin: &LaunchOrigin,
    ready: Option<&PlainReady>,
) -> Result<bool> {
    if let Some(ready) = ready {
        ready_origin(origin, ready)?;
    }
    plain_recorded_cell(origin)?.empty()
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}
struct Bounded<'a> {
    stream: &'a mut UnixStream,
    deadline: Instant,
}
impl Read for Bounded<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        let count = self.stream.read(bytes)?;
        remaining(self.deadline)?;
        Ok(count)
    }
}
impl Write for Bounded<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        let count = self.stream.write(bytes)?;
        remaining(self.deadline)?;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.flush()?;
        remaining(self.deadline)?;
        Ok(())
    }
}
impl Control {
    pub(in crate::agent_process) fn plain_tree_empty(&self) -> Result<bool> {
        self.cell.empty()
    }
    pub(in crate::agent_process) fn confirm_plain_cell(
        &self,
        origin: &LaunchOrigin,
        ready: Option<&PlainReady>,
    ) -> Result<Arc<Cell>> {
        PlainPrepare::new(origin)?.validate()?;
        if self.origin.as_ref() != Some(&origin.0) || self.plain_ready.as_ref() != ready {
            return Err(Error::Corrupt);
        }
        if let Some(ready) = ready {
            ready_origin(origin, ready)?;
        }
        if !self.cell.empty()? {
            return Err(Error::Busy);
        }
        Ok(self.cell.clone())
    }
    pub(in crate::agent_process) fn retire_plain_unstarted(
        &mut self,
        origin: &LaunchOrigin,
    ) -> Result<()> {
        PlainPrepare::new(origin)?.validate()?;
        if self.origin.as_ref() != Some(&origin.0)
            || self.plain_ready.is_some()
            || self.authorized
            || self.sending
        {
            return Err(Error::Transition);
        }
        if !self.retired_closed {
            self.cell.remove_empty()?;
            self.retired_closed = true;
        }
        Ok(())
    }
    pub(in crate::agent_process) fn retire_plain_closed(
        &mut self,
        record: &crate::agent_process::journal::LaunchRecord,
    ) -> Result<()> {
        if !record.closed
            || record.origin() != self.origin.as_ref().ok_or(Error::Transition)?
            || record.purpose.is_none()
        {
            return Err(Error::Corrupt);
        }
        let ready = record
            .ready
            .as_ref()
            .map(plain_protocol::StoredReady::plain)
            .transpose()?;
        if ready != self.plain_ready.as_ref() {
            return Err(Error::Corrupt);
        }
        self.retired_closed = true;
        Ok(())
    }
    pub(in crate::agent_process) fn prepare_plain_send(
        &self,
        permit: &crate::agent_process::plain_custody::PlainLaunchPermit,
        payload: &plain_protocol::PlainAuthorization,
    ) -> Result<()> {
        payload.validate()?;
        if payload.protocol != plain_protocol::LINUX_PROTOCOL
            || self.authorized
            || self.sending
            || self.retired_closed
            || self
                .origin
                .as_ref()
                .and_then(|origin| origin.purpose.as_ref())
                != Some(&payload.origin)
            || self.plain_ready.as_ref() != Some(permit.accepted.ready())
            || payload.nonce != self.nonce
            || payload.origin != permit.accepted.ready().purpose
            || payload.request_hash != permit.request_hash
        {
            return Err(Error::Conflict);
        }
        self.cell.verify()?;
        if !self.cell.member(permit.accepted.ready().native.pid)? {
            return Err(Error::Corrupt);
        }
        peer(
            self.stream.as_ref().ok_or(Error::Transition)?,
            permit.accepted.ready().native.pid,
        )
    }
    pub(in crate::agent_process) fn mark_plain_sending(&mut self) -> Result<()> {
        if self
            .origin
            .as_ref()
            .and_then(|origin| origin.purpose.as_ref())
            .is_none()
            || self.plain_ready.is_none()
            || self.authorized
            || self.sending
            || self.retired_closed
        {
            return Err(Error::Transition);
        }
        self.sending = true;
        Ok(())
    }
    pub(in crate::agent_process) fn send_plain(
        &mut self,
        payload: &plain_protocol::PlainAuthorization,
        committed: crate::agent_process::plain_custody::PlainSendingCommitted,
        deadline: Instant,
    ) -> Result<()> {
        payload.validate()?;
        if payload.protocol != plain_protocol::LINUX_PROTOCOL
            || !self.sending
            || self.authorized
            || self.retired_closed
            || self.plain_ready.as_ref() != Some(committed.accepted.ready())
            || payload.request_hash != committed.request_hash
            || payload.nonce != self.nonce
            || payload.origin != committed.accepted.ready().purpose
        {
            return Err(Error::Conflict);
        }
        self.authorized = true;
        payload.write_frame(&mut Bounded {
            stream: self.stream.as_mut().ok_or(Error::Transition)?,
            deadline,
        })
    }
    #[cfg(test)]
    pub(in crate::agent_process) fn write_invalid_plain_frame_for_test(
        &mut self,
        value: &serde_json::Value,
    ) -> Result<()> {
        if self.plain_ready.is_none() || self.sending || self.authorized {
            return Err(Error::Transition);
        }
        write_frame(self.stream.as_mut().ok_or(Error::Transition)?, value)
    }
    pub(in crate::agent_process) fn prepare_plain(
        &mut self,
        credential: &Guard,
        purpose: PlainOriginBinding,
    ) -> Result<LaunchOrigin> {
        purpose.validate()?;
        let mut origin = self.prepare(credential)?;
        origin.0.purpose = Some(purpose);
        let prepare = PlainPrepare::new(&origin)?;
        if prepare.protocol != plain_protocol::LINUX_PROTOCOL {
            return Err(Error::Corrupt);
        }
        self.origin = Some(origin.0.clone());
        Ok(origin)
    }
    pub(in crate::agent_process) fn configure_plain(
        &self,
        command: &mut std::process::Command,
        origin: &LaunchOrigin,
    ) -> Result<()> {
        PlainPrepare::new(origin)?.validate()?;
        if origin.0.protocol() != plain_protocol::LINUX_PROTOCOL
            || self.origin.as_ref() != Some(&origin.0)
            || self.ready.is_some()
            || self.plain_ready.is_some()
            || self.authorized
            || self.sending
            || self.retired_closed
        {
            return Err(Error::Transition);
        }
        self.cell.verify()?;
        let join = self.cell.join_handle()?;
        // SAFETY: the pinned fd is opened/validated before fork. The closure
        // uses only getpid/write and stack storage, before any helper exec.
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
                let written = libc::write(join.as_raw_fd(), buffer[index..].as_ptr().cast(), count);
                if written < 0 {
                    return Err(io::Error::last_os_error());
                }
                if written != count as isize {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(())
            });
        }
        Ok(())
    }
    /// Caller supplies the original startup deadline, not a fresh allowance
    /// after each frame. Original Child/credential/Control must stay retained.
    pub(in crate::agent_process) fn accept_plain(
        &mut self,
        expected_pid: u32,
        credential: &File,
        origin: &LaunchOrigin,
        deadline: Instant,
    ) -> Result<CheckedPlainReady> {
        PlainPrepare::new(origin)?.validate()?;
        if expected_pid == 0
            || expected_pid == origin.0.parent_pid
            || self.origin.as_ref() != Some(&origin.0)
            || origin.0.protocol() != plain_protocol::LINUX_PROTOCOL
            || self.ready.is_some()
            || self.plain_ready.is_some()
            || self.authorized
            || self.sending
            || self.retired_closed
        {
            return Err(Error::Transition);
        }
        loop {
            let time = remaining(deadline).map_err(|_| Error::Busy)?;
            let milliseconds = time.as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut poll = libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut poll, 1, milliseconds) };
            if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if result != 1 || poll.revents & libc::POLLIN == 0 {
                return Err(Error::Busy);
            }
            break;
        }
        remaining(deadline).map_err(|_| Error::Busy)?;
        let (mut stream, _) = self.listener.accept().map_err(|_| Error::Storage)?;
        peer(&stream, expected_pid)?;
        self.cell.verify()?;
        if !self.cell.member(expected_pid)?
            || crate::agent_process::credential::identity(credential)? != origin.0.credential
        {
            return Err(Error::Corrupt);
        }
        let mut channel = Bounded {
            stream: &mut stream,
            deadline,
        };
        PlainPrepare::new(origin)?.write_frame(&mut channel)?;
        let ready = PlainReady::read_frame(&mut channel)?;
        let expected_container = Container::LinuxCgroup {
            root: self.cell.domain.root.clone(),
            group: self.cell.identity.clone(),
            name: linux_group_name(&self.nonce)?,
        };
        if ready.protocol != plain_protocol::LINUX_PROTOCOL
            || ready.nonce != self.nonce
            || ready.purpose != origin.0.purpose.clone().ok_or(Error::Corrupt)?
            || ready.native.pid != expected_pid
            || ready.native.creation != birth(expected_pid)?
            || ready.native.credential != origin.0.credential
            || ready.native.container != expected_container
            || !self.cell.member(expected_pid)?
        {
            return Err(Error::Corrupt);
        }
        peer(&stream, expected_pid)?;
        remaining(deadline).map_err(|_| Error::Busy)?;
        self.plain_ready = Some(ready.clone());
        self.stream = Some(stream);
        Ok(CheckedPlainReady {
            ready,
            controller_pid: origin.0.parent_pid,
            controller_creation: origin.0.parent_creation.clone(),
            cell: self.cell.clone(),
        })
    }
}
