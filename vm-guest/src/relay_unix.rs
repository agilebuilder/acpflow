//! Guest-private descriptor pump. Only parent pipe endpoints are supplied; no
//! process creation, payload capture, key lookup or retirement proof exists here.
use crate::{
    Error, Result, macos_model,
    macos_wire::Message,
    relay::{ControlFrame, Direction},
};
use std::{fs::File, os::fd::AsRawFd, time::Instant};

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    RuntimeExited,
    OutputClosed,
    Revoked,
}
fn nonblocking(file: &File) -> Result<()> {
    let old = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if old < 0
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, old | libc::O_NONBLOCK) } < 0
    {
        return Err(Error::Storage);
    }
    Ok(())
}
fn descriptor(fd: i32, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd: if events == 0 { -1 } else { fd },
        events,
        revents: 0,
    }
}
/// All four descriptors must be distinct, private, CLOEXEC parent endpoints.
/// Runtime pipe endpoints are different open descriptions and remain blocking.
/// The callback only observes the original child's wait status. Exit stops new
/// ingress but retains stdout until its EOF and final buffered byte are drained.
pub fn serve(
    control: &mut File,
    acp: &mut File,
    runtime_input: File,
    mut runtime_output: File,
    nonce: &str,
    profile: &str,
    mut exited: impl FnMut() -> Result<bool>,
) -> Result<End> {
    let descriptors = [
        control.as_raw_fd(),
        acp.as_raw_fd(),
        runtime_input.as_raw_fd(),
        runtime_output.as_raw_fd(),
    ];
    if descriptors.iter().any(|fd| *fd < 0)
        || descriptors
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != 4
    {
        return Err(Error::Configuration);
    }
    for fd in descriptors {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
            return Err(Error::Configuration);
        }
    }
    for file in [&*control, &*acp, &runtime_input, &runtime_output] {
        nonblocking(file)?;
    }
    let mut runtime_input = Some(runtime_input);
    let mut inbound = Direction::default();
    let mut outbound = Direction::default();
    let mut control_frame = ControlFrame::default();
    let mut saw_exit = false;
    loop {
        if !saw_exit && exited()? {
            saw_exit = true;
            drop(runtime_input.take());
            inbound = Direction::default();
        }
        let acp_events = if runtime_input.is_some() && inbound.can_read() {
            libc::POLLIN
        } else {
            0
        } | if outbound.can_write() {
            libc::POLLOUT
        } else {
            0
        };
        let stdin_fd = runtime_input
            .as_ref()
            .filter(|_| inbound.can_write())
            .map_or(-1, AsRawFd::as_raw_fd);
        let mut polls = [
            descriptor(control.as_raw_fd(), libc::POLLIN),
            descriptor(acp.as_raw_fd(), acp_events),
            descriptor(stdin_fd, if stdin_fd >= 0 { libc::POLLOUT } else { 0 }),
            descriptor(
                runtime_output.as_raw_fd(),
                if outbound.can_read() { libc::POLLIN } else { 0 },
            ),
        ];
        let delay = control_frame.poll_delay(Instant::now())?;
        let n = unsafe {
            libc::poll(
                polls.as_mut_ptr(),
                polls.len() as libc::nfds_t,
                delay.as_millis().clamp(1, 20) as i32,
            )
        };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::Storage);
        }
        // A broken Runtime stdin must not discard already-written stdout. Stop
        // ingress, then continue output and control service until terminal EOF.
        if polls[2].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            drop(runtime_input.take());
            inbound = Direction::default();
        }
        if [0, 1, 3]
            .iter()
            .any(|i| polls[*i].revents & (libc::POLLERR | libc::POLLNVAL) != 0)
        {
            return Err(Error::Storage);
        }
        if polls[0].revents & (libc::POLLIN | libc::POLLHUP) != 0
            && let Some(message) = control_frame.advance(control)?
        {
            let Message::Revoke {
                protocol,
                nonce: incoming_nonce,
                profile_sha256,
                seq: 1,
            } = message
            else {
                return Err(Error::Corrupt);
            };
            if protocol != macos_model::GUEST_PROTOCOL
                || incoming_nonce != nonce
                || profile_sha256 != profile
            {
                return Err(Error::Corrupt);
            }
            return Ok(End::Revoked);
        }
        if polls[1].revents & libc::POLLOUT != 0 && outbound.can_write() {
            outbound.write_to(acp)?;
        }
        if polls[2].revents & libc::POLLOUT != 0 {
            // The reader can disappear after poll reported writable. EPIPE in
            // that window has the same drain obligation as POLLERR/HUP above.
            let failed = runtime_input
                .as_mut()
                .is_some_and(|stdin| inbound.write_to(stdin).is_err());
            if failed {
                drop(runtime_input.take());
                inbound = Direction::default();
            }
        }
        if polls[1].revents & (libc::POLLIN | libc::POLLHUP) != 0
            && runtime_input.is_some()
            && inbound.can_read()
        {
            inbound.read_from(acp)?;
        }
        if polls[3].revents & (libc::POLLIN | libc::POLLHUP) != 0 && outbound.can_read() {
            outbound.read_from(&mut runtime_output)?;
        }
        if inbound.finished() {
            drop(runtime_input.take());
        }
        if outbound.finished() {
            return Ok(if saw_exit || exited()? {
                End::RuntimeExited
            } else {
                End::OutputClosed
            });
        }
    }
}

#[cfg(test)]
mod root_pipe_tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::{fd::OwnedFd, unix::net::UnixStream},
    };
    const NONCE: &str = "22222222-2222-4222-8222-222222222222";
    #[test]
    fn root_known_exit_drains_tail_and_does_not_take_new_input() {
        let (control, _host_control) = UnixStream::pair().unwrap();
        let (acp, mut host_acp) = UnixStream::pair().unwrap();
        let (mut input_reader, input_writer) = std::io::pipe().unwrap();
        let (output_reader, mut output_writer) = std::io::pipe().unwrap();
        output_writer.write_all(b"public-runtime-tail").unwrap();
        drop(output_writer);
        host_acp.write_all(b"new-input").unwrap();
        let mut control = File::from(OwnedFd::from(control));
        let mut acp = File::from(OwnedFd::from(acp));
        let result = serve(
            &mut control,
            &mut acp,
            OwnedFd::from(input_writer).into(),
            OwnedFd::from(output_reader).into(),
            NONCE,
            &"a".repeat(64),
            || Ok(true),
        )
        .unwrap();
        assert_eq!(result, End::RuntimeExited);
        let mut tail = [0; 19];
        host_acp.read_exact(&mut tail).unwrap();
        assert_eq!(&tail, b"public-runtime-tail");
        let mut still_queued = [0; 9];
        acp.read_exact(&mut still_queued).unwrap();
        assert_eq!(&still_queued, b"new-input");
        assert_eq!(input_reader.read(&mut [0; 1]).unwrap(), 0);
    }
    #[test]
    fn root_partial_control_cannot_block_tail_delivery() {
        let (control, mut host_control) = UnixStream::pair().unwrap();
        let (acp, mut host_acp) = UnixStream::pair().unwrap();
        let (_input_reader, input_writer) = std::io::pipe().unwrap();
        let (output_reader, mut output_writer) = std::io::pipe().unwrap();
        output_writer.write_all(b"tail").unwrap();
        drop(output_writer);
        host_control.write_all(&[20]).unwrap();
        let mut rounds = 0;
        let result = serve(
            &mut OwnedFd::from(control).into(),
            &mut OwnedFd::from(acp).into(),
            OwnedFd::from(input_writer).into(),
            OwnedFd::from(output_reader).into(),
            NONCE,
            &"a".repeat(64),
            || {
                rounds += 1;
                assert!(rounds < 12, "no progress despite output readiness");
                Ok(false)
            },
        )
        .unwrap();
        assert_eq!(result, End::OutputClosed);
        let mut tail = [0; 4];
        host_acp.read_exact(&mut tail).unwrap();
        assert_eq!(&tail, b"tail");
    }
}
