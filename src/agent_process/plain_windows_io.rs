//! One-shot overlapped parent stdio. These local capabilities neither spawn a
//! process nor grant workflow authority. No hidden reader/worker is created.
use crate::{Error, Result};
use futures_util::task::AtomicWaker;
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, RawHandle},
    },
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_NOT_FOUND, ERROR_PIPE_NOT_CONNECTED, GENERIC_ALL,
    },
    Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT},
    System::IO::CancelIoEx,
};

struct Endpoint {
    server: NamedPipeServer,
    closed: AtomicBool,
    wake: AtomicWaker,
}
impl Endpoint {
    fn create(name: &str, parent_reads: bool) -> Result<Arc<Self>> {
        let mut options = ServerOptions::new();
        options
            .pipe_mode(PipeMode::Byte)
            .first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true)
            .access_inbound(parent_reads)
            .access_outbound(!parent_reads)
            .in_buffer_size(65536)
            .out_buffer_size(65536);
        let server = crate::vault::private_file::with_owner_security(GENERIC_ALL, |security| {
            // CreateNamedPipe consumes the borrowed descriptor during this call;
            // Tokio creates/registers an actual FILE_FLAG_OVERLAPPED endpoint.
            unsafe {
                options.create_with_security_attributes_raw(
                    name,
                    (security as *const windows_sys::Win32::Security::SECURITY_ATTRIBUTES)
                        .cast_mut()
                        .cast(),
                )
            }
            .map_err(|_| Error::Storage)
        })?;
        Ok(Arc::new(Self {
            server,
            closed: AtomicBool::new(false),
            wake: AtomicWaker::new(),
        }))
    }
    fn revoke(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        // Unlike bare Drop, mio's explicit disconnect cancels pending writes
        // too and discards buffered data. Always wake a pending consumer: native
        // cancellation alone need not produce a fresh readiness event for it.
        let result = self.server.disconnect();
        let acceptable = match result {
            Ok(()) => true,
            Err(error) => {
                // Backstop native cancellation even when disconnect reports an
                // already-disconnected peer. Never reopen the endpoint name.
                let cancelled =
                    unsafe { CancelIoEx(self.server.as_raw_handle(), std::ptr::null()) };
                let cancel_ok = cancelled != 0
                    || io::Error::last_os_error().raw_os_error() == Some(ERROR_NOT_FOUND as i32);
                cancel_ok
                    && matches!(error.raw_os_error(), Some(code) if
                    code == ERROR_PIPE_NOT_CONNECTED as i32 || code == ERROR_BROKEN_PIPE as i32 || code == ERROR_NO_DATA as i32)
            }
        };
        self.wake.wake();
        if acceptable {
            Ok(())
        } else {
            Err(Error::Storage)
        }
    }
    fn check(&self, cx: &Context<'_>) -> io::Result<()> {
        self.wake.register(cx.waker());
        if self.closed.load(Ordering::Acquire) {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = self.revoke();
    }
}

/// Strong same-object cancellation capability. Not serializable; cancellation
/// is not a native retirement or callback-drain receipt.
#[derive(Clone)]
pub struct PlainIoRevoker {
    input: Arc<Endpoint>,
    output: Arc<Endpoint>,
}
impl PlainIoRevoker {
    pub fn revoke(&self) -> Result<()> {
        let input = self.input.revoke();
        let output = self.output.revoke();
        input.and(output)
    }
}

/// Retain this owner until all stream producers have stopped and been joined.
/// Drop requests cancellation; it never publishes a lifecycle closure.
pub struct PlainIo {
    revoker: PlainIoRevoker,
    child: Option<(File, File)>,
    parent: Option<(PlainParentWrite, PlainParentRead)>,
}
impl PlainIo {
    /// Requires an active Tokio runtime with IO enabled. No process, environment
    /// read, background task, blocking reader or credential is created.
    pub async fn prepare() -> Result<Self> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::Configuration)?;
        let id = uuid::Uuid::new_v4();
        Self::prepare_named(
            &format!(r"\\.\pipe\acpflow-plain-io-{id}-stdin"),
            &format!(r"\\.\pipe\acpflow-plain-io-{id}-stdout"),
        )
        .await
    }
    async fn prepare_named(input_name: &str, output_name: &str) -> Result<Self> {
        let input = Endpoint::create(input_name, false)?;
        let child_input = OpenOptions::new()
            .read(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(input_name)
            .map_err(|_| Error::Storage)?;
        let output = Endpoint::create(output_name, true)?;
        let child_output = OpenOptions::new()
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(output_name)
            .map_err(|_| Error::Storage)?;
        // Clients already belong to this setup future. Dropping a partial
        // setup owns/drops every endpoint; nothing has been handed to a child.
        input.server.connect().await.map_err(|_| Error::Storage)?;
        output.server.connect().await.map_err(|_| Error::Storage)?;
        Ok(Self {
            revoker: PlainIoRevoker {
                input: input.clone(),
                output: output.clone(),
            },
            child: Some((child_input, child_output)),
            parent: Some((PlainParentWrite(input), PlainParentRead(output))),
        })
    }
    /// Custody may accept only a complete, unused pair. Previously extracted
    /// endpoints cannot be retroactively enrolled in callback/producer leases.
    pub(super) fn check_pristine(&self) -> Result<()> {
        self.ensure_open()?;
        if self.child.is_none() || self.parent.is_none() {
            return Err(Error::Transition);
        }
        Ok(())
    }
    /// One-shot synchronous child stdin/read and stdout/write endpoints.
    pub fn take_child_stdio(&mut self) -> Result<(File, File)> {
        self.ensure_open()?;
        self.child.take().ok_or(Error::Transition)
    }
    /// One-shot parent stdin/write and stdout/read streams.
    pub fn take_parent_streams(&mut self) -> Result<(PlainParentWrite, PlainParentRead)> {
        self.ensure_open()?;
        self.parent.take().ok_or(Error::Transition)
    }
    pub fn revoker(&self) -> PlainIoRevoker {
        self.revoker.clone()
    }
    fn ensure_open(&self) -> Result<()> {
        if self.revoker.input.closed.load(Ordering::Acquire)
            || self.revoker.output.closed.load(Ordering::Acquire)
        {
            Err(Error::Transition)
        } else {
            Ok(())
        }
    }
}
impl Drop for PlainIo {
    fn drop(&mut self) {
        let _ = self.revoker.revoke();
    }
}

pub struct PlainParentRead(Arc<Endpoint>);
pub struct PlainParentWrite(Arc<Endpoint>);
impl AsRawHandle for PlainParentRead {
    fn as_raw_handle(&self) -> RawHandle {
        self.0.server.as_raw_handle()
    }
}
impl AsRawHandle for PlainParentWrite {
    fn as_raw_handle(&self) -> RawHandle {
        self.0.server.as_raw_handle()
    }
}
impl AsyncRead for PlainParentRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            self.0.check(cx)?;
            ready!(self.0.server.poll_read_ready(cx))?;
            match self.0.server.try_read(buffer.initialize_unfilled()) {
                Ok(count) => {
                    buffer.advance(count);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}
impl AsyncWrite for PlainParentWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            self.0.check(cx)?;
            ready!(self.0.server.poll_write_ready(cx))?;
            match self.0.server.try_write(bytes) {
                Ok(count) => return Poll::Ready(Ok(count)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.check(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A one-shot pipe has no reconnect or half-open reuse. Explicit shutdown
        // revokes this direction; successful writes are not peer ACKs.
        Poll::Ready(self.0.revoke().map_err(|_| io::ErrorKind::Other.into()))
    }
}

#[cfg(test)]
#[path = "../../tests/support/m3_plain_io_independent.rs"]
mod independent;
