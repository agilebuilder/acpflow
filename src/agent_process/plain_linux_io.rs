//! One-shot anonymous Linux transport. Revocation closes the original parent
//! descriptors and wakes suspended consumers; no hidden reader/task is spawned.
use crate::{Error, Result};
use futures_util::task::AtomicWaker;
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, unix::AsyncFd};

struct Endpoint {
    file: Mutex<Option<AsyncFd<File>>>,
    closed: AtomicBool,
    wake: AtomicWaker,
}
fn unavailable() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}
impl Endpoint {
    fn new(file: File) -> Result<Arc<Self>> {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                != 0
        {
            return Err(Error::Storage);
        }
        // SAFETY: AsyncFd owns the File exclusively. No inner/raw descriptor
        // escapes; revocation drops the whole AsyncFd before closing its File.
        let registered = unsafe { AsyncFd::register(file) }.map_err(|_| Error::Storage)?;
        Ok(Arc::new(Self {
            file: Mutex::new(Some(registered)),
            closed: AtomicBool::new(false),
            wake: AtomicWaker::new(),
        }))
    }
    fn revoke(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        let result = self
            .file
            .lock()
            .map(|mut file| {
                drop(file.take());
            })
            .map_err(|_| Error::Storage);
        self.wake.wake();
        result
    }
}
fn pipe() -> Result<(File, File)> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(Error::Storage);
    }
    let read = unsafe { File::from_raw_fd(fds[0]) };
    let write = unsafe { File::from_raw_fd(fds[1]) };
    if fds.iter().any(|fd| *fd <= libc::STDERR_FILENO) {
        return Err(Error::Storage);
    }
    Ok((read, write))
}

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
pub struct PlainIo {
    revoker: PlainIoRevoker,
    child: Option<(File, File)>,
    parent: Option<(PlainParentWrite, PlainParentRead)>,
}
impl PlainIo {
    pub async fn prepare() -> Result<Self> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::Configuration)?;
        let (child_input, parent_input) = pipe()?;
        let input = Endpoint::new(parent_input)?;
        let (parent_output, child_output) = pipe()?;
        let output = Endpoint::new(parent_output)?;
        Ok(Self {
            revoker: PlainIoRevoker {
                input: input.clone(),
                output: output.clone(),
            },
            child: Some((child_input, child_output)),
            parent: Some((PlainParentWrite(input), PlainParentRead(output))),
        })
    }
    pub(super) fn check_pristine(&self) -> Result<()> {
        self.ensure_open()?;
        if self.child.is_none() || self.parent.is_none() {
            return Err(Error::Transition);
        }
        Ok(())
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
    pub fn take_child_stdio(&mut self) -> Result<(File, File)> {
        self.ensure_open()?;
        self.child.take().ok_or(Error::Transition)
    }
    pub fn take_parent_streams(&mut self) -> Result<(PlainParentWrite, PlainParentRead)> {
        self.ensure_open()?;
        self.parent.take().ok_or(Error::Transition)
    }
    pub fn revoker(&self) -> PlainIoRevoker {
        self.revoker.clone()
    }
}
impl Drop for PlainIo {
    fn drop(&mut self) {
        let _ = self.revoker.revoke();
    }
}
pub struct PlainParentRead(Arc<Endpoint>);
pub struct PlainParentWrite(Arc<Endpoint>);
impl AsyncRead for PlainParentRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.wake.register(cx.waker());
        if self.0.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(unavailable()));
        }
        let lock = match self.0.file.lock() {
            Ok(lock) => lock,
            Err(_) => return Poll::Ready(Err(io::ErrorKind::Other.into())),
        };
        let Some(fd) = lock.as_ref() else {
            return Poll::Ready(Err(unavailable()));
        };
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let mut readiness = ready!(fd.poll_read_ready(cx))?;
            match readiness.try_io(|fd| {
                let mut file = fd.get_ref();
                file.read(buffer.initialize_unfilled())
            }) {
                Ok(Ok(count)) => {
                    buffer.advance(count);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_) => continue,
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
        self.0.wake.register(cx.waker());
        if self.0.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(unavailable()));
        }
        let lock = match self.0.file.lock() {
            Ok(lock) => lock,
            Err(_) => return Poll::Ready(Err(io::ErrorKind::Other.into())),
        };
        let Some(fd) = lock.as_ref() else {
            return Poll::Ready(Err(unavailable()));
        };
        loop {
            let mut readiness = ready!(fd.poll_write_ready(cx))?;
            match readiness.try_io(|fd| {
                let mut file = fd.get_ref();
                file.write(bytes)
            }) {
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(result) => return Poll::Ready(result),
                Err(_) => continue,
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.0.closed.load(Ordering::Acquire) {
            Poll::Ready(Err(unavailable()))
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.revoke().map_err(|_| io::ErrorKind::Other.into()))
    }
}
