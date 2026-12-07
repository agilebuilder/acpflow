//! Independent closed-stdio evidence. Mounted privately in plain IO module.
//! This fixture grants no native custody, authentication or Runtime authority.
use super::PlainIo;
use std::{
    fs::{self, File},
    os::windows::{io::AsRawHandle, process::CommandExt},
    path::PathBuf,
    pin::Pin,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Default)]
struct WakeCount(AtomicUsize);
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

async fn expect_wake(counter: &WakeCount) {
    let started = Instant::now();
    while counter.0.load(Ordering::SeqCst) == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "revoker failed to wake pending caller"
        );
        tokio::task::yield_now().await;
    }
}
use windows_sys::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
    System::{
        Pipes::{GetNamedPipeInfo, GetNamedPipeServerProcessId},
        Threading::GetProcessId,
    },
};

struct TaskChild {
    root: PathBuf,
    child: Child,
    joined: bool,
}

impl TaskChild {
    fn spawn(mode: &str, input: File, output: File) -> Self {
        for file in [&input, &output] {
            let handle = file.as_raw_handle() as HANDLE;
            // SAFETY: file owns a live handle throughout both calls.
            assert_eq!(unsafe { GetFileType(handle) }, FILE_TYPE_PIPE);
            let mut server = 0;
            assert_ne!(
                unsafe { GetNamedPipeServerProcessId(handle, &mut server) },
                0
            );
            assert_eq!(server, std::process::id());
        }
        let directory = tempfile::Builder::new()
            .prefix("acpflow-independent-c42-io-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(directory.path()).unwrap();
        let _preserved = directory.keep();
        let Some(peer_path) = option_env!("M3_PLAIN_IO_PEER") else {
            panic!("frozen peer compile-time path");
        };
        let peer = PathBuf::from(peer_path);
        assert!(peer.is_absolute() && peer.is_file());
        let child = Command::new(&peer)
            .arg(mode)
            .arg(&root)
            .current_dir(&root)
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .unwrap();
        eprintln!("C42_IO_TASK_ROOT={}", root.display());
        let result = Self {
            root,
            child,
            joined: false,
        };
        // SAFETY: retained Child owns this exact live process handle. Construct
        // the cleanup guard first, so even an assertion failure owns cleanup.
        assert_eq!(
            unsafe { GetProcessId(result.child.as_raw_handle() as HANDLE) },
            result.child.id()
        );
        result
    }

    async fn ready(&self) {
        let started = Instant::now();
        while !self.root.join("ready").is_file() {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "peer readiness deadline"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(fs::read(self.root.join("ready")).unwrap(), b"park");
    }

    async fn finish(&mut self, release: bool) {
        if release {
            fs::write(self.root.join("release"), b"release").unwrap();
        }
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.joined = true;
                assert!(status.success(), "closed peer failed");
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "peer join deadline"
            );
            tokio::task::yield_now().await;
        }
        assert!(self.root.join("completed").is_file());
    }
}

impl Drop for TaskChild {
    fn drop(&mut self) {
        if self.joined {
            return;
        }
        // Failure cleanup addresses only the exact retained Child. Never scan
        // PIDs, terminate a tree, remove a directory, or start a helper.
        let _ = self.child.kill();
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(5) {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                self.joined = true;
                return;
            }
            std::thread::yield_now();
        }
        let _ = fs::write(self.root.join("cleanup-unjoined"), b"unjoined");
    }
}

#[tokio::test]
async fn independent_io_real_stdio_roundtrip_take_once_and_eof() {
    let mut staged = PlainIo::prepare().await.unwrap();
    let (input, output) = staged.take_child_stdio().unwrap();
    assert!(staged.take_child_stdio().is_err());
    let (mut writer, mut reader) = staged.take_parent_streams().unwrap();
    assert!(staged.take_parent_streams().is_err());
    assert_ne!(writer.as_raw_handle(), reader.as_raw_handle());
    let mut peer = TaskChild::spawn("echo", input, output);
    writer.write_all(b"independent!").await.unwrap();
    writer.flush().await.unwrap();
    let mut response = [0; 12];
    reader.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"stdio-reply!");
    peer.finish(false).await;
    let mut tail = [0; 1];
    assert_eq!(reader.read(&mut tail).await.unwrap(), 0);
    // Pinned mio may accept one buffered write and report its eventual failure
    // on the next write; Tokio NamedPipeServer flush is intentionally a no-op.
    let mut broken = false;
    for _ in 0..4 {
        if writer.write_all(b"after-exit").await.is_err() {
            broken = true;
            break;
        }
    }
    assert!(broken, "peer exit did not produce broken pipe");
    staged.revoker().revoke().unwrap();
    staged.revoker().revoke().unwrap();
}

#[tokio::test]
async fn independent_io_pending_read_revoke_wakes_exact_object() {
    let mut staged = PlainIo::prepare().await.unwrap();
    let revoker = staged.revoker();
    let other_revoker = revoker.clone();
    let (input, output) = staged.take_child_stdio().unwrap();
    let (_writer, mut reader) = staged.take_parent_streams().unwrap();
    let raw = reader.as_raw_handle();
    let mut peer = TaskChild::spawn("park", input, output);
    peer.ready().await;
    let wake = Arc::new(WakeCount::default());
    let waker = Waker::from(wake.clone());
    let mut context = Context::from_waker(&waker);
    let mut bytes = [0; 16];
    let mut buffer = ReadBuf::new(&mut bytes);
    assert!(
        Pin::new(&mut reader)
            .poll_read(&mut context, &mut buffer)
            .is_pending()
    );
    wake.0.store(0, Ordering::SeqCst);
    revoker.revoke().unwrap();
    expect_wake(&wake).await;
    match Pin::new(&mut reader).poll_read(&mut context, &mut buffer) {
        Poll::Ready(Err(_)) => {}
        Poll::Ready(Ok(())) => assert!(buffer.filled().is_empty()),
        Poll::Pending => panic!("revoked read remained pending"),
    }
    assert_eq!(reader.as_raw_handle(), raw);
    drop(staged);
    other_revoker.revoke().unwrap();
    // The revoker and stream still own the original disconnected native pipe.
    assert_eq!(unsafe { GetFileType(raw as HANDLE) }, FILE_TYPE_PIPE);
    peer.finish(true).await;
}

#[tokio::test]
async fn independent_io_pending_write_revoke_wakes_and_refuses_more_bytes() {
    let mut staged = PlainIo::prepare().await.unwrap();
    let revoker = staged.revoker();
    let (input, output) = staged.take_child_stdio().unwrap();
    let (mut writer, _reader) = staged.take_parent_streams().unwrap();
    let raw = writer.as_raw_handle();
    let mut outbound_capacity = 0;
    let mut inbound_capacity = 0;
    // SAFETY: the child stdin File retains this exact pipe's GENERIC_READ
    // client handle until handoff. Querying the write-only server would require
    // extra read-attributes rights; do not broaden its production role.
    assert_ne!(
        unsafe {
            GetNamedPipeInfo(
                input.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                &mut outbound_capacity,
                &mut inbound_capacity,
                std::ptr::null_mut(),
            )
        },
        0
    );
    // Use the conservative maximum so client/server directional naming cannot
    // understate the pipe's observed kernel buffer bound.
    let outbound_capacity = outbound_capacity.max(inbound_capacity);
    assert!(outbound_capacity > 0 && outbound_capacity <= 32 * 1024 * 1024);
    let mut peer = TaskChild::spawn("park", input, output);
    peer.ready().await;
    let wake = Arc::new(WakeCount::default());
    let waker = Waker::from(wake.clone());
    let mut context = Context::from_waker(&waker);
    let bytes = [0x51; 65_536];
    let mut accepted = 0usize;
    loop {
        wake.0.store(0, Ordering::SeqCst);
        match Pin::new(&mut writer).poll_write(&mut context, &bytes) {
            Poll::Pending if accepted > outbound_capacity as usize => break,
            Poll::Pending => {
                // Initial driver readiness or the first buffered write is not
                // sufficient evidence of an actual blocked native write. The
                // peer never reads: submit more than the observed pipe quota.
                expect_wake(&wake).await;
            }
            Poll::Ready(Ok(count)) => {
                assert!(count > 0, "unexpected zero write before cancellation");
                accepted += count;
                assert!(accepted <= 32 * 1024 * 1024, "unbounded pipe buffering");
            }
            Poll::Ready(Err(_)) => panic!("write failed before revocation"),
        }
    }
    eprintln!("C42_IO_WRITE_ACCEPTED={accepted} C42_IO_OUTBOUND_BUFFER={outbound_capacity}");
    wake.0.store(0, Ordering::SeqCst);
    revoker.revoke().unwrap();
    expect_wake(&wake).await;
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut context, b"forbidden"),
        Poll::Ready(Err(_))
    ));
    assert_eq!(writer.as_raw_handle(), raw);
    drop(staged);
    revoker.revoke().unwrap();
    assert_eq!(unsafe { GetFileType(raw as HANDLE) }, FILE_TYPE_PIPE);
    peer.finish(true).await;
}

#[tokio::test]
async fn independent_io_first_instance_and_partial_setup_cleanup() {
    let first = format!(r"\\.\pipe\acpflow-independent-c42-{}", uuid::Uuid::new_v4());
    let second = format!(r"\\.\pipe\acpflow-independent-c42-{}", uuid::Uuid::new_v4());
    // Equal names force second-endpoint creation failure after the first opens.
    assert!(PlainIo::prepare_named(&first, &first).await.is_err());
    // Cancelled native operations/queued IOCP events may still hold the exact
    // first object until this same runtime drains their completion references.
    // Preserve the original required name reacquisition, with a finite barrier.
    let release_started = Instant::now();
    let mut attempts = 0usize;
    let staged = loop {
        assert!(
            release_started.elapsed() < Duration::from_secs(5),
            "partial setup release deadline after {attempts} attempts"
        );
        attempts += 1;
        match PlainIo::prepare_named(&first, &second).await {
            Ok(staged) => {
                assert!(release_started.elapsed() < Duration::from_secs(5));
                break staged;
            }
            Err(crate::Error::Storage) => tokio::task::yield_now().await,
            Err(_) => panic!("unexpected setup error while awaiting exact-name release"),
        }
    };
    eprintln!(
        "C42_IO_RELEASE_ATTEMPTS={attempts} C42_IO_RELEASE_SECONDS={:.6}",
        release_started.elapsed().as_secs_f64()
    );
    assert!(PlainIo::prepare_named(&first, &second).await.is_err());
    staged.revoker().revoke().unwrap();
    drop(staged);
}
