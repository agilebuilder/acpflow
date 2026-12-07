//! Trusted launcher containment. Joining the kill-on-close job precedes the
//! first third-party spawn; standard Command retains Windows argument handling.
use super::*;
use std::{
    fs::{File, OpenOptions},
    mem::zeroed,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Command, Stdio},
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::*,
    System::{JobObjects::*, Pipes::*, Threading::*},
};

fn io<T>(value: std::io::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Storage)
}
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}
struct Job(OwnedHandle);
impl Job {
    fn enter(nonce: &str) -> Result<Self> {
        let name = wide(&format!("Global\\acpflow-agent-{nonce}"));
        let handle = crate::vault::private_file::with_owner_security(GENERIC_ALL, |security| {
            unsafe {
                SetLastError(0);
            }
            let handle = unsafe { CreateJobObjectW(security, name.as_ptr()) };
            if handle.is_null() {
                return Err(Error::Storage);
            }
            let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
            let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
            if existed {
                return Err(Error::Conflict);
            }
            Ok(handle)
        })?;
        let job = Self(handle);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&limits) as u32,
            )
        } == 0
        {
            return Err(Error::Storage);
        }
        // This is the trusted broker, never the calling engine/test process.
        if unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), GetCurrentProcess()) } == 0 {
            return Err(Error::Storage);
        }
        Ok(job)
    }
    fn terminate(&self) -> ! {
        unsafe {
            TerminateJobObject(self.0.as_raw_handle(), 73);
        }
        // If containment termination itself fails, never return into a path
        // which could spawn or grant more work. Closing our last handle retries.
        std::process::exit(73)
    }
}

fn birth() -> Result<String> {
    let mut creation: FILETIME = unsafe { zeroed() };
    let (mut exit, mut kernel, mut user) = (creation, creation, creation);
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(Error::Storage);
    }
    Ok(format!(
        "windows:{}",
        (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime)
    ))
}
fn credential() -> Result<(File, u32, u64)> {
    let handle = unsafe {
        windows_sys::Win32::System::Console::GetStdHandle(
            windows_sys::Win32::System::Console::STD_ERROR_HANDLE,
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(Error::Storage);
    }
    // The parent supplied its readonly lifetime reference as broker stderr.
    // Third-party stderr is a writable null sink, never this metadata file.
    let file = unsafe { File::from_raw_handle(handle) };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.nFileSizeHigh != 0
        || info.nFileSizeLow != 0
        || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(Error::Storage);
    }
    Ok((
        file,
        info.dwVolumeSerialNumber,
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}

pub(super) fn run(nonce: &str, parent: u32) -> Result<()> {
    let (_credential, volume, index) = credential()?;
    let job = Arc::new(Job::enter(nonce)?);
    let endpoint = format!("\\\\.\\pipe\\acpflow-agent-{nonce}");
    let mut control = io(OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(endpoint))?;
    let mut server = 0;
    if unsafe { GetNamedPipeServerProcessId(control.as_raw_handle(), &mut server) } == 0
        || server != parent
    {
        return Err(Error::Corrupt);
    }
    write_frame(
        &mut control,
        &Ready {
            protocol: PROTOCOL.into(),
            nonce: nonce.into(),
            pid: unsafe { GetCurrentProcessId() },
            creation: birth()?,
            container: Container::WindowsJob {
                name: format!("Global\\acpflow-agent-{nonce}"),
            },
            credential: Credential::Windows { volume, index },
        },
    )?;
    // The controller may send this only after committing our native identity.
    let payload: Authorization = read_frame(&mut control)?;
    payload.validate(nonce)?;
    let monitor = job.clone();
    std::thread::Builder::new()
        .name("agent-owner-liveness".into())
        .spawn(move || {
            let mut byte = [0u8; 1];
            let _ = control.read(&mut byte);
            // EOF or any unsolicited byte revokes the grant. This kills the broker
            // too; the durable controller must independently confirm job exit.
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
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = io(command.spawn())?;
    drop(command);
    // We have no breakaway flags, and the job disallows breakaway: ordinary
    // descendants join at creation. Check the immediate child's membership.
    let mut member = 0;
    if unsafe { IsProcessInJob(child.as_raw_handle(), job.0.as_raw_handle(), &mut member) } == 0
        || member == 0
    {
        job.terminate();
    }
    drop(payload);
    let _status = io(child.wait())?;
    // Normal completion also reaps the contained tree, including descendants
    // which outlive the main Agent. No memory/process-count quota is imposed.
    job.terminate()
}

/// Separate plain payload, inherited authentication environment and native Job.
/// Natural Runtime exit preserves custody until explicit control retirement.
#[cfg(feature = "integration")]
pub(super) fn run_plain(nonce: &str, parent: u32) -> Result<()> {
    let (_credential, volume, index) = credential()?;
    let job = Arc::new(Job::enter(nonce)?);
    let endpoint = format!("\\\\.\\pipe\\acpflow-agent-{nonce}");
    let mut control = io(OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(endpoint))?;
    let mut server = 0;
    if unsafe { GetNamedPipeServerProcessId(control.as_raw_handle(), &mut server) } == 0
        || server != parent
    {
        return Err(Error::Corrupt);
    }
    let prepare = plain_protocol::PlainPrepare::read_frame(&mut control)?;
    if prepare.protocol != plain_protocol::WINDOWS_PROTOCOL
        || prepare.nonce != nonce
        || prepare.origin.parent_pid != parent
        || prepare.origin.parent_creation != super::windows_control::plain_parent_birth(parent)?
        || prepare.origin.credential != (Credential::Windows { volume, index })
    {
        return Err(Error::Corrupt);
    }
    let ready = plain_protocol::PlainReady {
        v: 1,
        protocol: plain_protocol::WINDOWS_PROTOCOL.into(),
        nonce: nonce.into(),
        purpose: prepare.origin.purpose.ok_or(Error::Corrupt)?,
        native: Ready {
            protocol: plain_protocol::WINDOWS_PROTOCOL.into(),
            nonce: nonce.into(),
            pid: unsafe { GetCurrentProcessId() },
            creation: birth()?,
            container: Container::WindowsJob {
                name: format!("Global\\acpflow-agent-{nonce}"),
            },
            credential: Credential::Windows { volume, index },
        },
    };
    ready.write_frame(&mut control)?;
    let payload = match plain_protocol::PlainAuthorization::read_frame(&mut control) {
        Ok(payload) => payload,
        Err(_) => job.terminate(),
    };
    if payload.protocol != ready.protocol
        || payload.nonce != ready.nonce
        || payload.origin != ready.purpose
    {
        job.terminate();
    }
    let monitor_job = job.clone();
    let monitor = std::thread::Builder::new()
        .name("plain-agent-owner-liveness".into())
        .spawn(move || {
            let mut byte = [0u8; 1];
            let _ = control.read(&mut byte);
            // EOF, error and any unsolicited data revoke the original tree,
            // even while the controller retains a second handle to this Job.
            monitor_job.terminate();
        })
        .map_err(|_| Error::Storage)?;
    let mut command = Command::new(&payload.execution_runtime.command);
    command
        .args(&payload.execution_runtime.args)
        .current_dir(&payload.execution_workspace)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => job.terminate(),
    };
    drop(command);
    // Runtime already owns duplicated child stdio. Release the helper copies
    // through their CRT owners, not borrowed Win32 handles. Fail closed before
    // waiting/parking if either ownership table cannot be synchronized.
    if release_plain_stdio(&_credential).is_err() {
        job.terminate();
    }
    // The verified helper belongs to this original Job; neither the Job nor
    // CreateProcess permits breakaway. Kernel inheritance contains the Runtime
    // at creation, before its first instruction. Do not infer failed custody
    // from a post-spawn membership query racing a Runtime's natural exit.
    drop(payload);
    if child.wait().is_err() {
        job.terminate();
    }
    // The completed Runtime handle is no longer a custody witness. Release it
    // before parking; helper/credential/original Job remain continuously held.
    drop(child);
    // Do not close the credential/Job on natural Runtime completion. The
    // control monitor owns explicit retirement; join cannot release custody.
    let _ = monitor.join();
    job.terminate()
}

/// Redirect only the plain helper's own standard descriptors after inheritance.
/// CRT owns fd0/fd1: closing GetStdHandle directly would leave stale CRT owners.
#[cfg(feature = "integration")]
fn release_plain_stdio(credential: &File) -> Result<()> {
    use std::ffi::{c_char, c_int};
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
    };
    // Resolve against the target's existing C runtime, never a second CRT.
    unsafe extern "C" {
        fn _get_osfhandle(fd: c_int) -> isize;
        fn _open(path: *const c_char, flags: c_int, ...) -> c_int;
        fn _dup2(source: c_int, destination: c_int) -> c_int;
        fn _close(fd: c_int) -> c_int;
    }
    struct NullFd(c_int);
    impl Drop for NullFd {
        fn drop(&mut self) {
            unsafe {
                _close(self.0);
            }
        }
    }
    // No Rust stdio locks/readers/writers are created by the plain helper.
    // Validate all aliases before replacing either descriptor. Never touch fd2.
    let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let output = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let error = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if input.is_null()
        || output.is_null()
        || input == INVALID_HANDLE_VALUE
        || output == INVALID_HANDLE_VALUE
        || input == output
        || input == error
        || output == error
        || input == credential.as_raw_handle()
        || output == credential.as_raw_handle()
        || unsafe { _get_osfhandle(0) } != input as isize
        || unsafe { _get_osfhandle(1) } != output as isize
    {
        return Err(Error::Corrupt);
    }
    // _O_RDWR | _O_BINARY | _O_NOINHERIT. No creation mode argument is used.
    let fd = unsafe { _open(c"\\\\.\\NUL".as_ptr(), 0x0002 | 0x8000 | 0x0080) };
    if fd < 0 {
        return Err(Error::Storage);
    }
    let null = NullFd(fd);
    if null.0 < 3 {
        return Err(Error::Corrupt);
    }
    if unsafe { SetStdHandle(STD_INPUT_HANDLE, std::ptr::null_mut()) } == 0
        || unsafe { SetStdHandle(STD_OUTPUT_HANDLE, std::ptr::null_mut()) } == 0
        || unsafe { _dup2(null.0, 0) } != 0
        || unsafe { _dup2(null.0, 1) } != 0
    {
        return Err(Error::Storage);
    }
    let input = unsafe { _get_osfhandle(0) };
    let output = unsafe { _get_osfhandle(1) };
    if input == -1
        || input == -2
        || output == -1
        || output == -2
        || unsafe { SetStdHandle(STD_INPUT_HANDLE, input as _) } == 0
        || unsafe { SetStdHandle(STD_OUTPUT_HANDLE, output as _) } == 0
    {
        return Err(Error::Storage);
    }
    Ok(())
}
