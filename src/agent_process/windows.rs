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

/// Plain pre-authorization stage. Every path retains the inherited credential
/// and kill-on-close Job. This stage deliberately cannot launch any Runtime.
#[cfg(feature = "integration")]
pub(super) fn run_plain(nonce: &str, parent: u32) -> Result<()> {
    let (_credential, volume, index) = credential()?;
    let _job = Job::enter(nonce)?;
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
    // No plain Authorized/send stage exists yet. EOF or any attempted grant
    // exits this trusted helper. A qualified controller may retain the original
    // Job handle and must explicitly terminate/confirm it during retirement.
    let mut byte = [0u8; 1];
    let _ = control.read(&mut byte);
    Err(Error::Transition)
}
