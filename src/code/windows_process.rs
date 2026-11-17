//! Native creation permits an opaque lifetime handle outside CRT stdio and
//! attaches the existing memory/kill-on-close Job before any worker code runs.
use super::{CodeLimits, platform::Job};
use std::{
    fs::{File, OpenOptions},
    io,
    mem::{size_of, zeroed},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle},
        process::ExitStatusExt,
    },
    path::Path,
    process::ExitStatus,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{Pipes::CreatePipe, Threading::*},
};

fn checked(value: i32) -> io::Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn owned(handle: HANDLE) -> OwnedHandle {
    // All callers use successful native APIs returning a newly owned handle.
    unsafe { OwnedHandle::from_raw_handle(handle) }
}
fn inheritable(handle: &impl AsRawHandle) -> io::Result<OwnedHandle> {
    let mut result = null_mut();
    checked(unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle.as_raw_handle(),
            GetCurrentProcess(),
            &mut result,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    })?;
    Ok(owned(result))
}
fn pipe() -> io::Result<(File, File)> {
    let mut read = null_mut();
    let mut write = null_mut();
    checked(unsafe { CreatePipe(&mut read, &mut write, null(), 0) })?;
    Ok((File::from(owned(read)), File::from(owned(write))))
}
struct Attributes {
    _storage: Vec<u128>,
    pointer: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Attributes {
    fn new() -> io::Result<Self> {
        let mut bytes = 0;
        unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut bytes) };
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0u128; bytes.div_ceil(size_of::<u128>())];
        let pointer = storage.as_mut_ptr().cast();
        checked(unsafe { InitializeProcThreadAttributeList(pointer, 2, 0, &mut bytes) })?;
        Ok(Self {
            _storage: storage,
            pointer,
        })
    }
    fn set(&mut self, attribute: u32, handles: &[HANDLE]) -> io::Result<()> {
        checked(unsafe {
            UpdateProcThreadAttribute(
                self.pointer,
                0,
                attribute as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                null_mut(),
                null(),
            )
        })
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.pointer) };
    }
}

pub(super) type Stdin = File;
pub(super) struct Child {
    process: OwnedHandle,
    pid: u32,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
}
impl Child {
    pub fn id(&self) -> u32 {
        self.pid
    }
    pub fn kill(&mut self) -> io::Result<()> {
        checked(unsafe { TerminateProcess(self.as_raw_handle(), 1) })
    }
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if unsafe { WaitForSingleObject(self.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        self.status()
    }
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match unsafe { WaitForSingleObject(self.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => self.status().map(Some),
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }
    fn status(&self) -> io::Result<ExitStatus> {
        let mut value = 0;
        checked(unsafe { GetExitCodeProcess(self.as_raw_handle(), &mut value) })?;
        Ok(ExitStatus::from_raw(value))
    }
}
impl AsRawHandle for Child {
    fn as_raw_handle(&self) -> RawHandle {
        self.process.as_raw_handle()
    }
}

pub(super) fn spawn(
    executable: &Path,
    limits: &CodeLimits,
    job: &Job,
    lifetime: Option<&File>,
) -> io::Result<Child> {
    spawn_inner(executable, limits, job, lifetime, None)
}
#[cfg(feature = "test-hooks")]
pub(super) fn spawn_with_progress(
    executable: &Path,
    limits: &CodeLimits,
    job: &Job,
    lifetime: Option<&File>,
    progress: RawHandle,
) -> io::Result<Child> {
    spawn_inner(executable, limits, job, lifetime, Some(progress))
}
fn spawn_inner(
    executable: &Path,
    limits: &CodeLimits,
    job: &Job,
    lifetime: Option<&File>,
    progress: Option<RawHandle>,
) -> io::Result<Child> {
    let application = executable.as_os_str().encode_wide().collect::<Vec<_>>();
    if application.is_empty() || application.contains(&0) || application.contains(&34) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut command = vec![34];
    command.extend_from_slice(&application);
    command.extend([34, 32]);
    command.extend(
        format!(
            "{} {} {}",
            limits.memory_mb, limits.stack_kb, limits.timeout_ms
        )
        .encode_utf16(),
    );
    let application = application.into_iter().chain([0]).collect::<Vec<_>>();
    let mut environment = Vec::new();
    // Same sole environment allowance as the former Command path. No code,
    // secrets, flow input or lifetime path/handle enters argv or env. The sole
    // optional extra argument below is a test-only anonymous observation handle.
    if let Some(root) = std::env::var_os("SystemRoot") {
        let value = root.encode_wide().collect::<Vec<_>>();
        if value.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        environment.extend("SystemRoot=".encode_utf16());
        environment.extend(value);
        environment.push(0);
    }
    environment.extend([0, 0]);
    let (child_input, input) = pipe()?;
    let (output, child_output) = pipe()?;
    let errors = OpenOptions::new().write(true).open("NUL")?;
    let input_handle = inheritable(&child_input)?;
    let output_handle = inheritable(&child_output)?;
    let error_handle = inheritable(&errors)?;
    let private = lifetime.map(inheritable).transpose()?;
    let progress = progress
        .map(|raw| {
            // This borrow is supplied only by an Arc-owned private mapping
            // retained throughout creation; it is not an argv-derived handle.
            let borrowed = unsafe { BorrowedHandle::borrow_raw(raw) };
            inheritable(&borrowed)
        })
        .transpose()?;
    let mut handles = vec![
        input_handle.as_raw_handle(),
        output_handle.as_raw_handle(),
        error_handle.as_raw_handle(),
    ];
    if let Some(private) = &private {
        handles.push(private.as_raw_handle());
    }
    if let Some(progress) = &progress {
        handles.push(progress.as_raw_handle());
        command.extend(
            format!(" --test-vm-progress={}", progress.as_raw_handle() as usize).encode_utf16(),
        );
    }
    command.push(0);
    let jobs = [job.raw_handle()];
    let mut attributes = Attributes::new()?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attributes.pointer;
    let mut process: PROCESS_INFORMATION = unsafe { zeroed() };
    checked(unsafe {
        CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            null(),
            &startup.StartupInfo,
            &mut process,
        )
    })?;
    // From this point there are no fallible setup operations; Process owns the
    // child immediately. The private inherited reference is never a CRT fd.
    let child = Child {
        process: owned(process.hProcess),
        pid: process.dwProcessId,
        stdin: Some(input),
        stdout: Some(output),
    };
    drop(owned(process.hThread));
    Ok(child)
}
