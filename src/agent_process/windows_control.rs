//! Private controller endpoint. It authenticates the connected native process,
//! metadata credential and job before the caller may commit/authorize execution.
use super::*;
use std::{
    fs::File,
    mem::zeroed,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::*,
    System::{IO::*, JobObjects::*, Pipes::*, Threading::*},
};

const IO_TIMEOUT_MS: u32 = 30_000;
const JOB_QUERY: u32 = 4;
#[cfg(all(test, feature = "integration"))]
#[path = "../../tests/support/m3_plain_original_job_independent.rs"]
mod original_job_independent;

fn checked(value: i32) -> std::io::Result<()> {
    if value == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

struct Pipe(File);
impl Pipe {
    fn operation(
        &self,
        buffer: *mut u8,
        length: u32,
        write: bool,
        connect: bool,
    ) -> std::io::Result<usize> {
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let event = unsafe { OwnedHandle::from_raw_handle(event) };
        let mut overlapped: OVERLAPPED = unsafe { zeroed() };
        overlapped.hEvent = event.as_raw_handle();
        let ok = unsafe {
            if connect {
                ConnectNamedPipe(self.0.as_raw_handle(), &mut overlapped)
            } else if write {
                WriteFile(
                    self.0.as_raw_handle(),
                    buffer,
                    length,
                    ptr::null_mut(),
                    &mut overlapped,
                )
            } else {
                ReadFile(
                    self.0.as_raw_handle(),
                    buffer,
                    length,
                    ptr::null_mut(),
                    &mut overlapped,
                )
            }
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if connect && error == ERROR_PIPE_CONNECTED {
                return Ok(0);
            }
            if error != ERROR_IO_PENDING {
                return Err(std::io::Error::from_raw_os_error(error as i32));
            }
            if unsafe { WaitForSingleObject(event.as_raw_handle(), IO_TIMEOUT_MS) } != WAIT_OBJECT_0
            {
                unsafe {
                    CancelIoEx(self.0.as_raw_handle(), &overlapped);
                    // The stack OVERLAPPED and its buffer must outlive completion.
                    let mut cancelled = 0;
                    GetOverlappedResult(self.0.as_raw_handle(), &overlapped, &mut cancelled, 1);
                }
                return Err(std::io::ErrorKind::TimedOut.into());
            }
        }
        let mut transferred = 0;
        checked(unsafe {
            GetOverlappedResult(self.0.as_raw_handle(), &overlapped, &mut transferred, 0)
        })?;
        Ok(transferred as usize)
    }
}
impl Read for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let size = buffer.len().min(65536) as u32;
        if size == 0 {
            return Ok(0);
        }
        self.operation(buffer.as_mut_ptr(), size, false, false)
    }
}
impl Write for Pipe {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let size = buffer.len().min(65536) as u32;
        if size == 0 {
            return Ok(0);
        }
        self.operation(buffer.as_ptr().cast_mut(), size, true, false)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        unsafe {
            DisconnectNamedPipe(self.0.as_raw_handle());
        }
    }
}

/// Keep this endpoint open for the connection lifetime. Closing/revoking it
/// instructs the trusted launcher to terminate its entire contained tree.
pub struct Control {
    pipe: Pipe,
    nonce: String,
    ready: bool,
    authorized: bool,
    #[cfg(feature = "integration")]
    sending: bool,
    identity: Option<Ready>,
    #[cfg(feature = "integration")]
    plain: bool,
    #[cfg(feature = "integration")]
    plain_ready: Option<plain_protocol::PlainReady>,
}
impl Control {
    pub fn new(nonce: &str) -> Result<Self> {
        if !valid_nonce(nonce) {
            return Err(Error::Corrupt);
        }
        let path = wide(&format!("\\\\.\\pipe\\acpflow-agent-{nonce}"));
        let file = crate::vault::private_file::with_owner_security(GENERIC_ALL, |security| {
            let handle = unsafe {
                CreateNamedPipeW(
                    path.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    65536,
                    65536,
                    0,
                    security,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(Error::Storage);
            }
            Ok(unsafe { File::from_raw_handle(handle) })
        })?;
        Ok(Self {
            pipe: Pipe(file),
            nonce: nonce.into(),
            ready: false,
            authorized: false,
            #[cfg(feature = "integration")]
            sending: false,
            identity: None,
            #[cfg(feature = "integration")]
            plain: false,
            #[cfg(feature = "integration")]
            plain_ready: None,
        })
    }
    /// Sample metadata before helper creation. The trusted caller must supply
    /// the protected, kernel-readonly credential guard (never a business file).
    pub fn prepare(&self, credential: &File) -> Result<LaunchOrigin> {
        if !self.legacy_allowed() || self.ready || self.authorized {
            return Err(Error::Transition);
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        if unsafe { GetFileInformationByHandle(credential.as_raw_handle(), &mut info) } == 0 {
            return Err(Error::Storage);
        }
        if info.nNumberOfLinks != 1
            || info.nFileSizeHigh != 0
            || info.nFileSizeLow != 0
            || info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)
                != 0
        {
            return Err(Error::Corrupt);
        }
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
        Ok(LaunchOrigin(Origin {
            purpose: None,
            linux: None,
            macos: None,
            nonce: self.nonce.clone(),
            parent_pid: unsafe { GetCurrentProcessId() },
            parent_creation: format!(
                "windows:{}",
                (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime)
            ),
            credential: Credential::Windows {
                volume: info.dwVolumeSerialNumber,
                index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            },
        }))
    }
    pub fn accept_verified(&mut self, expected_pid: u32, credential: &File) -> Result<Accepted> {
        let ready = self.accept(expected_pid, credential)?;
        Ok(Accepted {
            ready,
            controller_pid: unsafe { GetCurrentProcessId() },
            controller_creation: process_creation(unsafe { GetCurrentProcess() })?,
        })
    }
    /// Call outside Store locks. A pipe alone cannot authenticate a PID; its
    /// native birth and membership are independently checked before returning.
    pub fn accept(&mut self, expected_pid: u32, credential: &File) -> Result<Ready> {
        if !self.legacy_allowed() || self.ready || self.authorized || expected_pid == 0 {
            return Err(Error::Transition);
        }
        self.pipe
            .operation(ptr::null_mut(), 0, false, true)
            .map_err(|_| Error::Storage)?;
        let mut actual = 0;
        if unsafe { GetNamedPipeClientProcessId(self.pipe.0.as_raw_handle(), &mut actual) } == 0
            || actual != expected_pid
        {
            return Err(Error::Corrupt);
        }
        let ready: Ready = read_frame(&mut self.pipe)?;
        if ready.protocol != PROTOCOL
            || ready.nonce != self.nonce
            || ready.pid != expected_pid
            || ready.container
                != (Container::WindowsJob {
                    name: format!("Global\\acpflow-agent-{}", self.nonce),
                })
        {
            return Err(Error::Corrupt);
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        if unsafe { GetFileInformationByHandle(credential.as_raw_handle(), &mut info) } == 0 {
            return Err(Error::Storage);
        }
        if ready.credential
            != (Credential::Windows {
                volume: info.dwVolumeSerialNumber,
                index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            })
        {
            return Err(Error::Corrupt);
        }
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, expected_pid) };
        if process.is_null() {
            return Err(Error::Storage);
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let mut creation: FILETIME = unsafe { zeroed() };
        let (mut exit, mut kernel, mut user) = (creation, creation, creation);
        if unsafe {
            GetProcessTimes(
                process.as_raw_handle(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return Err(Error::Storage);
        }
        let birth = format!(
            "windows:{}",
            (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime)
        );
        if ready.creation != birth {
            return Err(Error::Corrupt);
        }
        let job = open_job(&ready)?.ok_or(Error::Corrupt)?;
        let mut member = 0;
        if unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) } == 0
            || member == 0
        {
            return Err(Error::Corrupt);
        }
        self.ready = true;
        self.identity = Some(ready.clone());
        Ok(ready)
    }
    /// Engine path: consumes a fresh, committed Store capability. Values are
    /// intentionally absent from its binding hash; refs/runtime/workspace match.
    pub fn authorize_committed(
        &mut self,
        permit: LaunchPermit,
        payload: &Authorization,
    ) -> Result<()> {
        permit.validate_payload(payload)?;
        if self.identity.as_ref() != Some(permit.ready()) {
            return Err(Error::Conflict);
        }
        self.authorize(payload)
    }
    #[cfg(feature = "integration")]
    pub(crate) fn prepare_send(
        &self,
        permit: &LaunchPermit,
        payload: &Authorization,
    ) -> Result<()> {
        permit.validate_payload(payload)?;
        if !self.legacy_allowed()
            || !self.ready
            || self.identity.as_ref() != Some(permit.ready())
            || self.authorized
            || self.sending
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    /// Memory-only linearization under the final current Store/Scope gates.
    #[cfg(feature = "integration")]
    pub(crate) fn mark_sending(&mut self) -> Result<()> {
        if !self.legacy_allowed() || !self.ready || self.authorized || self.sending {
            return Err(Error::Conflict);
        }
        self.sending = true;
        Ok(())
    }
    #[cfg(feature = "integration")]
    pub(crate) fn send_marked(&mut self, payload: &Authorization) -> Result<()> {
        if !self.legacy_allowed() || !self.sending || self.authorized {
            return Err(Error::Transition);
        }
        write_frame(&mut self.pipe, payload)?;
        self.authorized = true;
        Ok(())
    }
    /// The caller MUST commit the verified identity/authorization before this
    /// call. This transport primitive does not itself perform a SQLite commit.
    pub fn authorize(&mut self, payload: &Authorization) -> Result<()> {
        if !self.legacy_allowed() || !self.ready || self.authorized {
            return Err(Error::Transition);
        }
        payload.validate(&self.nonce)?;
        write_frame(&mut self.pipe, payload)?;
        self.authorized = true;
        Ok(())
    }
    pub fn revoke(&self) -> Result<()> {
        let result = unsafe { DisconnectNamedPipe(self.pipe.0.as_raw_handle()) };
        if result != 0 || unsafe { GetLastError() } == ERROR_PIPE_NOT_CONNECTED {
            Ok(())
        } else {
            Err(Error::Storage)
        }
    }
    fn legacy_allowed(&self) -> bool {
        #[cfg(feature = "integration")]
        {
            !self.plain
        }
        #[cfg(not(feature = "integration"))]
        {
            true
        }
    }
}

#[cfg(feature = "integration")]
pub(super) struct CheckedPlainReady {
    pub(super) ready: plain_protocol::PlainReady,
    pub(super) controller_pid: u32,
    pub(super) controller_creation: String,
    _process: OwnedHandle,
    // Continuous identity witness, not a later lookup by the reusable Job name.
    job: OwnedHandle,
}
#[cfg(feature = "integration")]
impl CheckedPlainReady {
    pub(super) fn helper_alive(&self) -> Result<bool> {
        match unsafe { WaitForSingleObject(self._process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => Err(Error::Storage),
        }
    }
    pub(super) fn terminate_tree(&self) -> Result<()> {
        if job_empty(&self.job)? {
            return Ok(());
        }
        // This is the same object on which membership and limits were checked.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(Error::Storage);
        }
        Ok(())
    }

    pub(super) fn tree_empty(&self) -> Result<bool> {
        job_empty(&self.job)
    }
}
#[cfg(feature = "integration")]
impl Control {
    pub(super) fn accept_plain(
        &mut self,
        expected_pid: u32,
        credential: &File,
        origin: &LaunchOrigin,
    ) -> Result<CheckedPlainReady> {
        if self.plain
            || self.ready
            || self.authorized
            || expected_pid == 0
            || expected_pid == origin.0.parent_pid
        {
            return Err(Error::Transition);
        }
        let prepare = plain_protocol::PlainPrepare::new(origin)?;
        if prepare.protocol != plain_protocol::WINDOWS_PROTOCOL
            || prepare.nonce != self.nonce
            || credential_identity(credential)? != origin.0.credential
            || origin.0.parent_pid != unsafe { GetCurrentProcessId() }
            || origin.0.parent_creation != process_creation(unsafe { GetCurrentProcess() })?
        {
            return Err(Error::Corrupt);
        }
        self.plain = true;
        self.pipe
            .operation(ptr::null_mut(), 0, false, true)
            .map_err(|_| Error::Storage)?;
        let mut actual = 0;
        if unsafe { GetNamedPipeClientProcessId(self.pipe.0.as_raw_handle(), &mut actual) } == 0
            || actual != expected_pid
        {
            return Err(Error::Corrupt);
        }
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                actual,
            )
        };
        if handle.is_null() {
            return Err(Error::Storage);
        }
        let process = unsafe { OwnedHandle::from_raw_handle(handle) };
        prepare.write_frame(&mut self.pipe)?;
        let ready = plain_protocol::PlainReady::read_frame(&mut self.pipe)?;
        if ready.protocol != plain_protocol::WINDOWS_PROTOCOL
            || ready.nonce != self.nonce
            || ready.purpose != *origin.0.purpose.as_ref().ok_or(Error::Corrupt)?
            || ready.native.credential != origin.0.credential
            || ready.native.pid != actual
            || ready.native.creation != process_creation(process.as_raw_handle())?
        {
            return Err(Error::Corrupt);
        }
        // Request terminate rights only for the purpose-separated live owner.
        // The handle is non-inheritable and retained after authentication.
        let name = wide(&format!("Global\\acpflow-agent-{}", self.nonce));
        let handle = unsafe { OpenJobObjectW(JOB_QUERY | 0x8, 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(Error::Storage);
        }
        let job = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut member = 0;
        if unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) } == 0
            || member == 0
        {
            return Err(Error::Corrupt);
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        if unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(Error::Storage);
        }
        let flags = limits.BasicLimitInformation.LimitFlags;
        if flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0
            || flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0
        {
            return Err(Error::Corrupt);
        }
        self.plain_ready = Some(ready.clone());
        Ok(CheckedPlainReady {
            ready,
            controller_pid: unsafe { GetCurrentProcessId() },
            controller_creation: process_creation(unsafe { GetCurrentProcess() })?,
            _process: process,
            job,
        })
    }

    pub(super) fn prepare_plain_send(
        &self,
        permit: &super::plain_custody::PlainLaunchPermit,
        payload: &plain_protocol::PlainAuthorization,
    ) -> Result<()> {
        payload.validate()?;
        if !self.plain
            || self.authorized
            || self.sending
            || self.plain_ready.as_ref() != Some(permit.accepted.ready())
            || payload.nonce != self.nonce
            || payload.origin != permit.accepted.ready().purpose
            || payload.request_hash != permit.request_hash
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(super) fn mark_plain_sending(&mut self) -> Result<()> {
        if !self.plain || self.plain_ready.is_none() || self.authorized || self.sending {
            return Err(Error::Transition);
        }
        self.sending = true;
        Ok(())
    }
    pub(super) fn send_plain(
        &mut self,
        payload: &plain_protocol::PlainAuthorization,
        committed: super::plain_custody::PlainSendingCommitted,
    ) -> Result<()> {
        if !self.plain
            || !self.sending
            || self.authorized
            || self.plain_ready.as_ref() != Some(committed.accepted.ready())
            || payload.request_hash != committed.request_hash
            || payload.nonce != self.nonce
            || payload.origin != committed.accepted.ready().purpose
        {
            return Err(Error::Conflict);
        }
        // A partial write is a consumed send, never a reusable capability.
        self.authorized = true;
        payload.write_frame(&mut self.pipe)
    }
    #[cfg(test)]
    pub(super) fn write_invalid_plain_frame_for_test(
        &mut self,
        value: &serde_json::Value,
    ) -> Result<()> {
        if !self.plain || self.plain_ready.is_none() || self.sending || self.authorized {
            return Err(Error::Transition);
        }
        write_frame(&mut self.pipe, value)
    }
}

#[cfg(feature = "integration")]
pub(super) fn plain_parent_birth(pid: u32) -> Result<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(Error::Storage);
    }
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    process_creation(process.as_raw_handle())
}

/// Purpose-specific read-only callback-parent proof. Shape projection is only
/// for the unchanged OS birth/exit query; it creates no legacy permission.
#[cfg(feature = "integration")]
pub(super) fn plain_parent_exited(origin: &LaunchOrigin) -> Result<bool> {
    plain_protocol::PlainPrepare::new(origin)?.validate()?;
    if origin.0.linux.is_some() || origin.0.macos.is_some() {
        return Err(Error::Corrupt);
    }
    let mut query_origin = origin.0.clone();
    query_origin.purpose = None;
    parent_exited(&query_origin)
}

#[cfg(feature = "integration")]
pub(super) fn confirm_plain_exit(
    origin: &LaunchOrigin,
    ready: Option<&plain_protocol::PlainReady>,
) -> Result<bool> {
    plain_protocol::PlainPrepare::new(origin)?.validate()?;
    if origin.0.linux.is_some() || origin.0.macos.is_some() {
        return Err(Error::Corrupt);
    }
    let mut native_origin = origin.0.clone();
    native_origin.purpose = None;
    let native_ready = ready
        .map(|ready| {
            ready.validate()?;
            if ready.protocol != plain_protocol::WINDOWS_PROTOCOL
                || Some(&ready.purpose) != origin.0.purpose.as_ref()
                || ready.nonce != origin.0.nonce
                || ready.native.credential != origin.0.credential
            {
                return Err(Error::Corrupt);
            }
            let mut native = ready.native.clone();
            // Shape projection for read-only OS queries only. No legacy Accepted,
            // journal entry, payload or permission is constructed by this adapter.
            native.protocol = PROTOCOL.into();
            Ok(native)
        })
        .transpose()?;
    confirm_origin_exit(&native_origin, native_ready.as_ref())
}
fn open_job(ready: &Ready) -> Result<Option<OwnedHandle>> {
    let birth = ready.creation.strip_prefix("windows:");
    let valid_birth = birth.is_some_and(|text| {
        text.parse::<u64>()
            .is_ok_and(|value| value > 0 && value.to_string() == text)
    });
    if !valid_nonce(&ready.nonce)
        || ready.protocol != PROTOCOL
        || ready.pid == 0
        || !valid_birth
        || !matches!(ready.credential, Credential::Windows { .. })
    {
        return Err(Error::Corrupt);
    }
    let expected = format!("Global\\acpflow-agent-{}", ready.nonce);
    if ready.container
        != (Container::WindowsJob {
            name: expected.clone(),
        })
    {
        return Err(Error::Corrupt);
    }
    named_job(&ready.nonce)
}
fn named_job(nonce: &str) -> Result<Option<OwnedHandle>> {
    if !valid_nonce(nonce) {
        return Err(Error::Corrupt);
    }
    let name = wide(&format!("Global\\acpflow-agent-{nonce}"));
    let handle = unsafe { OpenJobObjectW(JOB_QUERY, 0, name.as_ptr()) };
    if handle.is_null() {
        return if unsafe { GetLastError() } == ERROR_FILE_NOT_FOUND {
            Ok(None)
        } else {
            Err(Error::Storage)
        };
    }
    Ok(Some(unsafe { OwnedHandle::from_raw_handle(handle) }))
}
/// Read-only confirmation. Never terminate a job reopened by name: if it is an
/// unknown replacement, killing it could affect unrelated processes.
pub fn confirm_exit(ready: &Ready) -> Result<bool> {
    let Some(job) = open_job(ready)? else {
        return Ok(true);
    };
    job_empty(&job)
}
fn job_empty(job: &OwnedHandle) -> Result<bool> {
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
    if unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicAccountingInformation,
            (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
            std::mem::size_of_val(&info) as u32,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(Error::Storage);
    }
    Ok(info.ActiveProcesses == 0)
}

fn process_creation(process: HANDLE) -> Result<String> {
    let mut creation: FILETIME = unsafe { zeroed() };
    let (mut exit, mut kernel, mut user) = (creation, creation, creation);
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(Error::Storage);
    }
    Ok(format!(
        "windows:{}",
        (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime)
    ))
}
pub(super) fn credential_identity(file: &File) -> Result<Credential> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(Error::Storage);
    }
    if info.nNumberOfLinks != 1
        || info.nFileSizeHigh != 0
        || info.nFileSizeLow != 0
        || info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(Error::Corrupt);
    }
    Ok(Credential::Windows {
        volume: info.dwVolumeSerialNumber,
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    })
}
pub(super) fn parent_exited(origin: &Origin) -> Result<bool> {
    origin.validate()?;
    // SYNCHRONIZE is query/wait only, never permission to terminate a reused PID.
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000,
            0,
            origin.parent_pid,
        )
    };
    if handle.is_null() {
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            Ok(true)
        } else {
            Err(Error::Storage)
        };
    }
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    if process_creation(process.as_raw_handle())? != origin.parent_creation {
        return Ok(true);
    }
    match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(Error::Storage),
    }
}
pub(super) fn confirm_origin_exit(origin: &Origin, ready: Option<&Ready>) -> Result<bool> {
    origin.validate()?;
    if let Some(ready) = ready {
        if ready.nonce != origin.nonce || ready.credential != origin.credential {
            return Err(Error::Corrupt);
        }
        return confirm_exit(ready);
    }
    // Unowned bootstrap: the caller also holds exclusive proof that every
    // inherited credential is gone and that its creator/callback scope is done.
    match named_job(&origin.nonce)? {
        Some(job) => job_empty(&job),
        None => Ok(true),
    }
}
pub(super) fn revoke_verified(ready: Option<&Ready>) -> Result<()> {
    let Some(ready) = ready else {
        return Ok(());
    };
    // First validate all persisted fields; a name alone is never kill authority.
    drop(open_job(ready)?);
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000,
            0,
            ready.pid,
        )
    };
    if handle.is_null() {
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            Ok(())
        } else {
            Err(Error::Storage)
        };
    }
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    if process_creation(process.as_raw_handle())? != ready.creation {
        return Ok(());
    }
    let name = wide(&format!("Global\\acpflow-agent-{}", ready.nonce));
    // JOB_OBJECT_TERMINATE (0x8), only after exact birth and on this opened object.
    let handle = unsafe { OpenJobObjectW(JOB_QUERY | 0x8, 0, name.as_ptr()) };
    if handle.is_null() {
        return if unsafe { GetLastError() } == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(Error::Storage)
        };
    }
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut member = 0;
    if unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) } == 0 {
        return Err(Error::Storage);
    }
    if member == 0 {
        return Err(Error::Corrupt);
    }
    if unsafe { TerminateJobObject(job.as_raw_handle(), 73) } == 0 {
        return Err(Error::Storage);
    }
    Ok(())
}
