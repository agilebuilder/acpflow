//! Platform memory/lifecycle limits. Setup failure always prevents payload use.
#[cfg(target_os = "macos")]
pub(super) use super::macos_process::{Child, Stdin};
#[cfg(windows)]
pub(super) use super::windows_process::{Child, Stdin};
use super::{CodeError, CodeLimits, CodeResult};
#[cfg(not(any(windows, target_os = "macos")))]
pub(super) use std::process::{Child, ChildStdin as Stdin};

pub(super) fn confirm_exit(identity: &super::ledger::WorkerIdentity) -> CodeResult<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::{Foundation::*, System::Threading::*};
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                0,
                identity.pid,
            )
        };
        if handle.is_null() {
            return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
                Ok(())
            } else {
                Err(CodeError::Worker)
            };
        }
        struct Handle(HANDLE);
        impl Drop for Handle {
            fn drop(&mut self) {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
        let handle = Handle(handle);
        let mut created = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exited = created;
        let mut kernel = created;
        let mut user = created;
        if unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) }
            == 0
        {
            return Err(CodeError::Worker);
        }
        let actual = format!(
            "windows:{}",
            (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)
        );
        if actual != identity.creation {
            return Ok(());
        }
        if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
            return Ok(());
        }
        if unsafe { TerminateProcess(handle.0, 73) } == 0
            && unsafe { WaitForSingleObject(handle.0, 0) } != WAIT_OBJECT_0
        {
            return Err(CodeError::Worker);
        }
        if unsafe { WaitForSingleObject(handle.0, 1000) } != WAIT_OBJECT_0 {
            return Err(CodeError::Worker);
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        // Old workers self-limit and lose their persistent parent channel.
        // Never check a PID then signal it through a recyclable numeric PID.
        // A matching still-live identity beyond the bounded wait fails closed.
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let actual = creation_for_pid(identity.pid)?;
            if actual.as_deref() != Some(&identity.creation) {
                return Ok(());
            }
            if std::time::Instant::now() >= end {
                return Err(CodeError::Worker);
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    #[cfg(not(any(windows, unix)))]
    Err(CodeError::Worker)
}
#[cfg(unix)]
fn creation_for_pid(pid: u32) -> CodeResult<Option<String>> {
    #[cfg(target_os = "linux")]
    {
        let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(CodeError::Worker),
        };
        let rest = stat.rsplit_once(") ").ok_or(CodeError::Worker)?.1;
        let mut fields = rest.split_whitespace();
        let state = fields.next().ok_or(CodeError::Worker)?;
        if state == "Z" {
            return Ok(None);
        }
        let ticks = fields.nth(18).ok_or(CodeError::Worker)?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| CodeError::Worker)?;
        Ok(Some(format!("linux:{}:{ticks}", boot.trim())))
    }
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info) as i32;
        let rc = unsafe {
            libc::proc_pidinfo(
                pid as i32,
                libc::PROC_PIDTBSDINFO,
                0,
                &mut info as *mut _ as *mut _,
                size,
            )
        };
        if rc == size {
            return Ok(Some(format!(
                "macos:{}:{}",
                info.pbi_start_tvsec, info.pbi_start_tvusec
            )));
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return Ok(None);
        }
        Err(CodeError::Worker)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Err(CodeError::Worker)
}

pub(super) fn child_identity(
    child: &Child,
    nonce: &str,
) -> CodeResult<super::ledger::WorkerIdentity> {
    #[cfg(windows)]
    let creation = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetProcessTimes};
        let mut created = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exited = created;
        let mut kernel = created;
        let mut user = created;
        if unsafe {
            GetProcessTimes(
                child.as_raw_handle(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return Err(CodeError::Worker);
        }
        format!(
            "windows:{}",
            (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)
        )
    };
    #[cfg(target_os = "linux")]
    let creation = {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id()))
            .map_err(|_| CodeError::Worker)?;
        let rest = stat.rsplit_once(") ").ok_or(CodeError::Worker)?.1;
        let ticks = rest.split_whitespace().nth(19).ok_or(CodeError::Worker)?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| CodeError::Worker)?;
        format!("linux:{}:{ticks}", boot.trim())
    };
    #[cfg(target_os = "macos")]
    let creation = {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info) as i32;
        if unsafe {
            libc::proc_pidinfo(
                child.id() as i32,
                libc::PROC_PIDTBSDINFO,
                0,
                &mut info as *mut _ as *mut _,
                size,
            )
        } != size
        {
            return Err(CodeError::Worker);
        }
        format!("macos:{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec)
    };
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    return Err(CodeError::Worker);
    Ok(super::ledger::WorkerIdentity {
        nonce: nonce.into(),
        pid: child.id(),
        creation,
    })
}

#[cfg(windows)]
pub(super) struct Job(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
unsafe impl Send for Job {}
#[cfg(windows)]
impl Job {
    pub(super) fn raw_handle(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.0
    }
    pub fn new(limits: &CodeLimits) -> CodeResult<Self> {
        use windows_sys::Win32::System::JobObjects::*;
        let cap = limits.process_memory_bytes()?;
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(CodeError::Worker);
        }
        let result = Self(handle);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
        info.ProcessMemoryLimit = usize::try_from(cap).map_err(|_| CodeError::Worker)?;
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of_val(&info) as u32,
            )
        };
        if ok == 0 {
            return Err(CodeError::Worker);
        }
        Ok(result)
    }
    pub fn assign(&self, process: windows_sys::Win32::Foundation::HANDLE) -> CodeResult<()> {
        if unsafe {
            windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(self.0, process)
        } == 0
        {
            return Err(CodeError::Worker);
        }
        Ok(())
    }
}
#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

pub(super) fn worker_limits(limits: &CodeLimits) -> CodeResult<()> {
    limits.validate()?;
    #[cfg(windows)]
    {
        let job = Job::new(limits)?;
        job.assign(unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() })?;
        // Keep this self-owned ceiling for the process lifetime. The supervisor
        // adds its own kill-on-close Job to enforce parent ownership as well.
        std::mem::forget(job);
    }
    #[cfg(unix)]
    unsafe {
        #[cfg(target_os = "macos")]
        super::macos_process::verify_memory(limits)?;
        #[cfg(target_os = "linux")]
        {
            let parent = libc::getppid();
            if parent <= 1
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                || libc::getppid() != parent
            {
                return Err(CodeError::Worker);
            }
        }
        let limits_to_set = [
            #[cfg(not(target_os = "macos"))]
            (libc::RLIMIT_AS, limits.process_memory_bytes()?),
            (libc::RLIMIT_CPU, limits.timeout_ms.div_ceil(1000).max(1)),
            (libc::RLIMIT_STACK, 8 * 1024 * 1024),
            (libc::RLIMIT_CORE, 0),
        ];
        for (resource, cap) in limits_to_set {
            let mut existing: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(resource, &mut existing) != 0 {
                return Err(CodeError::Worker);
            }
            let bound = (cap as libc::rlim_t).min(existing.rlim_max);
            let new = libc::rlimit {
                rlim_cur: bound,
                rlim_max: bound,
            };
            if libc::setrlimit(resource, &new) != 0 {
                return Err(CodeError::Worker);
            }
        }
    }
    #[cfg(not(any(windows, unix)))]
    return Err(CodeError::Worker);
    Ok(())
}
