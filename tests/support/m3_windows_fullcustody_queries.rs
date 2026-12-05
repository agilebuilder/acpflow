// Independent Windows-only read-only query draft. Not compiled or executed.
// No process enumeration/argv/env, no Job creation/kill/terminate privilege.
// Never retain a Job query handle across a cleanup barrier or await.
use crate::{
    Error, Result,
    agent_process::{Container, Credential, PROTOCOL, Ready},
};
use std::{
    fs::File,
    mem::zeroed,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::*,
    System::{JobObjects::*, Threading::*},
};

pub enum JobFact {
    Absent,
    Present {
        active_processes: u32,
        original_process_member: bool,
    },
}
pub struct Snapshot {
    pub same_birth: bool,
    pub original_process_alive: bool,
    pub job: JobFact,
}

fn creation(handle: HANDLE) -> Result<String> {
    let mut born: FILETIME = unsafe { zeroed() };
    let mut exited = born;
    let mut kernel = born;
    let mut user = born;
    if unsafe { GetProcessTimes(handle, &mut born, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(Error::Storage);
    }
    Ok(format!(
        "windows:{}",
        (u64::from(born.dwHighDateTime) << 32) | u64::from(born.dwLowDateTime)
    ))
}
pub fn credential_fact(file: &File) -> Result<(u32, u64)> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(Error::Storage);
    }
    if info.nNumberOfLinks != 1
        || info.nFileSizeHigh != 0
        || info.nFileSizeLow != 0
        || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(Error::Corrupt);
    }
    Ok((
        info.dwVolumeSerialNumber,
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}
pub fn compare_credential(file: &File, ready: &Ready) -> Result<()> {
    let actual = credential_fact(file)?;
    match ready.credential {
        Credential::Windows { volume, index } if actual == (volume, index) => Ok(()),
        _ => Err(Error::Corrupt),
    }
}
pub fn snapshot(ready: &Ready) -> Result<Snapshot> {
    if ready.protocol != PROTOCOL || ready.pid == 0 {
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
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000,
            0,
            ready.pid,
        )
    };
    if raw.is_null() {
        return Err(Error::Storage);
    } // unreadable/missing is unknown here
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    if creation(process.as_raw_handle())? != ready.creation {
        return Err(Error::Corrupt);
    }
    let alive = match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_TIMEOUT => true,
        WAIT_OBJECT_0 => false,
        _ => return Err(Error::Storage),
    };
    let name: Vec<u16> = expected.encode_utf16().chain([0]).collect();
    let raw = unsafe { OpenJobObjectW(4, 0, name.as_ptr()) }; // query only, never terminate
    let job = if raw.is_null() {
        if unsafe { GetLastError() } != ERROR_FILE_NOT_FOUND {
            return Err(Error::Storage);
        }
        JobFact::Absent // only one fact; never returned as a native Close proof
    } else {
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut member = 0;
        if unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) } == 0
        {
            return Err(Error::Storage);
        }
        let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        if unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of_val(&accounting) as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(Error::Storage);
        }
        let fact = JobFact::Present {
            active_processes: accounting.ActiveProcesses,
            original_process_member: member != 0,
        };
        drop(job); // do not keep another Job handle that affects kill-on-close
        fact
    };
    drop(process);
    Ok(Snapshot {
        same_birth: true,
        original_process_alive: alive,
        job,
    })
}
