//! Darwin birth/exec observations and exact audit-token signals.
//! No name/argv/environment probe, PID-only fallback, or exit receipt is exposed.
use super::macos_model::Birth;
use crate::{Error, Result};
use std::ffi::c_void;
use zeroize::Zeroize;

#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut c_void, length: i32) -> i32;
}
#[link(name = "System")]
unsafe extern "C" {
    static mach_task_self_: u32;
    fn task_info(task: u32, flavor: u32, output: *mut u32, count: *mut u32) -> i32;
}
type AuditSignal = unsafe extern "C" fn(*const u32, i32) -> i32;

#[derive(Debug, Clone)]
pub struct Observation {
    pub birth: Birth,
    /// LC_UUID of the main executable, never the boot identity.
    pub image_uuid: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Delivered,
    AlreadyAbsent,
}
#[derive(Clone)]
pub struct Native {
    boot: String,
    signal: AuditSignal,
}

struct Info {
    pid: u32,
    uniqueid: u64,
    version: u32,
    image_uuid: String,
}
fn corrupt<T>() -> Result<T> {
    Err(Error::Corrupt)
}
fn word(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        data.get(offset..offset + 4)
            .ok_or(Error::Corrupt)?
            .try_into()
            .map_err(|_| Error::Corrupt)?,
    ))
}
impl Native {
    pub fn open() -> Result<Self> {
        if !cfg!(target_arch = "aarch64") || unsafe { libc::geteuid() } == 0 {
            return Err(crate::code::CodeError::IncompatibleExecutor.into());
        }
        // Fail capability before any value resolution when the exact API is absent.
        let symbol =
            unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"proc_signal_with_audittoken".as_ptr()) };
        if symbol.is_null() {
            return Err(crate::code::CodeError::IncompatibleExecutor.into());
        }
        let signal = unsafe { std::mem::transmute::<*mut c_void, AuditSignal>(symbol) };
        let mut raw = [0u8; 64];
        let mut length = raw.len();
        let status = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                raw.as_mut_ptr().cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if status != 0 || length != 37 || raw[36] != 0 {
            return corrupt();
        }
        let text = std::str::from_utf8(&raw[..36]).map_err(|_| Error::Corrupt)?;
        let boot = uuid::Uuid::parse_str(text)
            .map_err(|_| Error::Corrupt)?
            .to_string();
        Ok(Self { boot, signal })
    }
    pub fn boot(&self) -> &str {
        &self.boot
    }

    fn query(&self, pid: u32) -> Result<Option<Info>> {
        let pid = i32::try_from(pid).map_err(|_| Error::Corrupt)?;
        if pid <= 0 {
            return corrupt();
        }
        // Apple proc_uniqidentifierinfo is 56 bytes on this admitted arm64 ABI.
        let mut raw = [0u8; 56];
        unsafe {
            *libc::__error() = 0;
        }
        let n = unsafe { proc_pidinfo(pid, 17, 0, raw.as_mut_ptr().cast(), raw.len() as i32) };
        let error = std::io::Error::last_os_error().raw_os_error();
        if n == 0 && error == Some(libc::ESRCH) {
            return Ok(None);
        }
        if n != raw.len() as i32 {
            return corrupt();
        }
        let uniqueid = u64::from_le_bytes(raw[16..24].try_into().map_err(|_| Error::Corrupt)?);
        let version = word(&raw, 32)?;
        if uniqueid == 0 || version == 0 {
            return corrupt();
        }
        let image_uuid = uuid::Uuid::from_slice(&raw[..16])
            .map_err(|_| Error::Corrupt)?
            .simple()
            .to_string();
        Ok(Some(Info {
            pid: pid as u32,
            uniqueid,
            version,
            image_uuid,
        }))
    }

    pub fn own(&self) -> Result<Observation> {
        let info = self.query(std::process::id())?.ok_or(Error::Corrupt)?;
        let mut audit = [0u32; 8];
        let mut count = audit.len() as u32;
        if unsafe { task_info(mach_task_self_, 15, audit.as_mut_ptr(), &mut count) } != 0
            || count != 8
        {
            return corrupt();
        }
        let birth = Birth {
            boot: self.boot.clone(),
            pid: info.pid,
            uniqueid: info.uniqueid,
            version: info.version,
            audit,
        };
        birth.validate().map_err(|_| Error::Corrupt)?;
        self.current(&birth)?.ok_or(Error::Corrupt)
    }

    pub fn current(&self, original: &Birth) -> Result<Option<Observation>> {
        original.validate().map_err(|_| Error::Corrupt)?;
        if original.boot != self.boot {
            return corrupt();
        }
        let Some(first) = self.query(original.pid)? else {
            return Ok(None);
        };
        if first.uniqueid != original.uniqueid {
            return corrupt();
        }
        // Only the numeric credentials of this known birth are inspected. The
        // API's unused name bytes are cleared and never decoded or persisted.
        let mut raw = [0u8; 136];
        unsafe {
            *libc::__error() = 0;
        }
        let n = unsafe {
            proc_pidinfo(
                original.pid as i32,
                3,
                0,
                raw.as_mut_ptr().cast(),
                raw.len() as i32,
            )
        };
        let error = std::io::Error::last_os_error().raw_os_error();
        if n != raw.len() as i32 {
            raw.zeroize();
            if n == 0 && error == Some(libc::ESRCH) && self.query(original.pid)?.is_none() {
                return Ok(None);
            }
            return corrupt();
        }
        let pid = word(&raw, 12)?;
        let credentials = [
            word(&raw, 20)?,
            word(&raw, 24)?,
            word(&raw, 28)?,
            word(&raw, 32)?,
        ];
        raw.zeroize();
        if pid != original.pid || credentials != original.audit[1..5] {
            return corrupt();
        }
        let Some(second) = self.query(original.pid)? else {
            return Ok(None);
        };
        super::macos_startup::check_generation(
            (first.uniqueid, first.version),
            (second.uniqueid, second.version),
        )?;
        let mut audit = original.audit;
        audit[5] = second.pid;
        audit[7] = second.version;
        let birth = Birth {
            boot: self.boot.clone(),
            pid: second.pid,
            uniqueid: second.uniqueid,
            version: second.version,
            audit,
        };
        Ok(Some(Observation {
            birth,
            image_uuid: second.image_uuid,
        }))
    }

    /// Delivery is not exit proof. A caller must also authenticate the original
    /// credential, observe final absence, and hold its exclusive guard.
    pub fn terminate(&self, original: &Birth) -> Result<Signal> {
        if original.pid == std::process::id() {
            return corrupt();
        }
        let Some(current) = self.current(original)? else {
            return Ok(Signal::AlreadyAbsent);
        };
        // Darwin returns errno directly, rather than POSIX -1/errno.
        match unsafe { (self.signal)(current.birth.audit.as_ptr(), libc::SIGKILL) } {
            0 => Ok(Signal::Delivered),
            libc::ESRCH => Err(Error::Busy), // Trusted exec raced; requery, never infer death.
            _ => corrupt(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn native_self_birth_and_rejection_are_metadata_only() {
        let api = Native::open().unwrap();
        let own = api.own().unwrap();
        assert_eq!(own.birth.boot, api.boot());
        assert!(
            api.current(&own.birth)
                .unwrap()
                .unwrap()
                .birth
                .same_process(&own.birth)
        );
        let mut wrong = own.birth.clone();
        wrong.uniqueid ^= 1;
        assert!(api.current(&wrong).is_err());
        wrong = own.birth.clone();
        wrong.boot.replace_range(
            ..1,
            if own.birth.boot.starts_with('0') {
                "1"
            } else {
                "0"
            },
        );
        assert!(api.current(&wrong).is_err());
        assert!(api.terminate(&own.birth).is_err());
    }
    #[cfg(not(target_arch = "aarch64"))]
    #[test]
    fn native_rejects_unadmitted_architecture() {
        assert!(matches!(
            Native::open(),
            Err(Error::Code(crate::code::CodeError::IncompatibleExecutor))
        ));
    }
}
