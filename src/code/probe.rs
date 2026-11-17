//! Test-feature-only native diagnostics. No VM, user payload or host environment.
use super::CodeLimits;
#[cfg(unix)]
use serde_json::Value;
use serde_json::json;

#[cfg(unix)]
pub(super) fn run() -> i32 {
    let Some(memory_mb) = std::env::args().nth(2).and_then(|v| v.parse().ok()) else {
        return 70;
    };
    let limits = CodeLimits {
        memory_mb,
        timeout_ms: 3000,
        ..CodeLimits::default()
    };
    let Ok(memory) = limits.process_memory_bytes() else {
        return 70;
    };
    println!(
        "{}",
        json!({"kind":"native_limit_probe", "memory_mb":memory_mb,
        "process_cap_bytes":memory, "before":self_memory()})
    );
    #[cfg(target_os = "macos")]
    println!(
        "{}",
        json!({"kind":"native_limit", "resource":"fatal_footprint",
        "process_cap_bytes":memory,
        "readback_matches_expected":super::macos_process::verify_memory(&limits).is_ok(),
        "readback_proves_fatal_flags":false})
    );
    for (name, resource, cap) in [
        #[cfg(not(target_os = "macos"))]
        ("address_space", libc::RLIMIT_AS, memory),
        ("cpu", libc::RLIMIT_CPU, 3),
        ("stack", libc::RLIMIT_STACK, 8 * 1024 * 1024),
        ("core", libc::RLIMIT_CORE, 0),
    ] {
        let mut before: libc::rlimit = unsafe { std::mem::zeroed() };
        let get_rc = unsafe { libc::getrlimit(resource, &mut before) };
        if get_rc != 0 {
            println!(
                "{}",
                json!({"kind":"native_limit", "resource":name,
                "get_rc":get_rc, "errno":std::io::Error::last_os_error().raw_os_error()})
            );
            continue;
        }
        let bound = (cap as libc::rlim_t).min(before.rlim_max);
        let next = libc::rlimit {
            rlim_cur: bound,
            rlim_max: bound,
        };
        let set_rc = unsafe { libc::setrlimit(resource, &next) };
        let errno = if set_rc == 0 {
            None
        } else {
            std::io::Error::last_os_error().raw_os_error()
        };
        println!(
            "{}",
            json!({"kind":"native_limit", "resource":name,
            "before_soft":before.rlim_cur, "before_hard":before.rlim_max,
            "requested":bound, "set_rc":set_rc, "errno":errno})
        );
    }
    0
}

#[cfg(windows)]
pub(super) fn run() -> i32 {
    let Some(memory_mb) = std::env::args().nth(2).and_then(|v| v.parse().ok()) else {
        return 70;
    };
    let limits = CodeLimits {
        memory_mb,
        timeout_ms: 3000,
        ..CodeLimits::default()
    };
    let Ok(cap) = limits.process_memory_bytes() else {
        return 70;
    };
    let job = match super::platform::Job::new(&limits) {
        Ok(job) => job,
        Err(_) => {
            let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            println!(
                "{}",
                json!({"kind":"native_limit_probe", "stage":"job_create",
                "memory_mb":memory_mb,"process_cap_bytes":cap,"success":false,"last_error":error})
            );
            return 70;
        }
    };
    let result = job.assign(unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() });
    let error = if result.is_ok() {
        None
    } else {
        Some(unsafe { windows_sys::Win32::Foundation::GetLastError() })
    };
    if result.is_ok() {
        std::mem::forget(job);
    }
    println!(
        "{}",
        json!({"kind":"native_limit_probe", "stage":"job_assign",
        "memory_mb":memory_mb,"process_cap_bytes":cap,"success":result.is_ok(),"last_error":error})
    );
    if result.is_ok() { 0 } else { 70 }
}

#[cfg(not(any(windows, unix)))]
pub(super) fn run() -> i32 {
    70
}

#[cfg(target_os = "macos")]
fn self_memory() -> Value {
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as i32;
    let rc = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            &mut info as *mut _ as *mut _,
            size,
        )
    };
    if rc == size {
        json!({"virtual_bytes":info.pti_virtual_size,"resident_bytes":info.pti_resident_size})
    } else {
        json!({"virtual_bytes":null,"resident_bytes":null,"errno":std::io::Error::last_os_error().raw_os_error()})
    }
}

#[cfg(target_os = "linux")]
fn self_memory() -> Value {
    let pages = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let numbers = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .take(2)
                .map(str::parse::<u64>)
                .collect::<Result<Vec<_>, _>>()
                .ok()
        });
    if let Some(numbers) = numbers.filter(|v| v.len() == 2 && pages > 0) {
        json!({"virtual_bytes":numbers[0].checked_mul(pages as u64),
            "resident_bytes":numbers[1].checked_mul(pages as u64)})
    } else {
        json!({"virtual_bytes":null,"resident_bytes":null})
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn self_memory() -> Value {
    json!({"virtual_bytes":null,"resident_bytes":null})
}
