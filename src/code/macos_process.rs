//! Darwin direct child creation: fatal footprint at spawn, explicit descriptor
//! inheritance, and a private lifetime fd that never enters the CRT FILE table.
use super::{CodeError, CodeLimits, CodeResult};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io,
    mem::{MaybeUninit, offset_of, size_of},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, process::ExitStatusExt},
    },
    path::Path,
    process::ExitStatus,
    ptr::null_mut,
};

type SetJetsam = unsafe extern "C" fn(
    *mut libc::posix_spawnattr_t,
    libc::c_short,
    libc::c_int,
    libc::c_int,
    libc::c_int,
) -> libc::c_int;
type Inherit =
    unsafe extern "C" fn(*mut libc::posix_spawn_file_actions_t, libc::c_int) -> libc::c_int;
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    ResolveJetsam,
    ResolveInherit,
    SetFlags,
    SetJetsam,
    AddInherit,
    Spawn,
    ReadbackShort,
    ReadbackMismatch,
    ReadbackOverflow,
}
#[cfg(feature = "test-hooks")]
impl Fault {
    fn selected() -> io::Result<Option<Self>> {
        use std::env::VarError;
        Ok(Some(
            match std::env::var("ACPFLOW_TEST_MACOS_FAULT").as_deref() {
                Err(VarError::NotPresent) => return Ok(None),
                Ok("resolve_jetsam") => Self::ResolveJetsam,
                Ok("resolve_inherit") => Self::ResolveInherit,
                Ok("set_flags") => Self::SetFlags,
                Ok("set_jetsam") => Self::SetJetsam,
                Ok("add_inherit") => Self::AddInherit,
                Ok("spawn") => Self::Spawn,
                Ok("readback_short") => Self::ReadbackShort,
                Ok("readback_mismatch") => Self::ReadbackMismatch,
                Ok("readback_overflow") => Self::ReadbackOverflow,
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            },
        ))
    }
    fn reject(selected: Option<Self>, stage: Self) -> io::Result<()> {
        if selected == Some(stage) {
            Err(io::ErrorKind::Other.into())
        } else {
            Ok(())
        }
    }
    fn readback(self) -> Option<u8> {
        match self {
            Self::ReadbackShort => Some(1),
            Self::ReadbackMismatch => Some(2),
            Self::ReadbackOverflow => Some(3),
            _ => None,
        }
    }
}
fn checked(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result))
    }
}
fn syscall(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn duplicate(file: &File) -> io::Result<OwnedFd> {
    let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    syscall(raw)?;
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}
fn pipe() -> io::Result<(File, File)> {
    let mut raw = [-1; 2];
    syscall(unsafe { libc::pipe(raw.as_mut_ptr()) })?;
    let read = unsafe { File::from_raw_fd(raw[0]) };
    let write = unsafe { File::from_raw_fd(raw[1]) };
    // All error paths already own both descriptors. No inheritance flag is
    // toggled in the parent; only the spawn file-actions whitelist can inherit.
    for file in [&read, &write] {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        syscall(flags)?;
        syscall(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) })?;
    }
    Ok((read, write))
}
struct Attributes(libc::posix_spawnattr_t);
impl Attributes {
    fn new() -> io::Result<Self> {
        let mut raw = MaybeUninit::uninit();
        checked(unsafe { libc::posix_spawnattr_init(raw.as_mut_ptr()) })?;
        Ok(Self(unsafe { raw.assume_init() }))
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
    }
}
struct Actions(libc::posix_spawn_file_actions_t);
impl Actions {
    fn new() -> io::Result<Self> {
        let mut raw = MaybeUninit::uninit();
        checked(unsafe { libc::posix_spawn_file_actions_init(raw.as_mut_ptr()) })?;
        Ok(Self(unsafe { raw.assume_init() }))
    }
    fn copy(&mut self, source: &OwnedFd, destination: i32) -> io::Result<()> {
        checked(unsafe {
            libc::posix_spawn_file_actions_adddup2(&mut self.0, source.as_raw_fd(), destination)
        })
    }
}
impl Drop for Actions {
    fn drop(&mut self) {
        unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
    }
}

pub(super) type Stdin = File;
pub struct Child {
    pid: libc::pid_t,
    terminal: Option<ExitStatus>,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    #[cfg(test)]
    #[allow(dead_code)] // Read only by source-included raw protocol tests.
    pub stderr: Option<File>,
}
impl Child {
    pub fn id(&self) -> u32 {
        self.pid as u32
    }
    fn status(&mut self, flags: i32) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.terminal {
            return Ok(Some(status));
        }
        loop {
            let mut status = 0;
            let result = unsafe { libc::waitpid(self.pid, &mut status, flags) };
            if result == self.pid {
                let status = ExitStatus::from_raw(status);
                self.terminal = Some(status);
                return Ok(Some(status));
            }
            if result == 0 {
                return Ok(None);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.status(libc::WNOHANG)
    }
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.status(0)?.ok_or_else(|| io::ErrorKind::Other.into())
    }
    pub fn kill(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }
        // Still an unreaped direct child owned exclusively by this object.
        // Even if it exits after try_wait, its PID cannot yet be recycled.
        syscall(unsafe { libc::kill(self.pid, libc::SIGKILL) })
    }
}

pub(super) fn spawn(
    executable: &Path,
    limits: &CodeLimits,
    lifetime: Option<&File>,
) -> io::Result<Child> {
    spawn_arguments(executable, limits, lifetime, SpawnArguments::extra(&[]))
}
struct SpawnArguments<'a> {
    extra: &'a [String],
    #[cfg(test)]
    resources: Option<&'a [String]>,
    #[cfg(test)]
    capture_stderr: bool,
}
impl<'a> SpawnArguments<'a> {
    fn extra(extra: &'a [String]) -> Self {
        Self {
            extra,
            #[cfg(test)]
            resources: None,
            #[cfg(test)]
            capture_stderr: false,
        }
    }
}
/// Diagnostic builds only; normal workflows never append argument flags.
#[cfg(any(test, feature = "test-hooks"))]
#[allow(dead_code)] // Also included directly by protocol-test setup modules.
pub(super) fn spawn_with_test_arguments(
    executable: &Path,
    limits: &CodeLimits,
    arguments: &[String],
) -> io::Result<Child> {
    spawn_arguments(executable, limits, None, SpawnArguments::extra(arguments))
}
/// Source-included raw tests only. Production always directs stderr to null.
#[cfg(test)]
#[allow(dead_code)]
pub(super) fn spawn_with_test_stderr(
    executable: &Path,
    limits: &CodeLimits,
    arguments: &[String],
) -> io::Result<Child> {
    spawn_arguments(
        executable,
        limits,
        None,
        SpawnArguments {
            extra: arguments,
            resources: None,
            capture_stderr: true,
        },
    )
}
/// Invalid-argument protocol tests still create an actual, capped direct
/// child. This entry exists only when this source is compiled as a test.
#[cfg(test)]
#[allow(dead_code)]
pub(super) fn spawn_with_test_argv(
    executable: &Path,
    kernel_limits: &CodeLimits,
    arguments: &[String],
) -> io::Result<Child> {
    spawn_arguments(
        executable,
        kernel_limits,
        None,
        SpawnArguments {
            extra: &[],
            resources: Some(arguments),
            capture_stderr: false,
        },
    )
}
fn spawn_arguments(
    executable: &Path,
    limits: &CodeLimits,
    lifetime: Option<&File>,
    configuration: SpawnArguments<'_>,
) -> io::Result<Child> {
    limits.validate().map_err(|_| io::ErrorKind::InvalidInput)?;
    #[cfg(feature = "test-hooks")]
    let fault = Fault::selected()?;
    #[cfg(feature = "test-hooks")]
    Fault::reject(fault, Fault::ResolveJetsam)?;
    let setter = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            c"posix_spawnattr_setjetsam_ext".as_ptr(),
        )
    };
    #[cfg(feature = "test-hooks")]
    Fault::reject(fault, Fault::ResolveInherit)?;
    let inherit = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            c"posix_spawn_file_actions_addinherit_np".as_ptr(),
        )
    };
    if setter.is_null() || inherit.is_null() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // Exact ABI from pinned Apple headers, independently exercised in the
    // native composition experiment. Missing symbols are never a fallback.
    let setter: SetJetsam = unsafe { std::mem::transmute(setter) };
    let inherit: Inherit = unsafe { std::mem::transmute(inherit) };
    let cap = limits
        .process_memory_bytes()
        .map_err(|_| io::ErrorKind::InvalidInput)?
        / (1024 * 1024);
    let cap = i32::try_from(cap).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut attributes = Attributes::new()?;
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    syscall(unsafe { libc::sigemptyset(&mut mask) })?;
    checked(unsafe { libc::posix_spawnattr_setsigmask(&mut attributes.0, &mask) })?;
    #[cfg(feature = "test-hooks")]
    Fault::reject(fault, Fault::SetFlags)?;
    let flags = (libc::POSIX_SPAWN_CLOEXEC_DEFAULT | libc::POSIX_SPAWN_SETSIGMASK) as libc::c_short;
    checked(unsafe { libc::posix_spawnattr_setflags(&mut attributes.0, flags) })?;
    #[cfg(feature = "test-hooks")]
    Fault::reject(fault, Fault::SetJetsam)?;
    checked(unsafe { setter(&mut attributes.0, 0x0c, -1, cap, cap) })?;
    let mut actions = Actions::new()?;
    let (child_input, input) = pipe()?;
    let (output, child_output) = pipe()?;
    let null_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    #[cfg(test)]
    let errors_pipe = if configuration.capture_stderr {
        Some(pipe()?)
    } else {
        None
    };
    #[cfg(test)]
    let errors_target = errors_pipe
        .as_ref()
        .map_or(&null_file, |(_, writer)| writer);
    #[cfg(not(test))]
    let errors_target = &null_file;
    // Child sources must all be >=3, even if the embedding host closed stdio.
    let input_copy = duplicate(&child_input)?;
    let output_copy = duplicate(&child_output)?;
    let errors_copy = duplicate(errors_target)?;
    let private = lifetime.map(duplicate).transpose()?;
    actions.copy(&input_copy, 0)?;
    actions.copy(&output_copy, 1)?;
    actions.copy(&errors_copy, 2)?;
    #[cfg(feature = "test-hooks")]
    Fault::reject(fault, Fault::AddInherit)?;
    if let Some(private) = &private {
        checked(unsafe { inherit(&mut actions.0, private.as_raw_fd()) })?;
    }
    let executable =
        CString::new(executable.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut arguments = Vec::from([
        executable.clone(),
        CString::new(limits.memory_mb.to_string()).map_err(|_| io::ErrorKind::InvalidInput)?,
        CString::new(limits.stack_kb.to_string()).map_err(|_| io::ErrorKind::InvalidInput)?,
        CString::new(limits.timeout_ms.to_string()).map_err(|_| io::ErrorKind::InvalidInput)?,
    ]);
    #[cfg(test)]
    if let Some(resources) = configuration.resources {
        arguments.truncate(1);
        for argument in resources {
            arguments
                .push(CString::new(argument.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?);
        }
    }
    for argument in configuration.extra {
        arguments.push(CString::new(argument.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?);
    }
    #[cfg(feature = "test-hooks")]
    if let Some(code) = fault.and_then(Fault::readback) {
        arguments.push(
            CString::new(format!("--test-macos-readback-fault={code}"))
                .map_err(|_| io::ErrorKind::InvalidInput)?,
        );
    }
    let mut pointers = arguments
        .iter()
        .map(|arg| arg.as_ptr().cast_mut())
        .collect::<Vec<_>>();
    pointers.push(null_mut());
    let environment = [null_mut()];
    let mut pid = -1;
    #[cfg(feature = "test-hooks")]
    Fault::reject(fault, Fault::Spawn)?;
    checked(unsafe {
        libc::posix_spawn(
            &mut pid,
            executable.as_ptr(),
            &actions.0,
            &attributes.0,
            pointers.as_ptr(),
            environment.as_ptr(),
        )
    })?;
    // Success is the only point at which a PID becomes our owned child. There
    // are no fallible allocations/attribute operations after this boundary.
    assert!(
        pid > 0,
        "posix_spawn success must return an owned positive PID"
    );
    Ok(Child {
        pid,
        terminal: None,
        stdin: Some(input),
        stdout: Some(output),
        #[cfg(test)]
        stderr: errors_pipe.map(|(reader, _)| reader),
    })
}

// Mach task_vm_info revision-4 prefix. Its offsets are facts from Apple's
// osfmk/mach/task_info.h (pinned xnu f6217f891ac0bb64f3d375211650a4c1ff8ca1ea).
// Two adjacent integer_t fields keep all following 64-bit members at the same
// offsets under both Mach's pack(4) and this over-aligned Rust prefix.
#[repr(C)]
#[derive(Default)]
struct VmInfoRev4 {
    _virtual_size: u64,
    _region_count: i32,
    _page_size: i32,
    _previous_sizes: [u64; 16],
    footprint: u64,
    _address_range: [u64; 2],
    _ledgers: [i64; 21],
    remaining: u64,
}
#[repr(C)]
struct VmInfoBuffer {
    prefix: VmInfoRev4,
    _extension: [u64; 64],
}
const _: () = {
    assert!(size_of::<VmInfoRev4>() == 344);
    assert!(offset_of!(VmInfoRev4, footprint) == 144);
    assert!(offset_of!(VmInfoRev4, remaining) == 336);
};
unsafe extern "C" {
    // Apple's mach_task_self() is a macro over this libSystem-owned port.
    // Bind the SDK symbol directly: libc's convenience wrapper is deprecated
    // in favour of another binding crate, while the native ABI is unchanged.
    #[link_name = "mach_task_self_"]
    static CURRENT_TASK: libc::mach_port_t;
}
pub(super) fn verify_memory(limits: &CodeLimits) -> CodeResult<()> {
    let expected = limits.process_memory_bytes()?;
    let mut info = VmInfoBuffer {
        prefix: VmInfoRev4::default(),
        _extension: [0; 64],
    };
    let mut count =
        (size_of::<VmInfoBuffer>() / size_of::<libc::integer_t>()) as libc::mach_msg_type_number_t;
    let rc = unsafe {
        libc::task_info(
            CURRENT_TASK,
            22,
            (&mut info as *mut VmInfoBuffer).cast(),
            &mut count,
        )
    };
    #[cfg(feature = "test-hooks")]
    match MEMORY_FAULT.load(std::sync::atomic::Ordering::Relaxed) {
        1 => count = 85,
        2 => info.prefix.remaining ^= 1,
        3 => {
            info.prefix.footprint = u64::MAX;
            info.prefix.remaining = 1;
        }
        _ => (),
    }
    let footprint = info.prefix.footprint;
    let remaining = info.prefix.remaining;
    if rc != libc::KERN_SUCCESS
        || count < 86
        || footprint > expected
        || remaining > expected
        || footprint.checked_add(remaining) != Some(expected)
    {
        return Err(CodeError::Worker);
    }
    Ok(())
}
#[cfg(feature = "test-hooks")]
static MEMORY_FAULT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
#[cfg(feature = "test-hooks")]
pub(super) fn set_test_memory_fault(value: u8) -> CodeResult<()> {
    if value > 3 {
        return Err(CodeError::InvalidLimits);
    }
    MEMORY_FAULT.store(value, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}
