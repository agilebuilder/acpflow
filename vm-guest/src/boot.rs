//! Linux-only fixed PID1. It never runs on the host platform or accepts a
//! general execution request. The manifest and an image marker precede mounts.
use acpflow_vm_guest::{
    Error, Result,
    macos_model::{self, Network, RequestMetadata},
    macos_wire::{self, Exchange, FailureCode, Message},
    manifest::{Manifest, hash_file},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
fn ensure(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Corrupt) }
}
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Storage)
}
fn bounded(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let mut f = io(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path))?;
    ensure(io(f.metadata())?.is_file())?;
    let mut bytes = Vec::new();
    io((&mut f).take(maximum as u64 + 1).read_to_end(&mut bytes))?;
    ensure(bytes.len() <= maximum)?;
    Ok(bytes)
}
fn mount(
    source: &std::ffi::CStr,
    target: &std::ffi::CStr,
    kind: &std::ffi::CStr,
    flags: libc::c_ulong,
) -> Result<()> {
    ensure(
        unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                kind.as_ptr(),
                flags,
                std::ptr::null(),
            )
        } == 0,
    )
}
fn poll(fd: i32, event: i16, end: Instant) -> Result<()> {
    loop {
        let left = end
            .checked_duration_since(Instant::now())
            .ok_or(Error::AgentTimeout)?;
        let mut p = libc::pollfd {
            fd,
            events: event,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut p, 1, left.as_millis().min(1000) as i32 + 1) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::Storage);
        }
        if n > 0 {
            ensure(p.revents & (event | libc::POLLERR | libc::POLLHUP) != 0)?;
            return Ok(());
        }
    }
}
/// Both std codec calls share this single absolute header+body deadline.
struct Channel<'a> {
    file: &'a mut File,
    end: Instant,
}
impl Read for Channel<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        loop {
            poll(self.file.as_raw_fd(), libc::POLLIN, self.end)
                .map_err(|_| std::io::ErrorKind::TimedOut)?;
            match self.file.read(b) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                r => return r,
            }
        }
    }
}
impl Write for Channel<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        loop {
            poll(self.file.as_raw_fd(), libc::POLLOUT, self.end)
                .map_err(|_| std::io::ErrorKind::TimedOut)?;
            match self.file.write(b) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                r => return r,
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn receive(control: &mut File) -> Result<Message> {
    let mut c = Channel {
        file: control,
        end: Instant::now() + macos_wire::FRAME_TIMEOUT,
    };
    let m = macos_wire::read_frame(&mut c)?;
    ensure(Instant::now() < c.end)?;
    Ok(m)
}
fn send(control: &mut File, message: &Message) -> Result<()> {
    let mut c = Channel {
        file: control,
        end: Instant::now() + macos_wire::FRAME_TIMEOUT,
    };
    macos_wire::write_frame(&mut c, message)?;
    ensure(Instant::now() < c.end)
}
fn ports() -> Result<(File, File)> {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let mut control = None;
        let mut acp = None;
        if let Ok(entries) = fs::read_dir("/sys/class/virtio-ports") {
            for e in entries {
                let entry = io(e)?;
                let name = io(fs::read_to_string(entry.path().join("name")))?;
                let slot = match name.trim_end() {
                    "org.acpflow.agent.control" => &mut control,
                    "org.acpflow.agent.acp" => &mut acp,
                    _ => return Err(Error::Corrupt),
                };
                ensure(slot.is_none())?;
                let file = io(OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(Path::new("/dev").join(entry.file_name())))?;
                ensure(
                    io(file.metadata())?.file_type().is_char_device()
                        && unsafe { libc::isatty(file.as_raw_fd()) } == 0,
                )?;
                *slot = Some(file);
            }
        }
        if let (Some(c), Some(a)) = (control, acp) {
            ensure(io(c.metadata())?.rdev() != io(a.metadata())?.rdev())?;
            return Ok((c, a));
        }
        ensure(Instant::now() < end)?;
        std::thread::yield_now();
    }
}
fn kernel_binding() -> Result<(String, String)> {
    let bytes = io(fs::read_to_string("/proc/cmdline"))?;
    let mut nonce = None;
    let mut profile = None;
    for s in bytes.split_whitespace() {
        if let Some(n) = s.strip_prefix("acpflow_nonce=") {
            ensure(nonce.is_none())?;
            nonce = Some(n.to_owned());
        }
        if let Some(p) = s.strip_prefix("acpflow_profile=") {
            ensure(profile.is_none())?;
            profile = Some(p.to_owned());
        }
    }
    let (n, p) = (nonce.ok_or(Error::Corrupt)?, profile.ok_or(Error::Corrupt)?);
    ensure(
        uuid::Uuid::parse_str(&n).is_ok_and(|id| id.to_string() == n)
            && macos_model::valid_digest(&p),
    )?;
    Ok((n, p))
}
fn trusted_command(args: &[&str]) -> Result<()> {
    let mut child = io(Command::new("/bin/busybox")
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn())?;
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(s) = io(child.try_wait())? {
            return ensure(s.success());
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::AgentTimeout);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn load_network_modules(manifest: &Manifest) -> Result<()> {
    // Full manifest closure is verified before reaching this function. Retain
    // and rehash each exact regular object again for the kernel FD operation.
    for asset in manifest.network_modules()? {
        let mut file = io(OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&asset.path))?;
        let before = io(file.metadata())?;
        ensure(
            before.is_file()
                && before.uid() == 0
                && before.nlink() == 1
                && before.mode() & 0o022 == 0
                && before.len() == asset.bytes,
        )?;
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 65536];
        let mut remaining = asset.bytes;
        while remaining > 0 {
            let count =
                usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| Error::Corrupt)?;
            let read = io(file.read(&mut buffer[..count]))?;
            ensure(read != 0)?;
            digest.update(&buffer[..read]);
            remaining -= read as u64;
        }
        let after = io(file.metadata())?;
        ensure(
            io(file.read(&mut buffer[..1]))? == 0
                && format!("{:x}", digest.finalize()) == asset.sha256
                && before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.len() == after.len()
                && before.mode() == after.mode()
                && before.uid() == after.uid()
                && before.nlink() == after.nlink()
                && before.mtime() == after.mtime()
                && before.mtime_nsec() == after.mtime_nsec()
                && before.ctime() == after.ctime()
                && before.ctime_nsec() == after.ctime_nsec(),
        )?;
        // Empty parameters and flags=0 retain all kernel signature, version and
        // dependency enforcement. A missing/mismatched module fails before Ready.
        ensure(
            unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), c"".as_ptr(), 0) }
                == 0,
        )?;
    }
    Ok(())
}
fn network(manifest: &Manifest) -> Result<()> {
    let mut devices = io(fs::read_dir("/sys/class/net"))?
        .map(|n| n.map(|n| n.file_name()))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| Error::Storage)?;
    devices.sort();
    match manifest.network {
        Network::None => ensure(devices == [std::ffi::OsString::from("lo")]),
        Network::User => {
            ensure(
                devices
                    == [
                        std::ffi::OsString::from("eth0"),
                        std::ffi::OsString::from("lo"),
                    ],
            )?;
            ensure(
                manifest
                    .files
                    .iter()
                    .any(|a| a.path == "/bin/busybox" && a.executable),
            )?;
            trusted_command(&["ip", "link", "set", "eth0", "up"])?;
            trusted_command(&["ip", "addr", "add", "10.0.2.15/24", "dev", "eth0"])?;
            trusted_command(&["ip", "route", "add", "default", "via", "10.0.2.2"])?;
            ensure(bounded(Path::new("/etc/resolv.conf"), 1024)? == b"nameserver 10.0.2.3\n")
        }
    }
}
struct Preparation<'a>(&'a Manifest);
impl acpflow_vm_guest::preparing::Operations for Preparation<'_> {
    fn verify_closure(&mut self) -> Result<()> {
        self.0.verify_closure()
    }
    fn load_modules(&mut self) -> Result<()> {
        load_network_modules(self.0)
    }
    fn network(&mut self) -> Result<()> {
        network(self.0)
    }
    fn workspace(&mut self) -> Result<()> {
        fs::create_dir("/workspace").map_err(|_| Error::Storage)?;
        ensure(unsafe { libc::chown(c"/workspace".as_ptr(), 1000, 1000) } == 0)?;
        ensure(unsafe { libc::chmod(c"/workspace".as_ptr(), 0o700) } == 0)
    }
}
fn prepare_ready(
    control: &mut File,
    manifest: &Manifest,
    nonce: &str,
    profile: &str,
) -> Result<String> {
    let preparation = acpflow_vm_guest::preparing::run(&mut Preparation(manifest)).and_then(|()| {
        hash_file(Path::new("/etc/acpflow-guest/manifest.json")).map_err(|_| FailureCode::Closure)
    });
    match preparation {
        Ok(hash) => Ok(hash),
        Err(code) => {
            // Best effort once, only the existing fixed machine classification.
            // No Runtime, Grant or values exist here. The original failure exit
            // is retained even when the channel/write/host deadline has failed.
            let _ = send(
                control,
                &Message::Failed {
                    protocol: macos_model::GUEST_PROTOCOL.into(),
                    nonce: nonce.into(),
                    profile_sha256: profile.into(),
                    seq: 0,
                    code,
                },
            );
            Err(Error::Transition)
        }
    }
}
fn run() -> Result<()> {
    ensure(std::process::id() == 1 && unsafe { libc::geteuid() } == 0)?;
    ensure(
        bounded(Path::new("/etc/acpflow-guest/image-mode"), 64)? == b"linux-aarch64/initramfs-v1\n",
    )?;
    let raw = bounded(
        Path::new("/etc/acpflow-guest/manifest.json"),
        macos_model::CONFIG_BYTES,
    )?;
    let manifest = Manifest::parse(&raw)?;
    mount(
        c"proc",
        c"/proc",
        c"proc",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
    )?;
    mount(
        c"sysfs",
        c"/sys",
        c"sysfs",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
    )?;
    mount(
        c"devtmpfs",
        c"/dev",
        c"devtmpfs",
        libc::MS_NOSUID | libc::MS_NOEXEC,
    )?;
    ensure(
        unsafe {
            libc::setrlimit(
                libc::RLIMIT_CORE,
                &libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                },
            )
        } == 0,
    )?;
    // Open only the two fixed machine channels after mounts and validated
    // kernel binding. Ready/network/Runtime authorization is not advanced.
    let (nonce, profile) = kernel_binding()?;
    let (mut control, acp) = ports()?;
    let manifest_sha256 = prepare_ready(&mut control, &manifest, &nonce, &profile)?;
    let ready = Message::Ready {
        protocol: macos_model::GUEST_PROTOCOL.into(),
        nonce: nonce.clone(),
        profile_sha256: profile.clone(),
        seq: 0,
        manifest_sha256: manifest_sha256.clone(),
        bootstrap_sha256: manifest.bootstrap.sha256.clone(),
        guest_abi: manifest.guest_abi.clone(),
        network: manifest.network,
        closure_verified: true,
    };
    send(&mut control, &ready)?;
    let grant = receive(&mut control)?;
    let Message::Grant {
        runtime_sha256,
        host_scope_sha256,
        request_sha256,
        authorization,
        ..
    } = &grant
    else {
        return Err(Error::Corrupt);
    };
    manifest.matches_runtime(&authorization.runtime)?;
    let request = RequestMetadata {
        executor: macos_model::EXECUTOR.into(),
        nonce: nonce.clone(),
        profile_sha256: profile.clone(),
        runtime_sha256: runtime_sha256.clone(),
        host_scope_sha256: host_scope_sha256.clone(),
        guest_runtime: authorization.runtime.clone(),
        guest_workspace: "/workspace".into(),
        references: authorization.references.clone(),
    };
    ensure(request.fingerprint()? == *request_sha256)?;
    let mut exchange = Exchange::new(
        request,
        manifest_sha256,
        manifest.bootstrap.sha256.clone(),
        manifest.network,
    )?;
    exchange.observe_guest(&ready)?;
    exchange.grant_attempt(&grant)?;
    let accepted = Message::Granted {
        protocol: macos_model::GUEST_PROTOCOL.into(),
        nonce: nonce.clone(),
        profile_sha256: profile.clone(),
        seq: 1,
        accepted: true,
        request_sha256: request_sha256.clone(),
    };
    send(&mut control, &accepted)?;
    exchange.observe_guest(&accepted)?;
    let mut command = Command::new(&manifest.command);
    command
        .args(&manifest.args)
        .current_dir("/workspace")
        .env_clear()
        .env("HOME", "/workspace")
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", "/workspace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (name, value) in &authorization.values {
        command.env(name, value.expose());
    }
    // Command is fixed by the verified image manifest, never arbitrary RPC args.
    // All control descriptors are CLOEXEC; only the distinct ACP port is stdio.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(1000) != 0
                || libc::setuid(1000) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let spawned = command.spawn();
    command.env_clear();
    drop(command);
    drop(grant);
    let mut child = match spawned {
        Ok(c) => c,
        Err(_) => {
            let _ = send(
                &mut control,
                &Message::Failed {
                    protocol: macos_model::GUEST_PROTOCOL.into(),
                    nonce,
                    profile_sha256: profile,
                    seq: 2,
                    code: FailureCode::RuntimeStart,
                },
            );
            return Err(Error::Storage);
        }
    };
    let runtime_input = child.stdin.take().ok_or(Error::Storage)?;
    let runtime_output = child.stdout.take().ok_or(Error::Storage)?;
    let mut acp = acp;
    let end = acpflow_vm_guest::relay_unix::serve(
        &mut control,
        &mut acp,
        std::os::fd::OwnedFd::from(runtime_input).into(),
        std::os::fd::OwnedFd::from(runtime_output).into(),
        &nonce,
        &profile,
        || io(child.try_wait()).map(|status| status.is_some()),
    )?;
    match end {
        acpflow_vm_guest::relay_unix::End::Revoked => {
            let _ = child.kill();
            let _ = child.wait();
            Ok(())
        }
        acpflow_vm_guest::relay_unix::End::RuntimeExited => {
            let _ = send(
                &mut control,
                &Message::Failed {
                    protocol: macos_model::GUEST_PROTOCOL.into(),
                    nonce,
                    profile_sha256: profile,
                    seq: 2,
                    code: FailureCode::RuntimeExit,
                },
            );
            Err(Error::Transition)
        }
        acpflow_vm_guest::relay_unix::End::OutputClosed => Err(Error::Storage),
    }
}

pub fn entry() -> ! {
    // No raw error, guest console, Grant or Runtime stderr is ever printed.
    if std::process::id() != 1
        || unsafe { libc::geteuid() } != 0
        || !bounded(Path::new("/etc/acpflow-guest/image-mode"), 64)
            .is_ok_and(|b| b == b"linux-aarch64/initramfs-v1\n")
    {
        std::process::exit(2);
    }
    let _ = run();
    unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) };
    loop {
        unsafe { libc::pause() };
    }
}
