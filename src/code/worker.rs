#[cfg(test)]
#[path = "../../tests/support/independent_worker_lease.rs"]
mod independent_worker_lease;

use super::{
    CodeError, CodeLimits, CodeResult, EXECUTOR_VERSION, FRAME_BYTES, Payload, platform, vm,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{Read, Write},
    sync::{Arc, Condvar, Mutex, mpsc},
    time::{Duration, Instant},
};

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Command {
    Begin {
        nonce: String,
        seq: u64,
        authorized_ms: u64,
        bootstrap_ms: u64,
        remaining_ms: u64,
    },
    Data {
        nonce: String,
        index: u64,
        bytes: Vec<u8>,
    },
    Commit {
        nonce: String,
    },
    Grant {
        nonce: String,
        seq: u64,
        authorized_ms: u64,
    },
}
pub(super) const DATA_BYTES: usize = 1024;
pub(super) const CONTROL_BYTES: usize = 8192;
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Response {
    Ready {
        executor: String,
    },
    Result {
        nonce: String,
        accepted_seq: u64,
        value: std::result::Result<Value, CodeError>,
    },
}

pub(super) fn read_frame<T: for<'de> Deserialize<'de>>(
    reader: &mut impl Read,
    cap: usize,
) -> CodeResult<T> {
    serde_json::from_slice(&read_frame_bytes(reader, cap)?).map_err(|_| CodeError::Worker)
}
pub(super) fn read_frame_bytes(reader: &mut impl Read, cap: usize) -> CodeResult<Vec<u8>> {
    let mut header = [0; 4];
    reader
        .read_exact(&mut header)
        .map_err(|_| CodeError::Worker)?;
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > cap {
        return Err(CodeError::Worker);
    }
    let mut bytes = vec![0; length];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| CodeError::Worker)?;
    Ok(bytes)
}
pub(super) fn write_frame(
    writer: &mut impl Write,
    value: &impl Serialize,
    cap: usize,
) -> CodeResult<()> {
    let bytes = super::encoded_json(value, cap, CodeError::Worker)?;
    if bytes.is_empty() || bytes.len() > cap {
        return Err(CodeError::Worker);
    }
    writer
        .write_all(&(bytes.len() as u32).to_le_bytes())
        .map_err(|_| CodeError::Worker)?;
    writer.write_all(&bytes).map_err(|_| CodeError::Worker)?;
    writer.flush().map_err(|_| CodeError::Worker)
}

/// Both epochs are process-local. Grants extend a fixed cumulative deadline;
/// delayed/duplicate messages can never reset the worker clock.
struct Lease {
    epoch: Instant,
    deadline: Instant,
    ready: bool,
    nonce: Option<String>,
    seq: u64,
    authorized_ms: u64,
    bootstrap_ms: u64,
    remaining_ms: u64,
}
impl Lease {
    fn accepted(&self, now: Instant) -> CodeResult<(String, u64)> {
        if now >= self.deadline {
            return Err(CodeError::Timeout);
        }
        Ok((self.nonce.clone().ok_or(CodeError::Worker)?, self.seq))
    }
    fn new(epoch: Instant) -> Self {
        Self {
            epoch,
            deadline: epoch + Duration::from_millis(50),
            ready: false,
            nonce: None,
            seq: 0,
            authorized_ms: 0,
            bootstrap_ms: 0,
            remaining_ms: 0,
        }
    }
    fn mark_ready(&mut self, now: Instant) -> CodeResult<()> {
        if self.ready || self.nonce.is_some() {
            return Err(CodeError::Worker);
        }
        if now >= self.deadline {
            return Err(CodeError::Timeout);
        }
        // Anchor execution at Ready without extending the existing startup
        // self-destruct deadline. Only a valid Begin can authorize more time.
        self.epoch = now;
        self.ready = true;
        Ok(())
    }
    fn start(
        &mut self,
        nonce: &str,
        seq: u64,
        authorized_ms: u64,
        bootstrap_ms: u64,
        remaining_ms: u64,
        now: Instant,
    ) -> CodeResult<()> {
        if !self.ready
            || self.nonce.is_some()
            || nonce.len() != 32
            || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
            || seq == 0
            || !(1..=60_000).contains(&remaining_ms)
            || authorized_ms == 0
            || authorized_ms > remaining_ms
            || bootstrap_ms >= authorized_ms
        {
            return Err(CodeError::Worker);
        }
        if now >= self.deadline {
            return Err(CodeError::Timeout);
        }
        let deadline = self.epoch + Duration::from_millis(authorized_ms - bootstrap_ms);
        if now >= deadline {
            return Err(CodeError::Timeout);
        }
        self.nonce = Some(nonce.into());
        self.seq = seq;
        self.authorized_ms = authorized_ms;
        self.bootstrap_ms = bootstrap_ms;
        self.remaining_ms = remaining_ms;
        self.deadline = deadline;
        Ok(())
    }
    fn grant(&mut self, nonce: &str, seq: u64, authorized_ms: u64, now: Instant) -> CodeResult<()> {
        if self.nonce.as_deref() != Some(nonce) {
            return Err(CodeError::Worker);
        }
        if now >= self.deadline {
            return Err(CodeError::Timeout);
        }
        if seq == self.seq && authorized_ms == self.authorized_ms {
            return Ok(());
        }
        if seq != self.seq.checked_add(1).ok_or(CodeError::Worker)?
            || authorized_ms <= self.authorized_ms
            || authorized_ms - self.authorized_ms > 25
            || authorized_ms > self.remaining_ms
        {
            return Err(CodeError::Worker);
        }
        self.seq = seq;
        self.authorized_ms = authorized_ms;
        self.deadline = self.epoch + Duration::from_millis(authorized_ms - self.bootstrap_ms);
        Ok(())
    }
}

/// Dedicated executable entry. Does not open a DB, configure runtime adapters,
/// read host environment credentials, or install any JavaScript host callbacks.
pub fn worker_main() -> i32 {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(feature = "test-hooks")]
    if std::env::args().nth(1).as_deref() == Some("--limit-probe") {
        return super::probe::run();
    }
    match run() {
        Ok(()) => 0,
        Err(CodeError::Timeout) => 71,
        Err(_) => 70,
    }
}
#[cfg(feature = "test-hooks")]
fn preparation(argument: Option<&String>) -> CodeResult<(u64, bool, bool)> {
    let Some(value) = argument else {
        return Ok((0, false, false));
    };
    let busy = value.starts_with("--test-pre-ready-spin-ms=");
    let probe = busy || value.starts_with("--test-pre-ready-probe-ms=");
    if let Some(delay) = value
        .strip_prefix("--test-pre-ready-delay-ms=")
        .or_else(|| value.strip_prefix("--test-pre-ready-probe-ms="))
        .or_else(|| value.strip_prefix("--test-pre-ready-spin-ms="))
    {
        return delay
            .parse::<u64>()
            .ok()
            .filter(|value| *value <= 100)
            .map(|delay| (delay, probe, busy))
            .ok_or(CodeError::InvalidLimits);
    }
    #[cfg(target_os = "macos")]
    if let Some(fault) = value.strip_prefix("--test-macos-readback-fault=") {
        let fault = fault
            .parse::<u8>()
            .ok()
            .filter(|value| (1..=3).contains(value))
            .ok_or(CodeError::InvalidLimits)?;
        super::macos_process::set_test_memory_fault(fault)?;
        return Ok((0, false, false));
    }
    #[cfg(windows)]
    if let Some(handle) = value.strip_prefix("--test-vm-progress=") {
        return handle
            .parse::<usize>()
            .ok()
            .filter(|value| *value != 0 && *value != usize::MAX)
            .map(|_| (0, false, false))
            .ok_or(CodeError::InvalidLimits);
    }
    Err(CodeError::InvalidLimits)
}
/// Fixed-size numeric startup records, only for the explicit diagnostic flag.
/// At most three 16-byte records per worker; never forwards arbitrary stderr.
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy)]
struct StartupProbe {
    enabled: bool,
    origin: Instant,
}
#[cfg(feature = "test-hooks")]
impl StartupProbe {
    fn record(self, stage: u32, at: Instant) {
        if !self.enabled {
            return;
        }
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(b"ACPD");
        bytes[4..8].copy_from_slice(&stage.to_le_bytes());
        bytes[8..].copy_from_slice(
            &(at.saturating_duration_since(self.origin).as_micros() as u64).to_le_bytes(),
        );
        let _ = std::io::stderr().lock().write_all(&bytes);
    }
}
fn run() -> CodeResult<()> {
    #[cfg(all(feature = "test-hooks", target_os = "macos"))]
    super::macos_process::set_test_memory_fault(0)?;
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 3 && !(cfg!(feature = "test-hooks") && args.len() == 4) {
        return Err(CodeError::Worker);
    }
    #[cfg(feature = "test-hooks")]
    let (ready_delay_ms, startup_probe_enabled, busy_preparation) = preparation(args.get(3))?;
    #[cfg(all(windows, feature = "test-hooks"))]
    let vm_progress_handle = args
        .get(3)
        .and_then(|value| value.strip_prefix("--test-vm-progress="))
        .map(|value| value.parse::<usize>().map_err(|_| CodeError::InvalidLimits))
        .transpose()?;
    let limits = CodeLimits {
        memory_mb: args[0].parse().map_err(|_| CodeError::InvalidLimits)?,
        stack_kb: args[1].parse().map_err(|_| CodeError::InvalidLimits)?,
        timeout_ms: args[2].parse().map_err(|_| CodeError::InvalidLimits)?,
        ..CodeLimits::default()
    };
    platform::worker_limits(&limits)?;
    let startup_epoch = Instant::now();
    let lease = Arc::new((Mutex::new(Lease::new(startup_epoch)), Condvar::new()));
    #[cfg(feature = "test-hooks")]
    let startup_probe = StartupProbe {
        enabled: startup_probe_enabled,
        origin: startup_epoch,
    };
    let startup = lease.clone();
    let control = lease.clone();
    std::thread::Builder::new()
        .name("code-lease".into())
        .spawn(move || {
            let (lock, cv) = &*control;
            let mut state = lock.lock().unwrap();
            loop {
                let now = Instant::now();
                if now >= state.deadline {
                    #[cfg(feature = "test-hooks")]
                    startup_probe.record(5, now);
                    std::process::exit(71);
                }
                let wait = (state.deadline - now).min(Duration::from_millis(1));
                state = cv.wait_timeout(state, wait).unwrap().0;
            }
        })
        .map_err(|_| CodeError::Worker)?;
    let (sender, receiver) = mpsc::sync_channel(1);
    let command_limits = limits.clone();
    std::thread::Builder::new()
        .name("code-control".into())
        .spawn(move || {
            let input = std::io::stdin();
            let mut input = input.lock();
            let mut read = || -> CodeResult<()> {
                let mut started = false;
                let mut committed = false;
                let mut index = 0u64;
                let mut data = Vec::new();
                loop {
                    // No large payload parsing or VM operation runs on this
                    // thread. Small data frames allow grants to interleave.
                    let command: Command = read_frame(&mut input, CONTROL_BYTES)?;
                    let (lock, cv) = &*lease;
                    let mut state = lock.lock().unwrap();
                    match command {
                        Command::Begin {
                            nonce,
                            seq,
                            authorized_ms,
                            bootstrap_ms,
                            remaining_ms,
                        } => {
                            if started || remaining_ms > command_limits.timeout_ms {
                                return Err(CodeError::Worker);
                            }
                            state.start(
                                &nonce,
                                seq,
                                authorized_ms,
                                bootstrap_ms,
                                remaining_ms,
                                Instant::now(),
                            )?;
                            started = true;
                        }
                        Command::Data {
                            nonce,
                            index: supplied,
                            bytes,
                        } => {
                            if !started
                                || committed
                                || supplied != index
                                || state.nonce.as_deref() != Some(&nonce)
                                || bytes.is_empty()
                                || bytes.len() > DATA_BYTES
                                || bytes.len() > FRAME_BYTES.saturating_sub(data.len())
                            {
                                return Err(CodeError::Worker);
                            }
                            if Instant::now() >= state.deadline {
                                return Err(CodeError::Timeout);
                            }
                            data.extend_from_slice(&bytes);
                            index = index.checked_add(1).ok_or(CodeError::Worker)?;
                        }
                        Command::Commit { nonce } => {
                            if !started
                                || committed
                                || data.is_empty()
                                || state.nonce.as_deref() != Some(&nonce)
                            {
                                return Err(CodeError::Worker);
                            }
                            if Instant::now() >= state.deadline {
                                return Err(CodeError::Timeout);
                            }
                            let hard_deadline = state.epoch
                                + Duration::from_millis(state.remaining_ms - state.bootstrap_ms);
                            committed = true;
                            let data = std::mem::take(&mut data);
                            cv.notify_all();
                            drop(state);
                            // The one-shot handoff cannot hold the lease lock.
                            sender
                                .send((data, hard_deadline))
                                .map_err(|_| CodeError::Worker)?;
                            continue;
                        }
                        Command::Grant {
                            nonce,
                            seq,
                            authorized_ms,
                        } => {
                            if !started {
                                return Err(CodeError::Worker);
                            }
                            state.grant(&nonce, seq, authorized_ms, Instant::now())?;
                        }
                    }
                    cv.notify_all();
                }
            };
            // EOF remains a private parent-liveness failure during transfer,
            // decoding, native schema validation and VM work alike.
            let code = if matches!(read(), Err(CodeError::Timeout)) {
                71
            } else {
                72
            };
            std::process::exit(code);
        })
        .map_err(|_| CodeError::Worker)?;
    #[cfg(feature = "test-hooks")]
    {
        startup_probe.record(1, Instant::now());
        if busy_preparation {
            // An explicitly requested diagnostic workload, not a new lease.
            // Neither this loop nor its clock holds the shared lease mutex;
            // the existing watchdog and EOF controller stay independent.
            let end = Instant::now() + Duration::from_millis(ready_delay_ms);
            while Instant::now() < end {
                std::hint::spin_loop();
            }
        } else {
            std::thread::sleep(Duration::from_millis(ready_delay_ms));
        }
    }
    let mut output = std::io::stdout();
    {
        let (lock, cv) = &*startup;
        let mut state = lock.lock().unwrap();
        let now = Instant::now();
        let result = state.mark_ready(now);
        drop(state);
        if result.is_ok() {
            cv.notify_all();
        }
        #[cfg(feature = "test-hooks")]
        startup_probe.record(if result.is_ok() { 3 } else { 4 }, now);
        result?;
    }
    write_frame(
        &mut output,
        &Response::Ready {
            executor: EXECUTOR_VERSION.into(),
        },
        1024,
    )?;
    let (bytes, deadline) = receiver.recv().map_err(|_| CodeError::Worker)?;
    let result = (|| -> CodeResult<(Value, usize)> {
        let payload: Payload = serde_json::from_slice(&bytes).map_err(|_| CodeError::Worker)?;
        if payload.limits.memory_mb != limits.memory_mb
            || payload.limits.stack_kb != limits.stack_kb
            || payload.limits.timeout_ms != limits.timeout_ms
        {
            return Err(CodeError::Worker);
        }
        let cap = payload.limits.output_bytes + 1024;
        #[cfg(all(windows, feature = "test-hooks"))]
        if let Some(handle) = vm_progress_handle {
            // Map only after the independent lease/watchdog threads are live.
            // Attaching diagnostics never postpones the startup self-destruct.
            let progress =
                super::vm_progress::Page::inherited(handle).map_err(|_| CodeError::Worker)?;
            return vm::evaluate_with_progress(&payload, deadline, progress)
                .map(|value| (value, cap));
        }
        vm::evaluate(&payload, deadline).map(|value| (value, cap))
    })();
    let (value, cap) = match result {
        Ok((value, cap)) => (Ok(value), cap),
        Err(error) => (Err(error), 1024),
    };
    let value = if Instant::now() >= deadline {
        Err(CodeError::Timeout)
    } else {
        value
    };
    // This acknowledgement belongs to the private control plane. It cannot be
    // obtained from, or changed by, the JS result or any payload field.
    let (nonce, accepted_seq) = {
        let (lock, _) = &*startup;
        lock.lock()
            .map_err(|_| CodeError::Worker)?
            .accepted(Instant::now())?
    };
    write_frame(
        &mut output,
        &Response::Result {
            nonce,
            accepted_seq,
            value,
        },
        cap,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn result_acknowledgement_is_private_and_cannot_revive_expired_lease() {
        let epoch = Instant::now();
        let mut lease = Lease::new(epoch);
        let nonce = "0123456789abcdef0123456789abcdef";
        lease.mark_ready(epoch).unwrap();
        lease.start(nonce, 2, 50, 0, 100, epoch).unwrap();
        assert_eq!(
            lease.accepted(epoch + Duration::from_millis(49)).unwrap(),
            (nonce.into(), 2)
        );
        assert_eq!(
            lease.accepted(epoch + Duration::from_millis(50)),
            Err(CodeError::Timeout)
        );
        assert_eq!(lease.seq, 2);
        assert_eq!(lease.deadline, epoch + Duration::from_millis(50));
    }
    const NONCE: &str = "0123456789abcdef0123456789abcdef";
    #[test]
    fn duplicate_and_late_grants_do_not_reset_deadline() {
        let epoch = Instant::now();
        let mut lease = Lease::new(epoch);
        lease.mark_ready(epoch).unwrap();
        lease
            .start(NONCE, 2, 50, 10, 500, epoch + Duration::from_millis(2))
            .unwrap();
        assert_eq!(lease.deadline, epoch + Duration::from_millis(40));
        lease
            .grant(NONCE, 2, 50, epoch + Duration::from_millis(30))
            .unwrap();
        assert_eq!(lease.deadline, epoch + Duration::from_millis(40));
        assert!(
            lease
                .grant(NONCE, 3, 75, epoch + Duration::from_millis(41))
                .is_err()
        );
        lease
            .grant(NONCE, 3, 75, epoch + Duration::from_millis(39))
            .unwrap();
        assert_eq!(lease.deadline, epoch + Duration::from_millis(65));
        assert!(lease.grant(NONCE, 4, 110, epoch).is_err());
        assert!(
            lease
                .grant("ffffffffffffffffffffffffffffffff", 4, 100, epoch)
                .is_err()
        );
    }
    #[test]
    fn bootstrap_is_charged_and_frames_are_bounded() {
        let epoch = Instant::now();
        let mut lease = Lease::new(epoch);
        lease.mark_ready(epoch).unwrap();
        assert!(lease.start(NONCE, 2, 50, 50, 500, epoch).is_err());
        let mut input = &u32::MAX.to_le_bytes()[..];
        assert_eq!(
            read_frame::<Value>(&mut input, FRAME_BYTES),
            Err(CodeError::Worker)
        );
        let mut output = Vec::new();
        assert_eq!(
            write_frame(&mut output, &serde_json::json!({"x":1}), 1),
            Err(CodeError::Worker)
        );
        assert!(output.is_empty());
    }

    #[test]
    fn ready_anchor_never_extends_startup_or_rearms() {
        let init = Instant::now();
        let mut lease = Lease::new(init);
        let startup_deadline = lease.deadline;
        assert_eq!(
            lease.start(NONCE, 2, 50, 0, 500, init),
            Err(CodeError::Worker)
        );
        let ready = init + Duration::from_millis(30);
        lease.mark_ready(ready).unwrap();
        assert_eq!(lease.epoch, ready);
        assert_eq!(lease.deadline, startup_deadline);
        assert_eq!(lease.mark_ready(ready), Err(CodeError::Worker));
        lease
            .start(NONCE, 2, 50, 31, 500, init + Duration::from_millis(32))
            .unwrap();
        let authorized_deadline = lease.deadline;
        assert_eq!(lease.mark_ready(ready), Err(CodeError::Worker));
        assert_eq!(lease.deadline, authorized_deadline);
        assert_eq!(lease.epoch, ready);
        let mut expired = Lease::new(init);
        assert_eq!(
            expired.mark_ready(startup_deadline),
            Err(CodeError::Timeout)
        );
        assert!(!expired.ready);
        assert_eq!(expired.deadline, startup_deadline);
    }
}
