//! Test-only bounded actor for the original registration/append property.
use super::{arbitrary_observation, seed};
use acpflow::store::Store;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

const ACTOR_MS: u64 = 60_000;
const CLEANUP_MS: u64 = 2_000;
const PHASE_BYTES: u64 = 4096;
const PHASE_ROWS: usize = 64;
const ROW_BYTES: usize = 32;
const CONFIG_BYTES: u64 = 512;
const MARKER: &str = "ACPFLOW_PHASE1_REGISTRATION_ACTOR";
// Fixed result codes. Never format Error, panic payload, SQL, path or argv.
const TIMEOUT: u32 = 1;
const SPAWN: u32 = 2;
const CONFIG: u32 = 3;
const IO: u32 = 4;
const OPEN: u32 = 5;
const REGISTER: u32 = 6;
const PANIC: u32 = 7;
const CHANNEL: u32 = 8;
const ACTOR_FAILED: u32 = 9;
const PHASE: u32 = 10;
const CLEANUP_UNKNOWN: u32 = 11;
const CLAIM: u32 = 12;
const PROTOCOL: u32 = 13;
const MISSING_DONE: u32 = 14;
const PUBLISH: u32 = 15;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    root: PathBuf,
}
struct LogState {
    file: File,
    count: usize,
}
struct PhaseLog {
    origin: Instant,
    state: Mutex<LogState>,
}
impl PhaseLog {
    fn open(path: &Path) -> Result<Self, u32> {
        let file = OpenOptions::new().append(true).open(path).map_err(|_| IO)?;
        Ok(Self {
            origin: Instant::now(),
            state: Mutex::new(LogState { file, count: 0 }),
        })
    }
    fn record(&self, role: u32, stage: u32, value: u32, code: u32) -> Result<(), u32> {
        let mut state = self.state.lock().map_err(|_| PHASE)?;
        if state.count >= PHASE_ROWS {
            return Err(PHASE);
        }
        let elapsed = u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut row = [0u8; ROW_BYTES];
        row[..4].copy_from_slice(b"P1RG");
        row[4..8].copy_from_slice(&1u32.to_le_bytes());
        row[8..16].copy_from_slice(&elapsed.to_le_bytes());
        row[16..20].copy_from_slice(&role.to_le_bytes());
        row[20..24].copy_from_slice(&stage.to_le_bytes());
        row[24..28].copy_from_slice(&value.to_le_bytes());
        row[28..32].copy_from_slice(&code.to_le_bytes());
        state.file.write_all(&row).map_err(|_| IO)?;
        state.count += 1;
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Start {
    Go,
    Abort,
}
#[derive(Clone, Copy)]
struct Message {
    role: u32,
    code: u32,
}
struct Gates([Option<mpsc::SyncSender<Start>>; 2]);
impl Gates {
    fn release(&mut self) -> Result<(), u32> {
        for sender in &mut self.0 {
            sender
                .take()
                .ok_or(CHANNEL)?
                .try_send(Start::Go)
                .map_err(|_| CHANNEL)?;
        }
        Ok(())
    }
}
impl Drop for Gates {
    fn drop(&mut self) {
        for sender in &mut self.0 {
            if let Some(sender) = sender.take() {
                let _ = sender.try_send(Start::Abort);
            }
        }
    }
}
fn remaining(deadline: Instant) -> Result<Duration, u32> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(TIMEOUT)
}
fn receive(receiver: &mpsc::Receiver<Message>, deadline: Instant) -> Result<Message, u32> {
    receiver
        .recv_timeout(remaining(deadline)?)
        .map_err(|failure| match failure {
            mpsc::RecvTimeoutError::Timeout => TIMEOUT,
            mpsc::RecvTimeoutError::Disconnected => CHANNEL,
        })
}
fn worker(
    role: u32,
    root: &Path,
    log: &PhaseLog,
    deadline: Instant,
    ready: &mpsc::SyncSender<Message>,
    start: &mpsc::Receiver<Start>,
    sent: &mut bool,
) -> Result<u32, u32> {
    log.record(role, 6, 0, 0)?;
    let mut store = match Store::open(&root.join("database.db")) {
        Ok(store) => store,
        Err(_) => {
            log.record(role, 7, 0, OPEN)?;
            ready
                .try_send(Message { role, code: OPEN })
                .map_err(|_| CHANNEL)?;
            *sent = true;
            return Err(OPEN);
        }
    };
    log.record(role, 7, 1, 0)?;
    log.record(role, 8, 1, 0)?;
    ready
        .try_send(Message { role, code: 0 })
        .map_err(|_| CHANNEL)?;
    *sent = true;
    match start
        .recv_timeout(remaining(deadline)?)
        .map_err(|failure| match failure {
            mpsc::RecvTimeoutError::Timeout => TIMEOUT,
            mpsc::RecvTimeoutError::Disconnected => CHANNEL,
        })? {
        Start::Go => {}
        Start::Abort => return Err(CHANNEL),
    }
    log.record(role, 9, 1, 0)?;
    log.record(role, 10, 0, 0)?;
    if role == 1 {
        for number in 0..30 {
            arbitrary_observation(&mut store, 1000 + number);
            log.record(role, 11, (number + 1) as u32, 0)?;
        }
        Ok(30)
    } else {
        store.register_consumer("racing", 1).map_err(|_| REGISTER)?;
        log.record(role, 11, 1, 0)?;
        Ok(1)
    }
} // Store is dropped before the wrapper sends Done.
fn run_actor(root: &Path, log: Arc<PhaseLog>) -> Result<(), u32> {
    let deadline = Instant::now() + Duration::from_millis(ACTOR_MS);
    log.record(0, 1, 0, 0)?;
    log.record(0, 2, 0, 0)?;
    drop(seed(root));
    log.record(0, 3, 1, 0)?;
    let (ready_tx, ready_rx) = mpsc::sync_channel::<Message>(2);
    let (done_tx, done_rx) = mpsc::sync_channel::<Message>(2);
    let (writer_tx, writer_rx) = mpsc::sync_channel::<Start>(1);
    let (registration_tx, registration_rx) = mpsc::sync_channel::<Start>(1);
    let mut gates = Gates([Some(writer_tx), Some(registration_tx)]);
    for (role, start) in [(1, writer_rx), (2, registration_rx)] {
        let path = root.to_owned();
        let log = log.clone();
        let ready = ready_tx.clone();
        let done = done_tx.clone();
        // Thread handles are intentionally not joined: the Done protocol comes
        // after Store drop, and the owned actor process is the cleanup boundary.
        let _detached = std::thread::Builder::new()
            .spawn(move || {
                let mut sent = false;
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    worker(role, &path, &log, deadline, &ready, &start, &mut sent)
                }));
                let outcome = caught.unwrap_or(Err(PANIC));
                let mut code = match &outcome {
                    Ok(_) => 0,
                    Err(code) => *code,
                };
                if !sent {
                    let _ = ready.try_send(Message {
                        role,
                        code: if code == 0 { PROTOCOL } else { code },
                    });
                }
                if log.record(role, 12, outcome.unwrap_or(0), code).is_err() {
                    code = PHASE;
                }
                let _ = done.try_send(Message { role, code });
            })
            .map_err(|_| SPAWN)?;
    }
    drop(ready_tx);
    drop(done_tx);
    log.record(0, 4, 2, 0)?;
    let mut ready_seen = [false; 2];
    for _ in 0..2 {
        let message = receive(&ready_rx, deadline)?;
        let index = message
            .role
            .checked_sub(1)
            .filter(|i| *i < 2)
            .ok_or(PROTOCOL)? as usize;
        if ready_seen[index] {
            return Err(PROTOCOL);
        }
        ready_seen[index] = true;
        if message.code != 0 {
            log.record(0, 18, message.role, message.code)?;
            return Err(message.code);
        }
    }
    log.record(0, 9, 2, 0)?;
    gates.release()?;
    let mut done_seen = [false; 2];
    for _ in 0..2 {
        let message = receive(&done_rx, deadline)?;
        let index = message
            .role
            .checked_sub(1)
            .filter(|i| *i < 2)
            .ok_or(PROTOCOL)? as usize;
        if done_seen[index] {
            return Err(PROTOCOL);
        }
        done_seen[index] = true;
        if message.code != 0 {
            log.record(0, 19, message.role, message.code)?;
            return Err(message.code);
        }
    }
    log.record(0, 13, 0, 0)?;
    let mut store = Store::open(&root.join("database.db")).map_err(|_| OPEN)?;
    let deliveries = store.outbox_claim("racing", 128).map_err(|_| CLAIM)?;
    log.record(0, 14, deliveries.len() as u32, 0)?;
    assert_eq!(deliveries.len(), 31);
    let matches = deliveries.iter().map(|d| d.event.seq).eq(1..=31);
    log.record(0, 15, u32::from(matches), 0)?;
    assert_eq!(
        deliveries.iter().map(|d| d.event.seq).collect::<Vec<_>>(),
        (1..=31).collect::<Vec<_>>()
    );
    log.record(0, 20, 31, 0)?;
    Ok(())
}
#[test]
#[ignore = "private actor; the registration coverage parent invokes it exactly once"]
fn registration_actor_entry() {
    if std::env::var_os(MARKER).as_deref() != Some(OsStr::new("1")) {
        panic!("phase1_registration_actor 3");
    }
    // Only this explicit actor process changes its own hook. Panic payloads
    // from Store/unwrap/assert are never forwarded to parent stdout/stderr.
    std::panic::set_hook(Box::new(|_| eprintln!("phase1_registration_actor_panic 7")));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), u32> {
        let mut input = Vec::new();
        std::io::stdin()
            .lock()
            .take(CONFIG_BYTES)
            .read_to_end(&mut input)
            .map_err(|_| CONFIG)?;
        let config: Config = serde_json::from_slice(&input).map_err(|_| CONFIG)?;
        let log = Arc::new(PhaseLog::open(&config.root.join("phase.bin"))?);
        let result = run_actor(&config.root, log.clone());
        if let Err(code) = result {
            let _ = log.record(0, 19, 0, code);
        }
        result
    }))
    .unwrap_or(Err(PANIC));
    if let Err(code) = result {
        std::process::exit(code as i32);
    }
}

#[derive(Default, Serialize)]
struct Report {
    v: u32,
    result: u32,
    primary_code: u32,
    cleanup_code: u32,
    exit_known: u32,
    exit: u32,
    reaped: u32,
    timed_out: u32,
    kill_error: u32,
    phase_code: u32,
    parent_elapsed_us: u64,
    rows: Vec<[u64; 5]>,
}
struct OwnedActor {
    child: Child,
    reaped: bool,
    cleanup_attempted: bool,
}
impl OwnedActor {
    fn poll(&mut self) -> Result<Option<ExitStatus>, u32> {
        let status = self.child.try_wait().map_err(|_| IO)?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }
    fn stop(&mut self) -> (Option<ExitStatus>, u32) {
        self.cleanup_attempted = true;
        if let Ok(Some(status)) = self.poll() {
            return (Some(status), 0);
        }
        let kill_error = u32::from(self.child.kill().is_err());
        let end = Instant::now() + Duration::from_millis(CLEANUP_MS);
        while Instant::now() < end {
            if let Ok(Some(status)) = self.poll() {
                return (Some(status), kill_error);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        (None, kill_error)
    }
}
impl Drop for OwnedActor {
    fn drop(&mut self) {
        if !self.reaped && !self.cleanup_attempted {
            let _ = self.stop();
        }
    }
}
fn read_phases(path: &Path) -> Result<Vec<[u64; 5]>, u32> {
    let file = File::open(path).map_err(|_| PHASE)?;
    if file.metadata().map_err(|_| PHASE)?.len() > PHASE_BYTES {
        return Err(PHASE);
    }
    let mut bytes = Vec::with_capacity(PHASE_BYTES as usize);
    // This is a hard content-read cap, even if the file grows after metadata.
    file.take(PHASE_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|_| PHASE)?;
    if bytes.len() % ROW_BYTES != 0 || bytes.len() / ROW_BYTES > PHASE_ROWS {
        return Err(PHASE);
    }
    let mut rows = Vec::with_capacity(bytes.len() / ROW_BYTES);
    let mut previous = 0;
    for row in bytes.as_chunks::<ROW_BYTES>().0 {
        if &row[..4] != b"P1RG" || row[4..8] != 1u32.to_le_bytes() {
            return Err(PHASE);
        }
        let mut stamp = [0; 8];
        stamp.copy_from_slice(&row[8..16]);
        let elapsed = u64::from_le_bytes(stamp);
        let mut fields = [0u32; 4];
        for (index, field) in fields.iter_mut().enumerate() {
            let mut bytes = [0; 4];
            bytes.copy_from_slice(&row[16 + index * 4..20 + index * 4]);
            *field = u32::from_le_bytes(bytes);
        }
        if elapsed < previous
            || fields[0] > 2
            || !(1..=20).contains(&fields[1])
            || fields[2] > 128
            || fields[3] > 15
        {
            return Err(PHASE);
        }
        previous = elapsed;
        rows.push([
            elapsed,
            u64::from(fields[0]),
            u64::from(fields[1]),
            u64::from(fields[2]),
            u64::from(fields[3]),
        ]);
    }
    Ok(rows)
}
fn attempt() -> Report {
    let origin = Instant::now();
    let mut report = Report {
        v: 1,
        exit: 255,
        ..Report::default()
    };
    let result = (|| -> Result<(), u32> {
        let root = tempfile::tempdir().map_err(|_| IO)?;
        let phase = root.path().join("phase.bin");
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&phase)
                .map_err(|_| IO)?,
        );
        let input = serde_json::to_vec(&Config {
            root: root.path().to_owned(),
        })
        .map_err(|_| CONFIG)?;
        if input.len() > CONFIG_BYTES as usize {
            return Err(CONFIG);
        }
        let deadline = origin + Duration::from_millis(ACTOR_MS);
        let child = Command::new(std::env::current_exe().map_err(|_| SPAWN)?)
            .args([
                "--exact",
                "registration_actor::registration_actor_entry",
                "--ignored",
                "--test-threads=1",
            ])
            .env(MARKER, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| SPAWN)?;
        let mut actor = OwnedActor {
            child,
            reaped: false,
            cleanup_attempted: false,
        };
        let mut core = 0;
        match actor.child.stdin.take() {
            Some(mut input_pipe) => {
                if input_pipe.write_all(&input).is_err() {
                    core = IO;
                }
            }
            None => core = IO,
        } // EOF is sent before waiting; config is at most 512 bytes.
        let mut status = None;
        while core == 0 {
            if Instant::now() >= deadline {
                report.timed_out = 1;
                core = TIMEOUT;
                break;
            }
            match actor.poll() {
                Ok(Some(exit)) => {
                    status = Some(exit);
                    break;
                }
                Err(code) => {
                    core = code;
                    break;
                }
                Ok(None) => {}
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        report.primary_code = core;
        if !actor.reaped {
            let (exit, error) = actor.stop();
            status = exit;
            report.kill_error = error;
        }
        report.reaped = u32::from(actor.reaped);
        if let Some(status) = status {
            if let Some(code) = status.code() {
                report.exit_known = 1;
                report.exit = code as u32;
            }
            if !status.success() && core == 0 {
                core = ACTOR_FAILED;
            }
        }
        if !actor.reaped {
            report.cleanup_code = CLEANUP_UNKNOWN;
            core = CLEANUP_UNKNOWN;
        }
        match read_phases(&phase) {
            Ok(rows) => {
                let complete = rows.iter().any(|r| r[1..] == [0, 20, 31, 0]);
                report.rows = rows;
                if !complete {
                    report.phase_code = MISSING_DONE;
                }
            }
            Err(code) => report.phase_code = code,
        }
        if report.phase_code != 0 && core == 0 {
            core = report.phase_code;
        }
        if core == 0 { Ok(()) } else { Err(core) }
    })();
    report.result = result.err().unwrap_or(0);
    if report.primary_code == 0 && report.result != 0 {
        report.primary_code = report.result;
    }
    report.parent_elapsed_us = u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    report
}
fn publish(report: &Report) -> u32 {
    let Ok(bytes) = serde_json::to_vec(report) else {
        return PUBLISH;
    };
    if bytes.len() > PHASE_BYTES as usize {
        return PUBLISH;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".verify-evidence/phase1-registration");
    if std::fs::create_dir_all(&root).is_err() {
        return PUBLISH;
    }
    let name = if cfg!(feature = "test-hooks") {
        "with-test-hooks.json"
    } else {
        "default.json"
    };
    if std::fs::write(root.join(name), &bytes).is_err() {
        return PUBLISH;
    }
    // The fixed schema is numbers/number arrays only and already capped.
    if let Ok(text) = std::str::from_utf8(&bytes) {
        eprintln!("phase1_registration_evidence {text}");
    }
    0
}
pub fn run_parent() {
    let report = attempt();
    let publication = publish(&report);
    eprintln!(
        "phase1_registration_result {} {} {} {}",
        report.result, report.reaped, report.phase_code, publication
    );
    assert_eq!(
        (report.result, publication),
        (0, 0),
        "registration actor machine result"
    );
}
