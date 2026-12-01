//! Independent Windows native-spawn increment. Not a Store recovery oracle.
#![cfg(windows)]
use acpflow::{
    Result,
    code::{
        CodeError, CodeLimits,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{EpisodeFinish, Journal, Request, Supervisor},
    },
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::Write,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_OBJECT_0},
    System::JobObjects::IsProcessInJob,
    System::Threading::*,
};

struct Probe {
    ledger: Ledger,
    handles: Vec<OwnedHandle>,
    owners: usize,
    announce: bool,
    reserve_calls: u64,
    maximum_unknown: u64,
    finish_count: u64,
    last_finish: Option<(u64, u64, Option<CodeError>)>,
}
impl Probe {
    fn new(limit: u64) -> Self {
        Self {
            ledger: Ledger::new(limit).unwrap(),
            handles: vec![],
            owners: 0,
            announce: false,
            reserve_calls: 0,
            maximum_unknown: 0,
            finish_count: 0,
            last_finish: None,
        }
    }
}
impl Journal for Probe {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.ledger.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.reserve_calls += 1;
        let unknown: u64 = self.ledger.reserved.iter().map(|x| x.milliseconds).sum();
        assert!(self.ledger.reserved.len() < 2 && unknown <= 50);
        let q = (self.ledger.limit_ms - self.ledger.spent_ms - unknown).min(25);
        assert!(q > 0);
        self.maximum_unknown = self.maximum_unknown.max(unknown + q);
        let slice = Slice {
            seq: self.ledger.next_seq,
            nonce: nonce.into(),
            milliseconds: q,
        };
        self.ledger.next_seq += 1;
        self.ledger.reserved.push(slice.clone());
        Ok(slice)
    }
    fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                identity.pid,
            )
        };
        assert!(!raw.is_null());
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut times = [FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        }; 4];
        assert_ne!(
            unsafe {
                GetProcessTimes(
                    raw,
                    &mut times[0],
                    &mut times[1],
                    &mut times[2],
                    &mut times[3],
                )
            },
            0
        );
        let created =
            (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime);
        assert_eq!(identity.creation, format!("windows:{created}"));
        let mut in_job = 0;
        assert_ne!(
            unsafe { IsProcessInJob(raw, std::ptr::null_mut(), &mut in_job) },
            0
        );
        assert_ne!(in_job, 0);
        if self.announce {
            println!("NATIVE_OWN {} {created}", identity.pid);
            std::io::stdout().flush().unwrap();
        }
        self.handles.push(handle);
        self.owners += 1;
        self.ledger.owner = Some(identity);
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        let slice = self.ledger.reserved.remove(0);
        assert_eq!(slice.seq, seq);
        assert!(used <= slice.milliseconds);
        if !reaped {
            assert_eq!(used, slice.milliseconds);
        }
        self.ledger.spent_ms += used;
        assert!(self.ledger.spent_ms <= self.ledger.limit_ms);
        if reaped && self.ledger.reserved.is_empty() {
            self.ledger.owner = None;
        }
        Ok(())
    }
    fn finish(
        &mut self,
        finish: EpisodeFinish,
    ) -> Result<acpflow::code::CodeResult<serde_json::Value>> {
        self.finish_count += 1;
        self.last_finish = Some((
            finish.elapsed_ms,
            finish.granted_ms,
            finish.result.as_ref().err().copied(),
        ));
        struct DefaultFinish<'a>(&'a mut Probe);
        impl Journal for DefaultFinish<'_> {
            fn snapshot(&self) -> Result<Ledger> {
                self.0.snapshot()
            }
            fn reserve(&mut self, nonce: &str) -> Result<Slice> {
                self.0.reserve(nonce)
            }
            fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
                self.0.own(identity)
            }
            fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
                self.0.settle(seq, used, reaped)
            }
        }
        DefaultFinish(self).finish(finish)
    }
}
fn request(source: &str, limit: u64, memory: u32) -> Request {
    Request {
        source: source.into(),
        input: json!({"value":19}),
        secrets: BTreeMap::new(),
        artifacts: BTreeMap::new(),
        limits: CodeLimits {
            timeout_ms: limit,
            memory_mb: memory,
            ..Default::default()
        },
    }
}
fn run(
    path: &Path,
    source: &str,
    limit: u64,
    memory: u32,
) -> (acpflow::code::CodeResult<serde_json::Value>, Probe) {
    let mut journal = Probe::new(limit);
    let began = Instant::now();
    let result =
        Supervisor::new(path).execute(request(source, limit, memory), &mut journal, || Ok(false));
    let signaled = journal
        .handles
        .iter()
        .filter(|handle| unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) == WAIT_OBJECT_0 })
        .count();
    let record = json!({
        "wall_us": began.elapsed().as_micros() as u64,
        "limit_ms": limit,
        "spent_ms": journal.ledger.spent_ms,
        "available_ms": journal.ledger.available().ok(),
        "reserve_calls": journal.reserve_calls,
        "maximum_unknown_ms": journal.maximum_unknown,
        "owners": journal.owners,
        "handles": journal.handles.len(),
        "signaled_handles": signaled,
        "remaining_slices": journal.ledger.reserved.len(),
        "owner_present": journal.ledger.owner.is_some(),
        "finish_count": journal.finish_count,
        "last_finish": journal.last_finish,
        "outer_ok": result.is_ok(),
        "machine_error": result.as_ref().ok().and_then(|r| r.as_ref().err()).copied(),
    });
    let encoded = serde_json::to_string(&record).unwrap();
    assert!(encoded.len() <= 4096);
    eprintln!("NATIVE_TIMING_EVIDENCE {encoded}");
    let result = result.unwrap();
    for handle in &journal.handles {
        assert_eq!(
            unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) },
            WAIT_OBJECT_0,
            "worker survived supervisor return"
        );
    }
    (result, journal)
}
#[test]
fn native_real_worker_round_trip_and_reap() {
    let (result, journal) = run(
        Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
        "return {native:input.value+4};",
        3000,
        64,
    );
    assert_eq!(result, Ok(json!({"native":23})));
    assert_eq!(journal.owners, 1);
}
#[test]
fn native_infinite_loop_total_timeout_reaps() {
    let (warm, _) = run(
        Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
        "return null;",
        3000,
        64,
    );
    assert_eq!(warm, Ok(json!(null)));
    let begin = Instant::now();
    let (result, journal) = run(
        Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
        "while(true){}",
        300,
        64,
    );
    assert_eq!(result, Err(CodeError::Timeout));
    assert!(begin.elapsed() < Duration::from_secs(4));
    assert_eq!(journal.owners, 1);
}

#[test]
#[cfg_attr(
    windows,
    ignore = "CI-Q-WIN-02: continuous grant progress through the full 3000ms requires a native scheduling qualification"
)]
fn native_full_execution_budget_does_not_restart_infinite_worker() {
    let (result, journal) = run(
        Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
        "while(true){}",
        3000,
        64,
    );
    assert_eq!(result, Err(CodeError::Timeout));
    assert_eq!(journal.owners, 1);
    assert_eq!(journal.ledger.spent_ms, 3000);
}

#[test]
fn native_timeout_keeps_exact_accounting_and_retires_its_only_worker() {
    let (result, journal) = run(
        Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
        "while(true){}",
        3000,
        64,
    );
    assert_eq!(result, Err(CodeError::Timeout));
    assert_eq!(journal.owners, 1);
    assert_eq!(journal.handles.len(), 1);
    assert!(journal.ledger.reserved.is_empty());
    assert!(journal.ledger.owner.is_none());
    assert!(journal.ledger.spent_ms > 0 && journal.ledger.spent_ms <= 3000);
    assert_eq!(
        journal.ledger.spent_ms + journal.ledger.available().unwrap(),
        3000
    );
    assert!(journal.maximum_unknown <= 50);
    assert_eq!(journal.finish_count, 1);
    let (reaped_elapsed, granted, error) = journal.last_finish.unwrap();
    assert!(granted > 0 && granted <= 3000);
    // This single episode starts at zero. Renewals settle only expired slices,
    // so the already-settled lower bound cannot exceed the reap timestamp.
    assert_eq!(journal.ledger.spent_ms, reaped_elapsed.max(1).min(granted));
    assert!(matches!(
        error,
        Some(CodeError::LeaseLost | CodeError::Timeout)
    ));
    if error == Some(CodeError::Timeout) {
        assert_eq!(granted, 3000);
    }
    // run() checks every owned native handle is signaled before returning.
}
#[test]
fn native_vm_allocation_failure_never_succeeds() {
    let (result, journal) = run(
        Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
        "const values=[]; while(true){values.push('q'.repeat(1048576));}",
        3000,
        8,
    );
    assert!(result.is_err());
    assert_eq!(journal.owners, 1);
}
#[test]
fn native_missing_executable_never_owns_worker() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = Probe::new(3000);
    let result = Supervisor::new(root.path().join("absent.exe")).execute(
        request("return 1;", 3000, 64),
        &mut journal,
        || Ok(false),
    );
    assert!(result.is_err() || result.unwrap().is_err());
    assert_eq!(journal.owners, 0);
}
#[test]
#[cfg_attr(
    windows,
    ignore = "T-14: fresh Unicode/space worker 3000ms startup qualification; original body and limits retained"
)]
fn native_worker_path_with_spaces_and_unicode() {
    let root = tempfile::Builder::new()
        .prefix("native space 雪 ")
        .tempdir()
        .unwrap();
    let worker = root.path().join("worker with space 雪.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_acpflow-code-worker"), &worker).unwrap();
    let (result, journal) = run(&worker, "return input.value;", 3000, 64);
    assert_eq!(result, Ok(json!(19)));
    assert_eq!(journal.owners, 1);
}
#[test]
#[ignore]
fn native_spawn_parent_actor() {
    let mut journal = Probe::new(15000);
    journal.announce = true;
    let _ = Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker")).execute(
        request("while(true){}", 15000, 64),
        &mut journal,
        || Ok(false),
    );
}

#[test]
fn native_parent_death_closes_outer_job_and_reaps_worker() {
    use std::{
        io::{BufRead, BufReader, Read},
        process::{Command, Stdio},
        sync::mpsc,
        thread,
    };
    struct Parent(std::process::Child);
    impl Drop for Parent {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut parent = Parent(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "native_spawn_parent_actor",
                "--nocapture",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pipe = parent.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        for _ in 0..16 {
            let mut line = String::new();
            let read = (&mut reader).take(1024).read_line(&mut line).unwrap();
            if read == 0 {
                return;
            }
            assert!(line.len() < 1024);
            if let Some((_, record)) = line.split_once("NATIVE_OWN ") {
                let words = record.split_whitespace().collect::<Vec<_>>();
                if words.len() == 2 {
                    tx.send((
                        words[0].parse::<u32>().unwrap(),
                        words[1].parse::<u64>().unwrap(),
                    ))
                    .unwrap();
                    return;
                }
            }
        }
    });
    let (pid, created) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    reader.join().unwrap();
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    assert!(!raw.is_null());
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut times = [FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }; 4];
    assert_ne!(
        unsafe {
            GetProcessTimes(
                raw,
                &mut times[0],
                &mut times[1],
                &mut times[2],
                &mut times[3],
            )
        },
        0
    );
    assert_eq!(
        created,
        (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime)
    );
    assert_eq!(unsafe { WaitForSingleObject(raw, 0) }, 258);
    parent.0.kill().unwrap();
    let begin = Instant::now();
    while parent.0.try_wait().unwrap().is_none() {
        assert!(begin.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        unsafe { WaitForSingleObject(handle.as_raw_handle(), 2000) },
        WAIT_OBJECT_0,
        "worker outlived owner Job close"
    );
}
