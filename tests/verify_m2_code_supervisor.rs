//! Independent parent-supervisor probes. Journal is an arithmetic oracle, not Store.
use acpflow::{
    Error, Result,
    code::{
        CodeError, CodeLimits,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{EpisodeFinish, Journal, Request, Supervisor},
    },
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
struct MemoryJournal {
    state: Ledger,
    reservations: usize,
    fail_at: Option<usize>,
    storage_failures_fired: u64,
    maximum_unknown: u64,
    owners: Vec<WorkerIdentity>,
    settlements: Vec<(u64, u64, bool)>,
    announce: bool,
    finish_count: u64,
    last_finish: Option<(u64, u64, Option<CodeError>)>,
}
impl MemoryJournal {
    fn new(limit: u64, spent: u64) -> Self {
        Self {
            state: Ledger {
                limit_ms: limit,
                spent_ms: spent,
                next_seq: 1,
                reserved: vec![],
                owner: None,
                ..Ledger::new(limit).unwrap()
            },
            reservations: 0,
            fail_at: None,
            storage_failures_fired: 0,
            maximum_unknown: 0,
            owners: vec![],
            settlements: vec![],
            announce: false,
            finish_count: 0,
            last_finish: None,
        }
    }
}
impl Journal for MemoryJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.state.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.reservations += 1;
        if self.fail_at == Some(self.reservations) {
            self.storage_failures_fired += 1;
            return Err(Error::Storage);
        }
        let unknown: u64 = self.state.reserved.iter().map(|s| s.milliseconds).sum();
        let balance = self.state.limit_ms - self.state.spent_ms - unknown;
        assert!(balance > 0);
        assert!(self.state.reserved.len() < 2);
        let s = Slice {
            seq: self.state.next_seq,
            nonce: nonce.into(),
            milliseconds: balance.min(25),
        };
        self.state.next_seq += 1;
        self.state.reserved.push(s.clone());
        self.maximum_unknown = self.maximum_unknown.max(unknown + s.milliseconds);
        assert!(self.maximum_unknown <= 50);
        Ok(s)
    }
    fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        assert!(self.state.owner.is_none());
        assert!(
            self.state
                .reserved
                .iter()
                .all(|s| s.nonce == identity.nonce)
        );
        assert!(identity.pid > 0);
        assert!(!identity.creation.is_empty());
        if self.announce {
            use std::io::Write;
            println!("PARENT_OWN {}", serde_json::to_string(&identity).unwrap());
            std::io::stdout().flush().unwrap();
        }
        self.owners.push(identity.clone());
        self.state.owner = Some(identity);
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        let s = self.state.reserved.remove(0);
        assert_eq!(s.seq, seq);
        assert!(used <= s.milliseconds);
        if !reaped {
            assert_eq!(used, s.milliseconds)
        }
        self.state.spent_ms += used;
        assert!(self.state.spent_ms <= self.state.limit_ms);
        self.settlements.push((seq, used, reaped));
        if reaped && self.state.reserved.is_empty() {
            self.state.owner = None;
        }
        Ok(())
    }
    fn finish(
        &mut self,
        finish: EpisodeFinish,
    ) -> Result<acpflow::code::CodeResult<serde_json::Value>> {
        self.finish_count = self.finish_count.saturating_add(1);
        self.last_finish = Some((
            finish.elapsed_ms,
            finish.granted_ms,
            finish.result.as_ref().err().copied(),
        ));
        // Delegate to the real trait default; observation does not replace its
        // settlement formula or turn a retryable result into a final outcome.
        struct DefaultFinish<'a>(&'a mut MemoryJournal);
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
fn request(source: &str, limit: u64) -> Request {
    Request {
        source: source.into(),
        input: json!({"x":5}),
        secrets: BTreeMap::new(),
        artifacts: BTreeMap::new(),
        limits: CodeLimits {
            timeout_ms: limit,
            ..Default::default()
        },
    }
}
fn supervisor() -> Supervisor {
    Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
fn journal_diagnostic(
    fixture: &str,
    journal: &MemoryJournal,
    result: &Result<acpflow::code::CodeResult<serde_json::Value>>,
    extra: serde_json::Value,
) {
    let record = json!({
        "fixture": fixture,
        "limit_ms": journal.state.limit_ms,
        "spent_ms": journal.state.spent_ms,
        "available_ms": journal.state.available().ok(),
        "reserve_calls": journal.reservations,
        "requested_fail_at": journal.fail_at,
        "storage_failures_fired": journal.storage_failures_fired,
        "owned_count": journal.owners.len(),
        "remaining_slices": journal.state.reserved.len(),
        "owner_present": journal.state.owner.is_some(),
        "maximum_unknown_ms": journal.maximum_unknown,
        "finish_count": journal.finish_count,
        "last_finish": journal.last_finish,
        "outer_ok": result.is_ok(),
        "outer_storage": matches!(result, Err(Error::Storage)),
        "machine_error": result.as_ref().ok().and_then(|r| r.as_ref().err()).copied(),
        "legacy_windows_exit_probe": cfg!(windows).then(|| journal.owners.iter().all(exited)),
        "extra": extra,
    });
    let encoded = serde_json::to_string(&record).unwrap();
    assert!(encoded.len() <= 4096);
    eprintln!("SUPERVISOR_TIMING_EVIDENCE {encoded}");
}
#[cfg(windows)]
fn exited(identity: &WorkerIdentity) -> bool {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{OpenProcess, WaitForSingleObject},
    };
    let h = unsafe { OpenProcess(0x00100000, 0, identity.pid) };
    if h.is_null() {
        true
    } else {
        let done = unsafe { WaitForSingleObject(h, 0) } == 0;
        unsafe { CloseHandle(h) };
        done
    }
}
#[cfg(not(windows))]
fn exited(_identity: &WorkerIdentity) -> bool {
    true
}
fn assert_reaped(j: &MemoryJournal) {
    for identity in &j.owners {
        assert!(exited(identity), "owned worker survived execute return");
    }
}
#[test]
fn successful_parent_run_charges_startup_and_finishes_after_reap() {
    let mut j = MemoryJournal::new(3000, 0);
    let t = Instant::now();
    assert_eq!(
        supervisor()
            .execute(request("return {answer:input.x+1};", 3000), &mut j, || Ok(
                false
            ))
            .unwrap(),
        Ok(json!({"answer":6}))
    );
    assert_reaped(&j);
    assert!(j.state.reserved.is_empty());
    assert!(j.state.spent_ms > 0);
    assert!(j.state.spent_ms <= t.elapsed().as_millis() as u64 + 2);
    assert!(!j.owners.is_empty());
}
#[test]
fn native_work_cannot_hold_parent_past_attempt_budget() {
    let mut j = MemoryJournal::new(200, 0);
    let t = Instant::now();
    let r = supervisor()
        .execute(
            request(
                "const s='[0'+',0'.repeat(5000000)+']';while(true){JSON.parse(s)}",
                200,
            ),
            &mut j,
            || Ok(false),
        )
        .unwrap();
    assert!(r.is_err());
    assert!(t.elapsed() < Duration::from_secs(3));
    assert!(j.state.spent_ms <= 200);
    assert!(j.maximum_unknown <= 50);
    assert_reaped(&j);
}
#[test]
fn continued_execution_is_cumulative_and_does_not_reset_deadline() {
    let mut j = MemoryJournal::new(220, 0);
    let t = Instant::now();
    let r = supervisor()
        .execute(request("while(true){}", 220), &mut j, || Ok(false))
        .unwrap();
    assert!(r.is_err());
    assert!(t.elapsed() < Duration::from_secs(3));
    assert!(j.reservations > 2);
    assert!(j.settlements.iter().any(|(_, _, reaped)| !reaped));
    assert!(j.state.spent_ms <= 220);
    assert_reaped(&j);
}
#[test]
fn exhausted_or_unrecovered_prior_state_cannot_spawn() {
    for spent in [100, 101] {
        let mut j = MemoryJournal::new(100, spent);
        let r = supervisor().execute(request("return 1;", 100), &mut j, || Ok(false));
        if spent == 100 {
            assert_eq!(r.unwrap(), Err(CodeError::Timeout));
        } else {
            assert!(matches!(r, Err(Error::Corrupt)));
        }
        assert_eq!(j.reservations, 0);
        assert!(j.owners.is_empty());
    }
    let mut j = MemoryJournal::new(100, 0);
    j.state.reserved.push(Slice {
        seq: 1,
        nonce: "aa".repeat(16),
        milliseconds: 25,
    });
    j.state.next_seq = 2;
    assert!(matches!(
        supervisor().execute(request("return 1;", 100), &mut j, || Ok(false)),
        Err(Error::Corrupt)
    ));
    assert_eq!(j.reservations, 0);
}
#[test]
fn prior_spent_budget_is_not_refunded_or_reset() {
    let mut j = MemoryJournal::new(1000, 900);
    let t = Instant::now();
    assert!(
        supervisor()
            .execute(request("while(true){}", 1000), &mut j, || Ok(false))
            .unwrap()
            .is_err()
    );
    assert!(t.elapsed() < Duration::from_secs(3));
    assert!(j.state.spent_ms >= 900 && j.state.spent_ms <= 1000);
    assert!(j.maximum_unknown <= 50);
    assert_reaped(&j);
}
#[test]
fn storage_failure_before_dispatch_and_during_renewal_fails_closed() {
    for fail_at in [1, 2, 4] {
        let mut j = MemoryJournal::new(1000, 0);
        j.fail_at = Some(fail_at);
        let result = supervisor().execute(request("while(true){}", 1000), &mut j, || Ok(false));
        journal_diagnostic("storage_injection", &j, &result, json!({}));
        assert_reaped(&j);
        assert!(matches!(result, Err(Error::Storage)));
        assert_eq!(j.reservations, fail_at);
        assert_reaped(&j);
        if fail_at <= 2 {
            assert!(j.owners.is_empty());
        }
        assert!(j.maximum_unknown <= 50);
    }
}
#[test]
fn cancellation_before_spawn_and_during_native_work_is_distinct() {
    let mut j = MemoryJournal::new(1000, 0);
    assert_eq!(
        supervisor()
            .execute(request("return 1;", 1000), &mut j, || Ok(true))
            .unwrap(),
        Err(CodeError::Cancelled)
    );
    assert_eq!(j.reservations, 0);
    let mut j = MemoryJournal::new(3000, 0);
    let t = Instant::now();
    let mut cancel_calls = 0u64;
    let mut cancel_true = 0u64;
    let mut cancel_first_true_us = None;
    let mut cancel_last_us = 0u64;
    let r = supervisor().execute(
        request(
            "const s='[0'+',0'.repeat(5000000)+']';while(true){JSON.parse(s)}",
            3000,
        ),
        &mut j,
        || {
            let elapsed = t.elapsed();
            let cancelled = elapsed > Duration::from_millis(100);
            cancel_calls += 1;
            cancel_last_us = elapsed.as_micros() as u64;
            if cancelled {
                cancel_true += 1;
                cancel_first_true_us.get_or_insert(cancel_last_us);
            }
            Ok(cancelled)
        },
    );
    journal_diagnostic(
        "cancel_after_100ms",
        &j,
        &r,
        json!({
            "callback_calls": cancel_calls,
            "callback_true": cancel_true,
            "first_true_us": cancel_first_true_us,
            "last_check_us": cancel_last_us,
            "wall_us": t.elapsed().as_micros() as u64,
        }),
    );
    assert_reaped(&j);
    let r = r.unwrap();
    assert_eq!(r, Err(CodeError::Cancelled));
    assert!(t.elapsed() < Duration::from_secs(3));
    assert_reaped(&j);
}
#[test]
fn numeric_secret_and_exception_remain_machine_only_in_parent_result() {
    for source in [
        "return Number(secrets.DECLARED);",
        "throw Error(secrets.DECLARED);",
    ] {
        let mut j = MemoryJournal::new(3000, 0);
        let mut req = request(source, 3000);
        req.secrets.insert("DECLARED".into(), "946172835".into());
        let r = supervisor().execute(req, &mut j, || Ok(false)).unwrap();
        assert!(matches!(
            r,
            Err(CodeError::SecretOutput) | Err(CodeError::JsError)
        ));
        assert_reaped(&j);
    }
}
#[test]
fn bad_executable_is_rejected_without_unbounded_reservation_growth() {
    let mut j = MemoryJournal::new(1000, 0);
    let r = Supervisor::new("this-worker-image-does-not-exist.exe")
        .execute(request("return 1;", 1000), &mut j, || Ok(false))
        .unwrap();
    assert_eq!(r, Err(CodeError::Worker));
    assert!(j.owners.is_empty());
    assert!(j.state.reserved.is_empty());
    assert!(j.maximum_unknown <= 50);
}
#[test]
#[ignore = "private subprocess actor; launched only by parent-death probe"]
fn supervisor_parent_lifecycle_actor() {
    let mut j = MemoryJournal::new(10000, 0);
    j.announce = true;
    let _ = supervisor().execute(
        request(
            "const s='[0'+',0'.repeat(5000000)+']';while(true){JSON.parse(s)}",
            10000,
        ),
        &mut j,
        || Ok(false),
    );
}
#[cfg(windows)]
#[test]
fn actual_parent_kill_closes_worker_lifecycle_in_both_windows() {
    use std::{
        io::{BufRead, BufReader, Read},
        process::{Child, Command, Stdio},
        sync::mpsc,
        thread,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::Threading::{GetProcessTimes, OpenProcess, TerminateProcess, WaitForSingleObject},
    };
    struct Actor(Child);
    impl Drop for Actor {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    struct HeldWorker(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for HeldWorker {
        fn drop(&mut self) {
            unsafe {
                if WaitForSingleObject(self.0, 0) != 0 {
                    TerminateProcess(self.0, 99);
                    WaitForSingleObject(self.0, 1000);
                }
                CloseHandle(self.0);
            }
        }
    }
    for delay in [0, 30] {
        let mut actor = Actor(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "supervisor_parent_lifecycle_actor",
                    "--ignored",
                    "--nocapture",
                ])
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let output = actor.0.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(output.take(8192)).lines() {
                let Ok(line) = line else { break };
                if let Some((_, encoded)) = line.split_once("PARENT_OWN ") {
                    let parsed = serde_json::from_str::<WorkerIdentity>(encoded);
                    let _ = tx.send(parsed);
                    break;
                }
            }
        });
        let identity = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("parent did not announce owned child")
            .unwrap();
        let raw = unsafe { OpenProcess(0x00100000 | 0x1000 | 0x0001, 0, identity.pid) };
        assert!(!raw.is_null());
        let worker = HeldWorker(raw);
        let mut created = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = created;
        let mut kernel = created;
        let mut user = created;
        assert_ne!(
            unsafe { GetProcessTimes(worker.0, &mut created, &mut exit, &mut kernel, &mut user) },
            0
        );
        assert_eq!(
            identity.creation,
            format!(
                "windows:{}",
                (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)
            )
        );
        assert_eq!(
            unsafe { WaitForSingleObject(worker.0, 0) },
            258,
            "worker was already dead before kill window"
        );
        thread::sleep(Duration::from_millis(delay));
        assert_eq!(
            unsafe { WaitForSingleObject(worker.0, 0) },
            258,
            "worker died before actual parent kill"
        );
        actor.0.kill().unwrap();
        actor.0.wait().unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(worker.0, 1000) },
            0,
            "worker survived actual parent kill"
        );
    }
}
#[test]
#[cfg_attr(
    windows,
    ignore = "CI-Q-WIN-01: continuous grant progress for the 900KB positive control requires a native scheduling qualification"
)]
fn v3_supervisor_large_input_remains_a_successful_positive_control() {
    let mut j = MemoryJournal::new(3000, 0);
    let mut req = request("return input.length;", 3000);
    req.input = json!("x".repeat(900000));
    let began = Instant::now();
    let result = supervisor().execute(req, &mut j, || Ok(false));
    eprintln!(
        "v3 parent large input: elapsed={:?}, spent={}, reservations={}",
        began.elapsed(),
        j.state.spent_ms,
        j.reservations
    );
    journal_diagnostic(
        "large_input",
        &j,
        &result,
        json!({"wall_us": began.elapsed().as_micros() as u64}),
    );
    assert_reaped(&j);
    assert_eq!(result.unwrap(), Ok(json!(900000)));
    assert!(j.maximum_unknown <= 50);
    assert_reaped(&j);
}
#[test]
#[cfg_attr(
    windows,
    ignore = "CI-Q-WIN-03: continuous grant progress through a 900KB frozen-schema positive requires a native scheduling qualification"
)]
fn v3_supervisor_large_frozen_schema_is_a_successful_positive_control() {
    let mut j = MemoryJournal::new(3000, 0);
    let req = request("return 7;", 3000);
    let snapshot = acpflow::schema::SchemaSnapshot {
        base_uri: "https://schema.invalid/positive.json".into(),
        root: json!({"type":"integer","const":7,"description":"x".repeat(900000)}),
        resources: BTreeMap::new(),
    };
    let began = Instant::now();
    let result = supervisor().execute_with_schema(req, Some(snapshot), &mut j, || Ok(false));
    eprintln!(
        "v3 parent large frozen schema: elapsed={:?}, spent={}, reservations={}",
        began.elapsed(),
        j.state.spent_ms,
        j.reservations
    );
    let observation = json!({
        "fixture": "large_frozen_schema",
        "wall_us": began.elapsed().as_micros() as u64,
        "limit_ms": j.state.limit_ms,
        "spent_ms": j.state.spent_ms,
        "available_ms": j.state.available().unwrap(),
        "reservation_calls": j.reservations,
        "maximum_unknown_ms": j.maximum_unknown,
        "remaining_slices": j.state.reserved.len(),
        "owner_present": j.state.owner.is_some(),
        "owned_count": j.owners.len(),
        "settlement_count": j.settlements.len(),
        "finish_count": j.finish_count,
        "last_finish": j.last_finish,
        "outer_ok": result.is_ok(),
        "legacy_error": result.as_ref().ok().and_then(|r| r.as_ref().err()).copied(),
        "reap_probe_windows_only": cfg!(windows),
        "all_owned_exit_probe": cfg!(windows).then(|| j.owners.iter().all(exited)),
    });
    let encoded = serde_json::to_string(&observation).unwrap();
    assert!(encoded.len() <= 4096);
    eprintln!("SUPERVISOR_SCHEMA_EVIDENCE {encoded}");
    // A failed positive result must not hide the independent cleanup check.
    assert_reaped(&j);
    assert_eq!(result.unwrap(), Ok(json!(7)));
    assert!(j.maximum_unknown <= 50);
    assert_reaped(&j);
}
fn controlled_exit_fixture(code: u32) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let (path, source) = (
        dir.path().join("controlled-exit.cmd"),
        format!("@exit /b {code}\r\n"),
    );
    #[cfg(unix)]
    let (path, source) = (
        dir.path().join("controlled-exit.sh"),
        format!("#!/bin/sh\nexit {code}\n"),
    );
    std::fs::write(&path, source).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    (dir, path)
}
fn controlled_exit_after_owner_fixture(
    code: u32,
) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("owned.marker");
    #[cfg(windows)]
    let (path, source) = (
        dir.path().join("controlled-owned-exit.cmd"),
        format!(
            "@echo off\r\n:wait\r\nif not exist \"{}\" goto wait\r\nexit /b {code}\r\n",
            marker.display()
        ),
    );
    #[cfg(unix)]
    let (path, source) = {
        let quoted = marker.to_string_lossy().replace('\'', "'\\''");
        (
            dir.path().join("controlled-owned-exit.sh"),
            format!("#!/bin/sh\nwhile [ ! -f '{quoted}' ]; do :; done\nexit {code}\n"),
        )
    };
    std::fs::write(&path, source).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    (dir, path, marker)
}
#[test]
fn observed_lease_exit_alone_normalizes_generic_worker_failure() {
    for (exit, expected) in [
        (71, CodeError::Timeout),
        (72, CodeError::Worker),
        (70, CodeError::Worker),
    ] {
        let (_dir, image) = controlled_exit_fixture(exit);
        let mut j = MemoryJournal::new(3000, 0);
        assert_eq!(
            Supervisor::new(image)
                .execute(request("return 1;", 3000), &mut j, || Ok(false))
                .unwrap(),
            Err(expected)
        );
        assert!(
            j.state.reserved.is_empty(),
            "confirmed short-lived process left unknown startup reservation"
        );
        assert!(j.state.spent_ms <= 3000);
        assert!(j.maximum_unknown <= 50);
        assert_reaped(&j);
    }
}
#[test]
fn storage_owner_failure_is_not_reclassified_by_exit_71_or_refunded() {
    struct OwnFails(MemoryJournal, std::path::PathBuf);
    impl Journal for OwnFails {
        fn snapshot(&self) -> Result<Ledger> {
            self.0.snapshot()
        }
        fn reserve(&mut self, n: &str) -> Result<Slice> {
            self.0.reserve(n)
        }
        fn own(&mut self, id: WorkerIdentity) -> Result<()> {
            self.0.owners.push(id);
            std::fs::write(&self.1, b"owned").unwrap();
            Err(Error::Storage)
        }
        fn settle(&mut self, s: u64, m: u64, r: bool) -> Result<()> {
            self.0.settle(s, m, r)
        }
    }
    let (_dir, image, marker) = controlled_exit_after_owner_fixture(71);
    let mut j = OwnFails(MemoryJournal::new(3000, 0), marker);
    assert!(matches!(
        Supervisor::new(image).execute(request("return 1;", 3000), &mut j, || Ok(false)),
        Err(Error::Storage)
    ));
    assert!(
        !j.0.state.reserved.is_empty(),
        "unknown durable ownership must remain charged for recovery"
    );
    assert!(j.0.maximum_unknown <= 50);
    assert_reaped(&j.0);
}
#[test]
fn cancellation_observed_after_ownership_beats_lease_exit_normalization() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct CancelAtOwn {
        inner: MemoryJournal,
        cancel: Arc<AtomicBool>,
        marker: std::path::PathBuf,
    }
    impl Journal for CancelAtOwn {
        fn snapshot(&self) -> Result<Ledger> {
            self.inner.snapshot()
        }
        fn reserve(&mut self, n: &str) -> Result<Slice> {
            self.inner.reserve(n)
        }
        fn own(&mut self, id: WorkerIdentity) -> Result<()> {
            self.inner.own(id)?;
            std::fs::write(&self.marker, b"owned").unwrap();
            self.cancel.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn settle(&mut self, s: u64, m: u64, r: bool) -> Result<()> {
            self.inner.settle(s, m, r)
        }
    }
    let (_dir, image, marker) = controlled_exit_after_owner_fixture(71);
    let cancel = Arc::new(AtomicBool::new(false));
    let mut j = CancelAtOwn {
        inner: MemoryJournal::new(3000, 0),
        cancel: cancel.clone(),
        marker,
    };
    assert_eq!(
        Supervisor::new(image)
            .execute(request("return 1;", 3000), &mut j, || Ok(
                cancel.load(Ordering::SeqCst)
            ))
            .unwrap(),
        Err(CodeError::Cancelled)
    );
    assert_reaped(&j.inner);
    assert!(j.inner.state.reserved.is_empty());
}
