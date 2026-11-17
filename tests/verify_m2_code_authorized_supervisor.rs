//! Contract-first B quota and delay oracles. Journal is not a real Store.
use acpflow::{
    Error, Result,
    code::{
        CodeError, CodeLimits, CodeResult,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{EpisodeFinish, Journal, Request, Supervisor},
    },
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct JournalOracle {
    state: Ledger,
    reserves: usize,
    initial_delay: bool,
    live_delay: bool,
    fail_live: bool,
    dispatch_delay: bool,
    close_delay: bool,
    cancel_on_dispatch: Option<Arc<AtomicBool>>,
    owners: Vec<WorkerIdentity>,
    finishes: Vec<(u64, u64, u64, u64)>,
    #[cfg(windows)]
    handles: Vec<std::os::windows::io::OwnedHandle>,
}
impl JournalOracle {
    fn new(limit: u64) -> Self {
        Self {
            state: Ledger::new(limit).unwrap(),
            reserves: 0,
            initial_delay: false,
            live_delay: false,
            fail_live: false,
            dispatch_delay: false,
            close_delay: false,
            cancel_on_dispatch: None,
            owners: vec![],
            finishes: vec![],
            #[cfg(windows)]
            handles: vec![],
        }
    }
    fn gone(&self) {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            for handle in &self.handles {
                assert_eq!(
                    unsafe {
                        windows_sys::Win32::System::Threading::WaitForSingleObject(
                            handle.as_raw_handle(),
                            0,
                        )
                    },
                    0,
                    "finish preceded process reap"
                );
            }
        }
        #[cfg(target_os = "linux")]
        for owner in &self.owners {
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{}/stat", owner.pid)) {
                let rest = stat.rsplit_once(") ").unwrap().1;
                let start = rest.split_whitespace().nth(19).unwrap();
                assert!(
                    !owner.creation.ends_with(&format!(":{start}")),
                    "same worker still present at finish"
                );
            }
        }
    }
}
impl Journal for JournalOracle {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.state.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.reserves += 1;
        if self.initial_delay && self.reserves <= 2 {
            thread::sleep(Duration::from_millis(80));
        }
        if self.reserves == 3 && (self.live_delay || self.fail_live) {
            thread::sleep(Duration::from_millis(80));
            if self.fail_live {
                return Err(Error::Storage);
            }
        }
        let unknown: u64 = self.state.reserved.iter().map(|s| s.milliseconds).sum();
        assert!(self.state.reserved.len() < 2 && unknown <= 50);
        let remaining = self.state.limit_ms - self.state.spent_ms - unknown;
        assert!(remaining > 0);
        let slice = Slice {
            seq: self.state.next_seq,
            nonce: nonce.into(),
            milliseconds: remaining.min(25),
        };
        self.state.next_seq += 1;
        self.state.reserved.push(slice.clone());
        Ok(slice)
    }
    fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::io::FromRawHandle;
            use windows_sys::Win32::{Foundation::FILETIME, System::Threading::*};
            let h = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    0,
                    identity.pid,
                )
            };
            assert!(!h.is_null());
            let mut times = [FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            }; 4];
            assert_ne!(
                unsafe {
                    GetProcessTimes(
                        h,
                        &mut times[0],
                        &mut times[1],
                        &mut times[2],
                        &mut times[3],
                    )
                },
                0
            );
            assert_eq!(
                identity.creation,
                format!(
                    "windows:{}",
                    (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime)
                )
            );
            self.handles
                .push(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(h) });
        }
        self.owners.push(identity.clone());
        self.state.owner = Some(identity);
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        assert!(
            !reaped,
            "tail refund occurred outside atomic finish boundary"
        );
        let slice = self.state.reserved.remove(0);
        assert_eq!(slice.seq, seq);
        assert_eq!(used, slice.milliseconds);
        self.state.spent_ms += used;
        Ok(())
    }
    fn dispatched(&mut self) -> Result<()> {
        if let Some(cancel) = &self.cancel_on_dispatch {
            cancel.store(true, Ordering::SeqCst);
        }
        if self.dispatch_delay {
            thread::sleep(Duration::from_millis(80));
        }
        Ok(())
    }
    fn finish(&mut self, finish: EpisodeFinish) -> Result<CodeResult<Value>> {
        self.gone();
        let pending: u64 = self.state.reserved.iter().map(|s| s.milliseconds).sum();
        let settled = self.state.spent_ms;
        assert_eq!(finish.granted_ms, settled + pending);
        let expected = settled.max(finish.granted_ms.min(finish.elapsed_ms.max(1)));
        assert!(expected >= 1 && expected <= self.state.limit_ms);
        let refund = finish.granted_ms - expected;
        assert!(refund <= pending);
        self.finishes
            .push((finish.elapsed_ms, finish.granted_ms, expected, refund));
        if self.close_delay {
            thread::sleep(Duration::from_millis(650));
        }
        self.state.spent_ms = expected;
        self.state.reserved.clear();
        self.state.owner = None;
        Ok(finish.result)
    }
}
fn request(source: &str, limit: u64) -> Request {
    Request {
        source: source.into(),
        input: json!({"sample":41}),
        secrets: BTreeMap::new(),
        artifacts: BTreeMap::new(),
        limits: CodeLimits {
            timeout_ms: limit,
            ..Default::default()
        },
    }
}
fn execute(journal: &mut JournalOracle, source: &str) -> Result<CodeResult<Value>> {
    let limit = journal.state.limit_ms;
    let result = Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
        .execute_episode_with_schema(request(source, limit), None, journal, || Ok(false));
    journal.gone();
    result
}
#[test]
fn start_preparation_delay_is_not_worker_execution() {
    let mut j = JournalOracle::new(3000);
    j.initial_delay = true;
    let start = Instant::now();
    assert_eq!(
        execute(&mut j, "return input.sample;").unwrap(),
        Ok(json!(41))
    );
    assert!(start.elapsed() >= Duration::from_millis(160));
    assert_eq!(j.finishes.len(), 1);
}
#[test]
fn timely_receipt_survives_delayed_main_dequeue() {
    let mut j = JournalOracle::new(3000);
    j.dispatch_delay = true;
    assert_eq!(
        execute(&mut j, "return input.sample+1;").unwrap(),
        Ok(json!(42))
    );
    assert_eq!(j.owners.len(), 1);
}
#[test]
fn late_confirmation_does_not_recharge_execution() {
    let mut warm = JournalOracle::new(3000);
    assert_eq!(execute(&mut warm, "return null;").unwrap(), Ok(Value::Null));
    let mut j = JournalOracle::new(500);
    j.close_delay = true;
    let begin = Instant::now();
    assert_eq!(
        execute(&mut j, "return {closed:true};").unwrap(),
        Ok(json!({"closed":true}))
    );
    assert!(begin.elapsed() >= Duration::from_millis(650));
    assert_eq!(j.state.spent_ms, j.finishes[0].2);
}
#[test]
fn live_eighty_ms_grant_gap_is_lease_lost_and_reaped() {
    let mut j = JournalOracle::new(3000);
    j.live_delay = true;
    assert_eq!(
        execute(&mut j, "while(true){}").unwrap(),
        Err(CodeError::LeaseLost)
    );
    assert!(j.state.spent_ms > 0 && j.state.spent_ms < 3000);
    assert_eq!(j.owners.len(), 1);
}
#[test]
fn storage_failure_never_becomes_retryable_lease_loss() {
    let mut j = JournalOracle::new(3000);
    j.fail_live = true;
    assert!(matches!(
        execute(&mut j, "while(true){}"),
        Err(Error::Storage)
    ));
}
#[test]
fn user_exception_cannot_claim_lease_lost() {
    let mut j = JournalOracle::new(3000);
    let result = execute(&mut j, "throw 'lease_lost';").unwrap();
    assert!(result.is_err());
    assert_ne!(result, Err(CodeError::LeaseLost));
    assert_ne!(result, Err(CodeError::Timeout));
}
#[test]
fn numeric_secret_output_remains_permanent() {
    let mut j = JournalOracle::new(3000);
    let mut r = request("return Number(secrets.sample);", 3000);
    r.secrets.insert("sample".into(), "5739201846".into());
    let result = Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
        .execute_episode_with_schema(r, None, &mut j, || Ok(false));
    assert_eq!(result.unwrap(), Err(CodeError::SecretOutput));
    j.gone();
}
#[test]
fn cancellation_is_not_lease_loss_or_success() {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut j = JournalOracle::new(3000);
    j.cancel_on_dispatch = Some(cancel.clone());
    j.dispatch_delay = true;
    let result = Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
        .execute_episode_with_schema(request("return 41;", 3000), None, &mut j, || {
            Ok(cancel.load(Ordering::SeqCst))
        });
    assert_eq!(result.unwrap(), Err(CodeError::Cancelled));
    j.gone();
}

#[test]
fn previously_frozen_close_vectors_match_production_ledger() {
    // The fractional wall-time vectors from the plan are already ceil-ms here.
    let vectors = [
        (1, 0, 0, 1),
        (25, 0, 1, 1),
        (50, 0, 25, 25),
        (50, 0, 50, 50),
        (50, 0, 80, 50),
        (75, 25, 30, 30),
        (75, 50, 30, 50),
        (75, 75, 80, 75),
    ];
    const NONCE: &str = "3a417bbd509e4e12a09c5d167fb28364";
    for (granted, settled, elapsed, expected) in vectors {
        let mut ledger = Ledger::new(granted).unwrap();
        ledger.start_episode(NONCE).unwrap();
        while ledger.episode.as_ref().unwrap().granted_ms < granted {
            let first = ledger.reserved[0].clone();
            ledger.settle(first.seq, first.milliseconds, false).unwrap();
            ledger.reserve(NONCE).unwrap();
        }
        while ledger.spent_ms < settled {
            let first = ledger.reserved[0].clone();
            ledger.settle(first.seq, first.milliseconds, false).unwrap();
        }
        assert_eq!(ledger.spent_ms, settled);
        assert_eq!(
            ledger.close_episode(NONCE, elapsed, false).unwrap(),
            expected
        );
        assert_eq!(ledger.spent_ms, expected);
        assert_eq!(ledger.available().unwrap(), granted - expected);
        assert!(ledger.reserved.is_empty() && ledger.owner.is_none() && ledger.episode.is_none());
    }
}
