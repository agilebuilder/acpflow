//! Developer supervisor integration. This journal records in memory; durable
//! Store/recovery and flow cancellation are separate engine acceptance gates.
use acpflow::{
    Result,
    code::{
        CodeError, CodeLimits,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{Journal, Request, Supervisor},
    },
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
struct MemoryJournal {
    ledger: Ledger,
    reservations: usize,
    owners: usize,
    max_open: usize,
}
impl MemoryJournal {
    fn new(limit: u64) -> Self {
        Self {
            ledger: Ledger::new(limit).unwrap(),
            reservations: 0,
            owners: 0,
            max_open: 0,
        }
    }
}
impl Journal for MemoryJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.ledger.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        let slice = self.ledger.reserve(nonce)?;
        self.reservations += 1;
        self.max_open = self.max_open.max(self.ledger.reserved.len());
        Ok(slice)
    }
    fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        assert!(identity.creation.starts_with(if cfg!(windows) {
            "windows:"
        } else if cfg!(target_os = "macos") {
            "macos:"
        } else {
            "linux:"
        }));
        self.owners += 1;
        self.ledger.own(identity)
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        self.ledger.settle(seq, used, reaped)
    }
}
fn request(source: &str, timeout: u64) -> Request {
    Request {
        source: source.into(),
        input: json!({"n":4}),
        secrets: BTreeMap::new(),
        artifacts: BTreeMap::new(),
        limits: CodeLimits {
            timeout_ms: timeout,
            ..CodeLimits::default()
        },
    }
}
fn supervisor() -> Supervisor {
    Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
#[test]
fn supervised_result_reaps_worker_and_charges_startup() {
    let mut journal = MemoryJournal::new(3000);
    let begin = Instant::now();
    let result = supervisor()
        .execute(request("return {n:input.n+2}", 3000), &mut journal, || {
            Ok(false)
        })
        .unwrap();
    assert_eq!(
        result,
        Ok(json!({"n":6})),
        "elapsed_ms={}",
        begin.elapsed().as_millis()
    );
    assert_eq!(journal.owners, 1);
    assert!(journal.ledger.reserved.is_empty());
    assert!(journal.ledger.owner.is_none());
    assert!(journal.ledger.spent_ms > 0);
    assert!(journal.ledger.spent_ms <= begin.elapsed().as_millis() as u64 + 2);
    assert!(journal.max_open <= 2);
}
#[test]
fn cumulative_watchdog_and_cancellation_reap_before_return() {
    let mut journal = MemoryJournal::new(250);
    let begin = Instant::now();
    assert_eq!(
        supervisor()
            .execute(request("while(true){}", 250), &mut journal, || Ok(false))
            .unwrap(),
        Err(CodeError::Timeout)
    );
    assert!(begin.elapsed() < Duration::from_secs(2));
    assert!(journal.ledger.reserved.is_empty());
    assert!(journal.ledger.owner.is_none());
    assert!(journal.max_open <= 2);
    let mut journal = MemoryJournal::new(3000);
    let begin = Instant::now();
    assert_eq!(
        supervisor()
            .execute(request("while(true){}", 3000), &mut journal, || Ok(begin
                .elapsed()
                >= Duration::from_millis(40)))
            .unwrap(),
        Err(CodeError::Cancelled)
    );
    assert!(journal.ledger.reserved.is_empty());
    assert!(journal.ledger.owner.is_none());
}
#[test]
fn resume_uses_remaining_ledger_instead_of_a_new_limit() {
    let mut journal = MemoryJournal::new(1000);
    journal.ledger.spent_ms = 1000;
    assert_eq!(
        supervisor()
            .execute(request("return 1", 1000), &mut journal, || Ok(false))
            .unwrap(),
        Err(CodeError::Timeout)
    );
    assert_eq!(journal.reservations, 0);
    assert_eq!(journal.owners, 0);
    let mut journal = MemoryJournal::new(1000);
    journal.ledger.spent_ms = 990;
    assert_eq!(
        supervisor()
            .execute(request("while(true){}", 1000), &mut journal, || Ok(false))
            .unwrap(),
        Err(CodeError::Timeout)
    );
    assert_eq!(journal.ledger.available().unwrap(), 0);
    assert_eq!(journal.ledger.spent_ms, 1000);
}

#[test]
fn worker_exiting_before_ready_closes_its_startup_reservations() {
    // The CLI rejects the worker's numeric-only arguments and exits before
    // Ready. On Unix that exit may also precede the creation-identity probe.
    let mut journal = MemoryJournal::new(3000);
    let result = Supervisor::new(env!("CARGO_BIN_EXE_acpflow"))
        .execute(request("return 1", 3000), &mut journal, || Ok(false))
        .unwrap();
    assert!(result.is_err());
    assert!(journal.ledger.owner.is_none());
    assert!(journal.ledger.reserved.is_empty());
}
