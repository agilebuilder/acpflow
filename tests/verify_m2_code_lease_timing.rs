//! Deterministic Journal latency oracles, not Store or cross-platform acceptance.
use acpflow::{
    Error, Result,
    code::{
        CodeError, CodeLimits,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{Journal, Request, Supervisor},
    },
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    thread,
    time::{Duration, Instant},
};
#[derive(Clone, Copy)]
enum Delay {
    None,
    Initial,
    Live,
}
struct DelayedJournal {
    ledger: Ledger,
    delay: Delay,
    used_delay: bool,
    dispatched: bool,
    started: Instant,
    trace: Vec<(String, u128)>,
    unknown_max: u64,
    owners: Vec<WorkerIdentity>,
}
impl DelayedJournal {
    fn new(delay: Delay) -> Self {
        Self {
            ledger: Ledger {
                limit_ms: 3000,
                spent_ms: 0,
                next_seq: 1,
                reserved: vec![],
                owner: None,
                ..Ledger::new(3000).unwrap()
            },
            delay,
            used_delay: false,
            dispatched: false,
            started: Instant::now(),
            trace: vec![],
            unknown_max: 0,
            owners: vec![],
        }
    }
    fn mark(&mut self, name: &str) {
        self.trace
            .push((name.into(), self.started.elapsed().as_micros()));
    }
}
impl Journal for DelayedJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.ledger.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.mark("reserve_enter");
        let should_delay = match self.delay {
            Delay::Initial => self.ledger.next_seq == 1,
            Delay::Live => self.dispatched,
            Delay::None => false,
        };
        if should_delay && !self.used_delay {
            self.mark("injected_wait_begin");
            thread::sleep(Duration::from_millis(80));
            self.used_delay = true;
            self.mark("injected_wait_end");
        }
        let unknown: u64 = self.ledger.reserved.iter().map(|s| s.milliseconds).sum();
        let remaining = self.ledger.limit_ms - self.ledger.spent_ms - unknown;
        assert!(remaining > 0 && self.ledger.reserved.len() < 2);
        let s = Slice {
            seq: self.ledger.next_seq,
            nonce: nonce.into(),
            milliseconds: remaining.min(25),
        };
        self.ledger.next_seq += 1;
        self.ledger.reserved.push(s.clone());
        self.unknown_max = self.unknown_max.max(unknown + s.milliseconds);
        assert!(self.unknown_max <= 50);
        self.mark("reserve_commit_return");
        Ok(s)
    }
    fn own(&mut self, id: WorkerIdentity) -> Result<()> {
        self.mark("own");
        assert!(self.ledger.owner.is_none());
        self.owners.push(id.clone());
        self.ledger.owner = Some(id);
        Ok(())
    }
    fn dispatched(&mut self) -> Result<()> {
        self.mark("dispatched");
        self.dispatched = true;
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        self.mark(if reaped {
            "settle_reaped"
        } else {
            "settle_live"
        });
        let first = self.ledger.reserved.first().ok_or(Error::Transition)?;
        assert_eq!(first.seq, seq);
        assert!(used <= first.milliseconds);
        if !reaped {
            assert_eq!(used, first.milliseconds)
        }
        self.ledger.spent_ms += used;
        self.ledger.reserved.remove(0);
        if reaped && self.ledger.reserved.is_empty() {
            self.ledger.owner = None;
        }
        assert!(self.ledger.spent_ms <= self.ledger.limit_ms);
        Ok(())
    }
}
fn execute(j: &mut DelayedJournal, source: &str) -> Result<std::result::Result<Value, CodeError>> {
    let request = Request {
        source: source.into(),
        input: Value::Null,
        secrets: BTreeMap::new(),
        artifacts: BTreeMap::new(),
        limits: CodeLimits {
            timeout_ms: 3000,
            ..Default::default()
        },
    };
    let r = Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
        .execute(request, j, || Ok(false));
    eprintln!(
        "lease_probe result={r:?}; spent={}; available={}; unknown_max={}; owner_count={}; dispatched={}; trace_us={:?}",
        j.ledger.spent_ms,
        j.ledger.limit_ms
            - j.ledger.spent_ms
            - j.ledger
                .reserved
                .iter()
                .map(|s| s.milliseconds)
                .sum::<u64>(),
        j.unknown_max,
        j.owners.len(),
        j.dispatched,
        j.trace
    );
    r
}
#[test]
fn undelayed_trivial_execution_is_a_successful_control() {
    let mut j = DelayedJournal::new(Delay::None);
    assert_eq!(execute(&mut j, "return 7;").unwrap(), Ok(json!(7)));
    assert!(j.dispatched);
    assert!(j.ledger.reserved.is_empty());
}
#[test]
fn initial_reservation_latency_does_not_consume_since_spawn_execution_epoch() {
    let mut j = DelayedJournal::new(Delay::Initial);
    assert_eq!(
        execute(&mut j, "return 7;").unwrap(),
        Ok(json!(7)),
        "pre-spawn reservation latency consumed execution lease"
    );
    assert!(j.used_delay && j.dispatched);
}
#[test]
fn live_reservation_latency_cannot_authorize_uncommitted_runtime() {
    let mut j = DelayedJournal::new(Delay::Live);
    let result = execute(&mut j, "while(true){}").unwrap();
    assert!(j.used_delay && j.dispatched);
    assert!(result.is_err());
    assert!(j.unknown_max <= 50);
    assert!(j.ledger.spent_ms < 3000);
    assert!(j.ledger.reserved.is_empty() && j.ledger.owner.is_none());
}
