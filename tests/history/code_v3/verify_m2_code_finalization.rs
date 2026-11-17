//! Independent deadline oracle for already-reaped finalization latency.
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
struct FinalizationJournal {
    state: Ledger,
    delay: bool,
    delayed: bool,
    begin: Instant,
    trace: Vec<(&'static str, u128)>,
    owned: bool,
}
impl FinalizationJournal {
    fn new(limit: u64, delay: bool) -> Self {
        Self {
            state: Ledger {
                limit_ms: limit,
                spent_ms: 0,
                next_seq: 1,
                reserved: vec![],
                owner: None,
            },
            delay,
            delayed: false,
            begin: Instant::now(),
            trace: vec![],
            owned: false,
        }
    }
    fn mark(&mut self, s: &'static str) {
        self.trace.push((s, self.begin.elapsed().as_micros()));
    }
}
impl Journal for FinalizationJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.state.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        let unknown: u64 = self.state.reserved.iter().map(|s| s.milliseconds).sum();
        assert!(self.state.reserved.len() < 2 && unknown <= 25);
        let left = self.state.limit_ms - self.state.spent_ms - unknown;
        assert!(left > 0);
        let s = Slice {
            seq: self.state.next_seq,
            nonce: nonce.into(),
            milliseconds: left.min(25),
        };
        self.state.next_seq += 1;
        self.state.reserved.push(s.clone());
        self.mark("reserve_return");
        Ok(s)
    }
    fn own(&mut self, id: WorkerIdentity) -> Result<()> {
        self.state.owner = Some(id);
        self.owned = true;
        self.mark("own_return");
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        self.mark(if reaped {
            "reaped_settle_enter"
        } else {
            "live_settle_enter"
        });
        if reaped && self.delay && !self.delayed {
            self.mark("injected_final_delay_start");
            thread::sleep(Duration::from_millis(80));
            self.mark("injected_final_delay_end");
            self.delayed = true;
        }
        let s = self.state.reserved.first().ok_or(Error::Transition)?;
        assert_eq!(s.seq, seq);
        assert!(used <= s.milliseconds);
        if !reaped {
            assert_eq!(used, s.milliseconds)
        }
        self.state.spent_ms += used;
        self.state.reserved.remove(0);
        if reaped && self.state.reserved.is_empty() {
            self.state.owner = None;
        }
        self.mark("settle_return");
        Ok(())
    }
}
fn run(limit: u64, delay: bool) -> (std::result::Result<Value, CodeError>, FinalizationJournal) {
    let mut j = FinalizationJournal::new(limit, delay);
    let req = Request {
        source: "return 13;".into(),
        input: Value::Null,
        secrets: BTreeMap::new(),
        artifacts: BTreeMap::new(),
        limits: CodeLimits {
            timeout_ms: limit,
            ..Default::default()
        },
    };
    let value = Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
        .execute(req, &mut j, || Ok(false))
        .unwrap();
    eprintln!(
        "finalization_probe limit={limit}, delay={delay}, result={value:?}, elapsed={:?}, spent={}, available={}, trace_us={:?}",
        j.begin.elapsed(),
        j.state.spent_ms,
        j.state.limit_ms
            - j.state.spent_ms
            - j.state.reserved.iter().map(|s| s.milliseconds).sum::<u64>(),
        j.trace
    );
    (value, j)
}
#[test]
fn reaped_final_settlement_cannot_reuse_a_stale_deadline_for_success() {
    assert_eq!(run(3000, false).0, Ok(json!(13)), "warm control failed");
    assert_eq!(
        run(40, false).0,
        Ok(json!(13)),
        "40ms undelayed control failed; cannot attribute a delay sample"
    );
    let (result, j) = run(40, true);
    assert!(j.delayed && j.owned && j.state.reserved.is_empty());
    assert!(j.begin.elapsed() > Duration::from_millis(80));
    assert_eq!(
        result,
        Err(CodeError::Timeout),
        "finalization exceeded the attempt deadline after reap but old elapsed allowed success"
    );
}
