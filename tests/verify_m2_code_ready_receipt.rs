//! Independent receipt-vs-dequeue clock and ownership-delay oracle.
use acpflow::{
    Error, Result,
    code::{
        CodeError, CodeLimits,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{Journal, Request, Supervisor},
    },
};
use serde_json::{Value, json};
#[path = "support/independent_active_delay.rs"]
mod active_delay;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
#[test]
fn ready_receipt_model_separates_transport_and_main_dequeue_delay() {
    let (parent_origin, ready_epoch, receipt, dequeue, authorized, next_grant) =
        (0i64, 100i64, 101i64, 131i64, 175i64, 150i64);
    let contract = ready_epoch + authorized - (receipt - parent_origin);
    let dequeued = ready_epoch + authorized - (dequeue - parent_origin);
    assert_eq!(contract, 174);
    assert_eq!(dequeued, 144);
    assert!(contract > next_grant && dequeued < next_grant);
    assert_eq!(contract - dequeued, dequeue - receipt);
    let earlier_epoch = 95;
    assert_eq!(
        earlier_epoch + authorized - (receipt - parent_origin),
        contract - 5
    );
}
struct OwnershipDelayJournal {
    state: Ledger,
    origin: Option<Instant>,
    cumulative: u64,
    delay: bool,
    owned: bool,
    dispatched: bool,
    trace: Vec<(String, u128)>,
    owner_return: Option<(u128, u64)>,
    #[cfg(feature = "test-hooks")]
    observation: Vec<(u16, u64, u64)>,
    grants: BTreeMap<u64, u64>,
    active_wait: Option<(u128, u128, u128)>,
}
impl OwnershipDelayJournal {
    fn new(delay: bool) -> Self {
        Self {
            state: Ledger {
                limit_ms: 3000,
                spent_ms: 0,
                next_seq: 1,
                reserved: vec![],
                owner: None,
                ..Ledger::new(3000).unwrap()
            },
            origin: None,
            cumulative: 0,
            delay,
            owned: false,
            dispatched: false,
            trace: vec![],
            owner_return: None,
            #[cfg(feature = "test-hooks")]
            observation: vec![],
            grants: BTreeMap::new(),
            active_wait: None,
        }
    }
    fn mark(&mut self, s: &str) {
        self.trace.push((
            s.into(),
            self.origin.map(|o| o.elapsed().as_micros()).unwrap_or(0),
        ));
    }
}
impl Journal for OwnershipDelayJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.state.clone())
    }
    fn reserve(&mut self, n: &str) -> Result<Slice> {
        let unknown: u64 = self.state.reserved.iter().map(|s| s.milliseconds).sum();
        assert!(unknown <= 25 && self.state.reserved.len() < 2);
        let remaining = self.state.limit_ms - self.state.spent_ms - unknown;
        assert!(remaining > 0);
        let s = Slice {
            seq: self.state.next_seq,
            nonce: n.into(),
            milliseconds: remaining.min(25),
        };
        self.cumulative += s.milliseconds;
        self.grants.insert(s.seq, self.cumulative);
        self.state.next_seq += 1;
        self.state.reserved.push(s.clone());
        if s.seq == 2 {
            self.origin = Some(Instant::now());
        }
        self.mark("reserved");
        Ok(s)
    }
    fn own(&mut self, id: WorkerIdentity) -> Result<()> {
        self.mark("own_enter");
        if self.delay {
            self.active_wait = Some(active_delay::until(
                self.origin.unwrap(),
                Duration::from_millis(35),
            ));
        }
        let elapsed = self.origin.unwrap().elapsed().as_micros();
        self.owner_return = Some((elapsed, self.cumulative));
        self.mark("own_return");
        // Evaluate this precondition after collecting all numeric evidence;
        // invalid attempts stay visible and are bounded by the outer test.
        self.state.owner = Some(id);
        self.owned = true;
        Ok(())
    }
    fn dispatched(&mut self) -> Result<()> {
        self.mark("dispatched");
        self.dispatched = true;
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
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
        self.mark(if reaped {
            "settled_reaped"
        } else {
            "settled_live"
        });
        Ok(())
    }
}
fn execute(j: &mut OwnershipDelayJournal) -> Result<std::result::Result<Value, CodeError>> {
    execute_source(j, "return 11;")
}
fn execute_source(
    j: &mut OwnershipDelayJournal,
    source: &str,
) -> Result<std::result::Result<Value, CodeError>> {
    let req = Request {
        source: source.into(),
        input: Value::Null,
        secrets: BTreeMap::new(),
        artifacts: BTreeMap::new(),
        limits: CodeLimits {
            timeout_ms: 3000,
            ..Default::default()
        },
    };
    let supervisor = Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    #[cfg(feature = "test-hooks")]
    let trace = acpflow::code::diagnostics::Trace::new(65_536).unwrap();
    #[cfg(feature = "test-hooks")]
    let supervisor = supervisor.with_trace(trace.clone());
    let value = supervisor.execute(req, j, || Ok(false));
    #[cfg(feature = "test-hooks")]
    {
        let snapshot = trace.snapshot();
        assert_eq!(snapshot.dropped, 0);
        assert_eq!(snapshot.pending, 0);
        j.observation = snapshot
            .records
            .iter()
            .filter(|r| matches!(r.point, 16 | 29 | 30 | 31 | 32))
            .map(|r| (r.point, r.a, r.b))
            .collect();
        eprintln!("receipt_numeric point_a_b={:?}", j.observation);
    }
    eprintln!(
        "receipt_probe delayed={}, result={value:?}, spent={}, cumulative={}, owned={}, dispatched={}, owner_return_us_quota={:?}, active_wait_enter_target_return_us={:?}, trace_us={:?}",
        j.delay,
        j.state.spent_ms,
        j.cumulative,
        j.owned,
        j.dispatched,
        j.owner_return,
        j.active_wait,
        j.trace
    );
    value
}
fn valid_own_return(j: &OwnershipDelayJournal) -> bool {
    let (elapsed, quota) = j
        .owner_return
        .expect("no own callback: not a sampled delay fixture");
    elapsed + 1000 < u128::from(quota) * 1000
}
#[test]
fn original_budget_accepts_legal_own_returns_above_forty_ms() {
    let mut j = OwnershipDelayJournal::new(true);
    for elapsed in [40_956, 41_779, 43_218, 43_473, 44_169, 48_999] {
        j.owner_return = Some((elapsed, 50));
        assert!(valid_own_return(&j), "legal original input was dropped");
    }
    for elapsed in [49_000, 50_000, 120_055] {
        j.owner_return = Some((elapsed, 50));
        assert!(!valid_own_return(&j), "original1ms headroom was weakened");
    }
}
#[cfg(feature = "test-hooks")]
fn valid_receipt_input(j: &OwnershipDelayJournal) -> bool {
    let ready = j
        .observation
        .iter()
        .find(|r| r.0 == 29)
        .expect("missing actual Ready receipt; cannot discard without evidence")
        .1;
    let (returned, _) = j.owner_return.unwrap();
    // Require the intended queued-Ready delay, using independent input data.
    // Sensitivity is separately proved against the measured Grant sequence.
    valid_own_return(j) && u128::from(ready) < returned
}
#[cfg(feature = "test-hooks")]
fn crossed_counterfactual_deadline(j: &OwnershipDelayJournal) -> bool {
    let ready = j.observation.iter().find(|r| r.0 == 29).unwrap().1;
    let dequeue = j
        .observation
        .iter()
        .find(|r| r.0 == 16)
        .expect("no dequeue evidence")
        .1;
    let accepted = j
        .observation
        .iter()
        .find(|r| r.0 == 30)
        .expect("successful sample lacks exact Result receipt")
        .2;
    let dequeue_lower = dequeue.saturating_sub(1) * 1000;
    j.observation
        .iter()
        .filter(|r| r.0 == 31 && r.2 <= accepted)
        .any(|r| {
            let prior = j
                .grants
                .range(..r.2)
                .next_back()
                .expect("Grant has no prior committed amount")
                .1;
            let upper = ready
                .saturating_add(prior * 1000)
                .saturating_sub(dequeue_lower);
            r.1 > upper
        })
}
fn valid_dispatch_window(j: &OwnershipDelayJournal) -> bool {
    // Missing dispatch is still a product failure and must reach the original
    // success assertion. Only an explicitly observed expired input is invalid.
    let quota = u128::from(j.owner_return.expect("missing own return").1) * 1000;
    j.trace
        .iter()
        .find(|(kind, _)| kind == "dispatched")
        .is_none_or(|(_, elapsed)| *elapsed < quota)
}
fn sampled_delayed_success(source: &str, expected: Value, needs_grant_witness: bool) {
    for sample in 0..8 {
        let mut j = OwnershipDelayJournal::new(true);
        let result = execute_source(&mut j, source);
        #[cfg(feature = "test-hooks")]
        let valid = valid_receipt_input(&j) && valid_dispatch_window(&j);
        #[cfg(not(feature = "test-hooks"))]
        let valid = valid_own_return(&j) && valid_dispatch_window(&j);
        eprintln!("receipt_bounded sample={sample}, input_valid={valid}");
        if !valid {
            continue;
        }
        // Never discard a product failure once the independent inputs are valid.
        assert_eq!(
            result.unwrap(),
            Ok(expected.clone()),
            "valid receipt/dequeue input failed"
        );
        assert!(j.owned && j.dispatched);
        #[cfg(feature = "test-hooks")]
        if needs_grant_witness && !crossed_counterfactual_deadline(&j) {
            eprintln!(
                "receipt_bounded sample={sample}, successful_but_no_cross_deadline_witness=true"
            );
            continue;
        }
        #[cfg(not(feature = "test-hooks"))]
        let _ = needs_grant_witness; // Exact sensitivity is additionally gated in all-features.
        return;
    }
    panic!("eight bounded receipt samples did not produce required valid success/witness");
}
#[test]
fn ready_receipt_undelayed_worker_returns_value() {
    let mut j = OwnershipDelayJournal::new(false);
    assert_eq!(execute(&mut j).unwrap(), Ok(json!(11)));
    assert!(j.owned && j.dispatched);
    assert!(valid_own_return(&j));
}
#[test]
fn ready_main_dequeue_delay_inside_existing_authorization_preserves_success() {
    sampled_delayed_success("return 11;", json!(11), false);
}
#[test]
#[cfg_attr(
    windows,
    ignore = "CI-Q-WIN-04: sustained native Grant success requires a native scheduling qualification"
)]
fn ready_receipt_native_positive_control_requires_a_subsequent_grant() {
    let source = "const s='[0'+',0'.repeat(1000000)+']';return JSON.parse(s).length;";
    let mut baseline = OwnershipDelayJournal::new(false);
    assert_eq!(
        execute_source(&mut baseline, source).unwrap(),
        Ok(json!(1000001)),
        "undelayed native positive failed"
    );
    assert!(baseline.owned && baseline.dispatched && valid_own_return(&baseline));
    sampled_delayed_success(source, json!(1000001), true);
}

#[test]
fn independent_dispatch_input_keeps_exact_boundary_and_missing_dispatch_failure() {
    let mut journal = OwnershipDelayJournal::new(true);
    journal.owner_return = Some((35_003, 50));
    assert!(valid_own_return(&journal));
    assert!(
        valid_dispatch_window(&journal),
        "missing dispatch must not discard a product failure"
    );
    for (dispatched, expected) in [
        (49_000, true),
        (49_999, true),
        (50_000, false),
        (50_912, false),
    ] {
        journal.trace = vec![("dispatched".into(), dispatched)];
        assert_eq!(
            valid_dispatch_window(&journal),
            expected,
            "dispatch {dispatched}"
        );
    }
    journal.owner_return = Some((49_000, 50));
    journal.trace = vec![("dispatched".into(), 49_001)];
    assert!(
        !valid_own_return(&journal),
        "original strict one-ms own headroom remains"
    );
    assert!(
        valid_dispatch_window(&journal),
        "dispatch must not gain another one-ms restriction"
    );
}
