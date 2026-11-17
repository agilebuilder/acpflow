//! Independent B window tests; no acceptance-harness or developer-test reuse.
use acpflow::{
    Error, Result,
    code::{
        CodeError, CodeLimits, CodeResult,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{EpisodeFinish, Journal, Request, Supervisor},
    },
    definition::LoadedDefinition,
    engine::Engine,
    store::Store,
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
const NONCE: &str = "586a3fe5daa142ac932a457d43ded1b9";
struct ArithmeticJournal {
    ledger: Ledger,
    calls: RefCell<Vec<&'static str>>,
    fault: Option<&'static str>,
    delay_window: bool,
    delayed: bool,
    owned: bool,
    dispatched: bool,
    delay_owned: bool,
    delay_dispatched: bool,
    delay_bounds: Option<(u64, u64, u64)>,
    finish: Option<(u64, u64, Option<CodeError>)>,
    #[cfg(windows)]
    handles: Vec<std::os::windows::io::OwnedHandle>,
}
impl ArithmeticJournal {
    fn empty() -> Self {
        Self {
            ledger: Ledger::new(3000).unwrap(),
            calls: RefCell::new(vec![]),
            fault: None,
            delay_window: false,
            delayed: false,
            owned: false,
            dispatched: false,
            delay_owned: false,
            delay_dispatched: false,
            delay_bounds: None,
            finish: None,
            #[cfg(windows)]
            handles: vec![],
        }
    }
    fn fail(&self, op: &'static str) -> Result<()> {
        self.calls.borrow_mut().push(op);
        if self.fault == Some(op) {
            Err(Error::Storage)
        } else {
            Ok(())
        }
    }
}
struct Sequential<'a>(&'a mut ArithmeticJournal);
impl Journal for Sequential<'_> {
    fn snapshot(&self) -> Result<Ledger> {
        self.0.snapshot()
    }
    fn reserve(&mut self, n: &str) -> Result<Slice> {
        self.0.reserve(n)
    }
    fn own(&mut self, i: WorkerIdentity) -> Result<()> {
        self.0.own(i)
    }
    fn settle(&mut self, s: u64, m: u64, r: bool) -> Result<()> {
        self.0.settle(s, m, r)
    }
}
impl Journal for ArithmeticJournal {
    fn snapshot(&self) -> Result<Ledger> {
        self.fail("snapshot")?;
        Ok(self.ledger.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.fail("reserve")?;
        let remaining = self.ledger.limit_ms
            - self.ledger.spent_ms
            - self
                .ledger
                .reserved
                .iter()
                .map(|s| s.milliseconds)
                .sum::<u64>();
        assert!(remaining > 0 && self.ledger.reserved.len() < 2);
        let slice = Slice {
            seq: self.ledger.next_seq,
            nonce: nonce.into(),
            milliseconds: remaining.min(25),
        };
        self.ledger.next_seq += 1;
        self.ledger.reserved.push(slice.clone());
        Ok(slice)
    }
    fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        #[cfg(windows)]
        self.handles.push(hold_identity(&identity));
        self.owned = true;
        self.ledger.owner = Some(identity);
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        self.fail("settle")?;
        let s = self.ledger.reserved.remove(0);
        assert_eq!(s.seq, seq);
        assert!(used <= s.milliseconds);
        if !reaped {
            assert_eq!(used, s.milliseconds);
        }
        self.ledger.spent_ms += used;
        if reaped && self.ledger.reserved.is_empty() {
            self.ledger.owner = None;
        }
        Ok(())
    }
    fn renew_window(
        &mut self,
        nonce: &str,
        expired: &[Slice],
    ) -> Result<CodeResult<Option<Slice>>> {
        let previous = self.ledger.spent_ms
            + self
                .ledger
                .reserved
                .iter()
                .map(|s| s.milliseconds)
                .sum::<u64>();
        let result = Sequential(self).renew_window(nonce, expired)?;
        if self.delay_window
            && !self.delayed
            && self.dispatched
            && result.as_ref().is_ok_and(Option::is_some)
        {
            self.delayed = true;
            self.delay_owned = self.owned;
            self.delay_dispatched = self.dispatched;
            let slice = result.as_ref().unwrap().as_ref().unwrap();
            self.delay_bounds = Some((previous, previous + slice.milliseconds, slice.seq));
            let begin = Instant::now();
            while begin.elapsed() < Duration::from_millis(30) {
                std::hint::spin_loop();
            }
        }
        Ok(result)
    }
    fn dispatched(&mut self) -> Result<()> {
        self.dispatched = true;
        Ok(())
    }
    fn finish(&mut self, f: EpisodeFinish) -> Result<CodeResult<Value>> {
        self.finish = Some((f.elapsed_ms, f.granted_ms, f.result.as_ref().err().copied()));
        Sequential(self).finish(f)
    }
}
#[cfg(windows)]
fn hold_identity(identity: &WorkerIdentity) -> std::os::windows::io::OwnedHandle {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::{Foundation::FILETIME, System::Threading::*};
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            identity.pid,
        )
    };
    assert!(!handle.is_null(), "independent exact process handle");
    let owned = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) };
    let mut times = [FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }; 4];
    assert_ne!(
        unsafe {
            GetProcessTimes(
                handle,
                &mut times[0],
                &mut times[1],
                &mut times[2],
                &mut times[3],
            )
        },
        0
    );
    let creation = (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime);
    assert_eq!(identity.creation, format!("windows:{creation}"));
    owned
}
#[cfg(windows)]
fn assert_held_exited(handles: &[std::os::windows::io::OwnedHandle]) {
    use std::os::windows::io::AsRawHandle;
    for handle in handles {
        assert_eq!(
            unsafe {
                windows_sys::Win32::System::Threading::WaitForSingleObject(
                    handle.as_raw_handle(),
                    0,
                )
            },
            0
        );
    }
}
#[test]
fn default_window_preserves_sequential_order_and_each_failure_boundary() {
    for fault in [None, Some("settle"), Some("snapshot"), Some("reserve")] {
        let mut j = ArithmeticJournal::empty();
        let first = j.reserve(NONCE).unwrap();
        j.reserve(NONCE).unwrap();
        j.calls.borrow_mut().clear();
        j.fault = fault;
        let result = Sequential(&mut j).renew_window(NONCE, &[first]);
        let expected = match fault {
            None => vec!["settle", "snapshot", "reserve"],
            Some("settle") => vec!["settle"],
            Some("snapshot") => vec!["settle", "snapshot"],
            _ => vec!["settle", "snapshot", "reserve"],
        };
        assert_eq!(*j.calls.borrow(), expected);
        if fault.is_some() {
            assert!(matches!(result, Err(Error::Storage)));
        } else {
            let s = result.unwrap().unwrap().unwrap();
            assert_eq!(s.seq, 3);
            assert_eq!(s.milliseconds, 25);
        }
    }
}
#[test]
fn real_supervisor_does_not_publish_new_credit_when_old_deadline_was_crossed() {
    let mut j = ArithmeticJournal::empty();
    j.delay_window = true;
    let supervisor = Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    #[cfg(feature = "test-hooks")]
    let trace = acpflow::code::diagnostics::Trace::new(65536).unwrap();
    #[cfg(feature = "test-hooks")]
    let supervisor = supervisor.with_trace(trace.clone());
    let result = supervisor.execute_episode_with_schema(
        Request {
            source: "while(true){}".into(),
            input: json!({}),
            secrets: BTreeMap::new(),
            artifacts: BTreeMap::new(),
            limits: CodeLimits {
                timeout_ms: 3000,
                ..Default::default()
            },
        },
        None,
        &mut j,
        || Ok(false),
    );
    eprintln!(
        "WINDOW_DELAY_EVIDENCE {}",
        json!({"delayed":j.delayed,"owned_before_delay":j.delay_owned,"dispatched_before_delay":j.delay_dispatched,"old_new_seq":j.delay_bounds,"finish":j.finish,"spent":j.ledger.spent_ms,"typed_error":result.as_ref().ok().and_then(|v|v.as_ref().err())})
    );
    assert!(j.delayed, "target window was never reached");
    assert!(
        j.delay_owned && j.delay_dispatched,
        "target requires owned/dispatched worker before delay"
    );
    #[cfg(windows)]
    {
        assert!(!j.handles.is_empty());
        assert_held_exited(&j.handles);
    }
    assert_eq!(result.unwrap(), Err(CodeError::LeaseLost));
    let (old, new, seq) = j.delay_bounds.unwrap();
    assert_eq!(new - old, 25);
    assert_eq!(j.finish.unwrap().1, new);
    // Proven local reaping uses E; committed-but-unsent is not an automatic
    // crash charge. The separate observer-error test preserves unknown H.
    assert_eq!(j.ledger.spent_ms, j.finish.unwrap().0.max(1).min(new));
    assert!(j.ledger.reserved.is_empty());
    #[cfg(feature = "test-hooks")]
    {
        let s = trace.snapshot();
        assert_eq!(s.dropped, 0);
        assert_eq!(s.pending, 0);
        let timeout = s
            .records
            .iter()
            .find(|r| r.point == 22 && r.a == 2)
            .expect("old-deadline gate");
        eprintln!("WINDOW_OLD_DEADLINE_MS {}", timeout.b);
        assert!(
            timeout.b >= old && timeout.b < new,
            "sensitivity requires old expired/new not yet expired"
        );
        assert!(
            !s.records
                .iter()
                .any(|r| (r.point == 21 && r.a == seq) || (r.point == 31 && r.b == seq)),
            "new credit was queued or sent"
        );
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = seq;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_batch_observer_failure_keeps_g75_and_never_dispatches_its_reserve() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flow.yaml");
    std::fs::write(&path,"acpflow_version: '1'\nruntimes: {}\nflow: {id: independent-window, contract_version: '1'}\nnodes:\n  - id: calc\n    type: code\n    input: {source: flow.input}\n    code: 'while(true){}'\n    limits: {timeout_ms: 3000}\nedges:\n  - {id: start, from: start, to: calc}\n  - {id: done, from: calc, to: end}\n").unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let db = dir.path().join("state.db");
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("observer", &definition, &json!({}), dir.path())
        .unwrap();
    let fired = Arc::new(AtomicBool::new(false));
    let observed = fired.clone();
    let fail_recovery = Arc::new(AtomicBool::new(false));
    let observe_recovery = fail_recovery.clone();
    let engine = Engine::new(
        store,
        Arc::new(move |event| {
            if event.kind == "CodeSliceSettled" && !observed.swap(true, Ordering::SeqCst) {
                return Err(Error::Storage);
            }
            if event.kind == "CodeEpisodeRecovered"
                && observe_recovery.swap(false, Ordering::SeqCst)
            {
                return Err(Error::Storage);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    #[cfg(feature = "test-hooks")]
    let trace = acpflow::code::diagnostics::Trace::new(65536).unwrap();
    #[cfg(feature = "test-hooks")]
    let engine = engine.with_code_trace(trace.clone()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(15), engine.drive("observer"))
        .await
        .expect("bounded driver");
    engine.shutdown().await;
    assert!(
        fired.load(Ordering::SeqCst),
        "observer failure target was never reached"
    );
    assert!(matches!(result, Err(Error::Storage)));
    let read = Store::open_read_only(&db).unwrap();
    let ledger = read.code_ledger("observer:calc").unwrap().unwrap();
    let episode = ledger
        .episode
        .as_ref()
        .expect("storage failure must preserve active evidence");
    eprintln!(
        "WINDOW_OBSERVER_EVIDENCE {}",
        json!({"episode_count":ledger.episode_count,"granted":episode.granted_ms,"spent":ledger.spent_ms,"reserved":ledger.reserved.iter().map(|s|s.milliseconds).sum::<u64>()})
    );
    assert_eq!(episode.granted_ms, 75);
    assert_eq!(ledger.reserved.len(), 2);
    assert_eq!(
        ledger.reserved.iter().map(|s| s.milliseconds).sum::<u64>(),
        50
    );
    let events = read.events(Some("observer")).unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.kind, "CodeSliceReserved");
    let seq = last.payload["code_control"]["change"]["slice"]["seq"]
        .as_u64()
        .unwrap();
    assert!(
        !events
            .iter()
            .any(|e| e.kind == "NodeFailed" || e.kind == "NodeComplete")
    );
    #[cfg(feature = "test-hooks")]
    {
        let s = trace.snapshot();
        assert_eq!(s.dropped, 0);
        assert_eq!(s.pending, 0);
        assert!(
            !s.records
                .iter()
                .any(|r| (r.point == 21 && r.a == seq) || (r.point == 31 && r.b == seq))
        );
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = seq;
    let expected_spent = episode.start_spent_ms + 75;
    let episode_count = ledger.episode_count;
    drop(read);
    // The real Engine must prove the old worker/fence inactive before recovery.
    // Stop again after that recovery COMMIT, before any fresh episode starts.
    fail_recovery.store(true, Ordering::SeqCst);
    let recovered = tokio::time::timeout(Duration::from_secs(15), engine.drive("observer"))
        .await
        .expect("bounded recovery");
    assert!(matches!(recovered, Err(Error::Storage)));
    assert!(
        !fail_recovery.load(Ordering::SeqCst),
        "recovery boundary was not reached"
    );
    let read = Store::open_read_only(&db).unwrap();
    let after = read.code_ledger("observer:calc").unwrap().unwrap();
    assert_eq!(after.spent_ms, expected_spent);
    assert_eq!(after.available().unwrap(), 3000 - expected_spent);
    assert_eq!(after.episode_count, episode_count);
    assert!(after.episode.is_none() && after.owner.is_none() && after.reserved.is_empty());
    engine.shutdown().await;
}
