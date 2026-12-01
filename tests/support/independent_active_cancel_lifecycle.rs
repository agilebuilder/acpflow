//! Independent A-E lifecycle fixtures, Windows first. Oracle frozen before text.
//! Every real fixture is an exactly selected, owned test subprocess.
#![cfg(windows)]
use super::*;
use crate::code::{
    CodeError, CodeLimits,
    ledger::{Ledger, Slice, WorkerIdentity},
    supervisor::{EpisodeFinish, Journal, Request, Supervisor},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "test-hooks")]
use serde_json::json;
use std::{
    io::{Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering as Order},
        mpsc,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_OBJECT_0},
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        WaitForSingleObject,
    },
};

const LIMIT: u64 = 3000;
const WORKER_KEY: &str = "ACPFLOW_VERIFY_ACTIVE_WORKER";
const MARKER: &str = "ACPFLOW_VERIFY_ACTIVE_ACTOR";
const LOOP: &str = "while(true){}";
const FINITE: &str = "let sum=0;for(let i=0;i<200000;i++){sum+=i;}return sum;";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    mode: u8,
    root: PathBuf,
    worker: PathBuf,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    mode: u8,
    ok: u8,
    stage: u64,
    owners: u64,
    reaped: u64,
    active_calls: u64,
    original_calls: u64,
    final_calls: u64,
    finish_calls: u64,
    spent: u64,
    remaining: u64,
    cancel_seq: i64,
    terminal_seq: i64,
    episodes: u64,
    busy: u64,
    permit_available: u64,
}
struct Witness {
    handle: OwnedHandle,
}
impl Witness {
    fn open(identity: WorkerIdentity) -> Self {
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                identity.pid,
            )
        };
        assert!(!raw.is_null(), "owned worker query failed");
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
        let ticks = (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime);
        assert_eq!(identity.creation, format!("windows:{ticks}"));
        Self { handle }
    }
    fn ended(&self) -> bool {
        (unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) }) == WAIT_OBJECT_0
    }
}
#[derive(Default)]
struct Shared {
    #[cfg(feature = "test-hooks")]
    c_trace: Mutex<Option<Arc<crate::code::diagnostics::Trace>>>,
    stage: AtomicU64,
    active: AtomicU64,
    original: AtomicU64,
    final_calls: AtomicU64,
    dispatched: AtomicBool,
    default_live: AtomicU64,
    before_reap: AtomicBool,
    witnesses: Mutex<Vec<Witness>>,
    #[cfg(feature = "test-hooks")]
    b_starts: AtomicU64,
    #[cfg(feature = "test-hooks")]
    b_early: AtomicBool,
}
impl Shared {
    fn all_ended(&self) -> bool {
        let w = self.witnesses.lock().unwrap();
        !w.is_empty() && w.iter().all(Witness::ended)
    }
    fn add(&self, id: WorkerIdentity) {
        self.witnesses.lock().unwrap().push(Witness::open(id));
    }
    fn fill(&self, a: &mut Audit) {
        a.stage = self.stage.load(Order::SeqCst);
        a.active_calls = self.active.load(Order::SeqCst);
        a.original_calls = self.original.load(Order::SeqCst);
        a.final_calls = self.final_calls.load(Order::SeqCst);
        let w = self.witnesses.lock().unwrap();
        a.owners = w.len() as u64;
        a.reaped = w.iter().filter(|v| v.ended()).count() as u64;
    }
}
#[cfg(feature = "test-hooks")]
fn until(mut predicate: impl FnMut() -> bool) {
    let stop = Instant::now() + Duration::from_secs(10);
    while !predicate() {
        assert!(Instant::now() < stop, "fixture stage not reached");
        std::thread::sleep(Duration::from_millis(1));
    }
}
#[cfg(feature = "test-hooks")]
fn marker(config: &Config) -> PathBuf {
    config.root.join("paused")
}
#[cfg(feature = "test-hooks")]
fn release(config: &Config) {
    std::fs::write(config.root.join("release"), b"go").unwrap();
}
#[cfg(feature = "test-hooks")]
fn wait_marker(config: &Config) {
    until(|| marker(config).is_file());
    let mut b = Vec::new();
    std::fs::File::open(marker(config))
        .unwrap()
        .take(16)
        .read_to_end(&mut b)
        .unwrap();
    assert_eq!(b, b"paused");
}

struct MemoryJournal {
    ledger: Ledger,
    shared: Arc<Shared>,
    gate: Option<(mpsc::SyncSender<()>, mpsc::Receiver<()>)>,
    mode: u8,
    finish: u64,
}
impl Journal for MemoryJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.ledger.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        assert!(self.ledger.reserved.len() < 2);
        let h: u64 = self.ledger.reserved.iter().map(|s| s.milliseconds).sum();
        let q = (self.ledger.limit_ms - self.ledger.spent_ms - h).min(25);
        assert!(q > 0);
        let s = Slice {
            seq: self.ledger.next_seq,
            nonce: nonce.into(),
            milliseconds: q,
        };
        self.ledger.next_seq += 1;
        self.ledger.reserved.push(s.clone());
        Ok(s)
    }
    fn own(&mut self, id: WorkerIdentity) -> Result<()> {
        self.shared.add(id.clone());
        self.ledger.owner = Some(id);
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
        if reaped && self.ledger.reserved.is_empty() {
            self.ledger.owner = None;
        }
        Ok(())
    }
    fn dispatched(&mut self) -> Result<()> {
        self.shared.dispatched.store(true, Order::SeqCst);
        if let Some((entered, go)) = self.gate.take() {
            entered.send(()).unwrap();
            go.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        if self.mode == 2 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn finish(&mut self, f: EpisodeFinish) -> Result<crate::code::CodeResult<Value>> {
        self.finish += 1;
        struct DefaultFinish<'a>(&'a mut MemoryJournal);
        impl Journal for DefaultFinish<'_> {
            fn snapshot(&self) -> Result<Ledger> {
                self.0.snapshot()
            }
            fn reserve(&mut self, n: &str) -> Result<Slice> {
                self.0.reserve(n)
            }
            fn own(&mut self, i: WorkerIdentity) -> Result<()> {
                self.0.own(i)
            }
            fn settle(&mut self, s: u64, u: u64, r: bool) -> Result<()> {
                self.0.settle(s, u, r)
            }
        }
        DefaultFinish(self).finish(f)
    }
}
fn standalone(config: &Config, shared: Arc<Shared>, audit: &mut Audit) {
    let mode = config.mode;
    let worker = config.worker.clone();
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (go_tx, go_rx) = mpsc::sync_channel(1);
    let run_shared = shared.clone();
    let task = std::thread::spawn(move || {
        let mut supervisor = Supervisor::new(worker);
        if mode != 5 {
            let s = run_shared.clone();
            supervisor = supervisor.with_active_cancel_poll(move || {
                s.active.fetch_add(1, Order::SeqCst);
                Ok(mode == 1)
            });
        }
        let mut journal = MemoryJournal {
            ledger: Ledger::new(LIMIT).unwrap(),
            shared: run_shared.clone(),
            gate: if mode <= 2 {
                Some((entered_tx, go_rx))
            } else {
                None
            },
            mode,
            finish: 0,
        };
        let s = run_shared;
        let result = supervisor.execute(
            Request {
                source: if mode <= 2 { LOOP } else { FINITE }.into(),
                input: Value::Null,
                secrets: Default::default(),
                artifacts: Default::default(),
                limits: CodeLimits {
                    timeout_ms: LIMIT,
                    memory_mb: 64,
                    ..Default::default()
                },
            },
            &mut journal,
            || {
                s.original.fetch_add(1, Order::SeqCst);
                if s.active.load(Order::SeqCst) > 0 {
                    s.final_calls.fetch_add(1, Order::SeqCst);
                    if !s.all_ended() {
                        s.before_reap.store(true, Order::SeqCst);
                    }
                    if mode == 3 {
                        return Ok(true);
                    }
                    if mode == 4 {
                        return Err(Error::Storage);
                    }
                }
                if mode == 5 && s.dispatched.load(Order::SeqCst) && !s.all_ended() {
                    s.default_live.fetch_add(1, Order::SeqCst);
                }
                Ok(false)
            },
        );
        (result, journal)
    });
    if mode <= 2 {
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        shared.stage.store(11, Order::SeqCst);
        assert_eq!(shared.active.load(Order::SeqCst), 0);
        go_tx.send(()).unwrap();
    }
    let (result, journal) = task.join().unwrap();
    shared.stage.store(12, Order::SeqCst);
    // Preserve the existing numeric evidence even if an original assertion fails.
    audit.finish_calls = journal.finish;
    audit.spent = journal.ledger.spent_ms;
    if let Ok(remaining) = journal.ledger.available() {
        audit.remaining = remaining;
    }
    shared.stage.store(121, Order::SeqCst);
    assert!(shared.all_ended());
    shared.stage.store(122, Order::SeqCst);
    assert!(!shared.before_reap.load(Order::SeqCst));
    match mode {
        1 => {
            assert!(matches!(result, Ok(Err(CodeError::Cancelled))));
            assert!(shared.active.load(Order::SeqCst) > 0);
            assert_eq!(journal.finish, 1);
        }
        2 => {
            assert!(matches!(result, Err(Error::Conflict)));
            assert_eq!(shared.active.load(Order::SeqCst), 0);
            assert_eq!(journal.finish, 0);
        }
        3 => {
            assert!(matches!(result, Ok(Err(CodeError::Cancelled))));
            assert!(shared.final_calls.load(Order::SeqCst) > 0);
            assert_eq!(journal.finish, 1);
        }
        4 => {
            assert!(matches!(result, Err(Error::Storage)));
            assert!(shared.final_calls.load(Order::SeqCst) > 0);
            assert_eq!(journal.finish, 0);
        }
        5 => {
            // Existing stage field only: identify a failed positive precondition
            // without publishing payloads, process arguments or environment.
            let stage = match &result {
                Ok(Ok(_)) => 1250,
                Ok(Err(CodeError::Timeout)) if shared.default_live.load(Order::SeqCst) > 0 => 12511,
                Ok(Err(CodeError::Timeout)) => 1251,
                Ok(Err(CodeError::Worker)) => 1252,
                Ok(Err(CodeError::LeaseLost)) => 1253,
                Err(Error::Storage) => 1254,
                _ => 1259,
            };
            shared.stage.store(stage, Order::SeqCst);
            assert!(matches!(result, Ok(Ok(_))));
            shared.stage.store(126, Order::SeqCst);
            assert!(shared.default_live.load(Order::SeqCst) > 0);
            shared.stage.store(127, Order::SeqCst);
        }
        _ => unreachable!(),
    }
    audit.finish_calls = journal.finish;
    audit.spent = journal.ledger.spent_ms;
    audit.remaining = journal.ledger.available().unwrap();
}

// Same worker, computation and limits as mode5. This mandatory actor checks
// callback retention and standalone accounting without promising VM progress.
fn default_callback_lifecycle_only(config: &Config, shared: Arc<Shared>, audit: &mut Audit) {
    assert_eq!(config.mode, 10);
    let worker = config.worker.clone();
    let run_shared = shared.clone();
    let task = std::thread::spawn(move || {
        let mut journal = MemoryJournal {
            ledger: Ledger::new(LIMIT).unwrap(),
            shared: run_shared.clone(),
            gate: None,
            mode: 10,
            finish: 0,
        };
        let s = run_shared;
        let result = Supervisor::new(worker).execute(
            Request {
                source: FINITE.into(),
                input: Value::Null,
                secrets: Default::default(),
                artifacts: Default::default(),
                limits: CodeLimits {
                    timeout_ms: LIMIT,
                    memory_mb: 64,
                    ..Default::default()
                },
            },
            &mut journal,
            || {
                s.original.fetch_add(1, Order::SeqCst);
                let ended = s.all_ended();
                if s.dispatched.load(Order::SeqCst) && !ended {
                    s.default_live.fetch_add(1, Order::SeqCst);
                }
                // This is an observation after native exit, not a newly
                // instrumented parent wait/join or final-callback boundary.
                if ended {
                    s.final_calls.fetch_add(1, Order::SeqCst);
                }
                Ok(false)
            },
        );
        (result, journal)
    });
    let (result, journal) = task.join().unwrap();
    audit.finish_calls = journal.finish;
    audit.spent = journal.ledger.spent_ms;
    audit.remaining = journal.ledger.available().unwrap();
    shared.stage.store(101, Order::SeqCst);
    assert!(shared.all_ended(), "exact held native identities must end");
    assert_eq!(shared.witnesses.lock().unwrap().len(), 1);
    assert_eq!(shared.active.load(Order::SeqCst), 0, "no active override");
    assert!(shared.default_live.load(Order::SeqCst) > 0);
    assert!(shared.final_calls.load(Order::SeqCst) > 0);
    assert_eq!(journal.finish, 1);
    assert!(journal.ledger.spent_ms > 0 && journal.ledger.spent_ms <= LIMIT);
    assert_eq!(journal.ledger.spent_ms + audit.remaining, LIMIT);
    assert!(journal.ledger.owner.is_none());
    assert!(journal.ledger.reserved.is_empty());
    assert!(journal.ledger.episode.is_none());
    shared.stage.store(102, Order::SeqCst);
    match result {
        Ok(Ok(value)) => assert_eq!(value, serde_json::json!(19_999_900_000u64)),
        Ok(Err(CodeError::Timeout)) => {}
        other => panic!("unexpected standalone lifecycle outcome: {other:?}"),
    }
    shared.stage.store(103, Order::SeqCst);
}

#[cfg(feature = "test-hooks")]
fn definition(root: &Path, name: &str, source: &str) -> LoadedDefinition {
    let path = root.join(format!("{name}.json"));
    std::fs::write(&path,serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"lifecycle","contract_version":"1"},"runtimes":{},"nodes":[{"id":"compute","type":"code","input":{"source":"flow.input"},"code":source,"limits":{"timeout_ms":LIMIT,"memory_mb":64}}],"edges":[{"id":"entry","from":"start","to":"compute"},{"id":"exit","from":"compute","to":"end"}]})).unwrap()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
#[cfg(feature = "test-hooks")]
fn cancel_and_sequence(db: &Path) -> i64 {
    let mut store = Store::open(db).unwrap();
    store
        .terminate("main", FlowStatus::Cancelled, "independent_lifecycle")
        .unwrap();
    store
        .events(Some("main"))
        .unwrap()
        .iter()
        .find(|e| e.kind == "CancelRequested")
        .unwrap()
        .seq
}
#[cfg(feature = "test-hooks")]
fn cancelled(store: &Store, cancel_seq: i64, audit: &mut Audit) {
    use crate::{envelope::StopReason, state::NodeStatus};
    store.verify_chain().unwrap();
    assert_eq!(store.flow("main").unwrap().status, FlowStatus::Cancelled);
    let node = store.node("main:compute").unwrap();
    assert_eq!(node.status, NodeStatus::Cancelled);
    assert_eq!(node.attempt, 1);
    let envelope = node.output_envelope.unwrap();
    assert_eq!(envelope.stop_reason, StopReason::Cancelled);
    assert!(envelope.structured.is_null());
    assert!(envelope.text.is_empty());
    assert_eq!(
        envelope.usage,
        crate::envelope::Usage {
            input_tokens: Some(0),
            output_tokens: Some(0),
            cache_read_tokens: Some(0),
            cache_write_tokens: Some(0)
        }
    );
    let events = store.events(Some("main")).unwrap();
    let terminal = events.iter().find(|e| e.kind == "NodeCancelled").unwrap();
    assert!(terminal.seq > cancel_seq);
    assert!(!events.iter().any(|e| e.kind == "NodeComplete"));
    for e in &events {
        let c = &e.payload["code_control"]["change"];
        if e.seq > cancel_seq {
            assert!(!matches!(
                e.kind.as_str(),
                "CodeEpisodeStarted" | "CodeSliceReserved"
            ));
            assert_ne!(c["decision"]["decision"], "retry");
        }
    }
    let close = events
        .iter()
        .rfind(|e| e.kind == "CodeEpisodeClosed")
        .unwrap();
    assert_eq!(
        close.payload["code_control"]["change"]["decision"]["decision"],
        "cancelled"
    );
    assert_eq!(
        close.payload["code_control"]["change"]["decision"]["output_hash"],
        crate::event::digest(crate::event::encode(&envelope).unwrap().as_bytes())
    );
    let ledger = store.code_ledger("main:compute").unwrap().unwrap();
    assert!(
        ledger.sealed
            && ledger.episode.is_none()
            && ledger.owner.is_none()
            && ledger.reserved.is_empty()
    );
    audit.cancel_seq = cancel_seq;
    audit.terminal_seq = terminal.seq;
    audit.spent = ledger.spent_ms;
    audit.remaining = ledger.available().unwrap();
    audit.episodes = ledger.episode_count;
}

#[cfg(feature = "test-hooks")]
async fn composed_c(config: &Config, shared: Arc<Shared>, audit: &mut Audit) {
    use crate::code::{diagnostics::Trace, frozen::FrozenInputs};
    let db = config.root.join("state.sqlite");
    let work = config.root.join("workspace");
    std::fs::create_dir(&work).unwrap();
    let work = std::fs::canonicalize(work).unwrap();
    let trace = Trace::new(65536).unwrap();
    *shared.c_trace.lock().unwrap() = Some(trace.clone());
    let observed = shared.clone();
    let observer: Observer = Arc::new(move |event| {
        if event.kind == "CodeWorkerOwned" {
            let id: WorkerIdentity =
                serde_json::from_value(event.payload["code_control"]["change"]["identity"].clone())
                    .map_err(|_| Error::Corrupt)?;
            observed.add(id);
        }
        Ok(())
    });
    let engine = Engine::new(Store::open(&db).unwrap(), observer)
        .with_code_worker(&config.worker)
        .with_code_concurrency(1)
        .unwrap()
        .with_code_trace(trace.clone())
        .unwrap();
    let def = definition(&config.root, "main", LOOP);
    engine.create("main", &def, &json!({}), &work).unwrap();
    let driver = Arc::new(
        engine
            .state
            .store
            .lock()
            .unwrap()
            .lock_flow("main")
            .unwrap(),
    );
    let node_definition = def
        .definition
        .nodes
        .iter()
        .find(|n| matches!(n, Node::Code(c) if c.id == "compute"))
        .unwrap();
    let pending = engine
        .state
        .store
        .lock()
        .unwrap()
        .node("main:compute")
        .unwrap();
    let input = engine
        .input(&def, node_definition, &pending, &json!({}))
        .unwrap();
    engine
        .state
        .write(|store| store.start_node("main:compute", &input))
        .unwrap();
    engine
        .state
        .write(|store| store.initialize_code("main:compute"))
        .unwrap();
    let node = engine
        .state
        .store
        .lock()
        .unwrap()
        .node("main:compute")
        .unwrap();
    let frozen: FrozenInputs = event::decode(node.input_snapshot.as_deref().unwrap()).unwrap();
    let Node::Code(code) = node_definition else {
        unreachable!()
    };
    frozen.validate(code).unwrap();
    assert!(frozen.preparation_error.is_none());
    let request = Request {
        source: code.code.clone(),
        input: frozen.input,
        secrets: crate::code::resolve_secrets(&frozen.secret_refs, engine.code_provider.as_ref())
            .unwrap(),
        artifacts: frozen
            .artifacts
            .into_iter()
            .map(|(name, a)| (name, a.content))
            .collect(),
        limits: frozen.limits,
    };
    let permit = engine.code_slots.clone().acquire_owned().await.unwrap();
    let startup = engine.code_startup.clone().acquire_owned().await.unwrap();
    let token = CancellationToken::new();
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (go_tx, go_rx) = mpsc::sync_channel(1);
    let (sample_tx, sample_rx) = mpsc::sync_channel(1);
    let gated = Arc::new(Mutex::new(go_rx));
    let state = engine.state.clone();
    let original_state = state.clone();
    let poll_state = state.clone();
    let original_token = token.clone();
    let poll_token = token.clone();
    let poll_shared = shared.clone();
    let mut journal = CodeJournal {
        state,
        id: "main:compute".into(),
        local_stop: token,
        flow_id: "main".into(),
        startup_permit: Some(startup),
    };
    let first = AtomicBool::new(true);
    let supervisor = Supervisor::new(&config.worker)
        .with_trace(trace.clone())
        .with_active_cancel_poll(move || {
            let gate = first.swap(false, Order::SeqCst);
            if gate {
                poll_shared.stage.store(32, Order::SeqCst);
                entered_tx.send(()).map_err(|_| Error::Corrupt)?;
                gated
                    .lock()
                    .map_err(|_| Error::Corrupt)?
                    .recv_timeout(Duration::from_secs(10))
                    .map_err(|_| Error::Corrupt)?;
            }
            let result = poll_state.poll_active_code_cancelled("main", &poll_token);
            if gate {
                poll_shared.stage.store(34, Order::SeqCst);
                sample_tx
                    .send(result.as_ref().ok().copied())
                    .map_err(|_| Error::Corrupt)?;
            }
            result
        });
    shared.stage.store(31, Order::SeqCst);
    let task = std::thread::spawn(move || {
        let _permit = permit;
        let _driver = driver;
        supervisor.execute_episode_with_schema(request, None, &mut journal, || {
            Ok(original_token.is_cancelled()
                || original_state.read_code(CodeOperation::CancelStatus, |store| {
                    store.flow_status("main")
                })? != FlowStatus::Running)
        })
    });
    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let cancel_seq = {
        let _guard = engine.state.store.lock().unwrap();
        shared.stage.store(33, Order::SeqCst);
        go_tx.send(()).unwrap();
        assert_eq!(
            sample_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            Some(false)
        );
        let snapshot = trace.snapshot();
        let busy: Vec<_> = snapshot
            .records
            .iter()
            .filter(|r| r.op == 5 && r.point == 33)
            .collect();
        assert_eq!(busy.len(), 1);
        let call = busy[0].call;
        let points: Vec<_> = snapshot
            .records
            .iter()
            .filter(|r| r.call == call)
            .map(|r| r.point)
            .collect();
        assert_eq!(points, [1, 33]);
        audit.busy = 1;
        shared.stage.store(35, Order::SeqCst);
        let seq = cancel_and_sequence(&db);
        shared.stage.store(36, Order::SeqCst);
        seq
    };
    let result = task.join().unwrap();
    assert!(matches!(result, Ok(Err(CodeError::Cancelled))));
    assert!(shared.all_ended());
    shared.stage.store(37, Order::SeqCst);
    cancelled(&Store::open(&db).unwrap(), cancel_seq, audit);
    assert_eq!(engine.code_slots.available_permits(), 1);
    audit.permit_available = 1;
    shared.stage.store(38, Order::SeqCst);
    engine.shutdown().await;
}

#[cfg(feature = "test-hooks")]
fn save_c_trace(config: &Config, shared: &Shared, finished: bool) -> u8 {
    struct Capped<W> {
        inner: W,
        bytes: usize,
    }
    impl<W: Write> Write for Capped<W> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > (16 * 1024 * 1024_usize).saturating_sub(self.bytes) {
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            let n = self.inner.write(bytes)?;
            self.bytes += n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }
    let trace = shared.c_trace.lock().unwrap();
    let Some(trace) = trace.as_ref() else {
        return 1;
    };
    let snapshot = trace.snapshot();
    let file = match std::fs::File::create(config.root.join("c-trace.json")) {
        Ok(f) => f,
        Err(_) => return 2,
    };
    let mut out = Capped {
        inner: file,
        bytes: 0,
    };
    let code = if serde_json::to_writer(&mut out, &snapshot).is_err() {
        3
    } else if out.flush().is_err() {
        4
    } else {
        0
    };
    let status = json!({"v":1,"code":code,"bytes":out.bytes,"attempted":snapshot.attempted,
        "records":snapshot.records.len(),"dropped":snapshot.dropped,"pending":snapshot.pending,
        "completed_fixture":u8::from(finished && shared.all_ended())});
    let encoded = match serde_json::to_vec(&status) {
        Ok(v) if v.len() <= 4096 => v,
        _ => return 5,
    };
    if std::fs::write(config.root.join("c-trace-status.json"), encoded).is_err() {
        return 6;
    }
    code
}

fn retain_c_numeric(config: &Config) -> bool {
    let result = (|| -> std::io::Result<()> {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(".verify-evidence/active-c");
        std::fs::create_dir_all(&directory)?;
        for (name, cap) in [
            ("c-trace.json", 16 * 1024 * 1024),
            ("c-trace-status.json", 4096),
            ("audit.json", 4096),
        ] {
            let path = config.root.join(name);
            if std::fs::metadata(&path)?.len() > cap {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let mut bytes = Vec::new();
            std::fs::File::open(path)?
                .take(cap + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > cap {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            std::fs::write(directory.join(name), bytes)?;
        }
        Ok(())
    })();
    result.is_ok()
}

fn preserve_c_failure(root: tempfile::TempDir, config: &Config) {
    use sha2::{Digest, Sha256};
    let kept = root.keep();
    // Private locator only; this directory is outside every CI upload allowlist.
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(".verify-evidence/active-c-private");
    let encoded = serde_json::to_vec(config).unwrap();
    assert!(encoded.len() <= 16384);
    let id = format!("{:x}", Sha256::digest(&encoded));
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(format!("{id}.json")), encoded).unwrap();
    assert!(kept.is_dir());
    eprintln!("ACTIVE_C_FAILURE_PRIVATE_ID {id}");
}

#[cfg(feature = "test-hooks")]
async fn engine_case(config: &Config, shared: Arc<Shared>, audit: &mut Audit) {
    use crate::{code::diagnostics::Trace, state::NodeStatus};
    if config.mode == 6 {
        composed_c(config, shared, audit).await;
        return;
    }
    let db = config.root.join("state.sqlite");
    let mut work = config.root.join("workspace");
    std::fs::create_dir(&work).unwrap();
    work = std::fs::canonicalize(work).unwrap();
    let trace = Trace::new(65536).unwrap();
    let observed = shared.clone();
    let observer: Observer = Arc::new(move |event| {
        if event.kind == "CodeWorkerOwned" {
            let id: WorkerIdentity =
                serde_json::from_value(event.payload["code_control"]["change"]["identity"].clone())
                    .map_err(|_| Error::Corrupt)?;
            observed.add(id);
        }
        if event.kind == "CodeEpisodeStarted" && event.flow_instance_id == "after" {
            observed.b_starts.fetch_add(1, Order::SeqCst);
            if !observed.all_ended() {
                observed.b_early.store(true, Order::SeqCst);
                return Err(Error::Corrupt);
            }
        }
        Ok(())
    });
    let engine = Arc::new(
        Engine::new(Store::open(&db).unwrap(), observer)
            .with_code_worker(&config.worker)
            .with_code_concurrency(1)
            .unwrap()
            .with_code_trace(trace.clone())
            .unwrap(),
    );
    let def = definition(
        &config.root,
        "main",
        if config.mode == 7 || config.mode == 8 {
            "return 7;"
        } else {
            LOOP
        },
    );
    engine.create("main", &def, &json!({}), &work).unwrap();
    let drive = {
        let e = engine.clone();
        tokio::spawn(async move { e.drive("main").await })
    };
    wait_marker(config);
    shared.stage.store(21, Order::SeqCst);
    match config.mode {
        6 => unreachable!("C is dispatched through the component fixture"),
        7 => {
            assert!(shared.all_ended());
            let seq = cancel_and_sequence(&db);
            release(config);
            assert_eq!(drive.await.unwrap().unwrap().status, FlowStatus::Cancelled);
            until(|| shared.all_ended() && engine.code_slots.available_permits() == 1);
            cancelled(&Store::open(&db).unwrap(), seq, audit);
        }
        8 => {
            let before = Store::open(&db).unwrap();
            let node = before.node("main:compute").unwrap();
            assert_eq!(node.status, NodeStatus::Succeeded);
            let envelope = crate::event::encode(&node.output_envelope.unwrap()).unwrap();
            let events = before.events(Some("main")).unwrap();
            let complete = events.iter().find(|e| e.kind == "NodeComplete").unwrap();
            let serialized = crate::event::encode(complete).unwrap();
            let seq = cancel_and_sequence(&db);
            assert!(seq > complete.seq);
            drop(before);
            release(config);
            let outcome = drive.await.unwrap().unwrap();
            assert_eq!(outcome.status, FlowStatus::Cancelled);
            until(|| shared.all_ended() && engine.code_slots.available_permits() == 1);
            let store = Store::open(&db).unwrap();
            store.verify_chain().unwrap();
            let after = store.node("main:compute").unwrap();
            assert_eq!(after.status, NodeStatus::Succeeded);
            assert_eq!(
                crate::event::encode(&after.output_envelope.unwrap()).unwrap(),
                envelope
            );
            assert_eq!(
                crate::event::encode(
                    store
                        .events(Some("main"))
                        .unwrap()
                        .iter()
                        .find(|e| e.kind == "NodeComplete")
                        .unwrap()
                )
                .unwrap(),
                serialized
            );
            assert!(
                !store
                    .events(Some("main"))
                    .unwrap()
                    .iter()
                    .any(|e| e.kind == "NodeCancelled")
            );
            let ledger = store.code_ledger("main:compute").unwrap().unwrap();
            assert!(ledger.sealed);
            audit.cancel_seq = seq;
            audit.terminal_seq = complete.seq;
            audit.spent = ledger.spent_ms;
            audit.remaining = ledger.available().unwrap();
            audit.episodes = ledger.episode_count;
        }
        9 => {
            assert_eq!(engine.code_slots.available_permits(), 0);
            assert!(!shared.all_ended());
            drive.abort();
            assert!(match drive.await {
                Err(e) => e.is_cancelled(),
                Ok(_) => false,
            });
            let next = definition(&config.root, "after", "return 9;");
            engine.create("after", &next, &json!({}), &work).unwrap();
            let other = {
                let e = engine.clone();
                tokio::spawn(async move { e.drive("after").await })
            };
            assert_eq!(shared.b_starts.load(Order::SeqCst), 0);
            assert_eq!(engine.code_slots.available_permits(), 0);
            release(config);
            assert_eq!(other.await.unwrap().unwrap().status, FlowStatus::Succeeded);
            until(|| {
                let store = engine.state.store.lock().unwrap();
                store
                    .code_ledger("main:compute")
                    .unwrap()
                    .unwrap()
                    .episode
                    .is_none()
            });
            let store = Store::open(&db).unwrap();
            store.verify_chain().unwrap();
            let events = store.events(Some("main")).unwrap();
            assert!(!events.iter().any(|e| matches!(
                e.kind.as_str(),
                "CancelRequested" | "NodeCancelled" | "NodeComplete"
            )));
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "CodeEpisodeStarted")
                    .count(),
                1
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "CodeEpisodeRecovered")
                    .count(),
                1
            );
            let mut spent = 0;
            let mut unknown = Vec::<Slice>::new();
            let mut seq = 1;
            for event in &events {
                let c = &event.payload["code_control"]["change"];
                match event.kind.as_str() {
                    "CodeEpisodeStarted" => {
                        for v in c["slices"].as_array().unwrap() {
                            let s: Slice = serde_json::from_value(v.clone()).unwrap();
                            assert_eq!(s.seq, seq);
                            seq += 1;
                            unknown.push(s);
                        }
                    }
                    "CodeSliceReserved" => {
                        let s: Slice = serde_json::from_value(c["slice"].clone()).unwrap();
                        assert_eq!(s.seq, seq);
                        seq += 1;
                        unknown.push(s);
                    }
                    "CodeSliceSettled" => {
                        let s = unknown.remove(0);
                        assert_eq!(c["seq"], s.seq);
                        assert_eq!(c["milliseconds"], s.milliseconds);
                        spent += s.milliseconds;
                    }
                    "CodeEpisodeRecovered" => {
                        spent += unknown.iter().map(|s| s.milliseconds).sum::<u64>();
                        unknown.clear();
                        assert_eq!(c["decision"]["decision"], "retry");
                    }
                    _ => {}
                }
            }
            let ledger = store.code_ledger("main:compute").unwrap().unwrap();
            assert_eq!(ledger.limit_ms, LIMIT);
            assert_eq!(ledger.spent_ms, spent);
            assert_eq!(ledger.next_seq, seq);
            assert!(
                unknown.is_empty()
                    && ledger.owner.is_none()
                    && ledger.reserved.is_empty()
                    && !ledger.sealed
            );
            assert_eq!(ledger.episode_count, 1);
            assert_eq!(store.node("main:compute").unwrap().attempt, 1);
            assert_eq!(store.flow("main").unwrap().status, FlowStatus::Running);
            assert!(shared.b_starts.load(Order::SeqCst) > 0);
            assert!(!shared.b_early.load(Order::SeqCst));
            audit.spent = ledger.spent_ms;
            audit.remaining = ledger.available().unwrap();
            audit.episodes = 1;
        }
        _ => unreachable!(),
    }
    until(|| shared.all_ended() && engine.code_slots.available_permits() == 1);
    assert!(shared.all_ended());
    assert_eq!(engine.code_slots.available_permits(), 1);
    audit.permit_available = 1;
    engine.shutdown().await;
    shared.stage.store(22, Order::SeqCst);
}

#[test]
#[ignore = "exactly selected owned subprocess lifecycle actor"]
fn lifecycle_actor_entry() {
    assert_eq!(
        std::env::var_os(MARKER).as_deref(),
        Some(std::ffi::OsStr::new("1"))
    );
    std::panic::set_hook(Box::new(|_| eprintln!("active_lifecycle_actor_panic 1")));
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(16385)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 16384);
    let config: Config = serde_json::from_slice(&bytes).unwrap();
    let shared = Arc::new(Shared::default());
    let mut audit = Audit {
        mode: config.mode,
        ..Default::default()
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if config.mode <= 5 {
            standalone(&config, shared.clone(), &mut audit);
        } else if config.mode == 10 {
            default_callback_lifecycle_only(&config, shared.clone(), &mut audit);
        } else {
            #[cfg(feature = "test-hooks")]
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap()
                .block_on(engine_case(&config, shared.clone(), &mut audit));
            #[cfg(not(feature = "test-hooks"))]
            panic!("test-hooks required");
        }
    }));
    #[cfg(feature = "test-hooks")]
    let trace_code = if config.mode == 6 {
        save_c_trace(&config, &shared, result.is_ok())
    } else {
        0
    };
    #[cfg(not(feature = "test-hooks"))]
    let trace_code = 0;
    shared.fill(&mut audit);
    audit.ok = u8::from(result.is_ok() && trace_code == 0);
    let bytes = serde_json::to_vec(&audit).unwrap();
    assert!(bytes.len() <= 4096);
    std::fs::write(config.root.join("audit.json"), bytes).unwrap();
    assert!(result.is_ok(), "lifecycle actor machine failure");
    assert_eq!(trace_code, 0, "C numeric evidence publication failed");
}
struct OwnedActor {
    child: Child,
    reaped: bool,
}
impl Drop for OwnedActor {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let stop = Instant::now() + Duration::from_secs(2);
            while Instant::now() < stop {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    self.reaped = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}
fn run(mode: u8) {
    let worker = PathBuf::from(
        std::env::var_os(WORKER_KEY).expect("explicit paired worker test configuration required"),
    );
    assert!(worker.is_file(), "paired worker not a file");
    let root = tempfile::tempdir().unwrap();
    let config = Config {
        mode,
        root: root.path().to_path_buf(),
        worker,
    };
    let module = module_path!().split_once("::").unwrap().1;
    let actor = format!("{module}::lifecycle_actor_entry");
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            &actor,
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(MARKER, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if (7..=9).contains(&mode) {
        let boundary = match mode {
            9 => "code-payload-dispatched",
            7 => "code-success-reaped-before-close",
            8 => "code-success-close-postcommit",
            _ => unreachable!(),
        };
        command
            .env("ACPFLOW_TEST_PAUSE", format!("{boundary}:main:compute"))
            .env("ACPFLOW_TEST_MARKER", root.path().join("paused"))
            .env("ACPFLOW_TEST_RELEASE", root.path().join("release"));
    }
    let mut child = OwnedActor {
        child: command.spawn().unwrap(),
        reaped: false,
    };
    let bytes = serde_json::to_vec(&config).unwrap();
    assert!(bytes.len() <= 16384);
    child.child.stdin.take().unwrap().write_all(&bytes).unwrap();
    let stop = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.child.try_wait().unwrap() {
            child.reaped = true;
            break status;
        }
        assert!(Instant::now() < stop, "owned lifecycle actor timeout");
        std::thread::sleep(Duration::from_millis(5));
    };
    if mode == 6 && !status.success() {
        preserve_c_failure(root, &config);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(config.root.join("audit.json"))
        .expect("missing numeric actor report")
        .take(4097)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 4096);
    let audit: Audit = serde_json::from_slice(&bytes).unwrap();
    if mode == 6 {
        let mut trace = Vec::new();
        std::fs::File::open(config.root.join("c-trace-status.json"))
            .unwrap()
            .take(4097)
            .read_to_end(&mut trace)
            .unwrap();
        assert!(trace.len() <= 4096);
        let numeric: Value = serde_json::from_slice(&trace).unwrap();
        eprintln!("ACTIVE_C_TRACE {}", numeric);
    }
    eprintln!(
        "ACTIVE_LIFECYCLE {}",
        serde_json::to_string(&audit).unwrap()
    );
    let numeric_saved = mode != 6 || retain_c_numeric(&config);
    assert!(status.success(), "owned lifecycle actor failed");
    assert_eq!(audit.mode, mode);
    assert_eq!(audit.ok, 1);
    assert!(audit.owners > 0);
    assert_eq!(audit.owners, audit.reaped);
    assert!(numeric_saved, "C numeric evidence retention failed");
}
#[test]
fn actual_dispatched_gate_precedes_active_hook() {
    run(1);
}
#[test]
fn dispatched_error_reaps_without_active_poll_or_finish() {
    run(2);
}
#[test]
fn final_original_cancel_occurs_after_precise_reap() {
    run(3);
}
#[test]
fn final_original_storage_error_is_not_a_result_or_refund() {
    run(4);
}
#[test]
#[ignore = "CI-Q-WIN-06: finite VM success requires native Grant progress; mandatory callback/retirement checks remain enabled"]
fn default_real_worker_keeps_live_original_callback() {
    run(5);
}
#[cfg(feature = "test-hooks")]
#[test]
fn busy_sample_then_durable_cancel_never_authorizes_more() {
    run(6);
}
#[cfg(feature = "test-hooks")]
#[test]
fn cancel_commit_before_success_close_wins() {
    run(7);
}
#[cfg(feature = "test-hooks")]
#[test]
fn success_commit_before_cancel_is_not_rewritten() {
    run(8);
}
#[cfg(feature = "test-hooks")]
#[test]
fn abandoned_driver_reaps_before_next_slot_and_consumes_unknown_credit() {
    run(9);
}

#[test]
fn default_original_callback_liveness_and_owned_close() {
    run(10);
}

#[test]
fn independent_default_lifecycle_refuses_an_unowned_unexecutable_worker() {
    // Invoke the exact actor independently, without the positive run helper or
    // a real worker. A missing lifecycle must never become a timeout pass.
    let directory = tempfile::tempdir().unwrap();
    let unusable = directory.path().join("empty-worker.exe");
    std::fs::write(&unusable, []).unwrap();
    let config = Config {
        mode: 10,
        root: directory.path().to_path_buf(),
        worker: unusable,
    };
    let module = module_path!().split_once("::").unwrap().1;
    let selected = format!("{module}::lifecycle_actor_entry");
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &selected, "--ignored", "--test-threads=1"])
        .env(MARKER, "1")
        .env_remove("ACPFLOW_TEST_PAUSE")
        .env_remove("ACPFLOW_TEST_MARKER")
        .env_remove("ACPFLOW_TEST_RELEASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    struct IndependentChild {
        child: Child,
        waited: bool,
    }
    impl Drop for IndependentChild {
        fn drop(&mut self) {
            if !self.waited {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
    let mut child = IndependentChild {
        child,
        waited: false,
    };
    child
        .child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&config).unwrap())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.child.try_wait().unwrap() {
            child.waited = true;
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "independent negative actor timeout"
        );
        std::thread::yield_now();
    };
    assert!(!status.success(), "unowned lifecycle was falsely accepted");
    let bytes = std::fs::read(directory.path().join("audit.json")).unwrap();
    assert!(bytes.len() <= 4096);
    let audit: Audit = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(audit.mode, 10);
    assert_eq!(audit.ok, 0);
    assert_eq!(audit.stage, 101, "exact lifecycle guard must reject");
    assert_eq!((audit.owners, audit.reaped), (0, 0));
    assert_eq!(audit.active_calls, 0);
}
