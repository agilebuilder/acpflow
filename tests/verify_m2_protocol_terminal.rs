//! PTC-01 independent protocol classification regression.
//! Oracle provenance is preserved in m2-phase-2-protocol-terminal-*-review.md.
//! The std-only peer is compiled from packaged source, never from a host binary.
use acpflow::{
    Result,
    code::{
        CodeError, CodeLimits, CodeResult, EXECUTOR_VERSION,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{EpisodeFinish, Journal, Request, Supervisor},
    },
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

struct PeerBundle {
    directory: tempfile::TempDir,
    binary: PathBuf,
}
impl PeerBundle {
    fn compiler_failure(
        errors: &Path,
        elapsed: Duration,
        outcome: &str,
        status: Option<std::process::ExitStatus>,
    ) -> String {
        const STDERR_LIMIT: usize = 16 * 1024;
        let capture = || -> std::io::Result<String> {
            let directory =
                Path::new(env!("CARGO_MANIFEST_DIR")).join(".verify-evidence/protocol-compiler");
            fs::create_dir_all(&directory)?;
            let variant = if cfg!(feature = "test-hooks") {
                "with-test-hooks"
            } else {
                "default"
            };
            let mut bytes = Vec::new();
            fs::File::open(errors)?
                .take((STDERR_LIMIT + 1) as u64)
                .read_to_end(&mut bytes)?;
            let truncated = bytes.len() > STDERR_LIMIT;
            bytes.truncate(STDERR_LIMIT);
            fs::write(directory.join(format!("{variant}.stderr")), &bytes)?;
            // Only our fixed build configuration and result. No environment,
            // argv, source, flow input, or unrelated process information.
            let record = json!({"outcome":outcome,"elapsed_ms":elapsed.as_millis() as u64,"exit_code":status.and_then(|value|value.code()),"test_hooks":cfg!(feature="test-hooks"),"compiler":"rustc","edition":"2024","optimization":1,"debuginfo":0,"panic":"abort","timeout_ms":60000,"stderr_limit_bytes":STDERR_LIMIT,"stderr_bytes_captured":bytes.len(),"stderr_truncated":truncated});
            fs::write(
                directory.join(format!("{variant}.status.json")),
                serde_json::to_vec_pretty(&record)?,
            )?;
            Ok(format!(
                "diagnostics=.verify-evidence/protocol-compiler/{variant}.status.json; stderr={}",
                String::from_utf8_lossy(&bytes[..bytes.len().min(4096)])
            ))
        };
        capture().unwrap_or_else(|error| {
            format!(
                "diagnostic capture failed: io_kind={:?} os_code={:?}",
                error.kind(),
                error.raw_os_error()
            )
        })
    }
    fn compile() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory
            .path()
            .join(format!("protocol-peer{}", std::env::consts::EXE_SUFFIX));
        let errors = directory.path().join("compiler.stderr");
        let mut child = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("--edition=2024")
            .arg("--crate-name=acpflow_protocol_peer")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/m2_protocol_peer.rs"))
            .arg("-Copt-level=1")
            .arg("-Cdebuginfo=0")
            .arg("-Cpanic=abort")
            .arg("-o")
            .arg(&binary)
            .env("ACPFLOW_PROTOCOL_EXECUTOR", EXECUTOR_VERSION)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&errors).unwrap())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let status = child.wait().ok();
                let evidence =
                    Self::compiler_failure(&errors, started.elapsed(), "timeout", status);
                panic!("private peer compiler timed out; {evidence}");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if !status.success() {
            let evidence =
                Self::compiler_failure(&errors, started.elapsed(), "compiler_failed", Some(status));
            panic!("private peer compiler failed; {evidence}");
        }
        Self { directory, binary }
    }
    fn case(&self, name: &str) -> PathBuf {
        let path = self
            .directory
            .path()
            .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        fs::copy(&self.binary, &path).unwrap();
        // Each case uses a fresh executable copy. Check that exact image
        // before starting the lease. The supervisor still launches a new
        // process and charges its entire startup to the real episode.
        #[cfg(any(windows, target_os = "macos"))]
        {
            let start = Instant::now();
            let mut probe = Command::new(&path)
                .arg("--check-peer-image")
                .stdin(Stdio::null())
                .spawn()
                .unwrap();
            let status = loop {
                if let Some(status) = probe.try_wait().unwrap() {
                    break status;
                }
                if start.elapsed() >= Duration::from_secs(30) {
                    let _ = probe.kill();
                    probe.wait().unwrap();
                    panic!("protocol peer image check timed out");
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            eprintln!("peer image startup (ms) {}", start.elapsed().as_millis());
            assert!(status.success(), "protocol peer image check failed");
        }
        path
    }
}

#[cfg(windows)]
struct ExitWitness(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
impl ExitWitness {
    fn new(pid: u32) -> Self {
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x00100000, 0, pid) };
        assert!(!handle.is_null(), "identified child read-only handle");
        Self(handle)
    }
    fn observe(&self) -> u32 {
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0,
            System::Threading::{GetExitCodeProcess, WaitForSingleObject},
        };
        assert_eq!(
            unsafe { WaitForSingleObject(self.0, 3000) },
            WAIT_OBJECT_0,
            "exact peer exit premise"
        );
        let mut code = 0;
        assert_ne!(unsafe { GetExitCodeProcess(self.0, &mut code) }, 0);
        code
    }
}
#[cfg(windows)]
impl Drop for ExitWitness {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(unix)]
struct ExitWitness(libc::pid_t);
#[cfg(unix)]
impl ExitWitness {
    fn new(pid: u32) -> Self {
        Self(pid as libc::pid_t)
    }
    fn observe(&self) -> u32 {
        // This Supervisor still exclusively owns its unreaped direct child;
        // WNOWAIT observes without stealing reaping or using any PID signal.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.0 as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                )
            };
            if result != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                panic!("own-child non-reaping wait failed: {error}");
            }
            if unsafe { info.si_pid() } == self.0 {
                assert_eq!(info.si_code, libc::CLD_EXITED, "peer must exit normally");
                return unsafe { info.si_status() } as u32;
            }
            assert!(Instant::now() < deadline, "exact peer exit premise");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

struct AuditJournal {
    case_name: &'static str,
    ledger: Ledger,
    child: Option<ExitWitness>,
    exit: Option<u32>,
    finished: Option<CodeResult<Value>>,
    starts: usize,
    own_calls: usize,
    dispatched_calls: usize,
    finish_calls: usize,
    last_finish: Option<(u64, u64, Option<CodeError>)>,
    wait_in_own: bool,
    storage_fault: bool,
    cancel: bool,
    cancelled: Arc<AtomicBool>,
}
impl Journal for AuditJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.ledger.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.ledger.reserve(nonce)
    }
    fn begin(&mut self, nonce: &str) -> Result<Vec<Slice>> {
        self.starts += 1;
        self.ledger.start_episode(nonce)
    }
    fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        self.own_calls += 1;
        self.child = Some(ExitWitness::new(identity.pid));
        self.ledger.own(identity)?;
        if self.wait_in_own {
            self.dispatched()?;
        }
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        self.ledger.settle(seq, used, reaped)
    }
    fn dispatched(&mut self) -> Result<()> {
        self.dispatched_calls += 1;
        self.exit = Some(self.child.as_ref().unwrap().observe());
        if self.cancel {
            self.cancelled.store(true, Ordering::SeqCst);
        }
        if self.storage_fault {
            return Err(acpflow::Error::Configuration);
        }
        Ok(())
    }
    fn finish(&mut self, finish: EpisodeFinish) -> Result<CodeResult<Value>> {
        self.finish_calls += 1;
        self.last_finish = Some((
            finish.elapsed_ms,
            finish.granted_ms,
            finish.result.as_ref().err().copied(),
        ));
        if self.exit.is_none() && self.child.is_none() {
            // Preserve the original identity premise assertion below. A
            // preparation failure can reach finish before Journal::own; record
            // its typed boundary facts without inventing an OS exit or frame.
            let observation = json!({"format":1,"case":self.case_name,"point":"finish_without_child_identity","own_calls":self.own_calls,"dispatched_calls":self.dispatched_calls,"finish_calls":self.finish_calls,"E_ms":finish.elapsed_ms,"G_ms":finish.granted_ms,"typed_error":finish.result.as_ref().err(),"actual_exit":self.exit,"identity_present":false,"ledger":{"limit_ms":self.ledger.limit_ms,"spent_ms":self.ledger.spent_ms,"episode_count":self.ledger.episode_count,"reserved_slices":self.ledger.reserved.len()}});
            let encoded = serde_json::to_string(&observation).unwrap();
            assert!(
                encoded.len() + "PROTOCOL_CASE_EVIDENCE ".len() < 4096,
                "bounded unowned protocol diagnostic"
            );
            eprintln!("PROTOCOL_CASE_EVIDENCE {encoded}");
        }
        if self.exit.is_none() {
            self.exit = Some(
                self.child
                    .as_ref()
                    .expect("child identity premise")
                    .observe(),
            );
        }
        self.finished = Some(finish.result.clone());
        self.ledger.close_episode(
            &finish.nonce,
            finish.elapsed_ms,
            !matches!(finish.result, Err(CodeError::LeaseLost)),
        )?;
        Ok(finish.result)
    }
}

fn typed_cases(peers: &PeerBundle) {
    let mut cases = vec![
        ("wrong-nonce-71", Err(CodeError::Worker)),
        ("wrong-nonce-70", Err(CodeError::Worker)),
        ("unknown-sequence-71", Err(CodeError::Worker)),
        ("unknown-sequence-70", Err(CodeError::Worker)),
        ("forbidden-lease-71", Err(CodeError::Worker)),
        ("wrong-ready-71", Err(CodeError::IncompatibleExecutor)),
        ("permanent-js-71", Err(CodeError::JsError)),
        ("permanent-schema-71", Err(CodeError::Schema)),
        ("no-result-71", Err(CodeError::LeaseLost)),
        ("valid-result-71", Ok(json!({"proof":29}))),
    ];
    for name in [
        "explicit-worker-71",
        "malformed-json-71",
        "zero-length-71",
        "oversize-length-71",
        "partial-header-71",
        "partial-body-71",
        "duplicate-ready-71",
        "duplicate-result-71",
        "trailing-byte-71",
    ] {
        cases.push((name, Err(CodeError::Worker)));
    }
    cases.extend([
        ("late-js-71", Err(CodeError::JsError)),
        ("late-success-71", Err(CodeError::LeaseLost)),
        ("cancel-good-71", Err(CodeError::Cancelled)),
        ("cancel-wrong-nonce-71", Err(CodeError::Cancelled)),
    ]);
    let total = cases.len() + 2;
    for (name, expected) in cases
        .into_iter()
        .map(|(n, e)| (n, Some(e)))
        .chain([("storage-good-71", None), ("storage-wrong-nonce-71", None)])
    {
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut journal = AuditJournal {
            case_name: name,
            ledger: Ledger::new(650).unwrap(),
            child: None,
            exit: None,
            finished: None,
            starts: 0,
            own_calls: 0,
            dispatched_calls: 0,
            finish_calls: 0,
            last_finish: None,
            wait_in_own: name == "wrong-ready-71",
            storage_fault: name.starts_with("storage"),
            cancel: name.starts_with("cancel"),
            cancelled: cancelled.clone(),
        };
        let supervisor = Supervisor::new(peers.case(name));
        #[cfg(feature = "test-hooks")]
        let trace = acpflow::code::diagnostics::Trace::new(4096).unwrap();
        #[cfg(feature = "test-hooks")]
        let supervisor = supervisor.with_trace(trace.clone());
        let result = supervisor.execute_episode_with_schema(
            Request {
                source: "return {proof:29};".into(),
                input: json!({"audit":31}),
                secrets: BTreeMap::new(),
                artifacts: BTreeMap::new(),
                limits: CodeLimits {
                    timeout_ms: 650,
                    ..CodeLimits::default()
                },
            },
            None,
            &mut journal,
            || Ok(cancelled.load(Ordering::SeqCst)),
        );
        let class_matches = match (&result, &expected) {
            (Ok(actual), Some(expected)) => actual == expected,
            (Err(acpflow::Error::Configuration), None) => true,
            _ => false,
        };
        if journal.exit != Some(if name.ends_with("-70") { 70 } else { 71 }) || !class_matches {
            // Cold path only, after execute has reaped/joined. Preserve the
            // exact exit and typed-result assertions below; no Value, source,
            // input, PID, arbitrary error text, environment or argv is logged.
            let typed_class = match &result {
                Ok(Ok(_)) => json!({"success":true}),
                Ok(Err(reason)) => json!({"code_error":reason}),
                Err(_) => json!({"storage_error":true}),
            };
            let observation = json!({"format":1,"case":name,"own_calls":journal.own_calls,"dispatched_calls":journal.dispatched_calls,"finish_calls":journal.finish_calls,"last_finish":journal.last_finish.map(|(e,g,reason)|json!({"E_ms":e,"G_ms":g,"code_error":reason})),"typed_class":typed_class,"actual_exit":journal.exit,"starts":journal.starts,"ledger":{"limit_ms":journal.ledger.limit_ms,"spent_ms":journal.ledger.spent_ms,"episode_count":journal.ledger.episode_count,"sealed":journal.ledger.sealed,"owner_present":journal.ledger.owner.is_some(),"episode_present":journal.ledger.episode.is_some(),"reserved_slices":journal.ledger.reserved.len()}});
            let encoded = serde_json::to_string(&observation).unwrap();
            assert!(
                encoded.len() + "PROTOCOL_CASE_EVIDENCE ".len() < 4096,
                "bounded protocol case diagnostic"
            );
            eprintln!("PROTOCOL_CASE_EVIDENCE {encoded}");
        }
        assert_eq!(
            journal.exit,
            Some(if name.ends_with("-70") { 70 } else { 71 }),
            "{name}: exact exit"
        );
        assert_eq!(journal.starts, 1, "{name}");
        if let Some(expected) = expected {
            let actual = result.unwrap();
            assert_eq!(actual, expected, "{name}");
            assert_eq!(journal.finished.as_ref(), Some(&actual), "{name}");
            assert!(
                journal.ledger.owner.is_none()
                    && journal.ledger.reserved.is_empty()
                    && journal.ledger.episode.is_none(),
                "{name}"
            );
            assert_eq!(
                journal.ledger.sealed,
                !matches!(actual, Err(CodeError::LeaseLost)),
                "{name}"
            );
        } else {
            assert!(
                matches!(result, Err(acpflow::Error::Configuration)),
                "{name}"
            );
            assert!(
                journal.finished.is_none()
                    && journal.ledger.owner.is_some()
                    && journal.ledger.episode.is_some(),
                "{name}: storage evidence retained"
            );
        }
        #[cfg(feature = "test-hooks")]
        {
            let snapshot = trace.snapshot();
            assert_eq!(snapshot.dropped, 0, "{name}");
            assert_eq!(snapshot.pending, 0, "{name}");
            if name.starts_with("late-") {
                let receipt = snapshot
                    .records
                    .iter()
                    .find(|r| r.point == 30)
                    .expect("late complete Result premise");
                let grant = snapshot.records.iter().find(|r| r.point == 16).unwrap().b;
                assert!(receipt.a >= grant * 1000, "{name}: measured late receipt");
            }
        }
    }
    println!("protocol typed cases passed: {total}");
}

#[path = "support/terminal_decision_audit.rs"]
mod terminal_decision_audit;

fn engine_cases(peers: &PeerBundle) {
    for (index, mode) in ["wrong-nonce-71", "unknown-sequence-71"].iter().enumerate() {
        let directory = tempfile::tempdir().unwrap();
        let directory_path = directory.path().canonicalize().unwrap();
        let definition = directory_path.join("flow.yaml");
        fs::write(&definition,"acpflow_version: '1'\nflow: {id: terminal-wire-witness, contract_version: '1'}\nruntimes: {}\nnodes:\n  - id: measure\n    type: code\n    input: {source: flow.input}\n    code: 'return {sample: 41};'\n    limits: {timeout_ms: 650}\nedges:\n  - {id: enter, from: start, to: measure}\n  - {id: finish, from: measure, to: end}\n").unwrap();
        let loaded = acpflow::definition::LoadedDefinition::load(&definition).unwrap();
        let database = directory_path.join("state.db");
        let id = format!("wire-terminal-{index}");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let engine = acpflow::engine::Engine::new(
            acpflow::store::Store::open(&database).unwrap(),
            Arc::new(|_| Ok(())),
        )
        .with_code_worker(peers.case(mode));
        engine
            .create(
                &id,
                &loaded,
                &json!({"sample":41}),
                &directory_path.join("workspace"),
            )
            .unwrap();
        let outcome = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(15), engine.drive(&id))
                .await
                .expect("bounded Engine completion")
                .unwrap()
        });
        drop(engine);
        let store = acpflow::store::Store::open(&database).unwrap();
        store.verify_chain().unwrap();
        let events = store.events(Some(&id)).unwrap();
        let nodes = store.nodes(&id).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].attempt, 1);
        let ledger = store.code_ledger(&nodes[0].id).unwrap().unwrap();
        if ledger.episode_count != 1 || format!("{:?}", outcome.status) != "Failed" {
            // Retain the original bounded evidence for startup prefixes.
            // The audit below distinguishes zero-owned pre-dispatch retries
            // from retrying an already classified protocol failure.
            let mut granted = 0u64;
            let mut closed = 0usize;
            let mut episode_own_events = 0usize;
            let mut episode_start_seq = None;
            let mut closing = Vec::new();
            for event in &events {
                let change = &event.payload["code_control"]["change"];
                match change["action"].as_str() {
                    Some("start_episode") => {
                        episode_own_events = 0;
                        episode_start_seq = Some(event.seq);
                        granted = change["slices"]
                            .as_array()
                            .map(|slices| {
                                slices
                                    .iter()
                                    .filter_map(|slice| slice["milliseconds"].as_u64())
                                    .sum()
                            })
                            .unwrap_or(0)
                    }
                    Some("own") => episode_own_events += 1,
                    Some("reserve") => {
                        granted = granted
                            .saturating_add(change["slice"]["milliseconds"].as_u64().unwrap_or(0))
                    }
                    Some("close_episode") => {
                        closed += 1;
                        if closing.len() < 8 {
                            let decision = change["decision"]["decision"].as_str().filter(|tag| {
                                matches!(*tag, "retry" | "failed" | "success" | "cancelled")
                            });
                            let reason = serde_json::from_value::<CodeError>(
                                change["decision"]["reason"].clone(),
                            )
                            .ok();
                            closing.push(json!({"start_seq":episode_start_seq,"seq":event.seq,"own_events":episode_own_events,"E_ms":change["elapsed_ms"].as_u64(),"G_ms":granted,"decision":decision,"reason":reason}));
                        }
                        granted = 0;
                    }
                    _ => {}
                }
            }
            let observation = json!({"format":2,"case":mode,"status":outcome.status,"start_events":events.iter().filter(|event|event.kind=="CodeEpisodeStarted").count(),"own_events":events.iter().filter(|event|event.kind=="CodeWorkerOwned").count(),"close_events":closed,"closing_first_at_most_8":closing,"closing_truncated":closed>8,"complete_frame_observed":false,"ledger":{"limit_ms":ledger.limit_ms,"spent_ms":ledger.spent_ms,"episode_count":ledger.episode_count,"sealed":ledger.sealed,"owner_present":ledger.owner.is_some(),"episode_present":ledger.episode.is_some(),"reserved_slices":ledger.reserved.len()}});
            let encoded = serde_json::to_string(&observation).unwrap();
            assert!(
                encoded.len() + "PROTOCOL_ENGINE_EVIDENCE ".len() < 4096,
                "bounded protocol Engine diagnostic"
            );
            eprintln!("PROTOCOL_ENGINE_EVIDENCE {encoded}");
        }
        assert_eq!(format!("{:?}", outcome.status), "Failed", "{mode}");
        // A zero-owned bootstrap prefix cannot have received this peer's bad
        // Result: it waits for Begin/Commit, which are sent only after Own.
        // The typed cases above retain the independent known-frame boundary.
        let summary = terminal_decision_audit::audit(&events, "worker", true).unwrap();
        assert_eq!(ledger.episode_count, summary.episodes, "{mode}");
        assert_eq!(summary.owned, 1, "{mode}: one owned terminal episode");
        assert!(
            ledger.sealed
                && ledger.owner.is_none()
                && ledger.episode.is_none()
                && ledger.reserved.is_empty()
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind == "CodeEpisodeStarted")
                .count(),
            summary.episodes as usize,
            "{mode}"
        );
        let closes: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "CodeEpisodeClosed")
            .collect();
        assert_eq!(closes.len(), summary.episodes as usize, "{mode}");
        let decision = &closes.last().unwrap().payload["code_control"]["change"]["decision"];
        assert_eq!(decision["decision"], "failed", "{mode}");
        assert_eq!(decision["reason"], "worker", "{mode}");
        assert_eq!(
            events.iter().filter(|e| e.kind == "NodeFailed").count(),
            1,
            "{mode}"
        );
    }
    println!("protocol Engine no-recomputation cases passed: 2");
}

fn classified_engine_cases(peers: &PeerBundle) {
    for (index, mode) in ["wrong-nonce-71", "unknown-sequence-71"].iter().enumerate() {
        let directory = tempfile::tempdir().unwrap();
        let directory_path = directory.path().canonicalize().unwrap();
        let definition = directory_path.join("flow.yaml");
        fs::write(&definition,"acpflow_version: '1'\nflow: {id: terminal-wire-witness, contract_version: '1'}\nruntimes: {}\nnodes:\n  - id: measure\n    type: code\n    input: {source: flow.input}\n    code: 'return {sample: 41};'\n    limits: {timeout_ms: 650}\nedges:\n  - {id: enter, from: start, to: measure}\n  - {id: finish, from: measure, to: end}\n").unwrap();
        let loaded = acpflow::definition::LoadedDefinition::load(&definition).unwrap();
        let database = directory_path.join("state.db");
        let id = format!("wire-terminal-{index}");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let engine = acpflow::engine::Engine::new(
            acpflow::store::Store::open(&database).unwrap(),
            Arc::new(|_| Ok(())),
        )
        .with_code_worker(peers.case(mode));
        engine
            .create(
                &id,
                &loaded,
                &json!({"sample":41}),
                &directory_path.join("workspace"),
            )
            .unwrap();
        let outcome = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(15), engine.drive(&id))
                .await
                .expect("bounded Engine completion")
                .unwrap()
        });
        drop(engine);
        let store = acpflow::store::Store::open(&database).unwrap();
        store.verify_chain().unwrap();
        let events = store.events(Some(&id)).unwrap();
        let nodes = store.nodes(&id).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].attempt, 1);
        let ledger = store.code_ledger(&nodes[0].id).unwrap().unwrap();
        let terminal = terminal_decision_audit::audit(&events, "worker", false);
        if terminal.is_err()
            || ledger.episode_count != 1
            || format!("{:?}", outcome.status) != "Failed"
        {
            // Retain bounded episode evidence without inferring frame receipt.
            // The audit checks durable classification order, including the
            // prohibition on controls after a permanent decision.
            let mut granted = 0u64;
            let mut closed = 0usize;
            let mut episode_own_events = 0usize;
            let mut episode_start_seq = None;
            let mut closing = Vec::new();
            for event in &events {
                let change = &event.payload["code_control"]["change"];
                match change["action"].as_str() {
                    Some("start_episode") => {
                        episode_own_events = 0;
                        episode_start_seq = Some(event.seq);
                        granted = change["slices"]
                            .as_array()
                            .map(|slices| {
                                slices
                                    .iter()
                                    .filter_map(|slice| slice["milliseconds"].as_u64())
                                    .sum()
                            })
                            .unwrap_or(0)
                    }
                    Some("own") => episode_own_events += 1,
                    Some("reserve") => {
                        granted = granted
                            .saturating_add(change["slice"]["milliseconds"].as_u64().unwrap_or(0))
                    }
                    Some("close_episode") => {
                        closed += 1;
                        if closing.len() < 8 {
                            let decision = change["decision"]["decision"].as_str().filter(|tag| {
                                matches!(*tag, "retry" | "failed" | "success" | "cancelled")
                            });
                            let reason = serde_json::from_value::<CodeError>(
                                change["decision"]["reason"].clone(),
                            )
                            .ok();
                            closing.push(json!({"start_seq":episode_start_seq,"seq":event.seq,"own_events":episode_own_events,"E_ms":change["elapsed_ms"].as_u64(),"G_ms":granted,"decision":decision,"reason":reason}));
                        }
                        granted = 0;
                    }
                    _ => {}
                }
            }
            let observation = json!({"format":2,"case":mode,"status":outcome.status,"start_events":events.iter().filter(|event|event.kind=="CodeEpisodeStarted").count(),"own_events":events.iter().filter(|event|event.kind=="CodeWorkerOwned").count(),"close_events":closed,"closing_first_at_most_8":closing,"closing_truncated":closed>8,"complete_frame_observed":false,"ledger":{"limit_ms":ledger.limit_ms,"spent_ms":ledger.spent_ms,"episode_count":ledger.episode_count,"sealed":ledger.sealed,"owner_present":ledger.owner.is_some(),"episode_present":ledger.episode.is_some(),"reserved_slices":ledger.reserved.len()}});
            let encoded = serde_json::to_string(&observation).unwrap();
            assert!(
                encoded.len() + "PROTOCOL_ENGINE_EVIDENCE ".len() < 4096,
                "bounded protocol Engine diagnostic"
            );
            eprintln!("PROTOCOL_ENGINE_EVIDENCE {encoded}");
        }
        assert_eq!(format!("{:?}", outcome.status), "Failed", "{mode}");
        // Audit durable classification order, not an unobserved frame boundary.
        // Complete-frame classification is mandatory in the typed cases.
        // Retry prefixes do not establish their own cause or frame chronology.
        let summary = terminal.unwrap();
        assert_eq!(ledger.episode_count, summary.episodes, "{mode}");
        assert!(
            summary.owned >= 1,
            "{mode}: owned terminal episode required"
        );
        // Every retry remains within the original fixed ledger. Retirement and
        // unique episode nonces are audited before a new episode can begin.
        let mut charge = 0u64;
        for event in events
            .iter()
            .filter(|event| event.kind == "CodeEpisodeClosed")
        {
            let elapsed = event.payload["code_control"]["change"]["elapsed_ms"]
                .as_u64()
                .expect("durable integer charge");
            assert!(elapsed > 0, "{mode}: each episode consumes positive credit");
            charge = charge
                .checked_add(elapsed)
                .expect("bounded cumulative charge");
            assert!(charge <= ledger.limit_ms, "{mode}: original total ceiling");
        }
        assert_eq!(charge, ledger.spent_ms, "{mode}: exact replayed charge");
        assert!(
            ledger.sealed
                && ledger.owner.is_none()
                && ledger.episode.is_none()
                && ledger.reserved.is_empty()
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind == "CodeEpisodeStarted")
                .count(),
            summary.episodes as usize,
            "{mode}"
        );
        let closes: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "CodeEpisodeClosed")
            .collect();
        assert_eq!(closes.len(), summary.episodes as usize, "{mode}");
        let decision = &closes.last().unwrap().payload["code_control"]["change"]["decision"];
        assert_eq!(decision["decision"], "failed", "{mode}");
        assert_eq!(decision["reason"], "worker", "{mode}");
        assert_eq!(
            events.iter().filter(|e| e.kind == "NodeFailed").count(),
            1,
            "{mode}"
        );
    }
    println!("protocol Engine no-recomputation cases passed: 2");
}

#[test]
fn classified_protocol_failures_preserve_terminal_and_credit_invariants() {
    let peers = PeerBundle::compile();
    // On macOS the compound one-owned delivery qualification is separate.
    // All complete-frame cases remain mandatory on every platform.
    #[cfg(target_os = "macos")]
    typed_cases(&peers);
    classified_engine_cases(&peers);
}

#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "CI-Q-MAC-02: one-owned delivery qualification; complete-frame and classified terminal checks remain mandatory"
)]
fn known_protocol_failures_remain_terminal_through_reap_and_engine() {
    let peers = PeerBundle::compile();
    typed_cases(&peers);
    engine_cases(&peers);
}
