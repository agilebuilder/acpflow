//! Independent real Engine/Store live-recomputation and freezing probes.
//! B-contract lease retries, permanent decisions and confirmed-close accounting.
#[path = "support/legacy_schema7.rs"]
mod legacy_schema7;
use acpflow::{
    code::{CodeError, CodeResult, SecretProvider, ledger::WorkerIdentity},
    definition::LoadedDefinition,
    engine::Engine,
    event::Event,
    state::FlowStatus,
    store::{Store, node_instance_id},
};
use serde_json::{Value, json};
#[path = "support/independent_recompute_evidence.rs"]
mod exhaustion_evidence;
#[path = "support/terminal_decision_audit.rs"]
mod terminal_decision_audit;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

#[derive(Clone, Copy)]
enum Gap {
    None,
    First,
    Every,
}
struct Seen {
    events: Vec<Event>,
    owners: usize,
    active: Option<WorkerIdentity>,
    nonces: BTreeSet<String>,
    close_observations: Vec<Value>,
    #[cfg(windows)]
    handle: Option<std::os::windows::io::OwnedHandle>,
}
impl Seen {
    fn new() -> Self {
        Self {
            events: vec![],
            owners: 0,
            active: None,
            nonces: BTreeSet::new(),
            close_observations: vec![],
            #[cfg(windows)]
            handle: None,
        }
    }
    fn ended(&self) {
        if let Some(identity) = &self.active {
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                assert_eq!(
                    unsafe {
                        windows_sys::Win32::System::Threading::WaitForSingleObject(
                            self.handle.as_ref().unwrap().as_raw_handle(),
                            0,
                        )
                    },
                    0,
                    "old worker not reaped before close/new episode"
                );
            }
            #[cfg(target_os = "linux")]
            if let Ok(stat) = fs::read_to_string(format!("/proc/{}/stat", identity.pid)) {
                let start = stat
                    .rsplit_once(") ")
                    .unwrap()
                    .1
                    .split_whitespace()
                    .nth(19)
                    .unwrap();
                assert!(
                    !identity.creation.ends_with(&format!(":{start}")),
                    "old process still present"
                );
            }
            #[cfg(target_os = "macos")]
            {
                // No public process handle is retained on Darwin. Absence of
                // this PID proves the observed child is gone; PID reuse or a
                // permission error fails conservatively instead of asserting
                // identity-specific reaping from the event stream alone.
                assert!(identity.pid > 0 && identity.pid <= i32::MAX as u32);
                let result = unsafe { libc::kill(identity.pid as libc::pid_t, 0) };
                let error = std::io::Error::last_os_error();
                assert!(
                    result == -1 && error.raw_os_error() == Some(libc::ESRCH),
                    "old worker PID remains present or absence cannot be proved"
                );
            }
            #[cfg(windows)]
            let _ = identity;
        }
    }
    fn event(&mut self, event: &Event, gap: Gap) {
        if event.kind == "CodeEpisodeStarted" {
            assert!(self.active.is_none(), "new episode before old close");
        }
        if event.kind == "CodeWorkerOwned" {
            assert!(self.active.is_none());
            let identity: WorkerIdentity =
                serde_json::from_value(event.payload["code_control"]["change"]["identity"].clone())
                    .unwrap();
            assert!(self.nonces.insert(identity.nonce.clone()));
            #[cfg(windows)]
            {
                use std::os::windows::io::FromRawHandle;
                use windows_sys::Win32::{Foundation::FILETIME, System::Threading::*};
                let raw = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        identity.pid,
                    )
                };
                assert!(!raw.is_null());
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
                    identity.creation,
                    format!(
                        "windows:{}",
                        (u64::from(times[0].dwHighDateTime) << 32)
                            | u64::from(times[0].dwLowDateTime)
                    )
                );
                self.handle =
                    Some(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) });
            }
            self.active = Some(identity);
            self.owners += 1;
            if matches!(gap, Gap::Every) || (matches!(gap, Gap::First) && self.owners == 1) {
                thread::sleep(Duration::from_millis(80));
            }
        }
        if matches!(
            event.kind.as_str(),
            "CodeEpisodeClosed" | "CodeEpisodeRecovered"
        ) {
            #[cfg(windows)]
            let os_wait = self.handle.as_ref().map(|h| {
                use std::os::windows::io::AsRawHandle;
                unsafe {
                    windows_sys::Win32::System::Threading::WaitForSingleObject(h.as_raw_handle(), 0)
                }
            });
            #[cfg(not(windows))]
            let os_wait: Option<u32> = None;
            self.close_observations.push(json!({"event_seq":event.seq,"owned_identity":self.active,"windows_wait_code":os_wait,"ended_assertion_passed":false}));
            self.ended();
            self.close_observations.last_mut().unwrap()["ended_assertion_passed"] = json!(true);
            self.active = None;
            #[cfg(windows)]
            {
                self.handle = None;
            }
        }
        self.events.push(event.clone());
    }
}
fn definition_result(
    dir: &Path,
    source: &str,
    limit: u64,
    extra: Value,
) -> acpflow::Result<LoadedDefinition> {
    let mut node = json!({"id":"calculate","type":"code","input":{"source":"flow.input"},"code":source,"limits":{"timeout_ms":limit}});
    for (k, v) in extra.as_object().unwrap() {
        node[k] = v.clone();
    }
    let value = json!({"acpflow_version":"1","flow":{"id":"recompute-independent","contract_version":"1"},"runtimes":{},"nodes":[node],"edges":[{"id":"begin","from":"start","to":"calculate"},{"id":"end","from":"calculate","to":"end"}]});
    fs::write(dir.join("flow.json"), serde_json::to_vec(&value).unwrap()).unwrap();
    LoadedDefinition::load(&dir.join("flow.json"))
}
fn definition(dir: &Path, source: &str, limit: u64, extra: Value) -> LoadedDefinition {
    definition_result(dir, source, limit, extra).unwrap()
}
fn engine(
    db: &Path,
    seen: Arc<Mutex<Seen>>,
    gap: Gap,
    mutation: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Engine {
    Engine::new(
        Store::open(db).unwrap(),
        Arc::new(move |event| {
            let first_close = {
                let mut seen = seen.lock().unwrap();
                let first = event.kind == "CodeEpisodeClosed"
                    && !seen.events.iter().any(|ev| ev.kind == "CodeEpisodeClosed");
                seen.event(event, gap);
                first
            };
            if first_close && let Some(mutation) = &mutation {
                mutation();
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
fn starts(events: &[Event]) -> usize {
    events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeStarted")
        .count()
}
fn accounting(store: &Store, events: &[Event], limit: u64) {
    let mut pending = BTreeMap::<u64, u64>::new();
    let mut spent = 0;
    let mut granted = 0;
    let mut episode_spent = 0;
    let mut count = 0;
    for event in events {
        let change = &event.payload["code_control"]["change"];
        match event.kind.as_str() {
            "CodeEpisodeStarted" => {
                assert!(pending.is_empty());
                count += 1;
                granted = 0;
                episode_spent = 0;
                for slice in change["slices"].as_array().unwrap() {
                    let q = slice["milliseconds"].as_u64().unwrap();
                    assert!((1..=25).contains(&q));
                    assert!(pending.insert(slice["seq"].as_u64().unwrap(), q).is_none());
                    granted += q;
                }
            }
            "CodeSliceReserved" => {
                let s = &change["slice"];
                let q = s["milliseconds"].as_u64().unwrap();
                assert!((1..=25).contains(&q));
                assert!(pending.insert(s["seq"].as_u64().unwrap(), q).is_none());
                granted += q;
            }
            "CodeSliceSettled" => {
                let q = pending.remove(&change["seq"].as_u64().unwrap()).unwrap();
                let used = change["milliseconds"].as_u64().unwrap();
                assert_eq!(used, q);
                spent += used;
                episode_spent += used;
            }
            "CodeEpisodeClosed" => {
                let elapsed = change["elapsed_ms"].as_u64().unwrap();
                let used = episode_spent.max(granted.min(elapsed.max(1)));
                assert!(used >= 1);
                spent += used - episode_spent;
                pending.clear();
            }
            "CodeEpisodeRecovered" => {
                let q: u64 = pending.values().sum();
                assert!(episode_spent + q >= 1);
                spent += q;
                pending.clear();
            }
            _ => {}
        }
        let unknown: u64 = pending.values().sum();
        assert!(pending.len() <= 2 && unknown <= 50 && spent + unknown <= limit);
    }
    assert!(pending.is_empty());
    if let Some(ledger) = store.code_ledger("case:calculate").unwrap() {
        assert_eq!(ledger.spent_ms, spent);
        assert_eq!(ledger.episode_count, count);
        assert!(
            ledger.episode_count <= limit
                && ledger.reserved.is_empty()
                && ledger.owner.is_none()
                && ledger.episode.is_none()
        );
    }
}
async fn drive(e: &Engine) -> acpflow::engine::Outcome {
    tokio::time::timeout(Duration::from_secs(45), e.drive("case"))
        .await
        .expect("bounded fixture drive")
        .unwrap()
}
fn zero_failure_envelope(store: &Store) {
    let node = store.node("case:calculate").unwrap();
    assert_eq!(node.status, acpflow::state::NodeStatus::Failed);
    assert_eq!(node.attempt, 1);
    let envelope = node.output_envelope.unwrap();
    assert_eq!(envelope.stop_reason, acpflow::envelope::StopReason::Error);
    assert!(
        envelope.structured.is_null() && envelope.text.is_empty() && envelope.artifacts.is_empty()
    );
    assert_eq!(
        serde_json::to_value(envelope.usage).unwrap(),
        json!({"input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0})
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_lease_loss_recomputes_same_attempt_with_new_nonce() {
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), "return {answer:17};", 3000, json!({}));
    let seen = Arc::new(Mutex::new(Seen::new()));
    let e = engine(&d.path().join("state.db"), seen.clone(), Gap::First, None);
    e.create("case", &def, &json!({}), &d.path().join("work"))
        .unwrap();
    let out = drive(&e).await;
    assert_eq!(out.status, FlowStatus::Succeeded);
    assert_eq!(out.output.unwrap().structured, json!({"answer":17}));
    e.shutdown().await;
    let store = Store::open(&d.path().join("state.db")).unwrap();
    let seen = seen.lock().unwrap();
    assert!(starts(&seen.events) >= 2 && seen.owners >= 2);
    assert!(seen.active.is_none());
    assert_eq!(
        store
            .node(&node_instance_id("case", "calculate"))
            .unwrap()
            .attempt,
        1
    );
    accounting(&store, &seen.events, 3000);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_lease_loss_has_no_sixteen_episode_cap_or_new_credit() {
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), "return 17;", 3000, json!({}));
    let seen = Arc::new(Mutex::new(Seen::new()));
    let e = engine(&d.path().join("state.db"), seen.clone(), Gap::Every, None);
    e.create("case", &def, &json!({}), &d.path().join("work"))
        .unwrap();
    let out = drive(&e).await;
    e.shutdown().await;
    let store = Store::open(&d.path().join("state.db")).unwrap();
    let seen = seen.lock().unwrap();
    let ledger = store.code_ledger("case:calculate").unwrap().unwrap();
    let diagnostic_ok = exhaustion_evidence::capture(
        &store,
        &seen,
        &d.path().join("state.db"),
        &out.status,
        exhaustion_evidence::Case::RepeatedGap,
    );
    eprintln!(
        "recompute_exhaustion episodes={} owners={} spent={} remaining={}",
        ledger.episode_count,
        seen.owners,
        ledger.spent_ms,
        ledger.available().unwrap()
    );
    assert_eq!(out.status, FlowStatus::Failed);
    assert!(
        seen.owners > 16,
        "fixture did not reach the requested no-16-cap boundary"
    );
    assert_eq!(ledger.spent_ms, 3000);
    assert_eq!(ledger.available().unwrap(), 0);
    assert_eq!(store.node("case:calculate").unwrap().attempt, 1);
    assert_eq!(
        store
            .events(None)
            .unwrap()
            .iter()
            .rfind(|ev| ev.kind == "NodeFailed")
            .unwrap()
            .payload["reason"],
        "timeout"
    );
    accounting(&store, &seen.events, 3000);
    zero_failure_envelope(&store);
    exhaustion_evidence::diagnostic_gate(diagnostic_ok);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_limit_boundaries_never_create_more_credit() {
    for limit in [1, 25, 50, 51, 500, 60000] {
        let d = tempfile::tempdir().unwrap();
        let def = definition(d.path(), "return 17;", limit, json!({}));
        let seen = Arc::new(Mutex::new(Seen::new()));
        let e = engine(&d.path().join("state.db"), seen.clone(), Gap::None, None);
        e.create("case", &def, &json!({}), &d.path().join("work"))
            .unwrap();
        let out = drive(&e).await;
        e.shutdown().await;
        let store = Store::open(&d.path().join("state.db")).unwrap();
        let seen = seen.lock().unwrap();
        accounting(&store, &seen.events, limit);
        let ledger = store.code_ledger("case:calculate").unwrap().unwrap();
        assert_eq!(ledger.limit_ms, limit);
        if limit >= 500 {
            assert_eq!(out.status, FlowStatus::Succeeded);
        } else {
            assert!(matches!(
                out.status,
                FlowStatus::Succeeded | FlowStatus::Failed
            ));
            if out.status == FlowStatus::Failed {
                assert_eq!(
                    store
                        .events(None)
                        .unwrap()
                        .iter()
                        .rfind(|ev| ev.kind == "NodeFailed")
                        .unwrap()
                        .payload["reason"],
                    "timeout"
                );
                zero_failure_envelope(&store);
            }
        }
        assert_eq!(store.node("case:calculate").unwrap().attempt, 1);
    }
    for invalid in [0, 60001] {
        let d = tempfile::tempdir().unwrap();
        assert!(definition_result(d.path(), "return 17;", invalid, json!({})).is_err());
    }
}

struct Provider {
    latest: AtomicBool,
    versions: AtomicUsize,
    resolved: Mutex<Vec<String>>,
    missing_version: bool,
    missing_value: bool,
}
impl Provider {
    fn new() -> Self {
        Self {
            latest: AtomicBool::new(false),
            versions: AtomicUsize::new(0),
            resolved: Mutex::new(vec![]),
            missing_version: false,
            missing_value: false,
        }
    }
    fn value() -> String {
        std::iter::repeat_n('Q', 24).collect()
    }
}
impl SecretProvider for Provider {
    fn version(&self, _: &str) -> CodeResult<String> {
        self.versions.fetch_add(1, Ordering::SeqCst);
        if self.missing_version {
            return Err(CodeError::ProviderMissing);
        }
        Ok(if self.latest.load(Ordering::SeqCst) {
            "revision-2"
        } else {
            "revision-1"
        }
        .into())
    }
    fn resolve(&self, _: &str, version: &str) -> CodeResult<String> {
        self.resolved.lock().unwrap().push(version.into());
        if self.missing_value {
            return Err(CodeError::ProviderMissing);
        }
        Ok(if version == "revision-1" {
            Self::value()
        } else {
            std::iter::repeat_n('R', 48).collect()
        })
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permanent_errors_do_not_recompute() {
    for (source, extra, reason, provider) in [
        ("throw 'lease_lost';", json!({}), "js_error", None),
        (
            "return {n:'wrong'};",
            json!({"output_contract":{"schema_ref":"schema.json"}}),
            "schema",
            None,
        ),
        (
            "return secrets.sample;",
            json!({"secrets":["sample"]}),
            "secret_output",
            Some(Arc::new(Provider::new())),
        ),
    ] {
        let d = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join("schema.json"),
            r#"{"type":"object","required":["n"],"properties":{"n":{"type":"integer"}}}"#,
        )
        .unwrap();
        let def = definition(d.path(), source, 3000, extra);
        let seen = Arc::new(Mutex::new(Seen::new()));
        legacy_schema7::create_engine(
            &d.path().join("state.db"),
            "case",
            &def,
            &json!({}),
            &d.path().join("work"),
        );
        let mut e = engine(&d.path().join("state.db"), seen.clone(), Gap::None, None);
        if let Some(p) = provider {
            e = e.with_secret_provider(p);
        }
        let out = drive(&e).await;
        e.shutdown().await;
        let store = Store::open(&d.path().join("state.db")).unwrap();
        let seen = seen.lock().unwrap();
        let diagnostic_ok = exhaustion_evidence::capture(
            &store,
            &seen,
            &d.path().join("state.db"),
            &out.status,
            match reason {
                "js_error" => exhaustion_evidence::Case::PermanentJs,
                "schema" => exhaustion_evidence::Case::PermanentSchema,
                "secret_output" => exhaustion_evidence::Case::PermanentSecret,
                _ => unreachable!(),
            },
        );
        assert_eq!(out.status, FlowStatus::Failed);
        // Count only after classifying closed episodes. A startup lease loss
        // is not an already-classified permanent error. The actual typed
        // Supervisor cases separately protect known-frame classification.
        let summary = terminal_decision_audit::audit(&seen.events, reason, false).unwrap();
        assert_eq!(starts(&seen.events), summary.episodes as usize);
        assert_eq!(store.node("case:calculate").unwrap().attempt, 1);
        let failed = seen
            .events
            .iter()
            .find(|ev| ev.kind == "NodeFailed")
            .unwrap();
        assert_eq!(failed.payload["reason"], reason);
        assert!(
            store
                .node("case:calculate")
                .unwrap()
                .output_envelope
                .unwrap()
                .structured
                .is_null()
        );
        assert!(
            !serde_json::to_string(&seen.events)
                .unwrap()
                .contains(&Provider::value())
        );
        accounting(&store, &seen.events, 3000);
        zero_failure_envelope(&store);
        exhaustion_evidence::diagnostic_gate(diagnostic_ok);
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unavailable_provider_does_not_dispatch_any_episode() {
    for resolve_missing in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let def = definition(
            d.path(),
            "return secrets.sample.length;",
            3000,
            json!({"secrets":["sample"]}),
        );
        let seen = Arc::new(Mutex::new(Seen::new()));
        let mut provider = Provider::new();
        provider.missing_version = !resolve_missing;
        provider.missing_value = resolve_missing;
        legacy_schema7::create_engine(
            &d.path().join("state.db"),
            "case",
            &def,
            &json!({}),
            &d.path().join("work"),
        );
        let e = engine(&d.path().join("state.db"), seen.clone(), Gap::None, None)
            .with_secret_provider(Arc::new(provider));
        assert_eq!(drive(&e).await.status, FlowStatus::Failed);
        e.shutdown().await;
        let seen = seen.lock().unwrap();
        assert_eq!(starts(&seen.events), 0);
        assert_eq!(seen.owners, 0);
        assert_eq!(
            seen.events
                .iter()
                .find(|ev| ev.kind == "NodeFailed")
                .unwrap()
                .payload["reason"],
            "provider_missing"
        );
        zero_failure_envelope(&Store::open(&d.path().join("state.db")).unwrap());
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exhausted_total_timeout_is_terminal() {
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), "while(true){}", 100, json!({}));
    let seen = Arc::new(Mutex::new(Seen::new()));
    let e = engine(&d.path().join("state.db"), seen.clone(), Gap::None, None);
    e.create("case", &def, &json!({}), &d.path().join("work"))
        .unwrap();
    let out = drive(&e).await;
    e.shutdown().await;
    let store = Store::open(&d.path().join("state.db")).unwrap();
    let (ledger, before_sequence) = {
        let seen = seen.lock().unwrap();
        let diagnostic_ok = exhaustion_evidence::capture(
            &store,
            &seen,
            &d.path().join("state.db"),
            &out.status,
            exhaustion_evidence::Case::ExhaustedTotal,
        );
        assert_eq!(out.status, FlowStatus::Failed);
        accounting(&store, &seen.events, 100);
        let ledger = store.code_ledger("case:calculate").unwrap().unwrap();
        assert!(ledger.sealed, "terminal Timeout must seal refunded credit");
        assert_eq!(ledger.spent_ms + ledger.available().unwrap(), 100);
        assert_eq!(
            seen.events
                .iter()
                .find(|ev| ev.kind == "NodeFailed")
                .unwrap()
                .payload["reason"],
            "timeout"
        );
        zero_failure_envelope(&store);
        exhaustion_evidence::diagnostic_gate(diagnostic_ok);
        (ledger, store.latest_sequence().unwrap())
    };
    assert_eq!(drive(&e).await.status, FlowStatus::Failed);
    assert_eq!(store.latest_sequence().unwrap(), before_sequence);
    assert_eq!(
        store.code_ledger("case:calculate").unwrap().unwrap(),
        ledger
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retries_keep_frozen_source_input_schema_artifact_and_secret_revision() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("work");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.join("artifact.txt"), "declared-original").unwrap();
    fs::write(d.path().join("schema.json"),r#"{"type":"object","required":["tag","artifact_ok","secret_ok"],"properties":{"tag":{"const":17},"artifact_ok":{"const":true},"secret_ok":{"const":true}},"additionalProperties":false}"#).unwrap();
    let source = "return {tag:input.tag,artifact_ok:artifacts.sample==='declared-original',secret_ok:secrets.sample.length===24};";
    let def = definition(
        d.path(),
        source,
        3000,
        json!({"secrets":["sample"],"artifacts":{"sample":{"path":"artifact.txt"}},"output_contract":{"schema_ref":"schema.json"}}),
    );
    let provider = Arc::new(Provider::new());
    let changed = Arc::new(AtomicBool::new(false));
    let changed_ref = changed.clone();
    let p = provider.clone();
    let flow_path = d.path().join("flow.json");
    let schema_path = d.path().join("schema.json");
    let artifact_path = workspace.join("artifact.txt");
    let mutate = Arc::new(move || {
        let mut value: Value = serde_json::from_slice(&fs::read(&flow_path).unwrap()).unwrap();
        value["nodes"][0]["code"] = json!("throw 'changed source';");
        fs::write(&flow_path, serde_json::to_vec(&value).unwrap()).unwrap();
        fs::write(
            &schema_path,
            r#"{"type":"object","required":["replacement"]}"#,
        )
        .unwrap();
        fs::write(&artifact_path, "declared-replacement").unwrap();
        p.latest.store(true, Ordering::SeqCst);
        changed_ref.store(true, Ordering::SeqCst);
    });
    let seen = Arc::new(Mutex::new(Seen::new()));
    let mut caller_input = json!({"tag":17});
    legacy_schema7::create_engine(
        &d.path().join("state.db"),
        "case",
        &def,
        &caller_input,
        &workspace,
    );
    let e = engine(
        &d.path().join("state.db"),
        seen.clone(),
        Gap::First,
        Some(mutate),
    )
    .with_secret_provider(provider.clone());
    let before = Store::open_read_only(&d.path().join("state.db"))
        .unwrap()
        .flow("case")
        .unwrap()
        .definition;
    caller_input["tag"] = json!(999);
    let out = drive(&e).await;
    assert_eq!(out.status, FlowStatus::Succeeded);
    assert_eq!(
        out.output.unwrap().structured,
        json!({"tag":17,"artifact_ok":true,"secret_ok":true})
    );
    assert!(changed.load(Ordering::SeqCst));
    e.shutdown().await;
    assert_eq!(provider.versions.load(Ordering::SeqCst), 1);
    let versions = provider.resolved.lock().unwrap();
    assert!(versions.len() >= 2 && versions.iter().all(|v| v == "revision-1"));
    let store = Store::open(&d.path().join("state.db")).unwrap();
    assert_eq!(
        serde_json::to_value(store.flow("case").unwrap().definition).unwrap(),
        serde_json::to_value(before).unwrap()
    );
    let node = store.node("case:calculate").unwrap();
    assert_eq!(node.attempt, 1);
    let input: Value = serde_json::from_str(node.input_snapshot.as_deref().unwrap()).unwrap();
    assert_eq!(input["input"], json!({"tag":17}));
    let seen = seen.lock().unwrap();
    assert!(starts(&seen.events) >= 2);
    let text = serde_json::to_string(&seen.events).unwrap();
    assert!(!text.contains(&Provider::value()));
    assert!(!text.contains(source));
    accounting(&store, &seen.events, 3000);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn recompute_cancellation_gap_actor() {
    let dir = std::env::current_dir().unwrap();
    let def = definition(&dir, "return 17;", 3000, json!({}));
    let e = engine(
        &dir.join("state.db"),
        Arc::new(Mutex::new(Seen::new())),
        Gap::First,
        None,
    );
    e.create("case", &def, &json!({}), &dir.join("work"))
        .unwrap();
    let result = e.drive("case").await;
    let cancelled = matches!(&result, Ok(out) if out.status == FlowStatus::Cancelled);
    fs::write(
        dir.join("actor-finished.json"),
        serde_json::to_vec(&json!({"cancelled":cancelled,"driver_ok":result.is_ok()})).unwrap(),
    )
    .unwrap();
    assert!(
        cancelled,
        "released original driver did not converge to cancellation"
    );
    e.shutdown().await;
}

#[cfg(feature = "test-hooks")]
fn bounded_actor_wait(
    child: &mut std::process::Child,
    limit: Duration,
) -> std::process::ExitStatus {
    let begin = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(begin.elapsed() < limit, "owned actor exceeded bounded wait");
        thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn cancellation_after_retry_close_prevents_next_start() {
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;
    struct Actor(Child);
    impl Drop for Actor {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let d = tempfile::tempdir().unwrap();
    let marker = d.path().join("closed.marker");
    let mut actor = Actor(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "recompute_cancellation_gap_actor",
                "--nocapture",
            ])
            .current_dir(d.path())
            .env_clear()
            .env("ACPFLOW_TEST_PAUSE", "code-after-settlement:case:calculate")
            .env("ACPFLOW_TEST_MARKER", &marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let begin = Instant::now();
    while !marker.is_file() {
        assert!(actor.0.try_wait().unwrap().is_none());
        assert!(begin.elapsed() < Duration::from_secs(12));
        thread::sleep(Duration::from_millis(5));
    }
    let db = d.path().join("state.db");
    let store = Store::open_read_only(&db).unwrap();
    let ledger = store.code_ledger("case:calculate").unwrap().unwrap();
    assert!(
        ledger.episode.is_none()
            && ledger.owner.is_none()
            && !ledger.sealed
            && ledger.available().unwrap() > 0
    );
    assert_eq!(starts(&store.events(None).unwrap()), 1);
    drop(store);
    let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow"));
    let mut cancel = Actor(
        command
            .arg("cancel")
            .arg("--db")
            .arg(&db)
            .args(["--id", "case"])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let status = bounded_actor_wait(&mut cancel.0, Duration::from_secs(8));
    assert!(status.success());
    actor.0.kill().unwrap();
    bounded_actor_wait(&mut actor.0, Duration::from_secs(3));
    let mut resume = Actor(
        Command::new(env!("CARGO_BIN_EXE_acpflow"))
            .arg("resume")
            .arg("--db")
            .arg(&db)
            .args(["--id", "case"])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let status = bounded_actor_wait(&mut resume.0, Duration::from_secs(8));
    assert_eq!(status.code(), Some(2));
    let store = Store::open_read_only(&db).unwrap();
    assert_eq!(store.flow("case").unwrap().status, FlowStatus::Cancelled);
    assert_eq!(starts(&store.events(None).unwrap()), 1);
    assert_eq!(
        store.node("case:calculate").unwrap().status,
        acpflow::state::NodeStatus::Cancelled
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn cancellation_in_live_closed_gap_prevents_redispatch_without_restart() {
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;
    struct Actor(Child);
    impl Drop for Actor {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let d = tempfile::tempdir().unwrap();
    let marker = d.path().join("closed.marker");
    let release = d.path().join("continue.marker");
    let mut actor = Actor(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "recompute_cancellation_gap_actor",
                "--nocapture",
            ])
            .current_dir(d.path())
            .env_clear()
            .env("ACPFLOW_TEST_PAUSE", "code-after-settlement:case:calculate")
            .env("ACPFLOW_TEST_MARKER", &marker)
            .env("ACPFLOW_TEST_RELEASE", &release)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while !marker.is_file() {
        assert!(actor.0.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(12));
        thread::sleep(Duration::from_millis(5));
    }
    let db = d.path().join("state.db");
    let store = Store::open_read_only(&db).unwrap();
    let ledger = store.code_ledger("case:calculate").unwrap().unwrap();
    assert!(
        ledger.episode.is_none()
            && ledger.owner.is_none()
            && !ledger.sealed
            && ledger.available().unwrap() > 0
    );
    assert_eq!(starts(&store.events(None).unwrap()), 1);
    assert_eq!(store.flow("case").unwrap().status, FlowStatus::Running);
    drop(store);
    let mut cancel = Actor(
        Command::new(env!("CARGO_BIN_EXE_acpflow"))
            .arg("cancel")
            .arg("--db")
            .arg(&db)
            .args(["--id", "case"])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    assert!(bounded_actor_wait(&mut cancel.0, Duration::from_secs(8)).success());
    assert!(actor.0.try_wait().unwrap().is_none());
    fs::write(&release, b"continue").unwrap();
    assert!(bounded_actor_wait(&mut actor.0, Duration::from_secs(8)).success());
    let evidence: Value =
        serde_json::from_slice(&fs::read(d.path().join("actor-finished.json")).unwrap()).unwrap();
    assert_eq!(evidence, json!({"cancelled":true,"driver_ok":true}));
    let store = Store::open_read_only(&db).unwrap();
    assert_eq!(store.flow("case").unwrap().status, FlowStatus::Cancelled);
    assert_eq!(starts(&store.events(None).unwrap()), 1);
    assert_eq!(
        store
            .events(None)
            .unwrap()
            .iter()
            .filter(|ev| ev.kind == "CodeWorkerOwned")
            .count(),
        1
    );
}
