//! Independent signoff oracle, authored from approved v0.4.3 design before source review.
//! v0.6 maintenance: legacy cases use schema007 data; original assertions remain.
//! Public CLI exercises real worker processes. No production or prior test oracle was read.
//! Authorized v0.4.5 adaptation: verify_m2_phase2 updated only the killed-host
//! event observer; the original v3 authorship/order statement above is historical.
//! Authorized B provider adaptation: verify_m2_phase2 correlates fixed-version
//! resolutions with durable episodes and checks terminal no-op provider calls.
#[path = "support/legacy_schema7.rs"]
mod legacy_schema7;
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Lab {
    root: PathBuf,
}
impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "acpflow-independent-signoff-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("work")).unwrap();
        Self { root }
    }
    fn write(&self, name: &str, body: &str) {
        fs::write(self.root.join(name), body).unwrap();
    }
    fn prepare(&self, source: &str, extra: &str) {
        let source = source
            .lines()
            .map(|s| format!("      {s}\n"))
            .collect::<String>();
        self.write("definition.yaml", &format!("acpflow_version: '1'\nflow:\n  id: specimen\n  contract_version: '1'\nruntimes: {{}}\nnodes:\n  - id: arithmetic\n    type: code\n    input: {{ source: flow.input }}\n    code: |\n{source}    limits: {{ timeout_ms: 3000 }}\n{extra}edges:\n  - {{ id: opening, from: start, to: arithmetic }}\n  - {{ id: closing, from: arithmetic, to: end }}\n"));
        self.write(
            "incoming.json",
            r#"{"parcel":{"count":17},"labels":["cedar","plum"]}"#,
        );
    }
    fn run(&self, source: &str, extra: &str) -> std::process::Output {
        self.prepare(source, extra);
        if extra.contains("secrets:") {
            let loaded = LoadedDefinition::load(&self.root.join("definition.yaml")).unwrap();
            let input: Value =
                serde_json::from_slice(&fs::read(self.root.join("incoming.json")).unwrap())
                    .unwrap();
            legacy_schema7::create_engine(
                &self.root.join("state.sqlite"),
                "independent-case",
                &loaded,
                &input,
                &self.root.join("work"),
            );
            return Command::new(env!("CARGO_BIN_EXE_acpflow"))
                .arg("resume")
                .arg("--db")
                .arg(self.root.join("state.sqlite"))
                .args(["--id", "independent-case", "--output"])
                .arg(self.root.join("answer.json"))
                .output()
                .unwrap();
        }
        Command::new(env!("CARGO_BIN_EXE_acpflow"))
            .args(["run"])
            .arg(self.root.join("definition.yaml"))
            .arg("--input")
            .arg(self.root.join("incoming.json"))
            .arg("--db")
            .arg(self.root.join("state.sqlite"))
            .args(["--id", "independent-case", "--workspace"])
            .arg(self.root.join("work"))
            .arg("--output")
            .arg(self.root.join("answer.json"))
            .output()
            .unwrap()
    }
    fn envelope(&self) -> Value {
        serde_json::from_slice(&fs::read(self.root.join("answer.json")).unwrap()).unwrap()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn assert_clean_failure(lab: &Lab, result: std::process::Output) {
    assert!(!result.status.success(), "invalid code result must fail");
    assert!(
        lab.root.join("state.sqlite").exists(),
        "CLI failed before persistence: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let db = rusqlite::Connection::open(lab.root.join("state.sqlite")).unwrap();
    let (status, raw): (String, String) = db
        .query_row(
            "SELECT status, output_envelope FROM node_instances WHERE node_id='arithmetic'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(status.to_lowercase(), "failed");
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["text"], "");
    assert_eq!(value["structured"], Value::Null);
    assert_eq!(value["stop_reason"], "error");
    for key in [
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
    ] {
        assert_eq!(value["usage"][key], 0, "{key}");
    }
}
#[test]
fn cedar_result_is_data_and_frozen_capabilities_are_absent() {
    let lab = Lab::new();
    let result = lab.run(
        "input.parcel.count = 99; input.labels.push('illegal'); return {};",
        "",
    );
    assert_clean_failure(&lab, result);
    let lab = Lab::new();
    let result = lab.run("return {tally: input.parcel.count * 3, labels: input.labels, absent: [typeof Date, typeof performance, typeof fetch, typeof process, typeof console, typeof require], frozen: Object.isFrozen(input.parcel)};", "");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value = lab.envelope();
    assert_eq!(
        value["structured"],
        json!({"tally":51,"labels":["cedar","plum"],"absent":["undefined","undefined","undefined","undefined","undefined","undefined"],"frozen":true})
    );
    assert_eq!(value["structured_provenance"], "code");
    assert_eq!(value["text"], "");
    let lab = Lab::new();
    let result = lab.run("return Math.random();", "");
    assert_clean_failure(&lab, result);
}
#[test]
fn prohibited_shapes_never_become_success_by_lossy_encoding() {
    let cases = [
        "return {v: undefined};",
        "return {v: 0/0};",
        "return [1,,3];",
        "return {v: 5n};",
        "return Promise.resolve(7);",
        "const a={}; a.loop=a; return a;",
        "return new Map([['oak',2]]);",
        "return Object.defineProperty({},'h',{value:1,enumerable:false});",
        "return {[Symbol('twig')]: 1};",
        "return {get twig(){throw 'do not execute';}};",
        "return {toJSON(){return 4;}};",
        "const a=[2]; a.twig=4; return a;",
        "return new Proxy({},{ownKeys(){while(true){}}});",
        "const p=Proxy.revocable({},{}); p.revoke(); return {p:p.proxy};",
    ];
    for source in cases {
        let lab = Lab::new();
        let result = lab.run(source, "");
        assert_clean_failure(&lab, result);
    }
    let lab = Lab::new();
    let result = lab.run(
        "const leaf={n:19}; JSON.stringify=()=>{throw 'untrusted';}; return {a:leaf,b:leaf};",
        "",
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        lab.envelope()["structured"],
        json!({"a":{"n":19},"b":{"n":19}})
    );
}
#[test]
fn declared_text_is_read_only_and_missing_provider_fails_without_vm_output() {
    let lab = Lab::new();
    lab.write("work/ledger.txt", "amber\n37\n");
    let result=lab.run("return {body:artifacts.ledger, absent:typeof artifacts.other, locked:Object.isFrozen(artifacts)};", "    artifacts: { ledger: { path: ledger.txt } }\n");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        lab.envelope()["structured"],
        json!({"body":"amber\n37\n","absent":"undefined","locked":true})
    );
    let lab = Lab::new();
    let result = lab.run(
        "return {shouldNeverExist:true};",
        "    secrets: [UNAVAILABLE_CEDAR_KEY]\n",
    );
    assert_clean_failure(&lab, result);
}
#[test]
fn schema_rejection_and_throw_use_the_same_safe_failure_envelope() {
    let lab = Lab::new();
    lab.write(
        "shape.json",
        r#"{"type":"object","required":["signed"],"properties":{"signed":{"const":true}}}"#,
    );
    let result = lab.run(
        "return {signed:false};",
        "    output_contract: { schema_ref: shape.json }\n",
    );
    assert_clean_failure(&lab, result);
    let lab = Lab::new();
    let marker = "independent_untrusted_throw_marker_793";
    let result = lab.run(&format!("throw new Error('{marker}');"), "");
    assert!(!String::from_utf8_lossy(&result.stderr).contains(marker));
    assert!(!String::from_utf8_lossy(&result.stdout).contains(marker));
    assert_clean_failure(&lab, result);
}

use acpflow::{
    code::{CodeResult, SecretProvider},
    definition::{LoadedDefinition, Node},
    engine::Engine,
    store::Store,
};
use std::sync::{Arc, Mutex, atomic::AtomicBool};
struct Revisioned {
    rotated: AtomicBool,
    versions: AtomicU64,
    resolutions: AtomicU64,
    selected_names: Mutex<Vec<String>>,
    resolved_refs: Mutex<Vec<(String, String)>>,
}
impl Revisioned {
    fn new() -> Self {
        Self {
            rotated: AtomicBool::new(false),
            versions: AtomicU64::new(0),
            resolutions: AtomicU64::new(0),
            selected_names: Mutex::new(Vec::new()),
            resolved_refs: Mutex::new(Vec::new()),
        }
    }
}
impl SecretProvider for Revisioned {
    fn version(&self, name: &str) -> CodeResult<String> {
        self.versions.fetch_add(1, Ordering::SeqCst);
        self.selected_names.lock().unwrap().push(name.to_owned());
        assert!(
            !self.rotated.load(Ordering::SeqCst),
            "recovery must not query current revision"
        );
        Ok("cedar-revision-11".into())
    }
    fn resolve(&self, name: &str, version: &str) -> CodeResult<String> {
        self.resolutions.fetch_add(1, Ordering::SeqCst);
        self.resolved_refs
            .lock()
            .unwrap()
            .push((name.to_owned(), version.to_owned()));
        assert_eq!(version, "cedar-revision-11");
        Ok("synthetic_cedar_secret_8426".into())
    }
}
fn host(_lab: &Lab, store: Store) -> Engine {
    Engine::new(store, Arc::new(|_| Ok(()))).with_code_worker(std::path::Path::new(env!(
        "CARGO_BIN_EXE_acpflow-code-worker"
    )))
}
#[tokio::test]
async fn frozen_revision_text_input_and_schema_survive_host_reconstruction() {
    let lab = Lab::new();
    lab.write("work/ledger.txt", "cobalt-original");
    lab.write(
        "shape.json",
        r#"{"type":"object","properties":{"number":{"const":71}},"required":["number"]}"#,
    );
    lab.prepare("return {number:input.number, artifact:artifacts.ledger, secretSize:secrets.CEDAR_KEY.length};", "    secrets: [CEDAR_KEY]\n    artifacts: { ledger: { path: ledger.txt } }\n    output_contract: { schema_ref: shape.json }\n");
    let loaded = LoadedDefinition::load(&lab.root.join("definition.yaml")).unwrap();
    let provider = Arc::new(Revisioned::new());
    legacy_schema7::create(
        &lab.root.join("state.sqlite"),
        "rebuilt",
        &loaded,
        &json!({"number":71}),
        &lab.root.join("work"),
    );
    let mut store = Store::open(&lab.root.join("state.sqlite")).unwrap();
    let node = store.nodes("rebuilt").unwrap().remove(0);
    let code = match &loaded.definition.nodes[0] {
        Node::Code(c) => c,
        _ => panic!(),
    };
    let frozen = acpflow::code::frozen::FrozenInputs::prepare(
        code,
        json!({"number":71}),
        &lab.root.join("work"),
        provider.as_ref(),
    );
    let expected_refs = frozen.secret_refs.clone();
    assert_eq!(expected_refs.len(), 1);
    store
        .start_node(&node.id, &serde_json::to_string(&frozen).unwrap())
        .unwrap();
    drop(store);
    lab.write("work/ledger.txt", "changed-content");
    lab.write("shape.json", "false");
    fs::remove_file(lab.root.join("definition.yaml")).unwrap();
    provider.rotated.store(true, Ordering::SeqCst);
    let starts_observed = Arc::new(Mutex::new(Vec::<(i64, u64)>::new()));
    let observer_counts = starts_observed.clone();
    let observer_provider = provider.clone();
    let observer_node = node.id.clone();
    let engine = Engine::new(
        Store::open(&lab.root.join("state.sqlite")).unwrap(),
        Arc::new(move |event| {
            if event.kind == "CodeEpisodeStarted"
                && event.node_instance_id.as_deref() == Some(observer_node.as_str())
            {
                observer_counts.lock().unwrap().push((
                    event.seq,
                    observer_provider.resolutions.load(Ordering::SeqCst),
                ));
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
    .with_secret_provider(provider.clone());
    let outcome = engine.drive("rebuilt").await.unwrap();
    assert_eq!(
        outcome.output.unwrap().structured,
        json!({"number":71,"artifact":"cobalt-original","secretSize":27})
    );
    assert_eq!(provider.versions.load(Ordering::SeqCst), 1);
    let resolved_before_terminal_drive = provider.resolutions.load(Ordering::SeqCst);
    engine.shutdown().await;
    let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
    acpflow::recovery::scan(&store).unwrap();
    let ledger = store.code_ledger(&node.id).unwrap().unwrap();
    let terminal_ledger_before = serde_json::to_value(&ledger).unwrap();
    let events = store.events(Some(&node.flow_instance_id)).unwrap();
    let starts: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeStarted")
        .collect();
    let closes: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeClosed")
        .collect();
    let decisions: Vec<_> = closes
        .iter()
        .map(|e| {
            e.payload["code_control"]["change"]["decision"]["decision"]
                .as_str()
                .unwrap_or("invalid")
        })
        .collect();
    let observations = starts_observed.lock().unwrap().clone();
    let references = provider.resolved_refs.lock().unwrap().clone();
    let selected_names = provider.selected_names.lock().unwrap().clone();
    let refs_match = references
        .iter()
        .all(|(name, version)| expected_refs.get(name) == Some(version));
    let evidence_dir = std::env::temp_dir().join("acpflow-independent-provider-evidence");
    fs::create_dir_all(&evidence_dir).unwrap();
    let stem = format!(
        "provider-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let machine = json!({"version_calls":provider.versions.load(Ordering::SeqCst),"resolve_calls":resolved_before_terminal_drive,"frozen_ref_count":expected_refs.len(),"resolved_refs_match":refs_match,"start_observations":observations,"start_sequences":starts.iter().map(|e|e.seq).collect::<Vec<_>>(),"closed_decisions":decisions,"ledger":terminal_ledger_before});
    fs::write(
        evidence_dir.join(format!("{stem}.json")),
        serde_json::to_vec_pretty(&machine).unwrap(),
    )
    .unwrap();
    let connection = rusqlite::Connection::open(lab.root.join("state.sqlite")).unwrap();
    let checkpoint: (i64, i64, i64) = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(
        checkpoint.0, 0,
        "private fixture checkpoint must finish before preserving its database"
    );
    drop(connection);
    fs::copy(
        lab.root.join("state.sqlite"),
        evidence_dir.join(format!("{stem}.sqlite")),
    )
    .unwrap();
    println!(
        "independent_provider_evidence={stem} calls={resolved_before_terminal_drive} episodes={}",
        ledger.episode_count
    );
    assert_eq!(
        selected_names,
        expected_refs.keys().cloned().collect::<Vec<_>>()
    );
    assert!(refs_match);
    assert_eq!(references.len() as u64, resolved_before_terminal_drive);
    assert!(
        ledger.sealed
            && ledger.episode.is_none()
            && ledger.owner.is_none()
            && ledger.reserved.is_empty()
    );
    assert!((1..=ledger.limit_ms).contains(&ledger.spent_ms));
    assert!(ledger.episode_count > 0 && ledger.episode_count <= ledger.spent_ms);
    assert_eq!(starts.len() as u64, ledger.episode_count);
    assert_eq!(resolved_before_terminal_drive, ledger.episode_count);
    assert_eq!(
        observations.iter().map(|entry| entry.0).collect::<Vec<_>>(),
        starts.iter().map(|e| e.seq).collect::<Vec<_>>()
    );
    assert_eq!(
        observations.iter().map(|entry| entry.1).collect::<Vec<_>>(),
        (1..=ledger.episode_count).collect::<Vec<_>>()
    );
    assert_eq!(closes.len(), starts.len());
    assert_eq!(decisions.last(), Some(&"success"));
    assert!(
        decisions[..decisions.len() - 1]
            .iter()
            .all(|d| *d == "retry")
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CodeEpisodeRecovered")
            .count(),
        0
    );
    assert_eq!(
        store
            .node(&node.id)
            .unwrap()
            .input_snapshot
            .as_deref()
            .unwrap(),
        serde_json::to_string(&frozen).unwrap()
    );

    let raw =
        String::from_utf8_lossy(&fs::read(lab.root.join("state.sqlite")).unwrap()).into_owned();
    assert!(!raw.contains("synthetic_cedar_secret_8426"));
    let nodes = store.nodes("rebuilt").unwrap();
    assert_eq!(nodes[0].attempt, 1);
    assert!(nodes[0].resume_token.is_none());
    let count = store.events(Some("rebuilt")).unwrap().len();
    drop(store);
    let engine = host(&lab, Store::open(&lab.root.join("state.sqlite")).unwrap())
        .with_secret_provider(provider.clone());
    engine.drive("rebuilt").await.unwrap();
    engine.shutdown().await;
    assert_eq!(provider.versions.load(Ordering::SeqCst), 1);
    assert_eq!(
        provider.resolutions.load(Ordering::SeqCst),
        resolved_before_terminal_drive
    );
    assert_eq!(*provider.resolved_refs.lock().unwrap(), references);
    let terminal_ledger_after = Store::open(&lab.root.join("state.sqlite"))
        .unwrap()
        .code_ledger(&node.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(terminal_ledger_after).unwrap(),
        terminal_ledger_before
    );

    assert_eq!(
        Store::open(&lab.root.join("state.sqlite"))
            .unwrap()
            .events(Some("rebuilt"))
            .unwrap()
            .len(),
        count
    );
}
#[tokio::test]
async fn injected_secret_as_a_decoded_key_is_rejected_before_storage() {
    let lab = Lab::new();
    lab.prepare(
        "return {[secrets.CEDAR_KEY]: 'twig'};",
        "    secrets: [CEDAR_KEY]\n",
    );
    let loaded = LoadedDefinition::load(&lab.root.join("definition.yaml")).unwrap();
    legacy_schema7::create_engine(
        &lab.root.join("state.sqlite"),
        "no-leak",
        &loaded,
        &json!({}),
        &lab.root.join("work"),
    );
    let engine = host(&lab, Store::open(&lab.root.join("state.sqlite")).unwrap())
        .with_secret_provider(Arc::new(Revisioned::new()));
    let result = engine.drive("no-leak").await.unwrap();
    assert_eq!(result.status, acpflow::state::FlowStatus::Failed);
    engine.shutdown().await;
    let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
    acpflow::recovery::scan(&store).unwrap();
    let node = store.nodes("no-leak").unwrap().remove(0);
    let output = node.output_envelope.unwrap();
    assert!(output.structured.is_null());
    assert_eq!(output.text, "");
    let raw =
        String::from_utf8_lossy(&fs::read(lab.root.join("state.sqlite")).unwrap()).into_owned();
    assert!(!raw.contains("synthetic_cedar_secret_8426"));
}
#[tokio::test]
async fn interrupted_envelope_commit_cannot_leave_a_terminal_event() {
    for source in ["return {fruit:'quince'};", "throw 'arbitrary';"] {
        let lab = Lab::new();
        lab.prepare(source, "");
        let loaded = LoadedDefinition::load(&lab.root.join("definition.yaml")).unwrap();
        let engine = host(&lab, Store::open(&lab.root.join("state.sqlite")).unwrap());
        engine
            .create("atomic", &loaded, &json!({}), &lab.root.join("work"))
            .unwrap();
        let db = rusqlite::Connection::open(lab.root.join("state.sqlite")).unwrap();
        db.execute_batch("CREATE TRIGGER block_envelope BEFORE UPDATE OF output_envelope ON node_instances WHEN NEW.output_envelope IS NOT NULL BEGIN SELECT RAISE(ABORT,'independent storage fault'); END;").unwrap();
        assert!(engine.drive("atomic").await.is_err());
        let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
        let node = store.nodes("atomic").unwrap().remove(0);
        assert!(node.output_envelope.is_none());
        assert_eq!(node.status, acpflow::state::NodeStatus::Running);
        assert!(
            !store
                .events(Some("atomic"))
                .unwrap()
                .iter()
                .any(|e| e.kind == "NodeComplete" || e.kind == "NodeFailed")
        );
        acpflow::recovery::scan(&store).unwrap();
        db.execute_batch("DROP TRIGGER block_envelope;").unwrap();
        drop(store);
        let outcome = engine.drive("atomic").await.unwrap();
        assert_eq!(
            outcome.status,
            if source.starts_with("return") {
                acpflow::state::FlowStatus::Succeeded
            } else {
                acpflow::state::FlowStatus::Failed
            }
        );
        engine.shutdown().await;
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_has_a_cancelled_envelope_and_never_a_late_success() {
    let lab = Lab::new();
    lab.prepare("while(true){}", "");
    let loaded = LoadedDefinition::load(&lab.root.join("definition.yaml")).unwrap();
    let engine = Arc::new(host(
        &lab,
        Store::open(&lab.root.join("state.sqlite")).unwrap(),
    ));
    engine
        .create("cancelled", &loaded, &json!({}), &lab.root.join("work"))
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("cancelled").await });
    for _ in 0..300 {
        let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
        if store
            .events(Some("cancelled"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "CodeWorkerOwned")
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    engine.cancel("cancelled").unwrap();
    let result = task.await.unwrap().unwrap();
    assert_eq!(result.status, acpflow::state::FlowStatus::Cancelled);
    engine.shutdown().await;
    let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
    let node = store.nodes("cancelled").unwrap().remove(0);
    assert_eq!(node.status, acpflow::state::NodeStatus::Cancelled);
    let output = node.output_envelope.unwrap();
    assert_eq!(output.stop_reason, acpflow::envelope::StopReason::Cancelled);
    assert!(output.structured.is_null());
    assert_eq!(output.text, "");
    assert!(
        !store
            .events(Some("cancelled"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "NodeComplete")
    );
    acpflow::recovery::scan(&store).unwrap();
}

#[cfg(windows)]
#[test]
fn killed_hosts_consume_unknown_slices_without_resetting_the_attempt() {
    use std::{
        collections::BTreeMap,
        process::Stdio,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME, WAIT_OBJECT_0},
        System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    };
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let lab = Lab::new();
    lab.prepare("while(true){}", "");
    for round in 0..2 {
        let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow"));
        if round == 0 {
            command
                .arg("run")
                .arg(lab.root.join("definition.yaml"))
                .arg("--input")
                .arg(lab.root.join("incoming.json"))
                .arg("--workspace")
                .arg(lab.root.join("work"));
        } else {
            command.arg("resume");
        }
        command
            .arg("--db")
            .arg(lab.root.join("state.sqlite"))
            .args(["--id", "independent-case"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = ChildGuard(command.spawn().unwrap());
        let end = Instant::now() + Duration::from_secs(5);
        let identity = loop {
            assert!(
                Instant::now() < end,
                "new worker ownership was not observed"
            );
            if let Ok(store) = Store::open(&lab.root.join("state.sqlite")) {
                let owners = store
                    .events(Some("independent-case"))
                    .unwrap()
                    .into_iter()
                    .filter(|e| e.kind == "CodeWorkerOwned")
                    .collect::<Vec<_>>();
                if owners.len() > round {
                    break owners.last().unwrap().payload["code_control"]["change"]["identity"]
                        .clone();
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                identity["pid"].as_u64().unwrap() as u32,
            )
        };
        assert!(!handle.is_null());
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
        assert_eq!(
            identity["creation"],
            format!(
                "windows:{}",
                ((times[0].dwHighDateTime as u64) << 32) | times[0].dwLowDateTime as u64
            )
        );
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(handle, 2000) },
            WAIT_OBJECT_0,
            "owned worker survived parent death"
        );
        unsafe { CloseHandle(handle) };
        if round == 0 {
            std::thread::sleep(Duration::from_millis(3100));
        }
    }
    let result = Command::new(env!("CARGO_BIN_EXE_acpflow"))
        .args(["resume", "--db"])
        .arg(lab.root.join("state.sqlite"))
        .args(["--id", "independent-case"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
    acpflow::recovery::scan(&store).unwrap();
    let node = store.nodes("independent-case").unwrap().remove(0);
    assert_eq!(node.attempt, 1);
    assert_eq!(node.status, acpflow::state::NodeStatus::Failed);
    // Independent event projection for approved authorized-v1 accounting.
    // Preserve the original native kills, downtime, outcome and final checks.
    struct EpisodeView {
        nonce: String,
        start_spent: u64,
        granted: u64,
    }
    fn terminal_decision(value: &Value, spent: u64) -> bool {
        match value["decision"].as_str() {
            Some("retry") => {
                assert!(spent < 3000);
                false
            }
            Some("success" | "failed" | "cancelled") => true,
            _ => panic!("unknown episode decision"),
        }
    }
    let mut spent = 0u64;
    let mut outstanding = BTreeMap::<u64, u64>::new();
    let mut last = 0;
    let mut recoveries = 0;
    let mut episode: Option<EpisodeView> = None;
    let mut episode_count = 0u64;
    let mut sealed = false;
    for event in store.events(Some("independent-case")).unwrap() {
        let change = &event.payload["code_control"]["change"];
        match change["action"].as_str() {
            Some("initialize") => assert_eq!(change["limit_ms"], 3000),
            Some("start_episode") => {
                assert!(episode.is_none() && outstanding.is_empty() && !sealed);
                let nonce = change["nonce"].as_str().unwrap().to_owned();
                let mut granted = 0;
                let slices = change["slices"].as_array().unwrap();
                assert!(!slices.is_empty() && slices.len() <= 2);
                for slice in slices {
                    let seq = slice["seq"].as_u64().unwrap();
                    let q = slice["milliseconds"].as_u64().unwrap();
                    assert!(seq > last);
                    last = seq;
                    assert!((1..=25).contains(&q));
                    assert_eq!(slice["nonce"].as_str(), Some(nonce.as_str()));
                    assert!(outstanding.insert(seq, q).is_none());
                    granted += q;
                }
                episode_count += 1;
                episode = Some(EpisodeView {
                    nonce,
                    start_spent: spent,
                    granted,
                });
            }
            Some("reserve") => {
                let s = &change["slice"];
                let seq = s["seq"].as_u64().unwrap();
                let q = s["milliseconds"].as_u64().unwrap();
                assert!(seq > last);
                last = seq;
                assert!((1..=25).contains(&q));
                assert!(outstanding.insert(seq, q).is_none());
                if let Some(active) = &mut episode {
                    assert_eq!(s["nonce"].as_str(), Some(active.nonce.as_str()));
                    active.granted += q;
                }
            }
            Some("settle") => {
                let q = outstanding
                    .remove(&change["seq"].as_u64().unwrap())
                    .unwrap();
                let used = change["milliseconds"].as_u64().unwrap();
                assert!(used <= q);
                if change["reaped"] == false {
                    assert_eq!(used, q);
                }
                if episode.is_some() {
                    assert_eq!(
                        change["reaped"], false,
                        "B reaped accounting uses atomic close"
                    );
                }
                spent += used;
            }
            Some("recover") => {
                spent += outstanding.values().sum::<u64>();
                outstanding.clear();
                recoveries += 1;
            }
            Some("close_episode") => {
                let active = episode.take().expect("close without episode start");
                assert_eq!(change["nonce"].as_str(), Some(active.nonce.as_str()));
                let settled = spent.checked_sub(active.start_spent).unwrap();
                assert_eq!(active.granted, settled + outstanding.values().sum::<u64>());
                let elapsed = change["elapsed_ms"].as_u64().unwrap();
                let used = settled.max(active.granted.min(elapsed.max(1)));
                assert!((1..=active.granted).contains(&used));
                spent = active.start_spent + used;
                outstanding.clear();
                sealed = terminal_decision(&change["decision"], spent);
            }
            Some("recover_episode") => {
                let active = episode.take().expect("recover without episode start");
                assert_eq!(change["nonce"].as_str(), Some(active.nonce.as_str()));
                let unknown = outstanding.values().sum::<u64>();
                assert_eq!(active.granted, spent - active.start_spent + unknown);
                spent += unknown;
                outstanding.clear();
                assert!(spent > active.start_spent);
                recoveries += 1;
                sealed = terminal_decision(&change["decision"], spent);
            }
            _ => {}
        }
        assert!(outstanding.len() <= 2);
        assert!(outstanding.values().sum::<u64>() <= 50);
        assert!(spent + outstanding.values().sum::<u64>() <= 3000);
        assert!(episode_count <= 3000);
        assert!(spent + outstanding.values().sum::<u64>() >= episode_count);
        if let Some(active) = &episode {
            assert_eq!(
                active.granted,
                spent - active.start_spent + outstanding.values().sum::<u64>()
            );
            assert!(!sealed);
        }
    }
    let projected = store.code_ledger(&node.id).unwrap().unwrap();
    // The second conservative recovery may itself exhaust the balance; a
    // gratuitous third start must not be required in that valid terminal case.
    assert!(episode_count >= recoveries);
    assert_eq!(projected.episode_count, episode_count);
    assert_eq!(projected.next_seq, last + 1);
    assert!(episode.is_none() && projected.episode.is_none());
    assert!(sealed && projected.sealed);
    assert_eq!(recoveries, 2);
    assert!(outstanding.is_empty());
    assert!((1..=3000).contains(&spent));
    let persisted = store.code_ledger(&node.id).unwrap().unwrap();
    assert_eq!(persisted.spent_ms, spent);
    assert!(persisted.reserved.is_empty());
    assert!(persisted.owner.is_none());
    let output = node.output_envelope.unwrap();
    assert_eq!(output.stop_reason, acpflow::envelope::StopReason::Error);
    assert!(output.structured.is_null());
}

#[tokio::test]
async fn approval_preserves_the_latest_data_envelope_on_both_decisions() {
    for approved in [true, false] {
        let lab = Lab::new();
        lab.write(
            "decision.yaml",
            r#"acpflow_version: '1'
flow: { id: fruit-vote, contract_version: '1' }
runtimes: {}
nodes:
  - id: blend
    type: code
    input: {source: flow.input}
    code: 'return {mixture:input.count+23};'
    limits: {timeout_ms: 3000}
  - id: vote
    type: approval
    input: {template: 'Inspect mixture {{nodes.blend.output.structured}}'}
    approve_edge: endorsed
    reject_edge: dismissed
edges:
  - {id: arrival, from: start, to: blend}
  - {id: tasting, from: blend, to: vote}
  - {id: endorsed, from: vote, to: end}
  - {id: dismissed, from: vote, to: end}
"#,
        );
        let loaded = LoadedDefinition::load(&lab.root.join("decision.yaml")).unwrap();
        legacy_schema7::create_engine(
            &lab.root.join("state.sqlite"),
            "ballot",
            &loaded,
            &json!({"count":16}),
            &lab.root.join("work"),
        );
        let engine = host(&lab, Store::open(&lab.root.join("state.sqlite")).unwrap());
        assert_eq!(
            engine.drive("ballot").await.unwrap().status,
            acpflow::state::FlowStatus::WaitingHuman
        );
        let mut store = Store::open(&lab.root.join("state.sqlite")).unwrap();
        let request = store.pending_approvals(Some("ballot")).unwrap().remove(0);
        store
            .decide(
                &request.node_instance_id,
                Some(&request.request_id),
                approved,
                "independent ballot",
            )
            .unwrap();
        drop(store);
        let result = engine.drive("ballot").await.unwrap();
        let output = result.output.unwrap();
        assert_eq!(output.node_id, "blend");
        assert_eq!(output.structured, json!({"mixture":39}));
        engine.shutdown().await;
        acpflow::recovery::scan(&Store::open(&lab.root.join("state.sqlite")).unwrap()).unwrap();
    }
}
#[test]
fn redaction_does_not_mutate_the_raw_fingerprint_or_expand_schema_exemptions() {
    use acpflow::event::{NewEvent, redact};
    let raw = json!({"message":"Authorization: Bearer pretend-token-cedar-257 password=orchard-example", "schema":{"description":"password=orchard-example"},"nested":{"input_hash":"password=orchard-example"}});
    let before = raw.clone();
    let new = NewEvent {
        event_id: "unrelated-audit".into(),
        flow_instance_id: "orchard".into(),
        node_instance_id: None,
        kind: "independent_audit".into(),
        payload: raw,
    };
    let fingerprint = new.content_hash().unwrap();
    let masked = redact(&new.payload, &[]);
    assert_eq!(new.payload, before);
    assert_eq!(new.content_hash().unwrap(), fingerprint);
    assert_ne!(masked, new.payload);
    for value in [
        &masked["message"],
        &masked["schema"]["description"],
        &masked["nested"]["input_hash"],
    ] {
        let text = value.as_str().unwrap();
        assert!(!text.contains("orchard-example"));
        assert!(!text.contains("pretend-token-cedar-257"));
    }
    let other = NewEvent {
        payload: json!({"message":"Authorization: Bearer pretend-token-cedar-258 password=orchard-example", "schema":{"description":"password=orchard-example"},"nested":{"input_hash":"password=orchard-example"}}),
        ..new
    };
    assert_eq!(redact(&other.payload, &[]), masked);
    assert_ne!(other.content_hash().unwrap(), fingerprint);
}

#[tokio::test]
async fn large_native_work_and_oversized_results_are_bounded_failures() {
    for (source, limit) in [
        ("return JSON.parse('['+'0,'.repeat(8000000)+'0]');", 100),
        ("return 'x'.repeat(1048577);", 3000),
    ] {
        let lab = Lab::new();
        lab.prepare(source, "");
        let definition = fs::read_to_string(lab.root.join("definition.yaml"))
            .unwrap()
            .replace("timeout_ms: 3000", &format!("timeout_ms: {limit}"));
        lab.write("definition.yaml", &definition);
        let loaded = LoadedDefinition::load(&lab.root.join("definition.yaml")).unwrap();
        let engine = host(&lab, Store::open(&lab.root.join("state.sqlite")).unwrap());
        engine
            .create("bounded", &loaded, &json!({}), &lab.root.join("work"))
            .unwrap();
        let begin = std::time::Instant::now();
        let result = engine.drive("bounded").await.unwrap();
        assert!(begin.elapsed() < std::time::Duration::from_secs(4));
        assert_eq!(result.status, acpflow::state::FlowStatus::Failed);
        engine.shutdown().await;
        let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
        let node = store.nodes("bounded").unwrap().remove(0);
        let output = node.output_envelope.as_ref().unwrap();
        assert_eq!(output.stop_reason, acpflow::envelope::StopReason::Error);
        assert!(output.structured.is_null());
        let ledger = store.code_ledger(&node.id).unwrap().unwrap();
        assert!(ledger.owner.is_none());
        assert!(ledger.reserved.is_empty());
        acpflow::recovery::scan(&store).unwrap();
    }
}

#[test]
fn schema_work_cannot_extend_the_worker_execution_window() {
    // All branches accept this value. Resource rejection cannot be explained by an invalid instance.
    let schema = json!({"type":"string","allOf":(0..1800).map(|_|json!({"pattern":"^q+$"})).collect::<Vec<_>>()});
    let lab = Lab::new();
    lab.write("scan.json", &schema.to_string());
    let result = lab.run(
        "return 'qq';",
        "    output_contract: {schema_ref: scan.json}\n",
    );
    let diagnostic = || {
        let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
        let reasons = store
            .events(Some("independent-case"))
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == "NodeFailed")
            .map(|e| e.payload)
            .collect::<Vec<_>>();
        let node = store.nodes("independent-case").unwrap().remove(0);
        format!(
            "exit={:?}; reasons={:?}; ledger={:?}; stderr={}",
            result.status.code(),
            reasons,
            store.code_ledger(&node.id).unwrap(),
            String::from_utf8_lossy(&result.stderr)
        )
    };
    assert!(
        result.status.success(),
        "small schema-positive control: {}",
        diagnostic()
    );
    assert_eq!(lab.envelope()["structured"], "qq");
    let lab = Lab::new();
    lab.write("scan.json", &schema.to_string());
    lab.prepare(
        "return 'q'.repeat(280000);",
        "    output_contract: {schema_ref: scan.json}\n",
    );
    let yaml = fs::read_to_string(lab.root.join("definition.yaml"))
        .unwrap()
        .replace("timeout_ms: 3000", "timeout_ms: 180");
    lab.write("definition.yaml", &yaml);
    let start = std::time::Instant::now();
    let result = Command::new(env!("CARGO_BIN_EXE_acpflow"))
        .arg("run")
        .arg(lab.root.join("definition.yaml"))
        .arg("--input")
        .arg(lab.root.join("incoming.json"))
        .arg("--db")
        .arg(lab.root.join("state.sqlite"))
        .args(["--id", "independent-case", "--workspace"])
        .arg(lab.root.join("work"))
        .output()
        .unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    assert_clean_failure(&lab, result);
    let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
    let node = store.nodes("independent-case").unwrap().remove(0);
    let ledger = store.code_ledger(&node.id).unwrap().unwrap();
    assert!(ledger.spent_ms <= 180);
    assert!(ledger.owner.is_none());
    assert!(ledger.reserved.is_empty());
    assert!(
        !store
            .events(Some("independent-case"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "NodeComplete")
    );
    acpflow::recovery::scan(&store).unwrap();
}

#[tokio::test]
async fn fixed_cutoff_is_timeout_while_a_forged_timeout_exception_remains_js_error() {
    for (source, expected, timeout) in [
        ("for(;;){}", "timeout", 160),
        (
            "throw new Error('timeout stack oom fabricated classification');",
            "js_error",
            3000,
        ),
    ] {
        for _ in 0..6 {
            let lab = Lab::new();
            lab.prepare(source, "");
            let yaml = fs::read_to_string(lab.root.join("definition.yaml"))
                .unwrap()
                .replace("timeout_ms: 3000", &format!("timeout_ms: {timeout}"));
            lab.write("definition.yaml", &yaml);
            let loaded = LoadedDefinition::load(&lab.root.join("definition.yaml")).unwrap();
            let engine = host(&lab, Store::open(&lab.root.join("state.sqlite")).unwrap());
            engine
                .create(
                    "classification",
                    &loaded,
                    &json!({}),
                    &lab.root.join("work"),
                )
                .unwrap();
            assert_eq!(
                engine.drive("classification").await.unwrap().status,
                acpflow::state::FlowStatus::Failed
            );
            engine.shutdown().await;
            let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
            let events = store.events(Some("classification")).unwrap();
            let failed = events.iter().find(|e| e.kind == "NodeFailed").unwrap();
            assert_eq!(failed.payload["reason"], expected);
            assert!(!events.iter().any(|e| e.kind == "NodeComplete"));
        }
    }
}
// The separate private worker-channel probe uses the shared fixed epoch and
// inspects actual Result frames: a loop must report timeout, while an immediate
// forged timeout exception remains js_error. Each probe uses a fresh process;
// Frozen03 is its red control.

#[test]
fn repeated_schema_positive_control_survives_fresh_ledger_transactions() {
    let schema = json!({"type":"string","allOf":(0..1800).map(|_|json!({"pattern":"^q+$"})).collect::<Vec<_>>()});
    for iteration in 0..24 {
        let lab = Lab::new();
        lab.write("scan.json", &schema.to_string());
        let result = lab.run(
            "return 'qq';",
            "    output_contract: {schema_ref: scan.json}\n",
        );
        let store = Store::open(&lab.root.join("state.sqlite")).unwrap();
        let node = store.nodes("independent-case").unwrap().remove(0);
        let ledger = store.code_ledger(&node.id).unwrap().unwrap();
        let failures = store
            .events(Some("independent-case"))
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == "NodeFailed")
            .map(|e| e.payload)
            .collect::<Vec<_>>();
        assert!(
            result.status.success(),
            "iteration={iteration}, ledger={ledger:?}, failures={failures:?}"
        );
        assert_eq!(node.output_envelope.as_ref().unwrap().structured, "qq");
        assert!(ledger.spent_ms <= 3000);
        assert!(ledger.owner.is_none());
        assert!(ledger.reserved.is_empty());
        acpflow::recovery::scan(&store).unwrap();
    }
}
#[test]
fn internal_code_optimization_cannot_be_injected_or_spread_to_business_payloads() {
    let lab = Lab::new();
    lab.prepare("return 13;", "");
    let loaded = LoadedDefinition::load(&lab.root.join("definition.yaml")).unwrap();
    let mut store = Store::open(&lab.root.join("state.sqlite")).unwrap();
    let canary = "invented_flow_secret_cedar_962";
    store
        .create_flow(
            "guard",
            &loaded,
            &json!({"password":canary}),
            &lab.root.join("work"),
        )
        .unwrap();
    let node = store.nodes("guard").unwrap().remove(0);
    let before = store.events(Some("guard")).unwrap().len();
    for kind in [
        "CodeInitialized",
        "CodeSliceReserved",
        "CodeWorkerOwned",
        "CodeSliceSettled",
    ] {
        let event = acpflow::event::NewEvent {
            event_id: format!("injected-{kind}"),
            flow_instance_id: "guard".into(),
            node_instance_id: Some(node.id.clone()),
            kind: kind.into(),
            payload: json!({"code_control":{"change":{"action":"initialize","limit_ms":3000},"value":canary}}),
        };
        assert!(store.record(event).is_err());
        assert_eq!(store.events(Some("guard")).unwrap().len(), before);
    }
    let event = acpflow::event::NewEvent {
        event_id: "business-with-control-looking-data".into(),
        flow_instance_id: "guard".into(),
        node_instance_id: Some(node.id),
        kind: "session_update".into(),
        payload: json!({"code_control":{"value":canary,"change":{"action":"own","identity":{"nonce":canary}}},"message":canary}),
    };
    store.record(event).unwrap();
    let events = store.events(Some("guard")).unwrap();
    let recorded = events.last().unwrap();
    let encoded = serde_json::to_string(&recorded.payload).unwrap();
    assert!(!encoded.contains(canary));
    assert!(encoded.contains("REDACTED"));
    acpflow::recovery::scan(&store).unwrap();
}
