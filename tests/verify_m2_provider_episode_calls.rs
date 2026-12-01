//! Independent B provider witness: own public-observer delay, no developer fixture.
//! v0.6 maintenance: legacy cases use schema007 data; original assertions remain.
#[path = "support/legacy_schema7.rs"]
mod legacy_schema7;
use acpflow::{
    code::{CodeResult, SecretProvider},
    definition::LoadedDefinition,
    engine::Engine,
    state::NodeStatus,
    store::Store,
};
use serde_json::json;
use std::{
    fs,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const VALUE: &str = "independent-fixture-value-9147";
const REVISION: &str = "orchid-frozen-17";
struct Provider {
    rotated: AtomicBool,
    versions: AtomicU64,
    calls: AtomicU64,
    refs: Mutex<Vec<(String, String)>>,
}
impl SecretProvider for Provider {
    fn version(&self, name: &str) -> CodeResult<String> {
        assert_eq!(name, "ORCHID_ACCESS");
        self.versions.fetch_add(1, Ordering::SeqCst);
        Ok(if self.rotated.load(Ordering::SeqCst) {
            "orchid-later-28"
        } else {
            REVISION
        }
        .into())
    }
    fn resolve(&self, name: &str, version: &str) -> CodeResult<String> {
        assert_eq!((name, version), ("ORCHID_ACCESS", REVISION));
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.refs
            .lock()
            .unwrap()
            .push((name.into(), version.into()));
        Ok(VALUE.into())
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_episodes_each_resolve_the_frozen_revision_and_terminal_is_quiet() {
    let root = std::env::temp_dir()
        .join("acpflow-independent-provider-evidence")
        .join(format!(
            "witness-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::create_dir_all(&root).unwrap();
    let definition = json!({"acpflow_version":"1","flow":{"id":"orchid-provider-proof","contract_version":"1"},"runtimes":{},"nodes":[{"id":"work","type":"code","input":{"source":"flow.input"},"code":"return {doubled:input.base*2,length:secrets.ORCHID_ACCESS.length};","secrets":["ORCHID_ACCESS"],"limits":{"timeout_ms":3000}}],"edges":[{"id":"enter","from":"start","to":"work"},{"id":"done","from":"work","to":"end"}]});
    fs::write(
        root.join("flow.json"),
        serde_json::to_vec(&definition).unwrap(),
    )
    .unwrap();
    let loaded = LoadedDefinition::load(&root.join("flow.json")).unwrap();
    let db = root.join("state.sqlite");
    let provider = Arc::new(Provider {
        rotated: AtomicBool::new(false),
        versions: AtomicU64::new(0),
        calls: AtomicU64::new(0),
        refs: Mutex::new(Vec::new()),
    });
    let observations = Arc::new(Mutex::new(Vec::<(i64, u64)>::new()));
    let delayed = Arc::new(AtomicBool::new(false));
    let obs_provider = provider.clone();
    let obs_counts = observations.clone();
    let obs_delayed = delayed.clone();
    legacy_schema7::create_engine(
        &db,
        "orchid",
        &loaded,
        &json!({"base":43}),
        &root.join("work"),
    );
    let engine = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |event| {
            if event.node_instance_id.as_deref() == Some("orchid:work") {
                if event.kind == "NodeStart" {
                    obs_provider.rotated.store(true, Ordering::SeqCst);
                }
                if event.kind == "CodeEpisodeStarted" {
                    obs_counts
                        .lock()
                        .unwrap()
                        .push((event.seq, obs_provider.calls.load(Ordering::SeqCst)));
                }
                // Exceeds the original two <=25ms slices, without changing any budget.
                // The owned genuine worker must expire; only the first ownership is delayed.
                if event.kind == "CodeWorkerOwned" && !obs_delayed.swap(true, Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(120));
                }
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
    .with_secret_provider(provider.clone());

    let outcome = tokio::time::timeout(Duration::from_secs(30), engine.drive("orchid"))
        .await
        .unwrap()
        .unwrap();
    let store = Store::open_read_only(&db).unwrap();
    let node = store.node("orchid:work").unwrap();
    let ledger = store.code_ledger(&node.id).unwrap().unwrap();
    let events = store.events(Some("orchid")).unwrap();
    let started: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeStarted")
        .collect();
    let closed: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeClosed")
        .collect();
    let observed = observations.lock().unwrap().clone();
    let calls = provider.calls.load(Ordering::SeqCst);
    let decisions: Vec<_> = closed
        .iter()
        .map(|e| {
            e.payload["code_control"]["change"]["decision"]["decision"]
                .as_str()
                .unwrap_or("invalid")
        })
        .collect();
    let proof = json!({"versions":provider.versions.load(Ordering::SeqCst),"resolutions":calls,"forced_first_owned_delay_ms":120,"owned_delay_used":delayed.load(Ordering::SeqCst),"starts":started.iter().map(|e|e.seq).collect::<Vec<_>>(),"observations":observed,"close_decisions":decisions,"ledger":ledger});
    fs::write(
        root.join("proof.json"),
        serde_json::to_vec_pretty(&proof).unwrap(),
    )
    .unwrap();
    println!(
        "independent_provider_witness resolutions={calls} episodes={}",
        ledger.episode_count
    );
    assert_eq!(node.status, NodeStatus::Succeeded);
    assert_eq!(node.attempt, 1);
    assert_eq!(
        outcome.output.unwrap().structured,
        json!({"doubled":86,"length":VALUE.len()})
    );
    assert!(delayed.load(Ordering::SeqCst) && ledger.episode_count >= 2);
    assert_eq!(provider.versions.load(Ordering::SeqCst), 1);
    assert_eq!(calls, ledger.episode_count);
    assert_eq!(started.len() as u64, ledger.episode_count);
    assert_eq!(closed.len(), started.len());
    assert_eq!(
        observed.iter().map(|r| r.0).collect::<Vec<_>>(),
        started.iter().map(|e| e.seq).collect::<Vec<_>>()
    );
    assert_eq!(
        observed.iter().map(|r| r.1).collect::<Vec<_>>(),
        (1..=ledger.episode_count).collect::<Vec<_>>()
    );
    assert!(
        decisions[..decisions.len() - 1]
            .iter()
            .all(|d| *d == "retry")
    );
    assert_eq!(decisions.last(), Some(&"success"));
    assert!(
        ledger.sealed
            && ledger.reserved.is_empty()
            && ledger.owner.is_none()
            && ledger.episode.is_none()
    );
    assert!(ledger.episode_count <= ledger.spent_ms && ledger.spent_ms <= 3000);
    let frozen: acpflow::code::frozen::FrozenInputs =
        serde_json::from_str(node.input_snapshot.as_ref().unwrap()).unwrap();
    assert_eq!(
        frozen.secret_refs.get("ORCHID_ACCESS").map(String::as_str),
        Some(REVISION)
    );
    assert!(
        provider
            .refs
            .lock()
            .unwrap()
            .iter()
            .all(|(n, v)| frozen.secret_refs.get(n) == Some(v))
    );
    let before = serde_json::to_value(&ledger).unwrap();
    let event_count = events.len();
    drop(store);
    engine.drive("orchid").await.unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls);
    assert_eq!(provider.versions.load(Ordering::SeqCst), 1);
    let store = Store::open_read_only(&db).unwrap();
    assert_eq!(store.events(Some("orchid")).unwrap().len(), event_count);
    assert_eq!(
        serde_json::to_value(store.code_ledger(&node.id).unwrap().unwrap()).unwrap(),
        before
    );
    drop(store);
    engine.shutdown().await;
    drop(engine);
    let connection = rusqlite::Connection::open(&db).unwrap();
    let busy: i64 = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .unwrap();
    assert_eq!(busy, 0);
    drop(connection);
    assert!(
        !fs::read(&db)
            .unwrap()
            .windows(VALUE.len())
            .any(|v| v == VALUE.as_bytes())
    );
}
