//! Regression for the merged Some(Engine) transport cleanup continuation.
//! This module must run alone: existing deterministic hooks use process env.
use crate::{
    Error,
    definition::LoadedDefinition,
    integration::{facade::Integration, profile::LaunchProfile, request::Request},
    state::NodeStatus,
    store::Store,
};
use rusqlite::types::Value;
use serde_json::json;
use std::{
    collections::BTreeMap,
    future::Future,
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll, Waker},
    time::Duration,
};

struct Unblock(PathBuf);
impl Drop for Unblock {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.0, b"release owned fixture");
    }
}

fn application_rows(store: &Store) -> BTreeMap<String, Vec<Vec<String>>> {
    let mut names = store.connection.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
    let tables = names
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    tables
        .into_iter()
        .map(|table| {
            let mut query = store
                .connection
                .prepare(&format!("SELECT * FROM \"{}\"", table.replace('"', "\"\"")))
                .unwrap();
            let width = query.column_count();
            let mut rows = query
                .query_map([], |row| {
                    (0..width)
                        .map(|i| row.get::<_, Value>(i).map(|v| format!("{v:?}")))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            rows.sort();
            (table, rows)
        })
        .collect()
}

#[ignore = "requires an explicitly frozen worker and retained qualification evidence"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn some_engine_stop_settles_code_after_native_branch_without_reviving() {
    let mut temporary = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(temporary.path()).unwrap();
    if let Some(index) = std::env::var_os("M3_COMBINED_CODE_EVIDENCE") {
        temporary.disable_cleanup(true);
        std::fs::create_dir_all(&index).unwrap();
        std::fs::write(
            PathBuf::from(index).join(format!("{}.json", std::process::id())),
            json!({"root": root, "retained": true}).to_string(),
        )
        .unwrap();
    }
    let database = root.join("state.db");
    let private = root.join("private");
    LaunchProfile::create_directory(&private).unwrap();
    drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
    crate::integration::upgrade::guard2(&database, &private.join("pre-guard.db")).unwrap();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let definition = root.join("workflow.json");
    std::fs::write(&definition, json!({
        "acpflow_version":"1", "flow":{"id":"combined-stop-regression","contract_version":"1"},
        "runtimes":{},
        "nodes":[{"id":"calculation","type":"code","input":{"source":"flow.input"},"code":"return 137;","limits":{"timeout_ms":60000}}],
        "edges":[{"id":"in","from":"start","to":"calculation"},{"id":"out","from":"calculation","to":"end"}]
    }).to_string()).unwrap();
    let mut service = Integration::open(&database).unwrap();
    let revision = service
        .register_workflow(
            "combined-stop",
            &LoadedDefinition::load(&definition).unwrap(),
            &workspace,
        )
        .unwrap();
    let (principal, token) = service.create_principal().unwrap();
    service
        .allow_workflow(&principal, "combined-stop", &revision)
        .unwrap();
    let caller = service.authenticate(&principal, &token).unwrap();
    let request = Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"combined-stop","revision":revision,"input":{},"idempotencyKey":"combined-stop-once"})).unwrap()).unwrap();
    let mut controller = service
        .start(&caller, &request)
        .unwrap()
        .controller
        .unwrap();
    let owner = controller.control();
    let flow = controller.flow_id().to_owned();
    let node = Store::open_read_only(&database)
        .unwrap()
        .nodes(&flow)
        .unwrap()
        .remove(0)
        .id;
    let marker = root.join("owned.marker");
    let release = root.join("owned.release");
    let _release = Unblock(release.clone());
    unsafe {
        std::env::set_var("ACPFLOW_TEST_PAUSE", format!("code-worker-owned:{node}"));
        std::env::set_var("ACPFLOW_TEST_MARKER", &marker);
        std::env::set_var("ACPFLOW_TEST_RELEASE", &release);
    }
    let worker =
        PathBuf::from(std::env::var_os("M3_COMBINED_CODE_WORKER").expect("frozen worker required"));
    let engine = controller
        .make_engine(Arc::new(|_| Ok(())), Some(&worker))
        .unwrap();
    let driver_engine = engine.clone();
    let driver_flow = flow.clone();
    let driver = tokio::spawn(async move { driver_engine.drive(&driver_flow).await });
    tokio::time::timeout(Duration::from_secs(20), async {
        while !marker.exists() {
            assert!(
                !driver.is_finished(),
                "must reach the actual owned worker barrier"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let initial = Store::open_read_only(&database).unwrap();
    let lock_database = initial.database_path().to_owned();
    let before = initial.code_ledger(&node).unwrap().unwrap();
    assert!(before.owner.is_some() && before.episode.is_some());
    let unknown: u64 = before.reserved.iter().map(|s| s.milliseconds).sum();
    assert!(unknown > 0 && before.spent_ms + unknown < before.limit_ms);
    let old_events = initial.events(Some(&flow)).unwrap();
    let old_starts = old_events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeStarted")
        .count();
    let before_guard = application_rows(&initial);
    assert!(
        matches!(
            owner.stop_retained_runtime(Some(engine.clone())).await,
            Err(Error::Transition)
        ),
        "a live business owner cannot invoke cleanup"
    );
    assert_eq!(
        application_rows(&Store::open_read_only(&database).unwrap()),
        before_guard
    );
    drop(initial);
    assert!(
        matches!(owner.quarantine(), Err(Error::Busy)),
        "native supervisor retains the real flow lock"
    );
    assert!(!owner.authority.live.load(Ordering::Acquire));
    let retained = owner
        .quarantined_engine()
        .unwrap()
        .expect("real retained Engine");
    assert!(Arc::ptr_eq(&engine, &retained));
    driver.abort();
    assert!(matches!(driver.await, Err(error) if error.is_cancelled()));
    let held_rows = application_rows(&Store::open_read_only(&database).unwrap());
    let mut stopping = Box::pin(owner.stop_retained_runtime(Some(retained.clone())));
    assert!(
        matches!(
            stopping
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ),
        "Some Engine must await its real Code supervisor"
    );
    assert!(Store::maintenance_lock(&lock_database, &flow).is_err());
    assert_eq!(
        application_rows(&Store::open_read_only(&database).unwrap()),
        held_rows,
        "no fence/ledger write while Code remains held"
    );
    std::fs::write(&release, b"allow exact worker retirement").unwrap();
    tokio::time::timeout(Duration::from_secs(20), stopping)
        .await
        .unwrap()
        .unwrap();
    let mut settled = owner.store().unwrap();
    let after = settled.code_ledger(&node).unwrap().unwrap();
    assert_eq!(
        after.spent_ms,
        before.spent_ms + unknown,
        "Some branch must not return early after native cleanup"
    );
    assert_eq!(after.next_seq, before.next_seq);
    assert_eq!(after.episode_count, before.episode_count);
    assert!(
        after.owner.is_none()
            && after.episode.is_none()
            && after.reserved.is_empty()
            && !after.sealed
    );
    assert_eq!(settled.node(&node).unwrap().status, NodeStatus::Running);
    assert!(settled.node(&node).unwrap().output_envelope.is_none());
    let events = settled.events(Some(&flow)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CodeEpisodeStarted")
            .count(),
        old_starts
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CodeEpisodeRecovered")
            .count(),
        1
    );
    let new_kinds: Vec<_> = events
        .iter()
        .filter(|e| e.seq > old_events.last().unwrap().seq)
        .map(|e| e.kind.as_str())
        .collect();
    assert_eq!(
        new_kinds,
        ["IntegrationDriverQuiescing", "CodeEpisodeRecovered"],
        "cleanup adds neither dispatch nor output/terminal/native grants"
    );
    let durable = application_rows(&settled);
    assert!(
        settled.recover_code_episode(&node).is_err(),
        "ordinary business writes remain fenced"
    );
    assert_eq!(
        application_rows(&settled),
        durable,
        "business refusal does not mutate application rows"
    );
    drop(settled);
    tokio::time::timeout(
        Duration::from_secs(20),
        owner.stop_retained_runtime(Some(retained)),
    )
    .await
    .unwrap()
    .unwrap();
    let replayed = owner.store().unwrap();
    assert_eq!(
        application_rows(&replayed),
        durable,
        "repeat complete Some route changes no application rows"
    );
    assert!(!owner.authority.live.load(Ordering::Acquire));
    assert!(controller.open_store().is_err());
    assert!(
        owner.authority.lock.lock().unwrap().is_some(),
        "operation custody remains held"
    );
    assert!(
        Store::maintenance_lock(&lock_database, &owner.authority.operation).is_err(),
        "exact operation OS lock is still exclusive"
    );
    let phase: (String, i64) = replayed
        .connection
        .query_row(
            "SELECT phase,epoch FROM integration_controllers WHERE operation_id=?1",
            [&owner.authority.operation],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(phase, ("quiescing".into(), owner.authority.epoch as i64));
}
