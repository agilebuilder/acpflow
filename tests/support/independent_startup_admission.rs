//! Independent exact admission setup. No Store lock is held while gating.
use super::Engine;
use crate::{definition::LoadedDefinition, state::FlowStatus, store::Store};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
fn worker() -> PathBuf {
    let current = std::env::current_exe().unwrap();
    let name = if cfg!(windows) {
        "acpflow-code-worker.exe"
    } else {
        "acpflow-code-worker"
    };
    current
        .ancestors()
        .skip(1)
        .map(|p| p.join(name))
        .find(|p| p.is_file())
        .expect("build ordinary worker before lib checks")
}
fn setup(root: &Path) -> (Engine, PathBuf) {
    let path = root.join("definition.json");
    std::fs::write(&path,serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"admit","contract_version":"1"},"runtimes":{},"nodes":[{"id":"fold","type":"code","input":{"source":"flow.input"},"code":"return {fold:input.a*7+3};","limits":{"timeout_ms":10000,"memory_mb":64,"stack_kb":256,"output_bytes":1024}}],"edges":[{"id":"first","from":"start","to":"fold"},{"id":"last","from":"fold","to":"end"}]})).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let database = root.join("admission.db");
    let engine = Engine::new(Store::open(&database).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(worker())
        .with_code_concurrency(2)
        .unwrap();
    for id in ["waiting", "following"] {
        engine
            .create(id, &definition, &json!({"a":3}), root)
            .unwrap();
    }
    (engine, database)
}
async fn original_slot_taken(engine: &Engine) {
    let start = Instant::now();
    while engine.code_slots.available_permits() != 1 {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "original pool acquisition premise missing"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(engine.code_startup.available_permits(), 0);
}
fn no_episode(database: &Path) {
    let store = Store::open(database).unwrap();
    let node = store.nodes("waiting").unwrap().remove(0);
    assert!(store.code_ledger(&node.id).unwrap().is_none());
    assert!(
        !store
            .events(Some("waiting"))
            .unwrap()
            .iter()
            .any(|e| e.kind.starts_with("Code"))
    );
    store.verify_chain().unwrap();
}
async fn follows(engine: &Engine, database: &Path) {
    let result = tokio::time::timeout(Duration::from_secs(20), engine.drive("following"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
    assert_eq!(result.output.unwrap().structured, json!({"fold":24}));
    assert_eq!(engine.code_startup.available_permits(), 1);
    assert_eq!(engine.code_slots.available_permits(), 2);
    let store = Store::open(database).unwrap();
    let node = store.nodes("following").unwrap().remove(0);
    let ledger = store.code_ledger(&node.id).unwrap().unwrap();
    assert!(
        ledger.sealed
            && ledger.episode.is_none()
            && ledger.owner.is_none()
            && ledger.reserved.is_empty()
    );
    ledger.validate().unwrap();
    store.verify_chain().unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_wait_has_no_worker_reservation_or_execution_charge() {
    let root = tempfile::tempdir().unwrap();
    let (engine, database) = setup(root.path());
    let engine = Arc::new(engine);
    let gate = engine.code_startup.clone().acquire_owned().await.unwrap();
    let task = {
        let e = engine.clone();
        tokio::spawn(async move { e.drive("waiting").await })
    };
    original_slot_taken(&engine).await;
    no_episode(&database);
    tokio::time::sleep(Duration::from_millis(60)).await;
    no_episode(&database);
    drop(gate);
    let outcome = task.await.unwrap().unwrap();
    assert_eq!(outcome.status, FlowStatus::Succeeded);
    follows(&engine, &database).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_cancel_while_admission_waiting_releases_original_slot() {
    let root = tempfile::tempdir().unwrap();
    let (engine, database) = setup(root.path());
    let engine = Arc::new(engine);
    let gate = engine.code_startup.clone().acquire_owned().await.unwrap();
    let task = {
        let e = engine.clone();
        tokio::spawn(async move { e.drive("waiting").await })
    };
    original_slot_taken(&engine).await;
    no_episode(&database);
    engine.cancel("waiting").unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::Cancelled);
    no_episode(&database);
    assert_eq!(engine.code_slots.available_permits(), 2);
    drop(gate);
    follows(&engine, &database).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_cancel_is_rechecked_after_admission_is_obtained() {
    let root = tempfile::tempdir().unwrap();
    let (engine, database) = setup(root.path());
    let engine = Arc::new(engine);
    let gate = engine.code_startup.clone().acquire_owned().await.unwrap();
    let task = {
        let e = engine.clone();
        tokio::spawn(async move { e.drive("waiting").await })
    };
    original_slot_taken(&engine).await;
    no_episode(&database);
    Store::open(&database)
        .unwrap()
        .terminate("waiting", FlowStatus::Cancelled, "external_cancel")
        .unwrap();
    no_episode(&database);
    drop(gate);
    let outcome = task.await.unwrap().unwrap();
    assert_eq!(outcome.status, FlowStatus::Cancelled);
    no_episode(&database);
    follows(&engine, &database).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandoned_admission_future_does_not_leave_an_execution_permit() {
    let root = tempfile::tempdir().unwrap();
    let (engine, database) = setup(root.path());
    let engine = Arc::new(engine);
    let gate = engine.code_startup.clone().acquire_owned().await.unwrap();
    let task = {
        let e = engine.clone();
        tokio::spawn(async move { e.drive("waiting").await })
    };
    original_slot_taken(&engine).await;
    no_episode(&database);
    task.abort();
    assert!(matches!(task.await,Err(error) if error.is_cancelled()));
    assert_eq!(engine.code_slots.available_permits(), 2);
    no_episode(&database);
    drop(gate);
    follows(&engine, &database).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creation_error_returns_startup_admission_after_supervision() {
    let root = tempfile::tempdir().unwrap();
    let (mut engine, database) = setup(root.path());
    let actual = engine.code_worker.clone();
    engine.code_worker = root.path().join("absent-native-worker");
    let result = engine.drive("waiting").await.unwrap();
    assert_eq!(result.status, FlowStatus::Failed);
    assert_eq!(engine.code_startup.available_permits(), 1);
    assert_eq!(engine.code_slots.available_permits(), 2);
    let store = Store::open(&database).unwrap();
    let node = store.nodes("waiting").unwrap().remove(0);
    let l = store.code_ledger(&node.id).unwrap().unwrap();
    l.validate().unwrap();
    assert!(l.sealed && l.owner.is_none() && l.episode.is_none() && l.reserved.is_empty());
    assert!(l.spent_ms >= 1);
    drop(store);
    engine.code_worker = actual;
    follows(&engine, &database).await;
}
