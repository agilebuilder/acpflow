//! Independent regression for a committed child failure before its internal
//! flow is sealed. Uses the existing committed Observer boundary, no sleeps.
use acpflow::{
    definition::LoadedDefinition,
    engine::Engine,
    state::{FlowStatus, NodeStatus},
    store::Store,
};
use serde_json::json;
use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_failed_child_without_driver_is_sealed_failed_before_parent_retry() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let missing = dir.path().join("not-installed-independent-agent.exe");
    assert!(!missing.exists());
    let definition = json!({"acpflow_version":"1","flow":{"id":"committed-failure","contract_version":"1"},
  "runtimes":{"r":{"command":missing.to_str().unwrap(),"args":[]}},
  "nodes":[{"id":"work","type":"agent","runtime":"r","fan_out":{"items":"flow.input.items","max_items":1,"concurrency":1},"input":{"template":"{{item}}"},"output_contract":{"structured":"none"},"limits":{"timeout":"30s","retry":{"max_attempts":2,"backoff":"exponential"}}}],
  "edges":[{"id":"begin","from":"start","to":"work"},{"id":"done","from":"work","to":"end"}]});
    let path = dir.path().join("flow.yaml");
    fs::write(&path, serde_yaml::to_string(&definition).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let fired = Arc::new(AtomicBool::new(false));
    let flag = fired.clone();
    let engine = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |event| {
            // If the coordinator observes the committed NodeFailed before it
            // receives the failed child task, stop it at its own committed
            // latch too. Neither scheduling order may seal/cancel the child
            // before this test snapshots the exact pre-seal state.
            if event.kind == "FanOutFailed"
                && event.flow_instance_id == "parent"
                && flag.load(Ordering::SeqCst)
            {
                return Err(acpflow::Error::Storage);
            }
            if event.kind == "NodeFailed"
                && event.flow_instance_id != "parent"
                && !flag.swap(true, Ordering::SeqCst)
            {
                return Err(acpflow::Error::Storage);
            }
            Ok(())
        }),
    );
    engine
        .create(
            "parent",
            &definition,
            &json!({"items":["one"]}),
            &dir.path().join("workspace"),
        )
        .unwrap();
    assert!(matches!(
        engine.drive("parent").await,
        Err(acpflow::Error::Storage)
    ));
    assert!(fired.load(Ordering::SeqCst));
    let store = Store::open_read_only(&db).unwrap();
    let parent = store.nodes("parent").unwrap().remove(0);
    let snapshot = parent.input_snapshot.clone();
    let first = store.fan_out_children(&parent.id, 1).unwrap();
    assert_eq!(first.len(), 1);
    let original = &first[0];
    assert_eq!(
        store.flow(original).unwrap().status,
        FlowStatus::Running,
        "precise pre-seal window was not reached"
    );
    let child = store.nodes(original).unwrap().remove(0);
    assert_eq!(child.status, NodeStatus::Failed);
    let original_failure = store
        .events(Some(original))
        .unwrap()
        .into_iter()
        .find(|e| e.kind == "NodeFailed")
        .unwrap();
    drop(store);
    engine.shutdown().await;
    drop(engine);
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    assert_eq!(
        engine.drive("parent").await.unwrap().status,
        FlowStatus::Failed
    );
    let store = Store::open_read_only(&db).unwrap();
    assert_eq!(
        store.flow(original).unwrap().status,
        FlowStatus::Failed,
        "a committed failure must never be relabelled as sibling cancellation"
    );
    let current = store.node(&parent.id).unwrap();
    assert_eq!(current.attempt, 2);
    assert_eq!(current.input_snapshot, snapshot);
    let second = store.fan_out_children(&parent.id, 2).unwrap();
    assert_eq!(second.len(), 1);
    assert_ne!(first, second);
    for id in first.iter().chain(&second) {
        assert_eq!(store.flow(id).unwrap().status, FlowStatus::Failed);
        assert_eq!(store.nodes(id).unwrap()[0].status, NodeStatus::Failed);
        let events = store.events(Some(id)).unwrap();
        assert!(!events.iter().any(|e| e.kind == "CancelRequested"));
        assert_eq!(events.iter().filter(|e| e.kind == "FlowFailed").count(), 1);
    }
    let replayed = store
        .events(Some(original))
        .unwrap()
        .into_iter()
        .find(|e| e.event_id == original_failure.event_id)
        .unwrap();
    assert_eq!(replayed.hash, original_failure.hash);
    assert_eq!(store.flow_metering("parent").unwrap().turns, 0);
    drop(store);
    engine.shutdown().await;
}
