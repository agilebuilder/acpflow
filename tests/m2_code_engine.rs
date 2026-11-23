//! Developer engine integration checks; independent phase verification is separate.
use acpflow::{
    code::{CodeError, frozen::FrozenInputs},
    definition::{LoadedDefinition, Node},
    engine::Engine,
    envelope::StopReason,
    event, recovery,
    state::{FlowStatus, NodeStatus},
    store::Store,
};
use serde_json::json;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
fn definition(root: &Path, source: &str, extra: &str) -> LoadedDefinition {
    std::fs::write(root.join("flow.yaml"),format!("acpflow_version: '1'\nflow: {{id: code-test, contract_version: '1'}}\nruntimes: {{}}\nnodes:\n  - id: transform\n    type: code\n    input: {{source: flow.input}}\n    code: {}\n    limits: {{timeout_ms: 3000}}\n{}\nedges:\n  - {{id: entry, from: start, to: transform}}\n  - {{id: done, from: transform, to: end}}\n",serde_json::to_string(source).unwrap(),extra)).unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}
fn make_engine(root: &Path) -> Engine {
    Engine::new(
        Store::open(&root.join("db.sqlite")).unwrap(),
        Arc::new(|_| Ok(())),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
fn machine_diagnostics(root: &Path) -> serde_json::Value {
    let Ok(store) = Store::open(&root.join("db.sqlite")) else {
        return json!({"state":"unknown"});
    };
    let (Ok(events), Ok(flows)) = (store.events(None), store.flows()) else {
        return json!({"state":"unknown"});
    };
    let failures: Vec<_> = events.iter().filter(|e|e.kind=="NodeFailed").map(|e|
        json!({"node":e.node_instance_id,"reason":serde_json::from_value::<CodeError>(e.payload["reason"].clone()).ok()})).collect();
    let mut controls: Vec<_> = events
        .iter()
        .rev()
        .filter(|e| {
            matches!(
                e.kind.as_str(),
                "CodeInitialized" | "CodeSliceReserved" | "CodeSliceSettled" | "CodeWorkerOwned"
            )
        })
        .take(256)
        .map(|e| json!({"seq":e.seq,"kind":e.kind,"ts":e.ts}))
        .collect();
    controls.reverse();
    let mut nodes = Vec::new();
    for flow in flows {
        let Ok(instances) = store.nodes(&flow.id) else {
            return json!({"state":"unknown"});
        };
        for node in instances {
            let ledger = match store.code_ledger(&node.id) {
                Ok(Some(l)) => json!({"limit_ms":l.limit_ms,"spent_ms":l.spent_ms,
                    "owner_present":l.owner.is_some(),"reserved":l.reserved.iter().map(|s|
                    json!({"seq":s.seq,"milliseconds":s.milliseconds})).collect::<Vec<_>>()}),
                Ok(None) => serde_json::Value::Null,
                Err(_) => json!({"state":"unknown"}),
            };
            nodes.push(json!({"node":node.id,"status":node.status,"ledger":ledger}));
        }
    }
    json!({"failures":failures,"controls":controls,"nodes":nodes})
}
#[tokio::test]
async fn code_only_full_envelopes_terminal_output_and_no_reexecution() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let definition = LoadedDefinition::load(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples/code/flow.yaml")
            .as_path(),
    )
    .unwrap();
    let engine = make_engine(root);
    engine
        .create(
            "code",
            &definition,
            &json!({"amount":6}),
            &root.join("work"),
        )
        .unwrap();
    let result = engine.drive("code").await.unwrap();
    assert_eq!(
        result.status,
        FlowStatus::Succeeded,
        "{}",
        machine_diagnostics(root)
    );
    let output = result.output.unwrap();
    assert_eq!(output.structured, json!({"amount":13}));
    assert_eq!(output.structured_provenance.as_deref(), Some("code"));
    assert_eq!(output.usage.input_tokens, Some(0));
    assert_eq!(output.usage.output_tokens, Some(0));
    engine.shutdown().await;
    drop(engine);
    let store = Store::open(&root.join("db.sqlite")).unwrap();
    recovery::scan(&store).unwrap();
    let count = store.events(Some("code")).unwrap().len();
    for node in store.nodes("code").unwrap() {
        let ledger = store.code_ledger(&node.id).unwrap().unwrap();
        assert!(ledger.spent_ms > 0);
        assert!(ledger.reserved.is_empty());
        assert!(ledger.owner.is_none());
    }
    let engine = Engine::new(store, Arc::new(|_| Ok(()))).with_code_worker("missing-worker");
    assert_eq!(
        engine
            .drive("code")
            .await
            .unwrap()
            .output
            .unwrap()
            .structured,
        json!({"amount":13})
    );
    assert_eq!(
        Store::open(&root.join("db.sqlite"))
            .unwrap()
            .events(Some("code"))
            .unwrap()
            .len(),
        count
    );
}
#[tokio::test]
async fn frozen_artifact_and_schema_survive_removed_sources() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("schema.json"),
        r#"{"type":"object","required":["content"]}"#,
    )
    .unwrap();
    let definition = definition(
        root,
        "return {content:artifacts.spec}",
        "    artifacts: {spec: {path: spec.txt}}\n    output_contract: {schema_ref: schema.json}",
    );
    let workspace = root.join("work");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join("spec.txt"), "frozen-content").unwrap();
    let engine = make_engine(root);
    engine
        .create("frozen", &definition, &json!({}), &workspace)
        .unwrap();
    drop(engine);
    let mut store = Store::open(&root.join("db.sqlite")).unwrap();
    let id = store.flow("frozen").unwrap().current_node_ids[0].clone();
    let Node::Code(code) = &definition.definition.nodes[0] else {
        panic!()
    };
    let frozen = FrozenInputs::prepare(code, json!({}), &workspace, &acpflow::code::DenySecrets);
    assert!(frozen.preparation_error.is_none());
    store
        .start_node(&id, &event::encode(&frozen).unwrap())
        .unwrap();
    drop(store);
    for file in [
        workspace.join("spec.txt"),
        root.join("flow.yaml"),
        root.join("schema.json"),
    ] {
        std::fs::remove_file(file).unwrap();
    }
    let engine = make_engine(root);
    let outcome = engine.drive("frozen").await.unwrap();
    assert_eq!(
        outcome.status,
        FlowStatus::Succeeded,
        "{}",
        machine_diagnostics(root)
    );
    assert_eq!(
        outcome.output.unwrap().structured,
        json!({"content":"frozen-content"})
    );
    recovery::scan(&Store::open(&root.join("db.sqlite")).unwrap()).unwrap();
}
#[tokio::test]
async fn secret_failures_have_atomic_failed_envelopes_and_no_value_on_disk() {
    for (source, provider) in [
        ("return secrets.KEY", true),
        ("throw Error(secrets.KEY)", true),
        ("return 1", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let definition = definition(root, source, "    secrets: [KEY]");
        let mut engine = make_engine(root);
        let canonical = root.canonicalize().unwrap();
        let key = dunce::simplified(&canonical).join("private/keyring.json");
        let vault = acpflow::vault::Vault::new(&root.join("db.sqlite"), &key).unwrap();
        let pass = b"public-code-vault-fixture-password";
        vault.initialize(pass).unwrap();
        vault
            .register("KEY", "declared-private-canary", pass)
            .unwrap();
        if provider {
            engine = engine
                .with_vault(Arc::new(vault.unlock(pass).unwrap()))
                .unwrap();
        }
        engine
            .create("secret", &definition, &json!({}), &root.join("work"))
            .unwrap();
        assert_eq!(
            engine.drive("secret").await.unwrap().status,
            FlowStatus::Failed
        );
        drop(engine);
        let store = Store::open(&root.join("db.sqlite")).unwrap();
        recovery::scan(&store).unwrap();
        let node = store.nodes("secret").unwrap().remove(0);
        assert_eq!(node.status, NodeStatus::Failed);
        let output = node.output_envelope.unwrap();
        assert_eq!(output.stop_reason, StopReason::Error);
        assert!(output.text.is_empty());
        assert!(output.structured.is_null());
        assert!(
            !event::encode(&store.events(Some("secret")).unwrap())
                .unwrap()
                .contains("declared-private-canary")
        );
        drop(store);
        for name in ["db.sqlite", "db.sqlite-wal"] {
            if let Ok(bytes) = std::fs::read(root.join(name)) {
                assert!(
                    !bytes
                        .windows(b"declared-private-canary".len())
                        .any(|v| v == b"declared-private-canary")
                );
            }
        }
    }
}
#[tokio::test]
async fn cancellation_persists_cancelled_envelope_and_replays_late_settlement() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let definition = definition(root, "while(true){}", "");
    let owned = Arc::new(AtomicBool::new(false));
    let seen = owned.clone();
    let engine = Engine::new(
        Store::open(&root.join("db.sqlite")).unwrap(),
        Arc::new(move |event| {
            if event.kind == "CodeWorkerOwned" {
                seen.store(true, Ordering::SeqCst);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create("cancel", &definition, &json!({}), &root.join("work"))
        .unwrap();
    let cancel = async {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if owned.load(Ordering::SeqCst) {
                engine.cancel("cancel").unwrap();
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("worker ownership timeout: {}", machine_diagnostics(root));
    };
    let (result, _) = tokio::join!(engine.drive("cancel"), cancel);
    assert_eq!(result.unwrap().status, FlowStatus::Cancelled);
    let store = Store::open(&root.join("db.sqlite")).unwrap();
    recovery::scan(&store).unwrap();
    let node = store.nodes("cancel").unwrap().remove(0);
    assert_eq!(node.status, NodeStatus::Cancelled);
    assert_eq!(
        node.output_envelope.unwrap().stop_reason,
        StopReason::Cancelled
    );
}

#[tokio::test]
async fn code_ledger_projection_tampering_and_executor_drift_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let definition = definition(root, "return {n:1}", "");
    let mut frozen = definition.freeze();
    frozen.code_executor = Some("unsupported".into());
    assert!(LoadedDefinition::from_frozen(frozen).is_err());
    let engine = make_engine(root);
    engine
        .create("projection", &definition, &json!({}), &root.join("work"))
        .unwrap();
    assert_eq!(
        engine.drive("projection").await.unwrap().status,
        FlowStatus::Succeeded,
        "{}",
        machine_diagnostics(root)
    );
    drop(engine);
    let store = Store::open(&root.join("db.sqlite")).unwrap();
    recovery::scan(&store).unwrap();
    drop(store);
    let db = rusqlite::Connection::open(root.join("db.sqlite")).unwrap();
    db.execute(
        "UPDATE code_runs SET ledger_json=json_set(ledger_json,'$.spent_ms',0)",
        [],
    )
    .unwrap();
    drop(db);
    assert!(matches!(
        recovery::scan(&Store::open(&root.join("db.sqlite")).unwrap()),
        Err(acpflow::Error::Corrupt)
    ));
}
#[tokio::test]
async fn schema_and_undeclared_or_invalid_artifacts_fail_without_success() {
    for (source, extra) in [
        (
            "return {n:'invalid'}",
            "    output_contract: {schema_ref: schema.json}",
        ),
        (
            "return artifacts.spec",
            "    artifacts: {spec: {path: absent.txt}}",
        ),
        (
            "return artifacts.spec",
            "    artifacts: {spec: {path: folder}}",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("schema.json"),
            r#"{"type":"object","properties":{"n":{"type":"integer"}}}"#,
        )
        .unwrap();
        let definition = definition(root, source, extra);
        let workspace = root.join("work");
        std::fs::create_dir_all(workspace.join("folder")).unwrap();
        let engine = make_engine(root);
        engine
            .create("invalid", &definition, &json!({}), &workspace)
            .unwrap();
        assert_eq!(
            engine.drive("invalid").await.unwrap().status,
            FlowStatus::Failed
        );
        let store = Store::open(&root.join("db.sqlite")).unwrap();
        recovery::scan(&store).unwrap();
        let node = store.nodes("invalid").unwrap().remove(0);
        assert_eq!(node.output_envelope.unwrap().stop_reason, StopReason::Error);
        assert!(
            !store
                .events(Some("invalid"))
                .unwrap()
                .iter()
                .any(|e| e.kind == "NodeComplete")
        );
    }
}
#[test]
fn code_sources_and_limits_are_validated_before_run() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let loaded = LoadedDefinition::load(&root.join("examples/code/flow.yaml")).unwrap();
    for source in [
        "nodes.summary.output",
        "nodes.normalize.output.structured",
        "nodes.missing.output",
        "flow.input.amount",
    ] {
        let mut def = loaded.definition.clone();
        let Node::Code(node) = &mut def.nodes[0] else {
            panic!()
        };
        node.input.source = source.into();
        assert!(def.validate(&loaded.runtimes).is_err(), "{source}");
    }
    let mut def = loaded.definition.clone();
    let Node::Code(node) = &mut def.nodes[0] else {
        panic!()
    };
    node.artifacts.insert(
        "outside".into(),
        acpflow::definition::ArtifactDeclaration {
            path: "../outside".into(),
        },
    );
    assert!(def.validate(&loaded.runtimes).is_err());
    let invalid = serde_json::json!({"id":"x","type":"code","input":{"source":"flow.input"},"code":"return 1","limits":{"budget":1}});
    assert!(serde_json::from_value::<Node>(invalid).is_err());
}

#[tokio::test]
async fn dropped_drive_future_cancels_its_blocking_worker_and_preserves_same_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let definition = definition(root, "while(true){}", "");
    let owned = Arc::new(AtomicBool::new(false));
    let seen = owned.clone();
    let engine = Engine::new(
        Store::open(&root.join("db.sqlite")).unwrap(),
        Arc::new(move |event| {
            if event.kind == "CodeWorkerOwned" {
                seen.store(true, Ordering::SeqCst);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create("dropped", &definition, &json!({}), &root.join("work"))
        .unwrap();
    let mut drive = Box::pin(engine.drive("dropped"));
    loop {
        tokio::select! {result=&mut drive=>panic!("drive completed before test drop: {:?}",result.err()),_=tokio::time::sleep(Duration::from_millis(1))=>if owned.load(Ordering::SeqCst){break;}}
    }
    drop(drive);
    let store = Store::open(&root.join("db.sqlite")).unwrap();
    let id = store.flow("dropped").unwrap().current_node_ids[0].clone();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let ledger = store.code_ledger(&id).unwrap().unwrap();
        if ledger.owner.is_none() && ledger.reserved.is_empty() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "blocking supervisor remained live"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(store.node(&id).unwrap().status, NodeStatus::Running);
    assert_eq!(store.node(&id).unwrap().attempt, 1);
    recovery::scan(&store).unwrap();
    drop(store);
    let result = engine.drive("dropped").await.unwrap();
    assert_eq!(result.status, FlowStatus::Failed);
    let store = Store::open(&root.join("db.sqlite")).unwrap();
    assert_eq!(store.node(&id).unwrap().attempt, 1);
    let ledger = store.code_ledger(&id).unwrap().unwrap();
    assert!(ledger.spent_ms <= 3000);
    assert!(ledger.available().unwrap() < 3000);
    recovery::scan(&store).unwrap();
}

#[tokio::test]
async fn expensive_schema_stays_inside_worker_deadline_and_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let schema = serde_json::json!({"type":"array","items":{"type":"string","allOf":(0..600).map(|_|serde_json::json!({"pattern":"^a+!$"})).collect::<Vec<_>>()}});
    std::fs::write(
        root.join("schema.json"),
        serde_json::to_vec(&schema).unwrap(),
    )
    .unwrap();
    let mut definition = definition(
        root,
        "return Array.from({length:12000},()=> 'a'.repeat(25)+'!');",
        "    output_contract: {schema_ref: schema.json}",
    );
    let Node::Code(code) = &mut definition.definition.nodes[0] else {
        panic!()
    };
    code.limits.timeout_ms = 1000;
    std::fs::write(
        root.join("flow.yaml"),
        serde_yaml::to_string(&definition.definition).unwrap(),
    )
    .unwrap();
    let definition = LoadedDefinition::load(&root.join("flow.yaml")).unwrap();
    let engine = make_engine(root);
    engine
        .create("schema-cpu", &definition, &json!({}), &root.join("work"))
        .unwrap();
    let outcome = engine.drive("schema-cpu").await.unwrap();
    let store = Store::open(&root.join("db.sqlite")).unwrap();
    let node = store.nodes("schema-cpu").unwrap().remove(0);
    let ledger = store.code_ledger(&node.id).unwrap().unwrap();
    assert!(ledger.spent_ms <= 1000);
    assert!(ledger.reserved.is_empty());
    assert!(ledger.owner.is_none());
    if outcome.status == FlowStatus::Succeeded {
        // Faster hosts may finish valid native schema work within the budget.
        // A successful result still cannot hide hundreds of milliseconds of
        // parent-side validation after the accounted interval has ended.
        let parse = |s: &str| s.trim_end_matches('Z').parse::<f64>().unwrap();
        let interval = (parse(node.finished_at.as_deref().unwrap())
            - parse(node.started_at.as_deref().unwrap()))
            * 1000.0;
        assert!(
            interval <= 1100.0 && interval - ledger.spent_ms as f64 <= 100.0,
            "schema work escaped accounted interval: {interval} / {}",
            ledger.spent_ms
        );
    } else {
        assert_eq!(node.status, NodeStatus::Failed);
        assert_eq!(node.output_envelope.unwrap().stop_reason, StopReason::Error);
    }
    recovery::scan(&store).unwrap();
}
