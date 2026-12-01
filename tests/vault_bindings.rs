//! Implementation checks; independent acceptance lives in a separate test suite.
use acpflow::{
    Error, definition::LoadedDefinition, engine::Engine, recovery, state::FlowStatus, store::Store,
    vault::Vault,
};
use rusqlite::Connection;
use serde_json::json;
use std::{path::Path, sync::Arc};

const PASS: &[u8] = b"root-public-binding-fixture-passphrase";
fn definition(root: &Path) -> LoadedDefinition {
    let yaml = "acpflow_version: '1'\nflow: {id: binding, contract_version: '1'}\nruntimes: {}\nnodes:\n  - id: first\n    type: code\n    input: {source: flow.input}\n    secrets: [ROOT_TOKEN]\n    code: 'return {length: secrets.ROOT_TOKEN.length};'\n    limits: {timeout_ms: 3000}\n  - id: second\n    type: code\n    input: {source: flow.input}\n    secrets: [ROOT_TOKEN]\n    code: 'return {length: secrets.ROOT_TOKEN.length};'\n    limits: {timeout_ms: 3000}\nedges:\n  - {id: entry, from: start, to: first}\n  - {id: next, from: first, to: second}\n  - {id: done, from: second, to: end}\n";
    std::fs::write(root.join("flow.yaml"), yaml).unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}

#[tokio::test]
async fn creation_freezes_all_nodes_and_code_uses_old_revision_after_registration() {
    let directory = tempfile::tempdir().unwrap();
    let canonical = directory.path().canonicalize().unwrap();
    let root = dunce::simplified(&canonical);
    let database = root.join("engine.sqlite");
    let mut store = Store::open(&database).unwrap();
    let definition = definition(root);
    let vault = Vault::new(&database, &root.join("private/keyring.json")).unwrap();
    vault.initialize(PASS).unwrap();
    let old_value = "root-binding-old-public-value";
    let old = vault.register("ROOT_TOKEN", old_value, PASS).unwrap();
    store
        .create_flow("frozen", &definition, &json!({}), root)
        .unwrap();
    let frozen = store.flow("frozen").unwrap();
    let refs = frozen.definition.secret_bindings.as_ref().unwrap();
    assert_eq!(refs.nodes.len(), 2);
    assert!(
        refs.nodes
            .values()
            .all(|refs| refs["ROOT_TOKEN"] == old.revision)
    );
    let before = store.events(Some("frozen")).unwrap();
    assert_eq!(
        before.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
        vec!["Start", "SecretBindingsFrozen"]
    );
    let replacement = vault
        .register("ROOT_TOKEN", "root-binding-replacement-public-value", PASS)
        .unwrap();
    assert!(
        !store
            .create_flow("frozen", &definition, &json!({}), root)
            .unwrap()
            .inserted
    );
    assert_eq!(store.events(Some("frozen")).unwrap().len(), 2);
    store
        .create_flow("new", &definition, &json!({}), root)
        .unwrap();
    assert_eq!(
        store
            .flow("new")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes["second"]["ROOT_TOKEN"],
        replacement.revision
    );
    recovery::scan(&store).unwrap();
    let session = Arc::new(vault.unlock(PASS).unwrap());
    let engine = Engine::new(store, Arc::new(|_| Ok(())))
        .with_vault(session)
        .unwrap()
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    let result = engine.drive("frozen").await.unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
    assert_eq!(
        result.output.unwrap().structured,
        json!({"length":old_value.len()})
    );
    engine.shutdown().await;
    let reopened = Store::open(&database).unwrap();
    recovery::scan(&reopened).unwrap();
    let events = serde_json::to_string(&reopened.events(None).unwrap()).unwrap();
    assert!(!events.contains(old_value));
    let connection = Connection::open(&database).unwrap();
    assert_eq!(
        connection
            .query_row(
                "SELECT count(*) FROM secret_bindings WHERE flow_instance_id='frozen'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT count(*) FROM secret_pins WHERE flow_instance_id='frozen' AND released=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    connection
        .execute(
            "DELETE FROM secret_bindings WHERE flow_instance_id='frozen' AND node_id='second'",
            [],
        )
        .unwrap();
    assert!(matches!(recovery::scan(&reopened), Err(Error::Corrupt)));
}

#[test]
fn binding_insert_failure_rolls_back_start_definition_outbox_and_pins() {
    let directory = tempfile::tempdir().unwrap();
    let canonical = directory.path().canonicalize().unwrap();
    let root = dunce::simplified(&canonical);
    let database = root.join("engine.sqlite");
    let mut store = Store::open(&database).unwrap();
    let definition = definition(root);
    assert!(
        store
            .create_flow("missing", &definition, &json!({}), root)
            .is_err()
    );
    assert!(store.flows().unwrap().is_empty());
    let vault = Vault::new(&database, &root.join("private/keyring.json")).unwrap();
    vault.initialize(PASS).unwrap();
    vault
        .register("ROOT_TOKEN", "root-binding-rollback-public-value", PASS)
        .unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TRIGGER binding_fixture_abort BEFORE INSERT ON secret_bindings WHEN NEW.node_id='second' BEGIN SELECT RAISE(ABORT,'fixture abort'); END;").unwrap();
    assert!(matches!(
        store.create_flow("rollback", &definition, &json!({}), root),
        Err(Error::Storage)
    ));
    for table in [
        "flow_instances",
        "node_instances",
        "event_log",
        "outbox",
        "secret_bindings",
        "secret_pins",
    ] {
        assert_eq!(
            connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0,
            "{table}"
        );
    }
}
