#![cfg(feature = "integration")]
use acpflow::{definition::LoadedDefinition, store::Store};
use rusqlite::Connection;
use serde_json::json;
fn version(path: &std::path::Path) -> i32 {
    Connection::open(path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}
#[test]
fn explicit_upgrade_preserves_history_and_is_repeatable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let flow = json!({"acpflow_version":"1","flow":{"id":"migration","contract_version":"1"},"runtimes":{"r":{"command":"unused"}},"nodes":[{"id":"a","type":"agent","runtime":"r","input":{"template":"fixed"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"a"},{"id":"e","from":"a","to":"end"}]});
    std::fs::write(
        dir.path().join("flow.yaml"),
        serde_json::to_vec(&flow).unwrap(),
    )
    .unwrap();
    let definition = LoadedDefinition::load(&dir.path().join("flow.yaml")).unwrap();
    let mut store = Store::open(&path).unwrap();
    store
        .create_flow("legacy", &definition, &json!({"retained":1}), dir.path())
        .unwrap();
    let original = serde_json::to_vec(&store.events_after(0).unwrap()).unwrap();
    let frozen = serde_json::to_vec(&store.flow("legacy").unwrap().definition).unwrap();
    assert_eq!(version(&path), 9);
    store.enable_integration().unwrap();
    store.enable_integration().unwrap();
    assert_eq!(version(&path), 10);
    assert_eq!(
        original,
        serde_json::to_vec(&store.events_after(0).unwrap()).unwrap()
    );
    assert_eq!(
        frozen,
        serde_json::to_vec(&store.flow("legacy").unwrap().definition).unwrap()
    );
    store.verify_chain().unwrap();
    drop(store);
    Store::open_read_only(&path).unwrap();
    let mut store = Store::open(&path).unwrap();
    store.start_node("legacy:a", "frozen-input").unwrap();
    store.verify_chain().unwrap();
}
#[test]
fn read_only_cannot_upgrade_or_create_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(Store::open(&path).unwrap());
    let mut read = Store::open_read_only(&path).unwrap();
    assert!(read.enable_integration().is_err());
    assert_eq!(version(&path), 9);
    let count: i64 = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'integration_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}
#[test]
fn migration_failure_rolls_back_and_missing_installation_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let mut store = Store::open(&path).unwrap();
    let connection = Connection::open(&path).unwrap();
    connection
        .execute("CREATE TABLE integration_catalog(conflict TEXT)", [])
        .unwrap();
    assert!(store.enable_integration().is_err());
    assert_eq!(version(&path), 9);
    let count: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='integration_installation'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    connection
        .execute("DROP TABLE integration_catalog", [])
        .unwrap();
    store.enable_integration().unwrap();
    connection
        .execute("DELETE FROM integration_installation", [])
        .unwrap();
    assert!(store.verify_chain().is_err());
    assert!(Store::open(&path).is_err());
    assert!(Store::open_read_only(&path).is_err());
}
