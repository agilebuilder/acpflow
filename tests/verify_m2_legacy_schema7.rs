//! Independent cross-check of the reconstructed writer against real old CLI
//! text output. No private binary or generated SQLite file is needed in CI.
#[path = "support/legacy_schema7.rs"]
mod legacy_schema7;
use acpflow::definition::LoadedDefinition;
use rusqlite::Connection;
use serde_json::{Value, json};

#[test]
fn reconstructed_start_matches_the_real_old_cli_pending_artifact() {
    let root = tempfile::tempdir().unwrap();
    let actual = root.path().join("actual.db");
    let rebuilt = root.path().join("rebuilt.db");
    let workspace = root.path().join("work");
    legacy_schema7::from_template(&actual, &workspace, false);
    let observed = Connection::open(&actual).unwrap();
    let (snapshot, input): (String, String) = observed
        .query_row(
            "SELECT definition_snapshot,input FROM flow_instances WHERE id='authorized-case'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let frozen: Value = serde_json::from_str(&snapshot).unwrap();
    assert!(frozen.get("engine_semantics").is_none());
    assert!(frozen.get("event_privacy").is_none());
    let mut definition = frozen["definition"].clone();
    definition["runtimes"] = frozen["runtimes"].clone();
    let path = root.path().join("legacy-definition.json");
    std::fs::write(&path, serde_json::to_vec(&definition).unwrap()).unwrap();
    let loaded = LoadedDefinition::load(&path).unwrap();
    legacy_schema7::create_engine(
        &rebuilt,
        "authorized-case",
        &loaded,
        &serde_json::from_str(&input).unwrap(),
        &workspace,
    );
    let rebuilt = Connection::open(&rebuilt).unwrap();
    let rebuilt_snapshot: String = rebuilt
        .query_row(
            "SELECT definition_snapshot FROM flow_instances",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        rebuilt_snapshot, snapshot,
        "old FrozenDefinition bytes must match actual old writer"
    );
    let event = |connection: &Connection| -> (String, String) {
        connection
            .query_row(
                "SELECT content_hash,payload FROM event_log WHERE seq=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    };
    assert_eq!(
        event(&rebuilt),
        event(&observed),
        "Start identity and payload bytes must agree before migration"
    );
    assert_eq!(
        rebuilt
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i32>(0))
            .unwrap(),
        7
    );
    let before = rebuilt_snapshot;
    drop(rebuilt);
    let mut store = acpflow::store::Store::open(&root.path().join("rebuilt.db")).unwrap();
    acpflow::recovery::scan(&store).unwrap();
    let before_events = store.events(Some("authorized-case")).unwrap();
    let applied = store
        .create_flow_with_policy(
            "authorized-case",
            &loaded,
            &serde_json::from_str(&input).unwrap(),
            &dunce::canonicalize(&workspace).unwrap(),
            Some(acpflow::permission::ExecutionPolicy::default()),
        )
        .unwrap();
    assert!(
        !applied.inserted,
        "repeating the same old definition cannot create/upgrade a flow"
    );
    assert_eq!(
        serde_json::to_vec(&store.events(Some("authorized-case")).unwrap()).unwrap(),
        serde_json::to_vec(&before_events).unwrap()
    );
    let after: String = Connection::open(root.path().join("rebuilt.db"))
        .unwrap()
        .query_row(
            "SELECT definition_snapshot FROM flow_instances",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(
        serde_json::from_str::<Value>(&after).unwrap()["input_schema"],
        json!(null)
    );
}
