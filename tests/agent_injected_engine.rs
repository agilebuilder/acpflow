#![cfg(all(windows, feature = "test-hooks"))]
//! Developer full Engine/ACP checks. Independent acceptance is separate.
use acpflow::{
    definition::LoadedDefinition, engine::Engine, event, state::FlowStatus, store::Store,
    vault::Vault,
};
use serde_json::json;
use std::sync::Arc;
const VALUE: &str = "public-native-context-value";
fn definition(root: &std::path::Path, input: &str) -> LoadedDefinition {
    let document = json!({"acpflow_version":"1","flow":{"id":"native-env","contract_version":"1"},
        "runtimes":{"r":{"command":env!("CARGO_BIN_EXE_acp-test-agent"),"secret_env_allowlist":["ACPFLOW_FIXTURE_TOKEN"]}},
        "nodes":[{"id":"a","type":"agent","runtime":"r","input":{"template":input},"output_contract":{"structured":"none"},
            "secrets":["ACPFLOW_FIXTURE_TOKEN"]}],
        "edges":[{"id":"enter","from":"start","to":"a"},{"id":"done","from":"a","to":"end"}]});
    let path = root.join("flow.yaml");
    std::fs::write(&path, serde_yaml::to_string(&document).unwrap()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
#[tokio::test]
async fn actual_engine_injects_and_closes_native_responsibility_without_persisting_values() {
    let directory = tempfile::tempdir().unwrap().keep();
    let canonical = directory.canonicalize().unwrap();
    let root = dunce::simplified(&canonical);
    eprintln!("retained case: {}", root.display());
    let db = root.join("db.sqlite");
    let store = Store::open(&db).unwrap();
    let vault = Vault::new(&db, &root.join("private/key.json")).unwrap();
    vault
        .initialize(b"public-native-engine-passphrase")
        .unwrap();
    vault
        .register(
            "ACPFLOW_FIXTURE_TOKEN",
            VALUE,
            b"public-native-engine-passphrase",
        )
        .unwrap();
    let engine = Engine::new(store, Arc::new(|_| Ok(())))
        .with_vault(Arc::new(
            vault.unlock(b"public-native-engine-passphrase").unwrap(),
        ))
        .unwrap()
        .with_agent_launcher(env!("CARGO_BIN_EXE_acpflow-agent-launcher"));
    engine
        .create("ok", &definition(root, "TEST_ENV_PROBE"), &json!({}), root)
        .unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(45), engine.drive("ok"))
        .await
        .unwrap();
    if result.is_err() {
        let db = rusqlite::Connection::open(&db).unwrap();
        let mut query = db
            .prepare("SELECT seq,kind FROM event_log ORDER BY seq")
            .unwrap();
        eprintln!(
            "committed kinds: {:?}",
            query
                .query_map([], |row| Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?
                )))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        );
    }
    let result = result.unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
    assert_eq!(result.output.unwrap().text, "env_ok=true");
    let observed = Store::open_read_only(&db).unwrap();
    let records = observed.agent_launches("ok").unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].authorized && records[0].closed);
    let events = observed.events(Some("ok")).unwrap();
    let serialized = serde_json::to_string(&events).unwrap();
    assert!(!serialized.contains(VALUE));
    assert!(events.iter().any(|event| event.kind == "SessionReady"
        && event.payload["agent_launch_nonce"] == records[0].nonce));
    for event in events
        .iter()
        .filter(|event| matches!(event.kind.as_str(), "session_update" | "node_progress"))
    {
        assert_eq!(event.payload["_engine_content_hash_scope"], "redacted/v1");
        let mut payload = event.payload.clone();
        payload
            .as_object_mut()
            .unwrap()
            .remove("_engine_audit_only");
        let raw = event::NewEvent {
            event_id: event.event_id.clone(),
            flow_instance_id: event.flow_instance_id.clone(),
            node_instance_id: event.node_instance_id.clone(),
            kind: event.kind.clone(),
            payload,
        };
        assert_eq!(raw.content_hash().unwrap(), event.content_hash);
    }
    acpflow::recovery::scan(&observed).unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn terminal_pin_release_allows_only_inactive_revision_collection() {
    let directory = tempfile::tempdir().unwrap();
    let canonical = directory.path().canonicalize().unwrap();
    let root = dunce::simplified(&canonical);
    let db = root.join("db.sqlite");
    let store = Store::open(&db).unwrap();
    let vault = Vault::new(&db, &root.join("private/key.json")).unwrap();
    let pass = b"public-native-engine-passphrase";
    vault.initialize(pass).unwrap();
    let first = vault
        .register("ACPFLOW_FIXTURE_TOKEN", VALUE, pass)
        .unwrap();
    let engine = Engine::new(store, Arc::new(|_| Ok(())))
        .with_vault(Arc::new(vault.unlock(pass).unwrap()))
        .unwrap()
        .with_agent_launcher(env!("CARGO_BIN_EXE_acpflow-agent-launcher"));
    engine
        .create("f", &definition(root, "TEST_ENV_PROBE"), &json!({}), root)
        .unwrap();
    let second = vault
        .register("ACPFLOW_FIXTURE_TOKEN", "new-public-native-value", pass)
        .unwrap();
    assert!(matches!(
        vault.collect_revision(&first.revision, pass),
        Err(acpflow::vault::VaultError::Control(acpflow::Error::Busy))
    ));
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(45), engine.drive("f"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::Succeeded);
    assert_eq!(outcome.output.unwrap().text, "env_ok=true");
    assert!(matches!(
        vault.collect_revision(&second.revision, pass),
        Err(acpflow::vault::VaultError::Control(acpflow::Error::Busy))
    ));
    vault.collect_revision(&first.revision, pass).unwrap();
    vault.collect_revision(&first.revision, pass).unwrap();
    assert!(matches!(
        vault.resolve(&first, pass),
        Err(acpflow::vault::VaultError::Unavailable)
    ));
    assert_eq!(
        vault.resolve(&second, pass).unwrap().as_slice(),
        b"new-public-native-value"
    );
    let observed = Store::open_read_only(&db).unwrap();
    acpflow::recovery::scan(&observed).unwrap();
    assert_eq!(
        observed
            .events(Some("f"))
            .unwrap()
            .iter()
            .filter(|e| e.kind == "SecretPinsReleased")
            .count(),
        1
    );
    let db = rusqlite::Connection::open(&db).unwrap();
    assert!(db.query_row("SELECT tombstone=1 AND nonce IS NULL AND ciphertext IS NULL FROM vault_revisions WHERE revision=?1",[&first.revision],|r|r.get::<_,bool>(0)).unwrap());
    engine.shutdown().await;
}

#[tokio::test]
async fn streamed_known_value_never_becomes_a_persisted_envelope() {
    let directory = tempfile::tempdir().unwrap();
    let canonical = directory.path().canonicalize().unwrap();
    let root = dunce::simplified(&canonical);
    let db = root.join("db.sqlite");
    let store = Store::open(&db).unwrap();
    let vault = Vault::new(&db, &root.join("private/key.json")).unwrap();
    let pass = b"public-native-engine-passphrase";
    vault.initialize(pass).unwrap();
    vault
        .register("ACPFLOW_FIXTURE_TOKEN", VALUE, pass)
        .unwrap();
    let engine = Engine::new(store, Arc::new(|_| Ok(())))
        .with_vault(Arc::new(vault.unlock(pass).unwrap()))
        .unwrap()
        .with_agent_launcher(env!("CARGO_BIN_EXE_acpflow-agent-launcher"));
    engine
        .create("f", &definition(root, "TEST_ENV_STREAM"), &json!({}), root)
        .unwrap();
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(45), engine.drive("f"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::Failed);
    let observed = Store::open_read_only(&db).unwrap();
    let events = observed.events(Some("f")).unwrap();
    assert!(!serde_json::to_string(&events).unwrap().contains(VALUE));
    assert!(
        observed
            .agent_launches("f")
            .unwrap()
            .iter()
            .all(|r| r.closed)
    );
    for node in observed.nodes("f").unwrap() {
        assert!(!node.raw_output_envelope().unwrap_or("").contains(VALUE));
    }
    acpflow::recovery::scan(&observed).unwrap();
    engine.shutdown().await;
}
