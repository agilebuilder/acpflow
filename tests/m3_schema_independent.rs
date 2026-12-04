//! Independent additive-migration checks; no scheduler, protocol or authority claim.
use acpflow::store::Store;
use rusqlite::Connection;
use std::path::Path;

fn version(path: &Path) -> i64 {
    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

#[cfg(not(feature = "integration"))]
#[test]
fn independent_default_binary_refuses_opt_in_schema() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("default.db");
    drop(Store::open(&path).unwrap());
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(include_str!("../migrations/010_integration.sql"))
        .unwrap();
    connection
        .execute(
            "INSERT INTO integration_installation VALUES(1,?1,1)",
            ["a".repeat(32)],
        )
        .unwrap();
    drop(connection);
    assert_eq!(version(&path), 10);
    assert!(Store::open(&path).is_err());
    assert!(Store::open_read_only(&path).is_err());
    assert!(Store::with_read_only_snapshot(&path, |_| Ok(())).is_err());
    assert_eq!(version(&path), 10);
}

#[cfg(feature = "integration")]
mod integration {
    use super::*;
    use acpflow::{
        definition::LoadedDefinition,
        envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
        event::NewEvent,
    };
    use serde_json::json;

    fn legacy(path: &Path) -> (std::path::PathBuf, Store) {
        let definition = json!({"acpflow_version":"1","flow":{"id":"verify-schema-legacy","contract_version":"1"},"runtimes":{"proof":{"command":"not-executed"}},"nodes":[{"id":"legacy-node","type":"agent","runtime":"proof","input":{"template":"private fixture"},"output_contract":{"structured":"none"}}],"edges":[{"id":"first","from":"start","to":"legacy-node"},{"id":"last","from":"legacy-node","to":"end"}]});
        let source = path.join("fixture.json");
        std::fs::write(&source, serde_json::to_vec(&definition).unwrap()).unwrap();
        let loaded = LoadedDefinition::load(&source).unwrap();
        let db = path.join("legacy.db");
        let mut store = Store::open(&db).unwrap();
        store
            .create_flow("old-proof", &loaded, &json!({"marker":"old-value"}), path)
            .unwrap();
        store
            .start_node("old-proof:legacy-node", "frozen input bytes")
            .unwrap();
        let envelope = Envelope::normalize(
            EnvelopeMeta {
                node_id: "legacy-node".into(),
                attempt: 1,
                events_ref: "eventlog://independent".into(),
                started_at: "before".into(),
                finished_at: "after".into(),
            },
            "retained output bytes".into(),
            StopReason::EndTurn,
            Usage::default(),
            None,
        )
        .unwrap();
        store
            .complete_node("old-proof:legacy-node", &envelope)
            .unwrap();
        (db, store)
    }
    fn preserved(path: &Path) -> (Vec<String>, Vec<String>, Vec<String>) {
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let read = |query| {
            let mut statement = connection.prepare(query).unwrap();
            statement
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        (
            read(
                "SELECT json_array(seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload) FROM event_log ORDER BY seq",
            ),
            read(
                "SELECT json_array(id,definition_snapshot,input,workspace,status,last_event_seq,last_event_hash) FROM flow_instances ORDER BY id",
            ),
            read(
                "SELECT json_array(id,input_snapshot,output_envelope,resume_token,status,last_event_seq) FROM node_instances ORDER BY id",
            ),
        )
    }
    fn enabled(path: &Path) -> (std::path::PathBuf, Store) {
        let db = path.join("metadata.db");
        let mut store = Store::open(&db).unwrap();
        assert_eq!(version(&db), 9);
        store.enable_integration().unwrap();
        (db, store)
    }
    #[test]
    fn independent_opt_in_preserves_original_and_all_frozen_text() {
        let root = tempfile::tempdir().unwrap();
        let (original, store) = legacy(root.path());
        store.verify_chain().unwrap();
        drop(store);
        let original_bytes = std::fs::read(&original).unwrap();
        let before = preserved(&original);
        let copy = root.path().join("migration-copy.db");
        std::fs::copy(&original, &copy).unwrap();
        let mut migrated = Store::open(&copy).unwrap();
        assert_eq!(version(&copy), 9);
        migrated.enable_integration().unwrap();
        migrated.verify_chain().unwrap();
        assert_eq!(version(&copy), 10);
        assert_eq!(preserved(&copy), before);
        assert_eq!(std::fs::read(&original).unwrap(), original_bytes);
        drop(migrated);
        Store::open(&copy).unwrap().verify_chain().unwrap();
        Store::open_read_only(&copy)
            .unwrap()
            .verify_chain()
            .unwrap();
        Store::with_read_only_snapshot(&copy, |store| store.verify_chain()).unwrap();
        assert_eq!(preserved(&copy), before);
    }
    #[test]
    fn independent_reentry_preserves_installation_identity_and_empty_state() {
        let root = tempfile::tempdir().unwrap();
        let (db, mut store) = enabled(root.path());
        let connection = Connection::open(&db).unwrap();
        let identity: String = connection
            .query_row(
                "SELECT installation_id FROM integration_installation",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(identity.len(), 32);
        store.enable_integration().unwrap();
        assert_eq!(
            connection
                .query_row::<String, _, _>(
                    "SELECT installation_id FROM integration_installation",
                    [],
                    |r| r.get(0)
                )
                .unwrap(),
            identity
        );
        for table in [
            "integration_principals",
            "integration_catalog",
            "integration_scopes",
            "integration_sessions",
            "integration_operations",
            "integration_controllers",
        ] {
            assert_eq!(
                connection
                    .query_row::<i64, _, _>(&format!("SELECT count(*) FROM {table}"), [], |r| r
                        .get(0))
                    .unwrap(),
                0
            );
        }
    }
    #[test]
    fn independent_observation_never_implicitly_enables_schema() {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("observer.db");
        drop(Store::open(&db).unwrap());
        let mut read_only = Store::open_read_only(&db).unwrap();
        assert!(read_only.enable_integration().is_err());
        assert_eq!(version(&db), 9);
        Store::with_read_only_snapshot(&db, |store| store.verify_chain()).unwrap();
        drop(Store::open(&db).unwrap());
        assert_eq!(version(&db), 9);
    }
    #[test]
    fn independent_conflicting_object_rolls_back_whole_migration() {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("rollback.db");
        let mut store = Store::open(&db).unwrap();
        let connection = Connection::open(&db).unwrap();
        connection
            .execute_batch("CREATE TABLE integration_scopes (unrelated TEXT)")
            .unwrap();
        assert!(store.enable_integration().is_err());
        assert_eq!(version(&db), 9);
        let tables: Vec<String> = connection.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name LIKE 'integration_%' ORDER BY name").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(tables, vec!["integration_scopes"]);
        assert_eq!(
            connection
                .query_row::<i64, _, _>("SELECT count(*) FROM event_log", [], |r| r.get(0))
                .unwrap(),
            0
        );
    }
    #[test]
    fn independent_damaged_metadata_and_future_versions_refuse_without_downgrade() {
        for damage in [
            "DELETE FROM integration_installation",
            "DROP TABLE integration_controllers",
            "PRAGMA user_version=11",
        ] {
            let root = tempfile::tempdir().unwrap();
            let (db, store) = enabled(root.path());
            drop(store);
            let connection = Connection::open(&db).unwrap();
            connection.execute_batch(damage).unwrap();
            let before_version = version(&db);
            assert!(
                Store::open(&db).is_err(),
                "damaged setup unexpectedly writable"
            );
            assert!(
                Store::open_read_only(&db).is_err(),
                "damaged setup unexpectedly readable"
            );
            assert_eq!(version(&db), before_version);
        }
    }
    #[test]
    fn independent_binding_event_never_unlocks_unimplemented_admission() {
        let root = tempfile::tempdir().unwrap();
        let (db, mut store) = legacy(root.path());
        store.enable_integration().unwrap();
        // A public append is a trusted-owner API, but it must not accidentally
        // turn a binding into an executable integration operation at this stage.
        let append = store.record(NewEvent {event_id:"own-binding-probe".into(),flow_instance_id:"old-proof".into(),node_instance_id:None,kind:"IntegrationOperationBound".into(),payload:json!({"operation_id":"op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":"b".repeat(64)})});
        if append.is_ok() {
            assert!(store.verify_chain().is_err());
        }
        assert!(append.is_err() || Store::open(&db).is_err());
    }
    fn metadata(connection: &Connection) {
        // The new reader registers the connection-local guard even for ordinary
        // legacy writes. False supplies no authority to any controlled flow.
        connection
            .create_scalar_function(
                "acpflow_controller",
                10,
                rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                |_| Ok(false),
            )
            .unwrap();
        connection.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        for principal in ["alice", "bob"] {
            connection
                .execute(
                    "INSERT INTO integration_principals VALUES(?1,?2,?3,1)",
                    rusqlite::params![principal, "a".repeat(64), "b".repeat(64)],
                )
                .unwrap();
        }
        connection
            .execute(
                "INSERT INTO integration_catalog VALUES('readonly',?1,'{}')",
                ["c".repeat(64)],
            )
            .unwrap();
        for (principal, session) in [("alice", "session-a"), ("bob", "session-b")] {
            connection
                .execute(
                    "INSERT INTO integration_scopes VALUES(?1,'readonly',?2)",
                    rusqlite::params![principal, "c".repeat(64)],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO integration_sessions VALUES(?1,?2,'active')",
                    [session, principal],
                )
                .unwrap();
        }
    }
    fn operation(
        connection: &Connection,
        id: &str,
        flow: &str,
        principal: &str,
        session: &str,
        key: &str,
        fingerprint: &str,
    ) -> rusqlite::Result<usize> {
        connection.execute(
            "INSERT INTO integration_operations VALUES(?1,?2,?3,?4,'readonly',?5,?6,?7)",
            rusqlite::params![
                id,
                flow,
                principal,
                session,
                "c".repeat(64),
                key,
                fingerprint
            ],
        )
    }
    fn code(result: rusqlite::Result<usize>, expected: i32) {
        match result {
            Err(rusqlite::Error::SqliteFailure(error, _)) => {
                assert_eq!(error.extended_code, expected)
            }
            _ => panic!("expected exact SQLite constraint class"),
        }
    }
    #[test]
    fn independent_sql_checks_reject_nul_shapes_and_invalid_primitive_bounds() {
        let root = tempfile::tempdir().unwrap();
        let (db, mut store) = legacy(root.path());
        store.enable_integration().unwrap();
        let connection = Connection::open(&db).unwrap();
        metadata(&connection);
        let id = format!("op_{}", "a".repeat(32));
        let fingerprint = "e".repeat(64);
        for key in [
            "".to_owned(),
            " ".into(),
            "bad\0key".into(),
            "a".repeat(129),
            "\u{4e2d}".into(),
        ] {
            code(
                operation(
                    &connection,
                    &id,
                    "old-proof",
                    "alice",
                    "session-a",
                    &key,
                    &fingerprint,
                ),
                275,
            );
        }
        for malformed in [
            "short".to_owned(),
            "E".repeat(64),
            format!("{}\0", "e".repeat(64)),
        ] {
            code(
                operation(
                    &connection,
                    &id,
                    "old-proof",
                    "alice",
                    "session-a",
                    "one-key",
                    &malformed,
                ),
                275,
            );
        }
        code(
            operation(
                &connection,
                &format!("{id}\0"),
                "old-proof",
                "alice",
                "session-a",
                "one-key",
                &fingerprint,
            ),
            275,
        );
        for workflow in ["-bad", "bad.path", "", "normal\0suffix"] {
            code(
                connection.execute(
                    "INSERT INTO integration_catalog VALUES(?1,?2,'{}')",
                    rusqlite::params![workflow, "d".repeat(64)],
                ),
                275,
            );
        }
        for bundle in ["null", "[]", "broken"] {
            code(
                connection.execute(
                    "INSERT INTO integration_catalog VALUES('bad-bundle',?1,?2)",
                    rusqlite::params!["d".repeat(64), bundle],
                ),
                275,
            );
        }
        code(
            connection.execute(
                "INSERT INTO integration_principals VALUES('third',?1,?2,2)",
                rusqlite::params!["a".repeat(64), "b".repeat(64)],
            ),
            275,
        );
        operation(
            &connection,
            &id,
            "old-proof",
            "alice",
            "session-a",
            "one-key",
            &fingerprint,
        )
        .unwrap();
    }
    #[test]
    fn independent_operation_and_controller_owners_cannot_cross_principals() {
        let root = tempfile::tempdir().unwrap();
        let (db, mut store) = legacy(root.path());
        store.enable_integration().unwrap();
        let connection = Connection::open(&db).unwrap();
        metadata(&connection);
        let id = format!("op_{}", "a".repeat(32));
        let fingerprint = "e".repeat(64);
        code(
            operation(
                &connection,
                &id,
                "old-proof",
                "alice",
                "session-b",
                "one-key",
                &fingerprint,
            ),
            787,
        );
        operation(
            &connection,
            &id,
            "old-proof",
            "alice",
            "session-a",
            "one-key",
            &fingerprint,
        )
        .unwrap();
        code(
            connection.execute(
                "INSERT INTO integration_controllers VALUES(?1,'bob','session-b',1,'active')",
                [&id],
            ),
            787,
        );
        code(
            connection.execute(
                "INSERT INTO integration_controllers VALUES(?1,'alice','session-b',1,'active')",
                [&id],
            ),
            787,
        );
        for epoch in [0_i64, 9007199254740992_i64] {
            code(connection.execute("INSERT INTO integration_controllers VALUES(?1,'alice','session-a',?2,'active')",rusqlite::params![id,epoch]),275);
        }
        code(
            connection.execute(
                "INSERT INTO integration_controllers VALUES(?1,'alice','session-a',1,'invalid')",
                [&id],
            ),
            275,
        );
        connection
            .execute(
                "INSERT INTO integration_controllers VALUES(?1,'alice','session-a',2,'active')",
                [&id],
            )
            .unwrap();
        code(
            connection.execute(
                "UPDATE integration_controllers SET epoch=1 WHERE operation_id=?1",
                [&id],
            ),
            1811,
        );
        connection
            .execute(
                "UPDATE integration_controllers SET phase='quiescing' WHERE operation_id=?1",
                [&id],
            )
            .unwrap();
    }
    #[test]
    fn independent_key_uniqueness_is_principal_scoped_and_flow_is_unique() {
        let root = tempfile::tempdir().unwrap();
        let (db, mut store) = legacy(root.path());
        store.enable_integration().unwrap();
        let connection = Connection::open(&db).unwrap();
        metadata(&connection);
        let first = format!("op_{}", "a".repeat(32));
        let next = format!("op_{}", "b".repeat(32));
        let fingerprint = "e".repeat(64);
        operation(
            &connection,
            &first,
            "old-proof",
            "alice",
            "session-a",
            "same-key",
            &fingerprint,
        )
        .unwrap();
        code(
            operation(
                &connection,
                &next,
                "old-proof",
                "alice",
                "session-a",
                "different-key",
                &fingerprint,
            ),
            2067,
        );
        connection.execute("INSERT INTO flow_instances SELECT 'extra-proof',def_id,def_version,contract_version,definition_snapshot,input,workspace,status,current_node_ids,started_at,updated_at,last_event_seq,last_event_hash FROM flow_instances WHERE id='old-proof'", []).unwrap();
        code(
            operation(
                &connection,
                &next,
                "extra-proof",
                "alice",
                "session-a",
                "same-key",
                &fingerprint,
            ),
            2067,
        );
        operation(
            &connection,
            &next,
            "extra-proof",
            "bob",
            "session-b",
            "same-key",
            &fingerprint,
        )
        .unwrap();
    }
    #[test]
    fn independent_nonempty_operations_fence_existing_handles_and_reopens() {
        let root = tempfile::tempdir().unwrap();
        let (db, mut store) = legacy(root.path());
        store.enable_integration().unwrap();
        let before = store.latest_sequence().unwrap();
        let connection = Connection::open(&db).unwrap();
        metadata(&connection);
        operation(
            &connection,
            &format!("op_{}", "a".repeat(32)),
            "old-proof",
            "alice",
            "session-a",
            "admission-not-enabled",
            &"e".repeat(64),
        )
        .unwrap();
        assert!(store.verify_chain().is_err());
        assert!(store.lock_flow("old-proof").is_err());
        assert!(
            store
                .terminate(
                    "old-proof",
                    acpflow::state::FlowStatus::Cancelled,
                    "must not commit"
                )
                .is_err()
        );
        assert_eq!(store.latest_sequence().unwrap(), before);
        assert!(Store::open(&db).is_err());
        assert!(Store::open_read_only(&db).is_err());
        assert!(Store::with_read_only_snapshot(&db, |_| Ok(())).is_err());
    }
}
