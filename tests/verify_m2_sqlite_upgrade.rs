//! Independent SQLite upgrade checks; no developer fixtures.
use acpflow::{definition::LoadedDefinition, event::NewEvent, recovery, store::Store};
use rusqlite::Connection;
#[cfg(feature = "test-hooks")]
use rusqlite::params;
use serde_json::json;
use std::{
    io::{BufRead, Write},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
#[path = "support/independent_legacy_schema.rs"]
mod legacy;
#[cfg(feature = "test-hooks")]
use std::time::Instant;

fn definition(root: &Path, code: bool) -> LoadedDefinition {
    let node = if code {
        json!({"id":"a","type":"code","input":{"source":"flow.input"},"code":"return 1;","limits":{"timeout_ms":500}})
    } else {
        json!({"id":"a","type":"agent","runtime":"unused","input":{"template":"constant"},"output_contract":{"structured":"none"}})
    };
    let doc = json!({"acpflow_version":"1","flow":{"id":"sqlite-independent","contract_version":"1"},"runtimes":{"unused":{"command":"never-spawn"}},"nodes":[node],"edges":[{"id":"begin","from":"start","to":"a"},{"id":"done","from":"a","to":"end"}]});
    let file = root.join(if code { "code.json" } else { "agent.json" });
    std::fs::write(&file, doc.to_string()).unwrap();
    LoadedDefinition::load(&file).unwrap()
}
fn seed(root: &Path) -> std::path::PathBuf {
    let db = root.join("state.db");
    legacy::seed_pending(
        &db,
        5,
        &definition(root, false),
        "flow",
        &json!({"original":true}),
        root,
        &[],
    );
    db
}
#[test]
fn independent_linked_sqlite_is_patched_and_sql_api_agrees() {
    let c = Connection::open_in_memory().unwrap();
    let (version, source): (String, String) = c
        .query_row("SELECT sqlite_version(),sqlite_source_id()", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(version, rusqlite::version());
    assert!(
        rusqlite::version_number() >= 3_054_000,
        "actual linked SQLite unpatched: {version}"
    );
    assert_eq!(source.len(), 84);
    println!(
        "linked_sqlite={version}; numeric={}; source_id={source}",
        rusqlite::version_number()
    );
}
#[test]
#[ignore = "private subprocess entry, invoked by WAL parent"]
fn independent_sqlite_wal_actor() {
    let db = std::env::var_os("ACPFLOW_INDEPENDENT_SQLITE_DB").unwrap();
    let mut store = Store::open(Path::new(&db)).unwrap();
    store
        .record(NewEvent {
            event_id: "flow:wal-committed".into(),
            flow_instance_id: "flow".into(),
            node_instance_id: None,
            kind: "usage_update".into(),
            payload: json!({"usage":{"input_tokens":13}}),
        })
        .unwrap();
    let c = Connection::open(&db).unwrap();
    c.execute_batch(
        "BEGIN IMMEDIATE; UPDATE flow_instances SET input='\"uncommitted\"' WHERE id='flow'",
    )
    .unwrap();
    println!("INDEPENDENT_WAL_READY");
    std::io::stdout().flush().unwrap();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "exit");
    // Deliberately bypass Store/Connection/transaction Drop: OS closes live WAL handles.
    std::process::exit(0);
}
#[test]
fn independent_committed_wal_survives_exit_and_uncommitted_flow_write_rolls_back() {
    let d = tempfile::tempdir().unwrap();
    let db = seed(d.path());
    let before = legacy::rows(&db);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "independent_sqlite_wal_actor",
            "--ignored",
            "--nocapture",
        ])
        .env("ACPFLOW_INDEPENDENT_SQLITE_DB", &db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if line == "INDEPENDENT_WAL_READY" {
                tx.send(()).unwrap();
            }
        }
    });
    if let Err(e) = rx.recv_timeout(Duration::from_secs(30)) {
        let _ = child.kill();
        let _ = child.wait();
        panic!("WAL actor watchdog: {e}")
    }
    assert!(
        db.with_extension("db-wal").exists(),
        "committed WAL must exist before abrupt exit"
    );
    writeln!(child.stdin.take().unwrap(), "exit").unwrap();
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    let store = Store::open(&db).unwrap();
    recovery::scan(&store).unwrap();
    assert_eq!(
        store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .filter(|e| e.event_id == "flow:wal-committed")
            .count(),
        1
    );
    let c = Connection::open(&db).unwrap();
    let input: String = c
        .query_row(
            "SELECT input FROM flow_instances WHERE id='flow'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        input,
        serde_json::to_string(&json!({"original":true})).unwrap()
    );
    assert_eq!(
        legacy::rows(&db)["node_instances"],
        before["node_instances"]
    );
}
#[cfg(feature = "test-hooks")]
#[test]
#[ignore = "private subprocess entry, invoked by preflight parent"]
fn independent_sqlite_preflight_actor() {
    let db = std::env::var_os("ACPFLOW_INDEPENDENT_SQLITE_DB").unwrap();
    assert!(matches!(
        Store::open(Path::new(&db)),
        Err(acpflow::Error::Code(
            acpflow::code::CodeError::IncompatibleExecutor
        ))
    ));
}
#[cfg(feature = "test-hooks")]
#[test]
fn independent_migration_rechecks_concurrently_inserted_incompatible_freeze_without_ddl() {
    for old_code in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let db = seed(d.path());
        let marker = d.path().join("paused");
        let release = d.path().join("release");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "independent_sqlite_preflight_actor",
                "--ignored",
                "--nocapture",
            ])
            .env("ACPFLOW_INDEPENDENT_SQLITE_DB", &db)
            .env("ACPFLOW_TEST_PAUSE", "code-migration-prechecked:database")
            .env("ACPFLOW_TEST_MARKER", &marker)
            .env("ACPFLOW_TEST_RELEASE", &release)
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !marker.exists() {
            if start.elapsed() > Duration::from_secs(30) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("preflight marker watchdog")
            };
            assert!(
                child.try_wait().unwrap().is_none(),
                "actor exited before preflight"
            );
            std::thread::yield_now();
        }
        let mut frozen = definition(d.path(), old_code).freeze();
        frozen.engine_semantics = if old_code {
            None
        } else {
            Some("independent-unknown/v999".into())
        };
        if old_code {
            frozen.code_executor = Some("code-v3/rquickjs-0.14.0/quickjs-ng-0.16.2".into());
        }
        let c = Connection::open(&db).unwrap();
        c.execute(
            "UPDATE flow_instances SET definition_snapshot=?1",
            params![serde_json::to_string(&frozen).unwrap()],
        )
        .unwrap();
        drop(c);
        // Concurrent writer has committed before release. Snapshot now includes its fact;
        // refusal must preserve it and cannot use the earlier compatible read.
        let rows = legacy::rows(&db);
        let schema = legacy::schema(&db);
        std::fs::write(&release, b"release").unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(legacy::rows(&db), rows);
        assert_eq!(legacy::schema(&db), schema);
        assert_eq!(
            Connection::open(&db)
                .unwrap()
                .pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
                .unwrap(),
            5
        );
    }
}
#[test]
fn independent_sqlite_ddl_error_is_storage_and_rolls_back_all_old_content() {
    let d = tempfile::tempdir().unwrap();
    let db = seed(d.path());
    Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE fan_out_children(injected INTEGER)")
        .unwrap();
    let rows = legacy::rows(&db);
    let schema = legacy::schema(&db);
    assert!(matches!(Store::open(&db), Err(acpflow::Error::Storage)));
    assert_eq!(legacy::rows(&db), rows);
    assert_eq!(legacy::schema(&db), schema);
    assert_eq!(
        Connection::open(&db)
            .unwrap()
            .pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
            .unwrap(),
        5
    );
}
