//! Independently authored from approved v0.4.5 and the pre-implementation plan.
//! No developer test/model imports. CLI faults require test-hooks explicitly.
use acpflow::{
    code::CodeError,
    definition::LoadedDefinition,
    engine::Engine,
    envelope::StopReason,
    state::{FlowStatus, NodeStatus},
    store::{Store, node_instance_id},
};
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Arc};
#[cfg(feature = "test-hooks")]
use std::{
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const FLOW: &str = "authorized-case";
const NODE: &str = "evaluate";

fn definition(root: &Path, approval: bool) -> LoadedDefinition {
    let compute = json!({"id":NODE,"type":"code","input":{"source":"flow.input"},"code":"return {checked:input.value+17};","limits":{"timeout_ms":3000}});
    let (nodes, edges) = if approval {
        (
            json!([{"id":"review","type":"approval","input":{"template":"Review bounded calculation"},"approve_edge":"proceed","reject_edge":"skip"},compute]),
            json!([{"id":"enter","from":"start","to":"review"},{"id":"proceed","from":"review","to":NODE},{"id":"skip","from":"review","to":"end"},{"id":"finish","from":NODE,"to":"end"}]),
        )
    } else {
        (
            json!([compute]),
            json!([{"id":"enter","from":"start","to":NODE},{"id":"finish","from":NODE,"to":"end"}]),
        )
    };
    let value = json!({"acpflow_version":"1","flow":{"id":"authorized-independent","contract_version":"1"},"runtimes":{},"nodes":nodes,"edges":edges});
    fs::write(root.join("flow.yaml"), serde_json::to_vec(&value).unwrap()).unwrap();
    fs::write(root.join("input.json"), b"{\"value\":26}").unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}
fn engine(root: &Path) -> Engine {
    Engine::new(
        Store::open(&root.join("state.db")).unwrap(),
        Arc::new(|_| Ok(())),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
fn ledger_invariants(store: &Store) -> Value {
    let l = store
        .code_ledger(&node_instance_id(FLOW, NODE))
        .unwrap()
        .unwrap();
    let h: u64 = l.reserved.iter().map(|s| s.milliseconds).sum();
    assert!(l.reserved.len() <= 2 && h <= 50);
    assert!(
        l.reserved
            .iter()
            .all(|s| s.milliseconds > 0 && s.milliseconds <= 25)
    );
    assert!(l.spent_ms + h <= l.limit_ms);
    assert!(l.spent_ms + h >= l.episode_count);
    assert!(l.episode_count <= l.limit_ms);
    if l.sealed {
        assert!(l.episode.is_none() && l.owner.is_none() && l.reserved.is_empty());
    }
    serde_json::to_value(l).unwrap()
}
fn check_terminal(root: &Path, node_status: NodeStatus, stop: StopReason) -> Value {
    let s = Store::open_read_only(&root.join("state.db")).unwrap();
    s.verify_chain().unwrap();
    let n = s.node(&node_instance_id(FLOW, NODE)).unwrap();
    assert_eq!(n.status, node_status);
    assert_eq!(n.attempt, 1);
    let output = n.output_envelope.unwrap();
    assert_eq!(output.stop_reason, stop);
    assert_eq!(output.text, "");
    assert!(output.artifacts.is_empty());
    assert_eq!(
        serde_json::to_value(output.usage).unwrap(),
        json!({"input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0})
    );
    if stop == StopReason::EndTurn {
        assert_eq!(output.structured, json!({"checked":43}));
    } else {
        assert_eq!(output.structured, Value::Null);
    }
    let l = ledger_invariants(&s);
    assert_eq!(l["sealed"], true);
    assert!(l["episode"].is_null());
    assert!(l["spent_ms"].as_u64().unwrap() >= 1);
    l
}
fn control_decision(event: &acpflow::event::Event) -> Option<&str> {
    event
        .payload
        .get("code_control")?
        .get("change")?
        .get("decision")?
        .get("decision")?
        .as_str()
}

#[tokio::test]
async fn b_success_closes_ledger_output_and_terminal_resume_is_read_only() {
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), false);
    let e = engine(d.path());
    e.create(FLOW, &def, &json!({"value":26}), &d.path().join("work"))
        .unwrap();
    assert_eq!(e.drive(FLOW).await.unwrap().status, FlowStatus::Succeeded);
    e.shutdown().await;
    check_terminal(d.path(), NodeStatus::Succeeded, StopReason::EndTurn);
    let before = logical_snapshot(&d.path().join("state.db"));
    let e = engine(d.path());
    assert_eq!(e.drive(FLOW).await.unwrap().status, FlowStatus::Succeeded);
    e.shutdown().await;
    unchanged(&before, d.path());
    let s = Store::open_read_only(&d.path().join("state.db")).unwrap();
    let events = s.events(Some(FLOW)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "NodeStart"
                && e.node_instance_id.as_deref() == Some(node_instance_id(FLOW, NODE).as_str()))
            .count(),
        1
    );
    assert_eq!(
        events.iter().filter(|e| e.kind == "NodeComplete").count(),
        1
    );
    let starts = events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeStarted")
        .count();
    let closes: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeClosed")
        .collect();
    assert_eq!(starts, closes.len());
    assert_eq!(
        closes
            .iter()
            .filter(|e| control_decision(e) == Some("success"))
            .count(),
        1
    );
    assert!(
        closes
            .iter()
            .all(|e| matches!(control_decision(e), Some("retry" | "success")))
    );
}

/// A SQLite logical snapshot, not a physical DB/WAL-byte assertion. Values stay
/// private inside the test; a mismatch prints a fixed message, never raw rows.
fn logical_snapshot(db: &Path) -> Vec<(String, Vec<Vec<String>>)> {
    use rusqlite::{Connection, OpenFlags, types::ValueRef};
    let c = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.execute_batch("BEGIN DEFERRED").unwrap();
    let mut names=c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
    let names: Vec<String> = names
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut result = vec![];
    for name in names {
        assert!(
            name.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        );
        let mut stmt = c.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
        let columns = stmt.column_count();
        let mut rows = vec![];
        let mut q = stmt.query([]).unwrap();
        while let Some(row) = q.next().unwrap() {
            let mut values = vec![];
            for i in 0..columns {
                values.push(match row.get_ref(i).unwrap() {
                    ValueRef::Null => "null".into(),
                    ValueRef::Integer(n) => format!("i:{n}"),
                    ValueRef::Real(n) => format!("f:{:x}", n.to_bits()),
                    ValueRef::Text(b) => format!("t:{b:x?}"),
                    ValueRef::Blob(b) => format!("b:{b:x?}"),
                });
            }
            rows.push(values);
        }
        rows.sort();
        result.push((name, rows));
    }
    let version: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    result.push((
        "pragma_user_version".into(),
        vec![vec![version.to_string()]],
    ));
    let mut stmt = c
        .prepare("SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_master ORDER BY type,name")
        .unwrap();
    let schema = stmt
        .query_map([], |r| Ok(vec![r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    result.push(("sqlite_master".into(), schema));
    result
}
fn unchanged(before: &[(String, Vec<Vec<String>>)], root: &Path) {
    assert!(
        before == logical_snapshot(&root.join("state.db")),
        "SQLite logical state changed unexpectedly"
    );
}

#[tokio::test]
async fn b_read_only_terminal_and_marker_migration_preserve_business_rows() {
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), false);
    let e = engine(d.path());
    e.create(FLOW, &def, &json!({"value":26}), &d.path().join("work"))
        .unwrap();
    assert_eq!(e.drive(FLOW).await.unwrap().status, FlowStatus::Succeeded);
    e.shutdown().await;
    let db = d.path().join("state.db");
    rusqlite::Connection::open(&db).unwrap().execute_batch(
        "DROP TABLE loop_role_owners; DROP TABLE loop_rounds; DROP TABLE fan_out_failures; DROP TABLE fan_out_children; PRAGMA user_version=4;"
    ).unwrap();
    let before = logical_snapshot(&db);
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(s.flow(FLOW).unwrap().status, FlowStatus::Succeeded);
    s.events(Some(FLOW)).unwrap();
    drop(s);
    unchanged(&before, d.path());
    // A controlled version-marker fixture, not a claimed genuine old-v3 row.
    let s = Store::open(&db).unwrap();
    drop(s);
    let after = logical_snapshot(&db);
    let additions = [
        "fan_out_children",
        "fan_out_failures",
        "loop_rounds",
        "loop_role_owners",
    ];
    for (name, rows) in &before {
        let actual = &after.iter().find(|(n, _)| n == name).unwrap().1;
        if name == "pragma_user_version" {
            assert_eq!(actual, &vec![vec!["7".to_owned()]]);
        } else if name == "sqlite_master" {
            assert!(
                rows.iter().all(|row| actual.contains(row)),
                "migration changed an existing schema object"
            );
            assert!(
                actual
                    .iter()
                    .filter(|row| !rows.contains(row))
                    .all(|row| additions.contains(&row[2].as_str())),
                "migration created an unexpected schema object"
            );
        } else {
            assert!(actual == rows, "migration rewrote existing business state");
        }
    }
    assert_eq!(after.len(), before.len() + additions.len());
    for name in additions {
        assert!(
            after.iter().find(|(n, _)| n == name).unwrap().1.is_empty(),
            "new projections must start empty"
        );
    }
}

#[tokio::test]
async fn b_whole_db_preflight_rejects_pending_without_ledger_before_schema_upgrade() {
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), true);
    let e = engine(d.path());
    e.create(FLOW, &def, &json!({"value":26}), &d.path().join("work"))
        .unwrap();
    assert_eq!(
        e.drive(FLOW).await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    e.shutdown().await;
    let db = d.path().join("state.db");
    let c = rusqlite::Connection::open(&db).unwrap();
    let raw: String = c
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
            [FLOW],
            |r| r.get(0),
        )
        .unwrap();
    let original: Value = serde_json::from_str(&raw).unwrap();
    assert!(original["code_executor"].is_string());
    // Deliberately edited frozen metadata tests early conservative rejection.
    // Genuine archived-v3 compatibility gets a separate CLI fixture audit.
    for policy in [
        "code-v3/rquickjs-0.14.0/quickjs-ng-0.16.2",
        "independent-unknown-policy",
    ] {
        let mut frozen = original.clone();
        frozen["code_executor"] = json!(policy);
        c.execute(
            "UPDATE flow_instances SET definition_snapshot=?1 WHERE id=?2",
            rusqlite::params![serde_json::to_string(&frozen).unwrap(), FLOW],
        )
        .unwrap();
        c.pragma_update(None, "user_version", 4).unwrap();
        let count: i64 = c
            .query_row("SELECT count(*) FROM code_runs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        let before = logical_snapshot(&db);
        assert!(matches!(
            Store::open(&db),
            Err(acpflow::Error::Code(CodeError::IncompatibleExecutor))
        ));
        unchanged(&before, d.path());
    }
}

#[cfg(feature = "test-hooks")]
struct Driver {
    child: Child,
    stopped: bool,
}
#[cfg(feature = "test-hooks")]
impl Drop for Driver {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
#[cfg(feature = "test-hooks")]
impl Driver {
    fn spawn(root: &Path, boundary: &str, resume: bool) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_acpflow"));
        if resume {
            cmd.arg("resume");
        } else {
            cmd.arg("run")
                .arg(root.join("flow.yaml"))
                .arg("--input")
                .arg(root.join("input.json"))
                .arg("--workspace")
                .arg(root.join("work"));
        }
        cmd.arg("--db")
            .arg(root.join("state.db"))
            .arg("--id")
            .arg(FLOW)
            .env_remove("ACPFLOW_TEST_PAUSE")
            .env_remove("ACPFLOW_TEST_MARKER")
            .env_remove("ACPFLOW_TEST_RELEASE")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !boundary.is_empty() {
            cmd.env(
                "ACPFLOW_TEST_PAUSE",
                if boundary == "code-migration-prechecked" {
                    "code-migration-prechecked:database".into()
                } else {
                    format!("{boundary}:{}", node_instance_id(FLOW, NODE))
                },
            )
            .env("ACPFLOW_TEST_MARKER", root.join("paused.marker"))
            .env("ACPFLOW_TEST_RELEASE", root.join("release.marker"));
        }
        Self {
            child: cmd.spawn().unwrap(),
            stopped: false,
        }
    }
    fn pause(&mut self, root: &Path) {
        let until = Instant::now() + Duration::from_secs(15);
        while Instant::now() < until {
            if fs::read(root.join("paused.marker")).ok().as_deref() == Some(b"paused") {
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "driver exited before requested boundary"
            );
            thread::sleep(Duration::from_millis(5));
        }
        panic!("driver did not reach requested boundary");
    }
    fn release(root: &Path) {
        fs::write(root.join("release.marker"), b"release").unwrap();
    }
    fn kill_wait(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.stopped = true;
    }
    fn finish(&mut self) -> ExitStatus {
        let until = Instant::now() + Duration::from_secs(30);
        while Instant::now() < until {
            if let Some(s) = self.child.try_wait().unwrap() {
                self.stopped = true;
                return s;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("driver did not finish within test harness bound");
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn b_cancel_before_close_and_close_before_cancel_are_distinct() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _context = runtime.enter();
    for cancel_first in [true, false] {
        let d = tempfile::tempdir().unwrap();
        definition(d.path(), false);
        let boundary = if cancel_first {
            "code-success-reaped-before-close"
        } else {
            "code-success-close-postcommit"
        };
        let mut driver = Driver::spawn(d.path(), boundary, false);
        driver.pause(d.path());
        let s = Store::open_read_only(&d.path().join("state.db")).unwrap();
        let n = s.node(&node_instance_id(FLOW, NODE)).unwrap();
        assert_eq!(
            n.status,
            if cancel_first {
                NodeStatus::Running
            } else {
                NodeStatus::Succeeded
            }
        );
        drop(s);
        let e = engine(d.path());
        e.cancel(FLOW).unwrap();
        runtime.block_on(e.shutdown());
        drop(e);
        Driver::release(d.path());
        assert_eq!(driver.finish().code(), Some(2));
        if cancel_first {
            check_terminal(d.path(), NodeStatus::Cancelled, StopReason::Cancelled);
        } else {
            check_terminal(d.path(), NodeStatus::Succeeded, StopReason::EndTurn);
        }
        let s = Store::open_read_only(&d.path().join("state.db")).unwrap();
        let ev = s.events(Some(FLOW)).unwrap();
        assert_eq!(
            ev.iter().filter(|e| e.kind == "NodeComplete").count(),
            usize::from(!cancel_first)
        );
        assert_eq!(
            ev.iter().filter(|e| e.kind == "NodeCancelled").count(),
            usize::from(cancel_first)
        );
        assert_eq!(
            ev.iter()
                .filter(|e| e.kind == "CodeEpisodeClosed"
                    && control_decision(e)
                        == Some(if cancel_first { "cancelled" } else { "success" }))
                .count(),
            1
        );
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn b_real_kill_before_and_after_close_commit_preserves_atomic_results() {
    for committed in [false, true] {
        let d = tempfile::tempdir().unwrap();
        definition(d.path(), false);
        let boundary = if committed {
            "code-success-close-postcommit"
        } else {
            "code-episode-close-precommit"
        };
        let mut driver = Driver::spawn(d.path(), boundary, false);
        driver.pause(d.path());
        let s = Store::open_read_only(&d.path().join("state.db")).unwrap();
        let before = ledger_invariants(&s);
        let events = s.events(Some(FLOW)).unwrap();
        if committed {
            assert_eq!(before["sealed"], true);
            assert_eq!(
                events.iter().filter(|e| e.kind == "NodeComplete").count(),
                1
            );
        } else {
            assert!(!before["episode"].is_null());
            assert!(!events.iter().any(|e| e.kind == "CodeEpisodeClosed"));
            assert!(!events.iter().any(|e| e.kind == "NodeComplete"));
        }
        drop(s);
        let before_kill = logical_snapshot(&d.path().join("state.db"));
        driver.kill_wait();
        unchanged(&before_kill, d.path());
        let snapshot = logical_snapshot(&d.path().join("state.db"));
        let mut resumed = Driver::spawn(d.path(), "", true);
        assert_eq!(resumed.finish().code(), Some(0));
        let after = check_terminal(d.path(), NodeStatus::Succeeded, StopReason::EndTurn);
        let s = Store::open_read_only(&d.path().join("state.db")).unwrap();
        let ev = s.events(Some(FLOW)).unwrap();
        if committed {
            assert!(before == after, "durable terminal ledger changed");
            assert_eq!(
                ev.iter()
                    .filter(|e| e.kind == "CodeEpisodeRecovered")
                    .count(),
                0
            );
            // Flow completion may still advance, so compare node/ledger evidence,
            // not the entire pre-FlowCompleted database.
            assert!(
                snapshot.iter().find(|r| r.0 == "node_instances")
                    == logical_snapshot(&d.path().join("state.db"))
                        .iter()
                        .find(|r| r.0 == "node_instances")
            );
        } else {
            let old_spent = before["spent_ms"].as_u64().unwrap();
            let unknown: u64 = before["reserved"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["milliseconds"].as_u64().unwrap())
                .sum();
            assert!(after["spent_ms"].as_u64().unwrap() > old_spent + unknown);
            assert!(
                after["episode_count"].as_u64().unwrap()
                    > before["episode_count"].as_u64().unwrap()
            );
            assert_eq!(
                ev.iter()
                    .filter(|e| e.kind == "CodeEpisodeRecovered")
                    .count(),
                1
            );
            assert_eq!(
                ev.iter()
                    .filter(|e| e.kind == "NodeStart"
                        && e.node_instance_id.as_deref()
                            == Some(node_instance_id(FLOW, NODE).as_str()))
                    .count(),
                1
            );
        }
        assert_eq!(ev.iter().filter(|e| e.kind == "NodeComplete").count(), 1);
    }
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn b_terminal_event_sql_abort_rolls_back_close_and_allows_conservative_recovery() {
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), false);
    let e = engine(d.path());
    e.create(FLOW, &def, &json!({"value":26}), &d.path().join("work"))
        .unwrap();
    let db = d.path().join("state.db");
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute_batch("CREATE TRIGGER independent_b_abort_success BEFORE INSERT ON event_log WHEN NEW.kind='NodeComplete' BEGIN SELECT RAISE(ABORT,'independent atomic batch failure'); END;").unwrap();
    assert!(matches!(e.drive(FLOW).await, Err(acpflow::Error::Storage)));
    e.shutdown().await;
    let s = Store::open_read_only(&db).unwrap();
    s.verify_chain().unwrap();
    let n = s.node(&node_instance_id(FLOW, NODE)).unwrap();
    assert_eq!(n.status, NodeStatus::Running);
    assert!(n.output_envelope.is_none());
    let before = ledger_invariants(&s);
    let nonce = before["episode"]["nonce"].as_str().unwrap();
    let events = s.events(Some(FLOW)).unwrap();
    assert!(!events.iter().any(|e| e.kind == "NodeComplete"));
    assert!(
        !events.iter().any(|e| e.kind == "CodeEpisodeClosed"
            && e.payload["code_control"]["change"]["nonce"] == nonce)
    );
    drop(s);
    c.execute_batch("DROP TRIGGER independent_b_abort_success")
        .unwrap();
    drop(c);
    let e = engine(d.path());
    assert_eq!(e.drive(FLOW).await.unwrap().status, FlowStatus::Succeeded);
    e.shutdown().await;
    let after = check_terminal(d.path(), NodeStatus::Succeeded, StopReason::EndTurn);
    let unknown: u64 = before["reserved"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["milliseconds"].as_u64().unwrap())
        .sum();
    assert!(after["spent_ms"].as_u64().unwrap() > before["spent_ms"].as_u64().unwrap() + unknown);
}

#[cfg(feature = "test-hooks")]
#[test]
fn b_migration_rechecks_committed_incompatible_metadata_after_read_only_preflight() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _context = runtime.enter();
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), true);
    let e = engine(d.path());
    e.create(FLOW, &def, &json!({"value":26}), &d.path().join("work"))
        .unwrap();
    assert_eq!(
        runtime.block_on(e.drive(FLOW)).unwrap().status,
        FlowStatus::WaitingHuman
    );
    runtime.block_on(e.shutdown());
    let db = d.path().join("state.db");
    let c = rusqlite::Connection::open(&db).unwrap();
    c.pragma_update(None, "user_version", 4).unwrap();
    let mut driver = Driver::spawn(d.path(), "code-migration-prechecked", true);
    driver.pause(d.path());
    let raw: String = c
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
            [FLOW],
            |r| r.get(0),
        )
        .unwrap();
    let mut frozen: Value = serde_json::from_str(&raw).unwrap();
    assert!(frozen["code_executor"].is_string());
    frozen["code_executor"] = json!("independent-concurrent-unknown-policy");
    c.execute(
        "UPDATE flow_instances SET definition_snapshot=?1 WHERE id=?2",
        rusqlite::params![serde_json::to_string(&frozen).unwrap(), FLOW],
    )
    .unwrap();
    // Autocommit has returned before releasing the migration barrier: this is a
    // real intervening writer, not a mutation queued after migration commits.
    let before = logical_snapshot(&db);
    Driver::release(d.path());
    assert_eq!(driver.finish().code(), Some(1));
    unchanged(&before, d.path());
    assert!(matches!(
        Store::open(&db),
        Err(acpflow::Error::Code(CodeError::IncompatibleExecutor))
    ));
    unchanged(&before, d.path());
}

#[cfg(feature = "test-hooks")]
#[test]
fn b_start_precommit_kill_keeps_idle_without_charging_an_unstarted_episode() {
    let d = tempfile::tempdir().unwrap();
    definition(d.path(), false);
    let mut driver = Driver::spawn(d.path(), "code-episode-start-precommit", false);
    driver.pause(d.path());
    let s = Store::open_read_only(&d.path().join("state.db")).unwrap();
    assert!(
        !s.events(Some(FLOW))
            .unwrap()
            .iter()
            .any(|e| e.kind == "CodeEpisodeStarted")
    );
    if let Some(l) = s.code_ledger(&node_instance_id(FLOW, NODE)).unwrap() {
        assert_eq!(l.episode_count, 0);
        assert_eq!(l.spent_ms, 0);
        assert!(l.episode.is_none() && l.reserved.is_empty() && l.owner.is_none());
    }
    drop(s);
    let before = logical_snapshot(&d.path().join("state.db"));
    driver.kill_wait();
    unchanged(&before, d.path());
    let mut resumed = Driver::spawn(d.path(), "", true);
    assert_eq!(resumed.finish().code(), Some(0));
    check_terminal(d.path(), NodeStatus::Succeeded, StopReason::EndTurn);
}
