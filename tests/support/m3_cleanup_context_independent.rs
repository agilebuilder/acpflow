//! Independent typed Fence/row-scope oracle; no implementer test imports.
use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{
        facade::{Controller, Integration},
        profile::LaunchProfile,
        request::Request,
    },
    state::FlowStatus,
};
use serde_json::json;
use std::{
    future::Future,
    path::PathBuf,
    task::{Context as TaskContext, Poll, Waker},
    time::Duration,
};

struct Lab {
    _root: tempfile::TempDir,
    db: PathBuf,
    api: Integration,
    controller: Controller,
}
fn lab() -> Lab {
    let mut root = tempfile::tempdir().unwrap();
    let base = dunce::canonicalize(root.path()).unwrap();
    if let Some(directory) = std::env::var_os("M3_FENCE_EVIDENCE") {
        root.disable_cleanup(true);
        let directory = PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        let name = format!(
            "{}-{}.json",
            std::process::id(),
            base.file_name().unwrap().to_string_lossy()
        );
        std::fs::write(
            directory.join(name),
            serde_json::to_vec(&json!({"root":base,"retained":true})).unwrap(),
        )
        .unwrap();
    }
    let db = base.join("state.db");
    let private = base.join("private");
    LaunchProfile::create_directory(&private).unwrap();
    drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
    super::super::upgrade::guard2(&db, &private.join("original.db")).unwrap();
    let work = base.join("work");
    std::fs::create_dir(&work).unwrap();
    let source = base.join("flow.json");
    std::fs::write(&source, json!({"acpflow_version":"1","flow":{"id":"independent-fence","contract_version":"1"},
        "runtimes":{},"nodes":[{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return 9;","limits":{"timeout_ms":5000}}],
        "edges":[{"id":"enter","from":"start","to":"compute"},{"id":"leave","from":"compute","to":"end"}]}).to_string()).unwrap();
    let loaded = LoadedDefinition::load(&source).unwrap();
    let mut api = Integration::open(&db).unwrap();
    let revision = api.register_workflow("fence", &loaded, &work).unwrap();
    let (principal, token) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "fence", &revision).unwrap();
    let caller = api.authenticate(&principal, &token).unwrap();
    let request = Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"fence","revision":revision,"input":{},"idempotencyKey":"independent-fence"})).unwrap()).unwrap();
    let controller = api.start(&caller, &request).unwrap().controller.unwrap();
    Lab {
        _root: root,
        db,
        api,
        controller,
    }
}
fn change() -> Change {
    Change {
        table: "outbox_consumers",
        columns: vec!["consumer_id".into(), "start_seq".into(), "enabled".into()],
        old: Some(vec![
            Cell::text("local"),
            Cell::Integer(1),
            Cell::Integer(1),
        ]),
        new: Some(vec![
            Cell::text("local"),
            Cell::Integer(1),
            Cell::Integer(0),
        ]),
    }
}
fn enabled(connection: &Connection) -> i64 {
    connection
        .query_row(
            "SELECT enabled FROM outbox_consumers WHERE consumer_id='local'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}
fn mode(connection: &Connection) -> i64 {
    connection
        .query_row("SELECT acpflow_cleanup_mode()", [], |row| row.get(0))
        .unwrap()
}
fn facts(store: &Store) -> (Vec<String>, Vec<String>) {
    let events = store
        .events(None)
        .unwrap()
        .iter()
        .map(|event| event::encode(event).unwrap())
        .collect();
    let rows=store.connection.prepare("SELECT json_object('id',id,'status',status,'current',current_node_ids,'definition',definition_snapshot,'input',input) FROM flow_instances ORDER BY id").unwrap()
        .query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    (events, rows)
}

#[test]
fn g1_exact_rows_and_absent_missing_mismatched_or_extra_scope() {
    let l = lab();
    let mut store = l.controller.open_store().unwrap();
    assert_eq!(mode(&store.connection), 0);
    assert_eq!(store.connection.query_row("SELECT acpflow_cleanup_expected('outbox_consumers','UPDATE',1,1,'local',1,1,'local',1,0)",[],|row|row.get::<_,i64>(0)).unwrap(),0);
    let context = store.integration_cleanup.clone();
    let tx = store.connection.transaction().unwrap();
    let scope = Scope::install(&context, vec![change()]).unwrap();
    tx.execute(
        "UPDATE outbox_consumers SET enabled=0 WHERE consumer_id='local'",
        [],
    )
    .unwrap();
    scope.verify(&tx).unwrap();
    tx.commit().unwrap();
    drop(scope);
    assert_eq!(mode(&store.connection), 0);
    assert_eq!(enabled(&store.connection), 0);
    for mismatch in ["missing", "old", "new", "type", "null", "extra"] {
        let l = lab();
        let mut store = l.controller.open_store().unwrap();
        let context = store.integration_cleanup.clone();
        let mut expected = change();
        match mismatch {
            "old" => expected.old.as_mut().unwrap()[2] = Cell::Integer(0),
            "new" => expected.new.as_mut().unwrap()[2] = Cell::Integer(1),
            "type" => expected.old.as_mut().unwrap()[1] = Cell::text("1"),
            "null" => expected.new.as_mut().unwrap()[1] = Cell::Null,
            _ => {}
        }
        let tx = store.connection.transaction().unwrap();
        let scope = Scope::install(&context, vec![expected]).unwrap();
        if mismatch != "missing" {
            let result = tx.execute(
                "UPDATE outbox_consumers SET enabled=0 WHERE consumer_id='local'",
                [],
            );
            if mismatch == "extra" {
                result.unwrap();
                assert!(
                    tx.execute(
                        "UPDATE outbox_consumers SET enabled=1 WHERE consumer_id='local'",
                        []
                    )
                    .is_err()
                );
            } else {
                assert!(result.is_err());
            }
        }
        assert!(scope.verify(&tx).is_err());
        drop(scope);
        tx.rollback().unwrap();
        assert_eq!(mode(&store.connection), 0);
        assert_eq!(enabled(&store.connection), 1);
    }
}

#[test]
fn g2_reentrant_cross_connection_rollback_and_unwind_clear_or_poison() {
    let l = lab();
    let mut store = l.controller.open_store().unwrap();
    let context = store.integration_cleanup.clone();
    let other = Store::open_existing_integration(&l.db).unwrap();
    let tx = store.connection.transaction().unwrap();
    let scope = Scope::install(&context, vec![change()]).unwrap();
    assert_eq!(mode(&other.connection), 0);
    assert_eq!(other.connection.query_row("SELECT acpflow_cleanup_expected('outbox_consumers','UPDATE',1,1,'local',1,1,'local',1,0)",[],|row|row.get::<_,i64>(0)).unwrap(),0);
    assert!(Scope::install(&context, vec![change()]).is_err());
    tx.execute(
        "UPDATE outbox_consumers SET enabled=0 WHERE consumer_id='local'",
        [],
    )
    .unwrap();
    assert!(scope.verify(&tx).is_err());
    drop(scope);
    tx.rollback().unwrap();
    let tx = store.connection.transaction().unwrap();
    let scope = Scope::install(&context, vec![change()]).unwrap();
    tx.execute_batch("SAVEPOINT independent_statement").unwrap();
    tx.execute(
        "UPDATE outbox_consumers SET enabled=0 WHERE consumer_id='local'",
        [],
    )
    .unwrap();
    tx.execute_batch("ROLLBACK TO independent_statement; RELEASE independent_statement")
        .unwrap();
    assert!(scope.verify(&tx).is_err());
    drop(scope);
    tx.rollback().unwrap();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let tx = store.connection.transaction().unwrap();
        let _scope = Scope::install(&context, vec![change()]).unwrap();
        tx.execute(
            "UPDATE outbox_consumers SET enabled=0 WHERE consumer_id='local'",
            [],
        )
        .unwrap();
        panic!("independent scope unwind");
    }));
    assert!(unwind.is_err());
    assert_eq!(mode(&store.connection), 0);
    assert_eq!(enabled(&store.connection), 1);
    let poisoned = context.clone();
    let thread = std::thread::spawn(move || {
        let _state = poisoned.0.lock().unwrap();
        panic!("independent context poison");
    });
    assert!(thread.join().is_err());
    assert!(Scope::install(&context, vec![change()]).is_err());
}

#[test]
fn g3_real_fence_survives_revocation_and_errors_without_business_mutation() {
    for revocation in ["none", "principal", "session"] {
        let mut l = lab();
        let control = l.controller.control();
        let store = l.controller.open_store().unwrap();
        let before_status = store.flow(l.controller.flow_id()).unwrap().status;
        let frozen = store.flow(l.controller.flow_id()).unwrap().definition;
        match revocation {
            "principal" => l
                .api
                .revoke_principal(&control.authority.principal)
                .unwrap(),
            "session" => {
                l.api
                    .store
                    .connection
                    .execute(
                        "UPDATE integration_sessions SET phase='revoked' WHERE session_id=?1",
                        [&control.authority.session],
                    )
                    .unwrap();
            }
            _ => {}
        }
        control.quarantine().unwrap();
        assert!(!control.authority.live.load(Ordering::Acquire));
        let after = Store::open_existing_integration(&l.db).unwrap();
        let events = after.events(Some(l.controller.flow_id())).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.kind == "IntegrationDriverQuiescing")
                .count(),
            1
        );
        assert!(!events.iter().any(|event| matches!(
            event.kind.as_str(),
            "CancelRequested"
                | "NodeComplete"
                | "NodeFailed"
                | "FlowFailed"
                | "IntegrationDriverDetached"
        )));
        assert_eq!(
            after.flow(l.controller.flow_id()).unwrap().status,
            before_status
        );
        assert_eq!(
            event::encode(&after.flow(l.controller.flow_id()).unwrap().definition).unwrap(),
            event::encode(&frozen).unwrap()
        );
        assert!(control.authority.lock.lock().unwrap().is_some());
        let rows = facts(&after);
        control.quarantine().unwrap();
        assert_eq!(facts(&after), rows);
        let mut called = false;
        let callback = super::super::guard::WriteFence {
            authority: control.authority.clone(),
            path: l.db.clone(),
        };
        assert!(
            callback
                .run(|| {
                    called = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!called);
    }
    let l = lab();
    let control = l.controller.control();
    let mut missing = control.clone();
    missing.path = l._root.path().join("absent/db.sqlite");
    assert!(missing.quarantine().is_err());
    assert!(!control.authority.live.load(Ordering::Acquire));
    let mut called = false;
    let callback = super::super::guard::WriteFence {
        authority: control.authority.clone(),
        path: l.db.clone(),
    };
    assert!(
        callback
            .run(|| {
                called = true;
                Ok(())
            })
            .is_err()
    );
    assert!(!called);
}

#[test]
fn g4_missing_lock_or_live_authority_refuses_exact_fence() {
    let l = lab();
    let mut store = l.controller.open_store().unwrap();
    let authority = &l.controller.authority;
    let before = facts(&store);
    assert!(fence(&mut store, authority).is_err());
    assert_eq!(facts(&store), before);
    authority.live.store(false, Ordering::Release);
    let held = authority.lock.lock().unwrap().take();
    assert!(held.is_some());
    assert!(matches!(fence(&mut store, authority), Err(Error::Busy)));
    assert_eq!(facts(&store), before);
    *authority.lock.lock().unwrap() = held;
    for mismatch in ["installation", "principal", "session", "operation", "epoch"] {
        let held = authority.lock.lock().unwrap().take();
        let bad = Arc::new(Authority {
            installation: if mismatch == "installation" {
                "0".repeat(32)
            } else {
                authority.installation.clone()
            },
            principal: if mismatch == "principal" {
                "pr_00000000000000000000000000000000".into()
            } else {
                authority.principal.clone()
            },
            session: if mismatch == "session" {
                "session-independent-wrong".into()
            } else {
                authority.session.clone()
            },
            operation: if mismatch == "operation" {
                "op_00000000000000000000000000000000".into()
            } else {
                authority.operation.clone()
            },
            flow: authority.flow.clone(),
            epoch: authority.epoch + u64::from(mismatch == "epoch"),
            live: std::sync::atomic::AtomicBool::new(false),
            tool_permissions: authority.tool_permissions,
            questions: authority.questions,
            callback_gate: Mutex::new(()),
            lock: Mutex::new(held),
        });
        assert!(fence(&mut store, &bad).is_err());
        assert_eq!(facts(&store), before);
        *authority.lock.lock().unwrap() = bad.lock.lock().unwrap().take();
    }
    fence(&mut store, authority).unwrap();
}

#[tokio::test]
#[ignore = "owned subprocess actor; invoked explicitly by g5"]
async fn active_worker_fence_actor() {
    let mut l = lab();
    let control = l.controller.control();
    let physical = Store::open_read_only(&l.db)
        .unwrap()
        .nodes(l.controller.flow_id())
        .unwrap()[0]
        .id
        .clone();
    let marker = l._root.path().join("owned");
    let release = l._root.path().join("release");
    unsafe {
        std::env::set_var(
            "ACPFLOW_TEST_PAUSE",
            format!("code-worker-owned:{physical}"),
        );
        std::env::set_var("ACPFLOW_TEST_MARKER", &marker);
        std::env::set_var("ACPFLOW_TEST_RELEASE", &release);
    }
    let worker = std::env::var_os("M3_FENCE_CODE_WORKER")
        .map(PathBuf::from)
        .unwrap();
    let engine = l
        .controller
        .make_engine(Arc::new(|_| Ok(())), Some(&worker))
        .unwrap();
    let running = engine.clone();
    let flow = l.controller.flow_id().to_owned();
    let task = tokio::spawn(async move { running.drive(&flow).await });
    tokio::time::timeout(Duration::from_secs(20), async {
        while !marker.exists() {
            assert!(
                !task.is_finished(),
                "actual Code ended before owned barrier"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(control.quarantine(), Err(Error::Busy)));
    assert!(!control.authority.live.load(Ordering::Acquire));
    let retained = control.quarantined_engine().unwrap().unwrap();
    task.abort();
    assert!(matches!(task.await,Err(error) if error.is_cancelled()));
    let mut stop = Box::pin(retained.stop_quarantined_driver());
    assert!(matches!(
        stop.as_mut()
            .poll(&mut TaskContext::from_waker(Waker::noop())),
        Poll::Pending
    ));
    std::fs::write(&release, b"release actual worker supervisor").unwrap();
    tokio::time::timeout(Duration::from_secs(20), stop)
        .await
        .unwrap()
        .unwrap();
    control.quarantine().unwrap();
    let store = Store::open_read_only(&l.db).unwrap();
    let events = store.events(Some(l.controller.flow_id())).unwrap();
    assert_eq!(
        store.flow(l.controller.flow_id()).unwrap().status,
        FlowStatus::Running
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == "CodeWorkerOwned")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == "IntegrationDriverQuiescing")
            .count(),
        1
    );
    assert!(!events.iter().any(|event| matches!(
        event.kind.as_str(),
        "CancelRequested"
            | "NodeComplete"
            | "NodeFailed"
            | "FlowFailed"
            | "IntegrationDriverDetached"
            | "CodeEpisodeRecovered"
    )));
    let ledger = store.code_ledger(&physical).unwrap().unwrap();
    assert!(ledger.episode.is_some());
    assert!(!ledger.reserved.is_empty());
    crate::code::confirm_worker_exit(ledger.owner.as_ref().unwrap()).unwrap();
    assert!(control.authority.lock.lock().unwrap().is_some());
}

#[tokio::test]
async fn g5_actual_owned_code_busy_interrupt_join_then_retry_fence() {
    let actor = format!(
        "{}::active_worker_fence_actor",
        module_path!().split_once("::").unwrap().1
    );
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &actor, "--ignored", "--nocapture"])
        .env(
            "M3_FENCE_CODE_WORKER",
            std::env::var_os("M3_FENCE_CODE_WORKER").unwrap(),
        )
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(50), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}
