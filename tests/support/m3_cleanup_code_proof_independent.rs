//! Independent proof-backed Code recovery oracle. Preparation; not yet frozen.
use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{
        facade::{Controller, Integration},
        profile::LaunchProfile,
        request::Request,
    },
    state::{FlowStatus, NodeStatus},
};
use serde_json::json;
use std::{
    future::Future,
    path::PathBuf,
    task::{Context as TaskContext, Poll, Waker},
    time::Duration,
};

struct Lab {
    root: tempfile::TempDir,
    db: PathBuf,
    controller: Controller,
    _api: Integration,
}
struct ReleaseOnExit(PathBuf);
impl Drop for ReleaseOnExit {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.0, b"release fixture on every exit");
    }
}

fn lab(limit: u64) -> Lab {
    let mut root = tempfile::tempdir().unwrap();
    let base = dunce::canonicalize(root.path()).unwrap();
    if let Some(index) = std::env::var_os("M3_CODE_PROOF_EVIDENCE") {
        root.disable_cleanup(true);
        let index = PathBuf::from(index);
        std::fs::create_dir_all(&index).unwrap();
        std::fs::write(
            index.join(format!(
                "{}-{}.json",
                std::process::id(),
                base.file_name().unwrap().to_string_lossy()
            )),
            serde_json::to_vec(&json!({"root":base,"retained":true})).unwrap(),
        )
        .unwrap();
    }
    let db = base.join("state.db");
    let private = base.join("private");
    LaunchProfile::create_directory(&private).unwrap();
    drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
    super::super::upgrade::guard2(&db, &private.join("original.db")).unwrap();
    let workspace = base.join("work");
    std::fs::create_dir(&workspace).unwrap();
    let source = base.join("flow.json");
    std::fs::write(&source, json!({"acpflow_version":"1","flow":{"id":"independent-proof","contract_version":"1"},
        "runtimes":{},"nodes":[{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return 9;","limits":{"timeout_ms":limit}}],
        "edges":[{"id":"enter","from":"start","to":"compute"},{"id":"leave","from":"compute","to":"end"}]}).to_string()).unwrap();
    let loaded = LoadedDefinition::load(&source).unwrap();
    let mut api = Integration::open(&db).unwrap();
    let revision = api.register_workflow("proof", &loaded, &workspace).unwrap();
    let (principal, token) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "proof", &revision).unwrap();
    let caller = api.authenticate(&principal, &token).unwrap();
    let request = Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"proof","revision":revision,"input":{},"idempotencyKey":"independent-proof"})).unwrap()).unwrap();
    let controller = api.start(&caller, &request).unwrap().controller.unwrap();
    Lab {
        root,
        db,
        controller,
        _api: api,
    }
}

/// All application rows, including untouched pins and frozen data.
fn snapshot(store: &Store) -> Vec<(String, Vec<Vec<String>>)> {
    let mut tables = store.connection.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name").unwrap();
    let names = tables
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut statement = store
                .connection
                .prepare(&format!("SELECT * FROM \"{}\"", name.replace('"', "\"\"")))
                .unwrap();
            let count = statement.column_count();
            let mut rows = statement
                .query_map([], |r| {
                    (0..count)
                        .map(|i| r.get_ref(i).map(|v| format!("{v:?}")))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            rows.sort();
            (name, rows)
        })
        .collect()
}

fn fixture_cell(
    store: &Store,
    table: &'static str,
    key: &str,
    id: &str,
    column: &str,
    value: Cell,
) -> Change {
    let mut change = existing(&store.connection, table, key, id).unwrap();
    set(&mut change, column, value.clone()).unwrap();
    let restore = Change {
        table,
        columns: change.columns.clone(),
        old: change.new.clone(),
        new: change.old.clone(),
    };
    let scope = Scope::install(&store.integration_cleanup, vec![change]).unwrap();
    store
        .connection
        .execute(
            &format!("UPDATE {table} SET {column}=?2 WHERE {key}=?1"),
            params![id, value],
        )
        .unwrap();
    scope.verify(&store.connection).unwrap();
    drop(scope);
    restore
}
fn restore_cell(store: &Store, change: Change, key: &str, id: &str, column: &str) {
    let index = change.columns.iter().position(|c| c == column).unwrap();
    let value = change.new.as_ref().unwrap()[index].clone();
    let table = change.table;
    let scope = Scope::install(&store.integration_cleanup, vec![change]).unwrap();
    store
        .connection
        .execute(
            &format!("UPDATE {table} SET {column}=?2 WHERE {key}=?1"),
            params![id, value],
        )
        .unwrap();
    scope.verify(&store.connection).unwrap();
}

async fn actor(scenario: &str, limit: u64, barrier: &str) {
    let mut l = lab(limit);
    let control = l.controller.control();
    let node = Store::open_read_only(&l.db)
        .unwrap()
        .nodes(l.controller.flow_id())
        .unwrap()[0]
        .id
        .clone();
    let marker = l.root.path().join("marker");
    let release = l.root.path().join("release");
    let _release_on_exit = ReleaseOnExit(release.clone());
    unsafe {
        std::env::set_var("ACPFLOW_TEST_PAUSE", format!("{barrier}:{node}"));
        std::env::set_var("ACPFLOW_TEST_MARKER", &marker);
        std::env::set_var("ACPFLOW_TEST_RELEASE", &release);
    }
    let worker = PathBuf::from(std::env::var_os("M3_CODE_PROOF_WORKER").unwrap());
    let engine = l
        .controller
        .make_engine(Arc::new(|_| Ok(())), Some(&worker))
        .unwrap();
    let running = engine.clone();
    let flow = l.controller.flow_id().to_owned();
    let driving = tokio::spawn(async move { running.drive(&flow).await });
    tokio::time::timeout(Duration::from_secs(20), async {
        while !marker.exists() {
            assert!(!driving.is_finished(), "Code ended before {barrier}");
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    if scenario == "remaining" {
        let mut active = l.controller.open_store().unwrap();
        let ledger = active.code_ledger(&node).unwrap().unwrap();
        let first = &ledger.reserved[0];
        active
            .settle_code(&node, first.seq, first.milliseconds, false)
            .unwrap();
    }
    let before = Store::open_read_only(&l.db)
        .unwrap()
        .code_ledger(&node)
        .unwrap()
        .unwrap();
    let h: u64 = before.reserved.iter().map(|s| s.milliseconds).sum();
    assert!(before.episode.is_some());
    assert!(h > 0);
    if scenario == "cancel" {
        engine.cancel(l.controller.flow_id()).unwrap();
    }
    if scenario == "revoked" {
        l._api
            .revoke_principal(&control.authority.principal)
            .unwrap();
    }
    assert!(matches!(control.quarantine(), Err(Error::Busy)));
    let retained = control.quarantined_engine().unwrap().unwrap();
    driving.abort();
    assert!(matches!(driving.await, Err(error) if error.is_cancelled()));
    if scenario == "proof" {
        let store = control.store().unwrap();
        let original = snapshot(&store);
        assert!(
            Store::maintenance_lock(store.database_path(), l.controller.flow_id()).is_err(),
            "owned blocking task retains the actual driver lock"
        );
        assert_eq!(snapshot(&store), original);
    }
    if scenario == "remaining" {
        let mut full_stop = Box::pin(control.stop_retained_runtime(Some(retained.clone())));
        assert!(matches!(
            full_stop
                .as_mut()
                .poll(&mut TaskContext::from_waker(Waker::noop())),
            Poll::Pending
        ));
        std::fs::write(&release, b"release actual full-stop join").unwrap();
        tokio::time::timeout(Duration::from_secs(20), full_stop)
            .await
            .unwrap()
            .unwrap();
    } else {
        std::fs::write(&release, b"release owned Code supervisor").unwrap();
        tokio::time::timeout(Duration::from_secs(20), retained.stop_quarantined_driver())
            .await
            .unwrap()
            .unwrap();
    }
    control.quarantine().unwrap();
    let mut store = control.store().unwrap();
    let fenced = snapshot(&store);
    assert!(
        store.recover_code_episode(&node).is_err(),
        "normal business apply must stay fenced"
    );
    assert_eq!(snapshot(&store), fenced);
    if scenario == "proof" {
        // Test-only private visibility corrupts only these new negative fixtures.
        // No production scope/API and no accepted Fence database is altered.
        let frozen: serde_json::Value =
            serde_json::from_str(store.node(&node).unwrap().input_snapshot.as_ref().unwrap())
                .unwrap();
        for field in [
            "executor",
            "source_hash",
            "input",
            "limits",
            "artifacts",
            "secret_refs",
        ] {
            let mut bad = frozen.clone();
            bad[field] = match field {
                "executor" => json!("unapproved-executor"),
                "source_hash" => json!("0".repeat(64)),
                "input" => json!({"changed":true}),
                "limits" => json!({"timeout_ms":1}),
                "artifacts" => json!({"undeclared":{"content":"x","sha256":event::digest(b"x")}}),
                _ => json!({"UNDECLARED":"wrong-revision"}),
            };
            let restore = fixture_cell(
                &store,
                "node_instances",
                "id",
                &node,
                "input_snapshot",
                Cell::text(bad.to_string()),
            );
            let corrupted = snapshot(&store);
            assert!(
                recover_code(&mut store, &control.authority).is_err(),
                "{field}"
            );
            assert_eq!(snapshot(&store), corrupted);
            restore_cell(&store, restore, "id", &node, "input_snapshot");
            assert_eq!(snapshot(&store), fenced);
        }
        for (table, key, column, value) in [
            (
                "node_instances",
                "id",
                "attempt",
                Cell::Integer(i64::from(store.node(&node).unwrap().attempt) + 1),
            ),
            (
                "code_runs",
                "node_instance_id",
                "revision",
                Cell::Integer(999_999),
            ),
        ] {
            let restore = fixture_cell(&store, table, key, &node, column, value);
            let corrupted = snapshot(&store);
            assert!(
                recover_code(&mut store, &control.authority).is_err(),
                "{column}"
            );
            assert_eq!(snapshot(&store), corrupted);
            restore_cell(&store, restore, key, &node, column);
            assert_eq!(snapshot(&store), fenced);
        }
        let mut different_nonce = before.clone();
        let wrong_nonce = "00000000000000000000000000000000";
        different_nonce.episode.as_mut().unwrap().nonce = wrong_nonce.into();
        for slice in &mut different_nonce.reserved {
            slice.nonce = wrong_nonce.into();
        }
        if let Some(owner) = &mut different_nonce.owner {
            owner.nonce = wrong_nonce.into();
        }
        different_nonce.validate().unwrap();
        let restore = fixture_cell(
            &store,
            "code_runs",
            "node_instance_id",
            &node,
            "ledger_json",
            Cell::text(event::encode(&different_nonce).unwrap()),
        );
        let corrupted = snapshot(&store);
        assert!(recover_code(&mut store, &control.authority).is_err());
        assert_eq!(snapshot(&store), corrupted);
        restore_cell(&store, restore, "node_instance_id", &node, "ledger_json");
        assert_eq!(snapshot(&store), fenced);
        let wrong =
            Store::maintenance_lock(store.database_path(), "wrong-independent-flow").unwrap();
        assert!(crate::code::journal::ExitProof::confirm(&store, &node, &wrong).is_err());
        assert_eq!(snapshot(&store), fenced);
        let lock = Store::maintenance_lock(store.database_path(), l.controller.flow_id()).unwrap();
        let episode = before.episode.as_ref().unwrap();
        let held_lifetime = crate::code::lifetime::confirm(
            &store.code_lifetime_path(&episode.nonce).unwrap(),
            episode.lifetime.as_ref().unwrap(),
        )
        .unwrap();
        assert!(
            crate::code::journal::ExitProof::confirm(&store, &node, &lock).is_err(),
            "held exact lifetime object must refuse closure proof"
        );
        drop(held_lifetime);
        let proof = crate::code::journal::ExitProof::confirm(&store, &node, &lock).unwrap();
        let tx =
            Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate).unwrap();
        let plan = proof.plan(&tx).unwrap();
        assert_eq!(
            plan.node(),
            (node.as_str(), store.node(&node).unwrap().attempt)
        );
        assert!(plan.events().iter().all(|e| e.kind != "NodeComplete"));
        tx.rollback().unwrap();
        drop(proof);
        drop(lock);
    }
    if scenario == "rows" {
        let lock = Store::maintenance_lock(store.database_path(), l.controller.flow_id()).unwrap();
        let proof = crate::code::journal::ExitProof::confirm(&store, &node, &lock).unwrap();
        for variant in ["missing", "extra", "mismatch", "rollback"] {
            let tx = Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate)
                .unwrap();
            let plan = proof.plan(&tx).unwrap();
            let mut entries = Vec::new();
            for new in plan.events() {
                entries.push(
                    crate::store::prepare_uncommitted(&tx, new, None, entries.last()).unwrap(),
                );
            }
            let mut changes = code_changes(&tx, &plan, &entries).unwrap();
            match variant {
                "missing" => {
                    changes.pop().unwrap();
                }
                "extra" => {
                    let x = &changes[0];
                    let duplicate = Change {
                        table: x.table,
                        columns: x.columns.clone(),
                        old: x.old.clone(),
                        new: x.new.clone(),
                    };
                    changes.push(duplicate);
                }
                "mismatch" => {
                    let x = changes.iter_mut().find(|x| x.table == "code_runs").unwrap();
                    set(x, "revision", Cell::Integer(0)).unwrap();
                }
                _ => {}
            }
            let scope = Scope::install(&store.integration_cleanup, changes).unwrap();
            if variant == "rollback" {
                tx.execute_batch("SAVEPOINT independent_rows").unwrap();
            }
            let applied: Result<()> = (|| {
                for entry in &entries {
                    crate::store::insert_prepared(&tx, entry)?;
                }
                plan.project(&tx, &entries)?;
                for entry in &entries {
                    crate::outbox::enqueue(&tx, entry)?;
                    sql(tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",params![entry.flow_instance_id,entry.seq,entry.hash,entry.ts]))?;
                }
                Ok(())
            })();
            if variant == "rollback" {
                applied.unwrap();
                tx.execute_batch("ROLLBACK TO independent_rows").unwrap();
            }
            // Even an ignored statement error cannot make the complete plan pass.
            assert!(scope.verify(&tx).is_err(), "{variant}");
            tx.rollback().unwrap();
            drop(scope);
            assert_eq!(snapshot(&store), fenced, "{variant}");
        }
        let ids = family(&store.connection, l.controller.flow_id()).unwrap();
        for commit in [false, true] {
            let tx = Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate)
                .unwrap();
            let plan = proof.plan(&tx).unwrap();
            let mut entries = Vec::new();
            for new in plan.events() {
                entries.push(
                    crate::store::prepare_uncommitted(&tx, new, None, entries.last()).unwrap(),
                );
            }
            let scope = Scope::install(
                &store.integration_cleanup,
                code_changes(&tx, &plan, &entries).unwrap(),
            )
            .unwrap();
            for entry in &entries {
                crate::store::insert_prepared(&tx, entry).unwrap();
            }
            plan.project(&tx, &entries).unwrap();
            for entry in &entries {
                crate::outbox::enqueue(&tx, entry).unwrap();
                tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",params![entry.flow_instance_id,entry.seq,entry.hash,entry.ts]).unwrap();
            }
            scope.verify(&tx).unwrap();
            let receipt = CodeReceipt {
                rows: scope.receipt().unwrap(),
                events: entries,
                _proof: &proof,
            };
            let mode: i64 = store
                .connection
                .query_row("SELECT acpflow_cleanup_mode()", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode, 0, "receipt must not retain a mutation grant");
            assert!(
                matches!(
                    reconcile_code(&store, &control.authority, &ids, &receipt),
                    Err(Error::Busy)
                ),
                "staged rows cannot acknowledge durable recovery"
            );
            if commit {
                tx.commit().unwrap();
                let durable = snapshot(&store);
                reconcile_code(&store, &control.authority, &ids, &receipt).unwrap();
                assert_eq!(snapshot(&store), durable, "reconciliation is read-only");
            } else {
                tx.rollback().unwrap();
                assert!(reconcile_code(&store, &control.authority, &ids, &receipt).is_err());
                assert_eq!(snapshot(&store), fenced);
            }
        }
        drop(proof);
        drop(lock);
    }
    if scenario == "lifetime" {
        let path = store
            .code_lifetime_path(&before.episode.as_ref().unwrap().nonce)
            .unwrap();
        let saved = path.with_extension("independent-original");
        std::fs::rename(&path, &saved).unwrap();
        assert!(recover_code(&mut store, &control.authority).is_err());
        assert_eq!(snapshot(&store), fenced);
        std::fs::File::create(&path).unwrap();
        assert!(recover_code(&mut store, &control.authority).is_err());
        assert_eq!(snapshot(&store), fenced);
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&saved, &path).unwrap();
    }
    if scenario == "remaining" {
        // The actual transport owner path must perform Fence plus recovery.
        drop(store);
        control.stop_retained_runtime(Some(retained)).await.unwrap();
        store = control.store().unwrap();
    } else {
        recover_code(&mut store, &control.authority).unwrap();
    }
    let after = store.code_ledger(&node).unwrap().unwrap();
    assert_eq!(after.spent_ms, before.spent_ms + h);
    assert_eq!(after.next_seq, before.next_seq);
    assert_eq!(after.episode_count, before.episode_count);
    assert!(after.reserved.is_empty() && after.owner.is_none() && after.episode.is_none());
    let events = store.events(Some(l.controller.flow_id())).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CodeEpisodeRecovered")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CodeEpisodeStarted")
            .count(),
        usize::try_from(before.episode_count).unwrap()
    );
    assert!(!events.iter().any(|e| matches!(
        e.kind.as_str(),
        "NodeComplete"
            | "IntegrationDriverDetached"
            | "SecretPinsReleased"
            | "FlowSucceeded"
            | "FlowFailed"
    )));
    if scenario == "cancel" {
        assert_eq!(
            store.flow(l.controller.flow_id()).unwrap().status,
            FlowStatus::Cancelled
        );
        assert_eq!(store.node(&node).unwrap().status, NodeStatus::Cancelled);
        assert!(!events.iter().any(|e| e.kind == "NodeFailed"));
    } else if after.spent_ms == limit {
        assert_eq!(store.node(&node).unwrap().status, NodeStatus::Failed);
        let recovered = events
            .iter()
            .find(|e| e.kind == "CodeEpisodeRecovered")
            .unwrap();
        assert_eq!(
            recovered.payload["code_control"]["change"]["decision"]["reason"],
            "timeout"
        );
    } else {
        assert_eq!(store.node(&node).unwrap().status, NodeStatus::Running);
        assert!(store.node(&node).unwrap().output_envelope.is_none());
    }
    let settled = snapshot(&store);
    recover_code(&mut store, &control.authority).unwrap();
    assert_eq!(
        snapshot(&store),
        settled,
        "idempotence includes all application rows"
    );
    assert!(!control.authority.live.load(Ordering::Acquire));
    assert!(control.authority.lock.lock().unwrap().is_some());
}

#[tokio::test]
#[ignore = "isolated subprocess actor, invoked explicitly"]
async fn code_proof_actor() {
    let scenario = std::env::var("M3_CODE_PROOF_SCENARIO").unwrap();
    let limit = std::env::var("M3_CODE_PROOF_LIMIT")
        .unwrap()
        .parse()
        .unwrap();
    let barrier = std::env::var("M3_CODE_PROOF_BARRIER").unwrap();
    actor(&scenario, limit, &barrier).await;
}

async fn child(scenario: &str, limit: u64, barrier: &str) {
    let name = format!(
        "{}::code_proof_actor",
        module_path!().split_once("::").unwrap().1
    );
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--ignored", "--nocapture"])
        .env("M3_CODE_PROOF_SCENARIO", scenario)
        .env("M3_CODE_PROOF_LIMIT", limit.to_string())
        .env("M3_CODE_PROOF_BARRIER", barrier)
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

#[tokio::test]
async fn g1_exact_lock_and_fenced_business_apply() {
    let l = lab(5000);
    let mut store = l.controller.open_store().unwrap();
    let a = &l.controller.authority;
    let original = snapshot(&store);
    assert!(recover_code(&mut store, a).is_err());
    a.live.store(false, Ordering::Release);
    assert!(
        recover_code(&mut store, a).is_err(),
        "durable Fence is mandatory"
    );
    assert_eq!(snapshot(&store), original);
    fence(&mut store, a).unwrap();
    let fenced = snapshot(&store);
    let held = a.lock.lock().unwrap().take();
    assert!(recover_code(&mut store, a).is_err());
    *a.lock.lock().unwrap() = held;
    for mismatch in [
        "installation",
        "principal",
        "session",
        "operation",
        "flow",
        "epoch",
    ] {
        let held = a.lock.lock().unwrap().take();
        let bad = Arc::new(Authority {
            installation: if mismatch == "installation" {
                "0".repeat(32)
            } else {
                a.installation.clone()
            },
            principal: if mismatch == "principal" {
                "pr_00000000000000000000000000000000".into()
            } else {
                a.principal.clone()
            },
            session: if mismatch == "session" {
                "wrong-session".into()
            } else {
                a.session.clone()
            },
            operation: if mismatch == "operation" {
                "op_00000000000000000000000000000000".into()
            } else {
                a.operation.clone()
            },
            flow: if mismatch == "flow" {
                "wrong-flow".into()
            } else {
                a.flow.clone()
            },
            epoch: a.epoch + u64::from(mismatch == "epoch"),
            live: std::sync::atomic::AtomicBool::new(false),
            tool_permissions: a.tool_permissions,
            questions: a.questions,
            callback_gate: Mutex::new(()),
            lock: Mutex::new(held),
        });
        assert!(recover_code(&mut store, &bad).is_err(), "{mismatch}");
        assert_eq!(snapshot(&store), fenced);
        *a.lock.lock().unwrap() = bad.lock.lock().unwrap().take();
    }
    child("proof", 5000, "code-worker-owned").await;
    child("revoked", 5000, "code-worker-owned").await;
}
#[tokio::test]
async fn g2_birth_and_native_lifetime_windows() {
    for barrier in [
        "code-episode-started",
        "code-worker-created",
        "code-worker-owned",
    ] {
        child("proof", 5000, barrier).await;
    }
    child("lifetime", 5000, "code-worker-owned").await;
}
#[tokio::test]
async fn g3_unknown_h_once_and_remaining_idle() {
    child("remaining", 5000, "code-worker-owned").await;
}
#[tokio::test]
async fn g4_exhaustion_and_durable_cancel() {
    for limit in [1, 25, 50, 51] {
        child("exhaustion", limit, "code-episode-started").await;
    }
    child("cancel", 5000, "code-worker-owned").await;
}
#[tokio::test]
async fn g5_reaped_success_is_discarded_without_dispatch() {
    child("success", 5000, "code-success-reaped-before-close").await;
}
#[tokio::test]
async fn g6_exact_typed_rows_and_statement_rollback() {
    child("rows", 50, "code-episode-started").await;
}
