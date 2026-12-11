//! Independently authored acquisition acceptance; no external Agent/Code/model work.
//! Every positive Detached is produced by the actual Approval Engine and typed
//! owner stop. No SQL/event fabrication establishes a positive acquisition.
use crate::{
    Error,
    definition::LoadedDefinition,
    engine::Engine,
    event::{self, Event},
    integration::{
        controller_history,
        facade::{Caller, Controller, ControllerPhase, Credential, Integration},
        guard,
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::sync::{Arc, atomic::Ordering};

struct Lab {
    api: Integration,
    owner: String,
    credential: Credential,
    creator: Caller,
    controller: Controller,
    revision: String,
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn fixture() -> Lab {
    let temp = tempfile::Builder::new()
        .prefix("acpflow-acquisition-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let _retained = temp.keep();
    eprintln!("ACQUISITION_TASK_ROOT={}", root.display());
    let database = root.join("controller.db");
    drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
    let backup = root.join("private-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    assert_eq!(
        crate::integration::upgrade::guard2(&database, &backup.join("original.db")).unwrap(),
        2
    );
    let path = root.join("review.json");
    std::fs::write(&path, serde_json::to_vec(&json!({
        "acpflow_version":"1", "flow":{"id":"acquisition-review","contract_version":"1"},
        "runtimes":{},
        "nodes":[{"id":"human","type":"approval","title":"Independent review",
            "input":{"template":"Review the request"},"approve_edge":"approved","reject_edge":"rejected"}],
        "edges":[{"id":"begin","from":"start","to":"human"},
            {"id":"approved","from":"human","to":"end"},{"id":"rejected","from":"human","to":"end"}]
    })).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let mut api = Integration::open(&database).unwrap();
    api.store.register_consumer("acquisition-audit", 1).unwrap();
    let revision = api
        .register_approval_workflow("acquisition-review", &definition, &root)
        .unwrap();
    let (owner, credential) = api.create_principal().unwrap();
    api.allow_workflow(&owner, "acquisition-review", &revision)
        .unwrap();
    let creator = api.authenticate(&owner, &credential).unwrap();
    let controller = api
        .start(
            &creator,
            &request(json!({"v":1,"action":"start",
        "workflow":"acquisition-review","revision":revision,"input":{"business":"preserve"},
        "idempotencyKey":"independent-acquisition"})),
        )
        .unwrap()
        .controller
        .unwrap();
    Lab {
        api,
        owner,
        credential,
        creator,
        controller,
        revision,
    }
}
fn attach(lab: &Lab, old_epoch: u64) -> Request {
    request(
        json!({"v":1,"action":"attach","operationId":lab.controller.operation_id(),"controllerEpoch":old_epoch}),
    )
}
async fn detached(lab: &mut Lab) -> Arc<Engine> {
    let engine = lab
        .controller
        .make_engine(Arc::new(|_| Ok(())), None)
        .unwrap();
    assert_eq!(
        engine.drive(lab.controller.flow_id()).await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    lab.controller
        .control()
        .detach_owned_checkpoint(engine.clone())
        .await
        .unwrap();
    assert_eq!(
        lab.api
            .inspect(&lab.creator, lab.controller.operation_id())
            .unwrap()
            .controller_phase,
        ControllerPhase::Detached
    );
    assert!(!lab.controller.authority.live.load(Ordering::Acquire));
    assert!(lab.controller.authority.lock.lock().unwrap().is_none());
    engine
}
fn events(lab: &Lab) -> Vec<Event> {
    lab.api
        .store
        .events(Some(lab.controller.flow_id()))
        .unwrap()
}
fn frozen(lab: &Lab) -> (String, String, String, String, String) {
    lab.api.store.connection.query_row(
        "SELECT definition_snapshot,input,workspace,status,current_node_ids FROM flow_instances WHERE id=?1",
        [lab.controller.flow_id()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
}
type HumanRow = (String, i64, String, Option<i64>, Option<String>);
fn human(lab: &Lab) -> Vec<HumanRow> {
    let mut q=lab.api.store.connection.prepare(
        "SELECT request_id,generation,status,decision,decision_hash FROM human_requests ORDER BY request_id").unwrap();
    q.query_map([], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}
fn held(lab: &Lab, expected: bool) {
    let result =
        Store::maintenance_lock(lab.api.store.database_path(), lab.controller.operation_id());
    if expected {
        assert!(matches!(result, Err(Error::Busy)));
    } else {
        drop(result.unwrap());
    }
}
fn prefix(before: &[Event], after: &[Event]) {
    assert!(after.len() >= before.len());
    for (a, b) in before.iter().zip(after) {
        assert_eq!(event::encode(a).unwrap(), event::encode(b).unwrap());
    }
}
fn attached(lab: &Lab, before: &[Event], caller: &Caller) {
    let after = events(lab);
    prefix(before, &after);
    assert_eq!(
        after.len(),
        before.len() + 1,
        "attach must append only its control event"
    );
    let event = after.last().unwrap();
    assert_eq!(event.kind, "IntegrationDriverAttached");
    assert_eq!(
        event.event_id,
        format!("{}:controller-attached:2", lab.controller.flow_id())
    );
    assert!(event.node_instance_id.is_none());
    assert_eq!(
        event.payload,
        json!({"version":1,"operation_id":lab.controller.operation_id(),
        "previous_epoch":1,"controller_epoch":2,"principal_id":lab.owner,"session_id":caller.session,
        "detached_event_id":format!("{}:controller-closed:1",lab.controller.flow_id())})
    );
    let queued:i64=lab.api.store.connection.query_row(
        "SELECT COUNT(*) FROM outbox WHERE event_id=?1 AND consumer_id='acquisition-audit' AND status='pending'",
        [&event.event_id],|r|r.get(0)).unwrap();
    assert_eq!(queued, 1);
    lab.api
        .store
        .consistent_read(|store| {
            store.verify_chain()?;
            let current =
                controller_history::read(&store.connection, lab.controller.operation_id())?;
            assert_eq!(current.epoch, 2);
            assert_eq!(current.session, caller.session);
            assert_eq!(current.phase, ControllerPhase::Active);
            Ok(())
        })
        .unwrap();
}

// A logical snapshot covers schema definitions and every row of every task DB
// table. Only the digest is returned/asserted, never credentials or row values.
fn logical_database_digest(store: &Store) -> String {
    use rusqlite::types::ValueRef;
    use sha2::{Digest, Sha256};
    fn field(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
        out.push(tag);
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    store.consistent_read(|store| {
        let mut schema=store.connection.prepare(
            "SELECT type,name,tbl_name,COALESCE(sql,'') FROM sqlite_schema ORDER BY type,name").unwrap();
        let objects=schema.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))
            .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        let mut digest=Sha256::new();
        for pragma in ["user_version", "schema_version", "application_id", "foreign_keys"] {
            let value:i64=store.connection.query_row(&format!("PRAGMA {pragma}"),[],|r|r.get(0)).unwrap();
            let mut encoded=Vec::new();field(&mut encoded,b'P',pragma.as_bytes());
            field(&mut encoded,b'I',&value.to_be_bytes());digest.update(encoded);
        }
        for (kind,name,table,definition) in &objects {
            let mut encoded=Vec::new();
            for value in [kind,name,table,definition] {field(&mut encoded,b'S',value.as_bytes());}
            digest.update(&encoded);
        }
        for (_,name,_,_) in objects.iter().filter(|(kind,_,_,_)|kind=="table") {
            let quoted=format!("\"{}\"",name.replace('"',"\"\""));
            let mut statement=store.connection.prepare(&format!("SELECT * FROM {quoted}")).unwrap();
            let count=statement.column_count();
            let columns=statement.column_names().map(|s|s.to_string()).collect::<Vec<_>>();
            let mut rows=statement.query([]).unwrap();let mut canonical=Vec::new();
            while let Some(row)=rows.next().unwrap() {
                let mut encoded=Vec::new();
                for index in 0..count {
                    match row.get_ref(index).unwrap() {
                        ValueRef::Null=>field(&mut encoded,b'N',&[]),
                        ValueRef::Integer(v)=>field(&mut encoded,b'I',&v.to_be_bytes()),
                        ValueRef::Real(v)=>field(&mut encoded,b'R',&v.to_bits().to_be_bytes()),
                        ValueRef::Text(v)=>field(&mut encoded,b'T',v),
                        ValueRef::Blob(v)=>field(&mut encoded,b'B',v),
                    }
                }
                canonical.push(encoded);
            }
            canonical.sort();
            let mut header=Vec::new();field(&mut header,b'F',name.as_bytes());
            for column in columns {field(&mut header,b'C',column.as_bytes());}
            digest.update(&header);
            for row in canonical {let mut encoded=Vec::new();field(&mut encoded,b'D',&row);digest.update(encoded);}
        }
        Ok(format!("{:x}",digest.finalize()))
    }).unwrap()
}

#[test]
fn independent_acquisition_actual_detach_fresh_session_exact_history_and_once() {
    runtime().block_on(async {
        let mut lab = fixture();
        let engine = detached(&mut lab).await;
        let before = events(&lab);
        let immutable = frozen(&lab);
        let pending_human = human(&lab);
        assert_eq!(pending_human.len(), 1);
        assert_eq!(pending_human[0].2, "pending");
        let creation_session = lab.creator.session.clone();
        let fresh = lab.api.authenticate(&lab.owner, &lab.credential).unwrap();
        assert_ne!(fresh.session, creation_session);
        let old = lab.controller.authority.clone();
        let command = attach(&lab, 1);
        let attempt = lab
            .api
            .begin_detached_acquisition(&fresh, &command)
            .unwrap();
        held(&lab, true);
        let acquired = attempt.confirm(&fresh).unwrap();
        assert_eq!(acquired.epoch(), 2);
        assert_eq!(acquired.flow_id(), lab.controller.flow_id());
        assert!(!Arc::ptr_eq(&acquired.authority, &old));
        assert!(acquired.authority.live.load(Ordering::Acquire));
        assert_eq!(acquired.authority.session, fresh.session);
        acquired.open_store().unwrap();
        assert!(matches!(
            lab.controller.open_store(),
            Err(Error::PermissionDenied)
        ));
        assert!(matches!(
            guard::WriteFence {
                authority: old,
                path: lab.api.store.database_path().to_owned()
            }
            .run(|| Ok(())),
            Err(Error::PermissionDenied)
        ));
        attached(&lab, &before, &fresh);
        assert_eq!(immutable, frozen(&lab));
        assert_eq!(pending_human, human(&lab));
        let creation: String = lab
            .api
            .store
            .connection
            .query_row(
                "SELECT session_id FROM integration_operations WHERE operation_id=?1",
                [lab.controller.operation_id()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(creation, creation_session);
        let all = events(&lab);
        assert!(!all.iter().any(|e| matches!(
            e.kind.as_str(),
            "prompt_dispatch" | "ApprovalDecided" | "ApprovalConsumed" | "CancelRequested"
        )));
        assert!(attempt.confirm(&fresh).is_err());
        assert_eq!(
            all.iter()
                .map(|e| event::encode(e).unwrap())
                .collect::<Vec<_>>(),
            events(&lab)
                .iter()
                .map(|e| event::encode(e).unwrap())
                .collect::<Vec<_>>()
        );
        drop(acquired);
        drop(attempt);
        held(&lab, false);
        drop(engine);
    });
}

#[test]
fn independent_acquisition_wrong_owner_epoch_scope_and_held_lock_are_atomic() {
    runtime().block_on(async {
        let mut active = fixture();
        let fresh = active
            .api
            .authenticate(&active.owner, &active.credential)
            .unwrap();
        let before = events(&active);
        let one = attach(&active, 1);
        let two = attach(&active, 2);
        assert!(active.api.begin_detached_acquisition(&fresh, &one).is_err());
        assert_eq!(events(&active).len(), before.len());
        held(&active, true);
        let _active_engine = detached(&mut active).await;
        let before = events(&active);
        let unchanged = frozen(&active);
        let old_human = human(&active);
        assert!(active.api.begin_detached_acquisition(&fresh, &two).is_err());
        let (other, credential) = active.api.create_principal().unwrap();
        active
            .api
            .allow_workflow(&other, "acquisition-review", &active.revision)
            .unwrap();
        let other = active.api.authenticate(&other, &credential).unwrap();
        assert!(active.api.begin_detached_acquisition(&other, &one).is_err());
        let lock = Store::maintenance_lock(
            active.api.store.database_path(),
            active.controller.operation_id(),
        )
        .unwrap();
        assert!(active.api.begin_detached_acquisition(&fresh, &one).is_err());
        drop(lock);
        held(&active, false);

        // A prepared handle with no write/attempt is abandonable. Its last
        // Drop must release the operation lock without manufacturing Attached.
        let abandoned = active.api.begin_detached_acquisition(&fresh, &one).unwrap();
        held(&active, true);
        drop(abandoned);
        held(&active, false);
        assert_eq!(events(&active).len(), before.len());

        // Current session revocation before the first write must not turn
        // pre-commit staging into a permanently retained unknown obligation.
        let withdrawn = active.api.authenticate(&active.owner, &active.credential).unwrap();
        let abandoned = active.api.begin_detached_acquisition(&withdrawn, &one).unwrap();
        held(&active, true);
        active.api.store.connection.execute(
            "UPDATE integration_sessions SET phase='revoked' WHERE session_id=?1",
            [&withdrawn.session],
        ).unwrap();
        assert!(matches!(abandoned.confirm(&withdrawn), Err(Error::PermissionDenied)));
        held(&active, true);
        drop(abandoned);
        held(&active, false);
        assert_eq!(events(&active).len(), before.len());
        // C1's explicit Oracle: a historically referenced grant cannot be
        // deleted in this valid schema. This integrity refusal is NOT dynamic
        // scope withdrawal and cannot establish an absent-scope caller state.
        let all_tables_before = logical_database_digest(&active.api.store);
        let deletion = active.api.store.connection.execute(
            "DELETE FROM integration_scopes WHERE principal_id=?1",
            [&active.owner],
        ).unwrap_err();
        assert!(matches!(deletion, rusqlite::Error::SqliteFailure(ref failure, _)
            if failure.code == rusqlite::ErrorCode::ConstraintViolation && failure.extended_code == 787));
        assert_eq!(all_tables_before, logical_database_digest(&active.api.store));
        let valid = active.api.inspect(&fresh, active.controller.operation_id()).unwrap();
        assert_eq!(valid.controller_epoch, 1);
        assert_eq!(valid.controller_phase, ControllerPhase::Detached);
        assert_eq!(valid.status, FlowStatus::WaitingHuman);
        held(&active, false);
        active.api.allow_workflow(&active.owner,"acquisition-review",&active.revision).unwrap();
        let revoked_session=active.api.authenticate(&active.owner,&active.credential).unwrap();
        active.api.store.connection.execute("UPDATE integration_sessions SET phase='revoked' WHERE session_id=?1",[&revoked_session.session]).unwrap();
        assert!(active.api.begin_detached_acquisition(&revoked_session,&one).is_err());held(&active,false);
        active.api.revoke_principal(&active.owner).unwrap();
        assert!(active.api.begin_detached_acquisition(&fresh,&one).is_err());held(&active,false);
        assert_eq!(unchanged, frozen(&active));
        assert_eq!(old_human, human(&active));
        let after = events(&active);
        assert_eq!(after.len(), before.len());
        prefix(&before, &after);
        assert!(!after.iter().any(|e| e.kind == "IntegrationDriverAttached"));

        // Terminal eligibility comes from a real CancelRequested and typed
        // shutdown, never a fabricated terminal control-history marker.
        let mut terminal=fixture();
        let engine=terminal.controller.make_engine(Arc::new(|_|Ok(())),None).unwrap();
        assert_eq!(engine.drive(terminal.controller.flow_id()).await.unwrap().status,FlowStatus::WaitingHuman);
        let cancel=request(json!({"v":1,"action":"cancel","operationId":terminal.controller.operation_id(),"controllerEpoch":1}));
        terminal.controller.control().cancel(&terminal.creator,&cancel).unwrap();
        terminal.controller.control().finish_owned_terminal(engine).await.unwrap();
        assert_eq!(terminal.api.store.flow(terminal.controller.flow_id()).unwrap().status,FlowStatus::Cancelled);
        let fresh=terminal.api.authenticate(&terminal.owner,&terminal.credential).unwrap();
        let command=attach(&terminal,1);let before=events(&terminal);
        assert!(terminal.api.begin_detached_acquisition(&fresh,&command).is_err());held(&terminal,false);
        let after=events(&terminal);assert_eq!(before.len(),after.len());prefix(&before,&after);
    });
}

#[test]
fn independent_acquisition_unknown_commit_retains_original_lock_and_exact_attempt() {
    runtime().block_on(async {
        use super::{TestFault, set_test_fault};
        for fault in [
            TestFault::AbortBeforeCommit,
            TestFault::LoseObservation,
            TestFault::BlockConfirmation,
        ] {
            let mut lab = fixture();
            let engine = detached(&mut lab).await;
            let before = events(&lab);
            let immutable = frozen(&lab);
            let old_human = human(&lab);
            let fresh = lab.api.authenticate(&lab.owner, &lab.credential).unwrap();
            let command = attach(&lab, 1);
            let attempt = lab
                .api
                .begin_detached_acquisition(&fresh, &command)
                .unwrap();
            set_test_fault(fault);
            let acquired = match fault {
                TestFault::AbortBeforeCommit => {
                    assert!(matches!(attempt.confirm(&fresh), Err(Error::Storage)));
                    held(&lab, true);
                    assert_eq!(events(&lab).len(), before.len());
                    assert!(
                        matches!(attempt.confirm(&fresh), Err(Error::Busy)),
                        "unchanged original attempt must not silently rewrite"
                    );
                    assert_eq!(events(&lab).len(), before.len());
                    held(&lab, true);
                    let owner = attempt.pending_for_test();
                    assert!(
                        !super::registry().lock().unwrap().contains_key(
                            &super::key(
                                lab.api.store.database_path(),
                                lab.controller.operation_id()
                            )
                            .unwrap(),
                        ),
                        "a proven rolled-back attempt has no positive registry obligation"
                    );
                    {
                        let state = owner.body.lock().unwrap();
                        let body = state.original.as_ref().unwrap();
                        assert!(body.store.connection.is_autocommit());
                        assert!(body.store.integration_cleanup.0.lock().unwrap().is_none());
                        assert!(body.attempt.is_none());
                        assert!(
                            !body
                                .authority
                                .as_ref()
                                .unwrap()
                                .live
                                .load(Ordering::Acquire)
                        );
                    }
                    attempt.confirm(&fresh).unwrap()
                }
                TestFault::LoseObservation => attempt.confirm(&fresh).unwrap(),
                TestFault::BlockConfirmation => {
                    assert!(matches!(attempt.confirm(&fresh), Err(Error::Busy)));
                    held(&lab, true);
                    let owner = super::registry()
                        .lock()
                        .unwrap()
                        .get(
                            &super::key(
                                lab.api.store.database_path(),
                                lab.controller.operation_id(),
                            )
                            .unwrap(),
                        )
                        .unwrap()
                        .clone();
                    {
                        let state = owner.body.lock().unwrap();
                        let body = state.original.as_ref().unwrap();
                        assert!(body.store.connection.is_autocommit());
                        assert!(body.store.integration_cleanup.0.lock().unwrap().is_none());
                        assert!(body.attempt.is_some());
                        assert!(
                            !body
                                .authority
                                .as_ref()
                                .unwrap()
                                .live
                                .load(Ordering::Acquire)
                        );
                    }
                    // Re-entering begin returns the same incurred attempt, not
                    // a competing epoch or a fresh lock/Authority from readback.
                    let same = lab
                        .api
                        .begin_detached_acquisition(&fresh, &command)
                        .unwrap();
                    let acquired = same.confirm(&fresh).unwrap();
                    assert!(attempt.confirm(&fresh).is_err());
                    acquired
                }
            };
            assert_eq!(acquired.epoch(), 2);
            attached(&lab, &before, &fresh);
            assert_eq!(immutable, frozen(&lab));
            assert_eq!(old_human, human(&lab));
            held(&lab, true);
            assert!(attempt.confirm(&fresh).is_err());
            drop(acquired);
            drop(attempt);
            held(&lab, false);
            drop(engine);
        }
    });
}

#[test]
fn independent_acquisition_sql_domains_extra_rows_reentry_poison_and_owned_drop() {
    use super::super::{Cell, Change, Rows, Scope};
    use super::{AcquisitionScope, Plan};
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE unit_rows(id TEXT PRIMARY KEY,n INTEGER); INSERT INTO unit_rows VALUES('one',0);").unwrap();
    let context = super::super::register(&db).unwrap();
    let mode = || {
        db.query_row("SELECT acpflow_cleanup_mode()", [], |r| r.get::<_, bool>(0))
            .unwrap()
    };
    let empty = || Plan {
        rows: Rows::new(vec![]),
    };
    let row = || Change {
        table: "unit_rows",
        columns: vec!["id".into(), "n".into()],
        old: Some(vec![Cell::text("one"), Cell::Integer(0)]),
        new: Some(vec![Cell::text("one"), Cell::Integer(1)]),
    };

    // A wrong-domain scope with the actual token still cannot consume or clear
    // the installed domain. These local negative objects grant no business API.
    let acq = AcquisitionScope::install(&context, empty()).unwrap();
    let wrong = Scope {
        context: context.clone(),
        token: acq.token.clone(),
    };
    assert!(matches!(wrong.receipt(), Err(Error::Corrupt)));
    assert!(mode());
    drop(Scope {
        context: context.clone(),
        token: Arc::new(()),
    });
    assert!(mode());
    acq.verify(&db).unwrap();
    let receipt = acq.receipt().unwrap();
    assert!(receipt.0.is_empty());
    assert!(!mode());
    let cleanup = Scope::install(&context, vec![]).unwrap();
    let wrong = AcquisitionScope {
        context: context.clone(),
        token: cleanup.token.clone(),
    };
    assert!(matches!(wrong.receipt(), Err(Error::Corrupt)));
    assert!(mode());
    drop(AcquisitionScope {
        context: context.clone(),
        token: Arc::new(()),
    });
    assert!(mode());
    cleanup.verify(&db).unwrap();
    cleanup.receipt().unwrap();
    assert!(!mode());

    // Reentry cannot install a second domain or leave the first usable.
    let cleanup = Scope::install(&context, vec![]).unwrap();
    assert!(matches!(
        AcquisitionScope::install(&context, empty()),
        Err(Error::Busy)
    ));
    assert!(matches!(cleanup.verify(&db), Err(Error::PermissionDenied)));
    drop(cleanup);
    assert!(!mode());
    let acq = AcquisitionScope::install(&context, empty()).unwrap();
    assert!(matches!(Scope::install(&context, vec![]), Err(Error::Busy)));
    assert!(matches!(acq.verify(&db), Err(Error::PermissionDenied)));
    drop(acq);
    assert!(!mode());

    let acq = AcquisitionScope::install(
        &context,
        Plan {
            rows: Rows::new(vec![row()]),
        },
    )
    .unwrap();
    let expected: bool = db
        .query_row(
            "SELECT acpflow_cleanup_expected('unit_rows','UPDATE',1,1,'one',0,'one',1)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(expected);
    let applied: bool = db
        .query_row(
            "SELECT acpflow_cleanup_applied('unit_rows','UPDATE',1,1,'one',0,'one',1)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(applied);
    assert!(
        acq.verify(&db).is_err(),
        "callback counts alone cannot prove final SQL rows"
    );
    db.execute("UPDATE unit_rows SET n=1 WHERE id='one'", [])
        .unwrap();
    acq.verify(&db).unwrap();
    let repeated: bool = db
        .query_row(
            "SELECT acpflow_cleanup_applied('unit_rows','UPDATE',1,1,'one',0,'one',1)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!repeated);
    assert!(matches!(acq.verify(&db), Err(Error::PermissionDenied)));
    drop(acq);
    assert!(!mode());
    let acq = AcquisitionScope::install(&context, empty()).unwrap();
    let extra: bool = db
        .query_row(
            "SELECT acpflow_cleanup_expected('unit_rows','DELETE',1,0,'one',1,NULL,NULL)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!extra);
    assert!(matches!(acq.verify(&db), Err(Error::PermissionDenied)));
    drop(acq);
    assert!(!mode());

    // Poisoning never turns into an empty/allowed domain. Destructor may release
    // its own stored plan, but SQL and new installation must continue to refuse.
    let acq = AcquisitionScope::install(&context, empty()).unwrap();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = context.0.lock().unwrap();
            panic!("independent local context poison");
        }))
        .is_err()
    );
    assert!(
        db.query_row("SELECT acpflow_cleanup_mode()", [], |r| r.get::<_, bool>(0))
            .is_err()
    );
    assert!(matches!(acq.verify(&db), Err(Error::Storage)));
    assert!(matches!(
        Scope::install(&context, vec![]),
        Err(Error::Storage)
    ));
    drop(acq);
    assert!(
        db.query_row("SELECT acpflow_cleanup_mode()", [], |r| r.get::<_, bool>(0))
            .is_err()
    );
}

#[path = "m3_acquired_continue_independent.rs"]
mod acquired_continue;
