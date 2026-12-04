#![cfg(feature = "integration")]
//! Independent cases derived from the approved interaction/ownership contract.
use acpflow::{
    definition::LoadedDefinition,
    engine::Engine,
    integration::{
        acp,
        facade::{Caller, Controller, Credential, Integration},
        interaction::ApprovalView,
        profile::LaunchProfile,
        request::Request,
    },
    state::FlowStatus,
    store::Store,
    vault::private_file::PrivateFile,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    db: PathBuf,
    api: Integration,
    owner: Caller,
    principal: String,
    credential: Credential,
    revision: String,
}
fn definition(home: &Path) -> LoadedDefinition {
    let document = json!({
        "acpflow_version":"1",
        "flow":{"id":"independent-human","contract_version":"1","outputs":[{"name":"result","from":"nodes.consent.output.structured.decision"}]},
        "runtimes":{},
        "nodes":[
            {"id":"seed","type":"code","input":{"source":"flow.input"},"code":"return {ordinal: input.ordinal};","limits":{"timeout_ms":5000}},
            {"id":"consent","type":"approval","title":"External text is untrusted","input":{"template":"Inspect item {{nodes.seed.output.structured.ordinal}}"},"approve_edge":"accepted","reject_edge":"declined"},
            {"id":"finish","type":"code","input":{"source":"nodes.consent.output"},"code":"return {handled: true};","limits":{"timeout_ms":5000}}
        ],
        "edges":[{"id":"begin","from":"start","to":"seed"},{"id":"present","from":"seed","to":"consent"},{"id":"accepted","from":"consent","to":"finish"},{"id":"declined","from":"consent","to":"end"},{"id":"done","from":"finish","to":"end"}]
    });
    let source = home.join("independent.json");
    std::fs::write(&source, serde_json::to_vec(&document).unwrap()).unwrap();
    LoadedDefinition::load(&source).unwrap()
}
fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = dunce::canonicalize(temp.path()).unwrap();
    let db = home.join("authority.db");
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let loaded = definition(&home);
    let revision = api
        .register_approval_workflow("published", &loaded, &home)
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "published", &revision)
        .unwrap();
    let owner = api.authenticate(&principal, &credential).unwrap();
    Fixture {
        _temp: temp,
        home,
        db,
        api,
        owner,
        principal,
        credential,
        revision,
    }
}
fn command(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn start(revision: &str, key: &str) -> Request {
    command(
        json!({"v":1,"action":"start","workflow":"published","revision":revision,"input":{"ordinal":73},"idempotencyKey":key}),
    )
}
async fn pause(f: &mut Fixture, key: &str) -> (Controller, ApprovalView) {
    let receipt = f.api.start(&f.owner, &start(&f.revision, key)).unwrap();
    let mut controller = receipt.controller.unwrap();
    let outcome = controller
        .drive(
            Arc::new(|_| Ok(())),
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::WaitingHuman);
    let mut pending = f
        .api
        .approvals(&f.owner, controller.operation_id())
        .unwrap();
    assert_eq!(pending.len(), 1);
    (controller, pending.pop().unwrap())
}
fn vote(c: &Controller, p: &ApprovalView, choice: &str, comment: &str) -> Request {
    command(
        json!({"v":1,"action":"decide","operationId":c.operation_id(),"controllerEpoch":c.epoch(),"requestId":p.request_id,"generation":p.generation,"decision":choice,"comment":comment}),
    )
}
fn rows(f: &Fixture, sql: &str) -> Vec<String> {
    Connection::open(&f.db)
        .unwrap()
        .prepare(sql)
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn event_count(f: &Fixture, kind: &str) -> usize {
    Store::open_read_only(&f.db)
        .unwrap()
        .events(None)
        .unwrap()
        .iter()
        .filter(|event| event.kind == kind)
        .count()
}
fn protected_bytes(f: &Fixture) -> (Vec<String>, Vec<String>) {
    (
        rows(
            f,
            "SELECT definition_snapshot||char(10)||input FROM flow_instances ORDER BY id",
        ),
        rows(
            f,
            "SELECT json_object('id',event_id,'payload',payload,'hash',hash,'seq',seq) FROM event_log ORDER BY seq",
        ),
    )
}

struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let (lock, changed) = &*self.0;
        *lock.lock().unwrap() = true;
        changed.notify_all();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_decision_cannot_reenter_a_driver_before_it_yields_waiting() {
    let mut f = fixture();
    let receipt = f
        .api
        .start(&f.owner, &start(&f.revision, "before-yield"))
        .unwrap();
    let mut controller = receipt.controller.unwrap();
    let control = controller.control();
    let operation = controller.operation_id().to_owned();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let release = ReleaseOnDrop(gate.clone());
    let (notified, observed) = tokio::sync::oneshot::channel();
    let notified = Mutex::new(Some(notified));
    let observer = Arc::new(move |event: &acpflow::event::Event| {
        if event.kind == "HumanRequested" {
            notified.lock().unwrap().take().unwrap().send(()).unwrap();
            let (lock, changed) = &*gate;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = changed.wait(released).unwrap();
            }
        }
        Ok(())
    });
    let drive = tokio::spawn(async move {
        let result = controller
            .drive(
                observer,
                Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
            )
            .await;
        (controller, result)
    });
    tokio::time::timeout(Duration::from_secs(20), observed)
        .await
        .unwrap()
        .unwrap();
    let pending = f.api.approvals(&f.owner, &operation).unwrap();
    assert_eq!(pending.len(), 1);
    let request = command(
        json!({"v":1,"action":"decide","operationId":operation,"controllerEpoch":1,"requestId":pending[0].request_id,"generation":pending[0].generation,"decision":"approve"}),
    );
    assert!(matches!(
        control.decide(&f.owner, &request),
        Err(acpflow::Error::Busy)
    ));
    assert_eq!(event_count(&f, "HumanInput"), 0);
    assert_eq!(event_count(&f, "NodeComplete"), 1);
    drop(release);
    let (_controller, outcome) = tokio::time::timeout(Duration::from_secs(20), drive)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.unwrap().status, FlowStatus::WaitingHuman);
    assert!(
        control
            .decide(&f.owner, &request)
            .unwrap()
            .continuation_required
    );
    assert_eq!(event_count(&f, "NodeComplete"), 1);
}

#[tokio::test]
async fn independent_actual_engine_wait_accepts_both_choices_once_without_continuing() {
    for choice in ["reject", "approve"] {
        let mut f = fixture();
        let (mut controller, p) = pause(&mut f, "durable-choice").await;
        let before = protected_bytes(&f).0;
        assert_eq!(p.content_notice, "untrusted_business_content");
        assert_eq!(p.authorization_scope, json!({"kind":"workflow_approval"}));
        let view = serde_json::to_value(&p).unwrap();
        for key in [
            "request_hash",
            "decision_hash",
            "runtime_fingerprint",
            "token",
        ] {
            assert!(!view.as_object().unwrap().contains_key(key));
        }
        let comment = format!("{}a", "界".repeat(1365)); // exactly4096 UTF-8 bytes.
        assert_eq!(comment.len(), 4096);
        let request = vote(&controller, &p, choice, &comment);
        let control = controller.control();
        let accepted = control.decide(&f.owner, &request).unwrap();
        assert!(accepted.continuation_required);
        assert_eq!(accepted.operation.status, FlowStatus::Running);
        let fresh = Integration::open(&f.db).unwrap();
        assert!(
            fresh
                .approvals(&f.owner, controller.operation_id())
                .unwrap()
                .is_empty()
        );
        let again = control.decide(&f.owner, &request).unwrap();
        assert_eq!(accepted.receipt, again.receipt);
        assert_eq!(event_count(&f, "HumanInput"), 1);
        assert_eq!(event_count(&f, "NodeComplete"), 1);
        assert_eq!(event_count(&f, "FlowSucceeded"), 0);
        assert!(controller.drive(Arc::new(|_| Ok(())), None).await.is_err());
        assert_eq!(protected_bytes(&f).0, before);
        let public = serde_json::to_string(&accepted).unwrap();
        assert!(!public.contains(&comment));
        let opposite = if choice == "approve" {
            "reject"
        } else {
            "approve"
        };
        assert!(
            control
                .decide(&f.owner, &vote(&controller, &p, opposite, &comment))
                .is_err()
        );
        assert!(
            control
                .decide(
                    &f.owner,
                    &vote(&controller, &p, choice, "different-comment")
                )
                .is_err()
        );
        assert_eq!(event_count(&f, "HumanInput"), 1);
        let event = Store::open_read_only(&f.db)
            .unwrap()
            .events(None)
            .unwrap()
            .into_iter()
            .find(|e| e.kind == "HumanInput")
            .unwrap();
        let expected_hash = acpflow::event::digest(
            acpflow::event::canonical_encode(&(choice == "approve", &comment))
                .unwrap()
                .as_bytes(),
        );
        assert_eq!(
            event.payload,
            json!({"request_id":p.request_id,"approved":choice=="approve","decision_hash":expected_hash,"has_comment":true})
        );
    }
}

#[tokio::test]
async fn independent_scope_and_request_identity_refusals_preserve_the_whole_snapshot() {
    let mut f = fixture();
    let (controller, p) = pause(&mut f, "one").await;
    let (_other, other_request) = pause(&mut f, "two").await;
    let original = protected_bytes(&f);
    let control = controller.control();
    let request = vote(&controller, &p, "approve", "");
    let observer = f.api.authenticate(&f.principal, &f.credential).unwrap();
    assert_eq!(
        f.api
            .approvals(&observer, controller.operation_id())
            .unwrap()
            .len(),
        1
    );
    assert!(control.decide(&observer, &request).is_err());
    let (foreign_id, foreign_credential) = f.api.create_principal().unwrap();
    f.api
        .allow_workflow(&foreign_id, "published", &f.revision)
        .unwrap();
    let foreign = f
        .api
        .authenticate(&foreign_id, &foreign_credential)
        .unwrap();
    assert!(
        f.api
            .approvals(&foreign, controller.operation_id())
            .is_err()
    );
    assert!(control.decide(&foreign, &request).is_err());
    let elsewhere = fixture();
    assert!(control.decide(&elsewhere.owner, &request).is_err());
    let base = serde_json::to_value(&request).unwrap();
    for patch in [
        json!({"controllerEpoch":2}),
        json!({"generation":p.generation+1}),
        json!({"requestId":other_request.request_id}),
        json!({"operationId":format!("op_{}","1".repeat(32))}),
    ] {
        let mut value = base.clone();
        for (key, value_patch) in patch.as_object().unwrap() {
            value[key] = value_patch.clone();
        }
        assert!(control.decide(&f.owner, &command(value)).is_err());
    }
    let question = command(
        json!({"v":1,"action":"answer_question","operationId":controller.operation_id(),"controllerEpoch":1,"requestId":p.request_id,"generation":p.generation,"outcome":"decline"}),
    );
    assert!(control.decide(&f.owner, &question).is_err());
    assert_eq!(protected_bytes(&f), original);
}

#[tokio::test]
async fn independent_cancel_serializations_and_historical_receipt_are_truthful() {
    for decision_first in [true, false] {
        let mut f = fixture();
        let (controller, p) = pause(&mut f, "cancel-order").await;
        let control = controller.control();
        let request = vote(&controller, &p, "reject", "");
        let receipt = if decision_first {
            Some(control.decide(&f.owner, &request).unwrap().receipt)
        } else {
            None
        };
        let cancel = command(
            json!({"v":1,"action":"cancel","operationId":controller.operation_id(),"controllerEpoch":1}),
        );
        assert_eq!(
            control.cancel(&f.owner, &cancel).unwrap().status,
            FlowStatus::Cancelled
        );
        if let Some(receipt) = receipt {
            let after = control.decide(&f.owner, &request).unwrap();
            assert_eq!(after.receipt, receipt);
            assert!(!after.continuation_required);
            assert_eq!(after.operation.status, FlowStatus::Cancelled);
        } else {
            assert!(control.decide(&f.owner, &request).is_err());
        }
        assert_eq!(event_count(&f, "HumanInput"), usize::from(decision_first));
        assert_eq!(event_count(&f, "CancelRequested"), 1);
        assert_eq!(event_count(&f, "FlowSucceeded"), 0);
    }
}

#[tokio::test]
async fn independent_transaction_fences_recheck_authority_epoch_generation_and_attempt() {
    for mutation in [
        "UPDATE integration_principals SET enabled=0;",
        "UPDATE integration_controllers SET epoch=epoch+1;",
        "UPDATE human_requests SET generation=generation+1;",
        "UPDATE node_instances SET attempt=attempt+1 WHERE node_id='consent';",
    ] {
        let mut f = fixture();
        let (controller, p) = pause(&mut f, "transaction-fence").await;
        let original = protected_bytes(&f);
        let connection = Connection::open(&f.db).unwrap();
        connection.execute_batch(&format!("CREATE TRIGGER independent_late_change AFTER INSERT ON event_log WHEN NEW.kind='HumanInput' BEGIN {mutation} END;")).unwrap();
        assert!(
            controller
                .control()
                .decide(&f.owner, &vote(&controller, &p, "approve", ""))
                .is_err()
        );
        assert_eq!(protected_bytes(&f), original);
        assert_eq!(
            f.api
                .approvals(&f.owner, controller.operation_id())
                .unwrap()
                .len(),
            1
        );
        connection
            .execute_batch("DROP TRIGGER independent_late_change;")
            .unwrap();
        assert!(
            controller
                .control()
                .decide(&f.owner, &vote(&controller, &p, "approve", ""))
                .is_ok()
        );
        assert_eq!(event_count(&f, "HumanInput"), 1);
    }
}

#[tokio::test]
async fn independent_quarantine_and_revocation_do_not_restore_decision_authority() {
    let mut f = fixture();
    let (controller, p) = pause(&mut f, "quarantine-history").await;
    let (pending, pending_request) = pause(&mut f, "quarantine-pending").await;
    let control = controller.control();
    let request = vote(&controller, &p, "approve", "");
    let original = control.decide(&f.owner, &request).unwrap().receipt;
    control.quarantine().unwrap();
    let before = protected_bytes(&f);
    let repeated = control.decide(&f.owner, &request).unwrap();
    assert_eq!(repeated.receipt, original);
    assert_eq!(
        repeated.operation.controller_phase,
        acpflow::integration::facade::ControllerPhase::Quiescing
    );
    assert_eq!(protected_bytes(&f), before);
    assert!(
        control
            .decide(&f.owner, &vote(&controller, &p, "reject", ""))
            .is_err()
    );
    pending.control().quarantine().unwrap();
    assert!(
        pending
            .control()
            .decide(&f.owner, &vote(&pending, &pending_request, "approve", ""))
            .is_err()
    );
    f.api.revoke_principal(&f.principal).unwrap();
    assert!(
        f.api
            .approvals(&f.owner, controller.operation_id())
            .is_err()
    );
    assert!(control.decide(&f.owner, &request).is_err());
    assert_eq!(event_count(&f, "HumanInput"), 1);
    assert_eq!(event_count(&f, "IntegrationDriverDetached"), 0);
}

#[tokio::test]
async fn independent_legacy_migration_keeps_original_frozen_bytes_and_decision_projection() {
    let temp = tempfile::tempdir().unwrap();
    let home = dunce::canonicalize(temp.path()).unwrap();
    let db = home.join("legacy.db");
    let loaded = definition(&home);
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("legacy-native", &loaded, &json!({"ordinal":91}), &home)
        .unwrap();
    let engine = Engine::new(store, Arc::new(|_| Ok(())))
        .with_code_worker(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")));
    assert_eq!(
        engine.drive("legacy-native").await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    engine.shutdown().await;
    let before = Store::open_read_only(&db)
        .unwrap()
        .events(None)
        .unwrap()
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect::<Vec<_>>();
    let frozen: String = Connection::open(&db)
        .unwrap()
        .query_row("SELECT definition_snapshot FROM flow_instances", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    assert!(
        api.register_workflow("unsupported", &loaded, &home)
            .is_err()
    );
    api.register_approval_workflow("new-approval", &loaded, &home)
        .unwrap();
    let after = Store::open_read_only(&db)
        .unwrap()
        .events(None)
        .unwrap()
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(before, after);
    assert_eq!(
        frozen,
        Connection::open(&db)
            .unwrap()
            .query_row::<String, _, _>("SELECT definition_snapshot FROM flow_instances", [], |r| r
                .get(0))
            .unwrap()
    );
    let mut store = Store::open(&db).unwrap();
    let pending = store.pending_approvals(Some("legacy-native")).unwrap();
    assert_eq!(pending.len(), 1);
    assert!(
        store
            .decide(
                &pending[0].node_instance_id,
                Some(&pending[0].request_id),
                false,
                ""
            )
            .unwrap()
            .inserted
    );
    assert!(
        !store
            .decide(
                &pending[0].node_instance_id,
                Some(&pending[0].request_id),
                false,
                ""
            )
            .unwrap()
            .inserted
    );
    let event = store
        .events(None)
        .unwrap()
        .into_iter()
        .find(|e| e.kind == "HumanInput")
        .unwrap();
    assert_eq!(
        event.payload,
        json!({"request_id":pending[0].request_id,"approved":false,"decision_hash":acpflow::event::digest(acpflow::event::canonical_encode(&(false,"")).unwrap().as_bytes()),"has_comment":false})
    );
    assert_eq!(
        Connection::open(&db)
            .unwrap()
            .query_row::<i64, _, _>("PRAGMA user_version", [], |r| r.get(0))
            .unwrap(),
        10
    );
}

#[tokio::test]
async fn independent_actual_acp_refuses_approval_profile_before_any_admission() {
    let f = fixture();
    let owner = f.home.join("owner");
    LaunchProfile::create_directory(&owner).unwrap();
    let path = owner.join("launch.json");
    let installation: String = Connection::open(&f.db)
        .unwrap()
        .query_row(
            "SELECT installation_id FROM integration_installation",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let token = f
        .credential
        .expose_for_protected_storage()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let material = json!({"version":1,"database":f.db,"installation":installation,"principal":f.principal,"token":token,"worker":env!("CARGO_BIN_EXE_acpflow-code-worker"),"catalog":[{"workflow":"published","revision":f.revision}]});
    let private = PrivateFile::new(&path).unwrap();
    let lock = private.lock().unwrap();
    private
        .write(&serde_json::to_vec(&material).unwrap(), false, &lock)
        .unwrap();
    drop(lock);
    let profile = LaunchProfile::open(&path).unwrap();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (read, write) = tokio::io::split(server);
    let task = tokio::spawn(acp::serve(profile, read, write));
    let (read, mut write) = tokio::io::split(client);
    let mut read = BufReader::new(read);
    async fn exchange(
        read: &mut BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
        write: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        value: Value,
    ) -> Value {
        write
            .write_all(format!("{}\n", serde_json::to_string(&value).unwrap()).as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(20), read.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }
    let initialized=exchange(&mut read,&mut write,json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}})).await;
    assert!(initialized.get("result").is_some());
    let opened=exchange(&mut read,&mut write,json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"/untrusted-client-cwd","mcpServers":[]}})).await;
    let sid = opened["result"]["sessionId"].as_str().unwrap();
    let denied=exchange(&mut read,&mut write,json!({"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":sid,"prompt":[{"type":"text","text":serde_json::to_string(&start(&f.revision,"must-not-admit")).unwrap()}]}})).await;
    assert_eq!(denied["error"]["data"]["code"], "unsupported_capability");
    assert_eq!(
        Connection::open(&f.db)
            .unwrap()
            .query_row::<i64, _, _>("SELECT count(*) FROM flow_instances", params![], |r| r
                .get(0))
            .unwrap(),
        0
    );
    assert_eq!(event_count(&f, "Start"), 0);
    write.shutdown().await.unwrap();
    assert_eq!(
        task.await.unwrap(),
        acpflow::integration::wire::Disconnect::Eof
    );
}
