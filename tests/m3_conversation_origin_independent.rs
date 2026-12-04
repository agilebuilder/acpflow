#![cfg(feature = "integration")]
use acpflow::{
    Error,
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Credential, Integration},
        live::LiveController,
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use rusqlite::{Connection, params, types::ValueRef};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

struct Lab {
    api: Integration,
    owner: Caller,
    principal: String,
    credential: Credential,
    revision: String,
    db: PathBuf,
    _root: tempfile::TempDir,
}
fn parse(value: Value) -> Request {
    Request::parse(serde_json::to_vec(&value).unwrap().as_slice()).unwrap()
}
impl Lab {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("state.db");
        let flow = json!({"acpflow_version":"1","flow":{"id":"independent-origin","contract_version":"1"},"runtimes":{},"nodes":[{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return {count: input.count};","limits":{"timeout_ms":5000}},{"id":"review","type":"approval","title":"Independent business review","input":{"template":"Review computed count"},"approve_edge":"accepted","reject_edge":"rejected"},{"id":"accepted","type":"code","input":{"source":"flow.input"},"code":"return {approved:true};","limits":{"timeout_ms":5000}},{"id":"rejected","type":"code","input":{"source":"flow.input"},"code":"return {approved:false};","limits":{"timeout_ms":5000}}],"edges":[{"id":"begin","from":"start","to":"compute"},{"id":"ask","from":"compute","to":"review"},{"id":"accepted","from":"review","to":"accepted"},{"id":"rejected","from":"review","to":"rejected"},{"id":"a_end","from":"accepted","to":"end"},{"id":"r_end","from":"rejected","to":"end"}]});
        let file = root.path().join("flow.json");
        std::fs::write(&file, serde_json::to_vec(&flow).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&file).unwrap();
        let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
        let revision = api
            .register_approval_workflow("origin_test", &definition, root.path())
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "origin_test", &revision)
            .unwrap();
        let owner = api.authenticate(&principal, &credential).unwrap();
        Self {
            api,
            owner,
            principal,
            credential,
            revision,
            db,
            _root: root,
        }
    }
    fn fresh(&mut self) -> Caller {
        self.api
            .authenticate(&self.principal, &self.credential)
            .unwrap()
    }
    async fn wait(&mut self, key: &str) -> LiveController {
        let start = parse(
            json!({"v":1,"action":"start","workflow":"origin_test","revision":self.revision,"input":{"count":12},"idempotencyKey":key}),
        );
        let mut receipt = self.api.start(&self.owner, &start).unwrap();
        let controller = receipt.controller.take().unwrap();
        let mut live = controller
            .into_live(
                &self.owner,
                Arc::new(|_| Ok(())),
                Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
            )
            .unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(40), live.drive_initial())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome.status, FlowStatus::WaitingHuman);
        assert!(outcome.output.is_none());
        live
    }
    async fn cancel(&self, live: &mut LiveController) {
        let view = self.api.inspect(&self.owner, live.operation_id()).unwrap();
        let request = parse(
            json!({"v":1,"action":"cancel","operationId":live.operation_id(),"controllerEpoch":view.controller_epoch}),
        );
        assert_eq!(
            live.control().cancel(&self.owner, &request).unwrap().status,
            FlowStatus::Cancelled
        );
        let outcome = tokio::time::timeout(Duration::from_secs(40), live.finish_cancelled())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome.status, FlowStatus::Cancelled);
    }
}
fn snapshot(path: &Path) -> String {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut data = BTreeMap::<String, Value>::new();
    let version: i32 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    data.insert("version".into(), json!(version));
    let schemas = {
        let mut q = db
            .prepare("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name")
            .unwrap();
        q.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    };
    data.insert("schemas".into(), json!(schemas));
    let names = {
        let mut q=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
        q.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    for name in names {
        let mut q = db
            .prepare(&format!(
                "SELECT * FROM \"{}\" ORDER BY rowid",
                name.replace('"', "\"\"")
            ))
            .unwrap();
        let columns = q.column_count();
        let values = q
            .query_map([], |r| {
                Ok((0..columns)
                    .map(|i| match r.get_ref(i).unwrap() {
                        ValueRef::Null => json!(["null"]),
                        ValueRef::Integer(v) => json!(["integer", v]),
                        ValueRef::Real(v) => json!(["real", v.to_bits().to_string()]),
                        ValueRef::Text(v) => {
                            json!(["text", String::from_utf8(v.to_vec()).unwrap()])
                        }
                        ValueRef::Blob(v) => json!(["blob", v]),
                    })
                    .collect::<Vec<_>>())
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        data.insert(name, json!(values));
    }
    format!("{:x}", Sha256::digest(serde_json::to_vec(&data).unwrap()))
}
fn denied<T>(result: acpflow::Result<T>) {
    assert!(matches!(result, Err(Error::PermissionDenied)));
}

#[tokio::test]
async fn independent_loaded_origin_is_read_only_ordered_and_does_not_restore_a_driver() {
    let mut lab = Lab::new();
    let origin = lab.api.new_conversation(&lab.owner).unwrap();
    assert_eq!(format!("{origin:?}"), "Conversation([identity omitted])");
    let mut first = lab.wait("first").await;
    let first_id = first.operation_id().to_owned();
    lab.cancel(&mut first).await;
    let mut second = lab.wait("second").await;
    let second_id = second.operation_id().to_owned();
    let fresh = lab.fresh();
    let own_fresh = lab.api.new_conversation(&fresh).unwrap();
    assert_ne!(origin.id(), own_fresh.id());
    let before = snapshot(&lab.db);
    let before_usage =
        serde_json::to_value(lab.api.snapshot(&lab.owner, &second_id).unwrap()).unwrap();
    for _ in 0..3 {
        let loaded = lab.api.load_conversation(&fresh, origin.id()).unwrap();
        assert_eq!(loaded.id(), origin.id());
        let views = lab.api.origin_operations(&fresh, &loaded).unwrap();
        assert_eq!(
            views
                .iter()
                .map(|v| v.operation_id.as_str())
                .collect::<Vec<_>>(),
            vec![first_id.as_str(), second_id.as_str()]
        );
        assert_eq!(views[0].status, FlowStatus::Cancelled);
        assert_eq!(views[1].status, FlowStatus::WaitingHuman);
        let public = serde_json::to_value(&views).unwrap();
        for view in public.as_array().unwrap() {
            assert_eq!(view.as_object().unwrap().len(), 7);
            for key in [
                "requestFingerprint",
                "nativeHandle",
                "principalId",
                "input",
                "token",
            ] {
                assert!(view.get(key).is_none());
            }
        }
        assert!(
            lab.api
                .origin_operations(&fresh, &own_fresh)
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(snapshot(&lab.db), before);
    assert_eq!(
        serde_json::to_value(lab.api.snapshot(&lab.owner, &second_id).unwrap()).unwrap(),
        before_usage
    );
    lab.cancel(&mut second).await;
}

#[tokio::test]
async fn independent_new_caller_cannot_borrow_origin_handle_or_old_cancel_decide_continue() {
    let mut lab = Lab::new();
    let origin = lab.api.new_conversation(&lab.owner).unwrap();
    let mut live = lab.wait("control").await;
    let fresh = lab.fresh();
    let loaded = lab.api.load_conversation(&fresh, origin.id()).unwrap();
    let view = lab.api.inspect(&lab.owner, live.operation_id()).unwrap();
    let pending = lab.api.approvals(&lab.owner, live.operation_id()).unwrap();
    assert_eq!(pending.len(), 1);
    let approval = &pending[0];
    let before = snapshot(&lab.db);
    denied(lab.api.origin_operations(&fresh, &origin));
    denied(lab.api.origin_operations(&lab.owner, &loaded));
    let cancel = parse(
        json!({"v":1,"action":"cancel","operationId":live.operation_id(),"controllerEpoch":view.controller_epoch}),
    );
    denied(live.control().cancel(&fresh, &cancel));
    let decide = parse(
        json!({"v":1,"action":"decide","operationId":live.operation_id(),"controllerEpoch":view.controller_epoch,"requestId":approval.request_id,"generation":approval.generation,"decision":"approve"}),
    );
    denied(live.control().decide(&fresh, &decide));
    let resume = parse(
        json!({"v":1,"action":"continue","operationId":live.operation_id(),"controllerEpoch":view.controller_epoch}),
    );
    denied(live.continue_operation(&fresh, &resume).await);
    assert_eq!(snapshot(&lab.db), before);
    assert_eq!(
        lab.api
            .inspect(&lab.owner, live.operation_id())
            .unwrap()
            .status,
        FlowStatus::WaitingHuman
    );
    lab.cancel(&mut live).await;
}

#[tokio::test]
async fn independent_foreign_principal_and_installation_reject_even_matching_catalog_scope() {
    let mut lab = Lab::new();
    let origin = lab.api.new_conversation(&lab.owner).unwrap();
    let mut live = lab.wait("foreign").await;
    let (other_principal, other_credential) = lab.api.create_principal().unwrap();
    lab.api
        .allow_workflow(&other_principal, "origin_test", &lab.revision)
        .unwrap();
    let other = lab
        .api
        .authenticate(&other_principal, &other_credential)
        .unwrap();
    let independent_store = Lab::new();
    let independent_handle = independent_store
        .api
        .new_conversation(&independent_store.owner)
        .unwrap();
    let before = snapshot(&lab.db);
    let before_other = snapshot(&independent_store.db);
    denied(lab.api.load_conversation(&other, origin.id()));
    denied(lab.api.origin_operations(&other, &origin));
    denied(
        independent_store
            .api
            .load_conversation(&independent_store.owner, origin.id()),
    );
    denied(independent_store.api.origin_operations(&lab.owner, &origin));
    denied(lab.api.origin_operations(&lab.owner, &independent_handle));
    assert_eq!(snapshot(&lab.db), before);
    assert_eq!(snapshot(&independent_store.db), before_other);
    lab.cancel(&mut live).await;
}

#[test]
fn independent_malformed_unknown_and_empty_origin_reads_do_not_mint_sessions_or_aliases() {
    let mut lab = Lab::new();
    let original = lab.api.new_conversation(&lab.owner).unwrap();
    let fresh = lab.fresh();
    let before = snapshot(&lab.db);
    for id in [
        String::new(),
        "acp_".into(),
        format!("acp_{}", "0".repeat(31)),
        format!("acp_{}", "0".repeat(33)),
        format!("acp_{}", "A".repeat(32)),
        format!("acp_{}", "0".repeat(32)),
        "acp_' OR 1=1".into(),
        format!("ses_{}", "a".repeat(32)),
        "acp_☃".into(),
    ] {
        denied(lab.api.load_conversation(&fresh, &id));
    }
    for _ in 0..3 {
        let same = lab.api.new_conversation(&lab.owner).unwrap();
        assert_eq!(same.id(), original.id());
        let loaded = lab.api.load_conversation(&fresh, original.id()).unwrap();
        assert!(
            lab.api
                .origin_operations(&fresh, &loaded)
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(snapshot(&lab.db), before);
}

#[tokio::test]
async fn independent_principal_revocation_is_rechecked_for_existing_loaded_handles() {
    let mut lab = Lab::new();
    let origin = lab.api.new_conversation(&lab.owner).unwrap();
    let mut live = lab.wait("revocation").await;
    let fresh = lab.fresh();
    let loaded = lab.api.load_conversation(&fresh, origin.id()).unwrap();
    assert_eq!(lab.api.origin_operations(&fresh, &loaded).unwrap().len(), 1);
    lab.cancel(&mut live).await;
    lab.api.revoke_principal(&lab.principal).unwrap();
    let before = snapshot(&lab.db);
    denied(lab.api.load_conversation(&fresh, origin.id()));
    denied(lab.api.origin_operations(&fresh, &loaded));
    denied(lab.api.new_conversation(&fresh));
    denied(lab.api.origin_operations(&lab.owner, &origin));
    assert!(
        lab.api
            .authenticate(&lab.principal, &lab.credential)
            .is_err()
    );
    assert_eq!(snapshot(&lab.db), before);
}

#[tokio::test]
async fn independent_scope_fk_is_not_bypassed_to_fabricate_a_revocation_api() {
    let mut lab = Lab::new();
    let origin = lab.api.new_conversation(&lab.owner).unwrap();
    let mut live = lab.wait("scope-integrity").await;
    let fresh = lab.fresh();
    let loaded = lab.api.load_conversation(&fresh, origin.id()).unwrap();
    let db = Connection::open(&lab.db).unwrap();
    db.pragma_update(None, "foreign_keys", true).unwrap();
    let before = snapshot(&lab.db);
    let rejected=db.execute("DELETE FROM integration_scopes WHERE principal_id=?1 AND workflow_id='origin_test' AND revision=?2",params![lab.principal,lab.revision]).unwrap_err();
    assert_eq!(
        rejected.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
    assert_eq!(snapshot(&lab.db), before);
    assert_eq!(lab.api.origin_operations(&fresh, &loaded).unwrap().len(), 1);
    assert_eq!(snapshot(&lab.db), before);
    drop(db);
    lab.cancel(&mut live).await;
}
