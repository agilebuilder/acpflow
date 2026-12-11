//! Independent cleanup-only custody units. No Engine drive, Runtime/native
//! origin, process spawn, native proof or creator/both-death qualification.
//! Intended child module of integration::native_recovery (Windows test cfg).
use super::*;
use crate::{
    agent_process::plain_model::{Asset, Deployment},
    definition::LoadedDefinition,
    integration::{
        facade::{Controller, Credential},
        native::PlainAgentSelection,
        question::QuestionPolicy,
    },
    store::Store,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Weak};

struct Fixture {
    _root: PathBuf,
    workspace: PathBuf,
    database: PathBuf,
    launcher: Asset,
}
struct Started {
    caller: Caller,
    principal: String,
    credential: Credential,
    operation: String,
    flow: String,
    revision: String,
    controller: Option<Controller>,
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
impl Fixture {
    fn new(schema11: bool, guard2: bool) -> Self {
        let root = tempfile::Builder::new()
            .prefix("acpflow-native-cleanup-independent-")
            .tempdir()
            .unwrap();
        let workspace = dunce::canonicalize(root.path()).unwrap();
        let database = workspace.join("state.db");
        let mut initial = Integration::setup(Store::open(&database).unwrap()).unwrap();
        if schema11 {
            initial.store.enable_integration_questions().unwrap();
        }
        let database = initial.store.database_path().to_owned();
        drop(initial);
        if guard2 {
            let private = workspace.join("private");
            crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
            assert_eq!(
                crate::integration::upgrade::guard2(&database, &private.join("original.db"))
                    .unwrap(),
                2
            );
        }
        let file = PathBuf::from(
            std::env::var_os("M3_WIN_NORMAL_LAUNCHER")
                .expect("reviewed launcher metadata required"),
        );
        assert!(file.is_absolute() && file.is_file());
        let file = dunce::canonicalize(file).unwrap();
        let bytes = std::fs::read(&file).unwrap();
        let fingerprint = format!("{:x}", Sha256::digest(&bytes));
        assert!(fingerprint == "20fc8e3ed3ba4380f2fd45f043eee313c7bd09d348340febdeb63b111bca5d0b");
        let kept = root.keep();
        eprintln!("NATIVE_CLEANUP_TASK_ROOT={}", kept.display());
        Self {
            _root: kept,
            workspace,
            database,
            launcher: Asset {
                path: file.to_str().unwrap().into(),
                sha256: fingerprint,
                bytes: bytes.len() as u64,
            },
        }
    }
    fn api(&self) -> Integration {
        Integration::open(&self.database).unwrap()
    }
    fn roles(&self, role: &str) -> BTreeMap<String, Deployment> {
        BTreeMap::from([(
            role.into(),
            Deployment::WindowsJob {
                launcher: self.launcher.clone(),
            },
        )])
    }
    fn selection(&self) -> PlainAgentSelection {
        PlainAgentSelection::new(self.roles("worker")).unwrap()
    }
    fn cleanup_api(&self) -> Integration {
        self.api()
            .with_windows_plain_recovery_host(self.selection())
            .unwrap()
    }
    fn start(&self) -> Started {
        let file = self.workspace.join("workflow.json");
        std::fs::write(&file, serde_json::to_vec(&json!({
            "acpflow_version":"1","flow":{"id":"unstarted_plain_cleanup","contract_version":"1"},
            "runtimes":{"peer":{"command":"synthetic-never-executed","args":[]}},
            "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"public input"},"output_contract":{"structured":"none"}},
                     {"id":"review","type":"approval","title":"Review","input":{"template":"Review"},"approve_edge":"approved","reject_edge":"rejected"}],
            "edges":[{"id":"begin","from":"start","to":"worker"},{"id":"review","from":"worker","to":"review"},{"id":"approved","from":"review","to":"end"},{"id":"rejected","from":"review","to":"end"}]
        })).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&file).unwrap();
        let policy = QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#).unwrap();
        let mut api = self
            .api()
            .with_plain_agent_selection(self.selection())
            .unwrap();
        let revision = api
            .register_interactive_workflow("unstarted", &definition, &self.workspace, &policy)
            .unwrap();
        // Actual trusted host and admission API, without make_engine/drive.
        // A metadata-only selection alone cannot create the marked Controller.
        let host = PlainAgentHost::windows_selected(&api.store, self.roles("worker")).unwrap();
        api = api.with_plain_agent_host(host).unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "unstarted", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let start = api.start(&caller, &request(json!({"v":1,"action":"start","workflow":"unstarted","revision":revision,"input":{},"idempotencyKey":"independent-unstarted"}))).unwrap();
        Started {
            caller,
            principal,
            credential,
            operation: start.view.operation_id,
            flow: start.view.flow_id,
            revision,
            controller: Some(start.controller.unwrap()),
        }
    }
    fn detach(&self, operation: &str, epoch: u64) -> Request {
        request(json!({"v":1,"action":"detach","operationId":operation,"controllerEpoch":epoch}))
    }
    fn digest(&self) -> String {
        event::digest(
            event::encode(&self.api().store.events(None).unwrap())
                .unwrap()
                .as_bytes(),
        )
    }
    fn assert_free(&self, started: &Started) {
        let s = self.api();
        for id in [&started.operation, &started.flow] {
            drop(Store::maintenance_lock(s.store.database_path(), id).unwrap());
        }
    }
}

#[test]
fn independent_native_cleanup_schema11_guard2_selection_and_old_none_boundary() {
    let ten = Fixture::new(false, true);
    assert!(matches!(
        ten.api().with_windows_plain_recovery_host(ten.selection()),
        Err(Error::PermissionDenied)
    ));
    let v: i64 = ten
        .api()
        .store
        .connection
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, 10);
    let old_guard = Fixture::new(true, false);
    assert!(matches!(
        old_guard
            .api()
            .with_windows_plain_recovery_host(old_guard.selection()),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(
        super::super::guard::version(&old_guard.api().store.connection).unwrap(),
        1
    );
    let valid = Fixture::new(true, true);
    assert!(
        valid
            .api()
            .with_windows_plain_recovery_host(valid.selection())
            .is_ok()
    );
}

#[test]
fn independent_native_cleanup_current_caller_scope_epoch_host_refuse_before_custody() {
    let f = Fixture::new(true, true);
    let mut original = f.start();
    drop(original.controller.take());
    let mut api = f.cleanup_api();
    let command = f.detach(&original.operation, 1);
    let before = f.digest();
    assert!(matches!(
        f.api().begin_native_cleanup(&original.caller, &command),
        Err(Error::PermissionDenied)
    ));
    let (other, credential) = api.create_principal().unwrap();
    let wrong = api.authenticate(&other, &credential).unwrap();
    assert!(api.begin_native_cleanup(&wrong, &command).is_err());
    api.allow_workflow(&other, "unstarted", &original.revision)
        .unwrap();
    assert!(api.begin_native_cleanup(&wrong, &command).is_err());
    assert!(matches!(
        api.begin_native_cleanup(&original.caller, &f.detach(&original.operation, 2)),
        Err(Error::Conflict)
    ));
    let wrong_host = f
        .api()
        .with_windows_plain_recovery_host(
            PlainAgentSelection::new(f.roles("another_role")).unwrap(),
        )
        .unwrap();
    assert!(
        wrong_host
            .begin_native_cleanup(&original.caller, &command)
            .is_err()
    );
    assert_eq!(f.digest(), before);
    f.assert_free(&original);
}

#[test]
fn independent_native_cleanup_lost_waiter_new_session_reuses_incident_and_confirms_d() {
    let f = Fixture::new(true, true);
    let mut original = f.start();
    let mut api = f.cleanup_api();
    let command = f.detach(&original.operation, 1);
    assert!(matches!(
        api.begin_native_cleanup(&original.caller, &command),
        Err(Error::Busy)
    ));
    drop(original.controller.take());
    let first = api
        .begin_native_cleanup(&original.caller, &command)
        .unwrap();
    assert_eq!(first.state().unwrap(), NativeCleanupState::Pending);
    let retained: Weak<Accepted> = Arc::downgrade(&first.accepted);
    for id in [&original.operation, &original.flow] {
        assert!(matches!(
            Store::maintenance_lock(api.store.database_path(), id),
            Err(Error::Busy)
        ));
    }
    drop(first);
    // Existing negative revocation fixture only; no positive history or authority
    // is manufactured with SQL. Preserve the old cleanup Authority/session.
    assert_eq!(
        api.store
            .connection
            .execute(
                "UPDATE integration_sessions SET phase='revoked' WHERE session_id=?1",
                [&original.caller.session]
            )
            .unwrap(),
        1
    );
    let before = f.digest();
    assert!(matches!(
        api.begin_native_cleanup(&original.caller, &command),
        Err(Error::PermissionDenied)
    ));
    let fresh = api
        .authenticate(&original.principal, &original.credential)
        .unwrap();
    assert!(fresh.session != original.caller.session);
    let second = api.begin_native_cleanup(&fresh, &command).unwrap();
    assert!(Weak::ptr_eq(&retained, &Arc::downgrade(&second.accepted)));
    assert_eq!(f.digest(), before);
    assert_eq!(
        second.confirm_cleanup().unwrap(),
        NativeCleanupState::Complete
    );
    assert_eq!(second.state().unwrap(), NativeCleanupState::Complete);
    let s = f.api();
    s.store.verify_chain().unwrap();
    crate::recovery::scan(&s.store).unwrap();
    let view = s.inspect(&fresh, &original.operation).unwrap();
    assert_eq!(view.controller_epoch, 1);
    assert_eq!(view.controller_phase, ControllerPhase::Detached);
    assert!(!view.status.terminal());
    let events = s.store.events(Some(&original.flow)).unwrap();
    let q: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "IntegrationDriverQuiescing")
        .collect();
    let d: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "IntegrationDriverDetached")
        .collect();
    assert_eq!(q.len(), 1);
    assert_eq!(d.len(), 1);
    assert!(q[0].seq < d[0].seq);
    assert!(s.store.agent_launches(&original.flow).unwrap().is_empty());
    assert!(!events.iter().any(|e| matches!(
        e.kind.as_str(),
        "prompt_dispatch" | "CodeInitialized" | "AgentLaunchStarted"
    )));
    f.assert_free(&original);
    let after = f.digest();
    assert_eq!(
        second.confirm_cleanup().unwrap(),
        NativeCleanupState::Complete
    );
    assert_eq!(f.digest(), after);
}
