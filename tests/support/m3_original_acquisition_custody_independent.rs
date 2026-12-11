//! Actual guard2 admission/detach/acquisition resources, no positive SQL state.
//! Intended child of cleanup::acquisition; requires Windows integration+test-hooks.
//! No Runtime/native/Code/model work; DB originals are deliberately retained.
#![cfg(all(test, windows, feature = "integration", feature = "test-hooks"))]
use super::*;
use crate::{
    definition::LoadedDefinition,
    engine::Engine,
    integration::{
        facade::{Controller, Credential, Integration},
        question::QuestionPolicy,
    },
    state::FlowStatus,
};
use serde_json::{Value, json};
use std::sync::{Weak, atomic::Ordering};

struct NeverCalledHost {
    calls: std::sync::atomic::AtomicUsize,
}
impl crate::permission::PermissionHost for NeverCalledHost {
    fn request(&self, _request: crate::permission::HostRequest) -> crate::permission::HostFuture {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(Error::PermissionDenied) })
    }
}

struct Lab {
    api: Integration,
    controller: Controller,
    _caller: Caller,
    principal: String,
    credential: Credential,
}
fn request(v: Value) -> Request {
    Request::parse(&serde_json::to_vec(&v).unwrap()).unwrap()
}
impl Lab {
    async fn detached() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-original-custody-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _originals = temp.keep();
        eprintln!("ORIGINAL_CUSTODY_TASK_ROOT={}", root.display());
        let database = root.join("state.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        let private = root.join("private");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        assert_eq!(
            crate::integration::upgrade::guard2(&database, &private.join("original.db")).unwrap(),
            2
        );
        let path = root.join("workflow.json");
        std::fs::write(&path, serde_json::to_vec(&json!({
            "acpflow_version":"1","flow":{"id":"original-custody-review","contract_version":"1"},"runtimes":{},
            "nodes":[{"id":"review","type":"approval","title":"Review","input":{"template":"Review public request"},"approve_edge":"approved","reject_edge":"rejected"}],
            "edges":[{"id":"begin","from":"start","to":"review"},{"id":"approved","from":"review","to":"end"},{"id":"rejected","from":"review","to":"end"}]
        })).unwrap()).unwrap();
        let loaded = LoadedDefinition::load(&path).unwrap();
        let mut api = Integration::open(&database).unwrap();
        let policy = QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#).unwrap();
        let revision = api
            .register_interactive_workflow("review", &loaded, &root, &policy)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "review", &revision).unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let receipt = api.start(&caller, &request(json!({"v":1,"action":"start","workflow":"review","revision":revision,"input":{},"idempotencyKey":"original-custody"}))).unwrap();
        let controller = receipt.controller.unwrap();
        let mut lab = Self {
            api,
            controller,
            _caller: caller,
            principal,
            credential,
        };
        Self::stop_controller(&mut lab.controller).await;
        let history = lab.history();
        assert_eq!(history.epoch, 1);
        assert_eq!(history.phase, ControllerPhase::Detached);
        lab.assert_free();
        lab
    }
    async fn stop_controller(controller: &mut Controller) {
        let host = Arc::new(NeverCalledHost {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let engine: Arc<Engine> = controller
            .make_engine_with_host(Arc::new(|_| Ok(())), None, Some(host.clone()), None)
            .unwrap();
        assert_eq!(
            engine.drive(controller.flow_id()).await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        assert_eq!(host.calls.load(Ordering::SeqCst), 0);
        controller
            .control()
            .detach_owned_checkpoint(engine.clone())
            .await
            .unwrap();
        assert!(!controller.authority.live.load(Ordering::Acquire));
        assert!(controller.authority.lock.lock().unwrap().is_none());
        assert_eq!(host.calls.load(Ordering::SeqCst), 0);
        drop(engine);
        assert_eq!(host.calls.load(Ordering::SeqCst), 0);
    }
    fn attach(&self, epoch: u64) -> Request {
        request(
            json!({"v":1,"action":"attach","operationId":self.controller.operation_id(),"controllerEpoch":epoch}),
        )
    }
    fn events(&self) -> Vec<Event> {
        self.api
            .store
            .events(Some(self.controller.flow_id()))
            .unwrap()
    }
    fn digest(&self) -> String {
        crate::event::digest(crate::event::encode(&self.events()).unwrap().as_bytes())
    }
    fn history(&self) -> controller_history::Current {
        controller_history::read(&self.api.store.connection, self.controller.operation_id())
            .unwrap()
    }
    fn assert_free(&self) {
        for id in [self.controller.operation_id(), self.controller.flow_id()] {
            drop(Store::maintenance_lock(self.api.store.database_path(), id).unwrap());
        }
    }
    fn assert_held(&self) {
        for id in [self.controller.operation_id(), self.controller.flow_id()] {
            assert!(matches!(
                Store::maintenance_lock(self.api.store.database_path(), id),
                Err(Error::Busy)
            ));
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn independent_original_custody_unwritten_rollback_release_and_later_owner_isolation() {
    let mut lab = Lab::detached().await;
    let caller = lab
        .api
        .authenticate(&lab.principal, &lab.credential)
        .unwrap();
    let before = lab.digest();
    let pending = begin(&lab.api.store, &caller, &lab.attach(1)).unwrap();
    lab.assert_held();
    assert!(matches!(
        abandon(&pending).unwrap(),
        Abandonment::NotAcquired
    ));
    lab.assert_free();
    assert_eq!(lab.digest(), before);
    assert!(confirm(&pending, &caller).is_err());
    assert!(matches!(
        abandon(&pending).unwrap(),
        Abandonment::NotAcquired
    ));
    let mut later = lab
        .api
        .begin_detached_acquisition(&caller, &lab.attach(1))
        .unwrap()
        .confirm(&caller)
        .unwrap();
    assert_eq!(later.epoch(), 2);
    let live = lab.digest();
    assert!(matches!(
        abandon(&pending).unwrap(),
        Abandonment::NotAcquired
    ));
    assert_eq!(lab.digest(), live);
    assert_eq!(lab.history().epoch, 2);
    assert_eq!(lab.history().phase, ControllerPhase::Active);
    assert!(later.authority.live.load(Ordering::Acquire));
    assert!(matches!(
        Store::maintenance_lock(lab.api.store.database_path(), later.operation_id()),
        Err(Error::Busy)
    ));
    later.open_store().unwrap();
    Lab::stop_controller(&mut later).await;
    lab.assert_free();

    let mut rollback = Lab::detached().await;
    let caller = rollback
        .api
        .authenticate(&rollback.principal, &rollback.credential)
        .unwrap();
    let before = rollback.digest();
    let pending = begin(&rollback.api.store, &caller, &rollback.attach(1)).unwrap();
    set_test_fault(TestFault::AbortBeforeCommit);
    assert!(matches!(confirm(&pending, &caller), Err(Error::Storage)));
    rollback.assert_held();
    assert_eq!(rollback.history().epoch, 1);
    assert_eq!(rollback.history().phase, ControllerPhase::Detached);
    assert!(matches!(
        abandon(&pending).unwrap(),
        Abandonment::NotAcquired
    ));
    assert_eq!(rollback.digest(), before);
    assert!(pending.body.lock().unwrap().original.is_none());
    assert!(confirm(&pending, &caller).is_err());
    rollback.assert_free();
}

#[tokio::test(flavor = "current_thread")]
async fn independent_original_custody_committed_revoked_unknown_q_retains_then_detaches_once() {
    let mut lab = Lab::detached().await;
    let caller = lab
        .api
        .authenticate(&lab.principal, &lab.credential)
        .unwrap();
    let pending = begin(&lab.api.store, &caller, &lab.attach(1)).unwrap();
    let candidate: Weak<Authority> = {
        let state = pending.body.lock().unwrap();
        let a = state.candidate.as_ref().unwrap();
        assert!(!a.live.load(Ordering::Acquire));
        assert!(a.questions && a.tool_permissions);
        Arc::downgrade(a)
    };
    set_test_fault(TestFault::BlockConfirmation);
    assert!(matches!(confirm(&pending, &caller), Err(Error::Busy)));
    assert_eq!(lab.history().epoch, 2);
    assert_eq!(lab.history().phase, ControllerPhase::Active);
    lab.assert_held();
    lab.api.revoke_principal(&lab.principal).unwrap();
    assert!(
        lab.api
            .inspect(&caller, pending.operation.as_str())
            .is_err()
    );
    super::super::cold_owner::fencing::set_test_fault(
        super::super::cold_owner::fencing::TestFault::BlockConfirmation,
    );
    assert!(matches!(abandon(&pending), Err(Error::Busy)));
    {
        let state = pending.body.lock().unwrap();
        assert!(state.abandoning && state.original.is_none() && state.candidate.is_none());
        assert!(state.cleanup.is_some());
    }
    assert!(!candidate.upgrade().unwrap().live.load(Ordering::Acquire));
    lab.assert_held();
    assert_eq!(lab.history().epoch, 2);
    assert_eq!(lab.history().phase, ControllerPhase::Quiescing);
    let pending_facts = lab.events();
    assert_eq!(pending_facts.iter().filter(|e| e.kind == "IntegrationDriverQuiescing" && e.payload["controller_epoch"] == 2).count(), 1);
    assert_eq!(
        pending_facts
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached" && e.payload["controller_epoch"] == 2)
            .count(),
        0
    );
    let before = lab.digest();
    assert!(confirm(&pending, &caller).is_err());
    assert_eq!(lab.digest(), before);
    assert!(matches!(abandon(&pending).unwrap(), Abandonment::Detached));
    lab.assert_free();
    lab.api.store.verify_chain().unwrap();
    crate::recovery::scan(&lab.api.store).unwrap();
    let facts = lab.events();
    let q = facts
        .iter()
        .find(|e| e.kind == "IntegrationDriverQuiescing" && e.payload["controller_epoch"] == 2)
        .unwrap();
    let d = facts
        .iter()
        .find(|e| e.kind == "IntegrationDriverDetached" && e.payload["controller_epoch"] == 2)
        .unwrap();
    assert!(q.seq < d.seq);
    assert_eq!(
        facts
            .iter()
            .filter(|e| e.kind == "IntegrationDriverAttached")
            .count(),
        1
    );
    assert_eq!(
        facts
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached" && e.payload["controller_epoch"] == 2)
            .count(),
        1
    );
    assert!(!facts.iter().any(|e| matches!(
        e.kind.as_str(),
        "prompt_dispatch" | "AgentLaunchStarted" | "CodeInitialized"
    )));
    let before = lab.digest();
    assert!(matches!(abandon(&pending).unwrap(), Abandonment::Detached));
    assert_eq!(lab.digest(), before);
    lab.api.activate_profile_principal(&lab.principal).unwrap();
    assert!(
        confirm(&pending, &caller).is_err(),
        "abandonment latch survives re-enable"
    );
    let mut later = lab
        .api
        .begin_detached_acquisition(&caller, &lab.attach(2))
        .unwrap()
        .confirm(&caller)
        .unwrap();
    assert_eq!(later.epoch(), 3);
    let before = lab.digest();
    assert!(matches!(abandon(&pending).unwrap(), Abandonment::Detached));
    assert_eq!(lab.digest(), before);
    assert_eq!(lab.history().epoch, 3);
    assert_eq!(lab.history().phase, ControllerPhase::Active);
    assert!(later.authority.live.load(Ordering::Acquire));
    assert!(matches!(
        Store::maintenance_lock(lab.api.store.database_path(), later.operation_id()),
        Err(Error::Busy)
    ));
    Lab::stop_controller(&mut later).await;
    lab.assert_free();
}
