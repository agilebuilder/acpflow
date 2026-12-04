#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        facade::{ControllerPhase, Integration},
        profile::{LaunchProfile, Registration},
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::json;
use std::path::Path;
fn definition(root: &Path) -> LoadedDefinition {
    let value = json!({"acpflow_version":"1","flow":{"id":"bootstrap","contract_version":"1"},"runtimes":{"r":{"command":"missing-runtime-for-bootstrap"}},"nodes":[{"id":"a","type":"agent","runtime":"r","input":{"template":"fixed"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"a"},{"id":"e","from":"a","to":"end"}]});
    std::fs::write(root.join("flow.yaml"), serde_json::to_vec(&value).unwrap()).unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}
fn request(revision: &str, key: &str) -> Request {
    Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"demo","revision":revision,"input":{},"idempotencyKey":key})).unwrap()).unwrap()
}
fn cancel(id: &str) -> Request {
    Request::parse(
        &serde_json::to_vec(&json!({"v":1,"action":"cancel","operationId":id,"controllerEpoch":1}))
            .unwrap(),
    )
    .unwrap()
}
#[tokio::test]
async fn protected_profile_and_pre_drive_cancel_are_not_vault_unlock() {
    let root = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(root.path()).unwrap();
    let private = root.join("private");
    LaunchProfile::create_directory(&private).unwrap();
    let path = private.join("launch.json");
    let db = private.join("state.db");
    let def = definition(&root);
    let catalog = LaunchProfile::provision(
        &path,
        &db,
        &[Registration {
            id: "demo",
            definition: &def,
            workspace: &root,
        }],
        None,
    )
    .unwrap();
    let profile = LaunchProfile::open(&path).unwrap();
    assert!(format!("{profile:?}").contains("omitted"));
    let (mut api, caller) = profile.connect().unwrap();
    let receipt = api
        .start(&caller, &request(&catalog[0].revision, "first"))
        .unwrap();
    let mut controller = receipt.controller.unwrap();
    let control = controller.control();
    let cancelled = control
        .cancel(&caller, &cancel(&receipt.view.operation_id))
        .unwrap();
    assert_eq!(cancelled.status, FlowStatus::Cancelled);
    assert_eq!(cancelled.controller_phase, ControllerPhase::Active);
    let outcome = controller
        .drive(std::sync::Arc::new(|_| Ok(())), None)
        .await
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::Cancelled);
    assert_eq!(
        control
            .cancel(&caller, &cancel(&receipt.view.operation_id))
            .unwrap()
            .controller_phase,
        ControllerPhase::Detached
    );
    assert!(
        controller
            .drive(std::sync::Arc::new(|_| Ok(())), None)
            .await
            .is_err()
    );
    let events = Store::open_read_only(&db)
        .unwrap()
        .events(Some(&receipt.view.flow_id))
        .unwrap();
    assert!(!events.iter().any(|e| e.kind == "process_spawned"));
    assert!(
        LaunchProfile::provision(
            &path,
            &db,
            &[Registration {
                id: "demo",
                definition: &def,
                workspace: &root
            }],
            None
        )
        .is_err()
    );
}
#[test]
fn quarantine_preserves_business_state_and_fences_the_old_handle() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let def = definition(root.path());
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let rev = api.register_workflow("demo", &def, root.path()).unwrap();
    let (p, c) = api.create_principal().unwrap();
    api.allow_workflow(&p, "demo", &rev).unwrap();
    let caller = api.authenticate(&p, &c).unwrap();
    let receipt = api.start(&caller, &request(&rev, "quarantine")).unwrap();
    let controller = receipt.controller.unwrap();
    let control = controller.control();
    control.quarantine().unwrap();
    control.quarantine().unwrap();
    let view = api.inspect(&caller, &receipt.view.operation_id).unwrap();
    assert_eq!(view.status, FlowStatus::Running);
    assert_eq!(view.controller_phase, ControllerPhase::Quiescing);
    assert!(controller.open_store().is_err());
    assert!(
        control
            .cancel(&caller, &cancel(&receipt.view.operation_id))
            .is_err()
    );
    let events = Store::open_read_only(&db)
        .unwrap()
        .events(Some(&receipt.view.flow_id))
        .unwrap();
    assert!(!events.iter().any(|e| matches!(
        e.kind.as_str(),
        "CancelRequested" | "IntegrationDriverDetached"
    )));
}
#[test]
fn profile_load_cannot_create_or_migrate_a_wrong_database() {
    let root = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(root.path()).unwrap();
    let private = root.join("private");
    LaunchProfile::create_directory(&private).unwrap();
    let path = private.join("launch.json");
    let db = private.join("state.db");
    let def = definition(&root);
    LaunchProfile::provision(
        &path,
        &db,
        &[Registration {
            id: "demo",
            definition: &def,
            workspace: &root,
        }],
        None,
    )
    .unwrap();
    let legacy = root.join("legacy.db");
    drop(Store::open(&legacy).unwrap());
    let file = acpflow::vault::private_file::PrivateFile::new(&path).unwrap();
    let mut bytes: serde_json::Value = serde_json::from_slice(&file.read().unwrap()).unwrap();
    bytes["database"] = json!(legacy);
    let lock = file.lock().unwrap();
    file.write(&serde_json::to_vec(&bytes).unwrap(), true, &lock)
        .unwrap();
    assert!(LaunchProfile::open(&path).is_err());
    let version: i64 = rusqlite::Connection::open(&legacy)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 9);
    assert!(Integration::open(&root.join("absent.db")).is_err());
    assert!(!root.join("absent.db").exists());
}
