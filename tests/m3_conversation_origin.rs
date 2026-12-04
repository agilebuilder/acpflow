#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{facade::Integration, request::Request},
    store::Store,
};
use serde_json::{Value, json};
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
#[test]
fn authenticated_origin_views_never_recreate_original_control_or_write_history() {
    let temp = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let db = root.join("state.db");
    let file = root.join("flow.json");
    std::fs::write(&file,json!({"acpflow_version":"1","flow":{"id":"origin","contract_version":"1"},"runtimes":{},"nodes":[{"id":"code","type":"code","input":{"source":"flow.input"},"code":"return {ok:true};"}],"edges":[{"id":"s","from":"start","to":"code"},{"id":"e","from":"code","to":"end"}]}).to_string()).unwrap();
    let definition = LoadedDefinition::load(&file).unwrap();
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let revision = api.register_workflow("origin", &definition, &root).unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "origin", &revision).unwrap();
    let original = api.authenticate(&principal, &credential).unwrap();
    let origin = api.new_conversation(&original).unwrap();
    assert!(
        api.origin_operations(&original, &origin)
            .unwrap()
            .is_empty()
    );
    let receipt=api.start(&original,&request(json!({"v":1,"action":"start","workflow":"origin","revision":revision,"input":{},"idempotencyKey":"first"}))).unwrap();
    let control = receipt.controller.as_ref().unwrap().control();
    let observed = api.authenticate(&principal, &credential).unwrap();
    let before = Store::open_read_only(&db).unwrap().events(None).unwrap();
    let frozen = Store::open_read_only(&db)
        .unwrap()
        .flow(&receipt.view.flow_id)
        .unwrap()
        .definition;
    assert!(api.origin_operations(&observed, &origin).is_err());
    let loaded = api.load_conversation(&observed, origin.id()).unwrap();
    assert_eq!(loaded.id(), origin.id());
    for _ in 0..3 {
        let views = api.origin_operations(&observed, &loaded).unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].operation_id, receipt.view.operation_id);
    }
    let after = Store::open_read_only(&db).unwrap().events(None).unwrap();
    assert_eq!(
        serde_json::to_value(before).unwrap(),
        serde_json::to_value(after).unwrap()
    );
    assert_eq!(
        serde_json::to_value(frozen).unwrap(),
        serde_json::to_value(
            Store::open_read_only(&db)
                .unwrap()
                .flow(&receipt.view.flow_id)
                .unwrap()
                .definition
        )
        .unwrap()
    );
    let cancel = request(
        json!({"v":1,"action":"cancel","operationId":receipt.view.operation_id,"controllerEpoch":1}),
    );
    assert!(control.cancel(&observed, &cancel).is_err());
    assert!(control.cancel(&original, &cancel).is_ok());
    let (other, other_credential) = api.create_principal().unwrap();
    api.allow_workflow(&other, "origin", &revision).unwrap();
    let foreign = api.authenticate(&other, &other_credential).unwrap();
    assert!(api.load_conversation(&foreign, origin.id()).is_err());
    for id in [
        "acp_bad",
        "ses_01234567890123456789012345678901",
        "acp_00000000000000000000000000000000",
    ] {
        assert!(api.load_conversation(&observed, id).is_err());
    }
    api.revoke_principal(&principal).unwrap();
    assert!(api.origin_operations(&observed, &loaded).is_err());
}
