#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Credential, Integration},
        replay::ReplayError,
        request::Request,
    },
    store::Store,
};
use serde_json::json;
use std::sync::Arc;
struct Lab {
    root: tempfile::TempDir,
    api: Integration,
    caller: Caller,
    principal: String,
    credential: Credential,
    revision: String,
}
fn lab() -> Lab {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("flow.json");
    std::fs::write(&source,json!({"acpflow_version":"1","flow":{"id":"replay","contract_version":"1","outputs":[{"name":"value","from":"nodes.second.output.structured.value"}]},"runtimes":{},"nodes":[{"id":"first","type":"code","input":{"source":"flow.input"},"code":"return {value: input.value+1};","limits":{"timeout_ms":5000}},{"id":"second","type":"code","input":{"source":"flow.input"},"code":"return {value: input.value+2};","limits":{"timeout_ms":5000}}],"edges":[{"id":"s","from":"start","to":"first"},{"id":"m","from":"first","to":"second"},{"id":"e","from":"second","to":"end"}]}).to_string()).unwrap();
    let definition = LoadedDefinition::load(&source).unwrap();
    let mut api = Integration::setup(Store::open(&root.path().join("state.db")).unwrap()).unwrap();
    let revision = api
        .register_workflow("replay", &definition, root.path())
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "replay", &revision).unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    Lab {
        root,
        api,
        caller,
        principal,
        credential,
        revision,
    }
}
fn start(lab: &mut Lab, key: &str) -> acpflow::integration::facade::StartReceipt {
    lab.api.start(&lab.caller,&Request::parse(json!({"v":1,"action":"start","workflow":"replay","revision":lab.revision,"input":{"value":10,"token":"DO_NOT_PROJECT"},"idempotencyKey":key}).to_string().as_bytes()).unwrap()).unwrap()
}

#[tokio::test]
async fn actual_engine_pages_share_safe_identity_without_events_or_usage_increments() {
    let mut l = lab();
    let mut receipt = start(&mut l, "first");
    receipt
        .controller
        .as_mut()
        .unwrap()
        .drive(
            Arc::new(|_| Ok(())),
            Some(std::path::Path::new(env!(
                "CARGO_BIN_EXE_acpflow-code-worker"
            ))),
        )
        .await
        .unwrap();
    let store = Store::open_read_only(&l.root.path().join("state.db")).unwrap();
    let before = store.events(None).unwrap();
    let mut after = None;
    let mut items = Vec::new();
    let mut repeats = 0;
    loop {
        let page = l
            .api
            .events(&l.caller, &receipt.view.operation_id, after.as_deref(), 1)
            .unwrap();
        let encoded = serde_json::to_value(&page).unwrap();
        assert!(!encoded.to_string().contains("DO_NOT_PROJECT"));
        assert!(!encoded.to_string().contains("content_hash"));
        assert_eq!(page.snapshot.usage.turns, 0);
        assert_eq!(
            encoded["snapshot"]["output"]["structured"],
            json!({"value":12})
        );
        let duplicate = l
            .api
            .events(&l.caller, &receipt.view.operation_id, after.as_deref(), 1)
            .unwrap();
        assert_eq!(serde_json::to_value(duplicate).unwrap(), encoded);
        items.extend(page.items);
        after = Some(page.cursor);
        repeats += 1;
        if page.caught_up {
            break;
        }
        assert!(repeats <= 8);
    }
    assert_eq!(items.len(), 4);
    assert_eq!(
        items.iter().map(|i| i.status).collect::<Vec<_>>(),
        vec!["in_progress", "completed", "in_progress", "completed"]
    );
    let identities = items
        .iter()
        .map(|i| (&i.store_id, &i.flow_id, &i.event_id, &i.seq))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(identities.len(), 4);
    assert!(
        l.api
            .events(&l.caller, &receipt.view.operation_id, after.as_deref(), 128)
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        serde_json::to_value(store.events(None).unwrap()).unwrap(),
        serde_json::to_value(before).unwrap()
    );
}

#[test]
fn malformed_foreign_and_out_of_source_cursors_never_acquire_authority() {
    let mut l = lab();
    let first = start(&mut l, "one");
    let second = start(&mut l, "two");
    let initial = l
        .api
        .events(&l.caller, &first.view.operation_id, None, 128)
        .unwrap();
    assert!(initial.items.is_empty());
    assert!(matches!(
        l.api.events(
            &l.caller,
            &second.view.operation_id,
            Some(&initial.cursor),
            128
        ),
        Err(ReplayError::InvalidCursor)
    ));
    for malformed in [
        "",
        "' OR 1=1 --",
        "rp1_wrong_9223372036854775807",
        "rp1_wrong_-1",
    ] {
        assert!(matches!(
            l.api
                .events(&l.caller, &first.view.operation_id, Some(malformed), 128),
            Err(ReplayError::InvalidCursor)
        ));
    }
    assert!(matches!(
        l.api.events(&l.caller, &first.view.operation_id, None, 0),
        Err(ReplayError::InvalidCursor)
    ));
    assert!(matches!(
        l.api.events(&l.caller, &first.view.operation_id, None, 129),
        Err(ReplayError::InvalidCursor)
    ));
    let observer = l.api.authenticate(&l.principal, &l.credential).unwrap();
    assert!(
        l.api
            .events(
                &observer,
                &first.view.operation_id,
                Some(&initial.cursor),
                1
            )
            .unwrap()
            .caught_up
    );
    let (other, key) = l.api.create_principal().unwrap();
    l.api.allow_workflow(&other, "replay", &l.revision).unwrap();
    let foreign = l.api.authenticate(&other, &key).unwrap();
    assert!(matches!(
        l.api.events(&foreign, &first.view.operation_id, None, 128),
        Err(ReplayError::Source(_))
    ));
}

#[test]
fn projection_freeze_failure_rolls_back_binding_flow_and_node_atomically() {
    let mut l = lab();
    let db = l.root.path().join("state.db");
    let connection = rusqlite::Connection::open(&db).unwrap();
    connection.execute_batch("CREATE TRIGGER replay_freeze_fault BEFORE INSERT ON event_log WHEN NEW.kind='IntegrationProjectionFrozen' BEGIN SELECT RAISE(ABORT,'test freeze fault');END;").unwrap();
    let command=Request::parse(json!({"v":1,"action":"start","workflow":"replay","revision":l.revision,"input":{"value":10},"idempotencyKey":"freeze-fault"}).to_string().as_bytes()).unwrap();
    assert!(l.api.start(&l.caller, &command).is_err());
    for table in [
        "event_log",
        "flow_instances",
        "node_instances",
        "integration_operations",
        "integration_controllers",
    ] {
        let count: i64 = connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    connection
        .execute_batch("DROP TRIGGER replay_freeze_fault;")
        .unwrap();
    let receipt = l.api.start(&l.caller, &command).unwrap();
    let events = Store::open_read_only(&db)
        .unwrap()
        .events(Some(&receipt.view.flow_id))
        .unwrap();
    assert_eq!(
        events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
        vec![
            "Start",
            "IntegrationOperationBound",
            "IntegrationProjectionFrozen"
        ]
    );
}
