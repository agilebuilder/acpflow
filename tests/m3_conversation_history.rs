#![cfg(feature = "integration")]
use acpflow::{
    Error,
    definition::LoadedDefinition,
    integration::{
        conversation::{Conversation, ConversationError, RetentionPolicy},
        facade::{Caller, Credential, Integration},
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};
struct Lab {
    root: tempfile::TempDir,
    api: Integration,
    caller: Caller,
    principal: String,
    credential: Credential,
    revision: String,
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn lab() -> Lab {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("flow.json");
    std::fs::write(&file,json!({"acpflow_version":"1","flow":{"id":"canonical","contract_version":"1","outputs":[{"name":"value","from":"nodes.done.output.structured.value"}]},"runtimes":{},"nodes":[{"id":"work","type":"code","input":{"source":"flow.input"},"code":"return {value:12};","limits":{"timeout_ms":5000}},{"id":"review","type":"approval","title":"Business review","input":{"template":"Please review"},"approve_edge":"yes","reject_edge":"no"},{"id":"done","type":"code","input":{"source":"flow.input"},"code":"return {value:42};","limits":{"timeout_ms":5000}}],"edges":[{"id":"start","from":"start","to":"work"},{"id":"ask","from":"work","to":"review"},{"id":"yes","from":"review","to":"done"},{"id":"no","from":"review","to":"done"},{"id":"end","from":"done","to":"end"}]}).to_string()).unwrap();
    let definition = LoadedDefinition::load(&file).unwrap();
    let mut api = Integration::setup(Store::open(&root.path().join("state.db")).unwrap()).unwrap();
    let revision = api
        .register_approval_workflow("canonical", &definition, root.path())
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "canonical", &revision)
        .unwrap();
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
fn start(l: &Lab, key: &str, input: Value) -> Request {
    request(
        json!({"v":1,"action":"start","workflow":"canonical","revision":l.revision,"input":input,"idempotencyKey":key}),
    )
}
fn events(l: &Lab) -> Value {
    serde_json::to_value(
        Store::open_read_only(&l.root.path().join("state.db"))
            .unwrap()
            .events(None)
            .unwrap(),
    )
    .unwrap()
}
async fn complete(l: &mut Lab, c: &Conversation, key: &str) -> String {
    let command = start(
        l,
        key,
        json!({"token":"PRIVATE_CANARY","copy":"PRIVATE_CANARY","value":8}),
    );
    let receipt = l.api.start_in_conversation(&l.caller, c, &command).unwrap();
    let id = receipt.view.operation_id;
    let mut live = receipt
        .controller
        .unwrap()
        .into_live(
            &l.caller,
            Arc::new(|_| Ok(())),
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        )
        .unwrap();
    assert_eq!(
        live.drive_initial().await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    let continuing =
        request(json!({"v":1,"action":"continue","operationId":id,"controllerEpoch":1}));
    assert!(
        live.continue_operation(&l.caller, &continuing)
            .await
            .is_err()
    );
    let pending = l.api.approvals(&l.caller, &id).unwrap();
    let p = &pending[0];
    let decide = request(
        json!({"v":1,"action":"decide","operationId":id,"controllerEpoch":1,"requestId":p.request_id,"generation":p.generation,"decision":"approve","comment":"PRIVATE_COMMENT"}),
    );
    live.control().decide(&l.caller, &decide).unwrap();
    assert_eq!(
        live.continue_operation(&l.caller, &continuing)
            .await
            .unwrap()
            .status,
        FlowStatus::Succeeded
    );
    assert_eq!(
        live.continue_operation(&l.caller, &continuing)
            .await
            .unwrap()
            .status,
        FlowStatus::Succeeded
    );
    id
}
#[tokio::test]
async fn canonical_actual_engine_order_privacy_continue_and_read_only_reload() {
    let mut l = lab();
    let c = l.api.new_conversation(&l.caller).unwrap();
    let id = complete(&mut l, &c, "one").await;
    let before = events(&l);
    let history = l.api.conversation_history(&l.caller, &c).unwrap();
    assert!(history.complete);
    let items = history.require_complete().unwrap();
    assert!(items.len() > 8);
    let encoded = serde_json::to_string(&history).unwrap();
    for secret in [
        "PRIVATE_CANARY",
        "PRIVATE_COMMENT",
        "content_hash",
        "decision_hash",
        "record_commitment",
    ] {
        assert!(!encoded.contains(secret), "{secret}");
    }
    let seq: Vec<i64> = items.iter().map(|i| i.seq.parse().unwrap()).collect();
    assert!(seq.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(history.current.as_ref().unwrap().usage.turns, 0);
    assert_eq!(
        serde_json::to_value(&history.current).unwrap()["output"]["structured"],
        json!({"value":42})
    );
    let original_bytes: Vec<_> = items.iter().map(|i| i.encoded_bytes().unwrap()).collect();
    let fresh = l.api.authenticate(&l.principal, &l.credential).unwrap();
    let loaded = l.api.load_conversation(&fresh, c.id()).unwrap();
    let again = l.api.conversation_history(&fresh, &loaded).unwrap();
    assert_eq!(
        original_bytes,
        again
            .items
            .iter()
            .map(|i| i.encoded_bytes().unwrap())
            .collect::<Vec<_>>()
    );
    assert_eq!(before, events(&l));
    let stored = Store::open_read_only(&l.root.path().join("state.db"))
        .unwrap()
        .events(None)
        .unwrap();
    let marker = stored
        .iter()
        .find(|e| e.kind == "IntegrationConversationBound")
        .unwrap();
    assert_eq!(marker.payload.as_object().unwrap().len(), 11);
    assert!(!marker.payload.to_string().contains("PRIVATE"));
    assert_eq!(
        stored
            .iter()
            .filter(|e| e.kind == "IntegrationContinueAccepted")
            .count(),
        1
    );
    assert_eq!(
        items
            .iter()
            .filter(|i| i.operation_id == id
                && i.notification["update"]["sessionUpdate"] == "user_message_chunk")
            .count(),
        2
    );
    // A loaded current caller starts a new operation without borrowing old control.
    let next = start(&l, "two", json!({}));
    let next = l.api.start_in_conversation(&fresh, &loaded, &next).unwrap();
    assert_ne!(next.view.operation_id, id);
    assert_eq!(
        l.api
            .conversation_operations(&fresh, &loaded)
            .unwrap()
            .len(),
        2
    );
}
#[test]
fn same_key_cross_context_never_rebinds_and_new_key_is_busy() {
    let mut l = lab();
    let c = l.api.new_conversation(&l.caller).unwrap();
    let first = start(&l, "same", json!({"value":1}));
    let r = l.api.start_in_conversation(&l.caller, &c, &first).unwrap();
    let fresh = l.api.authenticate(&l.principal, &l.credential).unwrap();
    let other = l.api.new_conversation(&fresh).unwrap();
    let loaded = l.api.load_conversation(&fresh, c.id()).unwrap();
    let before = events(&l);
    let repeated = l.api.start_in_conversation(&fresh, &other, &first).unwrap();
    assert_eq!(r.view.operation_id, repeated.view.operation_id);
    assert!(repeated.controller.is_none());
    assert!(
        l.api
            .conversation_operations(&fresh, &other)
            .unwrap()
            .is_empty()
    );
    assert_eq!(before, events(&l));
    let new = start(&l, "other", json!({"value":1}));
    assert!(matches!(
        l.api.start_in_conversation(&fresh, &loaded, &new),
        Err(Error::Busy)
    ));
    assert_eq!(before, events(&l));
    assert!(l.api.conversation_history(&fresh, &c).is_err());
}
#[tokio::test]
async fn legitimate_item_and_byte_retention_keep_source_and_refuse_full_history() {
    for policy in [
        RetentionPolicy::new(2, 8 * 1024 * 1024).unwrap(),
        RetentionPolicy::new(1024, 800).unwrap(),
    ] {
        let mut l = lab();
        let c = l
            .api
            .new_conversation_with_retention(&l.caller, policy)
            .unwrap();
        let id = complete(&mut l, &c, "small").await;
        let before = events(&l);
        let h = l.api.conversation_history(&l.caller, &c).unwrap();
        assert!(!h.complete);
        assert!(matches!(
            h.require_complete(),
            Err(ConversationError::HistoryUnavailable)
        ));
        assert!(h.items.len() <= usize::from(policy.max_items()));
        assert!(
            h.items
                .iter()
                .map(|i| i.encoded_bytes().unwrap().len() as u64)
                .sum::<u64>()
                <= policy.max_bytes()
        );
        assert!(h.excluded_through.contains_key(&id));
        assert_eq!(before, events(&l));
        assert!(
            l.api
                .new_conversation_with_retention(&l.caller, RetentionPolicy::default())
                .is_err()
        );
        let fresh = l.api.authenticate(&l.principal, &l.credential).unwrap();
        let loaded = l.api.load_conversation(&fresh, c.id()).unwrap();
        assert!(
            !l.api
                .conversation_history(&fresh, &loaded)
                .unwrap()
                .complete
        );
    }
}
#[test]
fn old_unmarked_history_is_not_reinterpreted_and_oversized_frame_is_explicit() {
    let mut l = lab();
    let c = l.api.new_conversation(&l.caller).unwrap();
    let old = start(&l, "old", json!({}));
    let _r = l.api.start(&l.caller, &old).unwrap();
    let before = events(&l);
    assert!(matches!(
        l.api.conversation_history(&l.caller, &c),
        Err(ConversationError::HistoryUnavailable)
    ));
    assert_eq!(before, events(&l));
    let mut l = lab();
    let c = l.api.new_conversation(&l.caller).unwrap();
    let mut value = json!({"v":1,"action":"start","workflow":"canonical","revision":l.revision,"input":{"large":""},"idempotencyKey":"big"});
    let overhead = serde_json::to_vec(&value).unwrap().len();
    value["input"]["large"] =
        json!("x".repeat(acpflow::integration::request::MAX_BODY_BYTES - overhead));
    let cmd = request(value);
    let before = events(&l);
    assert!(matches!(
        l.api.start_in_conversation(&l.caller, &c, &cmd),
        Err(Error::IntegrationOutputTooLarge)
    ));
    assert_eq!(before, events(&l));
    assert!(
        l.api
            .conversation_operations(&l.caller, &c)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn cancelled_wait_cleanup_adds_no_continue_message() {
    let mut l = lab();
    let c = l.api.new_conversation(&l.caller).unwrap();
    let command = start(&l, "cancel", json!({}));
    let receipt = l
        .api
        .start_in_conversation(&l.caller, &c, &command)
        .unwrap();
    let id = receipt.view.operation_id;
    let mut live = receipt
        .controller
        .unwrap()
        .into_live(
            &l.caller,
            Arc::new(|_| Ok(())),
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        )
        .unwrap();
    assert_eq!(
        live.drive_initial().await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    live.control()
        .cancel(
            &l.caller,
            &request(json!({"v":1,"action":"cancel","operationId":id,"controllerEpoch":1})),
        )
        .unwrap();
    assert_eq!(
        live.continue_operation(
            &l.caller,
            &request(json!({"v":1,"action":"continue","operationId":id,"controllerEpoch":1}))
        )
        .await
        .unwrap()
        .status,
        FlowStatus::Cancelled
    );
    let stored = Store::open_read_only(&l.root.path().join("state.db"))
        .unwrap()
        .events(None)
        .unwrap();
    assert!(
        !stored
            .iter()
            .any(|e| e.kind == "IntegrationContinueAccepted")
    );
    let h = l.api.conversation_history(&l.caller, &c).unwrap();
    assert!(h.complete);
    assert_eq!(
        h.items
            .iter()
            .filter(|i| i.notification["update"]["sessionUpdate"] == "user_message_chunk")
            .count(),
        1
    );
}
