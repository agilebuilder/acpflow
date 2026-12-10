#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        facade::Integration, question::QuestionPolicy, question_record::AnswerOutcome,
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
fn schema() -> Value {
    json!({"type":"object","properties":{"mode":{"type":"string","enum":["short","long"]}},"required":["mode"]})
}
fn definition(root: &std::path::Path) -> LoadedDefinition {
    let value = json!({"acpflow_version":"1","flow":{"id":"questions","contract_version":"1"},"runtimes":{"r":{"command":"unused"}},"nodes":[{"id":"work","type":"agent","runtime":"r","input":{"template":"hello"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"work"},{"id":"e","from":"work","to":"end"}]});
    std::fs::write(root.join("flow.json"), serde_json::to_vec(&value).unwrap()).unwrap();
    LoadedDefinition::load(&root.join("flow.json")).unwrap()
}
fn lab() -> (
    tempfile::TempDir,
    acpflow::integration::facade::Controller,
    Store,
    String,
) {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let def = definition(root.path());
    let mut store = Store::open(&db).unwrap();
    store.enable_integration().unwrap();
    store.enable_integration_questions().unwrap();
    let mut api = Integration::setup(store).unwrap();
    let policy = QuestionPolicy::parse(
        serde_json::to_vec(
            &json!({"v":1,"nodes":{"work":{"review":{"non_secret":true,"schema":schema()}}}}),
        )
        .unwrap()
        .as_slice(),
    )
    .unwrap();
    let revision = api
        .register_interactive_workflow("question", &def, root.path(), &policy)
        .unwrap();
    let (p, c) = api.create_principal().unwrap();
    api.allow_workflow(&p, "question", &revision).unwrap();
    let caller = api.authenticate(&p, &c).unwrap();
    let request=Request::parse(serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"question","revision":revision,"input":{},"idempotencyKey":"one"})).unwrap().as_slice()).unwrap();
    let mut receipt = api.start(&caller, &request).unwrap();
    let controller = receipt.controller.take().unwrap();
    let mut store = controller.open_store().unwrap();
    let node = format!("{}:work", receipt.view.flow_id);
    store.start_node(&node, "hello").unwrap();
    // Keep the actual typed controller alive while the Store fixture is used.
    // Store does not own its process-local authority token's live lifetime.
    (root, controller, store, node)
}
#[test]
fn question_wait_answer_explicit_resume_and_once_only_handoff_survive_reopen() {
    let (root, _controller, mut store, node) = lab();
    let q = store
        .request_question(&node, "review", "logical1", "Choose mode", &schema(), &[])
        .unwrap();
    assert_eq!(
        store.flow(&q.source.binding().flow).unwrap().status,
        FlowStatus::WaitingHuman
    );
    assert!(store.consume_question(&q.request_id, &[]).is_err());
    store
        .answer_question(
            &q.request_id,
            AnswerOutcome::Accept,
            Some(json!({"mode":"short"})),
            &[],
        )
        .unwrap();
    let after_answer = store.latest_sequence().unwrap();
    store
        .answer_question(
            &q.request_id,
            AnswerOutcome::Accept,
            Some(json!({"mode":"short"})),
            &[],
        )
        .unwrap();
    assert_eq!(after_answer, store.latest_sequence().unwrap());
    assert!(
        store
            .answer_question(&q.request_id, AnswerOutcome::Decline, None, &[])
            .is_err()
    );
    assert!(store.consume_question(&q.request_id, &[]).is_err());
    store.resume_question(&q.request_id, &[]).unwrap();
    let answer = store.consume_question(&q.request_id, &[]).unwrap();
    assert_eq!(answer.data(), Some(&json!({"mode":"short"})));
    let after = store.latest_sequence().unwrap();
    store.consume_question(&q.request_id, &[]).unwrap();
    assert_eq!(after, store.latest_sequence().unwrap());
    Store::open_read_only(&root.path().join("state.db")).unwrap();
    let events = store.events(None).unwrap();
    let text = serde_json::to_string(&events).unwrap();
    assert!(!text.contains("Choose mode"));
    assert!(!text.contains("\"mode\":\"short\""));
}
#[test]
fn question_and_permission_share_pending_and_answered_slots() {
    let (_root, _controller, mut store, node) = lab();
    let q = store
        .request_question(&node, "review", "logical1", "Choose mode", &schema(), &[])
        .unwrap();
    assert!(
        store
            .request_human(&node, "permission", &json!({"title":"Write"}))
            .is_err()
    );
    store
        .answer_question(&q.request_id, AnswerOutcome::Decline, None, &[])
        .unwrap();
    assert!(
        store
            .request_human(&node, "permission", &json!({"title":"Write"}))
            .is_err()
    );
    store.resume_question(&q.request_id, &[]).unwrap();
    store.consume_question(&q.request_id, &[]).unwrap();
    let permission = store
        .request_human(&node, "permission", &json!({"title":"Write"}))
        .unwrap();
    assert!(
        store
            .request_question(&node, "review", "logical2", "Another mode", &schema(), &[])
            .is_err()
    );
    store
        .decide(&node, Some(&permission.request_id), true, "")
        .unwrap();
    assert!(
        store
            .request_question(&node, "review", "logical2", "Another mode", &schema(), &[])
            .is_err()
    );
    store
        .consume_permission(
            &store
                .human_request(&permission.request_id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
    let q2 = store
        .request_question(&node, "review", "logical2", "Another mode", &schema(), &[])
        .unwrap();
    assert_eq!(q2.generation, 2);
    assert!(
        store
            .request_question(&node, "review", "logical1", "Choose mode", &schema(), &[])
            .is_err()
    );
}
#[cfg(feature = "test-hooks")]
#[test]
fn creation_is_atomic_and_cancellation_does_not_manufacture_an_answer() {
    let (root, _controller, mut store, node) = lab();
    let before = store.latest_sequence().unwrap();
    store.before_projection(|tx|tx.execute_batch("CREATE TEMP TRIGGER reject_question BEFORE INSERT ON integration_questions BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap());
    assert!(
        store
            .request_question(&node, "review", "logical1", "Choose mode", &schema(), &[])
            .is_err()
    );
    assert_eq!(store.latest_sequence().unwrap(), before);
    let q = store
        .request_question(&node, "review", "logical1", "Choose mode", &schema(), &[])
        .unwrap();
    store
        .terminate(&q.source.binding().flow, FlowStatus::Cancelled, "operator")
        .unwrap();
    assert!(
        store
            .answer_question(
                &q.request_id,
                AnswerOutcome::Accept,
                Some(json!({"mode":"short"})),
                &[]
            )
            .is_err()
    );
    let db = rusqlite::Connection::open(root.path().join("state.db")).unwrap();
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM integration_question_answers",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    Store::open_read_only(&root.path().join("state.db")).unwrap();
}
#[test]
fn explicit_upgrade_preserves_all_old_rows_and_catalog_bytes() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let def = definition(root.path());
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let revision = api.register_workflow("old", &def, root.path()).unwrap();
    let raw = rusqlite::Connection::open(&db).unwrap();
    let original: String = raw
        .query_row("SELECT bundle FROM integration_catalog", [], |r| r.get(0))
        .unwrap();
    assert!(
        serde_json::from_str::<Value>(&original)
            .unwrap()
            .get("questions")
            .is_none()
    );
    drop(raw);
    drop(api);
    let mut store = Store::open(&db).unwrap();
    store.enable_integration_questions().unwrap();
    store.enable_integration_questions().unwrap();
    drop(store);
    let raw = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        raw.query_row::<String, _, _>("SELECT bundle FROM integration_catalog", [], |r| r.get(0))
            .unwrap(),
        original
    );
    assert_eq!(
        raw.query_row::<String, _, _>("SELECT revision FROM integration_catalog", [], |r| r.get(0))
            .unwrap(),
        revision
    );
    assert_eq!(
        raw.query_row::<i32, _, _>("PRAGMA user_version", [], |r| r.get(0))
            .unwrap(),
        11
    );
}
