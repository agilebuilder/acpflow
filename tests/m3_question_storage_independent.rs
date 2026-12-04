#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    event,
    integration::{
        facade::{Controller, Integration},
        question::QuestionPolicy,
        question_record::AnswerOutcome,
        request::Request,
    },
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::Store,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
fn schema() -> Value {
    json!({"type":"object","properties":{"layout":{"type":"string","enum":["short","full"]},"copies":{"type":"integer","minimum":1,"maximum":3}},"required":["layout"]})
}
fn policy() -> QuestionPolicy {
    QuestionPolicy::parse(
        &serde_json::to_vec(
            &json!({"v":1,"nodes":{"worker":{"layout":{"non_secret":true,"schema":schema()}}}}),
        )
        .unwrap(),
    )
    .unwrap()
}
fn definition(root: &Path, approval: bool) -> LoadedDefinition {
    let mut nodes = vec![
        json!({"id":"worker","type":"agent","runtime":"test_runtime","input":{"template":"independent storage input"},"output_contract":{"structured":"none"}}),
    ];
    let mut edges = vec![
        json!({"id":"entry","from":"start","to":"worker"}),
        json!({"id":"finish","from":"worker","to":"end"}),
    ];
    if approval {
        nodes.insert(0,json!({"id":"review","type":"approval","title":"Review data","input":{"template":"review input"},"approve_edge":"accept","reject_edge":"deny"}));
        edges[0]["to"] = json!("review");
        edges.push(json!({"id":"accept","from":"review","to":"worker"}));
        edges.push(json!({"id":"deny","from":"review","to":"end"}));
    }
    let path = root.join("independent-flow.json");
    std::fs::write(&path,serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"independent_questions","contract_version":"1"},"runtimes":{"test_runtime":{"command":std::env::current_exe().unwrap()}},"nodes":nodes,"edges":edges})).unwrap()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
struct Lab {
    _root: tempfile::TempDir,
    db: PathBuf,
    api: Integration,
    principal: String,
    controller: Controller,
    store: Store,
    flow: String,
    node: String,
}
impl Lab {
    fn new(approval: bool) -> Self {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("state.sqlite");
        let loaded = definition(root.path(), approval);
        let mut store = Store::open(&db).unwrap();
        store.enable_integration().unwrap();
        store.enable_integration_questions().unwrap();
        let mut api = Integration::setup(store).unwrap();
        let revision = api
            .register_interactive_workflow("declared", &loaded, root.path(), &policy())
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "declared", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let request=Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"declared","revision":revision,"input":{"task":"independent"},"idempotencyKey":"independent-start"})).unwrap()).unwrap();
        let receipt = api.start(&caller, &request).unwrap();
        let flow = receipt.view.flow_id;
        let controller = receipt.controller.unwrap();
        let mut store = controller.open_store().unwrap();
        let node = store.flow(&flow).unwrap().current_node_ids[0].clone();
        store.start_node(&node, "independent input").unwrap();
        Self {
            _root: root,
            db,
            api,
            principal,
            controller,
            store,
            flow,
            node,
        }
    }
    fn ask(&mut self, logical: &str) -> String {
        self.store
            .request_question(
                &self.node,
                "layout",
                logical,
                "Choose layout for this report.",
                &schema(),
                &[],
            )
            .unwrap()
            .request_id
    }
    fn accept(&mut self, id: &str) {
        self.store
            .answer_question(
                id,
                AnswerOutcome::Accept,
                Some(json!({"layout":"short","copies":2})),
                &[],
            )
            .unwrap();
    }
    fn consume(&mut self, id: &str) {
        self.store.resume_question(id, &[]).unwrap();
        let a = self.store.consume_question(id, &[]).unwrap();
        assert_eq!(a.outcome(), AnswerOutcome::Accept);
        assert_eq!(a.data(), Some(&json!({"layout":"short","copies":2})));
    }
    fn count(&self, t: &str) -> i64 {
        Connection::open(&self.db)
            .unwrap()
            .query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
            .unwrap()
    }
    fn seq(&self) -> i64 {
        self.store.latest_sequence().unwrap()
    }
}
fn finished(s: &Store, id: &str) -> Envelope {
    let n = s.node(id).unwrap();
    Envelope::normalize(
        EnvelopeMeta {
            node_id: n.node_id,
            attempt: n.attempt,
            events_ref: format!(
                "eventlog://{}/{id}:{}:NodeComplete",
                n.flow_instance_id, n.attempt
            ),
            started_at: n.started_at.unwrap(),
            finished_at: event::timestamp(),
        },
        "independent final".into(),
        StopReason::EndTurn,
        Usage::default(),
        None,
    )
    .unwrap()
}
fn historical(db: &Path) -> Value {
    let c = Connection::open(db).unwrap();
    let read = |query: &str| -> Vec<Vec<String>> {
        let mut q = c.prepare(query).unwrap();
        let n = q.column_count();
        q.query_map([], |r| {
            (0..n)
                .map(|i| r.get::<_, String>(i))
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    };
    json!({"events":read("SELECT CAST(seq AS TEXT),event_id,prev_hash,hash,content_hash,ts,flow_instance_id,COALESCE(node_instance_id,''),kind,payload FROM event_log ORDER BY seq"),"frozen":read("SELECT id,definition_snapshot,input,workspace FROM flow_instances ORDER BY id"),"catalog":read("SELECT workflow_id,revision,bundle FROM integration_catalog ORDER BY workflow_id,revision")})
}
fn corrupt(db: &Path, table: &str, sql: &str) {
    // Fault fixture only: restore exact DDL. No malicious same-OS-owner protection claim.
    let c = Connection::open(db).unwrap();
    let triggers: Vec<(String, String)> = {
        let mut q=c.prepare("SELECT name,sql FROM sqlite_master WHERE type='trigger' AND tbl_name=?1 ORDER BY name").unwrap();
        q.query_map([table], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    for (name, _) in &triggers {
        c.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
    }
    c.execute_batch(sql).unwrap();
    for (_, ddl) in &triggers {
        c.execute_batch(ddl).unwrap();
    }
    c.execute_batch("COMMIT").unwrap();
}

#[test]
fn independent_schema11_is_explicit_and_preserves_all_original_columns() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("old.sqlite");
    let loaded = definition(root.path(), false);
    let mut s = Store::open(&db).unwrap();
    assert_eq!(
        Connection::open(&db)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0))
            .unwrap(),
        9
    );
    assert!(s.enable_integration_questions().is_err());
    s.create_flow(
        "legacy_before_integration",
        &loaded,
        &json!({"original":"payload"}),
        root.path(),
    )
    .unwrap();
    let mut api = Integration::setup(s).unwrap();
    api.register_permission_workflow("old_profile", &loaded, root.path())
        .unwrap();
    assert!(
        api.register_interactive_workflow("not_enabled", &loaded, root.path(), &policy())
            .is_err()
    );
    drop(api);
    let before = historical(&db);
    let mut s = Store::open(&db).unwrap();
    s.enable_integration_questions().unwrap();
    s.enable_integration_questions().unwrap();
    s.enable_integration().unwrap();
    assert_eq!(historical(&db), before);
    let c = Connection::open(&db).unwrap();
    assert_eq!(
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0))
            .unwrap(),
        11
    );
    let bundle: String = c
        .query_row(
            "SELECT bundle FROM integration_catalog WHERE workflow_id='old_profile'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        serde_json::from_str::<Value>(&bundle)
            .unwrap()
            .get("questions")
            .is_none()
    );
    let mut ro = Store::open_read_only(&db).unwrap();
    assert!(ro.enable_integration_questions().is_err());
    acpflow::recovery::scan(&s).unwrap();
}

#[test]
fn independent_answer_requires_explicit_resume_and_handoff_before_completion() {
    let mut l = Lab::new(false);
    let id = l.ask("first");
    let seq = l.seq();
    acpflow::recovery::scan(&l.store).unwrap();
    assert_eq!(
        l.store.flow(&l.flow).unwrap().status,
        FlowStatus::WaitingHuman
    );
    assert_eq!(
        l.store.node(&l.node).unwrap().status,
        NodeStatus::AwaitingHuman
    );
    assert_eq!(l.ask("first"), id);
    assert_eq!(l.seq(), seq);
    assert!(
        l.store
            .request_question(
                &l.node,
                "layout",
                "first",
                "Changed message.",
                &schema(),
                &[]
            )
            .is_err()
    );
    l.accept(&id);
    acpflow::recovery::scan(&l.store).unwrap();
    let seq = l.seq();
    l.accept(&id);
    assert_eq!(l.seq(), seq);
    assert!(
        l.store
            .answer_question(&id, AnswerOutcome::Decline, None, &[])
            .is_err()
    );
    assert!(l.store.consume_question(&id, &[]).is_err());
    let output = finished(&l.store, &l.node);
    assert!(l.store.complete_node(&l.node, &output).is_err());
    assert_eq!(l.seq(), seq);
    l.store.resume_question(&id, &[]).unwrap();
    assert!(l.store.complete_node(&l.node, &output).is_err());
    l.store.consume_question(&id, &[]).unwrap();
    let seq = l.seq();
    assert_eq!(
        l.store.consume_question(&id, &[]).unwrap().data(),
        Some(&json!({"layout":"short","copies":2}))
    );
    assert_eq!(l.seq(), seq);
    assert_eq!(l.count("integration_question_answers"), 1);
    assert_eq!(l.count("integration_interaction_slots"), 0);
    l.store.complete_node(&l.node, &output).unwrap();
    acpflow::recovery::scan(&l.store).unwrap();
}

#[test]
fn independent_question_permission_exclusion_and_exact_consumption_both_orders() {
    let mut l = Lab::new(false);
    let id = l.ask("first");
    let details = json!({"operation":"write","path":"report.txt"});
    let seq = l.seq();
    assert!(
        l.store
            .request_human(&l.node, "permission", &details)
            .is_err()
    );
    assert_eq!(l.seq(), seq);
    l.accept(&id);
    let seq = l.seq();
    assert!(
        l.store
            .request_human(&l.node, "permission", &details)
            .is_err()
    );
    assert_eq!(l.seq(), seq);
    assert_eq!(l.count("human_requests"), 0);
    l.consume(&id);
    let p = l
        .store
        .request_human(&l.node, "permission", &details)
        .unwrap();
    let seq = l.seq();
    assert!(
        l.store
            .request_question(
                &l.node,
                "layout",
                "second",
                "Choose layout for this report.",
                &schema(),
                &[]
            )
            .is_err()
    );
    assert_eq!(l.seq(), seq);
    l.store
        .decide(&l.node, Some(&p.request_id), true, "")
        .unwrap();
    let p = l.store.human_request(&p.request_id).unwrap().unwrap();
    let seq = l.seq();
    assert!(
        l.store
            .request_human(
                &l.node,
                "permission",
                &json!({"operation":"write","path":"different.txt"})
            )
            .is_err()
    );
    assert_eq!(
        l.store
            .human_request(&p.request_id)
            .unwrap()
            .unwrap()
            .status,
        "decided"
    );
    assert_eq!(l.seq(), seq);
    l.store.resume_human(&p).unwrap();
    assert!(
        l.store
            .request_question(
                &l.node,
                "layout",
                "second",
                "Choose layout for this report.",
                &schema(),
                &[]
            )
            .is_err()
    );
    assert!(l.store.consume_question(&id, &[]).is_err());
    l.store.consume_permission(&p).unwrap();
    let second = l
        .store
        .request_question(
            &l.node,
            "layout",
            "second",
            "Choose layout for this report.",
            &schema(),
            &[],
        )
        .unwrap();
    assert_eq!(second.generation, 2);
    assert!(l.store.consume_question(&id, &[]).is_err());
    acpflow::recovery::scan(&l.store).unwrap();
}

#[test]
fn independent_approval_slot_is_retained_until_human_resume() {
    let mut l = Lab::new(true);
    let input = l.store.node(&l.node).unwrap().input_snapshot;
    let r = l
        .store
        .request_human(&l.node, "approval", &json!({"body":input}))
        .unwrap();
    assert_eq!(l.count("integration_interaction_slots"), 1);
    l.store
        .decide(&l.node, Some(&r.request_id), false, "reviewed")
        .unwrap();
    let r = l.store.human_request(&r.request_id).unwrap().unwrap();
    let n = l.store.node(&l.node).unwrap();
    let mut output = Envelope::normalize(
        EnvelopeMeta {
            node_id: n.node_id,
            attempt: n.attempt,
            events_ref: format!("eventlog://{}/{}:1:NodeComplete", l.flow, l.node),
            started_at: n.started_at.unwrap(),
            finished_at: event::timestamp(),
        },
        String::new(),
        StopReason::EndTurn,
        Usage {
            input_tokens: Some(0),
            output_tokens: Some(0),
            cache_read_tokens: Some(0),
            cache_write_tokens: Some(0),
        },
        None,
    )
    .unwrap();
    output.structured = json!({"decision":"rejected","approved":false,"request_id":r.request_id});
    output.structured_provenance = Some("human_input".into());
    assert!(l.store.complete_node(&l.node, &output).is_err());
    l.store.resume_human(&r).unwrap();
    assert_eq!(l.count("integration_interaction_slots"), 0);
    l.store.complete_node(&l.node, &output).unwrap();
    acpflow::recovery::scan(&l.store).unwrap();
}

#[test]
fn independent_cancel_and_failure_invalidate_without_rewriting_committed_answer() {
    for first in [false, true] {
        let mut l = Lab::new(false);
        let id = l.ask("cancel_case");
        if first {
            l.accept(&id);
        }
        let read = || -> Vec<(Vec<u8>, String, String)> {
            let c = Connection::open(&l.db).unwrap();
            let mut q=c.prepare("SELECT answer_key,answer_json,answer_commitment FROM integration_question_answers").unwrap();
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let saved = read();
        l.store
            .terminate(&l.flow, FlowStatus::Cancelled, "independent cancel")
            .unwrap();
        let seq = l.seq();
        if first {
            l.accept(&id);
        } else {
            assert!(
                l.store
                    .answer_question(
                        &id,
                        AnswerOutcome::Accept,
                        Some(json!({"layout":"short","copies":2})),
                        &[]
                    )
                    .is_err()
            );
        }
        assert!(l.store.consume_question(&id, &[]).is_err());
        assert_eq!(l.seq(), seq);
        assert_eq!(l.store.flow(&l.flow).unwrap().status, FlowStatus::Cancelled);
        assert_eq!(l.count("integration_interaction_slots"), 0);
        let c = Connection::open(&l.db).unwrap();
        let mut q = c
            .prepare(
                "SELECT answer_key,answer_json,answer_commitment FROM integration_question_answers",
            )
            .unwrap();
        let after: Vec<(Vec<u8>, String, String)> = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(saved, after);
        assert_eq!(
            c.query_row(
                "SELECT status FROM integration_questions WHERE request_id=?1",
                [&id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "invalidated"
        );
        acpflow::recovery::scan(&l.store).unwrap();
    }
    let mut l = Lab::new(false);
    let id = l.ask("failure");
    l.accept(&id);
    l.store
        .fail_node(&l.node, ErrorClass::Permanent, "independent_failure")
        .unwrap();
    assert_eq!(l.count("integration_interaction_slots"), 0);
    assert!(l.store.consume_question(&id, &[]).is_err());
    Store::open_read_only(&l.db).unwrap();
}

#[test]
fn independent_sensitive_invalid_inputs_never_create_control_facts() {
    let mut l = Lab::new(false);
    let seq = l.seq();
    assert!(
        l.store
            .request_question(
                &l.node,
                "layout",
                "privacy",
                "Do not persist this marker.",
                &schema(),
                &["marker".into()]
            )
            .is_err()
    );
    assert!(
        l.store
            .request_question(
                &l.node,
                "unknown",
                "privacy",
                "Choose layout for this report.",
                &schema(),
                &[]
            )
            .is_err()
    );
    assert_eq!(l.seq(), seq);
    assert_eq!(l.count("integration_questions"), 0);
    let id = l.ask("valid");
    let seq = l.seq();
    for data in [
        json!({"layout":"unsupported"}),
        json!({"layout":"short","copies":4}),
        json!({"layout":"short","extra":true}),
    ] {
        assert!(
            l.store
                .answer_question(&id, AnswerOutcome::Accept, Some(data), &[])
                .is_err()
        );
    }
    assert!(
        l.store
            .answer_question(
                &id,
                AnswerOutcome::Accept,
                Some(json!({"layout":"short"})),
                &["short".into()]
            )
            .is_err()
    );
    assert_eq!(l.seq(), seq);
    assert_eq!(l.count("integration_question_answers"), 0);
    assert_eq!(
        l.store.flow(&l.flow).unwrap().status,
        FlowStatus::WaitingHuman
    );
    for e in l
        .store
        .events(Some(&l.flow))
        .unwrap()
        .iter()
        .filter(|e| e.kind.starts_with("Question"))
    {
        let text = serde_json::to_string(&e.payload).unwrap();
        assert!(
            !text.contains("Choose layout")
                && !text.contains("properties")
                && !text.contains("short")
        );
        assert!(e.payload.get("record_commitment").is_some());
    }
    for outcome in [AnswerOutcome::Decline, AnswerOutcome::Cancel] {
        let mut other = Lab::new(false);
        let id = other.ask("explicit_outcome");
        other
            .store
            .answer_question(&id, outcome, None, &[])
            .unwrap();
        other.store.resume_question(&id, &[]).unwrap();
        let answer = other.store.consume_question(&id, &[]).unwrap();
        assert_eq!(answer.outcome(), outcome);
        assert!(answer.data().is_none());
        assert_eq!(
            other.store.flow(&other.flow).unwrap().status,
            FlowStatus::Running
        );
        acpflow::recovery::scan(&other.store).unwrap();
    }
}

#[test]
fn independent_existing_store_revalidates_corrupt_associations_on_duplicate_reads() {
    for target in [
        "answer_seq",
        "source_tag",
        "source_key",
        "answer_key",
        "answer_missing",
        "question_status",
        "missing_slot",
    ] {
        let mut l = Lab::new(false);
        let id = l.ask("corrupt");
        l.accept(&id);
        if target != "missing_slot" {
            l.consume(&id);
        }
        match target {
            "answer_seq" => corrupt(
                &l.db,
                "integration_question_answers",
                "UPDATE integration_question_answers SET answered_seq=(SELECT requested_seq FROM integration_questions)",
            ),
            "source_tag" => corrupt(
                &l.db,
                "integration_questions",
                "UPDATE integration_questions SET source_commitment=printf('%064d',0)",
            ),
            "source_key" => corrupt(
                &l.db,
                "integration_questions",
                "UPDATE integration_questions SET source_key=zeroblob(32)",
            ),
            "answer_key" => corrupt(
                &l.db,
                "integration_question_answers",
                "UPDATE integration_question_answers SET answer_key=zeroblob(32)",
            ),
            "answer_missing" => corrupt(
                &l.db,
                "integration_question_answers",
                "DELETE FROM integration_question_answers",
            ),
            "question_status" => corrupt(
                &l.db,
                "integration_questions",
                "UPDATE integration_questions SET status='pending'",
            ),
            _ => corrupt(
                &l.db,
                "integration_interaction_slots",
                "DELETE FROM integration_interaction_slots",
            ),
        }
        assert!(
            l.store.consume_question(&id, &[]).is_err(),
            "existing consumed read: {target}"
        );
        assert!(
            l.store
                .request_question(
                    &l.node,
                    "layout",
                    "corrupt",
                    "Choose layout for this report.",
                    &schema(),
                    &[]
                )
                .is_err(),
            "existing source read: {target}"
        );
        assert!(
            l.store
                .answer_question(
                    &id,
                    AnswerOutcome::Accept,
                    Some(json!({"layout":"short","copies":2})),
                    &[]
                )
                .is_err(),
            "existing receipt: {target}"
        );
        assert!(Store::open_read_only(&l.db).is_err(), "recovery: {target}");
    }
}

#[test]
fn independent_reopened_store_and_revoked_principal_do_not_inherit_authority() {
    let mut l = Lab::new(false);
    let id = l.ask("authority");
    let mut other = Store::open(&l.db).unwrap();
    assert!(
        other
            .answer_question(&id, AnswerOutcome::Decline, None, &[])
            .is_err()
    );
    assert!(
        other
            .request_question(
                &l.node,
                "layout",
                "authority",
                "Choose layout for this report.",
                &schema(),
                &[]
            )
            .is_err()
    );
    l.api.revoke_principal(&l.principal).unwrap();
    let seq = l.seq();
    assert!(
        l.store
            .answer_question(&id, AnswerOutcome::Decline, None, &[])
            .is_err()
    );
    assert!(l.store.resume_question(&id, &[]).is_err());
    assert_eq!(l.seq(), seq);
    assert!(l.controller.open_store().is_err());
    assert_eq!(
        l.store.flow(&l.flow).unwrap().status,
        FlowStatus::WaitingHuman
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_projection_failure_rolls_back_event_private_row_slot_and_pause() {
    let mut l = Lab::new(false);
    let seq = l.seq();
    l.store.before_projection(|tx|{tx.execute_batch("CREATE TEMP TRIGGER independent_question_fault BEFORE INSERT ON integration_questions BEGIN SELECT RAISE(ABORT,'independent projection fault'); END").unwrap();});
    assert!(
        l.store
            .request_question(
                &l.node,
                "layout",
                "rollback",
                "Choose layout for this report.",
                &schema(),
                &[]
            )
            .is_err()
    );
    assert_eq!(l.seq(), seq);
    assert_eq!(l.count("integration_questions"), 0);
    assert_eq!(l.count("integration_interaction_slots"), 0);
    assert_eq!(l.store.node(&l.node).unwrap().status, NodeStatus::Running);
    assert_eq!(l.store.flow(&l.flow).unwrap().status, FlowStatus::Running);
    let id = l.ask("rollback");
    let seq = l.seq();
    l.store.before_projection(|tx|{tx.execute_batch("CREATE TEMP TRIGGER independent_answer_fault BEFORE INSERT ON integration_question_answers BEGIN SELECT RAISE(ABORT,'independent answer fault'); END").unwrap();});
    assert!(
        l.store
            .answer_question(
                &id,
                AnswerOutcome::Accept,
                Some(json!({"layout":"short"})),
                &[]
            )
            .is_err()
    );
    assert_eq!(l.seq(), seq);
    assert_eq!(l.count("integration_question_answers"), 0);
    assert_eq!(
        l.store.node(&l.node).unwrap().status,
        NodeStatus::AwaitingHuman
    );
    assert_eq!(
        l.store.flow(&l.flow).unwrap().status,
        FlowStatus::WaitingHuman
    );
    l.accept(&id);
    l.consume(&id);
    acpflow::recovery::scan(&l.store).unwrap();
}
