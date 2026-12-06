//! Independent Windows pre-spawn responsibility checks. No helper is launched.
use super::*;
use crate::{
    agent_process::{journal, plain_custody::PlainPrepared, plain_protocol},
    event::{Event, NewEvent},
    state::FlowStatus,
};
use std::sync::atomic::Ordering;

fn preview(lab: &Lab, nonce: &str) -> PlainRequestMetadata {
    lab.api
        .plain_request_metadata(&lab.caller, &lab.operation, &lab.node, nonce)
        .unwrap()
}
fn prepare(lab: &Lab, nonce: &str) -> PlainPrepared {
    PlainPrepared::prepare(lab.api.store.database_path(), &preview(lab, nonce)).unwrap()
}
fn pending(lab: &Lab, nonce: &str) -> Value {
    lab.api.store.verify_chain().unwrap();
    let records = lab.api.store.agent_launches(&lab.root).unwrap();
    assert_eq!(records.len(), 1);
    let value = serde_json::to_value(&records[0]).unwrap();
    assert_eq!(value["nonce"], nonce);
    assert_eq!(value["purpose"], value["origin"]["purpose"]);
    assert!(value["ready"].is_null());
    assert_eq!(value["authorized"], false);
    assert!(value.get("revoked").is_none());
    assert!(value.get("closed").is_none());
    let events = lab.api.store.events(Some(&lab.root)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "AgentLaunchStarted")
            .count(),
        1
    );
    assert!(!events.iter().any(|e| matches!(
        e.kind.as_str(),
        "AgentLaunchOwned"
            | "AgentLaunchAuthorized"
            | "AgentLaunchRevoked"
            | "AgentLaunchClosed"
            | "IntegrationDriverDetached"
            | "NodeComplete"
    )));
    value
}
fn reopen(lab: &Lab, nonce: &str) {
    let store = Store::open_existing_integration(lab.api.store.database_path()).unwrap();
    store.verify_chain().unwrap();
    let records = store.agent_launches(&lab.root).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].nonce, nonce);
    assert!(records[0].ready.is_none() && !records[0].closed && !records[0].authorized);
}

#[test]
fn independent_c2_actual_preparation_fresh_started_and_historical_reopen() {
    let mut lab = fixture(true);
    let expected = preview(&lab, NONCE);
    let before = table_snapshot(&lab.api.store.connection);
    let mut prepared = PlainPrepared::prepare(lab.api.store.database_path(), &expected).unwrap();
    assert_eq!(
        before,
        table_snapshot(&lab.api.store.connection),
        "OS preparation is not a DB receipt"
    );
    let receipt = lab
        .api
        .commit_plain_prepared(&lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.nonce(), NONCE);
    assert_eq!(
        receipt.request_hash(),
        expected.wire_metadata().request_hash
    );
    let record = pending(&lab, NONCE);
    assert_eq!(record["request_hash"], receipt.request_hash());
    assert_eq!(
        record["purpose"]["definition_hash"],
        expected.wire_metadata().origin.definition_hash
    );
    assert_eq!(record["origin"]["parent_pid"], std::process::id());
    assert_eq!(record["origin"]["credential"]["platform"], "windows");
    let events = lab.api.store.events(Some(&lab.root)).unwrap();
    let bound = events
        .iter()
        .find(|e| e.kind == "IntegrationOperationBound")
        .unwrap();
    let started = events
        .iter()
        .find(|e| e.kind == "AgentLaunchStarted")
        .unwrap();
    assert!(bound.seq < started.seq);
    reopen(&lab, NONCE);
    drop(prepared);
    drop(receipt);
    reopen(&lab, NONCE);
    pending(&lab, NONCE);
}

#[test]
fn independent_c2_four_current_authority_failures_cannot_commit() {
    for case in 0..4 {
        let mut lab = fixture(true);
        let mut prepared = prepare(&lab, NONCE);
        match case {
            0 => lab.authority.live.store(false, Ordering::Release),
            1 => {
                lab.api
                    .store
                    .connection
                    .execute("UPDATE integration_principals SET enabled=0", [])
                    .unwrap();
            }
            2 => {
                lab.api
                    .store
                    .connection
                    .execute("UPDATE integration_sessions SET phase='revoked'", [])
                    .unwrap();
            }
            3 => {
                lab.api
                    .store
                    .connection
                    .execute("UPDATE integration_controllers SET epoch=2", [])
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let before = table_snapshot(&lab.api.store.connection);
        assert!(
            lab.api
                .commit_plain_prepared(&lab.caller, &mut prepared)
                .is_err(),
            "case {case}"
        );
        assert_eq!(before, table_snapshot(&lab.api.store.connection));
        assert!(lab.api.store.agent_launches(&lab.root).unwrap().is_empty());
        assert!(
            !lab.api
                .store
                .events(Some(&lab.root))
                .unwrap()
                .iter()
                .any(|e| e.kind == "AgentLaunchStarted")
        );
    }
}

#[test]
fn independent_c2_four_postcommit_revocations_do_not_corrupt_pending_history() {
    for case in 0..4 {
        let mut lab = fixture(true);
        let mut prepared = prepare(&lab, NONCE);
        let _receipt = lab
            .api
            .commit_plain_prepared(&lab.caller, &mut prepared)
            .unwrap()
            .unwrap();
        match case {
            0 => {
                lab.api
                    .store
                    .connection
                    .execute("UPDATE integration_principals SET enabled=0", [])
                    .unwrap();
            }
            1 => {
                lab.api
                    .store
                    .connection
                    .execute("UPDATE integration_sessions SET phase='revoked'", [])
                    .unwrap();
            }
            2 => {
                lab.api
                    .store
                    .connection
                    .execute("UPDATE integration_controllers SET phase='quiescing'", [])
                    .unwrap();
            }
            3 => {
                lab.api
                    .store
                    .terminate(&lab.root, FlowStatus::Cancelled, "independent_cancel")
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let before = table_snapshot(&lab.api.store.connection);
        pending(&lab, NONCE);
        reopen(&lab, NONCE);
        assert!(
            lab.api
                .commit_plain_prepared(&lab.caller, &mut prepared)
                .is_err()
        );
        assert_eq!(before, table_snapshot(&lab.api.store.connection));
        drop(prepared);
        reopen(&lab, NONCE);
    }
}

#[test]
fn independent_c2_duplicate_and_second_nonce_do_not_mint_receipts() {
    let mut lab = fixture(true);
    let mut first = prepare(&lab, NONCE);
    let second_nonce = "abcdef01-2345-6789-abcd-ef0123456789";
    let mut second = prepare(&lab, second_nonce);
    let receipt = lab
        .api
        .commit_plain_prepared(&lab.caller, &mut first)
        .unwrap()
        .unwrap();
    let before = table_snapshot(&lab.api.store.connection);
    assert!(
        lab.api
            .commit_plain_prepared(&lab.caller, &mut first)
            .is_err()
    );
    assert!(
        lab.api
            .commit_plain_prepared(&lab.caller, &mut second)
            .is_err()
    );
    reopen(&lab, NONCE);
    assert_eq!(before, table_snapshot(&lab.api.store.connection));
    assert_eq!(
        receipt.request_hash(),
        pending(&lab, NONCE)["request_hash"].as_str().unwrap()
    );
}

#[test]
fn independent_c2_simulated_lost_commit_observation_never_reconstructs_receipt() {
    let mut lab = fixture(true);
    let mut prepared = prepare(&lab, NONCE);
    journal::lose_next_commit_observation();
    assert!(matches!(
        lab.api.commit_plain_prepared(&lab.caller, &mut prepared),
        Err(Error::Storage)
    ));
    // Deterministic hook: real COMMIT succeeded but this caller got no receipt.
    // It is not an actual OS/SQLite COMMIT acknowledgement I/O-error injection.
    pending(&lab, NONCE);
    reopen(&lab, NONCE);
    let before = table_snapshot(&lab.api.store.connection);
    assert!(
        lab.api
            .commit_plain_prepared(&lab.caller, &mut prepared)
            .is_err()
    );
    assert_eq!(before, table_snapshot(&lab.api.store.connection));
    drop(prepared);
    reopen(&lab, NONCE);
}

#[test]
fn independent_c2_four_self_consistent_metadata_mismatches_do_not_write() {
    for case in 0..4 {
        let mut lab = fixture(true);
        let mut wire = preview(&lab, NONCE).wire_metadata().clone();
        match case {
            0 => wire.origin.definition_hash = "0".repeat(64),
            1 => wire.origin.controller_epoch = 2,
            2 => wire.origin.physical_node_id = format!("{}:different", lab.root),
            3 => {
                wire.original_runtime.command = "different-synthetic-runtime".into();
                wire.execution_runtime = wire.original_runtime.clone();
                wire.descriptor.runtime_sha256 = domain(
                    "plain-agent-runtime/v1",
                    &serde_json::to_value(&wire.original_runtime).unwrap(),
                );
                wire.origin.descriptor_hash = domain(
                    "plain-agent-descriptor/v1",
                    &serde_json::to_value(&wire.descriptor).unwrap(),
                );
            }
            _ => unreachable!(),
        }
        wire.request_hash = domain("plain-agent-request/v1", &{
            let mut v = serde_json::to_value(&wire).unwrap();
            v.as_object_mut().unwrap().remove("request_hash");
            v
        });
        wire.validate().unwrap();
        let metadata = PlainRequestMetadata {
            role: "worker".into(),
            wire,
        };
        let mut prepared =
            PlainPrepared::prepare(lab.api.store.database_path(), &metadata).unwrap();
        let before = table_snapshot(&lab.api.store.connection);
        assert!(
            lab.api
                .commit_plain_prepared(&lab.caller, &mut prepared)
                .is_err(),
            "case {case}"
        );
        assert_eq!(before, table_snapshot(&lab.api.store.connection));
        assert!(lab.api.store.agent_launches(&lab.root).unwrap().is_empty());
    }
}

#[test]
fn independent_c2_database_missing_authority_and_driver_lock_are_not_transferable() {
    let mut a = fixture(true);
    let b = fixture(true);
    let metadata = preview(&a, NONCE);
    let mut foreign = PlainPrepared::prepare(b.api.store.database_path(), &metadata).unwrap();
    let before_a = table_snapshot(&a.api.store.connection);
    let before_b = table_snapshot(&b.api.store.connection);
    assert!(
        a.api
            .commit_plain_prepared(&a.caller, &mut foreign)
            .is_err()
    );
    drop(foreign);
    let mut prepared = prepare(&a, NONCE);
    a.api.store.integration_context.lock().unwrap().take();
    assert!(
        a.api
            .commit_plain_prepared(&a.caller, &mut prepared)
            .is_err()
    );
    *a.api.store.integration_context.lock().unwrap() = Some(a.authority.clone());
    let held_lock = a.authority.lock.lock().unwrap().take();
    assert!(
        a.api
            .commit_plain_prepared(&a.caller, &mut prepared)
            .is_err()
    );
    *a.authority.lock.lock().unwrap() = held_lock;
    assert_eq!(before_a, table_snapshot(&a.api.store.connection));
    assert_eq!(before_b, table_snapshot(&b.api.store.connection));
    let principal = a.caller.principal.clone();
    let newer = a.api.authenticate(&principal, &a.credential).unwrap();
    let held_lock = a.authority.lock.lock().unwrap().take();
    let rebound = Arc::new(guard::Authority {
        installation: newer.installation.clone(),
        principal: newer.principal.clone(),
        session: newer.session.clone(),
        operation: a.operation.clone(),
        flow: a.root.clone(),
        epoch: 1,
        live: AtomicBool::new(true),
        tool_permissions: false,
        questions: false,
        callback_gate: Mutex::new(()),
        lock: Mutex::new(held_lock),
    });
    a.api
        .store
        .connection
        .execute(
            "UPDATE integration_controllers SET session_id=?1 WHERE operation_id=?2",
            rusqlite::params![newer.session, a.operation],
        )
        .unwrap();
    *a.api.store.integration_context.lock().unwrap() = Some(rebound);
    let rebound_before = table_snapshot(&a.api.store.connection);
    // Matching current caller/Authority/controller is insufficient: immutable
    // creation still belongs to the original session, with no attach history.
    assert!(a.api.commit_plain_prepared(&newer, &mut prepared).is_err());
    assert_eq!(rebound_before, table_snapshot(&a.api.store.connection));
    assert!(a.api.store.agent_launches(&a.root).unwrap().is_empty());
}

fn projected(new: NewEvent, previous: &Event) -> Event {
    let content_hash = new.content_hash().unwrap();
    let mut event = Event {
        seq: previous.seq + 1,
        event_id: new.event_id,
        prev_hash: previous.hash.clone(),
        hash: String::new(),
        content_hash,
        ts: previous.ts.clone(),
        flow_instance_id: new.flow_instance_id,
        node_instance_id: new.node_instance_id,
        kind: new.kind,
        payload: new.payload,
    };
    event.hash = event.calculate_hash().unwrap();
    event
}

#[test]
fn independent_c2_plain_foreign_own_authorize_revoke_wrong_close_rejected_by_replay() {
    let mut lab = fixture(true);
    let mut prepared = prepare(&lab, NONCE);
    let _receipt = lab
        .api
        .commit_plain_prepared(&lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    let record = pending(&lab, NONCE);
    let original = lab.api.store.events(Some(&lab.root)).unwrap();
    let purpose = record["purpose"].clone();
    let protocol = plain_protocol::WINDOWS_PROTOCOL;
    let ready = json!({"v":1,"protocol":protocol,"nonce":NONCE,"purpose":purpose,
        "native":{"protocol":protocol,"nonce":NONCE,"pid":u32::MAX-1,"creation":"windows:987654321",
          "container":{"platform":"windows_job","name":format!("Global\\acpflow-agent-{NONCE}")},
          "credential":record["origin"]["credential"]}});
    plain_protocol::PlainReady::parse(&serde_json::to_vec(&ready).unwrap()).unwrap();
    // C3 permits correctly bound Own/Close history. Keep this a negative
    // metadata oracle; synthetic replay never proves native acceptance.
    let mut foreign_ready = ready.clone();
    foreign_ready["purpose"]["controller_epoch"] = json!(2);
    plain_protocol::PlainReady::parse(&serde_json::to_vec(&foreign_ready).unwrap()).unwrap();
    let before = table_snapshot(&lab.api.store.connection);
    for (kind, action) in [
        (
            "AgentLaunchOwned",
            json!({"action":"own","nonce":NONCE,"ready":{"plain_v1":foreign_ready}}),
        ),
        (
            "AgentLaunchAuthorized",
            json!({"action":"authorize","nonce":NONCE}),
        ),
        (
            "AgentLaunchRevoked",
            json!({"action":"revoke","nonce":NONCE}),
        ),
        (
            "AgentLaunchClosed",
            json!({"action":"close","nonce":NONCE,"ready_hash":"0".repeat(64),"callbacks":"scope"}),
        ),
    ] {
        let mut forged = original.clone();
        let new = NewEvent {
            event_id: format!("agent:{NONCE}:{kind}"),
            flow_instance_id: lab.root.clone(),
            node_instance_id: Some(lab.node.clone()),
            kind: kind.into(),
            payload: json!({"agent_control":action}),
        };
        forged.push(projected(new, forged.last().unwrap()));
        assert!(
            journal::verify_events(&lab.api.store.connection, &forged).is_err(),
            "{kind}"
        );
        assert_eq!(before, table_snapshot(&lab.api.store.connection));
    }
    assert!(
        lab.api
            .store
            .authorize_agent_launch(&lab.root, NONCE)
            .is_err()
    );
    assert_eq!(before, table_snapshot(&lab.api.store.connection));
    reopen(&lab, NONCE);
}
