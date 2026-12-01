//! Independent Store contract probes. No real worker or OS recovery claim.
use super::*;
use crate::{code::CodeError, definition::LoadedDefinition, state::FlowStatus};

const FIXED_NONCE: &str = "83a216e43c7049d9a2ab5a6ed5d5922c";
struct Fixture {
    store: Store,
    _directory: tempfile::TempDir,
    _guard: super::super::lifetime::Guard,
    node: String,
    slices: Vec<Slice>,
}
impl Fixture {
    fn new(limit: u64) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let flow = directory.path().join("flow.yaml");
        std::fs::write(&flow, format!(
            "acpflow_version: '1'\nruntimes: {{}}\nflow: {{id: batch-audit, contract_version: '1'}}\nnodes:\n  - id: calc\n    type: code\n    input: {{source: flow.input}}\n    code: 'return 17;'\n    limits: {{timeout_ms: {limit}}}\nedges:\n  - {{id: enter, from: start, to: calc}}\n  - {{id: finish, from: calc, to: end}}\n"
        )).unwrap();
        let definition = LoadedDefinition::load(&flow).unwrap();
        let code = match &definition.definition.nodes[0] {
            Node::Code(code) => code,
            _ => panic!("independent fixture must be code"),
        };
        let frozen = super::super::frozen::FrozenInputs::prepare(
            code,
            json!({"number": 17}),
            directory.path(),
            &super::super::DenySecrets,
        );
        assert!(frozen.preparation_error.is_none());
        let mut store = Store::open(&directory.path().join("state.db")).unwrap();
        store
            .create_flow(
                "audit",
                &definition,
                &json!({"number":17}),
                directory.path(),
            )
            .unwrap();
        let node = "audit:calc".to_owned();
        store
            .start_node(&node, &event::encode(&frozen).unwrap())
            .unwrap();
        store.initialize_code(&node).unwrap();
        let path = store.code_lifetime_path(FIXED_NONCE).unwrap();
        let guard = super::super::lifetime::create(&path).unwrap();
        let slices = store
            .start_code_episode(&node, FIXED_NONCE, guard.identity.clone())
            .unwrap();
        store.register_consumer("independent", 1).unwrap();
        Self {
            store,
            _directory: directory,
            _guard: guard,
            node,
            slices,
        }
    }
    fn snapshot(&self) -> (Ledger, i64, String, i64) {
        (
            self.store.code_ledger(&self.node).unwrap().unwrap(),
            self.store.latest_sequence().unwrap(),
            event::encode(&self.store.events(None).unwrap()).unwrap(),
            self.store
                .connection
                .query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))
                .unwrap(),
        )
    }
    fn advance_one(&mut self) -> Slice {
        self.store
            .renew_code_window(&self.node, FIXED_NONCE, &self.slices[..1])
            .unwrap()
            .unwrap()
            .unwrap()
    }
}

#[test]
fn atomic_window_keeps_two_original_events_and_every_projection_anchor() {
    let mut f = Fixture::new(1000);
    let before = f.snapshot();
    assert_eq!(
        f.store
            .connection
            .query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    #[cfg(feature = "test-hooks")]
    let trace = super::super::diagnostics::Trace::new(256).unwrap();
    #[cfg(feature = "test-hooks")]
    let span = trace.span(super::super::diagnostics::Operation::Reserve);
    #[cfg(feature = "test-hooks")]
    let scope = span.scope();
    let next = f.advance_one();
    #[cfg(feature = "test-hooks")]
    drop(scope);
    #[cfg(feature = "test-hooks")]
    {
        let snap = trace.snapshot();
        assert_eq!(snap.dropped, 0);
        assert_eq!(snap.pending, 0);
        assert_eq!(snap.records.iter().filter(|r| r.point == 9).count(), 1);
        assert_eq!(
            snap.records
                .iter()
                .filter(|r| r.point == 12 && r.a == 1)
                .count(),
            1
        );
    }
    assert_eq!(next.seq, 3);
    assert_eq!(next.milliseconds, 25);
    assert_eq!(next.nonce, FIXED_NONCE);
    let after = f.snapshot();
    let new = f.store.events_after(before.1).unwrap();
    assert_eq!(
        new.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
        ["CodeSliceSettled", "CodeSliceReserved"]
    );
    assert_eq!(after.0.spent_ms, 25);
    assert_eq!(
        after.0.reserved.iter().map(|s| s.milliseconds).sum::<u64>(),
        50
    );
    assert_eq!(after.0.episode.as_ref().unwrap().granted_ms, 75);
    let consumers: i64 = f
        .store
        .connection
        .query_row(
            "SELECT count(*) FROM outbox_consumers WHERE enabled=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after.3 - before.3, 2 * consumers);
    for change in &new {
        let references: i64 = f
            .store
            .connection
            .query_row(
                "SELECT count(*) FROM outbox WHERE event_id=?1",
                [&change.event_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(references, consumers);
    }
    let mut expected = before.0.clone();
    // Independent literal states, not Action::apply or Ledger::settle/reserve.
    expected.spent_ms = 25;
    expected.reserved.remove(0);
    let control0 = &new[0].payload["code_control"];
    assert_eq!(
        control0["before_hash"],
        event::digest(event::encode(&before.0).unwrap().as_bytes())
    );
    assert_eq!(
        control0["after_hash"],
        event::digest(event::encode(&expected).unwrap().as_bytes())
    );
    expected.reserved.push(Slice {
        seq: 3,
        nonce: FIXED_NONCE.into(),
        milliseconds: 25,
    });
    expected.next_seq = 4;
    expected.episode.as_mut().unwrap().granted_ms = 75;
    assert_eq!(
        new[1].payload["code_control"]["before_hash"],
        control0["after_hash"]
    );
    assert_eq!(
        new[1].payload["code_control"]["after_hash"],
        event::digest(event::encode(&expected).unwrap().as_bytes())
    );
    assert_eq!(after.0, expected);
    let rev0 = control0["revision"].as_u64().unwrap();
    assert_eq!(new[1].payload["code_control"]["revision"], rev0 + 1);
    let (rev, last): (i64, i64) = f
        .store
        .connection
        .query_row("SELECT revision,last_event_seq FROM code_runs", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(u64::try_from(rev).unwrap(), rev0 + 1);
    assert_eq!(last, new[1].seq);
    f.store.verify_chain().unwrap();
    verify(&f.store, "audit", &f.store.events(Some("audit")).unwrap()).unwrap();
}

#[test]
fn rejected_sql_append_and_second_projection_write_rollback_the_entire_batch() {
    for location in [0, 1] {
        let mut f = Fixture::new(1000);
        let before = f.snapshot();
        let trigger = if location == 0 {
            "CREATE TRIGGER independent_abort BEFORE INSERT ON event_log WHEN NEW.kind='CodeSliceReserved' BEGIN SELECT RAISE(ABORT,'batch_probe'); END".to_owned()
        } else {
            let revision: i64 = f
                .store
                .connection
                .query_row("SELECT revision FROM code_runs", [], |r| r.get(0))
                .unwrap();
            format!(
                "CREATE TRIGGER independent_abort BEFORE UPDATE ON code_runs WHEN NEW.revision={} BEGIN SELECT RAISE(ABORT,'batch_probe'); END",
                revision + 2
            )
        };
        f.store.connection.execute_batch(&trigger).unwrap();
        assert!(matches!(
            f.store
                .renew_code_window(&f.node, FIXED_NONCE, &f.slices[..1]),
            Err(Error::Storage)
        ));
        assert_eq!(f.snapshot(), before);
        f.store
            .connection
            .execute_batch("DROP TRIGGER independent_abort")
            .unwrap();
        assert_eq!(f.advance_one().seq, 3);
        assert_eq!(f.store.events_after(before.1).unwrap().len(), 2);
    }
}

#[test]
fn stale_prefix_wrong_amount_wrong_nonce_and_other_node_cannot_change_credit() {
    for mutation in 0..5 {
        let mut f = Fixture::new(1000);
        let before = f.snapshot();
        let mut prefix = vec![f.slices[0].clone()];
        let nonce = if mutation == 0 {
            "5a2b7d4ce9704a46a37719036d8a5499"
        } else {
            FIXED_NONCE
        };
        if mutation == 1 {
            prefix[0].milliseconds = 24;
        }
        if mutation == 2 {
            prefix[0] = f.slices[1].clone();
        }
        if mutation == 3 {
            prefix.reverse();
            prefix.push(f.slices[0].clone());
        }
        let id = if mutation == 4 {
            "audit:absent"
        } else {
            &f.node
        };
        assert!(f.store.renew_code_window(id, nonce, &prefix).is_err());
        assert_eq!(f.snapshot(), before);
    }
    let mut f = Fixture::new(1000);
    let old = f.slices[..1].to_vec();
    f.advance_one();
    let before = f.snapshot();
    assert!(
        f.store
            .renew_code_window(&f.node, FIXED_NONCE, &old)
            .is_err()
    );
    assert_eq!(f.snapshot(), before);
}

#[test]
fn cancellation_before_window_is_typed_and_cancellation_after_batch_wins_close() {
    for cancel_before in [true, false] {
        let mut f = Fixture::new(1000);
        if cancel_before {
            f.store
                .terminate("audit", FlowStatus::Cancelled, "independent_cancel")
                .unwrap();
        }
        let before = f.snapshot();
        let result = f
            .store
            .renew_code_window(&f.node, FIXED_NONCE, &f.slices[..1]);
        if cancel_before {
            assert_eq!(result.unwrap(), Err(CodeError::Cancelled));
            assert_eq!(f.snapshot(), before);
        } else {
            assert!(result.unwrap().unwrap().is_some());
            f.store
                .terminate("audit", FlowStatus::Cancelled, "independent_cancel")
                .unwrap();
        }
        // This fixture has never created a worker: there is no OS process to reap.
        assert_eq!(
            f.store
                .close_code_episode(&f.node, FIXED_NONCE, 35, Ok(json!(17)))
                .unwrap(),
            Err(CodeError::Cancelled)
        );
        let end = f.store.code_ledger(&f.node).unwrap().unwrap();
        assert_eq!(end.spent_ms, 35);
        assert!(end.sealed);
        assert!(end.reserved.is_empty());
        assert_eq!(f.store.node(&f.node).unwrap().status, NodeStatus::Cancelled);
        assert_eq!(
            f.store
                .events(Some("audit"))
                .unwrap()
                .iter()
                .filter(|e| e.kind == "NodeComplete")
                .count(),
            0
        );
    }
}

#[test]
fn committed_unsent_batch_is_consumed_from_real_durable_state_on_recovery() {
    let mut f = Fixture::new(1000);
    f.advance_one();
    let before = f.store.code_ledger(&f.node).unwrap().unwrap();
    assert_eq!(before.episode.as_ref().unwrap().granted_ms, 75);
    assert!(matches!(
        f.store.recover_code_episode(&f.node).unwrap(),
        Err(CodeError::LeaseLost)
    ));
    let recovered = f.store.code_ledger(&f.node).unwrap().unwrap();
    assert_eq!(recovered.spent_ms, 75);
    assert_eq!(recovered.available().unwrap(), 925);
    assert!(recovered.episode.is_none());
    assert!(recovered.reserved.is_empty());
    verify(&f.store, "audit", &f.store.events(Some("audit")).unwrap()).unwrap();
}

#[test]
fn remaining_credit_and_noop_window_never_exceed_two_original_slices() {
    for limit in [1, 24, 25, 26, 49, 50, 51, 74, 75, 76, 1000, 60000] {
        let mut f = Fixture::new(limit);
        let before = f.snapshot();
        let result = f
            .store
            .renew_code_window(&f.node, FIXED_NONCE, &[])
            .unwrap()
            .unwrap();
        assert!(result.is_none());
        assert_eq!(f.snapshot(), before);
        let result = f
            .store
            .renew_code_window(&f.node, FIXED_NONCE, &f.slices[..1])
            .unwrap()
            .unwrap();
        let l = f.store.code_ledger(&f.node).unwrap().unwrap();
        assert_eq!(l.spent_ms, limit.min(25));
        assert!(l.reserved.len() <= 2);
        assert!(l.reserved.iter().map(|s| s.milliseconds).sum::<u64>() <= 50);
        assert!(l.spent_ms + l.reserved.iter().map(|s| s.milliseconds).sum::<u64>() <= limit);
        assert_eq!(
            result.map(|s| s.milliseconds),
            if limit > 50 {
                Some((limit - 50).min(25))
            } else {
                None
            }
        );
    }
}

// These are transaction authorization tests only. The retained lifetime and
// synthetic ledger must never be interpreted as native retirement evidence.
fn prepared_idle_cancellation_store(initialize: bool) -> (Store, tempfile::TempDir, String) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cancel.yaml");
    std::fs::write(&path, "acpflow_version: '1'\nflow: {id: independent-cancel, contract_version: '1'}\nruntimes: {}\nnodes:\n  - id: value\n    type: code\n    input: {source: flow.input}\n    code: 'return 19;'\n    limits: {timeout_ms: 100}\nedges:\n  - {id: enter, from: start, to: value}\n  - {id: finish, from: value, to: end}\n").unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let code = match &definition.definition.nodes[0] {
        Node::Code(code) => code,
        _ => panic!("expected independent code fixture"),
    };
    let frozen = super::super::frozen::FrozenInputs::prepare(
        code,
        json!({}),
        directory.path(),
        &super::super::DenySecrets,
    );
    let mut store = Store::open(&directory.path().join("state.db")).unwrap();
    store
        .create_flow("late", &definition, &json!({}), directory.path())
        .unwrap();
    let node = "late:value".to_owned();
    store
        .start_node(&node, &event::encode(&frozen).unwrap())
        .unwrap();
    if initialize {
        store.initialize_code(&node).unwrap();
    }
    store
        .terminate("late", FlowStatus::Cancelled, "independent_cancel")
        .unwrap();
    (store, directory, node)
}

#[test]
fn committed_cancel_prevents_initialization_without_creating_a_ledger() {
    let (mut store, _directory, node) = prepared_idle_cancellation_store(false);
    let sequence = store.latest_sequence().unwrap();
    let events = event::encode(&store.events(None).unwrap()).unwrap();
    assert!(matches!(
        store.initialize_code(&node),
        Err(Error::Code(CodeError::Cancelled))
    ));
    assert!(store.code_ledger(&node).unwrap().is_none());
    assert_eq!(store.latest_sequence().unwrap(), sequence);
    assert_eq!(event::encode(&store.events(None).unwrap()).unwrap(), events);
    assert_eq!(store.node(&node).unwrap().status, NodeStatus::Cancelled);
}

#[test]
fn committed_cancel_prevents_a_new_idle_episode_without_reserving_credit() {
    let (mut store, _directory, node) = prepared_idle_cancellation_store(true);
    let before = store.code_ledger(&node).unwrap().unwrap();
    let sequence = store.latest_sequence().unwrap();
    let guard =
        super::super::lifetime::create(&store.code_lifetime_path(FIXED_NONCE).unwrap()).unwrap();
    assert!(matches!(
        store.start_code_episode(&node, FIXED_NONCE, guard.identity.clone()),
        Err(Error::Code(CodeError::Cancelled))
    ));
    assert_eq!(store.code_ledger(&node).unwrap().unwrap(), before);
    assert_eq!(store.latest_sequence().unwrap(), sequence);
    assert!(before.episode.is_none() && before.reserved.is_empty());
}

#[test]
fn committed_cancel_rejects_valid_new_credit_without_closing_the_active_episode() {
    let mut fixture = Fixture::new(1000);
    fixture
        .store
        .settle_code(&fixture.node, fixture.slices[0].seq, 25, false)
        .unwrap();
    fixture
        .store
        .terminate("audit", FlowStatus::Cancelled, "independent_cancel")
        .unwrap();
    let before = fixture.snapshot();
    assert!(matches!(
        fixture.store.reserve_code(&fixture.node, FIXED_NONCE),
        Err(Error::Code(CodeError::Cancelled))
    ));
    assert_eq!(fixture.snapshot(), before);
    assert!(before.0.episode.is_some());
    assert_eq!(before.0.reserved.len(), 1);
    assert_eq!(before.0.spent_ms, 25);
    assert!(!before.0.sealed);
}

#[test]
fn committed_cancel_does_not_mask_invalid_nonce_or_duplicate_episode() {
    let mut fixture = Fixture::new(1000);
    fixture
        .store
        .terminate("audit", FlowStatus::Cancelled, "independent_cancel")
        .unwrap();
    let before = fixture.snapshot();
    assert!(matches!(
        fixture.store.own_code(
            &fixture.node,
            WorkerIdentity {
                nonce: "11111111111111111111111111111111".into(),
                pid: 12345,
                creation: "synthetic-not-a-native-proof".into()
            }
        ),
        Err(Error::Transition)
    ));
    assert!(matches!(
        fixture.store.start_code_episode(
            &fixture.node,
            FIXED_NONCE,
            fixture._guard.identity.clone()
        ),
        Err(Error::Transition)
    ));
    assert_eq!(fixture.snapshot(), before);
}

#[test]
fn running_flow_storage_abort_remains_storage_and_preserves_the_ledger() {
    let mut fixture = Fixture::new(1000);
    fixture
        .store
        .settle_code(&fixture.node, fixture.slices[0].seq, 25, false)
        .unwrap();
    let before = fixture.snapshot();
    fixture.store.connection.execute_batch("CREATE TRIGGER independent_reserve_abort BEFORE INSERT ON event_log WHEN NEW.kind='CodeSliceReserved' BEGIN SELECT RAISE(ABORT,'independent_storage_abort'); END;").unwrap();
    assert!(matches!(
        fixture.store.reserve_code(&fixture.node, FIXED_NONCE),
        Err(Error::Storage)
    ));
    assert_eq!(fixture.snapshot(), before);
}

#[test]
fn cancelled_active_episode_cannot_claim_retirement_while_its_lifetime_is_held() {
    let mut fixture = Fixture::new(1000);
    fixture
        .store
        .terminate("audit", FlowStatus::Cancelled, "independent_cancel")
        .unwrap();
    let before = fixture.snapshot();
    let path = fixture.store.code_lifetime_path(FIXED_NONCE).unwrap();
    assert!(matches!(
        super::super::lifetime::confirm(&path, &fixture._guard.identity),
        Err(Error::Code(CodeError::Worker))
    ));
    assert_eq!(fixture.snapshot(), before);
    assert!(before.0.episode.is_some());
    assert_eq!(before.0.reserved.len(), 2);
    assert_eq!(before.0.spent_ms, 0);
    assert!(!before.0.sealed);
}

#[test]
fn committed_flow_failure_also_prevents_new_credit_without_refunding() {
    let mut fixture = Fixture::new(1000);
    fixture
        .store
        .settle_code(&fixture.node, fixture.slices[0].seq, 25, false)
        .unwrap();
    fixture
        .store
        .terminate("audit", FlowStatus::Failed, "independent_failure")
        .unwrap();
    let before = fixture.snapshot();
    assert!(matches!(
        fixture.store.reserve_code(&fixture.node, FIXED_NONCE),
        Err(Error::Code(CodeError::Cancelled))
    ));
    assert_eq!(fixture.snapshot(), before);
    assert_eq!(
        fixture.store.flow("audit").unwrap().status,
        FlowStatus::Failed
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn projection_rechecks_revision_and_attempt_after_the_batch_was_built() {
    for revision_change in [true, false] {
        let mut f = Fixture::new(1000);
        let before = f.snapshot();
        f.store.before_projection(move |tx| {
            if revision_change {
                tx.execute("UPDATE code_runs SET revision=revision+1", [])
                    .unwrap();
            } else {
                tx.execute("UPDATE node_instances SET attempt=2", [])
                    .unwrap();
            }
        });
        assert!(
            f.store
                .renew_code_window(&f.node, FIXED_NONCE, &f.slices[..1])
                .is_err()
        );
        assert_eq!(f.snapshot(), before);
        assert_eq!(f.store.node(&f.node).unwrap().attempt, 1);
    }
}
