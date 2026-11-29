use acpflow::{Error, definition::LoadedDefinition, store::Store};
use serde_json::json;
use std::path::Path;
#[path = "support/m1_fixture.rs"]
mod m1_fixture;

fn create(path: &Path) -> Store {
    let mut store = Store::open(path).unwrap();
    let definition = LoadedDefinition::load(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scenario-a/flow.yaml"),
    )
    .unwrap();
    store
        .create_flow(
            "flow",
            &definition,
            &json!({"text":"outbox-secret"}),
            path.parent().unwrap(),
        )
        .unwrap();
    store.start_node("flow:check", "protected input").unwrap();
    store
}

#[test]
fn deliveries_are_confirmed_in_order_and_recover_without_a_second_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path);
    let events = store.events(None).unwrap();
    store.register_consumer("ui", 1).unwrap();
    let batch = store.outbox_claim("local", 2).unwrap();
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].event.hash, events[0].hash);
    assert!(
        !serde_json::to_string(&batch)
            .unwrap()
            .contains("outbox-secret")
    );
    assert!(matches!(
        store.outbox_ack("local", &batch[1].event.event_id, &batch[1].receipt),
        Err(Error::Conflict)
    ));
    store
        .outbox_ack("local", &batch[0].event.event_id, &batch[0].receipt)
        .unwrap();
    store
        .outbox_ack("local", &batch[0].event.event_id, &batch[0].receipt)
        .unwrap();
    drop(store);
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute(
        "UPDATE outbox SET lease_until=0 WHERE status='inflight'",
        [],
    )
    .unwrap();
    let mut store = Store::open(&path).unwrap();
    store.outbox_tick().unwrap();
    assert!(matches!(
        store.outbox_ack("local", &batch[1].event.event_id, &batch[1].receipt),
        Err(Error::Conflict)
    ));
    assert!(store.outbox_claim("local", 2).unwrap().is_empty());
    sql.execute(
        "UPDATE outbox SET next_attempt_at=0 WHERE status='pending'",
        [],
    )
    .unwrap();
    let repeated = store.outbox_claim("local", 2).unwrap();
    assert_eq!(repeated.len(), 1);
    assert_eq!(repeated[0].event.event_id, batch[1].event.event_id);
    assert_ne!(repeated[0].receipt, batch[1].receipt);
    store
        .outbox_ack("local", &repeated[0].event.event_id, &repeated[0].receipt)
        .unwrap();
    assert!(store.outbox_claim("local", 2).unwrap().is_empty());
    assert_eq!(store.outbox_claim("ui", 2).unwrap().len(), 2);
    assert_eq!(store.events(None).unwrap().len(), events.len());
    let columns: Vec<String> = sql
        .prepare("PRAGMA table_info(outbox)")
        .unwrap()
        .query_map([], |r| r.get(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!columns.iter().any(|c| c.contains("payload")));
}

#[test]
fn dead_letters_require_explicit_cycle_retry_and_do_not_recurse() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path);
    let sql = rusqlite::Connection::open(&path).unwrap();
    let id = store.events(None).unwrap()[0].event_id.clone();
    for cycle in 1..=2 {
        for _ in 0..8 {
            sql.execute(
                "UPDATE outbox SET next_attempt_at=0 WHERE status='pending'",
                [],
            )
            .unwrap();
            let delivery = store.outbox_claim("local", 1).unwrap().pop().unwrap();
            assert_eq!(delivery.event.event_id, id);
            store.outbox_nack("local", &id, &delivery.receipt).unwrap();
        }
        let dead = store.outbox_dead("local").unwrap();
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].cycle, cycle);
        assert_eq!(dead[0].attempts_total, cycle * 8);
        if cycle == 2 {
            store.outbox_retry("local", &id, 1).unwrap(); // old retry cannot reset a new dead cycle.
            assert_eq!(store.outbox_dead("local").unwrap()[0].cycle, 2);
        }
        store.outbox_retry("local", &id, cycle).unwrap();
        store.outbox_retry("local", &id, cycle).unwrap();
    }
    let delivery = store.outbox_claim("local", 1).unwrap().pop().unwrap();
    store.outbox_ack("local", &id, &delivery.receipt).unwrap();
    store.outbox_retry("local", &id, 2).unwrap(); // previously accepted command remains idempotent after ACK.
    assert!(matches!(
        store.outbox_retry("local", &id, 3),
        Err(Error::Conflict)
    ));
    let events = store.events(None).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "OutboxDeadLettered")
            .count(),
        2
    );
    assert_eq!(
        events.iter().filter(|e| e.kind == "OutboxRetried").count(),
        2
    );
    let count: i64 = sql
        .query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
    acpflow::recovery::scan(&store).unwrap();
}

#[test]
fn missing_delivery_references_fail_closed_and_legacy_migration_preserves_hashes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let definition = LoadedDefinition::load(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scenario-a/flow.yaml"),
    )
    .unwrap();
    let events = m1_fixture::seed(
        &path,
        2,
        &definition,
        &json!({"text":"outbox-secret"}),
        dir.path(),
        Some("protected input"),
    );
    let sql = rusqlite::Connection::open(&path).unwrap();
    let mut store = Store::open(&path).unwrap();
    let delivery = store.outbox_claim("local", 1).unwrap().pop().unwrap();
    assert_eq!(delivery.event.hash, events[0].hash);
    drop(store);
    sql.execute("DELETE FROM outbox WHERE seq=2", []).unwrap();
    assert!(matches!(Store::open(&path), Err(Error::Corrupt)));
}
