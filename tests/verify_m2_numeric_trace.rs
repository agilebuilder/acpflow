//! Independent S1 oracle, saved before reading its production implementation.
#![cfg(feature = "test-hooks")]

use acpflow::{
    code::diagnostics::{Operation, Point, Record, Trace},
    definition::LoadedDefinition,
    engine::{Engine, Observer},
    state::FlowStatus,
    store::Store,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

#[test]
fn independent_trace_capacity_and_pending_publication() {
    assert!(Trace::new(0).is_err());
    assert!(Trace::new(65_537).is_err());
    let max = Trace::new(65_536).unwrap();
    let empty = max.snapshot();
    assert_eq!(
        (
            empty.capacity,
            empty.attempted,
            empty.dropped,
            empty.pending
        ),
        (65_536, 0, 0, 0)
    );
    assert!(empty.records.is_empty());

    let trace = Trace::new(4).unwrap();
    let span = trace.span(Operation::Supervisor);
    let pending = span.reserve_for_test(Point::Acquired, 123, 456);
    let before = trace.snapshot();
    assert_eq!(
        (
            before.attempted,
            before.dropped,
            before.pending,
            before.records.len()
        ),
        (2, 0, 1, 1)
    );
    pending.publish();
    let after = trace.snapshot();
    assert_eq!(
        (
            after.attempted,
            after.dropped,
            after.pending,
            after.records.len()
        ),
        (2, 0, 0, 2)
    );
    let r = after.records.iter().find(|r| r.point == 2).unwrap();
    assert_eq!((r.a, r.b), (123, 456));
    {
        let _discarded = span.reserve_for_test(Point::Acquired, 77, 88);
    }
    span.point(Point::Released, 1, 0);
    span.point(Point::Released, 1, 0);
    let full = trace.snapshot();
    assert_eq!(
        (
            full.attempted,
            full.dropped,
            full.pending,
            full.records.len()
        ),
        (5, 1, 1, 3)
    );
    let again = trace.snapshot();
    assert_eq!(
        serde_json::to_value(full).unwrap(),
        serde_json::to_value(again).unwrap()
    );
    let one = Trace::new(1).unwrap();
    let s = one.span(Operation::Snapshot);
    s.point(Point::Released, 1, 0);
    let one = one.snapshot();
    assert_eq!(
        (one.attempted, one.dropped, one.pending, one.records.len()),
        (2, 1, 0, 1)
    );
}

#[test]
fn independent_trace_concurrent_release_acquire_records_are_whole() {
    let trace = Trace::new(1024).unwrap();
    let start = Arc::new(Barrier::new(9));
    let done = Arc::new(AtomicBool::new(false));
    let reader_observed = Arc::new(AtomicBool::new(false));
    let seen_by_reader = reader_observed.clone();
    let reader_trace = trace.clone();
    let reader_done = done.clone();
    let reader = thread::spawn(move || {
        let mut observed = BTreeMap::new();
        while !reader_done.load(Ordering::Acquire) {
            let sample = reader_trace.snapshot();
            let mut indices = BTreeSet::new();
            for r in sample.records {
                assert!(indices.insert(r.index));
                assert_eq!(r.op, 6);
                if r.point == 2 {
                    assert_eq!(r.b, r.a ^ 0x5aa5_a55a);
                } else {
                    assert_eq!(r.point, 1);
                    assert_eq!((r.a, r.b), (0, 0));
                }
                let value = serde_json::to_value(&r).unwrap();
                if let Some(previous) = observed.insert(r.index, value.clone()) {
                    assert_eq!(previous, value);
                }
            }
            if !observed.is_empty() {
                seen_by_reader.store(true, Ordering::Release);
            }
            thread::yield_now();
        }
        assert!(!observed.is_empty());
    });
    let writers: Vec<_> = (1..=8)
        .map(|writer| {
            let t = trace.clone();
            let b = start.clone();
            let seen_by_reader = reader_observed.clone();
            thread::spawn(move || {
                b.wait();
                let span = t.span(Operation::Supervisor);
                // Every writer remains live until the reader has inspected at
                // least one published record; a zero-iteration reader cannot
                // accidentally pass the concurrent snapshot check.
                while !seen_by_reader.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                for n in 0..300 {
                    let v = writer * 10_000 + n;
                    span.point(Point::Acquired, v, v ^ 0x5aa5_a55a);
                }
            })
        })
        .collect();
    start.wait();
    for writer in writers {
        writer.join().unwrap();
    }
    done.store(true, Ordering::Release);
    reader.join().unwrap();
    let final_state = trace.snapshot();
    assert_eq!(final_state.attempted, 8 * 301);
    assert_eq!(final_state.records.len(), 1024);
    assert_eq!(final_state.pending, 0);
    assert_eq!(final_state.dropped, 8 * 301 - 1024);
    assert_eq!(
        final_state
            .records
            .iter()
            .map(|r| r.index)
            .collect::<BTreeSet<_>>()
            .len(),
        1024
    );
}

#[test]
fn independent_tls_nested_cross_trace_thread_and_unwind_restore() {
    let a = Trace::new(128).unwrap();
    let b = Trace::new(128).unwrap();
    let parent = a.span(Operation::Supervisor);
    let parent_call = a.snapshot().records[0].call;
    let inner_call;
    {
        let _parent_scope = parent.scope();
        let inner = a.span(Operation::Snapshot);
        inner_call = a.snapshot().records.last().unwrap().call;
        assert_eq!(a.snapshot().records.last().unwrap().b, parent_call);
        {
            let _inner_scope = inner.scope();
            let _child = a.span(Operation::Reserve);
            assert_eq!(a.snapshot().records.last().unwrap().b, inner_call);
            let other = b.span(Operation::Supervisor);
            assert_eq!(b.snapshot().records.last().unwrap().b, 0);
            {
                let _other_scope = other.scope();
                let _different = a.span(Operation::Own);
                assert_eq!(a.snapshot().records.last().unwrap().b, 0);
            }
            let _restored = a.span(Operation::Settle);
            assert_eq!(a.snapshot().records.last().unwrap().b, inner_call);
        }
        let _restored = a.span(Operation::Snapshot);
        assert_eq!(a.snapshot().records.last().unwrap().b, parent_call);
        let child_trace = a.clone();
        thread::spawn(move || {
            let _s = child_trace.span(Operation::Snapshot);
        })
        .join()
        .unwrap();
        assert_eq!(a.snapshot().records.last().unwrap().b, 0);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let nested = a.span(Operation::Snapshot);
            let _scope = nested.scope();
            panic!("independent controlled unwind");
        }));
        assert!(unwind.is_err());
        let _restored = a.span(Operation::Snapshot);
        assert_eq!(a.snapshot().records.last().unwrap().b, parent_call);
    }
    let _outside = a.span(Operation::Snapshot);
    assert_eq!(a.snapshot().records.last().unwrap().b, 0);
    assert_ne!(parent_call, inner_call);
    assert_eq!(a.snapshot().pending, 0);
}

fn flow(root: &Path) -> LoadedDefinition {
    let v = json!({"acpflow_version":"1","flow":{"id":"numbers","contract_version":"1"},"runtimes":{},
        "nodes":[{"id":"calculate","type":"code","input":{"source":"flow.input"},"code":"return {answer:input.number+13};","limits":{"timeout_ms":3000}}],
        "edges":[{"id":"begin","from":"start","to":"calculate"},{"id":"finish","from":"calculate","to":"end"}]});
    std::fs::write(root.join("flow.yaml"), serde_json::to_vec(&v).unwrap()).unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}
fn engine(store: Store, observer: Observer, trace: Option<Arc<Trace>>) -> Engine {
    let e =
        Engine::new(store, observer).with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    match trace {
        Some(t) => e.with_code_trace(t).unwrap(),
        None => e,
    }
}
fn check_one_call(records: &[&Record]) {
    let first = records[0];
    assert_eq!(first.point, 1);
    if first.op <= 5 {
        // Supervisor spans may be explicitly inherited by another thread:
        // index order is not a cross-thread causal timestamp ordering.
        assert!(records.windows(2).all(|w| w[0].time_us <= w[1].time_us));
    }
    if records.iter().any(|r| r.point == 33) {
        assert!(records.iter().all(|r| r.op == 5));
        assert_eq!(records.iter().map(|r| r.point).collect::<Vec<_>>(), [1, 33]);
        assert_eq!((records[1].a, records[1].b), (0, 0));
    } else if first.op <= 5 {
        assert_eq!(records.last().unwrap().point, 8);
        let acquired = records.iter().position(|r| r.point == 2).unwrap();
        let release = records.iter().position(|r| r.point == 8).unwrap();
        assert!(acquired < release);
        assert_eq!(records.iter().filter(|r| r.point == 8).count(), 1);
    }
}
fn check_calls(trace: &Trace) {
    let s = trace.snapshot();
    assert_eq!((s.dropped, s.pending), (0, 0));
    assert_eq!(s.attempted, s.records.len());
    let mut calls = BTreeMap::new();
    for r in &s.records {
        calls.entry(r.call).or_insert_with(Vec::new).push(r);
    }
    for records in calls.values() {
        check_one_call(records);
    }
}

#[test]
fn independent_cancel_status_busy_shape_is_strict() {
    fn records(op: u16, points: &[u16]) -> Vec<Record> {
        points
            .iter()
            .enumerate()
            .map(|(index, point)| Record {
                index,
                time_us: index as u64,
                op,
                call: 1,
                point: *point,
                a: 0,
                b: 0,
            })
            .collect()
    }
    fn validate(rows: &[Record]) {
        check_one_call(&rows.iter().collect::<Vec<_>>());
    }
    let mut busy = records(5, &[1, 33]);
    busy[0].b = 117; // A real outer parent is allowed on Request.
    validate(&busy);
    validate(&records(5, &[1, 2, 4, 5, 8]));
    validate(&records(2, &[1, 2, 3, 4, 5, 6, 7, 8]));
    validate(&records(6, &[1, 15, 26])); // Original Supervisor shape remains unchanged.
    for (op, points) in [
        (1, vec![1, 33]),
        (2, vec![1, 33]),
        (6, vec![1, 33]),
        (5, vec![1, 33, 8]),
        (5, vec![1, 2, 33]),
        (5, vec![1, 4, 33]),
        (5, vec![1, 33, 33]),
        (5, vec![33]),
        (5, vec![1, 8]),
        (5, vec![1, 2, 4, 5]),
        (5, vec![1, 2, 8, 8]),
    ] {
        let rows = records(op, &points);
        assert!(std::panic::catch_unwind(|| validate(&rows)).is_err());
    }
    for field in [0, 1, 2, 3] {
        let mut rows = records(5, &[1, 33]);
        match field {
            0 => rows[1].a = 1,
            1 => rows[1].b = 1,
            2 => rows[1].op = 3,
            3 => {
                rows[0].time_us = 10;
                rows[1].time_us = 0;
            }
            _ => unreachable!(),
        }
        assert!(std::panic::catch_unwind(|| validate(&rows)).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_real_engine_switch_and_machine_stages() {
    for enabled in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let def = flow(d.path());
        let trace = Trace::new(65_536).unwrap();
        let e = engine(
            Store::open(&d.path().join("state.db")).unwrap(),
            Arc::new(|_| Ok(())),
            enabled.then(|| trace.clone()),
        );
        e.create(
            "numbercase",
            &def,
            &json!({"number":16,"sentinel":"trace-must-not-collect-this-private-string"}),
            &d.path().join("work"),
        )
        .unwrap();
        let result = e.drive("numbercase").await.unwrap();
        e.shutdown().await;
        assert_eq!(result.status, FlowStatus::Succeeded);
        assert_eq!(result.output.unwrap().structured, json!({"answer":29}));
        let s = trace.snapshot();
        if !enabled {
            assert_eq!(s.attempted, 0);
            continue;
        }
        check_calls(&trace);
        let values = serde_json::to_value(&s).unwrap();
        let text = values.to_string();
        assert!(!text.contains("trace-must-not-collect"));
        for r in values["records"].as_array().unwrap() {
            assert_eq!(r.as_object().unwrap().len(), 7);
            assert!(
                r.as_object()
                    .unwrap()
                    .values()
                    .all(|v| v.as_u64().is_some())
            );
        }
        for point in [13, 14, 15, 16, 26, 27] {
            assert!(
                s.records.iter().any(|r| r.op == 6 && r.point == point),
                "missing point {point}"
            );
        }
        assert!(
            s.records
                .iter()
                .any(|r| r.op == 6 && r.point == 26 && r.a == 1)
        );
        assert!(
            s.records
                .iter()
                .any(|r| r.op == 2 && r.point == 12 && r.a == 1)
        );
        let stores = Store::open(&d.path().join("state.db")).unwrap();
        stores.verify_chain().unwrap();
        assert!(
            stores
                .code_ledger("numbercase:calculate")
                .unwrap()
                .unwrap()
                .reserved
                .is_empty()
        );
    }
}

#[tokio::test]
async fn independent_committed_observer_error_differs_from_sql_abort() {
    for observer_error in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let def = flow(d.path());
        let db = d.path().join("state.db");
        let mut store = Store::open(&db).unwrap();
        store
            .create_flow(
                "numbercase",
                &def,
                &json!({"number":16}),
                &d.path().join("work"),
            )
            .unwrap();
        if !observer_error {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch("CREATE TRIGGER independent_trace_abort BEFORE INSERT ON event_log WHEN NEW.kind='CodeEpisodeStarted' BEGIN SELECT RAISE(ABORT,'independent trace abort'); END;").unwrap();
        }
        let trace = Trace::new(4096).unwrap();
        let callback: Observer = Arc::new(move |ev| {
            if observer_error && ev.kind == "CodeEpisodeStarted" {
                Err(acpflow::Error::Storage)
            } else {
                Ok(())
            }
        });
        let e = engine(store, callback, Some(trace.clone()));
        assert!(matches!(
            e.drive("numbercase").await,
            Err(acpflow::Error::Storage)
        ));
        e.shutdown().await;
        check_calls(&trace);
        let s = trace.snapshot();
        let failed = s
            .records
            .iter()
            .find(|r| r.op == 2 && r.point == 8 && r.a == 0)
            .unwrap()
            .call;
        let records: Vec<_> = s.records.iter().filter(|r| r.call == failed).collect();
        assert!(records.iter().any(|r| r.point == 10 && r.a == 1));
        if observer_error {
            assert!(records.iter().any(|r| r.point == 12 && r.a == 1));
            assert!(records.iter().any(|r| r.point == 7 && r.a == 0 && r.b == 1));
        } else {
            assert!(!records.iter().any(|r| r.point == 11 || r.point == 12));
            assert!(records.iter().any(|r| r.point == 5 && r.a == 0));
        }
        let store = Store::open(&db).unwrap();
        let count = store
            .events(None)
            .unwrap()
            .into_iter()
            .filter(|ev| ev.kind == "CodeEpisodeStarted")
            .count();
        assert_eq!(count, usize::from(observer_error));
        store.verify_chain().unwrap();
    }
}

#[tokio::test]
async fn independent_observer_delay_is_separate_from_transaction_context() {
    let d = tempfile::tempdir().unwrap();
    let def = flow(d.path());
    // This captures a full real drive, including native creation/polling. Use
    // the existing full-drive bound; small-capacity overflow has its own oracle.
    let trace = Trace::new(65_536).unwrap();
    let nested_trace = trace.clone();
    let e = engine(
        Store::open(&d.path().join("state.db")).unwrap(),
        Arc::new(move |ev| {
            if ev.kind == "CodeEpisodeStarted" {
                let _callback_span = nested_trace.span(Operation::Snapshot);
                thread::sleep(Duration::from_millis(35));
            }
            Ok(())
        }),
        Some(trace.clone()),
    );
    e.create(
        "numbercase",
        &def,
        &json!({"number":16}),
        &d.path().join("work"),
    )
    .unwrap();
    let _result = e.drive("numbercase").await;
    e.shutdown().await;
    let s = trace.snapshot();
    assert_eq!((s.pending, s.dropped), (0, 0));
    let reserve = s
        .records
        .iter()
        .find(|r| r.op == 2 && r.point == 7)
        .unwrap()
        .call;
    let points: Vec<_> = s.records.iter().filter(|r| r.call == reserve).collect();
    let committed = points.iter().find(|r| r.point == 12).unwrap();
    let reread = points.iter().find(|r| r.point == 6).unwrap();
    let observer = points.iter().find(|r| r.point == 7).unwrap();
    assert!(committed.time_us <= reread.time_us);
    assert!(observer.time_us - reread.time_us >= 25_000);
    let callbacks: Vec<_> = s
        .records
        .iter()
        .filter(|r| {
            r.op == 1
                && r.point == 1
                && r.time_us >= reread.time_us
                && r.time_us <= observer.time_us
        })
        .collect();
    assert!(!callbacks.is_empty());
    // Exiting the journal scope may restore a surrounding supervisor scope.
    // It must never leave this committed journal transaction as the parent.
    assert!(callbacks.iter().all(|r| r.b != reserve));
    for callback in callbacks {
        if callback.b != 0 {
            assert!(
                s.records
                    .iter()
                    .any(|r| r.call == callback.b && r.op == 6 && r.point == 1)
            );
        }
    }
}

/// The original independently authored pool oracle, with only trace switching
/// added. Keep five flows, 1/2/16 capacities, 3000ms and every original assertion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(windows, ignore = "Windows timing qualification; see docs/m2-1.2.md")]
async fn independent_original_pool_oracle_trace_disabled_and_enabled() {
    let artifacts = Path::new("target/m2-s1-fixture");
    std::fs::create_dir_all(artifacts).unwrap();
    let mut cases = Vec::new();
    for enabled in [false, true] {
        for capacity in [1, 2, 16] {
            let d = tempfile::tempdir().unwrap();
            let _ = flow(d.path());
            let p = d.path().join("flow.yaml");
            let mut v: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            v["nodes"][0]["code"] = json!("let x=0;for(let i=0;i<200000;i++)x+=i;return x;");
            std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
            let def = LoadedDefinition::load(&p).unwrap();
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink = seen.clone();
            let trace = Trace::new(65_536).unwrap();
            let e = Arc::new(
                engine(
                    Store::open(&d.path().join("state.db")).unwrap(),
                    Arc::new(move |ev| {
                        sink.lock().unwrap().push(ev.clone());
                        Ok(())
                    }),
                    enabled.then(|| trace.clone()),
                )
                .with_code_concurrency(capacity)
                .unwrap(),
            );
            let mut tasks = vec![];
            for i in 0..5 {
                let id = format!("pool{i}");
                e.create(&id, &def, &json!({}), &d.path().join(format!("work{i}")))
                    .unwrap();
                let task_e = e.clone();
                let task_id = id.clone();
                tasks.push((
                    task_id,
                    tokio::spawn(async move { task_e.drive(&id).await.map(|o| o.status) }),
                ));
            }
            let mut results = Vec::new();
            for (id, task) in tasks {
                results.push((id, task.await.ok().and_then(Result::ok)));
            }
            e.shutdown().await;
            let states = trace.snapshot();
            // Serialize after shutdown only. No trace I/O while workers or Store
            // operations are live; failure output contains numerical records.
            let statuses: Vec<u64> = results
                .iter()
                .map(|(_, status)| match status {
                    Some(FlowStatus::Succeeded) => 1,
                    Some(FlowStatus::Failed) => 2,
                    Some(FlowStatus::Cancelled) => 3,
                    Some(_) => 4,
                    None => 5,
                })
                .collect();
            let complete =
                u64::from(states.capacity == 65_536 && states.pending == 0 && states.dropped == 0);
            let payload = json!({"capacity":capacity,"enabled":u64::from(enabled),"complete":complete,"statuses":statuses,"trace":states});
            let bytes = serde_json::to_vec(&payload).unwrap();
            assert!(
                bytes.len() <= 16 * 1024 * 1024,
                "numeric artifact exceeded fixed bound"
            );
            let name = format!(
                "capacity-{capacity}-{}.json",
                if enabled { "on" } else { "off" }
            );
            std::fs::write(artifacts.join(&name), &bytes).unwrap();
            eprintln!(
                "numeric_trace_artifact name={name} bytes={} sha256={:x} complete={complete}",
                bytes.len(),
                Sha256::digest(&bytes)
            );
            let mut active = BTreeSet::new();
            let mut outstanding = BTreeMap::<String, BTreeSet<u64>>::new();
            let mut max = 0;
            let s = Store::open(&d.path().join("state.db")).unwrap();
            for ev in seen.lock().unwrap().iter() {
                if ev.kind == "CodeWorkerOwned" {
                    assert!(active.insert(ev.node_instance_id.clone().unwrap()));
                    max = max.max(active.len());
                }
                if ev.kind == "CodeEpisodeStarted" {
                    let slots = outstanding
                        .entry(ev.node_instance_id.clone().unwrap())
                        .or_default();
                    assert!(slots.is_empty());
                    let slices = ev.payload["code_control"]["change"]["slices"]
                        .as_array()
                        .unwrap();
                    assert!(!slices.is_empty() && slices.len() <= 2);
                    for slice in slices {
                        assert!(slots.insert(slice["seq"].as_u64().unwrap()));
                    }
                }
                if ev.kind == "CodeSliceReserved" {
                    outstanding
                        .entry(ev.node_instance_id.clone().unwrap())
                        .or_default()
                        .insert(
                            ev.payload["code_control"]["change"]["slice"]["seq"]
                                .as_u64()
                                .unwrap(),
                        );
                }
                if ev.kind == "CodeSliceSettled" {
                    let id = ev.node_instance_id.as_ref().unwrap();
                    let slots = outstanding.get_mut(id).unwrap();
                    slots.remove(
                        &ev.payload["code_control"]["change"]["seq"]
                            .as_u64()
                            .unwrap(),
                    );
                    if slots.is_empty() && ev.payload["code_control"]["change"]["reaped"] == true {
                        active.remove(id);
                    }
                }
                if matches!(
                    ev.kind.as_str(),
                    "CodeEpisodeClosed" | "CodeEpisodeRecovered"
                ) {
                    let id = ev.node_instance_id.as_ref().unwrap();
                    outstanding.get_mut(id).unwrap().clear();
                    active.remove(id);
                }
            }
            assert!(outstanding.values().all(|slices| slices.is_empty()));
            let no_session = seen
                .lock()
                .unwrap()
                .iter()
                .all(|ev| ev.kind != "SessionReady");
            let recovered = acpflow::recovery::scan(&s).is_ok();
            cases.push((
                enabled,
                capacity,
                results,
                max,
                active.is_empty(),
                no_session,
                recovered,
                trace,
            ));
        }
    }
    // The original success/event/recovery oracle is applied only after all six
    // bounded artifacts exist. A failed case cannot hide later-case traces.
    for (enabled, capacity, results, max, empty, no_session, recovered, trace) in cases {
        for (id, status) in results {
            assert_eq!(
                status,
                Some(FlowStatus::Succeeded),
                "enabled={enabled} capacity={capacity} flow={id}"
            );
        }
        assert!(max <= capacity && max > 0);
        assert!(empty);
        assert!(no_session);
        assert!(recovered);
        if enabled {
            check_calls(&trace);
        } else {
            assert_eq!(trace.snapshot().attempted, 0);
        }
    }
}

#[tokio::test]
async fn independent_begin_failure_and_commit_unknown_remain_distinct() {
    for begin_failure in [true, false] {
        let d = tempfile::tempdir().unwrap();
        let def = flow(d.path());
        let db = d.path().join("state.db");
        let store = Store::open(&db).unwrap();
        if !begin_failure {
            rusqlite::Connection::open(&db).unwrap().execute_batch("CREATE TABLE independent_trace_parent(id INTEGER PRIMARY KEY); CREATE TABLE independent_trace_child(parent INTEGER REFERENCES independent_trace_parent(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER independent_trace_deferred AFTER INSERT ON event_log WHEN NEW.kind='CodeEpisodeStarted' BEGIN INSERT INTO independent_trace_child VALUES(99); END;").unwrap();
        }
        let held = Arc::new(std::sync::Mutex::new(None));
        let owner = held.clone();
        let lock_path = db.clone();
        let callback: Observer = Arc::new(move |ev| {
            if begin_failure && ev.kind == "CodeInitialized" {
                let c = rusqlite::Connection::open(&lock_path).unwrap();
                c.execute_batch("BEGIN IMMEDIATE").unwrap();
                *owner.lock().unwrap() = Some(c);
            }
            Ok(())
        });
        let trace = Trace::new(4096).unwrap();
        let e = engine(store, callback, Some(trace.clone()));
        e.create(
            "numbercase",
            &def,
            &json!({"number":16}),
            &d.path().join("work"),
        )
        .unwrap();
        let result = e.drive("numbercase").await;
        if let Some(c) = held.lock().unwrap().take() {
            c.execute_batch("ROLLBACK").unwrap();
        }
        e.shutdown().await;
        assert!(matches!(result, Err(acpflow::Error::Storage)));
        check_calls(&trace);
        let s = trace.snapshot();
        let call = s
            .records
            .iter()
            .find(|r| r.op == 2 && r.point == 8 && r.a == 0)
            .unwrap()
            .call;
        let r: Vec<_> = s.records.iter().filter(|r| r.call == call).collect();
        if begin_failure {
            assert!(r.iter().any(|r| r.point == 10 && r.a == 0));
            assert!(!r.iter().any(|r| r.point == 11 || r.point == 12));
        } else {
            assert!(r.iter().any(|r| r.point == 10 && r.a == 1));
            assert!(r.iter().any(|r| r.point == 12 && r.a == 2));
        }
        let store = Store::open(&db).unwrap();
        assert!(
            !store
                .events(None)
                .unwrap()
                .iter()
                .any(|e| e.kind == "CodeEpisodeStarted")
        );
        store.verify_chain().unwrap();
    }
}
