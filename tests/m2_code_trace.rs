#![cfg(feature = "test-hooks")]
use acpflow::code::diagnostics::{Operation, Point, Trace};
use std::sync::Arc;

#[test]
fn concurrent_numeric_pairs_are_bounded_and_fully_published() {
    let trace = Trace::new(67).unwrap();
    let tasks: Vec<_> = (0..6u64)
        .map(|thread| {
            let trace = trace.clone();
            std::thread::spawn(move || {
                for n in 0..8 {
                    let span = trace.span(Operation::Supervisor);
                    for k in 0..16 {
                        let value = thread * 10000 + n * 100 + k;
                        span.point(Point::RenewEnter, value, !value);
                    }
                }
            })
        })
        .collect();
    for task in tasks {
        task.join().unwrap();
    }
    let snapshot = trace.snapshot();
    assert_eq!(snapshot.attempted, 6 * 8 * 17);
    assert_eq!(snapshot.records.len(), 67);
    assert_eq!(snapshot.dropped, (6 * 8 * 17 - 67) as u64);
    assert_eq!(snapshot.pending, 0);
    for (i, record) in snapshot.records.iter().enumerate() {
        assert_eq!(record.index, i);
        if record.point == Point::RenewEnter as u16 {
            assert_eq!(record.b, !record.a);
        }
    }
}

#[test]
fn unpublished_slot_is_explicit_and_scope_restores_after_unwind() {
    let trace = Trace::new(32).unwrap();
    let span = trace.span(Operation::Supervisor);
    let pending = span.reserve_for_test(Point::RenewEnter, 7, 11);
    assert_eq!(trace.snapshot().pending, 1);
    pending.publish();
    assert_eq!(trace.snapshot().pending, 0);
    {
        let _outer = span.scope();
        let _ = std::panic::catch_unwind(|| {
            let nested = trace.span(Operation::Own);
            let _scope = nested.scope();
            panic!("controlled unwind");
        });
        trace.span(Operation::Snapshot);
    }
    trace.span(Operation::Snapshot);
    let records = trace.snapshot().records;
    let requests: Vec<_> = records
        .iter()
        .filter(|r| r.point == Point::Request as u16)
        .collect();
    assert_eq!(
        requests.iter().map(|r| r.b).collect::<Vec<_>>(),
        vec![0, 1, 1, 0]
    );
}

#[tokio::test]
async fn engine_trace_is_opt_in_and_contains_only_numeric_machine_facts() {
    use acpflow::{definition::LoadedDefinition, engine::Engine, state::FlowStatus, store::Store};
    use serde_json::json;
    for enabled in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let trace = Trace::new(8192).unwrap();
        let engine = Engine::new(
            Store::open(&directory.path().join("db.sqlite")).unwrap(),
            Arc::new(|_| Ok(())),
        )
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
        let engine = if enabled {
            engine.with_code_trace(trace.clone()).unwrap()
        } else {
            engine
        };
        let definition = LoadedDefinition::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/code/flow.yaml"),
        )
        .unwrap();
        engine
            .create(
                "numeric",
                &definition,
                &json!({"amount":6,"private":"TRACE_PRIVATE_SENTINEL"}),
                &directory.path().join("work"),
            )
            .unwrap();
        assert_eq!(
            engine.drive("numeric").await.unwrap().status,
            FlowStatus::Succeeded
        );
        engine.shutdown().await;
        let snapshot = trace.snapshot();
        assert_eq!(snapshot.dropped, 0);
        assert_eq!(snapshot.pending, 0);
        if !enabled {
            assert_eq!(snapshot.attempted, 0);
            continue;
        }
        for expected in [
            Point::Acquired,
            Point::Released,
            Point::BeginEnter,
            Point::CommitReturn,
            Point::ReadyRead,
            Point::ReadyDequeue,
        ] {
            assert!(snapshot.records.iter().any(|r| r.point == expected as u16));
        }
        assert!(
            !serde_json::to_string(&snapshot)
                .unwrap()
                .contains("TRACE_PRIVATE_SENTINEL")
        );
    }
}
