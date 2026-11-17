//! Independent active-poll tests; Oracle frozen before reading candidate01.
//! No worker/VM fixture is executed by these State tests.
use super::*;
use serde_json::json;

fn fixture() -> (tempfile::TempDir, State) {
    let root = tempfile::tempdir().unwrap();
    let definition_path = root.path().join("poll.json");
    std::fs::write(&definition_path, serde_json::to_vec(&json!({
        "acpflow_version":"1", "flow":{"id":"poll_contract","contract_version":"1"},
        "runtimes":{}, "nodes":[{"id":"sample","type":"code","input":{"source":"flow.input"},"code":"return null;"}],
        "edges":[{"id":"entry","from":"start","to":"sample"},{"id":"exit","from":"sample","to":"end"}]
    })).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&definition_path).unwrap();
    let work = root.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let mut store = Store::open(&root.path().join("state.sqlite")).unwrap();
    store
        .create_flow("poll", &definition, &json!({}), &work)
        .unwrap();
    let state = State {
        store: Mutex::new(store),
        observer: Arc::new(|_| Ok(())),
        #[cfg(feature = "test-hooks")]
        code_trace: None,
        #[cfg(all(windows, feature = "test-hooks"))]
        vm_progress: None,
    };
    (root, state)
}

#[cfg(feature = "test-hooks")]
fn assert_trace(trace: &crate::code::diagnostics::Trace, expected: &[(u16, u64)]) {
    let snapshot = trace.snapshot();
    assert_eq!(snapshot.dropped, 0);
    assert_eq!(snapshot.pending, 0);
    assert_eq!(snapshot.records.len(), expected.len());
    assert_eq!(snapshot.attempted, expected.len());
    let mut call = None;
    for (record, (point, a)) in snapshot.records.iter().zip(expected) {
        assert_eq!(record.op, 5);
        if record.point == 1 {
            assert_ne!(Some(record.call), call);
            call = Some(record.call);
        } else {
            assert_eq!(Some(record.call), call);
        }
        assert_eq!((record.point, record.a, record.b), (*point, *a, 0));
    }
}

// This actor is invoked in an owned subprocess so a blocking-lock regression
// cannot leave a detached hung thread in the ordinary test process.
#[test]
#[ignore = "owned subprocess actor for same-thread held-guard polling"]
fn same_thread_busy_actor() {
    let (_root, state) = fixture();
    #[cfg(feature = "test-hooks")]
    let trace = crate::code::diagnostics::Trace::new(32).unwrap();
    #[cfg(feature = "test-hooks")]
    let state = State {
        code_trace: Some(trace.clone()),
        ..state
    };
    let guard = state.store.lock().unwrap();
    let before = guard.latest_sequence().unwrap();
    assert_eq!(state.try_code_cancelled("poll").unwrap(), None);
    assert_eq!(guard.latest_sequence().unwrap(), before);
    #[cfg(feature = "test-hooks")]
    assert_trace(&trace, &[(1, 0), (33, 0)]);
    let local = CancellationToken::new();
    local.cancel();
    assert!(state.poll_active_code_cancelled("poll", &local).unwrap());
    #[cfg(feature = "test-hooks")]
    assert_trace(&trace, &[(1, 0), (33, 0)]);
    assert!(
        !state
            .poll_active_code_cancelled("poll", &CancellationToken::new())
            .unwrap()
    );
    #[cfg(feature = "test-hooks")]
    assert_trace(&trace, &[(1, 0), (33, 0), (1, 0), (33, 0)]);
    drop(guard);
}

#[test]
fn held_guard_probe_is_bounded_and_actually_runs_the_actor() {
    use std::{
        io::Read,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let module = module_path!().split_once("::").unwrap().1;
    let actor = format!("{module}::same_thread_busy_actor");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &actor, "--ignored", "--nocapture"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("same-thread busy probe did not finish; owned actor reaped");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(4097)
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(stdout.len() <= 4096);
    assert!(status.success(), "owned actor failed");
    assert!(
        stdout.contains(&format!("test {actor} ... ok")),
        "exact actor did not run"
    );
    assert!(stdout.contains("1 passed; 0 failed"));
}

#[test]
fn free_read_tracks_real_running_then_durable_cancellation_without_writing() {
    let (_root, state) = fixture();
    let before = state.store.lock().unwrap().latest_sequence().unwrap();
    assert_eq!(state.try_code_cancelled("poll").unwrap(), Some(false));
    assert_eq!(
        state.store.lock().unwrap().latest_sequence().unwrap(),
        before
    );
    state
        .store
        .lock()
        .unwrap()
        .terminate("poll", FlowStatus::Cancelled, "independent_cancel")
        .unwrap();
    let after = state.store.lock().unwrap().latest_sequence().unwrap();
    assert_eq!(state.try_code_cancelled("poll").unwrap(), Some(true));
    assert!(
        state
            .poll_active_code_cancelled("poll", &CancellationToken::new())
            .unwrap()
    );
    assert_eq!(
        state.store.lock().unwrap().latest_sequence().unwrap(),
        after
    );
}

#[test]
fn real_failed_flow_is_not_treated_as_running() {
    let (_root, state) = fixture();
    state
        .store
        .lock()
        .unwrap()
        .terminate("poll", FlowStatus::Failed, "independent_failure")
        .unwrap();
    assert_eq!(state.try_code_cancelled("poll").unwrap(), Some(true));
}

#[test]
fn local_cancellation_precedes_a_poisoned_store_but_uncancelled_does_not_hide_poison() {
    let (_root, state) = fixture();
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = state.store.lock().unwrap();
        panic!("controlled mutex poison");
    }));
    assert!(poisoned.is_err());
    let local = CancellationToken::new();
    local.cancel();
    assert!(state.poll_active_code_cancelled("poll", &local).unwrap());
    assert!(matches!(
        state.try_code_cancelled("poll"),
        Err(Error::Corrupt)
    ));
    assert!(matches!(
        state.poll_active_code_cancelled("poll", &CancellationToken::new()),
        Err(Error::Corrupt)
    ));
}

#[test]
fn missing_row_and_real_sql_failure_remain_errors() {
    let (_root, state) = fixture();
    assert!(matches!(
        state.try_code_cancelled("missing"),
        Err(Error::Storage)
    ));
    assert!(matches!(
        state.poll_active_code_cancelled("missing", &CancellationToken::new()),
        Err(Error::Storage)
    ));
    state
        .store
        .lock()
        .unwrap()
        .connection
        .execute_batch("ALTER TABLE flow_instances RENAME TO inaccessible_flow_fixture;")
        .unwrap();
    assert!(matches!(
        state.try_code_cancelled("poll"),
        Err(Error::Storage)
    ));
}

#[cfg(feature = "test-hooks")]
#[test]
fn successful_and_failed_sql_are_not_reported_as_busy() {
    for missing in [false, true] {
        let (_root, mut state) = fixture();
        let trace = crate::code::diagnostics::Trace::new(32).unwrap();
        state.code_trace = Some(trace.clone());
        if missing {
            assert!(matches!(
                state.try_code_cancelled("missing"),
                Err(Error::Storage)
            ));
        } else {
            assert_eq!(state.try_code_cancelled("poll").unwrap(), Some(false));
        }
        let ok = u64::from(!missing);
        assert_trace(&trace, &[(1, 0), (2, 0), (4, 0), (5, ok), (8, ok)]);
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn poison_trace_records_actual_guard_ownership_but_no_sql_or_busy() {
    let (_root, mut state) = fixture();
    let trace = crate::code::diagnostics::Trace::new(32).unwrap();
    state.code_trace = Some(trace.clone());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = state.store.lock().unwrap();
        panic!("controlled mutex poison");
    }));
    assert!(result.is_err());
    assert!(matches!(
        state.try_code_cancelled("poll"),
        Err(Error::Corrupt)
    ));
    assert_trace(&trace, &[(1, 0), (2, 0), (8, 0)]);
}
