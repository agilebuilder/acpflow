#![cfg(feature = "test-hooks")]
use acpflow::{
    Error,
    acp::{EventSink, Pool},
    definition::{Permission, Runtime},
    envelope::StopReason,
};
use serde_json::Value;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

fn runtime(ttl: &str) -> Runtime {
    Runtime {
        command: env!("CARGO_BIN_EXE_acp-test-agent").into(),
        args: vec![],
        idle_ttl: ttl.into(),
        secret_env_allowlist: vec![],
    }
}
type Events = Arc<Mutex<Vec<(String, Value)>>>;
fn sink() -> (EventSink, Events) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let target = events.clone();
    (
        Arc::new(move |kind, payload| {
            target.lock().unwrap().push((kind.into(), payload));
            Ok(())
        }),
        events,
    )
}
#[tokio::test]
async fn completed_rpc_is_not_polled_again_when_human_suspension_wins_after_response() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::new(1);
    let (log, events) = sink();
    let session = pool
        .get_or_spawn(
            ("runtime", "race"),
            &runtime("5m"),
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    session
        .open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    session.suspend_completed_response_once();
    let result = session
        .prompt(
            "hello",
            log.clone(),
            CancellationToken::new(),
            Duration::from_secs(5),
        )
        .await;
    assert!(matches!(result, Err(Error::AwaitingHuman)));
    assert!(session.healthy());
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|(kind, payload)| kind == "usage_update"
                && payload["source"] == "interrupted_prompt"
                && payload["usage"]["input_tokens"] == 3
                && payload["usage"]["output_tokens"] == 5)
    );
    let next = session
        .prompt(
            "again",
            log,
            CancellationToken::new(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(next.usage.input_tokens, Some(3));
    pool.shutdown().await;
}
#[tokio::test]
async fn pool_reuses_serializes_collects_usage_reaps_and_heals_dirty_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::new(2);
    let (log, events) = sink();
    let runtime = runtime("100ms");
    let s = pool
        .get_or_spawn(
            ("r", "a"),
            &runtime,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    let ready = Arc::new(Mutex::new(None));
    let target = ready.clone();
    let id = s
        .open(
            None,
            log.clone(),
            Arc::new(move |s| {
                *target.lock().unwrap() = Some(s.to_string());
                Ok(())
            }),
        )
        .await
        .unwrap();
    assert_eq!(ready.lock().unwrap().as_ref(), Some(&id));
    let reused = pool
        .get_or_spawn(
            ("r", "a"),
            &runtime,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    assert_eq!(s.pid(), reused.pid());
    let (a, b) = tokio::join!(
        s.prompt(
            "slow-a",
            log.clone(),
            CancellationToken::new(),
            Duration::from_secs(3)
        ),
        reused.prompt(
            "slow-b",
            log.clone(),
            CancellationToken::new(),
            Duration::from_secs(3)
        )
    );
    let a = a.unwrap();
    b.unwrap();
    assert_eq!(a.text, "hello world");
    assert_eq!(a.stop_reason, StopReason::EndTurn);
    assert_eq!(a.usage.input_tokens, Some(3));
    assert_eq!(a.usage.cache_read_tokens, Some(7));
    let order = std::fs::read_to_string(dir.path().join("order")).unwrap();
    assert_eq!(
        order.lines().collect::<Vec<_>>(),
        ["start:slow-a", "end:slow-a", "start:slow-b", "end:slow-b"]
    );
    assert!(
        events
            .lock()
            .unwrap()
            .windows(2)
            .any(|pair| pair[0].0 == "session_update" && pair[1].0 == "node_progress")
    );
    assert!(matches!(
        s.prompt(
            "die",
            log.clone(),
            CancellationToken::new(),
            Duration::from_secs(3)
        )
        .await,
        Err(Error::Agent)
    ));
    let healed = pool
        .get_or_spawn(
            ("r", "a"),
            &runtime,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    assert_ne!(s.pid(), healed.pid());
    healed
        .open(Some(&id), log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    drop(s);
    drop(reused);
    drop(healed);
    tokio::time::sleep(Duration::from_millis(350)).await;
    pool.reap_idle().await;
    assert!(pool.pids().await.is_empty());
    pool.shutdown().await;
}
#[tokio::test]
async fn cancellation_is_sent_and_unavailable_resume_is_explicit() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::new(1);
    let (log, events) = sink();
    let s = pool
        .get_or_spawn(
            ("r", "a"),
            &runtime("5m"),
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        s.open(Some("missing"), log.clone(), Arc::new(|_| Ok(())))
            .await,
        Err(Error::SessionUnavailable)
    ));
    s.open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let token = CancellationToken::new();
    let trigger = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        trigger.cancel();
    });
    assert!(matches!(
        s.prompt("wait", log.clone(), token, Duration::from_secs(4))
            .await,
        Err(Error::AgentCancelled)
    ));
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|(k, _)| k == "cancel_sent")
    );
    assert!(
        std::fs::read_to_string(dir.path().join("order"))
            .unwrap()
            .contains("cancel")
    );
    pool.shutdown().await;
}

#[tokio::test]
async fn protocol_files_are_constrained_and_default_policy_denies_write() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ok"), "visible").unwrap();
    std::fs::write(dir.path().join(".env"), "synthetic").unwrap();
    let pool = Pool::new(2);
    let (log, _) = sink();
    let s = pool
        .get_or_spawn(
            ("r", "read"),
            &runtime("5m"),
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    s.open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    for (prompt, expected) in [
        ("read:ok", "visible"),
        ("read:.env", "DENIED"),
        ("read:../outside", "DENIED"),
        ("write:new", "DENIED"),
    ] {
        assert_eq!(
            s.prompt(
                prompt,
                log.clone(),
                CancellationToken::new(),
                Duration::from_secs(3)
            )
            .await
            .unwrap()
            .text,
            expected
        );
    }
    let writer = pool
        .get_or_spawn(
            ("r", "write"),
            &runtime("5m"),
            dir.path(),
            &[],
            &Permission::AutoApprove,
            log.clone(),
        )
        .await
        .unwrap();
    writer
        .open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    assert_eq!(
        writer
            .prompt(
                "write:new",
                log.clone(),
                CancellationToken::new(),
                Duration::from_secs(3)
            )
            .await
            .unwrap()
            .text,
        "WRITTEN"
    );
    assert_eq!(
        writer
            .prompt(
                "write:../outside",
                log,
                CancellationToken::new(),
                Duration::from_secs(3)
            )
            .await
            .unwrap()
            .text,
        "DENIED"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("new")).unwrap(),
        "written"
    );
    pool.shutdown().await;
}
#[tokio::test]
async fn timeout_cancels_and_capacity_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::new(1);
    let (log, events) = sink();
    let r = runtime("5m");
    let s = pool
        .get_or_spawn(
            ("r", "a"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        pool.get_or_spawn(
            ("r", "b"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone()
        )
        .await,
        Err(Error::Busy)
    ));
    s.open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    assert!(matches!(
        s.prompt(
            "wait",
            log,
            CancellationToken::new(),
            Duration::from_millis(150)
        )
        .await,
        Err(Error::AgentTimeout)
    ));
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|(k, _)| k == "cancel_sent")
    );
    pool.shutdown().await;
}
#[tokio::test]
async fn resumed_same_session_across_processes_shares_serial_lock() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::new(2);
    let (log, _) = sink();
    let r = runtime("5m");
    let a = pool
        .get_or_spawn(
            ("r", "a"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    let id = a
        .open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let b = pool
        .get_or_spawn(
            ("r", "b"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    b.open(Some(&id), log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let (x, y) = tokio::join!(
        a.prompt(
            "slow-a",
            log.clone(),
            CancellationToken::new(),
            Duration::from_secs(3)
        ),
        b.prompt(
            "slow-b",
            log,
            CancellationToken::new(),
            Duration::from_secs(3)
        )
    );
    x.unwrap();
    y.unwrap();
    let order = std::fs::read_to_string(dir.path().join("order")).unwrap();
    assert_eq!(
        order.lines().collect::<Vec<_>>(),
        ["start:slow-a", "end:slow-a", "start:slow-b", "end:slow-b"]
    );
    pool.shutdown().await;
}
#[tokio::test]
async fn failed_event_persistence_never_returns_a_successful_turn() {
    for failed_kind in ["session_update", "node_progress"] {
        let dir = tempfile::tempdir().unwrap();
        let pool = Pool::new(1);
        let (log, _) = sink();
        let s = pool
            .get_or_spawn(
                ("r", "a"),
                &runtime("5m"),
                dir.path(),
                &[],
                &Permission::Inherit,
                log.clone(),
            )
            .await
            .unwrap();
        s.open(None, log, Arc::new(|_| Ok(()))).await.unwrap();
        let failure: EventSink = Arc::new(move |kind, _| {
            if kind == failed_kind {
                Err(Error::Storage)
            } else {
                Ok(())
            }
        });
        assert!(matches!(
            s.prompt(
                "hello",
                failure,
                CancellationToken::new(),
                Duration::from_secs(3)
            )
            .await,
            Err(Error::Storage)
        ));
        assert!(!s.healthy());
        pool.shutdown().await;
    }
}
#[tokio::test]
async fn aborting_a_turn_invalidates_the_connection_before_the_next_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::new(1);
    let (log, _) = sink();
    let r = runtime("5m");
    let s = pool
        .get_or_spawn(
            ("r", "a"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    s.open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let task_session = s.clone();
    let task_log = log.clone();
    let task = tokio::spawn(async move {
        task_session
            .prompt(
                "slow-aborted",
                task_log,
                CancellationToken::new(),
                Duration::from_secs(3),
            )
            .await
    });
    for _ in 0..100 {
        if std::fs::read_to_string(dir.path().join("order"))
            .unwrap_or_default()
            .contains("start:slow-aborted")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        std::fs::read_to_string(dir.path().join("order"))
            .unwrap()
            .contains("start:slow-aborted")
    );
    task.abort();
    assert!(matches!(task.await,Err(error) if error.is_cancelled()));
    assert!(!s.healthy());
    let next = pool
        .get_or_spawn(
            ("r", "a"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    assert_ne!(s.pid(), next.pid());
    next.open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    next.prompt(
        "second",
        log,
        CancellationToken::new(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    pool.shutdown().await;
}
#[tokio::test]
async fn colliding_new_ids_are_independent_and_ambiguous_resume_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::new(3);
    let (log, _) = sink();
    let mut r = runtime("5m");
    r.args.push("--same-id".into());
    let a = pool
        .get_or_spawn(
            ("r", "a"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    let id = a
        .open(None, log.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let b = pool
        .get_or_spawn(
            ("r", "b"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        b.open(None, log.clone(), Arc::new(|_| Ok(())))
            .await
            .unwrap(),
        id
    );
    let (x, y) = tokio::join!(
        a.prompt(
            "slow-a",
            log.clone(),
            CancellationToken::new(),
            Duration::from_secs(3)
        ),
        b.prompt(
            "slow-b",
            log.clone(),
            CancellationToken::new(),
            Duration::from_secs(3)
        )
    );
    x.unwrap();
    y.unwrap();
    let order = std::fs::read_to_string(dir.path().join("order")).unwrap();
    let rows: Vec<_> = order.lines().collect();
    assert!(rows[0].starts_with("start:"));
    assert!(rows[1].starts_with("start:"), "{rows:?}");
    let c = pool
        .get_or_spawn(
            ("r", "c"),
            &r,
            dir.path(),
            &[],
            &Permission::Inherit,
            log.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        c.open(Some(&id), log, Arc::new(|_| Ok(()))).await,
        Err(Error::Conflict)
    ));
    pool.shutdown().await;
}
async fn wait_for_marker(path: &std::path::Path) {
    for _ in 0..300 {
        if path.is_file() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("peer did not reach requested lifecycle boundary");
}
#[tokio::test]
async fn aborted_initialization_reaps_the_child_outside_the_pool() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::new(1);
    let (log, events) = sink();
    let mut r = runtime("5m");
    r.args.push("--slow-init".into());
    let task_pool = pool.clone();
    let cwd = dir.path().to_path_buf();
    let task = tokio::spawn(async move {
        task_pool
            .get_or_spawn(("r", "a"), &r, &cwd, &[], &Permission::Inherit, log)
            .await
    });
    wait_for_marker(&dir.path().join("initializing")).await;
    task.abort();
    assert!(matches!(task.await,Err(error) if error.is_cancelled()));
    pool.shutdown().await;
    for _ in 0..300 {
        if events
            .lock()
            .unwrap()
            .iter()
            .any(|(kind, _)| kind == "process_exit")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let events = events.lock().unwrap();
    let spawned = events
        .iter()
        .find(|(kind, _)| kind == "process_spawned")
        .unwrap();
    let exited = events
        .iter()
        .find(|(kind, _)| kind == "process_exit")
        .expect("unowned initializing child was not reaped");
    assert_eq!(spawned.1["pid"], exited.1["pid"]);
}
#[tokio::test]
async fn aborted_pending_new_and_resume_cannot_be_reused() {
    for resume in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let pool = Pool::new(1);
        let (log, _) = sink();
        let mut r = runtime("5m");
        r.args.push("--slow-open".into());
        let session = pool
            .get_or_spawn(
                ("r", "a"),
                &r,
                dir.path(),
                &[],
                &Permission::Inherit,
                log.clone(),
            )
            .await
            .unwrap();
        let task_session = session.clone();
        let task_log = log.clone();
        let task = tokio::spawn(async move {
            task_session
                .open(
                    if resume {
                        Some("pending-session")
                    } else {
                        None
                    },
                    task_log,
                    Arc::new(|_| Ok(())),
                )
                .await
        });
        wait_for_marker(&dir.path().join(if resume {
            "opening-resume"
        } else {
            "opening-new"
        }))
        .await;
        task.abort();
        assert!(matches!(task.await,Err(error) if error.is_cancelled()));
        assert!(!session.healthy());
        let next = pool
            .get_or_spawn(("r", "a"), &r, dir.path(), &[], &Permission::Inherit, log)
            .await
            .unwrap();
        assert_ne!(session.pid(), next.pid());
        pool.shutdown().await;
    }
}
