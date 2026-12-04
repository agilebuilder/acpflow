//! Independent task-ownership oracle. No native-close or ledger claim.
use super::owned_code::OwnedCode;
use crate::{Error, code::CodeError};
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

fn pending(future: std::pin::Pin<&mut impl Future>) {
    assert!(matches!(
        future.poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
}

async fn held_job(
    owned: Arc<OwnedCode>,
) -> (tokio::task::JoinHandle<crate::Result<()>>, mpsc::Sender<()>) {
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, held) = mpsc::channel();
    let parent = tokio::spawn(async move {
        owned
            .run(move || {
                started.send(()).unwrap();
                held.recv().unwrap();
                Ok(())
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), ready)
        .await
        .unwrap()
        .unwrap();
    (parent, release)
}

#[tokio::test]
async fn abandoned_parent_cannot_abandon_blocking_join() {
    let owned = Arc::new(OwnedCode::default());
    let (parent, release) = held_job(owned.clone()).await;
    parent.abort();
    assert!(parent.await.unwrap_err().is_cancelled());
    let mut stop = Box::pin(owned.interrupt_and_join());
    pending(stop.as_mut());
    assert!(owned.stopped());
    let forbidden = Arc::new(AtomicUsize::new(0));
    let probe = forbidden.clone();
    assert!(matches!(
        owned
            .run(move || {
                probe.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await,
        Err(Error::Busy)
    ));
    assert_eq!(forbidden.load(Ordering::SeqCst), 0);
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), stop)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn cancelled_wait_does_not_forget_unfinished_join() {
    let owned = Arc::new(OwnedCode::default());
    let (parent, release) = held_job(owned.clone()).await;
    parent.abort();
    assert!(parent.await.unwrap_err().is_cancelled());
    {
        let mut abandoned_wait = Box::pin(owned.interrupt_and_join());
        pending(abandoned_wait.as_mut());
    }
    let mut retry = Box::pin(owned.interrupt_and_join());
    pending(retry.as_mut());
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), retry)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_and_admission_have_no_unowned_winner() {
    let owned = Arc::new(OwnedCode::default());
    let barrier = Arc::new(tokio::sync::Barrier::new(17));
    let executed = Arc::new(AtomicUsize::new(0));
    let mut callers = Vec::new();
    for _ in 0..16 {
        let owned = owned.clone();
        let barrier = barrier.clone();
        let executed = executed.clone();
        callers.push(tokio::spawn(async move {
            barrier.wait().await;
            owned
                .run(move || {
                    executed.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
        }));
    }
    barrier.wait().await;
    tokio::time::timeout(Duration::from_secs(10), owned.interrupt_and_join())
        .await
        .unwrap()
        .unwrap();
    let stopped_count = executed.load(Ordering::SeqCst);
    let mut accepted = 0;
    let mut denied = 0;
    for caller in callers {
        match caller.await.unwrap() {
            Ok(()) => accepted += 1,
            Err(Error::Busy) => denied += 1,
            _ => panic!("unexpected admission result"),
        }
    }
    assert_eq!(accepted + denied, 16);
    assert_eq!(accepted, stopped_count);
    assert_eq!(executed.load(Ordering::SeqCst), stopped_count);
    assert!(matches!(owned.run(|| Ok(())).await, Err(Error::Busy)));
}

#[tokio::test]
async fn blocking_panic_is_joined_and_reported_without_reopening_admission() {
    let owned = OwnedCode::default();
    assert!(matches!(
        owned
            .run(|| -> crate::Result<()> { panic!("independent owned task panic") })
            .await,
        Err(Error::Code(CodeError::Worker))
    ));
    tokio::time::timeout(Duration::from_secs(10), owned.interrupt_and_join())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(owned.run(|| Ok(())).await, Err(Error::Busy)));
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
#[ignore = "owned subprocess actor for the actual Engine Code dispatch path"]
async fn real_code_actor() {
    use crate::{
        definition::LoadedDefinition,
        integration::{facade::Integration, request::Request},
        store::Store,
    };
    use serde_json::json;
    let root = std::path::PathBuf::from(std::env::var_os("M3_JOIN_ACTOR_ROOT").unwrap());
    let db = root.join("state.db");
    let work = root.join("work");
    std::fs::create_dir(&work).unwrap();
    let source = root.join("flow.json");
    std::fs::write(&source, json!({
        "acpflow_version":"1", "flow":{"id":"independent-join","contract_version":"1"},
        "runtimes":{}, "nodes":[{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return 7;"}],
        "edges":[{"id":"enter","from":"start","to":"compute"},{"id":"leave","from":"compute","to":"end"}]
    }).to_string()).unwrap();
    let loaded = LoadedDefinition::load(&source).unwrap();
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let revision = api.register_workflow("join", &loaded, &work).unwrap();
    let (principal, token) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "join", &revision).unwrap();
    let caller = api.authenticate(&principal, &token).unwrap();
    let request = Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"join","revision":revision,"input":{},"idempotencyKey":"actual-code-join"})).unwrap()).unwrap();
    let receipt = api.start(&caller, &request).unwrap();
    let mut controller = receipt.controller.unwrap();
    let flow = controller.flow_id().to_owned();
    let physical = Store::open_read_only(&db)
        .unwrap()
        .nodes(&flow)
        .unwrap()
        .into_iter()
        .find(|node| node.node_id == "compute")
        .unwrap()
        .id;
    // This actor is the sole selected test in its own process. No concurrent
    // threads exist yet, and no secret material enters these hook variables.
    unsafe {
        std::env::set_var(
            "ACPFLOW_TEST_PAUSE",
            format!("code-before-dispatch:{physical}"),
        );
        std::env::set_var("ACPFLOW_TEST_MARKER", root.join("held"));
        std::env::set_var("ACPFLOW_TEST_RELEASE", root.join("release"));
    }
    let engine = controller.make_engine(Arc::new(|_| Ok(())), None).unwrap();
    let running = engine.clone();
    let parent = tokio::spawn(async move { running.drive(&flow).await });
    tokio::time::timeout(Duration::from_secs(10), async {
        while !root.join("held").exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let control = controller.control();
    control.quarantine().unwrap();
    let retained = control.quarantined_engine().unwrap().unwrap();
    parent.abort();
    assert!(matches!(parent.await, Err(error) if error.is_cancelled()));
    drop(engine);
    let mut stop = Box::pin(retained.stop_quarantined_driver());
    pending(stop.as_mut());
    std::fs::write(root.join("ready"), b"quarantined-and-waiting").unwrap();
    stop.await.unwrap();
    let store = Store::open_read_only(&db).unwrap();
    assert_eq!(
        store.flow(&receipt.view.flow_id).unwrap().status,
        crate::state::FlowStatus::Running
    );
    assert!(store.lock_flow(&receipt.view.operation_id).is_err());
    assert!(
        !store
            .events(Some(&receipt.view.flow_id))
            .unwrap()
            .iter()
            .any(|event| matches!(
                event.kind.as_str(),
                "CancelRequested"
                    | "NodeComplete"
                    | "NodeFailed"
                    | "NodeCancelled"
                    | "FlowFailed"
                    | "FlowSucceeded"
                    | "IntegrationDriverDetached"
            ))
    );
    let phase: String = rusqlite::Connection::open(&db)
        .unwrap()
        .query_row(
            "SELECT phase FROM integration_controllers WHERE operation_id=?1",
            [&receipt.view.operation_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(phase, "quiescing");
    drop(retained);
    assert!(matches!(
        control.stop_runtime_after_quarantine().await,
        Err(Error::Busy)
    ));
    std::fs::write(root.join("done"), b"joined-without-durable-close").unwrap();
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn actual_engine_code_path_retains_join_without_cancelling_or_detaching() {
    let root = tempfile::tempdir().unwrap();
    let actor = format!(
        "{}::real_code_actor",
        module_path!().split_once("::").unwrap().1
    );
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &actor, "--ignored", "--nocapture"])
        .env("M3_JOIN_ACTOR_ROOT", root.path())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        while !root.path().join("ready").exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "actor exited before its held Code join"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(child.try_wait().unwrap().is_none());
    assert!(!root.path().join("done").exists());
    std::fs::write(root.path().join("release"), b"release").unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(15), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert_eq!(
        std::fs::read(root.path().join("done")).unwrap(),
        b"joined-without-durable-close"
    );
}
