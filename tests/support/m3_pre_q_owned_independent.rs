//! Independent component oracle for Engine::stop_owned_execution.
//! Intended child of engine under cfg(all(test, feature = "integration")).
//! Synthetic tracked work only: no Runtime, Code worker, native owner, Q or D.
use super::Engine;
use crate::{Error, store::Store};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    sync::oneshot,
    task::{JoinHandle, JoinSet},
};

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("independent ownership barrier timed out")
}
fn assert_pending(future: Pin<&mut impl Future>) {
    assert!(matches!(
        future.poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
}
fn engine() -> (tempfile::TempDir, Arc<Engine>) {
    let root = tempfile::tempdir().unwrap();
    let store = Store::open(&root.path().join("engine.db")).unwrap();
    let engine = Arc::new(Engine::new(store, Arc::new(|_| Ok(()))));
    (root, engine)
}

// The receiver blocks a real tracked future's destructor, rather than merely
// holding a coordinator result or an unrelated notification future.
struct HeldFamily {
    polled: Option<oneshot::Sender<()>>,
    dropping: Option<oneshot::Sender<()>>,
    release: mpsc::Receiver<()>,
}
impl Future for HeldFamily {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if let Some(send) = self.get_mut().polled.take() {
            let _ = send.send(());
        }
        Poll::Pending
    }
}
impl Drop for HeldFamily {
    fn drop(&mut self) {
        if let Some(send) = self.dropping.take() {
            let _ = send.send(());
        }
        // Dropping the test-side sender also unblocks on panic/unwind.
        let _ = self.release.recv();
    }
}
async fn held_family(engine: &Engine) -> (JoinSet<()>, mpsc::Sender<()>) {
    let (polled, ready) = oneshot::channel();
    let (dropping, entered_drop) = oneshot::channel();
    let (release, held) = mpsc::channel();
    let mut coordinator = JoinSet::new();
    engine
        .owned_family
        .spawn(
            &mut coordinator,
            HeldFamily {
                polled: Some(polled),
                dropping: Some(dropping),
                release: held,
            },
        )
        .unwrap();
    bounded(ready).await.unwrap();
    coordinator.abort_all();
    bounded(entered_drop).await.unwrap();
    (coordinator, release)
}
async fn held_code(engine: &Arc<Engine>) -> (JoinHandle<crate::Result<()>>, mpsc::Sender<()>) {
    let (entered, ready) = oneshot::channel();
    let (release, held) = mpsc::channel();
    let owned = engine.owned_code.clone();
    let caller = tokio::spawn(async move {
        owned
            .run(move || {
                let _ = entered.send(());
                let _ = held.recv();
                Ok(())
            })
            .await
    });
    bounded(ready).await.unwrap();
    (caller, release)
}
async fn assert_closed_admission(engine: &Engine) {
    let executions = Arc::new(AtomicUsize::new(0));
    let code = executions.clone();
    assert!(matches!(
        engine
            .owned_code
            .run(move || {
                code.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await,
        Err(Error::Busy)
    ));
    let family = executions.clone();
    let mut coordinator = JoinSet::new();
    assert!(matches!(
        engine.owned_family.spawn(&mut coordinator, async move {
            family.fetch_add(1, Ordering::SeqCst);
        }),
        Err(Error::AgentCancelled)
    ));
    assert!(coordinator.is_empty());
    assert_eq!(executions.load(Ordering::SeqCst), 0);
}
async fn family_joined(coordinator: &mut JoinSet<()>) {
    let outcome = bounded(coordinator.join_next()).await.unwrap();
    assert!(matches!(outcome, Err(error) if error.is_cancelled()));
    assert!(coordinator.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_q_cancelled_wait_retains_family_destructor_and_blocking_completion() {
    let (_root, engine) = engine();
    let (mut family, release_family) = held_family(&engine).await;
    let (caller, release_code) = held_code(&engine).await;
    // Cancel the async Code caller too: its tracked blocking join must survive.
    caller.abort();
    assert!(bounded(caller).await.unwrap_err().is_cancelled());
    {
        let mut cancelled_wait = Box::pin(engine.stop_owned_execution());
        assert_pending(cancelled_wait.as_mut());
        assert_closed_admission(&engine).await;
    }
    let mut retained_wait = Box::pin(engine.stop_owned_execution());
    assert_pending(retained_wait.as_mut());
    release_family.send(()).unwrap();
    family_joined(&mut family).await;
    // Family destructor has really completed; the actual blocking closure has not.
    assert_pending(retained_wait.as_mut());
    release_code.send(()).unwrap();
    bounded(retained_wait).await.unwrap();
    assert_closed_admission(&engine).await;
    bounded(engine.stop_owned_execution()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_q_completed_code_cannot_hide_unfinished_family_destructor() {
    let (_root, engine) = engine();
    let (mut family, release_family) = held_family(&engine).await;
    let (caller, release_code) = held_code(&engine).await;
    let mut stopping = Box::pin(engine.stop_owned_execution());
    assert_pending(stopping.as_mut());
    assert_closed_admission(&engine).await;
    release_code.send(()).unwrap();
    bounded(caller).await.unwrap().unwrap();
    // Joining the actual Code caller does not confirm tracked family destruction.
    assert_pending(stopping.as_mut());
    release_family.send(()).unwrap();
    family_joined(&mut family).await;
    bounded(stopping).await.unwrap();
    assert_closed_admission(&engine).await;
}
