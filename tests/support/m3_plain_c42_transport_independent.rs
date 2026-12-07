//! Independent retained-transport checks, mounted beneath the author's C3 DB fixture.
//! The lead alone freezes/builds/runs the helper and these finite exact cases.
use super::*;
use crate::agent_process::{journal, plain_custody::PlainIo};
use futures_util::FutureExt;
use std::{
    future::Future,
    pin::Pin,
    sync::atomic::AtomicUsize,
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

type Check<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

fn transport_fixture(label: &str, mode: &str) -> Native {
    let directory = tempfile::Builder::new()
        .prefix(&format!("acpflow-c42-transport-{label}-"))
        .tempdir()
        .unwrap();
    let base = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("C42_TRANSPORT_TASK_ROOT={}", base.display());
    let launcher = base.join("frozen-helper.exe");
    std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
    let bytes = std::fs::read(&launcher).unwrap();
    let asset = Asset {
        path: launcher.to_str().unwrap().into(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    };
    // Only a fixed executor-selected task executable is read from this variable.
    // The peer itself reads no environment or configuration and starts no child.
    let peer = selected("M3_PLAIN_IO_PEER");
    let runtime = json!({"command":peer,"args":[mode,base],"idle_ttl":"17s"});
    Native {
        lab: fixture_config(true, Some(asset), Some(runtime), Some(base.clone())),
        launcher,
        marker: base.join("completed"),
        nonce: uuid::Uuid::new_v4().to_string(),
    }
}

fn run_case(
    label: &str,
    mode: &str,
    check: impl for<'a> FnOnce(&'a mut Native, &'a PlainOwner) -> Check<'a>,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut n = transport_fixture(label, mode);
    let owner = owner(&mut n);
    runtime.block_on(async {
        let result = AssertUnwindSafe(check(&mut n, &owner)).catch_unwind().await;
        // Streams local to the check are destroyed before genuine final cleanup,
        // including on panic. No detached task or raw handle is cleanup authority.
        let cleanup = owner.retire(&mut n.lab.api).await;
        eprintln!("C42_TRANSPORT_FINALLY_RETIRE_OK={}", cleanup.is_ok());
        if let Err(panic) = result {
            resume_unwind(panic);
        }
        cleanup.unwrap();
        assert!(snapshot_path(n.lab.api.store.database_path(), &n.lab.root, &n.nonce).closed);
    });
}

fn snapshot_path(database: &std::path::Path, flow: &str, nonce: &str) -> journal::LaunchRecord {
    let reopened = Store::open_existing_integration(database).unwrap();
    reopened.verify_chain().unwrap();
    reopened
        .agent_launches(flow)
        .unwrap()
        .into_iter()
        .find(|record| record.nonce == nonce)
        .unwrap()
}

fn foreign(n: &Native) -> Caller {
    Caller {
        installation: n.lab.caller.installation.clone(),
        principal: n.lab.caller.principal.clone(),
        session: format!("session_{}", uuid::Uuid::new_v4().simple()),
    }
}

fn send(n: &mut Native, owner: &PlainOwner) {
    owner.record_owned(&mut n.lab.api).unwrap();
    let permit = owner
        .authorize(&mut n.lab.api, &n.lab.caller)
        .unwrap()
        .unwrap();
    owner.send(&n.lab.api, &n.lab.caller, permit).unwrap();
}

async fn ready(n: &Native) {
    let path = n.marker.parent().unwrap().join("ready");
    let started = Instant::now();
    while !path.is_file() {
        assert!(started.elapsed() < Duration::from_secs(30));
        tokio::task::yield_now().await;
    }
    assert_eq!(std::fs::read(path).unwrap(), b"park");
}

#[derive(Default)]
struct Counter(AtomicUsize);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn independent_c42_transport_known_send_roundtrip_eof_and_take_once() {
    run_case("roundtrip", "echo", |n, owner| {
        Box::pin(async move {
            assert!(owner.take_transport(&n.lab.api, &n.lab.caller).is_err());
            let accepted = owner
                .start_with_io(&n.lab.api, &n.lab.caller, PlainIo::prepare().await.unwrap())
                .unwrap();
            owner.record_owned(&mut n.lab.api).unwrap();
            let permit = owner
                .authorize(&mut n.lab.api, &n.lab.caller)
                .unwrap()
                .unwrap();
            assert!(owner.take_transport(&n.lab.api, &n.lab.caller).is_err());
            owner.send(&n.lab.api, &n.lab.caller, permit).unwrap();
            let (mut writer, mut reader) = owner.take_transport(&n.lab.api, &n.lab.caller).unwrap();
            assert!(owner.take_transport(&n.lab.api, &n.lab.caller).is_err());
            assert!(owner.start(&n.lab.api, &n.lab.caller).is_err());
            writer.write_all(b"independent!").await.unwrap();
            let mut response = [0; 12];
            reader.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"stdio-reply!");
            let mut tail = [0; 1];
            assert_eq!(reader.read(&mut tail).await.unwrap(), 0);
            assert_eq!(std::fs::read(&n.marker).unwrap(), b"echo");
            // EOF must come from the actual Runtime while authenticated helper
            // custody remains alive; retirement has not been requested yet.
            assert!(native_fact(accepted.ready()).0);
            assert!(!snapshot_path(n.lab.api.store.database_path(), &n.lab.root, &n.nonce).closed);
            drop(reader);
            drop(writer);
        })
    });
}

#[test]
fn independent_c42_transport_handoff_rechecks_fresh_authority() {
    run_case("fresh", "park", |n, owner| {
        Box::pin(async move {
            owner
                .start_with_io(&n.lab.api, &n.lab.caller, PlainIo::prepare().await.unwrap())
                .unwrap();
            send(n, owner);
            ready(n).await;
            assert!(owner.take_transport(&n.lab.api, &foreign(n)).is_err());
            n.lab.authority.live.store(false, Ordering::Release);
            let refused = owner.take_transport(&n.lab.api, &n.lab.caller).is_err();
            n.lab.authority.live.store(true, Ordering::Release);
            assert!(refused);
            let held = n.lab.authority.lock.lock().unwrap().take();
            let refused = owner.take_transport(&n.lab.api, &n.lab.caller).is_err();
            *n.lab.authority.lock.lock().unwrap() = held;
            assert!(refused);
            let held = n.lab.api.store.integration_context.lock().unwrap().take();
            let refused = owner.take_transport(&n.lab.api, &n.lab.caller).is_err();
            *n.lab.api.store.integration_context.lock().unwrap() = held;
            assert!(refused);
            let streams = owner.take_transport(&n.lab.api, &n.lab.caller).unwrap();
            drop(streams);
        })
    });
}

#[test]
fn independent_c42_transport_unknown_sending_never_hands_out() {
    run_case("unknown-send", "park", |n, owner| {
        Box::pin(async move {
            owner
                .start_with_io(&n.lab.api, &n.lab.caller, PlainIo::prepare().await.unwrap())
                .unwrap();
            owner.record_owned(&mut n.lab.api).unwrap();
            let permit = owner
                .authorize(&mut n.lab.api, &n.lab.caller)
                .unwrap()
                .unwrap();
            journal::lose_plain_sending_observation();
            assert!(matches!(
                owner.send(&n.lab.api, &n.lab.caller, permit),
                Err(crate::Error::Storage)
            ));
            assert!(owner.take_transport(&n.lab.api, &n.lab.caller).is_err());
            assert!(
                owner
                    .authorize(&mut n.lab.api, &n.lab.caller)
                    .unwrap()
                    .is_none()
            );
            assert!(!n.marker.parent().unwrap().join("ready").exists());
        })
    });
}

#[test]
fn independent_c42_transport_both_leases_block_closed_and_revoke_pending_read() {
    run_case("leases", "park", |n, owner| {
        Box::pin(async move {
            owner
                .start_with_io(&n.lab.api, &n.lab.caller, PlainIo::prepare().await.unwrap())
                .unwrap();
            send(n, owner);
            ready(n).await;
            let (writer, mut reader) = owner.take_transport(&n.lab.api, &n.lab.caller).unwrap();
            let counter = Arc::new(Counter::default());
            let waker = Waker::from(counter.clone());
            let mut cx = Context::from_waker(&waker);
            let mut bytes = [0; 16];
            let mut buffer = ReadBuf::new(&mut bytes);
            assert!(
                Pin::new(&mut reader)
                    .poll_read(&mut cx, &mut buffer)
                    .is_pending()
            );
            counter.0.store(0, Ordering::SeqCst);
            let database = n.lab.api.store.database_path().to_owned();
            let mut retirement = Box::pin(owner.retire(&mut n.lab.api));
            assert!(retirement.as_mut().poll(&mut cx).is_pending());
            assert!(counter.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(
                Pin::new(&mut reader).poll_read(&mut cx, &mut buffer),
                Poll::Ready(Err(_))
            ));
            assert!(!snapshot_path(&database, &n.lab.root, &n.nonce).closed);
            drop(reader);
            assert!(retirement.as_mut().poll(&mut cx).is_pending());
            assert!(!snapshot_path(&database, &n.lab.root, &n.nonce).closed);
            drop(writer);
            retirement.await.unwrap();
            assert!(snapshot_path(&database, &n.lab.root, &n.nonce).closed);
        })
    });
}

#[test]
fn independent_c42_transport_failed_io_start_cannot_fall_back_to_null() {
    run_case("failed-start", "park", |n, owner| {
        Box::pin(async move {
            assert!(
                owner
                    .start_with_io(&n.lab.api, &foreign(n), PlainIo::prepare().await.unwrap())
                    .is_err()
            );
            assert!(owner.start(&n.lab.api, &n.lab.caller).is_err());
            assert!(owner.take_transport(&n.lab.api, &n.lab.caller).is_err());
            assert!(!n.marker.exists());
        })
    });
    for kind in ["parent-preextracted", "child-preextracted", "revoked-io"] {
        run_case(kind, "park", move |n, owner| {
            Box::pin(async move {
                let mut io = PlainIo::prepare().await.unwrap();
                let mut detached_parents = None;
                let mut detached_children = None;
                match kind {
                    "parent-preextracted" => {
                        detached_parents = Some(io.take_parent_streams().unwrap());
                    }
                    "child-preextracted" => {
                        detached_children = Some(io.take_child_stdio().unwrap());
                    }
                    "revoked-io" => io.revoker().revoke().unwrap(),
                    _ => unreachable!(),
                }
                assert!(owner.start_with_io(&n.lab.api, &n.lab.caller, io).is_err());
                assert!(owner.start(&n.lab.api, &n.lab.caller).is_err());
                assert!(owner.take_transport(&n.lab.api, &n.lab.caller).is_err());
                let pending = snapshot_path(n.lab.api.store.database_path(), &n.lab.root, &n.nonce);
                assert!(pending.ready.is_none() && !pending.authorized && !pending.closed);
                assert!(!n.marker.exists());
                assert!(!n.marker.parent().unwrap().join("ready").exists());
                // Still-held detached endpoints never became authorized helper
                // transport. Drop them only after the negative assertions; the
                // real finally path must subsequently retire Pending custody.
                drop(detached_parents);
                drop(detached_children);
            })
        });
    }
}
