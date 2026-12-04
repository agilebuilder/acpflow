#![cfg(all(feature = "integration", feature = "test-hooks"))]
//! Independent trusted expiry and real ACP flush-order tests, not native load.
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        acp,
        conversation::{Conversation, RetentionPolicy},
        facade::{Caller, Integration, StartReceipt},
        profile::{LaunchProfile, Registration},
        replay::{ExpiredPage, ReplayError},
        request::Request,
        wire::Disconnect,
    },
    state::FlowStatus,
    store::Store,
};
use futures_util::task::AtomicWaker;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::{Semaphore, mpsc},
};

async fn bounded<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(45), f)
        .await
        .expect("bounded deterministic protocol progress")
}
fn command(v: Value) -> Request {
    Request::parse(&serde_json::to_vec(&v).unwrap()).unwrap()
}
struct Lab {
    _temp: tempfile::TempDir,
    db: PathBuf,
    profile: PathBuf,
    api: Integration,
    caller: Caller,
    conversation: Conversation,
    revision: String,
}
impl Lab {
    fn new(items: u16, bytes: u64) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let owner = root.join("owner");
        LaunchProfile::create_directory(&owner).unwrap();
        let path = root.join("flow.json");
        std::fs::write(&path,json!({"acpflow_version":"1","runtimes":{},"flow":{"id":"independent-expiry","contract_version":"1","outputs":[{"name":"ok","from":"nodes.work.output.structured.ok"}]},"nodes":[{"id":"work","type":"code","input":{"source":"flow.input"},"code":"return {ok:true};","limits":{"timeout_ms":5000}}],"edges":[{"id":"s","from":"start","to":"work"},{"id":"e","from":"work","to":"end"}]}).to_string()).unwrap();
        let definition = LoadedDefinition::load(&path).unwrap();
        let db = root.join("engine.db");
        let profile = owner.join("profile.json");
        let catalog = LaunchProfile::provision(
            &profile,
            &db,
            &[Registration {
                id: "expiry",
                definition: &definition,
                workspace: &root,
            }],
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        )
        .unwrap();
        let bootstrap = LaunchProfile::open(&profile).unwrap();
        let (api, caller) = bootstrap.connect().unwrap();
        let conversation = api
            .new_conversation_with_retention(&caller, RetentionPolicy::new(items, bytes).unwrap())
            .unwrap();
        Self {
            _temp: temp,
            db,
            profile,
            api,
            caller,
            conversation,
            revision: catalog[0].revision.clone(),
        }
    }
    fn request(&self, key: &str) -> Request {
        command(
            json!({"v":1,"action":"start","workflow":"expiry","revision":self.revision,"input":{},"idempotencyKey":key}),
        )
    }
    async fn run(&mut self, key: &str, marked: bool) -> StartReceipt {
        let request = self.request(key);
        let mut r = if marked {
            self.api
                .start_in_conversation(&self.caller, &self.conversation, &request)
        } else {
            self.api.start(&self.caller, &request)
        }
        .unwrap();
        let outcome = bounded(r.controller.as_mut().unwrap().drive(
            Arc::new(|_| Ok(())),
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        ))
        .await
        .unwrap();
        assert_eq!(outcome.status, FlowStatus::Succeeded);
        r
    }
    fn raw_events(&self) -> String {
        serde_json::to_string(
            &Store::open_read_only(&self.db)
                .unwrap()
                .events(None)
                .unwrap(),
        )
        .unwrap()
    }
    fn expired(&self, operation: &str, after: Option<&str>) -> Box<ExpiredPage> {
        match self.api.events(&self.caller, operation, after, 1) {
            Err(ReplayError::CursorExpired(v)) => v,
            _ => panic!("expected typed expiry"),
        }
    }
    fn forged_position(&self, operation: &str, seq: i64) -> String {
        // Checksum is public scope/position validation, not a credential. Use actual
        // owner metadata to test valid-checksum ahead/foreign source positions.
        let c = rusqlite::Connection::open_with_flags(
            &self.db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let installation: String = c
            .query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let principal: String = c
            .query_row(
                "SELECT principal_id FROM integration_operations WHERE operation_id=?1",
                [operation],
                |r| r.get(0),
            )
            .unwrap();
        let bytes = serde_json::to_vec(&json!([
            "projection:1",
            installation,
            principal,
            operation,
            seq
        ]))
        .unwrap();
        format!("rp1_{:x}_{seq}", Sha256::digest(bytes))
    }
}

#[tokio::test]
async fn independent_real_item_and_byte_expiry_restart_exact_owned_floor_without_writes() {
    for (items, bytes) in [(3, 8 * 1024 * 1024), (1024, 1400), (1024, 1)] {
        let mut lab = Lab::new(items, bytes);
        let r = lab.run("real", true).await;
        let before = lab.raw_events();
        let history = lab
            .api
            .conversation_history(&lab.caller, &lab.conversation)
            .unwrap();
        let floor = &history.excluded_through[&r.view.operation_id];
        let e = lab.expired(&r.view.operation_id, None);
        assert_eq!(e.retained_floor, *floor);
        assert_eq!(e.after, None);
        assert_eq!(e.operation_id, r.view.operation_id);
        assert_eq!(e.snapshot.operation.status, FlowStatus::Succeeded);
        assert_eq!(
            e.restart,
            lab.forged_position(&r.view.operation_id, floor.parse().unwrap())
        );
        let zero = lab.forged_position(&r.view.operation_id, 0);
        let supplied = lab.expired(&r.view.operation_id, Some(&zero));
        assert_eq!(supplied.after.as_deref(), Some(zero.as_str()));
        assert_eq!(supplied.restart, e.restart);
        let mut cursor = e.restart.clone();
        let mut projected = vec![];
        let mut snapshot = None;
        for _ in 0..10 {
            let page = lab
                .api
                .events(&lab.caller, &r.view.operation_id, Some(&cursor), 1)
                .unwrap();
            projected.extend(page.items.iter().map(|i| i.event_id.clone()));
            snapshot = Some(serde_json::to_value(&page.snapshot).unwrap());
            assert!(
                page.items
                    .iter()
                    .all(|i| i.seq.parse::<i64>().unwrap() > floor.parse::<i64>().unwrap())
            );
            if page.caught_up {
                break;
            }
            assert_ne!(page.cursor, cursor);
            cursor = page.cursor;
        }
        assert_eq!(
            snapshot.unwrap(),
            serde_json::to_value(&e.snapshot).unwrap()
        );
        if items == 3 {
            assert_eq!(projected.len(), 2);
        }
        if bytes == 1 {
            assert!(projected.is_empty());
        }
        assert_eq!(lab.raw_events(), before);
        assert_eq!(e.snapshot.usage.turns, 0);
        let bootstrap = LaunchProfile::open(&lab.profile).unwrap();
        let (api, caller) = bootstrap.connect().unwrap();
        let again = api
            .events(&caller, &r.view.operation_id, Some(&e.restart), 128)
            .unwrap();
        assert_eq!(
            serde_json::to_value(&again.snapshot).unwrap(),
            serde_json::to_value(&e.snapshot).unwrap()
        );
        assert_eq!(lab.raw_events(), before);
    }
}

#[tokio::test]
async fn independent_global_multioperation_window_expires_old_cursor_but_keeps_legacy_pages() {
    let mut lab = Lab::new(4, 8 * 1024 * 1024);
    let first = lab.run("first", true).await;
    let page = lab
        .api
        .events(&lab.caller, &first.view.operation_id, None, 1)
        .unwrap();
    assert_eq!(page.items.len(), 1);
    let old = page.cursor;
    let old_events = serde_json::to_string(
        &Store::open_read_only(&lab.db)
            .unwrap()
            .events(Some(&first.view.flow_id))
            .unwrap(),
    )
    .unwrap();
    let second = lab.run("second", true).await;
    let before = lab.raw_events();
    let expired = lab.expired(&first.view.operation_id, Some(&old));
    let h = lab
        .api
        .conversation_history(&lab.caller, &lab.conversation)
        .unwrap();
    assert_eq!(
        expired.retained_floor,
        h.excluded_through[&first.view.operation_id]
    );
    assert!(!h.excluded_through.contains_key(&second.view.operation_id));
    assert_eq!(
        lab.api
            .events(&lab.caller, &second.view.operation_id, None, 128)
            .unwrap()
            .items
            .len(),
        2
    );
    assert!(
        lab.api
            .events(
                &lab.caller,
                &first.view.operation_id,
                Some(&expired.restart),
                128
            )
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(lab.raw_events(), before);
    assert_eq!(
        serde_json::to_string(
            &Store::open_read_only(&lab.db)
                .unwrap()
                .events(Some(&first.view.flow_id))
                .unwrap()
        )
        .unwrap(),
        old_events
    );
    let ordinary = lab.run("ordinary-unmarked", false).await;
    let page = lab
        .api
        .events(&lab.caller, &ordinary.view.operation_id, None, 128)
        .unwrap();
    assert_eq!(page.items.len(), 2);
    assert!(page.caught_up);
    assert!(
        lab.api
            .events(
                &lab.caller,
                &ordinary.view.operation_id,
                Some(&page.cursor),
                128
            )
            .unwrap()
            .items
            .is_empty()
    );
}

#[tokio::test]
async fn independent_invalid_foreign_ahead_revoked_and_page_bounds_refuse_without_mutation() {
    let mut lab = Lab::new(3, 8 * 1024 * 1024);
    let first = lab.run("one", true).await;
    let ordinary = lab.run("other", false).await;
    let other_cursor = lab
        .api
        .events(&lab.caller, &ordinary.view.operation_id, None, 128)
        .unwrap()
        .cursor;
    let before = lab.raw_events();
    for cursor in ["not-a-cursor", other_cursor.as_str()] {
        assert!(matches!(
            lab.api
                .events(&lab.caller, &first.view.operation_id, Some(cursor), 1),
            Err(ReplayError::InvalidCursor)
        ));
    }
    let source = Store::open_read_only(&lab.db)
        .unwrap()
        .events(Some(&first.view.flow_id))
        .unwrap();
    let ahead = lab.forged_position(&first.view.operation_id, source.last().unwrap().seq + 100);
    assert!(matches!(
        lab.api
            .events(&lab.caller, &first.view.operation_id, Some(&ahead), 1),
        Err(ReplayError::CursorAhead)
    ));
    let foreign_source = lab.forged_position(
        &first.view.operation_id,
        Store::open_read_only(&lab.db)
            .unwrap()
            .events(Some(&ordinary.view.flow_id))
            .unwrap()
            .last()
            .unwrap()
            .seq,
    );
    assert!(matches!(
        lab.api.events(
            &lab.caller,
            &first.view.operation_id,
            Some(&foreign_source),
            1
        ),
        Err(ReplayError::CursorAhead)
    ));
    for limit in [0, 129] {
        assert!(matches!(
            lab.api
                .events(&lab.caller, &first.view.operation_id, None, limit),
            Err(ReplayError::InvalidCursor)
        ));
    }
    let (principal, credential) = lab.api.create_principal().unwrap();
    lab.api
        .allow_workflow(&principal, "expiry", &lab.revision)
        .unwrap();
    let foreign = lab.api.authenticate(&principal, &credential).unwrap();
    assert!(matches!(
        lab.api.events(&foreign, &first.view.operation_id, None, 1),
        Err(ReplayError::Source(_))
    ));
    assert_eq!(lab.raw_events(), before);
    let owner: String = lab
        .api
        .inspect(&lab.caller, &first.view.operation_id)
        .map(|_| {
            let c = rusqlite::Connection::open_with_flags(
                &lab.db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            c.query_row(
                "SELECT principal_id FROM integration_operations WHERE operation_id=?1",
                [&first.view.operation_id],
                |r| r.get(0),
            )
            .unwrap()
        })
        .unwrap();
    lab.api.revoke_principal(&owner).unwrap();
    assert!(matches!(
        lab.api
            .events(&lab.caller, &first.view.operation_id, None, 1),
        Err(ReplayError::Source(_))
    ));
    assert_eq!(lab.raw_events(), before);
}

struct OutputState {
    written: Mutex<Vec<Value>>,
    pending: Mutex<Option<Value>>,
    hold: AtomicBool,
    fail: AtomicBool,
    noticed: AtomicBool,
    reached: Semaphore,
    wake: AtomicWaker,
    flushed: mpsc::UnboundedSender<Value>,
}
#[derive(Clone)]
struct Output(Arc<OutputState>);
impl Output {
    fn new() -> (Self, mpsc::UnboundedReceiver<Value>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Self(Arc::new(OutputState {
                written: Mutex::new(vec![]),
                pending: Mutex::new(None),
                hold: AtomicBool::new(false),
                fail: AtomicBool::new(false),
                noticed: AtomicBool::new(false),
                reached: Semaphore::new(0),
                wake: AtomicWaker::new(),
                flushed: tx,
            })),
            rx,
        )
    }
    fn release(&self) {
        self.0.hold.store(false, Ordering::Release);
        self.0.wake.wake();
    }
    async fn blocked(&self) {
        bounded(self.0.reached.acquire()).await.unwrap().forget();
    }
}
impl AsyncWrite for Output {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let value: Value =
            serde_json::from_slice(bytes).expect("Wire writes one complete bounded JSON line");
        self.0.written.lock().unwrap().push(value.clone());
        *self.0.pending.lock().unwrap() = Some(value);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.wake.register(cx.waker());
        let is_view = self
            .0
            .pending
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|v| v["method"] == "_acpflow/view");
        if is_view && (self.0.hold.load(Ordering::Acquire) || self.0.fail.load(Ordering::Acquire)) {
            if !self.0.noticed.swap(true, Ordering::AcqRel) {
                self.0.reached.add_permits(1);
            }
            if self.0.fail.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::other("independent owned output failure")));
            }
            return Poll::Pending;
        }
        if let Some(v) = self.0.pending.lock().unwrap().take() {
            let _ = self.0.flushed.send(v);
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
struct Native {
    feed: DuplexStream,
    frames: mpsc::UnboundedReceiver<Value>,
    output: Output,
    task: tokio::task::JoinHandle<Disconnect>,
}
impl Native {
    fn new(lab: &Lab) -> Self {
        let profile = LaunchProfile::open(&lab.profile).unwrap();
        let (feed, intake) = tokio::io::duplex(8192);
        let (output, frames) = Output::new();
        let task = tokio::spawn(acp::serve(profile, intake, output.clone()));
        Self {
            feed,
            frames,
            output,
            task,
        }
    }
    async fn send(&mut self, id: &str, method: &str, params: Value) {
        bounded(
            self.feed.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
                )
                .as_bytes(),
            ),
        )
        .await
        .unwrap();
    }
    async fn read(&mut self) -> Value {
        bounded(self.frames.recv())
            .await
            .expect("flushed native frame")
    }
    async fn init(&mut self) -> String {
        self.send(
            "init",
            "initialize",
            json!({"protocolVersion":1,"clientCapabilities":{}}),
        )
        .await;
        let init = self.read().await;
        assert_eq!(init["result"]["agentCapabilities"]["loadSession"], true);
        self.send(
            "new",
            "session/new",
            json!({"cwd":"/untrusted-not-authority","mcpServers":[]}),
        )
        .await;
        self.read().await["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn stop(mut self) {
        self.feed.shutdown().await.unwrap();
        assert_eq!(bounded(self.task).await.unwrap(), Disconnect::Eof);
    }
}
fn keys(v: &Value) -> Vec<String> {
    let mut keys = v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    keys.sort();
    keys
}

#[tokio::test]
async fn independent_actual_acp_flushes_complete_view_before_strict_expired_error_and_reuses_id() {
    let mut lab = Lab::new(3, 8 * 1024 * 1024);
    let r = lab.run("native", true).await;
    let before = lab.raw_events();
    let mut n = Native::new(&lab);
    let sid = n.init().await;
    n.output.0.hold.store(true, Ordering::Release);
    n.send(
        "reusable",
        "_acpflow/events",
        json!({"v":1,"sessionId":sid,"operationId":r.view.operation_id,"after":null,"limit":1}),
    )
    .await;
    n.output.blocked().await;
    assert!(
        n.output
            .0
            .written
            .lock()
            .unwrap()
            .iter()
            .all(|v| v["id"] != "reusable")
    );
    assert!(matches!(
        n.frames.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    n.output.release();
    let view = n.read().await;
    assert_eq!(view["method"], "_acpflow/view");
    assert!(view.get("id").is_none());
    assert_eq!(view["params"]["sessionId"], sid);
    let details = &view["params"]["_meta"]["acpflow/integration"];
    assert_eq!(details["kind"], "cursor_expired");
    assert_eq!(details["operationId"], r.view.operation_id);
    assert_eq!(details["snapshot"]["operation"]["status"], "succeeded");
    let restart = details["restart"].clone();
    let error = n.read().await;
    assert_eq!(error["id"], "reusable");
    assert_eq!(error["error"]["code"], -32020);
    assert_eq!(error["error"]["message"], "cursor_expired");
    assert_eq!(keys(&error["error"]), ["code", "data", "message"]);
    assert_eq!(
        keys(&error["error"]["data"]),
        ["code", "correlationId", "retryable", "v"]
    );
    assert_eq!(error["error"]["data"]["v"], 1);
    assert_eq!(error["error"]["data"]["code"], "cursor_expired");
    assert_eq!(error["error"]["data"]["retryable"], false);
    assert!(
        error["error"]["data"]["correlationId"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    );
    n.send("reusable","_acpflow/events",json!({"v":1,"sessionId":sid,"operationId":r.view.operation_id,"after":restart,"limit":128})).await;
    let page = n.read().await;
    assert_eq!(page["id"], "reusable");
    assert!(page.get("error").is_none());
    assert_eq!(page["result"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(lab.raw_events(), before);
    n.stop().await;
}

#[tokio::test]
async fn independent_native_failed_view_flush_closes_without_fabricated_error_pair_or_business_write()
 {
    let mut lab = Lab::new(3, 8 * 1024 * 1024);
    let r = lab.run("native-fail", true).await;
    let before = lab.raw_events();
    let mut n = Native::new(&lab);
    let sid = n.init().await;
    n.output.0.fail.store(true, Ordering::Release);
    n.send(
        "must-not-complete",
        "_acpflow/events",
        json!({"v":1,"sessionId":sid,"operationId":r.view.operation_id,"after":null,"limit":1}),
    )
    .await;
    n.output.blocked().await;
    assert_eq!(bounded(n.task).await.unwrap(), Disconnect::Io);
    assert!(
        n.output
            .0
            .written
            .lock()
            .unwrap()
            .iter()
            .all(|v| v["id"] != "must-not-complete")
    );
    assert!(matches!(
        n.frames.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(lab.raw_events(), before);
}
