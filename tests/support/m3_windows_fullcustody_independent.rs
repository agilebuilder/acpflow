// Independent Windows full-custody Oracle SOURCE. Preparation only: uncompiled,
// unexecuted, not a platform signature. Mount only cfg(test,windows,test-hooks)
// below integration::cleanup; no .local path in product include.
use crate::{
    Error, Result,
    definition::LoadedDefinition,
    engine::Engine,
    integration::{
        control::Control,
        facade::{Caller, Controller, Integration},
        native::SecretAgentHost,
        request::{Command, Request},
        upgrade,
    },
    store::Store,
    vault::{Vault, private_file::PrivateFile},
};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::task::JoinHandle;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
mod native_facts {
    include!("m3_windows_fullcustody_queries.rs");
}
type Driver = JoinHandle<Result<crate::engine::Outcome>>;
const PASSWORD: &[u8] = b"public-windows-oracle-password";
const SECRET_NAME: &str = "M3_WIN_PUBLIC_SECRET";
const PUBLIC_VALUE: &str = "windows-independent-public-fixture";

fn selected(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("frozen path missing"));
    // Keep the frozen ordinary drive namespace. Windows canonicalize returns a
    // verbatim/device path, which PrivateFile intentionally refuses.
    let text = path.to_str().expect("frozen path must be Unicode");
    let bytes = text.as_bytes();
    assert!(
        path.is_absolute()
            && bytes.len() > 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'),
        "frozen ordinary drive path required"
    );
    assert!(
        text[3..].split(['\\', '/']).all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.contains(':')
                && !part.ends_with(['.', ' '])
        }),
        "frozen path component refused"
    );
    let metadata = std::fs::metadata(&path).expect("frozen path unavailable");
    assert!(metadata.is_file() || metadata.is_dir());
    path
}
fn private_directory(path: &Path) {
    PrivateFile::create_directory(path).unwrap();
}
async fn condition(bound: Duration, mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout(bound, async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bounded condition absent");
}
struct Lab {
    root: PathBuf,
    db: PathBuf,
    workspace: PathBuf,
    api: Integration,
    caller: Caller,
    request: Request,
    revision: String,
    vault_id: String,
}
impl Lab {
    fn new(label: &str) -> Self {
        let root = selected("M3_WIN_PRIVATE_PARENT")
            .join(format!("{label}-{}", uuid::Uuid::new_v4().simple()));
        private_directory(&root);
        // Retained before any setup can panic; no TempDir automatic deletion.
        std::fs::write(
            selected("M3_WIN_ROOT_INDEX").join(format!(
                "{}.json",
                root.file_name().unwrap().to_string_lossy()
            )),
            serde_json::to_vec(&json!({"root":root,"case":label})).unwrap(),
        )
        .unwrap();
        let private = root.join("vault");
        private_directory(&private);
        let workspace = root.join("workspace");
        private_directory(&workspace);
        let db = root.join("state.db");
        drop(Store::open(&db).unwrap());
        let vault = Vault::new(&db, &private.join("key.json")).unwrap();
        vault.initialize(PASSWORD).unwrap();
        let reference = vault.register(SECRET_NAME, PUBLIC_VALUE, PASSWORD).unwrap();
        let unlocked = Arc::new(vault.unlock(PASSWORD).unwrap()); // legitimate caller capability
        drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
        upgrade::guard2(&db, &private.join("pre-guard2.db")).unwrap();
        let host = SecretAgentHost::windows(unlocked, &selected("M3_WIN_NORMAL_LAUNCHER")).unwrap();
        let mut api = Integration::open(&db)
            .unwrap()
            .with_secret_agent_host(host)
            .unwrap();
        let source = json!({"acpflow_version":"1","flow":{"id":"windows-fullcustody","contract_version":"1"},
            "runtimes":{"peer":{"command":selected("M3_WIN_NORMAL_PEER"),"args":[],"idle_ttl":"5m", "secret_env_allowlist":[SECRET_NAME]}},
            "nodes":[{"id":"agent","type":"agent","runtime":"peer","permission":"inherit",
                "secrets":[SECRET_NAME],"input":{"template":"public Windows pending prompt"},"output_contract":{"structured":"none"}},
                {"id":"review","type":"approval","input":{"template":"public"},"approve_edge":"approved","reject_edge":"rejected"}],
            "edges":[{"id":"start-agent","from":"start","to":"agent"},{"id":"next","from":"agent","to":"review"},
                {"id":"approved","from":"review","to":"end"},{"id":"rejected","from":"review","to":"end"}]});
        let definition_file = root.join("flow.json");
        std::fs::write(&definition_file, serde_json::to_vec(&source).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&definition_file).unwrap();
        let catalog = api
            .register_approval_workflow("windows-fullcustody", &definition, &workspace)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "windows-fullcustody", &catalog)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let request = Request::try_from(Command::Start {
            v: 1,
            workflow: "windows-fullcustody".into(),
            revision: catalog,
            input: json!({}),
            idempotency_key: format!("first-{label}"),
        })
        .unwrap();
        Self {
            root,
            db,
            workspace,
            api,
            caller,
            request,
            revision: reference.revision,
            vault_id: reference.vault_uuid,
        }
    }
    fn admit(mut self) -> Run {
        let receipt = self.api.start(&self.caller, &self.request).unwrap();
        let mut controller = receipt.controller.expect("new real controller absent");
        let operation = controller.operation_id().to_owned();
        let flow = controller.flow_id().to_owned();
        let control = controller.control();
        let engine = controller.make_engine(Arc::new(|_| Ok(())), None).unwrap();
        Run {
            lab: self,
            _controller: controller,
            control,
            engine,
            operation,
            flow,
            driver: None,
            before: None,
        }
    }
}
struct Run {
    lab: Lab,
    _controller: Controller,
    control: Control,
    engine: Arc<Engine>,
    operation: String,
    flow: String,
    driver: Option<Driver>,
    before: Option<Vec<Vec<rusqlite::types::Value>>>,
}
impl Run {
    fn launch(&mut self) {
        let engine = self.engine.clone();
        let id = self.flow.clone();
        self.driver = Some(tokio::spawn(async move { engine.drive(&id).await }));
    }
    fn reader(&self) -> Store {
        Store::open_read_only(&self.lab.db).unwrap()
    }
    fn records(&self) -> Vec<crate::agent_process::journal::LaunchRecord> {
        self.reader().agent_launches(&self.flow).unwrap()
    }
    async fn actual_prompt(&self) {
        let path = self.lab.workspace.join("win-peer-prompt.json");
        condition(Duration::from_secs(12), || path.exists()).await;
        let public: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(public["publicInjectionMatches"] == true && public["pending"] == true);
        let records = self.records();
        assert!(records.len() == 1 && records[0].authorized && !records[0].closed);
        let ready = records[0].legacy_ready().unwrap().unwrap();
        assert!(ready.protocol == crate::agent_process::PROTOCOL);
        let fact = native_facts::snapshot(ready).unwrap();
        assert!(fact.same_birth && fact.original_process_alive);
        assert!(
            matches!(fact.job,native_facts::JobFact::Present{active_processes,original_process_member:true}if active_processes>0)
        );
        // The query function closed its Job handle BEFORE any native retirement.
        let file = shared_credential(&self.lab.db, &records[0].nonce);
        native_facts::compare_credential(&file, ready).unwrap();
        drop(file);
        let flow = self.reader().flow(&self.flow).unwrap();
        assert!(
            !flow.status.terminal()
                && flow.definition.agent_executor.as_deref() == Some("agent-launch-v1")
        );
        let frozen = flow.definition.secret_bindings.as_ref().unwrap();
        assert!(
            frozen.vault_uuid == self.lab.vault_id
                && frozen.nodes["agent"][SECRET_NAME] == self.lab.revision
        );
    }
    fn save_business(&mut self) {
        self.before = Some(self.business());
    }
    fn business(&self) -> Vec<Vec<rusqlite::types::Value>> {
        let reader = self.reader();
        let mut result = Vec::new();
        for sql in [
            "SELECT status,current_node_ids,definition_snapshot,input,workspace FROM flow_instances WHERE id=?1",
            "SELECT id,status,attempt,input_snapshot,output_envelope FROM node_instances WHERE flow_instance_id=?1 ORDER BY id",
            "SELECT * FROM secret_pins WHERE flow_instance_id=?1 ORDER BY revision",
        ] {
            let mut statement = reader.connection.prepare(sql).unwrap();
            let count = statement.column_count();
            let rows = statement
                .query_map([&self.flow], |row| {
                    (0..count)
                        .map(|i| row.get(i))
                        .collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>()
                })
                .unwrap();
            for row in rows {
                result.push(row.unwrap());
            }
        }
        result
    }
    async fn abort_parent(&mut self) {
        if let Some(driver) = self.driver.take() {
            driver.abort();
            let _ = driver.await;
        }
    }
    async fn replay(&self) {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                match self
                    .control
                    .stop_retained_runtime(Some(self.engine.clone()))
                    .await
                {
                    Ok(()) => break,
                    Err(Error::Busy) => tokio::task::yield_now().await,
                    Err(_) => panic!("same-owner native replay failed"),
                }
            }
        })
        .await
        .expect("bounded same-owner replay did not complete");
    }
    async fn finish(&mut self) {
        let _ = self.control.quarantine();
        self.abort_parent().await;
        self.replay().await;
    }
    fn full_tail(&self) {
        assert!(self.before.as_ref().unwrap() == &self.business()); // never Debug private rows
        let store = self.reader();
        assert!(!store.flow(&self.flow).unwrap().status.terminal());
        assert!(matches!(
            Store::maintenance_lock(store.database_path(), &self.operation),
            Err(Error::Busy)
        ));
        assert!(!self.control.authority.live.load(Ordering::Acquire));
        let phase: String = store
            .connection
            .query_row(
                "SELECT phase FROM integration_controllers WHERE operation_id=?1",
                [&self.operation],
                |r| r.get(0),
            )
            .unwrap();
        assert!(phase == "quiescing");
        let pins:i64=store.connection.query_row("SELECT count(*) FROM secret_pins WHERE flow_instance_id=?1 AND revision=?2 AND released=0",
            rusqlite::params![self.flow,self.lab.revision],|r|r.get(0)).unwrap();
        assert!(pins == 1);
        let code:i64=store.connection.query_row("SELECT count(*) FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1",[&self.flow],|r|r.get(0)).unwrap();
        assert!(code == 0);
        let records = store.agent_launches(&self.flow).unwrap();
        assert!(records.iter().all(|r| r.closed));
        let events = store.events(Some(&self.flow)).unwrap();
        assert!(
            events
                .iter()
                .filter(|e| e.kind == "AgentLaunchClosed")
                .count()
                == records.len()
        );
        assert!(!events.iter().any(|e| matches!(
            e.kind.as_str(),
            "AgentLaunchRevoked"
                | "CancelRequested"
                | "NodeFailed"
                | "NodeComplete"
                | "FlowSucceeded"
                | "FlowFailed"
                | "IntegrationDriverDetached"
                | "SecretPinsReleased"
        )));
        store.verify_chain().unwrap();
        crate::outbox::verify(&store.connection).unwrap();
        let missing:i64=store.connection.query_row("SELECT count(*) FROM event_log e JOIN outbox_consumers c ON c.start_seq<=e.seq LEFT JOIN outbox o ON o.consumer_id=c.consumer_id AND o.event_id=e.event_id AND o.seq=e.seq WHERE e.flow_instance_id=?1 AND e.kind NOT IN ('OutboxDeadLettered','OutboxRetried') AND o.event_id IS NULL",[&self.flow],|r|r.get(0)).unwrap();
        assert!(missing == 0);
    }
}
fn lifetime_path(database: &Path, nonce: &str) -> PathBuf {
    let canonical = database.canonicalize().unwrap();
    let database = dunce::simplified(&canonical);
    database
        .parent()
        .unwrap()
        .join(".acpflow-agent-lifetimes")
        .join(format!(
            "{}-{nonce}.cred",
            crate::event::digest(database.to_str().unwrap().as_bytes())
        ))
}
fn shared_credential(database: &Path, nonce: &str) -> File {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(lifetime_path(database, nonce))
        .unwrap()
}
fn sole_lifetime(database: &Path) -> (PathBuf, String) {
    let home = database.parent().unwrap().join(".acpflow-agent-lifetimes");
    let entries = std::fs::read_dir(home)
        .unwrap()
        .collect::<std::io::Result<Vec<_>>>()
        .unwrap();
    assert!(entries.len() == 1);
    let path = entries[0].path();
    let name = path.file_name().unwrap().to_str().unwrap();
    assert!(name.ends_with(".cred") && name.len() > 70);
    let nonce = name[65..name.len() - 5].to_owned();
    assert!(uuid::Uuid::parse_str(&nonce).is_ok());
    (path, nonce)
}
struct Pause {
    marker: PathBuf,
    release: PathBuf,
}
impl Pause {
    fn new(root: &Path, label: &str) -> Self {
        let marker = root.join("pause-marker");
        let release = root.join("pause-release");
        unsafe {
            std::env::set_var("ACPFLOW_TEST_PAUSE", label);
            std::env::set_var("ACPFLOW_TEST_MARKER", &marker);
            std::env::set_var("ACPFLOW_TEST_RELEASE", &release);
        }
        Self { marker, release }
    }
    async fn reached(&self) {
        condition(Duration::from_secs(12), || self.marker.exists()).await;
    }
    fn release(&self) {
        std::fs::write(&self.release, b"release").unwrap();
    }
    fn next(&self, label: &str) -> PathBuf {
        let next = self.marker.with_file_name("result-marker");
        assert!(!next.exists());
        unsafe {
            std::env::set_var("ACPFLOW_TEST_PAUSE", label);
            std::env::set_var("ACPFLOW_TEST_MARKER", &next);
        }
        assert!(
            std::env::var_os("ACPFLOW_TEST_RELEASE").as_deref() == Some(self.release.as_os_str())
        );
        next
    }
}
impl Drop for Pause {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.release, b"release");
    }
}

async fn poll_once<F: std::future::Future + Unpin>(future: &mut F) -> std::task::Poll<F::Output> {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(
            std::pin::Pin::new(&mut *future),
            cx,
        ))
    })
    .await
}
fn exact_history(run: &Run) -> String {
    crate::event::canonical_encode(&run.reader().events(Some(&run.flow)).unwrap()).unwrap()
}
fn no_peer(run: &Run) {
    assert!(!run.lab.workspace.join("win-peer-start.json").exists());
    assert!(!run.lab.workspace.join("win-peer-prompt.json").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_full_factory_custody() {
    for (label, boundary, recorded) in [
        ("created", "agent-native-credential-created", false),
        ("published", "agent-native-credential-published", false),
        ("pipe-prepared", "agent-native-pre-started", false),
        ("accepted", "agent-native-accepted", true),
        ("sending-old", "agent-native-before-send-mark", true),
        ("sending-committed", "agent-native-before-send-ipc", true),
    ] {
        let mut run = Lab::new(label).admit();
        let pause = Pause::new(&run.lab.root, &format!("{boundary}:{}", run.flow));
        run.launch();
        pause.reached().await;
        run.save_business();
        let (_, nonce) = sole_lifetime(&run.lab.db);
        assert!(matches!(
            crate::agent_process::credential::vacant(&run.lab.db, &nonce),
            Err(Error::Busy)
        ));
        // Require the exact sharing-Busy result AND real kernel file identity;
        // missing/invalid/access-error does not satisfy this negative.
        let existing = shared_credential(&run.lab.db, &nonce);
        let identity = native_facts::credential_fact(&existing).unwrap();
        drop(existing);
        let scopes =
            crate::acp::callback_scope::Scope::retained_scopes(&run.control.authority).unwrap();
        assert!(scopes.len() == 1);
        let scope = scopes[0].clone();
        let retirement = scope.retire().await; // bookkeeping only, not SQL; no credential held
        let records = run.records();
        assert!((records.len() == 1) == recorded);
        if boundary == "agent-native-pre-started" {
            assert!(crate::agent_process::Control::new(&nonce).is_err());
        }
        assert!(matches!(run.control.quarantine(), Err(Error::Busy)));
        assert!(!run.control.authority.live.load(Ordering::Acquire));
        let mut parent = run.driver.take().unwrap();
        parent.abort();
        let in_poll = boundary == "agent-native-pre-started";
        let parent_state = if in_poll {
            let state = poll_once(&mut parent).await;
            assert!(state.is_pending());
            state
        } else {
            let result = tokio::time::timeout(Duration::from_secs(8), &mut parent)
                .await
                .unwrap();
            assert!(result.as_ref().is_err_and(|error| error.is_cancelled()));
            std::task::Poll::Ready(result)
        };
        if boundary == "agent-native-credential-published" {
            assert!(scope.bound_origin().is_err());
            assert!(matches!(scope.discard_unbound(), Err(Error::Busy)));
        } else {
            let mut drain = Box::pin(scope.drain());
            let pending = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(drain.as_mut(), cx))
            })
            .await;
            assert!(pending.is_pending()); // actual entered producer/parent Lease, not a sleep
        }
        if boundary == "agent-native-pre-started" {
            assert!(crate::agent_process::Control::new(&nonce).is_err());
        }
        pause.release();
        if parent_state.is_pending() {
            let result = tokio::time::timeout(Duration::from_secs(8), parent)
                .await
                .unwrap();
            assert!(result.as_ref().is_err_and(|error| error.is_cancelled()));
        }
        // Actual producer drain must precede releasing final bookkeeping gate.
        // A published creation Lease may already have retired; native_busy/gate
        // still protects actual custody, never an empty-row inference.
        tokio::time::timeout(Duration::from_secs(8), scope.drain())
            .await
            .unwrap()
            .unwrap();
        assert!(!run.records().iter().any(|record| record.closed));
        drop(retirement);
        run.replay().await;
        let vacant = crate::agent_process::credential::vacant(&run.lab.db, &nonce).unwrap();
        assert!(native_facts::credential_fact(&vacant.file).unwrap() == identity);
        drop(vacant);
        assert!(!scope.native_busy());
        assert!(
            crate::acp::callback_scope::Scope::registered(&nonce)
                .unwrap()
                .is_none()
        );
        run.full_tail();
        if boundary != "agent-native-before-send-ipc" {
            no_peer(&run);
        }
        // Already-marked known-COMMIT IPC is allowed in flight; cancellation
        // here tests real producer custody, not a false zero-send promise.
    }
}

struct ScopeResult {
    marker: PathBuf,
    release: PathBuf,
}
impl ScopeResult {
    fn configure(root: &Path, flow: &str) -> Self {
        let marker = root.join("scope-result");
        let release = root.join("scope-result-release");
        unsafe {
            std::env::set_var("ACPFLOW_TEST_SCOPE_SEND_REFUSAL_FLOW", flow);
            std::env::set_var("ACPFLOW_TEST_SCOPE_SEND_REFUSAL_MARKER", &marker);
            std::env::set_var("ACPFLOW_TEST_SCOPE_SEND_REFUSAL_RELEASE", &release);
        }
        Self { marker, release }
    }
    async fn actual_refusal(&self) {
        condition(Duration::from_secs(12), || {
            std::fs::read(&self.marker).is_ok_and(|bytes| bytes == b"AgentCancelled")
        })
        .await;
    }
    fn release(&self) {
        std::fs::write(&self.release, b"release").unwrap();
    }
}
impl Drop for ScopeResult {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.release, b"release");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w3_current_sending() {
    for scope_only in [false, true] {
        let mut run = Lab::new(if scope_only {
            "scope-only"
        } else {
            "authority-lost"
        })
        .admit();
        let pause = Pause::new(
            &run.lab.root,
            &format!("agent-native-before-send-mark:{}", run.flow),
        );
        run.launch();
        pause.reached().await;
        run.save_business();
        let records = run.records();
        assert!(records.len() == 1 && records[0].authorized && records[0].ready.is_some());
        let scope = crate::acp::callback_scope::Scope::registered(&records[0].nonce)
            .unwrap()
            .unwrap();
        no_peer(&run);
        if scope_only {
            let result = ScopeResult::configure(&run.lab.root, &run.flow);
            assert!(run.control.authority.live.load(Ordering::Acquire));
            crate::integration::guard::check(&run.control.store().unwrap().connection, &run.flow)
                .unwrap();
            let before = exact_history(&run);
            scope.seal().unwrap();
            assert!(scope.enter().is_err());
            pause.release();
            result.actual_refusal().await;
            // Dedicated actual AgentCancelled result barrier still holds sender
            // BEFORE return to Engine business error routing. Authority remains
            // valid and no other writer could create cancellation/epoch races.
            assert!(run.control.authority.live.load(Ordering::Acquire));
            assert!(before == exact_history(&run));
            no_peer(&run);
            assert!(matches!(run.control.quarantine(), Err(Error::Busy)));
            // Request parent abort, but release the real result producer BEFORE
            // joining pool/session work; otherwise the test would hold itself.
            let mut parent = run.driver.take().unwrap();
            parent.abort();
            let parent_state = poll_once(&mut parent).await;
            if let std::task::Poll::Ready(ref value) = parent_state {
                assert!(value.as_ref().is_err_and(|error| error.is_cancelled()));
            }
            result.release();
            if parent_state.is_pending() {
                let value = tokio::time::timeout(Duration::from_secs(8), parent)
                    .await
                    .unwrap();
                assert!(value.as_ref().is_err_and(|error| error.is_cancelled()));
            }
        } else {
            assert!(matches!(run.control.quarantine(), Err(Error::Busy)));
            assert!(!run.control.authority.live.load(Ordering::Acquire));
            // Scope remains genuinely open while current Authority is denied.
            let lease = scope.enter().unwrap();
            drop(lease);
            let marker = pause.next(&format!("agent-native-send-gate-refused:{}", run.flow));
            pause.release();
            condition(Duration::from_secs(12), || marker.exists()).await;
            no_peer(&run);
            run.abort_parent().await;
        }
        run.replay().await;
        no_peer(&run);
        run.full_tail();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w4_concurrent_retained_replay() {
    let mut run = Lab::new("w4").admit();
    run.launch();
    run.actual_prompt().await;
    run.save_business();
    let record = run.records().remove(0);
    let ready = record.legacy_ready().unwrap().unwrap().clone();
    let scope = crate::acp::callback_scope::Scope::registered(&record.nonce)
        .unwrap()
        .unwrap();
    let callback = scope.enter().unwrap();
    let holder = shared_credential(&run.lab.db, &record.nonce);
    native_facts::compare_credential(&holder, &ready).unwrap();
    let retirement = scope.retire().await;
    assert!(matches!(run.control.quarantine(), Err(Error::Busy)));
    run.abort_parent().await;
    let c1 = run.control.clone();
    let e1 = run.engine.clone();
    let c2 = run.control.clone();
    let e2 = run.engine.clone();
    let mut first = Box::pin(async move { c1.stop_retained_runtime(Some(e1)).await });
    let early1 = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(first.as_mut(), cx))
    })
    .await;
    if let std::task::Poll::Ready(ref result) = early1 {
        assert!(matches!(result, Err(Error::Busy)));
    }
    condition(Duration::from_secs(8), || {
        crate::agent_process::confirm_exit(&ready).unwrap()
    })
    .await;
    assert!(!run.records()[0].closed);
    assert!(scope.enter().is_err());
    drop(callback);
    let drained = tokio::time::timeout(Duration::from_secs(3), scope.drain())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        crate::agent_process::CleanupReceipt::confirm(&run.lab.db, &run.records()[0], drained),
        Err(Error::Busy)
    ));
    let mut second = Box::pin(async move { c2.stop_retained_runtime(Some(e2)).await });
    let early2 = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(second.as_mut(), cx))
    })
    .await;
    if let std::task::Poll::Ready(ref result) = early2 {
        assert!(matches!(result, Err(Error::Busy)));
    }
    assert!(!run.records()[0].closed);
    // No whole-closer timeout while OUR FD/gate blocks its native proof.
    drop(holder);
    let mut vacancy = None;
    condition(
        Duration::from_secs(8),
        || match crate::agent_process::credential::vacant(&run.lab.db, &record.nonce) {
            Ok(guard) => {
                vacancy = Some(guard);
                true
            }
            Err(Error::Busy) => false,
            Err(_) => panic!("credential vacancy error"),
        },
    )
    .await;
    native_facts::compare_credential(&vacancy.as_ref().unwrap().file, &ready).unwrap();
    assert!(!run.records()[0].closed);
    drop(vacancy); // release test-owned exclusive proof BEFORE bookkeeping gate
    drop(retirement);
    let done1 = match early1 {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => tokio::time::timeout(Duration::from_secs(10), first)
            .await
            .unwrap(),
    };
    let done2 = match early2 {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => tokio::time::timeout(Duration::from_secs(10), second)
            .await
            .unwrap(),
    };
    for result in [done1, done2] {
        match result {
            Ok(()) | Err(Error::Busy) => {}
            Err(_) => panic!("unexpected concurrent cleanup error"),
        }
    }
    // Busy is not completed cleanup. Original real owner must finish replay.
    run.replay().await;
    run.full_tail();
    let committed = exact_history(&run);
    run.replay().await;
    assert!(committed == exact_history(&run));
    run.full_tail();
    let mut store = run.control.store().unwrap();
    assert!(
        store
            .authorize_agent_launch(&run.flow, &record.nonce)
            .unwrap()
            .is_none()
    );
    assert!(
        committed
            == crate::event::canonical_encode(&store.events(Some(&run.flow)).unwrap()).unwrap()
    );
    assert!(
        crate::acp::callback_scope::Scope::registered(&record.nonce)
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w1_real_identity() {
    let mut run = Lab::new("w1").admit();
    run.launch();
    run.actual_prompt().await;
    run.save_business();
    let replay = run
        .lab
        .api
        .start(&run.lab.caller, &run.lab.request)
        .unwrap();
    assert!(replay.controller.is_none() && replay.view.operation_id == run.operation);
    let Command::Start {
        workflow,
        revision,
        input,
        ..
    } = run.lab.request.command()
    else {
        panic!("request shape")
    };
    let denied = Request::try_from(Command::Start {
        v: 1,
        workflow: workflow.clone(),
        revision: revision.clone(),
        input: input.clone(),
        idempotency_key: "no-host-same-secret-catalog".into(),
    })
    .unwrap();
    let mut no_host = Integration::open(&run.lab.db).unwrap();
    let count: i64 = no_host
        .store
        .connection
        .query_row("SELECT count(*) FROM integration_operations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(matches!(
        no_host.start(&run.lab.caller, &denied),
        Err(Error::PermissionDenied)
    ));
    let after: i64 = no_host
        .store
        .connection
        .query_row("SELECT count(*) FROM integration_operations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(count == after);
    run.finish().await;
    run.full_tail();
}
