// Independent in-crate support SOURCE DRAFT. Not linked or compiled.
// Requires stable hook patch and final API mapping; never interpret TODO as pass.
// No copies from another verifier's Oracle. Real positive path is below.
use crate::{
    Error,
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
    vault::Vault,
};
use serde_json::{Value, json};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::task::JoinHandle;

const PASS: &[u8] = b"public-independent-fixture-password";
const PUBLIC_VALUE: &str = "independent-linux-public-value";
pub struct Lab {
    root: PathBuf,
    db: PathBuf,
    api: Integration,
    caller: Caller,
    request: Request,
    expected_revision: String,
    expected_vault: String,
}
pub struct Running {
    lab: Lab,
    _controller: Controller,
    engine: Arc<Engine>,
    control: Control,
    flow: String,
    operation: String,
    driver: Option<JoinHandle<crate::Result<crate::engine::Outcome>>>,
    baseline: Option<Vec<Vec<rusqlite::types::Value>>>,
}

fn absolute_setting(name: &str) -> PathBuf {
    // These settings contain only explicitly selected paths, never credentials.
    let path = PathBuf::from(std::env::var_os(name).expect("required frozen path absent"));
    assert!(path.is_absolute());
    path.canonicalize().expect("frozen path unavailable")
}
fn make_private(path: &Path) {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .expect("fresh private directory required");
    let meta = path.symlink_metadata().unwrap();
    assert!(meta.is_dir() && !meta.file_type().is_symlink());
    assert!(meta.uid() == unsafe { libc::geteuid() } && meta.permissions().mode() & 0o077 == 0);
}
impl Lab {
    fn new(label: &str) -> Self {
        Self::build(label, true)
    }
    fn build(label: &str, delegated: bool) -> Self {
        assert!(unsafe { libc::getuid() } == 1000 && unsafe { libc::geteuid() } == 1000);
        assert!(unsafe { libc::getgid() } == 1000 && unsafe { libc::getegid() } == 1000);
        let parent = absolute_setting("M3_LINUX_PRIVATE_ROOT");
        let meta = parent.symlink_metadata().unwrap();
        assert!(meta.is_dir() && meta.uid() == 1000 && meta.mode() & 0o077 == 0);
        let root = parent.join(format!("{label}-{}", uuid::Uuid::new_v4().simple()));
        make_private(&root);
        // Index before any Vault/admission/start can fail; no automatic TempDir deletion.
        let index = absolute_setting("M3_LINUX_ROOT_INDEX");
        std::fs::write(
            index.join(format!(
                "{}.json",
                root.file_name().unwrap().to_string_lossy()
            )),
            serde_json::to_vec(&json!({"root":root,"label":label})).unwrap(),
        )
        .unwrap();
        let private = root.join("private");
        make_private(&private);
        let workspace = root.join("workspace");
        make_private(&workspace);
        let db = root.join("state.db");
        drop(Store::open(&db).unwrap());
        let vault = Vault::new(&db, &private.join("key.json")).unwrap();
        vault.initialize(PASS).unwrap();
        let reference = vault
            .register("M3_PUBLIC_SYNTHETIC", PUBLIC_VALUE, PASS)
            .unwrap();
        let unlocked = Arc::new(vault.unlock(PASS).unwrap());
        // Caller-provided already-unlocked capability is the actual supported API.
        drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
        upgrade::guard2(&db, &private.join("before-guard2.db")).unwrap();
        let cgroup = if delegated {
            absolute_setting("M3_LINUX_CGROUP_ROOT")
        } else {
            let path = root.join("not-a-cgroup");
            make_private(&path);
            path
        };
        let host =
            SecretAgentHost::linux(unlocked, &absolute_setting("M3_LINUX_LAUNCHER"), &cgroup)
                .unwrap();
        let mut api = Integration::open(&db)
            .unwrap()
            .with_secret_agent_host(host)
            .unwrap();
        let definition_file = root.join("workflow.json");
        let python = absolute_setting("M3_LINUX_PYTHON");
        let peer = absolute_setting("M3_LINUX_PEER");
        let definition = json!({"acpflow_version":"1",
          "flow":{"id":"linux-independent","contract_version":"1"},
          "runtimes":{"independent":{"command":python,"args":["-I","-B",peer],
             "idle_ttl":"5m","secret_env_allowlist":["M3_PUBLIC_SYNTHETIC"]}},
          "nodes":[{"id":"agent","type":"agent","runtime":"independent",
             "secrets":["M3_PUBLIC_SYNTHETIC"],"permission":"inherit",
             "input":{"template":"public independent pending turn"},
             "output_contract":{"structured":"none"}},
             {"id":"review","type":"approval","input":{"template":"public"},
              "approve_edge":"yes","reject_edge":"no"}],
          "edges":[{"id":"enter","from":"start","to":"agent"},
            {"id":"next","from":"agent","to":"review"},
            {"id":"yes","from":"review","to":"end"},
            {"id":"no","from":"review","to":"end"}]});
        std::fs::write(&definition_file, serde_json::to_vec(&definition).unwrap()).unwrap();
        let loaded = LoadedDefinition::load(&definition_file).unwrap();
        let revision = api
            .register_approval_workflow("linux-independent", &loaded, &workspace)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "linux-independent", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let request = Request::try_from(Command::Start {
            v: 1,
            workflow: "linux-independent".into(),
            revision,
            input: json!({}),
            idempotency_key: format!("same-operation-{label}"),
        })
        .unwrap();
        // Store-based frozen bindings, including reference.revision, are checked
        // after actual admission; never copy the secret value to a marker.
        let expected_revision = reference.revision;
        let expected_vault = reference.vault_uuid;
        Self {
            root,
            db,
            api,
            caller,
            request,
            expected_revision,
            expected_vault,
        }
    }
    fn admit(mut self) -> Running {
        let receipt = self.api.start(&self.caller, &self.request).unwrap();
        let mut controller = receipt
            .controller
            .expect("fresh real admission missing controller");
        let flow = controller.flow_id().to_owned();
        let operation = controller.operation_id().to_owned();
        let control = controller.control();
        let engine = controller.make_engine(Arc::new(|_| Ok(())), None).unwrap();
        Running {
            lab: self,
            _controller: controller,
            engine,
            control,
            flow,
            operation,
            driver: None,
            baseline: None,
        }
    }
}
impl Running {
    fn capture_baseline(&mut self) {
        self.baseline = Some(business_rows(self));
    }
    fn start(&mut self) {
        let engine = self.engine.clone();
        let flow = self.flow.clone();
        self.driver = Some(tokio::spawn(async move { engine.drive(&flow).await }));
    }
    async fn wait_public_peer(&self) {
        await_file(
            &self.lab.root.join("workspace/peer-public-wait.json"),
            Duration::from_secs(12),
        )
        .await;
        let witness: Value = serde_json::from_slice(
            &std::fs::read(self.lab.root.join("workspace/peer-public-wait.json")).unwrap(),
        )
        .unwrap();
        assert!(witness["secretMatchesPublicFixture"] == true && witness["promptPending"] == true);
        let store = Store::open_read_only(&self.lab.db).unwrap();
        let flow = store.flow(&self.flow).unwrap();
        assert!(!flow.status.terminal());
        assert!(
            flow.definition.agent_executor.as_deref() == Some("agent-launch-v2/linux-cgroup-v1")
        );
        let records = store.agent_launches(&self.flow).unwrap();
        assert!(records.len() == 1 && records[0].authorized && records[0].ready.is_some());
        let bindings = flow.definition.secret_bindings.as_ref().unwrap();
        assert!(bindings.vault_uuid == self.lab.expected_vault);
        assert!(bindings.nodes["agent"]["M3_PUBLIC_SYNTHETIC"] == self.lab.expected_revision);
    }
    async fn stop(&mut self) -> crate::Result<()> {
        // Preserve Engine before aborting the future; Controller retains op lock.
        let _first = self.control.quarantine();
        if let Some(driver) = self.driver.take() {
            driver.abort();
            let _ = driver.await;
        }
        self.control
            .stop_retained_runtime(Some(self.engine.clone()))
            .await
    }
    fn assert_nonterminal_retained(&self) {
        let store = Store::open_read_only(&self.lab.db).unwrap();
        assert!(!store.flow(&self.flow).unwrap().status.terminal());
        let actual_db = store.database_path();
        assert!(matches!(
            Store::maintenance_lock(actual_db, &self.operation),
            Err(Error::Busy)
        ));
        let events = store.events(Some(&self.flow)).unwrap();
        assert!(!events.iter().any(|e| matches!(
            e.kind.as_str(),
            "CancelRequested"
                | "NodeFailed"
                | "NodeComplete"
                | "FlowSucceeded"
                | "IntegrationDriverDetached"
                | "SecretPinsReleased"
        )));
        // Mandatory final adapter: exact original business/ref/pin row equality,
        // expected one Close for recorded origin, zero Code rows, event/outbox chain.
        // No missing-row shortcuts. Implement below before final source freeze.
        assert_exact_baseline_and_chain(self);
    }
}
async fn await_file(path: &Path, bound: Duration) {
    tokio::time::timeout(bound, async {
        while !path.try_exists().unwrap() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("deterministic marker not reached");
}
fn business_rows(run: &Running) -> Vec<Vec<rusqlite::types::Value>> {
    let store = Store::open_read_only(&run.lab.db).unwrap();
    let mut all = Vec::new();
    // Exact in-memory comparison; never Debug/print these private rows. Exclude
    // only allowed event bookkeeping fields, not business/node/output/ref/pins.
    for query in [
        "SELECT status,current_node_ids,definition_snapshot,input,workspace FROM flow_instances WHERE id=?1",
        "SELECT id,status,attempt,input_snapshot,output_envelope FROM node_instances WHERE flow_instance_id=?1 ORDER BY id",
        "SELECT * FROM secret_pins WHERE flow_instance_id=?1 ORDER BY rowid",
    ] {
        let mut statement = store.connection.prepare(query).unwrap();
        let width = statement.column_count();
        let rows = statement
            .query_map([&run.flow], |row| {
                (0..width)
                    .map(|i| row.get::<_, rusqlite::types::Value>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        for row in rows {
            all.push(row.unwrap());
        }
    }
    all
}
fn assert_exact_baseline_and_chain(run: &Running) {
    assert!(run.baseline.as_ref().expect("real baseline not captured") == &business_rows(run));
    let store = Store::open_read_only(&run.lab.db).unwrap();
    store.verify_chain().unwrap();
    let launches = store.agent_launches(&run.flow).unwrap();
    assert!(
        launches
            .iter()
            .all(|record| record.revoked && record.closed)
    );
    let closed = store
        .events(Some(&run.flow))
        .unwrap()
        .iter()
        .filter(|e| e.kind == "AgentLaunchClosed")
        .count();
    assert!(closed == launches.len());
    let pins: i64 = store
        .connection
        .query_row(
            "SELECT count(*) FROM secret_pins WHERE flow_instance_id=?1 AND released=0",
            [&run.flow],
            |r| r.get(0),
        )
        .unwrap();
    assert!(pins > 0);
    let code:i64 = store.connection.query_row(
        "SELECT count(*) FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1", [&run.flow], |r| r.get(0)).unwrap();
    assert!(code == 0);
    crate::outbox::verify(&store.connection).unwrap();
    let missing:i64=store.connection.query_row(
        "SELECT count(*) FROM event_log e JOIN outbox_consumers c ON c.start_seq<=e.seq LEFT JOIN outbox o ON o.consumer_id=c.consumer_id AND o.event_id=e.event_id AND o.seq=e.seq WHERE e.flow_instance_id=?1 AND e.kind NOT IN ('OutboxDeadLettered','OutboxRetried') AND o.event_id IS NULL",[&run.flow],|r|r.get(0)).unwrap();
    assert!(missing == 0);
    let forbidden:i64=store.connection.query_row(
        "SELECT count(*) FROM secret_pins WHERE flow_instance_id=?1 AND (revision!=?2 OR released!=0)",
        rusqlite::params![run.flow,run.lab.expected_revision],|r|r.get(0)).unwrap();
    assert!(forbidden == 0);
}

pub async fn group1_real_start_and_idempotency() {
    let mut run = Lab::new("g1").admit();
    run.start();
    run.wait_public_peer().await;
    run.capture_baseline();
    let replay = run
        .lab
        .api
        .start(&run.lab.caller, &run.lab.request)
        .unwrap();
    assert!(replay.controller.is_none() && replay.view.operation_id == run.operation);
    run.stop().await.unwrap();
    run.assert_nonterminal_retained();
    let denied = Lab::build("g1-no-delegation", false).admit();
    let result = tokio::time::timeout(Duration::from_secs(5), denied.engine.drive(&denied.flow))
        .await
        .unwrap();
    match result {
        Err(Error::Code(crate::code::CodeError::IncompatibleExecutor)) => {}
        Ok(outcome) if outcome.status == crate::state::FlowStatus::Failed => {}
        _ => panic!("missing containment did not refuse Engine execution"),
    }
    let store = Store::open_read_only(&denied.lab.db).unwrap();
    assert!(store.agent_launches(&denied.flow).unwrap().is_empty());
    assert!(
        !denied
            .lab
            .root
            .join("workspace/peer-public-wait.json")
            .exists()
    );
    assert!(!denied.lab.root.join(".acpflow-agent-lifetimes").exists());
    denied.engine.shutdown().await;
    // No claim of dynamic secret-read counting: engine.rs::resolve_agent_values
    // actually calls agent_domain()? before Resolver and is source-reviewed.
    // Caller-side unlock was deliberately performed and is NOT a failure.
}
pub async fn group2_real_custody_boundaries() {
    // Hooks must match the frozen real source. Missing marker fails, never skips.
    {
        let mut run = Lab::new("g2-first-fence").admit();
        run.start();
        run.wait_public_peer().await;
        run.capture_baseline();
        let before = Store::open_read_only(&run.lab.db)
            .unwrap()
            .agent_launches(&run.flow)
            .unwrap();
        assert!(matches!(run.control.quarantine(), Err(Error::Busy)));
        let current = Store::open_read_only(&run.lab.db)
            .unwrap()
            .agent_launches(&run.flow)
            .unwrap();
        assert!(current.len() == 1 && current[0].nonce == before[0].nonce && !current[0].closed);
        assert!(run._controller.open_store().is_err());
        run.stop().await.unwrap();
        run.assert_nonterminal_retained();
    }
    for (label, boundary, recorded) in [
        ("g2-credential", "agent-native-credential-created", false),
        ("g2-published", "agent-native-credential-published", false),
        ("g2-prestarted", "agent-native-pre-started", false),
        ("g2-control", "agent-native-accepted", true),
        ("g2-old-permit", "agent-native-before-send-mark", true),
    ] {
        let mut run = Lab::new(label).admit();
        let hook = Hook::arm(&run.lab.root, &format!("{boundary}:{}", run.flow));
        run.start();
        hook.reached().await;
        run.capture_baseline();
        let credentials = credential_files(&run.lab.root);
        assert!(credentials.len() == 1);
        let (credential_path, credential_identity, nonce) = &credentials[0];
        assert!(std::fs::metadata(credential_path).unwrap().len() == 0);
        assert!(matches!(
            lifetime_probe(credential_path, true),
            Err(Error::Busy)
        ));
        let cells = cell_identities();
        if boundary == "agent-native-credential-published" {
            let scopes =
                crate::acp::callback_scope::Scope::retained_scopes(&run.control.authority).unwrap();
            assert!(scopes.len() == 1);
            assert!(scopes[0].bound_origin().is_err());
            // Actual published Guard exists (vacancy Busy above), not a fake
            // bank. producer creation Lease already dropped by hook placement.
        }
        if boundary == "agent-native-pre-started" {
            assert!(cells.len() == 1);
        }
        let launches = Store::open_read_only(&run.lab.db)
            .unwrap()
            .agent_launches(&run.flow)
            .unwrap();
        assert!((!launches.is_empty()) == recorded);
        if boundary == "agent-native-before-send-mark" {
            assert!(launches.len() == 1 && launches[0].authorized && launches[0].ready.is_some());
            assert!(
                !run.lab
                    .root
                    .join("workspace/peer-public-start.json")
                    .exists()
            );
        }
        let first_fence = run.control.quarantine();
        if boundary == "agent-native-before-send-mark" {
            assert!(matches!(first_fence, Err(Error::Busy)));
            assert!(
                !run.control
                    .authority
                    .live
                    .load(std::sync::atomic::Ordering::Acquire)
            );
            assert!(!run.driver.as_ref().unwrap().is_finished());
            // Do NOT abort the parent or start native cleanup yet. The original
            // sender owns a validated old permit and is paused before Gate.
            // Rearm only PAUSE/MARKER; old RELEASE path must remain unchanged.
            let refused = hook.next_marker(&format!("agent-native-send-gate-refused:{}", run.flow));
            hook.release();
            await_file(&refused, Duration::from_secs(12)).await;
            // This fixed marker is emitted ONLY by actual PermissionDenied from
            // the current Gate, before gate_result? / send_marked. An old direct
            // authorization or removed Gate cannot pass by later killing peer.
            assert!(
                !run.lab
                    .root
                    .join("workspace/peer-public-start.json")
                    .exists()
            );
            assert!(
                !run.lab
                    .root
                    .join("workspace/peer-public-wait.json")
                    .exists()
            );
        }
        let mut driver = run.driver.take().unwrap();
        driver.abort();
        // The pre-started pause executes synchronously inside this task's poll.
        // Cancellation cannot join it before the test releases that pause.
        let pending_parent = if boundary == "agent-native-pre-started" {
            let state = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(
                    std::pin::Pin::new(&mut driver),
                    cx,
                ))
            })
            .await;
            assert!(state.is_pending());
            Some(driver)
        } else {
            let _ = driver.await;
            None
        };
        if boundary == "agent-native-credential-published" {
            let scopes =
                crate::acp::callback_scope::Scope::retained_scopes(&run.control.authority).unwrap();
            assert!(scopes.len() == 1);
            // Real Scope and actual published Guard: directly exercise the same
            // production method used by Context::Drop at active0/originNone.
            assert!(matches!(scopes[0].discard_unbound(), Err(Error::Busy)));
            assert!(
                crate::acp::callback_scope::Scope::registered(nonce)
                    .unwrap()
                    .is_some()
            );
        }
        // Keep actual owner/Engine alive; aborting future is not a cleanup proof.
        let control = run.control.clone();
        let engine = run.engine.clone();
        let closer = tokio::spawn(async move { control.stop_retained_runtime(Some(engine)).await });
        hook.release();
        if let Some(parent) = pending_parent {
            let _ = tokio::time::timeout(Duration::from_secs(12), parent)
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(12), closer)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let vacant = lifetime_probe(credential_path, true).unwrap();
        let metadata = vacant.metadata().unwrap();
        assert!((metadata.dev(), metadata.ino()) == *credential_identity);
        drop(vacant);
        for (name, identity) in cells {
            // Actual Cell directory existed at deterministic pause; after the
            // real cleanup it must be absent, not replaced or merely empty.
            let path = absolute_setting("M3_LINUX_CGROUP_ROOT").join(name);
            assert!(!path.try_exists().unwrap());
            let _ = identity;
        }
        run.assert_nonterminal_retained();
        if boundary == "agent-native-before-send-mark" {
            assert!(
                !run.lab
                    .root
                    .join("workspace/peer-public-start.json")
                    .exists()
            );
            assert!(
                !run.lab
                    .root
                    .join("workspace/peer-public-wait.json")
                    .exists()
            );
        }
    }
    // The published fixture aborts the parent and resumes the real producer;
    // explicit drop(factory_context) triggers actual Context::Drop while the
    // unpublished-parent origin remains None, exercising discard_unbound guard.
}
pub async fn group3_real_revoke_close_transactions() {
    group3_held_callback().await;
    group3_revoke_rollback().await;
    group3_commit_windows().await;
    group3_borrowed_close().await;
}

async fn group3_held_callback() {
    {
        let mut run = Lab::new("g3-held-callback").admit();
        run.start();
        run.wait_public_peer().await;
        run.capture_baseline();
        let record = Store::open_read_only(&run.lab.db)
            .unwrap()
            .agent_launches(&run.flow)
            .unwrap()
            .remove(0);
        let scope = crate::acp::callback_scope::Scope::registered(&record.nonce)
            .unwrap()
            .unwrap();
        let lease = scope.enter().unwrap();
        let credentials = credential_files(&run.lab.root);
        assert!(credentials.len() == 1);
        let held_credential = lifetime_probe(&credentials[0].0, false).unwrap();
        let cell = absolute_setting("M3_LINUX_CGROUP_ROOT")
            .join(crate::agent_process::linux_group_name(&record.nonce).unwrap());
        let hook = Hook::arm(
            &run.lab.root,
            &format!("agent-native-before-kill:{}", record.nonce),
        );
        let _ = run.control.quarantine();
        let driver = run.driver.take().unwrap();
        driver.abort();
        let _ = driver.await;
        let control = run.control.clone();
        let engine = run.engine.clone();
        let mut closer =
            tokio::spawn(async move { control.stop_retained_runtime(Some(engine)).await });
        hook.reached().await;
        let current = Store::open_read_only(&run.lab.db)
            .unwrap()
            .agent_launches(&run.flow)
            .unwrap()
            .remove(0);
        assert!(current.revoked && !current.closed && current.nonce == record.nonce);
        assert!(
            std::fs::read_to_string(cell.join("cgroup.events"))
                .unwrap()
                .lines()
                .any(|l| l == "populated 1")
        );
        hook.release();
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if std::fs::read_to_string(cell.join("cgroup.events"))
                    .unwrap()
                    .lines()
                    .any(|l| l == "populated 0")
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            !Store::open_read_only(&run.lab.db)
                .unwrap()
                .agent_launches(&run.flow)
                .unwrap()[0]
                .closed
        );
        assert!(scope.enter().is_err());
        drop(lease);
        // With callbacks actually drained, the extra real shared readonly
        // lifetime FD still prevents original native vacancy/Close proof.
        let drained = tokio::time::timeout(Duration::from_secs(3), scope.drain())
            .await
            .unwrap()
            .unwrap();
        let current = Store::open_read_only(&run.lab.db)
            .unwrap()
            .agent_launches(&run.flow)
            .unwrap()
            .remove(0);
        assert!(matches!(
            crate::agent_process::CleanupReceipt::confirm(&run.lab.db, &current, drained),
            Err(Error::Busy)
        ));
        // A held real credential can keep Session.close -> Native.finish in its
        // bounded proof wait. Poll once; do not demand timeout expiry while the
        // test itself still prevents vacancy. A completed Busy is also honest.
        let before_release = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(
                std::pin::Pin::new(&mut closer),
                cx,
            ))
        })
        .await;
        match &before_release {
            std::task::Poll::Pending | std::task::Poll::Ready(Ok(Err(Error::Busy))) => {}
            _ => panic!("held credential closer neither pending nor Busy"),
        }
        assert!(
            !Store::open_read_only(&run.lab.db)
                .unwrap()
                .agent_launches(&run.flow)
                .unwrap()[0]
                .closed
        );
        drop(held_credential);
        // Only now require the original task to finish. Never poll a completed
        // JoinHandle twice; the Ready result above has already been consumed.
        let original_result = match before_release {
            std::task::Poll::Pending => tokio::time::timeout(Duration::from_secs(8), closer)
                .await
                .unwrap()
                .unwrap(),
            std::task::Poll::Ready(Ok(result)) => result,
            std::task::Poll::Ready(Err(_)) => panic!("original closer task failed"),
        };
        match original_result {
            Ok(()) | Err(Error::Busy) => {}
            Err(_) => panic!("unexpected released credential cleanup error"),
        }
        // Pending/Busy was never accepted as cleanup completion: the exact
        // original owner must now finish this real explicit replay successfully.
        run.control
            .stop_retained_runtime(Some(run.engine.clone()))
            .await
            .unwrap();
        run.assert_nonterminal_retained();
    }
}

async fn group3_revoke_rollback() {
    {
        let mut run = Lab::new("g3-revoke-rollback").admit();
        run.start();
        run.wait_public_peer().await;
        run.capture_baseline();
        let _ = run.control.quarantine();
        let driver = run.driver.take().unwrap();
        driver.abort();
        let _ = driver.await;
        run.control.quarantine().unwrap();
        let mut store = run.control.store().unwrap();
        let record = store.agent_launches(&run.flow).unwrap().remove(0);
        assert!(!record.revoked && !record.closed);
        let context = store.integration_cleanup.clone();
        let tx = store
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        // This support module must be nested in integration::cleanup so private
        // fixed plan machinery remains private. No generic production SQL API.
        super::native_identity(&tx, &run.control.authority, &[run.flow.clone()]).unwrap();
        let (already, new) =
            crate::agent_process::journal::native_revoke_fact(&tx, &run.flow, &record.nonce)
                .unwrap();
        assert!(!already);
        let entry = crate::store::prepare_uncommitted(&tx, &new, None, None).unwrap();
        let scope =
            super::Scope::install(&context, super::event_changes(&tx, &entry).unwrap()).unwrap();
        crate::store::insert_prepared(&tx, &entry).unwrap();
        crate::outbox::enqueue(&tx, &entry).unwrap();
        tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
            rusqlite::params![run.flow,entry.seq,entry.hash,entry.ts]).unwrap();
        scope.verify(&tx).unwrap();
        let rows = scope.receipt().unwrap();
        let fresh = Store::open_read_only(&run.lab.db).unwrap();
        assert!(!fresh.agent_launches(&run.flow).unwrap()[0].revoked);
        assert!(rows.verify(&fresh.connection).is_err());
        drop(fresh);
        tx.rollback().unwrap();
        assert!(rows.verify(&store.connection).is_err());
        let mode: i64 = store
            .connection
            .query_row("SELECT acpflow_cleanup_mode()", [], |r| r.get(0))
            .unwrap();
        assert!(mode == 0);
        drop(store);
        run.control
            .stop_retained_runtime(Some(run.engine.clone()))
            .await
            .unwrap();
        run.assert_nonterminal_retained();
    }
}

async fn group3_commit_windows() {
    // Do not imply the remaining close/unknown-ack branches passed.
    // Need actual Close receipt held by real closer + its exact private snapshot;
    // no fake receipt or simple successful-commit-reread substitutes for I/O loss.
    // Actual before/after COMMIT windows, all through real Engine close/revoke.
    // Each fresh case uses one hook; do not reset a blocked hook underneath it.
    for (label, boundary, revoked, closed) in [
        (
            "g3-revoke-before",
            "integration-native-revoke-before-commit",
            false,
            false,
        ),
        (
            "g3-revoke-after",
            "integration-native-revoke-after-commit",
            true,
            false,
        ),
        (
            "g3-close-before",
            "integration-native-close-before-commit",
            true,
            false,
        ),
        (
            "g3-close-after",
            "integration-native-close-after-commit",
            true,
            true,
        ),
    ] {
        let mut run = Lab::new(label).admit();
        run.start();
        run.wait_public_peer().await;
        run.capture_baseline();
        let hook = Hook::arm(&run.lab.root, &format!("{boundary}:{}", run.flow));
        let _ = run.control.quarantine();
        let driver = run.driver.take().unwrap();
        driver.abort();
        let _ = driver.await;
        let control = run.control.clone();
        let engine = run.engine.clone();
        let closer = tokio::spawn(async move { control.stop_retained_runtime(Some(engine)).await });
        hook.reached().await;
        let fresh = Store::open_read_only(&run.lab.db).unwrap();
        let record = fresh.agent_launches(&run.flow).unwrap().remove(0);
        assert!(record.revoked == revoked && record.closed == closed);
        crate::outbox::verify(&fresh.connection).unwrap();
        drop(fresh);
        // The Cell is still present before Close result acknowledgement, even
        // when Close's actual COMMIT is now visible to the fresh reader.
        assert!(
            absolute_setting("M3_LINUX_CGROUP_ROOT")
                .join(crate::agent_process::linux_group_name(&record.nonce).unwrap())
                .exists()
        );
        hook.release();
        tokio::time::timeout(Duration::from_secs(8), closer)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        run.assert_nonterminal_retained();
    }
}

async fn group3_borrowed_close() {
    {
        let mut run = Lab::new("g3-borrowed-close").admit();
        run.start();
        run.wait_public_peer().await;
        run.capture_baseline();
        let mut second = SecondLaunch::start(&mut run).await;
        let inspection = InspectArm::new(&run.flow, &second.flow);
        run.stop().await.unwrap();
        inspection.assert_completed();
        run.assert_nonterminal_retained();
        let other = Store::open_read_only(&run.lab.db)
            .unwrap()
            .agent_launches(&second.flow)
            .unwrap();
        assert!(other.len() == 1 && !other[0].closed);
        second.finish().await;
        drop(inspection);
    }
}
pub async fn group4_real_concurrent_replay() {
    let mut run = Lab::new("g4").admit();
    run.start();
    run.wait_public_peer().await;
    run.capture_baseline();
    let original = Store::open_read_only(&run.lab.db)
        .unwrap()
        .agent_launches(&run.flow)
        .unwrap()
        .remove(0);
    let scope = crate::acp::callback_scope::Scope::registered(&original.nonce)
        .unwrap()
        .unwrap();
    let callback = scope.enter().unwrap();
    let cell = absolute_setting("M3_LINUX_CGROUP_ROOT")
        .join(crate::agent_process::linux_group_name(&original.nonce).unwrap());
    let hook = Hook::arm(
        &run.lab.root,
        &format!("agent-native-before-kill:{}", original.nonce),
    );
    let _ = run.control.quarantine();
    let driver = run.driver.take().unwrap();
    driver.abort();
    let _ = driver.await;
    let c1 = run.control.clone();
    let c2 = run.control.clone();
    let e1 = run.engine.clone();
    let e2 = run.engine.clone();
    let first = tokio::spawn(async move { c1.stop_retained_runtime(Some(e1)).await });
    hook.reached().await;
    hook.release();
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if std::fs::read_to_string(cell.join("cgroup.events"))
                .unwrap()
                .lines()
                .any(|l| l == "populated 0")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        !Store::open_read_only(&run.lab.db)
            .unwrap()
            .agent_launches(&run.flow)
            .unwrap()[0]
            .closed
    );
    // Actually poll the second real closer while first's physical cleanup is
    // complete but its callback proof is deliberately held. No sleep selects race.
    let mut second = Box::pin(async move { c2.stop_retained_runtime(Some(e2)).await });
    let early = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(second.as_mut(), cx))
    })
    .await;
    if let std::task::Poll::Ready(ref result) = early {
        assert!(matches!(result, Err(Error::Busy)));
    }
    drop(callback);
    tokio::time::timeout(Duration::from_secs(10), first)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let other = match early {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => tokio::time::timeout(Duration::from_secs(10), second)
            .await
            .unwrap(),
    };
    match other {
        Ok(()) | Err(Error::Busy) => {}
        Err(_) => panic!("unexpected concurrent cleanup error"),
    }
    // Busy is a truthful overlapping-cleaner outcome, never silently treated as
    // a completed native close; an explicit real replay must now finish.
    run.control
        .stop_retained_runtime(Some(run.engine.clone()))
        .await
        .unwrap();
    let store = Store::open_read_only(&run.lab.db).unwrap();
    let records = store.agent_launches(&run.flow).unwrap();
    assert!(records.len() == 1 && records[0].revoked && records[0].closed);
    let events = store.events(Some(&run.flow)).unwrap();
    assert!(
        events
            .iter()
            .filter(|e| e.kind == "AgentLaunchClosed")
            .count()
            == 1
    );
    drop(store);
    run.assert_nonterminal_retained();
    assert!(!cell.exists());
    // Successful actual replay with the exact old Cell path already absent,
    // plus retire_closed source inspection, covers resource-only retirement.
    // It is not a system-call tracing claim or an unknown-object kill probe.
    run.control
        .stop_retained_runtime(Some(run.engine.clone()))
        .await
        .unwrap();
    run.assert_nonterminal_retained();
}

struct Hook {
    marker: PathBuf,
    release: PathBuf,
}
impl Hook {
    fn arm(root: &Path, label: &str) -> Self {
        let marker = root.join("hook-marker");
        let release = root.join("hook-release");
        // Exact single-test process, no simultaneous env mutation. Runner uses
        // --test-threads=1. Never set a secret or root configuration through here.
        unsafe {
            std::env::set_var("ACPFLOW_TEST_PAUSE", label);
            std::env::set_var("ACPFLOW_TEST_MARKER", &marker);
            std::env::set_var("ACPFLOW_TEST_RELEASE", &release);
        }
        Self { marker, release }
    }
    async fn reached(&self) {
        await_file(&self.marker, Duration::from_secs(12)).await;
    }
    fn next_marker(&self, label: &str) -> PathBuf {
        let next = self.marker.with_file_name("send-gate-refused-marker");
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
    fn release(&self) {
        std::fs::write(&self.release, b"release").unwrap();
    }
}
impl Drop for Hook {
    fn drop(&mut self) {
        // Release first even during panic. Scope/Engine retain real resources;
        // supervisor cleanup is safety only, never claimed as product Close.
        let _ = std::fs::write(&self.release, b"release");
        // Stable adapter must join all paused workers BEFORE removing env.
        // Do not mutate an env read by an outstanding worker on unwind.
    }
}
fn credential_files(root: &Path) -> Vec<(PathBuf, (u64, u64), String)> {
    let parent = root.join(".acpflow-agent-lifetimes");
    std::fs::read_dir(parent)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let metadata = path.symlink_metadata().unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            let name = path.file_name().unwrap().to_str().unwrap();
            assert!(name.ends_with(".cred") && name.len() > 70);
            let nonce = name[65..name.len() - 5].to_owned();
            assert!(uuid::Uuid::parse_str(&nonce).is_ok());
            (path, (metadata.dev(), metadata.ino()), nonce)
        })
        .collect()
}
fn cell_identities() -> Vec<(String, (u64, u64))> {
    std::fs::read_dir(absolute_setting("M3_LINUX_CGROUP_ROOT"))
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            if !name.starts_with("case-") {
                return None;
            }
            let metadata = entry.path().symlink_metadata().unwrap();
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
            Some((name, (metadata.dev(), metadata.ino())))
        })
        .collect()
}
fn lifetime_probe(path: &Path, exclusive: bool) -> crate::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let metadata = file.metadata().map_err(|_| Error::Storage)?;
    if !metadata.is_file()
        || metadata.len() != 0
        || metadata.uid() != 1000
        || metadata.mode() & 0o7777 != 0o400
    {
        return Err(Error::Corrupt);
    }
    let mode = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        return Err(
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                Error::Busy
            } else {
                Error::Storage
            },
        );
    }
    Ok(file)
}

// One second REAL operation in the SAME database, using the same legitimate
// unlocked host/catalog. Its proof cannot be substituted for the first origin.
struct SecondLaunch {
    _controller: Controller,
    engine: Arc<Engine>,
    control: Control,
    flow: String,
    driver: Option<JoinHandle<crate::Result<crate::engine::Outcome>>>,
}
impl SecondLaunch {
    async fn start(run: &mut Running) -> Self {
        let Command::Start {
            workflow,
            revision,
            input,
            ..
        } = run.lab.request.command()
        else {
            panic!("start shape")
        };
        let request = Request::try_from(Command::Start {
            v: 1,
            workflow: workflow.clone(),
            revision: revision.clone(),
            input: input.clone(),
            idempotency_key: "g3-actual-second-origin".into(),
        })
        .unwrap();
        let receipt = run.lab.api.start(&run.lab.caller, &request).unwrap();
        let mut controller = receipt.controller.unwrap();
        let flow = controller.flow_id().to_owned();
        let control = controller.control();
        let engine = controller.make_engine(Arc::new(|_| Ok(())), None).unwrap();
        let owned = engine.clone();
        let id = flow.clone();
        let driver = tokio::spawn(async move { owned.drive(&id).await });
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let records = Store::open_read_only(&run.lab.db)
                    .unwrap()
                    .agent_launches(&flow)
                    .unwrap();
                if records.len() == 1 && records[0].authorized && records[0].ready.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        Self {
            _controller: controller,
            engine,
            control,
            flow,
            driver: Some(driver),
        }
    }
    async fn finish(&mut self) {
        let _ = self.control.quarantine();
        let task = self.driver.take().unwrap();
        task.abort();
        let _ = task.await;
        self.control
            .stop_retained_runtime(Some(self.engine.clone()))
            .await
            .unwrap();
    }
}

// Closed modes and metadata only. No typed proof is ever stored/exported.
#[derive(Clone, Copy)]
enum InspectMode {
    ForeignAndRollbackThenCommit,
}
struct InspectState {
    flow: String,
    other_flow: String,
    mode: InspectMode,
    entered: bool,
    completed: bool,
}
static INSPECT: std::sync::Mutex<Option<InspectState>> = std::sync::Mutex::new(None);
struct InspectArm;
impl InspectArm {
    fn new(flow: &str, other_flow: &str) -> Self {
        let mut state = INSPECT.lock().unwrap();
        assert!(state.is_none());
        *state = Some(InspectState {
            flow: flow.into(),
            other_flow: other_flow.into(),
            mode: InspectMode::ForeignAndRollbackThenCommit,
            entered: false,
            completed: false,
        });
        Self
    }
    fn assert_completed(&self) {
        let state = INSPECT.lock().unwrap();
        assert!(state.as_ref().unwrap().completed);
    }
}
impl Drop for InspectArm {
    fn drop(&mut self) {
        *INSPECT.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}
struct ResetInspection {
    flow: String,
}
impl Drop for ResetInspection {
    fn drop(&mut self) {
        if let Some(state) = INSPECT.lock().unwrap_or_else(|p| p.into_inner()).as_mut()
            && state.flow == self.flow
        {
            state.entered = false;
        }
    }
}

// Main's ONLY proposed product callsite: close_native entry before acquiring
// operation mutex/flow locks/SQL transaction/scope. Synchronous, cfg(test,linux,
// test-hooks), hard-linked to this module; no generic callback registration.
pub(super) fn inspect_close_proof_for_case(
    store: &mut Store,
    authority: &Arc<crate::integration::guard::Authority>,
    flow: &str,
    proof: &crate::agent_process::CleanupReceipt,
) -> crate::Result<()> {
    let (other_flow, mode) = {
        let mut state = INSPECT.lock().map_err(|_| Error::Storage)?;
        let Some(state) = state.as_mut() else {
            return Ok(());
        };
        if state.flow != flow || state.completed {
            return Ok(());
        }
        if state.entered {
            return Err(Error::Busy);
        }
        state.entered = true;
        (state.other_flow.clone(), state.mode)
    };
    let _reset = ResetInspection { flow: flow.into() };
    match mode {
        InspectMode::ForeignAndRollbackThenCommit => {
            let other = store.agent_launches(&other_flow)?;
            assert!(other.len() == 1 && other[0].authorized && !other[0].closed);
            // Actual proof for origin A, actual distinct live origin B in same DB.
            assert!(
                crate::agent_process::journal::native_close_event(
                    &store.connection,
                    &other_flow,
                    proof
                )
                .is_err()
            );
            assert!(!store.agent_launches(&other_flow)?[0].closed);
            let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
            let held = operation.as_ref().ok_or(Error::Busy)?;
            assert!(held.proves(store.database_path(), &authority.operation));
            let ids = super::family(&store.connection, &authority.flow)?;
            let locks = ids
                .iter()
                .map(|id| Store::maintenance_lock(store.database_path(), id))
                .collect::<crate::Result<Vec<_>>>()?;
            let original = store.events(Some(flow))?;
            for commit_transaction in [false, true] {
                // Immutable unchecked transaction permits calling the real
                // reconcile helper on Store while staged rows remain uncommitted.
                let tx = rusqlite::Transaction::new_unchecked(
                    &store.connection,
                    rusqlite::TransactionBehavior::Immediate,
                )
                .map_err(|_| Error::Storage)?;
                super::native_identity(&tx, authority, &ids)?;
                let events = crate::agent_process::journal::native_close_event(&tx, flow, proof)?;
                assert!(events.len() == 1);
                let entry = crate::store::prepare_uncommitted(&tx, &events[0], None, None)?;
                let scope = super::Scope::install(
                    &store.integration_cleanup,
                    super::event_changes(&tx, &entry)?,
                )?;
                crate::store::insert_prepared(&tx, &entry)?;
                crate::outbox::enqueue(&tx, &entry)?;
                tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
                rusqlite::params![flow,entry.seq,entry.hash,entry.ts]).map_err(|_|Error::Storage)?;
                scope.verify(&tx)?;
                let rows = scope.receipt()?;
                let receipt = super::NativeCommitReceipt {
                    operation: held,
                    proof,
                    ids: ids.clone(),
                    flow: flow.into(),
                    entry,
                    rows,
                };
                assert!(super::reconcile_native(store, authority, &receipt).is_err());
                let fresh = Store::open_read_only(store.database_path())?;
                assert!(!fresh.agent_launches(flow)?[0].closed);
                assert!(receipt.rows.verify(&fresh.connection).is_err());
                drop(fresh);
                if commit_transaction {
                    tx.commit().map_err(|_| Error::Storage)?;
                    // Actual COMMIT succeeded. Execute real reconciliation branch
                    // against fresh authenticated state while original proof lives.
                    super::reconcile_native(store, authority, &receipt)?;
                    assert!(
                        crate::agent_process::journal::native_close_event(
                            &store.connection,
                            flow,
                            proof
                        )?
                        .is_empty()
                    );
                } else {
                    tx.rollback().map_err(|_| Error::Storage)?;
                    assert!(super::reconcile_native(store, authority, &receipt).is_err());
                    assert!(
                        crate::event::canonical_encode(&store.events(Some(flow))?)?
                            == crate::event::canonical_encode(&original)?
                    );
                }
                let mode: i64 = store
                    .connection
                    .query_row("SELECT acpflow_cleanup_mode()", [], |r| r.get(0))
                    .map_err(|_| Error::Storage)?;
                assert!(mode == 0);
            }
            drop(locks);
            drop(operation);
            // Original close_native now sees an authenticated existing exact Close;
            // it must verify the borrowed proof and add no second event.
            let mut state = INSPECT.lock().map_err(|_| Error::Storage)?;
            let selected = state.as_mut().ok_or(Error::Corrupt)?;
            if selected.flow != flow {
                return Err(Error::Conflict);
            }
            selected.completed = true;
        }
    }
    Ok(())
}

// Future exact filters. These are source only, not imported by current product.
// Before running, root must resolve coverage limits and freeze the whole batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g1_actual_admission() {
    group1_real_start_and_idempotency().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g2_actual_custody() {
    group2_real_custody_boundaries().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g3_actual_proof_transactions() {
    group3_real_revoke_close_transactions().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g4_actual_concurrent_replay() {
    group4_real_concurrent_replay().await;
}

// Qualification subgroups preserve all original G3 statements and local bounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g3_held_callback_qualification() {
    group3_held_callback().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g3_revoke_rollback_qualification() {
    group3_revoke_rollback().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g3_commit_windows_qualification() {
    group3_commit_windows().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g3_borrowed_close_qualification() {
    group3_borrowed_close().await;
}
