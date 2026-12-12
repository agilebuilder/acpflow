//! Independent L6 G1 candidate, SOURCE ONLY; G2 remains separately pending.
//! Mount as an integration unit-test child, cfg(test,Linux,integration,test-hooks).
//! One ignored acceptance group recursively selects itself for genuine creator
//! and fresh recovering-process roles. No third acceptance case or product hook.
#![cfg(all(
    test,
    target_os = "linux",
    feature = "integration",
    feature = "test-hooks"
))]

use crate::{
    Error,
    definition::LoadedDefinition,
    integration::{
        NativeCleanupState,
        facade::{Caller, ControllerPhase, Credential, Integration},
        marked_owner::Owner,
        plain_host_file::PlainHostFile,
        question::QuestionPolicy,
        request::Request,
        upgrade,
    },
    state::{FlowStatus, NodeStatus},
    store::Store,
    vault::private_file::PrivateFile,
};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    process::Child,
    sync::oneshot,
    time::{Instant, timeout_at},
};

const WORKFLOW: &str = "linux_l6_independent";
const CONSUMER: &str = "linux_l6_quiescent_outbox";
const INPUT: &str = "L6_INDEPENDENT_PUBLIC_ONCE";
const ROOT_ENV: &str = "M3_LINUX_L6_ROLE_ROOT";
const ROLE_ENV: &str = "M3_LINUX_L6_ROLE";
const CREATOR_READY: &str = "L6_REAL_AGENT_SUCCEEDED_AT_APPROVAL";
const RESUMER_DONE: &str = "L6_REAL_PAUSED_EPOCH_EXPLICIT_CONTINUE_DONE";
const GROUP: &str = "independent_linux_l6_creator_loss_paused_epoch_explicit_continue";
const SPAN: Duration = Duration::from_secs(180);

fn parse(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn command(action: &str, operation: &str, epoch: u64) -> Request {
    parse(json!({"v":1,"action":action,"operationId":operation,"controllerEpoch":epoch}))
}
fn setting(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("exact reviewed public asset required"));
    assert!(path.is_absolute());
    path.canonicalize().unwrap()
}
fn ordinary() {
    assert!(unsafe {
        libc::getuid() == 1000
            && libc::geteuid() == 1000
            && libc::getgid() == 1000
            && libc::getegid() == 1000
            && libc::getgroups(0, std::ptr::null_mut()) == 0
    });
}
fn protected(path: &Path) {
    let info = path.symlink_metadata().unwrap();
    assert!(info.is_dir() && info.uid() == 1000 && info.mode() & 0o077 == 0);
}
fn seed_metadata(root: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(root.join("seed.json")).unwrap()).unwrap()
}
fn report(root: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(root.join("creator-report.json")).unwrap()).unwrap()
}
fn database(root: &Path) -> PathBuf {
    root.join("actual.db")
}
fn recovery_api(root: &Path) -> Integration {
    let api = Integration::open(&database(root)).unwrap();
    let declaration =
        PlainHostFile::read_linux_recovery_qualification(&root.join("protected/host.json"))
            .unwrap();
    let selection = declaration
        .recovery_selection_linux_qualification(&api.store)
        .unwrap();
    api.with_linux_plain_recovery_host_qualification(selection)
        .unwrap()
}
fn authenticated(api: &mut Integration, root: &Path, credential: &Credential) -> Caller {
    api.authenticate(
        seed_metadata(root)["principal"].as_str().unwrap(),
        credential,
    )
    .unwrap()
}
fn events(root: &Path, flow: &str) -> Vec<crate::event::Event> {
    Store::open_existing_integration(&database(root))
        .unwrap()
        .events(Some(flow))
        .unwrap()
}
fn encoded(entries: &[crate::event::Event]) -> Vec<String> {
    entries
        .iter()
        .map(crate::event::encode)
        .collect::<crate::Result<_>>()
        .unwrap()
}
fn count(entries: &[crate::event::Event], kind: &str) -> usize {
    entries.iter().filter(|entry| entry.kind == kind).count()
}
fn epoch_event(entries: &[crate::event::Event], kind: &str, epoch: u64) -> i64 {
    let found = entries
        .iter()
        .filter(|entry| entry.kind == kind && entry.payload["controller_epoch"] == epoch)
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "exact event and epoch");
    found[0].seq
}
fn locks_free(root: &Path, operation: &str, flow: &str) {
    drop(Store::maintenance_lock(&database(root), operation).unwrap());
    drop(Store::maintenance_lock(&database(root), flow).unwrap());
}
fn operation_busy(root: &Path, operation: &str) {
    assert!(matches!(
        Store::maintenance_lock(&database(root), operation),
        Err(Error::Busy)
    ));
}
fn stable_agent(root: &Path, flow: &str, expected_usage: &Value) {
    let store = Store::open_existing_integration(&database(root)).unwrap();
    let entries = store.events(Some(flow)).unwrap();
    assert_eq!(count(&entries, "AgentLaunchStarted"), 1);
    assert_eq!(count(&entries, "AgentLaunchOwned"), 1);
    assert_eq!(count(&entries, "AgentLaunchAuthorized"), 1);
    assert_eq!(count(&entries, "prompt_dispatch"), 1);
    assert_eq!(count(&entries, "usage_update"), 2);
    let node = store
        .node(&crate::store::node_instance_id(flow, "worker"))
        .unwrap();
    assert_eq!(node.status, NodeStatus::Succeeded);
    assert_eq!(node.attempt, 1);
    assert_eq!(
        serde_json::to_value(store.metering_view(flow).unwrap().flow_totals).unwrap(),
        *expected_usage
    );
    assert_eq!(
        std::fs::read_to_string(root.join("workspace/order")).unwrap(),
        format!("start:{INPUT}\nend:{INPUT}\n")
    );
    store.verify_chain().unwrap();
    crate::outbox::verify(&store.connection).unwrap();
}
// The test never claims/acks. Require one exact untouched pending row for each
// event, including cleanup/acquisition; fixed read-only columns only, no fixture SQL.
fn outbox_pending(root: &Path) -> Vec<(String, i64)> {
    let store = Store::open_existing_integration(&database(root)).unwrap();
    let all = store.events(None).unwrap();
    let mut statement = store.connection.prepare(
        "SELECT event_id,seq,status,cycle,retries,attempts_total,lease_token,lease_until,next_attempt_at,delivered_at,dead_lettered_at FROM outbox WHERE consumer_id=?1 ORDER BY seq,event_id"
    ).unwrap();
    let rows = statement
        .query_map([CONSUMER], |row| {
            assert_eq!(row.get::<_, String>(2)?, "pending");
            assert_eq!(row.get::<_, i64>(3)?, 1);
            assert_eq!(row.get::<_, i64>(4)?, 0);
            assert_eq!(row.get::<_, i64>(5)?, 0);
            assert!(row.get::<_, Option<String>>(6)?.is_none());
            assert!(row.get::<_, Option<i64>>(7)?.is_none());
            assert_eq!(row.get::<_, i64>(8)?, 0);
            assert!(row.get::<_, Option<i64>>(9)?.is_none());
            assert!(row.get::<_, Option<i64>>(10)?.is_none());
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        rows,
        all.iter()
            .map(|entry| (entry.event_id.clone(), entry.seq))
            .collect::<Vec<_>>()
    );
    rows
}

struct Seed {
    root: PathBuf,
    credential: Credential,
}
impl Seed {
    fn new() -> Self {
        ordinary();
        let parent = setting("M3_LINUX_PRIVATE_ROOT");
        let index = setting("M3_LINUX_ROOT_INDEX");
        protected(&parent);
        protected(&index);
        let root = parent.join(format!("linux-l6-g1-{}", uuid::Uuid::new_v4().simple()));
        PrivateFile::create_directory(&root).unwrap();
        std::fs::write(
            index.join(format!(
                "{}.json",
                root.file_name().unwrap().to_str().unwrap()
            )),
            serde_json::to_vec(&json!({"root":root,"case":"linux-l6-g1"})).unwrap(),
        )
        .unwrap();
        eprintln!("LINUX_L6_INDEPENDENT_ROOT={}", root.display());
        let workspace = root.join("workspace");
        let private = root.join("protected");
        PrivateFile::create_directory(&workspace).unwrap();
        PrivateFile::create_directory(&private).unwrap();
        let launcher = root.join("frozen-launcher");
        let peer = root.join("frozen-acp-agent");
        for (source, target) in [
            (setting("M3_LINUX_LAUNCHER"), &launcher),
            (setting("M3_LINUX_L6_ACP_AGENT"), &peer),
        ] {
            std::fs::copy(source, target).unwrap();
            assert_ne!(target.metadata().unwrap().permissions().mode() & 0o111, 0);
        }
        let source = root.join("flow.json");
        std::fs::write(&source, serde_json::to_vec(&json!({
            "acpflow_version":"1","flow":{"id":WORKFLOW,"contract_version":"1",
                "outputs":[{"name":"answer","from":"nodes.worker.output.text"}]},
            "runtimes":{"actual":{"command":peer,"args":[],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"actual","permission":"require_approval",
                "input":{"template":INPUT},"output_contract":{"structured":"none"},"limits":{"timeout":"20s"}},
                {"id":"review","type":"approval","title":"Review","input":{"template":"Review public result"},
                 "approve_edge":"approved","reject_edge":"rejected"}],
            "edges":[{"id":"begin","from":"start","to":"worker"},
                {"id":"review","from":"worker","to":"review"},
                {"id":"approved","from":"review","to":"end"},
                {"id":"rejected","from":"review","to":"end"}]
        })).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&source).unwrap();
        let mut setup = Integration::setup(Store::open(&database(&root)).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        setup.store.register_consumer(CONSUMER, 1).unwrap();
        drop(setup);
        assert_eq!(
            upgrade::guard2(&database(&root), &private.join("before-guard2.db")).unwrap(),
            2
        );
        let host_path = private.join("host.json");
        PlainHostFile::create_linux_qualification(
            &host_path,
            &database(&root),
            "worker",
            &launcher,
            &setting("M3_LINUX_CGROUP_ROOT"),
        )
        .unwrap();
        let declaration = PlainHostFile::read_linux_qualification(&host_path).unwrap();
        declaration
            .validate_registration(&definition, &workspace)
            .unwrap();
        let mut api = Integration::open(&database(&root))
            .unwrap()
            .with_plain_agent_selection(declaration.selection().unwrap())
            .unwrap();
        let policy = QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#).unwrap();
        let revision = api
            .register_interactive_workflow(WORKFLOW, &definition, &workspace, &policy)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
        std::fs::write(
            root.join("seed.json"),
            serde_json::to_vec(&json!({"principal":principal,"revision":revision})).unwrap(),
        )
        .unwrap();
        Self { root, credential }
    }
}

struct Carrier {
    child: Child,
    output: BufReader<tokio::process::ChildStdout>,
}
impl Carrier {
    async fn spawn(seed: &Seed, role: &str, deadline: Instant) -> Self {
        assert!(Instant::now() < deadline);
        let binary = setting("M3_LINUX_L6_TEST_BINARY");
        assert_eq!(
            binary,
            std::env::current_exe().unwrap().canonicalize().unwrap()
        );
        let selector = format!(
            "{}::{GROUP}",
            module_path!().strip_prefix("acpflow::").unwrap()
        );
        let error = std::fs::File::create(seed.root.join(format!("{role}.stderr.log"))).unwrap();
        let mut child = tokio::process::Command::new(binary)
            .args([
                selector.as_str(),
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROOT_ENV, &seed.root)
            .env(ROLE_ENV, role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(error))
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        timeout_at(
            deadline,
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(seed.credential.expose_for_protected_storage()),
        )
        .await
        .unwrap()
        .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }
    async fn stage(&mut self, expected: &str, deadline: Instant) {
        let mut line = Vec::with_capacity(128);
        loop {
            let mut byte = [0u8; 1];
            timeout_at(deadline, self.output.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            if byte[0] == b'\n' {
                if line == expected.as_bytes() {
                    break;
                }
                line.clear();
            } else {
                assert!(line.len() < 4096);
                line.push(byte[0]);
            }
        }
        assert!(self.child.try_wait().unwrap().is_none());
    }
    async fn exit(mut self, deadline: Instant) {
        timeout_at(deadline, self.child.stdin.as_mut().unwrap().write_all(b"x"))
            .await
            .unwrap()
            .unwrap();
        drop(self.child.stdin.take());
        assert!(
            timeout_at(deadline, self.child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
}
fn stage_and_exit(stage: &str) -> ! {
    std::io::stdout()
        .write_all(format!("\n{stage}\n").as_bytes())
        .unwrap();
    std::io::stdout().flush().unwrap();
    let mut release = [0u8; 1];
    std::io::stdin().read_exact(&mut release).unwrap();
    assert_eq!(release, *b"x");
    unsafe { libc::_exit(0) }
}
async fn cleanup(recovery: &crate::integration::NativeRecovery, deadline: Instant) {
    loop {
        assert!(Instant::now() < deadline);
        match recovery.confirm_cleanup() {
            Ok(NativeCleanupState::Complete) => return,
            Ok(NativeCleanupState::Pending) | Err(Error::Busy) => tokio::task::yield_now().await,
            Err(_) => panic!("actual incurred native cleanup failed"),
        }
    }
}
async fn creator(root: &Path, credential: &Credential, deadline: Instant) -> ! {
    let metadata = seed_metadata(root);
    let mut api = Integration::open(&database(root)).unwrap();
    let caller = Arc::new(authenticated(&mut api, root, credential));
    let declaration =
        PlainHostFile::read_linux_qualification(&root.join("protected/host.json")).unwrap();
    let host = declaration
        .capability_linux_qualification(&api.store)
        .unwrap();
    api = api.with_plain_agent_host(host).unwrap();
    let receipt = api
        .start(
            &caller,
            &parse(json!({"v":1,"action":"start","workflow":WORKFLOW,
        "revision":metadata["revision"],"input":{},"idempotencyKey":"l6-real-creator-once"})),
        )
        .unwrap();
    let operation = receipt.view.operation_id.clone();
    let flow = receipt.view.flow_id.clone();
    assert_eq!(receipt.view.controller_epoch, 1);
    let owner = Owner::register(
        receipt.controller.expect("real Start Controller"),
        caller.clone(),
    )
    .unwrap();
    let (send, receive) = oneshot::channel();
    owner
        .start_producer(Arc::new(|_| Ok(())), None, move |mut live, _| async move {
            let outcome = live.drive_initial().await?;
            send.send(outcome.status).map_err(|_| Error::Busy)?;
            std::future::pending::<()>().await;
            drop(live);
            Ok(json!(null))
        })
        .await
        .unwrap();
    assert_eq!(
        timeout_at(deadline, receive).await.unwrap().unwrap(),
        FlowStatus::WaitingHuman
    );
    assert!(!owner.released());
    operation_busy(root, &operation);
    // §3.1 does not require an idle Engine flow lock after returned human wait.
    let worker = api
        .store
        .node(&crate::store::node_instance_id(&flow, "worker"))
        .unwrap();
    assert_eq!(worker.status, NodeStatus::Succeeded);
    let review = api
        .store
        .node(&crate::store::node_instance_id(&flow, "review"))
        .unwrap();
    assert_eq!(review.status, NodeStatus::AwaitingHuman);
    assert_eq!(api.approvals(&caller, &operation).unwrap().len(), 1);
    assert!(api.questions(&caller, &operation).unwrap().is_empty());
    let launches = api.store.agent_launches(&flow).unwrap();
    assert_eq!(launches.len(), 1);
    assert!(launches[0].authorized && !launches[0].closed && !launches[0].revoked);
    launches[0]
        .ready
        .as_ref()
        .unwrap()
        .plain()
        .unwrap()
        .validate()
        .unwrap();
    let totals = api.snapshot(&caller, &operation).unwrap().usage;
    assert_eq!(totals.turns, 1);
    for (value, expected) in [
        (&totals.input_tokens, 3),
        (&totals.output_tokens, 5),
        (&totals.cache_read_tokens, 7),
        (&totals.cache_write_tokens, 3),
    ] {
        assert_eq!(value.known_sum, expected);
        assert!(value.complete && value.unknown_turns == 0);
    }
    let usage = serde_json::to_value(totals).unwrap();
    stable_agent(root, &flow, &usage);
    std::fs::write(
        root.join("creator-report.json"),
        serde_json::to_vec(&json!({
        "operation":operation,"flow":flow,"nonce":launches[0].nonce,"usage":usage,
        "events":encoded(&api.store.events(Some(&flow)).unwrap())}))
        .unwrap(),
    )
    .unwrap();
    // All actual Owner/Live/Controller references remain live until process exit.
    stage_and_exit(CREATOR_READY)
}
async fn resumer(root: &Path, credential: &Credential, deadline: Instant) -> ! {
    let original = report(root);
    let operation = original["operation"].as_str().unwrap();
    let flow = original["flow"].as_str().unwrap();
    let mut api = recovery_api(root);
    let caller = authenticated(&mut api, root, credential);
    let initial = api.snapshot(&caller, operation).unwrap();
    assert_eq!(initial.operation.controller_epoch, 1);
    assert_eq!(initial.operation.controller_phase, ControllerPhase::Active);
    assert_eq!(initial.operation.status, FlowStatus::WaitingHuman);
    let cleanup_request = command("detach", operation, 1);
    let recovery = api.begin_native_cleanup(&caller, &cleanup_request).unwrap();
    cleanup(&recovery, deadline).await;
    let entries = events(root, flow);
    assert_eq!(count(&entries, "AgentLaunchClosed"), 1);
    let q1 = epoch_event(&entries, "IntegrationDriverQuiescing", 1);
    let d1 = epoch_event(&entries, "IntegrationDriverDetached", 1);
    let closed = entries
        .iter()
        .find(|entry| entry.kind == "AgentLaunchClosed")
        .unwrap();
    assert!(q1 < closed.seq && closed.seq < d1);
    assert_eq!(
        closed.payload["agent_control"]["callbacks"],
        "parent_exited"
    );
    assert_eq!(closed.payload["agent_control"]["nonce"], original["nonce"]);
    let launches = api.store.agent_launches(flow).unwrap();
    assert_eq!(launches.len(), 1);
    let launch = &launches[0];
    assert!(launch.authorized && launch.closed && !launch.revoked);
    let purpose = launch.purpose.as_ref().unwrap();
    purpose.validate().unwrap();
    assert_eq!(purpose.operation_id, operation);
    assert_eq!(purpose.root_flow_id, flow);
    assert_eq!(purpose.birth_flow_id, flow);
    assert_eq!(
        purpose.physical_node_id,
        crate::store::node_instance_id(flow, "worker")
    );
    assert_eq!(purpose.attempt, 1);
    assert_eq!(purpose.controller_epoch, 1);
    let ready = launch.ready.as_ref().unwrap().plain().unwrap();
    assert_eq!(
        ready.protocol,
        crate::agent_process::plain_protocol::LINUX_PROTOCOL
    );
    assert_eq!(ready.purpose, *purpose);
    assert_eq!(
        closed.payload["agent_control"]["ready_hash"],
        ready.close_hash().unwrap()
    );
    let historical =
        crate::integration::plain_history::request(&api.store.connection, purpose, &launch.nonce)
            .unwrap();
    assert_eq!(historical.origin, *purpose);
    assert_eq!(historical.request_hash, launch.request_hash);
    stable_agent(root, flow, &original["usage"]);
    locks_free(root, operation, flow);
    // The legacy no-native acquisition route still refuses an Agent workflow.
    assert!(
        Integration::open(&database(root))
            .unwrap()
            .begin_detached_acquisition(&caller, &command("attach", operation, 1))
            .is_err()
    );
    let actor = timeout_at(
        deadline,
        recovery.attach(&caller, &command("attach", operation, 1)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(actor.epoch(), 2);
    assert!(!actor.released());
    operation_busy(root, operation);
    assert_eq!(api.inspect(&caller, operation).unwrap().controller_epoch, 2);
    assert_eq!(
        api.inspect(&caller, operation).unwrap().status,
        FlowStatus::WaitingHuman
    );
    let paused = encoded(&events(root, flow));
    let paused_outbox = outbox_pending(root);
    let approvals = api.approvals(&caller, operation).unwrap();
    assert_eq!(approvals.len(), 1);
    let _snapshot = api.snapshot(&caller, operation).unwrap();
    let _page = api.events(&caller, operation, None, 128).unwrap();
    assert_eq!(encoded(&events(root, flow)), paused);
    let other_session = authenticated(&mut api, root, credential);
    assert!(
        timeout_at(
            deadline,
            actor.continue_operation(&other_session, &command("continue", operation, 2))
        )
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        timeout_at(
            deadline,
            actor.continue_operation(&caller, &command("continue", operation, 1))
        )
        .await
        .unwrap()
        .is_err()
    );
    let (ungranted, token) = api.create_principal().unwrap();
    let ungranted = api.authenticate(&ungranted, &token).unwrap();
    assert!(api.inspect(&ungranted, operation).is_err());
    assert!(
        api.begin_native_cleanup(&ungranted, &command("detach", operation, 2))
            .is_err()
    );
    assert_eq!(encoded(&events(root, flow)), paused);
    assert_eq!(outbox_pending(root), paused_outbox);
    let approval = &approvals[0];
    let decision = parse(
        json!({"v":1,"action":"decide","operationId":operation,"controllerEpoch":2,
        "requestId":approval.request_id,"generation":approval.generation,"decision":"approve"}),
    );
    assert!(actor.decide(&other_session, &decision).is_err());
    assert_eq!(encoded(&events(root, flow)), paused);
    assert!(
        actor
            .decide(&caller, &decision)
            .unwrap()
            .continuation_required
    );
    assert!(!actor.released());
    stable_agent(root, flow, &original["usage"]);
    assert_eq!(
        api.snapshot(&caller, operation).unwrap().operation.status,
        FlowStatus::Running
    );
    let after_decision = encoded(&events(root, flow));
    let _snapshot = api.snapshot(&caller, operation).unwrap();
    assert_eq!(encoded(&events(root, flow)), after_decision);
    // Actual acquired producer remains paused until this explicit command.
    let outcome = timeout_at(
        deadline,
        actor.continue_operation(&caller, &command("continue", operation, 2)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(outcome.status, FlowStatus::Succeeded);
    assert_eq!(
        outcome.output.unwrap().structured,
        json!({"answer":"hello world"})
    );
    assert!(
        actor.released(),
        "terminal reply waits actual Owner join/Q/native/D"
    );
    assert_eq!(
        api.snapshot(&caller, operation)
            .unwrap()
            .operation
            .controller_phase,
        ControllerPhase::Detached
    );
    let terminal = events(root, flow);
    assert_eq!(count(&terminal, "AgentLaunchClosed"), 1);
    let attached = epoch_event(&terminal, "IntegrationDriverAttached", 2);
    let q2 = epoch_event(&terminal, "IntegrationDriverQuiescing", 2);
    let d2 = epoch_event(&terminal, "IntegrationDriverDetached", 2);
    assert!(d1 < attached && attached < q2 && q2 < d2);
    stable_agent(root, flow, &original["usage"]);
    locks_free(root, operation, flow);
    let final_history = encoded(&terminal);
    let final_outbox = outbox_pending(root);
    timeout_at(deadline, actor.close()).await.unwrap().unwrap();
    timeout_at(deadline, recovery.confirm_attachment_cleanup())
        .await
        .unwrap()
        .unwrap();
    assert!(
        timeout_at(
            deadline,
            recovery.attach(&caller, &command("attach", operation, 1))
        )
        .await
        .unwrap()
        .is_err()
    );
    assert_eq!(encoded(&events(root, flow)), final_history);
    assert_eq!(outbox_pending(root), final_outbox);
    stage_and_exit(RESUMER_DONE)
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "genuine Linux creator loss/native recovery; exact source/artifact/command gates required"]
async fn independent_linux_l6_creator_loss_paused_epoch_explicit_continue() {
    if let Some(role) = std::env::var_os(ROLE_ENV) {
        ordinary();
        let root = setting(ROOT_ENV);
        protected(&root);
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        std::io::stdin().read_exact(&mut bytes[..]).unwrap();
        let credential = Credential::from_bytes(*bytes);
        let deadline = Instant::now() + SPAN;
        match role.to_str().unwrap() {
            "creator" => creator(&root, &credential, deadline).await,
            "resumer" => resumer(&root, &credential, deadline).await,
            _ => panic!("unknown fixed carrier role"),
        }
    }
    let deadline = Instant::now() + SPAN;
    let seed = Seed::new();
    let mut creator = Carrier::spawn(&seed, "creator", deadline).await;
    creator.stage(CREATOR_READY, deadline).await;
    let original = report(&seed.root);
    let operation = original["operation"].as_str().unwrap();
    let flow = original["flow"].as_str().unwrap();
    let mut api = recovery_api(&seed.root);
    let caller = authenticated(&mut api, &seed.root, &seed.credential);
    operation_busy(&seed.root, operation);
    let before = encoded(&events(&seed.root, flow));
    assert!(matches!(
        api.begin_native_cleanup(&caller, &command("detach", operation, 1)),
        Err(Error::Busy)
    ));
    // Recovery selection supplies no ordinary Start permission.
    assert!(api.start(&caller, &parse(json!({"v":1,"action":"start","workflow":WORKFLOW,
        "revision":seed_metadata(&seed.root)["revision"],"input":{},"idempotencyKey":"l6-recovery-is-not-start"}))).is_err());
    assert_eq!(api.store.flows().unwrap().len(), 1);
    assert_eq!(encoded(&events(&seed.root, flow)), before);
    drop(caller);
    drop(api);
    creator.exit(deadline).await; // exact original process joined, no fake death flag
    let mut resumer = Carrier::spawn(&seed, "resumer", deadline).await; // genuinely fresh process
    resumer.stage(RESUMER_DONE, deadline).await;
    resumer.exit(deadline).await;
    let mut api = recovery_api(&seed.root);
    let caller = authenticated(&mut api, &seed.root, &seed.credential);
    let snapshot = api.snapshot(&caller, operation).unwrap();
    assert_eq!(snapshot.operation.controller_epoch, 2);
    assert_eq!(
        snapshot.operation.controller_phase,
        ControllerPhase::Detached
    );
    assert_eq!(snapshot.operation.status, FlowStatus::Succeeded);
    assert_eq!(
        snapshot.output.unwrap().structured,
        json!({"answer":"hello world"})
    );
    stable_agent(&seed.root, flow, &original["usage"]);
    locks_free(&seed.root, operation, flow);
    outbox_pending(&seed.root);
}

#[path = "m3_linux_normal_entry_independent.rs"]
mod normal_entry;
