//! Independently authored L6 G2 SOURCE ONLY. Separate from immutable G1.
//! Mount as child of integration::cleanup::cold_owner::fencing, Linux test-hooks.
//! One ignored group; its fixed fresh-process roles select that same group.
#![cfg(all(
    test,
    target_os = "linux",
    feature = "integration",
    feature = "test-hooks"
))]

use crate::{
    Error,
    agent_process::{self, journal::LaunchRecord},
    definition::LoadedDefinition,
    integration::{
        NativeAttachmentState, NativeCleanupState, NativeRecovery,
        cleanup::{acquisition, cold_plain, detached},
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

const WORKFLOW: &str = "linux_l6_g2_independent";
const CONSUMER: &str = "linux_l6_g2_quiescent_outbox";
const INPUT: &str = "L6_G2_INDEPENDENT_PUBLIC_ONCE";
const ROOT_ENV: &str = "M3_LINUX_L6_G2_ROOT";
const ROLE_ENV: &str = "M3_LINUX_L6_G2_ROLE";
const GROUP: &str = "independent_linux_l6_recoverer_deaths_historical_d_and_original_abandonment";
const SPAN: Duration = Duration::from_secs(180);

fn parse(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn command(action: &str, operation: &str, epoch: u64) -> Request {
    parse(json!({"v":1,"action":action,"operationId":operation,"controllerEpoch":epoch}))
}
fn setting(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed explicit asset required"));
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
    let m = path.symlink_metadata().unwrap();
    assert!(m.is_dir() && m.uid() == 1000 && m.mode() & 0o077 == 0);
}
fn db(root: &Path) -> PathBuf {
    root.join("actual.db")
}
fn metadata(root: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(root.join("seed.json")).unwrap()).unwrap()
}
fn report(root: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(root.join("creator-report.json")).unwrap()).unwrap()
}
fn store(root: &Path) -> Store {
    Store::open_existing_integration(&db(root)).unwrap()
}
fn facts(root: &Path) -> Vec<crate::event::Event> {
    store(root)
        .events(Some(report(root)["flow"].as_str().unwrap()))
        .unwrap()
}
fn history(root: &Path) -> Vec<String> {
    facts(root)
        .iter()
        .map(crate::event::encode)
        .collect::<crate::Result<_>>()
        .unwrap()
}
fn count(root: &Path, kind: &str) -> usize {
    facts(root).iter().filter(|e| e.kind == kind).count()
}
fn epoch_count(root: &Path, kind: &str, epoch: u64) -> usize {
    facts(root)
        .iter()
        .filter(|e| e.kind == kind && e.payload["controller_epoch"] == epoch)
        .count()
}
fn epoch_seq(root: &Path, kind: &str, epoch: u64) -> i64 {
    let selected = facts(root)
        .into_iter()
        .filter(|e| e.kind == kind && e.payload["controller_epoch"] == epoch)
        .collect::<Vec<_>>();
    assert_eq!(selected.len(), 1);
    selected[0].seq
}
fn recovery_api(root: &Path) -> Integration {
    let api = Integration::open(&db(root)).unwrap();
    let declaration =
        PlainHostFile::read_linux_recovery_qualification(&root.join("protected/host.json"))
            .unwrap();
    let selection = declaration
        .recovery_selection_linux_qualification(&api.store)
        .unwrap();
    api.with_linux_plain_recovery_host_qualification(selection)
        .unwrap()
}
fn authenticate(api: &mut Integration, root: &Path, credential: &Credential) -> Caller {
    api.authenticate(metadata(root)["principal"].as_str().unwrap(), credential)
        .unwrap()
}
fn detach(root: &Path, epoch: u64) -> Request {
    command("detach", report(root)["operation"].as_str().unwrap(), epoch)
}
fn attach(root: &Path, epoch: u64) -> Request {
    command("attach", report(root)["operation"].as_str().unwrap(), epoch)
}
fn held(root: &Path) {
    let r = report(root);
    for name in ["operation", "flow"] {
        assert!(matches!(
            Store::maintenance_lock(&db(root), r[name].as_str().unwrap()),
            Err(Error::Busy)
        ));
    }
}
fn released(root: &Path) {
    let r = report(root);
    for name in ["operation", "flow"] {
        drop(Store::maintenance_lock(&db(root), r[name].as_str().unwrap()).unwrap());
    }
}
fn actual_record(root: &Path) -> LaunchRecord {
    let s = store(root);
    s.verify_chain().unwrap();
    let r = report(root);
    let mut records = s.agent_launches(r["flow"].as_str().unwrap()).unwrap();
    assert_eq!(records.len(), 1);
    let record = records.remove(0);
    assert_eq!(record.nonce, r["nonce"].as_str().unwrap());
    let purpose = record.purpose.as_ref().unwrap();
    purpose.validate().unwrap();
    assert_eq!(purpose.operation_id, r["operation"].as_str().unwrap());
    assert_eq!(purpose.root_flow_id, r["flow"].as_str().unwrap());
    assert_eq!(purpose.birth_flow_id, purpose.root_flow_id);
    assert_eq!(
        purpose.physical_node_id,
        crate::store::node_instance_id(&purpose.root_flow_id, "worker")
    );
    assert_eq!(purpose.attempt, 1);
    assert_eq!(purpose.controller_epoch, 1);
    let ready = record.ready.as_ref().unwrap().plain().unwrap();
    ready.validate().unwrap();
    assert_eq!(ready.purpose, *purpose);
    assert_eq!(
        ready.protocol,
        agent_process::plain_protocol::LINUX_PROTOCOL
    );
    record
}
// No private origin getter is exposed. Existing Serialize supplies ONLY the
// path from this authenticated actual record; typed expected identity comes
// directly from its actual Ready and is checked against the recorded origin.
// This existing exclusive open is not a native proof or new authority.
fn vacancy(root: &Path) -> crate::Result<agent_process::credential::Guard> {
    let record = actual_record(root);
    let ready = record.ready.as_ref().unwrap().plain().unwrap();
    let data = serde_json::to_value(&record).unwrap();
    assert_eq!(
        data["origin"]["credential"],
        serde_json::to_value(&ready.native.credential).unwrap()
    );
    let path = Path::new(data["origin"]["linux"]["credential_path"].as_str().unwrap());
    let owned_namespace = root.join(".acpflow-agent-lifetimes");
    assert!(path.is_absolute());
    assert_eq!(path.parent(), Some(owned_namespace.as_path()));
    agent_process::test_plain_credential_vacancy(path, &ready.native.credential)
}
fn identity(guard: &agent_process::credential::Guard) -> (u64, u64, i64, i64) {
    let m = guard.file.metadata().unwrap();
    assert!(
        m.is_file()
            && m.len() == 0
            && m.nlink() == 1
            && m.uid() == 1000
            && m.mode() & 0o7777 == 0o400
    );
    (m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
}
async fn obtain_vacancy(root: &Path, deadline: Instant) -> agent_process::credential::Guard {
    loop {
        assert!(Instant::now() < deadline);
        match vacancy(root) {
            Ok(guard) => return guard,
            Err(Error::Busy) => tokio::task::yield_now().await,
            Err(_) => panic!("original recorded credential unavailable; never recreate it"),
        }
    }
}
fn business_unchanged(root: &Path) {
    let s = store(root);
    let r = report(root);
    let flow = r["flow"].as_str().unwrap();
    let entries = s.events(Some(flow)).unwrap();
    for kind in [
        "AgentLaunchStarted",
        "AgentLaunchOwned",
        "AgentLaunchAuthorized",
        "prompt_dispatch",
    ] {
        assert_eq!(entries.iter().filter(|e| e.kind == kind).count(), 1);
    }
    assert_eq!(
        entries.iter().filter(|e| e.kind == "usage_update").count(),
        2
    );
    assert_eq!(
        entries.iter().filter(|e| e.kind == "NodeComplete").count(),
        1
    );
    assert_eq!(
        serde_json::to_value(s.metering_view(flow).unwrap().flow_totals).unwrap(),
        r["usage"]
    );
    assert_eq!(s.flow(flow).unwrap().status, FlowStatus::WaitingHuman);
    let worker = s
        .node(&crate::store::node_instance_id(flow, "worker"))
        .unwrap();
    assert_eq!(worker.status, NodeStatus::Succeeded);
    assert_eq!(worker.attempt, 1);
    let review = s
        .node(&crate::store::node_instance_id(flow, "review"))
        .unwrap();
    assert_eq!(review.status, NodeStatus::AwaitingHuman);
    assert_eq!(review.attempt, 1);
    assert_eq!(
        std::fs::read_to_string(root.join("workspace/order")).unwrap(),
        format!("start:{INPUT}\nend:{INPUT}\n")
    );
    s.verify_chain().unwrap();
    crate::outbox::verify(&s.connection).unwrap();
    let all = s.events(None).unwrap();
    let mut statement=s.connection.prepare("SELECT event_id,seq,status,cycle,retries,attempts_total,lease_token,lease_until,next_attempt_at,delivered_at,dead_lettered_at FROM outbox WHERE consumer_id=?1 ORDER BY seq,event_id").unwrap();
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
            .map(|e| (e.event_id.clone(), e.seq))
            .collect::<Vec<_>>()
    );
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
        let root = parent.join(format!("linux-l6-g2-{}", uuid::Uuid::new_v4().simple()));
        PrivateFile::create_directory(&root).unwrap();
        std::fs::write(
            index.join(format!(
                "{}.json",
                root.file_name().unwrap().to_str().unwrap()
            )),
            serde_json::to_vec(&json!({"root":root,"case":"linux-l6-g2"})).unwrap(),
        )
        .unwrap();
        eprintln!("LINUX_L6_G2_ROOT={}", root.display());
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
        std::fs::write(&source,serde_json::to_vec(&json!({"acpflow_version":"1",
            "flow":{"id":WORKFLOW,"contract_version":"1","outputs":[{"name":"answer","from":"nodes.worker.output.text"}]},
            "runtimes":{"actual":{"command":peer,"args":[],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"actual","permission":"require_approval","input":{"template":INPUT},"output_contract":{"structured":"none"},"limits":{"timeout":"20s"}},
                {"id":"review","type":"approval","title":"Review","input":{"template":"Review public result"},"approve_edge":"approved","reject_edge":"rejected"}],
            "edges":[{"id":"begin","from":"start","to":"worker"},{"id":"review","from":"worker","to":"review"},
                {"id":"approved","from":"review","to":"end"},{"id":"rejected","from":"review","to":"end"}]})).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&source).unwrap();
        let mut setup = Integration::setup(Store::open(&db(&root)).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        setup.store.register_consumer(CONSUMER, 1).unwrap();
        drop(setup);
        assert_eq!(
            upgrade::guard2(&db(&root), &private.join("before-guard2.db")).unwrap(),
            2
        );
        let host = private.join("host.json");
        PlainHostFile::create_linux_qualification(
            &host,
            &db(&root),
            "worker",
            &launcher,
            &setting("M3_LINUX_CGROUP_ROOT"),
        )
        .unwrap();
        let declaration = PlainHostFile::read_linux_qualification(&host).unwrap();
        declaration
            .validate_registration(&definition, &workspace)
            .unwrap();
        let mut api = Integration::open(&db(&root))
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
        let stderr = std::fs::File::create(seed.root.join(format!("{role}.stderr.log"))).unwrap();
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
            .stderr(Stdio::from(stderr))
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
    async fn send(&mut self, byte: u8, deadline: Instant) {
        timeout_at(
            deadline,
            self.child.stdin.as_mut().unwrap().write_all(&[byte]),
        )
        .await
        .unwrap()
        .unwrap();
    }
    async fn exit(mut self, deadline: Instant) {
        self.send(b'x', deadline).await;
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
fn stage(value: &str) {
    std::io::stdout()
        .write_all(format!("\n{value}\n").as_bytes())
        .unwrap();
    std::io::stdout().flush().unwrap();
}
fn receive(expected: u8) {
    let mut byte = [0u8; 1];
    std::io::stdin().read_exact(&mut byte).unwrap();
    assert_eq!(byte, [expected]);
}
fn exit_at(value: &str) -> ! {
    stage(value);
    receive(b'x');
    unsafe { libc::_exit(0) }
}
async fn complete(recovery: &NativeRecovery, deadline: Instant) {
    loop {
        assert!(Instant::now() < deadline);
        match recovery.confirm_cleanup() {
            Ok(NativeCleanupState::Complete) => return,
            Ok(NativeCleanupState::Pending) | Err(Error::Busy) => tokio::task::yield_now().await,
            Err(_) => panic!("genuine native cleanup failed"),
        }
    }
}
async fn fault_projection(root: &Path, recovery: &NativeRecovery, kind: &str, deadline: Instant) {
    loop {
        assert!(Instant::now() < deadline);
        let outcome = recovery.confirm_cleanup();
        if count(root, kind) == 1 {
            assert!(matches!(outcome, Err(Error::Busy)));
            return;
        }
        assert!(matches!(outcome, Err(Error::Busy)));
        tokio::task::yield_now().await;
    }
}
async fn creator(root: &Path, credential: &Credential, deadline: Instant) -> ! {
    let mut api = Integration::open(&db(root)).unwrap();
    let caller = Arc::new(authenticate(&mut api, root, credential));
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
        "revision":metadata(root)["revision"],"input":{},"idempotencyKey":"l6-g2-creator-once"})),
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
    assert!(matches!(
        Store::maintenance_lock(&db(root), &operation),
        Err(Error::Busy)
    ));
    assert_eq!(
        api.store
            .node(&crate::store::node_instance_id(&flow, "worker"))
            .unwrap()
            .status,
        NodeStatus::Succeeded
    );
    assert_eq!(
        api.store
            .node(&crate::store::node_instance_id(&flow, "review"))
            .unwrap()
            .status,
        NodeStatus::AwaitingHuman
    );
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
    for (total, expected) in [
        (&totals.input_tokens, 3),
        (&totals.output_tokens, 5),
        (&totals.cache_read_tokens, 7),
        (&totals.cache_write_tokens, 3),
    ] {
        assert_eq!(total.known_sum, expected);
        assert!(total.complete && total.unknown_turns == 0);
    }
    std::fs::write(
        root.join("creator-report.json"),
        serde_json::to_vec(
            &json!({"operation":operation,"flow":flow,"nonce":launches[0].nonce,"usage":totals}),
        )
        .unwrap(),
    )
    .unwrap();
    business_unchanged(root);
    exit_at("G2_CREATOR_AT_REAL_APPROVAL")
}
async fn recover_before_close(root: &Path, credential: &Credential, deadline: Instant) -> ! {
    let mut api = recovery_api(root);
    let caller = authenticate(&mut api, root, credential);
    let recovery = api.begin_native_cleanup(&caller, &detach(root, 1)).unwrap();
    // Parent still owns its positively acquired preliminary vacancy Guard.
    assert!(matches!(recovery.confirm_cleanup(), Err(Error::Busy)));
    assert_eq!(epoch_count(root, "IntegrationDriverQuiescing", 1), 1);
    assert_eq!(count(root, "AgentLaunchClosed"), 0);
    assert_eq!(count(root, "IntegrationDriverDetached"), 0);
    held(root);
    stage("G2_R1_BLOCKED_BY_OWN_PARENT_GUARD");
    receive(b'p');
    cold_plain::set_test_fault(cold_plain::TestFault::AbortBeforeCommit);
    loop {
        assert!(Instant::now() < deadline);
        match recovery.confirm_cleanup() {
            Err(Error::Storage) => break,
            Err(Error::Busy) => tokio::task::yield_now().await,
            _ => panic!("expected original post-native-proof pre-COMMIT fault"),
        }
    }
    assert_eq!(count(root, "AgentLaunchClosed"), 0);
    assert_eq!(count(root, "IntegrationDriverDetached"), 0);
    held(root);
    business_unchanged(root);
    // Parent must additionally observe original credential Busy before releasing
    // this process. Storage/no Closed alone cannot attribute a retained proof.
    exit_at("G2_R1_RETAINED_PROOF_BEFORE_CLOSE")
}
async fn recover_after_close(root: &Path, credential: &Credential, deadline: Instant) -> ! {
    let mut api = recovery_api(root);
    let caller = authenticate(&mut api, root, credential);
    let recovery = api.begin_native_cleanup(&caller, &detach(root, 1)).unwrap();
    cold_plain::set_test_fault(cold_plain::TestFault::BlockConfirmation);
    fault_projection(root, &recovery, "AgentLaunchClosed", deadline).await;
    assert_eq!(count(root, "IntegrationDriverDetached"), 0);
    held(root);
    business_unchanged(root);
    exit_at("G2_R2_CLOSE_COMMITTED_CONFIRMATION_PENDING")
}
async fn recover_finish(root: &Path, credential: &Credential, deadline: Instant) -> ! {
    let mut api = recovery_api(root);
    let caller = authenticate(&mut api, root, credential);
    let recovery = api.begin_native_cleanup(&caller, &detach(root, 1)).unwrap();
    detached::commit_fault_for(
        report(root)["operation"].as_str().unwrap(),
        detached::CommitFault::BlockConfirmation,
    );
    fault_projection(root, &recovery, "IntegrationDriverDetached", deadline).await;
    assert_eq!(
        api.inspect(&caller, report(root)["operation"].as_str().unwrap())
            .unwrap()
            .controller_phase,
        ControllerPhase::Detached
    );
    assert_eq!(recovery.state().unwrap(), NativeCleanupState::Pending);
    held(root);
    stage("G2_R3_D_PROJECTED_ORIGINAL_WRITER_PENDING");
    receive(b'c');
    drop(recovery);
    drop(caller);
    drop(api);
    let mut api = recovery_api(root);
    let caller = authenticate(&mut api, root, credential);
    // A historical fallback cannot obtain the locks this actual pending writer
    // still owns. Only the original positive progress may satisfy this lookup.
    let recovery = api.begin_native_cleanup(&caller, &detach(root, 1)).unwrap();
    assert_eq!(recovery.state().unwrap(), NativeCleanupState::Pending);
    complete(&recovery, deadline).await;
    assert_eq!(epoch_count(root, "IntegrationDriverQuiescing", 1), 1);
    assert_eq!(count(root, "AgentLaunchClosed"), 1);
    assert_eq!(epoch_count(root, "IntegrationDriverDetached", 1), 1);
    released(root);
    business_unchanged(root);
    exit_at("G2_R3_EXACT_D_CONFIRMED")
}
async fn historical_and_acquire(root: &Path, credential: &Credential, deadline: Instant) -> ! {
    let mut api = recovery_api(root);
    let delivery_caller = authenticate(&mut api, root, credential);
    let operation = report(root)["operation"].as_str().unwrap().to_owned();
    let before = history(root);
    let rolled_back = api
        .begin_native_cleanup(&delivery_caller, &detach(root, 1))
        .unwrap();
    assert_eq!(rolled_back.state().unwrap(), NativeCleanupState::Complete);
    assert_eq!(
        rolled_back.confirm_cleanup().unwrap(),
        NativeCleanupState::Complete
    );
    assert_eq!(history(root), before);
    released(root); // genuinely fresh historical D acknowledgment
    acquisition::set_test_fault(acquisition::TestFault::AbortBeforeCommit);
    assert!(matches!(
        timeout_at(
            deadline,
            rolled_back.attach(&delivery_caller, &attach(root, 1))
        )
        .await
        .unwrap(),
        Err(Error::Storage)
    ));
    assert_eq!(epoch_count(root, "IntegrationDriverAttached", 2), 0);
    assert_eq!(
        rolled_back.abandon_attachment().unwrap(),
        NativeAttachmentState::NotAcquired
    );
    released(root);
    assert_eq!(history(root), before);
    assert!(matches!(
        timeout_at(
            deadline,
            rolled_back.attach(&delivery_caller, &attach(root, 1))
        )
        .await
        .unwrap(),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(history(root), before);
    drop(rolled_back);

    let pending = api
        .begin_native_cleanup(&delivery_caller, &detach(root, 1))
        .unwrap();
    acquisition::set_test_fault(acquisition::TestFault::BlockConfirmation);
    assert!(matches!(
        timeout_at(deadline, pending.attach(&delivery_caller, &attach(root, 1)))
            .await
            .unwrap(),
        Err(Error::Busy)
    ));
    assert_eq!(epoch_count(root, "IntegrationDriverAttached", 2), 1);
    assert_eq!(
        api.inspect(&delivery_caller, &operation)
            .unwrap()
            .controller_epoch,
        2
    );
    held(root);
    business_unchanged(root);
    let pending_history = history(root);
    drop(pending); // actual accepted Pending/Store/host/locks must survive waiter loss
    let pending = api
        .begin_native_cleanup(&delivery_caller, &detach(root, 1))
        .unwrap();
    assert_eq!(history(root), pending_history);
    held(root);
    let principal = metadata(root)["principal"].as_str().unwrap().to_owned();
    api.revoke_principal(&principal).unwrap();
    assert!(api.inspect(&delivery_caller, &operation).is_err());
    detached::commit_fault_for(&operation, detached::CommitFault::BlockConfirmation);
    assert!(matches!(pending.abandon_attachment(), Err(Error::Busy)));
    assert_eq!(epoch_count(root, "IntegrationDriverQuiescing", 2), 1);
    assert_eq!(epoch_count(root, "IntegrationDriverDetached", 2), 1);
    held(root);
    business_unchanged(root);
    // Existing legitimate operator activation, not a SQL setter. The ORIGINAL
    // delivery Caller/session is retained, so session mismatch cannot mask latch.
    api.activate_profile_principal(&principal).unwrap();
    assert!(matches!(
        api.activate_profile_principal(&principal),
        Err(Error::Conflict)
    ));
    assert_eq!(
        api.inspect(&delivery_caller, &operation)
            .unwrap()
            .controller_epoch,
        2
    );
    let latched_history = history(root);
    assert!(matches!(
        timeout_at(deadline, pending.attach(&delivery_caller, &attach(root, 1)))
            .await
            .unwrap(),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(history(root), latched_history);
    held(root);
    timeout_at(deadline, pending.confirm_attachment_cleanup())
        .await
        .unwrap()
        .unwrap();
    released(root);
    assert_eq!(epoch_count(root, "IntegrationDriverDetached", 2), 1);
    assert!(matches!(
        timeout_at(deadline, pending.attach(&delivery_caller, &attach(root, 1)))
            .await
            .unwrap(),
        Err(Error::PermissionDenied)
    ));
    business_unchanged(root);

    let current_caller = authenticate(&mut api, root, credential);
    let old2_history = history(root);
    let next = api
        .begin_native_cleanup(&current_caller, &detach(root, 2))
        .unwrap();
    assert_eq!(next.state().unwrap(), NativeCleanupState::Complete);
    assert_eq!(history(root), old2_history);
    let actor = timeout_at(deadline, next.attach(&current_caller, &attach(root, 2)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actor.epoch(), 3);
    assert!(!actor.released());
    assert!(matches!(
        Store::maintenance_lock(&db(root), &operation),
        Err(Error::Busy)
    ));
    assert_eq!(epoch_count(root, "IntegrationDriverAttached", 3), 1);
    let paused = history(root);
    business_unchanged(root);
    assert_eq!(
        pending.confirm_cleanup().unwrap(),
        NativeCleanupState::Complete
    );
    assert_eq!(history(root), paused);
    assert!(!actor.released()); // old target never cleans epoch3
    timeout_at(deadline, actor.close()).await.unwrap().unwrap();
    assert!(actor.released());
    timeout_at(deadline, next.confirm_attachment_cleanup())
        .await
        .unwrap()
        .unwrap();
    released(root);
    business_unchanged(root);
    assert_eq!(epoch_count(root, "IntegrationDriverQuiescing", 3), 1);
    assert_eq!(epoch_count(root, "IntegrationDriverDetached", 3), 1);
    assert_eq!(count(root, "IntegrationDriverAttached"), 2);
    assert_eq!(count(root, "AgentLaunchClosed"), 1);
    let order = [
        epoch_seq(root, "IntegrationDriverQuiescing", 1),
        facts(root)
            .into_iter()
            .find(|e| e.kind == "AgentLaunchClosed")
            .unwrap()
            .seq,
        epoch_seq(root, "IntegrationDriverDetached", 1),
        epoch_seq(root, "IntegrationDriverAttached", 2),
        epoch_seq(root, "IntegrationDriverQuiescing", 2),
        epoch_seq(root, "IntegrationDriverDetached", 2),
        epoch_seq(root, "IntegrationDriverAttached", 3),
        epoch_seq(root, "IntegrationDriverQuiescing", 3),
        epoch_seq(root, "IntegrationDriverDetached", 3),
    ];
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]));
    let terminal = history(root);
    timeout_at(deadline, actor.close()).await.unwrap().unwrap();
    assert_eq!(history(root), terminal);
    exit_at("G2_R4_HISTORICAL_D_ORIGINAL_ABANDONMENT_CAS3_DONE")
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "real Linux recoverer deaths; independent source/artifact/exact-command gates required"]
async fn independent_linux_l6_recoverer_deaths_historical_d_and_original_abandonment() {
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
            "r1" => recover_before_close(&root, &credential, deadline).await,
            "r2" => recover_after_close(&root, &credential, deadline).await,
            "r3" => recover_finish(&root, &credential, deadline).await,
            "r4" => historical_and_acquire(&root, &credential, deadline).await,
            _ => panic!("unknown fixed role"),
        }
    }
    let deadline = Instant::now() + SPAN;
    let seed = Seed::new();
    let mut creator = Carrier::spawn(&seed, "creator", deadline).await;
    creator.stage("G2_CREATOR_AT_REAL_APPROVAL", deadline).await;
    let mut api = recovery_api(&seed.root);
    let caller = authenticate(&mut api, &seed.root, &seed.credential);
    let before = history(&seed.root);
    assert!(matches!(
        api.begin_native_cleanup(&caller, &detach(&seed.root, 1)),
        Err(Error::Busy)
    ));
    assert!(matches!(
        api.begin_native_cleanup(&caller, &detach(&seed.root, 2)),
        Err(Error::Conflict)
    ));
    let (ungranted, token) = api.create_principal().unwrap();
    let ungranted = api.authenticate(&ungranted, &token).unwrap();
    assert!(
        api.begin_native_cleanup(&ungranted, &detach(&seed.root, 1))
            .is_err()
    );
    assert_eq!(history(&seed.root), before);
    drop(api);
    drop(caller);
    creator.exit(deadline).await;
    // Successful original exclusive vacancy positively excludes all old shared
    // creator/helper holds before attribution; metadata alone would not do so.
    let preliminary = obtain_vacancy(&seed.root, deadline).await;
    let recorded_identity = identity(&preliminary);
    let launcher = seed.root.join("frozen-launcher");
    let parked = seed.root.join("parked-current-launcher");
    assert!(!parked.exists());
    std::fs::rename(&launcher, &parked).unwrap();
    assert!(
        PlainHostFile::read_linux_qualification(&seed.root.join("protected/host.json")).is_err()
    );
    let mut r1 = Carrier::spawn(&seed, "r1", deadline).await;
    r1.stage("G2_R1_BLOCKED_BY_OWN_PARENT_GUARD", deadline)
        .await;
    held(&seed.root);
    assert_eq!(count(&seed.root, "AgentLaunchClosed"), 0);
    drop(preliminary);
    r1.send(b'p', deadline).await;
    r1.stage("G2_R1_RETAINED_PROOF_BEFORE_CLOSE", deadline)
        .await;
    assert!(matches!(vacancy(&seed.root), Err(Error::Busy)));
    held(&seed.root);
    r1.exit(deadline).await;
    let after_r1 = obtain_vacancy(&seed.root, deadline).await;
    assert_eq!(identity(&after_r1), recorded_identity);
    drop(after_r1);
    let mut r2 = Carrier::spawn(&seed, "r2", deadline).await;
    r2.stage("G2_R2_CLOSE_COMMITTED_CONFIRMATION_PENDING", deadline)
        .await;
    assert_eq!(count(&seed.root, "AgentLaunchClosed"), 1);
    assert_eq!(count(&seed.root, "IntegrationDriverDetached"), 0);
    assert!(matches!(vacancy(&seed.root), Err(Error::Busy)));
    held(&seed.root);
    r2.exit(deadline).await;
    let after_r2 = obtain_vacancy(&seed.root, deadline).await;
    assert_eq!(identity(&after_r2), recorded_identity);
    drop(after_r2);
    let mut r3 = Carrier::spawn(&seed, "r3", deadline).await;
    r3.stage("G2_R3_D_PROJECTED_ORIGINAL_WRITER_PENDING", deadline)
        .await;
    held(&seed.root);
    assert_eq!(epoch_count(&seed.root, "IntegrationDriverDetached", 1), 1);
    r3.send(b'c', deadline).await;
    r3.stage("G2_R3_EXACT_D_CONFIRMED", deadline).await;
    released(&seed.root);
    r3.exit(deadline).await;
    // Restore only this owned original file before fresh business preparation.
    assert!(!launcher.exists());
    std::fs::rename(&parked, &launcher).unwrap();
    let mut r4 = Carrier::spawn(&seed, "r4", deadline).await;
    r4.stage(
        "G2_R4_HISTORICAL_D_ORIGINAL_ABANDONMENT_CAS3_DONE",
        deadline,
    )
    .await;
    r4.exit(deadline).await;
    let mut api = recovery_api(&seed.root);
    let caller = authenticate(&mut api, &seed.root, &seed.credential);
    let view = api
        .inspect(&caller, report(&seed.root)["operation"].as_str().unwrap())
        .unwrap();
    assert_eq!(view.controller_epoch, 3);
    assert_eq!(view.controller_phase, ControllerPhase::Detached);
    business_unchanged(&seed.root);
    released(&seed.root);
}
