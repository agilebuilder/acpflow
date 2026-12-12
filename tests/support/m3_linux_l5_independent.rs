//! Independent L5 SOURCE-ONLY candidate. Exactly two ignored groups; each uses
//! the same frozen libtest as its genuine creator carrier, not a third test.
//! Mount beneath integration::cleanup::cold_owner::fencing so only existing
//! closed failure hooks are accessible. No product observer or SQL write.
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
        cleanup::{cold_plain, detached},
        facade::{Caller, ControllerPhase, Credential, Integration},
        linux_cold_qualification::{self, Coordinator},
        marked_owner::Owner,
        native::PlainAgentHost,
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

const WORKFLOW: &str = "linux_l5_independent";
const CONSUMER: &str = "linux_l5_quiescent_delivery";
const CREATOR_ROOT: &str = "M3_LINUX_L5_CREATOR_ROOT";
const READY: &str = "M3_L5_GENUINE_CREATOR_WAITING_HUMAN";
const SPAN: Duration = Duration::from_secs(120);

fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn setting(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed named asset required"));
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
fn schema() -> Value {
    json!({"type":"object","properties":{"choice":{"type":"string",
        "enum":["alpha","beta"]}},"required":["choice"]})
}
fn encode(events: &[crate::event::Event]) -> Vec<String> {
    events
        .iter()
        .map(crate::event::encode)
        .collect::<crate::Result<_>>()
        .unwrap()
}
fn count(events: &[crate::event::Event], kind: &str) -> usize {
    events.iter().filter(|entry| entry.kind == kind).count()
}
fn unique(events: &[crate::event::Event], kind: &str) -> i64 {
    let entries = events
        .iter()
        .filter(|entry| entry.kind == kind)
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 1, "exact durable {kind}");
    entries[0].seq
}

// Read-only, fixed named outbox columns. No callback, consumer mutation, SQL
// fixture or pending-confirmation interference. This is not a native receipt.
fn outbox(store: &Store) -> Vec<Value> {
    let mut statement = store.connection.prepare(
        "SELECT event_id,seq,status,cycle,retries,attempts_total,lease_token,lease_until,next_attempt_at,delivered_at,dead_lettered_at FROM outbox WHERE consumer_id=?1 ORDER BY seq,event_id"
    ).unwrap();
    statement
        .query_map([CONSUMER], |row| {
            Ok(json!({
                "event":row.get::<_,String>(0)?, "seq":row.get::<_,i64>(1)?,
                "status":row.get::<_,String>(2)?, "cycle":row.get::<_,i64>(3)?,
                "retries":row.get::<_,i64>(4)?, "attempts":row.get::<_,i64>(5)?,
                "lease":row.get::<_,Option<String>>(6)?, "until":row.get::<_,Option<i64>>(7)?,
                "next":row.get::<_,i64>(8)?, "delivered":row.get::<_,Option<i64>>(9)?,
                "dead":row.get::<_,Option<i64>>(10)?
            }))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

struct Seed {
    root: PathBuf,
    principal: String,
    credential: Credential,
}
impl Seed {
    fn new(label: &str) -> Self {
        ordinary();
        let parent = setting("M3_LINUX_PRIVATE_ROOT");
        let index = setting("M3_LINUX_ROOT_INDEX");
        protected(&parent);
        protected(&index);
        let root = parent.join(format!(
            "linux-l5-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        PrivateFile::create_directory(&root).unwrap();
        // Retain evidence even on panic; never recursively delete task files.
        std::fs::write(
            index.join(format!(
                "{}.json",
                root.file_name().unwrap().to_str().unwrap()
            )),
            serde_json::to_vec(&json!({"root":root,"case":label})).unwrap(),
        )
        .unwrap();
        eprintln!("LINUX_L5_INDEPENDENT_ROOT={}", root.display());
        let workspace = root.join("workspace");
        let private = root.join("protected");
        PrivateFile::create_directory(&workspace).unwrap();
        PrivateFile::create_directory(&private).unwrap();
        let launcher = root.join("frozen-launcher");
        std::fs::copy(setting("M3_LINUX_LAUNCHER"), &launcher).unwrap();
        assert_ne!(launcher.metadata().unwrap().permissions().mode() & 0o111, 0);
        let peer = root.join("question-peer.py");
        // Reuse exact accepted L4 public peer bytes; no new peer behavior.
        std::fs::copy(setting("M3_LINUX_L5_QUESTION_PEER"), &peer).unwrap();
        let python = setting("M3_LINUX_L5_PYTHON");
        std::fs::write(
            root.join("output.schema.json"),
            serde_json::to_vec(&json!({
            "type":"object","properties":{"action":{"type":"string"},
                "choice":{"type":"string"}},"required":["action","choice"],
            "additionalProperties":false}))
            .unwrap(),
        )
        .unwrap();
        let source = root.join("flow.json");
        std::fs::write(&source, serde_json::to_vec(&json!({
            "acpflow_version":"1","flow":{"id":WORKFLOW,"contract_version":"1",
                "outputs":[{"name":"choice","from":"nodes.worker.output.structured.choice"}]},
            "runtimes":{"actual":{"command":python,"args":["-I","-S","-B","-u",peer,
                "replay",root.join("trace.jsonl"),root.join("boots")],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"actual",
                "permission":"require_approval","input":{"template":"Choose a synthetic public value."},
                "output_contract":{"structured":"json_final","schema_ref":"output.schema.json"},
                "limits":{"timeout":"30s"}}],
            "edges":[{"id":"begin","from":"start","to":"worker"},
                {"id":"end","from":"worker","to":"end"}]
        })).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&source).unwrap();
        let database = root.join("actual.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        setup.store.register_consumer(CONSUMER, 1).unwrap();
        drop(setup);
        assert_eq!(
            upgrade::guard2(&database, &private.join("before-guard2.db")).unwrap(),
            2
        );
        let host_path = private.join("host.json");
        PlainHostFile::create_linux_qualification(
            &host_path,
            &database,
            "worker",
            &launcher,
            &setting("M3_LINUX_CGROUP_ROOT"),
        )
        .unwrap();
        let declaration = PlainHostFile::read_linux_qualification(&host_path).unwrap();
        declaration
            .validate_registration(&definition, &workspace)
            .unwrap();
        let mut api = Integration::open(&database)
            .unwrap()
            .with_plain_agent_selection(declaration.selection().unwrap())
            .unwrap();
        let policy = QuestionPolicy::parse(
            &serde_json::to_vec(&json!({"v":1,
            "nodes":{"worker":{"pick":{"non_secret":true,"schema":schema()}}}}))
            .unwrap(),
        )
        .unwrap();
        let revision = api
            .register_interactive_workflow(WORKFLOW, &definition, &workspace, &policy)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
        // Public metadata only. Credential crosses the creator's anonymous stdin.
        std::fs::write(
            root.join("seed.json"),
            serde_json::to_vec(&json!({
            "principal":principal,"revision":revision}))
            .unwrap(),
        )
        .unwrap();
        drop(api);
        Self {
            root,
            principal,
            credential,
        }
    }
    fn database(&self) -> PathBuf {
        self.root.join("actual.db")
    }
    fn authenticated(&self) -> (Integration, Caller, Arc<PlainAgentHost>) {
        let mut api = Integration::open(&self.database()).unwrap();
        let caller = api.authenticate(&self.principal, &self.credential).unwrap();
        let declaration =
            PlainHostFile::read_linux_qualification(&self.root.join("protected/host.json"))
                .unwrap();
        let host = Arc::new(
            declaration
                .capability_linux_qualification(&api.store)
                .unwrap(),
        );
        (api, caller, host)
    }
}

struct Creator {
    child: Child,
}
impl Creator {
    async fn spawn(seed: &Seed, group: &str, deadline: Instant) -> Self {
        assert!(Instant::now() < deadline);
        let binary = setting("M3_LINUX_L5_TEST_BINARY");
        assert_eq!(
            std::env::current_exe().unwrap().canonicalize().unwrap(),
            binary
        );
        let module = module_path!().strip_prefix("acpflow::").unwrap();
        let selector = format!("{module}::{group}");
        let stderr = std::fs::File::create(seed.root.join("creator.stderr.log")).unwrap();
        let mut child = tokio::process::Command::new(binary)
            .args([
                selector.as_str(),
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CREATOR_ROOT, &seed.root)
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
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = Vec::with_capacity(128);
        loop {
            let mut byte = [0u8; 1];
            timeout_at(deadline, reader.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            if byte[0] == b'\n' {
                if line == READY.as_bytes() {
                    break;
                }
                line.clear();
            } else {
                assert!(line.len() < 4096, "bounded creator readiness line");
                line.push(byte[0]);
            }
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "original creator really still alive"
        );
        Self { child }
    }
    async fn exit(mut self, deadline: Instant) {
        timeout_at(deadline, self.child.stdin.as_mut().unwrap().write_all(b"x"))
            .await
            .unwrap()
            .unwrap();
        drop(self.child.stdin.take());
        let status = timeout_at(deadline, self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success(), "joined exact original creator exit");
    }
}

// This is the same selected ignored test, in a separately spawned genuine
// process. It never reads argv or enumerates environment/FDs/processes.
async fn creator(root: PathBuf) -> ! {
    ordinary();
    protected(&root);
    let seed: Value =
        serde_json::from_slice(&std::fs::read(root.join("seed.json")).unwrap()).unwrap();
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    std::io::stdin().read_exact(&mut bytes[..]).unwrap();
    let credential = Credential::from_bytes(*bytes);
    let mut api = Integration::open(&root.join("actual.db")).unwrap();
    let caller = Arc::new(
        api.authenticate(seed["principal"].as_str().unwrap(), &credential)
            .unwrap(),
    );
    let declaration =
        PlainHostFile::read_linux_qualification(&root.join("protected/host.json")).unwrap();
    let host = declaration
        .capability_linux_qualification(&api.store)
        .unwrap();
    api = api.with_plain_agent_host(host).unwrap();
    let receipt = api
        .start(
            &caller,
            &request(json!({"v":1,"action":"start",
        "workflow":WORKFLOW,"revision":seed["revision"],"input":{},
        "idempotencyKey":"independent-linux-l5-once"})),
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
    let (ready_send, ready_receive) = oneshot::channel();
    owner
        .start_producer(
            Arc::new(|_| Ok(())),
            None,
            move |mut live, _path| async move {
                let outcome = live.drive_initial().await?;
                ready_send.send(outcome.status).map_err(|_| Error::Busy)?;
                // Retain this actual LiveOperation. No continuation, cancellation or
                // synthetic stop is returned to the producer before process death.
                std::future::pending::<()>().await;
                drop(live);
                Ok(json!(null))
            },
        )
        .await
        .unwrap();
    assert_eq!(
        timeout_at(Instant::now() + SPAN, ready_receive)
            .await
            .unwrap()
            .unwrap(),
        FlowStatus::WaitingHuman
    );
    assert!(!owner.released());
    assert!(Store::maintenance_lock(&root.join("actual.db"), &operation).is_err());
    // §3.1 retains the operation lock through human waits. Engine's flow
    // driver lock is required while driving, not after WaitingHuman returns.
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
    std::fs::write(
        root.join("creator-report.json"),
        serde_json::to_vec(&json!({
        "operation":operation,"flow":flow,"nonce":launches[0].nonce}))
        .unwrap(),
    )
    .unwrap();
    std::io::stdout()
        .write_all(format!("\n{READY}\n").as_bytes())
        .unwrap();
    std::io::stdout().flush().unwrap();
    let mut release = [0u8; 1];
    std::io::stdin().read_exact(&mut release).unwrap();
    assert_eq!(release, *b"x");
    // Genuine creator loss: do not Drop Owner/Live/Controller or run a synthetic
    // same-process stop. All retained objects remain live until OS process exit.
    unsafe { libc::_exit(0) }
}

struct Case {
    seed: Seed,
    operation: String,
    flow: String,
    nonce: String,
    events: Vec<String>,
    delivery: Vec<Value>,
    usage: Value,
    questions: Value,
}
impl Case {
    async fn lost(label: &str, group: &str, deadline: Instant) -> Self {
        let seed = Seed::new(label);
        let creator = Creator::spawn(&seed, group, deadline).await;
        let report: Value =
            serde_json::from_slice(&std::fs::read(seed.root.join("creator-report.json")).unwrap())
                .unwrap();
        let operation = report["operation"].as_str().unwrap().to_owned();
        let flow = report["flow"].as_str().unwrap().to_owned();
        let nonce = report["nonce"].as_str().unwrap().to_owned();
        let store = Store::open_existing_integration(&seed.database()).unwrap();
        store.verify_chain().unwrap();
        assert!(matches!(
            Store::maintenance_lock(&seed.database(), &operation),
            Err(Error::Busy)
        ));
        // No idle Engine flow-lock state is required before cold acquisition.
        let before = encode(&store.events(Some(&flow)).unwrap());
        drop(store);
        // Live-creator refusal is real original lock ownership, not a flag.
        let (api, caller, host) = seed.authenticated();
        assert!(matches!(
            linux_cold_qualification::begin(
                &api,
                &caller,
                &request(
                    json!({"v":1,"action":"detach","operationId":operation,"controllerEpoch":1})
                ),
                host
            ),
            Err(Error::Busy)
        ));
        assert_eq!(encode(&api.store.events(Some(&flow)).unwrap()), before);
        drop(caller);
        drop(api);
        creator.exit(deadline).await;
        // Fresh post-exit authentication, separate from the creator's Caller.
        let (api, caller, _) = seed.authenticated();
        let snapshot = api.snapshot(&caller, &operation).unwrap();
        assert_eq!(snapshot.operation.controller_phase, ControllerPhase::Active);
        assert_eq!(snapshot.operation.status, FlowStatus::WaitingHuman);
        assert!(snapshot.output.is_none());
        assert_eq!(snapshot.usage.turns, 1);
        assert_eq!(snapshot.usage.input_tokens.known_sum, 2);
        assert_eq!(snapshot.usage.output_tokens.known_sum, 3);
        assert!(snapshot.usage.input_tokens.complete && snapshot.usage.output_tokens.complete);
        let events = api.store.events(Some(&flow)).unwrap();
        assert_eq!(encode(&events), before);
        for kind in [
            "AgentLaunchStarted",
            "AgentLaunchOwned",
            "AgentLaunchAuthorized",
            "prompt_dispatch",
            "QuestionRequested",
            "cancel_sent",
        ] {
            assert_eq!(count(&events, kind), 1);
        }
        for kind in [
            "NodeComplete",
            "IntegrationDriverQuiescing",
            "AgentLaunchClosed",
            "IntegrationDriverDetached",
        ] {
            assert_eq!(count(&events, kind), 0);
        }
        let delivery = outbox(&api.store);
        let usage = serde_json::to_value(&snapshot.usage).unwrap();
        let questions = serde_json::to_value(api.questions(&caller, &operation).unwrap()).unwrap();
        assert_eq!(questions.as_array().unwrap().len(), 1);
        Self {
            seed,
            operation,
            flow,
            nonce,
            events: before,
            delivery,
            usage,
            questions,
        }
    }
    fn command(&self) -> Request {
        request(json!({"v":1,"action":"detach","operationId":self.operation,"controllerEpoch":1}))
    }
    fn held(&self) {
        assert!(matches!(
            Store::maintenance_lock(&self.seed.database(), &self.operation),
            Err(Error::Busy)
        ));
        assert!(matches!(
            Store::maintenance_lock(&self.seed.database(), &self.flow),
            Err(Error::Busy)
        ));
    }
    fn business_unchanged(&self, api: &Integration, caller: &Caller) {
        let snapshot = api.snapshot(caller, &self.operation).unwrap();
        assert_eq!(snapshot.operation.status, FlowStatus::WaitingHuman);
        assert!(snapshot.output.is_none());
        assert_eq!(serde_json::to_value(snapshot.usage).unwrap(), self.usage);
        assert_eq!(
            serde_json::to_value(api.questions(caller, &self.operation).unwrap()).unwrap(),
            self.questions
        );
        let node = api
            .store
            .node(&crate::store::node_instance_id(&self.flow, "worker"))
            .unwrap();
        assert_eq!(node.status, NodeStatus::AwaitingHuman);
        assert_eq!(node.attempt, 1);
        let events = api.store.events(Some(&self.flow)).unwrap();
        assert_eq!(
            &encode(&events)[..self.events.len()],
            self.events.as_slice()
        );
        assert!(events[self.events.len()..].iter().all(|entry| matches!(
            entry.kind.as_str(),
            "IntegrationDriverQuiescing" | "AgentLaunchClosed" | "IntegrationDriverDetached"
        )));
        let delivery = outbox(&api.store);
        assert_eq!(&delivery[..self.delivery.len()], self.delivery.as_slice());
        assert_eq!(
            delivery.len() - self.delivery.len(),
            events.len() - self.events.len()
        );
        for (row, entry) in delivery[self.delivery.len()..]
            .iter()
            .zip(&events[self.events.len()..])
        {
            assert_eq!(
                *row,
                json!({"event":entry.event_id,"seq":entry.seq,"status":"pending",
                "cycle":1,"retries":0,"attempts":0,"lease":null,"until":null,
                "next":0,"delivered":null,"dead":null})
            );
        }
        api.store.verify_chain().unwrap();
        crate::outbox::verify(&api.store.connection).unwrap();
        crate::integration::question_storage::verify(&api.store.connection).unwrap();
    }
    fn finished(&self, api: &Integration, caller: &Caller) {
        self.business_unchanged(api, caller);
        assert_eq!(
            api.inspect(caller, &self.operation)
                .unwrap()
                .controller_phase,
            ControllerPhase::Detached
        );
        let events = api.store.events(Some(&self.flow)).unwrap();
        assert_eq!(events.len(), self.events.len() + 3);
        let q = unique(&events, "IntegrationDriverQuiescing");
        let c = unique(&events, "AgentLaunchClosed");
        let d = unique(&events, "IntegrationDriverDetached");
        assert!(q < c && c < d);
        let launches = api.store.agent_launches(&self.flow).unwrap();
        assert_eq!(launches.len(), 1);
        let launch = &launches[0];
        assert!(launch.authorized && launch.closed && !launch.revoked);
        assert_eq!(launch.nonce, self.nonce);
        let ready = launch.ready.as_ref().unwrap().plain().unwrap();
        ready.validate().unwrap();
        assert_eq!(
            ready.protocol,
            crate::agent_process::plain_protocol::LINUX_PROTOCOL
        );
        let purpose = launch
            .purpose
            .as_ref()
            .expect("actual original marked birth");
        purpose.validate().unwrap();
        assert_eq!(purpose.operation_id, self.operation);
        assert_eq!(purpose.root_flow_id, self.flow);
        assert_eq!(purpose.birth_flow_id, self.flow);
        assert_eq!(
            purpose.physical_node_id,
            crate::store::node_instance_id(&self.flow, "worker")
        );
        assert_eq!(purpose.attempt, 1);
        assert_eq!(purpose.controller_epoch, 1);
        assert_eq!(ready.purpose, *purpose);
        let historical =
            crate::integration::plain_history::request(&api.store.connection, purpose, &self.nonce)
                .unwrap();
        assert_eq!(historical.origin, *purpose);
        assert_eq!(historical.request_hash, launch.request_hash);
        let close = events
            .iter()
            .find(|entry| entry.kind == "AgentLaunchClosed")
            .unwrap();
        assert_eq!(close.payload["agent_control"]["callbacks"], "parent_exited");
        assert_eq!(close.payload["agent_control"]["nonce"], self.nonce);
        assert_eq!(
            close.payload["agent_control"]["ready_hash"],
            ready.close_hash().unwrap()
        );
        drop(Store::maintenance_lock(&self.seed.database(), &self.operation).unwrap());
        drop(Store::maintenance_lock(&self.seed.database(), &self.flow).unwrap());
    }
}

// Busy here means continue only the same incurred cleanup, never respawn or
// recreate authorization. Exact durable projection ends a fault stage before
// a second call could silently confirm it. No sleep-based success oracle.
async fn projection(
    case: &Case,
    api: &Integration,
    owner: &Coordinator,
    kind: &str,
    deadline: Instant,
) -> crate::Result<()> {
    loop {
        assert!(Instant::now() < deadline);
        let outcome = owner.advance();
        let events = api.store.events(Some(&case.flow)).unwrap();
        if count(&events, kind) == 1 {
            return outcome;
        }
        assert!(
            matches!(outcome, Err(Error::Busy)),
            "only pending native cleanup may continue"
        );
        tokio::task::yield_now().await;
    }
}
async fn complete(owner: &Coordinator, deadline: Instant) {
    loop {
        assert!(Instant::now() < deadline);
        match owner.advance() {
            Ok(()) => return,
            Err(Error::Busy) => tokio::task::yield_now().await,
            Err(_) => panic!("incurred cleanup failed"),
        }
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "real creator/Engine/native loss; source/artifact/command gates required"]
async fn independent_linux_l5_genuine_creator_loss_cold_q_closed_d_preserves_business() {
    if let Some(root) = std::env::var_os(CREATOR_ROOT) {
        creator(PathBuf::from(root)).await;
    }
    let deadline = Instant::now() + SPAN;
    let case = Case::lost(
        "genuine",
        "independent_linux_l5_genuine_creator_loss_cold_q_closed_d_preserves_business",
        deadline,
    )
    .await;
    let (api, caller, host) = case.seed.authenticated();
    let owner =
        linux_cold_qualification::begin(&api, &caller, &case.command(), host.clone()).unwrap();
    case.held();
    complete(&owner, deadline).await;
    case.finished(&api, &caller);
    let events = encode(&api.store.events(Some(&case.flow)).unwrap());
    let delivery = outbox(&api.store);
    owner.advance().unwrap();
    assert_eq!(encode(&api.store.events(Some(&case.flow)).unwrap()), events);
    assert_eq!(outbox(&api.store), delivery);
    // Completed D without a positive pending coordinator cannot mint another.
    assert!(matches!(
        linux_cold_qualification::begin(&api, &caller, &case.command(), host),
        Err(Error::PermissionDenied)
    ));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "real creator/Engine/native loss plus existing closed failure hooks"]
async fn independent_linux_l5_retained_original_fence_close_and_detached_confirmation() {
    if let Some(root) = std::env::var_os(CREATOR_ROOT) {
        creator(PathBuf::from(root)).await;
    }
    let deadline = Instant::now() + SPAN;
    let case = Case::lost(
        "retained",
        "independent_linux_l5_retained_original_fence_close_and_detached_confirmation",
        deadline,
    )
    .await;
    let (api, caller, host) = case.seed.authenticated();
    let owner = linux_cold_qualification::begin(&api, &caller, &case.command(), host).unwrap();
    super::set_test_fault(super::TestFault::BlockConfirmation);
    assert!(matches!(owner.advance(), Err(Error::Busy)));
    let events = api.store.events(Some(&case.flow)).unwrap();
    assert_eq!(count(&events, "IntegrationDriverQuiescing"), 1);
    assert_eq!(count(&events, "AgentLaunchClosed"), 0);
    assert_eq!(count(&events, "IntegrationDriverDetached"), 0);
    case.held();
    case.business_unchanged(&api, &caller);
    let original = Arc::downgrade(&owner);
    drop(owner);
    drop(caller);
    drop(api);
    let (api, caller, host) = case.seed.authenticated();
    let owner = linux_cold_qualification::begin(&api, &caller, &case.command(), host).unwrap();
    assert!(Arc::ptr_eq(
        &original
            .upgrade()
            .expect("actual original retained coordinator"),
        &owner
    ));

    cold_plain::set_test_fault(cold_plain::TestFault::BlockConfirmation);
    assert!(matches!(
        projection(&case, &api, &owner, "AgentLaunchClosed", deadline).await,
        Err(Error::Busy)
    ));
    assert_eq!(
        count(
            &api.store.events(Some(&case.flow)).unwrap(),
            "IntegrationDriverDetached"
        ),
        0
    );
    case.held();
    case.business_unchanged(&api, &caller);
    let original = Arc::downgrade(&owner);
    drop(owner);
    drop(caller);
    drop(api);
    let (api, caller, host) = case.seed.authenticated();
    let owner = linux_cold_qualification::begin(&api, &caller, &case.command(), host).unwrap();
    assert!(Arc::ptr_eq(
        &original
            .upgrade()
            .expect("same original Close writer retained"),
        &owner
    ));

    // Existing Detached hook, widened by Root only to test-Linux. The real D
    // commits, its observation is lost and one confirmation is blocked.
    detached::commit_fault_for(&case.operation, detached::CommitFault::BlockConfirmation);
    assert!(matches!(
        projection(&case, &api, &owner, "IntegrationDriverDetached", deadline).await,
        Err(Error::Busy)
    ));
    assert_eq!(
        api.inspect(&caller, &case.operation)
            .unwrap()
            .controller_phase,
        ControllerPhase::Detached
    );
    case.held(); // Projected D has not confirmed the original writer's result.
    case.business_unchanged(&api, &caller);
    let original = Arc::downgrade(&owner);
    drop(owner);
    drop(caller);
    drop(api);
    let (api, caller, host) = case.seed.authenticated();
    // Regression gate: authenticated projected D must first retrieve the actual
    // pending coordinator, not reject it or construct a replacement Recovery.
    let owner =
        linux_cold_qualification::begin(&api, &caller, &case.command(), host.clone()).unwrap();
    assert!(Arc::ptr_eq(
        &original
            .upgrade()
            .expect("original D writer remains retained"),
        &owner
    ));
    complete(&owner, deadline).await;
    case.finished(&api, &caller);
    let events = encode(&api.store.events(Some(&case.flow)).unwrap());
    let delivery = outbox(&api.store);
    owner.advance().unwrap();
    assert_eq!(encode(&api.store.events(Some(&case.flow)).unwrap()), events);
    assert_eq!(outbox(&api.store), delivery);
    drop(owner);
    assert!(
        original.upgrade().is_none(),
        "completed coordinator no longer registry-retained"
    );
    assert!(matches!(
        linux_cold_qualification::begin(&api, &caller, &case.command(), host),
        Err(Error::PermissionDenied)
    ));
}
