//! Independent public native recovery group1 draft; group2 explicitly pending.
#![cfg(all(test, windows, feature = "integration", feature = "test-hooks"))]
use super::*;
use crate::{
    agent_process::plain_model::{Asset, Deployment},
    definition::LoadedDefinition,
    integration::{
        facade::Credential, marked_owner::Owner, native::PlainAgentSelection,
        question::QuestionPolicy,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    os::windows::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread::JoinHandle,
    time::Duration,
};
const ROOT_ENV: &str = "M3_PUBLIC_NATIVE_ATTACH_TASK_ROOT";
const READY: &str = "ACPFlow-public-native-creator-at-approval";
const WORKFLOW: &str = "native-recovery-independent";
fn parse(v: Value) -> Request {
    Request::parse(&serde_json::to_vec(&v).unwrap()).unwrap()
}
fn selected(name: &str) -> PathBuf {
    let p = PathBuf::from(std::env::var_os(name).expect("reviewed artifact required"));
    assert!(p.is_absolute() && p.is_file());
    dunce::canonicalize(p).unwrap()
}
fn asset(path: &Path) -> Asset {
    let b = std::fs::read(path).unwrap();
    Asset {
        path: path.to_str().unwrap().into(),
        bytes: b.len() as u64,
        sha256: format!("{:x}", Sha256::digest(&b)),
    }
}
fn roles(root: &Path) -> BTreeMap<String, Deployment> {
    BTreeMap::from([(
        "worker".into(),
        Deployment::WindowsJob {
            launcher: asset(&root.join("launcher.exe")),
        },
    )])
}
struct Seed {
    root: PathBuf,
    principal: String,
    credential: Credential,
}
impl Seed {
    fn new() -> Self {
        let t = tempfile::Builder::new()
            .prefix("acpflow-public-native-attach-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(t.path()).unwrap();
        let _original = t.keep();
        eprintln!("PUBLIC_NATIVE_ATTACH_TASK_ROOT={}", root.display());
        let helper = selected("M3_WIN_NORMAL_LAUNCHER");
        assert!(
            asset(&helper).sha256
                == "20fc8e3ed3ba4380f2fd45f043eee313c7bd09d348340febdeb63b111bca5d0b"
        );
        std::fs::copy(helper, root.join("launcher.exe")).unwrap();
        std::fs::copy(selected("M3_PLAIN_ACP_PEER"), root.join("peer.py")).unwrap();
        let workspace = root.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let database = root.join("state.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        let private = root.join("private");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        crate::integration::upgrade::guard2(&database, &private.join("original.db")).unwrap();
        let file = root.join("workflow.json");
        std::fs::write(&file, serde_json::to_vec(&json!({
            "acpflow_version":"1","flow":{"id":"native_recovery","contract_version":"1","outputs":[{"name":"result","from":"nodes.worker.output.text"}]},
            "runtimes":{"peer":{"command":selected("M3_PLAIN_ACP_PYTHON"),"args":["-I","-B",root.join("peer.py"),"turn",root],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"public input"},"output_contract":{"structured":"none"}},
                     {"id":"review","type":"approval","title":"Review","input":{"template":"Review"},"approve_edge":"approved","reject_edge":"rejected"}],
            "edges":[{"id":"begin","from":"start","to":"worker"},{"id":"review","from":"worker","to":"review"},{"id":"approved","from":"review","to":"end"},{"id":"rejected","from":"review","to":"end"}]
        })).unwrap()).unwrap();
        let mut api = Integration::open(&database)
            .unwrap()
            .with_plain_agent_selection(PlainAgentSelection::new(roles(&root)).unwrap())
            .unwrap();
        let policy = QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#).unwrap();
        let revision = api
            .register_interactive_workflow(
                WORKFLOW,
                &LoadedDefinition::load(&file).unwrap(),
                &workspace,
                &policy,
            )
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
        std::fs::write(
            root.join("seed.json"),
            serde_json::to_vec(&json!({"principal":principal,"revision":revision})).unwrap(),
        )
        .unwrap();
        Self {
            root,
            principal,
            credential,
        }
    }
    fn api(&self) -> Integration {
        Integration::open(&self.root.join("state.db")).unwrap()
    }
    fn recovery_api(&self) -> Integration {
        self.api()
            .with_windows_plain_recovery_host(PlainAgentSelection::new(roles(&self.root)).unwrap())
            .unwrap()
    }
    fn command(&self, action: &str, epoch: u64, op: &str) -> Request {
        parse(json!({"v":1,"action":action,"operationId":op,"controllerEpoch":epoch}))
    }
    fn digest(&self, flow: &str) -> String {
        event::digest(
            event::encode(&self.api().store.events(Some(flow)).unwrap())
                .unwrap()
                .as_bytes(),
        )
    }
}
struct Creator {
    child: Child,
    reader: Option<JoinHandle<()>>,
    root: PathBuf,
}
impl Creator {
    fn spawn(seed: &Seed) -> Self {
        let selector = format!(
            "{}::independent_public_native_creator_helper",
            module_path!().strip_prefix("acpflow::").unwrap()
        );
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &selector,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROOT_ENV, &seed.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(
                File::create(seed.root.join("creator.stderr.log")).unwrap(),
            ))
            .creation_flags(0x0800_0000)
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(seed.credential.expose_for_protected_storage())
            .unwrap();
        child.stdin.as_mut().unwrap().flush().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, receive) = mpsc::channel();
        let path = seed.root.join("creator.stdout.log");
        let reader = std::thread::spawn(move || {
            let mut output = File::create(path).unwrap();
            for line in BufReader::new(stdout).lines() {
                let line = line.unwrap();
                writeln!(output, "{line}").unwrap();
                if line.contains(READY) {
                    let _ = send.send(());
                }
            }
        });
        let mut owned = Self {
            child,
            reader: Some(reader),
            root: seed.root.clone(),
        };
        if receive.recv_timeout(Duration::from_secs(45)).is_err() {
            owned.stop();
            panic!("actual creator did not reach Approval");
        }
        owned
    }
    fn exit_without_drop(&mut self) {
        self.child.stdin.as_mut().unwrap().write_all(b"x").unwrap();
        self.child.stdin.as_mut().unwrap().flush().unwrap();
        let status = unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(
                std::os::windows::io::AsRawHandle::as_raw_handle(&self.child),
                30_000,
            )
        };
        assert_eq!(status, windows_sys::Win32::Foundation::WAIT_OBJECT_0);
        assert!(self.child.wait().unwrap().success());
        self.reader.take().unwrap().join().unwrap();
    }
    fn stop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            std::fs::write(self.root.join("forced-cleanup.marker"), b"forced").unwrap();
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
impl Drop for Creator {
    fn drop(&mut self) {
        self.stop();
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "creator subprocess only; never a separately selected acceptance group"]
async fn independent_public_native_creator_helper() {
    let root = PathBuf::from(std::env::var_os(ROOT_ENV).expect("closed task root required"));
    assert!(root.is_absolute() && root.is_dir());
    let seed: Value =
        serde_json::from_slice(&std::fs::read(root.join("seed.json")).unwrap()).unwrap();
    let mut key = [0u8; 32];
    std::io::stdin().read_exact(&mut key).unwrap();
    let token = Credential::from_bytes(key);
    key.fill(0);
    let mut api = Integration::open(&root.join("state.db")).unwrap();
    let host = PlainAgentHost::windows_selected(&api.store, roles(&root)).unwrap();
    api = api.with_plain_agent_host(host).unwrap();
    let caller = Arc::new(
        api.authenticate(seed["principal"].as_str().unwrap(), &token)
            .unwrap(),
    );
    drop(token);
    let receipt = api.start(&caller, &parse(json!({"v":1,"action":"start","workflow":WORKFLOW,"revision":seed["revision"],"input":{},"idempotencyKey":"native-creator"}))).unwrap();
    let report = json!({"operation":receipt.view.operation_id,"flow":receipt.view.flow_id});
    let owner = Owner::register(receipt.controller.unwrap(), caller).unwrap();
    let (send, receive) = tokio::sync::oneshot::channel();
    owner
        .start_producer(Arc::new(|_| Ok(())), None, move |mut live, _| async move {
            let status = live.drive_initial().await?.status;
            let _ = send.send(status);
            std::future::pending::<Result<Value>>().await
        })
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(45), receive)
            .await
            .unwrap()
            .unwrap(),
        FlowStatus::WaitingHuman
    );
    std::fs::write(
        root.join("creator-report.json"),
        serde_json::to_vec(&report).unwrap(),
    )
    .unwrap();
    println!("{READY}");
    std::io::stdout().flush().unwrap();
    let mut command = [0u8; 1];
    std::io::stdin().read_exact(&mut command).unwrap();
    assert_eq!(command, [b'x']);
    std::process::exit(0);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed helper/Python/existing ACP peer and owning carrier"]
async fn independent_public_native_creator_loss_paused_epoch_explicit_continue_no_replay() {
    let seed = Seed::new();
    let mut creator = Creator::spawn(&seed);
    let report: Value =
        serde_json::from_slice(&std::fs::read(seed.root.join("creator-report.json")).unwrap())
            .unwrap();
    let op = report["operation"].as_str().unwrap();
    let flow = report["flow"].as_str().unwrap();
    let mut api = seed.recovery_api();
    let caller = api.authenticate(&seed.principal, &seed.credential).unwrap();
    let detach = seed.command("detach", 1, op);
    assert!(matches!(
        api.begin_native_cleanup(&caller, &detach),
        Err(Error::Busy)
    ));
    let launches = seed.api().store.agent_launches(flow).unwrap();
    assert_eq!(launches.len(), 1);
    assert!(!launches[0].closed && launches[0].authorized && launches[0].ready.is_some());
    let nonce = launches[0].nonce.clone();
    let usage = seed.api().store.metering_view(flow).unwrap();
    assert_eq!(usage.flow_totals.turns, 1);
    assert_eq!(usage.flow_totals.input_tokens.known_sum, 3);
    assert_eq!(usage.flow_totals.output_tokens.known_sum, 5);
    creator.exit_without_drop();
    let recovery = api.begin_native_cleanup(&caller, &detach).unwrap();
    assert_eq!(
        recovery.confirm_cleanup().unwrap(),
        NativeCleanupState::Complete
    );
    let launches = seed.api().store.agent_launches(flow).unwrap();
    assert_eq!(launches.len(), 1);
    assert!(launches[0].closed && launches[0].nonce == nonce);
    let facts = seed.api().store.events(Some(flow)).unwrap();
    let q = facts
        .iter()
        .find(|e| e.kind == "IntegrationDriverQuiescing")
        .unwrap();
    let d = facts
        .iter()
        .find(|e| e.kind == "IntegrationDriverDetached")
        .unwrap();
    let close = facts
        .iter()
        .find(|e| e.kind == "AgentLaunchClosed")
        .unwrap();
    assert!(q.seq < close.seq && close.seq < d.seq);
    for id in [op, flow] {
        drop(Store::maintenance_lock(api.store.database_path(), id).unwrap());
    }
    let controller = recovery
        .attach(&caller, &seed.command("attach", 1, op))
        .await
        .unwrap();
    assert_eq!(controller.epoch(), 2);
    assert!(!controller.released());
    let before = seed.digest(flow);
    let view = api.inspect(&caller, op).unwrap();
    assert_eq!(view.controller_epoch, 2);
    assert_eq!(view.status, FlowStatus::WaitingHuman);
    let approvals = api.approvals(&caller, op).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(seed.digest(flow), before);
    assert!(
        controller
            .continue_operation(&caller, &seed.command("continue", 1, op))
            .await
            .is_err()
    );
    assert_eq!(seed.digest(flow), before);
    let p = &approvals[0];
    let decision = parse(
        json!({"v":1,"action":"decide","operationId":op,"controllerEpoch":2,"requestId":p.request_id,"generation":p.generation,"decision":"approve"}),
    );
    assert!(
        controller
            .decide(&caller, &decision)
            .unwrap()
            .continuation_required
    );
    assert_eq!(
        api.snapshot(&caller, op).unwrap().operation.status,
        FlowStatus::Running
    );
    assert_eq!(
        seed.api()
            .store
            .events(Some(flow))
            .unwrap()
            .iter()
            .filter(|e| e.kind == "prompt_dispatch")
            .count(),
        1
    );
    let outcome = controller
        .continue_operation(&caller, &seed.command("continue", 2, op))
        .await
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::Succeeded);
    assert_eq!(
        outcome.output.unwrap().structured,
        json!({"result":"independent ACP result"})
    );
    assert!(controller.released());
    let s = seed.api();
    s.store.verify_chain().unwrap();
    crate::recovery::scan(&s.store).unwrap();
    let facts = s.store.events(Some(flow)).unwrap();
    assert_eq!(
        facts.iter().filter(|e| e.kind == "prompt_dispatch").count(),
        1
    );
    assert_eq!(
        facts
            .iter()
            .filter(|e| e.kind == "IntegrationDriverAttached")
            .count(),
        1
    );
    assert_eq!(
        facts
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .count(),
        2
    );
    assert_eq!(
        facts
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .count(),
        2
    );
    assert_eq!(s.store.agent_launches(flow).unwrap().len(), 1);
    let usage = s.store.metering_view(flow).unwrap();
    assert_eq!(usage.flow_totals.turns, 1);
    assert_eq!(usage.flow_totals.input_tokens.known_sum, 3);
    assert_eq!(usage.flow_totals.output_tokens.known_sum, 5);
    for id in [op, flow] {
        drop(Store::maintenance_lock(s.store.database_path(), id).unwrap());
    }
    let before = seed.digest(flow);
    controller.close().await.unwrap();
    assert_eq!(seed.digest(flow), before);
    assert!(!seed.root.join("forced-cleanup.marker").exists());
}
