//! Independent real Windows creator/helper -> cold coordinator composition.
//! Credentials cross only a private anonymous stdin pipe, never files/env/logs.
use super::*;
use crate::{
    agent_process::{
        credential,
        plain_custody::{PlainOwner, PlainPrepared},
        plain_model::{Asset, Deployment},
    },
    definition::LoadedDefinition,
    integration::{
        admission,
        facade::{Bundle, Credential, Integration},
        native::PlainAgentSelection,
        request::Request,
    },
    store::Store,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::AtomicBool,
        mpsc::{self, Receiver},
    },
    thread::JoinHandle,
};
use windows_sys::Win32::{Foundation::*, System::Threading::*};
const ROOT_ENV: &str = "M3_COLD_ENGINE_TASK_ROOT";
const READY: &str = "ACPFlow-cold-engine-creator-ready";
const WAIT: u32 = 30_000;
const WORKFLOW: &str = "independent_cold_engine";
struct Seed {
    root: PathBuf,
    database: PathBuf,
    principal: String,
    credential: Credential,
    marker: PathBuf,
}
fn selected(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("frozen native task artifact required"));
    let path = dunce::canonicalize(path).unwrap();
    assert!(path.is_absolute() && path.is_file());
    path
}
fn seed(label: &str) -> Seed {
    let task = tempfile::Builder::new()
        .prefix(&format!("acpflow-cold-engine-{label}-"))
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(task.path()).unwrap();
    let _retained = task.keep();
    eprintln!("COLD_ENGINE_TASK_ROOT={}", root.display());
    let helper = root.join("frozen-helper.exe");
    std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &helper).unwrap();
    let bytes = std::fs::read(&helper).unwrap();
    let asset = Asset {
        path: helper.to_str().unwrap().into(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    };
    let marker = root.join("unexpected-runtime.marker");
    let sentinel = selected("M3_PLAIN_C3_SENTINEL");
    let source = root.join("flow.json");
    std::fs::write(&source,serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"cold_engine","contract_version":"1"},
        "runtimes":{"peer":{"command":sentinel,"args":[marker],"idle_ttl":"17s"}},
        "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"native-no-dispatch"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"entry","from":"start","to":"worker"},{"id":"end","from":"worker","to":"end"}]})).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&source).unwrap();
    let db = root.join("state.db");
    drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
    let backup = root.join("private-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    crate::integration::upgrade::guard2(&db, &backup.join("original.db")).unwrap();
    let mut api = Integration::open(&db)
        .unwrap()
        .with_plain_agent_selection(
            PlainAgentSelection::new(BTreeMap::from([(
                "worker".into(),
                Deployment::WindowsJob { launcher: asset },
            )]))
            .unwrap(),
        )
        .unwrap();
    let revision = api.register_workflow(WORKFLOW, &definition, &root).unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
    std::fs::write(
        root.join("seed.json"),
        serde_json::to_vec(&json!({"revision":revision,"principal":principal})).unwrap(),
    )
    .unwrap();
    Seed {
        root,
        database: api.store.database_path().to_owned(),
        principal,
        credential,
        marker,
    }
}
struct Creator {
    child: Child,
    ready: Receiver<()>,
    reader: Option<JoinHandle<()>>,
}
impl Creator {
    fn spawn(seed: &Seed) -> Self {
        let module = module_path!().strip_prefix("acpflow::").unwrap();
        let selector = format!("{module}::independent_cold_engine_creator");
        let error = File::create(seed.root.join("creator.stderr.log")).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                &selector,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROOT_ENV, &seed.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(error))
            .creation_flags(CREATE_NO_WINDOW);
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(seed.credential.expose_for_protected_storage())
            .unwrap();
        child.stdin.as_mut().unwrap().flush().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, ready) = mpsc::channel();
        let log = seed.root.join("creator.stdout.log");
        let reader = std::thread::spawn(move || {
            let mut log = File::create(log).unwrap();
            for line in BufReader::new(stdout).lines() {
                let line = line.unwrap();
                writeln!(log, "{line}").unwrap();
                if line.contains(READY) {
                    let _ = sender.send(());
                }
            }
        });
        Self {
            child,
            ready,
            reader: Some(reader),
        }
    }
    fn ready(&self) {
        self.ready
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("dedicated creator did not complete native ownership handshake");
    }
    fn exit(&mut self) {
        self.child.stdin.as_mut().unwrap().write_all(b"x").unwrap();
        self.child.stdin.as_mut().unwrap().flush().unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(self.child.as_raw_handle(), WAIT) },
            WAIT_OBJECT_0
        );
        assert!(self.child.wait().unwrap().success());
        self.reader.take().unwrap().join().unwrap();
    }
}
impl Creator {
    fn stop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        if unsafe { WaitForSingleObject(self.child.as_raw_handle(), WAIT) } == WAIT_OBJECT_0 {
            let _ = self.child.wait();
            if let Some(reader) = self.reader.take()
                && reader.join().is_err()
            {
                eprintln!("COLD_ENGINE_CLEANUP_UNJOINED=true");
            }
        } else {
            eprintln!("COLD_ENGINE_CLEANUP_UNJOINED=true");
        }
    }
}
impl Drop for Creator {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Case {
    seed: Seed,
    creator: Creator,
    flow: String,
    operation: String,
    installation: String,
    nonce: String,
    helper: OwnedHandle,
}
impl Case {
    fn live(label: &str) -> Self {
        let seed = seed(label);
        let creator = Creator::spawn(&seed);
        creator.ready();
        let report: Value =
            serde_json::from_slice(&std::fs::read(seed.root.join("report.json")).unwrap()).unwrap();
        let flow = report["flow"].as_str().unwrap().to_owned();
        let operation = report["operation"].as_str().unwrap().to_owned();
        let installation = report["installation"].as_str().unwrap().to_owned();
        let nonce = report["nonce"].as_str().unwrap().to_owned();
        let store = Store::open_existing_integration(&seed.database).unwrap();
        store.verify_chain().unwrap();
        let records = store.agent_launches(&flow).unwrap();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert!(!record.closed && !record.authorized);
        let ready = record.ready.as_ref().unwrap().plain().unwrap();
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000,
                0,
                ready.native.pid,
            )
        };
        assert!(!raw.is_null());
        let helper = unsafe { OwnedHandle::from_raw_handle(raw) };
        assert_eq!(
            unsafe { WaitForSingleObject(helper.as_raw_handle(), 0) },
            WAIT_TIMEOUT
        );
        assert!(!seed.marker.exists());
        Self {
            seed,
            creator,
            flow,
            operation,
            installation,
            nonce,
            helper,
        }
    }
    fn exit(&mut self) {
        self.creator.exit();
        assert_eq!(
            unsafe { WaitForSingleObject(self.helper.as_raw_handle(), WAIT) },
            WAIT_OBJECT_0
        );
        let mut status = 0u32;
        assert_ne!(
            unsafe { GetExitCodeProcess(self.helper.as_raw_handle(), &mut status) },
            0
        );
        assert_ne!(status, 259);
        assert!(!self.seed.marker.exists());
    }
    fn recovery(&self) -> Arc<Recovery> {
        Recovery::begin(&self.seed.database, &self.installation, &self.operation, 1).unwrap()
    }
    fn store(&self) -> Store {
        Store::open_existing_integration(&self.seed.database).unwrap()
    }
    fn count(&self, kind: &str) -> usize {
        self.store()
            .events(Some(&self.flow))
            .unwrap()
            .iter()
            .filter(|e| e.kind == kind)
            .count()
    }
    fn no_dispatch(&self) {
        assert!(!self.seed.marker.exists());
        let store = self.store();
        let record = store.agent_launches(&self.flow).unwrap().remove(0);
        assert!(!record.authorized);
        for kind in [
            "AgentLaunchAuthorized",
            "HumanInput",
            "CancelRequested",
            "NodeComplete",
            "prompt_dispatch",
        ] {
            assert_eq!(self.count(kind), 0, "unexpected {kind}");
        }
    }
    fn busy(&self) {
        assert!(matches!(
            Store::maintenance_lock(&self.seed.database, &self.operation),
            Err(Error::Busy)
        ));
        assert!(matches!(
            Store::maintenance_lock(&self.seed.database, &self.flow),
            Err(Error::Busy)
        ));
    }
    fn finished(&self) {
        let store = self.store();
        store.verify_chain().unwrap();
        assert!(store.agent_launches(&self.flow).unwrap().remove(0).closed);
        assert_eq!(self.count("AgentLaunchStarted"), 1);
        assert_eq!(self.count("AgentLaunchOwned"), 1);
        assert_eq!(self.count("AgentLaunchClosed"), 1);

        let events = store.events(Some(&self.flow)).unwrap();
        let closed = events
            .iter()
            .find(|e| e.kind == "AgentLaunchClosed")
            .unwrap();
        let record = store.agent_launches(&self.flow).unwrap().remove(0);
        assert_eq!(
            closed.payload["agent_control"]["callbacks"],
            "parent_exited"
        );
        assert_eq!(closed.payload["agent_control"]["nonce"], self.nonce);
        assert_eq!(
            closed.payload["agent_control"]["ready_hash"],
            record
                .ready
                .as_ref()
                .unwrap()
                .plain()
                .unwrap()
                .close_hash()
                .unwrap()
        );

        assert_eq!(self.count("IntegrationDriverDetached"), 1);
        drop(Store::maintenance_lock(&self.seed.database, &self.operation).unwrap());
        drop(Store::maintenance_lock(&self.seed.database, &self.flow).unwrap());
        self.no_dispatch();
    }
    fn acquire(&self) {
        let mut api = Integration::open(&self.seed.database).unwrap();
        let fresh = api
            .authenticate(&self.seed.principal, &self.seed.credential)
            .unwrap();
        let command = Request::parse(
            &serde_json::to_vec(
                &json!({"v":1,"action":"attach","operationId":self.operation,"controllerEpoch":1}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            api.begin_detached_acquisition(&fresh, &command).is_err(),
            "public Agent recovery remains gated"
        );
        let pending =
            crate::integration::cleanup::acquisition::begin(&api.store, &fresh, &command).unwrap();
        let (authority, path) =
            crate::integration::cleanup::acquisition::confirm(&pending, &fresh).unwrap();
        assert_eq!(path, self.seed.database);
        assert_eq!(authority.epoch, 2);
        assert_eq!(authority.principal, self.seed.principal);
        assert!(authority.live.load(Ordering::Acquire));
        self.no_dispatch();
        assert_eq!(self.count("IntegrationDriverAttached"), 1);
        drop(authority);
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        self.creator.stop();
        if unsafe { WaitForSingleObject(self.helper.as_raw_handle(), WAIT) } != WAIT_OBJECT_0 {
            eprintln!("COLD_ENGINE_CLEANUP_UNJOINED=true");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn independent_cold_engine_actual_owned_creator_exit_recovers_detaches_and_acquires_without_dispatch()
 {
    let mut case = Case::live("complete");
    case.exit();
    drop(credential::vacant(&case.seed.database, &case.nonce).unwrap());
    let recovery = case.recovery();
    recovery.fence().unwrap();
    case.busy();
    recovery.recover_plain().unwrap();
    assert_eq!(case.count("AgentLaunchClosed"), 1);
    recovery.finish().unwrap();
    case.finished();
    case.acquire();
}
#[tokio::test(flavor = "current_thread")]
async fn independent_cold_engine_actual_native_proof_survives_three_close_commit_faults() {
    use crate::integration::cleanup::cold_plain::{TestFault, set_test_fault};
    for fault in [
        TestFault::AbortBeforeCommit,
        TestFault::LoseObservation,
        TestFault::BlockConfirmation,
    ] {
        let mut case = Case::live("close-fault");
        case.exit();
        drop(credential::vacant(&case.seed.database, &case.nonce).unwrap());
        let recovery = case.recovery();
        recovery.fence().unwrap();
        set_test_fault(fault);
        let recovery = match fault {
            TestFault::AbortBeforeCommit => {
                assert!(matches!(recovery.recover_plain(), Err(Error::Storage)));
                assert_eq!(case.count("AgentLaunchClosed"), 0);
                assert!(matches!(
                    credential::vacant(&case.seed.database, &case.nonce),
                    Err(Error::Busy)
                ));
                case.busy();
                assert!(matches!(recovery.finish(), Err(Error::Busy)));
                assert!(matches!(recovery.recover_plain(), Err(Error::Busy)));
                assert_eq!(case.count("AgentLaunchClosed"), 0);
                case.busy();
                recovery.recover_plain().unwrap();
                recovery
            }
            TestFault::LoseObservation => {
                recovery.recover_plain().unwrap();
                recovery
            }
            TestFault::BlockConfirmation => {
                assert!(matches!(recovery.recover_plain(), Err(Error::Busy)));
                assert_eq!(case.count("AgentLaunchClosed"), 1);
                assert!(matches!(
                    credential::vacant(&case.seed.database, &case.nonce),
                    Err(Error::Busy)
                ));
                case.busy();
                assert!(matches!(recovery.recover_code(), Err(Error::Busy)));
                assert!(matches!(recovery.finish(), Err(Error::Busy)));
                let weak = Arc::downgrade(&recovery);
                drop(recovery);
                let actual = weak
                    .upgrade()
                    .expect("unknown Close lost positive native owner");
                let same = case.recovery();
                assert!(Arc::ptr_eq(&actual, &same));
                same.recover_plain().unwrap();
                same
            }
        };
        drop(credential::vacant(&case.seed.database, &case.nonce).unwrap());
        assert_eq!(case.count("AgentLaunchClosed"), 1);
        {
            let body = recovery.body.lock().unwrap();
            assert!(body.plain.is_none());
            assert!(body.owner.store.connection.is_autocommit());
            assert!(
                body.owner
                    .store
                    .integration_cleanup
                    .0
                    .lock()
                    .unwrap()
                    .is_none()
            );
        }
        recovery.finish().unwrap();
        case.finished();
    }
}
#[tokio::test(flavor = "current_thread")]
async fn independent_cold_engine_live_creator_and_wrong_identity_refuse_until_real_exit() {
    let mut case = Case::live("refuse");
    assert!(matches!(
        Recovery::begin(&case.seed.database, &case.installation, &case.operation, 1),
        Err(Error::Busy)
    ));
    assert_eq!(case.count("AgentLaunchClosed"), 0);
    assert_eq!(case.count("IntegrationDriverDetached"), 0);
    case.exit();
    assert!(
        Recovery::begin(
            &case.seed.database,
            "installation_foreign",
            &case.operation,
            1
        )
        .is_err()
    );
    assert!(Recovery::begin(&case.seed.database, &case.installation, &case.operation, 2).is_err());
    let recovery = case.recovery();
    recovery.fence().unwrap();
    recovery.recover_plain().unwrap();
    recovery.finish().unwrap();
    case.finished();
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "exact dedicated creator subprocess; no test credential in argv/env/files/logs"]
async fn independent_cold_engine_creator() {
    let root =
        PathBuf::from(std::env::var_os(ROOT_ENV).expect("closed creator task root required"));
    assert!(root.is_absolute() && root.is_dir());
    let seed: Value =
        serde_json::from_slice(&std::fs::read(root.join("seed.json")).unwrap()).unwrap();
    let principal = seed["principal"].as_str().unwrap();
    let revision = seed["revision"].as_str().unwrap();
    let mut bytes = [0u8; 32];
    std::io::stdin().read_exact(&mut bytes).unwrap();
    let token = Credential::from_bytes(bytes);
    bytes.fill(0);
    let db = root.join("state.db");
    let mut api = Integration::open(&db).unwrap();
    let caller = api.authenticate(principal, &token).unwrap();
    drop(token);
    let definition = LoadedDefinition::load(&root.join("flow.json")).unwrap();
    let bundle = Bundle::read(&api.store.connection, WORKFLOW, revision).unwrap();
    let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
    let flow = format!("f_{}", uuid::Uuid::new_v4().simple());
    let node = crate::store::node_instance_id(&flow, "worker");
    let authority = Arc::new(crate::integration::guard::Authority {
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        session: caller.session.clone(),
        operation: operation.clone(),
        flow: flow.clone(),
        epoch: 1,
        live: AtomicBool::new(true),
        tool_permissions: false,
        questions: false,
        callback_gate: Mutex::new(()),
        lock: Mutex::new(Some(api.store.lock_flow(&operation).unwrap())),
    });
    let input = json!({"native_test":true});
    let fingerprint = admission::fingerprint(
        WORKFLOW,
        &bundle,
        &input,
        &caller.principal,
        "native-cold-engine",
    )
    .unwrap();
    let admission = admission::Admission {
        catalog: &bundle.definition,
        caller: &caller,
        workflow: WORKFLOW,
        revision,
        key: "native-cold-engine",
        fingerprint: &fingerprint,
        authority: &authority,
        conversation: None,
    };
    *api.store.integration_context.lock().unwrap() = Some(authority.clone());
    api.store
        .create_integration_flow(
            &flow,
            &definition,
            &input,
            &bundle.workspace,
            bundle.definition.execution_policy.clone().unwrap(),
            &admission,
        )
        .unwrap();
    api.store.start_node(&node, "native-no-dispatch").unwrap();
    let nonce = uuid::Uuid::new_v4().to_string();
    let metadata = api
        .plain_request_metadata(&caller, &operation, &node, &nonce)
        .unwrap();
    let mut prepared = PlainPrepared::prepare(api.store.database_path(), &metadata).unwrap();
    let receipt = api
        .commit_plain_prepared(&caller, &mut prepared)
        .unwrap()
        .unwrap();
    let owner = PlainOwner::adopt(&api, &caller, prepared, receipt).unwrap();
    owner.start(&api, &caller).unwrap();
    owner.record_owned(&mut api).unwrap();
    std::fs::write(root.join("report.json"),serde_json::to_vec(&json!({"flow":flow,"operation":operation,"installation":caller.installation,"nonce":nonce})).unwrap()).unwrap();
    println!("{READY}");
    std::io::stdout().flush().unwrap();
    let mut release = [0u8; 1];
    std::io::stdin().read_exact(&mut release).unwrap();
    assert_eq!(release, *b"x");
    std::process::exit(0);
}
