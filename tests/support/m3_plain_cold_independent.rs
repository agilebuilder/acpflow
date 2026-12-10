//! Independent Windows cold Plain proof tests. Authored, not executed here.
//! Creator/witness subprocesses are this exact libtest binary, selected by exact
//! ignored names. Explicit pipe/event handshakes and retained process handles
//! replace timing guesses. No Runtime authorization, model or network work.
use super::*;
use crate::agent_process::{
    journal::{self, PlainFact},
    plain_custody::PlainCleanupReceipt,
};
use std::{
    io::{BufRead, BufReader},
    sync::mpsc::{self, Receiver},
    thread::JoinHandle,
};

const ROOT_ENV: &str = "M3_COLD_TASK_ROOT";
const MODE_ENV: &str = "M3_COLD_TASK_MODE";
const RELEASE_ENV: &str = "M3_COLD_WITNESS_EVENT";
const READY: &str = "ACPFlow-cold-task-ready";
const WAIT_MS: u32 = 30_000;

struct ReleaseEvent {
    handle: OwnedHandle,
    name: String,
}
impl ReleaseEvent {
    fn create() -> Self {
        let name = format!("Local\\acpflow-cold-{}", uuid::Uuid::new_v4());
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, wide.as_ptr()) };
        assert!(!raw.is_null());
        assert_ne!(unsafe { GetLastError() }, ERROR_ALREADY_EXISTS);
        Self {
            handle: unsafe { OwnedHandle::from_raw_handle(raw) },
            name,
        }
    }
    fn release(&self) {
        assert_ne!(unsafe { SetEvent(self.handle.as_raw_handle()) }, 0);
    }
}
impl Drop for ReleaseEvent {
    fn drop(&mut self) {
        let _ = unsafe { SetEvent(self.handle.as_raw_handle()) };
    }
}

struct TaskProcess {
    child: Child,
    ready: Receiver<()>,
    reader: Option<JoinHandle<()>>,
}
impl TaskProcess {
    fn spawn(
        case: &str,
        root: &std::path::Path,
        mode: &str,
        event: &str,
        inherited: Option<File>,
    ) -> Self {
        let module = module_path!()
            .strip_prefix("acpflow::")
            .expect("closed libtest crate prefix changed");
        let selector = format!("{module}::{case}");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                &selector,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROOT_ENV, root)
            .env(MODE_ENV, mode)
            .env(RELEASE_ENV, event)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(inherited.map_or_else(Stdio::null, Stdio::from));
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, ready) = mpsc::channel();
        let log = root.join(format!("{case}.stdout.log"));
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
    fn await_ready(&self) {
        self.ready
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("task handshake did not complete");
    }
    fn release_and_join(&mut self) {
        self.release_and_wait();
        self.drain_output();
    }
    fn release_and_wait(&mut self) {
        self.child.stdin.as_mut().unwrap().write_all(b"x").unwrap();
        self.child.stdin.as_mut().unwrap().flush().unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(self.child.as_raw_handle(), WAIT_MS) },
            WAIT_OBJECT_0
        );
        assert!(self.child.wait().unwrap().success());
    }
    fn drain_output(&mut self) {
        self.reader.take().unwrap().join().unwrap();
    }
}
impl Drop for TaskProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        if unsafe { WaitForSingleObject(self.child.as_raw_handle(), WAIT_MS) } == WAIT_OBJECT_0 {
            let _ = self.child.wait();
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
        } else {
            eprintln!("COLD_TASK_CLEANUP_UNJOINED=true");
        }
    }
}

fn task_root(label: &str) -> PathBuf {
    let directory = tempfile::Builder::new()
        .prefix(&format!("acpflow-cold-{label}-"))
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("COLD_TASK_ROOT={}", root.display());
    root
}
fn cold_lab(root: PathBuf) -> Lab {
    let source = selected("M3_WIN_NORMAL_LAUNCHER");
    let launcher = root.join("frozen-helper.exe");
    std::fs::copy(source, &launcher).unwrap();
    let bytes = std::fs::read(&launcher).unwrap();
    fixture_config(
        true,
        Some(Asset {
            path: launcher.to_str().unwrap().into(),
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            bytes: bytes.len() as u64,
        }),
        None,
        Some(root),
    )
}
fn commit_pending(
    lab: &mut Lab,
    nonce: &str,
) -> (
    PlainPrepared,
    crate::agent_process::plain_custody::PlainStartedCommitted,
) {
    let metadata = lab
        .api
        .plain_request_metadata(&lab.caller, &lab.operation, &lab.node, nonce)
        .unwrap();
    let mut prepared = PlainPrepared::prepare(lab.api.store.database_path(), &metadata).unwrap();
    let receipt = lab
        .api
        .commit_plain_prepared(&lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    (prepared, receipt)
}
fn sole_record(database: &std::path::Path, flow: &str) -> journal::LaunchRecord {
    let store = Store::open_existing_integration(database).unwrap();
    store.verify_chain().unwrap();
    let mut records = store.agent_launches(flow).unwrap();
    assert_eq!(records.len(), 1);
    records.remove(0)
}
fn check_proof(
    database: &std::path::Path,
    flow: &str,
    record: &journal::LaunchRecord,
    proof: &PlainCleanupReceipt,
) {
    let store = Store::open_existing_integration(database).unwrap();
    let fact = PlainFact::Close(proof);
    assert_eq!(Some(fact.binding().unwrap()), record.purpose.as_ref());
    let (old, event) = fact.event(&store.connection, flow).unwrap();
    assert!(!old, "constructing proof must not persist Closed");
    assert_eq!(event.kind, "AgentLaunchClosed");
    assert_eq!(
        event.node_instance_id.as_deref(),
        Some(record.birth_node_id.as_str())
    );
    // Existing event payload wraps the closed Change; read the original shape.
    assert_eq!(event.payload["agent_control"]["callbacks"], "parent_exited");
    assert_eq!(event.payload["agent_control"]["nonce"], record.nonce);
    let expected = record
        .ready
        .as_ref()
        .map(|ready| ready.plain().unwrap().close_hash().unwrap());
    assert_eq!(
        event.payload["agent_control"]["ready_hash"],
        serde_json::to_value(expected).unwrap()
    );
    assert!(record.legacy_ready().is_err());
    assert!(!store.agent_launches(flow).unwrap()[0].closed);
}

#[test]
fn independent_cold_alive_creator_refuses_without_registry_assumption() {
    let root = task_root("alive");
    let mut lab = cold_lab(root);
    let nonce = uuid::Uuid::new_v4().to_string();
    let (prepared, started) = commit_pending(&mut lab, &nonce);
    let record = sole_record(lab.api.store.database_path(), &lab.root);
    // Drop only local pre-spawn resources. No Scope/Owner exists, and even an
    // empty native endpoint/vacant credential cannot prove live callbacks dead.
    drop(started);
    drop(prepared);
    assert!(matches!(
        PlainCleanupReceipt::confirm_cold(lab.api.store.database_path(), &record),
        Err(crate::Error::Busy)
    ));
    assert!(!sole_record(lab.api.store.database_path(), &lab.root).closed);
    assert!(record.legacy_ready().is_err());
}

#[test]
fn independent_cold_actual_creator_exit_owned_helper_and_purpose_preserved() {
    let root = task_root("owned");
    let event = ReleaseEvent::create();
    let mut creator = TaskProcess::spawn(
        "independent_cold_creator_process",
        &root,
        "owned",
        &event.name,
        None,
    );
    creator.await_ready();
    let report: Value =
        serde_json::from_slice(&std::fs::read(root.join("report.json")).unwrap()).unwrap();
    let database = PathBuf::from(report["database"].as_str().unwrap());
    let flow = report["flow"].as_str().unwrap();
    let record = sole_record(&database, flow);
    let ready = record.ready.as_ref().unwrap().plain().unwrap();
    assert!(!record.authorized && !record.closed);
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000,
            0,
            ready.native.pid,
        )
    };
    assert!(!raw.is_null());
    let helper = unsafe { OwnedHandle::from_raw_handle(raw) };
    // This read-only held handle is sampled while the creator/helper are live.
    assert_eq!(native_fact(ready), (true, 1, true));
    assert!(matches!(
        PlainCleanupReceipt::confirm_cold(&database, &record),
        Err(crate::Error::Busy)
    ));
    creator.release_and_join();
    assert_eq!(
        unsafe { WaitForSingleObject(helper.as_raw_handle(), WAIT_MS) },
        WAIT_OBJECT_0
    );
    let proof = PlainCleanupReceipt::confirm_cold(&database, &record).unwrap();
    check_proof(&database, flow, &record, &proof);
    assert_eq!(native_fact(ready).1, 0);
}

#[test]
fn independent_cold_creator_exit_inherited_vacancy_witness_still_refuses() {
    let root = task_root("witness");
    let event = ReleaseEvent::create();
    let mut creator = TaskProcess::spawn(
        "independent_cold_creator_process",
        &root,
        "witness",
        &event.name,
        None,
    );
    // Declared after creator: on failure signal the existing event before its
    // Drop drains stdout, whose inherited writer may still be held by witness.
    struct ReleaseOnExit<'a>(&'a ReleaseEvent);
    impl Drop for ReleaseOnExit<'_> {
        fn drop(&mut self) {
            self.0.release();
        }
    }
    let _release_before_creator = ReleaseOnExit(&event);
    creator.await_ready();
    let report: Value =
        serde_json::from_slice(&std::fs::read(root.join("report.json")).unwrap()).unwrap();
    let database = PathBuf::from(report["database"].as_str().unwrap());
    let flow = report["flow"].as_str().unwrap();
    let record = sole_record(&database, flow);
    assert!(record.ready.is_none());
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000,
            0,
            report["witness_pid"].as_u64().unwrap() as u32,
        )
    };
    assert!(!raw.is_null());
    let witness = unsafe { OwnedHandle::from_raw_handle(raw) };
    assert_eq!(
        unsafe { WaitForSingleObject(witness.as_raw_handle(), 0) },
        WAIT_TIMEOUT
    );
    creator.release_and_wait();
    assert_eq!(
        unsafe { WaitForSingleObject(witness.as_raw_handle(), 0) },
        WAIT_TIMEOUT
    );
    assert!(matches!(
        PlainCleanupReceipt::confirm_cold(&database, &record),
        Err(crate::Error::Busy)
    ));
    assert!(!sole_record(&database, flow).closed);
    event.release();
    assert_eq!(
        unsafe { WaitForSingleObject(witness.as_raw_handle(), WAIT_MS) },
        WAIT_OBJECT_0
    );
    let mut witness_exit = 0;
    assert_ne!(
        unsafe { GetExitCodeProcess(witness.as_raw_handle(), &mut witness_exit) },
        0
    );
    assert_eq!(witness_exit, 0);
    creator.drain_output();
    let proof = PlainCleanupReceipt::confirm_cold(&database, &record).unwrap();
    check_proof(&database, flow, &record, &proof);
}

#[test]
#[ignore = "exact task-only creator subprocess, launched by cold tests"]
fn independent_cold_creator_process() {
    let root = PathBuf::from(std::env::var_os(ROOT_ENV).expect("closed task root required"));
    let mode = std::env::var(MODE_ENV).unwrap();
    assert!(root.is_absolute() && root.is_dir());
    let mut lab = cold_lab(root.clone());
    let nonce = uuid::Uuid::new_v4().to_string();
    let (prepared, started) = commit_pending(&mut lab, &nonce);
    let mut witness = None;
    let _owner = if mode == "owned" {
        let owner = PlainOwner::adopt(&lab.api, &lab.caller, prepared, started).unwrap();
        owner.start(&lab.api, &lab.caller).unwrap();
        owner.record_owned(&mut lab.api).unwrap();
        Some(owner)
    } else {
        assert_eq!(mode, "witness");
        let database = dunce::canonicalize(lab.api.store.database_path()).unwrap();
        let path = database
            .parent()
            .unwrap()
            .join(".acpflow-agent-lifetimes")
            .join(format!(
                "{}-{nonce}.cred",
                crate::event::digest(database.to_str().unwrap().as_bytes())
            ));
        let inherited = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .unwrap();
        let child = TaskProcess::spawn(
            "independent_cold_witness_process",
            &root,
            "hold",
            &std::env::var(RELEASE_ENV).unwrap(),
            Some(inherited),
        );
        child.await_ready();
        witness = Some(child);
        // Registry/Owner absence does not remove this real Started obligation.
        // Pending resources remain live until this process exits.
        std::mem::forget(prepared);
        drop(started);
        None
    };
    std::fs::write(
        root.join("report.json"),
        serde_json::to_vec(&json!({
            "database":lab.api.store.database_path(), "flow":lab.root,
            "nonce":nonce, "witness_pid":witness.as_ref().map(|p|p.child.id())
        }))
        .unwrap(),
    )
    .unwrap();
    println!("{READY}");
    std::io::stdout().flush().unwrap();
    let mut release = [0u8; 1];
    std::io::stdin().read_exact(&mut release).unwrap();
    assert_eq!(release, *b"x");
    // Deliberate actual process exit, no product destructor cleanup; the outer
    // test retains exact process handles and the original durable journal.
    std::process::exit(0);
}

#[test]
#[ignore = "exact task-only inherited-credential witness subprocess"]
fn independent_cold_witness_process() {
    let name = std::env::var(RELEASE_ENV).unwrap();
    assert!(name.starts_with("Local\\acpflow-cold-"));
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let raw = unsafe { OpenEventW(0x0010_0000, 0, wide.as_ptr()) };
    assert!(!raw.is_null());
    let event = unsafe { OwnedHandle::from_raw_handle(raw) };
    println!("{READY}");
    std::io::stdout().flush().unwrap();
    assert_eq!(
        unsafe { WaitForSingleObject(event.as_raw_handle(), 90_000) },
        WAIT_OBJECT_0
    );
    std::process::exit(0);
}
