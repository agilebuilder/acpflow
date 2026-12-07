//! Independent Windows helper-only native oracle. Authored, not executed here.
//! One serial fail-first batch; external executor watchdog is mandatory.
#[path = "m3_plain_acp_independent.rs"]
mod acp;
#[path = "m3_plain_c41_independent.rs"]
mod c41;
#[path = "m3_plain_c42_transport_independent.rs"]
mod c42;
#[path = "m3_plain_cold_independent.rs"]
mod cold;
#[path = "m3_plain_retirement_independent.rs"]
mod retirement;

use super::*;
use crate::agent_process::{
    credential,
    plain_custody::{PlainOwner, PlainPrepared},
    plain_protocol,
};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::PathBuf,
    process::{Child, Command, Stdio},
    ptr,
    sync::atomic::Ordering,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::*,
    System::{JobObjects::*, Pipes::*, Threading::*},
};

const MARKER: &[u8] = b"ACPFlow C3 Runtime sentinel executed\n";
// JOB_OBJECT_QUERY only: independently declared Win32 access mask. Never open
// a Job with terminate/assign/set rights and never borrow product-private flags.
const JOB_QUERY: u32 = 4;
struct Native {
    lab: Lab,
    launcher: PathBuf,
    marker: PathBuf,
    nonce: String,
}
fn selected(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("frozen task executable missing"));
    let path = dunce::canonicalize(path).unwrap();
    assert!(path.is_absolute() && path.is_file());
    path
}
fn native(label: &str) -> Native {
    let directory = tempfile::Builder::new()
        .prefix(&format!("acpflow-c3-{label}-"))
        .tempdir()
        .unwrap();
    let base = dunce::canonicalize(directory.path()).unwrap();
    // Retain before any setup/assertion can fail. These contain task data only.
    let _retained = directory.keep();
    eprintln!("C3_TASK_ROOT={}", base.display());
    let launcher = base.join("frozen-helper.exe");
    std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
    let bytes = std::fs::read(&launcher).unwrap();
    let asset = Asset {
        path: launcher.to_str().unwrap().into(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    };
    let sentinel = selected("M3_PLAIN_C3_SENTINEL");
    let marker = base.join("unexpected-runtime.marker");
    // Calibrate the exact Runtime command before installing it in the catalog.
    assert!(
        Command::new(&sentinel)
            .arg(&marker)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(std::fs::read(&marker).unwrap(), MARKER);
    std::fs::remove_file(&marker).unwrap();
    let runtime = json!({"command":sentinel,"args":[marker],"idle_ttl":"17s"});
    let lab = fixture_config(true, Some(asset), Some(runtime), Some(base));
    Native {
        lab,
        launcher,
        marker,
        nonce: uuid::Uuid::new_v4().to_string(),
    }
}
fn no_runtime(n: &Native) {
    assert!(!n.marker.exists(), "unexpected actual Runtime execution");
}
fn prepare(n: &Native) -> PlainPrepared {
    let metadata = n
        .lab
        .api
        .plain_request_metadata(&n.lab.caller, &n.lab.operation, &n.lab.node, &n.nonce)
        .unwrap();
    PlainPrepared::prepare(n.lab.api.store.database_path(), &metadata).unwrap()
}
fn owner(n: &mut Native) -> PlainOwner {
    let mut prepared = prepare(n);
    let receipt = n
        .lab
        .api
        .commit_plain_prepared(&n.lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    PlainOwner::adopt(&n.lab.api, &n.lab.caller, prepared, receipt).unwrap()
}
fn retire(owner: &PlainOwner, api: &mut Integration) -> crate::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(owner.retire(api))
}
fn record(n: &Native) -> Value {
    n.lab.api.store.verify_chain().unwrap();
    let records = n.lab.api.store.agent_launches(&n.lab.root).unwrap();
    assert_eq!(records.len(), 1);
    let value = serde_json::to_value(&records[0]).unwrap();
    assert_eq!(value["nonce"], n.nonce);
    assert_eq!(value["purpose"], value["origin"]["purpose"]);
    assert_eq!(value["authorized"], false);
    assert!(!records[0].revoked);
    value
}
fn closed(n: &Native, owned: bool) {
    let value = record(n);
    assert_eq!(value["closed"], true);
    assert_eq!(!value["ready"].is_null(), owned);
    let reopened = Store::open_existing_integration(n.lab.api.store.database_path()).unwrap();
    reopened.verify_chain().unwrap();
    let records = reopened.agent_launches(&n.lab.root).unwrap();
    assert!(records[0].closed && !records[0].authorized && !records[0].revoked);
    let events = reopened.events(Some(&n.lab.root)).unwrap();
    for (kind, count) in [
        ("AgentLaunchStarted", 1),
        ("AgentLaunchOwned", usize::from(owned)),
        ("AgentLaunchClosed", 1),
        ("AgentLaunchAuthorized", 0),
        ("AgentLaunchRevoked", 0),
    ] {
        assert_eq!(
            events.iter().filter(|event| event.kind == kind).count(),
            count,
            "{kind}"
        );
    }
    assert!(!events.iter().any(|e| matches!(
        e.kind.as_str(),
        "IntegrationDriverDetached" | "NodeComplete"
    )));
    no_runtime(n);
}
fn with_owner(label: &str, check: impl FnOnce(&mut Native, &PlainOwner)) {
    let mut n = native(label);
    let owner = owner(&mut n);
    let result = catch_unwind(AssertUnwindSafe(|| check(&mut n, &owner)));
    // Best-effort genuine retirement even after an assertion panics. A failure
    // leaves the product's strong registry/native liability and retained files.
    let cleanup = retire(&owner, &mut n.lab.api);
    eprintln!("C3_FINALLY_RETIRE_OK={}", cleanup.is_ok());
    if let Err(panic) = result {
        resume_unwind(panic);
    }
    cleanup.unwrap();
    no_runtime(&n);
}
fn credential_path(n: &Native) -> PathBuf {
    let database = dunce::canonicalize(n.lab.api.store.database_path()).unwrap();
    database
        .parent()
        .unwrap()
        .join(".acpflow-agent-lifetimes")
        .join(format!(
            "{}-{}.cred",
            crate::event::digest(database.to_str().unwrap().as_bytes()),
            n.nonce
        ))
}
fn credential_clone(n: &Native) -> File {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(credential_path(n))
        .unwrap()
}
// Read-only task-process queries, never a product CleanupReceipt. No process
// enumeration or kill-by-PID; this helper retains query handles for one call.
fn native_fact(ready: &plain_protocol::PlainReady) -> (bool, u32, bool) {
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000,
            0,
            ready.native.pid,
        )
    };
    assert!(!raw.is_null());
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut birth: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit = birth;
    let mut kernel = birth;
    let mut user = birth;
    assert_ne!(
        unsafe {
            GetProcessTimes(
                process.as_raw_handle(),
                &mut birth,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        },
        0
    );
    assert_eq!(
        ready.native.creation,
        format!(
            "windows:{}",
            (u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime)
        )
    );
    let alive = match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_TIMEOUT => true,
        WAIT_OBJECT_0 => false,
        other => panic!("wait result {other}"),
    };
    let name: Vec<u16> = format!("Global\\acpflow-agent-{}", ready.nonce)
        .encode_utf16()
        .chain([0])
        .collect();
    let raw = unsafe { OpenJobObjectW(JOB_QUERY, 0, name.as_ptr()) };
    if raw.is_null() {
        assert_eq!(unsafe { GetLastError() }, ERROR_FILE_NOT_FOUND);
        return (alive, 0, false);
    }
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    assert_ne!(
        unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
                ptr::null_mut(),
            )
        },
        0
    );
    let mut member = 0;
    assert_ne!(
        unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) },
        0
    );
    (alive, info.ActiveProcesses, member != 0)
}

#[test]
fn independent_c3_actual_helper_owned_reopen_and_explicit_retirement() {
    with_owner("happy", |n, owner| {
        let accepted = owner.start(&n.lab.api, &n.lab.caller).unwrap();
        let ready = accepted.ready().clone();
        assert_eq!(native_fact(&ready), (true, 1, true));
        assert_eq!(ready.purpose.physical_node_id, n.lab.node);
        assert_eq!(ready.purpose.operation_id, n.lab.operation);
        assert_eq!(ready.nonce, n.nonce);
        assert!(
            OpenOptions::new().write(true).open(&n.launcher).is_err(),
            "actual asset pin must exclude write access while helper is owned"
        );
        assert!(
            std::fs::rename(&n.launcher, n.launcher.with_extension("moved.exe")).is_err(),
            "actual asset pin must exclude path replacement"
        );
        assert!(credential::vacant(n.lab.api.store.database_path(), &n.nonce).is_err());
        owner.record_owned(&mut n.lab.api).unwrap();
        owner.record_owned(&mut n.lab.api).unwrap();
        let value = record(n);
        assert_eq!(
            value["ready"]["plain_v1"],
            serde_json::to_value(&ready).unwrap()
        );
        let reopened = Store::open_existing_integration(n.lab.api.store.database_path()).unwrap();
        assert!(
            reopened.agent_launches(&n.lab.root).unwrap()[0]
                .ready
                .is_some()
        );
        assert!(
            n.lab
                .api
                .store
                .authorize_agent_launch(&n.lab.root, &n.nonce)
                .is_err()
        );
        no_runtime(n);
        retire(owner, &mut n.lab.api).unwrap();
        assert!(!native_fact(&ready).0);
        assert_eq!(native_fact(&ready).1, 0);
        closed(n, true);
    });
}

#[test]
fn independent_c3_post_fence_own_and_close_are_cleanup_only() {
    with_owner("post-fence", |n, owner| {
        let accepted = owner.start(&n.lab.api, &n.lab.caller).unwrap();
        assert_eq!(native_fact(accepted.ready()), (true, 1, true));
        n.lab.authority.live.store(false, Ordering::Release);
        crate::integration::cleanup::fence(&mut n.lab.api.store, &n.lab.authority).unwrap();
        owner.record_owned(&mut n.lab.api).unwrap();
        assert!(owner.start(&n.lab.api, &n.lab.caller).is_err());
        assert!(
            n.lab
                .api
                .store
                .authorize_agent_launch(&n.lab.root, &n.nonce)
                .is_err()
        );
        retire(owner, &mut n.lab.api).unwrap();
        closed(n, true);
    });
}

#[test]
fn independent_c3_live_credential_prevents_closed_then_exact_retry() {
    with_owner("vacancy", |n, owner| {
        let accepted = owner.start(&n.lab.api, &n.lab.caller).unwrap();
        assert_eq!(native_fact(accepted.ready()), (true, 1, true));
        let inherited = credential_clone(n);
        assert_eq!(inherited.metadata().unwrap().len(), 0);
        assert!(matches!(
            retire(owner, &mut n.lab.api),
            Err(crate::Error::Busy)
        ));
        let value = record(n);
        assert!(value.get("closed").is_none());
        assert!(value["ready"]["plain_v1"].is_object());
        assert!(!native_fact(accepted.ready()).0);
        assert_eq!(native_fact(accepted.ready()).1, 0);
        drop(inherited);
        retire(owner, &mut n.lab.api).unwrap();
        closed(n, true);
    });
}

#[test]
fn independent_c3_four_post_adoption_authority_losses_refuse_birth() {
    for kind in ["live", "lock", "context", "caller"] {
        with_owner(kind, |n, owner| {
            let before = table_snapshot(&n.lab.api.store.connection);
            let mut caller = Caller {
                installation: n.lab.caller.installation.clone(),
                principal: n.lab.caller.principal.clone(),
                session: n.lab.caller.session.clone(),
            };
            let mut held_lock = None;
            let mut held_context = None;
            match kind {
                "live" => n.lab.authority.live.store(false, Ordering::Release),
                "lock" => held_lock = n.lab.authority.lock.lock().unwrap().take(),
                "context" => {
                    held_context = n.lab.api.store.integration_context.lock().unwrap().take()
                }
                "caller" => caller.session = format!("session_{}", uuid::Uuid::new_v4().simple()),
                _ => unreachable!(),
            }
            let refused = owner.start(&n.lab.api, &caller).is_err();
            if kind == "live" {
                n.lab.authority.live.store(true, Ordering::Release);
            }
            if kind == "lock" {
                *n.lab.authority.lock.lock().unwrap() = held_lock;
            }
            if kind == "context" {
                *n.lab.api.store.integration_context.lock().unwrap() = held_context;
            }
            assert!(refused, "{kind}");
            assert_eq!(before, table_snapshot(&n.lab.api.store.connection));
            assert!(record(n)["ready"].is_null());
            no_runtime(n);
            // A refusal did not consume birth: after restoration the real helper
            // can still be created exactly once and genuinely retired.
            let accepted = owner.start(&n.lab.api, &n.lab.caller).unwrap();
            assert_eq!(native_fact(accepted.ready()), (true, 1, true));
        });
    }
}

#[test]
fn independent_c3_three_asset_substitutions_refuse_and_pending_closes() {
    for kind in ["missing", "length", "hash"] {
        with_owner(kind, |n, owner| {
            let original = std::fs::read(&n.launcher).unwrap();
            match kind {
                "missing" => std::fs::remove_file(&n.launcher).unwrap(),
                "length" => std::fs::write(&n.launcher, b"wrong asset length").unwrap(),
                "hash" => {
                    let mut changed = original.clone();
                    changed[0] ^= 1;
                    std::fs::write(&n.launcher, changed).unwrap();
                }
                _ => unreachable!(),
            }
            let before = table_snapshot(&n.lab.api.store.connection);
            assert!(owner.start(&n.lab.api, &n.lab.caller).is_err(), "{kind}");
            assert_eq!(before, table_snapshot(&n.lab.api.store.connection));
            assert!(record(n)["ready"].is_null());
            no_runtime(n);
            retire(owner, &mut n.lab.api).unwrap();
            closed(n, false);
        });
    }
}

#[test]
fn independent_c3_cross_resource_token_and_database_adoption_refused() {
    let mut a = native("token-a");
    let mut b = native("token-b");
    let mut pa = prepare(&a);
    let mut pb = prepare(&b);
    let ra = a
        .lab
        .api
        .commit_plain_prepared(&a.lab.caller, &mut pa)
        .unwrap()
        .unwrap();
    let rb = b
        .lab
        .api
        .commit_plain_prepared(&b.lab.caller, &mut pb)
        .unwrap()
        .unwrap();
    let before_a = table_snapshot(&a.lab.api.store.connection);
    let before_b = table_snapshot(&b.lab.api.store.connection);
    assert!(PlainOwner::adopt(&a.lab.api, &a.lab.caller, pa, rb).is_err());
    assert!(PlainOwner::adopt(&b.lab.api, &b.lab.caller, pb, ra).is_err());
    assert_eq!(before_a, table_snapshot(&a.lab.api.store.connection));
    assert_eq!(before_b, table_snapshot(&b.lab.api.store.connection));
    assert!(record(&a)["ready"].is_null() && record(&b)["ready"].is_null());
    no_runtime(&a);
    no_runtime(&b);
    // Wrong Store even with the exact paired token is refused before adoption.
    let mut c = native("database");
    let mut pc = prepare(&c);
    let rc = c
        .lab
        .api
        .commit_plain_prepared(&c.lab.caller, &mut pc)
        .unwrap()
        .unwrap();
    assert!(PlainOwner::adopt(&a.lab.api, &c.lab.caller, pc, rc).is_err());
    assert!(record(&c)["ready"].is_null());
    no_runtime(&c);
    // No helper was born in these cases. Retained Pending records are not
    // fabricated Closed; all known tokens were consumed by deliberate refusal.
}

struct ExactChild(Child);
impl Drop for ExactChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn raw_prepare(label: &str, malformed: Option<bool>) {
    let mut n = native(label);
    let mut prepared = prepare(&n);
    let receipt = n
        .lab
        .api
        .commit_plain_prepared(&n.lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    let value = record(&n);
    let inherited = credential_clone(&n);
    drop(receipt);
    drop(prepared);
    let path: Vec<u16> = format!("\\\\.\\pipe\\acpflow-agent-{}", n.nonce)
        .encode_utf16()
        .chain([0])
        .collect();
    let mut server = crate::vault::private_file::with_owner_security(GENERIC_ALL, |security| {
        let handle = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                65536,
                65536,
                0,
                security,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(crate::Error::Storage);
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    })
    .unwrap();
    let mut child = ExactChild(
        Command::new(&n.launcher)
            .args([
                "--plain",
                "--nonce",
                &n.nonce,
                "--parent",
                &std::process::id().to_string(),
            ])
            .current_dir(n.marker.parent().unwrap())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(inherited.try_clone().unwrap()))
            .spawn()
            .unwrap(),
    );
    let connected = unsafe { ConnectNamedPipe(server.as_raw_handle(), ptr::null_mut()) };
    assert!(connected != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED);
    let mut actual_peer = 0;
    assert_ne!(
        unsafe { GetNamedPipeClientProcessId(server.as_raw_handle(), &mut actual_peer) },
        0
    );
    assert_eq!(actual_peer, child.0.id());
    let mut frame = json!({"v":1,"protocol":plain_protocol::WINDOWS_PROTOCOL,
        "nonce":n.nonce,"origin":value["origin"]});
    match malformed {
        Some(true) => frame["protocol"] = json!(crate::agent_process::PROTOCOL),
        Some(false) => frame["unsolicited"] = json!(true),
        None => {}
    }
    let frame = serde_json::to_vec(&frame).unwrap();
    server
        .write_all(&(frame.len() as u32).to_le_bytes())
        .unwrap();
    server.write_all(&frame).unwrap();
    if malformed.is_none() {
        // Positive calibration of this exact raw-controller harness, not a
        // PlainAccepted or permission to write Owned/Closed from received JSON.
        let ready = plain_protocol::PlainReady::read_frame(&mut server).unwrap();
        assert_eq!(ready.protocol, plain_protocol::WINDOWS_PROTOCOL);
        assert_eq!(ready.nonce, n.nonce);
        assert_eq!(ready.native.pid, child.0.id());
        assert_eq!(
            serde_json::to_value(&ready.purpose).unwrap(),
            value["purpose"]
        );
        assert_eq!(
            serde_json::to_value(&ready.native.credential).unwrap(),
            value["origin"]["credential"]
        );
        assert_eq!(native_fact(&ready), (true, 1, true));
        eprintln!("C3_RAW_VALID_READY_CALIBRATED=true");
    } else {
        // Keep the server alive: a controller-generated disconnect must not
        // manufacture the rejection observation. Even one Ready byte is red.
        let mut first = [0u8; 1];
        match server.read(&mut first) {
            Ok(0) => eprintln!("C3_RAW_REJECTION={label}:EOF:zero-ready-bytes"),
            Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => {
                eprintln!("C3_RAW_REJECTION={label}:BROKEN_PIPE:zero-ready-bytes");
            }
            Ok(count) => panic!("{label}: received {count} unexpected Ready bytes"),
            Err(error) => panic!("{label}: unexpected rejection I/O error: {error}"),
        }
    }
    no_runtime(&n);
    drop(server);
    let status = child.0.wait().unwrap();
    eprintln!("C3_RAW_HELPER_STATUS={label}:{status:?}");
    no_runtime(&n);
    assert!(record(&n)["ready"].is_null());
    assert!(record(&n).get("closed").is_none());
    // Test-controller protocol injection produced no PlainAccepted/Closed.
}
#[test]
fn independent_c3_current_helper_refuses_old_and_unknown_prepare_before_runtime() {
    raw_prepare("valid-prepare-calibration", None);
    raw_prepare("old-prepare", Some(true));
    raw_prepare("unknown-prepare", Some(false));
}

#[test]
fn independent_c3_revoked_session_reopened_store_retires_real_owner() {
    with_owner("revoked-reopen", |n, owner| {
        let accepted = owner.start(&n.lab.api, &n.lab.caller).unwrap();
        assert_eq!(native_fact(accepted.ready()), (true, 1, true));
        n.lab
            .api
            .store
            .connection
            .execute(
                "UPDATE integration_sessions SET phase='revoked' WHERE session_id=?1",
                [&n.lab.caller.session],
            )
            .unwrap();
        n.lab
            .api
            .store
            .connection
            .execute(
                "UPDATE integration_principals SET enabled=0 WHERE principal_id=?1",
                [&n.lab.caller.principal],
            )
            .unwrap();
        let path = n.lab.api.store.database_path().to_owned();
        n.lab.api = Integration::open(&path).unwrap();
        assert!(
            n.lab
                .api
                .store
                .integration_context
                .lock()
                .unwrap()
                .is_none()
        );
        // Incurred custody is retained independently of the original Store's
        // live Context. Only typed post-Fence Own/Close may now be persisted.
        retire(owner, &mut n.lab.api).unwrap();
        assert!(!native_fact(accepted.ready()).0);
        closed(n, true);
    });
}
