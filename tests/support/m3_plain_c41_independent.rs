//! Independent C4.1 real authorization/send/Runtime tests; no ACP/provider call.
//! Mounted below the author's C3 fixture. Root alone freezes/builds/runs them.
use super::*;
use crate::{
    agent_process::{
        journal,
        plain_custody::{PlainAccepted, PlainLaunchPermit},
    },
    integration::control,
};
use std::{
    os::windows::process::CommandExt,
    time::{Duration, Instant},
};

fn runtime_case(label: &str, mode: &str) -> Native {
    let directory = tempfile::Builder::new()
        .prefix(&format!("acpflow-c41-{label}-"))
        .tempdir()
        .unwrap();
    let base = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("C41_TASK_ROOT={}", base.display());
    let launcher = base.join("frozen-helper.exe");
    std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
    let bytes = std::fs::read(&launcher).unwrap();
    let asset = Asset {
        path: launcher.to_str().unwrap().into(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    };
    let sentinel = selected("M3_PLAIN_C41_SENTINEL");
    // Exact --once command calibration. Tree mode is not launched outside its
    // real authorized Job; its positive native case is the tree calibration.
    std::fs::write(base.join("release-parent"), b"calibration\n").unwrap();
    assert!(
        Command::new(&sentinel)
            .arg("--once")
            .arg(&base)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        std::fs::read(base.join("launches.log")).unwrap(),
        b"runtime-started\n"
    );
    for name in [
        "release-parent",
        "launches.log",
        "runtime.pid",
        "runtime-returning",
    ] {
        std::fs::remove_file(base.join(name)).unwrap();
    }
    let runtime = json!({"command":sentinel,"args":[mode,base],"idle_ttl":"17s"});
    let lab = fixture_config(true, Some(asset), Some(runtime), Some(base.clone()));
    Native {
        lab,
        launcher,
        marker: base.join("launches.log"),
        nonce: uuid::Uuid::new_v4().to_string(),
    }
}
fn launches(n: &Native) -> usize {
    match std::fs::read(&n.marker) {
        Ok(bytes) => {
            assert!(!bytes.is_empty());
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(text.lines().all(|line| line == "runtime-started"));
            text.lines().count()
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("task Runtime counter unavailable: {error}"),
    }
}
fn snapshot(n: &Native) -> journal::LaunchRecord {
    n.lab.api.store.verify_chain().unwrap();
    let records = n.lab.api.store.agent_launches(&n.lab.root).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].nonce, n.nonce);
    let value = serde_json::to_value(&records[0]).unwrap();
    assert_eq!(value["purpose"], value["origin"]["purpose"]);
    records[0].clone()
}
fn auth_events(n: &Native) -> usize {
    n.lab
        .api
        .store
        .events(Some(&n.lab.root))
        .unwrap()
        .iter()
        .filter(|event| event.kind == "AgentLaunchAuthorized")
        .count()
}
fn historical(n: &Native) {
    let reopened = Store::open_existing_integration(n.lab.api.store.database_path()).unwrap();
    reopened.verify_chain().unwrap();
    let records = reopened.agent_launches(&n.lab.root).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].authorized, snapshot(n).authorized);
    assert_eq!(records[0].closed, snapshot(n).closed);
}
fn with_runtime(
    label: &str,
    mode: &str,
    owned: bool,
    expected: usize,
    check: impl FnOnce(&mut Native, &PlainOwner, &Arc<PlainAccepted>),
) {
    let mut n = runtime_case(label, mode);
    let owner = owner(&mut n);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let accepted = owner.start(&n.lab.api, &n.lab.caller).unwrap();
        if owned {
            owner.record_owned(&mut n.lab.api).unwrap();
        }
        assert_eq!(launches(&n), 0);
        check(&mut n, &owner, &accepted);
    }));
    let cleanup = retire(&owner, &mut n.lab.api);
    eprintln!("C41_FINALLY_RETIRE_OK={}", cleanup.is_ok());
    if let Err(panic) = result {
        resume_unwind(panic);
    }
    cleanup.unwrap();
    assert!(snapshot(&n).closed);
    assert_eq!(launches(&n), expected);
    historical(&n);
}
fn permit(n: &mut Native, owner: &PlainOwner) -> PlainLaunchPermit {
    owner
        .authorize(&mut n.lab.api, &n.lab.caller)
        .unwrap()
        .unwrap()
}
fn quarantine(n: &Native) {
    // The actual guarded-admission Authority/operation lock owns this handle;
    // no client JSON, synthetic DB row or new authority is used for the fence.
    control::Control {
        authority: n.lab.authority.clone(),
        path: n.lab.api.store.database_path().to_owned(),
        engine: Arc::default(),
    }
    .quarantine()
    .unwrap();
}
fn wait_pid(path: &std::path::Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match std::fs::read_to_string(path) {
            Ok(text) if !text.is_empty() => {
                let pid: u32 = text.parse().unwrap();
                assert!(pid > 0 && pid.to_string() == text);
                return pid;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("task PID unavailable: {error}"),
        }
        assert!(Instant::now() < deadline, "task PID readiness deadline");
        // Task-file handshake, not a sleep-based cancellation race.
        std::thread::sleep(Duration::from_millis(10));
    }
}
struct TaskProcess {
    handle: OwnedHandle,
    birth: u64,
}
impl TaskProcess {
    fn open(path: &std::path::Path, ready: &plain_protocol::PlainReady) -> Self {
        Self::from_pid(wait_pid(path), ready)
    }
    fn from_pid(pid: u32, ready: &plain_protocol::PlainReady) -> Self {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000, 0, pid) };
        assert!(!raw.is_null());
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let name: Vec<u16> = format!("Global\\acpflow-agent-{}", ready.nonce)
            .encode_utf16()
            .chain([0])
            .collect();
        let raw = unsafe { OpenJobObjectW(JOB_QUERY, 0, name.as_ptr()) };
        assert!(!raw.is_null());
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut member = 0;
        assert_ne!(
            unsafe { IsProcessInJob(handle.as_raw_handle(), job.as_raw_handle(), &mut member) },
            0
        );
        assert_ne!(member, 0);
        let birth = Self::creation(&handle);
        let result = Self { handle, birth };
        assert!(result.alive());
        result
    }
    fn creation(handle: &OwnedHandle) -> u64 {
        let mut birth: FILETIME = unsafe { std::mem::zeroed() };
        let mut exit = birth;
        let mut kernel = birth;
        let mut user = birth;
        assert_ne!(
            unsafe {
                GetProcessTimes(
                    handle.as_raw_handle(),
                    &mut birth,
                    &mut exit,
                    &mut kernel,
                    &mut user,
                )
            },
            0
        );
        (u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime)
    }
    fn alive(&self) -> bool {
        assert_eq!(self.birth, Self::creation(&self.handle));
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => true,
            WAIT_OBJECT_0 => false,
            other => panic!("task process wait {other}"),
        }
    }
    fn exited(&self) {
        assert_eq!(
            unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 30_000) },
            WAIT_OBJECT_0
        );
        assert!(!self.alive());
    }
}

#[test]
fn independent_c41_fresh_once_authorization_send_and_natural_runtime_exit_retains_helper() {
    with_runtime("once", "--once", true, 1, |n, owner, accepted| {
        let permit = permit(n, owner);
        assert!(snapshot(n).authorized);
        assert_eq!(auth_events(n), 1);
        assert_eq!(launches(n), 0, "authorization is not a send");
        assert!(
            owner
                .authorize(&mut n.lab.api, &n.lab.caller)
                .unwrap()
                .is_none()
        );
        owner.send(&n.lab.api, &n.lab.caller, permit).unwrap();
        let runtime = TaskProcess::open(
            &n.marker.parent().unwrap().join("runtime.pid"),
            accepted.ready(),
        );
        assert_eq!(launches(n), 1);
        std::fs::write(
            n.marker.parent().unwrap().join("release-parent"),
            b"natural-exit\n",
        )
        .unwrap();
        runtime.exited();
        drop(runtime);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if native_fact(accepted.ready()) == (true, 1, true) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "exited Runtime references did not settle to helper-only custody"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(credential::vacant(n.lab.api.store.database_path(), &n.nonce).is_err());
        assert!(!snapshot(n).closed);
        assert!(
            n.lab
                .api
                .store
                .authorize_agent_launch(&n.lab.root, &n.nonce)
                .is_err()
        );
        historical(n);
        quarantine(n); // Known send won before the real owner fence.
        assert!(snapshot(n).authorized);
        assert_eq!(launches(n), 1);
        historical(n);
    });
    with_runtime("instant-once", "--once", true, 1, |n, owner, accepted| {
        let base = n.marker.parent().unwrap();
        std::fs::write(base.join("release-parent"), b"instant-natural-return\n").unwrap();
        let permission = permit(n, owner);
        owner.send(&n.lab.api, &n.lab.caller, permission).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if n.marker
                .parent()
                .unwrap()
                .join("runtime-returning")
                .is_file()
                && native_fact(accepted.ready()) == (true, 1, true)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "instant Runtime did not return while helper retained custody"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(launches(n), 1);
        assert!(snapshot(n).authorized && !snapshot(n).closed);
        assert!(credential::vacant(n.lab.api.store.database_path(), &n.nonce).is_err());
    });
}

#[test]
fn independent_c41_authorize_requires_owned_scope_and_current_authority() {
    for kind in [
        "missing-owned",
        "scope",
        "live",
        "lock",
        "context",
        "caller",
    ] {
        with_runtime(kind, "--once", kind != "missing-owned", 0, |n, owner, _| {
            let before = table_snapshot(&n.lab.api.store.connection);
            let mut caller = Caller {
                installation: n.lab.caller.installation.clone(),
                principal: n.lab.caller.principal.clone(),
                session: n.lab.caller.session.clone(),
            };
            let mut held_lock = None;
            let mut held_context = None;
            match kind {
                "scope" => owner.seal_scope_for_test().unwrap(),
                "live" => n.lab.authority.live.store(false, Ordering::Release),
                "lock" => held_lock = n.lab.authority.lock.lock().unwrap().take(),
                "context" => {
                    held_context = n.lab.api.store.integration_context.lock().unwrap().take()
                }
                "caller" => caller.session = format!("session_{}", uuid::Uuid::new_v4().simple()),
                "missing-owned" => {}
                _ => unreachable!(),
            }
            let refused = owner.authorize(&mut n.lab.api, &caller).is_err();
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
            assert_eq!(table_snapshot(&n.lab.api.store.connection), before);
            assert!(!snapshot(n).authorized);
            assert_eq!(auth_events(n), 0);
            assert!(
                owner
                    .authorize(&mut n.lab.api, &n.lab.caller)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(launches(n), 0);
        });
    }
}

#[test]
fn independent_c41_simulated_lost_authorize_commit_observation_never_reissues() {
    with_runtime("lost-authorize", "--once", true, 0, |n, owner, _| {
        journal::lose_plain_authorize_observation();
        assert!(matches!(
            owner.authorize(&mut n.lab.api, &n.lab.caller),
            Err(crate::Error::Storage)
        ));
        assert!(snapshot(n).authorized);
        assert_eq!(auth_events(n), 1);
        assert!(
            owner
                .authorize(&mut n.lab.api, &n.lab.caller)
                .unwrap()
                .is_none()
        );
        assert!(
            n.lab
                .api
                .store
                .authorize_agent_launch(&n.lab.root, &n.nonce)
                .is_err()
        );
        assert_eq!(launches(n), 0);
        quarantine(n);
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
        historical(n);
    });
}

#[test]
fn independent_c41_simulated_lost_sending_commit_observation_never_sends() {
    with_runtime("lost-sending", "--once", true, 0, |n, owner, _| {
        let permit = permit(n, owner);
        journal::lose_plain_sending_observation();
        assert!(matches!(
            owner.send(&n.lab.api, &n.lab.caller, permit),
            Err(crate::Error::Storage)
        ));
        assert!(snapshot(n).authorized);
        assert_eq!(auth_events(n), 1);
        assert!(
            owner
                .authorize(&mut n.lab.api, &n.lab.caller)
                .unwrap()
                .is_none()
        );
        assert_eq!(launches(n), 0);
        quarantine(n);
        historical(n);
    });
}

#[test]
fn independent_c41_fence_before_final_send_consumes_permission_without_runtime() {
    with_runtime("cancel-wins", "--once", true, 0, |n, owner, _| {
        let permit = permit(n, owner);
        quarantine(n); // Complete the actual public owner fence before send.
        assert!(owner.send(&n.lab.api, &n.lab.caller, permit).is_err());
        assert!(snapshot(n).authorized);
        assert!(
            owner
                .authorize(&mut n.lab.api, &n.lab.caller)
                .unwrap()
                .is_none()
        );
        assert_eq!(launches(n), 0);
        historical(n);
    });
    with_runtime("scope-wins", "--once", true, 0, |n, owner, _| {
        let permission = permit(n, owner);
        owner.seal_scope_for_test().unwrap();
        // Keep DB caller/Authority live: this exercises the final short Scope
        // mark itself rather than merely failing the earlier controller check.
        assert!(owner.send(&n.lab.api, &n.lab.caller, permission).is_err());
        assert!(snapshot(n).authorized);
        assert_eq!(auth_events(n), 1);
        assert_eq!(launches(n), 0);
        assert!(
            owner
                .authorize(&mut n.lab.api, &n.lab.caller)
                .unwrap()
                .is_none()
        );
        historical(n);
    });
}

#[test]
fn independent_c41_foreign_owner_permission_cannot_send_or_be_reconstructed() {
    let mut a = runtime_case("foreign-a", "--once");
    let mut b = runtime_case("foreign-b", "--once");
    let oa = owner(&mut a);
    let ob = owner(&mut b);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _aa = oa.start(&a.lab.api, &a.lab.caller).unwrap();
        let _ab = ob.start(&b.lab.api, &b.lab.caller).unwrap();
        oa.record_owned(&mut a.lab.api).unwrap();
        ob.record_owned(&mut b.lab.api).unwrap();
        let permission = permit(&mut a, &oa);
        assert!(ob.send(&b.lab.api, &b.lab.caller, permission).is_err());
        assert!(
            oa.authorize(&mut a.lab.api, &a.lab.caller)
                .unwrap()
                .is_none()
        );
        let permission = permit(&mut b, &ob);
        assert!(ob.send(&b.lab.api, &b.lab.caller, permission).is_err());
        assert_eq!(launches(&a), 0);
        assert_eq!(launches(&b), 0);
        assert_eq!(auth_events(&a), 1);
        assert_eq!(auth_events(&b), 1);
    }));
    let ca = retire(&oa, &mut a.lab.api);
    let cb = retire(&ob, &mut b.lab.api);
    eprintln!("C41_FINALLY_RETIRE_OK={}", ca.is_ok());
    eprintln!("C41_FINALLY_RETIRE_OK={}", cb.is_ok());
    if let Err(panic) = result {
        resume_unwind(panic);
    }
    ca.unwrap();
    cb.unwrap();
    assert!(snapshot(&a).closed && snapshot(&b).closed);
    assert_eq!(launches(&a), 0);
    assert_eq!(launches(&b), 0);
    historical(&a);
    historical(&b);
}

#[test]
fn independent_c41_natural_parent_exit_then_control_eof_reaps_real_descendant() {
    with_runtime("descendant-eof", "--tree", true, 1, |n, owner, accepted| {
        let permission = permit(n, owner);
        owner.send(&n.lab.api, &n.lab.caller, permission).unwrap();
        let base = n.marker.parent().unwrap();
        let runtime = TaskProcess::open(&base.join("runtime.pid"), accepted.ready());
        let descendant = TaskProcess::open(&base.join("descendant.pid"), accepted.ready());
        let helper = TaskProcess::from_pid(accepted.ready().native.pid, accepted.ready());
        assert_eq!(
            wait_pid(&base.join("spawned-child.pid")),
            wait_pid(&base.join("descendant.pid"))
        );
        assert_eq!(launches(n), 1);
        std::fs::write(base.join("release-parent"), b"natural-exit\n").unwrap();
        runtime.exited();
        drop(runtime);
        assert!(
            descendant.alive(),
            "descendant did not self-expire before retirement"
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let fact = native_fact(accepted.ready());
            // ActiveProcesses counts Job associations, not proven live processes.
            if fact.0 && fact.1 > 0 && fact.2 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "pre-EOF custody unavailable: last (helper_alive, association_count, helper_member)={fact:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(helper.alive());
        assert!(descendant.alive());
        assert!(credential::vacant(n.lab.api.store.database_path(), &n.nonce).is_err());
        assert!(snapshot(n).authorized && !snapshot(n).closed);
        owner.disconnect_for_test().unwrap();
        // The controller still retains its original Job. EOF alone must now
        // make the helper explicitly terminate the whole original tree.
        descendant.exited();
        helper.exited();
        drop(descendant);
        drop(helper);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let fact = native_fact(accepted.ready());
            if !fact.0 && fact.1 == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "EOF did not retire the real original tree"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(snapshot(n).authorized && !snapshot(n).closed);
        historical(n);
    });
}

#[test]
fn independent_c41_old_foreign_and_bad_hash_authorization_frames_never_run_runtime() {
    for kind in ["old-protocol", "foreign-purpose", "bad-hash"] {
        with_runtime(kind, "--once", true, 0, |n, owner, accepted| {
            let mut payload = n
                .lab
                .api
                .plain_request_metadata(&n.lab.caller, &n.lab.operation, &n.lab.node, &n.nonce)
                .unwrap()
                .wire_metadata()
                .clone();
            let mut value = serde_json::to_value(&payload).unwrap();
            // The negative-only seam itself must reject a valid matching grant;
            // it cannot become a test-created bypass of the real authorization.
            assert!(owner.write_invalid_frame_for_test(&value).is_err());
            assert_eq!(native_fact(accepted.ready()), (true, 1, true));
            match kind {
                "old-protocol" => value["protocol"] = json!(crate::agent_process::PROTOCOL),
                "foreign-purpose" => {
                    payload.origin.controller_epoch = 2;
                    payload.request_hash = payload.fingerprint().unwrap();
                    value = serde_json::to_value(&payload).unwrap();
                    plain_protocol::PlainAuthorization::parse(&serde_json::to_vec(&value).unwrap())
                        .unwrap();
                }
                "bad-hash" => value["request_hash"] = json!("0".repeat(64)),
                _ => unreachable!(),
            }
            owner.write_invalid_frame_for_test(&value).unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let fact = native_fact(accepted.ready());
                if !fact.0 && fact.1 == 0 {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "invalid authorization did not revoke helper"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(launches(n), 0);
            assert!(!snapshot(n).authorized && !snapshot(n).closed);
            assert_eq!(auth_events(n), 0);
        });
    }
}
