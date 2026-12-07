//! Independent C4.0 native-object tests, mounted below windows_control.
//! A privileged task-only raw controller, not DB Started/Owner/Closed evidence.
//! Real Owner/typed cleanup remains covered by the separate C3 eight regressions.
use super::*;
use crate::agent_process::{credential, plain_protocol};
use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

struct NativeJob {
    _root: PathBuf,
    control: Control,
    credential: credential::Guard,
    origin: LaunchOrigin,
    child: Child,
    checked: Option<CheckedPlainReady>,
}
impl NativeJob {
    fn new(label: &str) -> Self {
        let directory = tempfile::Builder::new()
            .prefix(&format!("acpflow-c4-original-job-{label}-"))
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(directory.path()).unwrap();
        let _retained = directory.keep();
        eprintln!("C4_JOB_TASK_ROOT={}", root.display());
        let database = root.join("task-empty.db");
        File::create(&database).unwrap();
        let nonce = uuid::Uuid::new_v4().to_string();
        let control = Control::new(&nonce).unwrap();
        let credential = credential::create(&database, &nonce).unwrap();
        let mut origin = control.prepare(&credential.file).unwrap();
        // Closed valid metadata for the private native primitive, not a Store
        // admission, known-commit Started receipt or business authorization.
        origin.0.purpose = Some(
            plain_protocol::PlainOriginBinding::parse(
                &serde_json::to_vec(&serde_json::json!({
                    "v":1,"purpose":"plain-agent-custody/v1",
                    "operation_id":format!("op_{}",uuid::Uuid::new_v4().simple()),
                    "root_flow_id":"original_job_root","birth_flow_id":"original_job_root",
                    "physical_node_id":"original_job_root:worker","attempt":1,"controller_epoch":1,
                    "descriptor_hash":"a".repeat(64),"definition_hash":"b".repeat(64)
                }))
                .unwrap(),
            )
            .unwrap(),
        );
        let launcher = PathBuf::from(
            std::env::var_os("M3_WIN_NORMAL_LAUNCHER")
                .expect("executor-frozen current helper is required"),
        );
        let launcher = dunce::canonicalize(launcher).unwrap();
        assert!(launcher.is_absolute() && launcher.is_file());
        let child = Command::new(launcher)
            .args([
                "--plain",
                "--nonce",
                &nonce,
                "--parent",
                &std::process::id().to_string(),
            ])
            .current_dir(&root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(credential.file.try_clone().unwrap()))
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        Self {
            _root: root,
            control,
            credential,
            origin,
            child,
            checked: None,
        }
    }
    fn accept(&mut self) {
        let checked = self
            .control
            .accept_plain(self.child.id(), &self.credential.file, &self.origin)
            .unwrap();
        assert_eq!(checked.ready.native.pid, self.child.id());
        assert_eq!(checked.ready.nonce, self.origin.0.nonce);
        assert_eq!(
            checked.ready.purpose,
            self.origin.0.purpose.clone().unwrap()
        );
        assert!(!checked.tree_empty().unwrap());
        self.checked = Some(checked);
    }
    fn proof(&self) -> &CheckedPlainReady {
        self.checked.as_ref().unwrap()
    }
    fn wait_exact_child(&mut self) {
        assert_eq!(
            unsafe { WaitForSingleObject(self.child.as_raw_handle(), 30_000) },
            WAIT_OBJECT_0
        );
        assert!(self.child.try_wait().unwrap().is_some());
    }
    fn same_name_collision_is_existing(&self) {
        let name = wide(&format!("Global\\acpflow-agent-{}", self.origin.0.nonce));
        let collision = crate::vault::private_file::with_owner_security(GENERIC_ALL, |security| {
            unsafe {
                SetLastError(0);
            }
            let raw = unsafe { CreateJobObjectW(security, name.as_ptr()) };
            if raw.is_null() {
                return Err(Error::Storage);
            }
            let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
            let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
            Ok((handle, existed))
        })
        .unwrap();
        assert!(
            collision.1,
            "a retained original Job name must not create a replacement"
        );
        assert_eq!(
            job_empty(&collision.0).unwrap(),
            self.proof().tree_empty().unwrap()
        );
        // The extra handle is a query witness for this assertion only. It is
        // never used as terminate authority and is dropped before retirement.
    }
}
impl Drop for NativeJob {
    fn drop(&mut self) {
        let _ = self.control.revoke();
        if let Some(checked) = &self.checked {
            let _ = checked.terminate_tree();
        }
        // Exact Child handle only, including partial Ready failures. No PID,
        // name enumeration or reopened foreign Job is ever kill authority.
        let _ = self.child.kill();
        let waited = unsafe { WaitForSingleObject(self.child.as_raw_handle(), 30_000) };
        let observed = self.child.try_wait().ok().flatten().is_some();
        eprintln!(
            "C4_JOB_FINALLY_JOINED={}",
            waited == WAIT_OBJECT_0 && observed
        );
        if !std::thread::panicking() {
            assert_eq!(waited, WAIT_OBJECT_0);
            assert!(observed);
        }
    }
}

#[test]
fn independent_c4_original_job_noninheritable_and_retained_after_helper_eof() {
    let mut native = NativeJob::new("retention");
    native.accept();
    let mut flags = 0;
    assert_ne!(
        unsafe { GetHandleInformation(native.proof().job.as_raw_handle(), &mut flags) },
        0
    );
    assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
    native.same_name_collision_is_existing();
    native.control.revoke().unwrap();
    native.wait_exact_child();
    // The helper's last *own* handle closed. The actual controller witness now
    // keeps the empty original object alive; a fresh named object is refused.
    assert!(native.proof().tree_empty().unwrap());
    native.same_name_collision_is_existing();
    assert!(named_job(&native.origin.0.nonce).unwrap().is_some());
    native.proof().terminate_tree().unwrap();
}

#[test]
fn independent_c4_terminate_original_job_does_not_terminate_foreign_job() {
    let mut original = NativeJob::new("original");
    original.accept();
    let mut foreign = NativeJob::new("foreign");
    foreign.accept();
    assert_ne!(original.origin.0.nonce, foreign.origin.0.nonce);
    original.same_name_collision_is_existing();
    original.proof().terminate_tree().unwrap();
    original.wait_exact_child();
    assert!(original.proof().tree_empty().unwrap());
    assert!(!foreign.proof().tree_empty().unwrap());
    assert!(foreign.child.try_wait().unwrap().is_none());
    foreign.proof().terminate_tree().unwrap();
    foreign.wait_exact_child();
    assert!(foreign.proof().tree_empty().unwrap());
}

#[test]
fn independent_c4_foreign_peer_refused_without_terminating_foreign_job() {
    let mut wrong = NativeJob::new("wrong-peer");
    let mut foreign = NativeJob::new("peer-foreign");
    foreign.accept();
    assert!(matches!(
        wrong
            .control
            .accept_plain(foreign.child.id(), &wrong.credential.file, &wrong.origin),
        Err(Error::Corrupt)
    ));
    assert!(wrong.checked.is_none());
    assert!(!foreign.proof().tree_empty().unwrap());
    assert!(foreign.child.try_wait().unwrap().is_none());
    drop(wrong);
    assert!(!foreign.proof().tree_empty().unwrap());
    assert!(foreign.child.try_wait().unwrap().is_none());
}
