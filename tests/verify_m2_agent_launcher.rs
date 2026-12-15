//! Independent Windows transport/containment checks, using public fake values.
#![cfg(windows)]
use acpflow::{
    Error,
    agent_process::{self, Authorization, Container, Control, Credential, PROTOCOL, Ready},
    definition::Runtime,
    vault::private_file::PrivateFile,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    Storage::FileSystem::*,
    System::{Console::*, JobObjects::*, Pipes::*, Threading::*},
};

const TOKEN: &str = "ACP_NATIVE_TOKEN";
const VALUE: &str = "public-injected-native-value";
const OTHER: &str = "public-nontarget-inherited-value";
const REVISION: &str = "958a2be4-43c5-4b27-a420-d8c140492701";
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
fn marker(path: &Path, value: &impl serde::Serialize) {
    let temp = path.with_extension(format!("pending-{}", std::process::id()));
    std::fs::write(&temp, serde_json::to_vec(value).unwrap()).unwrap();
    std::fs::rename(temp, path).unwrap();
}
fn wait_json(path: &Path) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(bytes) = std::fs::read(path) {
            return serde_json::from_slice(&bytes).unwrap();
        }
        assert!(Instant::now() < deadline, "native marker was not reached");
        std::thread::yield_now();
    }
}
fn process(pid: u32) -> OwnedHandle {
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    assert!(!raw.is_null());
    unsafe { OwnedHandle::from_raw_handle(raw) }
}
fn birth(handle: HANDLE) -> String {
    let mut created: FILETIME = unsafe { std::mem::zeroed() };
    let (mut exit, mut kernel, mut user) = (created, created, created);
    assert_ne!(
        unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) },
        0
    );
    format!(
        "windows:{}",
        ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64
    )
}
fn fid(handle: HANDLE) -> Credential {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    assert_ne!(unsafe { GetFileInformationByHandle(handle, &mut info) }, 0);
    Credential::Windows {
        volume: info.dwVolumeSerialNumber,
        index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
    }
}
fn job(name: &str) -> OwnedHandle {
    // JOB_OBJECT_QUERY and READ_CONTROL; this binding omits the query constant.
    let raw = unsafe { OpenJobObjectW(0x0004 | 0x0002_0000, 0, wide(name).as_ptr()) };
    assert!(!raw.is_null());
    unsafe { OwnedHandle::from_raw_handle(raw) }
}
fn active(handle: HANDLE) -> u32 {
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    assert_ne!(
        unsafe {
            QueryInformationJobObject(
                handle,
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of_val(&info) as u32,
                ptr::null_mut(),
            )
        },
        0
    );
    info.ActiveProcesses
}
fn wait_dead(handle: HANDLE) {
    assert_eq!(
        unsafe { WaitForSingleObject(handle, 30_000) },
        WAIT_OBJECT_0,
        "native process remained live"
    );
}
fn wait_job(ready: &Ready) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !agent_process::confirm_exit(ready).unwrap() {
        assert!(Instant::now() < deadline, "job did not become empty");
        std::thread::yield_now();
    }
}
fn owner_only(handle: HANDLE) {
    let mut token = ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut needed = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    let mut user = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        },
        0
    );
    let sid = unsafe { (*(user.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    needed = 0;
    unsafe {
        GetKernelObjectSecurity(
            handle,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let sd = buffer.as_mut_ptr().cast();
    assert_ne!(
        unsafe {
            GetKernelObjectSecurity(
                handle,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                sd,
                needed,
                &mut needed,
            )
        },
        0
    );
    let (mut owner, mut acl) = (ptr::null_mut(), ptr::null_mut());
    let (mut defaulted, mut present, mut revision, mut flags) = (0, 0, 0, 0);
    assert_ne!(
        unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) },
        0
    );
    assert_ne!(unsafe { EqualSid(owner, sid) }, 0);
    assert_ne!(
        unsafe { GetSecurityDescriptorControl(sd, &mut flags, &mut revision) },
        0
    );
    assert_ne!(flags & SE_DACL_PROTECTED, 0);
    assert_ne!(
        unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) },
        0
    );
    assert_ne!(present, 0);
    assert!(!acl.is_null());
    assert_eq!(unsafe { (*acl).AceCount }, 1);
    let mut ace = ptr::null_mut();
    assert_ne!(unsafe { GetAce(acl, 0, &mut ace) }, 0);
    let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
    assert_eq!(ace.Header.AceType, 0);
    assert_eq!(ace.Header.AceFlags, 0);
    assert_ne!(
        unsafe { EqualSid((&ace.SidStart as *const u32).cast_mut().cast(), sid) },
        0
    );
}
struct OwnedChild(Option<Child>);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
impl OwnedChild {
    fn child(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }
    fn kill_wait(&mut self) {
        let mut child = self.0.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
    }
}
struct Fixture {
    credential: File,
    root: Option<tempfile::TempDir>,
    nonce: String,
    credential_path: PathBuf,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(root) = self.root.take()
        {
            eprintln!(
                "independent native fixture retained: {}",
                root.keep().display()
            );
        }
    }
}
impl Fixture {
    fn new() -> Self {
        let canonical = std::env::temp_dir().canonicalize().unwrap();
        let root = tempfile::Builder::new()
            .prefix("native launch space ")
            .tempdir_in(dunce::simplified(&canonical))
            .unwrap();
        let private = root.path().join("private");
        PrivateFile::create_directory(&private).unwrap();
        let path = private.join("credential");
        let cap = PrivateFile::new(&path).unwrap();
        let guard = cap.lock().unwrap();
        cap.write(&[], false, &guard).unwrap();
        drop(guard);
        let credential = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        Self {
            credential,
            root: Some(root),
            nonce: uuid::Uuid::new_v4().to_string(),
            credential_path: path,
        }
    }
    fn root(&self) -> &Path {
        self.root.as_ref().unwrap().path()
    }
    fn authorization(&self, cmd: bool) -> Authorization {
        authorization(self.root(), &self.nonce, cmd)
    }
    fn launch(&self, role: &str) -> OwnedChild {
        let mut command = broker_command(
            self.root(),
            &self.nonce,
            std::process::id(),
            &self.credential,
            role,
        );
        OwnedChild(Some(command.spawn().unwrap()))
    }
    fn ready(&self, control: &mut Control, broker: &mut OwnedChild) -> Ready {
        control
            .accept(broker.child().id(), &self.credential)
            .unwrap()
    }
}
fn broker_command(root: &Path, nonce: &str, parent: u32, credential: &File, role: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-agent-launcher"));
    command
        .args(["--nonce", nonce, "--parent", &parent.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::from(credential.try_clone().unwrap()))
        .env("ACP_NATIVE_ROOT", root)
        .env("ACP_NATIVE_TEST_BINARY", std::env::current_exe().unwrap())
        .env("ACP_NATIVE_ROLE", role)
        .env(TOKEN, "public-ambient-native-value")
        .env("ACP_NATIVE_OTHER", OTHER);
    command
}
fn authorization(root: &Path, nonce: &str, cmd: bool) -> Authorization {
    let (command, args) = if cmd {
        let script = root.join("agent wrapper.cmd");
        std::fs::write(&script,"@echo off\r\nif not \"%~1\"==\"public argument with spaces\" exit /b 22\r\n\"%ACP_NATIVE_TEST_BINARY%\" --exact independent_private_agent_actor --ignored --nocapture --test-threads=1\r\n").unwrap();
        (
            script.to_string_lossy().into_owned(),
            vec!["public argument with spaces".into()],
        )
    } else {
        (
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            vec![
                "--exact".into(),
                "independent_private_agent_actor".into(),
                "--ignored".into(),
                "--nocapture".into(),
                "--test-threads=1".into(),
            ],
        )
    };
    Authorization {
        protocol: PROTOCOL.into(),
        nonce: nonce.into(),
        runtime: Runtime {
            command,
            args,
            idle_ttl: "5m".into(),
            secret_env_allowlist: vec![TOKEN.into()],
        },
        workspace: root.into(),
        references: BTreeMap::from([(TOKEN.into(), REVISION.into())]),
        values: BTreeMap::from([(TOKEN.into(), VALUE.into())]),
    }
}
fn checked_tree(root: &Path, job: HANDLE) -> Vec<OwnedHandle> {
    let mut handles = Vec::new();
    for name in ["agent.json", "descendant.json"] {
        let info = wait_json(&root.join(name));
        assert_eq!(info["value_matches"], true);
        assert_eq!(info["other_matches"], true);
        let handle = process(info["pid"].as_u64().unwrap() as u32);
        assert_eq!(birth(handle.as_raw_handle()), info["creation"]);
        let mut member = 0;
        assert_ne!(
            unsafe { IsProcessInJob(handle.as_raw_handle(), job, &mut member) },
            0
        );
        assert_ne!(member, 0);
        handles.push(handle);
    }
    handles
}

#[test]
fn independent_invalid_ready_evidence_cannot_confirm_exit() {
    let case = Fixture::new();
    let mut control = Control::new(&case.nonce).unwrap();
    let mut broker = case.launch("tree");
    let ready = case.ready(&mut control, &mut broker);
    control.revoke().unwrap();
    wait_dead(broker.child().as_raw_handle());
    wait_job(&ready);
    assert!(agent_process::confirm_exit(&ready).unwrap());
    let mut no_pid = ready.clone();
    no_pid.pid = 0;
    let mut wrong_credential = ready.clone();
    wrong_credential.credential = Credential::Unix {
        device: 1,
        inode: 1,
    };
    let mut no_birth = ready;
    no_birth.creation = "windows:not-a-number".into();
    let observed = [
        ("pid-zero", no_pid),
        ("malformed-birth", no_birth),
        ("wrong-credential-tag", wrong_credential),
    ]
    .map(|(name, evidence)| {
        let result = agent_process::confirm_exit(&evidence);
        let rejected = matches!(&result, Err(Error::Corrupt));
        (name, format!("{result:?}"), rejected)
    });
    assert!(
        observed.iter().all(|(_, _, rejected)| *rejected),
        "invalid native evidence was accepted: {observed:?}"
    );
}

#[test]
fn independent_frames_and_authorization_validation_fail_closed() {
    for size in [0u32, 8 * 1024 * 1024 + 1] {
        let mut bytes = std::io::Cursor::new(size.to_le_bytes());
        assert!(matches!(
            agent_process::read_frame::<Value>(&mut bytes),
            Err(Error::Corrupt)
        ));
        assert_eq!(bytes.position(), 4);
    }
    assert!(
        agent_process::read_frame::<Value>(&mut std::io::Cursor::new([3, 0, 0, 0, b'{'])).is_err()
    );
    let mut destination = Vec::new();
    assert!(matches!(
        agent_process::write_frame(&mut destination, &"x".repeat(8 * 1024 * 1024)),
        Err(Error::Corrupt)
    ));
    assert!(destination.is_empty());
    let case = Fixture::new();
    for kind in 0..7 {
        let mut auth = case.authorization(false);
        match kind {
            0 => auth.protocol = "other".into(),
            1 => auth.nonce = uuid::Uuid::new_v4().to_string(),
            2 => {
                auth.references.clear();
            }
            3 => {
                auth.references.insert(TOKEN.into(), "not-a-uuid".into());
            }
            4 => {
                auth.values.insert(TOKEN.into(), "short".into());
            }
            5 => {
                auth.values.insert(TOKEN.into(), "nul\0public-value".into());
            }
            6 => auth.runtime.secret_env_allowlist.clear(),
            _ => unreachable!(),
        };
        assert!(auth.validate(&case.nonce).is_err());
    }
    for name in [
        "PATH",
        "SHELL",
        "PWD",
        "USERNAME",
        "LD_PRELOAD",
        "PYTHONSTARTUP",
        "NODE_EXTRA_CA_CERTS",
    ] {
        let mut auth = case.authorization(false);
        auth.runtime.secret_env_allowlist = vec![name.into()];
        auth.references = BTreeMap::from([(name.into(), REVISION.into())]);
        auth.values = BTreeMap::from([(name.into(), VALUE.into())]);
        assert!(auth.validate(&case.nonce).is_err());
    }
}

#[test]
fn independent_gate_owner_acl_env_cmd_and_normal_subtree_exit() {
    for cmd in [false, true] {
        let case = Fixture::new();
        let mut control = Control::new(&case.nonce).unwrap();
        assert!(matches!(
            control.authorize(&case.authorization(cmd)),
            Err(Error::Transition)
        ));
        let mut broker = case.launch("tree");
        let ready = case.ready(&mut control, &mut broker);
        let Container::WindowsJob { name } = &ready.container else {
            panic!("wrong container")
        };
        let job = job(name);
        owner_only(job.as_raw_handle());
        assert_eq!(active(job.as_raw_handle()), 1);
        assert!(!case.root().join("agent.json").exists());
        assert!(!agent_process::confirm_exit(&ready).unwrap());
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        assert_ne!(
            unsafe {
                QueryInformationJobObject(
                    job.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of_val(&limits) as u32,
                    ptr::null_mut(),
                )
            },
            0
        );
        assert_ne!(
            limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            0
        );
        assert_eq!(
            limits.BasicLimitInformation.LimitFlags
                & (JOB_OBJECT_LIMIT_PROCESS_MEMORY
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                    | JOB_OBJECT_LIMIT_BREAKAWAY_OK
                    | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK),
            0
        );
        let mut invalid = case.authorization(cmd);
        invalid
            .values
            .insert(TOKEN.into(), "nul\0public-value".into());
        assert!(control.authorize(&invalid).is_err());
        assert_eq!(active(job.as_raw_handle()), 1);
        assert!(!case.root().join("agent.json").exists());
        control.authorize(&case.authorization(cmd)).unwrap();
        assert!(matches!(
            control.authorize(&case.authorization(cmd)),
            Err(Error::Transition)
        ));
        let children = checked_tree(case.root(), job.as_raw_handle());
        assert!(active(job.as_raw_handle()) >= 3);
        assert_eq!(case.credential.metadata().unwrap().len(), 0);
        broker
            .child()
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"q")
            .unwrap();
        wait_dead(broker.child().as_raw_handle());
        wait_job(&ready);
        for child in children {
            wait_dead(child.as_raw_handle());
        }
        assert_eq!(active(job.as_raw_handle()), 0);
    }
}

#[test]
fn independent_revoke_and_drop_before_and_after_authorization() {
    for mode in ["before", "revoke", "drop"] {
        let case = Fixture::new();
        let mut control = Control::new(&case.nonce).unwrap();
        let mut broker = case.launch("tree");
        let ready = case.ready(&mut control, &mut broker);
        let children = if mode != "before" {
            control.authorize(&case.authorization(false)).unwrap();
            let Container::WindowsJob { name } = &ready.container else {
                unreachable!()
            };
            checked_tree(case.root(), job(name).as_raw_handle())
        } else {
            Vec::new()
        };
        if mode == "drop" {
            drop(control);
        } else {
            control.revoke().unwrap();
            control.revoke().unwrap();
            drop(control);
        }
        wait_dead(broker.child().as_raw_handle());
        wait_job(&ready);
        for child in children {
            wait_dead(child.as_raw_handle());
        }
        if mode == "before" {
            assert!(!case.root().join("agent.json").exists());
        }
    }
}

#[test]
fn independent_wrong_pid_credential_and_nonmember_ready_are_rejected() {
    let endpoint = Fixture::new();
    let control = Control::new(&endpoint.nonce).unwrap();
    assert!(Control::new(&endpoint.nonce).is_err());
    let pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("\\\\.\\pipe\\acpflow-agent-{}", endpoint.nonce))
        .unwrap();
    owner_only(pipe.as_raw_handle());
    drop(pipe);
    control.revoke().unwrap();
    for wrong_pid in [true, false] {
        let case = Fixture::new();
        let mut control = Control::new(&case.nonce).unwrap();
        assert!(Control::new(&case.nonce).is_err());
        let mut broker = case.launch("tree");
        let other_path = case.root().join("other-empty");
        std::fs::write(&other_path, []).unwrap();
        let other = File::open(other_path).unwrap();
        let result = if wrong_pid {
            control.accept(std::process::id(), &case.credential)
        } else {
            control.accept(broker.child().id(), &other)
        };
        assert!(matches!(result, Err(Error::Corrupt)));
        control.revoke().unwrap();
        wait_dead(broker.child().as_raw_handle());
        assert!(!case.root().join("agent.json").exists());
    }
    let case = Fixture::new();
    let mut control = Control::new(&case.nonce).unwrap();
    let raw = unsafe {
        CreateJobObjectW(
            ptr::null(),
            wide(&format!("Global\\acpflow-agent-{}", case.nonce)).as_ptr(),
        )
    };
    assert!(!raw.is_null());
    let _job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut fake = Command::new(std::env::current_exe().unwrap());
    fake.args([
        "--exact",
        "independent_private_impostor_actor",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("ACP_NATIVE_NONCE", &case.nonce)
    .stdout(Stdio::null())
    .stderr(Stdio::from(case.credential.try_clone().unwrap()));
    let mut fake = OwnedChild(Some(fake.spawn().unwrap()));
    assert!(matches!(
        control.accept(fake.child().id(), &case.credential),
        Err(Error::Corrupt)
    ));
    control.revoke().unwrap();
    wait_dead(fake.child().as_raw_handle());
    assert!(!case.root().join("agent.json").exists());
}

#[test]
fn independent_extra_control_byte_revokes_running_tree() {
    let case = Fixture::new();
    let path = wide(&format!("\\\\.\\pipe\\acpflow-agent-{}", case.nonce));
    let raw = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            ptr::null(),
        )
    };
    assert_ne!(raw, INVALID_HANDLE_VALUE);
    let mut pipe = unsafe { File::from_raw_handle(raw) };
    let mut broker = case.launch("tree");
    let connected = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), ptr::null_mut()) };
    assert!(connected != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED);
    let ready: Ready = agent_process::read_frame(&mut pipe).unwrap();
    assert_eq!(ready.pid, broker.child().id());
    assert_eq!(ready.credential, fid(case.credential.as_raw_handle()));
    agent_process::write_frame(&mut pipe, &case.authorization(false)).unwrap();
    let Container::WindowsJob { name } = &ready.container else {
        unreachable!()
    };
    let children = checked_tree(case.root(), job(name).as_raw_handle());
    pipe.write_all(&[17]).unwrap();
    wait_dead(broker.child().as_raw_handle());
    wait_job(&ready);
    for child in children {
        wait_dead(child.as_raw_handle());
    }
}

#[test]
fn independent_controller_hard_kill_and_readonly_unknown_job_confirmation() {
    let case = Fixture::new();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "independent_private_controller_actor",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ACP_NATIVE_ROOT", case.root())
        .env("ACP_NATIVE_NONCE", &case.nonce)
        .env("ACP_NATIVE_CREDENTIAL", &case.credential_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut controller = OwnedChild(Some(command.spawn().unwrap()));
    let value = wait_json(&case.root().join("controller.json"));
    let ready: Ready = serde_json::from_value(value).unwrap();
    let Container::WindowsJob { name } = &ready.container else {
        unreachable!()
    };
    let children = checked_tree(case.root(), job(name).as_raw_handle());
    let broker = process(ready.pid);
    controller.kill_wait();
    wait_dead(broker.as_raw_handle());
    wait_job(&ready);
    for child in children {
        wait_dead(child.as_raw_handle());
    }
    drop(broker);
    unsafe { SetLastError(0) };
    let raw = unsafe { CreateJobObjectW(ptr::null(), wide(name).as_ptr()) };
    assert!(!raw.is_null());
    assert_ne!(unsafe { GetLastError() }, ERROR_ALREADY_EXISTS);
    let replacement = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut unrelated = Command::new(std::env::current_exe().unwrap());
    unrelated
        .args([
            "--exact",
            "independent_private_agent_actor",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ACP_NATIVE_ROOT", case.root())
        .env("ACP_NATIVE_ROLE", "loner")
        .env(TOKEN, VALUE)
        .env("ACP_NATIVE_OTHER", OTHER)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut unrelated = OwnedChild(Some(unrelated.spawn().unwrap()));
    assert_ne!(
        unsafe {
            AssignProcessToJobObject(
                replacement.as_raw_handle(),
                unrelated.child().as_raw_handle(),
            )
        },
        0
    );
    assert!(!agent_process::confirm_exit(&ready).unwrap());
    assert!(unrelated.child().try_wait().unwrap().is_none());
    assert_eq!(active(replacement.as_raw_handle()), 1);
    unrelated.kill_wait();
    // The process handle can signal before job accounting observes the exit.
    // Establish emptiness through the retained handle before querying by name.
    let deadline = Instant::now() + Duration::from_secs(30);
    while active(replacement.as_raw_handle()) != 0 {
        assert!(Instant::now() < deadline, "replacement job stayed active");
        std::thread::yield_now();
    }
    assert!(agent_process::confirm_exit(&ready).unwrap());
    let mut bad = ready;
    bad.protocol = "other".into();
    assert!(matches!(
        agent_process::confirm_exit(&bad),
        Err(Error::Corrupt)
    ));
}

#[test]
#[ignore = "private native Agent/descendant; explicitly called by parent cases"]
fn independent_private_agent_actor() {
    let root = PathBuf::from(std::env::var_os("ACP_NATIVE_ROOT").unwrap());
    let role = std::env::var("ACP_NATIVE_ROLE").unwrap();
    if role == "tree" {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "independent_private_agent_actor",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("ACP_NATIVE_ROLE", "descendant")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _child = OwnedChild(Some(command.spawn().unwrap()));
        let _ = wait_json(&root.join("descendant.json"));
        marker(
            &root.join("agent.json"),
            &json!({"pid":std::process::id(),"creation":birth(unsafe{GetCurrentProcess()}),"value_matches":std::env::var(TOKEN).ok().as_deref()==Some(VALUE),"other_matches":std::env::var("ACP_NATIVE_OTHER").ok().as_deref()==Some(OTHER)}),
        );
        let _ = writeln!(std::io::stderr(), "public native diagnostic");
        let mut byte = [0];
        if std::io::stdin().read(&mut byte).ok() == Some(1) && byte[0] == b'q' {
            std::mem::forget(_child);
            return;
        }
    } else {
        marker(
            &root.join(if role == "descendant" {
                "descendant.json"
            } else {
                "loner.json"
            }),
            &json!({"pid":std::process::id(),"creation":birth(unsafe{GetCurrentProcess()}),"value_matches":std::env::var(TOKEN).ok().as_deref()==Some(VALUE),"other_matches":std::env::var("ACP_NATIVE_OTHER").ok().as_deref()==Some(OTHER)}),
        );
    }
    loop {
        std::thread::park();
    }
}

#[test]
#[ignore = "private Ready impostor; explicitly called by authentication parent"]
fn independent_private_impostor_actor() {
    let nonce = std::env::var("ACP_NATIVE_NONCE").unwrap();
    let ready = Ready {
        protocol: PROTOCOL.into(),
        nonce: nonce.clone(),
        pid: std::process::id(),
        creation: birth(unsafe { GetCurrentProcess() }),
        container: Container::WindowsJob {
            name: format!("Global\\acpflow-agent-{nonce}"),
        },
        credential: fid(unsafe { GetStdHandle(STD_ERROR_HANDLE) }),
    };
    let mut pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("\\\\.\\pipe\\acpflow-agent-{nonce}"))
        .unwrap();
    agent_process::write_frame(&mut pipe, &ready).unwrap();
    let mut byte = [0u8; 1];
    let _ = pipe.read(&mut byte);
}

#[test]
#[ignore = "private controller; hard-killed by parent without Rust drop"]
fn independent_private_controller_actor() {
    let root = PathBuf::from(std::env::var_os("ACP_NATIVE_ROOT").unwrap());
    let nonce = std::env::var("ACP_NATIVE_NONCE").unwrap();
    let credential = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(std::env::var_os("ACP_NATIVE_CREDENTIAL").unwrap())
        .unwrap();
    let mut control = Control::new(&nonce).unwrap();
    let mut command = broker_command(&root, &nonce, std::process::id(), &credential, "tree");
    let mut broker = OwnedChild(Some(command.spawn().unwrap()));
    let ready = control.accept(broker.child().id(), &credential).unwrap();
    control
        .authorize(&authorization(&root, &nonce, false))
        .unwrap();
    marker(&root.join("controller.json"), &ready);
    loop {
        std::thread::park();
    }
}
