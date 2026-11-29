#![cfg(windows)]
//! Developer native bootstrap checks; independent qualification is separate.
use acpflow::{
    agent_process::{self, Authorization, Control, Ready},
    definition::Runtime,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Case {
    _directory: tempfile::TempDir,
    credential: File,
    control: Control,
    child: OwnedChild,
    ready: Ready,
    lines: mpsc::Receiver<String>,
}
impl Case {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("credential");
        File::create(&path).unwrap().sync_all().unwrap();
        let credential = File::open(path).unwrap();
        let nonce = uuid::Uuid::from_bytes(acpflow::vault::crypto::salt().unwrap()).to_string();
        let mut control = Control::new(&nonce).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-agent-launcher"));
        command
            .args([
                "--nonce",
                &nonce,
                "--parent",
                &std::process::id().to_string(),
            ])
            .env("LAUNCH_TEST_TOKEN", "ambient-fixture-must-be-overridden")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(credential.try_clone().unwrap()))
            .creation_flags(0x08000000);
        let mut child = OwnedChild(command.spawn().unwrap());
        let ready = control.accept(child.0.id(), &credential).unwrap();
        assert!(!agent_process::confirm_exit(&ready).unwrap());
        let (sender, lines) = mpsc::channel();
        let stdout = child.0.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(line) => {
                        let _ = sender.send(line);
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            _directory: directory,
            credential,
            control,
            child,
            ready,
            lines,
        }
    }
    fn payload(&self) -> Authorization {
        Authorization {
            protocol: agent_process::PROTOCOL.into(),
            nonce: self.ready.nonce.clone(),
            runtime: Runtime {
                command: std::env::current_exe().unwrap().to_string_lossy().into(),
                args: vec![
                    "--exact".into(),
                    "launcher_peer".into(),
                    "--ignored".into(),
                    "--nocapture".into(),
                ],
                idle_ttl: "5m".into(),
                secret_env_allowlist: vec!["LAUNCH_TEST_TOKEN".into()],
            },
            workspace: self._directory.path().canonicalize().unwrap(),
            references: BTreeMap::from([(
                "LAUNCH_TEST_TOKEN".into(),
                "00000000-0000-4000-8000-000000000001".into(),
            )]),
            values: BTreeMap::from([(
                "LAUNCH_TEST_TOKEN".into(),
                "public-native-launch-canary".into(),
            )]),
        }
    }
    fn finish(&mut self) {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if self.child.0.try_wait().unwrap().is_some()
                && agent_process::confirm_exit(&self.ready).unwrap()
            {
                break;
            }
            assert!(std::time::Instant::now() < until, "native cleanup watchdog");
            std::thread::yield_now();
        }
        assert_eq!(self.credential.metadata().unwrap().len(), 0);
    }
}
#[test]
fn rejected_authorization_cannot_start_a_third_party_process() {
    let mut case = Case::new();
    let mut payload = case.payload();
    payload
        .values
        .insert("LAUNCH_TEST_TOKEN".into(), "invalid\0value".into());
    assert!(case.control.authorize(&payload).is_err());
    case.control.revoke().unwrap();
    case.control.revoke().unwrap();
    case.finish();
    assert!(
        case.lines
            .try_iter()
            .all(|line| !line.contains("PEER_READY"))
    );
}
#[test]
fn revocation_kills_the_job_and_the_peer_has_only_explicit_overrides() {
    let mut case = Case::new();
    case.control.authorize(&case.payload()).unwrap();
    assert!(case.control.authorize(&case.payload()).is_err());
    let mut peer = false;
    let mut descendant = false;
    while !peer || !descendant {
        let line = case
            .lines
            .recv_timeout(Duration::from_secs(20))
            .expect("peer marker watchdog");
        peer |= line.contains("PEER_READY true");
        descendant |= line.contains("DESCENDANT_READY true");
        assert!(!line.contains("public-native-launch-canary"));
    }
    case.control.revoke().unwrap();
    case.finish();
}
#[test]
#[ignore = "private child entry, explicitly invoked by the native parent"]
fn launcher_peer() {
    // Only the owned synthetic fixture variable is read, never host credentials.
    let matched = std::env::var("LAUNCH_TEST_TOKEN").unwrap() == "public-native-launch-canary";
    let descendant = std::env::var_os("LAUNCH_TEST_DESCENDANT").is_some();
    if !descendant {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "launcher_peer", "--ignored", "--nocapture"])
            .env("LAUNCH_TEST_DESCENDANT", "yes")
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()
            .unwrap();
        // Deliberately leave an ordinary descendant alive for job cleanup.
        std::mem::forget(child);
    }
    println!(
        "{} {matched}",
        if descendant {
            "DESCENDANT_READY"
        } else {
            "PEER_READY"
        }
    );
    std::io::stdout().flush().unwrap();
    let mut bytes = [0u8; 1];
    let _ = std::io::stdin().read(&mut bytes);
}
