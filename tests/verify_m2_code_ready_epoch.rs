//! Independent black-box Ready epoch/startup-guard probes.
use serde_json::Value;
#[cfg(target_os = "macos")]
#[path = "support/independent_mac_worker.rs"]
mod mac_setup;
#[cfg(feature = "test-hooks")]
#[path = "support/independent_startup_probe.rs"]
mod startup_probe;
#[cfg(target_os = "macos")]
use mac_setup::{Child, Stdin as ChildStdin};
#[cfg(feature = "test-hooks")]
use serde_json::json;
#[cfg(not(target_os = "macos"))]
use std::process::{Child, ChildStdin, Command, Stdio};
#[cfg(feature = "test-hooks")]
use std::{collections::VecDeque, io::Write};
use std::{
    io::Read,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
#[cfg(feature = "test-hooks")]
const NONCE: &str = "27364518273645182736451827364518";
struct Raw {
    child: Child,
    input: Option<ChildStdin>,
    frames: mpsc::Receiver<(Value, Instant)>,
    #[cfg(feature = "test-hooks")]
    diagnostic: Option<Box<dyn Read + Send>>,
}
impl Raw {
    fn spawn(flag: Option<String>) -> Self {
        let capture = flag.as_ref().is_some_and(|v| {
            v.starts_with("--test-pre-ready-probe-ms=")
                || v.starts_with("--test-pre-ready-spin-ms=")
        });
        #[cfg(not(target_os = "macos"))]
        let mut child = {
            let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-code-worker"));
            command.args(["64", "256", "3000"]);
            if let Some(flag) = flag {
                command.arg(flag);
            }
            command
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(if capture {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .spawn()
                .unwrap()
        };
        #[cfg(target_os = "macos")]
        let mut child = mac_setup::spawn(
            std::path::Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
            acpflow::code::CodeLimits {
                timeout_ms: 3000,
                memory_mb: 64,
                stack_kb: 256,
                ..Default::default()
            },
            &flag.into_iter().collect::<Vec<_>>(),
        )
        .unwrap();
        #[cfg(target_os = "macos")]
        let _ = capture; // Factory selects the same explicit numeric channel.
        #[cfg(feature = "test-hooks")]
        let diagnostic = child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>);
        let input = child.stdin.take();
        let mut output = child.stdout.take().unwrap();
        let (tx, frames) = mpsc::channel();
        thread::spawn(move || {
            loop {
                let mut header = [0; 4];
                if output.read_exact(&mut header).is_err() {
                    break;
                }
                let len = u32::from_le_bytes(header) as usize;
                assert!((1..=1049600).contains(&len));
                let mut bytes = vec![0; len];
                if output.read_exact(&mut bytes).is_err() {
                    break;
                }
                let at = Instant::now();
                let value = serde_json::from_slice(&bytes).unwrap();
                if tx.send((value, at)).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            input,
            frames,
            #[cfg(feature = "test-hooks")]
            diagnostic,
        }
    }
    #[cfg(feature = "test-hooks")]
    fn startup_records(&mut self) -> Vec<startup_probe::Record> {
        self.reap();
        startup_probe::read_after_reap(
            &mut self.diagnostic.take().expect("explicit numeric probe pipe"),
        )
    }
    #[cfg(feature = "test-hooks")]
    fn send(&mut self, value: Value) {
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(bytes.len() <= 8192);
        let input = self.input.as_mut().unwrap();
        let r = input
            .write_all(&(bytes.len() as u32).to_le_bytes())
            .and_then(|_| input.write_all(&bytes))
            .and_then(|_| input.flush());
        if let Err(error) = r {
            let status = self.reap();
            let records = if self.diagnostic.is_some() {
                self.startup_records()
            } else {
                vec![]
            };
            panic!(
                "bounded control write failed: {error:?}, exit={:?}, control_seq={}, cumulative={}, startup_records={records:?}",
                status.code(),
                value["seq"].as_u64().unwrap_or(0),
                value["authorized_ms"].as_u64().unwrap_or(0)
            );
        }
    }
    fn assert_no_frames(&self) {
        assert!(
            matches!(
                self.frames.recv_timeout(Duration::from_millis(300)),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ),
            "unexpected Ready/result or reader failed to close"
        );
    }
    fn reap(&mut self) -> std::process::ExitStatus {
        let at = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                at.elapsed() < Duration::from_secs(3),
                "startup probe failed bounded termination"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
}
impl Drop for Raw {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[cfg(feature = "test-hooks")]
struct Quota {
    begin: Instant,
    seq: u64,
    authorized: u64,
    ends: VecDeque<u64>,
}
#[cfg(feature = "test-hooks")]
impl Quota {
    fn new() -> Self {
        Self {
            begin: Instant::now(),
            seq: 2,
            authorized: 50,
            ends: VecDeque::from([25, 50]),
        }
    }
    fn renew(&mut self) -> bool {
        let elapsed = self.begin.elapsed().as_micros().div_ceil(1000) as u64;
        assert!(
            elapsed < self.authorized && elapsed < 3000,
            "probe itself missed an already committed lease; not an epoch causal sample: elapsed_ms={elapsed}, authorized_ms={}, seq={}",
            self.authorized,
            self.seq
        );
        while self.ends.front().is_some_and(|end| *end <= elapsed) {
            self.ends.pop_front();
        }
        if self.ends.len() < 2 && self.authorized < 3000 {
            self.seq += 1;
            self.authorized = (self.authorized + 25).min(3000);
            self.ends.push_back(self.authorized);
            assert!(self.ends.len() <= 2);
            true
        } else {
            false
        }
    }
    fn grant(&mut self, p: &mut Raw) {
        if self.renew() {
            p.send(json!({"kind":"grant","nonce":NONCE,"seq":self.seq,"authorized_ms":self.authorized}));
        }
    }
}
#[cfg(feature = "test-hooks")]
fn native_attempt(delay: u32) -> bool {
    let payload=serde_json::to_vec(&json!({"executor":acpflow::code::EXECUTOR_VERSION,"source":"const s='[0'+',0'.repeat(1000000)+']';return JSON.parse(s).length;","input":null,"secrets":{},"artifacts":{},"limits":{"timeout_ms":3000,"memory_mb":64,"stack_kb":256,"output_bytes":1024}})).unwrap();
    let mut quota = Quota::new();
    let (tx, rx) = mpsc::channel();
    let creator = thread::spawn(move || {
        let _ = tx.send(Raw::spawn(Some(format!(
            "--test-pre-ready-spin-ms={delay}"
        ))));
    });
    let mut worker = loop {
        quota.renew();
        match rx.try_recv() {
            Ok(p) => break p,
            Err(mpsc::TryRecvError::Empty) => thread::sleep(Duration::from_millis(1)),
            Err(_) => panic!("probe creator disconnected"),
        }
    };
    creator.join().unwrap();
    let ready_at = loop {
        quota.renew();
        match worker.frames.recv_timeout(Duration::from_millis(1)) {
            Ok((frame, at)) => {
                assert_eq!(frame["kind"], "ready");
                assert_eq!(frame["executor"], acpflow::code::EXECUTOR_VERSION);
                break at;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => {
                let status = worker.reap();
                let records = worker.startup_records();
                eprintln!(
                    "startup sample delay={delay}, no_ready=true, exit={:?}, parent_us={}, records={records:?}",
                    status.code(),
                    quota.begin.elapsed().as_micros()
                );
                if status.code() == Some(71) && startup_probe::expired_before_ready(&records) {
                    return false;
                }
                panic!("preparation positive exited before Ready without proven startup expiry");
            }
        }
    };
    quota.renew();
    let bootstrap = ready_at
        .duration_since(quota.begin)
        .as_micros()
        .div_ceil(1000) as u64;
    worker.send(json!({"kind":"begin","nonce":NONCE,"seq":quota.seq,"authorized_ms":quota.authorized,"bootstrap_ms":bootstrap,"remaining_ms":3000}));
    let start_seq = quota.seq;
    for (index, chunk) in payload.chunks(1024).enumerate() {
        quota.grant(&mut worker);
        worker.send(json!({"kind":"data","nonce":NONCE,"index":index,"bytes":chunk}));
    }
    quota.grant(&mut worker);
    worker.send(json!({"kind":"commit","nonce":NONCE}));
    let result = loop {
        quota.grant(&mut worker);
        match worker.frames.recv_timeout(Duration::from_millis(1)) {
            Ok((value, _)) => break value,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => panic!(
                "startup{delay}ms native positive control exited: {:?}",
                worker.reap().code()
            ),
        }
    };
    assert_eq!(result["kind"], "result");
    assert_eq!(result["nonce"], NONCE);
    assert_eq!(result["value"], json!({"Ok":1000001}));
    assert!(
        quota.seq > start_seq,
        "native positive did not cross a subsequent grant"
    );
    assert!(worker.reap().success());
    assert!(
        result["accepted_seq"].as_u64().unwrap() > start_seq,
        "sender queued a Grant but actual worker did not confirm it"
    );
    let records = worker.startup_records();
    assert!(
        records.iter().any(|r| r.stage == 3),
        "successful probe lacks actual mark_ready evidence"
    );
    assert!(
        records
            .iter()
            .any(|r| r.stage == 3 && r.elapsed_us >= u64::from(delay) * 1000),
        "requested preparation was shortened"
    );
    eprintln!(
        "startup delay={delay}ms, parent elapsed={:?}, bootstrap={bootstrap}, cumulative={}, grant_count={}, records={records:?}",
        quota.begin.elapsed(),
        quota.authorized,
        quota.seq - start_seq
    );
    true
}
#[cfg(feature = "test-hooks")]
fn native_success(delay: u32) {
    for sample in 0..8 {
        eprintln!("startup bounded sample={sample}, delay={delay}");
        if native_attempt(delay) {
            return;
        }
    }
    panic!("no valid startup causal sample in eight bounded attempts");
}
#[cfg(feature = "test-hooks")]
#[test]
fn zero_preparation_delay_has_successful_cross_grant_control() {
    native_success(0);
}
#[cfg(feature = "test-hooks")]
#[test]
fn thirty_ms_preparation_preserves_success_with_same_authorization() {
    native_success(30);
}
#[cfg(feature = "test-hooks")]
#[test]
fn seventy_ms_preparation_cannot_rearm_expired_startup() {
    let mut worker = Raw::spawn(Some("--test-pre-ready-delay-ms=70".into()));
    assert_eq!(worker.reap().code(), Some(71));
    worker.assert_no_frames();
}
#[cfg(feature = "test-hooks")]
#[test]
fn seventy_ms_busy_preparation_cannot_rearm_expired_startup() {
    let mut worker = Raw::spawn(Some("--test-pre-ready-spin-ms=70".into()));
    assert_eq!(worker.reap().code(), Some(71));
    worker.assert_no_frames();
    let records = worker.startup_records();
    eprintln!("startup_busy_negative records={records:?}");
    assert!(startup_probe::expired_before_ready(&records));
}
#[cfg(feature = "test-hooks")]
#[test]
fn eof_during_pre_ready_delay_terminates_without_vm() {
    let mut worker = Raw::spawn(Some("--test-pre-ready-delay-ms=30".into()));
    drop(worker.input.take());
    assert_eq!(worker.reap().code(), Some(72));
    worker.assert_no_frames();
}
#[cfg(feature = "test-hooks")]
#[test]
fn begin_before_ready_is_rejected_without_arming() {
    let mut worker = Raw::spawn(Some("--test-pre-ready-delay-ms=30".into()));
    worker.send(json!({"kind":"begin","nonce":NONCE,"seq":2,"authorized_ms":50,"bootstrap_ms":0,"remaining_ms":3000}));
    assert_eq!(worker.reap().code(), Some(72));
    worker.assert_no_frames();
}
#[cfg(feature = "test-hooks")]
#[test]
fn invalid_or_out_of_range_preparation_flags_fail_closed() {
    for flag in [
        "--test-pre-ready-delay-ms=101",
        "--test-pre-ready-delay-ms=-1",
        "--test-pre-ready-delay-ms=NaN",
        "--test-pre-ready-delay-ms=",
        "--test-pre-ready-delay-msx=30",
        "--test-pre-ready-spin-ms=101",
        "--test-pre-ready-spin-ms=-1",
        "--test-pre-ready-spin-ms=NaN",
        "--test-pre-ready-spin-ms=",
        "--test-pre-ready-spin-msx=30",
    ] {
        let mut worker = Raw::spawn(Some(flag.into()));
        assert!(!worker.reap().success());
        worker.assert_no_frames();
    }
}
#[cfg(not(feature = "test-hooks"))]
#[test]
fn ordinary_build_rejects_the_test_only_fourth_argument() {
    for flag in [
        "--test-pre-ready-delay-ms=30",
        "--test-pre-ready-spin-ms=30",
        "--test-pre-ready-spin-ms=70",
    ] {
        let mut worker = Raw::spawn(Some(flag.into()));
        assert!(!worker.reap().success());
        worker.assert_no_frames();
    }
}
