//! Developer integration checks of the actual Rust worker executable.
use serde_json::{Value, json};
#[cfg(not(target_os = "macos"))]
use std::process::{Child, ChildStdin, Command, Stdio};
use std::{
    io::{Read, Write},
    sync::mpsc,
    time::{Duration, Instant},
};
#[cfg(target_os = "macos")]
#[path = "support/mac_worker_process.rs"]
mod mac_worker_process;
#[cfg(target_os = "macos")]
use mac_worker_process::{Child, Stdin as ChildStdin};
const NONCE: &str = "0123456789abcdef0123456789abcdef";
struct Worker {
    child: Child,
    input: Option<ChildStdin>,
    replies: mpsc::Receiver<Value>,
    start: Instant,
    ready: Instant,
    accepted_seq: u64,
}
impl Worker {
    fn spawn(timeout: u64) -> Self {
        let start = Instant::now();
        #[cfg(target_os = "macos")]
        let mut child = mac_worker_process::spawn(
            std::path::Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
            64,
            256,
            timeout,
        );
        #[cfg(not(target_os = "macos"))]
        let mut child = Command::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
            .args(["64", "256", &timeout.to_string()])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let mut output = child.stdout.take().unwrap();
        let (sender, replies) = mpsc::sync_channel(2);
        std::thread::spawn(move || {
            loop {
                let mut header = [0; 4];
                if output.read_exact(&mut header).is_err() {
                    break;
                }
                let length = u32::from_le_bytes(header) as usize;
                if length > 1024 * 1024 + 1024 {
                    break;
                }
                let mut buffer = vec![0; length];
                if output.read_exact(&mut buffer).is_err() {
                    break;
                }
                let Ok(value) = serde_json::from_slice(&buffer) else {
                    break;
                };
                if sender.send(value).is_err() {
                    break;
                }
            }
        });
        let mut worker = Self {
            child,
            input,
            replies,
            start,
            ready: start,
            accepted_seq: 0,
        };
        let ready = worker
            .replies
            .recv_timeout(Duration::from_secs(2))
            .expect("bounded worker bootstrap");
        assert_eq!(ready["kind"], "ready");
        assert_eq!(ready["executor"], acpflow::code::EXECUTOR_VERSION);
        worker.ready = Instant::now();
        // Only public limit arguments, no source/input in argv or environment.
        assert!(worker.child.try_wait().unwrap().is_none());
        worker
    }
    fn send(&mut self, value: &Value) {
        let bytes = serde_json::to_vec(value).unwrap();
        let input = self.input.as_mut().unwrap();
        input
            .write_all(&(bytes.len() as u32).to_le_bytes())
            .unwrap();
        input.write_all(&bytes).unwrap();
        input.flush().unwrap();
    }
    fn start(&mut self, source: &str, timeout: u64, grant: u64, secrets: Value) {
        let bootstrap = self.start.elapsed().as_millis() as u64 + 1;
        // Protocol-only harness: model the startup slices already settled by a
        // future durable supervisor; this test does not prove DB integration.
        let authorized_ms = (bootstrap + grant).div_ceil(25) * 25;
        self.accepted_seq = authorized_ms / 25;
        assert!(
            authorized_ms <= timeout,
            "worker startup exceeded test's total budget"
        );
        let payload = serde_json::to_vec(&json!({"executor":acpflow::code::EXECUTOR_VERSION,"source":source,"input":{"n":4},"artifacts":{"declared":"frozen"},"secrets":secrets,"limits":{"timeout_ms":timeout,"memory_mb":64,"stack_kb":256,"output_bytes":1048576}})).unwrap();
        self.send(&json!({"kind":"begin","nonce":NONCE,"seq":authorized_ms/25,"authorized_ms":authorized_ms,"bootstrap_ms":bootstrap,"remaining_ms":timeout}));
        for (index, bytes) in payload.chunks(1024).enumerate() {
            self.send(&json!({"kind":"data","nonce":NONCE,"index":index,"bytes":bytes}));
        }
        self.send(&json!({"kind":"commit","nonce":NONCE}));
    }
    fn wait_dead(&mut self, cap: Duration) {
        let deadline = Instant::now() + cap;
        loop {
            if self.child.try_wait().unwrap().is_some() {
                break;
            }
            assert!(Instant::now() < deadline, "worker did not exit");
            std::thread::sleep(Duration::from_millis(2));
        }
        self.child.wait().unwrap();
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[test]
fn actual_worker_executes_frozen_json_and_rejects_secret_or_raw_exception() {
    for (source, secrets, expected) in [
        (
            "return {result:input.n+1,artifact:artifacts.declared}",
            json!({}),
            json!({"Ok":{"result":5,"artifact":"frozen"}}),
        ),
        (
            "return secrets.KEY",
            json!({"KEY":"worker-private-canary"}),
            json!({"Err":"secret_output"}),
        ),
        (
            "throw Error(secrets.KEY)",
            json!({"KEY":"worker-private-canary"}),
            json!({"Err":"js_error"}),
        ),
        (
            "return new Proxy({}, {ownKeys(){while(true){}}})",
            json!({}),
            json!({"Err":"invalid_output"}),
        ),
    ] {
        let mut worker = Worker::spawn(3000);
        worker.start(source, 3000, 50, secrets);
        let reply = worker
            .replies
            .recv_timeout(Duration::from_millis(200))
            .unwrap();
        assert_eq!(
            reply,
            json!({"kind":"result","nonce":NONCE,"accepted_seq":worker.accepted_seq,"value":expected})
        );
        assert!(!reply.to_string().contains("worker-private-canary"));
        worker.wait_dead(Duration::from_millis(200));
    }
}
#[test]
fn private_lease_kills_native_blocking_and_parent_eof_without_vm_lock() {
    for source in [
        "while(true){}",
        "return JSON.parse('['+'1,'.repeat(1000000)+'1]')",
    ] {
        let mut worker = Worker::spawn(3000);
        worker.start(source, 3000, 50, json!({}));
        worker.wait_dead(Duration::from_millis(200));
        eprintln!(
            "worker bootstrap_ms={} ready_to_reaped_ms={} total_ms={}",
            worker.ready.duration_since(worker.start).as_millis(),
            worker.ready.elapsed().as_millis(),
            worker.start.elapsed().as_millis()
        );
        assert!(worker.ready.elapsed() < Duration::from_millis(250));
        assert!(worker.replies.try_recv().is_err());
    }
    let mut worker = Worker::spawn(3000);
    worker.start("while(true){}", 3000, 50, json!({}));
    drop(worker.input.take());
    worker.wait_dead(Duration::from_millis(200));
    assert!(worker.replies.try_recv().is_err());
}
