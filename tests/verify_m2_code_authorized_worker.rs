//! Independent v5 private-control acknowledgement probes, real worker only.
use serde_json::{Value, json};
#[cfg(target_os = "macos")]
#[path = "support/independent_mac_worker.rs"]
mod mac_setup;
#[cfg(target_os = "macos")]
use mac_setup::{Child, Stdin as ChildStdin};
#[cfg(not(target_os = "macos"))]
use std::process::{Child, ChildStdin, Command, Stdio};
use std::{
    io::{Read, Write},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
const NONCE: &str = "a371c509682e4f70b913d25ef8634102";
struct Worker {
    child: Child,
    input: Option<ChildStdin>,
    replies: mpsc::Receiver<Value>,
    reader: Option<thread::JoinHandle<()>>,
    drop_deadline: Option<Instant>,
}
impl Worker {
    fn launch() -> Self {
        #[cfg(not(target_os = "macos"))]
        let mut child = {
            let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-code-worker"));
            command
                .args(["64", "256", "1000"])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            command.spawn().unwrap()
        };
        #[cfg(target_os = "macos")]
        let mut child = mac_setup::spawn(
            std::path::Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
            acpflow::code::CodeLimits {
                timeout_ms: 1000,
                memory_mb: 64,
                stack_kb: 256,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        let input = child.stdin.take();
        let mut output = child.stdout.take().unwrap();
        let (tx, replies) = mpsc::channel();
        let reader = thread::spawn(move || {
            for _ in 0..3 {
                let mut header = [0; 4];
                if output.read_exact(&mut header).is_err() {
                    return;
                }
                let size = u32::from_le_bytes(header) as usize;
                assert!((1..=1049600).contains(&size));
                let mut bytes = vec![0; size];
                if output.read_exact(&mut bytes).is_err() {
                    return;
                }
                let value = serde_json::from_slice(&bytes).unwrap();
                if tx.send(value).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            input,
            replies,
            reader: Some(reader),
            drop_deadline: None,
        }
    }
    fn ready(&self) -> Instant {
        let ready = self.replies.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(ready["kind"], "ready");
        assert_eq!(ready["executor"], acpflow::code::EXECUTOR_VERSION);
        Instant::now()
    }
    fn send(&mut self, value: Value) {
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(bytes.len() <= 8192);
        let input = self.input.as_mut().unwrap();
        input
            .write_all(&(bytes.len() as u32).to_le_bytes())
            .unwrap();
        input.write_all(&bytes).unwrap();
        input.flush().unwrap();
    }
    fn begin(&mut self) {
        self.send(json!({"kind":"begin","nonce":NONCE,"seq":2,"authorized_ms":50,"bootstrap_ms":0,"remaining_ms":1000}));
    }
    fn transfer(&mut self, bytes: &[u8], commit: bool) {
        for (index, chunk) in bytes.chunks(1024).enumerate() {
            self.send(json!({"kind":"data","nonce":NONCE,"index":index,"bytes":chunk}));
        }
        if commit {
            self.send(json!({"kind":"commit","nonce":NONCE}));
        }
    }
    fn result(&self) -> Value {
        self.replies.recv_timeout(Duration::from_secs(2)).unwrap()
    }
    fn exit(&mut self) -> std::process::ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            thread::sleep(Duration::from_millis(1));
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        if let Some(deadline) = self.drop_deadline {
            // This one case shares its existing bounded observation window
            // with failure cleanup. A missing reap remains a recorded failure;
            // it must not turn into an unbounded wait during panic unwinding.
            loop {
                match self.child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) if Instant::now() >= deadline => break,
                    Ok(None) => thread::sleep(Duration::from_millis(1)),
                }
            }
        } else {
            let _ = self.child.wait();
        }
    }
}
fn payload(source: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"executor":acpflow::code::EXECUTOR_VERSION,"source":source,"input":{"integer":29},"secrets":{},"artifacts":{},"limits":{"timeout_ms":1000,"memory_mb":64,"stack_kb":256,"output_bytes":4096}})).unwrap()
}
fn check(result: &Value, seq: u64) {
    assert_eq!(result["kind"], "result");
    assert_eq!(result["nonce"], NONCE);
    assert_eq!(result["accepted_seq"], seq);
}
#[test]
fn private_ack_cannot_be_forged_by_business_result() {
    let bytes = payload("return {nonce:'business',accepted_seq:900001,input:input.integer};");
    let mut worker = Worker::launch();
    worker.ready();
    worker.begin();
    worker.transfer(&bytes, true);
    let result = worker.result();
    check(&result, 2);
    assert_eq!(
        result["value"]["Ok"],
        json!({"nonce":"business","accepted_seq":900001,"input":29})
    );
    assert!(worker.exit().success());
}
#[test]
fn ack_reports_highest_accepted_grant_before_commit() {
    let bytes = payload("return input.integer+2;");
    let mut worker = Worker::launch();
    let epoch = worker.ready();
    worker.begin();
    worker.transfer(&bytes, false);
    while epoch.elapsed() < Duration::from_millis(26) {
        thread::sleep(Duration::from_millis(1));
    }
    worker.send(json!({"kind":"grant","nonce":NONCE,"seq":3,"authorized_ms":75}));
    worker.send(json!({"kind":"commit","nonce":NONCE}));
    let result = worker.result();
    check(&result, 3);
    assert_eq!(result["value"]["Ok"], 31);
    assert!(worker.exit().success());
}
#[test]
fn wrong_nonce_is_protocol_failure_not_lease_loss() {
    let mut worker = Worker::launch();
    worker.ready();
    worker.begin();
    worker.send(json!({"kind":"grant","nonce":"wrong-identity","seq":3,"authorized_ms":75}));
    assert_eq!(worker.exit().code(), Some(72));
    assert!(worker.replies.try_recv().is_err());
}
#[test]
fn stopped_grants_kill_native_operation_without_success_ack() {
    let bytes = payload("const text='['+'0,'.repeat(1000000)+'0]';while(true){JSON.parse(text);}");
    let mut worker = Worker::launch();
    worker.ready();
    worker.begin();
    worker.transfer(&bytes, true);
    assert_eq!(worker.exit().code(), Some(71));
    assert!(worker.replies.try_recv().is_err());
}
#[test]
fn expired_worker_cannot_be_rearmed() {
    let mut worker = Worker::launch();
    worker.ready();
    worker.begin();
    thread::sleep(Duration::from_millis(80));
    assert_eq!(worker.exit().code(), Some(71));
    assert!(worker.replies.try_recv().is_err());
}
#[test]
fn eof_before_commit_does_not_emit_success_confirmation() {
    let bytes = payload("return 29;");
    let mut worker = Worker::launch();
    worker.ready();
    worker.begin();
    worker.transfer(&bytes, false);
    worker.input.take();
    assert!(!worker.exit().success());
    assert!(worker.replies.try_recv().is_err());
}
#[test]
fn reflection_rejection_still_carries_only_native_ack() {
    let bytes = payload("return new Proxy({}, {ownKeys(){throw 'private-ack-trap';}});");
    let mut worker = Worker::launch();
    worker.ready();
    worker.begin();
    worker.transfer(&bytes, true);
    let result = worker.result();
    check(&result, 2);
    assert!(result["value"]["Err"].is_string());
    assert!(!result.to_string().contains("private-ack-trap"));
    assert!(worker.exit().success());
}

#[test]
fn repeated_identical_grants_do_not_extend_fixed_epoch() {
    let bytes = payload("while(true){}");
    let mut worker = Worker::launch();
    let epoch = worker.ready();
    worker.begin();
    worker.transfer(&bytes, true);
    let duplicate =
        serde_json::to_vec(&json!({"kind":"grant","nonce":NONCE,"seq":2,"authorized_ms":50}))
            .unwrap();
    let mut writes = Vec::new();
    let mut dropped_writes = 0_u64;
    let mut loop_reason = "send_window_elapsed";
    let mut loop_wait_error = None;
    while epoch.elapsed() < Duration::from_millis(80) {
        match worker.child.try_wait() {
            Ok(Some(_)) => {
                loop_reason = "exit_observed";
                break;
            }
            Ok(None) => {}
            Err(error) => {
                loop_reason = "wait_error";
                loop_wait_error = Some((format!("{:?}", error.kind()), error.raw_os_error()));
                break;
            }
        }
        let input = worker.input.as_mut().unwrap();
        let started_us = epoch.elapsed().as_micros();
        let written = input
            .write_all(&(duplicate.len() as u32).to_le_bytes())
            .and_then(|_| input.write_all(&duplicate))
            .and_then(|_| input.flush());
        let ended_us = epoch.elapsed().as_micros();
        let error = written
            .as_ref()
            .err()
            .map(|e| (format!("{:?}", e.kind()), e.raw_os_error()));
        if writes.len() < 16 {
            writes.push((started_us, ended_us, written.is_ok(), error));
        } else {
            dropped_writes += 1;
        }
        if written.is_err() {
            loop_reason = "write_error";
            break;
        }
        thread::sleep(Duration::from_millis(8));
    }
    let loop_elapsed_us = epoch.elapsed().as_micros();
    let first_wait = worker.child.try_wait();
    let first_signaled = first_wait.as_ref().ok().map(|status| status.is_some());
    let first_wait_error = first_wait
        .as_ref()
        .err()
        .map(|e| (format!("{:?}", e.kind()), e.raw_os_error()));
    let cleanup_start = Instant::now();
    let cleanup_deadline = cleanup_start + Duration::from_secs(2);
    worker.drop_deadline = Some(cleanup_deadline);
    let mut status = first_wait.ok().flatten();
    let mut final_wait_error = None;
    while Instant::now() < cleanup_deadline {
        if status.is_none() {
            match worker.child.try_wait() {
                Ok(found) => status = found,
                Err(error) => {
                    final_wait_error = Some((format!("{:?}", error.kind()), error.raw_os_error()));
                    break;
                }
            }
        }
        if status.is_some() && worker.reader.as_ref().is_some_and(|r| r.is_finished()) {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let reader_done = worker.reader.as_ref().is_some_and(|r| r.is_finished());
    let reader_ok = if reader_done {
        worker.reader.take().map(|reader| reader.join().is_ok())
    } else {
        None
    };
    let frames: Vec<Value> = worker.replies.try_iter().collect();
    let confirmations: Vec<_> = frames
        .iter()
        .map(|frame| (frame["kind"] == "result", frame["accepted_seq"].as_u64()))
        .collect();
    let evidence = json!({
        "format_version":1,"authorized_ms":50,"remaining_ms":1000,"duplicate_seq":2,
        "send_stop_ms":80,"interval_ms":8,"loop_exit":loop_reason,"loop_elapsed_us":loop_elapsed_us,
        "loop_wait_error":loop_wait_error,"writes":writes,"dropped_writes":dropped_writes,
        "write_success_proves_worker_acceptance":false,"first_signaled":first_signaled,"first_wait_error":first_wait_error,
        "exit_code":status.as_ref().and_then(|s|s.code()),"final_wait_error":final_wait_error,
        "cleanup_elapsed_us":cleanup_start.elapsed().as_micros(),"cleanup_wait_limit_ms":2000,
        "reap_confirmed":status.is_some(),"reader_done":reader_done,"reader_ok":reader_ok,
        "frames":confirmations,"drop_reap_unconfirmed":status.is_none(),
        "wire_observes_private_deadline":false
    });
    let encoded = serde_json::to_string(&evidence)
        .ok()
        .filter(|text| text.len() <= 4096);
    let bounded_evidence = encoded.is_some();
    if let Some(encoded) = encoded {
        eprintln!("DUPLICATE_GRANT_EVIDENCE {encoded}");
    } else {
        eprintln!("DUPLICATE_GRANT_EVIDENCE export_ok=false class=EncodingOrLimit");
    }
    assert!(
        status.is_some(),
        "worker exit not confirmed in bounded cleanup"
    );
    assert_eq!(worker.exit().code(), Some(71));
    assert!(
        reader_done && reader_ok == Some(true),
        "stdout reader incomplete"
    );
    assert!(frames.is_empty(), "duplicate control produced a reply");
    assert!(loop_wait_error.is_none() && first_wait_error.is_none() && final_wait_error.is_none());
    assert!(
        bounded_evidence,
        "bounded duplicate-control evidence overflow"
    );
}
