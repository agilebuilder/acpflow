//! Contract-driven black-box component probes; no engine integration claim.
use serde_json::{Value, json};
#[path = "support/independent_active_delay.rs"]
mod active_delay;
#[cfg(target_os = "macos")]
#[path = "support/independent_mac_worker.rs"]
mod mac_setup;
#[cfg(target_os = "macos")]
use mac_setup::{Child, Stdin as ChildStdin};
#[cfg(not(target_os = "macos"))]
use std::process::{Child, ChildStdin, Command, Stdio};
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
const NONCE: &str = "11223344556677889900aabbccddeeff";
#[derive(Clone, Copy)]
struct Receipt {
    kind: u64,
    at: Instant,
    accepted: u64,
    nonce_matches: u64,
}
type WriteRecord = (u64, u64, u128, u128, u64, u64, u64);
struct Probe {
    child: Child,
    input: Option<ChildStdin>,
    frames: mpsc::Receiver<Value>,
    receipts: Arc<Mutex<Vec<Receipt>>>,
    origin: Option<Instant>,
    capture: bool,
    authorized: u64,
    writes: Vec<WriteRecord>,
    waits: Vec<(u128, u128, u128)>,
    write_calls: u64,
    last_write: Option<WriteRecord>,
    first_late_grant: Option<WriteRecord>,
    first_deadline_crossing: Option<WriteRecord>,
    last_data_index: Option<u64>,
}
impl Probe {
    fn spawn(memory: u32, stack: u32) -> Self {
        Self::spawn_timeout(memory, stack, 1000)
    }
    fn spawn_timeout(memory: u32, stack: u32, timeout: u64) -> Self {
        #[cfg(not(target_os = "macos"))]
        let mut child = Command::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
            .args([memory.to_string(), stack.to_string(), timeout.to_string()])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        #[cfg(target_os = "macos")]
        let mut child = mac_setup::spawn(
            std::path::Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
            acpflow::code::CodeLimits {
                timeout_ms: timeout,
                memory_mb: memory,
                stack_kb: stack,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        let input = child.stdin.take();
        let mut output = child.stdout.take().unwrap();
        let (tx, frames) = mpsc::channel();
        let receipts = Arc::new(Mutex::new(Vec::new()));
        let reader_receipts = receipts.clone();
        thread::spawn(move || {
            loop {
                let mut h = [0; 4];
                if output.read_exact(&mut h).is_err() {
                    break;
                }
                let n = u32::from_le_bytes(h) as usize;
                assert!(n <= 1_049_600, "unbounded response");
                let mut b = vec![0; n];
                if output.read_exact(&mut b).is_err() {
                    break;
                }
                let at = Instant::now();
                if let Ok(v) = serde_json::from_slice::<Value>(&b) {
                    let mut stamps = reader_receipts.lock().unwrap();
                    assert!(stamps.len() < 4, "unexpected response count");
                    stamps.push(Receipt {
                        kind: match v["kind"].as_str() {
                            Some("ready") => 1,
                            Some("result") => 2,
                            _ => 3,
                        },
                        at,
                        accepted: v["accepted_seq"].as_u64().unwrap_or(0),
                        nonce_matches: u64::from(v["nonce"] == NONCE),
                    });
                    drop(stamps);
                    if tx.send(v).is_err() {
                        break;
                    }
                }
            }
        });
        Self {
            child,
            input,
            frames,
            receipts,
            origin: None,
            capture: false,
            authorized: 0,
            writes: vec![],
            waits: vec![],
            write_calls: 0,
            last_write: None,
            first_late_grant: None,
            first_deadline_crossing: None,
            last_data_index: None,
        }
    }
    fn ready(&mut self) {
        assert_eq!(
            self.frames.recv_timeout(Duration::from_secs(2)).unwrap()["kind"],
            "ready"
        );
        self.origin = Some(
            self.receipts
                .lock()
                .unwrap()
                .iter()
                .find(|r| r.kind == 1)
                .expect("Ready full-frame timestamp")
                .at,
        );
    }
    fn dump_numeric(&self) {
        let receipts: Vec<_> = self
            .receipts
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.kind,
                    self.origin
                        .map(|o| r.at.saturating_duration_since(o).as_micros())
                        .unwrap_or(0),
                    r.accepted,
                    r.nonce_matches,
                )
            })
            .collect();
        eprintln!(
            "raw_numeric receipts_kind_us_seq_nonce={receipts:?}, writes_kind_id_start_end_prior_new_ok={:?}",
            self.writes
        );
        eprintln!(
            "raw_numeric active_wait_enter_target_return_us={:?}",
            self.waits
        );
    }
    fn send(&mut self, v: Value) {
        let b = serde_json::to_vec(&v).unwrap();
        assert!(b.len() <= 8192, "test produced oversized control frame");
        let kind = match v["kind"].as_str() {
            Some("begin") => 1,
            Some("grant") => 2,
            Some("data") => 3,
            Some("commit") => 4,
            _ => 5,
        };
        let id = v["seq"]
            .as_u64()
            .or_else(|| v["index"].as_u64())
            .unwrap_or(0);
        let next_authorized = v["authorized_ms"].as_u64().unwrap_or(self.authorized);
        let start = self.origin.map(|o| o.elapsed().as_micros()).unwrap_or(0);
        let w = self.input.as_mut().unwrap();
        let written = w
            .write_all(&(b.len() as u32).to_le_bytes())
            .and_then(|_| w.write_all(&b))
            .and_then(|_| w.flush());
        let end = self.origin.map(|o| o.elapsed().as_micros()).unwrap_or(0);
        let record = (
            kind,
            id,
            start,
            end,
            self.authorized,
            next_authorized,
            u64::from(written.is_ok()),
        );
        self.write_calls += 1;
        self.last_write = Some(record);
        if kind == 3 {
            self.last_data_index = Some(id);
        }
        if kind == 2 && start >= u128::from(self.authorized) * 1000 {
            self.first_late_grant.get_or_insert(record);
        }
        if start < u128::from(self.authorized) * 1000 && end >= u128::from(self.authorized) * 1000 {
            self.first_deadline_crossing.get_or_insert(record);
        }
        if self.capture {
            assert!(self.writes.len() < 8192, "bounded raw numeric trace full");
            self.writes.push(record);
        }
        if written.is_ok() {
            self.authorized = next_authorized;
        }
        if let Err(error) = written {
            let status = self.reap(Duration::from_millis(300));
            self.dump_compact(status.code(), error.raw_os_error());
            if self.capture {
                self.dump_numeric();
            }
            panic!(
                "control write failed: {error:?}; worker_exit={:?}",
                status.code()
            );
        }
    }
    fn dump_compact(&self, exit: Option<i32>, os_error: Option<i32>) {
        let receipts: Vec<_> = self
            .receipts
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.kind,
                    self.origin
                        .map(|o| r.at.saturating_duration_since(o).as_micros() as u64),
                    r.accepted,
                    r.nonce_matches,
                )
            })
            .collect();
        let record = json!({
            "write_calls": self.write_calls,
            "last_write": self.last_write,
            "first_late_grant": self.first_late_grant,
            "first_deadline_crossing": self.first_deadline_crossing,
            "last_data_index": self.last_data_index,
            "sender_authorized_ms": self.authorized,
            "ready_elapsed_us": self.origin.map(|o| o.elapsed().as_micros() as u64),
            "receipts_kind_us_seq_nonce": receipts,
            "exit": exit,
            "os_error": os_error,
        });
        let encoded = serde_json::to_string(&record).unwrap();
        assert!(encoded.len() <= 4096);
        eprintln!("RAW_TRANSFER_EVIDENCE {encoded}");
    }
    fn begin(&mut self, auth: u64, bootstrap: u64, remaining: u64) {
        self.send(json!({"kind":"begin","nonce":NONCE,"seq":1,"authorized_ms":auth,"bootstrap_ms":bootstrap,"remaining_ms":remaining}));
    }
    fn data(&mut self, index: usize, bytes: &[u8]) {
        self.send(json!({"kind":"data","nonce":NONCE,"index":index,"bytes":bytes}));
    }
    fn commit(&mut self) {
        self.send(json!({"kind":"commit","nonce":NONCE}));
    }
    fn deliver(&mut self, payload: Value) {
        let bytes = serde_json::to_vec(&payload).unwrap();
        for (index, chunk) in bytes.chunks(1024).enumerate() {
            self.data(index, chunk);
        }
        self.commit();
    }
    fn start(&mut self, source: &str, limits: Value, secret: Value, auth: u64) {
        self.begin(auth, 0, 1000);
        self.deliver(json!({"executor":acpflow::code::EXECUTOR_VERSION,"source":source,"input":{"deep":[{"x":7}]},"secrets":secret,"artifacts":{"sample":"frozen text"},"limits":limits}));
    }
    fn reap(&mut self, cap: Duration) -> std::process::ExitStatus {
        let began = Instant::now();
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return s;
            }
            assert!(began.elapsed() < cap, "worker exceeded bounded exit window");
            thread::sleep(Duration::from_millis(1));
        }
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn limits(memory: u32, stack: u32, output: usize) -> Value {
    json!({"timeout_ms":1000,"memory_mb":memory,"stack_kb":stack,"output_bytes":output})
}
fn run(source: &str, secret: Value, output: usize) -> Value {
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.start(source, limits(64, 256, output), secret, 1000);
    let r = p
        .frames
        .recv_timeout(Duration::from_secs(2))
        .expect("bounded result");
    assert!(p.reap(Duration::from_secs(2)).success());
    r["value"].clone()
}
#[test]
fn ordinary_json_and_frozen_bindings() {
    assert_eq!(
        run(
            "try { input.deep[0].x=9; } catch (_) {} return {x:input.deep[0].x,a:artifacts.sample,n:secrets.absent===undefined};",
            json!({}),
            1024
        ),
        json!({"Ok":{"x":7,"a":"frozen text","n":true}})
    );
    assert_eq!(
        run(
            "const x={v:1};return [x,x,Object.create(null)];",
            json!({}),
            1024
        ),
        json!({"Ok":[{"v":1},{"v":1},{}]})
    );
}
#[test]
fn rejects_lossy_values_and_exotic_objects() {
    for expr in [
        "undefined",
        "NaN",
        "Infinity",
        "1n",
        "Symbol()",
        "()=>1",
        "Promise.resolve(1)",
        "[,1]",
        "new Uint8Array([1])",
        "Object.assign(Object.create({}),{v:1})",
        "Object.defineProperty({},'x',{value:1})",
        "({[Symbol()]:1})",
        "({toJSON:3})",
        "Object.assign([1],{other:2})",
    ] {
        assert_eq!(
            run(&format!("return {expr};"), json!({}), 1024),
            json!({"Err":"invalid_output"}),
            "{expr}"
        );
    }
    assert_eq!(
        run("const x={};x.x=x;return x;", json!({}), 1024),
        json!({"Err":"invalid_output"})
    );
}
#[test]
fn reflection_never_runs_proxy_traps_or_getters() {
    for source in [
        "return new Proxy({}, {ownKeys(){while(true){}},getPrototypeOf(){while(true){}}});",
        "return {nested:new Proxy([], {ownKeys(){while(true){}}})};",
        "const p=Proxy.revocable({},{});p.revoke();return p.proxy;",
        "return Object.defineProperty({},'v',{enumerable:true,get(){while(true){}}});",
    ] {
        assert_eq!(
            run(source, json!({}), 1024),
            json!({"Err":"invalid_output"})
        );
    }
}
#[test]
fn capabilities_and_clock_are_absent() {
    assert_eq!(
        run(
            "return ['Date','performance','fetch','XMLHttpRequest','process','require','console','setTimeout','readFile','Worker'].map(k=>typeof globalThis[k]);",
            json!({}),
            1024
        ),
        json!({"Ok":vec!["undefined";10]})
    );
    assert_eq!(
        run("return Math.random();", json!({}), 1024),
        json!({"Err":"js_error"})
    );
}
#[test]
fn injected_values_do_not_escape_worker_result_or_exception() {
    let fake = json!({"DECLARED":"component-canary-74291"});
    for source in [
        "return secrets.DECLARED;",
        "return {[secrets.DECLARED]:true};",
        "return JSON.parse(JSON.stringify({v:secrets.DECLARED}));",
    ] {
        assert_eq!(
            run(source, fake.clone(), 1024),
            json!({"Err":"secret_output"})
        );
    }
    assert_eq!(
        run("throw new Error(secrets.DECLARED);", fake, 1024),
        json!({"Err":"js_error"})
    );
}
#[test]
fn output_and_depth_are_bounded() {
    assert_eq!(
        run("return 'a'.repeat(200);", json!({}), 32),
        json!({"Err":"output_limit"})
    );
    assert_eq!(
        run(
            "let x=0;for(let i=0;i<70;i++)x={x};return x;",
            json!({}),
            4096
        ),
        json!({"Err":"invalid_output"})
    );
}
const NATIVE: &str = "const s='[0'+',0'.repeat(5000000)+']';while(true){JSON.parse(s);}return 1;";
#[test]
fn native_operation_loses_lease_without_vm_cooperation() {
    let mut p = Probe::spawn(64, 256);
    p.ready();
    let t = Instant::now();
    p.start(NATIVE, limits(64, 256, 1024), json!({}), 50);
    let s = p.reap(Duration::from_millis(300));
    assert_eq!(s.code(), Some(71));
    eprintln!("native lease reclaimed after {:?}", t.elapsed());
    assert!(t.elapsed() < Duration::from_millis(300));
    assert!(p.frames.try_recv().is_err());
}
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "CI-Q-MAC-01: timely duplicate delivery within a 200ms lease requires a native scheduling qualification"
)]
fn duplicate_and_late_control_cannot_buy_time() {
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.start("while(true){}", limits(64, 256, 1024), json!({}), 200);
    thread::sleep(Duration::from_millis(125));
    p.send(json!({"kind":"grant","nonce":NONCE,"seq":1,"authorized_ms":200}));
    assert_eq!(p.reap(Duration::from_millis(125)).code(), Some(71));
    assert!(p.frames.try_recv().is_err());
    let mut late = Probe::spawn(64, 256);
    late.ready();
    late.start(NATIVE, limits(64, 256, 1024), json!({}), 25);
    thread::sleep(Duration::from_millis(60));
    let bytes =
        serde_json::to_vec(&json!({"kind":"grant","nonce":NONCE,"seq":2,"authorized_ms":50}))
            .unwrap();
    let w = late.input.as_mut().unwrap();
    let _ = w.write_all(&(bytes.len() as u32).to_le_bytes());
    let _ = w.write_all(&bytes);
    assert_eq!(late.reap(Duration::from_millis(100)).code(), Some(71));
    assert!(late.frames.try_recv().is_err());
}
#[test]
fn parent_channel_eof_interrupts_native_work() {
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.start(NATIVE, limits(64, 256, 1024), json!({}), 1000);
    thread::sleep(Duration::from_millis(20));
    drop(p.input.take());
    assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(72));
    assert!(p.frames.try_recv().is_err());
}
#[test]
fn malformed_or_oversized_protocol_fails_closed() {
    for header in [0u32, 4 * 1024 * 1024 + 1, u32::MAX] {
        let mut p = Probe::spawn(64, 256);
        p.ready();
        p.input
            .as_mut()
            .unwrap()
            .write_all(&header.to_le_bytes())
            .unwrap();
        assert!(!p.reap(Duration::from_millis(300)).success());
    }
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.send(json!({"kind":"grant","nonce":NONCE,"seq":1,"authorized_ms":25}));
    assert!(!p.reap(Duration::from_millis(300)).success());
}
#[test]
fn memory_stack_and_invalid_setup_do_not_return_success() {
    for (memory, stack, source) in [
        (8, 256, "let a=[];while(true)a.push('x'.repeat(65536));"),
        (64, 64, "function f(){return 1+f()} return f();"),
    ] {
        let mut p = Probe::spawn(memory, stack);
        p.ready();
        p.start(source, limits(memory, stack, 1024), json!({}), 1000);
        let v = p.frames.recv_timeout(Duration::from_secs(2));
        if let Ok(v) = v {
            assert!(v["value"].get("Err").is_some());
        }
        p.reap(Duration::from_secs(2));
    }
    let mut p = Probe::spawn(7, 256);
    assert!(!p.reap(Duration::from_secs(2)).success());
    assert!(p.frames.try_recv().is_err());
}
#[test]
fn numeric_secret_representation_is_also_blocked() {
    let r = run(
        "return Number(secrets.DECLARED);",
        json!({"DECLARED":"946172835"}),
        1024,
    );
    assert!(
        r.get("Err").is_some(),
        "numeric secret was admitted as structured output"
    );
}
#[test]
fn frozen_provider_reference_does_not_fall_forward() {
    use acpflow::code::{
        CodeError, CodeResult, SecretProvider, freeze_secret_refs, resolve_secrets,
    };
    struct Rotated;
    impl SecretProvider for Rotated {
        fn version(&self, _: &str) -> CodeResult<String> {
            Ok("prior".into())
        }
        fn resolve(&self, _: &str, v: &str) -> CodeResult<String> {
            if v == "current" {
                Ok("component-canary-new".into())
            } else {
                Err(CodeError::ProviderMissing)
            }
        }
    }
    let refs = freeze_secret_refs(&["DECLARED".into()], &Rotated).unwrap();
    assert!(matches!(
        resolve_secrets(&refs, &Rotated),
        Err(CodeError::ProviderMissing)
    ));
}
#[test]
fn cumulative_integer_budget_cannot_expand_across_recovery() {
    use acpflow::code::ledger::Ledger;
    let mut l = Ledger::new(107).unwrap();
    while l.available().unwrap() > 0 {
        let before = l.available().unwrap();
        let a = l.reserve(NONCE).unwrap();
        let b = l.reserve(NONCE).ok();
        assert!(l.reserve(NONCE).is_err());
        l.recover().unwrap();
        assert_eq!(
            l.available().unwrap(),
            before - a.milliseconds - b.map(|s| s.milliseconds).unwrap_or(0)
        );
        let encoded = serde_json::to_vec(&l).unwrap();
        l = serde_json::from_slice(&encoded).unwrap();
    }
    assert_eq!(l.available().unwrap(), 0);
    assert!(l.reserve(NONCE).is_err());
}
#[test]
fn grant_sequence_and_nonce_are_enforced_on_live_worker() {
    for grant in [
        json!({"nonce":NONCE,"seq":3,"authorized_ms":50}),
        json!({"nonce":"ffeeddccbbaa00998877665544332211","seq":2,"authorized_ms":50}),
        json!({"nonce":NONCE,"seq":2,"authorized_ms":51}),
    ] {
        let mut p = Probe::spawn(64, 256);
        p.ready();
        p.start("while(true){}", limits(64, 256, 1024), json!({}), 25);
        let mut g = grant;
        g["kind"] = json!("grant");
        p.send(g);
        assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(72));
        assert!(p.frames.try_recv().is_err());
    }
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.start("while(true){}", limits(64, 256, 1024), json!({}), 25);
    p.send(json!({"kind":"grant","nonce":NONCE,"seq":2,"authorized_ms":50}));
    assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(71));
    assert!(p.frames.try_recv().is_err());
}
#[test]
fn bootstrap_charge_is_subtracted_from_fixed_epoch() {
    let mut p = Probe::spawn(64, 256);
    p.ready();
    let t = Instant::now();
    p.begin(250, 200, 1000);
    p.deliver(json!({"executor":acpflow::code::EXECUTOR_VERSION,"source":"while(true){}","input":null,"secrets":{},"artifacts":{},"limits":limits(64,256,1024)}));
    assert_eq!(p.reap(Duration::from_millis(150)).code(), Some(71));
    assert!(t.elapsed() < Duration::from_millis(150));
    assert!(p.frames.try_recv().is_err());
}
#[test]
fn v3_data_is_inert_until_single_commit() {
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.begin(1000, 0, 1000);
    let payload = json!({"executor":acpflow::code::EXECUTOR_VERSION,"source":"return 37;","input":null,"secrets":{},"artifacts":{},"limits":limits(64,256,1024)});
    let bytes = serde_json::to_vec(&payload).unwrap();
    p.data(0, &bytes[..bytes.len() / 2]);
    p.send(json!({"kind":"grant","nonce":NONCE,"seq":1,"authorized_ms":1000}));
    p.data(1, &bytes[bytes.len() / 2..]);
    assert!(p.frames.recv_timeout(Duration::from_millis(20)).is_err());
    p.commit();
    assert_eq!(
        p.frames.recv_timeout(Duration::from_secs(2)).unwrap()["value"],
        json!({"Ok":37})
    );
    assert!(p.reap(Duration::from_secs(2)).success());
}
#[test]
fn v3_misordered_or_unbound_data_controls_fail_closed() {
    for message in [
        json!({"kind":"data","nonce":NONCE,"index":0,"bytes":[123]}),
        json!({"kind":"commit","nonce":NONCE}),
    ] {
        let mut p = Probe::spawn(64, 256);
        p.ready();
        p.send(message);
        assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(72));
    }
    for message in [
        json!({"kind":"data","nonce":NONCE,"index":1,"bytes":[123]}),
        json!({"kind":"data","nonce":NONCE,"index":0,"bytes":[]}),
        json!({"kind":"data","nonce":NONCE,"index":0,"bytes":vec![32;1025]}),
        json!({"kind":"data","nonce":"ffeeddccbbaa00998877665544332211","index":0,"bytes":[123]}),
        json!({"kind":"begin","nonce":NONCE,"seq":2,"authorized_ms":1000,"bootstrap_ms":0,"remaining_ms":1000}),
    ] {
        let mut p = Probe::spawn(64, 256);
        p.ready();
        p.begin(1000, 0, 1000);
        p.send(message);
        assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(72));
        assert!(p.frames.try_recv().is_err());
    }
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.begin(1000, 0, 1000);
    p.data(0, b"{");
    p.data(0, b"}");
    assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(72));
}
#[test]
fn v3_uncommitted_input_does_not_pause_lease_or_parent_eof() {
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.begin(50, 0, 1000);
    p.data(0, b"not yet JSON");
    assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(71));
    assert!(p.frames.try_recv().is_err());
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.begin(1000, 0, 1000);
    p.data(0, b"not yet JSON");
    drop(p.input.take());
    assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(72));
    assert!(p.frames.try_recv().is_err());
}
fn v3_grants_while_sending(
    p: &mut Probe,
    begin: Instant,
    next_due: &mut u64,
    seq: &mut u64,
    authorized: &mut u64,
    limit: u64,
) {
    while begin.elapsed().as_millis() as u64 >= *next_due && *authorized + 25 <= limit {
        *seq += 1;
        *authorized += 25;
        *next_due += 25;
        p.send(json!({"kind":"grant","nonce":NONCE,"seq":seq,"authorized_ms":authorized}));
    }
}
#[test]
#[cfg_attr(
    windows,
    ignore = "CI-Q-WIN-05: sustained native Grant success requires a native scheduling qualification"
)]
fn v3_large_payload_positive_control_allows_interleaved_grants() {
    // Production encodes before spawn. Preparing a large fixture after Ready
    // would consume the fixed worker epoch before this sender's first grant.
    let mut lim = limits(64, 256, 1024);
    lim["timeout_ms"] = json!(3000);
    let payload = json!({"executor":acpflow::code::EXECUTOR_VERSION,"source":"return input.length;","input":"x".repeat(900000),"secrets":{},"artifacts":{},"limits":lim});
    let bytes = serde_json::to_vec(&payload).unwrap();
    let mut p = Probe::spawn_timeout(64, 256, 3000);
    p.capture = true;
    p.ready();
    let ready_observed = p.origin.unwrap();
    let begin = ready_observed;
    p.begin(50, 0, 3000);
    let (mut seq, mut authorized, mut next_due) = (1, 50, 25);
    for (index, chunk) in bytes.chunks(1024).enumerate() {
        v3_grants_while_sending(
            &mut p,
            begin,
            &mut next_due,
            &mut seq,
            &mut authorized,
            3000,
        );
        p.data(index, chunk);
        if index == 0 {
            let wait_origin = Instant::now();
            let offset = wait_origin.duration_since(p.origin.unwrap()).as_micros();
            let (entered, target, returned) =
                active_delay::until(wait_origin, Duration::from_millis(28));
            p.waits
                .push((offset + entered, offset + target, offset + returned));
        }
    }
    v3_grants_while_sending(
        &mut p,
        begin,
        &mut next_due,
        &mut seq,
        &mut authorized,
        3000,
    );
    p.commit();
    let value = loop {
        v3_grants_while_sending(
            &mut p,
            begin,
            &mut next_due,
            &mut seq,
            &mut authorized,
            3000,
        );
        match p.frames.recv_timeout(Duration::from_millis(1)) {
            Ok(v) => break v,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                assert!(begin.elapsed() < Duration::from_secs(3))
            }
            Err(_) => {
                let status = p.reap(Duration::from_millis(300));
                panic!(
                    "worker died during chunked positive control: exit={:?}, Ready elapsed={:?}, local Begin elapsed={:?}, seq={seq}, authorized={authorized}",
                    status.code(),
                    ready_observed.elapsed(),
                    begin.elapsed()
                );
            }
        }
    };
    assert!(seq > 1, "no grant was interleaved");
    p.dump_numeric();
    assert_eq!(value["nonce"], NONCE);
    assert!(
        value["accepted_seq"].as_u64().unwrap() > 1,
        "interleaved Grant was sent but not accepted"
    );
    assert_eq!(value["value"], json!({"Ok":900000}));
    assert!(p.reap(Duration::from_secs(2)).success());
}
#[test]
fn v3_frame_cap_rejects_header_without_waiting_for_frame_body() {
    let mut p = Probe::spawn(64, 256);
    p.ready();
    p.input
        .as_mut()
        .unwrap()
        .write_all(&8193u32.to_le_bytes())
        .unwrap();
    assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(72));
}
#[test]
fn v3_commit_is_single_use_and_data_cannot_follow_it() {
    for command in [
        json!({"kind":"commit","nonce":NONCE}),
        json!({"kind":"data","nonce":NONCE,"index":1,"bytes":[32]}),
    ] {
        let mut p = Probe::spawn(64, 256);
        p.ready();
        p.start("while(true){}", limits(64, 256, 1024), json!({}), 1000);
        p.send(command);
        assert_eq!(p.reap(Duration::from_millis(300)).code(), Some(72));
        assert!(p.frames.try_recv().is_err());
    }
}
#[test]
fn v3_payload_accumulation_stops_at_four_mib_under_live_grants() {
    let bytes = vec![32u8; 1024];
    let mut p = Probe::spawn_timeout(64, 256, 6000);
    p.ready();
    // Grants share the existing Ready epoch; waking the test thread must not
    // reset its clock and postpone every subsequent renewal.
    let begin = p.origin.unwrap();
    p.begin(50, 0, 6000);
    let (mut seq, mut authorized, mut next_due) = (1, 50, 25);
    for index in 0..=4096 {
        v3_grants_while_sending(
            &mut p,
            begin,
            &mut next_due,
            &mut seq,
            &mut authorized,
            6000,
        );
        p.data(index, &bytes);
    }
    let status = p.reap(Duration::from_millis(300));
    p.dump_compact(status.code(), None);
    assert_eq!(status.code(), Some(72));
    assert!(p.frames.try_recv().is_err());
}
