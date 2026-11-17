#![cfg(feature = "test-hooks")]
//! Real State/CodeJournal/Store + Supervisor; peer is controlled, not a VM proof.
use super::*;
use crate::code::{
    CodeError, CodeLimits, CodeResult,
    ledger::{Ledger, Slice, WorkerIdentity},
    supervisor::{EpisodeFinish, Journal, Request, Supervisor},
};
use std::sync::atomic::AtomicBool;
use std::{
    process::{Command, Stdio},
    time::Instant,
};

const PEER: &str = r#"
use std::{io::{Read,Write},time::{Instant,Duration}};
fn frame(out:&mut impl Write,s:&str){out.write_all(&(s.len()as u32).to_le_bytes()).unwrap();out.write_all(s.as_bytes()).unwrap();out.flush().unwrap();}
fn read()->Option<String>{let mut h=[0;4];if std::io::stdin().read_exact(&mut h).is_err(){return None}let n=u32::from_le_bytes(h)as usize;assert!(n<=8192);let mut b=vec![0;n];std::io::stdin().read_exact(&mut b).ok()?;String::from_utf8(b).ok()}
fn text(s:&str,key:&str)->String{let needle=format!("\"{key}\":\"");let a=s.find(&needle).unwrap()+needle.len();s[a..].split('"').next().unwrap().to_owned()}
fn number(s:&str,key:&str)->u64{let needle=format!("\"{key}\":");let a=s.find(&needle).unwrap()+needle.len();s[a..].chars().take_while(|x|x.is_ascii_digit()).collect::<String>().parse().unwrap()}
fn main(){let exe=std::env::current_exe().unwrap();let mode=std::fs::read_to_string(exe.with_extension("mode")).unwrap();let version="__EXECUTOR_VERSION__";if mode=="warmup"{return}let mut out=std::io::stdout();frame(&mut out,&format!("{{\"kind\":\"ready\",\"executor\":\"{version}\"}}"));std::fs::write(exe.with_extension("entered"),b"1").unwrap();let mut nonce=String::new();let mut seq=0;let mut auth=0;while let Some(s)=read(){if s.contains("\"kind\":\"begin\""){nonce=text(&s,"nonce");seq=number(&s,"seq");auth=number(&s,"authorized_ms");std::fs::write(exe.with_extension("begun"),format!("{seq} {auth}")).unwrap();}if s.contains("\"kind\":\"commit\""){break}}
std::fs::write(exe.with_extension("frozen"),format!("{nonce} {seq} {auth}")).unwrap();std::fs::write(exe.with_extension("committed"),b"1").unwrap();#[cfg(windows)]{unsafe extern "system"{fn OpenEventW(a:u32,b:i32,n:*const u16)->*mut std::ffi::c_void;fn WaitForSingleObject(h:*mut std::ffi::c_void,m:u32)->u32;fn CloseHandle(h:*mut std::ffi::c_void)->i32;}let n:Vec<u16>="__EVENT_NAME__".encode_utf16().chain(Some(0)).collect();let h=unsafe{OpenEventW(0x100000,0,n.as_ptr())};assert!(!h.is_null());let status=unsafe{WaitForSingleObject(h,4000)};unsafe{CloseHandle(h)};assert_eq!(status,0);}
#[cfg(not(windows))]{let wait=Instant::now();while !exe.with_extension("emit").exists(){assert!(wait.elapsed()<Duration::from_secs(4));std::hint::spin_loop();}}if mode=="late"{let t=Instant::now();while t.elapsed()<Duration::from_millis(30){std::hint::spin_loop();}}
let value=if mode=="schema"{"{\"Err\":\"schema\"}"}else{"{\"Ok\":17}"};frame(&mut out,&format!("{{\"kind\":\"result\",\"nonce\":\"{nonce}\",\"accepted_seq\":{seq},\"value\":{value}}}"));while read().is_some(){}
}
"#;

fn wait_child(mut child: std::process::Child, cap: Duration) -> std::process::ExitStatus {
    let t = Instant::now();
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return s;
        }
        if t.elapsed() > cap {
            let _ = child.kill();
            panic!("independent peer compiler exceeded fixed bound")
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn compiled_peer(directory: &Path, event_name: &str) -> std::path::PathBuf {
    let source = directory.join("peer.rs");
    std::fs::write(
        &source,
        PEER.replace("__EXECUTOR_VERSION__", crate::code::EXECUTOR_VERSION)
            .replace("__EVENT_NAME__", event_name),
    )
    .unwrap();
    let exe = directory.join(if cfg!(windows) { "peer.exe" } else { "peer" });
    let compiler = Command::new("rustc")
        .arg("--edition=2024")
        .arg("-Copt-level=1")
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(
        wait_child(compiler, Duration::from_secs(60)).success(),
        "independent std-only peer compilation"
    );
    exe
}

#[derive(Clone)]
struct WindowBefore {
    ledger: Ledger,
    revision: u64,
    expired: Vec<Slice>,
}
#[derive(Clone, Debug)]
struct WindowDescriptor {
    old_seq: u64,
    new_seq: u64,
    old_ms: u64,
    new_ms: u64,
    remaining: u64,
    start_spent: u64,
    new_unknown: u64,
}
#[derive(Default)]
struct WindowCapture {
    before: Option<WindowBefore>,
    selected: bool,
    description: Option<WindowDescriptor>,
    invalid: Option<&'static str>,
}
struct TrackedJournal {
    inner: CodeJournal,
    dispatched: Arc<AtomicBool>,
    capture: Arc<Mutex<WindowCapture>>,
}
impl Journal for TrackedJournal {
    fn snapshot(&self) -> Result<Ledger> {
        self.inner.snapshot()
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.inner.reserve(nonce)
    }
    fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        self.inner.own(identity)
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        self.inner.settle(seq, used, reaped)
    }
    fn lifetime_path(&self, nonce: &str) -> Result<Option<std::path::PathBuf>> {
        self.inner.lifetime_path(nonce)
    }
    fn begin_with_lifetime(
        &mut self,
        nonce: &str,
        lifetime: Option<&crate::code::lifetime::Identity>,
    ) -> Result<Vec<Slice>> {
        self.inner.begin_with_lifetime(nonce, lifetime)
    }
    fn worker_created(&mut self) -> Result<()> {
        self.inner.worker_created()
    }
    fn after_reaped_settlement(&mut self) -> Result<()> {
        self.inner.after_reaped_settlement()
    }
    fn finish(&mut self, finish: EpisodeFinish) -> Result<CodeResult<Value>> {
        self.inner.finish(finish)
    }
    fn dispatched(&mut self) -> Result<()> {
        self.inner.dispatched()?;
        self.dispatched.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn renew_window(
        &mut self,
        nonce: &str,
        expired: &[Slice],
    ) -> Result<CodeResult<Option<Slice>>> {
        if self.dispatched.load(Ordering::SeqCst)
            && !expired.is_empty()
            && !self.capture.lock().unwrap().selected
        {
            let store = self.inner.state.store.lock().unwrap();
            let ledger = store.code_ledger(&self.inner.id)?.ok_or(Error::Corrupt)?;
            let revision: i64 = store
                .connection
                .query_row(
                    "SELECT revision FROM code_runs WHERE node_instance_id=?1",
                    [&self.inner.id],
                    |r| r.get(0),
                )
                .map_err(|_| Error::Storage)?;
            if ledger.available()? > 0 {
                self.capture.lock().unwrap().before = Some(WindowBefore {
                    ledger,
                    revision: u64::try_from(revision).map_err(|_| Error::Corrupt)?,
                    expired: expired.to_vec(),
                });
            }
        }
        let result = self.inner.renew_window(nonce, expired);
        self.capture.lock().unwrap().before = None;
        result
    }
}

fn descriptor(
    before: &WindowBefore,
    after: &Ledger,
    revision: u64,
    event_revision: u64,
    handshake: &Path,
) -> std::result::Result<WindowDescriptor, &'static str> {
    let pre = before
        .ledger
        .episode
        .as_ref()
        .ok_or("pre_episode_missing")?;
    let post = after.episode.as_ref().ok_or("post_episode_missing")?;
    let size = std::fs::metadata(handshake)
        .map_err(|_| "handshake_missing")?
        .len();
    if size > 128 {
        return Err("handshake_size");
    }
    let text = std::fs::read_to_string(handshake).map_err(|_| "handshake_read")?;
    let fields: Vec<_> = text.split_whitespace().collect();
    if fields.len() != 3 {
        return Err("handshake_shape");
    }
    let old_seq: u64 = fields[1].parse().map_err(|_| "handshake_seq")?;
    let old_ms: u64 = fields[2].parse().map_err(|_| "handshake_ms")?;
    if fields[0] != pre.nonce || post.nonce != pre.nonce {
        return Err("handshake_nonce");
    }
    if old_ms != pre.granted_ms || old_seq + 1 != before.ledger.next_seq {
        return Err("old_ack_lags_window");
    }
    if before.expired.is_empty() || !before.ledger.reserved.starts_with(&before.expired) {
        return Err("expired_prefix");
    }
    let debit = before.expired.iter().map(|s| s.milliseconds).sum::<u64>();
    if after.spent_ms != before.ledger.spent_ms + debit {
        return Err("settlement_debit");
    }
    if revision != before.revision + before.expired.len() as u64 + 1
        || event_revision != before.revision + 1
    {
        return Err("batch_revision");
    }
    let next = after.reserved.last().ok_or("new_slice_missing")?;
    let delta = post
        .granted_ms
        .checked_sub(old_ms)
        .ok_or("new_g_regressed")?;
    if delta == 0
        || delta > 25
        || next.milliseconds != delta
        || next.seq != old_seq + 1
        || next.nonce != pre.nonce
    {
        return Err("new_slice_binding");
    }
    let unknown = after.reserved.iter().map(|s| s.milliseconds).sum::<u64>();
    if after.reserved.len() > 2 || unknown > 50 || after.spent_ms + unknown > after.limit_ms {
        return Err("resource_bound");
    }
    let remaining = before.ledger.limit_ms - pre.start_spent_ms;
    if post.granted_ms >= remaining {
        return Err("total_exhaustion_not_target");
    }
    Ok(WindowDescriptor {
        old_seq,
        new_seq: next.seq,
        old_ms,
        new_ms: post.granted_ms,
        remaining,
        start_spent: pre.start_spent_ms,
        new_unknown: unknown,
    })
}

fn run_case(mode: &str) {
    let directory = tempfile::tempdir().unwrap();
    let event_name = format!("ACPIndependent{}", uuid::Uuid::new_v4().simple());
    #[cfg(windows)]
    let event_signal = {
        use std::os::windows::io::FromRawHandle;
        let name: Vec<u16> = event_name.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe {
            windows_sys::Win32::System::Threading::CreateEventW(
                std::ptr::null(),
                1,
                0,
                name.as_ptr(),
            )
        };
        assert!(!handle.is_null());
        Arc::new(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) })
    };
    let peer = compiled_peer(directory.path(), &event_name);
    std::fs::write(peer.with_extension("mode"), mode).unwrap();
    std::fs::write(
        peer.with_extension("version"),
        crate::code::EXECUTOR_VERSION,
    )
    .unwrap();
    // Fixed preparation, not a retry of a failed DUT request. A freshly linked
    // image may take longer than the entire old 50ms window to enter main.
    std::fs::write(peer.with_extension("mode"), "warmup").unwrap();
    let warm = Command::new(&peer)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(
        wait_child(warm, Duration::from_secs(2)).success(),
        "one fixed peer preparation"
    );
    if peer.with_extension("entered").exists() {
        std::fs::remove_file(peer.with_extension("entered")).unwrap();
    }
    std::fs::write(peer.with_extension("mode"), mode).unwrap();
    let flow = directory.path().join("flow.yaml");
    std::fs::write(&flow,"acpflow_version: '1'\nruntimes: {}\nflow: {id: receipt-batch, contract_version: '1'}\nnodes:\n  - id: calc\n    type: code\n    input: {source: flow.input}\n    code: 'return 17;'\n    limits: {timeout_ms: 3000}\nedges:\n  - {id: enter, from: start, to: calc}\n  - {id: leave, from: calc, to: end}\n").unwrap();
    let definition = LoadedDefinition::load(&flow).unwrap();
    let code = match &definition.definition.nodes[0] {
        Node::Code(c) => c,
        _ => unreachable!(),
    };
    let frozen = crate::code::frozen::FrozenInputs::prepare(
        code,
        json!({}),
        directory.path(),
        &crate::code::DenySecrets,
    );
    assert!(frozen.preparation_error.is_none());
    let db = directory.path().join("state.db");
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("receipt", &definition, &json!({}), directory.path())
        .unwrap();
    store
        .start_node("receipt:calc", &event::encode(&frozen).unwrap())
        .unwrap();
    store.initialize_code("receipt:calc").unwrap();
    let trace = crate::code::diagnostics::Trace::new(65536).unwrap();
    let capture = Arc::new(Mutex::new(WindowCapture::default()));
    let capture_observer = capture.clone();
    let dispatched = Arc::new(AtomicBool::new(false));
    let handshake = peer.with_extension("frozen");
    let database = db.clone();
    #[cfg(not(windows))]
    let signal = peer.with_extension("emit");
    #[cfg(windows)]
    let event_observer = event_signal.clone();
    let state = Arc::new(State {
        store: Mutex::new(store),
        code_trace: Some(trace.clone()),
        #[cfg(all(windows, feature = "test-hooks"))]
        vm_progress: None,
        observer: Arc::new(move |e| {
            if e.kind != "CodeSliceSettled" {
                return Ok(());
            }
            let before = {
                let capture = capture_observer.lock().unwrap();
                if capture.selected {
                    return Ok(());
                }
                capture.before.clone()
            };
            let Some(before) = before else {
                return Ok(());
            };
            // The first actual merged COMMIT after dispatched is selected by
            // input/control state, never by any Result or proposed receipt.
            let c = rusqlite::Connection::open_with_flags(
                &database,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let (raw,revision):(String,i64)=c.query_row("SELECT ledger_json,revision FROM code_runs WHERE node_instance_id='receipt:calc'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
            let after: Ledger = serde_json::from_str(&raw).unwrap();
            let old = before.ledger.episode.as_ref().unwrap().granted_ms;
            if after.episode.as_ref().unwrap().granted_ms <= old {
                return Ok(());
            }
            let event_revision = e.payload["code_control"]["revision"].as_u64().unwrap();
            let frozen = descriptor(
                &before,
                &after,
                u64::try_from(revision).unwrap(),
                event_revision,
                &handshake,
            );
            {
                let mut capture = capture_observer.lock().unwrap();
                assert!(!capture.selected);
                capture.selected = true;
                match frozen {
                    Ok(value) => capture.description = Some(value),
                    Err(error) => {
                        capture.invalid = Some(error);
                        return Err(Error::Storage);
                    }
                }
            }
            // Descriptor and peer old ack are immutable before this signal.
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                assert_ne!(
                    unsafe {
                        windows_sys::Win32::System::Threading::SetEvent(
                            event_observer.as_raw_handle(),
                        )
                    },
                    0
                );
            }
            #[cfg(not(windows))]
            std::fs::write(&signal, b"emit").unwrap();
            let t = Instant::now();
            while t.elapsed() < Duration::from_millis(60) {
                std::hint::spin_loop();
            }
            Ok(())
        }),
    });
    let mut journal = TrackedJournal {
        inner: CodeJournal {
            state: state.clone(),
            id: "receipt:calc".into(),
            local_stop: CancellationToken::new(),
            flow_id: "receipt".into(),
            startup_permit: None,
        },
        dispatched: dispatched.clone(),
        capture: capture.clone(),
    };
    let result = Supervisor::new(&peer)
        .with_trace(trace.clone())
        .execute_episode_with_schema(
            Request {
                source: "return 17;".into(),
                input: json!({}),
                secrets: BTreeMap::new(),
                artifacts: BTreeMap::new(),
                limits: CodeLimits {
                    timeout_ms: 3000,
                    ..Default::default()
                },
            },
            None,
            &mut journal,
            || Ok(false),
        );
    let t = trace.snapshot();
    assert_eq!(t.dropped, 0);
    assert_eq!(t.pending, 0);
    let receipts: Vec<_> = t
        .records
        .iter()
        .filter(|r| r.point == 30)
        .map(|r| (r.a, r.b))
        .collect();
    let compact: Vec<_> = t
        .records
        .iter()
        .filter(|r| matches!(r.point, 13 | 14 | 15 | 16 | 19 | 20 | 22 | 29 | 30))
        .take(128)
        .map(|r| (r.time_us, r.point, r.a, r.b))
        .collect();
    let stage_flags = [
        peer.with_extension("entered").exists(),
        peer.with_extension("begun").exists(),
        peer.with_extension("committed").exists(),
    ];
    let (selected, invalid, description) = {
        let capture = capture.lock().unwrap();
        (
            capture.selected,
            capture.invalid,
            capture.description.clone(),
        )
    };
    let frozen_numbers=description.as_ref().map(|d|json!({"old_seq":d.old_seq,"new_seq":d.new_seq,"A":d.old_ms,"B":d.new_ms,"R":d.remaining,"unknown":d.new_unknown}));
    let machine = json!({"mode":mode,"selected":selected,"invalid":invalid,"frozen_window":frozen_numbers,"result_receipts_us_seq":receipts,"peer_stages_enter_begin_commit":stage_flags,"trace":compact,"outer_ok":result.is_ok(),"machine_error":result.as_ref().ok().and_then(|r|r.as_ref().err())});
    let encoded = serde_json::to_string(&machine).unwrap();
    assert!(encoded.len() <= 4096);
    eprintln!("REAL_BATCH_RECEIPT_EVIDENCE {encoded}");
    assert!(
        selected && dispatched.load(Ordering::SeqCst),
        "first dispatched merged window not reached"
    );
    assert!(
        invalid.is_none(),
        "signal-before descriptor premise failed: {invalid:?}"
    );
    let d = description.unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].1, d.old_seq);
    if mode == "late" {
        assert!(
            receipts[0].0 >= d.old_ms * 1000 && receipts[0].0 < d.new_ms * 1000,
            "actual receipt must be in frozen [A,B)"
        );
    } else {
        assert!(receipts[0].0 < d.old_ms * 1000, "timely old-ack premise");
    }
    assert!(
        t.records
            .iter()
            .any(|r| r.point == 22 && r.a == 2 && r.b >= d.old_ms),
        "window returned after old deadline"
    );
    assert!(
        t.records
            .iter()
            .any(|r| r.point == 22 && r.a == 2 && r.b >= d.new_ms),
        "fixed hold must cross new G for the full close debit oracle"
    );
    assert!(
        !t.records
            .iter()
            .any(|r| (r.point == 21 && r.a >= d.new_seq) || (r.point == 31 && r.b >= d.new_seq)),
        "unreturned new credit cannot be queued/written"
    );
    let value = result.unwrap();
    match mode {
        "success" => assert_eq!(value, Ok(json!(17))),
        "schema" => assert_eq!(value, Err(CodeError::Schema)),
        "late" => assert_eq!(value, Err(CodeError::LeaseLost)),
        _ => unreachable!(),
    }
    let s = state.store.lock().unwrap();
    let node = s.node("receipt:calc").unwrap();
    assert_eq!(
        node.status,
        match mode {
            "success" => NodeStatus::Succeeded,
            "schema" => NodeStatus::Failed,
            _ => NodeStatus::Running,
        }
    );
    let ledger = s.code_ledger("receipt:calc").unwrap().unwrap();
    assert_eq!(ledger.spent_ms, d.start_spent + d.new_ms);
    assert!(ledger.reserved.is_empty() && ledger.owner.is_none());
    assert_eq!(ledger.sealed, mode != "late");
    s.verify_chain().unwrap();
}
#[test]
#[cfg_attr(windows, ignore = "Windows timing qualification; see docs/m2-1.2.md")]
fn real_batch_accepts_timely_old_ack_success_after_old_deadline() {
    run_case("success")
}
#[test]
#[cfg_attr(windows, ignore = "Windows timing qualification; see docs/m2-1.2.md")]
fn real_batch_keeps_timely_permanent_error_after_old_deadline() {
    run_case("schema")
}
#[test]
#[cfg_attr(windows, ignore = "Windows timing qualification; see docs/m2-1.2.md")]
fn real_batch_does_not_use_committed_future_g_to_accept_late_old_ack() {
    run_case("late")
}
