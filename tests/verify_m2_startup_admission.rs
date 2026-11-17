//! Independent startup-admission and real-VM progress checks.
#![cfg(all(windows, feature = "test-hooks"))]
#[path = "support/independent_startup_closure_evidence.rs"]
mod closure_evidence;
#[path = "support/independent_startup_trace_snapshot.rs"]
mod trace_snapshot;

use acpflow::{
    code::vm_progress::{Capture, Reader, Sample},
    definition::LoadedDefinition,
    engine::Engine,
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

fn definition(root: &Path) -> LoadedDefinition {
    let source = "let v=input.seed; for(let i=0;i<4000000;i++){v=(v*33+i)%1000003;} return {value:v,clocks:typeof Date+'|'+typeof performance};";
    let path = root.join("arithmetic.json");
    std::fs::write(&path, serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"arithmetic","contract_version":"1"},"runtimes":{},"nodes":[{"id":"mix","type":"code","input":{"source":"flow.input"},"code":source,"limits":{"timeout_ms":10000,"memory_mb":64,"stack_kb":256,"output_bytes":1024}}],"edges":[{"id":"enter","from":"start","to":"mix"},{"id":"leave","from":"mix","to":"end"}]})).unwrap()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
fn expected(mut value: u64) -> u64 {
    for i in 0..4_000_000 {
        value = (value * 33 + i) % 1_000_003;
    }
    value
}
fn valid(s: Sample) -> bool {
    s.coherent && s.active && s.generation == 1 && s.progress < u64::MAX
}
fn pair(a: &Reader, b: &Reader) -> Option<(Sample, Sample)> {
    let x = a.snapshot();
    let y = b.snapshot();
    let z = a.snapshot();
    (valid(x) && valid(y) && valid(z) && x.generation == z.generation && z.progress >= x.progress)
        .then_some((z, y))
}
fn observed_creation(reader: &Reader) -> Option<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, reader.pid()) };
    if handle.is_null() {
        return None;
    }
    let mut start = FILETIME::default();
    let mut end = start;
    let mut kernel = start;
    let mut user = start;
    let ok = unsafe { GetProcessTimes(handle, &mut start, &mut end, &mut kernel, &mut user) } != 0;
    unsafe {
        CloseHandle(handle);
    }
    ok.then(|| {
        format!(
            "windows:{}",
            (u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime)
        )
    })
}
fn record(label: &str, value: &Value) {
    if let Some(dir) = std::env::var_os("ACPFLOW_SIGNOFF_EVIDENCE") {
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = serde_json::to_vec(value).unwrap();
        assert!(bytes.len() <= 65536);
        std::fs::write(Path::new(&dir).join(format!("{label}.json")), bytes).unwrap();
    }
    eprintln!("independent_vm_certificate {label} {}", value);
}
// State transitions require fresh opposing baselines, never cached progress.
fn observe(capture: Arc<Capture>, stop: Arc<AtomicBool>) -> Value {
    let begin = Instant::now();
    let mut selected = None;
    let mut stage = 0u8;
    let mut base = 0;
    let mut samples = Vec::new();
    let mut verified = false;
    let mut failure = 0u8;
    let mut os_before = Value::Null;
    let mut os_after = Value::Null;
    while !stop.load(Ordering::Acquire) && begin.elapsed() < Duration::from_secs(15) {
        if selected.is_none() {
            let all = capture.readers();
            'choose: for (i, a) in all.iter().enumerate() {
                for b in all.iter().skip(i + 1) {
                    if let Some((x, y)) = pair(a, b)
                        && x.progress > 0
                        && y.progress > 0
                    {
                        let actual_a = observed_creation(a);
                        let actual_b = observed_creation(b);
                        os_before = json!([actual_a, actual_b]);
                        if a.pid() == b.pid()
                            || actual_a.as_deref() != Some(a.creation())
                            || actual_b.as_deref() != Some(b.creation())
                        {
                            failure = 1;
                            break 'choose;
                        }
                        selected = Some((a.clone(), b.clone()));
                        base = x.progress;
                        samples.push(
                                json!({"kind":"baseline","stage":0,"side":"a","us":begin.elapsed().as_micros(),"base":base,"a":x,"b":y}),
                            );
                        break 'choose;
                    }
                }
            }
        } else if let Some((a, b)) = &selected {
            if let Some((x, y)) = pair(a, b) {
                let progressed = if stage == 0 || stage == 2 {
                    x.progress > base
                } else {
                    y.progress > base
                };
                if progressed {
                    samples.push(
                        json!({"kind":"increment","stage":stage+1,"us":begin.elapsed().as_micros(),"base":base,"side":if stage==0||stage==2 {"a"}else{"b"},"a":x,"b":y}),
                    );
                    stage += 1;
                    if stage == 4 {
                        let actual_a = observed_creation(a);
                        let actual_b = observed_creation(b);
                        os_after = json!([actual_a, actual_b]);
                        verified = actual_a.as_deref() == Some(a.creation())
                            && actual_b.as_deref() == Some(b.creation());
                        if !verified {
                            failure = 2;
                        }
                        break;
                    }
                    // Fresh opposing read follows the just-observed increment.
                    let fresh = if stage == 1 || stage == 3 {
                        b.snapshot()
                    } else {
                        a.snapshot()
                    };
                    if !valid(fresh) {
                        failure = 4;
                        break;
                    }
                    base = fresh.progress;
                    samples.push(json!({"kind":"baseline","stage":stage,"side":if stage==1||stage==3 {"b"}else{"a"},"us":begin.elapsed().as_micros(),"base":base,"sample":fresh}));
                }
            } else {
                failure = 3;
                break;
            }
        }
        if failure != 0 {
            break;
        }
        std::thread::sleep(Duration::from_micros(50));
    }
    json!({"os_before":os_before,"os_after":os_after,"verified":verified,"failure":failure,"stages":stage,"samples":samples,"identities":selected.map(|(a,b)|json!([{"pid":a.pid(),"creation":a.creation()},{"pid":b.pid(),"creation":b.creation()}]))})
}
static OBSERVATIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
async fn run(capacity: usize, capture_capacity: usize, label: &str, require_overlap: bool) {
    let _observation_guard = OBSERVATIONS.lock().await;
    let temp = tempfile::tempdir().unwrap();
    let def = definition(temp.path());
    let database = temp.path().join("state.db");
    let capture = Capture::new(capture_capacity).unwrap();
    let trace = trace_snapshot::configured();
    let engine = Engine::new(Store::open(&database).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
        .with_code_concurrency(capacity)
        .unwrap()
        .with_code_vm_progress(capture.clone())
        .unwrap();
    let engine = if let Some(trace) = &trace {
        engine
            .with_code_trace(trace.clone())
            .unwrap_or_else(|_| panic!("startup_trace_configuration 3"))
    } else {
        engine
    };
    let engine = Arc::new(engine);
    for (id, seed) in [("amber", 17), ("cobalt", 29)] {
        engine
            .create(id, &def, &json!({"seed":seed}), temp.path())
            .unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let c = capture.clone();
        let s = stop.clone();
        std::thread::spawn(move || observe(c, s))
    };
    let (a, b) = tokio::join!(engine.drive("amber"), engine.drive("cobalt"));
    stop.store(true, Ordering::Release);
    let certificate = sampler.join().unwrap();
    if let Some(trace) = trace {
        trace_snapshot::save(label, trace.snapshot());
    }
    let store = Store::open(&database).unwrap();
    store.verify_chain().unwrap();
    let readers = capture.readers();
    let final_samples: Vec<_> = readers
        .iter()
        .map(|r| json!({"pid":r.pid(),"creation":r.creation(),"sample":r.snapshot()}))
        .collect();
    let mut ledgers = Vec::new();
    for id in ["amber", "cobalt"] {
        let node = store.nodes(id).unwrap().remove(0);
        let l = store.code_ledger(&node.id).unwrap().unwrap();
        l.validate().unwrap();
        ledgers.push(l);
    }
    let events = store.events(None).unwrap();
    let own: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "CodeWorkerOwned")
        .map(|e| e.payload["code_control"]["change"]["identity"].clone())
        .collect();
    let mut evidence = json!({"capacity":capacity,"dropped":capture.dropped(),"certificate":certificate,"final_samples":final_samples,"ledger":ledgers,"own":own,"a_status":a.as_ref().map(|o|format!("{:?}",o.status)).unwrap_or_else(|_|"driver_error".into()),"b_status":b.as_ref().map(|o|format!("{:?}",o.status)).unwrap_or_else(|_|"driver_error".into())});
    let cold = closure_evidence::attach(&mut evidence, &events);
    let case_code = match label {
        "parallel_two" => 1,
        "parallel_sixteen" => 2,
        "serial_negative" => 3,
        "capacity_negative" => 4,
        _ => 0,
    };
    eprintln!(
        "independent_closure_attachment {} {} {} {} {} {} {}",
        case_code, cold[0], cold[1], cold[2], cold[3], cold[4], cold[5]
    );
    record(label, &evidence);
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(a.status, FlowStatus::Succeeded);
    assert_eq!(b.status, FlowStatus::Succeeded);
    assert_eq!(
        a.output.unwrap().structured,
        json!({"value":expected(17),"clocks":"undefined|undefined"})
    );
    assert_eq!(
        b.output.unwrap().structured,
        json!({"value":expected(29),"clocks":"undefined|undefined"})
    );
    for l in &ledgers {
        assert!(l.sealed && l.owner.is_none() && l.episode.is_none() && l.reserved.is_empty());
        assert!(l.spent_ms > 0 && l.spent_ms <= 10000);
    }
    for reader in &readers {
        assert!(
            own.iter()
                .any(|o| o["pid"].as_u64() == Some(u64::from(reader.pid()))
                    && o["creation"].as_str() == Some(reader.creation()))
        );
    }
    if capture_capacity == 1 {
        assert!(capture.dropped() > 0);
        assert!(!certificate["verified"].as_bool().unwrap());
    } else {
        assert_eq!(capture.dropped(), 0);
        assert!(
            readers
                .iter()
                .filter(|r| r.snapshot().generation == 1 && r.snapshot().progress > 0)
                .count()
                >= 2
        );
        assert_eq!(certificate["verified"].as_bool().unwrap(), require_overlap);
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(windows, ignore = "Windows timing qualification; see docs/m2-1.2.md")]
async fn both_interpreters_advance_from_fresh_opposing_baselines() {
    run(2, 64, "parallel_two", true).await;
    run(16, 64, "parallel_sixteen", true).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(windows, ignore = "Windows timing qualification; see docs/m2-1.2.md")]
async fn serialized_real_calls_cannot_issue_a_parallel_certificate() {
    run(1, 64, "serial_negative", false).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(windows, ignore = "Windows timing qualification; see docs/m2-1.2.md")]
async fn lost_observation_capacity_is_rejected_as_parallel_evidence() {
    assert!(Capture::new(0).is_err());
    assert!(Capture::new(65).is_err());
    run(2, 1, "capacity_negative", false).await;
}
