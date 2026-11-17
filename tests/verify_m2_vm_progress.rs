//! Independent real-worker probe scope checks; not the S3 parallel/admission Oracle.
#![cfg(windows)]
use acpflow::{definition::LoadedDefinition, engine::Engine, state::FlowStatus, store::Store};
use serde_json::json;
use std::{fs, path::Path, sync::Arc};
fn definition(root: &Path, source: &str) -> LoadedDefinition {
    let graph = json!({"acpflow_version":"1","flow":{"id":"private-progress","contract_version":"1"},"runtimes":{},"nodes":[{"id":"step","type":"code","input":{"source":"flow.input"},"code":source,"limits":{"timeout_ms":3000}}],"edges":[{"id":"in","from":"start","to":"step"},{"id":"out","from":"step","to":"end"}]});
    fs::write(root.join("flow.yaml"), serde_json::to_vec(&graph).unwrap()).unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}
fn engine(root: &Path) -> Engine {
    Engine::new(
        Store::open(&root.join("state.db")).unwrap(),
        Arc::new(|_| Ok(())),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
#[cfg(feature = "test-hooks")]
async fn execute(
    source: &str,
    input: serde_json::Value,
) -> (
    tempfile::TempDir,
    acpflow::engine::Outcome,
    Arc<acpflow::code::vm_progress::Capture>,
) {
    let dir = tempfile::tempdir().unwrap();
    let def = definition(dir.path(), source);
    let capture = acpflow::code::vm_progress::Capture::new(64).unwrap();
    let e = engine(dir.path())
        .with_code_vm_progress(capture.clone())
        .unwrap();
    e.create("probe", &def, &input, &dir.path().join("work"))
        .unwrap();
    let result = e.drive("probe").await;
    e.shutdown().await;
    let result = result.expect("private fixture drive returned error");
    drop(e);
    (dir, result, capture)
}
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn independent_real_worker_business_success_retains_only_read_api_state() {
    let (dir, out, capture) =
        execute("let n=0;for(let i=0;i<300000;i++)n+=i;return n;", json!({})).await;
    assert_eq!(out.status, FlowStatus::Succeeded);
    assert_eq!(out.output.unwrap().structured, json!(44_999_850_000_u64));
    assert_eq!(capture.dropped(), 0);
    let readers = capture.readers();
    assert!(!readers.is_empty() && readers.len() <= 64);
    let last = readers.last().unwrap().clone();
    assert!(last.pid() > 0);
    assert!(
        last.creation()
            .strip_prefix("windows:")
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    assert!(
        store
            .events(None)
            .unwrap()
            .iter()
            .any(|event| event.kind == "CodeWorkerOwned"
                && event.payload["code_control"]["change"]["identity"]["pid"] == last.pid()
                && event.payload["code_control"]["change"]["identity"]["creation"]
                    == last.creation())
    );
    let before = last.snapshot();
    assert!(before.coherent && !before.active);
    assert_eq!(before.generation, 1);
    assert!(before.progress > 0 && before.progress < u64::MAX);
    drop(readers);
    drop(capture);
    let after = last.snapshot();
    assert_eq!(after.generation, before.generation);
    assert_eq!(after.progress, before.progress);
    assert!(!after.active && after.coherent);
}
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn independent_compile_failure_after_large_freeze_never_enters_business_scope() {
    let (dir, out, capture) = execute("return (;", json!({"many":vec![0_u8;32_000]})).await;
    assert_eq!(out.status, FlowStatus::Failed);
    assert_eq!(capture.dropped(), 0);
    let readers = capture.readers();
    assert!(!readers.is_empty());
    for reader in readers {
        let s = reader.snapshot();
        assert!(s.coherent && !s.active);
        assert_eq!(s.generation, 0);
        assert_eq!(s.progress, 0);
    }
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    assert!(
        store
            .events(None)
            .unwrap()
            .iter()
            .any(|e| e.kind == "NodeFailed" && e.payload["reason"] == "js_error")
    );
}
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn independent_real_business_exception_clears_the_final_call_guard() {
    let (dir, out, capture) =
        execute("let n=0;for(let i=0;i<300000;i++)n+=i;throw 9;", json!({})).await;
    assert_eq!(out.status, FlowStatus::Failed);
    assert_eq!(capture.dropped(), 0);
    let readers = capture.readers();
    let s = readers.last().unwrap().snapshot();
    assert!(s.coherent && !s.active);
    assert_eq!(s.generation, 1);
    assert!(s.progress > 0 && s.progress < u64::MAX);
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    assert!(
        store
            .events(None)
            .unwrap()
            .iter()
            .any(|e| e.kind == "NodeFailed" && e.payload["reason"] == "js_error")
    );
}
#[tokio::test]
async fn independent_ordinary_engine_still_runs_without_progress_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let def = definition(dir.path(), "return 19;");
    let e = engine(dir.path());
    e.create("plain", &def, &json!({}), &dir.path().join("work"))
        .unwrap();
    let out = e.drive("plain").await;
    e.shutdown().await;
    let out = out.unwrap();
    assert_eq!(out.status, FlowStatus::Succeeded);
    assert_eq!(out.output.unwrap().structured, json!(19));
}
#[cfg(not(feature = "test-hooks"))]
#[test]
fn independent_default_worker_rejects_the_diagnostic_fourth_argument_before_ready() {
    use std::{
        io::Read,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
        .args(["64", "1024", "1048576", "--test-vm-progress=1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("private default rejection timed out");
        }
        thread::sleep(Duration::from_millis(2));
    };
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(1024)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(!status.success());
    assert!(
        bytes.is_empty(),
        "feature-off worker produced stdout for the diagnostic option"
    );
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn independent_full_capture_drops_observation_without_changing_second_flow() {
    let capture = acpflow::code::vm_progress::Capture::new(1).unwrap();
    let mut prior = 0;
    for index in 0..2 {
        let dir = tempfile::tempdir().unwrap();
        let def = definition(dir.path(), "return 23;");
        let e = engine(dir.path())
            .with_code_vm_progress(capture.clone())
            .unwrap();
        e.create("bounded", &def, &json!({}), &dir.path().join("work"))
            .unwrap();
        let result = e.drive("bounded").await;
        e.shutdown().await;
        let out = result.unwrap();
        assert_eq!(out.status, FlowStatus::Succeeded);
        assert_eq!(out.output.unwrap().structured, json!(23));
        assert_eq!(capture.readers().len(), 1);
        if index == 1 {
            assert!(capture.dropped() > prior);
        }
        prior = capture.dropped();
    }
}
