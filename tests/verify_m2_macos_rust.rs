//! Independent Mac Rust integration cases: criteria first, before platform source review.
#![cfg(all(target_os = "macos", feature = "test-hooks"))]
use acpflow::{definition::LoadedDefinition, engine::Engine, state::NodeStatus, store::Store};
use serde_json::json;
use std::{path::Path, sync::Arc, time::Duration};
fn definition(root: &Path, source: &str, memory: u64) -> LoadedDefinition {
    std::fs::create_dir_all(root).unwrap();
    let data = json!({"acpflow_version":"1","flow":{"id":"independent-native-policy","contract_version":"1"},"runtimes":{},"nodes":[{"id":"task","type":"code","input":{"source":"flow.input"},"code":source,"limits":{"memory_mb":memory,"timeout_ms":4000}}],"edges":[{"id":"enter","from":"start","to":"task"},{"id":"end","from":"task","to":"end"}]});
    std::fs::write(root.join("flow.json"), serde_json::to_vec(&data).unwrap()).unwrap();
    LoadedDefinition::load(&root.join("flow.json")).unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mac_native_failure_returns_the_same_engine_single_permit() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
        .with_code_concurrency(1)
        .unwrap();
    for (id, source, memory, expected) in [
        (
            "heap",
            "const keep=[];for(let n=0;n<10000000;n++)keep.push({n,keep:true});return keep.length;",
            8,
            None,
        ),
        (
            "after64",
            "return {answer:input.index+29};",
            64,
            Some(json!({"answer":42})),
        ),
        (
            "after8",
            "return {answer:input.index+29};",
            8,
            Some(json!({"answer":42})),
        ),
    ] {
        let folder = root.path().join(id);
        let def = definition(&folder, source, memory);
        engine
            .create(id, &def, &json!({"index":13}), &folder.join("work"))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), engine.drive(id))
            .await
            .expect("same-engine permit was not returned")
            .unwrap();
        let store = Store::open_read_only(&db).unwrap();
        let instance = format!("{id}:task");
        let n = store.node(&instance).unwrap();
        assert_eq!(n.attempt, 1);
        assert_eq!(
            n.status,
            if expected.is_some() {
                NodeStatus::Succeeded
            } else {
                NodeStatus::Failed
            }
        );
        let out = n.output_envelope.unwrap();
        assert_eq!(out.structured, expected.unwrap_or(serde_json::Value::Null));
        assert!(out.text.is_empty());
        assert_eq!(
            serde_json::to_value(out.usage).unwrap(),
            json!({"input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0})
        );
        let ledger = store.code_ledger(&instance).unwrap().unwrap();
        assert!(
            ledger.sealed
                && ledger.episode.is_none()
                && ledger.reserved.is_empty()
                && ledger.owner.is_none()
        );
        assert!((1..=4000).contains(&ledger.spent_ms));
        assert!(ledger.episode_count <= ledger.spent_ms);
    }
    engine.shutdown().await;
}
