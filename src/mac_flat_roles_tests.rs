//! Independent Mac ordinary metadata Oracle. Wire as a crate-private cfg(test)
//! module; not a deployment receipt, native proof, VM or execution qualification.
#![cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
use crate::{
    agent_process::{macos_bindings, macos_model},
    definition::LoadedDefinition,
    store::Store,
};
use serde_json::json;
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, path::PathBuf};

const LEFT: &str = "PUBLIC_FLAT_LEFT";
const RIGHT: &str = "PUBLIC_FLAT_RIGHT";
const A1: &str = "18c52508-57be-4c69-ab0f-e66b17840797";
const B1: &str = "0dfeec5d-64be-4616-a63c-7dba1e7b2653";
const A2: &str = "c8b5cb67-6b6d-44ba-b321-d0164048d76f";
const B2: &str = "073ca988-ad5b-43bf-8403-8845ad352abd";

fn metadata() -> macos_model::ProfileSet {
    let asset =
        |path: &str, c: char| json!({"path":path,"bytes":47,"sha256":c.to_string().repeat(64)});
    serde_json::from_value(json!({"format":"acpflow-macos-vm/v1","runtimes":{"publicflat":{
        "vmm":asset("/public-flat/nonexistent-vmm",'a'),"code":[asset("/public-flat/nonexistent-vmm",'a')],
        "kernel":asset("/public-flat/nonexistent-kernel",'b'),"initramfs":asset("/public-flat/nonexistent-image",'c'),
        "guest":{"command":"/public-flat/not-executed","args":[],"cwd":"/workspace","manifest_sha256":"d".repeat(64),"bootstrap_sha256":"e".repeat(64),"allowed_env":[LEFT,RIGHT]},
        "cpus":1,"memory_mib":256,"network":"none","workspace":{"mode":"scratch"},
        "qualification":asset("/public-flat/explicitly-not-a-real-receipt",'f')
    }}})).unwrap()
}
fn definition(root: &std::path::Path) -> LoadedDefinition {
    let path = root.join("flat-roles.json");
    let data = json!({"acpflow_version":"1","flow":{"id":"independentflatroles","contract_version":"1"},
        "runtimes":{"publicflat":{"command":"not-executed-public-host","args":[],"idle_ttl":"5m","secret_env_allowlist":[LEFT,RIGHT]}},
        "nodes":[
            {"id":"review","type":"agent","runtime":"publicflat","secrets":[LEFT],"input":{"template":"public only"},"output_contract":{"structured":"none"}},
            {"id":"tally","type":"code","secrets":[RIGHT],"input":{"source":"flow.input"},"code":"return {leave:true};"},
            {"id":"report","type":"agent","runtime":"publicflat","secrets":[LEFT,RIGHT],"input":{"template":"public fan item"},"output_contract":{"structured":"none"},"fan_out":{"items":"flow.input.items","max_items":3,"concurrency":1,"failure_policy":"collect"}},
            {"id":"archive","type":"code","secrets":[LEFT],"input":{"source":"flow.input"},"code":"return input;"}
        ],
        "loop_region":{"id":"cycle","body":["nodes.review","nodes.tally"],"max_iterations":2,"exit_gate":"nodes.tally.output.structured.leave == true","on_exhausted":"spent"},
        "edges":[{"id":"start-review","from":"start","to":"review"},{"id":"review-tally","from":"review","to":"tally"},{"id":"leave-cycle","from":"tally","to":"report"},{"id":"spent","from":"tally","to":"report"},{"id":"report-archive","from":"report","to":"archive"},{"id":"finish","from":"archive","to":"end"}]
    });
    std::fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
fn register(store: &mut Store, name: &str, revision: &str) {
    let previous = store.vault_snapshot().unwrap().unwrap();
    // Authenticated encryption is intentionally not produced: any attempted
    // decryption is a fixture error; no provider/keyring exists in this test.
    store
        .vault_register(
            &previous,
            name,
            revision,
            &crate::vault::crypto::Sealed {
                nonce: [31; 24],
                ciphertext: vec![77; 32],
            },
        )
        .unwrap();
}
fn expected(a: &str, b: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    BTreeMap::from([
        ("review".into(), BTreeMap::from([(LEFT.into(), a.into())])),
        ("tally".into(), BTreeMap::from([(RIGHT.into(), b.into())])),
        (
            "report".into(),
            BTreeMap::from([(LEFT.into(), a.into()), (RIGHT.into(), b.into())]),
        ),
        ("archive".into(), BTreeMap::from([(LEFT.into(), a.into())])),
    ])
}
fn frozen_raw(store: &Store, id: &str) -> String {
    store
        .connection
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
}
fn event_raw(store: &Store) -> Vec<(String, String, String)> {
    store
        .connection
        .prepare("SELECT event_id,payload,hash FROM event_log ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}
fn pins(store: &Store, id: &str) -> Vec<String> {
    store.connection.prepare("SELECT revision FROM secret_pins WHERE flow_instance_id=?1 AND released=0 ORDER BY revision").unwrap()
        .query_map([id],|r|r.get(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
}

#[test]
fn independent_mac_all_flat_roles_freeze_without_keyring_and_revision_pins_deduplicate() {
    let root = std::env::var_os("ACPF_MAC_FLAT_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    assert!(root.is_absolute());
    let case = tempfile::Builder::new()
        .prefix("independent-flat-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(root)
        .unwrap()
        .keep();
    let definition = definition(&case);
    let profiles = metadata();
    let mut store = Store::open(&case.join("flat.sqlite3")).unwrap();
    let vault = uuid::Uuid::new_v4().to_string();
    store.vault_initialize(&vault).unwrap();
    register(&mut store, LEFT, A1);
    register(&mut store, RIGHT, B1);
    let absent_keyring = case.join("never-created-keyring");
    assert!(!absent_keyring.exists());
    store
        .create_flow_prepared(
            "first",
            &definition,
            &json!({"items":[0,1]}),
            &case,
            None,
            |f| macos_bindings::freeze_new(f, &profiles),
        )
        .unwrap();
    let first = store.flow("first").unwrap();
    assert_eq!(
        first.definition.agent_executor.as_deref(),
        Some(macos_model::EXECUTOR)
    );
    let binding = first.definition.secret_bindings.as_ref().unwrap();
    assert_eq!(binding.vault_uuid, vault);
    assert_eq!(binding.nodes, expected(A1, B1));
    let mut oldpins = vec![A1.to_owned(), B1.to_owned()];
    oldpins.sort();
    assert_eq!(pins(&store, "first"), oldpins);
    let original_runtime = definition.runtimes["publicflat"].clone();
    assert_eq!(first.definition.runtimes["publicflat"], original_runtime);
    assert_eq!(
        first.definition.agent_vm_profiles.as_ref().unwrap().len(),
        1
    );
    let frozen = frozen_raw(&store, "first");
    let events = event_raw(&store);
    register(&mut store, LEFT, A2);
    register(&mut store, RIGHT, B2);
    assert!(
        !store
            .create_flow_prepared(
                "first",
                &definition,
                &json!({"items":[0,1]}),
                &case,
                None,
                |_| panic!("idempotent creation must not reload profiles")
            )
            .unwrap()
            .inserted
    );
    assert_eq!(frozen_raw(&store, "first"), frozen);
    assert_eq!(event_raw(&store), events);
    assert_eq!(
        store
            .flow("first")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes,
        expected(A1, B1)
    );
    assert_eq!(pins(&store, "first"), oldpins);
    store
        .create_flow_prepared(
            "second",
            &definition,
            &json!({"items":[2]}),
            &case,
            None,
            |f| macos_bindings::freeze_new(f, &profiles),
        )
        .unwrap();
    assert_eq!(
        store
            .flow("second")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes,
        expected(A2, B2)
    );
    let mut newpins = vec![A2.to_owned(), B2.to_owned()];
    newpins.sort();
    assert_eq!(pins(&store, "second"), newpins);
    assert_eq!(frozen_raw(&store, "first"), frozen);
    assert!(event_raw(&store).starts_with(&events));
    assert!(!absent_keyring.exists());
    assert!(!store.events(None).unwrap().iter().any(|e| matches!(
        e.kind.as_str(),
        "AgentLaunchStarted" | "AgentLaunchAuthorized" | "CodeEpisodeStarted"
    )));
    store.verify_chain().unwrap();
    drop(store);
    let reopened = Store::open(&case.join("flat.sqlite3")).unwrap();
    assert_eq!(frozen_raw(&reopened, "first"), frozen);
    assert_eq!(
        reopened
            .flow("first")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes,
        expected(A1, B1)
    );
    assert_eq!(pins(&reopened, "first"), oldpins);
    reopened.verify_chain().unwrap();
    // A typed public profile is ONLY frozen metadata. No DeploymentFiles,
    // qualification verifier, resolver, LaunchPermit or native proof is used.
}
