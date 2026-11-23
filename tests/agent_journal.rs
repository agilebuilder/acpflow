#![cfg(windows)]
//! Developer checks. Independent acceptance uses separate fixtures and oracles.
use acpflow::{
    Error,
    agent_process::{self, Authorization, Control},
    definition::LoadedDefinition,
    recovery,
    state::FlowStatus,
    store::Store,
    vault::Vault,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    os::windows::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
const VALUE: &str = "root-public-journal-canary";
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn definition(root: &Path) -> LoadedDefinition {
    let document = json!({"acpflow_version":"1", "flow":{"id":"journal","contract_version":"1"},
        "runtimes":{"r":{"command":std::env::current_exe().unwrap().to_string_lossy(),
            "args":["--exact","journal_peer","--ignored","--nocapture"],"secret_env_allowlist":["JOURNAL_TOKEN"]}},
        "nodes":[{"id":"a","type":"agent","runtime":"r","input":{"template":"hello"},
            "output_contract":{"structured":"none"},"secrets":["JOURNAL_TOKEN"]}],
        "edges":[{"id":"enter","from":"start","to":"a"},{"id":"done","from":"a","to":"end"}]});
    std::fs::write(
        root.join("flow.yaml"),
        serde_yaml::to_string(&document).unwrap(),
    )
    .unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}
#[test]
fn journal_gates_real_execution_and_cancel_prevents_new_permits() {
    let directory = tempfile::tempdir().unwrap();
    let canonical = directory.path().canonicalize().unwrap();
    let root = dunce::simplified(&canonical);
    let database = root.join("db.sqlite");
    let mut store = Store::open(&database).unwrap();
    let vault = Vault::new(&database, &root.join("private/key.json")).unwrap();
    vault.initialize(b"root-public-journal-passphrase").unwrap();
    let revision = vault
        .register("JOURNAL_TOKEN", VALUE, b"root-public-journal-passphrase")
        .unwrap();
    let loaded = definition(root);
    for (index, cancel) in [false, true].into_iter().enumerate() {
        let flow = format!("flow-{index}");
        store.create_flow(&flow, &loaded, &json!({}), root).unwrap();
        let node = store.flow(&flow).unwrap().current_node_ids[0].clone();
        store.start_node(&node, "hello").unwrap();
        let nonce = uuid::Uuid::new_v4().to_string();
        let mut control = Control::new(&nonce).unwrap();
        let path = root.join(format!("credential-{index}"));
        std::fs::write(&path, []).unwrap();
        let credential = File::open(&path).unwrap();
        let origin = control.prepare(&credential).unwrap();
        store.start_agent_launch(&node, &origin).unwrap();
        store.start_agent_launch(&node, &origin).unwrap();
        assert_eq!(store.agent_launches(&flow).unwrap().len(), 1);
        let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-agent-launcher"));
        command
            .args([
                "--nonce",
                &nonce,
                "--parent",
                &std::process::id().to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::from(credential.try_clone().unwrap()))
            .creation_flags(0x08000000);
        let mut child = ChildGuard(command.spawn().unwrap());
        let accepted = control.accept_verified(child.0.id(), &credential).unwrap();
        let marker = root.join("journal-ran");
        assert!(!marker.exists());
        if cancel {
            store
                .terminate(&flow, FlowStatus::Cancelled, "root fixture cancellation")
                .unwrap();
        }
        store.own_agent_launch(&flow, &accepted).unwrap();
        store.own_agent_launch(&flow, &accepted).unwrap();
        let permit = store.authorize_agent_launch(&flow, &nonce).unwrap();
        assert_eq!(permit.is_none(), cancel);
        assert!(
            store
                .authorize_agent_launch(&flow, &nonce)
                .unwrap()
                .is_none()
        );
        if let Some(permit) = permit {
            let payload = Authorization {
                protocol: agent_process::PROTOCOL.into(),
                nonce: nonce.clone(),
                runtime: store.flow(&flow).unwrap().definition.runtimes["r"].clone(),
                workspace: root.into(),
                references: BTreeMap::from([("JOURNAL_TOKEN".into(), revision.revision.clone())]),
                values: BTreeMap::from([("JOURNAL_TOKEN".into(), VALUE.into())]),
            };
            let mut wrong = Authorization {
                protocol: payload.protocol.clone(),
                nonce: payload.nonce.clone(),
                runtime: payload.runtime.clone(),
                workspace: root.join("different"),
                references: payload.references.clone(),
                values: payload.values.clone(),
            };
            assert!(matches!(
                permit.validate_payload(&wrong),
                Err(Error::Conflict)
            ));
            wrong.values.clear();
            control.authorize_committed(permit, &payload).unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            while !marker.exists() {
                assert!(Instant::now() < until, "peer marker watchdog");
                std::thread::yield_now();
            }
            assert_eq!(std::fs::read(&marker).unwrap(), b"matched");
        }
        control.revoke().unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if child.0.try_wait().unwrap().is_some()
                && agent_process::confirm_exit(accepted.ready()).unwrap()
            {
                break;
            }
            assert!(Instant::now() < until, "native exit watchdog");
            std::thread::yield_now();
        }
        if !cancel {
            std::fs::remove_file(&marker).unwrap();
        }
        assert!(!marker.exists());
        store.verify_chain().unwrap();
        recovery::scan(&store).unwrap();
        let events = serde_json::to_string(&store.events(Some(&flow)).unwrap()).unwrap();
        assert!(!events.contains(VALUE));
    }
    drop(store);
    let reopened = Store::open(&database).unwrap();
    assert!(reopened.agent_launches("flow-0").unwrap()[0].authorized);
    assert!(!reopened.agent_launches("flow-1").unwrap()[0].authorized);
    recovery::scan(&reopened).unwrap();
}
#[test]
fn frozen_protocol_is_additive_and_unknown_versions_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let mut frozen = definition(directory.path()).freeze();
    assert_eq!(
        frozen.agent_executor.as_deref(),
        Some(agent_process::PROTOCOL)
    );
    frozen.agent_executor = None;
    frozen.event_privacy = None;
    let bytes = serde_json::to_string(&frozen).unwrap();
    assert!(!bytes.contains("agent_executor"));
    let old: acpflow::definition::FrozenDefinition = serde_json::from_str(&bytes).unwrap();
    LoadedDefinition::from_frozen(old).unwrap();
    frozen.agent_executor = Some("future-unknown".into());
    assert!(LoadedDefinition::from_frozen(frozen).is_err());
}
#[test]
#[ignore = "private peer explicitly invoked by parent developer test"]
fn journal_peer() {
    let matched = std::env::var("JOURNAL_TOKEN").is_ok_and(|value| value == VALUE);
    std::fs::write(
        "journal-ran",
        if matched {
            b"matched".as_slice()
        } else {
            b"wrong".as_slice()
        },
    )
    .unwrap();
    let mut byte = [0];
    let _ = std::io::stdin().read(&mut byte);
}
