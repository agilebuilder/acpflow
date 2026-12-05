#![cfg(all(windows, feature = "integration", feature = "test-hooks"))]
//! One real owner-path development smoke; no model, fabricated grant or SQL setup.
use acpflow::{
    definition::LoadedDefinition,
    integration::{facade::Integration, native::SecretAgentHost, request::Request, upgrade},
    store::Store,
    vault::Vault,
};
use serde_json::json;
use std::{path::PathBuf, sync::Arc, time::Duration};

#[tokio::test]
#[ignore = "explicit local native helper and test runtime required"]
async fn real_secret_owner_stop_preserves_nonterminal_state() {
    let base = std::env::temp_dir();
    let temp = tempfile::tempdir_in(dunce::canonicalize(base).unwrap()).unwrap();
    let root = dunce::canonicalize(temp.keep()).unwrap();
    let evidence = PathBuf::from(std::env::var_os("M3_SECRET_NATIVE_LEAD_EVIDENCE").unwrap());
    std::fs::create_dir_all(&evidence).unwrap();
    std::fs::write(
        evidence.join("fixture.json"),
        serde_json::to_vec(&json!({"root":root,"retained":true})).unwrap(),
    )
    .unwrap();
    let helper = PathBuf::from(std::env::var_os("M3_SECRET_NATIVE_HELPER").unwrap());
    let runtime = PathBuf::from(std::env::var_os("M3_SECRET_NATIVE_RUNTIME").unwrap());
    let db = root.join("state.db");
    drop(Store::open(&db).unwrap());
    let vault = Vault::new(&db, &root.join("vault/keyring.json")).unwrap();
    let password = b"public-lead-native-vault-fixture-password";
    vault.initialize(password).unwrap();
    vault
        .register(
            "ACPFLOW_FIXTURE_TOKEN",
            "public-native-context-value",
            password,
        )
        .unwrap();
    drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
    upgrade::guard2(&db, &root.join("vault/backup.db")).unwrap();
    let unlocked = Arc::new(vault.unlock(password).unwrap());
    let mut api = Integration::open(&db)
        .unwrap()
        .with_secret_agent_host(SecretAgentHost::windows(unlocked, &helper).unwrap())
        .unwrap();
    let work = root.join("work");
    std::fs::create_dir(&work).unwrap();
    let source = root.join("flow.json");
    std::fs::write(
        &source,
        serde_json::to_vec(
            &json!({"acpflow_version":"1","flow":{"id":"native-owner","contract_version":"1"},
        "runtimes":{"peer":{"command":runtime,"secret_env_allowlist":["ACPFLOW_FIXTURE_TOKEN"]}},
        "nodes":[{"id":"agent","type":"agent","runtime":"peer","input":{"template":"TEST_ENV_WAIT"},
            "secrets":["ACPFLOW_FIXTURE_TOKEN"],"output_contract":{"structured":"none"}}],
        "edges":[{"id":"s","from":"start","to":"agent"},{"id":"e","from":"agent","to":"end"}]}),
        )
        .unwrap(),
    )
    .unwrap();
    let definition = LoadedDefinition::load(&source).unwrap();
    let revision = api
        .register_approval_workflow("native-owner", &definition, &work)
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "native-owner", &revision)
        .unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let request = Request::parse(
        &serde_json::to_vec(
            &json!({"v":1,"action":"start","workflow":"native-owner","revision":revision,
        "input":{},"idempotencyKey":"native-owner-once"}),
        )
        .unwrap(),
    )
    .unwrap();
    let receipt = api.start(&caller, &request).unwrap();
    let flow = receipt.view.flow_id;

    let live = receipt
        .controller
        .unwrap()
        .into_live(&caller, Arc::new(|_| Ok(())), None)
        .unwrap();
    let control = live.control();
    let retained = Arc::new(tokio::sync::Mutex::new(live));
    let driven = retained.clone();
    let task = tokio::spawn(async move { driven.lock().await.drive_initial().await });
    let until = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if std::fs::read_to_string(work.join("secret-env-confirmed"))
            .ok()
            .as_deref()
            == Some("true")
        {
            break;
        }
        assert!(
            !task.is_finished(),
            "native drive ended before authenticated env wait"
        );
        assert!(
            tokio::time::Instant::now() < until,
            "native env wait not reached"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = control.quarantine();
    task.abort();
    let _ = task.await;
    tokio::time::timeout(
        Duration::from_secs(45),
        control.stop_runtime_after_quarantine(),
    )
    .await
    .unwrap()
    .unwrap();
    let inspected = Store::open_read_only(&db).unwrap();
    assert_eq!(
        inspected.flow(&flow).unwrap().status,
        acpflow::state::FlowStatus::Running
    );
    let records = inspected.agent_launches(&flow).unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].closed);
    let events = inspected.events(Some(&flow)).unwrap();
    assert!(!events.iter().any(|event| matches!(
        event.kind.as_str(),
        "FlowSucceeded"
            | "FlowFailed"
            | "CancelRequested"
            | "SecretPinsReleased"
            | "IntegrationDriverDetached"
    )));
    println!("real_native_env=true native_closed=1 flow_running=true no_detached=true");
    drop(retained);
}
