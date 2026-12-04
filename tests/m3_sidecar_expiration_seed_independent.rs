#![cfg(feature = "integration")]
//! Independent trusted retention fixture for the real sidecar HTTP campaign.
use acpflow::{
    integration::{
        conversation::RetentionPolicy,
        facade::{Caller, Credential, Integration},
        replay::ReplayError,
        request::Request,
    },
    state::FlowStatus,
    vault::private_file::PrivateFile,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    database: PathBuf,
    credential: PathBuf,
    worker: PathBuf,
    manifest: PathBuf,
    workflow: String,
    revision: String,
    items: u16,
    bytes: u64,
    input: Value,
    old_cursor: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Material {
    v: u8,
    origin: String,
    principal: String,
    token: String,
}
impl Drop for Material {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
fn connect(config: &Config) -> (Integration, Caller) {
    let bytes = Zeroizing::new(
        PrivateFile::new(&config.credential)
            .unwrap()
            .read()
            .unwrap(),
    );
    let material: Material = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(material.v, 1);
    assert!(material.origin.starts_with("http://127.0.0.1:"));
    assert_eq!(material.token.len(), 64);
    let mut token = Zeroizing::new([0u8; 32]);
    for (index, byte) in token.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&material.token[index * 2..index * 2 + 2], 16).unwrap();
    }
    let mut api = Integration::open(&config.database).unwrap();
    let caller = api
        .authenticate(&material.principal, &Credential::from_bytes(*token))
        .unwrap();
    (api, caller)
}

#[tokio::test]
#[ignore = "explicit external campaign fixture, not an acceptance group"]
async fn independent_seed_retained_operations() {
    let path = PathBuf::from(std::env::var_os("M3_EXPIRATION_SEED_CONFIG").unwrap());
    assert!(path.is_absolute());
    let config: Config = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(
        dunce::canonicalize(&config.database).unwrap(),
        config.database
    );
    assert_eq!(
        dunce::canonicalize(&config.credential).unwrap(),
        config.credential
    );
    assert!(!config.manifest.exists());
    let (mut api, caller) = connect(&config);
    let conversation = api
        .new_conversation_with_retention(
            &caller,
            RetentionPolicy::new(config.items, config.bytes).unwrap(),
        )
        .unwrap();
    let mut operations = Vec::new();
    let mut old = None;
    for key in ["first", "second"] {
        let request = Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":config.workflow,"revision":config.revision,"input":config.input,"idempotencyKey":format!("independent-expiration-{key}")})).unwrap()).unwrap();
        let mut receipt = api
            .start_in_conversation(&caller, &conversation, &request)
            .unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_secs(45),
            receipt
                .controller
                .as_mut()
                .unwrap()
                .drive(Arc::new(|_| Ok(())), Some(&config.worker)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(outcome.status, FlowStatus::Succeeded);
        if key == "first" && config.old_cursor {
            let page = api
                .events(&caller, &receipt.view.operation_id, None, 1)
                .unwrap();
            assert_eq!(page.items.len(), 1);
            old = Some(page.cursor);
        }
        operations.push(receipt.view.operation_id.clone());
    }
    let expired = match api.events(&caller, &operations[0], old.as_deref(), 128) {
        Err(ReplayError::CursorExpired(expired)) => expired,
        _ => panic!("trusted canonical retention must expire the first operation"),
    };
    let history = api.conversation_history(&caller, &conversation).unwrap();
    assert_eq!(
        expired.retained_floor,
        history.excluded_through[&operations[0]]
    );
    assert_eq!(expired.after, old);
    let null_expired = match api.events(&caller, &operations[0], None, 128) {
        Err(ReplayError::CursorExpired(expired)) => expired,
        _ => panic!("null-after must also precede the genuine floor"),
    };
    let restart = api
        .events(&caller, &operations[0], Some(&expired.restart), 128)
        .unwrap();
    std::fs::write(
        &config.manifest,
        serde_json::to_vec(&json!({
            "operation":operations[0],"secondOperation":operations[1],"oldCursor":old,
            "expired":expired,"nullExpired":null_expired,"restartPage":restart,
            "retention":{"items":config.items,"bytes":config.bytes}
        }))
        .unwrap(),
    )
    .unwrap();
}
