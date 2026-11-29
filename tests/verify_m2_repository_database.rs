//! Independent namespace boundary: the keyring is outside Git, not the workflow DB.
#![cfg(windows)]
use acpflow::{
    definition::LoadedDefinition, engine::Engine, recovery, state::FlowStatus, store::Store,
    vault::Vault,
};
use serde_json::json;
use std::sync::Arc;

const PASS: &[u8] = b"independent-repository-db-passphrase";
const FAKE: &str = "independent-repository-db-fake-value";
const PEER: &str = r#"
import json, os, sys
for line in sys.stdin:
    q=json.loads(line)
    method=q.get('method')
    if 'id' not in q:
        continue
    if method=='initialize':
        result={'protocolVersion':1,'agentCapabilities':{},'agentInfo':{'name':'repository-boundary','version':'1'}}
    elif method=='session/new':
        result={'sessionId':'independent-repository-session'}
    elif method=='session/prompt':
        if os.environ.get('REPOSITORY_FAKE') != 'independent-repository-db-fake-value':
            raise RuntimeError('independent injection witness missing')
        with open(sys.argv[1], 'w', encoding='utf-8') as f:
            f.write('injection-and-prompt-reached')
        print(json.dumps({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':q['params']['sessionId'],'update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':'repository-boundary-ok'}}}}),flush=True)
        result={'stopReason':'end_turn'}
    else:
        print(json.dumps({'jsonrpc':'2.0','id':q['id'],'error':{'code':-32601,'message':'unsupported'}}),flush=True)
        continue
    print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':result}),flush=True)
"#;
fn python() -> String {
    let out = std::process::Command::new(if cfg!(windows) { "python" } else { "python3" })
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().into()
}
async fn execute(repo: bool) {
    let temp = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let database_parent = root.join(if repo { "fakeRepo" } else { "plain" });
    std::fs::create_dir(&database_parent).unwrap();
    if repo {
        std::fs::create_dir(database_parent.join(".git")).unwrap();
    }
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let database = database_parent.join("state.sqlite");
    let mut store = Store::open(&database).unwrap();
    let vault = Vault::new(&database, &root.join("private/keyring.json")).unwrap();
    vault.initialize(PASS).unwrap();
    let registered = vault.register("REPOSITORY_FAKE", FAKE, PASS).unwrap();
    let peer = root.join("peer.py");
    std::fs::write(&peer, PEER).unwrap();
    let witness = workspace.join("prompt-witness.txt");
    let document = json!({"acpflow_version":"1","flow":{"id":"independent-repository-db","contract_version":"1"},"runtimes":{"peer":{"command":python(),"args":[peer,witness],"secret_env_allowlist":["REPOSITORY_FAKE"]}},"nodes":[{"id":"agent","type":"agent","runtime":"peer","input":{"template":"public repository boundary"},"secrets":["REPOSITORY_FAKE"],"output_contract":{"structured":"none"}}],"edges":[{"id":"begin","from":"start","to":"agent"},{"id":"done","from":"agent","to":"end"}]});
    let definition_file = root.join("flow.json");
    std::fs::write(&definition_file, document.to_string()).unwrap();
    let definition = LoadedDefinition::load(&definition_file).unwrap();
    store
        .create_flow("run", &definition, &json!({}), &workspace)
        .unwrap();
    assert_eq!(
        store
            .flow("run")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes["agent"]["REPOSITORY_FAKE"],
        registered.revision
    );
    recovery::scan(&store).unwrap();
    let engine = Engine::new(store, Arc::new(|_| Ok(())))
        .with_vault(Arc::new(vault.unlock(PASS).unwrap()))
        .unwrap()
        .with_agent_launcher(env!("CARGO_BIN_EXE_acpflow-agent-launcher"));
    let result = engine.drive("run").await;
    engine.shutdown().await;
    let reopened = Store::open(&database).unwrap();
    recovery::scan(&reopened).unwrap();
    let events = reopened.events(Some("run")).unwrap();
    assert!(!serde_json::to_string(&events).unwrap().contains(FAKE));
    eprintln!(
        "independent repository DB repo={repo}: status={:?}; witness={}; launches={:?}",
        result.as_ref().map(|outcome| outcome.status),
        witness.exists(),
        reopened.agent_launches("run").unwrap()
    );
    assert_eq!(
        result.unwrap().status,
        FlowStatus::Succeeded,
        "DB location has no repository restriction in v0.6"
    );
    assert_eq!(
        std::fs::read_to_string(witness).unwrap(),
        "injection-and-prompt-reached"
    );
}
#[tokio::test]
async fn independent_outside_repo_db_control_reaches_injected_peer() {
    execute(false).await;
}
#[tokio::test]
async fn independent_inside_repo_db_with_outside_keyring_reaches_injected_peer() {
    execute(true).await;
}
