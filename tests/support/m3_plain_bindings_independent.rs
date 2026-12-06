//! Independent A2 frozen metadata and disabled-execution boundary checks.
//! No launcher, Runtime process, Vault value, external service, or native proof.
use crate::{
    Error,
    agent_process::{
        plain_bindings,
        plain_model::{Asset, Deployment},
    },
    definition::{FrozenDefinition, LoadedDefinition, Node, Permission},
    engine::Engine,
    event,
    integration::{
        facade::{Bundle, Integration},
        native::PlainAgentSelection,
        request::Request,
        upgrade,
    },
    permission::{ExecutionPolicy, PermissionPolicy},
    state::FlowStatus,
    store::Store,
};
use rusqlite::{Connection, types::Value as SqlValue};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

fn definition(root: &Path, agents: bool) -> LoadedDefinition {
    let (nodes, edges, runtimes) = if agents {
        (
            json!([
                {"id":"worker","type":"agent","runtime":"original","permission":"require_approval",
                 "workdir_policy":{"deny":["^private/"]},"input":{"template":"public synthetic input"},"output_contract":{"structured":"none"}},
                {"id":"reviewer","type":"agent","runtime":"original","input":{"template":"review"},"output_contract":{"structured":"none"}}
            ]),
            json!([{"id":"s","from":"start","to":"worker"},{"id":"r","from":"worker","to":"reviewer"},{"id":"e","from":"reviewer","to":"end"}]),
            json!({"original":{"command":"nonexistent-independent-runtime","args":["--synthetic"],"idle_ttl":"19s"}}),
        )
    } else {
        (
            json!([
                {"id":"review","type":"approval","input":{"template":"Approve synthetic work"},"approve_edge":"yes","reject_edge":"no"},
                {"id":"gate","type":"gate","input":{"source":"nodes.review.output"},"default_edge":"e"}
            ]),
            json!([{"id":"s","from":"start","to":"review"},{"id":"yes","from":"review","to":"gate"},{"id":"no","from":"review","to":"end"},{"id":"e","from":"gate","to":"end"}]),
            json!({}),
        )
    };
    let path = root.join(if agents { "agents.json" } else { "gate.json" });
    std::fs::write(&path,serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"independent_plain_bindings","contract_version":"1"},"runtimes":runtimes,"nodes":nodes,"edges":edges})).unwrap()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
fn profile() -> Deployment {
    let launcher = Asset {
        path: if cfg!(windows) {
            "C:/Synthetic/absent-independent-launcher.exe".into()
        } else {
            "/synthetic/absent-independent-launcher".into()
        },
        sha256: "7".repeat(64),
        bytes: 37,
    };
    if cfg!(windows) {
        Deployment::WindowsJob { launcher }
    } else {
        Deployment::LinuxCgroup {
            launcher,
            cgroup_root: "/sys/fs/cgroup/synthetic-independent".into(),
        }
    }
}
fn roles() -> BTreeMap<String, Deployment> {
    BTreeMap::from([("worker".into(), profile())])
}
fn marked(root: &Path) -> FrozenDefinition {
    let mut frozen = definition(root, true).freeze();
    frozen.execution_policy = Some(ExecutionPolicy::default());
    plain_bindings::freeze_new(&mut frozen, &roles(), &root.canonicalize().unwrap()).unwrap();
    frozen
}

#[test]
fn independent_a2_absence_legacy_bytes_null_and_duplicates() {
    let root = tempfile::tempdir().unwrap();
    let frozen = definition(root.path(), true).freeze();
    let old = event::encode(&frozen).unwrap();
    assert!(!old.contains("plain_agent_custody"));
    let roundtrip: FrozenDefinition = serde_json::from_str(&old).unwrap();
    assert_eq!(event::encode(&roundtrip).unwrap(), old);
    let mut value = serde_json::to_value(&frozen).unwrap();
    value["plain_agent_custody"] = Value::Null;
    assert!(serde_json::from_value::<FrozenDefinition>(value).is_err());
    let frozen = marked(root.path());
    let value = serde_json::to_value(&frozen).unwrap();
    let descriptor = serde_json::to_string(&value["plain_agent_custody"]).unwrap();
    let field = format!("\"plain_agent_custody\":{descriptor}");
    let raw = serde_json::to_string(&value).unwrap();
    for decoded in [
        serde_json::from_str::<FrozenDefinition>(&raw).unwrap(),
        serde_json::from_slice::<FrozenDefinition>(raw.as_bytes()).unwrap(),
        serde_json::from_reader::<_, FrozenDefinition>(raw.as_bytes()).unwrap(),
        serde_json::from_value::<FrozenDefinition>(value.clone()).unwrap(),
    ] {
        assert_eq!(
            event::encode(&decoded).unwrap(),
            event::encode(&frozen).unwrap()
        );
    }
    assert!(raw.contains(&field));
    let duplicated = raw.replacen(&field, &format!("{field},{field}"), 1);
    assert!(serde_json::from_str::<FrozenDefinition>(&duplicated).is_err());
    let duplicated = raw.replacen("\"worker\":{", "\"worker\":{},\"worker\":{", 1);
    assert!(serde_json::from_str::<FrozenDefinition>(&duplicated).is_err());
    assert!(
        serde_json::from_str::<FrozenDefinition>(&raw.replacen("\"v\":1", "\"v\":1.0", 1)).is_err()
    );
    let oversized_field = format!("\"plain_agent_custody\":{{{}", " ".repeat(1024 * 1024));
    let oversized = raw.replacen("\"plain_agent_custody\":{", &oversized_field, 1);
    assert!(serde_json::from_str::<FrozenDefinition>(&oversized).is_err());
    assert!(serde_json::from_slice::<FrozenDefinition>(oversized.as_bytes()).is_err());
    assert!(serde_json::from_reader::<_, FrozenDefinition>(oversized.as_bytes()).is_err());
}

#[test]
fn independent_a2_freeze_exact_selection_and_atomic_refusals() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().canonicalize().unwrap();
    let mut frozen = definition(root.path(), true).freeze();
    let original = event::encode(&frozen).unwrap();
    for bad in [
        BTreeMap::new(),
        BTreeMap::from([("missing".into(), profile())]),
    ] {
        assert!(plain_bindings::freeze_new(&mut frozen, &bad, &workspace).is_err());
        assert_eq!(event::encode(&frozen).unwrap(), original);
    }
    let mut secret = frozen.clone();
    if let Node::Agent(agent) = &mut secret.definition.nodes[0] {
        agent.secrets = vec!["SYNTHETIC_NAME".into()];
    }
    let before = event::encode(&secret).unwrap();
    assert!(plain_bindings::freeze_new(&mut secret, &roles(), &workspace).is_err());
    assert_eq!(event::encode(&secret).unwrap(), before);
    let gate = definition(root.path(), false);
    let mut nonagent = gate.freeze();
    assert!(
        plain_bindings::freeze_new(
            &mut nonagent,
            &BTreeMap::from([("gate".into(), profile())]),
            &workspace
        )
        .is_err()
    );
    plain_bindings::freeze_new(&mut frozen, &roles(), &workspace).unwrap();
    let descriptor = frozen.plain_agent_custody.as_ref().unwrap();
    assert_eq!(
        descriptor
            .nodes
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["worker"]
    );
    assert_eq!(descriptor.deployments.len(), 1);
    assert_eq!(descriptor.deployments.values().next().unwrap(), &profile());
    assert!(frozen.agent_executor.is_none());
    assert!(frozen.secret_bindings.is_none());
    assert!(frozen.event_privacy.is_none());
    let before = event::encode(&frozen).unwrap();
    assert!(plain_bindings::freeze_new(&mut frozen, &roles(), &workspace).is_err());
    assert_eq!(event::encode(&frozen).unwrap(), before);
}

#[test]
fn independent_a2_shape_and_scope_detect_each_bound_tamper() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().canonicalize().unwrap();
    let frozen = marked(root.path());
    assert!(LoadedDefinition::from_frozen(frozen.clone()).is_ok());
    assert!(plain_bindings::validate_scope(&frozen, &workspace).is_ok());
    for change in 0..8 {
        let mut bad = frozen.clone();
        match change {
            0 => bad
                .runtimes
                .get_mut("original")
                .unwrap()
                .args
                .push("changed".into()),
            1 => {
                let descriptor = bad.plain_agent_custody.as_mut().unwrap();
                let binding = descriptor.nodes.remove("worker").unwrap();
                descriptor.nodes.insert("nonexistent".into(), binding);
            }
            2 => {
                if let Node::Agent(agent) = &mut bad.definition.nodes[0] {
                    agent.secrets = vec!["SYNTHETIC_NAME".into()];
                }
            }
            3 => {
                if let Node::Agent(agent) = &mut bad.definition.nodes[0] {
                    agent.permission = Permission::Inherit;
                }
            }
            4 => {
                if let Node::Agent(agent) = &mut bad.definition.nodes[0] {
                    agent.workdir_policy.deny.push("^other/".into());
                }
            }
            5 => bad.execution_policy.as_mut().unwrap().permission_policy = PermissionPolicy::Auto,
            6 => bad.execution_policy = None,
            7 => {
                bad.plain_agent_custody
                    .as_mut()
                    .unwrap()
                    .nodes
                    .get_mut("worker")
                    .unwrap()
                    .deployment_sha256 = "0".repeat(64)
            }
            _ => unreachable!(),
        }
        assert!(
            plain_bindings::validate_scope(&bad, &workspace).is_err(),
            "tamper {change}"
        );
        if matches!(change, 0 | 1 | 2 | 7) {
            assert!(
                LoadedDefinition::from_frozen(bad).is_err(),
                "shape tamper {change}"
            );
        }
    }
    assert!(plain_bindings::validate_scope(&frozen, &workspace.join("other-workspace")).is_err());
}

fn read_bundle(value: Value) -> crate::Result<Bundle> {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(
            "CREATE TABLE integration_catalog(workflow_id TEXT,revision TEXT,bundle TEXT)",
        )
        .unwrap();
    let revision = event::digest(event::canonical_encode(&value).unwrap().as_bytes());
    connection
        .execute(
            "INSERT INTO integration_catalog VALUES('independent',?1,?2)",
            rusqlite::params![revision, serde_json::to_string(&value).unwrap()],
        )
        .unwrap();
    Bundle::read(&connection, "independent", &revision)
}
#[test]
fn independent_a2_bundle_recomputes_scope_without_workspace_or_asset_reopen() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("retired-workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut frozen = definition(root.path(), true).freeze();
    frozen.execution_policy = Some(ExecutionPolicy::default());
    let workspace = workspace.canonicalize().unwrap();
    plain_bindings::freeze_new(&mut frozen, &roles(), &workspace).unwrap();
    std::fs::remove_dir(&workspace).unwrap();
    let bundle = json!({"definition":frozen,"workspace":workspace,"profile":"read_only_v1"});
    assert!(read_bundle(bundle.clone()).is_ok());
    for pointer in [
        "/definition/definition/nodes/0/permission",
        "/definition/definition/nodes/0/workdir_policy/deny",
        "/definition/execution_policy",
        "/workspace",
    ] {
        let mut bad = bundle.clone();
        *bad.pointer_mut(pointer).unwrap() = match pointer {
            "/definition/definition/nodes/0/permission" => json!("inherit"),
            "/definition/definition/nodes/0/workdir_policy/deny" => json!([]),
            "/definition/execution_policy" => Value::Null,
            _ => json!(workspace.join("changed")),
        };
        assert!(read_bundle(bad).is_err(), "{pointer}");
    }
}

fn logical_rows(connection: &Connection) -> Vec<(String, Vec<Vec<SqlValue>>)> {
    let mut names=connection.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
    let names = names
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut query = connection
                .prepare(&format!(
                    "SELECT * FROM \"{}\" ORDER BY rowid",
                    name.replace('"', "\"\"")
                ))
                .unwrap();
            let columns = query.column_count();
            let rows = query
                .query_map([], |r| {
                    (0..columns)
                        .map(|i| r.get(i))
                        .collect::<rusqlite::Result<Vec<SqlValue>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}
fn request(revision: &str) -> Request {
    Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"independent","revision":revision,"input":{},"idempotencyKey":"independent-plain-start"})).unwrap()).unwrap()
}
fn guard2_api(root: &Path) -> (Integration, PathBuf) {
    let root = dunce::simplified(root);
    let db = root.join("guard2.db");
    drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
    let private = root.join("private-backup");
    crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
    assert_eq!(
        upgrade::guard2(&db, &private.join("original.db")).unwrap(),
        2
    );
    (Integration::open(&db).unwrap(), db)
}

#[test]
fn independent_a2_guard1_selection_refuses_and_guard2_start_is_read_only() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().canonicalize().unwrap();
    let guard1 = Integration::setup(Store::open(&workspace.join("guard1.db")).unwrap()).unwrap();
    assert!(matches!(
        guard1.with_plain_agent_selection(PlainAgentSelection::new(roles()).unwrap()),
        Err(Error::PermissionDenied)
    ));
    assert!(PlainAgentSelection::new(BTreeMap::new()).is_err());
    assert!(PlainAgentSelection::new(BTreeMap::from([("bad.name".into(), profile())])).is_err());
    let loaded = definition(&workspace, true);
    let (api, _db) = guard2_api(&workspace);
    let mut api = api
        .with_plain_agent_selection(PlainAgentSelection::new(roles()).unwrap())
        .unwrap();
    let revision = api
        .register_workflow("independent", &loaded, &workspace)
        .unwrap();
    let bundle = Bundle::read(&api.store.connection, "independent", &revision).unwrap();
    assert!(bundle.definition.plain_agent_custody.is_some());
    assert!(
        api.register_workflow("gate-denied", &definition(&workspace, false), &workspace)
            .is_err()
    );
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "independent", &revision)
        .unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let before = logical_rows(&api.store.connection);
    assert!(matches!(
        api.start(&caller, &request(&revision)),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(logical_rows(&api.store.connection), before);
}

#[tokio::test]
async fn independent_a2_unmarked_workflow_still_completes_without_runtime() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().canonicalize().unwrap();
    let (mut api, _db) = guard2_api(&workspace);
    let loaded = definition(&workspace, false);
    let revision = api
        .register_approval_workflow("independent", &loaded, &workspace)
        .unwrap();
    assert!(
        Bundle::read(&api.store.connection, "independent", &revision)
            .unwrap()
            .definition
            .plain_agent_custody
            .is_none()
    );
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "independent", &revision)
        .unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let receipt = api.start(&caller, &request(&revision)).unwrap();
    let controller = receipt.controller.unwrap();
    let operation = controller.operation_id().to_owned();
    let epoch = controller.epoch();
    let mut live = controller
        .into_live(&caller, Arc::new(|_| Ok(())), None)
        .unwrap();
    assert_eq!(
        live.drive_initial().await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    let pending = api.approvals(&caller, &operation).unwrap();
    assert_eq!(pending.len(), 1);
    let decide = Request::parse(&serde_json::to_vec(&json!({
        "v":1,"action":"decide","operationId":operation,"controllerEpoch":epoch,
        "requestId":pending[0].request_id,"generation":pending[0].generation,"decision":"approve"
    })).unwrap()).unwrap();
    assert!(
        live.control()
            .decide(&caller, &decide)
            .unwrap()
            .continuation_required
    );
    let resume = Request::parse(
        &serde_json::to_vec(&json!({
            "v":1,"action":"continue","operationId":operation,"controllerEpoch":epoch
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        live.continue_operation(&caller, &resume)
            .await
            .unwrap()
            .status,
        FlowStatus::Succeeded
    );
}

#[tokio::test]
async fn independent_a2_core_marked_drive_refuses_without_history_mutation() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().canonicalize().unwrap();
    let db = workspace.join("core.db");
    let loaded = definition(&workspace, true);
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow_prepared(
            "independent_marked",
            &loaded,
            &json!({}),
            &workspace,
            None,
            |frozen| plain_bindings::freeze_new(frozen, &roles(), &workspace),
        )
        .unwrap();
    let before = logical_rows(&store.connection);
    let engine = Engine::new(store, Arc::new(|_| Ok(())));
    assert!(matches!(
        engine.drive("independent_marked").await,
        Err(Error::PermissionDenied)
    ));
    engine.shutdown().await;
    drop(engine);
    let store = Store::open(&db).unwrap();
    assert_eq!(logical_rows(&store.connection), before);
    assert!(
        store
            .flow("independent_marked")
            .unwrap()
            .definition
            .plain_agent_custody
            .is_some()
    );
}
