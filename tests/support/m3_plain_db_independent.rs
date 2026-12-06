//! C1 independent real guarded-admission DB metadata checks. No Agent is driven.
#[cfg(windows)]
#[path = "m3_plain_c2_independent.rs"]
mod c2;
#[cfg(windows)]
#[path = "m3_plain_c3_independent.rs"]
mod c3;
use super::*;
use crate::{
    agent_process::plain_model::{Asset, Deployment},
    definition::LoadedDefinition,
    integration::{
        admission, facade::Bundle, guard, native::PlainAgentSelection, request::Request, upgrade,
    },
};
use rusqlite::{Connection, types::Value as Cell};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::AtomicBool},
};

const NONCE: &str = "01234567-89ab-cdef-0123-456789abcdef";
const WORKFLOW: &str = "independent_plain_db";

struct Lab {
    api: Integration,
    caller: Caller,
    credential: crate::integration::facade::Credential,
    authority: Arc<guard::Authority>,
    definition: LoadedDefinition,
    bundle: Bundle,
    revision: String,
    operation: String,
    root: String,
    node: String,
    input: Value,
    _temp: Option<tempfile::TempDir>,
}
fn fixture(marked: bool) -> Lab {
    fixture_config(marked, None, None, None)
}
// Reviewer-owned shared admission setup. Original C1/C2 defaults are unchanged;
// C3 supplies a retained task directory and real frozen test-only executables.
fn fixture_config(
    marked: bool,
    launcher: Option<Asset>,
    runtime: Option<Value>,
    base: Option<std::path::PathBuf>,
) -> Lab {
    let temp = base.is_none().then(|| tempfile::tempdir().unwrap());
    let base = base.unwrap_or_else(|| dunce::canonicalize(temp.as_ref().unwrap().path()).unwrap());
    let workspace = base.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let path = base.join("flow.json");
    std::fs::write(&path, serde_json::to_vec(&json!({
        "acpflow_version":"1","flow":{"id":"plain_db_definition","contract_version":"1"},
        "runtimes":{"peer":runtime.unwrap_or_else(|| json!({"command":"synthetic-never-executed","args":["--metadata-only"],"idle_ttl":"17s"}))},
        "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval",
           "workdir_policy":{"deny":["^private/"]},"input":{"template":"public-metadata"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"entry","from":"start","to":"worker"},{"id":"done","from":"worker","to":"end"}]
    })).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let db = base.join("ordinary.db");
    drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
    let backup = base.join("protected-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    assert_eq!(
        upgrade::guard2(&db, &backup.join("original.db")).unwrap(),
        2
    );
    let mut api = Integration::open(&db).unwrap();
    if marked {
        let launcher = launcher.unwrap_or_else(|| Asset {
            path: if cfg!(windows) {
                "C:/Synthetic/absent-plain-db.exe".into()
            } else {
                "/synthetic/absent-plain-db".into()
            },
            sha256: "d".repeat(64),
            bytes: 37,
        });
        let deployment = if cfg!(windows) {
            Deployment::WindowsJob { launcher }
        } else {
            Deployment::LinuxCgroup {
                launcher,
                cgroup_root: "/sys/fs/cgroup/synthetic-plain-db".into(),
            }
        };
        api = api
            .with_plain_agent_selection(
                PlainAgentSelection::new(BTreeMap::from([("worker".into(), deployment)])).unwrap(),
            )
            .unwrap();
    }
    let revision = api
        .register_workflow(WORKFLOW, &definition, &workspace)
        .unwrap();
    let bundle = Bundle::read(&api.store.connection, WORKFLOW, &revision).unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
    let root = format!("f_{}", uuid::Uuid::new_v4().simple());
    let node = store::node_instance_id(&root, "worker");
    let authority = Arc::new(guard::Authority {
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        session: caller.session.clone(),
        operation: operation.clone(),
        flow: root.clone(),
        epoch: 1,
        live: AtomicBool::new(true),
        tool_permissions: false,
        questions: false,
        callback_gate: Mutex::new(()),
        lock: Mutex::new(Some(api.store.lock_flow(&operation).unwrap())),
    });
    let input = json!({"public":true});
    let fingerprint = admission::fingerprint(
        WORKFLOW,
        &bundle,
        &input,
        &caller.principal,
        "metadata-fixture",
    )
    .unwrap();
    let admission = admission::Admission {
        catalog: &bundle.definition,
        caller: &caller,
        workflow: WORKFLOW,
        revision: &revision,
        key: "metadata-fixture",
        fingerprint: &fingerprint,
        authority: &authority,
        conversation: None,
    };
    *api.store.integration_context.lock().unwrap() = Some(authority.clone());
    assert!(
        api.store
            .create_integration_flow(
                &root,
                &definition,
                &input,
                &bundle.workspace,
                bundle.definition.execution_policy.clone().unwrap(),
                &admission
            )
            .unwrap()
            .inserted
    );
    api.store.start_node(&node, "public-metadata").unwrap();
    Lab {
        api,
        caller,
        credential,
        authority,
        definition,
        bundle,
        revision,
        operation,
        root,
        node,
        input,
        _temp: temp,
    }
}
fn table_snapshot(c: &Connection) -> Vec<(String, Vec<Vec<Cell>>)> {
    let names: Vec<String> = c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name").unwrap()
        .query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut q = c
                .prepare(&format!(
                    "SELECT * FROM \"{}\" ORDER BY rowid",
                    name.replace('"', "\"\"")
                ))
                .unwrap();
            let count = q.column_count();
            let rows = q
                .query_map([], |r| {
                    (0..count)
                        .map(|i| r.get(i))
                        .collect::<rusqlite::Result<Vec<Cell>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}
fn domain(domain: &str, value: &Value) -> String {
    // Independent construction; does not invoke the product fingerprint helpers.
    fn ordered(value: &Value) -> Value {
        match value {
            Value::Object(fields) => {
                let sorted: BTreeMap<_, _> = fields
                    .iter()
                    .map(|(k, v)| (k.clone(), ordered(v)))
                    .collect();
                Value::Object(sorted.into_iter().collect())
            }
            Value::Array(values) => Value::Array(values.iter().map(ordered).collect()),
            other => other.clone(),
        }
    }
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update([0]);
    h.update(serde_json::to_vec(&ordered(value)).unwrap());
    format!("{:x}", h.finalize())
}
fn metadata(lab: &Lab) -> Result<PlainRequestMetadata> {
    lab.api
        .plain_request_metadata(&lab.caller, &lab.operation, &lab.node, NONCE)
}
fn same_caller(c: &Caller) -> Caller {
    Caller {
        installation: c.installation.clone(),
        principal: c.principal.clone(),
        session: c.session.clone(),
    }
}

#[test]
fn independent_c1_guarded_admission_raw_snapshot_and_request_hashes() {
    let lab = fixture(true);
    let before = table_snapshot(&lab.api.store.connection);
    let result = metadata(&lab).unwrap();
    let wire = result.wire_metadata();
    assert_eq!(result.role(), "worker");
    assert_eq!(wire.origin.operation_id, lab.operation);
    assert_eq!(wire.origin.root_flow_id, lab.root);
    assert_eq!(wire.origin.birth_flow_id, lab.root);
    assert_eq!(wire.origin.physical_node_id, lab.node);
    assert_eq!(wire.origin.attempt, 1);
    assert_eq!(wire.origin.controller_epoch, 1);
    let snapshot: String = lab
        .api
        .store
        .connection
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
            [&lab.root],
            |r| r.get(0),
        )
        .unwrap();
    let stored: Value = serde_json::from_str(&snapshot).unwrap();
    assert_eq!(
        stored["plain_agent_custody"],
        serde_json::to_value(&lab.bundle.definition.plain_agent_custody).unwrap()
    );
    let definition_hash = domain(
        "plain-agent-definition/v1",
        &json!({"snapshot_utf8":snapshot}),
    );
    assert_eq!(wire.origin.definition_hash, definition_hash);
    assert_ne!(
        definition_hash,
        domain(
            "plain-agent-definition/v1",
            &json!({"snapshot_utf8":format!("{snapshot} ")})
        )
    );
    let runtime = serde_json::to_value(&wire.original_runtime).unwrap();
    assert_eq!(
        wire.descriptor.runtime_sha256,
        domain("plain-agent-runtime/v1", &runtime)
    );
    assert_eq!(
        runtime,
        serde_json::to_value(&wire.execution_runtime).unwrap()
    );
    assert_eq!(
        wire.origin.descriptor_hash,
        domain(
            "plain-agent-descriptor/v1",
            &serde_json::to_value(&wire.descriptor).unwrap()
        )
    );
    assert_eq!(
        wire.descriptor.deployment_sha256,
        domain(
            "plain-agent-deployment/v1",
            &serde_json::to_value(&wire.deployment).unwrap()
        )
    );
    let descriptor = serde_json::to_value(&wire.descriptor).unwrap();
    let agent = &stored["definition"]["nodes"][0];
    assert_eq!(
        wire.descriptor.scope_sha256,
        domain(
            "plain-agent-scope/v1",
            &json!({
                "executor":descriptor["executor"],"runtime_sha256":descriptor["runtime_sha256"],
                "deployment_sha256":descriptor["deployment_sha256"],"environment":descriptor["environment"],
                "workspace":descriptor["workspace"],"workspace_path":wire.execution_workspace,
                "workdir_policy":agent["workdir_policy"],"permission":agent["permission"],
                "execution_policy":stored["execution_policy"]
            })
        )
    );
    let mut request = serde_json::to_value(wire).unwrap();
    request.as_object_mut().unwrap().remove("request_hash");
    assert_eq!(
        wire.request_hash,
        domain("plain-agent-request/v1", &request)
    );
    let second = metadata(&lab).unwrap();
    assert_eq!(wire.request_hash, second.wire_metadata().request_hash);
    assert_eq!(before, table_snapshot(&lab.api.store.connection));
}

#[test]
fn independent_c1_wrong_caller_scope_session_operation_node_nonce_refuse_without_writes() {
    let mut lab = fixture(true);
    let before = table_snapshot(&lab.api.store.connection);
    for field in ["installation", "principal", "session"] {
        let mut caller = same_caller(&lab.caller);
        match field {
            "installation" => caller.installation = "0".repeat(32),
            "principal" => caller.principal = format!("pr_{}", "0".repeat(32)),
            _ => caller.session = format!("ses_{}", "0".repeat(32)),
        }
        assert!(
            lab.api
                .plain_request_metadata(&caller, &lab.operation, &lab.node, NONCE)
                .is_err()
        );
    }
    for nonce in ["", "not-a-nonce", "01234567-89AB-cdef-0123-456789abcdef"] {
        assert!(
            lab.api
                .plain_request_metadata(&lab.caller, &lab.operation, &lab.node, nonce)
                .is_err()
        );
    }
    assert!(
        lab.api
            .plain_request_metadata(
                &lab.caller,
                &format!("op_{}", "0".repeat(32)),
                &lab.node,
                NONCE
            )
            .is_err()
    );
    assert!(
        lab.api
            .plain_request_metadata(&lab.caller, &lab.operation, "foreign_root:worker", NONCE)
            .is_err()
    );
    assert_eq!(before, table_snapshot(&lab.api.store.connection));
    let principal = lab.caller.principal.clone();
    let another_session = lab.api.authenticate(&principal, &lab.credential).unwrap();
    lab.api
        .store
        .create_flow(
            "foreign_root",
            &lab.definition,
            &lab.input,
            &lab.bundle.workspace,
        )
        .unwrap();
    let before = table_snapshot(&lab.api.store.connection);
    assert!(
        lab.api
            .plain_request_metadata(&another_session, &lab.operation, &lab.node, NONCE)
            .is_err()
    );
    assert!(
        lab.api
            .plain_request_metadata(&lab.caller, &lab.operation, "foreign_root:worker", NONCE)
            .is_err()
    );
    assert_eq!(before, table_snapshot(&lab.api.store.connection));
}

#[test]
fn independent_c1_current_controller_session_epoch_and_scope_required() {
    let lab = fixture(true);
    let mut injected_cases = 0;
    let mut integrity_refusals = 0;
    for statement in [
        "UPDATE integration_controllers SET epoch=2",
        "UPDATE integration_controllers SET phase='quiescing'",
        "UPDATE integration_sessions SET phase='revoked'",
        "UPDATE integration_principals SET enabled=0",
        "DELETE FROM integration_scopes",
    ] {
        lab.api
            .store
            .connection
            .execute_batch("SAVEPOINT negative_fixture")
            .unwrap();
        let original = table_snapshot(&lab.api.store.connection);
        match lab.api.store.connection.execute_batch(statement) {
            Ok(()) => {
                injected_cases += 1;
                let before = table_snapshot(&lab.api.store.connection);
                assert!(metadata(&lab).is_err(), "{statement}");
                assert_eq!(before, table_snapshot(&lab.api.store.connection));
            }
            Err(rusqlite::Error::SqliteFailure(error, _))
                if statement == "DELETE FROM integration_scopes"
                    && error.code == rusqlite::ErrorCode::ConstraintViolation
                    && error.extended_code == 787 =>
            {
                integrity_refusals += 1;
                // The real operation references this scope. No absent-scope
                // state was created: this is integrity refusal, not a factory
                // rejection of that unexecuted hypothetical state.
                assert_eq!(original, table_snapshot(&lab.api.store.connection));
                assert!(metadata(&lab).is_ok());
                assert_eq!(original, table_snapshot(&lab.api.store.connection));
            }
            Err(error) => panic!("unexpected fixture mutation failure for {statement}: {error}"),
        }
        lab.api
            .store
            .connection
            .execute_batch("ROLLBACK TO negative_fixture; RELEASE negative_fixture")
            .unwrap();
        assert!(metadata(&lab).is_ok());
    }
    assert_eq!(injected_cases, 4);
    assert_eq!(integrity_refusals, 1);
}

#[test]
fn independent_c1_live_node_projection_and_attempt_required() {
    let lab = fixture(true);
    for statement in [
        "UPDATE node_instances SET status='pending'",
        "UPDATE node_instances SET attempt=2",
        "UPDATE flow_instances SET status='succeeded'",
        "UPDATE flow_instances SET current_node_ids='[]'",
    ] {
        lab.api
            .store
            .connection
            .execute_batch("SAVEPOINT negative_node")
            .unwrap();
        let injected = lab.api.store.connection.execute_batch(statement);
        if injected.is_ok() {
            let before = table_snapshot(&lab.api.store.connection);
            assert!(metadata(&lab).is_err(), "{statement}");
            assert_eq!(before, table_snapshot(&lab.api.store.connection));
        }
        // Some immutable projection updates are refused by the original guard.
        // Such a refusal is not represented as execution of metadata validation.
        lab.api
            .store
            .connection
            .execute_batch("ROLLBACK TO negative_node; RELEASE negative_node")
            .unwrap();
        assert!(metadata(&lab).is_ok());
    }
}

#[test]
fn independent_c1_snapshot_workspace_and_birth_history_tamper_cannot_be_accepted() {
    let lab = fixture(true);
    for statement in [
        "UPDATE flow_instances SET definition_snapshot=definition_snapshot||' '",
        "UPDATE flow_instances SET workspace=workspace||'/changed'",
        "UPDATE event_log SET payload='{}' WHERE kind='Start'",
        "UPDATE integration_operations SET flow_id='foreign_root'",
    ] {
        lab.api
            .store
            .connection
            .execute_batch("SAVEPOINT immutable_fault")
            .unwrap();
        let before = table_snapshot(&lab.api.store.connection);
        let injected = lab.api.store.connection.execute_batch(statement);
        if injected.is_ok() {
            assert!(metadata(&lab).is_err(), "{statement}");
        } else {
            assert_eq!(before, table_snapshot(&lab.api.store.connection));
        }
        lab.api
            .store
            .connection
            .execute_batch("ROLLBACK TO immutable_fault; RELEASE immutable_fault")
            .unwrap();
        assert!(metadata(&lab).is_ok());
    }
}

#[test]
fn independent_c1_marked_and_legacy_duplicate_creation_preserve_frozen_bytes() {
    for marked in [false, true] {
        let mut lab = fixture(marked);
        let before = table_snapshot(&lab.api.store.connection);
        let original: String = lab
            .api
            .store
            .connection
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
                [&lab.root],
                |r| r.get(0),
            )
            .unwrap();
        let outcome = lab
            .api
            .store
            .create_flow_with_policy(
                &lab.root,
                &lab.definition,
                &lab.input,
                &lab.bundle.workspace,
                lab.bundle.definition.execution_policy.clone(),
            )
            .unwrap();
        assert!(!outcome.inserted);
        let after: String = lab
            .api
            .store
            .connection
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
                [&lab.root],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(original, after);
        assert_eq!(before, table_snapshot(&lab.api.store.connection));
        assert_eq!(
            serde_json::from_str::<Value>(&after)
                .unwrap()
                .get("plain_agent_custody")
                .is_some(),
            marked
        );
        assert_eq!(metadata(&lab).is_ok(), marked);
    }
}

#[test]
fn independent_c1_public_start_remains_refused_and_nonce_changes_only_request_metadata() {
    let mut lab = fixture(true);
    let before = table_snapshot(&lab.api.store.connection);
    let request = Request::parse(
        &serde_json::to_vec(&json!({"v":1,"action":"start","workflow":WORKFLOW,
        "revision":lab.revision,"input":{},"idempotencyKey":"must-remain-disabled"}))
        .unwrap(),
    )
    .unwrap();
    assert!(lab.api.start(&lab.caller, &request).is_err());
    let a = metadata(&lab).unwrap();
    let b = lab
        .api
        .plain_request_metadata(
            &lab.caller,
            &lab.operation,
            &lab.node,
            "fedcba98-7654-3210-fedc-ba9876543210",
        )
        .unwrap();
    assert_ne!(
        a.wire_metadata().request_hash,
        b.wire_metadata().request_hash
    );
    assert_eq!(a.wire_metadata().origin, b.wire_metadata().origin);
    assert_eq!(before, table_snapshot(&lab.api.store.connection));
    assert!(
        lab.authority
            .live
            .load(std::sync::atomic::Ordering::Acquire)
    );
}
