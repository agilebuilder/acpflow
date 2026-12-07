//! Independent family checkpoint. No production test oracle; not run yet.
//! Frozen resource declaration: projection tests create no processes or SQL.
//! Real family campaign: concurrency 2, <=3 fan-out items,
//! <=2 roles x 2 loop rounds, Agent timeout 30s/idle TTL 17s, no retries.
//! The old default-500 positive remains a separate open Major and is never rerun.
//! Mixed Code cases: timeout_ms=10000, memory_mb=64, stack_kb=256,
//! output_bytes=4096; 1 concurrent Code worker. Stop observation alone permits
//! <=64 retained VM-progress pages (<=256KiB), dropped=0; execution unchanged.
//! Local retirement case retains idle_ttl=17s and proves explicit local retire,
//! not timer-driven TTL. External per-case watchdog 120s; campaign 1200s.
//! Birth correction adds 3 no-native factory groups under the same watchdogs:
//! <=6 retained task databases/helper copies total, no Runtime/native origins,
//! no additional process, Code work, network, scope constructor or public gate.
use crate::{
    agent_process::{journal, plain_custody::PlainOwner},
    engine::Engine,
    integration::{
        admission, control,
        facade::{Bundle, Caller, Integration},
        guard,
        native::PlainAgentSelection,
        upgrade,
    },
    state::FlowStatus,
    store::{self, Store},
};
use crate::{
    agent_process::{
        plain_bindings,
        plain_model::{Asset, Deployment},
    },
    definition::{FrozenDefinition, LoadedDefinition, Node, Permission},
    event,
    permission::ExecutionPolicy,
};
use futures_util::FutureExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};
use std::{
    collections::BTreeSet,
    panic::{AssertUnwindSafe, resume_unwind},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

fn hash(domain: &str, value: &Value) -> String {
    let mut digest = Sha256::new();
    digest.update(domain.as_bytes());
    digest.update([0]);
    digest.update(event::canonical_encode(value).unwrap().as_bytes());
    format!("{:x}", digest.finalize())
}
fn deployment(number: u8) -> Deployment {
    let launcher = Asset {
        path: format!("C:/Synthetic/family-{number}.exe"),
        sha256: format!("{number:x}").repeat(64),
        bytes: 73,
    };
    Deployment::WindowsJob { launcher }
}
fn parent(root: &Path) -> FrozenDefinition {
    let path = root.join("family.json");
    std::fs::write(&path, serde_json::to_vec(&json!({
        "acpflow_version":"1", "flow":{"id":"family_projection","contract_version":"1"},
        "runtimes":{"peer":{"command":"synthetic-not-executed","args":["fixed"],"idle_ttl":"17s"}},
        "nodes":[
            {"id":"map","type":"agent","runtime":"peer","permission":"require_approval",
             "workdir_policy":{"deny":["^private/"]},"input":{"template":"{{index}}:{{item}}"},
             "output_contract":{"structured":"none"},
             "limits":{"timeout":"30s","retry":{"max_attempts":3,"backoff":"exponential"}},
             "fan_out":{"items":"flow.input.items","max_items":3,"concurrency":2,"failure_policy":"collect"}},
            {"id":"other","type":"agent","runtime":"peer","input":{"template":"other"},"output_contract":{"structured":"none"}}
        ],
        "edges":[{"id":"s","from":"start","to":"map"},{"id":"o","from":"map","to":"other"},{"id":"e","from":"other","to":"end"}]
    })).unwrap()).unwrap();
    let mut frozen = LoadedDefinition::load(&path).unwrap().freeze();
    frozen.execution_policy = Some(ExecutionPolicy::default());
    plain_bindings::freeze_new(
        &mut frozen,
        &BTreeMap::from([
            ("map".into(), deployment(3)),
            ("other".into(), deployment(7)),
        ]),
        root,
    )
    .unwrap();
    frozen
}
// Legal production graph builder is fixture setup, never the assertion oracle.
fn child(parent: &FrozenDefinition) -> FrozenDefinition {
    let loaded = LoadedDefinition::from_frozen_audit(parent.clone()).unwrap();
    let Node::Agent(agent) = &loaded.definition.nodes[0] else {
        panic!("fixture")
    };
    let mut child = loaded.fan_out_child(agent).unwrap().freeze();
    child.execution_policy = parent.execution_policy.clone();
    child.engine_semantics = parent.engine_semantics.clone();
    child
}

#[test]
fn independent_family_projection_exact_single_role_and_scope_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let workspace = dunce::canonicalize(directory.path()).unwrap();
    let parent = parent(&workspace);
    let original = event::encode(&parent).unwrap();
    let mut child = child(&parent);
    plain_bindings::inherit_fan_out(&parent, &mut child, "map", &workspace).unwrap();
    assert_eq!(event::encode(&parent).unwrap(), original);
    assert_eq!(child.definition.nodes.len(), 1);
    let Node::Agent(agent) = &child.definition.nodes[0] else {
        panic!("child is Agent")
    };
    assert!(agent.fan_out.is_none() && agent.on_failure.is_none());
    assert_eq!(agent.limits.retry.max_attempts, 1);
    assert_eq!(agent.input.template, "{{flow.input.prompt}}");
    let descriptor = child.plain_agent_custody.as_ref().unwrap();
    assert_eq!(
        descriptor
            .nodes
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["map"]
    );
    assert_eq!(descriptor.deployments.len(), 1);
    let binding = &descriptor.nodes["map"];
    assert_eq!(
        descriptor.deployments[&binding.deployment_sha256],
        deployment(3)
    );
    assert!(!descriptor.deployments.values().any(|d| d == &deployment(7)));
    let expected = json!({
        "executor":binding.executor,"runtime_sha256":binding.runtime_sha256,
        "deployment_sha256":binding.deployment_sha256,"environment":"inherit-host-parent-v1",
        "workspace":"host-unchanged-v1","workspace_path":workspace.to_str().unwrap(),
        "workdir_policy":agent.workdir_policy,"permission":agent.permission,
        "execution_policy":child.execution_policy,
    });
    assert_eq!(
        binding.scope_sha256,
        hash("plain-agent-scope/v1", &expected)
    );
    assert!(plain_bindings::validate_scope(&child, &workspace).is_ok());
}

#[test]
fn independent_family_projection_rejects_extra_authority_atomically() {
    let directory = tempfile::tempdir().unwrap();
    let workspace = dunce::canonicalize(directory.path()).unwrap();
    let parent = parent(&workspace);
    for alteration in 0..9 {
        let mut bad = child(&parent);
        match alteration {
            0 => {
                if let Node::Agent(a) = &mut bad.definition.nodes[0] {
                    a.permission = Permission::AutoApprove;
                }
            }
            1 => {
                if let Node::Agent(a) = &mut bad.definition.nodes[0] {
                    a.workdir_policy.deny.clear();
                }
            }
            2 => {
                if let Node::Agent(a) = &mut bad.definition.nodes[0] {
                    a.limits.retry.max_attempts = 2;
                }
            }
            3 => {
                if let Node::Agent(a) = &mut bad.definition.nodes[0] {
                    a.input.template = "arbitrary".into();
                }
            }
            4 => bad
                .runtimes
                .get_mut("peer")
                .unwrap()
                .args
                .push("foreign".into()),
            5 => bad.execution_policy = None,
            6 => bad
                .definition
                .nodes
                .push(parent.definition.nodes[1].clone()),
            7 => bad.plain_agent_custody = parent.plain_agent_custody.clone(),
            8 => bad.definition.flow.contract_version = "foreign".into(),
            _ => unreachable!(),
        }
        let before = event::encode(&bad).unwrap();
        assert!(
            plain_bindings::inherit_fan_out(&parent, &mut bad, "map", &workspace).is_err(),
            "alteration {alteration}"
        );
        assert_eq!(
            event::encode(&bad).unwrap(),
            before,
            "partial mutation {alteration}"
        );
    }
    let mut candidate = child(&parent);
    assert!(plain_bindings::inherit_fan_out(&parent, &mut candidate, "other", &workspace).is_err());
    assert!(
        plain_bindings::inherit_fan_out(&parent, &mut candidate, "absent", &workspace).is_err()
    );
    assert!(
        plain_bindings::inherit_fan_out(&parent, &mut candidate, "map", &workspace.join("foreign"))
            .is_err()
    );
}

#[test]
fn independent_family_child_birth_binds_both_exact_descriptors_and_snapshots() {
    let directory = tempfile::tempdir().unwrap();
    let workspace = dunce::canonicalize(directory.path()).unwrap();
    let parent = parent(&workspace);
    let mut child = child(&parent);
    plain_bindings::inherit_fan_out(&parent, &mut child, "map", &workspace).unwrap();
    let raw_parent = event::encode(&parent).unwrap();
    let raw_child = event::encode(&child).unwrap();
    let parent_hash = format!("{:x}", Sha256::digest(raw_parent.as_bytes()));
    let child_hash = format!("{:x}", Sha256::digest(raw_child.as_bytes()));
    let actual = plain_bindings::fan_out_binding(&parent, &child, "map", &parent_hash, &child_hash)
        .unwrap()
        .unwrap();
    let p =
        serde_json::to_value(&parent.plain_agent_custody.as_ref().unwrap().nodes["map"]).unwrap();
    let c =
        serde_json::to_value(&child.plain_agent_custody.as_ref().unwrap().nodes["map"]).unwrap();
    assert_eq!(
        actual,
        json!({"version":1,"parent_snapshot_hash":parent_hash,
        "child_snapshot_hash":child_hash,
        "parent_descriptor_hash":hash("plain-agent-descriptor/v1", &p),
        "child_descriptor_hash":hash("plain-agent-descriptor/v1", &c)})
    );
    assert!(
        plain_bindings::fan_out_binding(&parent, &child, "map", "invalid", &child_hash).is_err()
    );
    let mut legacy = parent.clone();
    legacy.plain_agent_custody = None;
    assert!(
        plain_bindings::fan_out_binding(&legacy, &child, "map", &parent_hash, &child_hash)
            .unwrap()
            .is_none()
    );
}

struct Family {
    api: Integration,
    caller: Caller,
    authority: Arc<guard::Authority>,
    root: PathBuf,
    flow: String,
    host: Option<crate::integration::native::SecretAgentHost>,
}
fn selected_path(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing frozen fixture path {name}"))
}
fn actual_family(kind: &str, mode: &str) -> Family {
    let directory = tempfile::Builder::new()
        .prefix("acpflow-family-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("PLAIN_FAMILY_TASK_ROOT={}", root.display());
    std::fs::create_dir(root.join("workspace")).unwrap();
    let helper = root.join("helper.exe");
    std::fs::copy(selected_path("M3_WIN_NORMAL_LAUNCHER"), &helper).unwrap();
    let bytes = std::fs::read(&helper).unwrap();
    let deployment = Deployment::WindowsJob {
        launcher: Asset {
            path: helper.to_str().unwrap().into(),
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            bytes: bytes.len() as u64,
        },
    };
    let agent = |id: &str, template: &str| {
        json!({"id":id,"type":"agent","runtime":"peer",
        "permission":"require_approval","input":{"template":template},
        "output_contract":{"structured":"none"},
        "limits":{"timeout":"30s","retry":{"max_attempts":1,"backoff":"exponential"}}})
    };
    let (nodes, edges, roles) = match kind {
        "fan" => {
            let mut map = agent("map", "item-{{index}}:{{item}}");
            map["fan_out"] = json!({"items":"flow.input.items","max_items":3,"concurrency":2,"failure_policy":"collect"});
            (
                json!([map]),
                json!([{"id":"s","from":"start","to":"map"},{"id":"e","from":"map","to":"end"}]),
                vec!["map"],
            )
        }
        "loop" | "local" => (
            json!([agent("alpha", "alpha"), agent("beta", "beta")]),
            json!([{"id":"s","from":"start","to":"alpha"},{"id":"b","from":"alpha","to":"beta"},{"id":"e","from":"beta","to":"end"}]),
            vec!["alpha", "beta"],
        ),
        "single" => (
            json!([agent("only", "only")]),
            json!([{"id":"s","from":"start","to":"only"},{"id":"e","from":"only","to":"end"}]),
            vec!["only"],
        ),
        "mixed" => {
            let mut secret = agent("secret", "synthetic secret role");
            secret["runtime"] = json!("secret_peer");
            secret["secrets"] = json!(["ACPFLOW_FAMILY_FIXTURE"]);
            let code = if mode == "mixed_stop" {
                "while (true) {}"
            } else {
                "return {text: input.text, checked: true};"
            };
            (
                json!([agent("plain", "plain"),secret,{"id":"compute","type":"code",
                "input":{"source":"nodes.secret.output"},"code":code,
                "limits":{"timeout_ms":10000,"memory_mb":64,"stack_kb":256,"output_bytes":4096}}]),
                json!([{"id":"s","from":"start","to":"plain"},{"id":"a","from":"plain","to":"secret"},{"id":"c","from":"secret","to":"compute"},{"id":"e","from":"compute","to":"end"}]),
                vec!["plain"],
            )
        }
        _ => panic!("closed scenario"),
    };
    let mut document = json!({"acpflow_version":"1","flow":{"id":"family_actual","contract_version":"1"},
        "runtimes":{"peer":{"command":selected_path("M3_PLAIN_ACP_PYTHON"),
            "args":["-I","-B","-u",Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/m3_plain_family_independent_peer.py"), if kind == "mixed" {"turn"} else {mode}, root],"idle_ttl":"17s"}},
        "nodes":nodes,"edges":edges});
    if kind == "loop" {
        document["loop_region"] = json!({"id":"repeat","max_iterations":2,
            "exit_gate":"false","body":["nodes.alpha","nodes.beta"],"on_exhausted":"e"});
    }
    if kind == "mixed" || kind == "local" {
        let mut runtime = document["runtimes"]["peer"].clone();
        runtime["args"][4] = json!(if kind == "mixed" {
            "secret_turn"
        } else {
            "prompt_barrier"
        });
        let name = if kind == "mixed" {
            "secret_peer"
        } else {
            "second_peer"
        };
        if kind == "mixed" {
            runtime["secret_env_allowlist"] = json!(["ACPFLOW_FAMILY_FIXTURE"]);
        }
        document["runtimes"][name] = runtime;
        document["nodes"][1]["runtime"] = json!(name);
    }
    let definition_path = root.join("family.json");
    std::fs::write(&definition_path, serde_json::to_vec(&document).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&definition_path).unwrap();
    let db = root.join("family.db");
    drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
    let backup = root.join("private-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    assert_eq!(
        upgrade::guard2(&db, &backup.join("original.db")).unwrap(),
        2
    );
    let host = if kind == "mixed" {
        let vault = crate::vault::Vault::new(&db, &backup.join("key.json")).unwrap();
        let pass = b"public-independent-family-fixture-password";
        vault.initialize(pass).unwrap();
        vault
            .register(
                "ACPFLOW_FAMILY_FIXTURE",
                "public-family-synthetic-value",
                pass,
            )
            .unwrap();
        let unlocked = Arc::new(vault.unlock(pass).unwrap());
        Some((
            crate::integration::native::SecretAgentHost::windows(unlocked.clone(), &helper)
                .unwrap(),
            crate::integration::native::SecretAgentHost::windows(unlocked, &helper).unwrap(),
        ))
    } else {
        None
    };
    let mut api = Integration::open(&db)
        .unwrap()
        .with_plain_agent_selection(
            PlainAgentSelection::new(
                roles
                    .into_iter()
                    .map(|role| (role.into(), deployment.clone()))
                    .collect(),
            )
            .unwrap(),
        )
        .unwrap();
    let engine_host = if let Some((api_host, engine_host)) = host {
        api = api.with_secret_agent_host(api_host).unwrap();
        Some(engine_host)
    } else {
        None
    };
    if matches!(kind, "fan" | "loop" | "mixed") {
        assert!(
            api.register_permission_workflow("family_actual", &definition, &root.join("workspace"))
                .is_err(),
            "public family registration remains disabled"
        );
    }
    let revision = api
        .register_plain_family_checkpoint("family_actual", &definition, &root.join("workspace"))
        .unwrap();
    if matches!(kind, "fan" | "loop" | "mixed") {
        assert!(
            Bundle::read(&api.store.connection, "family_actual", &revision).is_err(),
            "public family bundle read remains disabled"
        );
    }
    let bundle =
        Bundle::read_plain_family_checkpoint(&api.store.connection, "family_actual", &revision)
            .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "family_actual", &revision)
        .unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let public_start = crate::integration::request::Request::parse(
        &serde_json::to_vec(&json!({
            "v":1,"action":"start","workflow":"family_actual","revision":revision,
            "input":{"items":["zero","one","two"]},"idempotencyKey":"forbidden-public-family"
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        api.start(&caller, &public_start).is_err(),
        "public selected custody admission remains disabled"
    );
    let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
    let flow = format!("f_{}", uuid::Uuid::new_v4().simple());
    let authority = Arc::new(guard::Authority {
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        session: caller.session.clone(),
        operation: operation.clone(),
        flow: flow.clone(),
        epoch: 1,
        live: AtomicBool::new(true),
        tool_permissions: true,
        questions: false,
        callback_gate: Mutex::new(()),
        lock: Mutex::new(Some(api.store.lock_flow(&operation).unwrap())),
    });
    let input = json!({"items":["zero", "one", "two"],"unchanged":"original-input"});
    let fingerprint = admission::fingerprint(
        "family_actual",
        &bundle,
        &input,
        &caller.principal,
        "family",
    )
    .unwrap();
    let admission = admission::Admission {
        catalog: &bundle.definition,
        caller: &caller,
        workflow: "family_actual",
        revision: &revision,
        key: "family",
        fingerprint: &fingerprint,
        authority: &authority,
        conversation: None,
    };
    *api.store.integration_context.lock().unwrap() = Some(authority.clone());
    assert!(
        api.store
            .create_integration_flow(
                &flow,
                &definition,
                &input,
                &bundle.workspace,
                bundle.definition.execution_policy.clone().unwrap(),
                &admission
            )
            .unwrap()
            .inserted
    );
    Family {
        api,
        caller,
        authority,
        root,
        flow,
        host: engine_host,
    }
}
fn driver(f: &Family) -> Arc<Engine> {
    Arc::new(engine_builder(f))
}
fn engine_builder(f: &Family) -> Engine {
    let store = Store::open_existing_integration(f.api.store.database_path()).unwrap();
    *store.integration_context.lock().unwrap() = Some(f.authority.clone());
    let mut engine = Engine::new(store, Arc::new(|_| Ok(()))).with_plain_custody_checkpoint();
    if let Some(host) = &f.host {
        engine = host
            .configure(engine)
            .unwrap()
            .with_code_worker(selected_path("M3_PLAIN_CODE_WORKER"));
    }
    engine
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn control(f: &Family, engine: &Arc<Engine>) -> control::Control {
    control::Control {
        authority: f.authority.clone(),
        path: f.api.store.database_path().to_owned(),
        engine: Arc::new(Mutex::new(control::EngineState {
            engine: Some(Arc::downgrade(engine)),
            phase: control::DrivePhase::Driving,
        })),
    }
}
fn trace(f: &Family) -> Vec<Value> {
    let mut values = Vec::new();
    for entry in std::fs::read_dir(&f.root).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("family-session-")
            && path.extension().is_some_and(|e| e == "json")
        {
            // A concurrent fixture write can be between truncate and completion.
            // Incomplete bytes provide no barrier evidence; retry via wait_trace.
            if let Ok(value) = serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()) {
                values.push(value);
            }
        }
    }
    values
}
async fn wait_trace(f: &Family, count: usize, per_session: usize) {
    wait_method(f, count, per_session, "session/prompt").await
}
async fn wait_method(f: &Family, count: usize, per_session: usize, method: &str) {
    let start = Instant::now();
    loop {
        if trace(f)
            .iter()
            .filter(|v| {
                v.as_array()
                    .unwrap()
                    .iter()
                    .filter(|e| e["method"] == method)
                    .count()
                    >= per_session
            })
            .count()
            >= count
        {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "family fixture barrier missing"
        );
        tokio::task::yield_now().await;
    }
}
fn immutable_flow(f: &Family, flow: &str) -> (String, String) {
    f.api
        .store
        .connection
        .query_row(
            "SELECT definition_snapshot,input FROM flow_instances WHERE id=?1",
            [flow],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
fn history(f: &Family) -> Vec<(i64, String)> {
    let mut q = f.api.store.connection.prepare("SELECT seq,json_array(event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload) FROM event_log ORDER BY seq").unwrap();
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}
fn private_owner_history(f: &Family) -> BTreeSet<Vec<String>> {
    let mut q = f.api.store.connection.prepare("SELECT role_key,flow_instance_id,owner_node_id,CAST(owner_attempt AS TEXT),runtime_fingerprint,resume_token,CAST(last_event_seq AS TEXT) FROM loop_role_owners UNION SELECT role_key,flow_instance_id,owner_node_id,CAST(owner_attempt AS TEXT),runtime_fingerprint,resume_token,CAST(last_event_seq AS TEXT) FROM loop_session_history").unwrap();
    q.query_map([], |r| {
        (0..7)
            .map(|i| r.get(i))
            .collect::<rusqlite::Result<Vec<String>>>()
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}
fn preserve_prefix(f: &Family, prefix: &[(i64, String)]) {
    let after = history(f);
    assert!(after.len() >= prefix.len());
    assert_eq!(
        &after[..prefix.len()],
        prefix,
        "historical payload bytes changed"
    );
}
async fn finish(f: &mut Family, engine: &Arc<Engine>) {
    engine.shutdown().await;
    f.api.retire_plain_agent_connections().await.unwrap();
    assert!(PlainOwner::retained(&f.api).unwrap().is_empty());
    f.api.store.verify_chain().unwrap();
}

#[test]
fn independent_family_actual_fanout_three_distinct_children_no_collector_runtime_or_double_usage() {
    runtime().block_on(async {
        let mut f = actual_family("fan", "turn");
        let engine = driver(&f);
        let before = immutable_flow(&f, &f.flow);
        let old = history(&f);
        let checked = AssertUnwindSafe(async {
            let result = engine.drive(&f.flow).await.unwrap();
            assert_eq!(result.status, FlowStatus::Succeeded);
            let output = result.output.unwrap();
            assert_eq!(output.usage.input_tokens, Some(0));
            let envelopes = output.structured.as_array().unwrap();
            assert_eq!(envelopes.len(), 3);
            let parent_node = store::node_instance_id(&f.flow, "map");
            let children = f.api.store.fan_out_children(&parent_node, 1).unwrap();
            assert_eq!(children.len(), 3);
            assert!(f.api.store.agent_launches(&f.flow).unwrap().is_empty(), "collector must not launch Runtime");
            let mut nonces = BTreeSet::new();
            for (index, id) in children.iter().enumerate() {
                assert_eq!(envelopes[index]["text"], format!("family:item-{index}:{}", ["zero","one","two"][index]));
                let records = f.api.store.agent_launches(id).unwrap();
                assert_eq!(records.len(), 1);
                let r = &records[0];
                assert!(r.closed && r.authorized && r.ready.is_some());
                assert!(nonces.insert(r.nonce.clone()));
                let purpose = serde_json::to_value(&r.purpose).unwrap();
                assert_eq!(purpose["root_flow_id"], f.flow);
                assert_eq!(purpose["birth_flow_id"], *id);
                let frozen = f.api.store.flow(id).unwrap().definition;
                let d = frozen.plain_agent_custody.as_ref().unwrap();
                assert_eq!(d.nodes.len(), 1);
                assert_eq!(d.deployments.len(), 1);
                assert!(d.nodes.contains_key("map"));
                let raw = immutable_flow(&f, id).0;
                assert_eq!(purpose["definition_hash"], hash("plain-agent-definition/v1", &json!({"snapshot_utf8":raw})));
                let parent_frozen = f.api.store.flow(&f.flow).unwrap().definition;
                let birth_events = f.api.store.events(Some(&f.flow)).unwrap();
                let birth = birth_events.iter().find(|e| e.kind == "FanOutChildStarted" && e.payload["child_flow_id"] == *id).unwrap();
                assert_eq!(birth.payload["plain_binding"], json!({
                    "version":1,"parent_snapshot_hash":format!("{:x}",Sha256::digest(before.0.as_bytes())),
                    "child_snapshot_hash":format!("{:x}",Sha256::digest(raw.as_bytes())),
                    "parent_descriptor_hash":hash("plain-agent-descriptor/v1", &serde_json::to_value(&parent_frozen.plain_agent_custody.as_ref().unwrap().nodes["map"]).unwrap()),
                    "child_descriptor_hash":hash("plain-agent-descriptor/v1", &serde_json::to_value(&d.nodes["map"]).unwrap()),
                }));
                let events = f.api.store.events(Some(id)).unwrap();
                assert_eq!(events.iter().filter(|e| e.kind == "prompt_dispatch").count(), 1);
                assert_eq!(events.iter().filter(|e| e.kind == "usage_update" && e.payload["source"] == "prompt_response").count(), 1);
            }
            let events = f.api.store.events(None).unwrap();
            assert_eq!(events.iter().filter(|e| e.kind == "AgentLaunchStarted").count(), 3);
            assert_eq!(events.iter().filter(|e| e.kind == "FanOutChildStarted").count(), 3);
            let totals = crate::metering::aggregate(events.into_iter()).unwrap();
            assert_eq!(totals.turns, 3);
            assert_eq!(totals.input_tokens.known_sum, 6);
            assert_eq!(totals.output_tokens.known_sum, 9);
            assert_eq!(totals.cache_read_tokens.known_sum, 15);
            assert_eq!(totals.cache_write_tokens.known_sum, 21);
            assert_eq!(trace(&f).len(), 3);
            let sessions = trace(&f).iter().map(|v| v[0]["session"].as_str().unwrap().to_owned()).collect::<BTreeSet<_>>();
            assert_eq!(sessions.len(), 3);
            assert_eq!(immutable_flow(&f, &f.flow), before);
            preserve_prefix(&f, &old);
        }).catch_unwind().await;
        finish(&mut f, &engine).await;
        if let Err(panic) = checked { resume_unwind(panic) }
    });
}

#[test]
fn independent_family_actual_loop_two_roles_reuse_birth_and_typed_transfer_prefix() {
    runtime().block_on(async {
        let mut f = actual_family("loop", "round2_barrier");
        let engine = driver(&f);
        let before = immutable_flow(&f, &f.flow);
        let mut drive = Box::pin(engine.drive(&f.flow));
        let checked = AssertUnwindSafe(async {
            tokio::select! { _=&mut drive => panic!("round2 barrier not reached"), _=wait_trace(&f,1,2)=>{} }
            let old = history(&f);
            let old_owners = private_owner_history(&f);
            std::fs::write(f.root.join("release-round2"), b"release").unwrap();
            assert_eq!(drive.as_mut().await.unwrap().status, FlowStatus::Succeeded);
            preserve_prefix(&f, &old);
            let retained_owners = private_owner_history(&f);
            assert!(old_owners.is_subset(&retained_owners), "private raw owner/hint commitment was rewritten or dropped");
            assert_eq!(immutable_flow(&f, &f.flow), before);
            let events = f.api.store.events(Some(&f.flow)).unwrap();
            assert_eq!(events.iter().filter(|e| e.kind == "LoopSessionTransfer").count(), 2);
            assert_eq!(events.iter().filter(|e| e.kind == "prompt_dispatch").count(), 4);
            assert_eq!(events.iter().filter(|e| e.kind == "usage_update" && e.payload["source"] == "prompt_response").count(), 4);
            assert_eq!(events.iter().filter(|e| e.kind == "AgentLaunchStarted").count(), 2);
            let records = f.api.store.agent_launches(&f.flow).unwrap();
            assert_eq!(records.len(), 2);
            let cutoff = events.last().unwrap().seq;
            for role in ["alpha", "beta"] {
                let born = f.api.store.node(&store::node_instance_id(&f.flow, &format!("@loop/repeat/1/{role}"))).unwrap();
                let current = f.api.store.node(&store::node_instance_id(&f.flow, &format!("@loop/repeat/2/{role}"))).unwrap();
                let record = records.iter().find(|r| r.birth_node_id == born.id).unwrap();
                assert!(record.closed);
                let origin = serde_json::to_value(&record.purpose).unwrap();
                assert_eq!(origin["physical_node_id"], born.id);
                assert_eq!(origin["controller_epoch"], 1);
                assert_ne!(born.id, current.id);
                let binding = || crate::loop_region::NativeRoleBinding { born:&born,birth_attempt:1,current:&current,attempt:1,nonce:&record.nonce };
                let link = crate::loop_region::native_role_link(&f.api.store.connection, &events, binding(), cutoff).unwrap();
                assert!(link.matches(&f.flow, (&born.id,1), (&current.id,1), &record.nonce));
                assert!(!link.matches(&f.flow, (&born.id,1), (&current.id,2), &record.nonce));
                let mut without_transfer = events.clone();
                without_transfer.retain(|e| e.kind != "LoopSessionTransfer" || e.node_instance_id.as_deref() != Some(current.id.as_str()));
                assert!(crate::loop_region::native_role_link(&f.api.store.connection, &without_transfer, binding(), cutoff).is_err());
                assert!(crate::loop_region::native_role_link(&f.api.store.connection, &events, crate::loop_region::NativeRoleBinding { nonce:"foreign", ..binding() }, cutoff).is_err());
                let birth_seq = events.iter().find(|e| e.kind == "SessionReady" && e.node_instance_id.as_deref() == Some(born.id.as_str())).unwrap().seq;
                assert!(crate::loop_region::native_role_link(&f.api.store.connection, &events, binding(), birth_seq).is_err());
                let mut wrong_role = current.clone();
                wrong_role.node_id = if role == "alpha" { "beta" } else { "alpha" }.into();
                assert!(crate::loop_region::native_role_link(&f.api.store.connection, &events,
                    crate::loop_region::NativeRoleBinding { current:&wrong_role, ..binding() }, cutoff).is_err());
                let ready = events.iter().filter(|e| e.kind == "SessionReady" && [born.id.as_str(),current.id.as_str()].contains(&e.node_instance_id.as_deref().unwrap_or(""))).collect::<Vec<_>>();
                assert!(ready.len() >= 2);
                assert!(ready.iter().all(|e| e.payload["agent_launch_nonce"] == record.nonce));
            }
            let traces = trace(&f);
            assert_eq!(traces.len(), 2);
            for t in traces {
                let entries = t.as_array().unwrap();
                assert_eq!(entries.iter().filter(|e| e["method"] == "session/new").count(), 1);
                assert_eq!(entries.iter().filter(|e| e["method"] == "session/prompt").count(), 2);
                let prompts = entries.iter().filter(|e| e["method"] == "session/prompt").collect::<Vec<_>>();
                assert_eq!(prompts[0]["text"], prompts[1]["text"], "roles must keep separate conversations");
            }
            let totals = crate::metering::aggregate(events.into_iter()).unwrap();
            assert_eq!(totals.turns,4);
            assert_eq!(totals.input_tokens.known_sum,8);
            assert_eq!(totals.output_tokens.known_sum,12);
        }).catch_unwind().await;
        std::fs::write(f.root.join("release-round2"), b"release").unwrap();
        drop(drive);
        finish(&mut f, &engine).await;
        if let Err(panic) = checked { resume_unwind(panic) }
    });
}

#[test]
fn independent_family_actual_collect_initialization_failure_closes_each_child_without_prompt() {
    runtime().block_on(async {
        let mut f = actual_family("fan", "init_fail");
        let engine = driver(&f);
        let checked = AssertUnwindSafe(async {
            let result = engine.drive(&f.flow).await.unwrap();
            assert_eq!(result.status, FlowStatus::Succeeded);
            let output = result.output.unwrap();
            let children = output.structured.as_array().unwrap();
            assert_eq!(children.len(), 3);
            assert!(children.iter().all(|c| c["stop_reason"] == "error"));
            let events = f.api.store.events(None).unwrap();
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "AgentLaunchStarted")
                    .count(),
                3
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "AgentLaunchClosed")
                    .count(),
                3
            );
            assert!(!events.iter().any(|e| e.kind == "prompt_dispatch"));
            assert_eq!(
                crate::metering::aggregate(events.into_iter())
                    .unwrap()
                    .turns,
                0
            );
            assert_eq!(trace(&f).len(), 3);
            assert!(trace(&f).iter().all(|t| {
                !t.as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["method"] == "session/prompt")
            }));
        })
        .catch_unwind()
        .await;
        finish(&mut f, &engine).await;
        if let Err(panic) = checked {
            resume_unwind(panic)
        }
    });
}

#[test]
fn independent_family_actual_quarantine_joins_all_parked_children_without_third_prompt() {
    for mode in ["prompt_park", "init_park"] {
        runtime().block_on(async {
        let mut f = actual_family("fan", mode);
        let engine = driver(&f);
        let control = control(&f, &engine);
        let mut drive = Box::pin(engine.drive(&f.flow));
        let checked = AssertUnwindSafe(async {
            let method = if mode == "init_park" { "initialize" } else { "session/prompt" };
            tokio::select! { _=&mut drive=>panic!("parked family completed"), _=wait_method(&f,2,1,method)=>{} }
            assert_eq!(PlainOwner::retained(&f.api).unwrap().len(),2);
            assert!(control.quarantine().is_ok() || !f.authority.live.load(Ordering::Acquire));
            assert!(!f.authority.live.load(Ordering::Acquire));
        }).catch_unwind().await;
        drop(drive);
        // The finally path fences even if a fixture assertion failed before the
        // intended quarantine barrier, retaining actual resources until cleanup.
        let first_fence = control.quarantine();
        assert!(first_fence.is_ok() || matches!(first_fence, Err(crate::Error::Busy)));
        assert!(!f.authority.live.load(Ordering::Acquire));
        control.stop_runtime_after_quarantine().await.unwrap();
        control.quarantine().unwrap();
        let after = f.api.store.events(None).unwrap();
        assert_eq!(after.iter().filter(|e| e.kind == "prompt_dispatch").count(), if mode == "init_park" { 0 } else { 2 });
        assert_eq!(after.iter().filter(|e| e.kind == "AgentLaunchStarted").count(),2);
        let closed = after.iter().filter(|e| e.kind == "AgentLaunchClosed").count();
        assert_eq!(closed,2, "every child native obligation must close");
        assert!(!after.iter().any(|e| e.kind == "IntegrationDriverDetached"));
        assert!(f.authority.lock.lock().unwrap().is_some());
        assert!(PlainOwner::retained(&f.api).unwrap().is_empty());
        finish(&mut f, &engine).await;
        if let Err(panic) = checked { resume_unwind(panic) }
    });
    }
}

#[test]
fn independent_family_actual_explicit_cancel_recovers_inflight_siblings_before_parent_terminal() {
    runtime().block_on(async {
        let mut f = actual_family("fan", "prompt_park");
        let engine = driver(&f);
        let mut drive = Box::pin(engine.drive(&f.flow));
        let checked = AssertUnwindSafe(async {
            tokio::select! { _=&mut drive=>panic!("parked family completed"), _=wait_trace(&f,2,1)=>{} }
            engine.cancel(&f.flow).unwrap();
            assert_eq!(drive.as_mut().await.unwrap().status, FlowStatus::Cancelled);
            let events = f.api.store.events(None).unwrap();
            assert_eq!(events.iter().filter(|e| e.kind == "AgentLaunchStarted").count(),2);
            assert_eq!(events.iter().filter(|e| e.kind == "AgentLaunchClosed").count(),2);
            assert_eq!(events.iter().filter(|e| e.kind == "prompt_dispatch").count(),2);
            let children = f.api.store.fan_out_children(&store::node_instance_id(&f.flow,"map"),1).unwrap();
            assert_eq!(children.len(),2);
            for id in children {
                assert!(f.api.store.flow(&id).unwrap().status.terminal());
                assert!(f.api.store.agent_launches(&id).unwrap().iter().all(|r| r.closed));
            }
            assert!(PlainOwner::retained(&f.api).unwrap().is_empty());
        }).catch_unwind().await;
        drop(drive);
        finish(&mut f, &engine).await;
        if let Err(panic) = checked { resume_unwind(panic) }
    });
}

#[test]
fn independent_family_actual_engine_stop_covers_prestarted_owner_absent_from_pool() {
    for unknown in [false, true] {
        runtime().block_on(async {
            let mut f = actual_family("single", "turn");
            let engine = driver(&f);
            let node = store::node_instance_id(&f.flow, "only");
            f.api.store.start_node(&node, "only").unwrap();
            let nonce = uuid::Uuid::new_v4().to_string();
            let metadata = f
                .api
                .plain_request_metadata(&f.caller, &f.authority.operation, &node, &nonce)
                .unwrap();
            if unknown {
                journal::lose_next_commit_observation();
            } else {
                f.authority.live.store(false, Ordering::Release);
            }
            assert!(PlainOwner::prepare_for_engine(&mut f.api, &f.caller, &metadata).is_err());
            // Restore only the original fixture authority to request its legal
            // quarantine fence, as in the existing guarded admission scaffold.
            f.authority.live.store(true, Ordering::Release);
            assert_eq!(PlainOwner::retained(&f.api).unwrap().len(), 1);
            let control = control(&f, &engine);
            control.quarantine().unwrap();
            control.stop_runtime_after_quarantine().await.unwrap();
            assert!(PlainOwner::retained(&f.api).unwrap().is_empty());
            assert!(
                trace(&f).is_empty(),
                "pre-Started responsibility cannot spawn a peer"
            );
            let records = f.api.store.agent_launches(&f.flow).unwrap();
            assert_eq!(records.len(), usize::from(unknown));
            assert!(
                records
                    .iter()
                    .all(|r| r.closed && !r.authorized && r.ready.is_none())
            );
            let events = f.api.store.events(Some(&f.flow)).unwrap();
            assert!(!events.iter().any(|e| matches!(
                e.kind.as_str(),
                "prompt_dispatch" | "AgentLaunchAuthorized" | "IntegrationDriverDetached"
            )));
            finish(&mut f, &engine).await;
        });
    }
}

struct CodeEpisodeReplay {
    nonce: String,
    granted: u64,
    settled: u64,
    pending: BTreeMap<u64, u64>,
    owned: bool,
}
fn code_slice(episode: &mut CodeEpisodeReplay, slice: &Value, next: &mut u64) {
    let seq = slice["seq"].as_u64().unwrap();
    let milliseconds = slice["milliseconds"].as_u64().unwrap();
    assert_eq!(seq, *next);
    *next += 1;
    assert_eq!(slice["nonce"], episode.nonce);
    assert!((1..=25).contains(&milliseconds));
    assert!(episode.pending.len() < 2);
    assert!(episode.pending.insert(seq, milliseconds).is_none());
    episode.granted += milliseconds;
}
fn verify_successful_code_episodes(
    f: &Family,
    events: &[event::Event],
    ledger: &crate::code::ledger::Ledger,
) {
    // Independent integer accounting; never call the implementation's Ledger
    // transition methods to manufacture this oracle. The real journal/chain
    // additionally authenticates trusted finish provenance and typed receipts.
    f.api.store.verify_chain().unwrap();
    let id = store::node_instance_id(&f.flow, "compute");
    let mut active: Option<CodeEpisodeReplay> = None;
    let mut nonces = BTreeSet::new();
    let mut started = 0u64;
    let mut closed = 0u64;
    let mut next_slice = 1u64;
    let mut revision = 0u64;
    let mut charged = 0u64;
    let mut initialized = 0;
    let mut success: Option<(i64, String)> = None;
    for entry in events.iter().filter(|e| {
        e.node_instance_id.as_deref() == Some(id.as_str()) && e.kind.starts_with("Code")
    }) {
        assert!(success.is_none(), "Code control after committed success");
        let control = &entry.payload["code_control"];
        revision += 1;
        assert_eq!(control["revision"], revision);
        let change = &control["change"];
        match entry.kind.as_str() {
            "CodeInitialized" => {
                initialized += 1;
                assert_eq!(change["action"], "initialize");
                assert_eq!(change["limit_ms"], 10000);
            }
            "CodeEpisodeStarted" => {
                assert!(active.is_none(), "new episode preceded previous close/reap");
                started += 1;
                let nonce = change["nonce"].as_str().unwrap().to_owned();
                assert!(nonces.insert(nonce.clone()), "episode nonce reused");
                let mut episode = CodeEpisodeReplay {
                    nonce,
                    granted: 0,
                    settled: 0,
                    pending: BTreeMap::new(),
                    owned: false,
                };
                let slices = change["slices"].as_array().unwrap();
                assert!((1..=2).contains(&slices.len()));
                for slice in slices {
                    code_slice(&mut episode, slice, &mut next_slice);
                }
                assert!(charged + episode.granted <= 10000);
                active = Some(episode);
            }
            "CodeSliceReserved" => {
                let episode = active.as_mut().unwrap();
                code_slice(episode, &change["slice"], &mut next_slice);
                assert!(charged + episode.granted <= 10000);
            }
            "CodeWorkerOwned" => {
                let episode = active.as_mut().unwrap();
                assert!(!episode.owned);
                assert_eq!(change["identity"]["nonce"], episode.nonce);
                assert!(change["identity"]["pid"].as_u64().unwrap() > 0);
                assert!(!change["identity"]["creation"].as_str().unwrap().is_empty());
                episode.owned = true;
            }
            "CodeSliceSettled" => {
                let episode = active.as_mut().unwrap();
                let seq = change["seq"].as_u64().unwrap();
                assert_eq!(episode.pending.first_key_value().unwrap().0, &seq);
                let slice = episode.pending.remove(&seq).unwrap();
                assert_eq!(change["milliseconds"], slice);
                assert_eq!(change["reaped"], false);
                episode.settled += slice;
            }
            "CodeEpisodeClosed" => {
                let episode = active.take().unwrap();
                assert_eq!(change["nonce"], episode.nonce);
                assert_eq!(
                    episode.settled + episode.pending.values().sum::<u64>(),
                    episode.granted
                );
                let elapsed = change["elapsed_ms"].as_u64().unwrap();
                let e = episode.settled.max(episode.granted.min(elapsed.max(1)));
                assert!((1..=episode.granted).contains(&e));
                charged += e;
                assert!(charged <= 10000);
                closed += 1;
                match change["decision"]["decision"].as_str().unwrap() {
                    "retry" => assert!(charged < 10000, "retry after credit exhaustion"),
                    "success" => {
                        success = Some((
                            entry.seq,
                            change["decision"]["output_hash"]
                                .as_str()
                                .unwrap()
                                .to_owned(),
                        ))
                    }
                    _ => panic!("successful fixture encountered non-retry failure decision"),
                }
            }
            _ => panic!("unexpected Code control in normal success fixture"),
        }
    }
    assert_eq!(initialized, 1);
    assert!((1..=10000).contains(&started));
    assert_eq!(started, closed);
    assert!(active.is_none());
    assert_eq!(ledger.limit_ms, 10000);
    assert_eq!(ledger.spent_ms, charged);
    assert!(ledger.spent_ms >= started && ledger.spent_ms <= ledger.limit_ms);
    assert_eq!(ledger.episode_count, started);
    assert_eq!(ledger.next_seq, next_slice);
    assert!(
        ledger.sealed
            && ledger.owner.is_none()
            && ledger.episode.is_none()
            && ledger.reserved.is_empty()
    );
    let node = f.api.store.node(&id).unwrap();
    assert_eq!(node.attempt, 1);
    let starts = events
        .iter()
        .filter(|e| e.kind == "NodeStart" && e.node_instance_id.as_deref() == Some(id.as_str()))
        .count();
    assert_eq!(starts, 1);
    let completions = events
        .iter()
        .filter(|e| e.kind == "NodeComplete" && e.node_instance_id.as_deref() == Some(id.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(completions.len(), 1);
    let (close_seq, output_hash) = success.unwrap();
    assert_eq!(completions[0].seq, close_seq + 1);
    assert_eq!(completions[0].payload["output_hash"], output_hash);
    assert_eq!(
        format!(
            "{:x}",
            Sha256::digest(node.raw_output_envelope().unwrap().as_bytes())
        ),
        output_hash
    );
    assert!(!events.iter().any(
        |e| matches!(e.kind.as_str(), "NodeFailed" | "NodeCancelled")
            && e.node_instance_id.as_deref() == Some(id.as_str())
    ));
}

#[cfg(feature = "test-hooks")]
async fn current_code_vm(
    f: &Family,
    capture: &crate::code::vm_progress::Capture,
) -> (
    crate::code::vm_progress::Reader,
    crate::code::ledger::Ledger,
) {
    let code = store::node_instance_id(&f.flow, "compute");
    let start = Instant::now();
    loop {
        assert_eq!(
            capture.dropped(),
            0,
            "finite observation capacity exhausted"
        );
        let readers = capture.readers();
        assert!(readers.len() <= 64);
        let materialized = f
            .api
            .store
            .nodes(&f.flow)
            .unwrap()
            .into_iter()
            .any(|node| node.id == code && node.status == crate::state::NodeStatus::Running);
        if materialized
            && let Some(before) = f.api.store.code_ledger(&code).unwrap()
            && let (Some(owner), Some(episode)) = (&before.owner, &before.episode)
            && !before.reserved.is_empty()
        {
            assert_eq!(owner.nonce, episode.nonce);
            let matching = readers
                .into_iter()
                .filter(|r| r.pid() == owner.pid && r.creation() == owner.creation)
                .collect::<Vec<_>>();
            assert!(
                matching.len() <= 1,
                "duplicate observer for actual worker identity"
            );
            if let Some(reader) = matching.into_iter().next() {
                let sample = reader.snapshot();
                if sample.coherent
                    && sample.active
                    && sample.progress >= 2
                    && let Some(after) = f.api.store.code_ledger(&code).unwrap()
                    && after.owner == before.owner
                    && after.episode.as_ref().map(|e| e.nonce.as_str())
                        == Some(episode.nonce.as_str())
                    && after.episode_count == before.episode_count
                    && !after.reserved.is_empty()
                {
                    return (reader, after);
                }
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "current actual Code VM did not enter execution"
        );
        tokio::task::yield_now().await;
    }
}

#[test]
fn independent_family_actual_mixed_plain_secret_code_success_with_declared_budget() {
    runtime().block_on(async {
        let mut f = actual_family("mixed", "mixed_success");
        let engine = Arc::new(engine_builder(&f).with_code_concurrency(1).unwrap());
        let before = immutable_flow(&f, &f.flow);
        let old = history(&f);
        let checked = AssertUnwindSafe(async {
            let result = engine.drive(&f.flow).await.unwrap();
            assert_eq!(result.status, FlowStatus::Succeeded);
            let output = result.output.unwrap();
            assert_eq!(
                output.structured,
                json!({"text":"family:synthetic secret role","checked":true})
            );
            let records = f.api.store.agent_launches(&f.flow).unwrap();
            assert_eq!(records.len(), 2);
            assert!(
                records
                    .iter()
                    .all(|r| r.closed && r.authorized && r.ready.is_some())
            );
            assert_eq!(records.iter().filter(|r| r.purpose.is_some()).count(), 1);
            assert_eq!(records.iter().filter(|r| r.purpose.is_none()).count(), 1);
            assert_ne!(records[0].nonce, records[1].nonce);
            assert!(trace(&f).iter().any(|t| {
                t.as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["method"] == "synthetic_env_confirmed")
            }));
            let events = f.api.store.events(Some(&f.flow)).unwrap();
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "prompt_dispatch")
                    .count(),
                2
            );
            let node = store::node_instance_id(&f.flow, "compute");
            let ledger = f.api.store.code_ledger(&node).unwrap().unwrap();
            verify_successful_code_episodes(&f, &events, &ledger);
            let totals = crate::metering::aggregate(events.into_iter()).unwrap();
            assert_eq!(totals.turns, 2);
            assert_eq!(totals.input_tokens.known_sum, 4);
            assert_eq!(totals.output_tokens.known_sum, 6);
            f.api.retire_plain_agent_connections().await.unwrap();
            assert_eq!(
                f.api.store.code_ledger(&node).unwrap().unwrap(),
                ledger,
                "repeat native cleanup changed Code accounting"
            );
            assert_eq!(immutable_flow(&f, &f.flow), before);
            preserve_prefix(&f, &old);
        })
        .catch_unwind()
        .await;
        finish(&mut f, &engine).await;
        if let Err(panic) = checked {
            resume_unwind(panic)
        }
    });
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_family_actual_mixed_quarantine_closes_both_purposes_and_running_code_once() {
    runtime().block_on(async {
        let mut f = actual_family("mixed", "mixed_stop");
        let capture = crate::code::vm_progress::Capture::new(64).unwrap();
        let observed_worker = selected_path("M3_PLAIN_CODE_OBSERVED_WORKER");
        let engine = Arc::new(engine_builder(&f).with_code_worker(observed_worker).with_code_concurrency(1).unwrap().with_code_vm_progress(capture.clone()).unwrap());
        let control = control(&f,&engine);
        let before = immutable_flow(&f,&f.flow);
        let mut drive = Box::pin(engine.drive(&f.flow));
        let checked = AssertUnwindSafe(async {
            let (reader, ledger) = tokio::select! { _=&mut drive=>panic!("infinite Code ended before quarantine"), observed=current_code_vm(&f,&capture)=>observed };
            assert!((1..=64).contains(&capture.readers().len()));
            assert_eq!(capture.dropped(),0);
            let records = f.api.store.agent_launches(&f.flow).unwrap();
            assert_eq!(records.len(),2);
            assert!(records.iter().all(|r| r.authorized && !r.closed));
            assert!(records.iter().any(|r| r.purpose.is_some()) && records.iter().any(|r| r.purpose.is_none()));
            assert_eq!(ledger.limit_ms,10000);
            assert!(ledger.owner.is_some() && ledger.episode.is_some() && !ledger.reserved.is_empty());
            let owner = ledger.owner.as_ref().unwrap();
            assert_eq!(owner.pid,reader.pid());
            assert_eq!(owner.creation,reader.creation());
            assert!(control.quarantine().is_ok() || !f.authority.live.load(Ordering::Acquire));
        }).catch_unwind().await;
        drop(drive);
        let first_fence = control.quarantine();
        assert!(first_fence.is_ok() || matches!(first_fence, Err(crate::Error::Busy)));
        assert!(!f.authority.live.load(Ordering::Acquire));
        control.stop_runtime_after_quarantine().await.unwrap();
        control.quarantine().unwrap();
        let code = store::node_instance_id(&f.flow,"compute");
        let settled = f.api.store.code_ledger(&code).unwrap().unwrap();
        assert!(settled.owner.is_none() && settled.episode.is_none() && settled.reserved.is_empty());
        assert!(settled.spent_ms<=10000);
        assert!(f.api.store.agent_launches(&f.flow).unwrap().iter().all(|r|r.closed));
        assert!(PlainOwner::retained(&f.api).unwrap().is_empty());
        assert!(crate::acp::callback_scope::Scope::retained_scopes(&f.authority).unwrap().is_empty());
        // VM telemetry establishes entry only. A forcibly retired worker need
        // not run Call::drop; its retained active word is never closure proof.
        assert_eq!(immutable_flow(&f,&f.flow),before);
        assert!(f.authority.lock.lock().unwrap().is_some());
        let unreleased: i64 = f.api.store.connection.query_row("SELECT count(*) FROM secret_pins WHERE flow_instance_id=?1 AND released=0",[&f.flow],|r|r.get(0)).unwrap();
        assert_eq!(unreleased,1,"nonterminal frozen secret revision remains pinned");
        let events = f.api.store.events(Some(&f.flow)).unwrap();
        assert!(!events.iter().any(|e|e.kind=="IntegrationDriverDetached"));
        assert_eq!(events.iter().filter(|e|e.kind=="prompt_dispatch").count(),2);
        assert!(!events.iter().any(|e|e.kind=="NodeComplete" && e.node_instance_id.as_deref()==Some(code.as_str())));
        control.stop_runtime_after_quarantine().await.unwrap();
        assert_eq!(f.api.store.code_ledger(&code).unwrap().unwrap(),settled,"repeat stop debited/refunded Code twice");
        finish(&mut f,&engine).await;
        if let Err(panic)=checked { resume_unwind(panic) }
    });
}

#[test]
fn independent_family_actual_local_role_retirement_preserves_active_sibling() {
    runtime().block_on(async {
        let mut f = actual_family("fan", "prompt_barrier");
        let engine = driver(&f);
        let driver_flow = f.flow.clone();
        let mut drive = Box::pin(engine.drive(&driver_flow));
        let checked = AssertUnwindSafe(async {
            tokio::select! { _=&mut drive=>panic!("sibling barrier not reached"), _=wait_trace(&f,2,1)=>{} }
            let children = f.api.store.fan_out_children(&store::node_instance_id(&f.flow,"map"),1).unwrap();
            assert_eq!(children.len(),2);
            let alpha = store::node_instance_id(&children[0],"map");
            let beta = store::node_instance_id(&children[1],"map");
            let first = f.api.store.agent_launches(&children[0]).unwrap();
            let second = f.api.store.agent_launches(&children[1]).unwrap();
            assert_eq!(first.len(),1);
            assert_eq!(second.len(),1);
            assert!(!first[0].closed && !second[0].closed);
            let sibling = second[0].nonce.clone();
            f.api.retire_plain_role(&f.caller,&alpha).await.unwrap();
            assert!(f.authority.live.load(Ordering::Acquire));
            assert!(f.api.store.agent_launches(&children[0]).unwrap()[0].closed);
            let current = f.api.store.agent_launches(&children[1]).unwrap();
            let beta_record = current.iter().find(|r|r.nonce==sibling).unwrap();
            assert!(!beta_record.closed && beta_record.authorized);
            std::fs::write(f.root.join("release-prompt"),b"release").unwrap();
            let result = drive.as_mut().await.unwrap();
            assert_eq!(result.status,FlowStatus::Succeeded);
            let output = result.output.unwrap();
            let collected = output.structured.as_array().unwrap();
            assert_eq!(collected.len(),3);
            assert!(matches!(collected[0]["stop_reason"].as_str(),Some("error"|"cancelled")));
            assert_eq!(collected[1]["text"],"family:item-1:one");
            assert_eq!(collected[2]["text"],"family:item-2:two");
            let events = f.api.store.events(None).unwrap();
            assert_eq!(events.iter().filter(|e|e.kind=="AgentLaunchStarted").count(),3);
            assert_eq!(events.iter().filter(|e|e.kind=="prompt_dispatch").count(),3);
            assert!(!events.iter().any(|e|e.kind=="IntegrationDriverQuiescing"));
            assert_eq!(f.api.store.node(&beta).unwrap().output_envelope.unwrap().text,"family:item-1:one");
        }).catch_unwind().await;
        std::fs::write(f.root.join("release-prompt"),b"release").unwrap();
        drop(drive);
        finish(&mut f,&engine).await;
        if let Err(panic)=checked { resume_unwind(panic) }
    });
}

struct BirthFixture {
    family: Family,
    parent: store::NodeInstance,
    child: LoadedDefinition,
    _flow_lock: store::DriverLock,
}
fn birth_fixture() -> BirthFixture {
    let mut family = actual_family("fan", "turn");
    let flow = family.api.store.flow(&family.flow).unwrap();
    let loaded = LoadedDefinition::from_frozen_audit(flow.definition).unwrap();
    let Node::Agent(agent) = &loaded.definition.nodes[0] else {
        panic!("collector fixture")
    };
    let context = crate::template::Context {
        flow_input: &flow.input,
        completed: &BTreeMap::new(),
    };
    let batch = crate::fan_out::FrozenBatch::prepare(agent, &context).unwrap();
    let parent_id = store::node_instance_id(&family.flow, "map");
    let flow_lock = family.api.store.lock_flow(&family.flow).unwrap();
    family.api.store.start_node(&parent_id, &batch).unwrap();
    let parent = family.api.store.node(&parent_id).unwrap();
    let child = loaded.fan_out_child(agent).unwrap();
    BirthFixture {
        family,
        parent,
        child,
        _flow_lock: flow_lock,
    }
}
fn application_rows(f: &Family) -> BTreeMap<String, Vec<Vec<String>>> {
    let connection = &f.api.store.connection;
    let mut tables = connection.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
    let names = tables
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut query = connection
                .prepare(&format!("SELECT * FROM \"{}\"", name.replace('"', "\"\"")))
                .unwrap();
            let count = query.column_count();
            let mut rows = query
                .query_map([], |r| {
                    (0..count)
                        .map(|i| r.get_ref(i).map(|v| format!("{v:?}")))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            rows.sort();
            (name, rows)
        })
        .collect()
}
fn no_birth_scope(connection: &rusqlite::Connection, parent: &str, child: &str) {
    let allowed: bool = connection
        .query_row(
            "SELECT acpflow_birth_expected(?1,1,0,?2)",
            rusqlite::params![parent, child],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!allowed, "birth scope escaped factory lifetime");
}

#[test]
fn independent_family_birth_factory_exact_scope_wrong_inputs_reuse_and_unscoped_sql() {
    let mut b = birth_fixture();
    let authority = b.family.authority.clone();
    let gate = crate::integration::birth::Gate::lock(&authority).unwrap();
    let before = application_rows(&b.family);
    assert!(
        b.family
            .api
            .store
            .create_fan_out_child(&b.parent, 0, &b.child)
            .is_err()
    );
    assert!(
        before == application_rows(&b.family),
        "ungated child left artifacts"
    );
    for change in 0..4 {
        let mut parent = b.parent.clone();
        let original_child = b.child.freeze();
        let mut child = LoadedDefinition::from_frozen_audit(original_child.clone()).unwrap();
        assert_eq!(
            event::encode(&child.freeze()).unwrap(),
            event::encode(&original_child).unwrap(),
            "fixture rebuild changed frozen child bytes"
        );
        let mut index = 0;
        match change {
            0 => parent.id.push_str("-foreign"),
            1 => parent.attempt += 1,
            2 => index = 3,
            3 => child
                .runtimes
                .get_mut("peer")
                .unwrap()
                .args
                .push("foreign".into()),
            _ => unreachable!(),
        }
        assert!(
            b.family
                .api
                .store
                .create_guarded_fan_out_child(&parent, index, &child, &gate)
                .is_err(),
            "wrong factory input {change}"
        );
        assert!(
            before == application_rows(&b.family),
            "refused factory changed application rows"
        );
    }
    let mut foreign = birth_fixture();
    let foreign_authority = foreign.family.authority.clone();
    let foreign_gate = crate::integration::birth::Gate::lock(&foreign_authority).unwrap();
    assert!(
        b.family
            .api
            .store
            .create_guarded_fan_out_child(&b.parent, 0, &b.child, &foreign_gate)
            .is_err()
    );
    assert!(before == application_rows(&b.family));
    // A Gate belongs to its real operation, not just matching parent text.
    assert!(
        foreign
            .family
            .api
            .store
            .create_guarded_fan_out_child(&foreign.parent, 0, &foreign.child, &gate)
            .is_err()
    );
    drop(foreign_gate);
    let child_id = b
        .family
        .api
        .store
        .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
        .unwrap();
    let committed = application_rows(&b.family);
    assert!(
        b.family
            .api
            .store
            .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
            .is_err(),
        "committed scope reused"
    );
    assert!(committed == application_rows(&b.family));
    no_birth_scope(&b.family.api.store.connection, &b.parent.id, &child_id);
    assert!(b.family.api.store.connection.execute("INSERT INTO fan_out_children(parent_node_id,parent_attempt,item_index,child_flow_id) VALUES(?1,1,2,?2)",rusqlite::params![b.parent.id,child_id]).is_err());
    assert!(
        b.family
            .api
            .store
            .connection
            .execute(
                "UPDATE fan_out_children SET item_index=2 WHERE child_flow_id=?1",
                [&child_id]
            )
            .is_err()
    );
    assert!(
        b.family
            .api
            .store
            .connection
            .execute(
                "DELETE FROM fan_out_children WHERE child_flow_id=?1",
                [&child_id]
            )
            .is_err()
    );
    assert!(
        committed == application_rows(&b.family),
        "scope-free SQL changed lineage"
    );
    assert!(trace(&b.family).is_empty() && trace(&foreign.family).is_empty());
    b.family.api.store.verify_chain().unwrap();
    drop(gate);
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_family_birth_factory_hook_rollback_revocation_and_held_lock_loss() {
    for mode in ["wrong_child", "revoke", "lock_loss"] {
        let mut b = birth_fixture();
        let authority = b.family.authority.clone();
        let parent = b.parent.id.clone();
        let actual_child = crate::fan_out::child_id(&b.parent, 0);
        let held = Arc::new(Mutex::new(None::<store::DriverLock>));
        let retained = held.clone();
        let hook_authority = authority.clone();
        let before = application_rows(&b.family);
        b.family.api.store.before_projection(move |tx| match mode {
            "wrong_child" => {
                let allowed: bool = tx
                    .query_row(
                        "SELECT acpflow_birth_expected(?1,1,0,?2)",
                        rusqlite::params![parent, format!("{actual_child}-foreign")],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(
                    !allowed,
                    "wrong-child function call acquired birth authority"
                );
            }
            "revoke" => hook_authority.live.store(false, Ordering::Release),
            "lock_loss" => *retained.lock().unwrap() = hook_authority.lock.lock().unwrap().take(),
            _ => unreachable!(),
        });
        let gate = crate::integration::birth::Gate::lock(&authority).unwrap();
        assert!(
            b.family
                .api
                .store
                .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
                .is_err(),
            "hook did not fence birth {mode}"
        );
        if mode == "lock_loss" {
            *authority.lock.lock().unwrap() = held.lock().unwrap().take();
        }
        assert!(
            before == application_rows(&b.family),
            "partial child/event/outbox projection survived rollback"
        );
        no_birth_scope(
            &b.family.api.store.connection,
            &b.parent.id,
            &crate::fan_out::child_id(&b.parent, 0),
        );
        assert!(b.family.api.store.connection.is_autocommit());
        assert!(trace(&b.family).is_empty());
        drop(gate);
        if mode == "revoke" {
            assert!(crate::integration::birth::Gate::lock(&authority).is_err());
        } else {
            let gate = crate::integration::birth::Gate::lock(&authority).unwrap();
            assert!(
                b.family
                    .api
                    .store
                    .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
                    .is_ok(),
                "failed transaction retained scope"
            );
        }
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_family_birth_factory_panic_cross_connection_and_sql_reentry_clear_scope() {
    let mut b = birth_fixture();
    let authority = b.family.authority.clone();
    let parent = b.parent.id.clone();
    let child = crate::fan_out::child_id(&b.parent, 0);
    let other = Store::open_existing_integration(b.family.api.store.database_path()).unwrap();
    let root_flow = b.family.flow.clone();
    let denied = other
        .connection
        .execute(
            "UPDATE flow_instances SET status=status WHERE id=?1",
            [&root_flow],
        )
        .unwrap_err();
    assert!(matches!(
        denied,
        rusqlite::Error::SqliteFailure(_, Some(ref message))
            if message == "integration authority required"
    ));
    let before = application_rows(&b.family);
    let seen = Arc::new(AtomicBool::new(false));
    let observed = seen.clone();
    b.family.api.store.before_projection(move |tx| {
        // This is SQL transaction reentry rejection, not a forged BirthKey or
        // a second Gate lock that would deadlock the same callback mutex.
        assert!(tx.execute_batch("BEGIN IMMEDIATE").is_err());
        no_birth_scope(&other.connection, &parent, &child);
        assert!(
            other
                .connection
                .execute(
                    "UPDATE flow_instances SET status=status WHERE id=?1",
                    [&root_flow]
                )
                .is_err()
        );
        observed.store(true, Ordering::Release);
        panic!("independent birth unwind injection");
    });
    let gate = crate::integration::birth::Gate::lock(&authority).unwrap();
    let failed = std::panic::catch_unwind(AssertUnwindSafe(|| {
        b.family
            .api
            .store
            .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
    }));
    assert!(failed.is_err() && seen.load(Ordering::Acquire));
    assert!(b.family.api.store.connection.is_autocommit());
    assert!(
        before == application_rows(&b.family),
        "unwind retained child/event/outbox writes"
    );
    no_birth_scope(
        &b.family.api.store.connection,
        &b.parent.id,
        &crate::fan_out::child_id(&b.parent, 0),
    );
    let id = b
        .family
        .api
        .store
        .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
        .unwrap();
    assert_eq!(
        b.family
            .api
            .store
            .fan_out_children(&b.parent.id, 1)
            .unwrap(),
        vec![id]
    );
    assert!(trace(&b.family).is_empty());
    b.family.api.store.verify_chain().unwrap();
}

#[cfg(feature = "test-hooks")]
mod boundary {
    //! New bounded nonnative checkpoint, separate from the original fifteen.
    //! Exactly three groups, <=9 retained task DB/helper copies (2+5+2), no
    //! Runtime/native origin/Code worker/model/network/observer-page execution.
    //! Same per-DB frozen three-item batch; 120s/group, 600s aggregate, first red.
    //! Faults are closed selectors consumed by the real factory with its sole
    //! private BirthKey. Tests receive observations, never Scope or permission.
    use super::*;
    use crate::integration::birth::{Gate, TestFault};

    fn refused_without_artifacts(b: &BirthFixture, before: &BTreeMap<String, Vec<Vec<String>>>) {
        assert!(b.family.api.store.connection.is_autocommit());
        assert!(
            *before == application_rows(&b.family),
            "refused birth changed application rows"
        );
        assert!(
            b.family
                .api
                .store
                .fan_out_children(&b.parent.id, b.parent.attempt)
                .unwrap()
                .is_empty()
        );
        assert!(
            trace(&b.family).is_empty(),
            "factory-only case launched a Runtime"
        );
    }

    #[test]
    fn independent_birth_boundary_reentry_poison_and_connection_locality() {
        for fault in [TestFault::Reenter, TestFault::Poison] {
            let mut b = birth_fixture();
            let authority = b.family.authority.clone();
            let context = b.family.api.store.integration_birth.clone();
            let before = application_rows(&b.family);
            context.test_fault(fault);
            let gate = Gate::lock(&authority).unwrap();
            let result = b
                .family
                .api
                .store
                .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate);
            assert!(result.is_err(), "real next stage accepted reentry/poison");
            let outcome = context
                .test_outcome()
                .expect("real factory fault site not reached");
            assert!(outcome.calls.is_empty());
            refused_without_artifacts(&b, &before);
            assert!(context.test_outcome().is_none(), "outcome was not one-shot");
            match fault {
                TestFault::Reenter => {
                    assert!(outcome.reentered_busy && !outcome.poisoned);
                    no_birth_scope(
                        &b.family.api.store.connection,
                        &b.parent.id,
                        &crate::fan_out::child_id(&b.parent, 0),
                    );
                    let child = b
                        .family
                        .api
                        .store
                        .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
                        .unwrap();
                    assert_eq!(
                        b.family
                            .api
                            .store
                            .fan_out_children(&b.parent.id, 1)
                            .unwrap(),
                        vec![child]
                    );
                    assert!(context.test_outcome().is_none(), "fault silently replayed");
                }
                TestFault::Poison => {
                    assert!(outcome.poisoned && !outcome.reentered_busy);
                    // A poisoned mutex must remain fail-closed, including SQL;
                    // dropping the Scope may remove authority, not clear poison.
                    let denied = b.family.api.store.connection.query_row(
                        "SELECT acpflow_birth_expected(?1,1,0,?2)",
                        rusqlite::params![b.parent.id, crate::fan_out::child_id(&b.parent, 0)],
                        |row| row.get::<_, bool>(0),
                    );
                    assert!(denied.is_err(), "poison normalized to a usable Context");
                    assert!(
                        b.family
                            .api
                            .store
                            .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
                            .is_err()
                    );
                    refused_without_artifacts(&b, &before);
                    // A genuinely different Store registers a fresh local
                    // Context. Only the original actual Authority is installed;
                    // no scope or constructor is transferred between Stores.
                    let mut fresh =
                        Store::open_existing_integration(b.family.api.store.database_path())
                            .unwrap();
                    *fresh.integration_context.lock().unwrap() = Some(authority.clone());
                    no_birth_scope(
                        &fresh.connection,
                        &b.parent.id,
                        &crate::fan_out::child_id(&b.parent, 0),
                    );
                    assert!(fresh.integration_birth.test_outcome().is_none());
                    let child = fresh
                        .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
                        .unwrap();
                    assert_eq!(
                        fresh.fan_out_children(&b.parent.id, 1).unwrap(),
                        vec![child]
                    );
                    fresh.verify_chain().unwrap();
                    assert!(
                        b.family
                            .api
                            .store
                            .connection
                            .query_row(
                                "SELECT acpflow_birth_expected(?1,1,0,?2)",
                                rusqlite::params![
                                    b.parent.id,
                                    crate::fan_out::child_id(&b.parent, 0)
                                ],
                                |row| row.get::<_, bool>(0),
                            )
                            .is_err(),
                        "fresh Store repaired another Context's poison"
                    );
                }
                _ => unreachable!(),
            }
            assert!(trace(&b.family).is_empty());
            b.family.api.store.verify_chain().unwrap();
        }
    }

    #[test]
    fn independent_birth_boundary_armed_tuple_mismatch_and_single_use_latch() {
        for fault in [
            TestFault::WrongParent,
            TestFault::WrongAttempt,
            TestFault::WrongIndex,
            TestFault::WrongChild,
            TestFault::ConsumeThenReuse,
        ] {
            let mut b = birth_fixture();
            let authority = b.family.authority.clone();
            let context = b.family.api.store.integration_birth.clone();
            let before = application_rows(&b.family);
            context.test_fault(fault);
            let gate = Gate::lock(&authority).unwrap();
            let result = b
                .family
                .api
                .store
                .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate);
            assert!(
                result.is_err(),
                "unchanged real lineage INSERT/verify accepted a spent/failed latch"
            );
            let outcome = context
                .test_outcome()
                .expect("armed factory site not reached");
            assert!(!outcome.poisoned && !outcome.reentered_busy);
            let expected = if matches!(fault, TestFault::ConsumeThenReuse) {
                vec![true, false]
            } else {
                vec![false, false]
            };
            assert_eq!(
                outcome.calls, expected,
                "wrong tuple or reused permit became eligible"
            );
            refused_without_artifacts(&b, &before);
            no_birth_scope(
                &b.family.api.store.connection,
                &b.parent.id,
                &crate::fan_out::child_id(&b.parent, 0),
            );
            let child = b
                .family
                .api
                .store
                .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate)
                .unwrap();
            assert_eq!(
                b.family
                    .api
                    .store
                    .fan_out_children(&b.parent.id, 1)
                    .unwrap(),
                vec![child]
            );
            assert!(
                context.test_outcome().is_none(),
                "one-shot fault escaped its factory call"
            );
            assert!(trace(&b.family).is_empty());
            b.family.api.store.verify_chain().unwrap();
        }
    }

    #[test]
    fn independent_birth_boundary_actual_principal_and_quarantine_admission_denial() {
        {
            let mut b = birth_fixture();
            let authority = b.family.authority.clone();
            let principal = b.family.caller.principal.clone();
            b.family.api.revoke_principal(&principal).unwrap();
            let enabled: bool = b
                .family
                .api
                .store
                .connection
                .query_row(
                    "SELECT enabled FROM integration_principals WHERE principal_id=?1",
                    [&principal],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!enabled);
            assert!(
                authority.live.load(Ordering::Acquire),
                "test only covered in-memory revocation"
            );
            let after_revocation = application_rows(&b.family);
            // Gate remains available: the real factory's fresh persisted-root
            // authorization, rather than a successful administrative update,
            // must be what refuses this child creation.
            let gate = Gate::lock(&authority).unwrap();
            assert!(matches!(
                b.family
                    .api
                    .store
                    .create_guarded_fan_out_child(&b.parent, 0, &b.child, &gate),
                Err(crate::Error::PermissionDenied)
            ));
            refused_without_artifacts(&b, &after_revocation);
            no_birth_scope(
                &b.family.api.store.connection,
                &b.parent.id,
                &crate::fan_out::child_id(&b.parent, 0),
            );
        }
        runtime().block_on(async {
            let BirthFixture {
                mut family,
                parent,
                child,
                _flow_lock: flow_lock,
            } = birth_fixture();
            drop(flow_lock);
            let engine = driver(&family); // Builds no Runtime/Code process.
            let ctl = control(&family, &engine);
            let checked = AssertUnwindSafe(async {
                ctl.quarantine().unwrap();
                let phase: String = family
                    .api
                    .store
                    .connection
                    .query_row(
                        "SELECT phase FROM integration_controllers WHERE operation_id=?1",
                        [&family.authority.operation],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(phase, "quiescing");
                assert!(!family.authority.live.load(Ordering::Acquire));
                assert!(matches!(
                    Gate::lock(&family.authority),
                    Err(crate::Error::PermissionDenied)
                ));
                let after_fence = application_rows(&family);
                assert!(
                    family
                        .api
                        .store
                        .create_fan_out_child(&parent, 0, &child)
                        .is_err()
                );
                assert!(
                    after_fence == application_rows(&family),
                    "post-quarantine factory wrote child artifacts"
                );
                assert!(
                    family
                        .api
                        .store
                        .fan_out_children(&parent.id, 1)
                        .unwrap()
                        .is_empty()
                );
                no_birth_scope(
                    &family.api.store.connection,
                    &parent.id,
                    &crate::fan_out::child_id(&parent, 0),
                );
                assert!(trace(&family).is_empty());
                let events = family.api.store.events(Some(&family.flow)).unwrap();
                assert_eq!(
                    events
                        .iter()
                        .filter(|e| e.kind == "IntegrationDriverQuiescing")
                        .count(),
                    1
                );
                assert!(!events.iter().any(|e| matches!(
                    e.kind.as_str(),
                    "FanOutChildStarted" | "AgentLaunchStarted" | "IntegrationDriverDetached"
                )));
                family.api.store.verify_chain().unwrap();
                // This is actual quarantine admission denial, not direct testing
                // of a live scope after epoch promotion or session mutation. Those
                // unsupported setup routes are explicitly not claimed here.
            })
            .catch_unwind()
            .await;
            engine.shutdown().await;
            drop(ctl);
            drop(engine);
            // Runtime drop cancels its remaining idle Weak-Pool maintenance
            // task; no Runtime/Code process or native responsibility was born.
            if let Err(panic) = checked {
                resume_unwind(panic)
            }
        });
    }
}
// Independent history-only campaign: three finite groups, <=120s/group and
// <=600s serial campaign. Two real task DBs; no Engine, Runtime, Code worker,
// native helper, network, or observer pages. Synthetic rows below deliberately
// use placeholder hashes: they test grammar, never authenticated-chain authority.
#[cfg(feature = "test-hooks")]
mod history {
    use crate::integration::{
        controller_history,
        facade::{Caller, Controller, ControllerPhase, Integration},
        request::Request,
    };
    use crate::{definition::LoadedDefinition, store::Store};
    use rusqlite::{Connection, params};
    use serde_json::{Value, json};

    fn memory() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE event_log(seq INTEGER PRIMARY KEY,event_id TEXT,prev_hash TEXT,hash TEXT,content_hash TEXT,ts TEXT,flow_instance_id TEXT,node_instance_id TEXT,kind TEXT,payload TEXT);
            CREATE TABLE integration_operations(operation_id TEXT,flow_id TEXT,principal_id TEXT,session_id TEXT,revision TEXT);
            CREATE TABLE integration_controllers(operation_id TEXT,principal_id TEXT,session_id TEXT,epoch INTEGER,phase TEXT);
            INSERT INTO integration_operations VALUES('op','root','owner','birth','rev');
            INSERT INTO integration_controllers VALUES('op','owner','birth',1,'active');").unwrap();
        row(&db, "start", "Start", "{}");
        row(&db, "root:integration-bound", "IntegrationOperationBound", &json!({"version":1,"operation_id":"op","revision":"rev","principal_id":"owner","session_id":"birth"}).to_string());
        db
    }
    fn row(db: &Connection, id: &str, kind: &str, raw: &str) {
        db.execute("INSERT INTO event_log(event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload) VALUES(?1,'placeholder','placeholder','placeholder','synthetic','root',NULL,?2,?3)", params![id,kind,raw]).unwrap();
    }
    fn stopped() -> Value {
        json!({"version":1,"operation_id":"op","controller_epoch":1,"reason":"detach_driver"})
    }
    fn attached() -> Value {
        json!({"version":1,"operation_id":"op","previous_epoch":1,"controller_epoch":2,"principal_id":"owner","session_id":"next","detached_event_id":"root:controller-closed:1"})
    }
    fn quiesce(db: &Connection) {
        row(
            db,
            "root:controller-quiescing:1",
            "IntegrationDriverQuiescing",
            &stopped().to_string(),
        );
        db.execute("UPDATE integration_controllers SET phase='quiescing'", [])
            .unwrap();
    }
    fn detached(db: &Connection) {
        quiesce(db);
        row(
            db,
            "root:controller-closed:1",
            "IntegrationDriverDetached",
            &stopped().to_string(),
        );
        db.execute("UPDATE integration_controllers SET phase='detached'", [])
            .unwrap();
    }
    fn acquired() -> Connection {
        let db = memory();
        detached(&db);
        row(
            &db,
            "root:controller-attached:2",
            "IntegrationDriverAttached",
            &attached().to_string(),
        );
        db.execute(
            "UPDATE integration_controllers SET session_id='next',epoch=2,phase='active'",
            [],
        )
        .unwrap();
        db
    }
    fn expect(db: &Connection, epoch: u64, session: &str, phase: ControllerPhase) {
        let current = controller_history::read(db, "op").unwrap();
        assert_eq!(current.epoch, epoch);
        assert_eq!(current.session, session);
        assert_eq!(current.phase, phase);
    }
    fn refuse(db: &Connection, label: &str) {
        assert!(
            controller_history::read(db, "op").is_err(),
            "accepted {label}"
        );
    }

    #[test]
    fn independent_controller_history_synthetic_sequence_and_identity_projection() {
        let db = memory();
        expect(&db, 1, "birth", ControllerPhase::Active);
        quiesce(&db);
        expect(&db, 1, "birth", ControllerPhase::Quiescing);
        row(
            &db,
            "root:controller-closed:1",
            "IntegrationDriverDetached",
            &stopped().to_string(),
        );
        db.execute("UPDATE integration_controllers SET phase='detached'", [])
            .unwrap();
        expect(&db, 1, "birth", ControllerPhase::Detached);
        let db = acquired();
        expect(&db, 2, "next", ControllerPhase::Active);
        let birth: String = db
            .query_row("SELECT session_id FROM integration_operations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(birth, "birth");
        for sql in [
            "UPDATE event_log SET event_id='wrong' WHERE kind='IntegrationDriverAttached'",
            "UPDATE event_log SET flow_instance_id='other' WHERE kind='IntegrationDriverAttached'",
            "UPDATE event_log SET node_instance_id='root:node' WHERE kind='IntegrationDriverAttached'",
            "UPDATE integration_controllers SET epoch=3",
            "UPDATE integration_controllers SET principal_id='other'",
            "UPDATE integration_controllers SET session_id='birth'",
            "UPDATE integration_controllers SET phase='detached'",
            "UPDATE integration_operations SET principal_id='other'",
            "UPDATE integration_operations SET session_id='other'",
            "UPDATE integration_operations SET revision='other'",
        ] {
            let db = acquired();
            db.execute(sql, []).unwrap();
            refuse(&db, sql);
        }
        for (field, value) in [
            ("previous_epoch", json!(0)),
            ("controller_epoch", json!(3)),
            ("principal_id", json!("other")),
            ("session_id", json!("bad session")),
            ("detached_event_id", json!("other")),
            ("operation_id", json!("other")),
        ] {
            let db = acquired();
            let mut payload = attached();
            payload[field] = value;
            db.execute(
                "UPDATE event_log SET payload=?1 WHERE kind='IntegrationDriverAttached'",
                [payload.to_string()],
            )
            .unwrap();
            refuse(&db, field);
        }
        let db = memory();
        row(
            &db,
            "root:controller-closed:1",
            "IntegrationDriverDetached",
            &stopped().to_string(),
        );
        db.execute("UPDATE integration_controllers SET phase='detached'", [])
            .unwrap();
        refuse(&db, "nonterminal detach skips Quiescing");
        let db = acquired();
        row(
            &db,
            "root:controller-attached:2",
            "IntegrationDriverAttached",
            &attached().to_string(),
        );
        refuse(&db, "duplicate acquisition");
    }

    #[test]
    fn independent_controller_history_raw_closed_payload_and_terminal_markers() {
        let valid = stopped().to_string();
        for (label, raw) in [
            (
                "duplicate",
                format!("{},\"version\":1}}", valid.trim_end_matches('}')),
            ),
            (
                "unknown",
                format!("{},\"extra\":true}}", valid.trim_end_matches('}')),
            ),
            (
                "null",
                valid.replace("\"controller_epoch\":1", "\"controller_epoch\":null"),
            ),
            (
                "bool",
                valid.replace("\"controller_epoch\":1", "\"controller_epoch\":true"),
            ),
            (
                "float",
                valid.replace("\"controller_epoch\":1", "\"controller_epoch\":1.0"),
            ),
            (
                "negative",
                valid.replace("\"controller_epoch\":1", "\"controller_epoch\":-1"),
            ),
            (
                "range",
                valid.replace(
                    "\"controller_epoch\":1",
                    "\"controller_epoch\":9007199254740992",
                ),
            ),
            (
                "u64 overflow",
                valid.replace(
                    "\"controller_epoch\":1",
                    "\"controller_epoch\":18446744073709551616",
                ),
            ),
            (
                "marker null",
                format!(
                    "{},\"_engine_audit_only\":null}}",
                    valid.trim_end_matches('}')
                ),
            ),
            (
                "marker false",
                format!(
                    "{},\"_engine_audit_only\":false}}",
                    valid.trim_end_matches('}')
                ),
            ),
            (
                "nonterminal marker",
                format!(
                    "{},\"_engine_audit_only\":true}}",
                    valid.trim_end_matches('}')
                ),
            ),
        ] {
            let db = memory();
            row(
                &db,
                "root:controller-quiescing:1",
                "IntegrationDriverQuiescing",
                &raw,
            );
            db.execute("UPDATE integration_controllers SET phase='quiescing'", [])
                .unwrap();
            refuse(&db, label);
        }
        for kind in ["IntegrationOperationBound", "IntegrationDriverAttached"] {
            for suffix in [",\"_engine_audit_only\":true}", ",\"session_id\":\"next\"}"] {
                let db = acquired();
                let raw: String = db
                    .query_row("SELECT payload FROM event_log WHERE kind=?1", [kind], |r| {
                        r.get(0)
                    })
                    .unwrap();
                db.execute(
                    "UPDATE event_log SET payload=?1 WHERE kind=?2",
                    params![format!("{}{suffix}", raw.trim_end_matches('}')), kind],
                )
                .unwrap();
                refuse(&db, kind);
            }
        }
        for (label, marker) in [
            ("terminal missing", ""),
            ("terminal false", ",\"_engine_audit_only\":false"),
            ("terminal null", ",\"_engine_audit_only\":null"),
            (
                "terminal duplicate",
                ",\"_engine_audit_only\":true,\"_engine_audit_only\":true",
            ),
            ("terminal true", ",\"_engine_audit_only\":true"),
        ] {
            let db = memory();
            row(&db, "cancel", "CancelRequested", "{}");
            let raw = format!(
                "{{\"version\":1,\"operation_id\":\"op\",\"controller_epoch\":1,\"reason\":\"terminal_shutdown\"{marker}}}"
            );
            row(
                &db,
                "root:controller-closed:1",
                "IntegrationDriverDetached",
                &raw,
            );
            db.execute("UPDATE integration_controllers SET phase='detached'", [])
                .unwrap();
            if label == "terminal true" {
                expect(&db, 1, "birth", ControllerPhase::Detached);
            } else {
                refuse(&db, label);
            }
        }
    }

    fn public_fixture() -> (std::path::PathBuf, Integration, Caller, Controller) {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-history-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let retained = temp.keep();
        eprintln!("CONTROLLER_HISTORY_TASK_ROOT={}", root.display());
        let db = root.join("task.db");
        drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
        let backup = root.join("private-backup");
        crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
        assert_eq!(
            crate::integration::upgrade::guard2(&db, &backup.join("original.db")).unwrap(),
            2
        );
        let source = root.join("approval.json");
        std::fs::write(&source,json!({"acpflow_version":"1","flow":{"id":"history-human","contract_version":"1"},"runtimes":{},"nodes":[{"id":"review","type":"approval","title":"Review","input":{"template":"Review"},"approve_edge":"yes","reject_edge":"no"}],"edges":[{"id":"s","from":"start","to":"review"},{"id":"yes","from":"review","to":"end"},{"id":"no","from":"review","to":"end"}]}).to_string()).unwrap();
        let loaded = LoadedDefinition::load(&source).unwrap();
        let mut api = Integration::open(&db).unwrap();
        assert_eq!(
            api.store
                .connection
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            10
        );
        let revision = api
            .register_approval_workflow("history-human", &loaded, &root)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "history-human", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let request=Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"history-human","revision":revision,"input":{},"idempotencyKey":"history"})).unwrap()).unwrap();
        let controller = api.start(&caller, &request).unwrap().controller.unwrap();
        (retained, api, caller, controller)
    }
    fn raw_bound(api: &Integration) -> String {
        api.store
            .connection
            .query_row(
                "SELECT payload FROM event_log WHERE kind='IntegrationOperationBound'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
    #[test]
    fn independent_controller_history_real_public_terminal_and_quarantine_writers() {
        let (_temp, api, caller, mut controller) = public_fixture();
        let operation = controller.operation_id().to_owned();
        let bound = raw_bound(&api);
        let creation: String = api
            .store
            .connection
            .query_row("SELECT session_id FROM integration_operations", [], |r| {
                r.get(0)
            })
            .unwrap();
        let cancel = Request::parse(
            &serde_json::to_vec(
                &json!({"v":1,"action":"cancel","operationId":operation,"controllerEpoch":1}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            controller
                .control()
                .cancel(&caller, &cancel)
                .unwrap()
                .status
                .terminal()
        );
        controller.finish_terminal().unwrap();
        api.store
            .consistent_read(|store| {
                store.verify_chain()?;
                let current = controller_history::read(&store.connection, &operation)?;
                assert_eq!(current.epoch, 1);
                assert_eq!(current.session, creation);
                assert_eq!(current.phase, ControllerPhase::Detached);
                Ok(())
            })
            .unwrap();
        let payload: String = api
            .store
            .connection
            .query_row(
                "SELECT payload FROM event_log WHERE kind='IntegrationDriverDetached'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let payload: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(payload["_engine_audit_only"], true);
        assert_eq!(payload["reason"], "terminal_shutdown");
        assert_eq!(payload.as_object().unwrap().len(), 5);
        assert_eq!(bound, raw_bound(&api));
        assert_eq!(
            creation,
            api.store
                .connection
                .query_row("SELECT session_id FROM integration_operations", [], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap()
        );

        let (_temp, api, _caller, controller) = public_fixture();
        let operation = controller.operation_id().to_owned();
        let bound = raw_bound(&api);
        controller.control().quarantine().unwrap();
        api.store
            .consistent_read(|store| {
                store.verify_chain()?;
                let current = controller_history::read(&store.connection, &operation)?;
                assert_eq!(current.epoch, 1);
                assert_eq!(current.phase, ControllerPhase::Quiescing);
                assert!(!store.flow(controller.flow_id())?.status.terminal());
                Ok(())
            })
            .unwrap();
        let payload: String = api
            .store
            .connection
            .query_row(
                "SELECT payload FROM event_log WHERE kind='IntegrationDriverQuiescing'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let payload: Value = serde_json::from_str(&payload).unwrap();
        assert!(payload.get("_engine_audit_only").is_none());
        assert_eq!(payload.as_object().unwrap().len(), 4);
        assert_eq!(bound, raw_bound(&api));
    }
}
// Independent owned-detach checkpoint: 8 serial groups, <=120s each, <=600s
// whole campaign, first red stops. Seven no-native groups and one actual mixed
// native group (2 peers, 1 production Code worker, L=10000ms); no VM observer,
// model, cloud, retry loop, or additional process sampling. Task roots retained.
#[cfg(feature = "test-hooks")]
mod owned_detach {
    use crate::{
        Error,
        definition::LoadedDefinition,
        engine::Engine,
        integration::{
            cleanup::{self, DetachCommitFault},
            controller_history,
            facade::{Caller, Controller, ControllerPhase, Integration},
            guard,
            request::Request,
        },
        state::FlowStatus,
        store::Store,
    };
    use serde_json::{Value, json};
    use std::{
        path::PathBuf,
        sync::{Arc, atomic::Ordering},
    };

    struct Lab {
        root: PathBuf,
        api: Integration,
        caller: Caller,
        controller: Controller,
    }
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
    fn fixture(terminal_gate: bool) -> Lab {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-owned-detach-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _retained = temp.keep();
        eprintln!("OWNED_DETACH_TASK_ROOT={}", root.display());
        let db = root.join("task.db");
        drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
        let backup = root.join("private-backup");
        crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
        assert_eq!(
            crate::integration::upgrade::guard2(&db, &backup.join("original.db")).unwrap(),
            2
        );
        let (nodes, edges) = if terminal_gate {
            (
                json!([{"id":"route","type":"gate","input":{"source":"flow.input"},"default_edge":"review"},{"id":"review","type":"approval","title":"Review","input":{"template":"Review"},"approve_edge":"yes","reject_edge":"no"}]),
                json!([{"id":"entry","from":"start","to":"route"},{"id":"review","from":"route","to":"review"},{"id":"yes","from":"review","to":"end"},{"id":"no","from":"review","to":"end"}]),
            )
        } else {
            (
                json!([{"id":"review","type":"approval","title":"Review","input":{"template":"Review"},"approve_edge":"yes","reject_edge":"no"}]),
                json!([{"id":"entry","from":"start","to":"review"},{"id":"yes","from":"review","to":"end"},{"id":"no","from":"review","to":"end"}]),
            )
        };
        let source = root.join("workflow.json");
        std::fs::write(&source, json!({"acpflow_version":"1","flow":{"id":"owned-detach-human","contract_version":"1"},"runtimes":{},"nodes":nodes,"edges":edges}).to_string()).unwrap();
        let loaded = LoadedDefinition::load(&source).unwrap();
        let mut api = Integration::open(&db).unwrap();
        let revision = api
            .register_approval_workflow("owned-detach-human", &loaded, &root)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "owned-detach-human", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let request = Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"owned-detach-human","revision":revision,"input":{},"idempotencyKey":"owned-detach"})).unwrap()).unwrap();
        let controller = api.start(&caller, &request).unwrap().controller.unwrap();
        Lab {
            root,
            api,
            caller,
            controller,
        }
    }
    async fn waiting(lab: &mut Lab) -> Arc<Engine> {
        let engine = lab
            .controller
            .make_engine(Arc::new(|_| Ok(())), None)
            .unwrap();
        assert_eq!(
            engine.drive(lab.controller.flow_id()).await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        engine
    }
    fn events(lab: &Lab) -> Vec<crate::event::Event> {
        lab.api
            .store
            .events(Some(lab.controller.flow_id()))
            .unwrap()
    }
    fn frozen(lab: &Lab) -> (String, String, String) {
        lab.api
            .store
            .connection
            .query_row(
                "SELECT definition_snapshot,input,workspace FROM flow_instances WHERE id=?1",
                [lab.controller.flow_id()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
    }
    fn assert_lock(lab: &Lab, held: bool) {
        let lock =
            Store::maintenance_lock(lab.api.store.database_path(), lab.controller.operation_id());
        if held {
            assert!(matches!(lock, Err(Error::Busy)));
        } else {
            drop(lock.unwrap());
        }
    }
    fn assert_phase(lab: &Lab, phase: ControllerPhase) {
        lab.api
            .store
            .consistent_read(|store| {
                store.verify_chain()?;
                let current =
                    controller_history::read(&store.connection, lab.controller.operation_id())?;
                assert_eq!(current.phase, phase);
                assert_eq!(current.epoch, 1);
                assert_eq!(current.session, lab.caller.session);
                Ok(())
            })
            .unwrap();
    }
    fn assert_detached_once(lab: &Lab, terminal: bool) {
        assert_phase(lab, ControllerPhase::Detached);
        assert_lock(lab, false);
        assert!(!lab.controller.authority.live.load(Ordering::Acquire));
        assert!(lab.controller.authority.lock.lock().unwrap().is_none());
        assert!(matches!(
            guard::WriteFence {
                authority: lab.controller.authority.clone(),
                path: lab.root.join("task.db")
            }
            .run(|| Ok(())),
            Err(Error::PermissionDenied)
        ));
        let events = events(lab);
        let q = events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .collect::<Vec<_>>();
        let d = events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .collect::<Vec<_>>();
        assert_eq!(q.len(), 1);
        assert_eq!(d.len(), 1);
        assert!(q[0].seq < d[0].seq);
        for event in [q[0], d[0]] {
            assert!(event.node_instance_id.is_none());
            assert_eq!(event.payload["operation_id"], lab.controller.operation_id());
            assert_eq!(event.payload["controller_epoch"], 1);
            assert_eq!(
                event.payload.get("_engine_audit_only"),
                terminal.then_some(&Value::Bool(true))
            );
        }
        assert_eq!(
            d[0].event_id,
            format!("{}:controller-closed:1", lab.controller.flow_id())
        );
        assert_eq!(
            d[0].payload["reason"],
            if terminal {
                "terminal_shutdown"
            } else {
                "detach_driver"
            }
        );
    }
    fn assert_fenced_no_detached(lab: &Lab) {
        assert_phase(lab, ControllerPhase::Quiescing);
        assert_lock(lab, true);
        assert!(!lab.controller.authority.live.load(Ordering::Acquire));
        assert_eq!(
            events(lab)
                .iter()
                .filter(|e| e.kind == "IntegrationDriverDetached")
                .count(),
            0
        );
    }

    #[test]
    fn independent_owned_detach_approval_wait_preserves_state() {
        runtime().block_on(async {
            let mut lab = fixture(false);
            let engine = waiting(&mut lab).await;
            let frozen_before = frozen(&lab);
            let before = events(&lab);
            let control = lab.controller.control();
            assert_lock(&lab, true);
            control
                .detach_owned_checkpoint(engine.clone())
                .await
                .unwrap();
            assert_detached_once(&lab, false);
            assert_eq!(
                lab.api.store.flow(lab.controller.flow_id()).unwrap().status,
                FlowStatus::WaitingHuman
            );
            assert_eq!(frozen_before, frozen(&lab));
            let after = events(&lab);
            for (a, b) in before.iter().zip(&after) {
                assert_eq!(
                    crate::event::encode(a).unwrap(),
                    crate::event::encode(b).unwrap()
                );
            }
            assert!(!after.iter().any(|e| matches!(
                e.kind.as_str(),
                "CancelRequested"
                    | "FlowOutputsEvaluated"
                    | "NodeComplete"
                    | "AgentLaunchStarted"
                    | "SecretPinsReleased"
            )));
            assert_eq!(
                lab.api
                    .store
                    .connection
                    .query_row("SELECT COUNT(*) FROM secret_pins", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
            engine.shutdown().await;
        });
    }

    #[test]
    fn independent_owned_detach_public_terminal_gate() {
        runtime().block_on(async {
            // Gate+Approval is a valid public human execution path. A gate
            // alone does not satisfy the original execution-path contract.
            let lab = fixture(true);
            let old = frozen(&lab);
            let control = lab.controller.control();
            let operation = lab.controller.operation_id().to_owned();
            let flow = lab.controller.flow_id().to_owned();
            let Lab {
                api,
                caller,
                controller,
                ..
            } = lab;
            let mut live = controller
                .into_live(&caller, Arc::new(|_| Ok(())), None)
                .unwrap();
            assert_eq!(
                live.drive_initial().await.unwrap().status,
                FlowStatus::WaitingHuman
            );
            let approvals = api.approvals(&caller, &operation).unwrap();
            assert_eq!(approvals.len(), 1);
            let approval = &approvals[0];
            let vote = Request::parse(
                &serde_json::to_vec(&json!({
                    "v":1,"action":"decide","operationId":operation,
                    "controllerEpoch":1,"requestId":approval.request_id,
                    "generation":approval.generation,"decision":"approve"
                }))
                .unwrap(),
            )
            .unwrap();
            let receipt = live.control().decide(&caller, &vote).unwrap();
            assert!(receipt.continuation_required);
            assert_eq!(receipt.operation.status, FlowStatus::Running);
            let resume = Request::parse(
                &serde_json::to_vec(&json!({
                    "v":1,"action":"continue","operationId":operation,"controllerEpoch":1
                }))
                .unwrap(),
            )
            .unwrap();
            let outcome = live.continue_operation(&caller, &resume).await.unwrap();
            assert_eq!(outcome.status, FlowStatus::Succeeded);
            api.store
                .consistent_read(|store| {
                    store.verify_chain()?;
                    let current = controller_history::read(&store.connection, &operation)?;
                    assert_eq!(current.phase, ControllerPhase::Detached);
                    assert_eq!(current.epoch, 1);
                    assert_eq!(current.session, caller.session);
                    Ok(())
                })
                .unwrap();
            drop(Store::maintenance_lock(api.store.database_path(), &operation).unwrap());
            assert!(!control.authority.live.load(Ordering::Acquire));
            assert!(control.authority.lock.lock().unwrap().is_none());
            assert!(matches!(
                guard::WriteFence {
                    authority: control.authority.clone(),
                    path: api.store.database_path().to_owned()
                }
                .run(|| Ok(())),
                Err(Error::PermissionDenied)
            ));
            let events = api.store.events(Some(&flow)).unwrap();
            let q = events
                .iter()
                .filter(|e| e.kind == "IntegrationDriverQuiescing")
                .collect::<Vec<_>>();
            let d = events
                .iter()
                .filter(|e| e.kind == "IntegrationDriverDetached")
                .collect::<Vec<_>>();
            assert_eq!(q.len(), 1);
            assert_eq!(d.len(), 1);
            assert!(q[0].seq < d[0].seq);
            for event in [q[0], d[0]] {
                assert!(event.node_instance_id.is_none());
                assert_eq!(event.payload["operation_id"], operation);
                assert_eq!(event.payload["controller_epoch"], 1);
                assert_eq!(event.payload["_engine_audit_only"], true);
            }
            assert_eq!(d[0].event_id, format!("{flow}:controller-closed:1"));
            assert_eq!(d[0].payload["reason"], "terminal_shutdown");
            let frozen: (String, String, String) = api
                .store
                .connection
                .query_row(
                    "SELECT definition_snapshot,input,workspace FROM flow_instances WHERE id=?1",
                    [&flow],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(frozen, old);
            assert!(!events.iter().any(|e| e.kind == "CancelRequested"));
        });
    }

    #[test]
    fn independent_owned_detach_wrong_engine_retains_authority() {
        runtime().block_on(async {
            let mut a = fixture(false);
            let mut b = fixture(false);
            let ea = waiting(&mut a).await;
            let eb = waiting(&mut b).await;
            let before_a = events(&a);
            let before_b = events(&b);
            assert!(
                a.controller
                    .control()
                    .detach_owned_checkpoint(eb.clone())
                    .await
                    .is_err()
            );
            assert_phase(&a, ControllerPhase::Active);
            assert_phase(&b, ControllerPhase::Active);
            assert!(a.controller.authority.live.load(Ordering::Acquire));
            assert!(b.controller.authority.live.load(Ordering::Acquire));
            assert_lock(&a, true);
            assert_lock(&b, true);
            assert_eq!(
                crate::event::encode(&events(&a)).unwrap(),
                crate::event::encode(&before_a).unwrap()
            );
            assert_eq!(
                crate::event::encode(&events(&b)).unwrap(),
                crate::event::encode(&before_b).unwrap()
            );
            a.controller
                .control()
                .detach_owned_checkpoint(ea.clone())
                .await
                .unwrap();
            b.controller
                .control()
                .detach_owned_checkpoint(eb.clone())
                .await
                .unwrap();
            assert_detached_once(&a, false);
            assert_detached_once(&b, false);
            ea.shutdown().await;
            eb.shutdown().await;
        });
    }

    #[test]
    fn independent_owned_detach_rollback_requires_two_explicit_retries() {
        runtime().block_on(async {
            let mut lab = fixture(false);
            let engine = waiting(&mut lab).await;
            let old = frozen(&lab);
            let control = lab.controller.control();
            cleanup::detach_commit_fault(DetachCommitFault::AbortBeforeCommit);
            assert!(
                control
                    .detach_owned_checkpoint(engine.clone())
                    .await
                    .is_err()
            );
            assert_fenced_no_detached(&lab);
            let after_rollback = crate::event::encode(&events(&lab)).unwrap();
            assert!(matches!(
                control.detach_owned_checkpoint(engine.clone()).await,
                Err(Error::Busy)
            ));
            assert_fenced_no_detached(&lab);
            assert_eq!(crate::event::encode(&events(&lab)).unwrap(), after_rollback);
            control
                .detach_owned_checkpoint(engine.clone())
                .await
                .unwrap();
            assert_detached_once(&lab, false);
            assert_eq!(frozen(&lab), old);
            assert_eq!(
                lab.api.store.flow(lab.controller.flow_id()).unwrap().status,
                FlowStatus::WaitingHuman
            );
            engine.shutdown().await;
        });
    }

    #[test]
    fn independent_owned_detach_lost_observation_confirms_once() {
        runtime().block_on(async {
            let mut lab = fixture(false);
            let engine = waiting(&mut lab).await;
            cleanup::detach_commit_fault(DetachCommitFault::LoseObservation);
            lab.controller
                .control()
                .detach_owned_checkpoint(engine.clone())
                .await
                .unwrap();
            assert_detached_once(&lab, false);
            assert_eq!(
                lab.api.store.flow(lab.controller.flow_id()).unwrap().status,
                FlowStatus::WaitingHuman
            );
            engine.shutdown().await;
        });
    }

    #[test]
    fn independent_owned_detach_blocked_confirmation_retains_lock() {
        runtime().block_on(async {
            let mut lab = fixture(false);
            let engine = waiting(&mut lab).await;
            let control = lab.controller.control();
            cleanup::detach_commit_fault(DetachCommitFault::BlockConfirmation);
            assert!(matches!(
                control.detach_owned_checkpoint(engine.clone()).await,
                Err(Error::Busy)
            ));
            assert_phase(&lab, ControllerPhase::Detached);
            assert_lock(&lab, true);
            assert!(!lab.controller.authority.live.load(Ordering::Acquire));
            let before = crate::event::encode(&events(&lab)).unwrap();
            // Even after durable rows exist, a different actual Engine cannot
            // consume the original owner's pending confirmation.
            let other = Arc::new(Engine::new(
                Store::open_existing_integration(&lab.root.join("task.db")).unwrap(),
                Arc::new(|_| Ok(())),
            ));
            assert!(
                control
                    .detach_owned_checkpoint(other.clone())
                    .await
                    .is_err()
            );
            assert_lock(&lab, true);
            assert_eq!(before, crate::event::encode(&events(&lab)).unwrap());
            control
                .detach_owned_checkpoint(engine.clone())
                .await
                .unwrap();
            assert_detached_once(&lab, false);
            assert_eq!(before, crate::event::encode(&events(&lab)).unwrap());
            other.shutdown().await;
            engine.shutdown().await;
        });
    }

    #[test]
    fn independent_owned_detach_revoked_caller_cleanup_only() {
        runtime().block_on(async {
            let mut lab = fixture(false);
            let engine = waiting(&mut lab).await;
            lab.api.revoke_principal(&lab.caller.principal).unwrap();
            assert!(
                lab.api
                    .inspect(&lab.caller, lab.controller.operation_id())
                    .is_err()
            );
            lab.controller
                .control()
                .detach_owned_checkpoint(engine.clone())
                .await
                .unwrap();
            assert_detached_once(&lab, false);
            assert!(
                lab.api
                    .inspect(&lab.caller, lab.controller.operation_id())
                    .is_err()
            );
            assert_eq!(
                lab.api.store.flow(lab.controller.flow_id()).unwrap().status,
                FlowStatus::WaitingHuman
            );
            engine.shutdown().await;
        });
    }

    #[test]
    fn independent_owned_detach_actual_mixed_terminal_closes_native_and_pins() {
        runtime().block_on(async {
            let mut family = super::actual_family("mixed", "mixed_success");
            let store = Store::open_existing_integration(family.api.store.database_path()).unwrap();
            *store.integration_context.lock().unwrap() = Some(family.authority.clone());
            // Stop observation only after the durable terminal fact. This leaves
            // actual revision pins for the owned cleanup writer to release,
            // rather than letting the normal drive terminal loop release them.
            // The observer retains zero pages and never samples VM progress.
            let engine = Engine::new(
                store,
                Arc::new(|event| {
                    if event.kind == "FlowOutputsEvaluated" {
                        Err(Error::Storage)
                    } else {
                        Ok(())
                    }
                }),
            )
            .with_plain_custody_checkpoint();
            let engine = Arc::new(
                family
                    .host
                    .as_ref()
                    .unwrap()
                    .configure(engine)
                    .unwrap()
                    .with_code_worker(super::selected_path("M3_PLAIN_CODE_WORKER"))
                    .with_code_concurrency(1)
                    .unwrap(),
            );
            let control = super::control(&family, &engine);
            let checked = std::panic::AssertUnwindSafe(async {
                let before = super::immutable_flow(&family, &family.flow);
                let prefix = super::history(&family);
                let pins_before: i64 = family
                    .api
                    .store
                    .connection
                    .query_row(
                        "SELECT COUNT(*) FROM secret_pins WHERE released=0",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(
                    pins_before > 0,
                    "must exercise actual retained revision pins"
                );
                assert!(matches!(
                    engine.drive(&family.flow).await,
                    Err(Error::Storage)
                ));
                assert_eq!(
                    family.api.store.flow(&family.flow).unwrap().status,
                    FlowStatus::Succeeded
                );
                assert_eq!(
                    family
                        .api
                        .store
                        .connection
                        .query_row(
                            "SELECT COUNT(*) FROM secret_pins WHERE released=0",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    pins_before
                );
                assert!(
                    !family
                        .api
                        .store
                        .events(Some(&family.flow))
                        .unwrap()
                        .iter()
                        .any(|e| e.kind == "SecretPinsReleased")
                );
                let records = family.api.store.agent_launches(&family.flow).unwrap();
                assert_eq!(records.len(), 2);
                assert_eq!(records.iter().filter(|r| r.purpose.is_some()).count(), 1);
                assert_eq!(records.iter().filter(|r| r.purpose.is_none()).count(), 1);
                assert!(
                    Store::maintenance_lock(
                        family.api.store.database_path(),
                        &family.authority.operation
                    )
                    .is_err()
                );
                control.finish_owned_terminal(engine.clone()).await.unwrap();
                assert!(!family.authority.live.load(Ordering::Acquire));
                assert!(family.authority.lock.lock().unwrap().is_none());
                drop(
                    Store::maintenance_lock(
                        family.api.store.database_path(),
                        &family.authority.operation,
                    )
                    .unwrap(),
                );
                let records = family.api.store.agent_launches(&family.flow).unwrap();
                assert_eq!(records.len(), 2);
                assert!(
                    records
                        .iter()
                        .all(|r| r.closed && r.authorized && r.ready.is_some())
                );
                let events = family.api.store.events(Some(&family.flow)).unwrap();
                let detached = events
                    .iter()
                    .filter(|e| e.kind == "IntegrationDriverDetached")
                    .collect::<Vec<_>>();
                assert_eq!(detached.len(), 1);
                assert_eq!(detached[0].payload["_engine_audit_only"], true);
                assert_eq!(detached[0].payload["reason"], "terminal_shutdown");
                let release = events
                    .iter()
                    .filter(|e| e.kind == "SecretPinsReleased")
                    .collect::<Vec<_>>();
                assert_eq!(release.len(), 1);
                assert!(release[0].seq < detached[0].seq);
                assert!(
                    events
                        .iter()
                        .filter(|e| e.kind == "AgentLaunchClosed")
                        .all(|e| e.seq < release[0].seq)
                );
                assert_eq!(
                    family
                        .api
                        .store
                        .connection
                        .query_row(
                            "SELECT COUNT(*) FROM secret_pins WHERE released=0",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    0
                );
                let code = crate::store::node_instance_id(&family.flow, "compute");
                let ledger = family.api.store.code_ledger(&code).unwrap().unwrap();
                super::verify_successful_code_episodes(&family, &events, &ledger);
                let current = controller_history::read(
                    &family.api.store.connection,
                    &family.authority.operation,
                )
                .unwrap();
                assert_eq!(current.phase, ControllerPhase::Detached);
                assert_eq!(current.epoch, 1);
                assert_eq!(super::immutable_flow(&family, &family.flow), before);
                super::preserve_prefix(&family, &prefix);
                family.api.store.verify_chain().unwrap();
            });
            use futures_util::FutureExt;
            let outcome = checked.catch_unwind().await;
            super::finish(&mut family, &engine).await;
            if let Err(panic) = outcome {
                std::panic::resume_unwind(panic);
            }
        });
    }

    #[test]
    fn independent_owned_detach_public_approval_terminal_after_explicit_continue() {
        runtime().block_on(async {
            // Distinct valid Approval-only public human execution path.
            // This does not repair or relabel the deferred Gate fixture red.
            let lab = fixture(false);
            let old = frozen(&lab);
            let control = lab.controller.control();
            let operation = lab.controller.operation_id().to_owned();
            let flow = lab.controller.flow_id().to_owned();
            let Lab {
                api,
                caller,
                controller,
                ..
            } = lab;
            let mut live = controller
                .into_live(&caller, Arc::new(|_| Ok(())), None)
                .unwrap();
            assert_eq!(
                live.drive_initial().await.unwrap().status,
                FlowStatus::WaitingHuman
            );
            let approvals = api.approvals(&caller, &operation).unwrap();
            assert_eq!(approvals.len(), 1);
            let approval = &approvals[0];
            let vote = Request::parse(
                &serde_json::to_vec(&json!({
                    "v":1,"action":"decide","operationId":operation,
                    "controllerEpoch":1,"requestId":approval.request_id,
                    "generation":approval.generation,"decision":"approve"
                }))
                .unwrap(),
            )
            .unwrap();
            let receipt = live.control().decide(&caller, &vote).unwrap();
            assert!(receipt.continuation_required);
            assert_eq!(receipt.operation.status, FlowStatus::Running);
            let resume = Request::parse(
                &serde_json::to_vec(&json!({
                    "v":1,"action":"continue","operationId":operation,"controllerEpoch":1
                }))
                .unwrap(),
            )
            .unwrap();
            let outcome = live.continue_operation(&caller, &resume).await.unwrap();
            assert_eq!(outcome.status, FlowStatus::Succeeded);
            api.store
                .consistent_read(|store| {
                    store.verify_chain()?;
                    let current = controller_history::read(&store.connection, &operation)?;
                    assert_eq!(current.phase, ControllerPhase::Detached);
                    assert_eq!(current.epoch, 1);
                    assert_eq!(current.session, caller.session);
                    Ok(())
                })
                .unwrap();
            drop(Store::maintenance_lock(api.store.database_path(), &operation).unwrap());
            assert!(!control.authority.live.load(Ordering::Acquire));
            assert!(control.authority.lock.lock().unwrap().is_none());
            assert!(matches!(
                guard::WriteFence {
                    authority: control.authority.clone(),
                    path: api.store.database_path().to_owned()
                }
                .run(|| Ok(())),
                Err(Error::PermissionDenied)
            ));
            let events = api.store.events(Some(&flow)).unwrap();
            let q = events
                .iter()
                .filter(|e| e.kind == "IntegrationDriverQuiescing")
                .collect::<Vec<_>>();
            let d = events
                .iter()
                .filter(|e| e.kind == "IntegrationDriverDetached")
                .collect::<Vec<_>>();
            assert_eq!(q.len(), 1);
            assert_eq!(d.len(), 1);
            assert!(q[0].seq < d[0].seq);
            for event in [q[0], d[0]] {
                assert!(event.node_instance_id.is_none());
                assert_eq!(event.payload["operation_id"], operation);
                assert_eq!(event.payload["controller_epoch"], 1);
                assert_eq!(event.payload["_engine_audit_only"], true);
            }
            assert_eq!(d[0].event_id, format!("{flow}:controller-closed:1"));
            assert_eq!(d[0].payload["reason"], "terminal_shutdown");
            let frozen: (String, String, String) = api
                .store
                .connection
                .query_row(
                    "SELECT definition_snapshot,input,workspace FROM flow_instances WHERE id=?1",
                    [&flow],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(frozen, old);
            assert!(!events.iter().any(|e| e.kind == "CancelRequested"));
        });
    }

    // Distinct next unit: two new cases only, <=120s each and <=600s total.
    // This case executes two actual native peers and zero Code workers. It is
    // explicit terminal cancellation, not a retry of the mixed Code-success red.
    #[test]
    fn independent_owned_detach_actual_native_cancel_before_code_releases_terminal_pins() {
        runtime().block_on(async {
            let mut family = super::actual_family("mixed", "mixed_success");
            let compute = crate::store::node_instance_id(&family.flow, "compute");
            let observed_compute = compute.clone();
            let store = Store::open_existing_integration(family.api.store.database_path()).unwrap();
            *store.integration_context.lock().unwrap() = Some(family.authority.clone());
            let engine = Engine::new(
                store,
                Arc::new(move |event| {
                    if event.kind == "NodeStart"
                        && event.node_instance_id.as_deref() == Some(observed_compute.as_str())
                    {
                        Err(Error::Storage)
                    } else {
                        Ok(())
                    }
                }),
            )
            .with_plain_custody_checkpoint();
            let engine = Arc::new(
                family
                    .host
                    .as_ref()
                    .unwrap()
                    .configure(engine)
                    .unwrap()
                    .with_code_worker(super::selected_path("M3_PLAIN_CODE_WORKER"))
                    .with_code_concurrency(1)
                    .unwrap(),
            );
            let control = super::control(&family, &engine);
            let checked = std::panic::AssertUnwindSafe(async {
                let frozen = super::immutable_flow(&family, &family.flow);
                let prefix = super::history(&family);
                let pins: i64 = family
                    .api
                    .store
                    .connection
                    .query_row(
                        "SELECT COUNT(*) FROM secret_pins WHERE released=0",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(pins > 0, "requires real unreleased frozen revision pins");
                assert!(matches!(
                    engine.drive(&family.flow).await,
                    Err(Error::Storage)
                ));
                assert_eq!(
                    family.api.store.flow(&family.flow).unwrap().status,
                    FlowStatus::Running
                );
                let records = family.api.store.agent_launches(&family.flow).unwrap();
                assert_eq!(records.len(), 2);
                assert_eq!(records.iter().filter(|r| r.purpose.is_none()).count(), 1);
                assert_eq!(records.iter().filter(|r| r.purpose.is_some()).count(), 1);
                assert!(records.iter().all(|r| r.authorized && r.ready.is_some()));
                let before_cancel = family.api.store.events(Some(&family.flow)).unwrap();
                assert_eq!(
                    before_cancel
                        .iter()
                        .filter(|e| {
                            e.kind == "NodeStart"
                                && e.node_instance_id.as_deref() == Some(compute.as_str())
                        })
                        .count(),
                    1
                );
                assert!(!before_cancel.iter().any(|e| e.kind.starts_with("Code")));
                assert!(!before_cancel.iter().any(|e| matches!(
                    e.kind.as_str(),
                    "SecretPinsReleased" | "CancelRequested" | "IntegrationDriverDetached"
                )));
                assert!(family.api.store.code_ledger(&compute).unwrap().is_none());
                assert_eq!(
                    family
                        .api
                        .store
                        .connection
                        .query_row(
                            "SELECT COUNT(*) FROM secret_pins WHERE released=0",
                            [],
                            |r| r.get::<_, i64>(0),
                        )
                        .unwrap(),
                    pins
                );
                assert!(matches!(
                    Store::maintenance_lock(
                        family.api.store.database_path(),
                        &family.authority.operation,
                    ),
                    Err(Error::Busy)
                ));

                // Deliberate caller cancellation is a separate durable action;
                // neither observer failure nor detach manufactures cancellation.
                let cancel = Request::parse(
                    &serde_json::to_vec(&json!({
                        "v":1,"action":"cancel","operationId":family.authority.operation,
                        "controllerEpoch":1
                    }))
                    .unwrap(),
                )
                .unwrap();
                assert_eq!(
                    control.cancel(&family.caller, &cancel).unwrap().status,
                    FlowStatus::Cancelled
                );
                assert_eq!(
                    family.api.store.flow(&family.flow).unwrap().status,
                    FlowStatus::Cancelled
                );
                assert_eq!(
                    family
                        .api
                        .store
                        .connection
                        .query_row(
                            "SELECT COUNT(*) FROM secret_pins WHERE released=0",
                            [],
                            |r| r.get::<_, i64>(0),
                        )
                        .unwrap(),
                    pins
                );
                let cancelled = family.api.store.events(Some(&family.flow)).unwrap();
                assert_eq!(
                    cancelled
                        .iter()
                        .filter(|e| e.kind == "CancelRequested")
                        .count(),
                    1
                );
                assert!(
                    !cancelled
                        .iter()
                        .any(|e| e.kind == "SecretPinsReleased" || e.kind.starts_with("Code"))
                );
                assert!(family.api.store.code_ledger(&compute).unwrap().is_none());
                control.finish_owned_terminal(engine.clone()).await.unwrap();

                assert!(!family.authority.live.load(Ordering::Acquire));
                assert!(family.authority.lock.lock().unwrap().is_none());
                drop(
                    Store::maintenance_lock(
                        family.api.store.database_path(),
                        &family.authority.operation,
                    )
                    .unwrap(),
                );
                assert!(matches!(
                    guard::WriteFence {
                        authority: family.authority.clone(),
                        path: family.api.store.database_path().to_owned(),
                    }
                    .run(|| Ok(())),
                    Err(Error::PermissionDenied)
                ));
                let records = family.api.store.agent_launches(&family.flow).unwrap();
                assert_eq!(records.len(), 2);
                assert!(
                    records
                        .iter()
                        .all(|r| r.closed && r.authorized && r.ready.is_some())
                );
                let events = family.api.store.events(Some(&family.flow)).unwrap();
                let q = events
                    .iter()
                    .filter(|e| e.kind == "IntegrationDriverQuiescing")
                    .collect::<Vec<_>>();
                let d = events
                    .iter()
                    .filter(|e| e.kind == "IntegrationDriverDetached")
                    .collect::<Vec<_>>();
                let releases = events
                    .iter()
                    .filter(|e| e.kind == "SecretPinsReleased")
                    .collect::<Vec<_>>();
                let closed = events
                    .iter()
                    .filter(|e| e.kind == "AgentLaunchClosed")
                    .collect::<Vec<_>>();
                assert_eq!(q.len(), 1);
                assert_eq!(d.len(), 1);
                assert_eq!(releases.len(), 1);
                assert_eq!(closed.len(), 2);
                assert!(q[0].seq < d[0].seq && releases[0].seq < d[0].seq);
                assert!(closed.iter().all(|event| event.seq < releases[0].seq));
                for event in [q[0], d[0]] {
                    assert!(event.node_instance_id.is_none());
                    assert_eq!(event.payload["operation_id"], family.authority.operation);
                    assert_eq!(event.payload["controller_epoch"], 1);
                    assert_eq!(event.payload["_engine_audit_only"], true);
                }
                assert_eq!(
                    d[0].event_id,
                    format!("{}:controller-closed:1", family.flow)
                );
                assert_eq!(d[0].payload["reason"], "terminal_shutdown");
                assert_eq!(
                    family
                        .api
                        .store
                        .connection
                        .query_row(
                            "SELECT COUNT(*) FROM secret_pins WHERE released=0",
                            [],
                            |r| r.get::<_, i64>(0),
                        )
                        .unwrap(),
                    0
                );
                assert!(!events.iter().any(|event| event.kind.starts_with("Code")));
                assert!(family.api.store.code_ledger(&compute).unwrap().is_none());
                assert_eq!(
                    family.api.store.flow(&family.flow).unwrap().status,
                    FlowStatus::Cancelled
                );
                let current = controller_history::read(
                    &family.api.store.connection,
                    &family.authority.operation,
                )
                .unwrap();
                assert_eq!(current.phase, ControllerPhase::Detached);
                assert_eq!(current.epoch, 1);
                assert_eq!(current.session, family.caller.session);
                assert_eq!(super::immutable_flow(&family, &family.flow), frozen);
                super::preserve_prefix(&family, &prefix);
                family.api.store.verify_chain().unwrap();
            });
            use futures_util::FutureExt;
            let outcome = checked.catch_unwind().await;
            super::finish(&mut family, &engine).await;
            if let Err(panic) = outcome {
                std::panic::resume_unwind(panic);
            }
        });
    }
}
