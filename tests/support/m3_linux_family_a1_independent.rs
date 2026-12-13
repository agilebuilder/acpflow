//! Own pure A1 metadata draft, intended as a child of code::integration_worker.
//! No Store, host, files, native objects, worker, clock, environment or process.
#![cfg(feature = "integration")]
use super::{FAMILY_MODE, IntegrationWorker, LINUX_FAMILY_MODE, MODE};
use crate::{
    agent_process::{
        plain_bindings,
        plain_model::{
            Asset, Deployment, Descriptor, Environment, NodeBinding, ScopeInput, Workspace,
        },
    },
    definition::{Definition, FrozenDefinition, LoadedDefinition, Node},
    permission::{ExecutionPolicy, PermissionPolicy},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

#[derive(Clone, Copy)]
enum Os {
    Linux,
    Windows,
}
fn worker(os: Os) -> IntegrationWorker {
    IntegrationWorker {
        version: 1,
        mode: match os {
            Os::Linux => LINUX_FAMILY_MODE,
            Os::Windows => FAMILY_MODE,
        }
        .into(),
        executor: crate::code::EXECUTOR_VERSION.into(),
        asset: Asset {
            path: match os {
                Os::Linux => "/a1-unopened/worker",
                Os::Windows => r"C:\a1-unopened\worker.exe",
            }
            .into(),
            sha256: "a".repeat(64),
            bytes: 19,
        },
    }
}
fn deployment(os: Os) -> Deployment {
    let launcher = Asset {
        path: match os {
            Os::Linux => "/a1-unopened/helper",
            Os::Windows => r"C:\a1-unopened\helper.exe",
        }
        .into(),
        sha256: "b".repeat(64),
        bytes: 23,
    };
    match os {
        Os::Linux => Deployment::LinuxCgroup {
            launcher,
            cgroup_root: "/a1-unopened/cgroup".into(),
        },
        Os::Windows => Deployment::WindowsJob { launcher },
    }
}
fn workspace(_os: Os) -> &'static str {
    if cfg!(windows) {
        r"C:\a1-unopened\workspace"
    } else {
        "/a1-unopened/workspace"
    }
}
fn document() -> Value {
    json!({"acpflow_version":"1","flow":{"id":"own_linux_family_a1","contract_version":"1"},
        "runtimes":{"peer":{"command":"never-spawned-a1-peer","args":[],"secret_env_allowlist":["A1_PUBLIC_LABEL"]}},
        "nodes":[
            {"id":"check","type":"approval","input":{"template":"Static public review"},"approve_edge":"allow","reject_edge":"reject"},
            {"id":"entry","type":"gate","input":{"source":"nodes.check.output"},"default_edge":"go_p","on_failure":{"route":"entry_fail"}},
            {"id":"P","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"Public item {{item}}"},
                "output_contract":{"structured":"none"},"fan_out":{"items":"flow.input.items","max_items":2,"concurrency":2,"failure_policy":"collect"},"on_failure":{"route":"p_fail"}},
            {"id":"S","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"Public S role"},
                "secrets":["A1_PUBLIC_LABEL"],"output_contract":{"structured":"none"}},
            {"id":"C","type":"code","input":{"source":"nodes.S.output"},"code":"return {ok:true};","limits":{"timeout_ms":3000}}],
        "edges":[{"id":"begin","from":"start","to":"check"},{"id":"allow","from":"check","to":"entry"},
            {"id":"reject","from":"check","to":"entry"},{"id":"go_p","from":"entry","to":"P"},
            {"id":"entry_fail","from":"entry","to":"P"},{"id":"p_done","from":"P","to":"S"},
            {"id":"p_fail","from":"P","to":"S"},{"id":"s_done","from":"S","to":"C"},{"id":"finish","from":"C","to":"end"}]})
}
fn loaded(doc: Value) -> LoadedDefinition {
    let definition: Definition = serde_json::from_value(doc).expect("own typed definition");
    let runtimes = definition.runtimes.clone().expect("own in-memory runtimes");
    definition
        .validate(&runtimes)
        .expect("general DAG valid before family assertion");
    let snapshots: BTreeMap<String, Value> = BTreeMap::new();
    let input: Option<Value> = None;
    // Published content-version tuple; not a native/permission/DB constructor.
    let domain = crate::event::canonical_encode(&(
        &definition,
        &runtimes,
        snapshots,
        input,
        crate::code::EXECUTOR_VERSION,
    ))
    .unwrap();
    LoadedDefinition {
        definition,
        runtimes,
        schemas: BTreeMap::new(),
        input_schema: None,
        def_version: crate::event::digest(domain.as_bytes()),
    }
}
fn bind(f: &mut FrozenDefinition, os: Os, roles: &[&str]) {
    // Cross-platform SHAPE construction. freeze_new performs local admission,
    // so deliberately use the public metadata domain types instead of bypassing
    // its host check or opening a current deployment.
    let profile = deployment(os);
    profile.validate_shape().unwrap();
    let digest = profile.fingerprint().unwrap();
    let mut nodes = BTreeMap::new();
    for role in roles {
        let a = f
            .definition
            .nodes
            .iter()
            .find_map(|n| match n {
                Node::Agent(a) if a.id == *role => Some(a),
                _ => None,
            })
            .unwrap();
        let runtime =
            crate::agent_process::plain_model::runtime_fingerprint(&f.runtimes[&a.runtime])
                .unwrap();
        let scope = ScopeInput {
            executor: profile.executor(),
            runtime_sha256: &runtime,
            deployment_sha256: &digest,
            environment: Environment::InheritHostParent,
            workspace: Workspace::HostUnchanged,
            workspace_path: workspace(os),
            workdir_policy: &a.workdir_policy,
            permission: &a.permission,
            execution_policy: &f.execution_policy,
        }
        .fingerprint()
        .unwrap();
        nodes.insert(
            (*role).into(),
            NodeBinding {
                executor: profile.executor(),
                runtime_sha256: runtime,
                deployment_sha256: digest.clone(),
                environment: Environment::InheritHostParent,
                workspace: Workspace::HostUnchanged,
                scope_sha256: scope,
            },
        );
    }
    f.plain_agent_custody = Some(Descriptor {
        v: 1,
        nodes,
        deployments: BTreeMap::from([(digest, profile)]),
    });
    plain_bindings::validate_scope(f, Path::new(workspace(os))).unwrap();
}
fn frozen(doc: Value, worker_os: Os, deployment_os: Os) -> FrozenDefinition {
    let mut f = loaded(doc).freeze();
    f.execution_policy = Some(ExecutionPolicy {
        permission_policy: PermissionPolicy::Host,
        ..ExecutionPolicy::default()
    });
    bind(&mut f, deployment_os, &["P"]);
    f.integration_worker = Some(worker(worker_os));
    f.agent_executor = Some(
        match worker_os {
            Os::Linux => crate::agent_process::LINUX_PROTOCOL,
            Os::Windows => crate::agent_process::PROTOCOL,
        }
        .into(),
    );
    f
}
fn reject(f: &FrozenDefinition, label: &str) {
    let before = crate::event::canonical_encode(f).unwrap();
    assert!(IntegrationWorker::validate_frozen(f).is_err(), "{label}");
    assert_eq!(
        crate::event::canonical_encode(f).unwrap(),
        before,
        "negative validator mutated frozen bytes"
    );
}
fn node_mut<'a>(f: &'a mut FrozenDefinition, id: &str) -> &'a mut Node {
    f.definition
        .nodes
        .iter_mut()
        .find(|n| n.id() == id)
        .unwrap()
}

#[test]
fn independent_linux_family_a1_mode_asset_and_deployment_separation() {
    assert_eq!(LINUX_FAMILY_MODE, "linux_same_process_family_v1");
    for os in [Os::Linux, Os::Windows] {
        let f = frozen(document(), os, os);
        let before = crate::event::canonical_encode(&f).unwrap();
        IntegrationWorker::validate_frozen(&f).expect("same-OS family metadata");
        LoadedDefinition::from_frozen(f.clone()).expect("authentic in-memory frozen definition");
        assert_eq!(crate::event::canonical_encode(&f).unwrap(), before);
        assert!(
            crate::integration::native::matches_plain_shape(&f).is_err(),
            "family is not sole-Plain admission"
        );
    }
    reject(
        &frozen(document(), Os::Linux, Os::Windows),
        "Linux worker cannot select Windows family deployment",
    );
    reject(
        &frozen(document(), Os::Windows, Os::Linux),
        "Windows family cannot select Linux deployment",
    );
    let mut w = worker(Os::Linux);
    w.asset.path = r"C:\a1-unopened\worker.exe".into();
    assert!(w.validate().is_err());
    w = worker(Os::Linux);
    w.asset.path = "relative-worker".into();
    assert!(w.validate().is_err());
    for invalid in [
        "/a1-unopened/../worker",
        "/a1-unopened/./worker",
        "/a1-unopened//worker",
        "/a1-unopened/worker/",
    ] {
        w = worker(Os::Linux);
        w.asset.path = invalid.into();
        assert!(w.validate().is_err(), "ambiguous Linux worker path");
    }
    let mut bad_root = deployment(Os::Linux);
    if let Deployment::LinuxCgroup { cgroup_root, .. } = &mut bad_root {
        *cgroup_root = "relative-cgroup".into();
    }
    assert!(
        bad_root.validate_shape().is_err(),
        "Linux deployment requires absolute cgroup metadata"
    );
    w = worker(Os::Linux);
    w.asset.sha256 = "F".repeat(64);
    assert!(w.validate().is_err());
    w = worker(Os::Linux);
    w.asset.bytes = 0;
    assert!(w.validate().is_err());
    w = worker(Os::Linux);
    w.asset.bytes = crate::agent_process::plain_model::MAX_ASSET_BYTES + 1;
    assert!(w.validate().is_err());
    w = worker(Os::Linux);
    w.mode = "linux_same_process_family_v2".into();
    assert!(w.validate().is_err());
    w = worker(Os::Linux);
    w.version = 2;
    assert!(w.validate().is_err());
    w = worker(Os::Linux);
    w.executor = "not-code-v5".into();
    assert!(w.validate().is_err());
}

#[test]
fn independent_linux_family_a1_dominance_includes_failure_and_conditional_edges() {
    let mut bypass_p = document();
    bypass_p["edges"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e["id"] == "entry_fail")
        .unwrap()["to"] = json!("S");
    reject(
        &frozen(bypass_p, Os::Linux, Os::Linux),
        "an entry failure route bypasses P",
    );
    let mut bypass_s = document();
    bypass_s["edges"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e["id"] == "p_fail")
        .unwrap()["to"] = json!("C");
    reject(
        &frozen(bypass_s, Os::Linux, Os::Linux),
        "P failure route bypasses S",
    );
    let mut conditional = document();
    conditional["edges"].as_array_mut().unwrap().push(
        json!({"id":"conditional_skip","from":"entry","to":"S","when":"structured.skip == true"}),
    );
    reject(
        &frozen(conditional, Os::Linux, Os::Linux),
        "runtime condition cannot erase a static P bypass",
    );
    // All three definitions above passed REAL general DAG/failure-route parsing.
    // The family validator, rather than a malformed graph, must reject them.
}

#[test]
fn independent_linux_family_a1_closed_shape_has_no_extra_fan_loop_or_secret_code() {
    let base = frozen(document(), Os::Linux, Os::Linux);
    let mut nested = base.clone();
    let mut p = match node_mut(&mut nested, "P") {
        Node::Agent(a) => a.clone(),
        _ => unreachable!(),
    };
    p.id = "nested".into();
    p.on_failure = None;
    nested.definition.nodes.push(Node::Agent(p));
    nested
        .definition
        .edges
        .iter_mut()
        .find(|e| e.id == "p_done")
        .unwrap()
        .to = "nested".into();
    nested.definition.edges.push(
        serde_json::from_value(json!({"id":"nested_done","from":"nested","to":"S"})).unwrap(),
    );
    nested.definition.validate(&nested.runtimes).unwrap();
    bind(&mut nested, Os::Linux, &["P", "nested"]);
    reject(
        &nested,
        "another physical fan-out level is not this root mode",
    );
    let mut secret_fan = base.clone();
    let fan = match node_mut(&mut secret_fan, "P") {
        Node::Agent(a) => a.fan_out.clone(),
        _ => unreachable!(),
    };
    if let Node::Agent(a) = node_mut(&mut secret_fan, "S") {
        a.fan_out = fan;
    }
    reject(&secret_fan, "S may not fan out");
    let mut code_secret = base.clone();
    if let Node::Code(c) = node_mut(&mut code_secret, "C") {
        c.secrets = vec!["A1_PUBLIC_LABEL".into()];
    }
    reject(&code_secret, "C remains ordinary nonsecret Code");
    let mut looped = base.clone();
    looped.definition.loop_region = Some(crate::loop_region::LoopRegion {
        id: "not_enabled".into(),
        max_iterations: 2,
        exit_gate: "entry".into(),
        body: vec!["nodes.P".into()],
        on_exhausted: "p_done".into(),
    });
    reject(&looped, "any loop region is outside A1");
    let mut automatic = base.clone();
    if let Node::Agent(a) = node_mut(&mut automatic, "P") {
        a.permission = crate::definition::Permission::AutoApprove;
    }
    reject(&automatic, "no AutoApprove family role");
    let mut wrong_source = base.clone();
    if let Node::Code(c) = node_mut(&mut wrong_source, "C") {
        c.input.source = "nodes.P.output".into();
    }
    reject(&wrong_source, "C must take authentic S envelope source");
}

#[test]
fn independent_linux_family_a1_legacy_none_and_windows_worker_bytes_stay_exact() {
    const OLD_PLAIN: &str = r#"{"asset":{"bytes":19,"path":"C:\\a1-unopened\\worker.exe","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"executor":"code-v5/rquickjs-0.14.0/quickjs-ng-0.16.2/accounting-authorized-v1/memory-platform-v2","mode":"windows_plain_code_v1","version":1}"#;
    const OLD_FAMILY: &str = r#"{"asset":{"bytes":19,"path":"C:\\a1-unopened\\worker.exe","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"executor":"code-v5/rquickjs-0.14.0/quickjs-ng-0.16.2/accounting-authorized-v1/memory-platform-v2","mode":"windows_same_process_family_v1","version":1}"#;
    for (mode, literal) in [(MODE, OLD_PLAIN), (FAMILY_MODE, OLD_FAMILY)] {
        let mut w = worker(Os::Windows);
        w.mode = mode.into();
        w.validate().unwrap();
        assert_eq!(
            crate::event::canonical_encode(&w).unwrap(),
            literal,
            "independent literal old worker bytes"
        );
        let read: IntegrationWorker = serde_json::from_str(literal).unwrap();
        read.validate().unwrap();
        assert_eq!(read, w);
    }
    let mut no_worker = frozen(document(), Os::Windows, Os::Windows);
    no_worker.integration_worker = None;
    let before = crate::event::canonical_encode(&no_worker).unwrap();
    assert!(
        !serde_json::to_value(&no_worker)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("integration_worker")
    );
    IntegrationWorker::validate_frozen(&no_worker).unwrap();
    let decoded: FrozenDefinition = serde_json::from_str(&before).unwrap();
    assert_eq!(
        crate::event::canonical_encode(&decoded).unwrap(),
        before,
        "old None omission and roundtrip bytes"
    );
    let mut illegal = serde_json::to_value(&no_worker).unwrap();
    illegal["integration_worker"] = Value::Null;
    assert!(
        serde_json::from_value::<FrozenDefinition>(illegal).is_err(),
        "explicit null is not old None"
    );
}
