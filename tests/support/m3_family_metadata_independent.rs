//! Independent static v17 family metadata tests; DRAFT, not mounted or run.
//! Synthetic deployment metadata never opens files or mints native authority.
#![cfg(all(windows, feature = "integration"))]
use super::*;
use crate::{
    agent_process::{
        plain_bindings,
        plain_model::{Asset, Deployment},
    },
    definition::{Definition, LoadedDefinition, Node},
    permission::{ExecutionPolicy, PermissionPolicy},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};
const WORKSPACE: &str = concat!("C:", r"\acpflow-static-test-workspace");
fn worker(mode: &str) -> IntegrationWorker {
    IntegrationWorker {
        version: 1,
        mode: mode.into(),
        executor: crate::code::EXECUTOR_VERSION.into(),
        asset: Asset {
            path: concat!("C:", r"\acpflow-static-assets\worker.exe").into(),
            sha256: "a".repeat(64),
            bytes: 8192,
        },
    }
}
fn deployment() -> Deployment {
    Deployment::WindowsJob {
        launcher: Asset {
            path: concat!("C:", r"\acpflow-static-assets\launcher.exe").into(),
            sha256: "b".repeat(64),
            bytes: 4096,
        },
    }
}
fn document() -> Value {
    json!({"acpflow_version":"1","flow":{"id":"family_static_independent","contract_version":"1"},
    "runtimes":{"peer":{"command":"not-executed-static-runtime","args":[],"secret_env_allowlist":["SYNTHETIC_KEY"]}},
    "nodes":[{"id":"ticket","type":"approval","input":{"template":"Static synthetic approval"},"approve_edge":"allow","reject_edge":"reject"},
    {"id":"P","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"Item {{item}}"},"output_contract":{"structured":"none"},"fan_out":{"items":"flow.input.items","max_items":2,"concurrency":2,"failure_policy":"collect"}},
    {"id":"route","type":"gate","input":{"source":"nodes.P.output"},"default_edge":"fallback_s"},
    {"id":"S","type":"agent","runtime":"peer","permission":"require_approval","secrets":["SYNTHETIC_KEY"],"input":{"template":"Static secret role"},"output_contract":{"structured":"none"}},
    {"id":"C","type":"code","input":{"source":"nodes.S.output"},"code":"return {ok:true};","limits":{"timeout_ms":3000}}],
    "edges":[{"id":"begin","from":"start","to":"ticket"},{"id":"allow","from":"ticket","to":"P"},{"id":"reject","from":"ticket","to":"P"},{"id":"p_done","from":"P","to":"route"},{"id":"choose_s","from":"route","to":"S","when":"structured.ok == true"},{"id":"fallback_s","from":"route","to":"S"},{"id":"s_done","from":"S","to":"C"},{"id":"end","from":"C","to":"end"}]})
}
// No loader filesystem dependency. Construct the public typed value using the
// published content-version domain and then let real from_frozen authenticate it.
fn loaded(doc: Value) -> LoadedDefinition {
    let definition: Definition = serde_json::from_value(doc).unwrap();
    let runtimes = definition.runtimes.clone().unwrap();
    definition.validate(&runtimes).unwrap();
    let schemas: BTreeMap<String, crate::schema::CompiledSchema> = BTreeMap::new();
    let snapshots: BTreeMap<String, Value> = BTreeMap::new();
    let input: Option<Value> = None;
    let raw = if definition.nodes.iter().any(|n| matches!(n, Node::Code(_))) {
        crate::event::canonical_encode(&(
            &definition,
            &runtimes,
            &snapshots,
            &input,
            crate::code::EXECUTOR_VERSION,
        ))
        .unwrap()
    } else {
        crate::event::canonical_encode(&(&definition, &runtimes, &snapshots, &input)).unwrap()
    };
    LoadedDefinition {
        definition,
        runtimes,
        schemas,
        input_schema: None,
        def_version: crate::event::digest(raw.as_bytes()),
    }
}
fn freeze_loaded(loaded: &LoadedDefinition, mode: Option<&str>) -> FrozenDefinition {
    let mut frozen = loaded.freeze();
    frozen.execution_policy = Some(ExecutionPolicy {
        permission_policy: PermissionPolicy::Host,
        ..ExecutionPolicy::default()
    });
    plain_bindings::freeze_new(
        &mut frozen,
        &BTreeMap::from([("P".into(), deployment())]),
        Path::new(WORKSPACE),
    )
    .unwrap();
    frozen.integration_worker = mode.map(worker);
    frozen
}
fn family() -> FrozenDefinition {
    freeze_loaded(&loaded(document()), Some(FAMILY_MODE))
}
fn reject(frozen: &FrozenDefinition) {
    assert!(
        IntegrationWorker::validate_frozen(frozen).is_err(),
        "family metadata unexpectedly accepted"
    );
}
#[test]
fn independent_family_metadata_root_virtual_endpoints_and_static_binding() {
    let frozen = family();
    let before = crate::event::canonical_encode(&frozen).unwrap();
    assert_eq!(FAMILY_MODE, "windows_same_process_family_v1");
    IntegrationWorker::validate_frozen(&frozen).unwrap();
    LoadedDefinition::from_frozen(frozen.clone()).unwrap();
    plain_bindings::validate_scope(&frozen, Path::new(WORKSPACE)).unwrap();
    let descriptor = frozen.plain_agent_custody.as_ref().unwrap();
    assert_eq!(
        descriptor
            .nodes
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["P"]
    );
    assert_eq!(descriptor.deployments.len(), 1);
    assert!(
        descriptor
            .deployments
            .values()
            .all(|d| matches!(d, Deployment::WindowsJob { .. }))
    );
    assert_eq!(
        frozen.integration_worker.as_ref().unwrap().executor,
        frozen.code_executor.as_ref().unwrap().as_str()
    );
    assert_eq!(crate::event::canonical_encode(&frozen).unwrap(), before);
    // A1 is metadata only. Existing narrow host validators must still refuse.
    assert!(crate::integration::native::matches_plain_shape(&frozen).is_err());
}
#[test]
fn independent_family_metadata_dominance_checks_both_real_alternative_routes() {
    for bypass in ["P", "S"] {
        let mut doc = document();
        let edge = doc["edges"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|e| {
                e["id"]
                    == if bypass == "P" {
                        "reject"
                    } else {
                        "fallback_s"
                    }
            })
            .unwrap();
        edge["to"] = json!(if bypass == "P" { "S" } else { "C" });
        // Both remain legal base DAGs. Code input permits an ancestor, so the
        // family policy must independently require dominance on every path.
        let typed = loaded(doc);
        let frozen = freeze_loaded(&typed, Some(FAMILY_MODE));
        reject(&frozen);
    }
    let mut doc = document();
    doc["nodes"][4]["input"]["source"] = json!("flow.input");
    reject(&freeze_loaded(&loaded(doc), Some(FAMILY_MODE)));
    let mut frozen = family();
    frozen
        .definition
        .edges
        .iter_mut()
        .find(|e| e.id == "begin")
        .unwrap()
        .to = "C".into();
    reject(&frozen);
}
#[test]
fn independent_family_metadata_rejects_shape_role_executor_and_mode_expansion() {
    for change in 0..11 {
        let mut f = family();
        match change {
            0 => {
                if let Node::Agent(p) = &mut f.definition.nodes[1] {
                    p.fan_out = None;
                } else {
                    panic!("fixture P");
                }
            }
            1 => {
                if let Node::Agent(p) = &mut f.definition.nodes[1] {
                    p.secrets = vec!["wrong_plain_secret".into()];
                }
            }
            2 => {
                if let Node::Agent(s) = &mut f.definition.nodes[3] {
                    s.secrets.clear();
                }
            }
            3 => {
                if let Node::Agent(s) = &mut f.definition.nodes[3] {
                    s.permission = crate::definition::Permission::AutoApprove;
                }
            }
            4 => {
                if let Node::Code(c) = &mut f.definition.nodes[4] {
                    c.secrets = vec!["not_enabled".into()];
                }
            }
            5 => {
                let mut c = f.definition.nodes[4].clone();
                if let Node::Code(c) = &mut c {
                    c.id = "second_code".into();
                }
                f.definition.nodes.push(c);
            }
            6 => {
                let d = f.plain_agent_custody.as_mut().unwrap();
                d.nodes.insert("S".into(), d.nodes["P"].clone());
            }
            7 => f.integration_worker.as_mut().unwrap().executor = "unknown-executor".into(),
            8 => f.integration_worker.as_mut().unwrap().mode = "unknown-family-mode".into(),
            9 => {
                f.code_executor = None;
            }
            10 => {
                let d = f.plain_agent_custody.as_mut().unwrap();
                let original = d.deployments.values().next().unwrap().launcher().clone();
                let linux = Deployment::LinuxCgroup {
                    launcher: Asset {
                        path: "/static/launcher".into(),
                        ..original
                    },
                    cgroup_root: "/static/cgroup".into(),
                };
                let hash = linux.fingerprint().unwrap();
                d.deployments = BTreeMap::from([(hash.clone(), linux)]);
                d.nodes.get_mut("P").unwrap().executor =
                    crate::agent_process::plain_model::Executor::LinuxCgroup;
                d.nodes.get_mut("P").unwrap().deployment_sha256 = hash;
            }
            _ => unreachable!(),
        }
        reject(&f);
    }
    let mut f = family();
    f.definition.loop_region=Some(serde_json::from_value(json!({"id":"not_enabled","max_iterations":2,"body":["nodes.C"],"exit_gate":"nodes.C.output.structured.ok == true","on_exhausted":"end"})).unwrap());
    reject(&f);
}
#[test]
fn independent_family_metadata_actual_fanout_factory_removes_root_worker_and_keeps_plain_scope() {
    let root = family();
    IntegrationWorker::validate_frozen(&root).unwrap();
    let before = crate::event::canonical_encode(&root).unwrap();
    let loaded = LoadedDefinition::from_frozen_audit(root.clone()).unwrap();
    let p = loaded
        .definition
        .nodes
        .iter()
        .find_map(|n| match n {
            Node::Agent(a) if a.id == "P" => Some(a),
            _ => None,
        })
        .unwrap();
    let mut child = loaded.fan_out_child(p).unwrap().freeze();
    child.execution_policy = root.execution_policy.clone();
    child.engine_semantics = root.engine_semantics.clone();
    crate::vault::bindings::inherit(&root, &mut child).unwrap();
    crate::agent_process::macos_bindings::inherit(&root, &mut child).unwrap();
    plain_bindings::inherit_fan_out(&root, &mut child, "P", Path::new(WORKSPACE)).unwrap();
    assert!(child.code_executor.is_none() && child.integration_worker.is_none());
    assert_eq!(child.definition.nodes.len(), 1);
    let Node::Agent(derived) = &child.definition.nodes[0] else {
        panic!("derived physical Agent required")
    };
    assert_eq!(derived.id, "P");
    assert!(derived.fan_out.is_none() && derived.secrets.is_empty());
    let descriptor = child.plain_agent_custody.as_ref().unwrap();
    assert_eq!(descriptor.nodes.len(), 1);
    assert!(descriptor.nodes.contains_key("P"));
    assert!(!descriptor.nodes.contains_key("S"));
    let binding = &descriptor.nodes["P"];
    let parent = &root.plain_agent_custody.as_ref().unwrap().nodes["P"];
    assert_eq!(binding.deployment_sha256, parent.deployment_sha256);
    assert_eq!(binding.executor, parent.executor);
    assert_eq!(
        descriptor.deployments,
        root.plain_agent_custody.as_ref().unwrap().deployments
    );
    plain_bindings::validate_scope(&child, Path::new(WORKSPACE)).unwrap();
    LoadedDefinition::from_frozen_audit(child).unwrap();
    assert_eq!(crate::event::canonical_encode(&root).unwrap(), before);
}
#[test]
fn independent_family_metadata_none_and_v16_canonical_bytes_remain_unmodified() {
    let mut doc = document();
    doc["nodes"]
        .as_array_mut()
        .unwrap()
        .retain(|n| n["id"] == "P" || n["id"] == "C");
    doc["nodes"][0].as_object_mut().unwrap().remove("fan_out");
    doc["nodes"][0]["input"]["template"] = json!("Static legacy role");
    doc["nodes"][1]["input"]["source"] = json!("nodes.P.output");
    doc["edges"] = json!([{"id":"begin","from":"start","to":"P"},{"id":"next","from":"P","to":"C"},{"id":"end","from":"C","to":"end"}]);
    let typed = loaded(doc);
    for mode in [None, Some(MODE)] {
        let frozen = freeze_loaded(&typed, mode);
        let before = crate::event::canonical_encode(&frozen).unwrap();
        IntegrationWorker::validate_frozen(&frozen).unwrap();
        LoadedDefinition::from_frozen(frozen.clone()).unwrap();
        let value = serde_json::to_value(&frozen).unwrap();
        assert_eq!(value.get("integration_worker").is_none(), mode.is_none());
        let decoded: FrozenDefinition = serde_json::from_value(value).unwrap();
        assert_eq!(crate::event::canonical_encode(&decoded).unwrap(), before);
        assert_eq!(crate::event::canonical_encode(&frozen).unwrap(), before);
        if mode.is_some() {
            crate::integration::native::matches_plain_shape(&frozen).unwrap();
        }
    }
    // Static absence/roundtrip is not an actual retained old-binary signature.
}
