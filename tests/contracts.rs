use acpflow::{
    Error,
    definition::{self, LoadedDefinition, Node},
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

const YAML: &str = include_str!("../examples/scenario-a/flow.yaml");
fn fixture() -> LoadedDefinition {
    LoadedDefinition::load(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scenario-a/flow.yaml"),
    )
    .unwrap()
}
fn envelope(loaded: &LoadedDefinition, text: &str, attempt: u32) -> Envelope {
    Envelope::normalize(
        EnvelopeMeta {
            node_id: "check".into(),
            attempt,
            events_ref: "outbox://test/check/1".into(),
            started_at: "start".into(),
            finished_at: "end".into(),
        },
        text.into(),
        StopReason::EndTurn,
        Usage::default(),
        loaded.schemas.get("check"),
    )
    .unwrap()
}
fn gate(loaded: &LoadedDefinition) -> &definition::GateNode {
    loaded
        .definition
        .nodes
        .iter()
        .find_map(|n| if let Node::Gate(g) = n { Some(g) } else { None })
        .unwrap()
}

#[test]
fn ready_rejected_and_extraction_failure_are_distinct_deterministic_routes() {
    let loaded = fixture();
    for (text, edge, fallback) in [
        (
            "```json\n{\"verdict\":\"ready\",\"conditions_met\":true,\"reasons\":[]}\n```",
            "develop",
            false,
        ),
        (
            "```json\n{\"verdict\":\"ready\",\"conditions_met\":false,\"reasons\":[]}\n```",
            "reject",
            false,
        ),
        (
            "```json\n{\"verdict\":\"rejected\",\"conditions_met\":false,\"reasons\":[]}\n```",
            "reject",
            false,
        ),
        ("unstructured answer", "reject", true),
    ] {
        let output = envelope(&loaded, text, 1);
        let route = loaded
            .route(gate(&loaded), &BTreeMap::from([("check".into(), output)]))
            .unwrap();
        assert_eq!(route.edge, edge);
        assert_eq!(route.fallback, fallback);
        assert_eq!(route.evaluations.is_empty(), fallback);
    }
}

#[test]
fn failed_extraction_without_gate_fallback_is_error_but_envelope_is_retained() {
    let loaded = fixture();
    let mut g = gate(&loaded).clone();
    g.fallback_edge = None;
    let output = envelope(&loaded, "malformed", 1);
    assert_eq!(output.structured, Value::Null);
    assert_eq!(output.stop_reason, StopReason::EndTurn);
    assert!(matches!(
        loaded.route(&g, &BTreeMap::from([("check".into(), output)])),
        Err(Error::MissingFallback)
    ));
}

#[test]
fn ordered_edges_use_relative_source_and_default_is_evaluated_last() {
    let mut loaded = fixture();
    let Node::Gate(g) = &mut loaded.definition.nodes[1] else {
        unreachable!()
    };
    g.input.source = "nodes.check.output.structured".into();
    loaded
        .definition
        .edges
        .iter_mut()
        .find(|e| e.id == "develop")
        .unwrap()
        .when = Some("verdict == \"ready\"".into());
    // Put the unconditional default before conditions: it must still run last.
    loaded.definition.edges.swap(2, 3);
    loaded.definition.edges.push(definition::Edge {
        id: "second_match".into(),
        from: "route".into(),
        to: "end".into(),
        when: Some("verdict == \"ready\"".into()),
    });
    loaded.definition.validate(&loaded.runtimes).unwrap();
    let ready = envelope(
        &loaded,
        "```json\n{\"verdict\":\"ready\",\"conditions_met\":true,\"reasons\":[]}\n```",
        1,
    );
    let decision = loaded
        .route(gate(&loaded), &BTreeMap::from([("check".into(), ready)]))
        .unwrap();
    assert_eq!(decision.edge, "develop");
    assert_eq!(decision.evaluations.len(), 1);
    assert_eq!(decision.source_snapshot["verdict"], "ready");
    let failed = envelope(&loaded, "bad output", 1);
    let decision = loaded
        .route(gate(&loaded), &BTreeMap::from([("check".into(), failed)]))
        .unwrap();
    assert!(decision.fallback);
    assert_eq!(decision.source_snapshot, Value::Null);
}

#[test]
fn strict_yaml_rejects_old_fallback_location_attachments_branches_and_future_nodes() {
    // outputs was a future field in M1; v0.6 explicitly enables it.
    assert!(
        definition::parse(&YAML.replace(
            "contract_version: \"1\"",
            "contract_version: \"1\"\n  outputs: []"
        ))
        .is_ok()
    );
    for yaml in [
        YAML.replace(
            "structured: json_final",
            "structured: json_final\n      fallback_edge: reject",
        ),
        YAML.replace(
            "input:\n      template:",
            "input:\n      attachments: []\n      template:",
        ),
        YAML.replace(
            "default_edge: reject",
            "branches: []\n    default_edge: reject",
        ),
        YAML.replace("type: agent", "type: code"),
        YAML.replace("structured: json_final", "structured: json_file"),
        YAML.replace("base: flow_workspace", "base: host_injected"),
        YAML.replace("flow:\n", "flow:\n  id: duplicate\n"),
    ] {
        assert!(definition::parse(&yaml).is_err());
    }
}

#[test]
fn graph_rejects_cycles_foreign_fallback_and_non_dominating_refs() {
    let loaded = fixture();
    let mut def = loaded.definition.clone();
    def.edges.iter_mut().find(|e| e.id == "done").unwrap().to = "check".into();
    assert!(def.validate(&loaded.runtimes).is_err());
    let mut def = loaded.definition.clone();
    if let Node::Gate(g) = &mut def.nodes[1] {
        g.fallback_edge = Some("done".into());
    }
    assert!(def.validate(&loaded.runtimes).is_err());
    let mut def = loaded.definition.clone();
    if let Node::Agent(a) = &mut def.nodes[0] {
        a.input.template = "{{nodes.dev.output.text}}".into();
    }
    assert!(def.validate(&loaded.runtimes).is_err());
    let mut def = loaded.definition.clone();
    if let Node::Agent(a) = &mut def.nodes[2] {
        a.input.template = "{{artifacts.repo.text}}".into();
    }
    assert!(def.validate(&loaded.runtimes).is_err());
    let mut def = loaded.definition.clone();
    def.edges.push(definition::Edge {
        id: "second_default".into(),
        from: "route".into(),
        to: "end".into(),
        when: None,
    });
    assert!(def.validate(&loaded.runtimes).is_err());
}

#[test]
fn attempt_and_input_validation_do_not_silently_change_contract() {
    let loaded = fixture();
    assert!(loaded.validate_input(&json!({"text":"ready"})).is_ok());
    assert!(loaded.validate_input(&json!({"text":5})).is_err());
    assert!(!envelope(&loaded, "answer", 1).reattempted);
    assert!(envelope(&loaded, "answer", 2).reattempted);
}

#[test]
fn version_tracks_schema_content_not_checkout_location_and_input_injection_is_stable() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    for dir in [&a, &b] {
        std::fs::create_dir(dir.path().join("schemas")).unwrap();
        std::fs::write(dir.path().join("flow.yaml"), YAML).unwrap();
        std::fs::write(
            dir.path().join("runtimes.yaml"),
            include_str!("../examples/scenario-a/runtimes.yaml"),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("schemas/check.json"),
            include_str!("../examples/scenario-a/schemas/check.json"),
        )
        .unwrap();
    }
    let first = LoadedDefinition::load(&a.path().join("flow.yaml")).unwrap();
    let second = LoadedDefinition::load(&b.path().join("flow.yaml")).unwrap();
    assert_eq!(first.def_version, second.def_version);
    let mut schema: Value =
        serde_json::from_str(include_str!("../examples/scenario-a/schemas/check.json")).unwrap();
    schema["properties"]["verdict"]["enum"] = json!(["ready"]);
    std::fs::write(b.path().join("schemas/check.json"), schema.to_string()).unwrap();
    assert_ne!(
        first.def_version,
        LoadedDefinition::load(&b.path().join("flow.yaml"))
            .unwrap()
            .def_version
    );
    let Node::Agent(agent) = &first.definition.nodes[0] else {
        unreachable!()
    };
    let input = json!({"text":"检查"});
    let completed = BTreeMap::new();
    let ctx = acpflow::template::Context {
        flow_input: &input,
        completed: &completed,
    };
    let prepared = first.prepare_input(agent, &ctx).unwrap();
    assert_eq!(prepared, first.prepare_input(agent, &ctx).unwrap());
    assert!(prepared.contains("<!-- acpflow-output-contract:v1:json_final -->"));
    assert!(!prepared.contains("{{flow.input.text}}"));
    let injected: Value =
        serde_json::from_str(prepared.split("JSON Schema:\n").nth(1).unwrap()).unwrap();
    assert!(
        injected["required"]
            .as_array()
            .unwrap()
            .contains(&json!("verdict"))
    );
    assert!(
        injected["required"]
            .as_array()
            .unwrap()
            .contains(&json!("conditions_met"))
    );
    assert!(injected.get("root").is_none());
}

#[test]
fn cli_validation_succeeds_and_invalid_input_does_not_leak_values() {
    let bin = env!("CARGO_BIN_EXE_acpflow");
    let dir = tempfile::tempdir().unwrap();
    let invalid = dir.path().join("input.json");
    std::fs::write(&invalid, r#"{"api_key":"SECRET-CREDENTIAL"}"#).unwrap();
    let flow = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scenario-a/flow.yaml");
    let ok = std::process::Command::new(bin)
        .arg("validate")
        .arg(&flow)
        .output()
        .unwrap();
    assert!(ok.status.success());
    let bad = std::process::Command::new(bin)
        .arg("validate")
        .arg(flow)
        .arg("--input")
        .arg(invalid)
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("SECRET-CREDENTIAL"));
}
