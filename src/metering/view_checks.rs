//! Pure identity checks; malformed historical stores still fail recovery first.
use super::*;
use crate::definition::LoadedDefinition;
use serde_json::json;

fn fixture() -> (FrozenDefinition, NodeInstance) {
    let frozen = LoadedDefinition::load(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scenario-a/flow.yaml"),
    )
    .unwrap()
    .freeze();
    let occurrence = serde_json::from_value(json!({"id":"physical","flow_instance_id":"root","node_id":"check","attempt":1,"status":"pending"})).unwrap();
    (frozen, occurrence)
}

#[test]
fn legacy_unknown_identity_cannot_merge_occurrences_attempts_or_definitions() {
    let (mut frozen, mut occurrence) = fixture();
    let Node::Agent(agent) = &mut frozen.definition.nodes[0] else {
        panic!("Agent fixture")
    };
    agent.secrets = vec!["SERVICE_TOKEN".into()];
    let identity = |f: &FrozenDefinition, n: &NodeInstance, attempt| {
        runtime(f, &f.definition.nodes[0], n, attempt)
            .unwrap()
            .unwrap()
    };
    let first = identity(&frozen, &occurrence, 1);
    assert!(first.configuration_fingerprint.is_none());
    assert_eq!(first.fingerprint_basis, "unknown_legacy_reference_binding");
    assert_ne!(first, identity(&frozen, &occurrence, 2));
    occurrence.id = "different-physical".into();
    assert_ne!(
        first.unknown_scope,
        identity(&frozen, &occurrence, 1).unknown_scope
    );
    occurrence.id = "physical".into();
    frozen.def_version = "different-definition".into();
    assert_ne!(first, identity(&frozen, &occurrence, 1));
}

#[test]
fn runtime_digest_uses_only_node_local_references_and_frozen_identity() {
    let (mut frozen, occurrence) = fixture();
    let mut other = frozen.definition.nodes[0].clone();
    let Node::Agent(agent) = &mut frozen.definition.nodes[0] else {
        panic!("Agent fixture")
    };
    agent.secrets = vec!["SERVICE_TOKEN".into()];
    let Node::Agent(other_agent) = &mut other else {
        panic!("Agent fixture")
    };
    other_agent.id = "other".into();
    other_agent.secrets = vec!["OTHER_TOKEN".into()];
    frozen.definition.nodes.push(other);
    frozen.secret_bindings = Some(crate::vault::bindings::BindingSet {
        version: 1,
        vault_uuid: "00000000-0000-4000-8000-000000000001".into(),
        nodes: BTreeMap::from([
            (
                "check".into(),
                BTreeMap::from([(
                    "SERVICE_TOKEN".into(),
                    "00000000-0000-4000-8000-000000000002".into(),
                )]),
            ),
            (
                "other".into(),
                BTreeMap::from([(
                    "OTHER_TOKEN".into(),
                    "00000000-0000-4000-8000-000000000003".into(),
                )]),
            ),
        ]),
    });
    let identity = |f: &FrozenDefinition| {
        runtime(f, &f.definition.nodes[0], &occurrence, 1)
            .unwrap()
            .unwrap()
    };
    let first = identity(&frozen);
    assert!(first.configuration_fingerprint.is_some());
    assert!(first.unknown_scope.is_none());
    frozen
        .secret_bindings
        .as_mut()
        .unwrap()
        .nodes
        .get_mut("other")
        .unwrap()
        .insert(
            "OTHER_TOKEN".into(),
            "00000000-0000-4000-8000-000000000004".into(),
        );
    assert_eq!(first, identity(&frozen));
    frozen
        .secret_bindings
        .as_mut()
        .unwrap()
        .nodes
        .get_mut("check")
        .unwrap()
        .insert(
            "SERVICE_TOKEN".into(),
            "00000000-0000-4000-8000-000000000005".into(),
        );
    assert_ne!(first, identity(&frozen));
    frozen
        .secret_bindings
        .as_mut()
        .unwrap()
        .nodes
        .remove("check");
    assert!(matches!(
        runtime(&frozen, &frozen.definition.nodes[0], &occurrence, 1),
        Err(Error::Corrupt)
    ));
}
