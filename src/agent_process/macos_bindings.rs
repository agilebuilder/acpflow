//! Value-free frozen profile metadata. This does not enable Mac dispatch,
//! authenticate deployment files, resolve values or issue an execution permit.
use super::macos_model::{self, FrozenBinding};
use crate::{
    Error, Result,
    definition::{FrozenDefinition, Node},
};
use serde::{
    Deserializer,
    de::{Error as _, MapAccess, Visitor},
};
use std::collections::{BTreeMap, BTreeSet};
type Bindings = BTreeMap<String, FrozenBinding>;

/// Missing means legacy; an explicitly present null or duplicate map is invalid.
pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Bindings>, D::Error> {
    struct Map;
    impl<'de> Visitor<'de> for Map {
        type Value = Bindings;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("unique frozen VM profile bindings")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut source: A,
        ) -> std::result::Result<Bindings, A::Error> {
            let mut result = BTreeMap::new();
            while let Some((name, binding)) = source.next_entry::<String, FrozenBinding>()? {
                if name.is_empty()
                    || name.chars().count() > 128
                    || name.contains('\0')
                    || result.len() >= 64
                    || result.insert(name, binding).is_some()
                {
                    return Err(A::Error::custom("invalid frozen VM profile bindings"));
                }
            }
            if result.is_empty() {
                return Err(A::Error::custom("invalid frozen VM profile bindings"));
            }
            Ok(result)
        }
    }
    d.deserialize_map(Map).map(Some)
}
fn needed(frozen: &FrozenDefinition) -> BTreeSet<&str> {
    frozen
        .definition
        .nodes
        .iter()
        .filter_map(|node| match node {
            Node::Agent(agent) if !agent.secrets.is_empty() => Some(agent.runtime.as_str()),
            _ => None,
        })
        .collect()
}
/// Fresh creation only. This produces public metadata, never executor admission.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn freeze_new(
    frozen: &mut FrozenDefinition,
    profiles: &macos_model::ProfileSet,
) -> Result<()> {
    if frozen.agent_vm_profiles.is_some() {
        return Err(Error::Transition);
    }
    let required = needed(frozen);
    if required.is_empty() {
        return Ok(());
    }
    profiles.validate()?;
    let mut bindings = BTreeMap::new();
    for name in required {
        let runtime = frozen.runtimes.get(name).ok_or(Error::Configuration)?;
        let profile = profiles.runtimes.get(name).ok_or(Error::Configuration)?;
        let allowed: Vec<_> = runtime
            .secret_env_allowlist
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if allowed != profile.guest.allowed_env {
            return Err(Error::Configuration);
        }
        bindings.insert(
            name.to_owned(),
            FrozenBinding {
                runtime_sha256: macos_model::runtime_fingerprint(name, runtime)?,
                profile_sha256: profile.fingerprint()?,
                manifest_sha256: profile.guest.manifest_sha256.clone(),
            },
        );
    }
    let mut prepared = frozen.clone();
    prepared.agent_executor = Some(macos_model::EXECUTOR.into());
    prepared.agent_vm_profiles = Some(bindings);
    validate_shape(&prepared)?;
    *frozen = prepared;
    Ok(())
}
pub(crate) fn validate_shape(frozen: &FrozenDefinition) -> Result<()> {
    let Some(profiles) = &frozen.agent_vm_profiles else {
        return if frozen.agent_executor.as_deref() == Some(macos_model::EXECUTOR) {
            Err(Error::Corrupt)
        } else {
            Ok(())
        };
    };
    let needed = needed(frozen);
    if frozen.agent_executor.as_deref() != Some(macos_model::EXECUTOR)
        || profiles.is_empty()
        || profiles.len() > 64
        || needed.is_empty()
        || needed.iter().any(|name| !profiles.contains_key(*name))
    {
        return Err(Error::Corrupt);
    }
    // Children retain the parent's public frozen map. Even entries unused by
    // that child must still match its inherited original runtime registry.
    for (name, binding) in profiles {
        binding.validate().map_err(|_| Error::Corrupt)?;
        let runtime = frozen.runtimes.get(name).ok_or(Error::Corrupt)?;
        if macos_model::runtime_fingerprint(name, runtime).map_err(|_| Error::Corrupt)?
            != binding.runtime_sha256
        {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
/// Inherit the first frozen metadata, never consult a current profile or key.
pub(crate) fn inherit(parent: &FrozenDefinition, child: &mut FrozenDefinition) -> Result<()> {
    validate_shape(parent)?;
    child.agent_vm_profiles = if needed(child).is_empty() {
        None
    } else {
        parent.agent_vm_profiles.clone()
    };
    validate_shape(child)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn public_profiles() -> macos_model::ProfileSet {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/support/fixtures/macos_profile_v1.json"
        ))
        .unwrap();
        let mut profile: macos_model::RuntimeProfile =
            serde_json::from_value(vectors["profile"].clone()).unwrap();
        profile.guest.allowed_env = vec!["PUBLIC_TOKEN".into()];
        macos_model::ProfileSet {
            format: macos_model::PROFILE_FORMAT.into(),
            runtimes: BTreeMap::from([("r".into(), profile)]),
        }
    }
    #[test]
    fn root_fresh_producer_binds_production_receipt_without_admitting_dispatch() {
        let mut snapshot = frozen();
        let profiles = public_profiles();
        freeze_new(&mut snapshot, &profiles).unwrap();
        let first = serde_json::to_vec(&snapshot).unwrap();
        let mut changed = profiles.clone();
        changed.runtimes.get_mut("r").unwrap().qualification.sha256 = "f".repeat(64);
        assert!(freeze_new(&mut snapshot, &changed).is_err());
        assert_eq!(serde_json::to_vec(&snapshot).unwrap(), first);
        let mut another = frozen();
        freeze_new(&mut another, &changed).unwrap();
        let left = &snapshot.agent_vm_profiles.as_ref().unwrap()["r"];
        let right = &another.agent_vm_profiles.as_ref().unwrap()["r"];
        assert_eq!(left.runtime_sha256, right.runtime_sha256);
        assert_ne!(left.profile_sha256, right.profile_sha256);
        assert_eq!(left.manifest_sha256, right.manifest_sha256);
        assert_eq!(
            snapshot.agent_executor.as_deref(),
            Some(macos_model::EXECUTOR)
        );
        validate_shape(&snapshot).unwrap();
    }
    #[test]
    fn root_fresh_producer_rejects_allowlist_mismatch_without_partial_mutation() {
        let mut snapshot = frozen();
        let original = serde_json::to_vec(&snapshot).unwrap();
        let mut profiles = public_profiles();
        profiles.runtimes.get_mut("r").unwrap().guest.allowed_env = vec![];
        assert!(freeze_new(&mut snapshot, &profiles).is_err());
        assert_eq!(serde_json::to_vec(&snapshot).unwrap(), original);
    }
    fn frozen() -> FrozenDefinition {
        let definition = serde_json::from_value::<crate::definition::Definition>(serde_json::json!({
            "acpflow_version":"1", "flow":{"id":"profile_metadata","contract_version":"1"},
            "runtimes":{"r":{"command":"public-fixture","secret_env_allowlist":["PUBLIC_TOKEN"]}},
            "nodes":[{"id":"a","type":"agent","runtime":"r","input":{"template":"public"},"output_contract":{"structured":"none"},"secrets":["PUBLIC_TOKEN"]}],
            "edges":[{"id":"enter","from":"start","to":"a"},{"id":"leave","from":"a","to":"end"}]
        })).unwrap();
        let runtimes = definition.runtimes.clone().unwrap();
        crate::definition::LoadedDefinition {
            definition,
            runtimes,
            schemas: BTreeMap::new(),
            input_schema: None,
            def_version: "metadata-unit-only".into(),
        }
        .freeze()
    }
    fn install(frozen: &mut FrozenDefinition) {
        frozen.agent_executor = Some(macos_model::EXECUTOR.into());
        frozen.agent_vm_profiles = Some(BTreeMap::from([(
            "r".into(),
            FrozenBinding {
                runtime_sha256: macos_model::runtime_fingerprint("r", &frozen.runtimes["r"])
                    .unwrap(),
                profile_sha256: "a".repeat(64),
                manifest_sha256: "b".repeat(64),
            },
        )]));
    }
    fn with_raw_field(frozen: &FrozenDefinition, value: &str) -> String {
        let mut json = serde_json::to_string(frozen).unwrap();
        assert_eq!(json.pop(), Some('}'));
        format!("{json},\"agent_vm_profiles\":{value}}}")
    }
    #[test]
    fn omitted_legacy_field_roundtrips_without_inventing_metadata() {
        let before = frozen();
        let bytes = serde_json::to_vec(&before).unwrap();
        assert!(
            !serde_json::to_value(&before)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("agent_vm_profiles")
        );
        let after: FrozenDefinition = serde_json::from_slice(&bytes).unwrap();
        assert!(after.agent_vm_profiles.is_none());
        assert_eq!(serde_json::to_vec(&after).unwrap(), bytes);
        assert!(validate_shape(&after).is_ok());
    }
    #[test]
    fn runtime_command_and_executor_are_bound_not_just_digest_shaped() {
        let mut frozen = frozen();
        install(&mut frozen);
        assert!(validate_shape(&frozen).is_ok());
        frozen
            .runtimes
            .get_mut("r")
            .unwrap()
            .args
            .push("different-public-argument".into());
        assert!(validate_shape(&frozen).is_err());
        let mut frozen = super::tests::frozen();
        install(&mut frozen);
        frozen.agent_executor = Some(crate::agent_process::PROTOCOL.into());
        assert!(validate_shape(&frozen).is_err());
        frozen.agent_executor = Some(macos_model::EXECUTOR.into());
        frozen.agent_vm_profiles = None;
        assert!(validate_shape(&frozen).is_err());
    }
    #[test]
    fn present_null_empty_duplicate_and_oversized_maps_are_rejected() {
        let legacy = frozen();
        for raw in ["null", "{}", "[]"] {
            assert!(
                serde_json::from_str::<FrozenDefinition>(&with_raw_field(&legacy, raw)).is_err()
            );
        }
        let mut sample = frozen();
        install(&mut sample);
        let binding =
            serde_json::to_string(&sample.agent_vm_profiles.as_ref().unwrap()["r"]).unwrap();
        let duplicate = format!("{{\"r\":{binding},\"r\":{binding}}}");
        assert!(
            serde_json::from_str::<FrozenDefinition>(&with_raw_field(&legacy, &duplicate)).is_err()
        );
        let large = format!(
            "{{{}}}",
            (0..65)
                .map(|i| format!("\"runtime{i}\":{binding}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(
            serde_json::from_str::<FrozenDefinition>(&with_raw_field(&legacy, &large)).is_err()
        );
    }
    #[test]
    fn inheritance_keeps_first_profile_and_rejects_child_runtime_changes() {
        let mut parent = frozen();
        install(&mut parent);
        let mut child = frozen();
        child.agent_executor = parent.agent_executor.clone();
        inherit(&parent, &mut child).unwrap();
        let original = serde_json::to_vec(&child.agent_vm_profiles).unwrap();
        parent
            .agent_vm_profiles
            .as_mut()
            .unwrap()
            .get_mut("r")
            .unwrap()
            .profile_sha256 = "c".repeat(64);
        assert_eq!(
            serde_json::to_vec(&child.agent_vm_profiles).unwrap(),
            original
        );
        child.runtimes.get_mut("r").unwrap().command = "other-public-fixture".into();
        assert!(validate_shape(&child).is_err());
    }
}
