//! Frozen plain metadata validation. This module does not admit execution.
use super::plain_model::{self, Descriptor};
#[cfg(feature = "integration")]
use super::plain_model::{Deployment, Environment, NodeBinding, ScopeInput, Workspace};
use crate::{
    Error, Result,
    definition::{FrozenDefinition, Node},
};
use serde::{Deserialize, Deserializer, de::Error as _};
#[cfg(feature = "integration")]
use std::{collections::BTreeMap, path::Path};

/// Absence preserves legacy bytes; explicit null is never an opt-out.
pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Descriptor>, D::Error> {
    // Preserve the actual nested JSON spelling until its byte/duplicate/integer
    // checks run. A typed roundtrip would lose oversized internal whitespace.
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    Descriptor::parse(raw.get().as_bytes())
        .map(Some)
        .map_err(|_| D::Error::custom("invalid plain custody metadata"))
}

fn selected_agent<'a>(
    frozen: &'a FrozenDefinition,
    name: &str,
) -> Result<&'a crate::definition::AgentNode> {
    match frozen
        .definition
        .nodes
        .iter()
        .find(|node| node.id() == name)
    {
        Some(Node::Agent(agent)) if agent.secrets.is_empty() => Ok(agent),
        _ => Err(Error::Configuration),
    }
}

/// Fresh catalog-only freeze, after execution policy and workspace resolution.
#[cfg(feature = "integration")]
pub(crate) fn freeze_new(
    frozen: &mut FrozenDefinition,
    roles: &BTreeMap<String, Deployment>,
    workspace: &Path,
) -> Result<()> {
    if frozen.plain_agent_custody.is_some() || roles.is_empty() {
        return Err(Error::Transition);
    }
    let workspace = workspace.to_str().ok_or(Error::Workspace)?;
    let mut nodes = BTreeMap::new();
    let mut deployments = BTreeMap::new();
    for (name, profile) in roles {
        profile.validate_local()?;
        let agent = selected_agent(frozen, name)?;
        let runtime = frozen
            .runtimes
            .get(&agent.runtime)
            .ok_or(Error::Configuration)?;
        let runtime_sha256 = plain_model::runtime_fingerprint(runtime)?;
        let deployment_sha256 = profile.fingerprint()?;
        let scope_sha256 = ScopeInput {
            executor: profile.executor(),
            runtime_sha256: &runtime_sha256,
            deployment_sha256: &deployment_sha256,
            environment: Environment::InheritHostParent,
            workspace: Workspace::HostUnchanged,
            workspace_path: workspace,
            workdir_policy: &agent.workdir_policy,
            permission: &agent.permission,
            execution_policy: &frozen.execution_policy,
        }
        .fingerprint()?;
        nodes.insert(
            name.clone(),
            NodeBinding {
                executor: profile.executor(),
                runtime_sha256,
                deployment_sha256: deployment_sha256.clone(),
                environment: Environment::InheritHostParent,
                workspace: Workspace::HostUnchanged,
                scope_sha256,
            },
        );
        if let Some(previous) = deployments.insert(deployment_sha256, profile.clone())
            && previous != *profile
        {
            return Err(Error::Configuration);
        }
    }
    let mut prepared = frozen.clone();
    prepared.plain_agent_custody = Some(Descriptor {
        v: 1,
        nodes,
        deployments,
    });
    validate_scope(&prepared, Path::new(workspace))?;
    *frozen = prepared;
    Ok(())
}

pub(crate) fn validate_shape(frozen: &FrozenDefinition) -> Result<()> {
    let Some(descriptor) = &frozen.plain_agent_custody else {
        return Ok(());
    };
    descriptor.validate().map_err(|_| Error::Corrupt)?;
    for (name, binding) in &descriptor.nodes {
        let agent = selected_agent(frozen, name).map_err(|_| Error::Corrupt)?;
        let runtime = frozen.runtimes.get(&agent.runtime).ok_or(Error::Corrupt)?;
        if plain_model::runtime_fingerprint(runtime)? != binding.runtime_sha256 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

/// Recompute against the persisted canonical workspace, without reopening assets
/// or requiring the workspace/deployment to remain present during cold cleanup.
#[cfg(feature = "integration")]
pub(crate) fn validate_scope(frozen: &FrozenDefinition, workspace: &Path) -> Result<()> {
    validate_shape(frozen)?;
    let Some(descriptor) = &frozen.plain_agent_custody else {
        return Ok(());
    };
    let workspace = workspace.to_str().ok_or(Error::Corrupt)?;
    for (name, binding) in &descriptor.nodes {
        let agent = selected_agent(frozen, name).map_err(|_| Error::Corrupt)?;
        let actual = ScopeInput {
            executor: binding.executor,
            runtime_sha256: &binding.runtime_sha256,
            deployment_sha256: &binding.deployment_sha256,
            environment: binding.environment,
            workspace: binding.workspace,
            workspace_path: workspace,
            workdir_policy: &agent.workdir_policy,
            permission: &agent.permission,
            execution_policy: &frozen.execution_policy,
        }
        .fingerprint()
        .map_err(|_| Error::Corrupt)?;
        if actual != binding.scope_sha256 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_process::plain_model::{
        Asset, Deployment, Environment, Executor, NodeBinding, Workspace,
    };
    use serde::Serialize;
    use std::collections::BTreeMap;

    #[derive(Serialize, Deserialize)]
    struct Nested {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize"
        )]
        plain: Option<Descriptor>,
    }
    fn public_metadata() -> Descriptor {
        let deployment = Deployment::LinuxCgroup {
            launcher: Asset {
                path: "/synthetic/launcher".into(),
                sha256: "a".repeat(64),
                bytes: 1,
            },
            cgroup_root: "/sys/fs/cgroup/synthetic".into(),
        };
        let key = deployment.fingerprint().unwrap();
        Descriptor {
            v: 1,
            nodes: BTreeMap::from([(
                "agent".into(),
                NodeBinding {
                    executor: Executor::LinuxCgroup,
                    runtime_sha256: "b".repeat(64),
                    deployment_sha256: key.clone(),
                    environment: Environment::InheritHostParent,
                    workspace: Workspace::HostUnchanged,
                    scope_sha256: "c".repeat(64),
                },
            )]),
            deployments: BTreeMap::from([(key, deployment)]),
        }
    }
    #[test]
    fn nested_metadata_preserves_absence_and_rejects_null_on_every_host() {
        let old: Nested = serde_json::from_str("{}").unwrap();
        assert!(old.plain.is_none());
        assert_eq!(serde_json::to_string(&old).unwrap(), "{}");
        assert!(serde_json::from_str::<Nested>(r#"{"plain":null}"#).is_err());
        let value = Nested {
            plain: Some(public_metadata()),
        };
        let raw = serde_json::to_vec(&value).unwrap();
        assert!(
            serde_json::from_slice::<Nested>(&raw)
                .unwrap()
                .plain
                .is_some()
        );
    }
    #[test]
    fn nested_raw_whitespace_limit_applies_before_typed_metadata_decode() {
        let raw = serde_json::to_string(&Nested {
            plain: Some(public_metadata()),
        })
        .unwrap();
        let padded = raw.replacen(
            "\"plain\":{",
            &format!("\"plain\":{{{}", " ".repeat(1024 * 1024)),
            1,
        );
        assert_ne!(padded, raw);
        assert!(serde_json::from_str::<Nested>(&padded).is_err());
        assert!(serde_json::from_reader::<_, Nested>(padded.as_bytes()).is_err());
    }
}
