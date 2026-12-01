//! Protected node input snapshots; injected secret values are never stored here.
use super::{
    CodeError, CodeResult, EXECUTOR_VERSION, INPUT_BYTES, SecretProvider, SecretRefs, artifact,
    encoded_json, freeze_secret_refs,
};
use crate::definition::CodeNode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenArtifact {
    pub content: String,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenInputs {
    pub executor: String,
    pub source_hash: String,
    pub limits: super::CodeLimits,
    pub input: Value,
    pub secret_refs: SecretRefs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_uuid: Option<String>,
    pub artifacts: BTreeMap<String, FrozenArtifact>,
    pub preparation_error: Option<CodeError>,
}
impl FrozenInputs {
    pub fn failed(node: &CodeNode, error: CodeError) -> Self {
        Self {
            executor: EXECUTOR_VERSION.into(),
            source_hash: crate::event::digest(node.code.as_bytes()),
            limits: node.limits.clone(),
            input: Value::Null,
            secret_refs: BTreeMap::new(),
            vault_uuid: None,
            artifacts: BTreeMap::new(),
            preparation_error: Some(error),
        }
    }
    pub fn prepare(
        node: &CodeNode,
        input: Value,
        workspace: &Path,
        provider: &dyn SecretProvider,
    ) -> Self {
        let mut frozen = Self {
            executor: EXECUTOR_VERSION.into(),
            source_hash: crate::event::digest(node.code.as_bytes()),
            limits: node.limits.clone(),
            input: Value::Null,
            secret_refs: BTreeMap::new(),
            vault_uuid: None,
            artifacts: BTreeMap::new(),
            preparation_error: None,
        };
        let prepare = || -> CodeResult<(SecretRefs, BTreeMap<String, FrozenArtifact>)> {
            encoded_json(&input, INPUT_BYTES, CodeError::InputLimit)?;
            let refs = freeze_secret_refs(&node.secrets, provider)?;
            let mut artifacts = BTreeMap::new();
            let mut total = 0usize;
            for (name, declaration) in &node.artifacts {
                let content = artifact::read(workspace, &declaration.path)?;
                total = total
                    .checked_add(content.len())
                    .ok_or(CodeError::InvalidArtifact)?;
                if total > INPUT_BYTES {
                    return Err(CodeError::InvalidArtifact);
                }
                let sha256 = crate::event::digest(content.as_bytes());
                artifacts.insert(name.clone(), FrozenArtifact { content, sha256 });
            }
            Ok((refs, artifacts))
        };
        match prepare() {
            Ok((refs, artifacts)) => {
                frozen.input = input;
                frozen.secret_refs = refs;
                frozen.artifacts = artifacts;
            }
            Err(error) => frozen.preparation_error = Some(error),
        }
        frozen
    }
    pub(crate) fn prepare_vault(
        node: &CodeNode,
        input: Value,
        workspace: &Path,
        bindings: &crate::vault::bindings::BindingSet,
    ) -> crate::Result<Self> {
        struct Fixed<'a>(&'a SecretRefs);
        impl SecretProvider for Fixed<'_> {
            fn version(&self, name: &str) -> CodeResult<String> {
                self.0.get(name).cloned().ok_or(CodeError::ProviderMissing)
            }
            fn resolve(&self, _: &str, _: &str) -> CodeResult<String> {
                Err(CodeError::ProviderMissing)
            }
        }
        let refs = bindings.nodes.get(&node.id).ok_or(crate::Error::Corrupt)?;
        let mut frozen = Self::prepare(node, input, workspace, &Fixed(refs));
        frozen.vault_uuid = Some(bindings.vault_uuid.clone());
        Ok(frozen)
    }
    pub fn validate(&self, node: &CodeNode) -> crate::Result<()> {
        self.validate_mode(node, false)
    }
    pub(crate) fn validate_audit(&self, node: &CodeNode) -> crate::Result<()> {
        self.validate_mode(node, true)
    }
    fn validate_mode(&self, node: &CodeNode, audit: bool) -> crate::Result<()> {
        if if audit {
            !super::known_executor(&self.executor)
        } else {
            self.executor != EXECUTOR_VERSION
        } {
            return Err(CodeError::IncompatibleExecutor.into());
        }
        if self.source_hash != crate::event::digest(node.code.as_bytes())
            || self.limits != node.limits
        {
            return Err(crate::Error::Corrupt);
        }
        self.limits.validate()?;
        if self.preparation_error.is_some() {
            if !self.input.is_null() || !self.secret_refs.is_empty() || !self.artifacts.is_empty() {
                return Err(crate::Error::Corrupt);
            }
            return Ok(());
        }
        encoded_json(&self.input, INPUT_BYTES, CodeError::InputLimit)?;
        if self
            .secret_refs
            .keys()
            .collect::<std::collections::BTreeSet<_>>()
            != node.secrets.iter().collect()
            || self.artifacts.keys().ne(node.artifacts.keys())
            || self.artifacts.len() > 4
        {
            return Err(crate::Error::Corrupt);
        }
        let mut total = 0;
        for artifact in self.artifacts.values() {
            total += artifact.content.len();
            if artifact.content.len() > 256 * 1024
                || total > INPUT_BYTES
                || artifact.sha256 != crate::event::digest(artifact.content.as_bytes())
            {
                return Err(crate::Error::Corrupt);
            }
        }
        if self
            .secret_refs
            .values()
            .any(|v| v.is_empty() || v.len() > 256)
        {
            return Err(crate::Error::Corrupt);
        }
        Ok(())
    }
}
