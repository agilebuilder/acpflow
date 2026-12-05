//! Explicit trusted host configuration, never a wire or catalog unlock grant.
use crate::{
    Error, Result,
    definition::{FrozenDefinition, Node},
    engine::Engine,
    vault::UnlockedVault,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

pub struct SecretAgentHost {
    vault: Arc<UnlockedVault>,
    launcher: PathBuf,
}
impl SecretAgentHost {
    /// This first integration checkpoint enables the existing Windows secret
    /// backend only. Other native platforms retain their separate gates.
    pub fn windows(vault: Arc<UnlockedVault>, launcher: &Path) -> Result<Self> {
        if !cfg!(windows) || !launcher.is_absolute() || !launcher.is_file() {
            return Err(Error::Configuration);
        }
        Ok(Self {
            vault,
            launcher: dunce::canonicalize(launcher).map_err(|_| Error::Configuration)?,
        })
    }
    pub(crate) fn matches(&self, database: &Path) -> Result<()> {
        if !cfg!(windows) {
            return Err(Error::Configuration);
        }
        self.vault.matches_database(database)
    }
    pub(crate) fn configure(&self, engine: Engine) -> Result<Engine> {
        Ok(engine
            .with_vault(self.vault.clone())?
            .with_agent_launcher(&self.launcher))
    }
}

pub(crate) fn has_secrets(frozen: &FrozenDefinition) -> bool {
    frozen.definition.nodes.iter().any(|node| match node {
        Node::Agent(agent) => !agent.secrets.is_empty(),
        Node::Code(code) => !code.secrets.is_empty(),
        _ => false,
    })
}

pub(crate) fn secret_only(frozen: &FrozenDefinition) -> bool {
    has_secrets(frozen)
        && frozen.definition.loop_region.is_none()
        && frozen.definition.nodes.iter().all(|node| match node {
            Node::Agent(agent) => {
                !agent.secrets.is_empty()
                    && agent.fan_out.is_none()
                    && !matches!(agent.permission, crate::definition::Permission::AutoApprove)
            }
            Node::Code(_) => false,
            _ => true,
        })
}
