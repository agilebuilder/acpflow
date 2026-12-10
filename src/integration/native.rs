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
    cgroup: Option<PathBuf>,
}
impl SecretAgentHost {
    /// Explicit existing Windows v1 secret backend. Linux has a separate
    /// deployment constructor and per-platform qualification gate.
    pub fn windows(vault: Arc<UnlockedVault>, launcher: &Path) -> Result<Self> {
        if !cfg!(windows) || !launcher.is_absolute() || !launcher.is_file() {
            return Err(Error::Configuration);
        }
        Ok(Self {
            vault,
            launcher: dunce::canonicalize(launcher).map_err(|_| Error::Configuration)?,
            cgroup: None,
        })
    }
    /// Explicit existing Linux v2 host. This is not cgroup delegation or a Vault
    /// unlock grant; the existing native preflight must pass before secret read.
    pub fn linux(vault: Arc<UnlockedVault>, launcher: &Path, cgroup: &Path) -> Result<Self> {
        if !cfg!(target_os = "linux")
            || !launcher.is_absolute()
            || !launcher.is_file()
            || !cgroup.is_absolute()
            || !cgroup.is_dir()
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            vault,
            launcher: dunce::canonicalize(launcher).map_err(|_| Error::Configuration)?,
            cgroup: Some(dunce::canonicalize(cgroup).map_err(|_| Error::Configuration)?),
        })
    }
    pub(crate) fn protocol(&self) -> &'static str {
        if self.cgroup.is_some() {
            crate::agent_process::LINUX_PROTOCOL
        } else {
            crate::agent_process::PROTOCOL
        }
    }
    pub(crate) fn matches(&self, database: &Path) -> Result<()> {
        if !(cfg!(windows) && self.cgroup.is_none()
            || cfg!(target_os = "linux") && self.cgroup.is_some())
        {
            return Err(Error::Configuration);
        }
        self.vault.matches_database(database)
    }
    pub(crate) fn configure(&self, engine: Engine) -> Result<Engine> {
        let engine = engine
            .with_vault(self.vault.clone())?
            .with_agent_launcher(&self.launcher);
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.cgroup {
            return Ok(engine.with_agent_cgroup_root(root));
        }
        Ok(engine)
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

/// Closed cleanup shape for an authenticated marked family, not a Start grant.
/// Secret-only derived children keep the original separate profile.
pub(crate) fn marked_cleanup_family(frozen: &FrozenDefinition, workspace: &Path) -> Result<bool> {
    let Some(descriptor) = &frozen.plain_agent_custody else {
        return Ok(false);
    };
    crate::agent_process::plain_bindings::validate_scope(frozen, workspace)?;
    Ok(frozen.definition.nodes.iter().all(|node| match node {
        Node::Agent(agent) => {
            !matches!(agent.permission, crate::definition::Permission::AutoApprove)
                && if agent.secrets.is_empty() {
                    descriptor.nodes.contains_key(&agent.id)
                } else {
                    !descriptor.nodes.contains_key(&agent.id)
                }
        }
        Node::Code(code) => code.secrets.is_empty(),
        Node::Approval(_) | Node::Gate(_) => true,
    }))
}

/// Operator-selected immutable metadata, not a native host or launch grant.
/// Marked catalogs remain non-executable until their native dispatcher is enabled.
pub struct PlainAgentSelection {
    roles: std::collections::BTreeMap<String, crate::agent_process::plain_model::Deployment>,
}
impl PlainAgentSelection {
    pub fn new(
        roles: std::collections::BTreeMap<String, crate::agent_process::plain_model::Deployment>,
    ) -> Result<Self> {
        if roles.is_empty()
            || roles
                .keys()
                .any(|name| !crate::definition::identifier(name))
        {
            return Err(Error::Configuration);
        }
        for profile in roles.values() {
            profile.validate_local()?;
        }
        Ok(Self { roles })
    }
    pub(crate) fn freeze(&self, frozen: &mut FrozenDefinition, workspace: &Path) -> Result<()> {
        crate::agent_process::plain_bindings::freeze_new(frozen, &self.roles, workspace)
    }
}

/// Private, installation-bound launch capability for the marked-Controller slice.
/// Frozen metadata and transport/profile fields cannot construct this value.
pub(crate) struct PlainAgentHost {
    database: PathBuf,
    installation: String,
}
impl PlainAgentHost {
    #[cfg(all(test, windows))]
    pub(crate) fn windows_checkpoint(database: &Path) -> Result<Self> {
        let api = super::facade::Integration::open(database)?;
        let host = Self {
            database: dunce::canonicalize(api.store.database_path())
                .map_err(|_| Error::Configuration)?,
            installation: crate::store::sql(api.store.connection.query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |row| row.get(0),
            ))?,
        };
        host.matches_store(&api.store)?;
        Ok(host)
    }
    pub(crate) fn matches_store(&self, store: &crate::store::Store) -> Result<()> {
        if !cfg!(windows)
            || super::guard::version(&store.connection)? != 2
            || dunce::canonicalize(store.database_path()).map_err(|_| Error::Configuration)?
                != self.database
        {
            return Err(Error::PermissionDenied);
        }
        let installation: String = crate::store::sql(store.connection.query_row(
            "SELECT installation_id FROM integration_installation WHERE singleton=1",
            [],
            |row| row.get(0),
        ))?;
        if installation != self.installation {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
    pub(crate) fn matches_definition(&self, frozen: &FrozenDefinition) -> Result<()> {
        let descriptor = frozen
            .plain_agent_custody
            .as_ref()
            .ok_or(Error::PermissionDenied)?;
        if frozen.secret_bindings.is_some()
            || frozen.definition.loop_region.is_some()
            || descriptor.nodes.len() != 1
        {
            return Err(Error::PermissionDenied);
        }
        let mut agents = 0;
        for node in &frozen.definition.nodes {
            match node {
                Node::Agent(agent)
                    if agent.secrets.is_empty()
                        && agent.fan_out.is_none()
                        && !matches!(
                            agent.permission,
                            crate::definition::Permission::AutoApprove
                        )
                        && descriptor.nodes.contains_key(&agent.id) =>
                {
                    agents += 1
                }
                Node::Gate(_) | Node::Approval(_) => {}
                _ => return Err(Error::PermissionDenied),
            }
        }
        if agents != 1 {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
    pub(crate) fn configure(self: &Arc<Self>, engine: Engine) -> Result<Engine> {
        #[cfg(windows)]
        {
            engine.with_plain_agent_host(self.clone())
        }
        #[cfg(not(windows))]
        {
            let _ = engine;
            Err(Error::PermissionDenied)
        }
    }
}
