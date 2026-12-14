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
#[cfg(any(windows, target_os = "linux"))]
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
    #[cfg(target_os = "linux")]
    linux_recovery_binding: Option<(PathBuf, String)>,
}
impl PlainAgentSelection {
    /// Trusted local cleanup selection from an owner-protected declaration.
    /// This checks the actual database/installation and grants no Start right.
    /// Current launcher availability is deliberately not required for old cleanup.
    #[cfg(target_os = "linux")]
    pub fn from_linux_recovery_file(database: &Path, declaration: &Path) -> Result<Self> {
        let file = super::plain_host_file::PlainHostFile::read_linux_recovery(declaration)?;
        crate::store::Store::with_read_only_snapshot(database, |store| {
            Self::from_linux_recovery_declaration(store, &file)
        })
    }
    #[cfg(target_os = "linux")]
    pub(in crate::integration) fn from_linux_recovery_declaration(
        store: &crate::store::Store,
        file: &super::plain_host_file::PlainHostFile,
    ) -> Result<Self> {
        let mut selected = Self::new(file.qualification_selection(store)?.clone())?;
        selected.linux_recovery_binding = Some((
            dunce::canonicalize(store.database_path()).map_err(|_| Error::Configuration)?,
            crate::store::sql(store.connection.query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |row| row.get(0),
            ))?,
        ));
        Ok(selected)
    }
    #[cfg(target_os = "linux")]
    pub(in crate::integration) fn linux_recovery_host(
        self,
        store: &crate::store::Store,
    ) -> Result<PlainAgentHost> {
        let (database, installation) =
            self.linux_recovery_binding.ok_or(Error::PermissionDenied)?;
        let actual: String = crate::store::sql(store.connection.query_row(
            "SELECT installation_id FROM integration_installation WHERE singleton=1",
            [],
            |row| row.get(0),
        ))?;
        if database
            != dunce::canonicalize(store.database_path()).map_err(|_| Error::Configuration)?
            || actual != installation
            || self.roles.len() != 1
        {
            return Err(Error::PermissionDenied);
        }
        for deployment in self.roles.values() {
            if !matches!(
                deployment,
                crate::agent_process::plain_model::Deployment::LinuxCgroup { .. }
            ) {
                return Err(Error::PermissionDenied);
            }
            // Shape/local platform only; old-origin cleanup never opens fresh assets.
            deployment.validate_local()?;
        }
        let host = PlainAgentHost {
            database,
            installation,
            expected: Some(self.roles),
            worker: None,
            linux_qualification: true,
        };
        host.matches_store(store)?;
        Ok(host)
    }

    #[cfg(windows)]
    pub(in crate::integration) fn recovery_host(
        self,
        store: &crate::store::Store,
    ) -> Result<PlainAgentHost> {
        let version: i64 = crate::store::sql(store.connection.query_row(
            "PRAGMA user_version",
            [],
            |row| row.get(0),
        ))?;
        if version != 11 {
            return Err(Error::PermissionDenied);
        }
        PlainAgentHost::windows_selected(store, self.roles)
    }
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
        Ok(Self {
            roles,
            #[cfg(target_os = "linux")]
            linux_recovery_binding: None,
        })
    }
    pub(crate) fn freeze(&self, frozen: &mut FrozenDefinition, workspace: &Path) -> Result<()> {
        crate::agent_process::plain_bindings::freeze_new(frozen, &self.roles, workspace)
    }
}

/// Private, installation-bound launch capability for the marked-Controller slice.
/// Frozen metadata and transport/profile fields cannot construct this value.
pub(crate) struct PlainAgentHost {
    #[cfg(target_os = "linux")]
    linux_qualification: bool,
    database: PathBuf,
    installation: String,
    worker: Option<crate::code::integration_worker::IntegrationWorker>,
    expected:
        Option<std::collections::BTreeMap<String, crate::agent_process::plain_model::Deployment>>,
}
impl PlainAgentHost {
    #[cfg(target_os = "linux")]
    pub(in crate::integration) fn linux_selected(
        store: &crate::store::Store,
        current: &super::plain_host_file::StrictLinuxStartDeclaration,
    ) -> Result<Self> {
        // read_current completed real current executable preflight outside SQL.
        // This constructor cannot accept the metadata-only recovery type.
        let expected = current.metadata().qualification_selection(store)?.clone();
        if expected.len() != 1 {
            return Err(Error::PermissionDenied);
        }
        for deployment in expected.values() {
            if !matches!(
                deployment,
                crate::agent_process::plain_model::Deployment::LinuxCgroup { .. }
            ) {
                return Err(Error::PermissionDenied);
            }
            deployment.validate_local()?;
        }
        let host = Self {
            database: dunce::canonicalize(store.database_path())
                .map_err(|_| Error::Configuration)?,
            installation: crate::store::sql(store.connection.query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |row| row.get(0),
            ))?,
            expected: Some(expected),
            worker: None,
            linux_qualification: true,
        };
        host.matches_store(store)?;
        Ok(host)
    }
    #[cfg(all(test, windows))]
    pub(crate) fn windows_checkpoint(database: &Path) -> Result<Self> {
        let api = super::facade::Integration::open(database)?;
        let host = Self {
            expected: None,
            worker: None,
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
    fn platform_admitted(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.linux_qualification
        }
        #[cfg(not(target_os = "linux"))]
        {
            cfg!(windows)
        }
    }

    /// Only a genuinely admitted private declaration can construct the test
    /// qualification host. No Boolean-only Engine or JSON unlock is accepted.
    #[cfg(all(test, target_os = "linux"))]
    pub(in crate::integration) fn linux_qualification(
        store: &crate::store::Store,
        file: &super::plain_host_file::PlainHostFile,
    ) -> Result<Self> {
        let expected = file.qualification_selection(store)?.clone();
        for deployment in expected.values() {
            deployment.validate_local()?;
        }
        let host = Self {
            database: dunce::canonicalize(store.database_path())
                .map_err(|_| Error::Configuration)?,
            installation: crate::store::sql(store.connection.query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |row| row.get(0),
            ))?,
            expected: Some(expected),
            worker: None,
            linux_qualification: true,
        };
        host.matches_store(store)?;
        Ok(host)
    }

    pub(crate) fn matches_store(&self, store: &crate::store::Store) -> Result<()> {
        #[cfg(target_os = "linux")]
        if self.linux_qualification && store.schema_version != 11 {
            return Err(Error::PermissionDenied);
        }
        if !self.platform_admitted()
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
        if frozen.integration_worker != self.worker {
            return Err(Error::PermissionDenied);
        }
        if let Some(expected) = &self.expected {
            matches_plain_selection(frozen, expected)
        } else {
            matches_plain_shape(frozen)
        }
    }
    #[cfg(windows)]
    pub(in crate::integration) fn windows_selected(
        store: &crate::store::Store,
        expected: std::collections::BTreeMap<String, crate::agent_process::plain_model::Deployment>,
    ) -> Result<Self> {
        if expected.len() != 1 {
            return Err(Error::Configuration);
        }
        for deployment in expected.values() {
            if !matches!(
                deployment,
                crate::agent_process::plain_model::Deployment::WindowsJob { .. }
            ) {
                return Err(Error::Configuration);
            }
            deployment.validate_local()?;
        }
        let host = Self {
            database: dunce::canonicalize(store.database_path())
                .map_err(|_| Error::Configuration)?,
            installation: crate::store::sql(store.connection.query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |row| row.get(0),
            ))?,
            expected: Some(expected),
            worker: None,
        };
        host.matches_store(store)?;
        Ok(host)
    }
    #[cfg(windows)]
    pub(in crate::integration) fn windows_code_selected(
        store: &crate::store::Store,
        expected: std::collections::BTreeMap<String, crate::agent_process::plain_model::Deployment>,
        worker: crate::code::integration_worker::IntegrationWorker,
    ) -> Result<Self> {
        worker.validate()?;
        if worker.mode != crate::code::integration_worker::MODE {
            return Err(Error::PermissionDenied);
        }
        let mut host = Self::windows_selected(store, expected)?;
        host.worker = Some(worker);
        Ok(host)
    }
    pub(crate) fn configure(self: &Arc<Self>, engine: Engine) -> Result<Engine> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            engine.with_plain_agent_host(self.clone())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = engine;
            Err(Error::PermissionDenied)
        }
    }
}

/// Pure frozen validation; creates no host, launch or cleanup authority.
pub(crate) fn matches_plain_shape(frozen: &FrozenDefinition) -> Result<()> {
    // Preserve the existing worker-specific branch before plain shape lookup.
    if frozen.integration_worker.is_some() {
        return matches_plain_shape_for(
            frozen,
            crate::agent_process::plain_model::Executor::WindowsJob,
        );
    }
    let executor = frozen
        .plain_agent_custody
        .as_ref()
        .and_then(|descriptor| descriptor.deployments.values().next())
        .map(crate::agent_process::plain_model::Deployment::executor)
        .ok_or(Error::PermissionDenied)?;
    matches_plain_shape_for(frozen, executor)
}
fn matches_plain_shape_for(
    frozen: &FrozenDefinition,
    executor: crate::agent_process::plain_model::Executor,
) -> Result<()> {
    if let Some(worker) = &frozen.integration_worker {
        if worker.mode != crate::code::integration_worker::MODE {
            return Err(Error::PermissionDenied);
        }
        return crate::code::integration_worker::IntegrationWorker::validate_frozen(frozen);
    }
    let descriptor = frozen
        .plain_agent_custody
        .as_ref()
        .ok_or(Error::PermissionDenied)?;
    descriptor.validate().map_err(|_| Error::PermissionDenied)?;
    if descriptor.deployments.len() != 1
        || descriptor
            .nodes
            .values()
            .any(|binding| binding.executor != executor)
        || descriptor
            .deployments
            .values()
            .any(|value| value.executor() != executor)
    {
        return Err(Error::PermissionDenied);
    }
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
                    && !matches!(agent.permission, crate::definition::Permission::AutoApprove)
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

pub(crate) fn matches_plain_selection(
    frozen: &FrozenDefinition,
    expected: &std::collections::BTreeMap<String, crate::agent_process::plain_model::Deployment>,
) -> Result<()> {
    let executor = expected
        .values()
        .next()
        .map(crate::agent_process::plain_model::Deployment::executor)
        .ok_or(Error::PermissionDenied)?;
    matches_plain_shape_for(frozen, executor)?;
    let descriptor = frozen
        .plain_agent_custody
        .as_ref()
        .ok_or(Error::PermissionDenied)?;
    if expected.len() != 1 || descriptor.deployments.len() != 1 {
        return Err(Error::PermissionDenied);
    }
    for (node, deployment) in expected {
        if deployment.executor() != executor {
            return Err(Error::PermissionDenied);
        }
        let binding = descriptor.nodes.get(node).ok_or(Error::PermissionDenied)?;
        let hash = deployment.fingerprint()?;
        if binding.deployment_sha256 != hash
            || descriptor.deployments.get(&hash) != Some(deployment)
            || binding.executor != executor
        {
            return Err(Error::PermissionDenied);
        }
    }
    Ok(())
}
