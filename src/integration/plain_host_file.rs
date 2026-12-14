//! Explicit owner-protected declarations, never a transport/native grant.
use super::{facade::Bundle, native::PlainAgentSelection, profile::CatalogEntry};
use crate::{
    Error, Result,
    agent_process::plain_model::{Asset, Deployment, MAX_ASSET_BYTES},
    definition::LoadedDefinition,
    permission::{ExecutionPolicy, PermissionPolicy},
    store::{Store, sql},
    vault::private_file::{NamespaceError, PrivateFile},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    version: u8,
    database: PathBuf,
    installation: String,
    nodes: BTreeMap<String, Deployment>,
}

// No public constructor or Deserialize implementation for an admitted host.
pub(crate) struct PlainHostFile {
    declaration: Declaration,
    #[cfg(target_os = "linux")]
    linux_qualification: bool,
}

/// Strict current deployment, distinct from metadata-only old-origin recovery.
/// No caller-supplied map/Boolean or recovery selection constructs this type.
#[cfg(target_os = "linux")]
pub(in crate::integration) struct StrictLinuxStartDeclaration(PlainHostFile);
#[cfg(target_os = "linux")]
impl StrictLinuxStartDeclaration {
    pub(in crate::integration) fn read_current(path: &Path) -> Result<Self> {
        Ok(Self(PlainHostFile::read_local(path, true)?))
    }
    pub(in crate::integration) fn metadata(&self) -> &PlainHostFile {
        &self.0
    }
    pub(in crate::integration) fn into_metadata(self) -> PlainHostFile {
        self.0
    }
}

pub(super) fn verify_asset(asset: &Asset) -> Result<()> {
    #[cfg(windows)]
    {
        crate::agent_process::plain_custody::check_launcher(asset)
    }
    #[cfg(target_os = "linux")]
    {
        // Asset preflight only. read/matches_store/selection still refuse
        // Linux until its complete parent and native gates are qualified.
        crate::agent_process::plain_custody::check_launcher(asset)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = asset;
        Err(Error::Configuration)
    }
}

impl PlainHostFile {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        if !cfg!(windows) {
            return Err(Error::Configuration);
        }
        Self::read_local(path, false)
    }

    /// No production or transport caller can request this staged capability.
    /// All declaration, local deployment and actual Store checks remain real.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn read_linux_qualification(path: &Path) -> Result<Self> {
        Self::read_local(path, true)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read_linux_recovery(path: &Path) -> Result<Self> {
        Self::read_local_with_assets(path, true, false)
    }
    #[cfg(all(test, target_os = "linux", feature = "test-hooks"))]
    pub(crate) fn read_linux_recovery_qualification(path: &Path) -> Result<Self> {
        Self::read_linux_recovery(path)
    }
    #[cfg(all(test, target_os = "linux", feature = "test-hooks"))]
    pub(crate) fn recovery_selection_linux_qualification(
        &self,
        store: &Store,
    ) -> Result<PlainAgentSelection> {
        PlainAgentSelection::from_linux_recovery_declaration(store, self)
    }
    fn read_local(path: &Path, linux_qualification: bool) -> Result<Self> {
        Self::read_local_with_assets(path, linux_qualification, true)
    }
    fn read_local_with_assets(
        path: &Path,
        linux_qualification: bool,
        verify_current: bool,
    ) -> Result<Self> {
        if !(cfg!(windows) && !linux_qualification
            || cfg!(target_os = "linux") && linux_qualification)
        {
            return Err(Error::Configuration);
        }
        let bytes = PrivateFile::new(path)
            .and_then(|file| file.read())
            .map_err(|_| Error::Configuration)?;
        let mut declaration: Declaration =
            crate::agent_process::macos_model::parse_metadata(&bytes)
                .map_err(|_| Error::Configuration)?;
        if declaration.version != 1
            || declaration.installation.is_empty()
            || !declaration.database.is_absolute()
            || declaration.nodes.len() != 1
        {
            return Err(Error::Configuration);
        }
        declaration.database =
            dunce::canonicalize(&declaration.database).map_err(|_| Error::Configuration)?;
        for (node, deployment) in &mut declaration.nodes {
            if !crate::definition::identifier(node) {
                return Err(Error::Configuration);
            }
            deployment.validate_local()?;
            let launcher = match deployment {
                Deployment::WindowsJob { launcher } if !linux_qualification => launcher,
                Deployment::LinuxCgroup { launcher, .. } if linux_qualification => launcher,
                _ => return Err(Error::Configuration),
            };
            if verify_current {
                launcher.path = dunce::canonicalize(&launcher.path)
                    .map_err(|_| Error::Configuration)?
                    .to_str()
                    .ok_or(Error::Configuration)?
                    .into();
                verify_asset(launcher)?;
            }
        }
        Ok(Self {
            declaration,
            #[cfg(target_os = "linux")]
            linux_qualification,
        })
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

    #[cfg(target_os = "linux")]
    pub(super) fn qualification_selection(
        &self,
        store: &Store,
    ) -> Result<&BTreeMap<String, Deployment>> {
        if !self.linux_qualification {
            return Err(Error::PermissionDenied);
        }
        self.matches_store(store)?;
        if self.declaration.nodes.len() != 1
            || self
                .declaration
                .nodes
                .values()
                .any(|d| !matches!(d, Deployment::LinuxCgroup { .. }))
        {
            return Err(Error::PermissionDenied);
        }
        Ok(&self.declaration.nodes)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn capability_linux_qualification(
        &self,
        store: &Store,
    ) -> Result<super::native::PlainAgentHost> {
        super::native::PlainAgentHost::linux_qualification(store, self)
    }

    pub(crate) fn matches_store(&self, store: &Store) -> Result<()> {
        if store.schema_version != 11 {
            return Err(Error::PermissionDenied);
        }
        self.matches_store_identity(store)
    }

    /// Trusted local setup only, never a Start/attach/execution selection.
    /// The caller already read the strict CURRENT declaration and must run
    /// full matches_store again after the existing question-schema transaction.
    #[cfg(target_os = "linux")]
    pub(super) fn matches_question_setup_store(&self, store: &Store) -> Result<()> {
        if !self.linux_qualification || !matches!(store.schema_version, 10 | 11) {
            return Err(Error::PermissionDenied);
        }
        self.matches_store_identity(store)
    }

    fn matches_store_identity(&self, store: &Store) -> Result<()> {
        if !self.platform_admitted()
            || super::guard::version(&store.connection)? != 2
            || dunce::canonicalize(store.database_path()).map_err(|_| Error::Configuration)?
                != self.declaration.database
        {
            return Err(Error::PermissionDenied);
        }
        let installation: String = sql(store.connection.query_row(
            "SELECT installation_id FROM integration_installation WHERE singleton=1",
            [],
            |row| row.get(0),
        ))?;
        if installation != self.declaration.installation {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }

    pub(crate) fn selection(&self) -> Result<PlainAgentSelection> {
        PlainAgentSelection::new(self.declaration.nodes.clone())
    }

    pub(crate) fn validate_registration(
        &self,
        definition: &LoadedDefinition,
        workspace: &Path,
    ) -> Result<()> {
        let mut frozen = definition.freeze();
        frozen.execution_policy = Some(ExecutionPolicy {
            permission_policy: PermissionPolicy::Host,
            ..ExecutionPolicy::default()
        });
        let workspace = workspace.canonicalize().map_err(|_| Error::Workspace)?;
        self.selection()?.freeze(&mut frozen, &workspace)?;
        super::native::matches_plain_selection(&frozen, &self.declaration.nodes)
    }

    pub(crate) fn validate_catalog(&self, store: &Store, catalog: &[CatalogEntry]) -> Result<()> {
        self.matches_store(store)?;
        for entry in catalog {
            let bundle = Bundle::read(&store.connection, &entry.workflow, &entry.revision)?;
            if bundle.definition.integration_worker.is_some() {
                return Err(Error::PermissionDenied);
            }
            if bundle.definition.plain_agent_custody.is_some() {
                if bundle.profile != "interactive_v1" {
                    return Err(Error::PermissionDenied);
                }
                super::native::matches_plain_selection(
                    &bundle.definition,
                    &self.declaration.nodes,
                )?;
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn capability(&self, store: &Store) -> Result<super::native::PlainAgentHost> {
        self.matches_store(store)?;
        super::native::PlainAgentHost::windows_selected(store, self.declaration.nodes.clone())
    }

    /// Trusted local convenience only; neither registers a workflow nor launches.
    pub(crate) fn create(path: &Path, database: &Path, node: &str, launcher: &Path) -> Result<()> {
        if !cfg!(windows) || !crate::definition::identifier(node) {
            return Err(Error::Configuration);
        }
        Self::create_declared(path, database, node, || {
            Ok(Deployment::WindowsJob {
                launcher: capture_asset(launcher)?,
            })
        })
    }

    #[cfg(target_os = "linux")]
    pub(in crate::integration) fn create_linux_execution(
        path: &Path,
        database: &Path,
        node: &str,
        launcher: &Path,
        cgroup_root: &Path,
    ) -> Result<()> {
        if !crate::definition::identifier(node) {
            return Err(Error::Configuration);
        }
        Self::create_declared(path, database, node, || {
            let deployment = Deployment::LinuxCgroup {
                launcher: capture_asset(launcher)?,
                cgroup_root: cgroup_root.to_str().ok_or(Error::Configuration)?.into(),
            };
            deployment.validate_local()?;
            Ok(deployment)
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn create_linux_qualification(
        path: &Path,
        database: &Path,
        node: &str,
        launcher: &Path,
        cgroup_root: &Path,
    ) -> Result<()> {
        if !crate::definition::identifier(node) {
            return Err(Error::Configuration);
        }
        Self::create_declared(path, database, node, || {
            let deployment = Deployment::LinuxCgroup {
                launcher: capture_asset(launcher)?,
                cgroup_root: cgroup_root.to_str().ok_or(Error::Configuration)?.into(),
            };
            deployment.validate_local()?;
            Ok(deployment)
        })
    }

    fn create_declared(
        path: &Path,
        database: &Path,
        node: &str,
        deployment: impl FnOnce() -> Result<Deployment>,
    ) -> Result<()> {
        let file = PrivateFile::new(path).map_err(|_| Error::Configuration)?;
        let lock = file.try_lock().map_err(|error| match error {
            NamespaceError::Busy => Error::Busy,
            _ => Error::Configuration,
        })?;
        if file
            .read_if_exists()
            .map_err(|_| Error::Configuration)?
            .is_some()
        {
            return Err(Error::Conflict);
        }
        let database = dunce::canonicalize(database).map_err(|_| Error::Configuration)?;
        let installation = Store::with_read_only_snapshot(&database, |store| {
            // Declaration capture is setup metadata, not execution authority.
            // Linux Question provisioning needs it before the explicit opt-in;
            // full host matching and every execution path still require11.
            let setup_schema = store.schema_version == 11
                || (cfg!(target_os = "linux") && store.schema_version == 10);
            if !setup_schema || super::guard::version(&store.connection)? != 2 {
                return Err(Error::Transition);
            }
            sql(store.connection.query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |row| row.get::<_, String>(0),
            ))
        })?;
        let deployment = deployment()?;
        let declaration = Declaration {
            version: 1,
            database,
            installation,
            nodes: BTreeMap::from([(node.to_owned(), deployment)]),
        };
        let data = serde_json::to_vec(&declaration).map_err(|_| Error::Configuration)?;
        file.write(&data, false, &lock)
            .map_err(|_| Error::Configuration)
    }
}

/// Setup capture only; admission retains its own actual executable pin.
pub(super) fn capture_asset(launcher: &Path) -> Result<Asset> {
    let launcher = dunce::canonicalize(launcher).map_err(|_| Error::Configuration)?;
    let mut input = std::fs::File::open(&launcher).map_err(|_| Error::Configuration)?;
    let mut digest = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let count = match input.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Configuration),
        };
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(count as u64)
            .ok_or(Error::Configuration)?;
        if bytes > MAX_ASSET_BYTES {
            return Err(Error::Configuration);
        }
        digest.update(&buffer[..count]);
    }
    let asset = Asset {
        path: launcher.to_str().ok_or(Error::Configuration)?.into(),
        bytes,
        sha256: format!("{:x}", digest.finalize()),
    };
    verify_asset(&asset)?;
    Ok(asset)
}
