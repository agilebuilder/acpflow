//! Separate protected mixed declaration. Never accepted by the v1 Plain carrier.
use super::{facade::Bundle, native::PlainAgentSelection, profile::CatalogEntry};
use crate::{
    Error, Result,
    agent_process::plain_model::Deployment,
    code::integration_worker::{IntegrationWorker, MODE},
    definition::LoadedDefinition,
    permission::{ExecutionPolicy, PermissionPolicy},
    store::{Store, sql},
    vault::private_file::{NamespaceError, PrivateFile},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    version: u8,
    mode: String,
    database: PathBuf,
    installation: String,
    nodes: BTreeMap<String, Deployment>,
    code_worker: Worker,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Worker {
    version: u8,
    executor: String,
    asset: crate::agent_process::plain_model::Asset,
}

pub(crate) struct PlainCodeHostFile {
    declaration: Declaration,
}
impl PlainCodeHostFile {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        if !cfg!(windows) {
            return Err(Error::Configuration);
        }
        let bytes = PrivateFile::new(path)
            .and_then(|f| f.read())
            .map_err(|_| Error::Configuration)?;
        if bytes.len() > 64 * 1024 {
            return Err(Error::Configuration);
        }
        let d: Declaration = crate::agent_process::macos_model::parse_metadata(&bytes)
            .map_err(|_| Error::Configuration)?;
        let value = Self { declaration: d };
        if value.declaration.version != 1
            || value.declaration.mode != MODE
            || value.declaration.installation.is_empty()
            || !value.declaration.database.is_absolute()
            || value.declaration.nodes.len() != 1
        {
            return Err(Error::Configuration);
        }
        // No executable open on observation/replay: missing historic workers are valid.
        value.worker().validate()?;
        for (node, deployment) in &value.declaration.nodes {
            if !crate::definition::identifier(node)
                || !matches!(deployment, Deployment::WindowsJob { .. })
            {
                return Err(Error::Configuration);
            }
            deployment.validate_local()?;
        }
        Ok(value)
    }
    pub(crate) fn worker(&self) -> IntegrationWorker {
        IntegrationWorker {
            version: self.declaration.code_worker.version,
            mode: self.declaration.mode.clone(),
            executor: self.declaration.code_worker.executor.clone(),
            asset: self.declaration.code_worker.asset.clone(),
        }
    }
    pub(crate) fn selection(&self) -> Result<PlainAgentSelection> {
        PlainAgentSelection::new(self.declaration.nodes.clone())
    }
    pub(crate) fn matches_store(&self, store: &Store) -> Result<()> {
        if !cfg!(windows)
            || store.schema_version != 11
            || super::guard::version(&store.connection)? != 2
            || dunce::canonicalize(store.database_path()).map_err(|_| Error::Configuration)?
                != self.declaration.database
        {
            return Err(Error::PermissionDenied);
        }
        let id: String = sql(store.connection.query_row(
            "SELECT installation_id FROM integration_installation WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        if id != self.declaration.installation {
            return Err(Error::PermissionDenied);
        }
        Ok(())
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
        self.selection()?.freeze(
            &mut frozen,
            &workspace.canonicalize().map_err(|_| Error::Workspace)?,
        )?;
        frozen.integration_worker = Some(self.worker());
        super::native::matches_plain_selection(&frozen, &self.declaration.nodes)
    }
    pub(crate) fn validate_catalog(&self, store: &Store, catalog: &[CatalogEntry]) -> Result<()> {
        self.matches_store(store)?;
        for entry in catalog {
            let bundle = Bundle::read(&store.connection, &entry.workflow, &entry.revision)?;
            if bundle.profile != "interactive_v1"
                || bundle.definition.integration_worker.as_ref() != Some(&self.worker())
            {
                return Err(Error::PermissionDenied);
            }
            super::native::matches_plain_selection(&bundle.definition, &self.declaration.nodes)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    pub(crate) fn capability(&self, store: &Store) -> Result<super::native::PlainAgentHost> {
        self.matches_store(store)?;
        super::native::PlainAgentHost::windows_code_selected(
            store,
            self.declaration.nodes.clone(),
            self.worker(),
        )
    }
    pub(crate) fn create(
        out: &Path,
        database: &Path,
        node: &str,
        launcher: &Path,
        worker: &Path,
    ) -> Result<()> {
        if !cfg!(windows) || !crate::definition::identifier(node) {
            return Err(Error::Configuration);
        }
        let file = PrivateFile::new(out).map_err(|_| Error::Configuration)?;
        let lock = file.try_lock().map_err(|e| match e {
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
        let installation = Store::with_read_only_snapshot(&database, |s| {
            if s.schema_version != 11 || super::guard::version(&s.connection)? != 2 {
                return Err(Error::Transition);
            }
            sql(s.connection.query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |r| r.get(0),
            ))
        })?;
        let launcher = super::plain_host_file::capture_asset(launcher)?;
        let asset = super::plain_host_file::capture_asset(worker)?;
        let d = Declaration {
            version: 1,
            mode: MODE.into(),
            database,
            installation,
            nodes: BTreeMap::from([(node.into(), Deployment::WindowsJob { launcher })]),
            code_worker: Worker {
                version: 1,
                executor: crate::code::EXECUTOR_VERSION.into(),
                asset,
            },
        };
        let value = Self { declaration: d };
        value.worker().validate()?;
        let bytes = serde_json::to_vec(&value.declaration).map_err(|_| Error::Configuration)?;
        if bytes.len() > 64 * 1024 {
            return Err(Error::Configuration);
        }
        file.write(&bytes, false, &lock)
            .map_err(|_| Error::Configuration)
    }
}
