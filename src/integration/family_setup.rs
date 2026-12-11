//! Trusted owner metadata setup, not family execution or cleanup authority.
use super::{
    guard,
    native::{PlainAgentSelection, SecretAgentHost},
};
use crate::{
    Error, Result,
    code::integration_worker::{FAMILY_MODE, IntegrationWorker},
    definition::FrozenDefinition,
    store::{Store, sql},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) struct FamilySetup {
    database: PathBuf,
    installation: String,
    plain: PlainAgentSelection,
    secrets: Arc<SecretAgentHost>,
    worker: IntegrationWorker,
}

impl FamilySetup {
    pub(super) fn new(
        store: &Store,
        plain: PlainAgentSelection,
        secrets: SecretAgentHost,
        worker: IntegrationWorker,
    ) -> Result<Self> {
        worker.validate()?;
        if !cfg!(windows) || worker.mode != FAMILY_MODE {
            return Err(Error::PermissionDenied);
        }
        let setup = Self {
            database: dunce::canonicalize(store.database_path())
                .map_err(|_| Error::Configuration)?,
            installation: installation(store)?,
            plain,
            secrets: Arc::new(secrets),
            worker,
        };
        setup.matches_store(store)?;
        Ok(setup)
    }

    fn matches_store(&self, store: &Store) -> Result<()> {
        let schema: i32 = sql(store
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0)))?;
        if !cfg!(windows)
            || schema != 11
            || guard::version(&store.connection)? != 2
            || dunce::canonicalize(store.database_path()).map_err(|_| Error::Configuration)?
                != self.database
            || installation(store)? != self.installation
            || self.secrets.protocol() != crate::agent_process::PROTOCOL
        {
            return Err(Error::PermissionDenied);
        }
        self.secrets.matches(store.database_path())
    }

    pub(super) fn freeze(
        &self,
        store: &Store,
        frozen: &mut FrozenDefinition,
        workspace: &Path,
    ) -> Result<()> {
        self.matches_store(store)?;
        if frozen.plain_agent_custody.is_some() || frozen.integration_worker.is_some() {
            return Err(Error::Conflict);
        }
        self.plain.freeze(frozen, workspace)?;
        frozen.integration_worker = Some(self.worker.clone());
        self.matches_root(store, frozen, workspace)
    }

    pub(super) fn matches_root(
        &self,
        store: &Store,
        frozen: &FrozenDefinition,
        workspace: &Path,
    ) -> Result<()> {
        self.matches_store(store)?;
        if frozen.integration_worker.as_ref() != Some(&self.worker) {
            return Err(Error::PermissionDenied);
        }
        IntegrationWorker::validate_frozen(frozen)?;
        crate::agent_process::plain_bindings::validate_scope(frozen, workspace)?;
        // Recompute only expected metadata on a private copy. Never rewrite the
        // supplied snapshot or accept the role/deployment names as authority.
        let mut expected = frozen.clone();
        expected.plain_agent_custody = None;
        self.plain.freeze(&mut expected, workspace)?;
        if frozen.plain_agent_custody != expected.plain_agent_custody {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
}

fn installation(store: &Store) -> Result<String> {
    sql(store.connection.query_row(
        "SELECT installation_id FROM integration_installation WHERE singleton=1",
        [],
        |row| row.get(0),
    ))
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../tests/support/m3_family_owner_setup_independent.rs"]
mod independent;
