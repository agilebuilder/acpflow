//! Owner-provisioned stdio bootstrap. Credentials stay in protected local files.
use super::facade::{Caller, Credential, Integration, verify_credential};
use crate::{
    Error, Result,
    definition::LoadedDefinition,
    store::{Store, sql},
    vault::private_file::{NamespaceError, PrivateFile},
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntry {
    pub workflow: String,
    pub revision: String,
}
pub struct Registration<'a> {
    pub id: &'a str,
    pub definition: &'a LoadedDefinition,
    pub workspace: &'a Path,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Material {
    version: u8,
    database: PathBuf,
    installation: String,
    principal: String,
    token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worker: Option<PathBuf>,
    catalog: Vec<CatalogEntry>,
}
impl Drop for Material {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
/// A verified protected profile, not a user-supplied business request.
/// Credentials do not expire by clock: explicit principal revocation ends them.
/// No Vault unlock, native recovery grant or environment injection is implied.
pub struct LaunchProfile {
    material: Material,
    credential: Credential,
}
impl fmt::Debug for LaunchProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LaunchProfile([protected data omitted])")
    }
}
impl LaunchProfile {
    /// Create exactly one new owner-only directory; never repair existing ACLs.
    pub fn create_directory(path: &Path) -> Result<()> {
        PrivateFile::create_directory(path).map_err(|_| Error::Configuration)
    }
    /// Trusted local setup only. File existence/permissions are checked before
    /// SQLite is touched. Failure revokes any newly provisioned credential.
    pub fn provision(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        worker: Option<&Path>,
    ) -> Result<Vec<CatalogEntry>> {
        Self::provision_mode(path, database, registrations, worker, "read_only_v1", None)
    }
    /// Explicit operator selection of workflow-approval interaction support.
    /// This does not grant tool permissions, questions, secrets or recovery.
    pub fn provision_approvals(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        worker: Option<&Path>,
    ) -> Result<Vec<CatalogEntry>> {
        Self::provision_mode(path, database, registrations, worker, "approval_v1", None)
    }
    /// Explicit current tool-permission plus workflow-approval profile.
    pub fn provision_permissions(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        worker: Option<&Path>,
    ) -> Result<Vec<CatalogEntry>> {
        Self::provision_mode(path, database, registrations, worker, "permission_v1", None)
    }
    /// Explicit owner setup for declared questions. The same policy must be
    /// valid for every registration. This does not negotiate a native client.
    pub fn provision_interactive(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        questions: &super::question::QuestionPolicy,
        worker: Option<&Path>,
    ) -> Result<Vec<CatalogEntry>> {
        Self::provision_mode(
            path,
            database,
            registrations,
            worker,
            "interactive_v1",
            Some(questions),
        )
    }
    fn provision_mode(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        worker: Option<&Path>,
        profile: &str,
        questions: Option<&super::question::QuestionPolicy>,
    ) -> Result<Vec<CatalogEntry>> {
        if registrations.is_empty() || registrations.len() > 64 {
            return Err(Error::Configuration);
        }
        if (profile == "interactive_v1") != questions.is_some() {
            return Err(Error::Configuration);
        }
        if let Some(questions) = questions {
            for entry in registrations {
                questions
                    .validate_nodes(entry.definition)
                    .map_err(|_| Error::Configuration)?;
            }
        }
        let mut ids = BTreeSet::new();
        if registrations.iter().any(|r| !ids.insert(r.id)) {
            return Err(Error::Conflict);
        }
        let file = PrivateFile::new(path).map_err(|_| Error::Configuration)?;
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
        let worker = worker
            .map(|p| dunce::canonicalize(p).map_err(|_| Error::Configuration))
            .transpose()?;
        if worker.as_ref().is_some_and(|p| !p.is_file()) {
            return Err(Error::Configuration);
        }
        let mut integration = Integration::setup(Store::open(database)?)?;
        if questions.is_some() {
            integration.store.enable_integration_questions()?;
        }
        let mut catalog = vec![];
        for entry in registrations {
            catalog.push(CatalogEntry {
                workflow: entry.id.into(),
                revision: if let Some(questions) = questions {
                    integration.register_interactive_workflow(
                        entry.id,
                        entry.definition,
                        entry.workspace,
                        questions,
                    )?
                } else if profile == "permission_v1" {
                    integration.register_permission_workflow(
                        entry.id,
                        entry.definition,
                        entry.workspace,
                    )?
                } else if profile == "approval_v1" {
                    integration.register_approval_workflow(
                        entry.id,
                        entry.definition,
                        entry.workspace,
                    )?
                } else {
                    integration.register_workflow(entry.id, entry.definition, entry.workspace)?
                },
            });
        }
        let (principal, credential) = integration.create_disabled_principal()?;
        let write = (|| {
            for entry in &catalog {
                integration.allow_workflow(&principal, &entry.workflow, &entry.revision)?;
            }
            let token = credential
                .expose_for_protected_storage()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let installation = Store::with_read_only_snapshot(database, |store| {
                sql(store.connection.query_row(
                    "SELECT installation_id FROM integration_installation WHERE singleton=1",
                    [],
                    |r| r.get(0),
                ))
            })?;
            let material = Material {
                version: 1,
                database: dunce::canonicalize(database).map_err(|_| Error::Configuration)?,
                installation,
                principal: principal.clone(),
                token,
                worker,
                catalog: catalog.clone(),
            };
            let bytes =
                Zeroizing::new(serde_json::to_vec(&material).map_err(|_| Error::Configuration)?);
            file.write(&bytes, false, &lock)
                .map_err(|_| Error::Configuration)
        })();
        if let Err(error) = write {
            integration.revoke_principal(&principal)?;
            return Err(error);
        }
        // Activation is last: a crash or file failure can only leave a disabled
        // principal, never an enabled credential with no durable owner file.
        integration.activate_profile_principal(&principal)?;
        Ok(catalog)
    }
    /// Owner/namespace/size checks use the existing native private-file code.
    /// All DB/credential checks are read-only and never migrate/unlock anything.
    pub fn open(path: &Path) -> Result<Self> {
        let bytes = Zeroizing::new(
            PrivateFile::new(path)
                .and_then(|f| f.read())
                .map_err(|_| Error::Configuration)?,
        );
        let material: Material =
            serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
        if material.version != 1
            || !material.database.is_absolute()
            || material.catalog.is_empty()
            || material.catalog.len() > 64
            || material.token.len() != 64
            || !material
                .token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || material
                .worker
                .as_ref()
                .is_some_and(|p| !p.is_absolute() || !p.is_file())
        {
            return Err(Error::Configuration);
        }
        let mut token = Zeroizing::new([0_u8; 32]);
        for (index, slot) in token.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&material.token[index * 2..index * 2 + 2], 16)
                .map_err(|_| Error::Configuration)?;
        }
        let profile = Self {
            material,
            credential: Credential::from_bytes(*token),
        };
        profile.validate()?;
        Ok(profile)
    }
    fn validate(&self) -> Result<()> {
        Store::with_read_only_snapshot(&self.material.database, |store| {
            if !matches!(store.schema_version, 10 | 11) {
                return Err(Error::Configuration);
            }
            super::guard::verify(&store.connection)?;
            let installation: String = sql(store.connection.query_row(
                "SELECT installation_id FROM integration_installation WHERE singleton=1",
                [],
                |r| r.get(0),
            ))?;
            if installation != self.material.installation {
                return Err(Error::PermissionDenied);
            }
            verify_credential(
                &store.connection,
                &self.material.principal,
                &self.credential,
            )?;
            for entry in &self.material.catalog {
                let allowed:bool=sql(store.connection.query_row("SELECT EXISTS(SELECT 1 FROM integration_scopes WHERE principal_id=?1 AND workflow_id=?2 AND revision=?3)",params![self.material.principal,entry.workflow,entry.revision],|r|r.get(0)))?;
                if !allowed {
                    return Err(Error::PermissionDenied);
                }
                super::facade::Bundle::read(&store.connection, &entry.workflow, &entry.revision)?;
            }
            Ok(())
        })
    }
    /// Mint a distinct server-side outer session after rechecking the profile's
    /// installation and current verifier/revocation state. No file rewrite.
    pub fn connect(&self) -> Result<(Integration, Caller)> {
        self.validate()?;
        let mut integration = Integration::open(&self.material.database)?;
        let caller = integration.authenticate(&self.material.principal, &self.credential)?;
        if caller.installation != self.material.installation {
            return Err(Error::PermissionDenied);
        }
        Ok((integration, caller))
    }
    pub fn catalog(&self) -> &[CatalogEntry] {
        &self.material.catalog
    }
    pub fn worker(&self) -> Option<&Path> {
        self.material.worker.as_deref()
    }
}
