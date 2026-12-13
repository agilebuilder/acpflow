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

#[cfg(all(test, windows, feature = "test-hooks"))]
std::thread_local! {
    static FAIL_PLAIN_PROFILE_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, windows))]
#[path = "plain_host_file_independent.rs"]
mod plain_host_file_independent;
#[cfg(all(test, windows, feature = "test-hooks"))]
pub(super) fn fail_next_plain_profile_write_for_test() {
    FAIL_PLAIN_PROFILE_WRITE.with(|flag| assert!(!flag.replace(true)));
}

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
#[derive(Clone, Copy)]
enum HostPath<'a> {
    Plain(&'a Path),
    PlainCode(&'a Path),
    #[cfg(target_os = "linux")]
    LinuxPlain(&'a Path),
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
        Self::provision_mode(
            path,
            database,
            registrations,
            worker,
            "read_only_v1",
            None,
            None,
        )
    }
    /// Explicit operator selection of workflow-approval interaction support.
    /// This does not grant tool permissions, questions, secrets or recovery.
    pub fn provision_approvals(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        worker: Option<&Path>,
    ) -> Result<Vec<CatalogEntry>> {
        Self::provision_mode(
            path,
            database,
            registrations,
            worker,
            "approval_v1",
            None,
            None,
        )
    }
    /// Explicit current tool-permission plus workflow-approval profile.
    pub fn provision_permissions(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        worker: Option<&Path>,
    ) -> Result<Vec<CatalogEntry>> {
        Self::provision_mode(
            path,
            database,
            registrations,
            worker,
            "permission_v1",
            None,
            None,
        )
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
            None,
        )
    }
    /// Explicit trusted registration with an existing protected Windows host
    /// declaration. This returns catalog metadata, never a launch capability.
    pub fn provision_plain_interactive(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        questions: &super::question::QuestionPolicy,
        plain_host: &Path,
    ) -> Result<Vec<CatalogEntry>> {
        Self::provision_mode(
            path,
            database,
            registrations,
            None,
            "interactive_v1",
            Some(questions),
            Some(HostPath::Plain(plain_host)),
        )
    }
    /// Explicit sibling mixed deployment; does not widen the Plain v1 profile.
    pub fn provision_plain_code_interactive(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        questions: &super::question::QuestionPolicy,
        host: &Path,
    ) -> Result<Vec<CatalogEntry>> {
        Self::provision_mode(
            path,
            database,
            registrations,
            None,
            "interactive_v1",
            Some(questions),
            Some(HostPath::PlainCode(host)),
        )
    }
    fn provision_mode(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        worker: Option<&Path>,
        profile: &str,
        questions: Option<&super::question::QuestionPolicy>,
        host: Option<HostPath<'_>>,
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
        let (plain_host, plain_code_host) = match host {
            Some(HostPath::Plain(path)) => (Some(path), None),
            Some(HostPath::PlainCode(path)) => (None, Some(path)),
            #[cfg(target_os = "linux")]
            Some(HostPath::LinuxPlain(path)) => (Some(path), None),
            None => (None, None),
        };
        let mixed = plain_code_host
            .map(super::plain_code_host_file::PlainCodeHostFile::read)
            .transpose()?;
        if mixed.is_some()
            && (plain_host.is_some() || worker.is_some() || profile != "interactive_v1")
        {
            return Err(Error::Configuration);
        }
        let plain = plain_host
            .map(|path| {
                #[cfg(target_os = "linux")]
                if matches!(host, Some(HostPath::LinuxPlain(_))) {
                    return Ok(
                        super::plain_host_file::StrictLinuxStartDeclaration::read_current(path)?
                            .into_metadata(),
                    );
                }
                super::plain_host_file::PlainHostFile::read(path)
            })
            .transpose()?;
        if plain.is_some() && (worker.is_some() || profile != "interactive_v1") {
            return Err(Error::Configuration);
        }
        let worker = worker
            .map(|p| dunce::canonicalize(p).map_err(|_| Error::Configuration))
            .transpose()?;
        if worker.as_ref().is_some_and(|p| !p.is_file()) {
            return Err(Error::Configuration);
        }
        let mut integration = if plain.is_some() || mixed.is_some() {
            Integration::open(database)?
        } else {
            Integration::setup(Store::open(database)?)?
        };
        if let Some(plain) = &plain {
            #[cfg(target_os = "linux")]
            let question_opt_in = matches!(host, Some(HostPath::LinuxPlain(_)))
                && questions.is_some_and(|policy| !policy.is_empty());
            #[cfg(not(target_os = "linux"))]
            let question_opt_in = false;
            if question_opt_in {
                #[cfg(target_os = "linux")]
                plain.matches_question_setup_store(&integration.store)?;
            } else {
                plain.matches_store(&integration.store)?;
            }
            for entry in registrations {
                plain.validate_registration(entry.definition, entry.workspace)?;
            }
            if question_opt_in {
                // Opt in only after the actual Store/deployment/definitions
                // match. Empty-policy setup keeps its prior schema behavior.
                integration.store.enable_integration_questions()?;
                plain.matches_store(&integration.store)?;
            }
            integration = integration.with_plain_agent_selection(plain.selection()?)?;
        } else if let Some(mixed) = &mixed {
            mixed.matches_store(&integration.store)?;
            for entry in registrations {
                mixed.validate_registration(entry.definition, entry.workspace)?;
            }
            integration =
                integration.with_plain_code_selection(mixed.selection()?, mixed.worker())?;
        } else if questions.is_some() {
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
            // Exercise the actual disabled-principal -> failed write -> revoke
            // path without granting a test capability or changing legacy setup.
            #[cfg(all(test, windows, feature = "test-hooks"))]
            if plain.is_some() && FAIL_PLAIN_PROFILE_WRITE.with(|flag| flag.replace(false)) {
                return Err(Error::Configuration);
            }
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
        let profile = Self::read_profile(path)?;
        profile.validate()?;
        Ok(profile)
    }
    // Both protected files are read before any database validation. Neither
    // this connector nor a capable Integration is exposed to external callers.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn open_with_plain_host(
        path: &Path,
        host: &Path,
    ) -> Result<(Self, super::plain_host_file::PlainHostFile)> {
        let profile = Self::read_profile(path)?;
        let host = super::plain_host_file::PlainHostFile::read(host)?;
        profile.validate_inner(Some(&host))?;
        Ok((profile, host))
    }
    pub(crate) fn open_with_plain_code_host(
        path: &Path,
        host: &Path,
    ) -> Result<(Self, super::plain_code_host_file::PlainCodeHostFile)> {
        let profile = Self::read_profile(path)?;
        let host = super::plain_code_host_file::PlainCodeHostFile::read(host)?;
        profile.validate_hosts(None, Some(&host))?;
        Ok((profile, host))
    }
    fn read_profile(path: &Path) -> Result<Self> {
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
        Ok(profile)
    }
    fn validate(&self) -> Result<()> {
        self.validate_inner(None)
    }
    fn validate_inner(&self, plain: Option<&super::plain_host_file::PlainHostFile>) -> Result<()> {
        self.validate_hosts(plain, None)
    }
    fn validate_hosts(
        &self,
        plain: Option<&super::plain_host_file::PlainHostFile>,
        mixed: Option<&super::plain_code_host_file::PlainCodeHostFile>,
    ) -> Result<()> {
        if mixed.is_some() && self.worker().is_some() {
            return Err(Error::PermissionDenied);
        }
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
            if let Some(plain) = plain {
                plain.validate_catalog(store, &self.material.catalog)?;
            }
            if let Some(mixed) = mixed {
                mixed.validate_catalog(store, &self.material.catalog)?;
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
    pub(crate) fn connect_with_plain_host(
        &self,
        plain: &super::plain_host_file::PlainHostFile,
    ) -> Result<(Integration, Caller)> {
        if !cfg!(windows) {
            return Err(Error::Configuration);
        }
        self.validate_inner(Some(plain))?;
        let (integration, caller) = self.connect()?;
        #[cfg(windows)]
        {
            let host = integration.store.consistent_read(|store| {
                plain.validate_catalog(store, &self.material.catalog)?;
                plain.capability(store)
            })?;
            Ok((integration.with_plain_agent_host(host)?, caller))
        }
        #[cfg(not(windows))]
        {
            let _ = (integration, caller);
            Err(Error::Configuration)
        }
    }
    pub(crate) fn connect_with_plain_code_host(
        &self,
        host: &super::plain_code_host_file::PlainCodeHostFile,
    ) -> Result<(Integration, Caller)> {
        self.validate_hosts(None, Some(host))?;
        let (integration, caller) = self.connect()?;
        #[cfg(windows)]
        {
            let capability = integration.store.consistent_read(|store| {
                host.validate_catalog(store, &self.material.catalog)?;
                host.capability(store)
            })?;
            Ok((integration.with_plain_agent_host(capability)?, caller))
        }
        #[cfg(not(windows))]
        {
            let _ = (integration, caller);
            Err(Error::Configuration)
        }
    }
    pub fn catalog(&self) -> &[CatalogEntry] {
        &self.material.catalog
    }
    pub fn worker(&self) -> Option<&Path> {
        self.material.worker.as_deref()
    }
}

/// Explicit trusted-local Linux deployment. No transport-selectable host path
/// and no raw execution-enabled Integration can escape this connector.
#[cfg(target_os = "linux")]
pub struct LinuxPlainLaunchProfile {
    profile: LaunchProfile,
    declaration: PathBuf,
}
#[cfg(target_os = "linux")]
impl LinuxPlainLaunchProfile {
    /// The administrator must have delegated the cgroup domain beforehand.
    /// Capture a new protected declaration; never repair an existing namespace.
    pub fn create_declaration(
        path: &Path,
        database: &Path,
        node: &str,
        launcher: &Path,
        cgroup: &Path,
    ) -> Result<()> {
        super::plain_host_file::PlainHostFile::create_linux_execution(
            path, database, node, launcher, cgroup,
        )
    }
    pub fn provision(
        path: &Path,
        database: &Path,
        registrations: &[Registration<'_>],
        questions: &super::question::QuestionPolicy,
        declaration: &Path,
    ) -> Result<Vec<CatalogEntry>> {
        LaunchProfile::provision_mode(
            path,
            database,
            registrations,
            None,
            "interactive_v1",
            Some(questions),
            Some(HostPath::LinuxPlain(declaration)),
        )
    }
    pub fn open(path: &Path, declaration: &Path) -> Result<Self> {
        let current =
            super::plain_host_file::StrictLinuxStartDeclaration::read_current(declaration)?;
        let profile = LaunchProfile::read_profile(path)?;
        profile.validate_inner(Some(current.metadata()))?;
        Ok(Self {
            profile,
            declaration: declaration.to_owned(),
        })
    }
    pub fn catalog(&self) -> &[CatalogEntry] {
        self.profile.catalog()
    }
    pub(super) fn into_mcp(self) -> Result<(LaunchProfile, super::plain_local::LinuxPlainSession)> {
        let session = self.connect()?;
        Ok((self.profile, session))
    }
    pub(super) fn into_acp(self) -> (LaunchProfile, PathBuf) {
        (self.profile, self.declaration)
    }
    pub(super) fn connect_acp(
        profile: &LaunchProfile,
        declaration: &Path,
    ) -> Result<super::plain_local::LinuxPlainSession> {
        // One ACP Conversation receives one fresh authenticated outer Session.
        // Current asset opening completes before the catalog transaction.
        let current =
            super::plain_host_file::StrictLinuxStartDeclaration::read_current(declaration)?;
        profile.validate_inner(Some(current.metadata()))?;
        let (integration, caller) = profile.connect()?;
        let host = integration.store.consistent_read(|store| {
            current
                .metadata()
                .validate_catalog(store, profile.catalog())?;
            super::native::PlainAgentHost::linux_selected(store, &current)
        })?;
        super::plain_local::LinuxPlainSession::new(
            integration.with_plain_agent_host(host)?,
            caller,
            declaration.to_owned(),
            profile.catalog().to_vec(),
        )
    }
    pub fn connect(&self) -> Result<super::plain_local::LinuxPlainSession> {
        // Fresh asset access completes before the consistent-read transaction.
        let current =
            super::plain_host_file::StrictLinuxStartDeclaration::read_current(&self.declaration)?;
        self.profile.validate_inner(Some(current.metadata()))?;
        let (integration, caller) = self.profile.connect()?;
        let host = integration.store.consistent_read(|store| {
            current
                .metadata()
                .validate_catalog(store, self.profile.catalog())?;
            super::native::PlainAgentHost::linux_selected(store, &current)
        })?;
        super::plain_local::LinuxPlainSession::new(
            integration.with_plain_agent_host(host)?,
            caller,
            self.declaration.clone(),
            self.profile.catalog().to_vec(),
        )
    }
}
