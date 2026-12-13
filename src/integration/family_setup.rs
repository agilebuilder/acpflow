//! Installation-bound family configuration; execution also requires its actual owner.
use super::{
    guard,
    native::{PlainAgentSelection, SecretAgentHost},
};
use crate::{
    Error, Result,
    code::integration_worker::{FAMILY_MODE, IntegrationWorker, LINUX_FAMILY_MODE},
    definition::FrozenDefinition,
    store::{Store, sql},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

pub(crate) struct FamilySetup {
    database: PathBuf,
    installation: String,
    plain: PlainAgentSelection,
    secrets: Arc<SecretAgentHost>,
    kind: Kind,
    worker: Option<IntegrationWorker>,
}

#[derive(Clone, Copy)]
enum Kind {
    FanOut,
    Loop,
}

/// Classify immutable data only. This cannot construct the selected host.
pub(crate) fn loop_shape(frozen: &FrozenDefinition) -> bool {
    #[cfg(windows)]
    {
        super::loop_snapshot::recognizes(frozen)
    }
    #[cfg(not(windows))]
    {
        let _ = frozen;
        false
    }
}

impl FamilySetup {
    pub(crate) fn is_loop(&self) -> bool {
        matches!(self.kind, Kind::Loop)
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub(super) fn secret_host(&self) -> Arc<SecretAgentHost> {
        self.secrets.clone()
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn configure(
        self: &Arc<Self>,
        engine: crate::engine::Engine,
    ) -> Result<crate::engine::Engine> {
        engine.with_family_agent_host(self.clone())
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn matches_family(
        &self,
        store: &Store,
        authority: &super::guard::Authority,
        ids: &[String],
    ) -> Result<()> {
        self.matches_store(store)?;
        if authority.installation != self.installation {
            return Err(Error::PermissionDenied);
        }
        let root = store.flow(&authority.flow)?;
        self.matches_root(store, &root.definition, &root.workspace)?;
        let actual = if self.is_loop() {
            super::loop_snapshot::validate(store, &authority.flow)?
        } else {
            super::family_snapshot::validate(store, &authority.flow)?
        };
        if actual != ids {
            return Err(Error::Busy);
        }
        Ok(())
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn matches_engine(
        &self,
        store: &Store,
        authority: &Arc<super::guard::Authority>,
    ) -> Result<Vec<String>> {
        store.consistent_read(|store| {
            // Drop the context mutex before guard SQL invokes its UDF.
            let original_owner = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, authority));
            if !original_owner {
                return Err(Error::PermissionDenied);
            }
            super::guard::check(&store.connection, &authority.flow)?;
            let ids = super::cleanup::family(&store.connection, &authority.flow)?;
            self.matches_family(store, authority, &ids)?;
            Ok(ids)
        })
    }

    /// Immutable member/source check for the retained Engine's read policy.
    /// Live mutation and dispatch still require matches_engine and its guard.
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn matches_member_data(
        &self,
        store: &Store,
        authority: &super::guard::Authority,
        flow: &str,
    ) -> Result<super::family_snapshot::Member> {
        if self.is_loop() {
            return Err(Error::PermissionDenied);
        }
        store.consistent_read(|store| {
            let ids = super::cleanup::family(&store.connection, &authority.flow)?;
            self.matches_family(store, authority, &ids)?;
            super::family_snapshot::member(&store.connection, &authority.flow, flow)
        })
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn matches_dispatch(
        &self,
        store: &Store,
        authority: &Arc<super::guard::Authority>,
        node: &crate::store::NodeInstance,
        agent: &crate::definition::AgentNode,
        workspace: &Path,
    ) -> Result<()> {
        store.consistent_read(|store| {
            let ids = self.matches_engine(store, authority)?;
            super::guard::check(&store.connection, &node.flow_instance_id)?;
            if self.is_loop() {
                return super::loop_snapshot::occurrence(
                    store,
                    &authority.flow,
                    node,
                    agent,
                    workspace,
                );
            }
            if !ids.contains(&node.flow_instance_id) {
                return Err(Error::PermissionDenied);
            }
            let member = store.flow(&node.flow_instance_id)?;
            let actual = store.node(&node.id)?;
            let declared = member
                .definition
                .definition
                .nodes
                .iter()
                .find_map(|spec| match spec {
                    crate::definition::Node::Agent(value) if value.id == node.node_id => {
                        Some(value)
                    }
                    _ => None,
                })
                .ok_or(Error::PermissionDenied)?;
            if actual.flow_instance_id != node.flow_instance_id
                || actual.node_id != node.node_id
                || actual.attempt != node.attempt
                || actual.region_id.is_some()
                || workspace != member.workspace.as_path()
                || crate::event::canonical_encode(declared)?
                    != crate::event::canonical_encode(agent)?
                || (node.flow_instance_id == authority.flow && agent.secrets.is_empty())
                || (node.flow_instance_id != authority.flow
                    && (!agent.secrets.is_empty() || agent.fan_out.is_some()))
            {
                return Err(Error::PermissionDenied);
            }
            Ok(())
        })
    }
    pub(super) fn new(
        store: &Store,
        plain: PlainAgentSelection,
        secrets: SecretAgentHost,
        worker: IntegrationWorker,
    ) -> Result<Self> {
        worker.validate()?;
        if !(cfg!(windows) && worker.mode == FAMILY_MODE
            || cfg!(target_os = "linux") && worker.mode == LINUX_FAMILY_MODE)
        {
            return Err(Error::PermissionDenied);
        }
        Self::selected(store, plain, secrets, Kind::FanOut, Some(worker))
    }

    pub(super) fn new_loop(
        store: &Store,
        plain: PlainAgentSelection,
        secrets: SecretAgentHost,
    ) -> Result<Self> {
        Self::selected(store, plain, secrets, Kind::Loop, None)
    }

    fn selected(
        store: &Store,
        plain: PlainAgentSelection,
        secrets: SecretAgentHost,
        kind: Kind,
        worker: Option<IntegrationWorker>,
    ) -> Result<Self> {
        if !(cfg!(windows) || cfg!(target_os = "linux") && matches!(kind, Kind::FanOut)) {
            return Err(Error::PermissionDenied);
        }
        let setup = Self {
            database: dunce::canonicalize(store.database_path())
                .map_err(|_| Error::Configuration)?,
            installation: installation(store)?,
            plain,
            secrets: Arc::new(secrets),
            kind,
            worker,
        };
        setup.matches_store(store)?;
        Ok(setup)
    }

    fn matches_store(&self, store: &Store) -> Result<()> {
        let schema: i32 = sql(store
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0)))?;
        let deployment_matches = match self.kind {
            Kind::FanOut => self.worker.as_ref().is_some_and(|worker| {
                cfg!(windows) && worker.mode == FAMILY_MODE
                    || cfg!(target_os = "linux") && worker.mode == LINUX_FAMILY_MODE
            }),
            Kind::Loop => cfg!(windows) && self.worker.is_none(),
        };
        if !deployment_matches
            || schema != 11
            || guard::version(&store.connection)? != 2
            || dunce::canonicalize(store.database_path()).map_err(|_| Error::Configuration)?
                != self.database
            || installation(store)? != self.installation
            || self.secrets.protocol()
                != if cfg!(target_os = "linux") {
                    crate::agent_process::LINUX_PROTOCOL
                } else {
                    crate::agent_process::PROTOCOL
                }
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
        frozen.integration_worker = self.worker.clone();
        self.matches_root(store, frozen, workspace)
    }

    pub(super) fn matches_root(
        &self,
        store: &Store,
        frozen: &FrozenDefinition,
        workspace: &Path,
    ) -> Result<()> {
        self.matches_store(store)?;
        if frozen.integration_worker != self.worker {
            return Err(Error::PermissionDenied);
        }
        if frozen.agent_executor.as_deref() != Some(self.secrets.protocol()) {
            return Err(Error::PermissionDenied);
        }
        if self.is_loop() {
            #[cfg(windows)]
            super::loop_snapshot::shape(frozen)?;
            #[cfg(not(windows))]
            return Err(Error::PermissionDenied);
        } else {
            IntegrationWorker::validate_frozen(frozen)?;
        }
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

#[cfg(all(test, windows, feature = "integration"))]
#[path = "../../tests/support/m3_family_execution_independent.rs"]
mod independent_execution;

#[cfg(all(test, windows, feature = "integration"))]
#[path = "../../tests/support/m3_family_child_question_independent.rs"]
mod independent_child_question;

#[cfg(all(test, windows, feature = "integration"))]
#[path = "../../tests/support/m3_loop_role_independent.rs"]
mod independent_loop_roles;
