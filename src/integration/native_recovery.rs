//! Trusted local cold cleanup, separate from current Caller/business authority.
#[cfg(all(test, windows, feature = "integration", feature = "test-hooks"))]
#[path = "../../tests/support/m3_public_native_attach_independent.rs"]
mod independent_attach;
use super::{
    cleanup::ColdRecovery,
    facade::{Bundle, Caller, ControllerPhase, Integration},
    native::PlainAgentHost,
    request::{Command, Request},
};
use crate::{Error, Result, event};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

/// Machine state only. It carries neither native proof nor business permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeCleanupState {
    Pending,
    Complete,
}

/// Result of resolving this handle's own undelivered attachment only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeAttachmentState {
    NotAcquired,
    Detached,
}

struct Progress {
    recovery: RecoverySource,
    step: Step,
}
enum RecoverySource {
    Cold(Arc<ColdRecovery>),
    // An authenticated historical observation, never a cleanup/native proof.
    Historical,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Fence,
    Code,
    Plain,
    Finish,
    Complete,
}
struct Accepted {
    key: (PathBuf, String),
    installation: String,
    principal: String,
    epoch: u64,
    host: Arc<PlainAgentHost>,
    progress: Mutex<Progress>,
    attachment: Mutex<Option<Arc<super::cleanup::acquisition::Pending>>>,
    delivery_caller: Mutex<Option<Arc<Caller>>>,
    attached: Mutex<Option<Arc<super::native_actor::Attached>>>,
    initializing: tokio::sync::Mutex<()>,
    claimed: AtomicBool,
}
type Registry = BTreeMap<(PathBuf, String), Arc<Accepted>>;
fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}

/// Opaque incurred-cleanup custody. Dropping a waiter does not abandon an
/// accepted obligation. No method yields a Controller, Store or native receipt.
pub struct NativeRecovery {
    accepted: Arc<Accepted>,
}
impl NativeRecovery {
    /// Acquire only the reviewed Agent-succeeded/Approval checkpoint. The real
    /// producer is installed Paused and never calls drive_initial.
    pub async fn attach(
        &self,
        caller: &Caller,
        request: &Request,
    ) -> Result<super::NativeController> {
        let Command::Attach {
            operation_id,
            controller_epoch,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        let api = Integration::open(&self.accepted.key.0)?;
        api.inspect(caller, operation_id)?;
        if caller.installation != self.accepted.installation
            || caller.principal != self.accepted.principal
            || operation_id != &self.accepted.key.1
            || *controller_epoch != self.accepted.epoch
        {
            return Err(Error::PermissionDenied);
        }
        tokio::runtime::Handle::try_current().map_err(|_| Error::Configuration)?;
        let _initializing = self
            .accepted
            .initializing
            .try_lock()
            .map_err(|_| Error::Busy)?;
        if self.accepted.claimed.load(Ordering::Acquire) {
            return Err(Error::Conflict);
        }
        let existing = self
            .accepted
            .attached
            .lock()
            .map_err(|_| Error::Storage)?
            .clone();
        let attached = if let Some(existing) = existing {
            existing.owner.control().check_current_caller(
                caller,
                operation_id,
                controller_epoch + 1,
            )?;
            existing
        } else {
            self.confirm_cleanup()?;
            if self
                .accepted
                .attachment
                .lock()
                .map_err(|_| Error::Storage)?
                .is_none()
            {
                eligible_attachment(
                    &api,
                    caller,
                    operation_id,
                    *controller_epoch,
                    &self.accepted.host,
                )?;
            }
            let (pending, actual_caller) = {
                let mut original = self
                    .accepted
                    .attachment
                    .lock()
                    .map_err(|_| Error::Storage)?;
                let mut delivery = self
                    .accepted
                    .delivery_caller
                    .lock()
                    .map_err(|_| Error::Storage)?;
                if original.is_none() {
                    let pending = super::cleanup::acquisition::begin(&api.store, caller, request)?;
                    let actual = Arc::new(Caller {
                        installation: caller.installation.clone(),
                        principal: caller.principal.clone(),
                        session: caller.session.clone(),
                    });
                    let mut map = registry().lock().map_err(|_| Error::Storage)?;
                    if map
                        .get(&self.accepted.key)
                        .is_some_and(|saved| !Arc::ptr_eq(saved, &self.accepted))
                    {
                        return Err(Error::Busy);
                    }
                    // Strong coordinator/selected host/Caller/Pending custody
                    // exists before confirm can attempt an acquisition write.
                    *original = Some(pending);
                    *delivery = Some(actual);
                    map.insert(self.accepted.key.clone(), self.accepted.clone());
                }
                (
                    original.as_ref().ok_or(Error::Corrupt)?.clone(),
                    delivery.as_ref().ok_or(Error::Corrupt)?.clone(),
                )
            };
            if actual_caller.session != caller.session {
                return Err(Error::PermissionDenied);
            }
            let owner = super::facade::DetachedAcquisition::confirm_native(
                &pending,
                actual_caller,
                self.accepted.host.clone(),
            )?;
            let attached = super::native_actor::Attached::new(owner);
            *self.accepted.attached.lock().map_err(|_| Error::Storage)? = Some(attached.clone());
            attached
        };
        attached.start().await?;
        // If later bookkeeping fails, this actual lifetime's Drop still stops
        // the admitted producer; the Owner independently retains cleanup.
        let controller = attached.controller();
        self.accepted.claimed.store(true, Ordering::Release);
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if map
            .get(&self.accepted.key)
            .is_some_and(|saved| Arc::ptr_eq(saved, &self.accepted))
        {
            map.remove(&self.accepted.key);
        }
        Ok(controller)
    }
    /// Cleanup of an actual delivered owner is distinct from reclaiming an
    /// undelivered Pending. Failure retains its original Owner and resources.
    pub async fn confirm_attachment_cleanup(&self) -> Result<()> {
        let attached = self
            .accepted
            .attached
            .lock()
            .map_err(|_| Error::Storage)?
            .clone();
        if let Some(attached) = attached {
            attached.owner.close_once().await
        } else {
            self.abandon_attachment().map(|_| ())
        }
    }
    /// Irrevocably abandon an accepted, undelivered attempt. This never borrows
    /// today's Caller rights or reclaims an already delivered controller.
    pub fn abandon_attachment(&self) -> Result<NativeAttachmentState> {
        if self
            .accepted
            .attached
            .lock()
            .map_err(|_| Error::Storage)?
            .is_some()
        {
            return Err(Error::Conflict);
        }
        let accepted = self
            .accepted
            .attachment
            .lock()
            .map_err(|_| Error::Storage)?;
        let Some(pending) = accepted.as_ref() else {
            return Ok(NativeAttachmentState::NotAcquired);
        };
        let result = match super::cleanup::acquisition::abandon(pending)? {
            super::cleanup::acquisition::Abandonment::NotAcquired => {
                Ok(NativeAttachmentState::NotAcquired)
            }
            super::cleanup::acquisition::Abandonment::Detached => {
                Ok(NativeAttachmentState::Detached)
            }
        };
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if map
            .get(&self.accepted.key)
            .is_some_and(|saved| Arc::ptr_eq(saved, &self.accepted))
        {
            map.remove(&self.accepted.key);
        }
        result
    }
    pub fn state(&self) -> Result<NativeCleanupState> {
        let progress = self.accepted.progress.lock().map_err(|_| Error::Storage)?;
        Ok(if progress.step == Step::Complete {
            NativeCleanupState::Complete
        } else {
            NativeCleanupState::Pending
        })
    }

    /// Explicitly advance only an already accepted cleanup obligation, including
    /// after Caller revocation. No new launch, prompt or fresh epoch is possible.
    pub fn confirm_cleanup(&self) -> Result<NativeCleanupState> {
        let mut progress = self.accepted.progress.lock().map_err(|_| Error::Storage)?;
        while progress.step != Step::Complete {
            let RecoverySource::Cold(recovery) = &progress.recovery else {
                return Err(Error::Corrupt);
            };
            progress.step = match progress.step {
                Step::Fence => {
                    recovery.fence()?;
                    Step::Code
                }
                Step::Code => {
                    recovery.recover_code()?;
                    Step::Plain
                }
                Step::Plain => {
                    recovery.recover_plain()?;
                    Step::Finish
                }
                Step::Finish => {
                    recovery.finish()?;
                    Step::Complete
                }
                Step::Complete => unreachable!(),
            };
        }
        if self
            .accepted
            .attachment
            .lock()
            .map_err(|_| Error::Storage)?
            .is_none()
        {
            let mut map = registry().lock().map_err(|_| Error::Storage)?;
            if map
                .get(&self.accepted.key)
                .is_some_and(|saved| Arc::ptr_eq(saved, &self.accepted))
            {
                map.remove(&self.accepted.key);
            }
        }
        Ok(NativeCleanupState::Complete)
    }
}

pub(super) fn begin(
    api: &Integration,
    caller: &Caller,
    request: &Request,
    host: Arc<PlainAgentHost>,
) -> Result<NativeRecovery> {
    let Command::Detach {
        operation_id,
        controller_epoch,
        ..
    } = request.command()
    else {
        return Err(Error::Transition);
    };
    // Authenticate current Caller and exact frozen scope before registry lookup,
    // lock disclosure or cleanup acceptance. Data alone never creates a host.
    let (phase, actual_epoch) = api.store.consistent_read(|store| {
        let view = api.inspect(caller, operation_id)?;
        let version: i64 = crate::store::sql(store.connection.query_row(
            "PRAGMA user_version",
            [],
            |row| row.get(0),
        ))?;
        if version != 11 {
            return Err(Error::PermissionDenied);
        }
        if !matches!(
            view.controller_phase,
            ControllerPhase::Active | ControllerPhase::Quiescing | ControllerPhase::Detached
        ) {
            return Err(Error::Conflict);
        }
        host.matches_store(store)?;
        let flow = store.flow(&view.flow_id)?;
        let bundle = Bundle::read_historical(&store.connection, &view.workflow, &view.revision)?;
        if bundle.profile != "interactive_v1"
            || bundle.workspace != flow.workspace
            || event::canonical_encode(&bundle.definition)?
                != event::canonical_encode(&flow.definition)?
            || flow.definition.integration_worker.is_some()
            || !store.descendant_flows(&flow.id)?.is_empty()
        {
            return Err(Error::PermissionDenied);
        }
        host.matches_definition(&flow.definition)?;
        crate::agent_process::plain_bindings::validate_scope(&flow.definition, &flow.workspace)?;
        Ok((view.controller_phase, view.controller_epoch))
    })?;
    let key = (
        api.store
            .database_path()
            .canonicalize()
            .map_err(|_| Error::Storage)?,
        operation_id.clone(),
    );
    let mut map = registry().lock().map_err(|_| Error::Storage)?;
    if let Some(saved) = map.get(&key) {
        if saved.installation != caller.installation
            || saved.principal != caller.principal
            || saved.epoch != *controller_epoch
        {
            return Err(Error::PermissionDenied);
        }
        // A freshly authenticated session of the same scoped principal may
        // recover this cleanup-only handle after a waiter/session disappears.
        // Neither the original cleanup Authority nor its old session changes;
        // no business controller can be inherited through this registry.
        saved.host.matches_store(&api.store)?;
        return Ok(NativeRecovery {
            accepted: saved.clone(),
        });
    }
    if actual_epoch != *controller_epoch {
        return Err(Error::Conflict);
    }
    let progress = if phase == ControllerPhase::Detached {
        // Never select historical completion while a retained attempt owns the
        // resources. Existing registry entries above have priority; exact OS
        // locks and the original owner registry exclude all other live custody.
        if super::marked_owner::unreleased(api.store.database_path(), operation_id)? {
            return Err(Error::Busy);
        }
        let _operation =
            crate::store::Store::maintenance_lock(api.store.database_path(), operation_id)?;
        if super::marked_owner::unreleased(api.store.database_path(), operation_id)? {
            return Err(Error::Busy);
        }
        let flow = api.inspect(caller, operation_id)?.flow_id;
        let _root = crate::store::Store::maintenance_lock(api.store.database_path(), &flow)?;
        api.store.consistent_read(|store| {
            let snapshot = super::mcp_observation::plain_cleanup_in_snapshot(
                api,
                caller,
                operation_id,
                store,
            )?
            .ok_or(Error::Busy)?;
            if snapshot.operation.controller_epoch != *controller_epoch
                || snapshot.operation.flow_id != flow
            {
                return Err(Error::Conflict);
            }
            // Repeat exact deployment matching inside this final authenticated
            // read, rather than deriving acknowledgment from the earlier phase.
            host.matches_store(store)?;
            host.matches_definition(&store.flow(&flow)?.definition)?;
            Ok(())
        })?;
        Progress {
            recovery: RecoverySource::Historical,
            step: Step::Complete,
        }
    } else {
        Progress {
            recovery: RecoverySource::Cold(ColdRecovery::begin(
                api.store.database_path(),
                &caller.installation,
                operation_id,
                *controller_epoch,
            )?),
            step: Step::Fence,
        }
    };
    let accepted = Arc::new(Accepted {
        key: key.clone(),
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        epoch: *controller_epoch,
        host,
        progress: Mutex::new(progress),
        attachment: Mutex::new(None),
        delivery_caller: Mutex::new(None),
        attached: Mutex::new(None),
        initializing: tokio::sync::Mutex::new(()),
        claimed: AtomicBool::new(false),
    });
    if phase != ControllerPhase::Detached {
        map.insert(key, accepted.clone());
    }
    Ok(NativeRecovery { accepted })
}

fn eligible_attachment(
    api: &Integration,
    caller: &Caller,
    operation: &str,
    epoch: u64,
    host: &PlainAgentHost,
) -> Result<()> {
    use crate::{
        definition::Node,
        state::{FlowStatus, NodeStatus},
    };
    api.store.consistent_read(|store| {
        let view = api.inspect(caller, operation)?;
        if view.controller_epoch != epoch || view.controller_phase != ControllerPhase::Detached
            || !matches!(view.status, FlowStatus::WaitingHuman | FlowStatus::Running)
        { return Err(Error::Conflict); }
        host.matches_store(store)?;
        let flow = store.flow(&view.flow_id)?;
        host.matches_definition(&flow.definition)?;
        if flow.definition.integration_worker.is_some() || !store.descendant_flows(&flow.id)?.is_empty()
            || flow.current_node_ids.len() != 1 || !api.questions(caller, operation)?.is_empty()
            || api.interactions(caller, operation)?.iter().any(|request| request.kind == "permission")
        { return Err(Error::PermissionDenied); }
        let nodes = store.nodes(&flow.id)?;
        for declaration in &flow.definition.definition.nodes {
            if let Node::Agent(agent) = declaration {
                let physical: Vec<_> = nodes.iter().filter(|node| node.node_id == agent.id).collect();
                if physical.len() != 1 || physical[0].status != NodeStatus::Succeeded {
                    return Err(Error::PermissionDenied);
                }
            }
        }
        let node = store.node(&flow.current_node_ids[0])?;
        if node.flow_instance_id != flow.id || !flow.definition.definition.nodes.iter()
            .any(|definition| matches!(definition, Node::Approval(approval) if approval.id == node.node_id))
        { return Err(Error::PermissionDenied); }
        let request = store.node_request(&node.id)?.ok_or(Error::PermissionDenied)?;
        if request.kind != "approval" || request.attempt != node.attempt
            || !matches!((node.status, request.status.as_str()),
                (NodeStatus::AwaitingHuman, "pending") | (NodeStatus::Running, "decided"))
        { return Err(Error::PermissionDenied); }
        Ok(())
    })
}

#[cfg(all(test, windows))]
#[path = "../../tests/support/m3_public_native_cleanup_independent.rs"]
mod independent;

#[cfg(all(test, target_os = "linux", feature = "test-hooks"))]
#[path = "../../tests/support/m3_linux_native_epoch_independent.rs"]
mod linux_l6_independent;
