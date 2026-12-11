//! Trusted local cold cleanup, separate from current Caller/business authority.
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
    sync::{Arc, Mutex, OnceLock},
};

/// Machine state only. It carries neither native proof nor business permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeCleanupState {
    Pending,
    Complete,
}

struct Progress {
    recovery: Arc<ColdRecovery>,
    step: Step,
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
            progress.step = match progress.step {
                Step::Fence => {
                    progress.recovery.fence()?;
                    Step::Code
                }
                Step::Code => {
                    progress.recovery.recover_code()?;
                    Step::Plain
                }
                Step::Plain => {
                    progress.recovery.recover_plain()?;
                    Step::Finish
                }
                Step::Finish => {
                    progress.recovery.finish()?;
                    Step::Complete
                }
                Step::Complete => unreachable!(),
            };
        }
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
    api.store.consistent_read(|store| {
        let view = api.inspect(caller, operation_id)?;
        let version: i64 = crate::store::sql(store.connection.query_row(
            "PRAGMA user_version",
            [],
            |row| row.get(0),
        ))?;
        if version != 11 {
            return Err(Error::PermissionDenied);
        }
        if view.controller_epoch != *controller_epoch
            || !matches!(
                view.controller_phase,
                ControllerPhase::Active | ControllerPhase::Quiescing
            )
        {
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
        crate::agent_process::plain_bindings::validate_scope(&flow.definition, &flow.workspace)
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
    let recovery = ColdRecovery::begin(
        api.store.database_path(),
        &caller.installation,
        operation_id,
        *controller_epoch,
    )?;
    let accepted = Arc::new(Accepted {
        key: key.clone(),
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        epoch: *controller_epoch,
        host,
        progress: Mutex::new(Progress {
            recovery,
            step: Step::Fence,
        }),
    });
    map.insert(key, accepted.clone());
    Ok(NativeRecovery { accepted })
}

#[cfg(all(test, windows))]
#[path = "../../tests/support/m3_public_native_cleanup_independent.rs"]
mod independent;
