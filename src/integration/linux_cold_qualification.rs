//! Private Linux qualification of incurred cold cleanup only. This module is
//! compiled only in Linux tests and opens no public admission/attachment path.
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Fence,
    Code,
    Plain,
    Finish,
    Complete,
}
struct Progress {
    recovery: Arc<ColdRecovery>,
    step: Step,
}
type Key = (PathBuf, String);
pub(super) struct Coordinator {
    key: Key,
    installation: String,
    principal: String,
    epoch: u64,
    host: Arc<PlainAgentHost>,
    progress: Mutex<Progress>,
}
fn registry() -> &'static Mutex<BTreeMap<Key, Arc<Coordinator>>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<Key, Arc<Coordinator>>>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}
/// Authenticate before inspecting original locks or acquiring cleanup. A real
/// declaration-bound Linux qualification host is mandatory, never JSON/Bool.
pub(super) fn begin(
    api: &Integration,
    caller: &Caller,
    request: &Request,
    host: Arc<PlainAgentHost>,
) -> Result<Arc<Coordinator>> {
    let Command::Detach {
        operation_id,
        controller_epoch,
        ..
    } = request.command()
    else {
        return Err(Error::Transition);
    };
    let phase = api.store.consistent_read(|store| {
        let view = api.inspect(caller, operation_id)?;
        let version: i64 = crate::store::sql(store.connection.query_row(
            "PRAGMA user_version",
            [],
            |row| row.get(0),
        ))?;
        if version != 11
            || view.controller_epoch != *controller_epoch
            || !matches!(
                view.controller_phase,
                ControllerPhase::Active | ControllerPhase::Quiescing | ControllerPhase::Detached
            )
        {
            return Err(Error::PermissionDenied);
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
        Ok(view.controller_phase)
    })?;
    let key = (
        api.store
            .database_path()
            .canonicalize()
            .map_err(|_| Error::Storage)?,
        operation_id.clone(),
    );
    let mut saved = registry().lock().map_err(|_| Error::Storage)?;
    if let Some(actual) = saved.get(&key) {
        if actual.installation != caller.installation
            || actual.principal != caller.principal
            || actual.epoch != *controller_epoch
        {
            return Err(Error::PermissionDenied);
        }
        actual.host.matches_store(&api.store)?;
        return Ok(actual.clone());
    }
    // A projected D cannot acknowledge an unresolved original writer or mint
    // a fresh cleanup owner. Only the matching positive registry entry above
    // may reconcile its own pending finalization after that projection.
    if phase == ControllerPhase::Detached {
        return Err(Error::PermissionDenied);
    }
    let recovery = ColdRecovery::begin(
        api.store.database_path(),
        &caller.installation,
        operation_id,
        *controller_epoch,
    )?;
    let accepted = Arc::new(Coordinator {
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
    // Positive original connection/locks/host custody BEFORE any Q/Close/D
    // mutation. Dropped waiters cannot discard an unknown successful attempt.
    saved.insert(key, accepted.clone());
    Ok(accepted)
}
impl Coordinator {
    /// Only already-incurred cleanup. No Caller, launch, epoch or continuation
    /// rights are recreated, including after revocation or caller disappearance.
    pub(super) fn advance(&self) -> Result<()> {
        let mut progress = self.progress.lock().map_err(|_| Error::Storage)?;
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
        // The original core has confirmed D and released its own obligations.
        // Remove only this coordinator, never another lifetime at the same key.
        let mut saved = registry().lock().map_err(|_| Error::Storage)?;
        if saved
            .get(&self.key)
            .is_some_and(|actual| std::ptr::eq(actual.as_ref(), self))
        {
            saved.remove(&self.key);
        }
        Ok(())
    }
}
