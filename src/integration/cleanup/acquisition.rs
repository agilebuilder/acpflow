//! Detached acquisition has its own projection domain, never cleanup authority.
use super::*;
use crate::integration::{
    controller_history,
    facade::{Caller, ControllerPhase, OperationView},
    request::{Command, MAX_EPOCH, Request},
};
use crate::store;
use std::{
    path::{Path, PathBuf},
    sync::{OnceLock, atomic::AtomicBool},
};

pub(super) struct Plan {
    pub(super) rows: Rows,
}
struct AcquisitionScope {
    context: Context,
    token: Arc<()>,
}
struct AcquisitionReceipt(Vec<Change>);
impl AcquisitionScope {
    fn install(context: &Context, plan: Plan) -> Result<Self> {
        let mut state = context.0.lock().map_err(|_| Error::Storage)?;
        if let Some(domain) = state.as_mut() {
            domain.rows_mut().failed = true;
            return Err(Error::Busy);
        }
        let token = plan.rows.token.clone();
        *state = Some(Domain::Acquisition(plan));
        Ok(Self {
            context: context.clone(),
            token,
        })
    }
    fn verify(&self, connection: &Connection) -> Result<()> {
        let state = self.context.0.lock().map_err(|_| Error::Storage)?;
        let Some(Domain::Acquisition(plan)) = state.as_ref() else {
            return Err(Error::Corrupt);
        };
        if !Arc::ptr_eq(&plan.rows.token, &self.token) {
            return Err(Error::Corrupt);
        }
        if plan.rows.failed || plan.rows.remaining.values().any(|n| *n != 0) {
            return Err(Error::PermissionDenied);
        }
        verify_rows(connection, &plan.rows.changes)
    }
    fn receipt(self) -> Result<AcquisitionReceipt> {
        let mut state = self.context.0.lock().map_err(|_| Error::Storage)?;
        if !matches!(state.as_ref(), Some(Domain::Acquisition(plan)) if Arc::ptr_eq(&plan.rows.token,&self.token))
        {
            return Err(Error::Corrupt);
        }
        let Some(Domain::Acquisition(plan)) = state.take() else {
            return Err(Error::Corrupt);
        };
        if plan.rows.failed || plan.rows.remaining.values().any(|n| *n != 0) {
            return Err(Error::PermissionDenied);
        }
        Ok(AcquisitionReceipt(plan.rows.changes))
    }
}
impl Drop for AcquisitionScope {
    fn drop(&mut self) {
        let mut state = match self.context.0.lock() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        if matches!(state.as_ref(), Some(Domain::Acquisition(plan)) if Arc::ptr_eq(&plan.rows.token,&self.token))
        {
            *state = None;
        }
    }
}

#[cfg(all(test, feature = "test-hooks"))]
#[derive(Clone, Copy)]
pub(crate) enum TestFault {
    AbortBeforeCommit,
    LoseObservation,
    BlockConfirmation,
}
#[cfg(all(test, feature = "test-hooks"))]
std::thread_local! {
    static FAULT: std::cell::Cell<Option<TestFault>> = const { std::cell::Cell::new(None) };
    static BLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(all(test, feature = "test-hooks"))]
pub(crate) fn set_test_fault(fault: TestFault) {
    FAULT.with(|f| {
        assert!(f.get().is_none());
        f.set(Some(fault));
    });
}

struct Attempt {
    rows: AcquisitionReceipt,
    event: Event,
    committed: bool,
}
struct Body {
    store: Store,
    authority: Option<Arc<Authority>>,
    ids: Vec<String>,
    locks: Vec<Arc<crate::store::DriverLock>>,
    attempt: Option<Attempt>,
}
struct Custody {
    original: Option<Body>,
    // Established before any acquisition write; never reconstructed from rows.
    candidate: Option<Arc<Authority>>,
    abandoning: bool,
    #[cfg(any(windows, all(test, target_os = "linux")))]
    cleanup: Option<CleanupProgress>,
}
#[cfg(any(windows, all(test, target_os = "linux")))]
struct CleanupProgress {
    recovery: Arc<super::ColdRecovery>,
    step: CleanupStep,
    plain: bool,
}
#[cfg(any(windows, all(test, target_os = "linux")))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CleanupStep {
    Fence,
    Code,
    Plain,
    Finish,
    Complete,
}
pub(crate) struct Pending {
    path: PathBuf,
    operation: String,
    flow: String,
    installation: String,
    principal: String,
    session: String,
    previous_epoch: u64,
    old_session: String,
    body: Mutex<Custody>,
}
#[cfg(any(windows, all(test, target_os = "linux")))]
pub(super) struct AttachedRecord {
    authority: Arc<Authority>,
    path: PathBuf,
    _original: Attempt,
}
#[cfg(any(windows, all(test, target_os = "linux")))]
impl AttachedRecord {
    pub(super) fn matches(&self, store: &Store, authority: &Arc<Authority>) -> bool {
        Arc::ptr_eq(authority, &self.authority) && store.database_path() == self.path
    }
}
#[cfg(any(windows, all(test, target_os = "linux")))]
pub(super) struct Handoff<'a> {
    original: &'a mut Option<Body>,
}
#[cfg(any(windows, all(test, target_os = "linux")))]
pub(super) struct ResourceRefs<'a> {
    pub store: &'a Store,
    pub authority: &'a Arc<Authority>,
    pub ids: &'a [String],
    pub locks: &'a [Arc<crate::store::DriverLock>],
}
#[cfg(any(windows, all(test, target_os = "linux")))]
pub(super) struct Transferred {
    pub store: Store,
    pub authority: Arc<Authority>,
    pub locks: Vec<Arc<crate::store::DriverLock>>,
    pub record: AttachedRecord,
}
#[cfg(any(windows, all(test, target_os = "linux")))]
impl Handoff<'_> {
    pub(super) fn resources(&self) -> Result<ResourceRefs<'_>> {
        let body = self.original.as_ref().ok_or(Error::Conflict)?;
        Ok(ResourceRefs {
            store: &body.store,
            authority: body.authority.as_ref().ok_or(Error::Conflict)?,
            ids: &body.ids,
            locks: &body.locks,
        })
    }
    pub(super) fn take(&mut self) -> Result<Transferred> {
        // All fallible destination checks precede this single ownership move.
        let mut body = self.original.take().ok_or(Error::Conflict)?;
        if body.authority.is_none()
            || !body
                .attempt
                .as_ref()
                .is_some_and(|attempt| attempt.committed)
        {
            *self.original = Some(body);
            return Err(Error::Busy);
        }
        let Some(authority) = body.authority.take() else {
            *self.original = Some(body);
            return Err(Error::Corrupt);
        };
        let Some(attempt) = body.attempt.take() else {
            body.authority = Some(authority);
            *self.original = Some(body);
            return Err(Error::Corrupt);
        };
        let record = AttachedRecord {
            authority: authority.clone(),
            path: body.store.database_path().to_owned(),
            _original: attempt,
        };
        Ok(Transferred {
            store: body.store,
            authority,
            locks: body.locks,
            record,
        })
    }
}
type Key = (PathBuf, String);
fn registry() -> &'static Mutex<BTreeMap<Key, Arc<Pending>>> {
    static VALUE: OnceLock<Mutex<BTreeMap<Key, Arc<Pending>>>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
}
fn key(path: &Path, operation: &str) -> Result<Key> {
    Ok((
        path.canonicalize().map_err(|_| Error::Storage)?,
        operation.into(),
    ))
}
fn authorize(store: &Store, caller: &Caller, operation: &str) -> Result<OperationView> {
    super::super::storage::preflight(&store.connection)?;
    if super::super::guard::version(&store.connection)? != 2 {
        return Err(Error::Transition);
    }
    crate::recovery::scan(store)?;
    caller.check(&store.connection, None)?;
    let view = super::super::facade::read_view(&store.connection, caller, operation)?;
    caller.check(&store.connection, Some((&view.workflow, &view.revision)))?;
    controller_history::read(&store.connection, operation)?;
    Ok(view)
}
fn cleanup_view(store: &Store, pending: &Pending) -> Result<OperationView> {
    super::super::storage::preflight(&store.connection)?;
    if super::super::guard::version(&store.connection)? != 2 {
        return Err(Error::PermissionDenied);
    }
    crate::recovery::scan(store)?;
    let installation: String = sql(store.connection.query_row(
        "SELECT installation_id FROM integration_installation WHERE singleton=1",
        [],
        |row| row.get(0),
    ))?;
    if installation != pending.installation {
        return Err(Error::PermissionDenied);
    }
    let view = super::super::facade::recorded_view(
        &store.connection,
        &pending.principal,
        &pending.operation,
    )?;
    if view.flow_id != pending.flow {
        return Err(Error::Corrupt);
    }
    controller_history::read(&store.connection, &pending.operation)?;
    Ok(view)
}
fn closed(store: &Store, pending: &Pending, ids: &[String]) -> Result<()> {
    if family(&store.connection, &pending.flow)? != ids {
        return Err(Error::Busy);
    }
    for id in ids {
        let flow = store.flow(id)?;
        crate::recovery::validate_snapshot(store, &flow)?;
        for node in &flow.definition.definition.nodes {
            if let crate::definition::Node::Agent(agent) = node
                && agent.secrets.is_empty()
                && flow.definition.plain_agent_custody.is_none()
            {
                // Legacy process-event balance cannot prove native closure.
                return Err(Error::PermissionDenied);
            }
        }
        if store.agent_launches(id)?.iter().any(|r| !r.closed) {
            return Err(Error::Busy);
        }
        let events = store.events(Some(id))?;
        crate::code::journal::verify(store, id, &events)?;
        if !crate::code::journal::cleanup_complete(&events, events.last().map_or(0, |e| e.seq))? {
            return Err(Error::Busy);
        }
    }
    Ok(())
}
fn check_old(
    store: &Store,
    pending: &Pending,
    caller: &Caller,
    ids: &[String],
) -> Result<OperationView> {
    let view = authorize(store, caller, &pending.operation)?;
    check_old_view(store, pending, ids, view)
}
fn check_old_view(
    store: &Store,
    pending: &Pending,
    ids: &[String],
    view: OperationView,
) -> Result<OperationView> {
    let old = controller_history::read(&store.connection, &pending.operation)?;
    if view.status.terminal()
        || old.epoch != pending.previous_epoch
        || old.session != pending.old_session
        || old.phase != ControllerPhase::Detached
        || view.controller_epoch != old.epoch
    {
        return Err(Error::Conflict);
    }
    let detached = store::find_event(
        &store.connection,
        &format!("{}:controller-closed:{}", view.flow_id, old.epoch),
    )?
    .ok_or(Error::Corrupt)?;
    if detached.kind != "IntegrationDriverDetached" || detached.payload["reason"] != "detach_driver"
    {
        return Err(Error::Corrupt);
    }
    closed(store, pending, ids)?;
    Ok(view)
}
fn caller_matches(pending: &Pending, caller: &Caller) -> Result<()> {
    if pending.installation != caller.installation
        || pending.principal != caller.principal
        || pending.session != caller.session
    {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}

/// Start one explicit attempt. No write, Prompt or business Authority is returned.
pub(crate) fn begin(store: &Store, caller: &Caller, request: &Request) -> Result<Arc<Pending>> {
    let Command::Attach {
        operation_id,
        controller_epoch,
        ..
    } = request.command()
    else {
        return Err(Error::Transition);
    };
    let view = store.consistent_read(|s| authorize(s, caller, operation_id))?;
    let k = key(store.database_path(), operation_id)?;
    if let Some(saved) = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(&k)
        .cloned()
    {
        caller_matches(&saved, caller)?;
        if saved.previous_epoch != *controller_epoch {
            return Err(Error::Conflict);
        }
        return Ok(saved);
    }
    if view.controller_epoch != *controller_epoch
        || view.controller_phase != ControllerPhase::Detached
        || view.status.terminal()
        || *controller_epoch >= MAX_EPOCH
    {
        return Err(Error::Conflict);
    }
    let lock = store.lock_flow(operation_id)?;
    let original = Store::open_existing_integration(store.database_path())?;
    let old = controller_history::read(&original.connection, operation_id)?;
    let bundle = super::super::facade::Bundle::read_historical(
        &original.connection,
        &view.workflow,
        &view.revision,
    )?;
    let ids = family(&original.connection, &view.flow_id)?;
    let locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(original.database_path(), id).map(Arc::new))
        .collect::<Result<Vec<_>>>()?;
    let authority = Arc::new(Authority {
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        session: caller.session.clone(),
        operation: operation_id.clone(),
        flow: view.flow_id.clone(),
        epoch: controller_epoch + 1,
        live: AtomicBool::new(false),
        tool_permissions: matches!(bundle.profile.as_str(), "permission_v1" | "interactive_v1"),
        questions: bundle.profile == "interactive_v1",
        callback_gate: Mutex::new(()),
        lock: Mutex::new(Some(lock)),
    });
    let pending = Arc::new(Pending {
        path: original.database_path().to_owned(),
        operation: operation_id.clone(),
        flow: view.flow_id.clone(),
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        session: caller.session.clone(),
        previous_epoch: *controller_epoch,
        old_session: old.session,
        body: Mutex::new(Custody {
            candidate: Some(authority.clone()),
            abandoning: false,
            #[cfg(any(windows, all(test, target_os = "linux")))]
            cleanup: None,
            original: Some(Body {
                store: original,
                authority: Some(authority),
                ids,
                locks,
                attempt: None,
            }),
        }),
    });
    {
        let state = pending.body.lock().map_err(|_| Error::Storage)?;
        let body = state.original.as_ref().ok_or(Error::Corrupt)?;
        body.store
            .consistent_read(|s| check_old(s, &pending, caller, &body.ids))?;
    }
    // No commit has been attempted. The returned handle alone owns these
    // resources; abandoning it releases them without a permanent registry entry.
    Ok(pending)
}
fn write(
    store: &Store,
    pending: &Pending,
    caller: &Caller,
    ids: &[String],
    retained: &mut Option<Attempt>,
) -> Result<()> {
    let tx = sql(Transaction::new_unchecked(
        &store.connection,
        TransactionBehavior::Immediate,
    ))?;
    let view = check_old(store, pending, caller, ids)?;
    let new = NewEvent {
        event_id: format!(
            "{}:controller-attached:{}",
            view.flow_id,
            pending.previous_epoch + 1
        ),
        flow_instance_id: view.flow_id.clone(),
        node_instance_id: None,
        kind: "IntegrationDriverAttached".into(),
        payload: serde_json::json!({"version":1,"operation_id":pending.operation,"previous_epoch":pending.previous_epoch,
            "controller_epoch":pending.previous_epoch+1,"principal_id":pending.principal,"session_id":pending.session,
            "detached_event_id":format!("{}:controller-closed:{}",view.flow_id,pending.previous_epoch)}),
    };
    let entry = crate::store::prepare_uncommitted(&tx, &new, None, None)?;
    let mut changes = event_changes(&tx, &entry)?;
    let mut controller = existing(
        &tx,
        "integration_controllers",
        "operation_id",
        &pending.operation,
    )?;
    set(&mut controller, "session_id", Cell::text(&pending.session))?;
    set(
        &mut controller,
        "epoch",
        Cell::Integer((pending.previous_epoch + 1) as i64),
    )?;
    set(&mut controller, "phase", Cell::text("active"))?;
    changes.push(controller);
    let scope = AcquisitionScope::install(
        &store.integration_cleanup,
        Plan {
            rows: Rows::new(changes),
        },
    )?;
    crate::store::insert_prepared(&tx, &entry)?;
    crate::outbox::enqueue(&tx, &entry)?;
    sql(tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![view.flow_id, entry.seq, entry.hash, entry.ts],
    ))?;
    let count=sql(tx.execute("UPDATE integration_controllers SET session_id=?2,epoch=?3,phase='active' WHERE operation_id=?1 AND principal_id=?4 AND session_id=?5 AND epoch=?6 AND phase='detached'",
        params![pending.operation,pending.session,(pending.previous_epoch+1) as i64,pending.principal,pending.old_session,pending.previous_epoch as i64]))?;
    if count != 1 {
        return Err(Error::Conflict);
    }
    scope.verify(&tx)?;
    let current = controller_history::read(&tx, &pending.operation)?;
    if current.epoch != pending.previous_epoch + 1
        || current.session != pending.session
        || current.phase != ControllerPhase::Active
    {
        return Err(Error::Corrupt);
    }
    *retained = Some(Attempt {
        rows: scope.receipt()?,
        event: entry,
        committed: false,
    });
    #[cfg(all(test, feature = "test-hooks"))]
    let fault = FAULT.with(|f| f.take());
    #[cfg(all(test, feature = "test-hooks"))]
    if matches!(fault, Some(TestFault::AbortBeforeCommit)) {
        return Err(Error::Storage);
    }
    let outcome = tx.commit();
    if outcome.is_ok() {
        retained.as_mut().ok_or(Error::Corrupt)?.committed = true;
    }
    #[cfg(all(test, feature = "test-hooks"))]
    if outcome.is_ok()
        && matches!(
            fault,
            Some(TestFault::LoseObservation | TestFault::BlockConfirmation)
        )
    {
        retained.as_mut().ok_or(Error::Corrupt)?.committed = false;
        if matches!(fault, Some(TestFault::BlockConfirmation)) {
            BLOCK.with(|f| f.set(true));
        }
    }
    Ok(())
}
fn reconcile(
    store: &Store,
    pending: &Pending,
    caller: &Caller,
    ids: &[String],
    attempt: &Attempt,
) -> Result<bool> {
    reconcile_original(store, pending, Some(caller), ids, attempt)
}
fn reconcile_original(
    store: &Store,
    pending: &Pending,
    caller: Option<&Caller>,
    ids: &[String],
    attempt: &Attempt,
) -> Result<bool> {
    #[cfg(all(test, feature = "test-hooks"))]
    if BLOCK.with(|f| f.replace(false)) {
        return Err(Error::Busy);
    }
    if !store.connection.is_autocommit()
        || store
            .integration_cleanup
            .0
            .lock()
            .map_err(|_| Error::Storage)?
            .is_some()
    {
        return Err(Error::Busy);
    }
    let reader = Store::open_read_only(store.database_path())?;
    reader.consistent_read(|reader| {
        let view = if let Some(caller) = caller {
            authorize(reader, caller, &pending.operation)?
        } else {
            cleanup_view(reader, pending)?
        };
        if view.controller_epoch == pending.previous_epoch
            && view.controller_phase == ControllerPhase::Detached
        {
            check_old_view(reader, pending, ids, view)?;
            let reversed = attempt
                .rows
                .0
                .iter()
                .rev()
                .map(|c| Change {
                    table: c.table,
                    columns: c.columns.clone(),
                    old: c.new.clone(),
                    new: c.old.clone(),
                })
                .collect::<Vec<_>>();
            verify_rows(&reader.connection, &reversed)?;
            return Ok(false);
        }
        if view.controller_epoch != pending.previous_epoch + 1
            || view.controller_phase != ControllerPhase::Active
        {
            return Err(Error::Busy);
        }
        let current = controller_history::read(&reader.connection, &pending.operation)?;
        if current.session != pending.session {
            return Err(Error::Busy);
        }
        closed(reader, pending, ids)?;
        verify_rows(&reader.connection, &attempt.rows.0)?;
        let event =
            store::find_event(&reader.connection, &attempt.event.event_id)?.ok_or(Error::Busy)?;
        if event::encode(&event)? != event::encode(&attempt.event)? {
            return Err(Error::Busy);
        }
        Ok(true)
    })
}

fn retain_before_write(pending: &Arc<Pending>) -> Result<()> {
    let k = key(&pending.path, &pending.operation)?;
    let mut map = registry().lock().map_err(|_| Error::Storage)?;
    if let Some(saved) = map.get(&k) {
        if !Arc::ptr_eq(saved, pending) {
            return Err(Error::Busy);
        }
    } else {
        map.insert(k, pending.clone());
    }
    Ok(())
}
fn release_unwritten(pending: &Arc<Pending>, body: &Body) -> Result<()> {
    // None can mean pre-write or an EXACTLY proven unchanged old state. An
    // actual/uncertain commit always has its retained Attempt before COMMIT.
    if body.attempt.is_some()
        || !body.store.connection.is_autocommit()
        || body
            .store
            .integration_cleanup
            .0
            .lock()
            .map_err(|_| Error::Storage)?
            .is_some()
    {
        return Err(Error::Busy);
    }
    let k = key(&pending.path, &pending.operation)?;
    let mut map = registry().lock().map_err(|_| Error::Storage)?;
    if map.get(&k).is_some_and(|saved| Arc::ptr_eq(saved, pending)) {
        map.remove(&k);
    }
    Ok(())
}

#[cfg(any(windows, all(test, target_os = "linux")))]
pub(crate) enum Abandonment {
    NotAcquired,
    Detached,
}

/// Resolve only this original undelivered Pending. Current Caller privileges
/// are neither restored nor required; no new business write is possible.
#[cfg(any(windows, all(test, target_os = "linux")))]
pub(crate) fn abandon(pending: &Arc<Pending>) -> Result<Abandonment> {
    let mut state = pending.body.lock().map_err(|_| Error::Storage)?;
    if state.original.is_none() && state.cleanup.is_none() {
        return if state.abandoning {
            Ok(Abandonment::NotAcquired)
        } else {
            Err(Error::Conflict)
        };
    }
    if state.cleanup.is_none() {
        let candidate = state.candidate.as_ref().ok_or(Error::Conflict)?.clone();
        let body = state.original.as_ref().ok_or(Error::Conflict)?;
        let authority = body.authority.as_ref().ok_or(Error::Conflict)?;
        if !Arc::ptr_eq(&candidate, authority) || authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        {
            let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
            if !operation
                .as_ref()
                .is_some_and(|lock| lock.proves(&pending.path, &pending.operation))
                || body.locks.len() != body.ids.len()
                || !body
                    .locks
                    .iter()
                    .zip(&body.ids)
                    .all(|(lock, id)| lock.proves(&pending.path, id))
            {
                return Err(Error::Busy);
            }
        }
        // Permanent disposition, serialized against normal confirmation. Even
        // re-enabling this principal later cannot restore candidate delivery.
        state.abandoning = true;
        let body = state.original.as_mut().ok_or(Error::Conflict)?;
        let committed = if let Some(attempt) = &body.attempt {
            let map = registry().lock().map_err(|_| Error::Storage)?;
            if !map
                .get(&key(&pending.path, &pending.operation)?)
                .is_some_and(|saved| Arc::ptr_eq(saved, pending))
            {
                return Err(Error::Busy);
            }
            drop(map);
            // Always check original rows/history even for a locally known
            // commit. Concurrent outbox drift remains fail-closed.
            reconcile_original(&body.store, pending, None, &body.ids, attempt)?
        } else {
            body.store.consistent_read(|store| {
                let view = cleanup_view(store, pending)?;
                check_old_view(store, pending, &body.ids, view).map(|_| ())
            })?;
            false
        };
        if !committed {
            body.attempt = None;
            release_unwritten(pending, body)?;
            // Drop all candidate aliases while the actual Pending remains
            // reachable. A public waiter alias cannot retain released locks.
            state.original.take();
            state.candidate.take();
            return Ok(Abandonment::NotAcquired);
        }
        body.attempt.as_mut().ok_or(Error::Corrupt)?.committed = true;
        let plain = body.store.consistent_read(|store| {
            let mut marked = false;
            for id in &body.ids {
                let flow = store.flow(id)?;
                if flow.definition.plain_agent_custody.is_some() {
                    marked = true;
                } else if flow
                    .definition
                    .definition
                    .nodes
                    .iter()
                    .any(|node| matches!(node, crate::definition::Node::Agent(_)))
                    || !store.agent_launches(id)?.is_empty()
                {
                    // This outlet supports the declared Plain slice and the
                    // genuine legacy no-Agent acquisition; never infer a native
                    // closure from absence of a marker on an Agent workflow.
                    return Err(Error::PermissionDenied);
                }
            }
            Ok(marked)
        })?;
        {
            let mut context = body
                .store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?;
            if context
                .as_ref()
                .is_some_and(|actual| !Arc::ptr_eq(actual, &candidate))
            {
                return Err(Error::PermissionDenied);
            }
            *context = Some(candidate);
        }
        let recovery = super::ColdRecovery::adopt_attachment(&mut Handoff {
            original: &mut state.original,
        })?;
        state.cleanup = Some(CleanupProgress {
            recovery,
            step: CleanupStep::Fence,
            plain,
        });
        state.candidate.take();
    }
    let progress = state.cleanup.as_mut().ok_or(Error::Busy)?;
    // The original undelivered candidate has never admitted an Engine/producer;
    // nevertheless both journals and all old closed origins remain mandatory.
    while progress.step != CleanupStep::Complete {
        progress.step = match progress.step {
            CleanupStep::Fence => {
                progress.recovery.fence()?;
                CleanupStep::Code
            }
            CleanupStep::Code => {
                progress.recovery.recover_code()?;
                CleanupStep::Plain
            }
            CleanupStep::Plain => {
                if progress.plain {
                    progress.recovery.recover_plain()?;
                }
                CleanupStep::Finish
            }
            CleanupStep::Finish => {
                progress.recovery.finish()?;
                CleanupStep::Complete
            }
            CleanupStep::Complete => unreachable!(),
        };
    }
    let k = key(&pending.path, &pending.operation)?;
    let mut map = registry().lock().map_err(|_| Error::Storage)?;
    if map.get(&k).is_some_and(|saved| Arc::ptr_eq(saved, pending)) {
        map.remove(&k);
    }
    Ok(Abandonment::Detached)
}

/// Deliver the same committed acquisition once, never derive a new one on readback.
pub(crate) fn confirm(
    pending: &Arc<Pending>,
    caller: &Caller,
) -> Result<(Arc<Authority>, PathBuf)> {
    caller_matches(pending, caller)?;
    let mut state = pending.body.lock().map_err(|_| Error::Storage)?;
    if state.abandoning {
        return Err(Error::PermissionDenied);
    }
    let candidate = state.candidate.as_ref().ok_or(Error::Conflict)?.clone();
    let body = state.original.as_mut().ok_or(Error::Conflict)?;
    let authority = body.authority.as_ref().ok_or(Error::Conflict)?.clone();
    if !Arc::ptr_eq(&candidate, &authority) {
        return Err(Error::PermissionDenied);
    }
    {
        let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation
            .as_ref()
            .is_some_and(|l| l.proves(&pending.path, &pending.operation))
            || body.locks.len() != body.ids.len()
            || !body
                .locks
                .iter()
                .zip(&body.ids)
                .all(|(l, id)| l.proves(&pending.path, id))
        {
            return Err(Error::Busy);
        }
    }
    if body.attempt.is_none() {
        retain_before_write(pending)?;
        let outcome = {
            let Body {
                store,
                ids,
                attempt,
                ..
            } = &mut *body;
            write(store, pending, caller, ids, attempt)
        };
        if let Err(error) = outcome {
            if body.attempt.is_none() {
                // A failed preflight/rolled-back pre-COMMIT transaction incurs
                // no permanent owner. Unknown original state stays retained.
                let _ = release_unwritten(pending, body);
            }
            return Err(error);
        }
    }
    if !body.attempt.as_ref().ok_or(Error::Busy)?.committed {
        if !reconcile(
            &body.store,
            pending,
            caller,
            &body.ids,
            body.attempt.as_ref().ok_or(Error::Busy)?,
        )? {
            body.attempt = None;
            release_unwritten(pending, body)?;
            return Err(Error::Busy);
        }
        body.attempt.as_mut().ok_or(Error::Busy)?.committed = true;
    }
    // Recheck current authorization immediately before releasing a business handle.
    let view = body
        .store
        .consistent_read(|s| authorize(s, caller, &pending.operation))?;
    if view.controller_epoch != authority.epoch || view.controller_phase != ControllerPhase::Active
    {
        return Err(Error::Busy);
    }
    let current = controller_history::read(&body.store.connection, &pending.operation)?;
    if current.session != caller.session {
        return Err(Error::PermissionDenied);
    }
    let k = key(&pending.path, &pending.operation)?;
    let mut map = registry().lock().map_err(|_| Error::Storage)?;
    if !map.get(&k).is_some_and(|p| Arc::ptr_eq(p, pending)) {
        return Err(Error::Busy);
    }
    map.remove(&k);
    let result = body.authority.take().ok_or(Error::Conflict)?;
    body.locks.clear();
    state.candidate.take();
    result.live.store(true, Ordering::Release);
    Ok((result, pending.path.clone()))
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_acquisition_independent.rs"]
mod independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_original_acquisition_custody_independent.rs"]
mod original_custody_independent;
