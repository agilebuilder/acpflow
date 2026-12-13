//! Read-only acceptance for a pre-reserved, actual sidecar owner.
//! This token grants neither SQL writes nor native/Detached completion.
use super::*;
use crate::integration::{
    controller_history,
    facade::{Bundle, Caller, ControllerPhase},
    request::{Command, Request},
};
#[path = "authorized_quiescing.rs"]
pub(in crate::integration) mod quiescing;
#[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
pub(crate) use quiescing::{
    TestFault as QuiescingFault, set_test_fault as quiescing_fault,
    set_test_fault_for as quiescing_fault_for,
};

/// Never Clone/Serialize. The registered body owns this before acceptance.
struct AuthorizedDetach {
    entry: Arc<()>,
    authority: Arc<Authority>,
    accepted: bool,
}
// A distinct private origin, never a public authorization acceptance.
struct OwnedCleanup {
    entry: Arc<()>,
    authority: Arc<Authority>,
    _engine: Arc<crate::engine::Engine>,
}
impl Drop for AuthorizedDetach {
    fn drop(&mut self) {
        if self.accepted {
            self.authority.live.store(false, Ordering::Release);
        }
    }
}
pub(in crate::integration) struct Slot {
    token: AuthorizedDetach,
    store: Option<Store>,
    unavailable: bool,
    q: quiescing::Progress,
    owned: Option<OwnedCleanup>,
}

#[cfg(all(test, feature = "test-hooks"))]
#[derive(Clone, Copy)]
pub(crate) enum TestFault {
    AbortBeforeCommit,
    LoseObservation,
    PanicAfterAcceptance,
}
#[cfg(all(test, feature = "test-hooks"))]
std::thread_local! {
    static FAULT: std::cell::Cell<Option<TestFault>> = const { std::cell::Cell::new(None) };
    static AFTER_ACCEPT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}
#[cfg(all(test, feature = "test-hooks"))]
pub(crate) fn set_test_fault(fault: TestFault) {
    FAULT.with(|slot| {
        assert!(slot.get().is_none());
        slot.set(Some(fault));
    });
}
#[cfg(all(test, feature = "test-hooks"))]
pub(crate) fn after_accept(hook: impl FnOnce() + 'static) {
    AFTER_ACCEPT.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

impl Slot {
    pub(in crate::integration) fn new(entry: Arc<()>, authority: Arc<Authority>) -> Self {
        Self {
            token: AuthorizedDetach {
                entry,
                authority,
                accepted: false,
            },
            store: None,
            unavailable: false,
            q: quiescing::Progress::default(),
            owned: None,
        }
    }

    pub(in crate::integration) fn accepted(
        &self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
    ) -> bool {
        self.token.accepted
            && Arc::ptr_eq(entry, &self.token.entry)
            && Arc::ptr_eq(authority, &self.token.authority)
    }

    pub(in crate::integration) fn responsible(
        &self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
    ) -> bool {
        self.accepted(entry, authority)
            || self.owned.as_ref().is_some_and(|owner| {
                Arc::ptr_eq(entry, &owner.entry) && Arc::ptr_eq(authority, &owner.authority)
            })
    }
    fn binding(&self, entry: &Arc<()>, authority: &Arc<Authority>) -> Result<()> {
        if !Arc::ptr_eq(entry, &self.token.entry) || !Arc::ptr_eq(authority, &self.token.authority)
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
    pub(in crate::integration) fn eligible_owner(
        &self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
        path: &std::path::Path,
        caller: &Caller,
    ) -> Result<bool> {
        self.binding(entry, authority)?;
        if caller.installation != authority.installation
            || caller.principal != authority.principal
            || caller.session != authority.session
        {
            return Err(Error::PermissionDenied);
        }
        let store = Store::open_existing_integration(path)?;
        store.consistent_read(|store| {
            if crate::integration::guard::version(&store.connection)? != 2 {
                return Ok(false);
            }
            let flow = store.flow(&authority.flow)?;
            if authority.tool_permissions
                || authority.questions
                || flow.definition.definition.nodes.iter().any(|node| {
                    !matches!(
                        node,
                        crate::definition::Node::Approval(_) | crate::definition::Node::Gate(_)
                    )
                })
            {
                return Ok(false);
            }
            validate(store, authority, caller)?;
            Ok(true)
        })
    }
    pub(in crate::integration) fn observe_detach(
        &self,
        caller: &Caller,
        request: &Request,
        path: &std::path::Path,
    ) -> Result<()> {
        let a = &self.token.authority;
        let Command::Detach {
            operation_id,
            controller_epoch,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        if caller.installation != a.installation
            || caller.principal != a.principal
            || caller.session != a.session
            || operation_id != &a.operation
        {
            return Err(Error::PermissionDenied);
        }
        if *controller_epoch != a.epoch {
            return Err(Error::Conflict);
        }
        let view =
            crate::integration::facade::Integration::open(path)?.inspect(caller, operation_id)?;
        if view.controller_epoch != a.epoch {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(in crate::integration) fn prepare_joined(
        &mut self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
        path: &std::path::Path,
        joined: &crate::integration::sidecar::driver::NoCodeJoined,
    ) -> Result<()> {
        self.binding(entry, authority)?;
        joined.check(entry, authority, path, joined.engine())?;
        if self.store.is_none() {
            self.store = Some(Store::open_existing_integration(path)?);
        }
        let store = self.store.as_ref().ok_or(Error::Busy)?;
        if !store.connection.is_autocommit() {
            return Err(Error::Busy);
        }
        store.consistent_read(|store| {
            let ids = family(&store.connection, &authority.flow)?;
            let phase = authenticate(&store.connection, authority, &ids)?;
            if !matches!(phase.as_str(), "active" | "quiescing") {
                return Err(Error::Busy);
            }
            static_family(store, authority, &ids)
        })?;
        if !self.accepted(entry, authority) && self.owned.is_none() {
            self.owned = Some(OwnedCleanup {
                entry: entry.clone(),
                authority: authority.clone(),
                _engine: joined.engine().clone(),
            });
        }
        Ok(())
    }
    pub(in crate::integration) fn complete_detached(
        &mut self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
        proof: &crate::integration::control::DetachedOwner,
    ) -> Result<()> {
        if !self.quiescing(entry, authority) {
            return Err(Error::Transition);
        }
        proof.check(
            authority,
            self.store.as_ref().ok_or(Error::Busy)?.database_path(),
        )?;
        self.q.release();
        self.store = None;
        self.owned = None;
        Ok(())
    }

    /// Only the already-incurred token can use this original connection.
    /// This fences durably; it is never a native/driver/Detached completion.
    pub(in crate::integration) fn quiesce(
        &mut self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
    ) -> Result<()> {
        if !self.responsible(entry, authority) || authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        let store = self.store.as_ref().ok_or(Error::Busy)?;
        // unavailable also marks a successfully accepted read transaction. Its
        // token, original connection and autocommit, not that flag alone, bind Q.
        if !store.connection.is_autocommit() {
            return Err(Error::Busy);
        }
        {
            let mut context = store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?;
            match context.as_ref() {
                Some(actual) if !Arc::ptr_eq(actual, authority) => {
                    return Err(Error::PermissionDenied);
                }
                None => *context = Some(authority.clone()),
                _ => {}
            }
        }
        self.q.advance(store, authority)
    }

    pub(in crate::integration) fn quiescing(
        &self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
    ) -> bool {
        self.responsible(entry, authority)
            && !authority.live.load(Ordering::Acquire)
            && self.q.confirmed()
    }

    #[cfg(all(test, feature = "test-hooks"))]
    pub(crate) fn original_store(&self) -> Option<&Store> {
        self.store.as_ref()
    }
    #[cfg(all(test, feature = "test-hooks"))]
    pub(crate) fn has_q_attempt(&self) -> bool {
        self.q.has_attempt()
    }
    #[cfg(all(test, feature = "test-hooks"))]
    pub(crate) fn has_q_lease(&self) -> bool {
        self.q.has_lease()
    }

    /// Caller must hold the actual registered Body exclusively. No task,
    /// callback or network boundary occurs between commit, arming and fencing.
    #[cfg(all(test, windows, feature = "test-hooks"))]
    pub(in crate::integration) fn accept(
        &mut self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
        path: &std::path::Path,
        caller: &Caller,
        request: &Request,
    ) -> Result<()> {
        self.accept_armed(entry, authority, path, caller, request, || {})
    }

    pub(in crate::integration) fn accept_armed(
        &mut self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
        path: &std::path::Path,
        caller: &Caller,
        request: &Request,
        arm: impl FnOnce(),
    ) -> Result<()> {
        if !Arc::ptr_eq(entry, &self.token.entry) || !Arc::ptr_eq(authority, &self.token.authority)
        {
            return Err(Error::PermissionDenied);
        }
        let Command::Detach {
            operation_id,
            controller_epoch,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        if caller.installation != authority.installation
            || caller.principal != authority.principal
            || caller.session != authority.session
            || operation_id != &authority.operation
            || *controller_epoch != authority.epoch
        {
            return Err(Error::PermissionDenied);
        }
        if self.unavailable {
            return Err(Error::Busy);
        }
        // Explicit continuation of an accepted responsibility is a separate
        // future actor operation. This constructor never creates another token.
        if self.token.accepted {
            return Err(Error::Busy);
        }
        if self.store.is_none() {
            self.store = Some(Store::open_existing_integration(path)?);
        }
        let store = self.store.as_ref().ok_or(Error::Corrupt)?;
        let _gate = authority.callback_gate.lock().map_err(|_| Error::Storage)?;
        if !authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        {
            let held = authority.lock.lock().map_err(|_| Error::Storage)?;
            if !held
                .as_ref()
                .is_some_and(|lock| lock.proves(store.database_path(), &authority.operation))
            {
                return Err(Error::PermissionDenied);
            }
        }
        // The actual lock remains inside the stable owner throughout. Do not
        // poison its bookkeeping mutex on an accepted callback-gate unwind.
        if !store.connection.is_autocommit() {
            self.unavailable = true;
            return Err(Error::Busy);
        }
        sql(store.connection.execute_batch("BEGIN IMMEDIATE"))?;
        let validation = validate(store, authority, caller);
        if let Err(error) = validation {
            if store.connection.execute_batch("ROLLBACK").is_err()
                || !store.connection.is_autocommit()
            {
                self.unavailable = true;
            }
            return Err(error);
        }
        #[cfg(all(test, feature = "test-hooks"))]
        let fault = FAULT.with(|slot| slot.take());
        #[cfg(all(test, feature = "test-hooks"))]
        if matches!(fault, Some(TestFault::AbortBeforeCommit)) {
            if store.connection.execute_batch("ROLLBACK").is_err()
                || !store.connection.is_autocommit()
            {
                self.unavailable = true;
            }
            return Err(Error::Storage);
        }
        // Mark unusable BEFORE attempting completion; all failures retain this
        // original connection and never substitute a fresh observation.
        self.unavailable = true;
        sql(store.connection.execute_batch("COMMIT"))?;
        #[cfg(all(test, feature = "test-hooks"))]
        if matches!(fault, Some(TestFault::LoseObservation)) {
            return Err(Error::Busy);
        }
        if !store.connection.is_autocommit() {
            return Err(Error::Busy);
        }
        // Known acceptance: only non-fallible stores follow. Arm before any
        // injectable unwind. The original token is already in the stable Body.
        self.token.accepted = true;
        struct FenceOnExit<'a>(&'a Authority);
        impl Drop for FenceOnExit<'_> {
            fn drop(&mut self) {
                self.0.live.store(false, Ordering::Release);
            }
        }
        let _fence = FenceOnExit(authority);
        arm();
        #[cfg(all(test, feature = "test-hooks"))]
        AFTER_ACCEPT.with(|slot| {
            if let Some(hook) = slot.borrow_mut().take() {
                hook();
            }
        });
        #[cfg(all(test, feature = "test-hooks"))]
        if matches!(fault, Some(TestFault::PanicAfterAcceptance)) {
            panic!("accepted detach test unwind");
        }
        authority.live.store(false, Ordering::Release);
        Ok(())
    }
}

fn validate(store: &Store, authority: &Authority, caller: &Caller) -> Result<()> {
    let ids = family(&store.connection, &authority.flow)?;
    if authenticate(&store.connection, authority, &ids)? != "active"
        || authority.tool_permissions
        || authority.questions
    {
        return Err(Error::PermissionDenied);
    }
    let current = controller_history::read(&store.connection, &authority.operation)?;
    if current.epoch != authority.epoch
        || current.session != authority.session
        || current.phase != ControllerPhase::Active
    {
        return Err(Error::Conflict);
    }
    let (workflow, revision): (String, String) = sql(store.connection.query_row(
        "SELECT workflow_id,revision FROM integration_operations WHERE operation_id=?1",
        [&authority.operation],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ))?;
    caller.check(&store.connection, Some((&workflow, &revision)))?;
    static_family(store, authority, &ids)
}

// Cleanup may outlive principal/session revocation. This authenticates frozen
// family eligibility only; it never re-creates business or observation rights.
fn static_family(store: &Store, authority: &Authority, ids: &[String]) -> Result<()> {
    no_code_family(store, &authority.operation, &authority.flow, ids)
}
/// Pure policy selection, never an authority or closure proof. Do not require
/// Detached here: a matching unknown acquisition Pending may already be Active.
pub(in crate::integration) fn public_eligible(
    store: &Store,
    caller: &Caller,
    operation: &str,
) -> Result<bool> {
    store.consistent_read(|store| {
        caller.check(&store.connection, None)?;
        let view = crate::integration::facade::read_view(&store.connection, caller, operation)?;
        caller.check(&store.connection, Some((&view.workflow, &view.revision)))?;
        controller_history::read(&store.connection, operation)?;
        if crate::integration::guard::version(&store.connection)? != 2 {
            return Ok(false);
        }
        let ids = family(&store.connection, &view.flow_id)?;
        match no_code_family(store, operation, &view.flow_id, &ids) {
            Ok(()) => Ok(true),
            Err(Error::PermissionDenied) => Ok(false),
            Err(error) => Err(error),
        }
    })
}
fn no_code_family(store: &Store, operation: &str, root_flow: &str, ids: &[String]) -> Result<()> {
    let (workflow, revision): (String, String) = sql(store.connection.query_row(
        "SELECT workflow_id,revision FROM integration_operations WHERE operation_id=?1",
        [operation],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ))?;
    let bundle = Bundle::read(&store.connection, &workflow, &revision)?;
    if bundle.profile != "approval_v1" || bundle.questions.is_some() {
        return Err(Error::PermissionDenied);
    }
    crate::recovery::scan(store)?;
    for id in ids {
        let member = store.flow(id)?;
        let frozen = &member.definition;
        crate::recovery::validate_snapshot(store, &member)?;
        let obligations: bool = sql(store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1) OR EXISTS(SELECT 1 FROM secret_pins WHERE flow_instance_id=?1)",
            [id], |row| row.get(0)))?;
        if obligations || !store.agent_launches(id)?.is_empty() {
            return Err(Error::PermissionDenied);
        }
        if frozen.secret_bindings.is_some()
            || frozen.plain_agent_custody.is_some()
            || frozen.agent_vm_profiles.is_some()
            || frozen.definition.loop_region.is_some()
            || frozen.definition.nodes.iter().any(|node| {
                !matches!(
                    node,
                    crate::definition::Node::Approval(_) | crate::definition::Node::Gate(_)
                )
            })
        {
            return Err(Error::PermissionDenied);
        }
        if id.as_str() == root_flow
            && event::canonical_encode(frozen)? != event::canonical_encode(&bundle.definition)?
        {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
