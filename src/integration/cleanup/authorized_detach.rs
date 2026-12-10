//! Read-only acceptance for a pre-reserved, actual sidecar owner.
//! This token grants neither SQL writes nor native/Detached completion.
use super::*;
use crate::integration::{
    controller_history,
    facade::{Bundle, Caller, ControllerPhase},
    request::{Command, Request},
};

/// Never Clone/Serialize. The registered body owns this before acceptance.
struct AuthorizedDetach {
    entry: Arc<()>,
    authority: Arc<Authority>,
    accepted: bool,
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

    /// Caller must hold the actual registered Body exclusively. No task,
    /// callback or network boundary occurs between commit, arming and fencing.
    pub(in crate::integration) fn accept(
        &mut self,
        entry: &Arc<()>,
        authority: &Arc<Authority>,
        path: &std::path::Path,
        caller: &Caller,
        request: &Request,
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
        let held = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !held
            .as_ref()
            .is_some_and(|lock| lock.proves(store.database_path(), &authority.operation))
        {
            return Err(Error::PermissionDenied);
        }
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
    let bundle = Bundle::read(&store.connection, &workflow, &revision)?;
    if bundle.profile != "approval_v1" || bundle.questions.is_some() {
        return Err(Error::PermissionDenied);
    }
    crate::recovery::scan(store)?;
    for id in ids {
        let member = store.flow(&id)?;
        let frozen = &member.definition;
        crate::recovery::validate_snapshot(store, &member)?;
        let obligations: bool = sql(store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1) OR EXISTS(SELECT 1 FROM secret_pins WHERE flow_instance_id=?1)",
            [&id], |row| row.get(0)))?;
        if obligations || !store.agent_launches(&id)?.is_empty() {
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
        if id == authority.flow
            && event::canonical_encode(frozen)? != event::canonical_encode(&bundle.definition)?
        {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
