//! Original accepted-owner Q attempt. No native, stopped-driver or D proof.
use super::*;
use crate::integration::cleanup::family_lease::FamilyLease;

#[derive(Clone, PartialEq, Eq)]
struct Snapshot {
    phase: String,
    tips: Vec<(String, i64, String)>,
}
struct Attempt {
    rows: Receipt,
    event: Event,
    known_commit: bool,
}
#[derive(Default)]
enum Policy {
    #[default]
    NoCode,
    #[cfg(any(windows, target_os = "linux"))]
    Marked(Arc<crate::integration::native::PlainAgentHost>),
    #[cfg(any(windows, target_os = "linux"))]
    Family(Arc<crate::integration::family_setup::FamilySetup>),
}
impl Policy {
    fn validate(&self, store: &Store, authority: &Authority, ids: &[String]) -> Result<()> {
        match self {
            Self::NoCode => static_family(store, authority, ids),
            #[cfg(any(windows, target_os = "linux"))]
            Self::Marked(host) => {
                if ids.len() != 1 || ids[0] != authority.flow || !authority.questions {
                    return Err(Error::PermissionDenied);
                }
                host.matches_store(store)?;
                host.matches_definition(&store.flow(&authority.flow)?.definition)
            }
            #[cfg(any(windows, target_os = "linux"))]
            Self::Family(host) => {
                if !authority.questions {
                    return Err(Error::PermissionDenied);
                }
                host.matches_family(store, authority, ids)
            }
        }
    }
}
#[derive(Default)]
pub(in crate::integration) struct Progress {
    policy: Policy,
    lease: Option<Arc<FamilyLease>>,
    before: Option<Snapshot>,
    attempt: Option<Attempt>,
    confirmed: bool,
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
    static FAULT: std::cell::RefCell<Option<(Option<String>, TestFault)>> = const { std::cell::RefCell::new(None) };
    static BLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(all(test, feature = "test-hooks"))]
pub(crate) fn set_test_fault(fault: TestFault) {
    FAULT.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some((None, fault));
    });
}
#[cfg(all(test, windows, feature = "test-hooks"))]
pub(crate) fn set_test_fault_for(operation: &str, fault: TestFault) {
    FAULT.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some((Some(operation.into()), fault));
    });
}

fn inspect(
    store: &Store,
    authority: &Authority,
    ids: &[String],
    policy: &Policy,
) -> Result<Snapshot> {
    let phase = authenticate(&store.connection, authority, ids)?;
    let current = controller_history::read(&store.connection, &authority.operation)?;
    if !matches!(phase.as_str(), "active" | "quiescing")
        || current.epoch != authority.epoch
        || current.session != authority.session
        || (phase == "active" && current.phase != ControllerPhase::Active)
        || (phase == "quiescing" && current.phase != ControllerPhase::Quiescing)
    {
        return Err(Error::PermissionDenied);
    }
    policy.validate(store, authority, ids)?;
    let mut tips = Vec::with_capacity(ids.len());
    for id in ids {
        let events = store.events(Some(id))?;
        let tip = events.last().ok_or(Error::Corrupt)?;
        tips.push((id.clone(), tip.seq, tip.hash.clone()));
    }
    Ok(Snapshot { phase, tips })
}

fn expected_after(before: &Snapshot, event: &Event) -> Result<Snapshot> {
    if before.phase != "active" {
        return Err(Error::Transition);
    }
    let mut after = before.clone();
    let root = after
        .tips
        .iter_mut()
        .find(|(id, _, _)| id == &event.flow_instance_id)
        .ok_or(Error::Corrupt)?;
    if event.seq <= root.1 {
        return Err(Error::Corrupt);
    }
    root.1 = event.seq;
    root.2 = event.hash.clone();
    after.phase = "quiescing".into();
    Ok(after)
}

impl Progress {
    #[cfg(any(windows, target_os = "linux"))]
    pub(in crate::integration) fn family(
        host: Arc<crate::integration::family_setup::FamilySetup>,
    ) -> Self {
        Self {
            policy: Policy::Family(host),
            ..Self::default()
        }
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub(in crate::integration) fn marked(
        host: Arc<crate::integration::native::PlainAgentHost>,
    ) -> Self {
        Self {
            policy: Policy::Marked(host),
            ..Self::default()
        }
    }
    pub(super) fn release(&mut self) {
        *self = Self::default();
    }
    pub(in crate::integration) fn confirmed(&self) -> bool {
        self.confirmed
    }
    #[cfg(all(test, feature = "test-hooks"))]
    pub(super) fn has_attempt(&self) -> bool {
        self.attempt.is_some()
    }
    #[cfg(all(test, feature = "test-hooks"))]
    pub(super) fn has_lease(&self) -> bool {
        self.lease.is_some()
    }

    pub(in crate::integration) fn advance(
        &mut self,
        store: &Store,
        authority: &Arc<Authority>,
    ) -> Result<()> {
        if authority.live.load(Ordering::Acquire)
            || !store.connection.is_autocommit()
            || store
                .integration_cleanup
                .0
                .lock()
                .map_err(|_| Error::Storage)?
                .is_some()
        {
            return Err(Error::Busy);
        }
        if self.lease.is_none() {
            self.lease = Some(FamilyLease::acquire(store, authority)?);
        }
        let lease = self.lease.as_ref().ok_or(Error::Busy)?.clone();
        lease.check_resources(store, authority)?;
        if self.confirmed {
            return Ok(());
        }
        if self.attempt.is_none() {
            self.write(store, authority)?;
        }
        let attempt = self.attempt.as_ref().ok_or(Error::Busy)?;
        if !attempt.known_commit {
            #[cfg(all(test, feature = "test-hooks"))]
            if BLOCK.with(|slot| slot.replace(false)) {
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
            // A read-only view confirms the retained original receipt. It is
            // never a replacement writer or a phase-only Q acknowledgement.
            let reader = Store::open_read_only(store.database_path())?;
            let committed = reader.consistent_read(|reader| {
                let actual = inspect(reader, authority, lease.ids(), &self.policy)?;
                let before = self.before.as_ref().ok_or(Error::Busy)?;
                if actual == *before {
                    crate::integration::cleanup::detached::verify_unchanged(
                        &reader.connection,
                        &attempt.rows,
                    )?;
                    if crate::store::find_event(&reader.connection, &attempt.event.event_id)?
                        .is_some()
                    {
                        return Err(Error::Corrupt);
                    }
                    return Ok(false);
                }
                if actual != expected_after(before, &attempt.event)? {
                    return Err(Error::Corrupt);
                }
                attempt.rows.verify(&reader.connection)?;
                let event = crate::store::find_event(&reader.connection, &attempt.event.event_id)?
                    .ok_or(Error::Busy)?;
                if event::encode(&event)? != event::encode(&attempt.event)? {
                    return Err(Error::Corrupt);
                }
                Ok(true)
            })?;
            if !committed {
                // Proven rollback permits a later EXPLICIT attempt, never a
                // second mutation hidden inside this reconciliation call.
                self.attempt = None;
                self.before = None;
                return Err(Error::Busy);
            }
            self.attempt.as_mut().ok_or(Error::Busy)?.known_commit = true;
        }
        self.confirmed = true;
        Ok(())
    }

    fn write(&mut self, store: &Store, authority: &Arc<Authority>) -> Result<()> {
        let lease = self.lease.as_ref().ok_or(Error::Busy)?;
        lease.check_resources(store, authority)?;
        let tx = sql(Transaction::new_unchecked(
            &store.connection,
            TransactionBehavior::Immediate,
        ))?;
        let before = inspect(store, authority, lease.ids(), &self.policy)?;
        if before.phase != "active" {
            return Err(Error::Busy);
        }
        let entry = crate::store::prepare_uncommitted(&tx, &fence_event(authority), None, None)?;
        let after = expected_after(&before, &entry)?;
        let mut changes = event_changes(&tx, &entry)?;
        let mut controller = existing(
            &tx,
            "integration_controllers",
            "operation_id",
            &authority.operation,
        )?;
        set(&mut controller, "phase", Cell::text("quiescing"))?;
        changes.push(controller);
        let scope = Scope::install(&store.integration_cleanup, changes)?;
        crate::store::insert_prepared(&tx, &entry)?;
        let changed = sql(tx.execute("UPDATE integration_controllers SET phase='quiescing' WHERE operation_id=?1 AND principal_id=?2 AND session_id=?3 AND epoch=?4 AND phase='active'",
            params![authority.operation,authority.principal,authority.session,authority.epoch as i64]))?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        crate::outbox::enqueue(&tx, &entry)?;
        sql(tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
            params![authority.flow,entry.seq,entry.hash,entry.ts]))?;
        scope.verify(&tx)?;
        if inspect(store, authority, lease.ids(), &self.policy)? != after {
            return Err(Error::Corrupt);
        }
        self.before = Some(before);
        self.attempt = Some(Attempt {
            rows: scope.receipt()?,
            event: entry,
            known_commit: false,
        });
        #[cfg(all(test, feature = "test-hooks"))]
        let fault = FAULT.with(|slot| {
            let mut pending = slot.borrow_mut();
            if pending.as_ref().is_some_and(|(target, _)| {
                target.as_ref().is_none_or(|id| id == &authority.operation)
            }) {
                pending.take().map(|(_, fault)| fault)
            } else {
                None
            }
        });
        #[cfg(all(test, feature = "test-hooks"))]
        if matches!(fault, Some(TestFault::AbortBeforeCommit)) {
            return Err(Error::Storage);
        }
        // Original Store, context, exact rows/event and genuine lease are all
        // retained in the registered body before attempting the commit.
        let committed = tx.commit();
        if committed.is_ok() && store.connection.is_autocommit() {
            self.attempt.as_mut().ok_or(Error::Busy)?.known_commit = true;
        }
        #[cfg(all(test, feature = "test-hooks"))]
        if committed.is_ok()
            && matches!(
                fault,
                Some(TestFault::LoseObservation | TestFault::BlockConfirmation)
            )
        {
            self.attempt.as_mut().ok_or(Error::Busy)?.known_commit = false;
            if matches!(fault, Some(TestFault::BlockConfirmation)) {
                BLOCK.with(|slot| slot.set(true));
            }
        }
        if !store.connection.is_autocommit() {
            return Err(Error::Busy);
        }
        Ok(())
    }
}
