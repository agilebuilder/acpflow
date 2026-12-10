//! Retained original-connection Close attempt, separate from native proof.
use super::*;
use crate::agent_process::{journal::PlainFact, plain_custody::PlainCleanupReceipt};

// Closed deterministic failure injection; normal builds have no fault state.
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

pub(crate) struct ColdPlainClose {
    rows: Receipt,
    event: Event,
    committed: bool,
}

fn check(store: &Store, authority: &Authority, ids: &[String]) -> Result<()> {
    if authenticate(&store.connection, authority, ids)? != "quiescing" {
        return Err(Error::Busy);
    }
    let current = super::super::controller_history::read(&store.connection, &authority.operation)?;
    if current.epoch != authority.epoch
        || current.session != authority.session
        || current.phase != super::super::facade::ControllerPhase::Quiescing
    {
        return Err(Error::PermissionDenied);
    }
    Ok(())
}

/// The original Store and exact attempt must stay owned until this returns Ok.
/// On proven rollback clear the attempt but require an explicit subsequent call.
pub(crate) fn close(
    store: &mut Store,
    authority: &Arc<Authority>,
    ids: &[String],
    locks: &[Arc<crate::store::DriverLock>],
    flow: &str,
    proof: &PlainCleanupReceipt,
    retained: &mut Option<ColdPlainClose>,
) -> Result<()> {
    if authority.live.load(Ordering::Acquire)
        || !ids.iter().any(|id| id == flow)
        || locks.len() != ids.len()
        || !locks
            .iter()
            .zip(ids)
            .all(|(lock, id)| lock.proves(store.database_path(), id))
    {
        return Err(Error::PermissionDenied);
    }
    let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
    if !operation
        .as_ref()
        .is_some_and(|lock| lock.proves(store.database_path(), &authority.operation))
    {
        return Err(Error::Busy);
    }
    let fact = PlainFact::Close(proof);
    let binding = fact.binding()?;
    if binding.operation_id != authority.operation
        || binding.root_flow_id != authority.flow
        || binding.controller_epoch != authority.epoch
        || binding.birth_flow_id != flow
    {
        return Err(Error::PermissionDenied);
    }
    if retained.is_none() {
        let tx = sql(Transaction::new_unchecked(
            &store.connection,
            TransactionBehavior::Immediate,
        ))?;
        check(store, authority, ids)?;
        let (old, new) = fact.event(&tx, flow)?;
        if old {
            // No new proof/receipt is reconstructed from this readback.
            return Err(Error::Conflict);
        }
        let entry = crate::store::prepare_uncommitted(&tx, &new, None, None)?;
        let scope = Scope::install(&store.integration_cleanup, event_changes(&tx, &entry)?)?;
        crate::store::insert_prepared(&tx, &entry)?;
        crate::outbox::enqueue(&tx, &entry)?;
        sql(tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
            params![flow, entry.seq, entry.hash, entry.ts]))?;
        scope.verify(&tx)?;
        *retained = Some(ColdPlainClose {
            rows: scope.receipt()?,
            event: entry,
            committed: false,
        });
        // Positive pending already owns Store, native proof, locks and attempt.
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
    }
    let attempt = retained.as_ref().ok_or(Error::Busy)?;
    if attempt.committed {
        return Ok(());
    }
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
    let committed = reader.consistent_read(|reader| {
        check(reader, authority, ids)?;
        let (done, expected) = fact.event(&reader.connection, flow)?;
        if !done {
            super::detached::verify_unchanged(&reader.connection, &attempt.rows)?;
            if crate::store::find_event(&reader.connection, &attempt.event.event_id)?.is_some() {
                return Err(Error::Corrupt);
            }
            return Ok(false);
        }
        attempt.rows.verify(&reader.connection)?;
        let actual = crate::store::find_event(&reader.connection, &attempt.event.event_id)?
            .ok_or(Error::Busy)?;
        if !attempt.event.same_content(&expected)
            || event::encode(&actual)? != event::encode(&attempt.event)?
        {
            return Err(Error::Busy);
        }
        Ok(true)
    })?;
    if !committed {
        *retained = None;
        return Err(Error::Busy);
    }
    retained.as_mut().ok_or(Error::Busy)?.committed = true;
    Ok(())
}
