//! Exact cold Quiescing attempt with original connection and positive retention.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "integration",
    feature = "test-hooks"
))]
#[path = "../../../tests/support/m3_linux_l5_independent.rs"]
mod linux_l5_independent;
use super::*;
use std::{path::PathBuf, sync::OnceLock};
#[path = "cold_finalization.rs"]
mod finalization;

type Key = (PathBuf, String);
struct Attempt {
    rows: Receipt,
    event: Event,
    committed: bool,
}
struct Body {
    owner: ColdOwner,
    attempt: Option<Attempt>,
    confirmed: bool,
    finalization: Option<finalization::Progress>,
    code: Option<super::super::code_recovery::Batch>,
    #[cfg(any(windows, all(test, target_os = "linux")))]
    plain: Option<PlainBatch>,
}
#[cfg(any(windows, all(test, target_os = "linux")))]
struct PlainBatch {
    items: Vec<(String, String)>,
    cursor: usize,
}
pub(in crate::integration) struct Recovery {
    key: Key,
    body: Mutex<Body>,
}
fn registry() -> &'static Mutex<BTreeMap<Key, Arc<Recovery>>> {
    static VALUE: OnceLock<Mutex<BTreeMap<Key, Arc<Recovery>>>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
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

impl Recovery {
    #[cfg(any(windows, all(test, target_os = "linux")))]
    pub(in crate::integration) fn adopt_unadmitted(
        source: &mut Option<crate::integration::marked_owner::Unadmitted>,
    ) -> Result<Arc<Self>> {
        let (store, authority) = source.as_ref().ok_or(Error::Busy)?.resources()?;
        let key = (
            store
                .database_path()
                .canonicalize()
                .map_err(|_| Error::Storage)?,
            authority.operation.clone(),
        );
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if map.contains_key(&key) {
            return Err(Error::Busy);
        }
        let owner = ColdOwner::adopt_unadmitted(source)?;
        let recovery = Arc::new(Self {
            key: key.clone(),
            body: Mutex::new(Body {
                owner,
                attempt: None,
                confirmed: false,
                finalization: None,
                code: None,
                plain: None,
            }),
        });
        map.insert(key, recovery.clone());
        Ok(recovery)
    }
    #[cfg(any(windows, all(test, target_os = "linux")))]
    pub(in crate::integration::cleanup) fn adopt_attachment(
        handoff: &mut super::super::acquisition::Handoff<'_>,
    ) -> Result<Arc<Self>> {
        let resources = handoff.resources()?;
        let key = (
            resources
                .store
                .database_path()
                .canonicalize()
                .map_err(|_| Error::Storage)?,
            resources.authority.operation.clone(),
        );
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if map.contains_key(&key) {
            return Err(Error::Busy);
        }
        let owner = ColdOwner::adopt_attachment(handoff)?;
        let recovery = Arc::new(Self {
            key: key.clone(),
            body: Mutex::new(Body {
                owner,
                attempt: None,
                confirmed: false,
                finalization: None,
                code: None,
                plain: None,
            }),
        });
        // No fallible step remains after taking the original Store. This strong
        // registry entry owns it before the source releases its custody latch.
        map.insert(key, recovery.clone());
        Ok(recovery)
    }
    /// Private local cleanup only. A target is never a business credential.
    pub(in crate::integration) fn begin(
        path: &Path,
        installation: &str,
        operation: &str,
        epoch: u64,
    ) -> Result<Arc<Self>> {
        let key = (
            path.canonicalize().map_err(|_| Error::Storage)?,
            operation.into(),
        );
        let saved = registry()
            .lock()
            .map_err(|_| Error::Storage)?
            .get(&key)
            .cloned();
        if let Some(saved) = saved {
            {
                let body = saved.body.lock().map_err(|_| Error::Storage)?;
                if body.owner.identity.installation != installation
                    || body.owner.identity.epoch != epoch
                {
                    return Err(Error::Conflict);
                }
                body.owner.check_resources()?;
            }
            return Ok(saved);
        }
        let owner = ColdOwner::prepare(&key.0, installation, operation, epoch)?;
        Ok(Arc::new(Self {
            key,
            body: Mutex::new(Body {
                owner,
                attempt: None,
                confirmed: false,
                finalization: None,
                code: None,
                #[cfg(any(windows, all(test, target_os = "linux")))]
                plain: None,
            }),
        }))
    }

    fn retain(self: &Arc<Self>) -> Result<()> {
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if let Some(actual) = map.get(&self.key) {
            if !Arc::ptr_eq(actual, self) {
                return Err(Error::Busy);
            }
        } else {
            map.insert(self.key.clone(), self.clone());
        }
        Ok(())
    }
    fn forget(self: &Arc<Self>) -> Result<()> {
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if map
            .get(&self.key)
            .is_some_and(|actual| Arc::ptr_eq(actual, self))
        {
            map.remove(&self.key);
        }
        Ok(())
    }

    /// Fencing grants no native closure or Detached proof. Registry retention
    /// survives caller drop until the later full cold coordinator completes.
    pub(in crate::integration) fn fence(self: &Arc<Self>) -> Result<()> {
        let mut body = self.body.lock().map_err(|_| Error::Storage)?;
        body.owner.check_resources()?;
        if body.confirmed {
            return body.owner.check();
        }
        if body.attempt.is_none() {
            body.owner.check()?;
            self.retain()?;
            if body.owner.identity.phase == ControllerPhase::Quiescing {
                body.confirmed = true;
                return Ok(());
            }
            let Body { owner, attempt, .. } = &mut *body;
            if let Err(error) = write(owner, attempt) {
                // A pre-attempt failure incurs no new mutation; an attempted
                // transaction always retains its actual connection and rows.
                if attempt.is_none() {
                    self.forget()?;
                }
                return Err(error);
            }
        }
        let after = reconcile(&body.owner, body.attempt.as_ref().ok_or(Error::Busy)?)?;
        if let Some(identity) = after {
            body.attempt.as_mut().ok_or(Error::Busy)?.committed = true;
            body.owner.identity = identity;
            body.confirmed = true;
            Ok(())
        } else {
            // Proven unchanged is not permission to rewrite in this call.
            body.attempt = None;
            self.forget()?;
            Err(Error::Busy)
        }
    }
    pub(in crate::integration) fn recover_code(self: &Arc<Self>) -> Result<()> {
        let mut body = self.body.lock().map_err(|_| Error::Storage)?;
        body.owner.check_resources()?;
        if !body.confirmed || body.finalization.is_some() {
            return Err(Error::Transition);
        }
        #[cfg(any(windows, all(test, target_os = "linux")))]
        if body.plain.is_some() {
            return Err(Error::Busy);
        }
        self.retain()?;
        let lease = body.owner.lease.as_ref().ok_or(Error::Busy)?.clone();
        if body.code.is_none() {
            body.owner.check()?;
            body.code = Some(super::super::code_recovery::Batch::discover(
                &body.owner.store,
                &body.owner.authority,
                &lease,
            )?);
        }
        let Body { owner, code, .. } = &mut *body;
        code.as_mut()
            .ok_or(Error::Busy)?
            .advance(&owner.store, &owner.authority, &lease)?;
        if !code.as_ref().ok_or(Error::Busy)?.done() {
            return Err(Error::Busy);
        }
        let next = owner.store.consistent_read(|s| {
            inspect(
                s,
                &owner.identity.installation,
                &owner.identity.operation,
                owner.identity.epoch,
            )
        })?;
        if next.principal != owner.identity.principal
            || next.session != owner.identity.session
            || next.flow != owner.identity.flow
            || next.phase != ControllerPhase::Quiescing
            || next.ids() != owner.identity.ids()
        {
            return Err(Error::Corrupt);
        }
        owner.identity = next;
        *code = None;
        Ok(())
    }
    #[cfg(any(windows, all(test, target_os = "linux")))]
    pub(in crate::integration) fn recover_plain(self: &Arc<Self>) -> Result<()> {
        let mut body = self.body.lock().map_err(|_| Error::Storage)?;
        body.owner.check_resources()?;
        if !body.confirmed || body.code.is_some() || body.finalization.is_some() {
            return Err(Error::Transition);
        }
        let lease = body.owner.lease.as_ref().ok_or(Error::Busy)?.clone();
        self.retain()?;
        if body.plain.is_none() {
            body.owner.check()?;
            let items = body.owner.store.consistent_read(|store| {
                super::super::native_flows_with_lease(store, &body.owner.authority, &lease)?;
                let mut items = Vec::new();
                for flow in lease.ids() {
                    for record in store.agent_launches(flow)? {
                        if !record.closed && record.purpose.is_some() {
                            items.push((flow.clone(), record.nonce));
                        }
                    }
                }
                Ok(items)
            })?;
            body.plain = Some(PlainBatch { items, cursor: 0 });
        }
        let Body { owner, plain, .. } = &mut *body;
        // Positive retained Close attempts have priority over projected Closed.
        crate::agent_process::plain_custody::resume_cold_records(
            &mut owner.store,
            &owner.authority,
        )?;
        let batch = plain.as_mut().ok_or(Error::Busy)?;
        while batch.cursor < batch.items.len() {
            let (flow, nonce) = &batch.items[batch.cursor];
            crate::agent_process::plain_custody::retire_cold_record_with_lease(
                &mut owner.store,
                &owner.authority,
                flow,
                nonce,
                &lease,
            )?;
            batch.cursor += 1;
        }
        crate::agent_process::plain_custody::ensure_cold_records_confirmed(
            &owner.store,
            &owner.authority,
        )?;
        let next = owner.store.consistent_read(|s| {
            inspect(
                s,
                &owner.identity.installation,
                &owner.identity.operation,
                owner.identity.epoch,
            )
        })?;
        if next.principal != owner.identity.principal
            || next.session != owner.identity.session
            || next.flow != owner.identity.flow
            || next.phase != ControllerPhase::Quiescing
            || next.ids() != owner.identity.ids()
        {
            return Err(Error::Corrupt);
        }
        owner.identity = next;
        *plain = None;
        Ok(())
    }
}

fn expected_after(owner: &ColdOwner, entry: &Event) -> Result<Identity> {
    let mut after = owner.identity.clone();
    if after.phase != ControllerPhase::Active || entry.flow_instance_id != after.flow {
        return Err(Error::Corrupt);
    }
    let tip = after
        .tips
        .iter_mut()
        .find(|(id, _, _)| id == &after.flow)
        .ok_or(Error::Corrupt)?;
    if entry.seq <= tip.1 {
        return Err(Error::Corrupt);
    }
    tip.1 = entry.seq;
    tip.2 = entry.hash.clone();
    after.phase = ControllerPhase::Quiescing;
    Ok(after)
}
fn write(owner: &ColdOwner, retained: &mut Option<Attempt>) -> Result<()> {
    owner.check_resources()?;
    let store = &owner.store;
    let tx = sql(Transaction::new_unchecked(
        &store.connection,
        TransactionBehavior::Immediate,
    ))?;
    owner.check()?;
    if owner.identity.phase != ControllerPhase::Active {
        return Err(Error::Transition);
    }
    let authority = &owner.authority;
    let entry = crate::store::prepare_uncommitted(&tx, &fence_event(authority), None, None)?;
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
    let count = sql(tx.execute("UPDATE integration_controllers SET phase='quiescing' WHERE operation_id=?1 AND principal_id=?2 AND session_id=?3 AND epoch=?4 AND phase='active'",
        params![authority.operation,authority.principal,authority.session,authority.epoch as i64]))?;
    if count != 1 {
        return Err(Error::Conflict);
    }
    crate::outbox::enqueue(&tx, &entry)?;
    sql(tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![authority.flow, entry.seq, entry.hash, entry.ts],
    ))?;
    scope.verify(&tx)?;
    if inspect(
        store,
        &authority.installation,
        &authority.operation,
        authority.epoch,
    )? != expected_after(owner, &entry)?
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
    // The registry already retains this exact owner, Store, locks and attempt.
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
fn reconcile(owner: &ColdOwner, attempt: &Attempt) -> Result<Option<Identity>> {
    #[cfg(all(test, feature = "test-hooks"))]
    if BLOCK.with(|f| f.replace(false)) {
        return Err(Error::Busy);
    }
    owner.check_resources()?;
    if !owner.store.connection.is_autocommit()
        || owner
            .store
            .integration_cleanup
            .0
            .lock()
            .map_err(|_| Error::Storage)?
            .is_some()
    {
        return Err(Error::Busy);
    }
    let reader = Store::open_read_only(owner.store.database_path())?;
    reader.consistent_read(|reader| {
        let actual = inspect(
            reader,
            &owner.identity.installation,
            &owner.identity.operation,
            owner.identity.epoch,
        )?;
        if actual == owner.identity {
            if attempt.committed {
                return Err(Error::Corrupt);
            }
            super::super::detached::verify_unchanged(&reader.connection, &attempt.rows)?;
            if crate::store::find_event(&reader.connection, &attempt.event.event_id)?.is_some() {
                return Err(Error::Corrupt);
            }
            return Ok(None);
        }
        let expected = expected_after(owner, &attempt.event)?;
        if actual != expected {
            return Err(Error::Corrupt);
        }
        attempt.rows.verify(&reader.connection)?;
        let event = crate::store::find_event(&reader.connection, &attempt.event.event_id)?
            .ok_or(Error::Busy)?;
        if event::encode(&event)? != event::encode(&attempt.event)? {
            return Err(Error::Corrupt);
        }
        Ok(Some(actual))
    })
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_cold_fencing_independent.rs"]
mod independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_plain_lease_independent.rs"]
mod plain_independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_plain_cold_engine_independent.rs"]
mod cold_engine_independent;

#[cfg(all(
    test,
    target_os = "linux",
    feature = "integration",
    feature = "test-hooks"
))]
#[path = "../../../tests/support/m3_linux_native_epoch_g2_independent.rs"]
mod linux_l6_g2_independent;
