//! Owned Code exit proofs and exact attempts survive unknown commit/readback.
use super::family_lease::FamilyLease;
use super::*;
use crate::code::journal::ExitProof;
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

type Key = (PathBuf, String);
struct Attempt {
    rows: Receipt,
    events: Vec<Event>,
    known: bool,
}
pub(super) struct Batch {
    lease: Arc<FamilyLease>,
    context: Context,
    proofs: Vec<ExitProof<'static>>,
    nodes: Vec<String>,
    cursor: usize,
    attempt: Option<Attempt>,
    done: bool,
}
impl Batch {
    pub(super) fn discover(
        store: &Store,
        authority: &Arc<Authority>,
        lease: &Arc<FamilyLease>,
    ) -> Result<Self> {
        lease.check(store, authority)?;
        let pending = store.consistent_read(|store| {
            if authenticate(&store.connection, authority, lease.ids())? != "quiescing" {
                return Err(Error::Busy);
            }
            let mut pending = Vec::new();
            for (index, flow) in lease.ids().iter().enumerate() {
                crate::recovery::validate_snapshot(store, &store.flow(flow)?)?;
                for node in store.nodes(flow)? {
                    if !crate::code::journal::settled_receipt(store, &node.id)? {
                        pending.push((index, node.id));
                    }
                }
            }
            Ok(pending)
        })?;
        let proofs = pending
            .iter()
            .map(|(index, node)| {
                ExitProof::confirm_shared(store, node, lease.locks()[*index].clone())
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            lease: lease.clone(),
            context: store.integration_cleanup.clone(),
            proofs,
            nodes: pending.into_iter().map(|(_, node)| node).collect(),
            cursor: 0,
            attempt: None,
            done: false,
        })
    }
    pub(super) fn done(&self) -> bool {
        self.done
    }
    pub(super) fn advance(
        &mut self,
        store: &Store,
        authority: &Arc<Authority>,
        lease: &Arc<FamilyLease>,
    ) -> Result<()> {
        if !Arc::ptr_eq(&self.lease, lease)
            || !Arc::ptr_eq(&self.context.0, &store.integration_cleanup.0)
        {
            return Err(Error::PermissionDenied);
        }
        lease.check_resources(store, authority)?;
        if self.done {
            return Ok(());
        }
        while self.cursor < self.proofs.len() {
            if self.attempt.is_none() {
                write(
                    store,
                    authority,
                    lease,
                    &self.proofs[self.cursor],
                    &self.nodes[self.cursor],
                    &mut self.attempt,
                )?;
            }
            let attempt = self.attempt.as_mut().ok_or(Error::Busy)?;
            if !attempt.known {
                if reconcile(store, authority, lease, attempt)? {
                    attempt.known = true;
                } else {
                    self.attempt = None;
                    return Err(Error::Busy);
                }
            }
            self.cursor += 1;
            self.attempt = None;
        }
        self.proofs.clear();
        self.nodes.clear();
        self.done = true;
        Ok(())
    }
}
#[cfg(all(test, windows, feature = "test-hooks"))]
#[derive(Clone, Copy)]
pub(crate) enum TestFault {
    AbortBeforeCommit,
    LoseObservation,
    BlockConfirmation,
}
#[cfg(all(test, windows, feature = "test-hooks"))]
std::thread_local! {
    static FAULT:std::cell::Cell<Option<TestFault>>=const {std::cell::Cell::new(None)};
    static BLOCK:std::cell::Cell<bool>=const {std::cell::Cell::new(false)};
}
#[cfg(all(test, windows, feature = "test-hooks"))]
pub(crate) fn set_test_fault(fault: TestFault) {
    FAULT.with(|f| {
        assert!(f.get().is_none());
        f.set(Some(fault));
    });
}
fn write(
    store: &Store,
    authority: &Arc<Authority>,
    lease: &Arc<FamilyLease>,
    proof: &ExitProof<'static>,
    node: &str,
    retained: &mut Option<Attempt>,
) -> Result<()> {
    lease.check_resources(store, authority)?;
    let tx = sql(Transaction::new_unchecked(
        &store.connection,
        TransactionBehavior::Immediate,
    ))?;
    lease.check(store, authority)?;
    if authenticate(&tx, authority, lease.ids())? != "quiescing" {
        return Err(Error::Busy);
    }
    let plan = proof.plan(&tx)?;
    if plan.node().0 != node {
        return Err(Error::Corrupt);
    }
    let mut entries = Vec::new();
    for new in plan.events() {
        entries.push(crate::store::prepare_uncommitted(
            &tx,
            new,
            None,
            entries.last(),
        )?);
    }
    let scope = Scope::install(
        &store.integration_cleanup,
        code_changes(&tx, &plan, &entries)?,
    )?;
    for entry in &entries {
        crate::store::insert_prepared(&tx, entry)?;
    }
    plan.project(&tx, &entries)?;
    for entry in &entries {
        crate::outbox::enqueue(&tx, entry)?;
        sql(tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",params![entry.flow_instance_id,entry.seq,entry.hash,entry.ts]))?;
    }
    scope.verify(&tx)?;
    *retained = Some(Attempt {
        rows: scope.receipt()?,
        events: entries,
        known: false,
    });
    #[cfg(all(test, windows, feature = "test-hooks"))]
    let fault = FAULT.with(|f| f.take());
    #[cfg(all(test, windows, feature = "test-hooks"))]
    if matches!(fault, Some(TestFault::AbortBeforeCommit)) {
        return Err(Error::Storage);
    }
    crate::engine::fault_hook("code-episode-recover-precommit", node);
    let result = tx.commit();
    if result.is_ok() {
        retained.as_mut().ok_or(Error::Corrupt)?.known = true;
        crate::engine::fault_hook("code-episode-recover-postcommit", node);
    }
    #[cfg(all(test, windows, feature = "test-hooks"))]
    if result.is_ok()
        && matches!(
            fault,
            Some(TestFault::LoseObservation | TestFault::BlockConfirmation)
        )
    {
        retained.as_mut().ok_or(Error::Corrupt)?.known = false;
        if matches!(fault, Some(TestFault::BlockConfirmation)) {
            BLOCK.with(|b| b.set(true));
        }
    }
    Ok(())
}
fn reconcile(
    store: &Store,
    authority: &Arc<Authority>,
    lease: &Arc<FamilyLease>,
    attempt: &Attempt,
) -> Result<bool> {
    #[cfg(all(test, windows, feature = "test-hooks"))]
    if BLOCK.with(|b| b.replace(false)) {
        return Err(Error::Busy);
    }
    lease.check_resources(store, authority)?;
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
        if authenticate(&reader.connection, authority, lease.ids())? != "quiescing" {
            return Err(Error::Busy);
        }
        for flow in lease.ids() {
            crate::recovery::validate_snapshot(reader, &reader.flow(flow)?)?;
        }
        let events = attempt
            .events
            .iter()
            .map(|event| crate::store::find_event(&reader.connection, &event.event_id))
            .collect::<Result<Vec<_>>>()?;
        if events.iter().all(Option::is_none) {
            if attempt.known {
                return Err(Error::Corrupt);
            }
            super::detached::verify_unchanged(&reader.connection, &attempt.rows)?;
            return Ok(false);
        }
        attempt.rows.verify(&reader.connection)?;
        for (actual, expected) in events.iter().zip(&attempt.events) {
            if actual.as_ref().map(event::encode).transpose()?.as_ref()
                != Some(&event::encode(expected)?)
            {
                return Err(Error::Corrupt);
            }
        }
        Ok(true)
    })
}
struct Pending {
    authority: Arc<Authority>,
    lease: Arc<FamilyLease>,
    body: Mutex<Owned>,
}
struct Owned {
    store: Store,
    batch: Batch,
}
fn registry() -> &'static Mutex<BTreeMap<Key, Arc<Pending>>> {
    static VALUE: OnceLock<Mutex<BTreeMap<Key, Arc<Pending>>>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
}
fn key(store: &Store, authority: &Authority) -> Key {
    (
        store.database_path().to_owned(),
        authority.operation.clone(),
    )
}
fn find(store: &Store, authority: &Arc<Authority>) -> Result<Option<Arc<Pending>>> {
    let actual = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(&key(store, authority))
        .cloned();
    if actual
        .as_ref()
        .is_some_and(|actual| !Arc::ptr_eq(&actual.authority, authority))
    {
        return Err(Error::PermissionDenied);
    }
    Ok(actual)
}
pub(in crate::integration) fn retained_fence(
    path: &Path,
    authority: &Arc<Authority>,
) -> Result<bool> {
    let target = (
        path.canonicalize().map_err(|_| Error::Storage)?,
        authority.operation.clone(),
    );
    let pending = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(&target)
        .cloned();
    let Some(pending) = pending else {
        return Ok(false);
    };
    if !Arc::ptr_eq(&pending.authority, authority) {
        return Err(Error::PermissionDenied);
    }
    let body = pending.body.lock().map_err(|_| Error::Storage)?;
    pending.lease.check_resources(&body.store, authority)?;
    // Discovery authenticated durable Quiescing before any Code transaction.
    // Code's exact row domain cannot change that controller history. The same
    // actual operation/family locks have remained owned throughout the attempt.
    Ok(true)
}
pub(in crate::integration) fn resume_path(
    path: &Path,
    authority: &Arc<Authority>,
) -> Result<Option<Result<()>>> {
    let target = (
        path.canonicalize().map_err(|_| Error::Storage)?,
        authority.operation.clone(),
    );
    let pending = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(&target)
        .cloned();
    let Some(pending) = pending else {
        return Ok(None);
    };
    if !Arc::ptr_eq(&pending.authority, authority) {
        return Err(Error::PermissionDenied);
    }
    let mut body = pending.body.lock().map_err(|_| Error::Storage)?;
    let Owned { store, batch } = &mut *body;
    Ok(Some(batch.advance(store, authority, &pending.lease)))
}
pub(in crate::integration) fn recover(store: &mut Store, authority: &Arc<Authority>) -> Result<()> {
    if let Some(result) = resume_path(store.database_path(), authority)? {
        return result;
    }
    let lease = FamilyLease::acquire(store, authority)?;
    let original = Store::open_existing_integration(store.database_path())?;
    *original
        .integration_context
        .lock()
        .map_err(|_| Error::Storage)? = Some(authority.clone());
    let batch = Batch::discover(&original, authority, &lease)?;
    let pending = Arc::new(Pending {
        authority: authority.clone(),
        lease,
        body: Mutex::new(Owned {
            store: original,
            batch,
        }),
    });
    let target = key(store, authority);
    {
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if map.contains_key(&target) {
            return Err(Error::Busy);
        }
        map.insert(target, pending.clone());
    }
    let mut body = pending.body.lock().map_err(|_| Error::Storage)?;
    let Owned { store, batch } = &mut *body;
    batch.advance(store, authority, &pending.lease)
}
pub(super) fn ensure_confirmed(store: &Store, authority: &Authority) -> Result<()> {
    let pending = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(&key(store, authority))
        .cloned();
    if let Some(pending) = pending {
        if !std::ptr::eq(pending.authority.as_ref(), authority) {
            return Err(Error::PermissionDenied);
        }
        if !pending
            .body
            .lock()
            .map_err(|_| Error::Storage)?
            .batch
            .done()
        {
            return Err(Error::Busy);
        }
    }
    Ok(())
}
/// Called only after an independently typed final gate knows durable Detached.
/// Registry absence here is never a native or ledger closure proof.
pub(super) fn release_completed(store: &Store, authority: &Arc<Authority>) -> Result<()> {
    let Some(pending) = find(store, authority)? else {
        return Ok(());
    };
    let owner =
        crate::integration::controller_history::read(&store.connection, &authority.operation)?;
    if owner.epoch != authority.epoch
        || owner.session != authority.session
        || owner.phase != crate::integration::facade::ControllerPhase::Detached
    {
        return Err(Error::Busy);
    }
    {
        let body = pending.body.lock().map_err(|_| Error::Storage)?;
        if !body.batch.done() {
            return Err(Error::Busy);
        }
        pending.lease.check_resources(&body.store, authority)?;
    }
    let mut map = registry().lock().map_err(|_| Error::Storage)?;
    if map
        .get(&key(store, authority))
        .is_some_and(|actual| Arc::ptr_eq(actual, &pending))
    {
        map.remove(&key(store, authority));
    }
    Ok(())
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_code_retention_independent.rs"]
mod independent;

/// Read-only publication exclusion; never constructs Authority or a receipt.
#[cfg(any(windows, all(test, target_os = "linux")))]
pub(in crate::integration) fn unconfirmed(path: &Path, operation: &str) -> Result<bool> {
    let path = path.canonicalize().map_err(|_| Error::Storage)?;
    let pending = registry()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(&(path, operation.to_owned()))
        .cloned();
    let Some(pending) = pending else {
        return Ok(false);
    };
    Ok(!pending
        .body
        .lock()
        .map_err(|_| Error::Storage)?
        .batch
        .done())
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_plain_code_union_independent.rs"]
mod plain_code_independent;
