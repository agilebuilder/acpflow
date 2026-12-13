//! Incurred same-process detach ownership. Registry entries retain actual work
//! and locks; their absence is never native closure or mutation authority.
use super::family_lease::FamilyLease;
use super::*;
use crate::integration::control::StoppedDriver;
use crate::store;
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};
#[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
#[derive(Clone, Copy)]
pub(crate) enum CommitFault {
    AbortBeforeCommit,
    LoseObservation,
    BlockConfirmation,
}
#[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
std::thread_local! {
    static COMMIT_FAULT: std::cell::RefCell<Option<(Option<String>, CommitFault)>> = const { std::cell::RefCell::new(None) };
    static BLOCK_CONFIRM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
pub(crate) fn commit_fault(fault: CommitFault) {
    COMMIT_FAULT.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some((None, fault));
    });
}
#[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
pub(crate) fn commit_fault_for(operation: &str, fault: CommitFault) {
    COMMIT_FAULT.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some((Some(operation.into()), fault));
    });
}

type Key = (PathBuf, String);
struct Pending {
    authority: Arc<Authority>,
    engine: Arc<crate::engine::Engine>,
    path: PathBuf,
    body: Mutex<Body>,
}
#[derive(Default)]
struct Body {
    proof: Option<StoppedDriver>,
    store: Option<Store>,
    ids: Vec<String>,
    lease: Option<Arc<FamilyLease>>,
    receipt: Option<FinalReceipt>,
}
pub(super) struct FinalReceipt {
    rows: Receipt,
    events: Vec<Event>,
    pub(super) known_commit: bool,
}
fn registry() -> &'static Mutex<BTreeMap<Key, Arc<Pending>>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<Key, Arc<Pending>>>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}
fn key(authority: &Authority, path: &Path) -> Key {
    (path.to_owned(), authority.operation.clone())
}
fn find(authority: &Arc<Authority>, path: &Path) -> Result<Option<Arc<Pending>>> {
    let map = registry().lock().map_err(|_| Error::Storage)?;
    let Some(pending) = map.get(&key(authority, path)) else {
        return Ok(None);
    };
    if !Arc::ptr_eq(&pending.authority, authority) {
        return Err(Error::PermissionDenied);
    }
    Ok(Some(pending.clone()))
}
/// Retain the real owner before any fallible stop/await. This grants no writer.
pub(in crate::integration) fn retain_detach_owner(
    authority: Arc<Authority>,
    engine: Arc<crate::engine::Engine>,
    path: &Path,
) -> Result<()> {
    engine.check_integration_owner(&authority, path)?;
    let lock = authority.lock.lock().map_err(|_| Error::Storage)?;
    if !lock
        .as_ref()
        .is_some_and(|lock| lock.proves(path, &authority.operation))
    {
        return Err(Error::Busy);
    }
    let mut map = registry().lock().map_err(|_| Error::Storage)?;
    if let Some(old) = map.get(&key(&authority, path)) {
        if !Arc::ptr_eq(&old.authority, &authority) || !Arc::ptr_eq(&old.engine, &engine) {
            return Err(Error::PermissionDenied);
        }
        return Ok(());
    }
    map.insert(
        key(&authority, path),
        Arc::new(Pending {
            authority: authority.clone(),
            engine,
            path: path.to_owned(),
            body: Mutex::default(),
        }),
    );
    Ok(())
}
pub(in crate::integration) fn resume_stopped_driver(
    authority: &Arc<Authority>,
    path: &Path,
) -> Result<Option<Result<()>>> {
    let Some(pending) = find(authority, path)? else {
        return Ok(None);
    };
    let ready = pending
        .body
        .lock()
        .map_err(|_| Error::Storage)?
        .proof
        .is_some();
    if !ready {
        return Ok(None);
    }
    Ok(Some(finish(&pending)))
}
pub(in crate::integration) fn finish_stopped_driver(proof: StoppedDriver) -> Result<()> {
    proof.check()?;
    let pending = find(proof.authority(), proof.path())?.ok_or(Error::Busy)?;
    {
        let mut body = pending.body.lock().map_err(|_| Error::Storage)?;
        if body.proof.is_none() {
            body.proof = Some(proof);
        }
    }
    finish(&pending)
}
pub(super) fn closed_snapshot(store: &Store, authority: &Authority, ids: &[String]) -> Result<()> {
    super::code_recovery::ensure_confirmed(store, authority)?;
    #[cfg(any(windows, target_os = "linux"))]
    crate::agent_process::plain_custody::ensure_cold_records_confirmed(store, authority)?;
    store.verify_chain()?;
    if authenticate(&store.connection, authority, ids)? != "quiescing" {
        return Err(Error::Busy);
    }
    let owner =
        crate::integration::controller_history::read(&store.connection, &authority.operation)?;
    if owner.epoch != authority.epoch
        || owner.session != authority.session
        || owner.phase != crate::integration::facade::ControllerPhase::Quiescing
    {
        return Err(Error::PermissionDenied);
    }
    for id in ids {
        let flow = store.flow(id)?;
        crate::recovery::validate_snapshot(store, &flow)?;
        for node in &flow.definition.definition.nodes {
            if let crate::definition::Node::Agent(agent) = node {
                if agent.secrets.is_empty() && flow.definition.plain_agent_custody.is_none() {
                    return Err(Error::PermissionDenied);
                }
                #[cfg(not(any(windows, target_os = "linux")))]
                return Err(Error::Configuration);
            }
        }
        if store
            .agent_launches(id)?
            .iter()
            .any(|record| !record.closed)
        {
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
fn pin_changes(connection: &Connection, flow: &str) -> Result<Vec<Change>> {
    let mut statement = sql(connection
        .prepare("SELECT revision FROM secret_pins WHERE flow_instance_id=?1 ORDER BY revision"))?;
    let revisions = sql(statement.query_map([flow], |row| row.get::<_, String>(0)))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Corrupt)?;
    let mut changes = Vec::new();
    for revision in revisions {
        let names = columns(connection, "secret_pins")?;
        let old = sql(connection.query_row(
            "SELECT * FROM secret_pins WHERE flow_instance_id=?1 AND revision=?2",
            params![flow, revision],
            |row| {
                (0..names.len())
                    .map(|i| row.get_ref(i).map(Cell::read))
                    .collect::<rusqlite::Result<Vec<_>>>()
            },
        ))?;
        let mut change = Change {
            table: "secret_pins",
            columns: names,
            old: Some(old.clone()),
            new: Some(old),
        };
        set(&mut change, "released", Cell::Integer(1))?;
        changes.push(change);
    }
    Ok(changes)
}
// Callers must hold a real same-process stop or distinct complete cold proof.
pub(super) fn prepare(
    store: &Store,
    authority: &Authority,
    ids: &[String],
    retained: &mut Option<FinalReceipt>,
) -> Result<()> {
    let tx = sql(Transaction::new_unchecked(
        &store.connection,
        TransactionBehavior::Immediate,
    ))?;
    closed_snapshot(store, authority, ids)?;
    let root = store::get_flow(&tx, &authority.flow)?;
    let mut entries = Vec::new();
    let mut pins = Vec::new();
    for id in ids {
        if let Some(new) = crate::vault::cleanup_release(&tx, id)? {
            entries.push(crate::store::prepare_uncommitted(
                &tx,
                &new,
                Some(&[]),
                entries.last(),
            )?);
            pins.push(id.clone());
        }
    }
    let new = NewEvent {
        event_id: format!("{}:controller-closed:{}", authority.flow, authority.epoch),
        flow_instance_id: authority.flow.clone(),
        node_instance_id: None,
        kind: "IntegrationDriverDetached".into(),
        payload: serde_json::json!({"version":1,"operation_id":authority.operation,"controller_epoch":authority.epoch,
            "reason":if root.status.terminal() {"terminal_shutdown"} else {"detach_driver"}}),
    };
    entries.push(crate::store::prepare_uncommitted(
        &tx,
        &new,
        None,
        entries.last(),
    )?);
    commit_entries(store, authority, ids, tx, entries, pins, retained)
}

#[allow(clippy::too_many_arguments)]
fn commit_entries(
    store: &Store,
    authority: &Authority,
    ids: &[String],
    tx: Transaction<'_>,
    entries: Vec<Event>,
    pins: Vec<String>,
    retained: &mut Option<FinalReceipt>,
) -> Result<()> {
    let mut changes = Vec::new();
    let mut anchors = BTreeMap::<String, Vec<Cell>>::new();
    for entry in &entries {
        let mut part = event_changes(&tx, entry)?;
        let anchor = part.last_mut().ok_or(Error::Corrupt)?;
        if let Some(previous) = anchors.get(&entry.flow_instance_id) {
            anchor.old = Some(previous.clone());
        }
        anchors.insert(
            entry.flow_instance_id.clone(),
            anchor.new.clone().ok_or(Error::Corrupt)?,
        );
        changes.extend(part);
    }
    for id in &pins {
        changes.extend(pin_changes(&tx, id)?);
    }
    let mut controller = existing(
        &tx,
        "integration_controllers",
        "operation_id",
        &authority.operation,
    )?;
    set(&mut controller, "phase", Cell::text("detached"))?;
    changes.push(controller);
    let scope = Scope::install(&store.integration_cleanup, changes)?;
    for entry in &entries {
        crate::store::insert_prepared(&tx, entry)?;
        if entry.kind == "SecretPinsReleased" {
            sql(tx.execute(
                "UPDATE secret_pins SET released=1 WHERE flow_instance_id=?1",
                [&entry.flow_instance_id],
            ))?;
        }
        crate::outbox::enqueue(&tx, entry)?;
        sql(tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
            params![entry.flow_instance_id,entry.seq,entry.hash,entry.ts]))?;
    }
    sql(tx.execute(
        "UPDATE integration_controllers SET phase='detached' WHERE operation_id=?1",
        [&authority.operation],
    ))?;
    scope.verify(&tx)?;
    let current = crate::integration::controller_history::read(&tx, &authority.operation)?;
    if current.phase != crate::integration::facade::ControllerPhase::Detached
        || current.epoch != authority.epoch
        || current.session != authority.session
    {
        return Err(Error::Corrupt);
    }
    for id in ids {
        crate::vault::bindings::verify(&tx, &store::get_flow(&tx, id)?)?;
    }
    *retained = Some(FinalReceipt {
        rows: scope.receipt()?,
        events: entries,
        known_commit: false,
    });
    #[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
    let fault = COMMIT_FAULT.with(|slot| {
        let mut pending = slot.borrow_mut();
        if pending
            .as_ref()
            .is_some_and(|(target, _)| target.as_ref().is_none_or(|id| id == &authority.operation))
        {
            pending.take().map(|(_, fault)| fault)
        } else {
            None
        }
    });
    #[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
    if matches!(fault, Some(CommitFault::AbortBeforeCommit)) {
        return Err(Error::Storage);
    }
    // The registry already owns this original connection, proof and exact
    // receipt. Neither an error nor unwind releases the operation lock.
    let committed = tx.commit();
    if committed.is_ok() {
        retained.as_mut().ok_or(Error::Corrupt)?.known_commit = true;
    }
    #[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
    if committed.is_ok()
        && matches!(
            fault,
            Some(CommitFault::LoseObservation | CommitFault::BlockConfirmation)
        )
    {
        retained.as_mut().ok_or(Error::Corrupt)?.known_commit = false;
        if matches!(fault, Some(CommitFault::BlockConfirmation)) {
            BLOCK_CONFIRM.with(|slot| slot.set(true));
        }
    }
    if committed.is_err() && !store.connection.is_autocommit() {
        return Err(Error::Busy);
    }
    Ok(())
}

/// A different live issuer; it does not weaken closed_snapshot or accept a
/// record/Boolean as a NoCode/native/joined-family completion proof.
#[cfg(target_os = "linux")]
pub(super) fn prepare_unadmitted(
    store: &Store,
    proof: &super::authorized_detach::quiescing::UnadmittedFamilyComplete,
    retained: &mut Option<FinalReceipt>,
) -> Result<()> {
    proof.lease().check_resources(store, proof.authority())?;
    let tx = sql(Transaction::new_unchecked(
        &store.connection,
        TransactionBehavior::Immediate,
    ))?;
    let marker = proof.marker(store)?;
    let marker = crate::store::prepare_uncommitted(&tx, &marker, None, None)?;
    let authority = proof.authority();
    let detached = NewEvent {
        event_id: format!("{}:controller-closed:1", authority.flow),
        flow_instance_id: authority.flow.clone(),
        node_instance_id: None,
        kind: "IntegrationDriverDetached".into(),
        payload: serde_json::json!({"version":1,"operation_id":authority.operation,"controller_epoch":1,"reason":"detach_driver"}),
    };
    let detached = crate::store::prepare_uncommitted(&tx, &detached, None, Some(&marker))?;
    commit_entries(
        store,
        authority,
        proof.lease().ids(),
        tx,
        vec![marker, detached],
        Vec::new(),
        retained,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn confirm_unadmitted(
    store: &Store,
    proof: &super::authorized_detach::quiescing::UnadmittedFamilyComplete,
    receipt: &FinalReceipt,
) -> Result<Confirmation> {
    proof.lease().check_resources(store, proof.authority())?;
    #[cfg(all(test, feature = "test-hooks"))]
    if BLOCK_CONFIRM.with(|slot| slot.replace(false)) {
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
    // Only this view is new. The actual original writer, exact Q/D receipts,
    // scope and physical locks remain retained by the source throughout.
    let reader = Store::open_read_only(store.database_path())?;
    reader.consistent_read(|reader| {
        let prefix = proof.validate(reader, proof.authority())?;
        let owner = crate::integration::controller_history::read(
            &reader.connection,
            &proof.authority().operation,
        )?;
        if owner.epoch != 1 || owner.session != proof.authority().session {
            return Err(Error::Corrupt);
        }
        match prefix.stage {
            crate::integration::family_unadmitted_history::Stage::Quiescing => {
                if owner.phase != crate::integration::facade::ControllerPhase::Quiescing {
                    return Err(Error::Corrupt);
                }
                verify_unchanged(&reader.connection, &receipt.rows)?;
                for event in &receipt.events {
                    if crate::store::find_event(&reader.connection, &event.event_id)?.is_some() {
                        return Err(Error::Corrupt);
                    }
                }
                Ok(Confirmation::Unchanged)
            }
            crate::integration::family_unadmitted_history::Stage::Detached => {
                if owner.phase != crate::integration::facade::ControllerPhase::Detached {
                    return Err(Error::Corrupt);
                }
                receipt.rows.verify(&reader.connection)?;
                for expected in &receipt.events {
                    let actual = crate::store::find_event(&reader.connection, &expected.event_id)?
                        .ok_or(Error::Busy)?;
                    if event::encode(&actual)? != event::encode(expected)? {
                        return Err(Error::Corrupt);
                    }
                }
                Ok(Confirmation::Committed)
            }
            _ => Err(Error::Corrupt),
        }
    })
}

pub(super) enum Confirmation {
    Committed,
    Unchanged,
}
pub(super) fn verify_unchanged(connection: &Connection, receipt: &Receipt) -> Result<()> {
    let reversed = receipt
        .0
        .iter()
        .rev()
        .map(|change| Change {
            table: change.table,
            columns: change.columns.clone(),
            old: change.new.clone(),
            new: change.old.clone(),
        })
        .collect::<Vec<_>>();
    verify_rows(connection, &reversed)
}
pub(super) fn confirm(
    store: &Store,
    authority: &Authority,
    ids: &[String],
    receipt: &FinalReceipt,
) -> Result<Confirmation> {
    #[cfg(all(test, any(windows, target_os = "linux"), feature = "test-hooks"))]
    if BLOCK_CONFIRM.with(|slot| slot.replace(false)) {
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
    let confirmed = Store::open_read_only(store.database_path())?;
    confirmed.consistent_read(|store| {
        let phase = authenticate(&store.connection, authority, ids)?;
        if phase == "quiescing" {
            verify_unchanged(&store.connection, &receipt.rows)?;
            closed_snapshot(store, authority, ids)?;
            return Ok(Confirmation::Unchanged);
        }
        if phase != "detached" {
            return Err(Error::Busy);
        }
        receipt.rows.verify(&store.connection)?;
        for expected in &receipt.events {
            let actual = crate::store::find_event(&store.connection, &expected.event_id)?
                .ok_or(Error::Busy)?;
            if event::encode(&actual)? != event::encode(expected)? {
                return Err(Error::Busy);
            }
        }
        let current =
            crate::integration::controller_history::read(&store.connection, &authority.operation)?;
        if current.epoch != authority.epoch
            || current.session != authority.session
            || current.phase != crate::integration::facade::ControllerPhase::Detached
        {
            return Err(Error::Busy);
        }
        Ok(Confirmation::Committed)
    })
}

fn finish(pending: &Arc<Pending>) -> Result<()> {
    let mut body = pending.body.lock().map_err(|_| Error::Storage)?;
    body.proof.as_ref().ok_or(Error::Busy)?.check()?;
    {
        let operation = pending.authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation
            .as_ref()
            .is_some_and(|lock| lock.proves(&pending.path, &pending.authority.operation))
        {
            return Err(Error::Busy);
        }
    }
    if body.store.is_none() {
        let store = Store::open_existing_integration(&pending.path)?;
        *store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)? = Some(pending.authority.clone());
        body.ids = family(&store.connection, &pending.authority.flow)?;
        body.store = Some(store);
    }
    if body.lease.is_none() {
        let lease =
            FamilyLease::acquire(body.store.as_ref().ok_or(Error::Busy)?, &pending.authority)?;
        if lease.ids() != body.ids {
            return Err(Error::Busy);
        }
        body.lease = Some(lease);
    }
    body.lease
        .as_ref()
        .ok_or(Error::Busy)?
        .check_resources(body.store.as_ref().ok_or(Error::Busy)?, &pending.authority)?;
    if body.receipt.is_none() {
        let Body {
            store,
            ids,
            receipt,
            ..
        } = &mut *body;
        prepare(
            store.as_ref().ok_or(Error::Busy)?,
            &pending.authority,
            ids,
            receipt,
        )?;
    }
    if !body.receipt.as_ref().ok_or(Error::Busy)?.known_commit {
        let confirmed = confirm(
            body.store.as_ref().ok_or(Error::Busy)?,
            &pending.authority,
            &body.ids,
            body.receipt.as_ref().ok_or(Error::Busy)?,
        )?;
        match confirmed {
            Confirmation::Committed => {
                body.receipt.as_mut().ok_or(Error::Busy)?.known_commit = true
            }
            Confirmation::Unchanged => {
                // No automatic second write. An explicit owner retry may now
                // rederive an exact plan, retaining this same stopped work.
                body.receipt = None;
                return Err(Error::Busy);
            }
        }
    }
    // No pending Code proof/receipt may be crossed by final Detached.
    super::code_recovery::release_completed(
        body.store.as_ref().ok_or(Error::Busy)?,
        &pending.authority,
    )?;
    body.lease.as_ref().ok_or(Error::Busy)?.forget()?;
    // Take the authority mutex only for the final release, never while locking
    // a retained Code batch or the shared-lease registry.
    let mut operation = pending.authority.lock.lock().map_err(|_| Error::Storage)?;
    if !operation
        .as_ref()
        .is_some_and(|lock| lock.proves(&pending.path, &pending.authority.operation))
    {
        return Err(Error::Busy);
    }
    operation.take();
    body.lease = None;
    drop(body);
    let mut map = registry().lock().map_err(|_| Error::Storage)?;
    let k = key(&pending.authority, &pending.path);
    if map
        .get(&k)
        .is_some_and(|actual| Arc::ptr_eq(actual, pending))
    {
        map.remove(&k);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rollback_receipt_distinguishes_initial_partial_and_committed_rows() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE anchor(id TEXT PRIMARY KEY,n INTEGER); INSERT INTO anchor VALUES('root',0); CREATE TABLE final_event(id TEXT PRIMARY KEY);").unwrap();
        let anchor = |before, after| Change {
            table: "anchor",
            columns: vec!["id".into(), "n".into()],
            old: Some(vec![Cell::text("root"), Cell::Integer(before)]),
            new: Some(vec![Cell::text("root"), Cell::Integer(after)]),
        };
        let receipt = Receipt(vec![
            anchor(0, 1),
            anchor(1, 2),
            Change {
                table: "final_event",
                columns: vec!["id".into()],
                old: None,
                new: Some(vec![Cell::text("done")]),
            },
        ]);
        verify_unchanged(&db, &receipt).unwrap();
        assert!(receipt.verify(&db).is_err());
        db.execute("UPDATE anchor SET n=1", []).unwrap();
        assert!(verify_unchanged(&db, &receipt).is_err());
        assert!(receipt.verify(&db).is_err());
        db.execute_batch("UPDATE anchor SET n=2; INSERT INTO final_event VALUES('done');")
            .unwrap();
        receipt.verify(&db).unwrap();
        assert!(verify_unchanged(&db, &receipt).is_err());
    }
}
