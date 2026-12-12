//! Cold Plain cleanup remains a different purpose from the Secret protocol.
//! Parent death, continuous credential vacancy and exact native emptiness are
//! conjunctive. A missing registry/Scope never constructs any proof.
use super::*;
use crate::integration::cleanup::family_lease::FamilyLease;
use crate::{agent_process::journal::LaunchRecord, store::Store};
use std::path::Path;

fn origin(record: &LaunchRecord) -> Result<LaunchOrigin> {
    let origin = LaunchOrigin(record.origin().clone());
    plain_protocol::PlainPrepare::new(&origin)?.validate()?;
    let binding = record.purpose.as_ref().ok_or(Error::Corrupt)?;
    if origin.0.purpose.as_ref() != Some(binding)
        || record.nonce != origin.0.nonce
        || record.birth_node_id != binding.physical_node_id
        || record.birth_attempt != binding.attempt
    {
        return Err(Error::Corrupt);
    }
    if let Some(ready) = &record.ready {
        let ready = ready.plain()?;
        ready.validate()?;
        if ready.purpose != *binding || ready.nonce != record.nonce {
            return Err(Error::Corrupt);
        }
    }
    Ok(origin)
}

pub(crate) fn dead_plain_callback_origin(record: &LaunchRecord) -> Result<Arc<LaunchOrigin>> {
    let origin = origin(record)?;
    if !platform::plain_parent_exited(&origin)? {
        return Err(Error::Busy);
    }
    Ok(Arc::new(origin))
}

impl PlainCleanupReceipt {
    pub(crate) fn confirm_cold(database: &Path, record: &LaunchRecord) -> Result<Self> {
        let origin = origin(record)?;
        // Even an empty credential and empty cgroup cannot prove that a live
        // old creator has finished its callbacks or cannot spawn its helper.
        let drained = Drained::plain_parent_exited(record)?;
        let _ = database;
        let path = &origin
            .0
            .linux
            .as_ref()
            .ok_or(Error::Corrupt)?
            .credential_path;
        let vacancy = credential::vacant_path(Path::new(path), &origin.0.credential)?;
        if credential::identity(&vacancy.file)? != origin.0.credential {
            return Err(Error::Corrupt);
        }
        let ready = record
            .ready
            .as_ref()
            .map(plain_protocol::StoredReady::plain)
            .transpose()?
            .cloned();
        let cell = Arc::new(platform::plain_recorded_cell(&origin)?);
        if !cell.empty()? || !platform::confirm_plain_exit(&origin, ready.as_ref())? {
            return Err(Error::Busy);
        }
        Ok(Self {
            cell,
            origin: origin.0,
            ready,
            _vacancy: vacancy,
            _drained: drained,
        })
    }
}

// A successful exclusive proof survives any failed/unknown Close. Retaining
// this old owner also retains its actual operation lock. It cannot launch work.
struct Pending {
    authority: Arc<Authority>,
    flow: String,
    body: Mutex<Body>,
}
struct Body {
    store: Store,
    proof: Option<PlainCleanupReceipt>,
    ids: Vec<String>,
    lease: Arc<FamilyLease>,
    attempt: Option<crate::integration::cleanup::ColdPlainClose>,
}
type Key = (PathBuf, String);
fn pending() -> &'static Mutex<BTreeMap<Key, Arc<Pending>>> {
    static VALUE: OnceLock<Mutex<BTreeMap<Key, Arc<Pending>>>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
}

pub(crate) fn retire_cold_record(
    store: &mut Store,
    authority: &Arc<Authority>,
    flow: &str,
    nonce: &str,
) -> Result<()> {
    let key = (store.database_path().to_owned(), nonce.to_owned());
    let saved = pending()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(&key)
        .cloned();
    if let Some(owner) = saved {
        if !Arc::ptr_eq(&owner.authority, authority) || owner.flow != flow {
            return Err(Error::PermissionDenied);
        }
        owner
            .body
            .lock()
            .map_err(|_| Error::Storage)?
            .lease
            .check_resources(store, authority)?;
        return advance(&key, &owner);
    }
    let lease = FamilyLease::acquire(store, authority)?;
    retire_cold_record_with_lease(store, authority, flow, nonce, &lease)
}

/// Only a genuine shared family lease may bypass reacquisition of its own locks.
pub(crate) fn retire_cold_record_with_lease(
    store: &mut Store,
    authority: &Arc<Authority>,
    flow: &str,
    nonce: &str,
    lease: &Arc<FamilyLease>,
) -> Result<()> {
    lease.check_resources(store, authority)?;
    let key = (store.database_path().to_owned(), nonce.to_owned());
    let saved = pending()
        .lock()
        .map_err(|_| Error::Storage)?
        .get(&key)
        .cloned();
    if let Some(owner) = saved {
        if !Arc::ptr_eq(&owner.authority, authority) || owner.flow != flow {
            return Err(Error::PermissionDenied);
        }
        if !Arc::ptr_eq(&owner.body.lock().map_err(|_| Error::Storage)?.lease, lease) {
            return Err(Error::PermissionDenied);
        }
        return advance(&key, &owner);
    }
    if authority.live.load(Ordering::Acquire)
        || !store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .is_some_and(|actual| Arc::ptr_eq(actual, authority))
    {
        return Err(Error::PermissionDenied);
    }
    {
        let held = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !held
            .as_ref()
            .is_some_and(|lock| lock.proves(store.database_path(), &authority.operation))
        {
            return Err(Error::Busy);
        }
    }
    // Replay authenticates the original full-purpose journal and frozen binding.
    // No caller can substitute a wire LaunchRecord for the stored responsibility.
    store.verify_chain()?;
    let record = store
        .agent_launches(flow)?
        .into_iter()
        .find(|record| record.nonce == nonce)
        .ok_or(Error::Corrupt)?;
    let binding = record.purpose.as_ref().ok_or(Error::Corrupt)?;
    if binding.operation_id != authority.operation
        || binding.root_flow_id != authority.flow
        || binding.controller_epoch != authority.epoch
        || binding.birth_flow_id != flow
    {
        return Err(Error::PermissionDenied);
    }
    let key = (
        store
            .database_path()
            .canonicalize()
            .map_err(|_| Error::Storage)?,
        nonce.into(),
    );
    let owner = {
        let mut map = pending().lock().map_err(|_| Error::Storage)?;
        if let Some(owner) = map.get(&key) {
            if !Arc::ptr_eq(&owner.authority, authority) {
                return Err(Error::PermissionDenied);
            }
            owner.clone()
        } else {
            if record.closed {
                // Already durable Closed is not a freshly constructed receipt.
                return Ok(());
            }
            let ids =
                crate::integration::cleanup::native_flows_with_lease(store, authority, lease)?;
            let receipt = PlainCleanupReceipt::confirm_cold(store.database_path(), &record)?;
            let original = Store::open_existing_integration(store.database_path())?;
            *original
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)? = Some(authority.clone());
            let owner = Arc::new(Pending {
                authority: authority.clone(),
                flow: flow.into(),
                body: Mutex::new(Body {
                    store: original,
                    proof: Some(receipt),
                    ids,
                    lease: lease.clone(),
                    attempt: None,
                }),
            });
            map.insert(key.clone(), owner.clone());
            owner
        }
    };
    advance(&key, &owner)
}
fn advance(key: &Key, owner: &Arc<Pending>) -> Result<()> {
    let mut body = owner.body.lock().map_err(|_| Error::Storage)?;
    body.lease.check_resources(&body.store, &owner.authority)?;
    if body.ids != body.lease.ids() {
        return Err(Error::Corrupt);
    }
    let Body {
        store: original,
        proof,
        ids,
        lease,
        attempt,
    } = &mut *body;
    crate::integration::cleanup::cold_plain_close(
        original,
        &owner.authority,
        ids,
        lease.locks(),
        &owner.flow,
        proof.as_ref().ok_or(Error::Busy)?,
        attempt,
    )?;
    // Only the original typed Close's confirmed durable result drops vacancy.
    if let Some(proof) = proof.as_ref() {
        let _ = proof.cell.remove_empty();
    }
    proof.take();
    drop(body);
    let mut map = pending().lock().map_err(|_| Error::Storage)?;
    if map
        .get(key)
        .is_some_and(|actual| Arc::ptr_eq(actual, owner))
    {
        map.remove(key);
    }
    Ok(())
}

/// Reconcile positive retained attempts before a coordinator tries to acquire
/// the maintenance locks those same attempts deliberately still hold.
pub(crate) fn resume_cold_records(store: &mut Store, authority: &Arc<Authority>) -> Result<()> {
    let database = store
        .database_path()
        .canonicalize()
        .map_err(|_| Error::Storage)?;
    let saved = pending()
        .lock()
        .map_err(|_| Error::Storage)?
        .iter()
        .filter(|((path, _), owner)| path == &database && Arc::ptr_eq(&owner.authority, authority))
        .map(|((_, nonce), owner)| (owner.flow.clone(), nonce.clone()))
        .collect::<Vec<_>>();
    for (flow, nonce) in saved {
        retire_cold_record(store, authority, &flow, &nonce)?;
    }
    Ok(())
}

/// This is an additional pending-attempt fence, never native closure by absence.
pub(crate) fn ensure_cold_records_confirmed(store: &Store, authority: &Authority) -> Result<()> {
    let saved = pending()
        .lock()
        .map_err(|_| Error::Storage)?
        .iter()
        .filter(|((path, _), owner)| {
            path == store.database_path() && owner.authority.operation == authority.operation
        })
        .map(|(_, owner)| owner.clone())
        .collect::<Vec<_>>();
    if saved
        .iter()
        .any(|owner| !std::ptr::eq(owner.authority.as_ref(), authority))
    {
        return Err(Error::PermissionDenied);
    }
    if !saved.is_empty() {
        return Err(Error::Busy);
    }
    Ok(())
}
