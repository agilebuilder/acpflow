//! Shared ownership of the same genuine family locks, never a business grant.
use super::*;
use crate::integration::{controller_history, facade::ControllerPhase};
use std::{
    path::PathBuf,
    sync::{OnceLock, Weak},
};

type Key = (PathBuf, String);
pub(crate) struct FamilyLease {
    path: PathBuf,
    authority: Arc<Authority>,
    ids: Vec<String>,
    locks: Vec<Arc<crate::store::DriverLock>>,
}
fn registry() -> &'static Mutex<BTreeMap<Key, Weak<FamilyLease>>> {
    static VALUE: OnceLock<Mutex<BTreeMap<Key, Weak<FamilyLease>>>> = OnceLock::new();
    VALUE.get_or_init(Mutex::default)
}
impl FamilyLease {
    pub(crate) fn acquire(store: &Store, authority: &Arc<Authority>) -> Result<Arc<Self>> {
        let ids = store.consistent_read(|s| {
            let ids = family(&s.connection, &authority.flow)?;
            check_state(s, authority, &ids)?;
            Ok(ids)
        })?;
        let key = (
            store.database_path().to_owned(),
            authority.operation.clone(),
        );
        let map = registry().lock().map_err(|_| Error::Storage)?;
        if let Some(actual) = map.get(&key).and_then(Weak::upgrade) {
            actual.check(store, authority)?;
            return Ok(actual);
        }
        let locks = ids
            .iter()
            .map(|id| Store::maintenance_lock(store.database_path(), id).map(Arc::new))
            .collect::<Result<Vec<_>>>()?;
        // Keep the actual OS locks held while reusing the sole typed constructor.
        // Other contenders can only receive Busy before registration completes.
        drop(map);
        Self::from_retained(store, authority, ids, locks)
    }

    pub(crate) fn from_retained(
        store: &Store,
        authority: &Arc<Authority>,
        ids: Vec<String>,
        locks: Vec<Arc<crate::store::DriverLock>>,
    ) -> Result<Arc<Self>> {
        let lease = Arc::new(Self {
            path: store.database_path().to_owned(),
            authority: authority.clone(),
            ids,
            locks,
        });
        lease.check(store, authority)?;
        let key = (lease.path.clone(), authority.operation.clone());
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if let Some(actual) = map.get(&key).and_then(Weak::upgrade) {
            if !Arc::ptr_eq(&actual.authority, authority)
                || actual.locks.len() != lease.locks.len()
                || !actual
                    .locks
                    .iter()
                    .zip(&lease.locks)
                    .all(|(a, b)| Arc::ptr_eq(a, b))
            {
                return Err(Error::Busy);
            }
            return Ok(actual);
        }
        map.insert(key, Arc::downgrade(&lease));
        Ok(lease)
    }
    pub(crate) fn ids(&self) -> &[String] {
        &self.ids
    }
    pub(crate) fn locks(&self) -> &[Arc<crate::store::DriverLock>] {
        &self.locks
    }
    pub(crate) fn check_resources(&self, store: &Store, authority: &Arc<Authority>) -> Result<()> {
        if self.path != store.database_path()
            || !Arc::ptr_eq(&self.authority, authority)
            || authority.live.load(Ordering::Acquire)
            || !store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .as_ref()
                .is_some_and(|actual| Arc::ptr_eq(actual, authority))
            || self.ids.len() != self.locks.len()
            || !self
                .ids
                .iter()
                .zip(&self.locks)
                .all(|(id, lock)| lock.proves(&self.path, id))
        {
            return Err(Error::PermissionDenied);
        }
        let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !operation
            .as_ref()
            .is_some_and(|lock| lock.proves(&self.path, &authority.operation))
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub(crate) fn check(&self, store: &Store, authority: &Arc<Authority>) -> Result<()> {
        self.check_resources(store, authority)?;
        store.consistent_read(|s| check_state(s, authority, &self.ids))
    }
    pub(crate) fn forget(self: &Arc<Self>) -> Result<()> {
        let key = (self.path.clone(), self.authority.operation.clone());
        let mut map = registry().lock().map_err(|_| Error::Storage)?;
        if map
            .get(&key)
            .is_some_and(|actual| Weak::ptr_eq(actual, &Arc::downgrade(self)))
        {
            map.remove(&key);
        }
        Ok(())
    }
}
fn check_state(store: &Store, authority: &Arc<Authority>, ids: &[String]) -> Result<()> {
    let phase = authenticate(&store.connection, authority, ids)?;
    let owner = controller_history::read(&store.connection, &authority.operation)?;
    if !matches!(phase.as_str(), "active" | "quiescing")
        || owner.epoch != authority.epoch
        || owner.session != authority.session
        || !matches!(
            owner.phase,
            ControllerPhase::Active | ControllerPhase::Quiescing
        )
    {
        return Err(Error::PermissionDenied);
    }
    for id in ids {
        crate::recovery::validate_snapshot(store, &store.flow(id)?)?;
    }
    Ok(())
}
