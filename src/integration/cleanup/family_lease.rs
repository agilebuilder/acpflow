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

#[cfg(test)]
mod independent_shared_lease {
    use super::*;
    use crate::{
        definition::LoadedDefinition,
        integration::{facade::Integration, request::Request},
    };
    use serde_json::json;

    // Real setup/Start/Controller Drop/Q only: no Engine, Runtime, native proof,
    // SQL positive fixture, sleep or synthetic Authority/PlainFact constructor.
    #[test]
    fn independent_shared_lease_actual_q_reuses_locks_and_rejects_foreign_context() {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-shared-lease-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let database = root.join("control.db");
        drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
        let backup = root.join("private-backup");
        crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
        assert_eq!(
            crate::integration::upgrade::guard2(&database, &backup.join("original.db")).unwrap(),
            2
        );
        let definition_path = root.join("approval.json");
        std::fs::write(
            &definition_path,
            serde_json::to_vec(&json!({
                "acpflow_version":"1",
                "flow":{"id":"shared-lease-review","contract_version":"1"},
                "runtimes":{},
                "nodes":[{"id":"human","type":"approval","title":"Review",
                    "input":{"template":"Review"},
                    "approve_edge":"approved","reject_edge":"rejected"}],
                "edges":[{"id":"begin","from":"start","to":"human"},
                    {"id":"approved","from":"human","to":"end"},
                    {"id":"rejected","from":"human","to":"end"}]
            }))
            .unwrap(),
        )
        .unwrap();
        let definition = LoadedDefinition::load(&definition_path).unwrap();
        let mut api = Integration::open(&database).unwrap();
        let revision = api
            .register_approval_workflow("shared-lease-review", &definition, &root)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "shared-lease-review", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let mut controllers = Vec::new();
        for key in ["first", "second"] {
            let request = Request::parse(
                &serde_json::to_vec(&json!({"v":1,"action":"start",
                    "workflow":"shared-lease-review","revision":revision,
                    "input":{},"idempotencyKey":key}))
                .unwrap(),
            )
            .unwrap();
            controllers.push(api.start(&caller, &request).unwrap().controller.unwrap());
        }
        let first = controllers.remove(0);
        let second = controllers.remove(0);
        let store = first.open_store().unwrap();
        let other_store = second.open_store().unwrap();
        let control = first.control();
        let other_control = second.control();
        let path = store.database_path().to_owned();
        assert_eq!(path, other_store.database_path());
        assert_ne!(
            control.authority.operation,
            other_control.authority.operation
        );
        // Actual Controller Drop fences callbacks; retained Control/Store still
        // own the authentic Authority and operation lock. It creates no Q or D.
        drop(first);
        drop(second);
        assert!(!control.authority.live.load(Ordering::Acquire));
        let mut progress = authorized_detach::quiescing::Progress::default();
        progress.advance(&store, &control.authority).unwrap();
        assert!(progress.confirmed());
        assert_eq!(
            controller_history::read(&store.connection, &control.authority.operation)
                .unwrap()
                .phase,
            ControllerPhase::Quiescing
        );
        let before = store
            .events(None)
            .unwrap()
            .iter()
            .map(crate::event::encode)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let changes = store.connection.total_changes();
        let lease = FamilyLease::acquire(&store, &control.authority).unwrap();
        let again = FamilyLease::acquire(&store, &control.authority).unwrap();
        assert!(Arc::ptr_eq(&lease, &again));
        assert_eq!(lease.ids(), std::slice::from_ref(&control.authority.flow));
        assert!(
            lease
                .locks()
                .iter()
                .zip(again.locks())
                .all(|(a, b)| Arc::ptr_eq(a, b))
        );
        for id in lease.ids() {
            assert!(matches!(
                Store::maintenance_lock(&path, id),
                Err(Error::Busy)
            ));
        }
        assert!(matches!(
            Store::maintenance_lock(&path, &control.authority.operation),
            Err(Error::Busy)
        ));
        let unowned = Store::open_existing_integration(&path).unwrap();
        assert!(FamilyLease::acquire(&unowned, &control.authority).is_err());
        assert!(FamilyLease::acquire(&store, &other_control.authority).is_err());
        assert!(FamilyLease::acquire(&other_store, &control.authority).is_err());
        lease.check(&store, &control.authority).unwrap();
        assert_eq!(store.connection.total_changes(), changes);
        assert_eq!(
            store
                .events(None)
                .unwrap()
                .iter()
                .map(crate::event::encode)
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            before
        );
        drop(again);
        drop(lease);
        // Progress itself still keeps the genuine lock after consumers drop.
        assert!(matches!(
            Store::maintenance_lock(&path, &control.authority.flow),
            Err(Error::Busy)
        ));
        drop(progress);
        drop(Store::maintenance_lock(&path, &control.authority.flow).unwrap());
        // Family lock freedom does not imply operation completion/Detached.
        assert!(matches!(
            Store::maintenance_lock(&path, &control.authority.operation),
            Err(Error::Busy)
        ));
        assert_eq!(
            controller_history::read(&store.connection, &control.authority.operation)
                .unwrap()
                .phase,
            ControllerPhase::Quiescing
        );
    }
}
