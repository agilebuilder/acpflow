//! A retained old owner for future cold cleanup, never business authority.
//! Holding locks is not native closure, callback drain, or a stopped Engine.
use super::*;
use crate::integration::{controller_history, facade::ControllerPhase};
use std::{path::Path, sync::atomic::AtomicBool};
#[path = "cold_fencing.rs"]
pub(in crate::integration) mod fencing;

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    installation: String,
    principal: String,
    session: String,
    operation: String,
    flow: String,
    epoch: u64,
    phase: ControllerPhase,
    // Each member's authenticated event tip also fixes the exact family view.
    tips: Vec<(String, i64, String)>,
}
impl Identity {
    fn ids(&self) -> Vec<String> {
        self.tips.iter().map(|(id, _, _)| id.clone()).collect()
    }
}

/// Private, non-Clone and non-serializable. No method yields a Controller,
/// native receipt, live flag setter, mutable Store, or public observation right.
pub(in crate::integration) struct ColdOwner {
    store: Store,
    authority: Arc<Authority>,
    identity: Identity,
    locks: Vec<Arc<crate::store::DriverLock>>,
    lease: Option<Arc<super::family_lease::FamilyLease>>,
    #[cfg(any(windows, all(test, target_os = "linux")))]
    attachment: Option<super::acquisition::AttachedRecord>,
    #[cfg(any(windows, all(test, target_os = "linux")))]
    unadmitted: Option<crate::integration::marked_owner::Unadmitted>,
}

fn inspect(store: &Store, installation: &str, operation: &str, epoch: u64) -> Result<Identity> {
    crate::integration::storage::preflight(&store.connection)?;
    if crate::integration::guard::version(&store.connection)? != 2 {
        return Err(Error::Transition);
    }
    // Validation only: never run the returned recovery actions.
    crate::recovery::scan(store)?;
    let actual: String = sql(store.connection.query_row(
        "SELECT installation_id FROM integration_installation WHERE singleton=1",
        [],
        |row| row.get(0),
    ))?;
    if actual != installation {
        return Err(Error::PermissionDenied);
    }
    let (principal, flow): (String, String) = sql(store.connection.query_row(
        "SELECT principal_id,flow_id FROM integration_operations WHERE operation_id=?1",
        [operation],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ))?;
    let owner = controller_history::read(&store.connection, operation)?;
    if owner.epoch != epoch
        || !matches!(
            owner.phase,
            ControllerPhase::Active | ControllerPhase::Quiescing
        )
    {
        return Err(Error::Conflict);
    }
    let session_owner: String = sql(store.connection.query_row(
        "SELECT principal_id FROM integration_sessions WHERE session_id=?1",
        [&owner.session],
        |row| row.get(0),
    ))?;
    if session_owner != principal {
        return Err(Error::Corrupt);
    }
    let ids = family(&store.connection, &flow)?;
    let mut tips = Vec::with_capacity(ids.len());
    for id in ids {
        let member = store.flow(&id)?;
        crate::recovery::validate_snapshot(store, &member)?;
        let events = store.events(Some(&id))?;
        let tip = events.last().ok_or(Error::Corrupt)?;
        tips.push((id, tip.seq, tip.hash.clone()));
    }
    Ok(Identity {
        installation: actual,
        principal,
        session: owner.session,
        operation: operation.into(),
        flow,
        epoch: owner.epoch,
        phase: owner.phase,
        tips,
    })
}

impl ColdOwner {
    #[cfg(any(windows, all(test, target_os = "linux")))]
    pub(super) fn adopt_unadmitted(
        source: &mut Option<crate::integration::marked_owner::Unadmitted>,
    ) -> Result<Self> {
        let token = source.as_ref().ok_or(Error::Busy)?;
        let (store, authority) = token.resources()?;
        let identity = store.consistent_read(|store| {
            inspect(
                store,
                &authority.installation,
                &authority.operation,
                authority.epoch,
            )
        })?;
        if identity.principal != authority.principal
            || identity.session != authority.session
            || identity.flow != authority.flow
            || identity.phase != ControllerPhase::Active
        {
            return Err(Error::PermissionDenied);
        }
        let lease = super::family_lease::FamilyLease::acquire(store, authority)?;
        lease.check(store, authority)?;
        let locks = lease.locks().to_vec();
        let authority = authority.clone();
        // All fallible checks precede taking the first cleanup connection.
        let store = source.as_mut().ok_or(Error::Busy)?.take_store()?;
        let token = source.take();
        Ok(Self {
            store,
            authority,
            identity,
            locks,
            lease: Some(lease),
            #[cfg(any(windows, all(test, target_os = "linux")))]
            attachment: None,
            unadmitted: token,
        })
    }
    #[cfg(any(windows, all(test, target_os = "linux")))]
    pub(super) fn adopt_attachment(handoff: &mut super::acquisition::Handoff<'_>) -> Result<Self> {
        let resources = handoff.resources()?;
        let authority = resources.authority;
        if authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        let identity = resources.store.consistent_read(|store| {
            inspect(
                store,
                &authority.installation,
                &authority.operation,
                authority.epoch,
            )
        })?;
        if identity.principal != authority.principal
            || identity.session != authority.session
            || identity.flow != authority.flow
            || identity.phase != ControllerPhase::Active
            || identity.ids() != resources.ids
        {
            return Err(Error::Corrupt);
        }
        // Source still positively owns every original lock during all fallible
        // registration/validation. These are aliases of the same OS handles.
        let lease = super::family_lease::FamilyLease::from_retained(
            resources.store,
            authority,
            resources.ids.to_vec(),
            resources.locks.to_vec(),
        )?;
        lease.check(resources.store, authority)?;
        let moved = handoff.take()?;
        Ok(Self {
            store: moved.store,
            authority: moved.authority,
            identity,
            locks: moved.locks,
            lease: Some(lease),
            attachment: Some(moved.record),
            unadmitted: None,
        })
    }
    /// Local maintenance constructor. Expected identity is a target, not a
    /// caller credential. No business or SQL mutation authority is granted.
    pub(in crate::integration) fn prepare(
        path: &Path,
        installation: &str,
        operation: &str,
        epoch: u64,
    ) -> Result<Self> {
        let store = Store::open_existing_integration(path)?;
        let identity = store.consistent_read(|s| inspect(s, installation, operation, epoch))?;
        // Same canonical database and lock namespace as the real Controller.
        // A live or retained owner must release its actual lock first.
        let operation_lock = Store::maintenance_lock(store.database_path(), operation)?;
        let ids = identity.ids();
        let locks = ids
            .iter()
            .map(|id| Store::maintenance_lock(store.database_path(), id).map(Arc::new))
            .collect::<Result<Vec<_>>>()?;
        let unchanged = store.consistent_read(|s| inspect(s, installation, operation, epoch))?;
        if unchanged != identity {
            return Err(Error::Conflict);
        }
        let authority = Arc::new(Authority {
            installation: identity.installation.clone(),
            principal: identity.principal.clone(),
            session: identity.session.clone(),
            operation: identity.operation.clone(),
            flow: identity.flow.clone(),
            epoch: identity.epoch,
            live: AtomicBool::new(false),
            tool_permissions: false,
            questions: false,
            callback_gate: Mutex::new(()),
            lock: Mutex::new(Some(operation_lock)),
        });
        *store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)? = Some(authority.clone());
        let lease = super::family_lease::FamilyLease::from_retained(
            &store,
            &authority,
            ids,
            locks.clone(),
        )?;
        let owner = Self {
            store,
            authority,
            identity,
            locks,
            lease: Some(lease),
            #[cfg(any(windows, all(test, target_os = "linux")))]
            attachment: None,
            #[cfg(any(windows, all(test, target_os = "linux")))]
            unadmitted: None,
        };
        owner.check()?;
        Ok(owner)
    }

    /// Recheck retained responsibility and held resources. This returns no proof
    /// of process exit and authorizes no cleanup write by itself.
    pub(in crate::integration) fn check(&self) -> Result<()> {
        self.check_resources()?;
        self.store.consistent_read(|s| {
            if inspect(
                s,
                &self.identity.installation,
                &self.identity.operation,
                self.identity.epoch,
            )? != self.identity
            {
                return Err(Error::Conflict);
            }
            Ok(())
        })
    }

    // This authenticates retained in-memory resources, not today's history or
    // closure. The fencing coordinator needs it while a commit is unknown.
    fn check_resources(&self) -> Result<()> {
        self.lease
            .as_ref()
            .ok_or(Error::Busy)?
            .check_resources(&self.store, &self.authority)?;
        let lease = self.lease.as_ref().ok_or(Error::Busy)?;
        if lease.ids() != self.identity.ids()
            || lease.locks().len() != self.locks.len()
            || !lease
                .locks()
                .iter()
                .zip(&self.locks)
                .all(|(a, b)| Arc::ptr_eq(a, b))
        {
            return Err(Error::PermissionDenied);
        }
        let authority = &self.authority;
        #[cfg(any(windows, all(test, target_os = "linux")))]
        let accepted_attachment = self
            .attachment
            .as_ref()
            .is_some_and(|record| record.matches(&self.store, authority));
        #[cfg(not(any(windows, all(test, target_os = "linux"))))]
        let accepted_attachment = false;
        #[cfg(any(windows, all(test, target_os = "linux")))]
        let accepted_attachment = accepted_attachment
            || self
                .unadmitted
                .as_ref()
                .is_some_and(|record| record.matches(&self.store, authority));
        if authority.live.load(Ordering::Acquire)
            || (!accepted_attachment && (authority.tool_permissions || authority.questions))
            || authority.installation != self.identity.installation
            || authority.principal != self.identity.principal
            || authority.session != self.identity.session
            || authority.operation != self.identity.operation
            || authority.flow != self.identity.flow
            || authority.epoch != self.identity.epoch
            || !self
                .store
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .as_ref()
                .is_some_and(|actual| Arc::ptr_eq(actual, authority))
        {
            return Err(Error::PermissionDenied);
        }
        let held = authority.lock.lock().map_err(|_| Error::Storage)?;
        if !held
            .as_ref()
            .is_some_and(|lock| lock.proves(self.store.database_path(), &authority.operation))
            || self.locks.len() != self.identity.tips.len()
            || !self
                .locks
                .iter()
                .zip(&self.identity.tips)
                .all(|(lock, (id, _, _))| lock.proves(self.store.database_path(), id))
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../../tests/support/m3_cold_owner_independent.rs"]
mod independent;
