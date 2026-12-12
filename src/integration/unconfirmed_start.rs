//! Cleanup-only custody before any producer is admitted. No readback here can
//! return an initial driver, construct an Authority, or manufacture native D.
use super::{
    control::Control,
    facade::{Caller, Controller, Integration},
    marked_owner::Owner,
};
use crate::{
    Error, Result,
    store::{Store, sql},
};
use rusqlite::{OptionalExtension, params};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};

pub(super) struct Prefix {
    caller: Arc<Caller>,
    control: Control,
    original: Arc<Mutex<Integration>>,
    original_store: usize,
    body: Mutex<Body>,
    resolved: AtomicBool,
}
struct Body {
    controller: Option<Controller>,
    owner: Option<Arc<Owner>>,
}
fn registry() -> &'static Mutex<Vec<Arc<Prefix>>> {
    static ALL: OnceLock<Mutex<Vec<Arc<Prefix>>>> = OnceLock::new();
    ALL.get_or_init(Mutex::default)
}
pub(super) fn incurred(caller: &Arc<Caller>) -> Vec<Arc<Prefix>> {
    registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|entry| {
            Arc::ptr_eq(&entry.caller, caller) && !entry.resolved.load(Ordering::Acquire)
        })
        .cloned()
        .collect()
}
pub(super) fn blocked(caller: &Arc<Caller>) -> bool {
    !incurred(caller).is_empty()
}
/// The caller still holds this SAME API mutex. Register before fallible reads.
pub(super) fn retain_failed(
    controller: Controller,
    caller: Arc<Caller>,
    original: Arc<Mutex<Integration>>,
    store: &mut Store,
) {
    let control = controller.control();
    control.revoke_callbacks();
    let entry = Arc::new(Prefix {
        caller,
        control,
        original,
        original_store: store as *const Store as usize,
        body: Mutex::new(Body {
            controller: Some(controller),
            owner: None,
        }),
        resolved: AtomicBool::new(false),
    });
    registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(entry.clone());
    // Failure remains in the exact prefix with its original Store/connection.
    // It is not an accepted receipt, successful rollback or retry permission.
    let _ = entry.prepare_in(store);
}
impl Prefix {
    fn finish(&self) {
        self.resolved.store(true, Ordering::Release);
        registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|old| !std::ptr::eq(old.as_ref(), self));
    }
    fn prepare_in(&self, store: &mut Store) -> Result<()> {
        if self.resolved.load(Ordering::Acquire) {
            return Ok(());
        }
        if store as *const Store as usize != self.original_store
            || store.database_path() != self.control.path
        {
            return Err(Error::PermissionDenied);
        }
        let mut body = self.body.lock().map_err(|_| Error::Storage)?;
        if body.owner.is_some() {
            return Ok(());
        }
        let controller = body.controller.as_ref().ok_or(Error::Busy)?;
        controller.assert_never_driven_prefix()?;
        let authority = &self.control.authority;
        if authority.epoch != 1
            || authority.live.load(Ordering::Acquire)
            || self.caller.installation != authority.installation
            || self.caller.principal != authority.principal
            || self.caller.session != authority.session
        {
            return Err(Error::PermissionDenied);
        }
        {
            let lock = authority.lock.lock().map_err(|_| Error::Storage)?;
            if !lock
                .as_ref()
                .is_some_and(|lock| lock.proves(&self.control.path, &authority.operation))
            {
                return Err(Error::PermissionDenied);
            }
        }
        // consistent_read otherwise deliberately borrows an existing transaction.
        // End this failed writer first; unknown rollback keeps original custody.
        if !store.connection.is_autocommit() {
            sql(store.connection.execute_batch("ROLLBACK"))?;
        }
        if !store.connection.is_autocommit() {
            return Err(Error::Busy);
        }
        let absent=store.consistent_read(|store| {
            if store.schema_version!=11 || super::guard::version(&store.connection)?!=2 {
                return Err(Error::Corrupt);
            }
            store.verify_chain()?;
            super::storage::preflight(&store.connection)?;
            let c=&store.connection;
            let counts:[i64;5]=[
                sql(c.query_row("SELECT count(*) FROM integration_operations WHERE operation_id=?1 OR flow_id=?2",params![authority.operation,authority.flow],|r|r.get(0)))?,
                sql(c.query_row("SELECT count(*) FROM integration_controllers WHERE operation_id=?1",[&authority.operation],|r|r.get(0)))?,
                sql(c.query_row("SELECT count(*) FROM flow_instances WHERE id=?1",[&authority.flow],|r|r.get(0)))?,
                sql(c.query_row("SELECT count(*) FROM node_instances WHERE flow_instance_id=?1",[&authority.flow],|r|r.get(0)))?,
                sql(c.query_row("SELECT count(*) FROM event_log WHERE flow_instance_id=?1",[&authority.flow],|r|r.get(0)))?,
            ];
            if counts==[0;5]{return Ok(true);}
            if counts[0]!=1||counts[1]!=1||counts[2]!=1||counts[3]<1||counts[4]<1 {
                return Err(Error::Corrupt);
            }
            let operation:Option<(String,String,String)>=sql(c.query_row(
                "SELECT flow_id,principal_id,session_id FROM integration_operations WHERE operation_id=?1",
                [&authority.operation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional())?;
            let control:(String,String,i64,String)=sql(c.query_row(
                "SELECT principal_id,session_id,epoch,phase FROM integration_controllers WHERE operation_id=?1",
                [&authority.operation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))))?;
            if operation!=Some((authority.flow.clone(),authority.principal.clone(),authority.session.clone()))
                || control!=(authority.principal.clone(),authority.session.clone(),1,"active".into()) {
                return Err(Error::Corrupt);
            }
            Ok(false)
        })?;
        // No API/SQL snapshot survives into actual Owner cleanup.
        if absent {
            // Actual never-driven prefix + authenticated whole absence is
            // NotStarted, not native Closed/Q/D. Drop only this original lock.
            let lock = authority
                .lock
                .lock()
                .map_err(|_| Error::Storage)?
                .take()
                .ok_or(Error::Busy)?;
            drop(lock);
            body.controller.take();
            self.finish();
            return Ok(());
        }
        let controller = body.controller.take().ok_or(Error::Busy)?;
        let owner = match Owner::register(controller, self.caller.clone()) {
            Ok(owner) => owner,
            Err(error) => {
                // Collision retention already owns the SAME Controller. Bind
                // only its actual Authority Arc, never a serialized identity.
                let mut matches = super::marked_owner::incurred(&self.caller)
                    .into_iter()
                    .filter(|owner| Arc::ptr_eq(&owner.control().authority, authority));
                let Some(owner) = matches.next() else {
                    return Err(error);
                };
                if matches.next().is_some() {
                    return Err(Error::Busy);
                }
                owner
            }
        };
        owner.request_stop(); // cleanup-only: it can never start a producer.
        body.owner = Some(owner);
        Ok(())
    }
    pub(super) fn prepare_cleanup(&self) -> Result<()> {
        let mut original = self.original.lock().map_err(|_| Error::Storage)?;
        self.prepare_in(&mut original.store)
    }
    pub(super) fn confirm_cleanup(&self) -> Result<()> {
        if self.resolved.load(Ordering::Acquire) {
            return Ok(());
        }
        let body = self.body.lock().map_err(|_| Error::Storage)?;
        if !body.owner.as_ref().is_some_and(|owner| owner.released()) {
            return Err(Error::Busy);
        }
        self.finish();
        Ok(())
    }
    pub(super) fn fence(&self) {
        self.control.revoke_callbacks();
    }
}
