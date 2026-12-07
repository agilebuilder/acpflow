//! Connection-private authority enforced again by SQLite during each write.
use crate::{
    Error, Result,
    store::{DriverLock, sql},
};
use rusqlite::{Connection, OptionalExtension, functions::FunctionFlags};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

pub(crate) struct Authority {
    pub installation: String,
    pub principal: String,
    pub session: String,
    pub operation: String,
    pub flow: String,
    pub epoch: u64,
    pub live: AtomicBool,
    pub tool_permissions: bool,
    pub questions: bool,
    pub callback_gate: Mutex<()>,
    pub lock: Mutex<Option<DriverLock>>,
}
pub(crate) type Context = Arc<Mutex<Option<Arc<Authority>>>>;

/// A typed filesystem callback fence, never a wire credential. Serializing the
/// final check and actual write with cancel/quarantine prevents a consumed
/// permission from reviving through an old connection callback.
#[derive(Clone)]
pub(crate) struct WriteFence {
    pub authority: Arc<Authority>,
    pub path: std::path::PathBuf,
}
impl WriteFence {
    pub fn run<T>(&self, write: impl FnOnce() -> Result<T>) -> Result<T> {
        let _gate = self
            .authority
            .callback_gate
            .lock()
            .map_err(|_| Error::Storage)?;
        if !self.authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        let store = crate::store::Store::open_existing_integration(&self.path)?;
        *store
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)? = Some(self.authority.clone());
        check(&store.connection, &self.authority.flow)?;
        if store.flow(&self.authority.flow)?.status != crate::state::FlowStatus::Running {
            return Err(Error::PermissionDenied);
        }
        write()
    }
}
pub(crate) fn register(
    connection: &Connection,
) -> Result<(Context, super::cleanup::Context, super::birth::Context)> {
    let state: Context = Arc::default();
    let captured = state.clone();
    sql(connection.create_scalar_function(
        "acpflow_controller",
        10,
        FunctionFlags::SQLITE_UTF8,
        move |ctx| {
            let state = captured.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
            let Some(authority) = state.as_ref() else {
                return Ok(false);
            };
            Ok(authority.live.load(Ordering::Acquire)
                && ctx.get::<String>(0)? == authority.principal
                && ctx.get::<String>(1)? == authority.session
                && ctx.get::<String>(2)? == authority.operation
                && ctx.get::<String>(3)? == authority.flow
                && u64::try_from(ctx.get::<i64>(4)?).ok() == Some(authority.epoch)
                && ctx.get::<String>(5)? == "active"
                && ctx.get::<i64>(6)? == 1
                && ctx.get::<String>(7)? == "active"
                && ctx.get::<i64>(8)? == 1
                && ctx.get::<String>(9)? == authority.installation)
        },
    ))?;
    let cleanup = super::guard2::register(connection)?;
    let birth = super::birth::register(connection, &state)?;
    Ok((state, cleanup, birth))
}
pub(crate) fn call(flow: &str) -> String {
    format!(
        "COALESCE((SELECT acpflow_controller(o.principal_id,COALESCE(c.session_id,''),o.operation_id,o.flow_id,COALESCE(c.epoch,0),COALESCE(c.phase,''),COALESCE(p.enabled,0),COALESCE(s.phase,''),EXISTS(SELECT 1 FROM integration_scopes z WHERE z.principal_id=o.principal_id AND z.workflow_id=o.workflow_id AND z.revision=o.revision),(SELECT installation_id FROM integration_installation WHERE singleton=1)) FROM integration_operations o LEFT JOIN integration_controllers c ON c.operation_id=o.operation_id AND c.principal_id=o.principal_id LEFT JOIN integration_principals p ON p.principal_id=o.principal_id LEFT JOIN integration_sessions s ON s.session_id=c.session_id AND s.principal_id=o.principal_id WHERE o.flow_id={flow}),1)"
    )
}
pub(super) fn triggers() -> Vec<(String, String)> {
    let mut result = vec![];
    for (name, table, timing, flow, condition) in [
        (
            "event_insert",
            "event_log",
            "INSERT",
            "NEW.flow_instance_id",
            "WHEN NEW.kind NOT IN ('OutboxDeadLettered','OutboxRetried')",
        ),
        ("flow_insert", "flow_instances", "INSERT", "NEW.id", ""),
        (
            "flow_update",
            "flow_instances",
            "UPDATE OF def_id,def_version,contract_version,definition_snapshot,input,workspace,status,current_node_ids,started_at",
            "OLD.id",
            "",
        ),
        ("flow_delete", "flow_instances", "DELETE", "OLD.id", ""),
        (
            "node_insert",
            "node_instances",
            "INSERT",
            "NEW.flow_instance_id",
            "",
        ),
        (
            "node_update",
            "node_instances",
            "UPDATE",
            "OLD.flow_instance_id",
            "",
        ),
        (
            "node_delete",
            "node_instances",
            "DELETE",
            "OLD.flow_instance_id",
            "",
        ),
        (
            "human_insert",
            "human_requests",
            "INSERT",
            "(SELECT flow_instance_id FROM node_instances WHERE id=NEW.node_instance_id)",
            "",
        ),
        (
            "human_update",
            "human_requests",
            "UPDATE",
            "(SELECT flow_instance_id FROM node_instances WHERE id=OLD.node_instance_id)",
            "",
        ),
        (
            "human_delete",
            "human_requests",
            "DELETE",
            "(SELECT flow_instance_id FROM node_instances WHERE id=OLD.node_instance_id)",
            "",
        ),
    ] {
        let id = format!("integration_guard_{name}");
        result.push((id.clone(),format!("CREATE TRIGGER {id} BEFORE {timing} ON {table} {condition} BEGIN SELECT CASE WHEN {}!=1 THEN RAISE(ABORT,'integration authority required') END; END",call(flow))));
    }
    for (name, table) in [
        ("catalog", "integration_catalog"),
        ("operation", "integration_operations"),
    ] {
        for timing in ["UPDATE", "DELETE"] {
            let id = format!("integration_guard_{name}_{}", timing.to_ascii_lowercase());
            result.push((id.clone(),format!("CREATE TRIGGER {id} BEFORE {timing} ON {table} BEGIN SELECT RAISE(ABORT,'immutable integration record'); END")));
        }
    }
    result
}
pub(crate) fn installed(connection: &Connection) -> Result<bool> {
    sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='integration_guard_format')",[],|r|r.get(0)))
}
pub(crate) fn version(connection: &Connection) -> Result<i64> {
    sql(connection.query_row(
        "SELECT version FROM integration_guard_format WHERE singleton=1",
        [],
        |row| row.get(0),
    ))
}
pub(crate) fn verify(connection: &Connection) -> Result<()> {
    if !installed(connection)? {
        return Err(Error::Transition);
    }
    let version: i64 = sql(connection.query_row(
        "SELECT version FROM integration_guard_format WHERE singleton=1",
        [],
        |r| r.get(0),
    ))?;
    if version == 2 {
        return super::guard2::verify(connection);
    }
    if version != 1 {
        return Err(Error::Corrupt);
    }
    for (name, expected) in triggers() {
        let actual: Option<String> = sql(connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?1",
                [name],
                |r| r.get(0),
            )
            .optional())?;
        if actual.as_deref().map(str::trim) != Some(expected.as_str()) {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
pub(crate) fn install(connection: &Connection) -> Result<()> {
    if installed(connection)? {
        return verify(connection);
    }
    sql(connection.execute_batch("CREATE TABLE integration_guard_format(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL CHECK(version=1)) STRICT; INSERT INTO integration_guard_format VALUES(1,1);"))?;
    for (_, statement) in triggers() {
        sql(connection.execute_batch(&statement))?;
    }
    verify(connection)
}
pub(crate) fn check(connection: &Connection, flow: &str) -> Result<()> {
    let version: i64 = sql(connection.query_row(
        "SELECT version FROM integration_guard_format WHERE singleton=1",
        [],
        |r| r.get(0),
    ))?;
    if version == 2 {
        let allowed: bool = sql(connection.query_row(
            &format!("SELECT {}", super::guard2::call("?1")),
            [flow],
            |r| r.get(0),
        ))?;
        return if allowed {
            Ok(())
        } else {
            Err(Error::PermissionDenied)
        };
    }
    if version != 1 {
        return Err(Error::Corrupt);
    }
    let allowed: bool =
        sql(connection.query_row(&format!("SELECT {}", call("?1")), [flow], |r| r.get(0)))?;
    if allowed {
        Ok(())
    } else {
        Err(Error::PermissionDenied)
    }
}
