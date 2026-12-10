//! Connection-private cleanup rows. No public SQL/event/callback grant exists.
use super::guard::Authority;
pub(crate) mod acquisition;
// Staged private constructor: removed when the full cold coordinator consumes it.
// Keep this an expectation so wiring the module forces removal of the marker.
#[cfg_attr(
    not(all(test, windows, feature = "test-hooks")),
    expect(
        dead_code,
        reason = "cold coordinator is a separate required checkpoint"
    )
)]
mod cold_owner;
#[cfg(windows)]
#[path = "cleanup/cold_plain.rs"]
mod cold_plain;
#[cfg(windows)]
pub(crate) use cold_plain::{ColdPlainClose, close as cold_plain_close};
#[path = "cleanup/detached.rs"]
mod detached;
use crate::{
    Error, Result,
    event::{self, Event, NewEvent},
    store::{Store, sql},
};
#[cfg(all(test, windows))]
pub(crate) use detached::{CommitFault as DetachCommitFault, commit_fault as detach_commit_fault};
pub(super) use detached::{finish_stopped_driver, resume_stopped_driver, retain_detach_owner};
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior,
    functions::{Context as SqlContext, FunctionFlags},
    params,
    types::{ToSql, ToSqlOutput, ValueRef},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::Ordering},
};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Cell {
    Null,
    Integer(i64),
    Real(u64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
}
impl Cell {
    fn read(value: ValueRef<'_>) -> Self {
        match value {
            ValueRef::Null => Self::Null,
            ValueRef::Integer(v) => Self::Integer(v),
            ValueRef::Real(v) => Self::Real(v.to_bits()),
            ValueRef::Text(v) => Self::Text(v.to_vec()),
            ValueRef::Blob(v) => Self::Blob(v.to_vec()),
        }
    }
    fn value(&self) -> ValueRef<'_> {
        match self {
            Self::Null => ValueRef::Null,
            Self::Integer(v) => ValueRef::Integer(*v),
            Self::Real(v) => ValueRef::Real(f64::from_bits(*v)),
            Self::Text(v) => ValueRef::Text(v),
            Self::Blob(v) => ValueRef::Blob(v),
        }
    }
    fn text(value: impl AsRef<str>) -> Self {
        Self::Text(value.as_ref().as_bytes().to_vec())
    }
}
impl ToSql for Cell {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(self.value()))
    }
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RowKey(Vec<Cell>);
struct Change {
    table: &'static str,
    columns: Vec<String>,
    old: Option<Vec<Cell>>,
    new: Option<Vec<Cell>>,
}
impl Change {
    fn key(&self) -> RowKey {
        let verb = if self.old.is_none() {
            "INSERT"
        } else if self.new.is_none() {
            "DELETE"
        } else {
            "UPDATE"
        };
        let mut values = vec![
            Cell::text(self.table),
            Cell::text(verb),
            Cell::Integer(i64::from(self.old.is_some())),
            Cell::Integer(i64::from(self.new.is_some())),
        ];
        for row in [&self.old, &self.new] {
            values.extend(
                row.clone()
                    .unwrap_or_else(|| vec![Cell::Null; self.columns.len()]),
            );
        }
        RowKey(values)
    }
}
struct Rows {
    token: Arc<()>,
    remaining: BTreeMap<RowKey, usize>,
    changes: Vec<Change>,
    failed: bool,
}
impl Rows {
    fn new(changes: Vec<Change>) -> Self {
        let mut remaining = BTreeMap::new();
        for change in &changes {
            *remaining.entry(change.key()).or_insert(0) += 1;
        }
        Self {
            token: Arc::new(()),
            remaining,
            changes,
            failed: false,
        }
    }
}
struct CleanupPlan(Rows);
enum Domain {
    Cleanup(CleanupPlan),
    Acquisition(acquisition::Plan),
}
impl Domain {
    fn rows_mut(&mut self) -> &mut Rows {
        match self {
            Self::Cleanup(plan) => &mut plan.0,
            Self::Acquisition(plan) => &mut plan.rows,
        }
    }
}
#[derive(Clone, Default)]
pub(crate) struct Context(Arc<Mutex<Option<Domain>>>);
pub(super) fn register(connection: &Connection) -> Result<Context> {
    let context = Context::default();
    let mode = context.clone();
    sql(connection.create_scalar_function(
        "acpflow_cleanup_mode",
        0,
        FunctionFlags::SQLITE_UTF8,
        move |_| {
            Ok(mode
                .0
                .lock()
                .map_err(|_| rusqlite::Error::InvalidQuery)?
                .is_some())
        },
    ))?;
    for (name, consume) in [
        ("acpflow_cleanup_expected", false),
        ("acpflow_cleanup_applied", true),
    ] {
        let captured = context.clone();
        sql(connection.create_scalar_function(
            name,
            -1,
            FunctionFlags::SQLITE_UTF8,
            move |args: &SqlContext<'_>| {
                let key = RowKey(
                    (0..args.len())
                        .map(|i| Cell::read(args.get_raw(i)))
                        .collect(),
                );
                let mut state = captured
                    .0
                    .lock()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                let Some(domain) = state.as_mut() else {
                    return Ok(false);
                };
                let plan = domain.rows_mut();
                let Some(left) = plan.remaining.get_mut(&key) else {
                    plan.failed = true;
                    return Ok(false);
                };
                if *left == 0 {
                    plan.failed = true;
                    return Ok(false);
                }
                if consume {
                    *left -= 1;
                }
                Ok(true)
            },
        ))?;
    }
    Ok(context)
}
struct Scope {
    context: Context,
    token: Arc<()>,
}
impl Scope {
    fn install(context: &Context, changes: Vec<Change>) -> Result<Self> {
        let mut state = context.0.lock().map_err(|_| Error::Storage)?;
        if let Some(domain) = state.as_mut() {
            domain.rows_mut().failed = true;
            return Err(Error::Busy);
        }
        let rows = Rows::new(changes);
        let token = rows.token.clone();
        *state = Some(Domain::Cleanup(CleanupPlan(rows)));
        Ok(Self {
            context: context.clone(),
            token,
        })
    }
    fn verify(&self, connection: &Connection) -> Result<()> {
        let state = self.context.0.lock().map_err(|_| Error::Storage)?;
        let Some(Domain::Cleanup(plan)) = state.as_ref() else {
            return Err(Error::Corrupt);
        };
        if !Arc::ptr_eq(&plan.0.token, &self.token) {
            return Err(Error::Corrupt);
        }
        if plan.0.failed || plan.0.remaining.values().any(|left| *left != 0) {
            return Err(Error::PermissionDenied);
        }
        verify_rows(connection, &plan.0.changes)
    }
    fn receipt(self) -> Result<Receipt> {
        let mut state = self.context.0.lock().map_err(|_| Error::Storage)?;
        if !matches!(state.as_ref(), Some(Domain::Cleanup(plan)) if Arc::ptr_eq(&plan.0.token, &self.token))
        {
            return Err(Error::Corrupt);
        }
        let Some(Domain::Cleanup(plan)) = state.take() else {
            return Err(Error::Corrupt);
        };
        if plan.0.failed || plan.0.remaining.values().any(|left| *left != 0) {
            return Err(Error::PermissionDenied);
        }
        Ok(Receipt(plan.0.changes))
    }
}
struct Receipt(Vec<Change>);
impl Receipt {
    fn verify(&self, connection: &Connection) -> Result<()> {
        verify_rows(connection, &self.0)
    }
}
fn verify_rows(connection: &Connection, changes: &[Change]) -> Result<()> {
    // AFTER counts alone cannot prove a statement was not subsequently
    // rolled back. Verify complete final rows as well before COMMIT.
    let mut final_rows = BTreeMap::new();
    for change in changes {
        let mut query =
            sql(connection.prepare(&format!("PRAGMA table_xinfo('{}')", change.table)))?;
        let mut primary = sql(query.query_map([], |row| {
            Ok((
                row.get::<_, u32>(0)? as usize,
                row.get::<_, u32>(5)? as usize,
            ))
        }))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Corrupt)?;
        primary.retain(|(_, position)| *position != 0);
        primary.sort_by_key(|(_, position)| *position);
        if primary.is_empty() {
            return Err(Error::Corrupt);
        }
        let identity = |row: &[Cell]| {
            primary
                .iter()
                .map(|(index, _)| row[*index].clone())
                .collect::<Vec<_>>()
        };
        if let Some(old) = &change.old {
            final_rows.insert(
                (change.table, identity(old)),
                (&change.columns, primary.clone(), None),
            );
        }
        if let Some(new) = &change.new {
            final_rows.insert(
                (change.table, identity(new)),
                (&change.columns, primary, Some(new)),
            );
        }
    }
    for ((table, key), (columns, primary, expected)) in final_rows {
        let predicate = primary
            .iter()
            .map(|(index, _)| format!("{} IS ?", columns[*index]))
            .collect::<Vec<_>>()
            .join(" AND ");
        let mut statement =
            sql(connection.prepare(&format!("SELECT * FROM {table} WHERE {predicate}")))?;
        let mut rows = sql(statement.query(rusqlite::params_from_iter(key.iter())))?;
        let actual = sql(rows.next())?
            .map(|row| {
                (0..columns.len())
                    .map(|i| sql(row.get_ref(i)).map(Cell::read))
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        if actual.as_ref() != expected || sql(rows.next())?.is_some() {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

impl Drop for Scope {
    fn drop(&mut self) {
        let mut state = match self.context.0.lock() {
            Ok(state) => state,
            Err(poison) => poison.into_inner(),
        };
        // An old scope must never clear a newer or differently typed domain.
        if matches!(state.as_ref(), Some(Domain::Cleanup(plan)) if Arc::ptr_eq(&plan.0.token, &self.token))
        {
            *state = None;
        }
    }
}

fn columns(connection: &Connection, table: &str) -> Result<Vec<String>> {
    let mut statement = sql(connection.prepare(&format!("PRAGMA table_xinfo('{table}')")))?;
    sql(statement.query_map([], |row| row.get(1)))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|_| Error::Corrupt)
}
fn existing(
    connection: &Connection,
    table: &'static str,
    key: &str,
    value: &str,
) -> Result<Change> {
    let columns = columns(connection, table)?;
    let old = sql(connection.query_row(
        &format!("SELECT * FROM {table} WHERE {key}=?1"),
        [value],
        |row| {
            (0..columns.len())
                .map(|i| row.get_ref(i).map(Cell::read))
                .collect::<rusqlite::Result<Vec<_>>>()
        },
    ))?;
    Ok(Change {
        table,
        columns,
        old: Some(old.clone()),
        new: Some(old),
    })
}
fn set(change: &mut Change, column: &str, value: Cell) -> Result<()> {
    let index = change
        .columns
        .iter()
        .position(|name| name == column)
        .ok_or(Error::Corrupt)?;
    change.new.as_mut().ok_or(Error::Corrupt)?[index] = value;
    Ok(())
}
fn inserted(connection: &Connection, table: &'static str, values: Vec<Cell>) -> Result<Change> {
    let columns = columns(connection, table)?;
    if columns.len() != values.len() {
        return Err(Error::Corrupt);
    }
    Ok(Change {
        table,
        columns,
        old: None,
        new: Some(values),
    })
}
fn event_changes(tx: &Transaction<'_>, event: &Event) -> Result<Vec<Change>> {
    let mut changes = vec![inserted(
        tx,
        "event_log",
        vec![
            Cell::Integer(event.seq),
            Cell::text(&event.event_id),
            Cell::text(&event.prev_hash),
            Cell::text(&event.hash),
            Cell::text(&event.content_hash),
            Cell::text(&event.ts),
            Cell::text(&event.flow_instance_id),
            event
                .node_instance_id
                .as_ref()
                .map_or(Cell::Null, Cell::text),
            Cell::text(&event.kind),
            Cell::text(event::encode(&event.payload)?),
        ],
    )?];
    let mut query = sql(tx.prepare(
        "SELECT consumer_id FROM outbox_consumers WHERE start_seq<=?1 ORDER BY consumer_id",
    ))?;
    let consumers = sql(query.query_map([event.seq], |row| row.get::<_, String>(0)))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Corrupt)?;
    for consumer in consumers {
        changes.push(inserted(
            tx,
            "outbox",
            vec![
                Cell::text(consumer),
                Cell::text(&event.event_id),
                Cell::Integer(event.seq),
                Cell::text("pending"),
                Cell::Integer(1),
                Cell::Integer(0),
                Cell::Integer(0),
                Cell::Null,
                Cell::Null,
                Cell::Integer(0),
                Cell::Null,
                Cell::Null,
            ],
        )?);
    }
    let mut flow = existing(tx, "flow_instances", "id", &event.flow_instance_id)?;
    set(&mut flow, "last_event_seq", Cell::Integer(event.seq))?;
    set(&mut flow, "last_event_hash", Cell::text(&event.hash))?;
    set(&mut flow, "updated_at", Cell::text(&event.ts))?;
    changes.push(flow);
    Ok(changes)
}

fn family(connection: &Connection, root: &str) -> Result<Vec<String>> {
    let mut query = sql(connection.prepare("WITH RECURSIVE descendants(id) AS (SELECT ?1 UNION SELECT c.child_flow_id FROM descendants d JOIN node_instances n ON n.flow_instance_id=d.id JOIN fan_out_children c ON c.parent_node_id=n.id) SELECT id FROM descendants ORDER BY id"))?;
    let ids = sql(query.query_map([root], |row| row.get::<_, String>(0)))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Corrupt)?;
    for id in &ids {
        let actual: Option<String> = sql(connection.query_row(
            &format!("SELECT {}", super::guard2::root("?1")),
            [id],
            |row| row.get(0),
        ))?;
        if actual.as_deref() != Some(root) {
            return Err(Error::Corrupt);
        }
    }
    Ok(ids)
}

fn fence_event(authority: &Authority) -> NewEvent {
    NewEvent {
        event_id: format!(
            "{}:controller-quiescing:{}",
            authority.flow, authority.epoch
        ),
        flow_instance_id: authority.flow.clone(),
        node_instance_id: None,
        kind: "IntegrationDriverQuiescing".into(),
        payload: serde_json::json!({"version":1,"operation_id":authority.operation,"controller_epoch":authority.epoch,"reason":"detach_driver"}),
    }
}

fn authenticate(connection: &Connection, authority: &Authority, ids: &[String]) -> Result<String> {
    super::storage::preflight(connection)?;
    if super::guard::version(connection)? != 2 {
        return Err(Error::Transition);
    }
    let schema: i32 = sql(connection.query_row("PRAGMA user_version", [], |row| row.get(0)))?;
    let events = crate::store::verified_events(connection, schema)?;
    crate::agent_process::journal::verify_events(connection, &events)?;
    if family(connection, &authority.flow)? != ids {
        return Err(Error::Busy);
    }
    let identity:Option<(String,String,String,i64,String,String)>=sql(connection.query_row("SELECT o.principal_id,c.principal_id,c.session_id,c.epoch,c.phase,o.flow_id FROM integration_operations o JOIN integration_controllers c ON c.operation_id=o.operation_id WHERE o.operation_id=?1",[&authority.operation],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?))).optional())?;
    let Some((owner, controller, session, epoch, phase, flow)) = identity else {
        return Err(Error::Corrupt);
    };
    let installation: String = sql(connection.query_row(
        "SELECT installation_id FROM integration_installation WHERE singleton=1",
        [],
        |row| row.get(0),
    ))?;
    if installation != authority.installation
        || owner != authority.principal
        || controller != owner
        || session != authority.session
        || epoch != authority.epoch as i64
        || flow != authority.flow
    {
        return Err(Error::PermissionDenied);
    }
    if phase == "quiescing" {
        let expected = fence_event(authority);
        let actual =
            crate::store::find_event(connection, &expected.event_id)?.ok_or(Error::Corrupt)?;
        if !actual.same_content(&expected) {
            return Err(Error::Corrupt);
        }
    }
    Ok(phase)
}

/// Only the sealed current operation owner can finish this incurred fence.
/// Revocation of principal/session/scope never restores business authority.
pub(crate) fn fence(store: &mut Store, authority: &Arc<Authority>) -> Result<()> {
    if authority.live.load(Ordering::Acquire) {
        return Err(Error::Transition);
    }
    let operation_lock = authority.lock.lock().map_err(|_| Error::Storage)?;
    let operation = operation_lock.as_ref().ok_or(Error::Busy)?;
    if !operation.proves(store.database_path(), &authority.operation) {
        return Err(Error::PermissionDenied);
    }
    let ids = family(&store.connection, &authority.flow)?;
    // Never wait on the driver's own lock. The transport retries after it has
    // aborted/awaited its driver and joined the owned blocking Code tasks.
    let _locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(store.database_path(), id))
        .collect::<Result<Vec<_>>>()?;
    let context = store.integration_cleanup.clone();
    let tx = sql(store
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate))?;
    let phase = authenticate(&tx, authority, &ids)?;
    let new = fence_event(authority);
    if phase == "quiescing" {
        let previous = crate::store::find_event(&tx, &new.event_id)?.ok_or(Error::Corrupt)?;
        if !previous.same_content(&new) {
            return Err(Error::Corrupt);
        }
        return Ok(());
    }
    if phase != "active" {
        return Err(Error::Busy);
    }
    let entry = crate::store::prepare_uncommitted(&tx, &new, None, None)?;
    let mut changes = event_changes(&tx, &entry)?;
    let mut controller = existing(
        &tx,
        "integration_controllers",
        "operation_id",
        &authority.operation,
    )?;
    set(&mut controller, "phase", Cell::text("quiescing"))?;
    changes.push(controller);
    let scope = Scope::install(&context, changes)?;
    crate::store::insert_prepared(&tx, &entry)?;
    sql(tx.execute(
        "UPDATE integration_controllers SET phase='quiescing' WHERE operation_id=?1",
        [&authority.operation],
    ))?;
    crate::outbox::enqueue(&tx, &entry)?;
    sql(tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![authority.flow, entry.seq, entry.hash, entry.ts],
    ))?;
    scope.verify(&tx)?;
    sql(tx.commit())?;
    drop(scope);
    Ok(())
}

/// Only already-incurred plain ownership/closure facts. The sealed proof remains
/// borrowed through the exact private row plan and uncertain-outcome readback.
#[cfg(windows)]
pub(crate) fn plain_fact(
    store: &mut Store,
    authority: &Arc<Authority>,
    flow: &str,
    proof: &crate::agent_process::journal::PlainFact<'_>,
) -> Result<()> {
    if authority.live.load(Ordering::Acquire) {
        return Err(Error::Transition);
    }
    let binding = proof.binding()?;
    if binding.operation_id != authority.operation
        || binding.root_flow_id != authority.flow
        || binding.controller_epoch != authority.epoch
        || binding.birth_flow_id != flow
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
    let ids = family(&store.connection, &authority.flow)?;
    if !ids.iter().any(|id| id == flow) {
        return Err(Error::PermissionDenied);
    }
    let _locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(store.database_path(), id))
        .collect::<Result<Vec<_>>>()?;
    let context = store.integration_cleanup.clone();
    let tx = sql(store
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate))?;
    if authenticate(&tx, authority, &ids)? != "quiescing" {
        return Err(Error::Busy);
    }
    let (already, new) = proof.event(&tx, flow)?;
    if already {
        let previous = crate::store::find_event(&tx, &new.event_id)?.ok_or(Error::Corrupt)?;
        return if previous.same_content(&new) {
            Ok(())
        } else {
            Err(Error::Corrupt)
        };
    }
    if !matches!(new.kind.as_str(), "AgentLaunchOwned" | "AgentLaunchClosed")
        || new.flow_instance_id != flow
    {
        return Err(Error::Corrupt);
    }
    let entry = crate::store::prepare_uncommitted(&tx, &new, None, None)?;
    let scope = Scope::install(&context, event_changes(&tx, &entry)?)?;
    crate::store::insert_prepared(&tx, &entry)?;
    crate::outbox::enqueue(&tx, &entry)?;
    sql(tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![flow, entry.seq, entry.hash, entry.ts],
    ))?;
    scope.verify(&tx)?;
    let rows = scope.receipt()?;
    if sql(tx.commit()).is_ok() {
        return Ok(());
    }
    // Do not reconstruct a capability. The original proof is still borrowed;
    // reconcile only the identical already-incurred fact on another connection.
    if !store.connection.is_autocommit() {
        return Err(Error::Busy);
    }
    let confirmed = Store::open_read_only(store.database_path())?;
    confirmed.consistent_read(|reader| {
        if authenticate(&reader.connection, authority, &ids)? != "quiescing" {
            return Err(Error::Busy);
        }
        rows.verify(&reader.connection)?;
        let (done, expected) = proof.event(&reader.connection, flow)?;
        let actual =
            crate::store::find_event(&reader.connection, &entry.event_id)?.ok_or(Error::Busy)?;
        if !done
            || !entry.same_content(&expected)
            || event::encode(&actual)? != event::encode(&entry)?
        {
            return Err(Error::Busy);
        }
        Ok(())
    })
}

fn code_changes(
    tx: &Transaction<'_>,
    plan: &crate::code::journal::RecoveryPlan<'_, '_>,
    events: &[Event],
) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    let mut previous_anchor = None;
    for entry in events {
        let mut part = event_changes(tx, entry)?;
        let anchor = part.last_mut().ok_or(Error::Corrupt)?;
        if let Some(previous) = previous_anchor {
            anchor.old = Some(previous);
        }
        previous_anchor = anchor.new.clone();
        changes.extend(part);
    }
    let (id, attempt) = plan.node();
    let columns = columns(tx, "code_runs")?;
    let old = sql(tx.query_row(
        "SELECT * FROM code_runs WHERE node_instance_id=?1 AND attempt=?2",
        params![id, attempt],
        |row| {
            (0..columns.len())
                .map(|i| row.get_ref(i).map(Cell::read))
                .collect::<rusqlite::Result<Vec<_>>>()
        },
    ))?;
    let mut ledger = Change {
        table: "code_runs",
        columns,
        old: Some(old.clone()),
        new: Some(old),
    };
    let (after, revision) = plan.ledger()?;
    set(
        &mut ledger,
        "ledger_json",
        Cell::text(event::encode(after)?),
    )?;
    set(
        &mut ledger,
        "revision",
        Cell::Integer(i64::try_from(revision).map_err(|_| Error::Corrupt)?),
    )?;
    set(&mut ledger, "last_event_seq", Cell::Integer(events[0].seq))?;
    changes.push(ledger);
    if let Some(terminal) = plan.terminal()? {
        use crate::code::journal::RecoveredNode;
        let (status, class, output) = match terminal {
            RecoveredNode::Timeout(output) => ("failed", Cell::text("permanent"), output),
            RecoveredNode::Cancelled(output) => ("cancelled", Cell::Null, output),
        };
        let event = events.get(1).ok_or(Error::Corrupt)?;
        let mut node = existing(tx, "node_instances", "id", id)?;
        set(&mut node, "status", Cell::text(status))?;
        set(&mut node, "error_class", class)?;
        set(&mut node, "output_envelope", Cell::text(output))?;
        set(&mut node, "finished_at", Cell::text(&event.ts))?;
        set(&mut node, "last_event_seq", Cell::Integer(event.seq))?;
        changes.push(node);
        if event.kind == "NodeFailed"
            && crate::store::get_flow(tx, &event.flow_instance_id)?
                .definition
                .engine_semantics
                .is_some()
        {
            changes.push(inserted(
                tx,
                "node_failure_facts",
                vec![
                    Cell::text(id),
                    Cell::Integer(i64::from(attempt)),
                    Cell::text(&event.event_id),
                    Cell::text(output),
                    Cell::text(event::digest(output.as_bytes())),
                ],
            )?);
        }
    }
    Ok(changes)
}

struct CodeReceipt<'proof, 'lock> {
    rows: Receipt,
    events: Vec<Event>,
    _proof: &'proof crate::code::journal::ExitProof<'lock>,
}
fn reconcile_code(
    store: &Store,
    authority: &Authority,
    ids: &[String],
    receipt: &CodeReceipt<'_, '_>,
) -> Result<()> {
    // Never authenticate staged rows from a failed/unknown transaction.
    // Scope is already gone; an independent read-only connection now
    // proves only durable state while the exact native proof stays held.
    if !store.connection.is_autocommit() {
        return Err(Error::Busy);
    }
    let confirmed = Store::open_read_only(store.database_path())?;
    confirmed.consistent_read(|store| {
        if authenticate(&store.connection, authority, ids)? != "quiescing" {
            return Err(Error::Busy);
        }
        receipt.rows.verify(&store.connection)?;
        for entry in &receipt.events {
            let actual = crate::store::find_event(&store.connection, &entry.event_id)?
                .ok_or(Error::Storage)?;
            if event::encode(&actual)? != event::encode(entry)? {
                return Err(Error::Corrupt);
            }
        }
        for flow in ids {
            crate::recovery::validate_snapshot(store, &store.flow(flow)?)?;
        }
        Ok(())
    })
}

/// Recover only incurred Code obligations after the owner stopped its driver.
/// Exact native/lifetime proof and OS locks remain alive through commit/reread.
pub(super) fn recover_code(store: &mut Store, authority: &Arc<Authority>) -> Result<()> {
    if authority.live.load(Ordering::Acquire) {
        return Err(Error::Transition);
    }
    let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
    let operation = operation.as_ref().ok_or(Error::Busy)?;
    if !operation.proves(store.database_path(), &authority.operation) {
        return Err(Error::PermissionDenied);
    }
    let ids = family(&store.connection, &authority.flow)?;
    let locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(store.database_path(), id))
        .collect::<Result<Vec<_>>>()?;
    let pending = store.consistent_read(|store| {
        if authenticate(&store.connection, authority, &ids)? != "quiescing" {
            return Err(Error::Busy);
        }
        let mut pending = Vec::new();
        for (index, flow) in ids.iter().enumerate() {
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
        .map(|(index, id)| crate::code::journal::ExitProof::confirm(store, id, &locks[*index]))
        .collect::<Result<Vec<_>>>()?;
    for proof in &proofs {
        let tx = sql(Transaction::new_unchecked(
            &store.connection,
            TransactionBehavior::Immediate,
        ))?;
        if authenticate(&tx, authority, &ids)? != "quiescing" {
            return Err(Error::Busy);
        }
        for flow in &ids {
            crate::recovery::validate_snapshot(store, &store.flow(flow)?)?;
        }
        let plan = proof.plan(&tx)?;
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
            sql(tx.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1", params![entry.flow_instance_id, entry.seq, entry.hash, entry.ts]))?;
        }
        scope.verify(&tx)?;
        // Clear mutation authority before COMMIT, including any unknown outcome.
        let receipt = CodeReceipt {
            rows: scope.receipt()?,
            events: entries,
            _proof: proof,
        };
        let (node, _) = plan.node();
        crate::engine::fault_hook("code-episode-recover-precommit", node);
        let committed = tx.commit();
        if committed.is_ok() {
            crate::engine::fault_hook("code-episode-recover-postcommit", node);
        }
        if committed.is_err() {
            reconcile_code(store, authority, &ids, &receipt)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/support/m3_cleanup_context_independent.rs"]
mod independent;

#[cfg(any(windows, target_os = "linux"))]
fn native_identity(connection: &Connection, authority: &Authority, ids: &[String]) -> Result<()> {
    super::storage::preflight(connection)?;
    if super::guard::version(connection)? != 2 || authority.live.load(Ordering::Acquire) {
        return Err(Error::Transition);
    }
    let schema: i32 = sql(connection.query_row("PRAGMA user_version", [], |row| row.get(0)))?;
    let events = crate::store::verified_events(connection, schema)?;
    crate::agent_process::journal::verify_events(connection, &events)?;
    super::admission::verify(connection)?;
    if family(connection, &authority.flow)? != ids {
        return Err(Error::Busy);
    }
    let identity:Option<(String,String,String,i64,String,String)>=sql(connection.query_row(
        "SELECT o.principal_id,c.principal_id,c.session_id,c.epoch,c.phase,o.flow_id FROM integration_operations o JOIN integration_controllers c ON c.operation_id=o.operation_id WHERE o.operation_id=?1",
        [&authority.operation],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?))).optional())?;
    let installation: String = sql(connection.query_row(
        "SELECT installation_id FROM integration_installation WHERE singleton=1",
        [],
        |row| row.get(0),
    ))?;
    let Some((owner, controller, session, epoch, phase, root)) = identity else {
        return Err(Error::Corrupt);
    };
    if installation != authority.installation
        || owner != authority.principal
        || controller != owner
        || session != authority.session
        || epoch != authority.epoch as i64
        || root != authority.flow
    {
        return Err(Error::PermissionDenied);
    }
    if phase != "quiescing" {
        return Err(Error::Busy);
    }
    let fence = NewEvent {
        event_id: format!(
            "{}:controller-quiescing:{}",
            authority.flow, authority.epoch
        ),
        flow_instance_id: authority.flow.clone(),
        node_instance_id: None,
        kind: "IntegrationDriverQuiescing".into(),
        payload: serde_json::json!({"version":1,"operation_id":authority.operation,"controller_epoch":authority.epoch,"reason":"detach_driver"}),
    };
    if !crate::store::find_event(connection, &fence.event_id)?
        .is_some_and(|event| event.same_content(&fence))
    {
        return Err(Error::Corrupt);
    }
    let root_flow = crate::store::get_flow(connection, &authority.flow)?;
    let marked = root_flow.definition.plain_agent_custody.is_some();
    if marked && !super::native::marked_cleanup_family(&root_flow.definition, &root_flow.workspace)?
    {
        return Err(Error::PermissionDenied);
    }
    for id in ids {
        let flow = crate::store::get_flow(connection, id)?;
        let allowed = if marked {
            super::native::marked_cleanup_family(&flow.definition, &flow.workspace)?
                || (flow.definition.plain_agent_custody.is_none()
                    && super::native::secret_only(&flow.definition))
        } else {
            super::native::secret_only(&flow.definition)
        };
        if !allowed {
            return Err(Error::PermissionDenied);
        }
        if marked {
            let loaded =
                crate::definition::LoadedDefinition::from_frozen_audit(flow.definition.clone())?;
            if loaded.def_version != flow.def_version {
                return Err(Error::Corrupt);
            }
        }
        crate::vault::bindings::verify(connection, &flow)?;
        if !marked {
            // Preserve the pre-existing unmarked Secret-only restriction.
            let code:bool=sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.flow_instance_id=?1)",[id],|row|row.get(0)))?;
            if code {
                return Err(Error::Busy);
            }
        }
        // Coexistence is not Code settlement. Native facts still consume only
        // sealed kind-specific proofs; recover_code remains a separate duty.
    }
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn native_flows(store: &Store, authority: &Arc<Authority>) -> Result<Vec<String>> {
    let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
    if !operation
        .as_ref()
        .is_some_and(|lock| lock.proves(store.database_path(), &authority.operation))
    {
        return Err(Error::Busy);
    }
    let ids = family(&store.connection, &authority.flow)?;
    let _locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(store.database_path(), id))
        .collect::<Result<Vec<_>>>()?;
    store.consistent_read(|store| {
        native_identity(&store.connection, authority, &ids)?;
        if store
            .flow(&authority.flow)?
            .definition
            .plain_agent_custody
            .is_some()
        {
            for id in &ids {
                crate::recovery::validate_snapshot(store, &store.flow(id)?)?;
            }
        }
        Ok(())
    })?;
    Ok(ids)
}

/// Existing sealed native evidence, never a wire receipt or a new launch grant.
/// The receipt's native vacancy guard remains borrowed through durable outcome
/// reconciliation; this routine changes event/bookkeeping rows only.
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn close_native(
    store: &mut Store,
    authority: &Arc<Authority>,
    flow: &str,
    receipt: &crate::agent_process::CleanupReceipt,
) -> Result<()> {
    #[cfg(all(test, target_os = "linux", feature = "test-hooks"))]
    linux_independent::inspect_close_proof_for_case(store, authority, flow, receipt)?;
    let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
    if !operation
        .as_ref()
        .is_some_and(|lock| lock.proves(store.database_path(), &authority.operation))
    {
        return Err(Error::Busy);
    }
    let ids = family(&store.connection, &authority.flow)?;
    if !ids.iter().any(|id| id == flow) {
        return Err(Error::PermissionDenied);
    }
    let _locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(store.database_path(), id))
        .collect::<Result<Vec<_>>>()?;
    let context = store.integration_cleanup.clone();
    let tx = sql(store
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate))?;
    native_identity(&tx, authority, &ids)?;
    let events = crate::agent_process::journal::native_close_event(&tx, flow, receipt)?;
    let Some(new) = events.first() else {
        return crate::agent_process::journal::verify_native_closed_receipt(&tx, flow, receipt);
    };
    if events.len() != 1 {
        return Err(Error::Corrupt);
    }
    let entry = crate::store::prepare_uncommitted(&tx, new, None, None)?;
    let scope = Scope::install(&context, event_changes(&tx, &entry)?)?;
    crate::store::insert_prepared(&tx, &entry)?;
    crate::outbox::enqueue(&tx, &entry)?;
    sql(tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![flow, entry.seq, entry.hash, entry.ts],
    ))?;
    scope.verify(&tx)?;
    let rows = scope.receipt()?;
    let commit = NativeCommitReceipt {
        operation: operation.as_ref().ok_or(Error::Busy)?,
        proof: receipt,
        ids,
        flow: flow.into(),
        entry,
        rows,
    };
    #[cfg(target_os = "linux")]
    crate::engine::fault_hook("integration-native-close-before-commit", flow);
    let result = sql(tx.commit());
    #[cfg(target_os = "linux")]
    crate::engine::fault_hook("integration-native-close-after-commit", flow);
    if result.is_ok() {
        return Ok(());
    }
    reconcile_native(store, authority, &commit)
}

#[cfg(any(windows, target_os = "linux"))]
struct NativeCommitReceipt<'a> {
    operation: &'a crate::store::DriverLock,
    proof: &'a crate::agent_process::CleanupReceipt,
    ids: Vec<String>,
    flow: String,
    entry: Event,
    rows: Receipt,
}

#[cfg(any(windows, target_os = "linux"))]
fn reconcile_native(
    store: &Store,
    authority: &Authority,
    commit: &NativeCommitReceipt<'_>,
) -> Result<()> {
    if !store.connection.is_autocommit() {
        return Err(Error::Busy);
    }
    if !commit
        .operation
        .proves(store.database_path(), &authority.operation)
    {
        return Err(Error::PermissionDenied);
    }
    let fresh = Store::open_read_only(store.database_path())?;
    fresh.consistent_read(|reader| {
        native_identity(&reader.connection, authority, &commit.ids)?;
        commit.rows.verify(&reader.connection)?;
        crate::agent_process::journal::verify_native_closed_receipt(
            &reader.connection,
            &commit.flow,
            commit.proof,
        )?;
        let (_, expected) = crate::agent_process::journal::native_close_fact(
            &reader.connection,
            &commit.flow,
            commit.proof,
        )?;
        let actual = crate::store::find_event(&reader.connection, &commit.entry.event_id)?
            .ok_or(Error::Busy)?;
        if !commit.entry.same_content(&expected)
            || event::canonical_encode(&actual)? != event::canonical_encode(&commit.entry)?
            || !crate::agent_process::journal::native_close_event(
                &reader.connection,
                &commit.flow,
                commit.proof,
            )?
            .is_empty()
        {
            return Err(Error::Busy);
        }
        Ok(())
    })
}

/// Durable revoke precedes any Linux native kill. Only this fixed event and
/// its exact outbox/chain projection are authorized after the persistent fence.
#[cfg(target_os = "linux")]
pub(crate) fn revoke_native(
    store: &mut Store,
    authority: &Arc<Authority>,
    flow: &str,
    nonce: &str,
) -> Result<()> {
    let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
    if !operation
        .as_ref()
        .is_some_and(|lock| lock.proves(store.database_path(), &authority.operation))
    {
        return Err(Error::Busy);
    }
    let ids = family(&store.connection, &authority.flow)?;
    if !ids.iter().any(|id| id == flow) {
        return Err(Error::PermissionDenied);
    }
    let _locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(store.database_path(), id))
        .collect::<Result<Vec<_>>>()?;
    let context = store.integration_cleanup.clone();
    let tx = sql(store
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate))?;
    native_identity(&tx, authority, &ids)?;
    let (revoked, new) = crate::agent_process::journal::native_revoke_fact(&tx, flow, nonce)?;
    if revoked {
        return if crate::store::find_event(&tx, &new.event_id)?
            .is_some_and(|event| event.same_content(&new))
        {
            Ok(())
        } else {
            Err(Error::Corrupt)
        };
    }
    let entry = crate::store::prepare_uncommitted(&tx, &new, None, None)?;
    let scope = Scope::install(&context, event_changes(&tx, &entry)?)?;
    crate::store::insert_prepared(&tx, &entry)?;
    crate::outbox::enqueue(&tx, &entry)?;
    sql(tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![flow, entry.seq, entry.hash, entry.ts],
    ))?;
    scope.verify(&tx)?;
    let rows = scope.receipt()?;
    crate::engine::fault_hook("integration-native-revoke-before-commit", flow);
    let result = sql(tx.commit());
    crate::engine::fault_hook("integration-native-revoke-after-commit", flow);
    if result.is_ok() {
        return Ok(());
    }
    // Scope was removed before COMMIT. Never accept staged same-connection rows.
    if !store.connection.is_autocommit() {
        return Err(Error::Busy);
    }
    let fresh = Store::open_read_only(store.database_path())?;
    fresh.consistent_read(|reader| {
        native_identity(&reader.connection, authority, &ids)?;
        rows.verify(&reader.connection)?;
        let (revoked, expected) =
            crate::agent_process::journal::native_revoke_fact(&reader.connection, flow, nonce)?;
        let actual =
            crate::store::find_event(&reader.connection, &entry.event_id)?.ok_or(Error::Busy)?;
        if !revoked
            || !entry.same_content(&expected)
            || event::canonical_encode(&entry)? != event::canonical_encode(&actual)?
        {
            return Err(Error::Busy);
        }
        Ok(())
    })
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn own_native(
    store: &mut Store,
    authority: &Arc<Authority>,
    flow: &str,
    receipt: &crate::agent_process::Accepted,
) -> Result<()> {
    let operation = authority.lock.lock().map_err(|_| Error::Storage)?;
    if !operation
        .as_ref()
        .is_some_and(|lock| lock.proves(store.database_path(), &authority.operation))
    {
        return Err(Error::Busy);
    }
    let ids = family(&store.connection, &authority.flow)?;
    if !ids.iter().any(|id| id == flow) {
        return Err(Error::PermissionDenied);
    }
    let _locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(store.database_path(), id))
        .collect::<Result<Vec<_>>>()?;
    let context = store.integration_cleanup.clone();
    let tx = sql(store
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate))?;
    native_identity(&tx, authority, &ids)?;
    let events = crate::agent_process::journal::native_own_event(&tx, flow, receipt)?;
    let Some(new) = events.first() else {
        return crate::agent_process::journal::verify_native_owned_receipt(&tx, flow, receipt);
    };
    if events.len() != 1 {
        return Err(Error::Corrupt);
    }
    let entry = crate::store::prepare_uncommitted(&tx, new, None, None)?;
    let scope = Scope::install(&context, event_changes(&tx, &entry)?)?;
    crate::store::insert_prepared(&tx, &entry)?;
    crate::outbox::enqueue(&tx, &entry)?;
    sql(tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![flow, entry.seq, entry.hash, entry.ts],
    ))?;
    scope.verify(&tx)?;
    let rows = scope.receipt()?;
    let commit = NativeOwnCommitReceipt {
        operation: operation.as_ref().ok_or(Error::Busy)?,
        proof: receipt,
        ids,
        flow: flow.into(),
        entry,
        rows,
    };
    if sql(tx.commit()).is_ok() {
        return Ok(());
    }
    reconcile_native_own(store, authority, &commit)
}

#[cfg(any(windows, target_os = "linux"))]
struct NativeOwnCommitReceipt<'a> {
    operation: &'a crate::store::DriverLock,
    proof: &'a crate::agent_process::Accepted,
    ids: Vec<String>,
    flow: String,
    entry: Event,
    rows: Receipt,
}

#[cfg(any(windows, target_os = "linux"))]
fn reconcile_native_own(
    store: &Store,
    authority: &Authority,
    commit: &NativeOwnCommitReceipt<'_>,
) -> Result<()> {
    if !store.connection.is_autocommit() {
        return Err(Error::Busy);
    }
    if !commit
        .operation
        .proves(store.database_path(), &authority.operation)
    {
        return Err(Error::PermissionDenied);
    }
    let fresh = Store::open_read_only(store.database_path())?;
    fresh.consistent_read(|reader| {
        native_identity(&reader.connection, authority, &commit.ids)?;
        commit.rows.verify(&reader.connection)?;
        crate::agent_process::journal::verify_native_owned_receipt(
            &reader.connection,
            &commit.flow,
            commit.proof,
        )?;
        let (_, expected) = crate::agent_process::journal::native_own_fact(
            &reader.connection,
            &commit.flow,
            commit.proof,
        )?;
        let actual = crate::store::find_event(&reader.connection, &commit.entry.event_id)?
            .ok_or(Error::Busy)?;
        if !commit.entry.same_content(&expected)
            || event::canonical_encode(&actual)? != event::canonical_encode(&commit.entry)?
            || !crate::agent_process::journal::native_own_event(
                &reader.connection,
                &commit.flow,
                commit.proof,
            )?
            .is_empty()
        {
            return Err(Error::Busy);
        }
        Ok(())
    })
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../tests/support/m3_secret_native_cleanup_independent.rs"]
mod secret_native_independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../tests/support/m3_secret_native_own_independent.rs"]
mod native_own_independent;

#[cfg(all(test, target_os = "linux", feature = "test-hooks"))]
#[path = "../../tests/support/m3_linux_native_independent.rs"]
mod linux_independent;

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "../../tests/support/m3_windows_fullcustody_independent.rs"]
mod windows_independent;

#[cfg(test)]
#[path = "../../tests/support/m3_cleanup_code_proof_independent.rs"]
mod code_independent;

#[cfg(all(test, feature = "test-hooks"))]
#[path = "../../tests/support/m3_combined_code_stop_independent.rs"]
mod combined_code_stop_independent;
