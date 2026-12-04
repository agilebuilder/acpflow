//! Explicit offline guard upgrade. Backup facts are never caller authority.
use crate::{
    Error, Result,
    store::{Store, sql},
    vault::private_file::PrivateFile,
};
use rusqlite::{Connection, types::ValueRef};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    path::Path,
    time::{Duration, Instant},
};

#[derive(PartialEq, Eq)]
struct LogicalSnapshot {
    schema: [u8; 32],
    tables: BTreeMap<String, [u8; 32]>,
}
fn framed(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}
fn digest_query(connection: &Connection, query: &str) -> Result<[u8; 32]> {
    let mut statement = sql(connection.prepare(query))?;
    let columns = statement.column_count();
    let mut rows = sql(statement.query([]))?;
    let mut hash = Sha256::new();
    while let Some(row) = sql(rows.next())? {
        hash.update([0xff]);
        for index in 0..columns {
            match sql(row.get_ref(index))? {
                ValueRef::Null => hash.update([0]),
                ValueRef::Integer(value) => {
                    hash.update([1]);
                    hash.update(value.to_be_bytes());
                }
                ValueRef::Real(value) => {
                    hash.update([2]);
                    hash.update(value.to_bits().to_be_bytes());
                }
                ValueRef::Text(value) => {
                    hash.update([3]);
                    framed(&mut hash, value);
                }
                ValueRef::Blob(value) => {
                    hash.update([4]);
                    framed(&mut hash, value);
                }
            }
        }
    }
    Ok(hash.finalize().into())
}
fn snapshot(connection: &Connection) -> Result<LogicalSnapshot> {
    let schema = digest_query(
        connection,
        "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name,tbl_name,sql",
    )?;
    let names = {
        let mut statement=sql(connection.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name"))?;
        sql(statement.query_map([], |row| row.get::<_, String>(0)))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| Error::Corrupt)?
    };
    let mut tables = BTreeMap::new();
    for name in names {
        let escaped = name.replace('"', "\"\"");
        let query = format!("SELECT * FROM \"{escaped}\"");
        let columns = sql(connection.prepare(&query))?.column_count();
        if columns == 0 {
            return Err(Error::Corrupt);
        }
        let order = (1..=columns)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        tables.insert(
            name,
            digest_query(connection, &format!("{query} ORDER BY {order}"))?,
        );
    }
    tables.insert(
        "pragma:user_version".into(),
        digest_query(connection, "PRAGMA user_version")?,
    );
    tables.insert(
        "pragma:application_id".into(),
        digest_query(connection, "PRAGMA application_id")?,
    );
    Ok(LogicalSnapshot { schema, tables })
}

struct ProtectedBackup {
    // This capability anchors the protected parent throughout SQLite use.
    _namespace: PrivateFile,
    _identity: File,
    logical: LogicalSnapshot,
}
fn backup(store: &Store, path: &Path) -> Result<ProtectedBackup> {
    let namespace = PrivateFile::new(path).map_err(|_| Error::Configuration)?;
    let lock = namespace.try_lock().map_err(|_| Error::Busy)?;
    if namespace
        .read_if_exists()
        .map_err(|_| Error::Configuration)?
        .is_some()
    {
        return Err(Error::Conflict);
    }
    namespace
        .write(&[], false, &lock)
        .map_err(|_| Error::Configuration)?;
    let identity = namespace
        .pin_empty_database(&lock)
        .map_err(|_| Error::Configuration)?;
    let mut destination = sql(Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ))?;
    let _context = super::guard::register(&destination)?;
    sql(destination.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;"))?;
    let logical = store.consistent_read(|store| {
        let before = snapshot(&store.connection)?;
        {
            let copy = sql(rusqlite::backup::Backup::new(
                &store.connection,
                &mut destination,
            ))?;
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match sql(copy.step(128))? {
                    rusqlite::backup::StepResult::Done => break,
                    rusqlite::backup::StepResult::More => {}
                    _ => return Err(Error::Busy),
                }
                if Instant::now() >= deadline {
                    return Err(Error::Busy);
                }
            }
        }
        if snapshot(&destination)? != before {
            return Err(Error::Corrupt);
        }
        let integrity: String =
            sql(destination.query_row("PRAGMA integrity_check", [], |row| row.get(0)))?;
        if integrity != "ok" {
            return Err(Error::Corrupt);
        }
        Ok(before)
    })?;
    destination.close().map_err(|_| Error::Storage)?;
    if identity.metadata().map_err(|_| Error::Storage)?.len() == 0 {
        return Err(Error::Corrupt);
    }
    drop(lock);
    Ok(ProtectedBackup {
        _namespace: namespace,
        _identity: identity,
        logical,
    })
}

fn closed(store: &Store) -> Result<()> {
    crate::recovery::scan(store)?;
    let unsettled:bool=sql(store.connection.query_row("SELECT EXISTS(SELECT 1 FROM integration_controllers WHERE phase!='detached') OR EXISTS(SELECT 1 FROM secret_pins WHERE released!=1)",[],|row|row.get(0)))?;
    if unsettled {
        return Err(Error::Busy);
    }
    for flow in store.flows()? {
        if !flow.status.terminal() {
            return Err(Error::Busy);
        }
        for node in store.nodes(&flow.id)? {
            if let Some(ledger) = store.code_ledger(&node.id)?
                && (ledger.episode.is_some()
                    || ledger.owner.is_some()
                    || !ledger.reserved.is_empty())
            {
                return Err(Error::Busy);
            }
        }
        let records = store.agent_launches(&flow.id)?;
        if records.iter().any(|record| !record.closed) {
            return Err(Error::Busy);
        }
        if store
            .events(Some(&flow.id))?
            .iter()
            .any(|event| event.kind == "process_spawned")
        {
            // These transport observations contain only PID, not the native
            // creation/episode identity. Even a same-node closed native record
            // cannot establish a unique one-to-one mapping across PID reuse.
            // Preserve the source until an authenticated mapping is available.
            return Err(Error::Busy);
        }
    }
    Ok(())
}
fn lock_ids(store: &Store) -> Result<std::collections::BTreeSet<String>> {
    let mut statement=sql(store.connection.prepare("SELECT id FROM flow_instances UNION SELECT operation_id FROM integration_operations ORDER BY 1"))?;
    sql(statement.query_map([], |row| row.get(0)))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|_| Error::Corrupt)
}

/// Trusted local operator action only. Never called by open/start/load or RPC.
/// A failed upgrade preserves the source and any new backup evidence; it does
/// not overwrite a backup or repair an unknown format. No execution is enabled.
pub fn guard2(database: &Path, backup_path: &Path) -> Result<u8> {
    if !database.is_absolute() || !backup_path.is_absolute() {
        return Err(Error::Configuration);
    }
    let store = Store::open_existing_integration(database)?;
    let format = super::guard::version(&store.connection)?;
    if format == 2 {
        store.consistent_read(|store| {
            super::storage::preflight(&store.connection)?;
            crate::recovery::scan(store)?;
            Ok(())
        })?;
        return Ok(2);
    }
    if format != 1 {
        return Err(Error::Corrupt);
    }
    super::upgrade_schema::verify(&store.connection, 1)?;
    store.consistent_read(closed)?;
    let ids = lock_ids(&store)?;
    let locks = ids
        .iter()
        .map(|id| Store::maintenance_lock(store.database_path(), id))
        .collect::<Result<Vec<_>>>()?;
    store.consistent_read(|store| {
        closed(store)?;
        if lock_ids(store)? != ids {
            return Err(Error::Busy);
        }
        Ok(())
    })?;
    let original = backup(&store, backup_path)?;
    crate::engine::fault_hook("guard-upgrade-after-backup", "guard2");
    let before = store.consistent_read(|store| {
        closed(store)?;
        super::upgrade_schema::verify(&store.connection, 1)?;
        if lock_ids(store)? != ids {
            return Err(Error::Busy);
        }
        snapshot(&store.connection)
    })?;
    if before != original.logical {
        return Err(Error::Conflict);
    }
    // The write transaction repeats closure and the complete logical comparison.
    // OS locks survive it, as do the original protected backup anchors.
    sql(store.connection.execute_batch("BEGIN IMMEDIATE"))?;
    let outcome = (|| {
        closed(&store)?;
        super::upgrade_schema::verify(&store.connection, 1)?;
        if lock_ids(&store)? != ids || snapshot(&store.connection)? != original.logical {
            return Err(Error::Conflict);
        }
        let schema = store.schema_version;
        crate::engine::fault_hook("guard-upgrade-before-install", "guard2");
        super::guard2::install(&store.connection)?;
        if schema == 11 {
            super::question_storage::upgrade_guard2(&store.connection)?;
        }
        crate::engine::fault_hook("guard-upgrade-after-install", "guard2");
        super::storage::preflight(&store.connection)?;
        crate::recovery::scan(&store)?;
        let after = snapshot(&store.connection)?;
        for (name, hash) in &original.logical.tables {
            if name != "integration_guard_format" && after.tables.get(name) != Some(hash) {
                return Err(Error::Corrupt);
            }
        }
        crate::engine::fault_hook("guard-upgrade-before-commit", "guard2");
        sql(store.connection.execute_batch("COMMIT"))?;
        crate::engine::fault_hook("guard-upgrade-after-commit", "guard2");
        Ok(2)
    })();
    if outcome.is_err() {
        let _ = store.connection.execute_batch("ROLLBACK");
    }
    drop(locks);
    outcome
}
