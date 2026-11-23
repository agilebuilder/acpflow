//! Transactional encrypted revisions and an independently replayed metadata audit.
use super::crypto::Sealed;
use crate::{
    Error, Result, event,
    store::{Store, sql},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionMetadata {
    pub name: String,
    pub revision: String,
    pub epoch: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub vault_uuid: String,
    pub active_epoch: u64,
    pub generation: u64,
    pub entries: Vec<RevisionMetadata>,
    pub epochs: BTreeMap<u64, String>,
    pub rotation: Option<Rotation>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub state: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub seq: i64,
    pub prev_hash: String,
    pub hash: String,
    pub ts: String,
    pub kind: String,
    pub payload: serde_json::Value,
}
impl AuditRecord {
    pub fn calculate_hash(&self) -> Result<String> {
        Ok(event::digest(
            event::canonical_encode(&(
                "acpflow/vault/audit/v1",
                self.seq,
                &self.prev_hash,
                &self.ts,
                &self.kind,
                &self.payload,
            ))?
            .as_bytes(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RevisionClaim {
    name: String,
    epoch: u64,
    hash: String,
    tombstone: bool,
}
#[derive(Default, Debug, Clone, PartialEq, Eq)]
struct Projection {
    meta: Option<(String, u64, u64)>,
    epochs: BTreeMap<u64, String>,
    names: BTreeMap<String, String>,
    revisions: BTreeMap<String, RevisionClaim>,
    rotation: Option<Rotation>,
}
#[derive(Debug, Clone)]
pub(crate) struct Snapshot {
    pub(crate) metadata: Metadata,
    pub(crate) revisions: BTreeMap<String, (String, u64, Sealed)>,
    pub(crate) tombstones: BTreeMap<String, String>,
    pub(crate) audit: Vec<AuditRecord>,
}
impl Snapshot {
    pub(crate) fn next_epoch(&self) -> Result<u64> {
        self.metadata
            .epochs
            .last_key_value()
            .ok_or(Error::Corrupt)?
            .0
            .checked_add(1)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(Error::Corrupt)
    }
    pub(crate) fn next_generation(&self) -> Result<u64> {
        self.metadata
            .generation
            .checked_add(1)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(Error::Corrupt)
    }
    pub(crate) fn live_epochs(&self) -> Vec<u64> {
        self.metadata
            .epochs
            .iter()
            .filter(|(_, state)| state.as_str() != "retired")
            .map(|(epoch, _)| *epoch)
            .collect()
    }
    pub(crate) fn head(&self) -> &str {
        self.audit
            .last()
            .map_or(event::GENESIS, |entry| entry.hash.as_str())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Collected {
        revision: String,
        ciphertext_hash: String,
    },
    Initialized {
        vault_uuid: String,
        active_epoch: u64,
        generation: u64,
    },
    Registered {
        name: String,
        revision: String,
        epoch: u64,
        ciphertext_hash: String,
    },
    RotationStarted {
        from_epoch: u64,
        to_epoch: u64,
        generation: u64,
    },
    Rewrapped {
        revision: String,
        from_epoch: u64,
        to_epoch: u64,
        previous_hash: String,
        ciphertext_hash: String,
    },
    RotationCompleted {
        from_epoch: u64,
        to_epoch: u64,
    },
    EpochRetired {
        epoch: u64,
        generation: u64,
    },
    PasswordRewrapped {
        generation: u64,
    },
}
impl Action {
    fn kind(&self) -> &'static str {
        match self {
            Self::Collected { .. } => "SecretCollected",
            Self::Initialized { .. } => "VaultInitialized",
            Self::Registered { .. } => "SecretRegistered",
            Self::RotationStarted { .. } => "VaultRotationStarted",
            Self::Rewrapped { .. } => "SecretRewrapped",
            Self::RotationCompleted { .. } => "VaultRotationCompleted",
            Self::EpochRetired { .. } => "VaultEpochRetired",
            Self::PasswordRewrapped { .. } => "VaultPasswordRewrapped",
        }
    }
    fn apply(&self, projection: &mut Projection) -> Result<()> {
        match self {
            Self::Collected {
                revision,
                ciphertext_hash,
            } => {
                if projection.names.values().any(|active| active == revision) {
                    return Err(Error::Corrupt);
                }
                let claim = projection
                    .revisions
                    .get_mut(revision)
                    .ok_or(Error::Corrupt)?;
                if claim.tombstone || claim.hash != *ciphertext_hash {
                    return Err(Error::Corrupt);
                }
                claim.tombstone = true;
            }
            Self::Initialized {
                vault_uuid,
                active_epoch,
                generation,
            } => {
                if projection.meta.is_some()
                    || !valid_id(vault_uuid)
                    || *active_epoch != 1
                    || *generation != 1
                {
                    return Err(Error::Corrupt);
                }
                projection.meta = Some((vault_uuid.clone(), *active_epoch, *generation));
                projection.epochs.insert(1, "active".into());
            }
            Self::Registered {
                name,
                revision,
                epoch,
                ciphertext_hash,
            } => {
                let (_, active, _) = projection.meta.as_ref().ok_or(Error::Corrupt)?;
                if !valid_name(name)
                    || !valid_id(revision)
                    || *epoch != *active
                    || !valid_hash(ciphertext_hash)
                    || projection.revisions.contains_key(revision)
                    || !projection.names.contains_key(name) && projection.names.len() >= 64
                {
                    return Err(Error::Corrupt);
                }
                projection.names.insert(name.clone(), revision.clone());
                projection.revisions.insert(
                    revision.clone(),
                    RevisionClaim {
                        name: name.clone(),
                        epoch: *epoch,
                        hash: ciphertext_hash.clone(),
                        tombstone: false,
                    },
                );
            }
            Self::RotationStarted {
                from_epoch,
                to_epoch,
                generation,
            } => {
                let meta = projection.meta.as_mut().ok_or(Error::Corrupt)?;
                if projection.rotation.is_some()
                    || projection
                        .epochs
                        .values()
                        .filter(|s| s.as_str() != "retired")
                        .count()
                        != 1
                    || meta.1 != *from_epoch
                    || projection
                        .epochs
                        .last_key_value()
                        .ok_or(Error::Corrupt)?
                        .0
                        .checked_add(1)
                        != Some(*to_epoch)
                    || meta.2.checked_add(1) != Some(*generation)
                {
                    return Err(Error::Corrupt);
                }
                projection.epochs.insert(*from_epoch, "decrypt_only".into());
                projection.epochs.insert(*to_epoch, "active".into());
                meta.1 = *to_epoch;
                meta.2 = *generation;
                projection.rotation = Some(Rotation {
                    from_epoch: *from_epoch,
                    to_epoch: *to_epoch,
                    state: "rewrapping".into(),
                });
            }
            Self::Rewrapped {
                revision,
                from_epoch,
                to_epoch,
                previous_hash,
                ciphertext_hash,
            } => {
                let rotation = projection.rotation.as_ref().ok_or(Error::Corrupt)?;
                let claim = projection
                    .revisions
                    .get_mut(revision)
                    .ok_or(Error::Corrupt)?;
                if claim.tombstone
                    || rotation.state != "rewrapping"
                    || rotation.from_epoch != *from_epoch
                    || rotation.to_epoch != *to_epoch
                    || claim.epoch != *from_epoch
                    || claim.hash != *previous_hash
                    || !valid_hash(ciphertext_hash)
                {
                    return Err(Error::Corrupt);
                }
                claim.epoch = *to_epoch;
                claim.hash.clone_from(ciphertext_hash);
            }
            Self::RotationCompleted {
                from_epoch,
                to_epoch,
            } => {
                let rotation = projection.rotation.as_mut().ok_or(Error::Corrupt)?;
                if rotation.state != "rewrapping"
                    || rotation.from_epoch != *from_epoch
                    || rotation.to_epoch != *to_epoch
                    || projection
                        .revisions
                        .values()
                        .any(|claim| !claim.tombstone && claim.epoch == *from_epoch)
                {
                    return Err(Error::Corrupt);
                }
                rotation.state = "complete".into();
            }
            Self::EpochRetired { epoch, generation } => {
                let rotation = projection.rotation.as_ref().ok_or(Error::Corrupt)?;
                let meta = projection.meta.as_mut().ok_or(Error::Corrupt)?;
                if rotation.from_epoch != *epoch
                    || rotation.state != "complete"
                    || meta.1 == *epoch
                    || meta.2.checked_add(1) != Some(*generation)
                    || projection
                        .revisions
                        .values()
                        .any(|claim| !claim.tombstone && claim.epoch == *epoch)
                {
                    return Err(Error::Corrupt);
                }
                projection.epochs.insert(*epoch, "retired".into());
                meta.2 = *generation;
                projection.rotation = None;
            }
            Self::PasswordRewrapped { generation } => {
                let meta = projection.meta.as_mut().ok_or(Error::Corrupt)?;
                if meta.2.checked_add(1) != Some(*generation) {
                    return Err(Error::Corrupt);
                }
                meta.2 = *generation;
            }
        }
        Ok(())
    }
}
pub(crate) fn valid_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|value| !value.is_nil() && value.to_string() == id)
}
pub fn valid_revision(id: &str) -> bool {
    valid_id(id)
}
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn sealed_hash(sealed: &Sealed) -> String {
    let mut hash = Sha256::new();
    hash.update(b"acpflow/vault/ciphertext/v1\0");
    hash.update(sealed.nonce);
    hash.update(&sealed.ciphertext);
    format!("{:x}", hash.finalize())
}

fn decoded<T>(value: rusqlite::Result<T>) -> Result<T> {
    value.map_err(|error| match error {
        rusqlite::Error::InvalidColumnType(..)
        | rusqlite::Error::Utf8Error(..)
        | rusqlite::Error::IntegralValueOutOfRange(..)
        | rusqlite::Error::FromSqlConversionFailure(..) => Error::Corrupt,
        _ => Error::Storage,
    })
}
fn positive(value: i64) -> Result<u64> {
    if value <= 0 {
        Err(Error::Corrupt)
    } else {
        Ok(value as u64)
    }
}
fn integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Corrupt)
}

/// Caller supplies one SQLite read/write transaction for a consistent snapshot.
pub(crate) fn read(connection: &Connection) -> Result<Option<Snapshot>> {
    let version: i32 = sql(connection.query_row("PRAGMA user_version", [], |row| row.get(0)))?;
    if version < 8 {
        let tables: i64 = sql(connection.query_row("SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name IN ('vault_meta','vault_epochs','vault_revisions','vault_names','secret_bindings','secret_pins','vault_rotation','vault_audit')", [], |row| row.get(0)))?;
        return if tables == 0 {
            Ok(None)
        } else {
            Err(Error::Corrupt)
        };
    }
    let mut expected = Projection::default();
    let mut audit = Vec::new();
    let mut previous = event::GENESIS.to_string();
    // CASE bounds precede Rust allocations for hostile persisted blobs/text.
    let mut statement = sql(connection.prepare(
        "SELECT seq,
        CASE WHEN length(prev_hash)=64 THEN prev_hash END,
        CASE WHEN length(hash)=64 THEN hash END,
        CASE WHEN length(CAST(ts AS BLOB)) BETWEEN 1 AND 128 THEN ts END,
        CASE WHEN length(CAST(kind AS BLOB)) BETWEEN 1 AND 64 THEN kind END,
        CASE WHEN length(CAST(payload AS BLOB))<=4096 THEN payload END
        FROM vault_audit ORDER BY seq",
    ))?;
    let mut rows = sql(statement.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let seq: i64 = decoded(row.get(0))?;
        let payload: String = decoded(row.get(5))?;
        let record = AuditRecord {
            seq,
            prev_hash: decoded(row.get(1))?,
            hash: decoded(row.get(2))?,
            ts: decoded(row.get(3))?,
            kind: decoded(row.get(4))?,
            payload: serde_json::from_str(&payload).map_err(|_| Error::Corrupt)?,
        };
        if seq
            != i64::try_from(audit.len())
                .map_err(|_| Error::Corrupt)?
                .checked_add(1)
                .ok_or(Error::Corrupt)?
            || record.prev_hash != previous
            || record.ts.is_empty()
            || !valid_hash(&record.hash)
            || record.calculate_hash()? != record.hash
        {
            return Err(Error::Corrupt);
        }
        let action: Action = serde_json::from_str(&payload).map_err(|_| Error::Corrupt)?;
        if record.kind != action.kind() {
            return Err(Error::Corrupt);
        }
        action.apply(&mut expected)?;
        previous = record.hash.clone();
        audit.push(record);
    }
    drop(rows);
    drop(statement);
    let mut actual = Projection::default();
    let meta = decoded(
        connection
            .query_row(
                "SELECT CASE WHEN length(vault_uuid)=36 THEN vault_uuid END,active_epoch,generation FROM vault_meta WHERE singleton=1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional(),
    )?;
    actual.meta = meta
        .map(|(id, active, generation)| -> Result<(String, u64, u64)> {
            Ok((id, positive(active)?, positive(generation)?))
        })
        .transpose()?;
    let meta_count: i64 =
        sql(connection.query_row("SELECT COUNT(*) FROM vault_meta", [], |row| row.get(0)))?;
    if meta_count != i64::from(actual.meta.is_some()) {
        return Err(Error::Corrupt);
    }
    let mut statement = sql(connection.prepare(
        "SELECT epoch,
        CASE WHEN length(CAST(state AS BLOB))<=32 THEN state END FROM vault_epochs ORDER BY epoch",
    ))?;
    let mut rows = sql(statement.query([]))?;
    while let Some(row) = sql(rows.next())? {
        actual
            .epochs
            .insert(positive(decoded(row.get(0))?)?, decoded(row.get(1))?);
    }
    drop(rows);
    drop(statement);
    let mut revisions = BTreeMap::new();
    let mut tombstones = BTreeMap::new();
    let mut statement = sql(connection.prepare(
        "SELECT
        CASE WHEN length(revision)=36 THEN revision END,
        CASE WHEN length(CAST(name AS BLOB)) BETWEEN 1 AND 128 THEN name END,epoch,
        CASE WHEN length(nonce)=24 THEN nonce END,
        CASE WHEN length(ciphertext) BETWEEN 24 AND 16400 THEN ciphertext END,
        CASE WHEN length(ciphertext_hash)=64 THEN ciphertext_hash END,tombstone
        FROM vault_revisions ORDER BY revision",
    ))?;
    let mut rows = sql(statement.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let revision: String = decoded(row.get(0))?;
        let name: String = decoded(row.get(1))?;
        let epoch = positive(decoded(row.get(2))?)?;
        let nonce: Option<Vec<u8>> = decoded(row.get(3))?;
        let ciphertext: Option<Vec<u8>> = decoded(row.get(4))?;
        let hash: String = decoded(row.get(5))?;
        let tombstone: i64 = decoded(row.get(6))?;
        let null_material: bool = sql(connection.query_row(
            "SELECT nonce IS NULL AND ciphertext IS NULL FROM vault_revisions WHERE revision=?1",
            [&revision],
            |row| row.get(0),
        ))?;
        if tombstone == 1 {
            if !null_material || !valid_hash(&hash) {
                return Err(Error::Corrupt);
            }
            actual.revisions.insert(
                revision.clone(),
                RevisionClaim {
                    name: name.clone(),
                    epoch,
                    hash,
                    tombstone: true,
                },
            );
            tombstones.insert(revision, name);
            continue;
        }
        let nonce = nonce.ok_or(Error::Corrupt)?;
        let ciphertext = ciphertext.ok_or(Error::Corrupt)?;
        if tombstone != 0 || !(24..=16 * 1024 + 16).contains(&ciphertext.len()) {
            return Err(Error::Corrupt);
        }
        let sealed = Sealed {
            nonce: nonce.try_into().map_err(|_| Error::Corrupt)?,
            ciphertext,
        };
        if sealed_hash(&sealed) != hash {
            return Err(Error::Corrupt);
        }
        actual.revisions.insert(
            revision.clone(),
            RevisionClaim {
                name: name.clone(),
                epoch,
                hash,
                tombstone: false,
            },
        );
        revisions.insert(revision, (name, epoch, sealed));
    }
    drop(rows);
    drop(statement);
    let mut statement = sql(connection.prepare(
        "SELECT
        CASE WHEN length(CAST(name AS BLOB)) BETWEEN 1 AND 128 THEN name END,
        CASE WHEN length(revision)=36 THEN revision END FROM vault_names ORDER BY name",
    ))?;
    let mut rows = sql(statement.query([]))?;
    while let Some(row) = sql(rows.next())? {
        actual
            .names
            .insert(decoded(row.get(0))?, decoded(row.get(1))?);
    }
    drop(rows);
    drop(statement);
    let mut statement = sql(connection.prepare(
        "SELECT singleton,from_epoch,to_epoch,
        CASE WHEN length(state)<=32 THEN state END FROM vault_rotation",
    ))?;
    let mut rows = sql(statement.query([]))?;
    while let Some(row) = sql(rows.next())? {
        if actual.rotation.is_some() || decoded::<i64>(row.get(0))? != 1 {
            return Err(Error::Corrupt);
        }
        actual.rotation = Some(Rotation {
            from_epoch: positive(decoded(row.get(1))?)?,
            to_epoch: positive(decoded(row.get(2))?)?,
            state: decoded(row.get(3))?,
        });
    }
    if actual != expected {
        return Err(Error::Corrupt);
    }
    let Some((vault_uuid, active_epoch, generation)) = actual.meta else {
        let pins: i64 = sql(connection.query_row(
            "SELECT (SELECT COUNT(*) FROM secret_bindings)+(SELECT COUNT(*) FROM secret_pins)",
            [],
            |row| row.get(0),
        ))?;
        if pins != 0 {
            return Err(Error::Corrupt);
        }
        return Ok(None);
    };
    let entries = actual
        .names
        .into_iter()
        .map(|(name, revision)| {
            let epoch = actual.revisions.get(&revision).ok_or(Error::Corrupt)?.epoch;
            Ok(RevisionMetadata {
                name,
                revision,
                epoch,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(Snapshot {
        metadata: Metadata {
            vault_uuid,
            active_epoch,
            generation,
            entries,
            epochs: actual.epochs,
            rotation: actual.rotation,
        },
        revisions,
        tombstones,
        audit,
    }))
}

fn append(connection: &Connection, previous: Option<&Snapshot>, action: &Action) -> Result<()> {
    let mut record = AuditRecord {
        seq: previous.map_or(Ok(1), |snapshot| {
            snapshot
                .audit
                .last()
                .ok_or(Error::Corrupt)?
                .seq
                .checked_add(1)
                .ok_or(Error::Corrupt)
        })?,
        prev_hash: previous.map_or(event::GENESIS, Snapshot::head).into(),
        hash: String::new(),
        ts: event::timestamp(),
        kind: action.kind().into(),
        payload: serde_json::to_value(action).map_err(|_| Error::Corrupt)?,
    };
    record.hash = record.calculate_hash()?;
    sql(connection.execute(
        "INSERT INTO vault_audit(seq,prev_hash,hash,ts,kind,payload) VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            record.seq,
            record.prev_hash,
            record.hash,
            record.ts,
            record.kind,
            event::canonical_encode(&record.payload)?
        ],
    ))?;
    Ok(())
}

impl Store {
    pub(crate) fn vault_collect(
        &mut self,
        previous: &Snapshot,
        revision: &str,
    ) -> Result<Snapshot> {
        // A repeated erase must not conceal corrupted release projections.
        crate::recovery::scan(self)?;
        if previous.tombstones.contains_key(revision) {
            return Ok(previous.clone());
        }
        let (_, _, sealed) = previous.revisions.get(revision).ok_or(Error::Conflict)?;
        let hash = sealed_hash(sealed);
        self.vault_mutate(previous,Action::Collected{revision:revision.into(),ciphertext_hash:hash},|tx|{
            let active:bool=sql(tx.query_row("SELECT EXISTS(SELECT 1 FROM vault_names WHERE revision=?1) OR EXISTS(SELECT 1 FROM secret_pins WHERE revision=?1 AND released=0)",[revision],|row|row.get(0)))?;
            if active {return Err(Error::Busy);}
            // Read-only release verification repeats under the write snapshot;
            // another process cannot change a pin between this check and erase.
            let mut query=sql(tx.prepare("SELECT DISTINCT flow_instance_id FROM secret_pins WHERE revision=?1"))?;
            let flows=sql(query.query_map([revision],|row|row.get::<_,String>(0)))?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Storage)?;
            for id in flows {super::bindings::verify(tx,&crate::store::get_flow(tx,&id)?)?;}
            sql(tx.execute("UPDATE vault_revisions SET nonce=NULL,ciphertext=NULL,tombstone=1 WHERE revision=?1",[revision]))?;
            Ok(())
        })
    }
    fn vault_mutate(
        &mut self,
        previous: &Snapshot,
        action: Action,
        update: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<Snapshot> {
        let transaction = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let current = read(&transaction)?.ok_or(Error::Corrupt)?;
        if current.metadata != previous.metadata || current.head() != previous.head() {
            return Err(Error::Conflict);
        }
        update(&transaction)?;
        append(&transaction, Some(&current), &action)?;
        let result = read(&transaction)?.ok_or(Error::Corrupt)?;
        sql(transaction.commit())?;
        Ok(result)
    }
    pub(crate) fn vault_begin_rotation(&mut self, previous: &Snapshot) -> Result<Snapshot> {
        if previous.metadata.rotation.is_some() || previous.live_epochs().len() != 1 {
            return Err(Error::Conflict);
        }
        let old = previous.metadata.active_epoch;
        let new = previous.next_epoch()?;
        let generation = previous.next_generation()?;
        self.vault_mutate(previous, Action::RotationStarted { from_epoch: old, to_epoch: new, generation }, |tx| {
            sql(tx.execute("UPDATE vault_epochs SET state='decrypt_only' WHERE epoch=?1", [integer(old)?]))?;
            sql(tx.execute("INSERT INTO vault_epochs(epoch,state) VALUES(?1,'active')", [integer(new)?]))?;
            sql(tx.execute("UPDATE vault_meta SET active_epoch=?1,generation=?2 WHERE singleton=1", params![integer(new)?,integer(generation)?]))?;
            sql(tx.execute("INSERT INTO vault_rotation(singleton,from_epoch,to_epoch,state) VALUES(1,?1,?2,'rewrapping')", params![integer(old)?,integer(new)?]))?;
            Ok(())
        })
    }
    pub(crate) fn vault_rewrap(
        &mut self,
        previous: &Snapshot,
        revision: &str,
        sealed: &Sealed,
    ) -> Result<Snapshot> {
        let rotation = previous.metadata.rotation.as_ref().ok_or(Error::Conflict)?;
        let (_, old_epoch, old_sealed) = previous.revisions.get(revision).ok_or(Error::Corrupt)?;
        if rotation.state != "rewrapping"
            || *old_epoch != rotation.from_epoch
            || !(24..=16400).contains(&sealed.ciphertext.len())
        {
            return Err(Error::Conflict);
        }
        let hash = sealed_hash(sealed);
        self.vault_mutate(previous, Action::Rewrapped { revision: revision.into(), from_epoch: *old_epoch,
            to_epoch: rotation.to_epoch, previous_hash: sealed_hash(old_sealed), ciphertext_hash: hash.clone() }, |tx| {
            sql(tx.execute("UPDATE vault_revisions SET epoch=?2,nonce=?3,ciphertext=?4,ciphertext_hash=?5 WHERE revision=?1",
                params![revision,integer(rotation.to_epoch)?,sealed.nonce.as_slice(),sealed.ciphertext,hash]))?;
            Ok(())
        })
    }
    pub(crate) fn vault_complete_rotation(&mut self, previous: &Snapshot) -> Result<Snapshot> {
        let rotation = previous.metadata.rotation.as_ref().ok_or(Error::Conflict)?;
        if rotation.state != "rewrapping"
            || previous
                .revisions
                .values()
                .any(|(_, epoch, _)| *epoch == rotation.from_epoch)
        {
            return Err(Error::Conflict);
        }
        self.vault_mutate(
            previous,
            Action::RotationCompleted {
                from_epoch: rotation.from_epoch,
                to_epoch: rotation.to_epoch,
            },
            |tx| {
                sql(tx.execute(
                    "UPDATE vault_rotation SET state='complete' WHERE singleton=1",
                    [],
                ))?;
                Ok(())
            },
        )
    }
    pub(crate) fn vault_retire_epoch(
        &mut self,
        previous: &Snapshot,
        epoch: u64,
    ) -> Result<Snapshot> {
        let rotation = previous.metadata.rotation.as_ref().ok_or(Error::Conflict)?;
        if rotation.from_epoch != epoch
            || rotation.state != "complete"
            || previous.revisions.values().any(|(_, old, _)| *old == epoch)
        {
            return Err(Error::Conflict);
        }
        let generation = previous.next_generation()?;
        self.vault_mutate(previous, Action::EpochRetired { epoch, generation }, |tx| {
            sql(tx.execute(
                "UPDATE vault_epochs SET state='retired' WHERE epoch=?1",
                [integer(epoch)?],
            ))?;
            sql(tx.execute(
                "UPDATE vault_meta SET generation=?1 WHERE singleton=1",
                [integer(generation)?],
            ))?;
            sql(tx.execute("DELETE FROM vault_rotation WHERE singleton=1", []))?;
            Ok(())
        })
    }
    pub(crate) fn vault_password_rewrapped(&mut self, previous: &Snapshot) -> Result<Snapshot> {
        let generation = previous.next_generation()?;
        self.vault_mutate(previous, Action::PasswordRewrapped { generation }, |tx| {
            sql(tx.execute(
                "UPDATE vault_meta SET generation=?1 WHERE singleton=1",
                [integer(generation)?],
            ))?;
            Ok(())
        })
    }
    /// Locked-vault metadata reads require no key-file or password. Values and
    /// ciphertext are omitted from this public management/freeze view.
    pub fn vault_metadata(&self) -> Result<Option<Metadata>> {
        let transaction = sql(self.connection.unchecked_transaction())?;
        let snapshot = read(&transaction)?;
        sql(transaction.commit())?;
        Ok(snapshot.map(|snapshot| snapshot.metadata))
    }
    pub fn vault_audit(&self) -> Result<Vec<AuditRecord>> {
        let transaction = sql(self.connection.unchecked_transaction())?;
        let snapshot = read(&transaction)?;
        sql(transaction.commit())?;
        Ok(snapshot.map_or_else(Vec::new, |snapshot| snapshot.audit))
    }
    pub(crate) fn vault_snapshot(&self) -> Result<Option<Snapshot>> {
        let transaction = sql(self.connection.unchecked_transaction())?;
        let snapshot = read(&transaction)?;
        sql(transaction.commit())?;
        Ok(snapshot)
    }
    pub(crate) fn vault_initialize(&mut self, id: &str) -> Result<Snapshot> {
        if !valid_id(id) {
            return Err(Error::Corrupt);
        }
        let transaction = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        if read(&transaction)?.is_some() {
            return Err(Error::Conflict);
        }
        sql(transaction.execute(
            "INSERT INTO vault_meta(singleton,vault_uuid,active_epoch,generation) VALUES(1,?1,1,1)",
            [id],
        ))?;
        sql(transaction.execute(
            "INSERT INTO vault_epochs(epoch,state) VALUES(1,'active')",
            [],
        ))?;
        append(
            &transaction,
            None,
            &Action::Initialized {
                vault_uuid: id.into(),
                active_epoch: 1,
                generation: 1,
            },
        )?;
        let snapshot = read(&transaction)?.ok_or(Error::Corrupt)?;
        sql(transaction.commit())?;
        Ok(snapshot)
    }
    pub(crate) fn vault_register(
        &mut self,
        previous: &Snapshot,
        name: &str,
        revision: &str,
        sealed: &Sealed,
    ) -> Result<Snapshot> {
        if !valid_name(name)
            || !valid_id(revision)
            || !(24..=16 * 1024 + 16).contains(&sealed.ciphertext.len())
        {
            return Err(Error::Corrupt);
        }
        let transaction = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let current = read(&transaction)?.ok_or(Error::Corrupt)?;
        if current.metadata != previous.metadata || current.head() != previous.head() {
            return Err(Error::Conflict);
        }
        if current.revisions.contains_key(revision)
            || current.metadata.entries.len() >= 64
                && !current
                    .metadata
                    .entries
                    .iter()
                    .any(|entry| entry.name == name)
        {
            return Err(Error::Conflict);
        }
        let epoch = i64::try_from(current.metadata.active_epoch).map_err(|_| Error::Corrupt)?;
        let hash = sealed_hash(sealed);
        sql(transaction.execute("INSERT INTO vault_revisions(revision,name,epoch,nonce,ciphertext,ciphertext_hash) VALUES(?1,?2,?3,?4,?5,?6)",
            params![revision,name,epoch,sealed.nonce.as_slice(),sealed.ciphertext,hash]))?;
        sql(transaction.execute("INSERT INTO vault_names(name,revision) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET revision=excluded.revision", params![name,revision]))?;
        append(
            &transaction,
            Some(&current),
            &Action::Registered {
                name: name.into(),
                revision: revision.into(),
                epoch: epoch as u64,
                ciphertext_hash: hash,
            },
        )?;
        let snapshot = read(&transaction)?.ok_or(Error::Corrupt)?;
        sql(transaction.commit())?;
        Ok(snapshot)
    }
}
