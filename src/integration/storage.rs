//! Opt-in storage foundation. Dispatch stays closed until guarded admission.
use crate::{
    Error, Result,
    store::{Store, sql},
};
use rusqlite::{Connection, TransactionBehavior, params};

/// Authenticate the currently supported, pre-admission integration format.
/// Schema10 is never an implicit upgrade or an execution authorization.
pub(crate) fn preflight(connection: &Connection) -> Result<()> {
    let installation: Vec<(String, i64)> = {
        let mut statement = sql(connection.prepare(
            "SELECT installation_id,format_version FROM integration_installation WHERE singleton=1",
        ))?;
        sql(statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?
            .collect::<rusqlite::Result<_>>()
            .map_err(|_| Error::Corrupt)?
    };
    if installation.len() != 1
        || installation[0].1 != 1
        || installation[0].0.len() != 32
        || !installation[0]
            .0
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Corrupt);
    }
    // Preparing every projection also refuses missing/foreign table shapes on
    // read-only inspection. PRAGMA integrity/FK checks alone cannot establish it.
    for query in [
        "SELECT principal_id,credential_salt,credential_verifier,enabled FROM integration_principals LIMIT 0",
        "SELECT workflow_id,revision,bundle FROM integration_catalog LIMIT 0",
        "SELECT principal_id,workflow_id,revision FROM integration_scopes LIMIT 0",
        "SELECT session_id,principal_id,phase FROM integration_sessions LIMIT 0",
        "SELECT operation_id,flow_id,principal_id,session_id,workflow_id,revision,idempotency_key,request_fingerprint FROM integration_operations LIMIT 0",
        "SELECT operation_id,principal_id,session_id,epoch,phase FROM integration_controllers LIMIT 0",
    ] {
        sql(connection.prepare(query))?;
    }
    if super::guard::installed(connection)? {
        super::guard::verify(connection)?;
    }
    super::admission::verify(connection)?;
    let version: i32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    if version == 11 {
        super::question_storage::verify(connection)?;
    } else {
        let future:bool=sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM event_log WHERE kind IN ('QuestionRequested','QuestionAnswered','QuestionResumed','QuestionConsumed'))",[],|r|r.get(0)))?;
        if future {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

impl Store {
    /// Explicit local operator action, never invoked by open/inspect/requests.
    /// Creates only metadata; does not admit a flow or mint caller authority.
    pub fn enable_integration(&mut self) -> Result<()> {
        if sql(self.connection.is_readonly("main"))? {
            return Err(Error::Storage);
        }
        self.verify_chain()?;
        let version: i32 = sql(self
            .connection
            .query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if version == 11 {
            preflight(&self.connection)?;
            self.schema_version = 11;
            return Ok(());
        }
        if version != 9 && version != 10 {
            return Err(Error::Corrupt);
        }
        let tx = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        // Recheck after taking the write lock; another explicit setup may win.
        let current: i32 = sql(tx.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if current == 10 {
            preflight(&tx)?;
        } else if current == 9 {
            sql(tx.execute_batch(include_str!("../../migrations/010_integration.sql")))?;
            sql(tx.execute(
                "INSERT INTO integration_installation VALUES(1,?1,1)",
                params![uuid::Uuid::new_v4().simple().to_string()],
            ))?;
            preflight(&tx)?;
        } else {
            return Err(Error::Corrupt);
        }
        super::guard::install(&tx)?;
        sql(tx.commit())?;
        self.schema_version = 10;
        Ok(())
    }
    /// Separate trusted operator opt-in. Normal integration setup remains10.
    pub fn enable_integration_questions(&mut self) -> Result<()> {
        if sql(self.connection.is_readonly("main"))? {
            return Err(Error::Storage);
        }
        self.verify_chain()?;
        let tx = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let version: i32 = sql(tx.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if !matches!(version, 10 | 11) {
            return Err(Error::Transition);
        }
        preflight(&tx)?;
        super::guard::verify(&tx)?;
        if version == 10 {
            sql(tx.execute_batch(super::question_storage::MIGRATION))?;
            super::question_storage::install(&tx)?;
            if super::guard::version(&tx)? == 2 {
                super::guard2::install_table_gates(&tx)?;
            }
        }
        preflight(&tx)?;
        sql(tx.commit())?;
        self.schema_version = 11;
        Ok(())
    }
}
