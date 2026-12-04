//! Sealed, caller-bound conversation origins. No load/driver authority here.
//!
//! Native load, full canonical replay and post-load operation membership remain
//! separate gates. These APIs inspect the original authenticated session only.
use super::facade::{Caller, Integration, OperationView};
use crate::{Error, Result, store::sql};
use rusqlite::{OptionalExtension, params};
use std::fmt;

/// Server-minted view identity. A public ID is not an old Caller or controller.
/// Deliberately neither serializable, deserializable nor constructible from fields.
pub struct Conversation {
    installation: String,
    principal: String,
    caller_session: String,
    origin_session: String,
    id: String,
}
impl fmt::Debug for Conversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Conversation([identity omitted])")
    }
}
impl Conversation {
    /// Public opaque display/reference identity, never an execution capability.
    pub fn id(&self) -> &str {
        &self.id
    }
    fn check(&self, caller: &Caller) -> Result<()> {
        if self.installation != caller.installation
            || self.principal != caller.principal
            || self.caller_session != caller.session
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }
}
fn origin(id: &str) -> Result<String> {
    let tail = id
        .strip_prefix("acp_")
        .filter(|s| {
            s.len() == 32
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(Error::PermissionDenied)?;
    Ok(format!("ses_{tail}"))
}
fn mint(caller: &Caller, origin_session: String) -> Result<Conversation> {
    let tail = origin_session.strip_prefix("ses_").ok_or(Error::Corrupt)?;
    let id = format!("acp_{tail}");
    if origin(&id)? != origin_session {
        return Err(Error::Corrupt);
    }
    Ok(Conversation {
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        caller_session: caller.session.clone(),
        origin_session,
        id,
    })
}
impl Integration {
    /// Read-only origin handle for this already authenticated caller. Creating
    /// this object writes no session, flow, event, key or model usage.
    pub fn new_conversation(&self, caller: &Caller) -> Result<Conversation> {
        self.store.consistent_read(|store| {
            caller.check(&store.connection, None)?;
            mint(caller, caller.session.clone())
        })
    }
    /// Authenticate an original session's ownership using a newly authenticated
    /// caller. Never restore Caller.session from an untrusted wire ID. This is
    /// not native session/load or acquisition of an old driver's capability.
    pub fn load_conversation(&self, caller: &Caller, id: &str) -> Result<Conversation> {
        self.store.consistent_read(|store| {
            caller.check(&store.connection, None)?;
            let session = origin(id)?;
            crate::recovery::scan(store)?;
            super::storage::preflight(&store.connection)?;
            let owner: Option<String> = sql(store
                .connection
                .query_row(
                    "SELECT principal_id FROM integration_sessions WHERE session_id=?1",
                    [&session],
                    |r| r.get(0),
                )
                .optional())?;
            if owner.as_deref() != Some(&caller.principal) {
                return Err(Error::PermissionDenied);
            }
            let handle = mint(caller, session)?;
            // Do not disclose even a member ID when its frozen scope was revoked.
            self.origin_operations(caller, &handle)?;
            Ok(handle)
        })
    }
    /// Current authorized operation views created by the original authenticated
    /// session, in immutable admission order. This is origin membership only,
    /// not complete conversation replay or post-load alias membership. No
    /// controller/answer data/private binding fingerprints are returned.
    pub fn origin_operations(
        &self,
        caller: &Caller,
        conversation: &Conversation,
    ) -> Result<Vec<OperationView>> {
        self.store.consistent_read(|store| {
            caller.check(&store.connection,None)?;
            conversation.check(caller)?;
            crate::recovery::scan(store)?;
            super::storage::preflight(&store.connection)?;
            let owner:Option<String>=sql(store.connection.query_row(
                "SELECT principal_id FROM integration_sessions WHERE session_id=?1",
                [&conversation.origin_session],|r|r.get(0)).optional())?;
            if owner.as_deref()!=Some(&caller.principal) {return Err(Error::PermissionDenied);}
            let operations={let mut q=sql(store.connection.prepare(
                "SELECT o.operation_id FROM integration_operations o JOIN event_log e ON e.flow_instance_id=o.flow_id AND e.kind='IntegrationOperationBound' WHERE o.principal_id=?1 AND o.session_id=?2 ORDER BY e.seq"))?;
                sql(q.query_map(params![caller.principal,conversation.origin_session],|r|r.get::<_,String>(0)))?
                    .collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Storage)?};
            operations.iter().map(|id|self.inspect(caller,id)).collect()
        })
    }
}
