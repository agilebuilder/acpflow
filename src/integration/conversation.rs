//! Sealed caller-bound conversation views, admission and canonical history.
//!
//! Read-only loading never recreates an old Caller or controller. Native wire
//! load and active recovery remain separate gates.
use super::facade::{Caller, Integration, OperationView};
use crate::{Error, Result, store::sql};
use rusqlite::{OptionalExtension, params};
use std::fmt;
mod kernel;
mod privacy_v1;
pub use kernel::{ConversationError, ConversationHistory, ConversationItem, RetentionPolicy};

/// One consistent, authorized read for native load/current-view delivery.
/// Pending descriptions are a replacement view, never canonical history.
pub struct ConversationLoad {
    pub history: ConversationHistory,
    pub view: serde_json::Value,
}

/// Server-minted view identity. A public ID is not an old Caller or controller.
/// Deliberately neither serializable, deserializable nor constructible from fields.
pub struct Conversation {
    installation: String,
    principal: String,
    caller_session: String,
    origin_session: String,
    id: String,
    policy: RetentionPolicy,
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
    pub(crate) fn check(&self, caller: &Caller) -> Result<()> {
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
        policy: RetentionPolicy::default(),
    })
}
impl Integration {
    /// Read-only origin handle for this already authenticated caller. Creating
    /// this object writes no session, flow, event, key or model usage.
    pub fn new_conversation(&self, caller: &Caller) -> Result<Conversation> {
        self.store.consistent_read(|store| {
            caller.check(&store.connection, None)?;
            let mut context = mint(caller, caller.session.clone())?;
            if let Some(policy) = kernel::policy(&store.connection, context.id())? {
                context.policy = policy;
            }
            Ok(context)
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
            let mut handle = mint(caller, session)?;
            if let Some(policy) = kernel::policy(&store.connection, id)? {
                handle.policy = policy;
            }
            // Do not disclose even a member ID when its frozen scope was revoked.
            self.conversation_operations(caller, &handle)?;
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

impl Integration {
    pub(crate) fn operation_conversation(
        &self,
        caller: &Caller,
        operation: &str,
    ) -> Result<Option<String>> {
        self.store.consistent_read(|store| {
            let op = self.inspect(caller, operation)?;
            kernel::conversation_id(&store.connection, &op.flow_id)
        })
    }
    pub fn conversation_load(
        &self,
        caller: &Caller,
        context: &Conversation,
    ) -> std::result::Result<ConversationLoad, ConversationError> {
        self.store.consistent_read(|_| {
            Ok((|| -> std::result::Result<_, ConversationError> {
                let history = self.conversation_history(caller, context)?;
                self.load_view(caller, context, history)
            })())
        })?
    }
    fn load_view(
        &self,
        caller: &Caller,
        context: &Conversation,
        history: ConversationHistory,
    ) -> std::result::Result<ConversationLoad, ConversationError> {
        let mut cursors = serde_json::Map::new();
        for (operation, seq) in &history.operation_watermarks {
            let seq = seq.parse().map_err(|_| Error::Corrupt)?;
            cursors.insert(
                operation.clone(),
                serde_json::json!(super::replay::cursor(caller, operation, seq)?),
            );
        }
        let snapshot = history
            .current
            .as_ref()
            .map(|current| {
                let op = &current.operation;
                let profile = self.catalog_profile(caller, &op.workflow, &op.revision)?;
                if matches!(
                    profile.as_str(),
                    "approval_v1" | "permission_v1" | "interactive_v1"
                ) {
                    {
                        let mut value = self.approval_snapshot(caller, &op.operation_id)?;
                        value["output"] =
                            serde_json::to_value(&current.output).map_err(|_| Error::Corrupt)?;
                        Ok(value)
                    }
                } else {
                    serde_json::to_value(current).map_err(|_| Error::Corrupt)
                }
            })
            .transpose()?;
        let view = serde_json::json!({"v":1,"kind":"current","conversationId":context.id(),"sourceWatermark":history.source_watermark,"operationCursors":cursors,"snapshot":snapshot});
        Ok(ConversationLoad { history, view })
    }
    /// Internal carrier projection, after batch read exclusions and membership
    /// revalidation. Withheld terminal sources are barriers, not retention loss.
    pub(crate) fn conversation_load_released(
        &self,
        caller: &Caller,
        context: &Conversation,
        released: &std::collections::BTreeSet<String>,
    ) -> std::result::Result<ConversationLoad, ConversationError> {
        self.store.consistent_read(|store| {
            Ok((|| {
                let history = kernel::history_released(self, store, caller, context, released)?;
                self.load_view(caller, context, history)
            })())
        })?
    }
    pub(crate) fn retained_floor(
        &self,
        caller: &Caller,
        operation: &str,
        flow: &str,
    ) -> std::result::Result<i64, ConversationError> {
        let Some(id) = kernel::conversation_id(&self.store.connection, flow)? else {
            return Ok(0);
        };
        let context = self.load_conversation(caller, &id)?;
        let history = self.conversation_history(caller, &context)?;
        history
            .excluded_through
            .get(operation)
            .map_or(Ok(0), |seq| {
                seq.parse()
                    .map_err(|_| ConversationError::Source(Error::Corrupt))
            })
    }
    /// Trusted local operator choice for a new origin. Wire requests cannot
    /// supply or alter retention. Existing frozen policy is never replaced.
    pub fn new_conversation_with_retention(
        &self,
        caller: &Caller,
        policy: RetentionPolicy,
    ) -> Result<Conversation> {
        let mut context = self.new_conversation(caller)?;
        if kernel::policy(&self.store.connection, context.id())?.is_some_and(|old| old != policy) {
            return Err(Error::Conflict);
        }
        context.policy = policy;
        Ok(context)
    }
    /// Validate one outbound frame. Only the recovery scan is shared by
    /// members and the optional target, within this synchronous snapshot.
    /// Never retain a decision for a later enqueue.
    pub(super) fn authorize_conversation_publication(
        &self,
        caller: &Caller,
        context: &Conversation,
        operation: Option<&str>,
    ) -> Result<()> {
        self.store.consistent_read(|store| {
            let db = &store.connection;
            caller.check(db, None)?;
            context.check(caller)?;
            crate::recovery::scan(store)?;
            // verified_events already ran the integration preflight for
            // schema 10+ in this same read. Never reuse it across frames.
            if store.schema_version < 10 {
                super::storage::preflight(db)?;
            }
            kernel::check_owner(db, caller, context)?;
            let members = kernel::members(db, context)?;
            for id in members.iter().map(String::as_str).chain(operation) {
                caller.check(db, None)?;
                let view = super::facade::read_view(db, caller, id)?;
                caller.check(db, Some((&view.workflow, &view.revision)))?;
            }
            Ok(())
        })
    }

    /// Authorized complete membership, including new operations admitted from
    /// fresh callers after a read-only origin load. This acquires no controller.
    pub fn conversation_operations(
        &self,
        caller: &Caller,
        context: &Conversation,
    ) -> Result<Vec<OperationView>> {
        self.store.consistent_read(|store| {
            caller.check(&store.connection, None)?;
            context.check(caller)?;
            crate::recovery::scan(store)?;
            super::storage::preflight(&store.connection)?;
            kernel::check_owner(&store.connection, caller, context)?;
            kernel::members(&store.connection, context)?
                .iter()
                .map(|id| self.inspect(caller, id))
                .collect()
        })
    }
}
pub(crate) fn prepare(
    db: &rusqlite::Connection,
    caller: &Caller,
    context: &Conversation,
) -> Result<()> {
    caller.check(db, None)?;
    context.check(caller)?;
    kernel::check_owner(db, caller, context)?;
    kernel::verify(db)?;
    if kernel::policy(db, context.id())?.is_some_and(|old| old != context.policy) {
        return Err(Error::Conflict);
    }
    for id in kernel::members(db, context)? {
        let view = super::facade::read_view(db, caller, &id)?;
        caller.check(db, Some((&view.workflow, &view.revision)))?;
        if kernel::marker_for(db, &view.flow_id)?.is_none() {
            return Err(Error::Conflict);
        }
        if view.controller_phase != super::facade::ControllerPhase::Detached {
            return Err(Error::Busy);
        }
    }
    Ok(())
}
pub(crate) fn binding(
    context: &Conversation,
    a: &super::guard::Authority,
    revision: &str,
) -> crate::event::NewEvent {
    kernel::binding(context, a, revision)
}
pub(crate) fn verify(db: &rusqlite::Connection) -> Result<()> {
    kernel::verify(db)
}
pub(crate) fn preflight_start(
    admission: &super::admission::Admission<'_>,
    input: &serde_json::Value,
    protected: bool,
    db: &rusqlite::Connection,
    events: &[crate::event::NewEvent],
) -> Result<()> {
    kernel::preflight_start(admission, input, protected, db, events)
}
pub(crate) fn accept_continue(
    store: &mut crate::store::Store,
    a: &super::guard::Authority,
) -> Result<()> {
    kernel::accept_continue(store, a)
}
