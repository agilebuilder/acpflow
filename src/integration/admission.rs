//! Typed atomic admission, shared with legacy flow-creation machinery.
use super::{
    facade::{Bundle, Caller},
    guard,
};
use crate::{
    Error, Result,
    event::{self, NewEvent},
    store::sql,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

pub(crate) struct Admission<'a> {
    pub caller: &'a Caller,
    pub workflow: &'a str,
    pub revision: &'a str,
    pub key: &'a str,
    pub fingerprint: &'a str,
    pub authority: &'a guard::Authority,
    pub conversation: Option<&'a super::conversation::Conversation>,
}
pub(crate) fn fingerprint(
    workflow: &str,
    bundle: &Bundle,
    input: &Value,
    principal: &str,
    key: &str,
) -> Result<String> {
    Ok(event::digest(
        event::canonical_encode(&(workflow, bundle, input, principal, key))?.as_bytes(),
    ))
}
impl Admission<'_> {
    pub fn prepare(&self, connection: &Connection) -> Result<()> {
        guard::verify(connection)?;
        self.caller
            .check(connection, Some((self.workflow, self.revision)))?;
        let existing:bool=sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM integration_operations WHERE principal_id=?1 AND idempotency_key=?2)",params![self.caller.principal,self.key],|r|r.get(0)))?;
        if existing {
            return Err(Error::Conflict);
        }
        if let Some(context) = self.conversation {
            super::conversation::prepare(connection, self.caller, context)?;
        }
        let active:i64=sql(connection.query_row("SELECT count(*) FROM integration_operations o JOIN integration_controllers c ON c.operation_id=o.operation_id WHERE o.principal_id=?1 AND c.phase IN ('active','fenced','quiescing')",[&self.caller.principal],|r|r.get(0)))?;
        if active >= 8 {
            return Err(Error::Busy);
        }
        sql(connection.execute("INSERT INTO integration_operations(operation_id,flow_id,principal_id,session_id,workflow_id,revision,idempotency_key,request_fingerprint) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![self.authority.operation,self.authority.flow,self.caller.principal,self.caller.session,self.workflow,self.revision,self.key,self.fingerprint]))?;
        sql(connection.execute("INSERT INTO integration_controllers(operation_id,principal_id,session_id,epoch,phase) VALUES(?1,?2,?3,1,'active')",params![self.authority.operation,self.caller.principal,self.caller.session]))?;
        Ok(())
    }
    pub fn conversation_event(&self) -> Option<NewEvent> {
        self.conversation
            .map(|context| super::conversation::binding(context, self.authority, self.revision))
    }

    pub fn event(&self) -> NewEvent {
        NewEvent {
            event_id: format!("{}:integration-bound", self.authority.flow),
            flow_instance_id: self.authority.flow.clone(),
            node_instance_id: None,
            kind: "IntegrationOperationBound".into(),
            payload: json!({"version":1,"operation_id":self.authority.operation,"revision":self.revision,"principal_id":self.caller.principal,"session_id":self.caller.session}),
        }
    }
    pub fn projection_event(&self) -> NewEvent {
        NewEvent {
            event_id: format!("{}:integration-projection:1", self.authority.flow),
            flow_instance_id: self.authority.flow.clone(),
            node_instance_id: None,
            kind: "IntegrationProjectionFrozen".into(),
            payload: json!({"version":1,"operation_id":self.authority.operation,"projection_version":1}),
        }
    }
}
type AssociationRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);
/// Authenticate metadata against the immutable creation and control event.
pub(crate) fn verify(connection: &Connection) -> Result<()> {
    let bindings: Vec<AssociationRow> = {
        let mut statement=sql(connection.prepare("SELECT operation_id,flow_id,workflow_id,revision,request_fingerprint,principal_id,idempotency_key,session_id FROM integration_operations"))?;
        sql(statement.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        }))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|_| Error::Corrupt)?
    };
    let count: i64 = sql(connection.query_row(
        "SELECT count(*) FROM event_log WHERE kind='IntegrationOperationBound'",
        [],
        |r| r.get(0),
    ))?;
    if count != bindings.len() as i64 {
        return Err(Error::Corrupt);
    }
    if bindings.is_empty() {
        super::conversation::verify(connection)?;
        return Ok(());
    }
    guard::verify(connection)?;
    super::conversation::verify(connection)?;
    for (operation, flow, workflow, revision, protected, principal, key, session) in bindings {
        let frozen = crate::store::get_flow(connection, &flow)?;
        let bundle = Bundle::read(connection, &workflow, &revision)?;
        if fingerprint(&workflow, &bundle, &frozen.input, &principal, &key)? != protected
            || event::canonical_encode(&frozen.definition)?
                != event::canonical_encode(&bundle.definition)?
            || frozen.workspace != bundle.workspace
        {
            return Err(Error::Corrupt);
        }
        let control:Option<(String,String,Option<String>)>=sql(connection.query_row("SELECT event_id,payload,node_instance_id FROM event_log WHERE flow_instance_id=?1 AND kind='IntegrationOperationBound'",[&flow],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional())?;
        let (id, payload, node) = control.ok_or(Error::Corrupt)?;
        if id != format!("{flow}:integration-bound")
            || node.is_some()
            || serde_json::from_str::<Value>(&payload).map_err(|_| Error::Corrupt)?
                != json!({"version":1,"operation_id":operation,"revision":revision,"principal_id":principal,"session_id":session})
        {
            return Err(Error::Corrupt);
        }
        let ordered:bool=sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM event_log b JOIN event_log a ON b.seq=a.seq+1 AND b.prev_hash=a.hash WHERE b.flow_instance_id=?1 AND b.kind='IntegrationOperationBound' AND a.flow_instance_id=?1 AND a.kind='Start')",[&flow],|r|r.get(0)))?;
        if !ordered {
            return Err(Error::Corrupt);
        }
        let controller:bool=sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM integration_controllers WHERE operation_id=?1 AND principal_id=?2)",params![operation,principal],|r|r.get(0)))?;
        if !controller {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
