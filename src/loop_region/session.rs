use crate::{
    Error, Result,
    definition::Node,
    event::{self, Event, NewEvent},
    state::{FlowStatus, NodeStatus},
    store::{self, NodeInstance, Store, sql},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
#[cfg(feature = "integration")]
#[path = "plain_link.rs"]
pub(crate) mod plain_link;

struct Role {
    key: String,
    fingerprint: String,
}
#[derive(Clone, PartialEq, Eq)]
struct Owner {
    flow: String,
    node: String,
    attempt: u32,
    fingerprint: String,
    token: String,
    seq: i64,
}
pub(crate) struct Grant {
    pub affinity: String,
    pub hint: Option<String>,
    pub reset: bool,
    pub transferred: bool,
}
fn role(connection: &Connection, node: &NodeInstance) -> Result<Option<Role>> {
    let Some(region) = node.region_id.as_deref() else {
        return Ok(None);
    };
    let flow = store::get_flow(connection, &node.flow_instance_id)?;
    let spec = flow
        .definition
        .definition
        .loop_region
        .as_ref()
        .filter(|r| r.id == region && r.contains(&node.node_id))
        .ok_or(Error::Corrupt)?;
    if node
        .iteration
        .is_none_or(|i| i == 0 || i > spec.max_iterations)
    {
        return Err(Error::Corrupt);
    }
    let Some(agent) = flow
        .definition
        .definition
        .nodes
        .iter()
        .find_map(|n| match n {
            Node::Agent(a) if a.id == node.node_id && a.fan_out.is_none() => Some(a),
            _ => None,
        })
    else {
        return Ok(None);
    };
    let runtime = flow
        .definition
        .runtimes
        .get(&agent.runtime)
        .ok_or(Error::Corrupt)?;
    let fingerprint = event::digest(
        event::canonical_encode(&(
            runtime,
            &flow.workspace,
            &agent.workdir_policy,
            &agent.permission,
            &flow.definition.execution_policy,
        ))?
        .as_bytes(),
    );
    let fingerprint =
        crate::agent_process::privacy::bind_fingerprint(&flow.definition, agent, &fingerprint)?;
    let database: String = sql(connection.query_row(
        "SELECT database_id FROM engine_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    ))?;
    let key = event::digest(
        event::canonical_encode(&(
            "loop-role:v1",
            database,
            &flow.id,
            region,
            &node.node_id,
            &fingerprint,
        ))?
        .as_bytes(),
    );
    Ok(Some(Role { key, fingerprint }))
}
fn owner(connection: &Connection, key: &str) -> Result<Option<Owner>> {
    sql(connection.query_row("SELECT flow_instance_id,owner_node_id,owner_attempt,runtime_fingerprint,resume_token,last_event_seq FROM loop_role_owners WHERE role_key=?1",[key],|r|Ok(Owner{flow:r.get(0)?,node:r.get(1)?,attempt:r.get(2)?,fingerprint:r.get(3)?,token:r.get(4)?,seq:r.get(5)?})).optional())
}
fn save(tx: &Transaction<'_>, role: &Role, owner: &Owner) -> Result<()> {
    let ready = store::events_for(tx, &owner.flow)?
        .into_iter()
        .find(|e| e.seq == owner.seq)
        .ok_or(Error::Corrupt)?;
    if ready.payload["role_history_version"] == 1
        && let Some(old) = self::owner(tx, &role.key)?
        && old.seq != owner.seq
    {
        sql(tx.execute("INSERT INTO loop_session_history(role_key,archived_event_id,flow_instance_id,owner_node_id,owner_attempt,runtime_fingerprint,resume_token,last_event_seq) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![role.key,ready.event_id,old.flow,old.node,old.attempt,old.fingerprint,old.token,old.seq]))?;
    }
    sql(tx.execute("INSERT INTO loop_role_owners VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(role_key) DO UPDATE SET owner_node_id=excluded.owner_node_id,owner_attempt=excluded.owner_attempt,resume_token=excluded.resume_token,last_event_seq=excluded.last_event_seq",params![role.key,owner.flow,owner.node,owner.attempt,role.fingerprint,owner.token,owner.seq]))?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fence {
    node_instance_id: String,
    attempt: u32,
    failed_event_id: String,
}
fn pending_fences(connection: &Connection, key: &str) -> Result<Vec<Fence>> {
    let version: i32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    if version < 8 {
        return Ok(Vec::new());
    }
    let mut query=sql(connection.prepare("SELECT f.node_instance_id,f.attempt,f.failed_event_id FROM loop_role_reset_fences f JOIN event_log e ON e.event_id=f.failed_event_id WHERE f.role_key=?1 AND f.consumed_event_id IS NULL ORDER BY e.seq"))?;
    sql(query.query_map([key], |r| {
        Ok(Fence {
            node_instance_id: r.get(0)?,
            attempt: r.get(1)?,
            failed_event_id: r.get(2)?,
        })
    }))?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(|_| Error::Storage)
}
fn authenticate(connection: &Connection, old: &Owner) -> Result<()> {
    let ready = store::events_for(connection, &old.flow)?
        .into_iter()
        .find(|e| e.seq == old.seq)
        .ok_or(Error::Corrupt)?;
    let mut node = store::get_node(connection, &old.node)?;
    node.attempt = old.attempt;
    let mut original = NewEvent {
        event_id: ready.event_id.clone(),
        flow_instance_id: old.flow.clone(),
        node_instance_id: Some(old.node.clone()),
        kind: "SessionReady".into(),
        payload: json!({"session_id":old.token,"generation":ready.payload["generation"]}),
    };
    if store::get_flow(connection, &old.flow)?
        .definition
        .execution_policy
        .is_some()
    {
        original.payload["owner_hash"] = json!(store::session_owner_for(connection, &node)?);
    }
    if ready.payload["role_history_version"] == 1 {
        original.payload["role_history_version"] = json!(1);
    }
    if let Some(nonce) = ready.payload.get("agent_launch_nonce") {
        original.payload["agent_launch_nonce"] = nonce.clone();
    }
    if ready.kind != "SessionReady" || original.content_hash()? != ready.content_hash {
        return Err(Error::Corrupt);
    }
    Ok(())
}
fn owner_proof(connection: &Connection, old: &Owner) -> Result<serde_json::Value> {
    authenticate(connection, old)?;
    let mut node = store::get_node(connection, &old.node)?;
    node.attempt = old.attempt;
    Ok(
        json!({"node_instance_id":old.node,"attempt":old.attempt,"ready_seq":old.seq,"runtime_fingerprint":old.fingerprint,"owner_hash":store::session_owner_for(connection,&node)?,"hint_hash":event::digest(old.token.as_bytes())}),
    )
}

impl Store {
    pub(crate) fn set_loop_session_rebuilt(
        &mut self,
        node: &NodeInstance,
        session: &str,
        generation: u64,
        nonce: Option<&str>,
    ) -> Result<Option<crate::store::ApplyOutcome>> {
        let Some(role) = role(&self.connection, node)? else {
            return Ok(None);
        };
        let fences = pending_fences(&self.connection, &role.key)?;
        if fences.is_empty() {
            return Ok(None);
        }
        let old = owner(&self.connection, &role.key)?;
        let proof = old
            .as_ref()
            .map(|o| owner_proof(&self.connection, o))
            .transpose()?;
        let rebuilt = store::node_event(
            node,
            "LoopSessionRebuilt",
            json!({"role_key":role.key,"runtime_fingerprint":role.fingerprint,"old_owner":proof,"fences":fences,"new_owner_hash":self.session_owner(node)?}),
        );
        let mut ready = store::node_event(
            node,
            "SessionReady",
            json!({"session_id":session,"generation":generation,"role_history_version":1}),
        );
        if let Some(nonce) = nonce {
            ready.payload["agent_launch_nonce"] = json!(nonce);
        }
        ready.event_id.push_str(&format!(":{generation}"));
        if self
            .flow(&node.flow_instance_id)?
            .definition
            .execution_policy
            .is_some()
        {
            ready.payload["owner_hash"] = json!(self.session_owner(node)?);
        }
        let outcome=self.apply_events(|tx|{
            crate::agent_process::journal::validate_session_link(tx,node,nonce)?;
            let flow=store::get_flow(tx,&node.flow_instance_id)?;
            if flow.status.terminal(){return Ok(vec![]);}
            let current=store::get_node(tx,&node.id)?;
            let start=store::find_event(tx,&format!("{}:{}:NodeStart",node.id,node.attempt))?.ok_or(Error::Corrupt)?;
            if flow.status!=FlowStatus::Running||flow.current_node_ids!=vec![node.id.clone()]||current.status!=NodeStatus::Running||current.attempt!=node.attempt
                ||start.payload["preparation_failed"]==true||pending_fences(tx,&role.key)?!=fences||owner(tx,&role.key)?!=old{return Err(Error::Conflict);}
            for fence in &fences {
                let failed=store::get_node(tx,&fence.node_instance_id)?;
                if failed.node_id!=node.node_id||failed.region_id!=node.region_id||failed.iteration.is_none_or(|i|node.iteration.is_none_or(|next|i>=next)){return Err(Error::Corrupt);}
            }
            Ok(vec![rebuilt,ready])
        },None,|tx,events|{
            sql(tx.execute("UPDATE node_instances SET resume_token=?2,last_event_seq=?3 WHERE id=?1",params![node.id,session,events[1].seq]))?;
            save(tx,&role,&Owner{flow:node.flow_instance_id.clone(),node:node.id.clone(),attempt:node.attempt,fingerprint:role.fingerprint.clone(),token:session.into(),seq:events[1].seq})?;
            for fence in &fences {sql(tx.execute("UPDATE loop_role_reset_fences SET consumed_event_id=?3 WHERE node_instance_id=?1 AND attempt=?2 AND consumed_event_id IS NULL",params![fence.node_instance_id,fence.attempt,events[0].event_id]))?;}
            Ok(false)
        })?;
        Ok(Some(outcome))
    }
}
pub(crate) fn register_session(
    tx: &Transaction<'_>,
    node: &NodeInstance,
    session: &str,
    event: &Event,
) -> Result<()> {
    let Some(role) = role(tx, node)? else {
        return Ok(());
    };
    if let Some(old) = owner(tx, &role.key)? {
        if old.flow != node.flow_instance_id
            || old.fingerprint != role.fingerprint
            || old.node != node.id
        {
            return Err(Error::Conflict);
        }
        if old.attempt != node.attempt {
            let retry =
                store::find_event(tx, &format!("{}:{}:RetryScheduled", node.id, old.attempt))?
                    .ok_or(Error::Conflict)?;
            if old.attempt.checked_add(1) != Some(node.attempt)
                || retry.payload["next_attempt"] != node.attempt
            {
                return Err(Error::Conflict);
            }
        }
    }
    save(
        tx,
        &role,
        &Owner {
            flow: node.flow_instance_id.clone(),
            node: node.id.clone(),
            attempt: node.attempt,
            fingerprint: role.fingerprint.clone(),
            token: session.into(),
            seq: event.seq,
        },
    )
}
impl Store {
    pub(crate) fn loop_session_grant(&mut self, node: &NodeInstance) -> Result<Grant> {
        let Some(role) = role(&self.connection, node)? else {
            return Ok(Grant {
                affinity: node.id.clone(),
                hint: node.resume_token.clone(),
                reset: false,
                transferred: false,
            });
        };
        let mut grant = Grant {
            affinity: format!("loop:{}", role.key),
            hint: node.resume_token.clone(),
            reset: false,
            transferred: false,
        };
        if !pending_fences(&self.connection, &role.key)?.is_empty() {
            grant.hint = None;
            grant.reset = true;
            return Ok(grant);
        }
        let Some(old) = owner(&self.connection, &role.key)? else {
            return Ok(grant);
        };
        if old.flow != node.flow_instance_id || old.fingerprint != role.fingerprint {
            return Err(Error::Conflict);
        }
        if old.node == node.id {
            if old.attempt == node.attempt {
                if node.resume_token.as_deref() != Some(&old.token) {
                    return Err(Error::Corrupt);
                }
            } else {
                if old.attempt.checked_add(1) != Some(node.attempt) {
                    return Err(Error::Conflict);
                }
                grant.hint = None;
                grant.reset = true;
            }
            return Ok(grant);
        }
        let previous = self.node(&old.node)?;
        if previous.flow_instance_id != node.flow_instance_id
            || previous.region_id != node.region_id
            || previous.node_id != node.node_id
            || previous
                .iteration
                .is_none_or(|i| node.iteration.is_none_or(|next| i >= next))
            || previous.status != NodeStatus::Succeeded
            || previous.attempt != old.attempt
            || previous.resume_token.as_deref() != Some(&old.token)
            || node.status != NodeStatus::Running
            || node.attempt != 1
        {
            return Err(Error::Conflict);
        }
        let old_hash = self.session_owner(&previous)?;
        let new_hash = self.session_owner(node)?;
        let transfer = store::node_event(
            node,
            "LoopSessionTransfer",
            json!({"role_key":role.key,"runtime_fingerprint":role.fingerprint,"old_node_id":previous.id,"old_attempt":previous.attempt,"old_owner_hash":old_hash,"new_owner_hash":new_hash,"hint_hash":event::digest(old.token.as_bytes())}),
        );
        let generation = self.latest_sequence()? as u64 + 1;
        let mut ready = store::node_event(
            node,
            "SessionReady",
            json!({"session_id":old.token,"generation":generation}),
        );
        // Transferring the durable hint is distinct from authorizing a new
        // native process. Its original launch may already have been reaped.
        let source = store::events_for(&self.connection, &old.flow)?
            .into_iter()
            .find(|event| event.seq == old.seq)
            .ok_or(Error::Corrupt)?;
        authenticate(&self.connection, &old)?;
        if let Some(nonce) = source.payload.get("agent_launch_nonce") {
            ready.payload["agent_launch_nonce"] = nonce.clone();
        }
        ready.event_id.push_str(&format!(":{generation}"));
        if self
            .flow(&node.flow_instance_id)?
            .definition
            .execution_policy
            .is_some()
        {
            ready.payload["owner_hash"] = json!(new_hash);
        }
        if self
            .flow(&node.flow_instance_id)?
            .definition
            .engine_semantics
            .is_some()
        {
            ready.payload["role_history_version"] = json!(1);
        }
        self.apply_events(
            |tx| {
                let flow = store::get_flow(tx, &node.flow_instance_id)?;
                let current = store::get_node(tx, &node.id)?;
                let previous = store::get_node(tx, &old.node)?;
                if flow.status != FlowStatus::Running
                    || flow.current_node_ids != vec![node.id.clone()]
                    || current.status != NodeStatus::Running
                    || current.attempt != node.attempt
                    || previous.status != NodeStatus::Succeeded
                    || previous.attempt != old.attempt
                    || owner(tx, &role.key)?.as_ref() != Some(&old)
                {
                    return Err(Error::AgentCancelled);
                }
                let start =
                    store::find_event(tx, &format!("{}:{}:NodeStart", node.id, node.attempt))?
                        .ok_or(Error::Corrupt)?;
                let completion = store::find_event(
                    tx,
                    &format!("{}:{}:NodeComplete", previous.id, previous.attempt),
                )?
                .ok_or(Error::Corrupt)?;
                if start.payload["input_hash"]
                    != event::digest(
                        current
                            .input_snapshot
                            .as_deref()
                            .ok_or(Error::Corrupt)?
                            .as_bytes(),
                    )
                    || completion.payload["output_hash"]
                        != event::digest(
                            event::encode(
                                previous.output_envelope.as_ref().ok_or(Error::Corrupt)?,
                            )?
                            .as_bytes(),
                        )
                {
                    return Err(Error::Corrupt);
                }
                Ok(vec![transfer, ready])
            },
            None,
            |tx, events| {
                sql(tx.execute(
                    "UPDATE node_instances SET resume_token=?2,last_event_seq=?3 WHERE id=?1",
                    params![node.id, old.token, events[1].seq],
                ))?;
                save(
                    tx,
                    &role,
                    &Owner {
                        flow: node.flow_instance_id.clone(),
                        node: node.id.clone(),
                        attempt: node.attempt,
                        fingerprint: role.fingerprint.clone(),
                        token: old.token.clone(),
                        seq: events[1].seq,
                    },
                )?;
                Ok(false)
            },
        )?;
        grant.hint = Some(old.token);
        grant.transferred = true;
        Ok(grant)
    }
}

pub(crate) fn verify(store: &Store, flow_id: &str) -> Result<()> {
    if store.schema_version < 7 {
        return Ok(());
    }
    let events = store.events(Some(flow_id))?;
    let nodes = store.nodes(flow_id)?;
    let mut expected = BTreeMap::<String, Owner>::new();
    let mut completed = BTreeMap::<String, u32>::new();
    let mut expected_history = BTreeMap::<(String, String), Owner>::new();
    let mut expected_fences = BTreeMap::<(String, u32), (String, Fence, Option<String>)>::new();
    let actual_history = if store.schema_version >= 9 {
        let mut query=sql(store.connection.prepare("SELECT role_key,archived_event_id,flow_instance_id,owner_node_id,owner_attempt,runtime_fingerprint,resume_token,last_event_seq FROM loop_session_history WHERE flow_instance_id=?1"))?;
        sql(query.query_map([flow_id], |r| {
            Ok((
                (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
                Owner {
                    flow: r.get(2)?,
                    node: r.get(3)?,
                    attempt: r.get(4)?,
                    fingerprint: r.get(5)?,
                    token: r.get(6)?,
                    seq: r.get(7)?,
                },
            ))
        }))?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()
        .map_err(|_| Error::Corrupt)?
    } else {
        BTreeMap::new()
    };
    for event in events
        .iter()
        .filter(|e| e.payload["_engine_audit_only"] != true)
    {
        let Some(node) = nodes
            .iter()
            .find(|n| Some(n.id.as_str()) == event.node_instance_id.as_deref())
        else {
            continue;
        };
        let Some(role) = role(&store.connection, node)? else {
            continue;
        };
        if matches!(
            event.kind.as_str(),
            "NodeFailedRouted" | "NodeFailureDefaulted"
        ) {
            let fence = Fence {
                node_instance_id: node.id.clone(),
                attempt: node.attempt,
                failed_event_id: event.payload["failed_event_id"]
                    .as_str()
                    .ok_or(Error::Corrupt)?
                    .into(),
            };
            if expected_fences
                .insert(
                    (node.id.clone(), node.attempt),
                    (role.key.clone(), fence, None),
                )
                .is_some()
            {
                return Err(Error::Corrupt);
            }
        }
        if event.kind == "LoopSessionRebuilt" {
            let attempt: u32 = event
                .event_id
                .strip_prefix(&format!("{}:", node.id))
                .and_then(|s| s.strip_suffix(":LoopSessionRebuilt"))
                .and_then(|s| s.parse().ok())
                .ok_or(Error::Corrupt)?;
            let mut scoped = node.clone();
            scoped.attempt = attempt;
            let start = events
                .iter()
                .find(|e| e.event_id == format!("{}:{attempt}:NodeStart", node.id))
                .ok_or(Error::Corrupt)?;
            let following = events
                .iter()
                .find(|e| e.seq == event.seq + 1)
                .ok_or(Error::Corrupt)?;
            let mut pending = expected_fences
                .values()
                .filter(|(key, _, consumed)| key == &role.key && consumed.is_none())
                .map(|(_, f, _)| f.clone())
                .collect::<Vec<_>>();
            pending.sort_by_key(|f| {
                events
                    .iter()
                    .find(|e| e.event_id == f.failed_event_id)
                    .map(|e| e.seq)
            });
            if pending.is_empty()
                || start.seq >= event.seq
                || start.payload["preparation_failed"] == true
                || event.payload["role_key"] != role.key
                || event.payload["runtime_fingerprint"] != role.fingerprint
                || event.payload["new_owner_hash"] != store.session_owner(&scoped)?
                || event.payload["fences"]
                    != serde_json::to_value(&pending).map_err(|_| Error::Corrupt)?
                || following.kind != "SessionReady"
                || following.payload["role_history_version"] != 1
                || following.node_instance_id != event.node_instance_id
                || !following
                    .event_id
                    .starts_with(&format!("{}:{attempt}:SessionReady:", node.id))
            {
                return Err(Error::Corrupt);
            }
            for fence in &pending {
                let previous = nodes
                    .iter()
                    .find(|n| n.id == fence.node_instance_id)
                    .ok_or(Error::Corrupt)?;
                if previous.node_id != node.node_id
                    || previous.region_id != node.region_id
                    || previous
                        .iteration
                        .is_none_or(|i| node.iteration.is_none_or(|next| i >= next))
                {
                    return Err(Error::Corrupt);
                }
            }
            if let Some(old) = expected.remove(&role.key) {
                let archived = actual_history
                    .get(&(role.key.clone(), following.event_id.clone()))
                    .ok_or(Error::Corrupt)?;
                if old.flow != archived.flow
                    || old.node != archived.node
                    || old.attempt != archived.attempt
                    || old.fingerprint != archived.fingerprint
                    || old.seq != archived.seq
                    || (!old.token.is_empty() && old.token != archived.token)
                    || event.payload["old_owner"] != owner_proof(&store.connection, archived)?
                {
                    return Err(Error::Corrupt);
                }
                expected_history.insert((role.key.clone(), following.event_id.clone()), old);
            } else if !event.payload["old_owner"].is_null() {
                return Err(Error::Corrupt);
            }
            for fence in pending {
                expected_fences
                    .get_mut(&(fence.node_instance_id, fence.attempt))
                    .ok_or(Error::Corrupt)?
                    .2 = Some(event.event_id.clone());
            }
        }
        if event.kind == "NodeComplete" {
            completed.insert(node.id.clone(), node.attempt);
        }
        if event.kind == "LoopSessionTransfer" {
            let event_attempt: u32 = event
                .event_id
                .strip_prefix(&format!("{}:", node.id))
                .and_then(|s| s.strip_suffix(":LoopSessionTransfer"))
                .and_then(|s| s.parse().ok())
                .ok_or(Error::Corrupt)?;
            let mut scoped = node.clone();
            scoped.attempt = event_attempt;
            if expected_fences
                .values()
                .any(|(key, _, consumed)| key == &role.key && consumed.is_none())
            {
                return Err(Error::Corrupt);
            }
            let old = expected.get(&role.key).ok_or(Error::Corrupt)?.clone();
            let previous = nodes
                .iter()
                .find(|n| n.id == old.node)
                .ok_or(Error::Corrupt)?;
            if completed.get(&old.node) != Some(&old.attempt)
                || previous.region_id != node.region_id
                || previous.node_id != node.node_id
                || previous
                    .iteration
                    .is_none_or(|i| node.iteration.is_none_or(|next| i >= next))
                || old.node == node.id
                || event_attempt != 1
                || event.payload["role_key"] != role.key
                || event.payload["runtime_fingerprint"] != role.fingerprint
                || event.payload["old_node_id"] != old.node
                || event.payload["old_attempt"] != old.attempt
                || event.payload["old_owner_hash"] != store.session_owner(previous)?
                || event.payload["new_owner_hash"] != store.session_owner(&scoped)?
                || event.payload["hint_hash"] != event::digest(old.token.as_bytes())
            {
                return Err(Error::Corrupt);
            }
            let following = events
                .iter()
                .find(|e| e.seq == event.seq + 1)
                .ok_or(Error::Corrupt)?;
            let generation = following.payload["generation"]
                .as_u64()
                .ok_or(Error::Corrupt)?;
            let mut original = NewEvent {
                event_id: format!("{}:{event_attempt}:SessionReady:{generation}", node.id),
                flow_instance_id: flow_id.into(),
                node_instance_id: Some(node.id.clone()),
                kind: "SessionReady".into(),
                payload: json!({"session_id":old.token,"generation":generation}),
            };
            if store.flow(flow_id)?.definition.execution_policy.is_some() {
                original.payload["owner_hash"] = json!(store.session_owner(&scoped)?);
            }
            if following.payload["role_history_version"] == 1 {
                original.payload["role_history_version"] = json!(1);
                expected_history
                    .insert((role.key.clone(), following.event_id.clone()), old.clone());
            }
            if let Some(nonce) = following.payload.get("agent_launch_nonce") {
                original.payload["agent_launch_nonce"] = nonce.clone();
            }
            if following.kind != "SessionReady"
                || original.content_hash()? != following.content_hash
            {
                return Err(Error::Corrupt);
            }
            expected.insert(
                role.key,
                Owner {
                    flow: flow_id.into(),
                    node: node.id.clone(),
                    attempt: event_attempt,
                    fingerprint: role.fingerprint,
                    token: old.token,
                    seq: following.seq,
                },
            );
        } else if event.kind == "SessionReady" {
            if expected_fences
                .values()
                .any(|(key, _, consumed)| key == &role.key && consumed.is_none())
            {
                return Err(Error::Corrupt);
            }
            if event.payload["role_history_version"] == 1
                && let Some(old) = expected.get(&role.key)
                && old.seq != event.seq
            {
                expected_history.insert((role.key.clone(), event.event_id.clone()), old.clone());
            }
            let attempt: u32 = event
                .event_id
                .strip_prefix(&format!("{}:", node.id))
                .and_then(|s| s.split(':').next())
                .and_then(|s| s.parse().ok())
                .ok_or(Error::Corrupt)?;
            if let Some(old) = expected.get(&role.key) {
                if old.node != node.id {
                    return Err(Error::Corrupt);
                }
                if old.attempt != attempt
                    && (old.attempt.checked_add(1) != Some(attempt)
                        || !events.iter().any(|e| {
                            e.event_id == format!("{}:{}:RetryScheduled", node.id, old.attempt)
                                && e.seq < event.seq
                        }))
                {
                    return Err(Error::Corrupt);
                }
            }
            let latest = events
                .iter()
                .rev()
                .find(|e| {
                    e.kind == "SessionReady"
                        && e.node_instance_id == event.node_instance_id
                        && e.event_id
                            .starts_with(&format!("{}:{attempt}:SessionReady:", node.id))
                })
                .ok_or(Error::Corrupt)?;
            let token = if latest.seq == event.seq && attempt == node.attempt {
                node.resume_token.clone().ok_or(Error::Corrupt)?
            } else {
                String::new()
            };
            expected.insert(
                role.key,
                Owner {
                    flow: flow_id.into(),
                    node: node.id.clone(),
                    attempt,
                    fingerprint: role.fingerprint,
                    token,
                    seq: event.seq,
                },
            );
        }
    }
    let mut query=sql(store.connection.prepare("SELECT role_key,flow_instance_id,owner_node_id,owner_attempt,runtime_fingerprint,resume_token,last_event_seq FROM loop_role_owners WHERE flow_instance_id=?1"))?;
    let actual = sql(query.query_map([flow_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            Owner {
                flow: r.get(1)?,
                node: r.get(2)?,
                attempt: r.get(3)?,
                fingerprint: r.get(4)?,
                token: r.get(5)?,
                seq: r.get(6)?,
            },
        ))
    }))?
    .collect::<rusqlite::Result<BTreeMap<_, _>>>()
    .map_err(|_| Error::Corrupt)?;
    for (key, actual_owner) in &actual {
        let expected_owner = expected.get_mut(key).ok_or(Error::Corrupt)?;
        // Retry clears the node's current hint. Authenticate the last actual
        // owner's retained token against its immutable historical Ready hash.
        let ready = events
            .iter()
            .find(|e| e.seq == actual_owner.seq)
            .ok_or(Error::Corrupt)?;
        let generation = ready.payload["generation"].as_u64().ok_or(Error::Corrupt)?;
        let mut historical = nodes
            .iter()
            .find(|n| n.id == actual_owner.node)
            .ok_or(Error::Corrupt)?
            .clone();
        historical.attempt = actual_owner.attempt;
        let mut original = NewEvent {
            event_id: format!(
                "{}:{}:SessionReady:{generation}",
                actual_owner.node, actual_owner.attempt
            ),
            flow_instance_id: flow_id.into(),
            node_instance_id: Some(actual_owner.node.clone()),
            kind: "SessionReady".into(),
            payload: json!({"session_id":actual_owner.token,"generation":generation}),
        };
        if store.flow(flow_id)?.definition.execution_policy.is_some() {
            original.payload["owner_hash"] = json!(store.session_owner(&historical)?);
        }
        if ready.payload["role_history_version"] == 1 {
            original.payload["role_history_version"] = json!(1);
        }
        if let Some(nonce) = ready.payload.get("agent_launch_nonce") {
            original.payload["agent_launch_nonce"] = nonce.clone();
        }
        if ready.kind != "SessionReady" || original.content_hash()? != ready.content_hash {
            return Err(Error::Corrupt);
        }
        if expected_owner.token.is_empty() {
            expected_owner.token = actual_owner.token.clone();
        }
    }
    if expected != actual {
        return Err(Error::Corrupt);
    }
    if actual_history.len() != expected_history.len() {
        return Err(Error::Corrupt);
    }
    for (key, actual) in &actual_history {
        let expected = expected_history.get(key).ok_or(Error::Corrupt)?;
        authenticate(&store.connection, actual)?;
        if actual.flow != expected.flow
            || actual.node != expected.node
            || actual.attempt != expected.attempt
            || actual.fingerprint != expected.fingerprint
            || actual.seq != expected.seq
            || (!expected.token.is_empty() && actual.token != expected.token)
        {
            return Err(Error::Corrupt);
        }
    }
    if store.schema_version >= 8 {
        let mut query=sql(store.connection.prepare("SELECT f.node_instance_id,f.attempt,f.role_key,f.failed_event_id,f.consumed_event_id FROM loop_role_reset_fences f JOIN node_instances n ON n.id=f.node_instance_id WHERE n.flow_instance_id=?1"))?;
        let actual = sql(query.query_map([flow_id], |r| {
            let node: String = r.get(0)?;
            let attempt: u32 = r.get(1)?;
            Ok((
                (node.clone(), attempt),
                (
                    r.get::<_, String>(2)?,
                    Fence {
                        node_instance_id: node,
                        attempt,
                        failed_event_id: r.get(3)?,
                    },
                    r.get::<_, Option<String>>(4)?,
                ),
            ))
        }))?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()
        .map_err(|_| Error::Corrupt)?;
        if actual != expected_fences {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

pub(crate) fn mark_failed_role(
    tx: &Transaction<'_>,
    node: &NodeInstance,
    failed_event_id: &str,
) -> Result<()> {
    if let Some(role) = role(tx, node)? {
        sql(tx.execute("INSERT INTO loop_role_reset_fences(node_instance_id,attempt,role_key,failed_event_id) VALUES(?1,?2,?3,?4)",params![node.id,node.attempt,role.key,failed_event_id]))?;
    }
    Ok(())
}
