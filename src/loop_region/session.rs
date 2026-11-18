use crate::{
    Error, Result,
    definition::Node,
    event::{self, Event, NewEvent},
    state::{FlowStatus, NodeStatus},
    store::{self, NodeInstance, Store, sql},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::json;
use std::collections::BTreeMap;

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
    sql(tx.execute("INSERT INTO loop_role_owners VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(role_key) DO UPDATE SET owner_node_id=excluded.owner_node_id,owner_attempt=excluded.owner_attempt,resume_token=excluded.resume_token,last_event_seq=excluded.last_event_seq",params![role.key,owner.flow,owner.node,owner.attempt,role.fingerprint,owner.token,owner.seq]))?;
    Ok(())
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
        ready.event_id.push_str(&format!(":{generation}"));
        if self
            .flow(&node.flow_instance_id)?
            .definition
            .execution_policy
            .is_some()
        {
            ready.payload["owner_hash"] = json!(new_hash);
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
        if event.kind == "NodeComplete" {
            completed.insert(node.id.clone(), node.attempt);
        }
        if event.kind == "LoopSessionTransfer" {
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
                || node.attempt != 1
                || event.payload["role_key"] != role.key
                || event.payload["runtime_fingerprint"] != role.fingerprint
                || event.payload["old_node_id"] != old.node
                || event.payload["old_attempt"] != old.attempt
                || event.payload["old_owner_hash"] != store.session_owner(previous)?
                || event.payload["new_owner_hash"] != store.session_owner(node)?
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
                event_id: format!("{}:{}:SessionReady:{generation}", node.id, node.attempt),
                flow_instance_id: flow_id.into(),
                node_instance_id: Some(node.id.clone()),
                kind: "SessionReady".into(),
                payload: json!({"session_id":old.token,"generation":generation}),
            };
            if store.flow(flow_id)?.definition.execution_policy.is_some() {
                original.payload["owner_hash"] = json!(store.session_owner(node)?);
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
                    attempt: node.attempt,
                    fingerprint: role.fingerprint,
                    token: old.token,
                    seq: following.seq,
                },
            );
        } else if event.kind == "SessionReady" {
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
    Ok(())
}
