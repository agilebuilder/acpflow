//! Frozen flow output contracts and atomic terminal projections.
use crate::{
    Error, Result,
    definition::{LoadedDefinition, Node},
    envelope::{Envelope, EnvelopeMeta, Usage},
    event::{self, NewEvent},
    state::{FlowStatus, NodeStatus},
    store::{self, ApplyOutcome, FlowInstance, NodeInstance, Store, sql},
    template,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const SEMANTICS: &str = "m2-1.4/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputField {
    pub name: String,
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSource {
    pub name: Option<String>,
    pub node_instance_id: String,
    pub node_id: String,
    pub attempt: u32,
    pub region_id: Option<String>,
    pub iteration: Option<u32>,
    pub envelope_hash: String,
    pub event_id: String,
}

struct Available {
    envelope: Envelope,
    raw: String,
    source: OutputSource,
    seq: i64,
}

pub(crate) struct PendingOutput {
    pub(crate) node: NodeInstance,
    pub(crate) raw: String,
    pub(crate) event_id: String,
    pub(crate) seq: i64,
}

enum Evaluation {
    Success {
        raw: String,
        sources: Vec<OutputSource>,
    },
    Failed(&'static str),
    SecretRejected {
        hash: String,
        finished_at: String,
    },
}

fn available(
    connection: &Connection,
    flow: &FlowInstance,
    cutoff: i64,
    pending: Option<&PendingOutput>,
) -> Result<BTreeMap<String, Available>> {
    let events = store::events_for(connection, &flow.id)?;
    let final_iteration: Option<u32> = if let Some(region) = &flow.definition.definition.loop_region
    {
        sql(connection.query_row(
            "SELECT MAX(iteration) FROM loop_rounds WHERE flow_instance_id=?1 AND region_id=?2",
            params![flow.id, region.id],
            |r| r.get(0),
        ))?
    } else {
        None
    };
    let mut result = BTreeMap::new();
    for event in events.iter().filter(|e| {
        e.seq <= cutoff && e.kind == "NodeComplete" && e.payload["_engine_audit_only"] != true
    }) {
        let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
        let node = store::get_node(connection, id)?;
        if event.event_id != format!("{id}:{}:NodeComplete", node.attempt) {
            continue;
        }
        if node.region_id.is_some() && node.iteration != final_iteration {
            continue;
        }
        // Recovery may repair a completed physical projection from its committed
        // NodeComplete. No failed or cancelled node is a successful source.
        if !matches!(node.status, NodeStatus::Succeeded | NodeStatus::Running) {
            continue;
        }
        let raw = node.raw_output_envelope().ok_or(Error::Corrupt)?.to_owned();
        let hash = event::digest(raw.as_bytes());
        if event.payload["output_hash"] != hash {
            return Err(Error::Corrupt);
        }
        let source = OutputSource {
            name: None,
            node_instance_id: id.into(),
            node_id: node.node_id.clone(),
            attempt: node.attempt,
            region_id: node.region_id,
            iteration: node.iteration,
            envelope_hash: hash,
            event_id: event.event_id.clone(),
        };
        result.insert(
            node.node_id,
            Available {
                envelope: node.output_envelope.ok_or(Error::Corrupt)?,
                raw,
                source,
                seq: event.seq,
            },
        );
    }
    for event in events.iter().filter(|e| {
        e.seq <= cutoff
            && e.kind == "NodeFailureDefaulted"
            && e.payload["_engine_audit_only"] != true
    }) {
        let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
        let node = store::get_node(connection, id)?;
        if node.region_id.is_some() && node.iteration != final_iteration {
            continue;
        }
        let resolution = crate::failure::journal_read(connection, &node)?.ok_or(Error::Corrupt)?;
        let raw = resolution.effective_envelope.ok_or(Error::Corrupt)?;
        let source = OutputSource {
            name: None,
            node_instance_id: id.into(),
            node_id: node.node_id.clone(),
            attempt: node.attempt,
            region_id: node.region_id,
            iteration: node.iteration,
            envelope_hash: event::digest(raw.as_bytes()),
            event_id: event.event_id.clone(),
        };
        result.insert(
            node.node_id,
            Available {
                envelope: serde_json::from_str(&raw).map_err(|_| Error::Corrupt)?,
                raw,
                source,
                seq: event.seq,
            },
        );
    }
    if let Some(pending) = pending {
        let node = &pending.node;
        let source = OutputSource {
            name: None,
            node_instance_id: node.id.clone(),
            node_id: node.node_id.clone(),
            attempt: node.attempt,
            region_id: node.region_id.clone(),
            iteration: node.iteration,
            envelope_hash: event::digest(pending.raw.as_bytes()),
            event_id: pending.event_id.clone(),
        };
        result.insert(
            node.node_id.clone(),
            Available {
                envelope: serde_json::from_str(&pending.raw).map_err(|_| Error::Corrupt)?,
                raw: pending.raw.clone(),
                source,
                seq: pending.seq,
            },
        );
    }
    Ok(result)
}

fn actual_usage(connection: &Connection, flow: &str, cutoff: i64) -> Result<Usage> {
    let mut query = sql(connection.prepare("WITH RECURSIVE descendants(id) AS (SELECT ?1 UNION ALL SELECT c.child_flow_id FROM descendants d JOIN node_instances n ON n.flow_instance_id=d.id JOIN fan_out_children c ON c.parent_node_id=n.id) SELECT id FROM descendants"))?;
    let ids = sql(query.query_map([flow], |r| r.get::<_, String>(0)))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Storage)?;
    let mut events = Vec::new();
    for id in ids {
        events.extend(
            store::events_for(connection, &id)?
                .into_iter()
                .filter(|e| e.seq <= cutoff),
        );
    }
    let totals = crate::metering::aggregate(events.into_iter())?;
    Ok(Usage {
        input_tokens: totals
            .input_tokens
            .complete
            .then_some(totals.input_tokens.known_sum),
        output_tokens: totals
            .output_tokens
            .complete
            .then_some(totals.output_tokens.known_sum),
        cache_read_tokens: totals
            .cache_read_tokens
            .complete
            .then_some(totals.cache_read_tokens.known_sum),
        cache_write_tokens: totals
            .cache_write_tokens
            .complete
            .then_some(totals.cache_write_tokens.known_sum),
    })
}

fn evaluate(
    connection: &Connection,
    flow: &FlowInstance,
    cutoff: i64,
    finished_at: &str,
    pending: Option<&PendingOutput>,
) -> Result<Evaluation> {
    let loaded = LoadedDefinition::from_frozen_audit(flow.definition.clone())?;
    let available = available(connection, flow, cutoff, pending)?;
    let Some(fields) = &loaded.definition.flow.outputs else {
        let last = available
            .values()
            .filter(|a| {
                loaded.definition.nodes.iter().any(|n| {
                    n.id() == a.source.node_id
                        && matches!(n, Node::Agent(_) | Node::Code(_) | Node::Approval(_))
                })
            })
            .max_by_key(|a| a.seq);
        return Ok(match last {
            Some(a) => Evaluation::Success {
                raw: a.raw.clone(),
                sources: vec![a.source.clone()],
            },
            None => Evaluation::Failed("no_effective_output"),
        });
    };
    let mut structured = serde_json::Map::new();
    let mut sources = Vec::new();
    for field in fields {
        let reference = template::output_ref(&field.from).map_err(|_| Error::Corrupt)?;
        let Some(source) = available.get(&reference.node_id) else {
            return Ok(Evaluation::Failed("missing_output"));
        };
        let value = source.envelope.as_value()?;
        let Some(value) = template::lookup(&value, &reference.fields) else {
            return Ok(Evaluation::Failed("missing_field"));
        };
        structured.insert(field.name.clone(), value.clone());
        let mut metadata = source.source.clone();
        metadata.name = Some(field.name.clone());
        sources.push(metadata);
    }
    let structured = Value::Object(structured);
    if loaded
        .schemas
        .get("@flow_outputs")
        .is_some_and(|s| !s.is_valid(&structured))
    {
        return Ok(Evaluation::Failed("output_schema"));
    }
    let mut envelope = Envelope::normalize(
        EnvelopeMeta {
            node_id: "@end".into(),
            attempt: 1,
            events_ref: format!("eventlog://{}/{}:FlowOutputsEvaluated", flow.id, flow.id),
            started_at: flow.started_at.clone(),
            finished_at: finished_at.into(),
        },
        String::new(),
        crate::envelope::StopReason::EndTurn,
        actual_usage(connection, &flow.id, cutoff)?,
        None,
    )?;
    envelope.structured = structured;
    envelope.structured_provenance = Some("flow_outputs".into());
    envelope.mark_m2_14(None);
    let raw = event::encode(&envelope)?;
    if raw.len() > crate::code::FRAME_BYTES {
        return Ok(Evaluation::Failed("output_size"));
    }
    Ok(Evaluation::Success { raw, sources })
}

pub(crate) struct TerminalPlan {
    pub(crate) event: NewEvent,
    evaluation: Evaluation,
}
impl TerminalPlan {
    pub(crate) fn project(
        &self,
        tx: &rusqlite::Transaction<'_>,
        event: &crate::event::Event,
    ) -> Result<bool> {
        let status = match &self.evaluation {
            Evaluation::Success { raw, sources } => {
                sql(tx.execute("INSERT INTO flow_results(flow_instance_id,envelope,envelope_hash,sources,event_id) VALUES(?1,?2,?3,?4,?5)",params![event.flow_instance_id,raw,event::digest(raw.as_bytes()),event::encode(sources)?,event.event_id]))?;
                FlowStatus::Succeeded
            }
            Evaluation::Failed(_) | Evaluation::SecretRejected { .. } => FlowStatus::Failed,
        };
        sql(tx.execute(
            "UPDATE flow_instances SET status=?2,current_node_ids='[]' WHERE id=?1",
            params![event.flow_instance_id, status.as_str()],
        ))?;
        Ok(false)
    }
}
pub(crate) fn prepare_terminal(
    connection: &Connection,
    flow: &FlowInstance,
    cutoff: i64,
    pending: Option<&PendingOutput>,
    known_secrets: &[String],
) -> Result<TerminalPlan> {
    let mut evaluation = evaluate(connection, flow, cutoff, &event::timestamp(), pending)?;
    if let Evaluation::Success { raw, .. } = &evaluation {
        let envelope: Envelope = serde_json::from_str(raw).map_err(|_| Error::Corrupt)?;
        let refs = known_secrets.iter().map(String::as_str).collect();
        let encoded = event::encode(&envelope.structured)?;
        if crate::code::contains_secret(&envelope.structured, &refs)
            || known_secrets
                .iter()
                .any(|s| encoded.contains(s) || envelope.text.contains(s))
        {
            evaluation = Evaluation::SecretRejected {
                hash: event::digest(raw.as_bytes()),
                finished_at: envelope.finished_at,
            };
        }
    }
    let (kind, payload) = match &evaluation {
        Evaluation::Success { raw, sources } => (
            "FlowOutputsEvaluated",
            json!({"output_hash":event::digest(raw.as_bytes()),"sources_hash":event::digest(event::encode(sources)?.as_bytes()),"sources":sources,"usage_through_seq":cutoff}),
        ),
        Evaluation::Failed(reason) => (
            "FlowOutputFailed",
            json!({"code":reason,"usage_through_seq":cutoff}),
        ),
        Evaluation::SecretRejected { hash, finished_at } => (
            "FlowOutputFailed",
            json!({"code":"secret_output","rejected_output_hash":hash,"rejected_finished_at":finished_at,"usage_through_seq":cutoff}),
        ),
    };
    Ok(TerminalPlan {
        event: NewEvent {
            event_id: format!("{}:{kind}", flow.id),
            flow_instance_id: flow.id.clone(),
            node_instance_id: None,
            kind: kind.into(),
            payload,
        },
        evaluation,
    })
}

impl Store {
    /// Returns sealed bytes; logical parsing must not replace the export source.
    pub fn flow_output_raw(&self, flow_id: &str) -> Result<Option<String>> {
        self.consistent_read(|store| {
            let flow = store.flow(flow_id)?;
            if store.schema_version < 8 {
                return Ok(None);
            }
            // A projection and its mutable event payload cannot authenticate
            // each other. Validate the immutable chain and the flow's complete
            // control history inside this same read snapshot first.
            store.verify_chain()?;
            crate::recovery::validate_snapshot(store, &flow)?;
            sql(store
                .connection
                .query_row(
                    "SELECT envelope FROM flow_results WHERE flow_instance_id=?1",
                    [flow_id],
                    |r| r.get(0),
                )
                .optional())
        })
    }
    /// The returned envelope is the already sealed result, never re-evaluated.
    pub fn flow_output(&self, flow_id: &str) -> Result<Option<Envelope>> {
        self.flow_output_raw(flow_id)?
            .map(|raw| serde_json::from_str(&raw).map_err(|_| Error::Corrupt))
            .transpose()
    }

    pub(crate) fn finish_with_outputs(
        &mut self,
        id: &str,
        decision: Value,
        known_secrets: &[String],
    ) -> Result<ApplyOutcome> {
        let node = self.node(id)?;
        let selected = store::node_event(
            &node,
            "EdgeSelected",
            json!({"to":"end","decision":decision}),
        );
        let built = std::cell::RefCell::new(None::<TerminalPlan>);
        self.apply_events(
            |tx| {
                let flow = store::get_drivable_flow(tx, &node.flow_instance_id)?;
                if flow.status.terminal() {
                    return Ok(vec![]);
                }
                let node = store::get_node(tx, id)?;
                if flow.definition.engine_semantics.as_deref() != Some(SEMANTICS)
                    || flow.current_node_ids != vec![id.to_owned()]
                {
                    return Err(Error::Transition);
                }
                let completion =
                    store::find_event(tx, &format!("{id}:{}:NodeComplete", node.attempt))?
                        .ok_or(Error::Transition)?;
                if completion.payload["output_hash"] != node.output_hash().ok_or(Error::Corrupt)? {
                    return Err(Error::Corrupt);
                }
                let loaded = LoadedDefinition::from_frozen_audit(flow.definition.clone())?;
                if !loaded.definition.edges.iter().any(|e| {
                    e.from == node.node_id && e.to == "end" && !loaded.definition.failure_edge(e)
                }) {
                    return Err(Error::Transition);
                }
                let cutoff: i64 = sql(tx.query_row(
                    "SELECT COALESCE(MAX(seq),0) FROM event_log",
                    [],
                    |r| r.get(0),
                ))?;
                let plan = prepare_terminal(tx, &flow, cutoff, None, known_secrets)?;
                let terminal = plan.event.clone();
                *built.borrow_mut() = Some(plan);
                Ok(vec![selected.clone(), terminal])
            },
            None,
            |tx, events| {
                sql(tx.execute(
                    "UPDATE node_instances SET status='succeeded' WHERE id=?1",
                    [id],
                ))?;
                built
                    .borrow()
                    .as_ref()
                    .ok_or(Error::Corrupt)?
                    .project(tx, &events[1])
            },
        )
    }
}

pub(crate) fn verify(store: &Store, flow: &FlowInstance) -> Result<()> {
    if store.schema_version < 8 {
        return Ok(());
    }
    let events = store.events(Some(&flow.id))?;
    let terminal = events
        .iter()
        .filter(|e| {
            matches!(e.kind.as_str(), "FlowOutputsEvaluated" | "FlowOutputFailed")
                && e.payload["_engine_audit_only"] != true
        })
        .collect::<Vec<_>>();
    let row: Option<(String,String,String,String)> = sql(store.connection.query_row("SELECT envelope,envelope_hash,sources,event_id FROM flow_results WHERE flow_instance_id=?1", [&flow.id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional())?;
    if terminal.is_empty() {
        return if row.is_none()
            && !(flow.definition.engine_semantics.is_some() && flow.status == FlowStatus::Succeeded)
        {
            Ok(())
        } else {
            Err(Error::Corrupt)
        };
    }
    if terminal.len() != 1 || flow.definition.engine_semantics.as_deref() != Some(SEMANTICS) {
        return Err(Error::Corrupt);
    }
    let event = terminal[0];
    let cutoff = event.payload["usage_through_seq"]
        .as_i64()
        .ok_or(Error::Corrupt)?;
    if cutoff != event.seq - 2
        || !events
            .iter()
            .any(|e| e.seq == event.seq - 1 && e.kind == "EdgeSelected" && e.payload["to"] == "end")
    {
        return Err(Error::Corrupt);
    }
    // Explicit mappings have synthetic finish time, bound to the sealed bytes.
    let finished_at = row
        .as_ref()
        .map(|(raw, _, _, _)| {
            serde_json::from_str::<Envelope>(raw)
                .map(|e| e.finished_at)
                .map_err(|_| Error::Corrupt)
        })
        .transpose()?
        .unwrap_or_else(|| {
            event.payload["rejected_finished_at"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        });
    let evaluated = evaluate(&store.connection, flow, cutoff, &finished_at, None)?;
    if event.kind == "FlowOutputFailed" && event.payload["code"] == "secret_output" {
        return match evaluated {
            Evaluation::Success { raw, .. }
                if row.is_none()
                    && flow.status == FlowStatus::Failed
                    && event.payload["rejected_output_hash"] == event::digest(raw.as_bytes()) =>
            {
                Ok(())
            }
            _ => Err(Error::Corrupt),
        };
    }
    match evaluated {
        Evaluation::Success { raw, sources } => {
            let (stored, hash, source_json, event_id) = row.ok_or(Error::Corrupt)?;
            let source_hash = event::digest(event::encode(&sources)?.as_bytes());
            if flow.status != FlowStatus::Succeeded
                || event.kind != "FlowOutputsEvaluated"
                || event.event_id != event_id
                || stored != raw
                || hash != event::digest(raw.as_bytes())
                || source_json != event::encode(&sources)?
                || event.payload["output_hash"] != hash
                || event.payload["sources_hash"] != source_hash
                || event.payload["sources"]
                    != serde_json::to_value(&sources).map_err(|_| Error::Corrupt)?
            {
                return Err(Error::Corrupt);
            }
        }
        Evaluation::Failed(reason) => {
            if row.is_some()
                || flow.status != FlowStatus::Failed
                || event.kind != "FlowOutputFailed"
                || event.payload["code"] != reason
            {
                return Err(Error::Corrupt);
            }
        }
        Evaluation::SecretRejected { .. } => return Err(Error::Corrupt),
    }
    Ok(())
}
