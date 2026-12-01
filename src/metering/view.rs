//! Versioned metadata-only view of authenticated actual model turns.
use super::*;
use crate::{
    definition::{FrozenDefinition, Node},
    state::NodeStatus,
    store::{FlowInstance, NodeInstance, sql},
};
use std::collections::BTreeSet;

#[cfg(test)]
#[path = "view_checks.rs"]
mod checks;

#[derive(Debug, Clone, Serialize)]
pub struct Complete {
    pub input_tokens: bool,
    pub output_tokens: bool,
    pub cache_read_tokens: bool,
    pub cache_write_tokens: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RuntimeIdentity {
    pub name: String,
    pub definition_version: String,
    pub configuration_fingerprint: Option<String>,
    pub fingerprint_basis: String,
    pub unknown_scope: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Parent {
    pub flow_instance_id: String,
    pub node_instance_id: String,
    pub attempt: u32,
}
#[derive(Debug, Clone, Serialize)]
pub struct TurnMetering {
    pub flow_instance_id: String,
    pub node_instance_id: String,
    pub node_id: String,
    pub region_id: Option<String>,
    pub iteration: Option<u32>,
    pub attempt: u32,
    pub turn_id: String,
    pub parent: Option<Parent>,
    pub runtime: RuntimeIdentity,
    pub known_usage: Usage,
    pub complete: Complete,
    pub source: String,
    pub dispatch_seq: i64,
    pub dispatch_at: String,
    pub last_usage_seq: Option<i64>,
    pub last_usage_at: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct NodeMetering {
    pub flow_instance_id: String,
    pub node_instance_id: String,
    pub node_id: String,
    pub node_type: String,
    pub region_id: Option<String>,
    pub iteration: Option<u32>,
    pub attempt: u32,
    pub parent: Option<Parent>,
    pub runtime: Option<RuntimeIdentity>,
    pub current_state: Option<NodeStatus>,
    pub totals: TokenTotals,
}
#[derive(Debug, Clone, Serialize)]
pub struct LogicalNodeMetering {
    pub definition_id: String,
    pub definition_version: String,
    pub node_id: String,
    pub node_type: String,
    pub physical_occurrences: u64,
    pub persisted_attempts: u64,
    pub instantiated: bool,
    pub totals: TokenTotals,
}
#[derive(Debug, Clone, Serialize)]
pub struct RuntimeMetering {
    pub runtime: RuntimeIdentity,
    pub totals: TokenTotals,
}
#[derive(Debug, Clone, Serialize)]
pub struct FanOutMetering {
    pub parent: Parent,
    pub totals: TokenTotals,
}
#[derive(Debug, Clone, Serialize)]
pub struct MeteringView {
    pub read_schema_version: u32,
    pub root_flow_instance_id: String,
    pub flow_totals: TokenTotals,
    pub turns: Vec<TurnMetering>,
    pub nodes: Vec<NodeMetering>,
    pub logical_nodes: Vec<LogicalNodeMetering>,
    pub runtimes: Vec<RuntimeMetering>,
    pub fan_out_groups: Vec<FanOutMetering>,
    pub through_seq: i64,
    pub updated_at: Option<String>,
}

fn node_type(node: &Node) -> &'static str {
    match node {
        Node::Agent(_) => "agent",
        Node::Code(_) => "code",
        Node::Gate(_) => "gate",
        Node::Approval(_) => "approval",
    }
}
fn digest<T: Serialize>(value: &T) -> Result<String> {
    Ok(crate::event::digest(
        crate::event::canonical_encode(value)?.as_bytes(),
    ))
}
fn runtime(
    frozen: &FrozenDefinition,
    node: &Node,
    occurrence: &NodeInstance,
    attempt: u32,
) -> Result<Option<RuntimeIdentity>> {
    let Node::Agent(agent) = node else {
        return Ok(None);
    };
    crate::vault::bindings::validate_shape(frozen)?;
    let unknown = !agent.secrets.is_empty() && frozen.secret_bindings.is_none();
    let fingerprint = if unknown {
        None
    } else {
        let refs = if agent.secrets.is_empty() {
            serde_json::json!({"NotDeclared":null})
        } else {
            let bindings = frozen.secret_bindings.as_ref().ok_or(Error::Corrupt)?;
            serde_json::json!({"Frozen":{"vault_uuid":bindings.vault_uuid,"name_to_revision_refs":bindings.nodes.get(&agent.id).ok_or(Error::Corrupt)?}})
        };
        let vm = frozen
            .agent_vm_profiles
            .as_ref()
            .and_then(|bindings| bindings.get(&agent.runtime));
        Some(digest(&(
            "metering-runtime-config/v1",
            &frozen.def_version,
            &agent.runtime,
            refs,
            &frozen.agent_executor,
            vm,
        ))?)
    };
    Ok(Some(RuntimeIdentity {
        name: agent.runtime.clone(),
        definition_version: frozen.def_version.clone(),
        configuration_fingerprint: fingerprint,
        fingerprint_basis: if unknown {
            "unknown_legacy_reference_binding"
        } else {
            "frozen_definition_scoped_runtime/v1"
        }
        .into(),
        unknown_scope: if unknown {
            Some(digest(&(
                &occurrence.flow_instance_id,
                &occurrence.id,
                attempt,
            ))?)
        } else {
            None
        },
    }))
}

impl Store {
    /// Reads authenticated actual turns and disjoint metadata groups in one snapshot.
    /// Fan-out groups are display totals and must not be added to flow totals.
    pub fn metering_view(&self, root_flow: &str) -> Result<MeteringView> {
        self.consistent_read(|store| build_view(store, root_flow))
    }
}

fn build_view(store: &Store, root_flow: &str) -> Result<MeteringView> {
    crate::recovery::scan(store)?;
    let root = store.flow(root_flow)?;
    let mut ids = store.descendant_flows(root_flow)?;
    ids.push(root_flow.into());
    let mut flows = BTreeMap::<String, FlowInstance>::new();
    let mut occurrences = BTreeMap::<(String, String), NodeInstance>::new();
    let mut attempts = BTreeSet::<(String, String, u32)>::new();
    let mut events = Vec::new();
    for id in ids {
        for node in store.nodes(&id)? {
            if node.attempt == 0 {
                return Err(Error::Corrupt);
            }
            attempts.insert((id.clone(), node.id.clone(), node.attempt));
            occurrences.insert((id.clone(), node.id.clone()), node);
        }
        events.extend(store.events(Some(&id))?);
        flows.insert(id.clone(), store.flow(&id)?);
    }
    events.sort_by_key(|e| e.seq);
    let through_seq = events.last().map_or(0, |e| e.seq);
    let mut event_attempts = BTreeMap::new();
    let mut started_fan_outs = BTreeSet::new();
    for event in &events {
        if event.kind == "RetryScheduled" {
            let next = event.payload["next_attempt"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 1)
                .ok_or(Error::Corrupt)?;
            let node = event.node_instance_id.as_ref().ok_or(Error::Corrupt)?;
            for attempt in [next - 1, next] {
                attempts.insert((event.flow_instance_id.clone(), node.clone(), attempt));
            }
            event_attempts.insert((event.flow_instance_id.clone(), node.clone()), next);
        } else if event.kind == "NodeStart" {
            let id = event.node_instance_id.as_ref().ok_or(Error::Corrupt)?;
            let key = (event.flow_instance_id.clone(), id.clone());
            let occurrence = occurrences.get(&key).ok_or(Error::Corrupt)?;
            let frozen = &flows
                .get(&event.flow_instance_id)
                .ok_or(Error::Corrupt)?
                .definition;
            if frozen.definition.nodes.iter().any(|node| {
                matches!(node, Node::Agent(agent) if agent.id == occurrence.node_id && agent.fan_out.is_some())
            }) {
                // NodeStart has no attempt field. Verified retries identify the
                // actual attempt without parsing an opaque event/physical ID.
                started_fan_outs.insert(Parent {
                    flow_instance_id: event.flow_instance_id.clone(),
                    node_instance_id: id.clone(),
                    attempt: *event_attempts.get(&key).unwrap_or(&1),
                });
            }
        }
    }
    let actual = actual_turns(events.into_iter())?;
    for (flow, node, attempt, _) in actual.keys() {
        attempts.insert((
            flow.clone(),
            node.clone(),
            u32::try_from(*attempt)
                .ok()
                .filter(|a| *a > 0)
                .ok_or(Error::Corrupt)?,
        ));
    }
    // Linkage is authenticated by recovery and resolved through persisted records.
    let mut parents = BTreeMap::<String, Parent>::new();
    if store.schema_version >= 6 {
        let mut query = sql(store.connection.prepare("SELECT c.child_flow_id,n.flow_instance_id,c.parent_node_id,c.parent_attempt FROM fan_out_children c JOIN node_instances n ON n.id=c.parent_node_id"))?;
        let links = sql(query.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                Parent {
                    flow_instance_id: r.get(1)?,
                    node_instance_id: r.get(2)?,
                    attempt: r.get(3)?,
                },
            ))
        }))?;
        for link in links {
            let (child, parent) = sql(link)?;
            if flows.contains_key(&child) {
                parents.insert(child, parent);
            }
        }
    }
    let mut nodes = Vec::new();
    for (flow, id, attempt) in &attempts {
        let occurrence = occurrences
            .get(&(flow.clone(), id.clone()))
            .ok_or(Error::Corrupt)?;
        let frozen = &flows.get(flow).ok_or(Error::Corrupt)?.definition;
        let node = frozen
            .definition
            .nodes
            .iter()
            .find(|n| n.id() == occurrence.node_id)
            .ok_or(Error::Corrupt)?;
        nodes.push(NodeMetering {
            flow_instance_id: flow.clone(),
            node_instance_id: id.clone(),
            node_id: occurrence.node_id.clone(),
            node_type: node_type(node).into(),
            region_id: occurrence.region_id.clone(),
            iteration: occurrence.iteration,
            attempt: *attempt,
            parent: parents.get(flow).cloned(),
            runtime: runtime(frozen, node, occurrence, *attempt)?,
            current_state: (occurrence.attempt == *attempt).then_some(occurrence.status),
            totals: totals(
                actual
                    .iter()
                    .filter(|(k, _)| k.0 == *flow && k.1 == *id && k.2 == u64::from(*attempt))
                    .map(|(_, v)| v),
            )?,
        });
    }
    let node_index: BTreeMap<_, _> = nodes
        .iter()
        .map(|n| {
            (
                (
                    n.flow_instance_id.clone(),
                    n.node_instance_id.clone(),
                    u64::from(n.attempt),
                ),
                n,
            )
        })
        .collect();
    let mut turns = Vec::new();
    let mut runtime_keys = BTreeMap::<RuntimeIdentity, BTreeSet<TurnKey>>::new();
    for node in &nodes {
        if let Some(runtime) = &node.runtime {
            runtime_keys.entry(runtime.clone()).or_default();
        }
    }
    for (key, (known, latest, time)) in &actual {
        let node = node_index
            .get(&(key.0.clone(), key.1.clone(), key.2))
            .ok_or(Error::Corrupt)?;
        let identity = node.runtime.clone().ok_or(Error::Corrupt)?;
        runtime_keys
            .entry(identity.clone())
            .or_default()
            .insert(key.clone());
        let (dispatch_seq, dispatch_at) = time.dispatch.clone().ok_or(Error::Corrupt)?;
        turns.push(TurnMetering {
            flow_instance_id: key.0.clone(),
            node_instance_id: key.1.clone(),
            node_id: node.node_id.clone(),
            region_id: node.region_id.clone(),
            iteration: node.iteration,
            attempt: node.attempt,
            turn_id: key.3.clone(),
            parent: node.parent.clone(),
            runtime: identity,
            known_usage: known.clone(),
            complete: Complete {
                input_tokens: latest.input_tokens.is_some(),
                output_tokens: latest.output_tokens.is_some(),
                cache_read_tokens: latest.cache_read_tokens.is_some(),
                cache_write_tokens: latest.cache_write_tokens.is_some(),
            },
            source: "acp_reported_usage".into(),
            dispatch_seq,
            dispatch_at,
            last_usage_seq: time.last_usage.as_ref().map(|v| v.0),
            last_usage_at: time.last_usage.as_ref().map(|v| v.1.clone()),
        });
    }
    let mut declared: Vec<_> = root.definition.definition.nodes.iter().collect();
    declared.sort_by(|a, b| a.id().cmp(b.id()));
    let mut logical_nodes = Vec::new();
    for node in declared {
        let members: Vec<_> = nodes.iter().filter(|n| n.node_id == node.id()).collect();
        let count = members
            .iter()
            .map(|n| (&n.flow_instance_id, &n.node_instance_id))
            .collect::<BTreeSet<_>>()
            .len();
        logical_nodes.push(LogicalNodeMetering {
            definition_id: root.def_id.clone(),
            definition_version: root.def_version.clone(),
            node_id: node.id().into(),
            node_type: node_type(node).into(),
            physical_occurrences: u64::try_from(count).map_err(|_| Error::Corrupt)?,
            persisted_attempts: u64::try_from(members.len()).map_err(|_| Error::Corrupt)?,
            instantiated: count != 0,
            totals: totals(
                actual
                    .iter()
                    .filter(|(k, _)| {
                        node_index
                            .get(&(k.0.clone(), k.1.clone(), k.2))
                            .is_some_and(|n| n.node_id == node.id())
                    })
                    .map(|(_, v)| v),
            )?,
        });
    }
    if turns
        .iter()
        .any(|t| !logical_nodes.iter().any(|n| n.node_id == t.node_id))
    {
        return Err(Error::Corrupt);
    }
    let mut runtimes = Vec::new();
    for (runtime, keys) in runtime_keys {
        runtimes.push(RuntimeMetering {
            runtime,
            totals: totals(
                actual
                    .iter()
                    .filter(|(k, _)| keys.contains(*k))
                    .map(|(_, v)| v),
            )?,
        });
    }
    let mut fan_out_groups = Vec::new();
    started_fan_outs.extend(parents.values().cloned());
    for parent in started_fan_outs {
        let children: BTreeSet<_> = parents
            .iter()
            .filter(|(_, p)| **p == parent)
            .map(|(id, _)| id)
            .collect();
        fan_out_groups.push(FanOutMetering {
            parent,
            totals: totals(
                actual
                    .iter()
                    .filter(|(k, _)| children.contains(&k.0))
                    .map(|(_, v)| v),
            )?,
        });
    }
    let updated_at = actual
        .values()
        .filter_map(|v| v.2.last_accepted.as_ref())
        .max_by_key(|v| v.0)
        .map(|v| v.1.clone());
    Ok(MeteringView {
        read_schema_version: 1,
        root_flow_instance_id: root_flow.into(),
        flow_totals: totals(actual.values())?,
        turns,
        nodes,
        logical_nodes,
        runtimes,
        fan_out_groups,
        through_seq,
        updated_at,
    })
}
