//! Durable foreach coordination. Internal child executions are not a subflow API.
use crate::{
    Error, Result,
    definition::{AgentNode, LoadedDefinition},
    event::{self, NewEvent},
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::{self, NodeInstance, Store, sql},
    template,
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FrozenBatch {
    pub items: Vec<Value>,
    pub prompts: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invalid: bool,
}
impl FrozenBatch {
    pub(crate) fn prepare(agent: &AgentNode, ctx: &template::Context<'_>) -> Result<String> {
        let spec = agent.fan_out.as_ref().ok_or(Error::Corrupt)?;
        let collection = template::collection(&spec.items, ctx)?;
        let items = collection.as_array().ok_or(Error::Template)?;
        if items.len() > spec.max_items {
            return Err(Error::Template);
        }
        let prompts = items
            .iter()
            .enumerate()
            .map(|(index, item)| template::render_item(&agent.input.template, ctx, item, index))
            .collect::<Result<Vec<_>>>()?;
        event::encode(&Self {
            items: items.clone(),
            prompts,
            invalid: false,
        })
    }
    pub(crate) fn failed() -> Result<String> {
        event::encode(&Self {
            items: vec![],
            prompts: vec![],
            invalid: true,
        })
    }
    pub(crate) fn read(node: &NodeInstance) -> Result<Self> {
        let batch: Self =
            serde_json::from_str(node.input_snapshot.as_deref().ok_or(Error::Corrupt)?)
                .map_err(|_| Error::Corrupt)?;
        if batch.items.len() != batch.prompts.len() {
            return Err(Error::Corrupt);
        }
        Ok(batch)
    }
}

pub(crate) fn child_id(parent: &NodeInstance, index: usize) -> String {
    format!(
        "fan-{}",
        event::digest(format!("{}:{}:{index}", parent.id, parent.attempt).as_bytes())
    )
}

impl Store {
    pub fn fan_out_parent(&self, flow: &str) -> Result<Option<String>> {
        if self.schema_version < 6 {
            return Ok(None);
        }
        sql(self
            .connection
            .query_row(
                "SELECT parent_node_id FROM fan_out_children WHERE child_flow_id=?1",
                [flow],
                |r| r.get(0),
            )
            .optional())
    }
    pub fn fan_out_children(&self, node: &str, attempt: u32) -> Result<Vec<String>> {
        if self.schema_version < 6 {
            return Ok(Vec::new());
        }
        let mut query = sql(self.connection.prepare("SELECT child_flow_id FROM fan_out_children WHERE parent_node_id=?1 AND parent_attempt=?2 ORDER BY item_index"))?;
        sql(query.query_map(params![node, attempt], |r| r.get(0)))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| Error::Storage)
    }
    pub(crate) fn fan_out_failure(&self, node: &NodeInstance) -> Result<Option<ErrorClass>> {
        let class: Option<String> = sql(self.connection.query_row(
            "SELECT error_class FROM fan_out_failures WHERE parent_node_id=?1 AND parent_attempt=?2",
            params![node.id,node.attempt],|r| r.get(0)).optional())?;
        class
            .map(|s| serde_json::from_value(Value::String(s)).map_err(|_| Error::Corrupt))
            .transpose()
    }
    /// Authorization, child Start, linkage and frozen child input commit together.
    pub(crate) fn create_fan_out_child(
        &mut self,
        parent: &NodeInstance,
        index: usize,
        definition: &LoadedDefinition,
    ) -> Result<String> {
        let batch = FrozenBatch::read(parent)?;
        let prompt = batch.prompts.get(index).ok_or(Error::Corrupt)?;
        let id = child_id(parent, index);
        let flow = self.flow(&parent.flow_instance_id)?;
        let input = json!({"prompt":prompt,"context":flow.input});
        let input_json = event::encode(&input)?;
        let mut snapshot = definition.freeze();
        snapshot.execution_policy = flow.definition.execution_policy.clone();
        snapshot.engine_semantics = flow.definition.engine_semantics.clone();
        crate::vault::bindings::inherit(&flow.definition, &mut snapshot)?;
        crate::agent_process::macos_bindings::inherit(&flow.definition, &mut snapshot)?;
        let frozen = event::encode(&snapshot)?;
        let entry = definition
            .definition
            .nodes
            .first()
            .ok_or(Error::Corrupt)?
            .id();
        let instance = store::node_instance_id(&id, entry);
        let workspace = flow.workspace.to_str().ok_or(Error::Corrupt)?;
        let mut authorization = store::node_event(
            parent,
            "FanOutChildStarted",
            json!({"index":index,"child_flow_id":id}),
        );
        authorization.event_id.push_str(&format!(":{index}"));
        let start = NewEvent {
            event_id: format!("{id}:start"),
            flow_instance_id: id.clone(),
            node_instance_id: None,
            kind: "Start".into(),
            payload: json!({"def_version":definition.def_version,"input_hash":event::digest(input_json.as_bytes()),"snapshot_hash":event::digest(frozen.as_bytes()),"entry":entry,"workspace_hash":event::digest(workspace.as_bytes())}),
        };
        self.apply_events(|tx| {
            let current = store::get_node(tx,&parent.id)?;
            let current_flow = store::get_flow(tx,&parent.flow_instance_id)?;
            if current_flow.status != FlowStatus::Running || current.status != NodeStatus::Running
                || current.attempt != parent.attempt { return Err(Error::AgentCancelled); }
            let failed: bool = sql(tx.query_row("SELECT EXISTS(SELECT 1 FROM fan_out_failures WHERE parent_node_id=?1 AND parent_attempt=?2)",params![parent.id,parent.attempt],|r|r.get(0)))?;
            let bad_child: bool = sql(tx.query_row("SELECT EXISTS(SELECT 1 FROM fan_out_children c JOIN flow_instances f ON f.id=c.child_flow_id JOIN node_instances n ON n.flow_instance_id=f.id WHERE c.parent_node_id=?1 AND c.parent_attempt=?2 AND (f.status IN ('failed','cancelled') OR n.status='failed'))",params![parent.id,parent.attempt],|r|r.get(0)))?;
            let parent_definition = store::get_flow(tx,&parent.flow_instance_id)?;
            let fail_fast = parent_definition.definition.definition.nodes.iter().any(|n|matches!(n,crate::definition::Node::Agent(a) if a.id==parent.node_id && a.fan_out.as_ref().is_some_and(|f|f.failure_policy==crate::definition::FanOutFailurePolicy::FailFast)));
            if failed || fail_fast && bad_child { return Err(Error::Transition); }
            crate::vault::bindings::verify(tx,&current_flow)?;
            let mut events = vec![authorization,start];
            if let Some(event) = crate::vault::bindings::frozen_event(&id,&snapshot)? { events.push(event); }
            Ok(events)
        },Some(event::secret_values(&input)),|tx,events| {
            let event = &events[1];
            sql(tx.execute("INSERT INTO flow_instances(id,def_id,def_version,contract_version,definition_snapshot,input,workspace,status,current_node_ids,started_at,updated_at,last_event_seq,last_event_hash) VALUES(?1,?2,?3,?4,?5,?6,?7,'running',?8,?9,?9,?10,?11)",params![id,definition.definition.flow.id,definition.def_version,definition.definition.flow.contract_version,frozen,input_json,workspace,event::encode(&vec![&instance])?,event.ts,event.seq,event.hash]))?;
            crate::vault::bindings::insert(tx,&id,&snapshot)?;
            store::insert_pending(tx,&id,entry,&instance,event.seq)?;
            sql(tx.execute("INSERT INTO fan_out_children VALUES(?1,?2,?3,?4)",params![parent.id,parent.attempt,i64::try_from(index).map_err(|_|Error::Corrupt)?,id]))?;
            Ok(true)
        })?;
        Ok(id)
    }
    pub(crate) fn latch_fan_out_failure(
        &mut self,
        parent: &NodeInstance,
        class: ErrorClass,
    ) -> Result<()> {
        if self.fan_out_failure(parent)?.is_some() {
            return Ok(());
        }
        let new = store::node_event(parent, "FanOutFailed", json!({"error_class":class}));
        self.apply_events(
            |tx| {
                if store::get_flow(tx, &parent.flow_instance_id)?.status != FlowStatus::Running {
                    return Ok(vec![]);
                }
                Ok(vec![new])
            },
            None,
            |tx, _| {
                sql(tx.execute(
                    "INSERT INTO fan_out_failures VALUES(?1,?2,?3)",
                    params![parent.id, parent.attempt, class.as_str()],
                ))?;
                Ok(false)
            },
        )?;
        Ok(())
    }
    pub(crate) fn fan_out_waiting(&mut self, parent: &NodeInstance, waiting: bool) -> Result<()> {
        let target = if waiting {
            FlowStatus::WaitingHuman
        } else {
            FlowStatus::Running
        };
        let flow = self.flow(&parent.flow_instance_id)?;
        if flow.status == target || flow.status.terminal() {
            return Ok(());
        }
        let kind = if waiting {
            "FanOutWaiting"
        } else {
            "FanOutResumed"
        };
        let generation = self
            .events(Some(&flow.id))?
            .iter()
            .filter(|e| e.kind == kind && e.node_instance_id.as_deref() == Some(&parent.id))
            .count()
            + 1;
        let mut new = store::node_event(parent, kind, json!({"generation":generation}));
        new.event_id.push_str(&format!(":{generation}"));
        self.apply(new, None, |tx, _| {
            let current = store::get_flow(tx, &flow.id)?;
            let node = store::get_node(tx, &parent.id)?;
            if current.status.terminal() {
                return Ok(false);
            }
            if node.status != NodeStatus::Running || !current.current_node_ids.contains(&node.id) {
                return Err(Error::Transition);
            }
            sql(tx.execute(
                "UPDATE flow_instances SET status=?2 WHERE id=?1",
                params![flow.id, target.as_str()],
            ))?;
            Ok(false)
        })?;
        Ok(())
    }
    pub(crate) fn descendant_flows(&self, flow: &str) -> Result<Vec<String>> {
        if self.schema_version < 6 {
            return Ok(Vec::new());
        }
        let mut query = sql(self.connection.prepare("WITH RECURSIVE descendants(id) AS (SELECT ?1 UNION ALL SELECT c.child_flow_id FROM descendants d JOIN node_instances n ON n.flow_instance_id=d.id JOIN fan_out_children c ON c.parent_node_id=n.id) SELECT id FROM descendants WHERE id!=?1"))?;
        sql(query.query_map([flow], |r| r.get(0)))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| Error::Storage)
    }
}

/// Independently replay linkage and failure latches instead of trusting mutable SQL.
pub(crate) fn verify(store: &Store, flow_id: &str) -> Result<()> {
    if store.schema_version < 6 {
        return Ok(());
    }
    let events = store.events(Some(flow_id))?;
    for node in store.nodes(flow_id)? {
        let mut expected = std::collections::BTreeMap::new();
        let mut failures = std::collections::BTreeMap::new();
        for event in events.iter().filter(|e| {
            e.node_instance_id.as_deref() == Some(&node.id)
                && e.payload["_engine_audit_only"] != true
        }) {
            if event.kind == "FanOutChildStarted" {
                let prefix = format!("{}:", node.id);
                let attempt: u32 = event
                    .event_id
                    .strip_prefix(&prefix)
                    .and_then(|s| s.split(':').next())
                    .and_then(|s| s.parse().ok())
                    .ok_or(Error::Corrupt)?;
                let index = event.payload["index"].as_u64().ok_or(Error::Corrupt)? as usize;
                let mut owner = node.clone();
                owner.attempt = attempt;
                let id = child_id(&owner, index);
                if event.payload["child_flow_id"] != id
                    || expected.insert((attempt, index), id.clone()).is_some()
                {
                    return Err(Error::Corrupt);
                }
                let child = store.flow(&id)?;
                let original =
                    LoadedDefinition::from_frozen_audit(store.flow(flow_id)?.definition)?;
                let agent = original
                    .definition
                    .nodes
                    .iter()
                    .find_map(|n| match n {
                        crate::definition::Node::Agent(a)
                            if a.id == node.node_id && a.fan_out.is_some() =>
                        {
                            Some(a)
                        }
                        _ => None,
                    })
                    .ok_or(Error::Corrupt)?;
                let expected_definition = original.fan_out_child(agent)?;
                let frozen = FrozenBatch::read(&node)?;
                if child.definition.engine_semantics
                    != store.flow(flow_id)?.definition.engine_semantics
                    || child.def_version != expected_definition.def_version
                    || child.input["prompt"] != *frozen.prompts.get(index).ok_or(Error::Corrupt)?
                    || child.workspace != store.flow(flow_id)?.workspace
                {
                    return Err(Error::Corrupt);
                }
            } else if event.kind == "FanOutFailed" {
                let attempt: u32 = event
                    .event_id
                    .strip_prefix(&format!("{}:", node.id))
                    .and_then(|s| s.split(':').next())
                    .and_then(|s| s.parse().ok())
                    .ok_or(Error::Corrupt)?;
                let class = event.payload["error_class"]
                    .as_str()
                    .ok_or(Error::Corrupt)?
                    .to_owned();
                if failures.insert(attempt, class).is_some() {
                    return Err(Error::Corrupt);
                }
            }
        }
        let mut query = sql(store.connection.prepare("SELECT parent_attempt,item_index,child_flow_id FROM fan_out_children WHERE parent_node_id=?1"))?;
        let actual = sql(query.query_map([&node.id], |r| {
            Ok((
                (r.get::<_, u32>(0)?, r.get::<_, i64>(1)? as usize),
                r.get::<_, String>(2)?,
            ))
        }))?
        .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()
        .map_err(|_| Error::Corrupt)?;
        if expected != actual {
            return Err(Error::Corrupt);
        }
        let mut query = sql(store.connection.prepare(
            "SELECT parent_attempt,error_class FROM fan_out_failures WHERE parent_node_id=?1",
        ))?;
        let actual = sql(query.query_map([&node.id], |r| {
            Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?))
        }))?
        .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()
        .map_err(|_| Error::Corrupt)?;
        if failures != actual {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}
