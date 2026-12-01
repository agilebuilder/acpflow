//! Construct original schema-1/2 rows before the current Store ever opens them.
use acpflow::{
    definition::LoadedDefinition,
    event::{self, Event, NewEvent},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::path::Path;

pub fn seed(
    path: &Path,
    version: u32,
    definition: &LoadedDefinition,
    input: &Value,
    workspace: &Path,
    started_input: Option<&str>,
) -> Vec<Event> {
    assert!(matches!(version, 1 | 2));
    let mut frozen = definition.freeze();
    frozen.engine_semantics = None;
    assert!(frozen.code_executor.is_none());
    assert!(frozen.execution_policy.is_none());
    assert!(frozen.definition.loop_region.is_none());
    assert!(frozen.definition.flow.outputs.is_none());
    for node in &frozen.definition.nodes {
        assert!(node.failure_policy().is_none());
        if let acpflow::definition::Node::Agent(agent) = node {
            assert!(agent.fan_out.is_none());
        }
    }
    LoadedDefinition::from_frozen(frozen.clone()).unwrap();
    let frozen = event::encode(&frozen).unwrap();
    assert!(
        serde_json::from_str::<Value>(&frozen)
            .unwrap()
            .get("engine_semantics")
            .is_none()
    );
    let input = event::encode(input).unwrap();
    std::fs::create_dir_all(workspace).unwrap();
    let workspace = dunce::canonicalize(workspace).unwrap();
    let workspace = workspace.to_str().unwrap();
    let entry = &definition
        .definition
        .edges
        .iter()
        .find(|e| e.from == "start")
        .unwrap()
        .to;
    let node = format!("flow:{entry}");
    let mut events = Vec::new();
    let mut append = |new: NewEvent| {
        let mut event = Event {
            seq: events.len() as i64 + 1,
            event_id: new.event_id.clone(),
            prev_hash: events
                .last()
                .map(|e: &Event| e.hash.clone())
                .unwrap_or_else(|| event::GENESIS.into()),
            hash: String::new(),
            content_hash: new.content_hash().unwrap(),
            ts: event::timestamp(),
            flow_instance_id: new.flow_instance_id,
            node_instance_id: new.node_instance_id,
            kind: new.kind,
            payload: new.payload,
        };
        event.hash = event.calculate_hash().unwrap();
        events.push(event);
    };
    append(NewEvent {
        event_id: "flow:start".into(),
        flow_instance_id: "flow".into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload: json!({"def_version":definition.def_version,"input_hash":event::digest(input.as_bytes()),"snapshot_hash":event::digest(frozen.as_bytes()),"entry":entry,"workspace_hash":event::digest(workspace.as_bytes())}),
    });
    if let Some(input) = started_input {
        append(NewEvent {
            event_id: format!("{node}:1:NodeStart"),
            flow_instance_id: "flow".into(),
            node_instance_id: Some(node.clone()),
            kind: "NodeStart".into(),
            payload: json!({"input_hash":event::digest(input.as_bytes())}),
        });
    }
    let mut connection = Connection::open(path).unwrap();
    connection
        .execute_batch(include_str!("../../migrations/001_initial.sql"))
        .unwrap();
    if version == 2 {
        connection
            .execute_batch(include_str!("../../migrations/002_progress.sql"))
            .unwrap();
    }
    let tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 3);
    assert_eq!(
        connection
            .query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        version
    );
    let transaction = connection.transaction().unwrap();
    let first = events.first().unwrap();
    let last = events.last().unwrap();
    transaction.execute("INSERT INTO flow_instances(id,def_id,def_version,contract_version,definition_snapshot,input,workspace,status,current_node_ids,started_at,updated_at,last_event_seq,last_event_hash) VALUES('flow',?1,?2,?3,?4,?5,?6,'running',?7,?8,?9,?10,?11)", params![definition.definition.flow.id,definition.def_version,definition.definition.flow.contract_version,frozen,input,workspace,event::encode(&vec![&node]).unwrap(),first.ts,last.ts,last.seq,last.hash]).unwrap();
    transaction.execute("INSERT INTO node_instances(id,flow_instance_id,node_id,attempt,status,input_snapshot,started_at,last_event_seq) VALUES(?1,'flow',?2,1,?3,?4,?5,?6)", params![node,entry,if started_input.is_some(){"running"}else{"pending"},started_input,started_input.map(|_| &last.ts),last.seq]).unwrap();
    for event in &events {
        transaction.execute("INSERT INTO event_log(seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",params![event.seq,event.event_id,event.prev_hash,event.hash,event.content_hash,event.ts,event.flow_instance_id,event.node_instance_id,event.kind,event::encode(&event.payload).unwrap()]).unwrap();
    }
    transaction.commit().unwrap();
    events
}
