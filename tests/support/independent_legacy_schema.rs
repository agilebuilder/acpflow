//! Independently authored synthetic old-layout fixtures, not old-binary provenance.
//! This helper intentionally supports only ordinary pending Agent graphs.
use acpflow::{
    definition::{LoadedDefinition, Node},
    event::{self, Event, NewEvent},
};
use rusqlite::{Connection, params, types::Value as Cell};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

pub fn seed_pending(
    path: &Path,
    version: u32,
    definition: &LoadedDefinition,
    flow: &str,
    input: &Value,
    workspace: &Path,
    observations: &[NewEvent],
) {
    assert!(matches!(version, 2 | 5));
    assert!(definition.definition.loop_region.is_none());
    assert!(definition.definition.flow.outputs.is_none());
    assert!(
        definition
            .definition
            .nodes
            .iter()
            .all(|n| matches!(n,Node::Agent(a) if a.fan_out.is_none() && a.on_failure.is_none()))
    );
    let connection = Connection::open(path).unwrap();
    for (i, sql) in [
        include_str!("../../migrations/001_initial.sql"),
        include_str!("../../migrations/002_progress.sql"),
        include_str!("../../migrations/003_m2_core.sql"),
        include_str!("../../migrations/004_code.sql"),
        include_str!("../../migrations/005_code_episodes.sql"),
    ]
    .into_iter()
    .enumerate()
    {
        if i < u32::try_into(version).unwrap() {
            connection.execute_batch(sql).unwrap();
        }
    }
    let mut frozen = definition.freeze();
    frozen.engine_semantics = None;
    let raw = event::encode(&frozen).unwrap();
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    assert!(parsed.get("engine_semantics").is_none());
    assert!(parsed.get("code_executor").is_none());
    let entry = &definition
        .definition
        .edges
        .iter()
        .find(|e| e.from == "start")
        .unwrap()
        .to;
    let instance = format!("{flow}:{entry}");
    let input = event::encode(input).unwrap();
    let workspace = workspace.to_str().unwrap();
    let start = NewEvent {
        event_id: format!("{flow}:start"),
        flow_instance_id: flow.into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload: json!({"def_version":definition.def_version,"input_hash":event::digest(input.as_bytes()),"snapshot_hash":event::digest(raw.as_bytes()),"entry":entry,"workspace_hash":event::digest(workspace.as_bytes())}),
    };
    let mut row = Event {
        seq: 1,
        event_id: start.event_id.clone(),
        flow_instance_id: flow.into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload: start.payload.clone(),
        prev_hash: event::GENESIS.into(),
        hash: String::new(),
        content_hash: start.content_hash().unwrap(),
        ts: "1700000000.001Z".into(),
    };
    row.hash = row.calculate_hash().unwrap();
    connection
        .execute(
            "INSERT INTO flow_instances VALUES(?1,?2,?3,?4,?5,?6,?7,'running',?8,?9,?9,1,?10)",
            params![
                flow,
                definition.definition.flow.id,
                definition.def_version,
                definition.definition.flow.contract_version,
                raw,
                input,
                workspace,
                event::encode(&vec![&instance]).unwrap(),
                row.ts,
                row.hash
            ],
        )
        .unwrap();
    insert_event(&connection, &row, version);
    connection.execute("INSERT INTO node_instances(id,flow_instance_id,node_id,attempt,status,last_event_seq) VALUES(?1,?2,?3,1,'pending',1)",params![instance,flow,entry]).unwrap();
    for (index, observation) in observations.iter().enumerate() {
        assert_eq!(observation.flow_instance_id, flow);
        assert!(observation.node_instance_id.is_none());
        assert!(matches!(
            observation.kind.as_str(),
            "usage_update" | "node_progress"
        ));
        let mut next = Event {
            seq: i64::try_from(index + 2).unwrap(),
            event_id: observation.event_id.clone(),
            flow_instance_id: flow.into(),
            node_instance_id: None,
            kind: observation.kind.clone(),
            payload: observation.payload.clone(),
            prev_hash: row.hash.clone(),
            hash: String::new(),
            content_hash: observation.content_hash().unwrap(),
            ts: format!("1700000000.{:03}Z", index + 2),
        };
        next.hash = next.calculate_hash().unwrap();
        insert_event(&connection, &next, version);
        connection.execute("UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",params![flow,next.seq,next.hash,next.ts]).unwrap();
        row = next;
    }
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))
            .unwrap(),
        version
    );
}
fn insert_event(c: &Connection, e: &Event, version: u32) {
    c.execute(
        "INSERT INTO event_log VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            e.seq,
            e.event_id,
            e.prev_hash,
            e.hash,
            e.content_hash,
            e.ts,
            e.flow_instance_id,
            e.node_instance_id,
            e.kind,
            event::encode(&e.payload).unwrap()
        ],
    )
    .unwrap();
    if version >= 3 {
        c.execute(
            "INSERT INTO outbox(consumer_id,event_id,seq) VALUES('local',?1,?2)",
            params![e.event_id, e.seq],
        )
        .unwrap();
    }
}

pub type Rows = BTreeMap<String, Vec<Vec<Cell>>>;
pub fn rows(path: &Path) -> Rows {
    let c = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let names=c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    let mut result = Rows::new();
    for name in names {
        assert!(
            name.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        );
        let mut statement = c
            .prepare(&format!("SELECT * FROM {name} ORDER BY rowid"))
            .unwrap();
        let n = statement.column_count();
        let values = statement
            .query_map([], |r| {
                (0..n)
                    .map(|i| r.get(i))
                    .collect::<rusqlite::Result<Vec<Cell>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        result.insert(name, values);
    }
    result
}
pub fn schema(path: &Path) -> Vec<(String, String)> {
    let c = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.prepare("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}
