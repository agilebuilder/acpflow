//! Test-only schema007 writer, reconstructed from the closed 1.3 format.
//! It creates old data directly; it never downgrades or rewrites a new flow.
//! CI needs only these text sources and the original checked-in migrations.
#![allow(dead_code)]
use acpflow::{
    definition::{LoadedDefinition, Node},
    event,
};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn canonical(value: Value) -> String {
    fn sort(value: Value) -> Value {
        match value {
            Value::Object(object) => Value::Object(
                object
                    .into_iter()
                    .collect::<BTreeMap<_, _>>()
                    .into_iter()
                    .map(|(key, value)| (key, sort(value)))
                    .collect(),
            ),
            Value::Array(array) => Value::Array(array.into_iter().map(sort).collect()),
            value => value,
        }
    }
    serde_json::to_string(&sort(value)).unwrap()
}
fn content_hash(event: &event::NewEvent) -> String {
    digest(
        canonical(json!([
            event.event_id,
            event.flow_instance_id,
            event.node_instance_id,
            event.kind,
            event.payload
        ]))
        .as_bytes(),
    )
}
fn chain_hash(event: &event::Event) -> String {
    digest(canonical(json!({"seq":event.seq,"event_id":event.event_id,"prev_hash":event.prev_hash,"content_hash":event.content_hash,"ts":event.ts,"flow_instance_id":event.flow_instance_id,"node_instance_id":event.node_instance_id,"kind":event.kind,"payload":event.payload})).as_bytes())
}

#[derive(Serialize)]
struct LegacyFrozen<'a> {
    definition: &'a acpflow::definition::Definition,
    runtimes: &'a BTreeMap<String, acpflow::definition::Runtime>,
    schemas: BTreeMap<String, acpflow::schema::SchemaSnapshot>,
    input_schema: Option<acpflow::schema::SchemaSnapshot>,
    def_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_policy: Option<acpflow::permission::ExecutionPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_executor: Option<&'static str>,
}

/// Reproduce a pending schema007 instance before opening the current Store.
/// The creator intentionally cannot manufacture new on_failure/outputs or
/// Agent-secret semantics under an old marker.
pub fn create(
    database: &Path,
    id: &str,
    loaded: &LoadedDefinition,
    input: &Value,
    workspace: &Path,
) {
    create_with_policy(database, id, loaded, input, workspace, None, 7)
}
/// Match the old Engine.create adapter, including canonical workspace/default
/// permission policy; create() above matches the old direct Store API instead.
pub fn create_engine(
    database: &Path,
    id: &str,
    loaded: &LoadedDefinition,
    input: &Value,
    workspace: &Path,
) {
    std::fs::create_dir_all(workspace).unwrap();
    let workspace = dunce::canonicalize(workspace).unwrap();
    create_with_policy(
        database,
        id,
        loaded,
        input,
        &workspace,
        Some(acpflow::permission::ExecutionPolicy::default()),
        7,
    )
}
/// Direct schema006 fixture for the loop migration boundary. No new Engine
/// creates this database and no existing database is downgraded.
pub fn create_schema6(
    database: &Path,
    id: &str,
    loaded: &LoadedDefinition,
    input: &Value,
    workspace: &Path,
) {
    create_with_policy(database, id, loaded, input, workspace, None, 6)
}
fn create_with_policy(
    database: &Path,
    id: &str,
    loaded: &LoadedDefinition,
    input: &Value,
    workspace: &Path,
    policy: Option<acpflow::permission::ExecutionPolicy>,
    schema: u32,
) {
    assert!(
        !database.exists(),
        "legacy fixture must start at a new database path"
    );
    assert!(loaded.definition.flow.outputs.is_none());
    assert!(
        loaded.definition.loop_region.is_none(),
        "this legacy writer covers linear fixtures only"
    );
    assert!(
        loaded
            .definition
            .nodes
            .iter()
            .all(|node| node.failure_policy().is_none())
    );
    assert!(loaded.definition.nodes.iter().all(|node|!matches!(node,Node::Agent(agent) if !agent.secrets.is_empty()||agent.fan_out.is_some())));
    loaded.validate_input(input).unwrap();
    let frozen = LegacyFrozen {
        definition: &loaded.definition,
        runtimes: &loaded.runtimes,
        schemas: loaded
            .schemas
            .iter()
            .map(|(name, schema)| (name.clone(), schema.snapshot.clone()))
            .collect(),
        input_schema: loaded
            .input_schema
            .as_ref()
            .map(|schema| schema.snapshot.clone()),
        def_version: &loaded.def_version,
        execution_policy: policy,
        code_executor: loaded
            .definition
            .nodes
            .iter()
            .any(|node| matches!(node, Node::Code(_)))
            .then_some(acpflow::code::EXECUTOR_VERSION),
    };
    let frozen = serde_json::to_string(&frozen).unwrap();
    let entry = &loaded
        .definition
        .edges
        .iter()
        .find(|edge| edge.from == "start")
        .unwrap()
        .to;
    let node = acpflow::store::node_instance_id(id, entry);
    let input_json = serde_json::to_string(input).unwrap();
    let workspace = workspace.to_str().unwrap();
    let payload = json!({"def_version":loaded.def_version,"input_hash":digest(input_json.as_bytes()),"snapshot_hash":digest(frozen.as_bytes()),"entry":entry,"workspace_hash":digest(workspace.as_bytes())});
    let new = event::NewEvent {
        event_id: format!("{id}:start"),
        flow_instance_id: id.into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload,
    };
    // The old Start contains only these five exact machine control fields;
    // the old append boundary restores all five after display redaction.
    let payload = new.payload.clone();
    let mut start = event::Event {
        seq: 1,
        event_id: new.event_id.clone(),
        prev_hash: event::GENESIS.into(),
        hash: String::new(),
        content_hash: content_hash(&new),
        ts: event::timestamp(),
        flow_instance_id: id.into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload,
    };
    start.hash = chain_hash(&start);
    let mut connection = initialize_version(database, schema);
    let transaction = connection.transaction().unwrap();
    transaction.execute("INSERT INTO flow_instances(id,def_id,def_version,contract_version,definition_snapshot,input,workspace,status,current_node_ids,started_at,updated_at,last_event_seq,last_event_hash) VALUES(?1,?2,?3,?4,?5,?6,?7,'running',?8,?9,?9,1,?10)",params![id,loaded.definition.flow.id,loaded.def_version,loaded.definition.flow.contract_version,frozen,input_json,workspace,serde_json::to_string(&vec![&node]).unwrap(),start.ts,start.hash]).unwrap();
    transaction.execute("INSERT INTO node_instances(id,flow_instance_id,node_id,attempt,status,last_event_seq) VALUES(?1,?2,?3,1,'pending',1)",params![node,id,entry]).unwrap();
    transaction.execute("INSERT INTO event_log(seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload) VALUES(1,?1,?2,?3,?4,?5,?6,NULL,'Start',?7)",params![start.event_id,start.prev_hash,start.hash,start.content_hash,start.ts,id,serde_json::to_string(&start.payload).unwrap()]).unwrap();
    transaction
        .execute(
            "INSERT INTO outbox(consumer_id,event_id,seq) VALUES('local',?1,1)",
            [&start.event_id],
        )
        .unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        connection
            .query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
            .unwrap(),
        schema
    );
}
fn initialize(database: &Path) -> Connection {
    initialize_version(database, 7)
}
fn initialize_version(database: &Path, schema: u32) -> Connection {
    assert!(matches!(schema, 6 | 7));
    let connection = Connection::open(database).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")
        .unwrap();
    for migration in [
        include_str!("../../migrations/001_initial.sql"),
        include_str!("../../migrations/002_progress.sql"),
        include_str!("../../migrations/003_m2_core.sql"),
        include_str!("../../migrations/004_code.sql"),
        include_str!("../../migrations/005_code_episodes.sql"),
        include_str!("../../migrations/006_fan_out.sql"),
        include_str!("../../migrations/007_loop_region.sql"),
    ]
    .into_iter()
    .take(schema as usize)
    {
        connection.execute_batch(migration).unwrap();
    }
    connection
}

/// Import a real old CLI artifact exported as text. The explicit workspace
/// transplant happens before migration and before the before/after snapshot;
/// only the Start digest, event chain and flow anchors are recalculated.
pub fn from_template(database: &Path, workspace: &Path, terminal: bool) {
    assert!(
        !database.exists(),
        "legacy import requires a new database path"
    );
    std::fs::create_dir_all(workspace).unwrap();
    let workspace = dunce::canonicalize(workspace).unwrap();
    let workspace = workspace.to_str().unwrap();
    let text = if terminal {
        include_str!("fixtures/legacy-schema007-terminal.json")
    } else {
        include_str!("fixtures/legacy-schema007-pending.json")
    };
    let mut fixture: Value = serde_json::from_str(text).unwrap();
    assert_eq!(fixture["format"], "legacy-schema007-path-template/v1");
    assert_eq!(fixture["schema_version"], 7);
    let tables = fixture["tables"].as_object_mut().unwrap();
    let position = |table: &Value, name: &str| {
        table["columns"]
            .as_array()
            .unwrap()
            .iter()
            .position(|column| column == name)
            .unwrap()
    };
    let table = tables.get_mut("flow_instances").unwrap();
    let ws = position(table, "workspace");
    for row in table["rows"].as_array_mut().unwrap() {
        assert_eq!(row[ws], "__LEGACY_WORKSPACE__");
        row[ws] = json!(workspace);
    }
    let table = tables.get_mut("event_log").unwrap();
    let columns = table["columns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let index = |name: &str| columns.iter().position(|column| column == name).unwrap();
    let mut previous = event::GENESIS.to_owned();
    let mut anchors = BTreeMap::new();
    for row in table["rows"].as_array_mut().unwrap() {
        let mut payload: Value =
            serde_json::from_str(row[index("payload")].as_str().unwrap()).unwrap();
        if row[index("kind")] == "Start" {
            payload["workspace_hash"] = json!(digest(workspace.as_bytes()));
            let new = event::NewEvent {
                event_id: row[index("event_id")].as_str().unwrap().into(),
                flow_instance_id: row[index("flow_instance_id")].as_str().unwrap().into(),
                node_instance_id: None,
                kind: "Start".into(),
                payload: payload.clone(),
            };
            row[index("content_hash")] = json!(content_hash(&new));
            row[index("payload")] = json!(serde_json::to_string(&payload).unwrap());
        }
        let mut entry = event::Event {
            seq: row[index("seq")].as_i64().unwrap(),
            event_id: row[index("event_id")].as_str().unwrap().into(),
            prev_hash: previous.clone(),
            hash: String::new(),
            content_hash: row[index("content_hash")].as_str().unwrap().into(),
            ts: row[index("ts")].as_str().unwrap().into(),
            flow_instance_id: row[index("flow_instance_id")].as_str().unwrap().into(),
            node_instance_id: row[index("node_instance_id")].as_str().map(str::to_owned),
            kind: row[index("kind")].as_str().unwrap().into(),
            payload,
        };
        entry.hash = chain_hash(&entry);
        row[index("prev_hash")] = json!(previous);
        row[index("hash")] = json!(entry.hash);
        previous = entry.hash.clone();
        anchors.insert(entry.flow_instance_id, entry.hash);
    }
    let table = tables.get_mut("flow_instances").unwrap();
    let id = position(table, "id");
    let last = position(table, "last_event_hash");
    for row in table["rows"].as_array_mut().unwrap() {
        row[last] = json!(anchors[row[id].as_str().unwrap()]);
    }
    let mut connection = initialize(database);
    let transaction = connection.transaction().unwrap();
    transaction
        .execute_batch("PRAGMA defer_foreign_keys=ON;")
        .unwrap();
    for (name, table) in tables.iter() {
        // The list is static checked-in data, never a user-supplied SQL surface.
        assert!(
            name.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        );
        transaction
            .execute(&format!("DELETE FROM {name}"), [])
            .unwrap();
        let columns = table["columns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|column| column.as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(columns.iter().all(|name| {
            name.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        }));
        let query = format!(
            "INSERT INTO {name}({}) VALUES({})",
            columns.join(","),
            vec!["?"; columns.len()].join(",")
        );
        for row in table["rows"].as_array().unwrap() {
            let values = row
                .as_array()
                .unwrap()
                .iter()
                .map(|value| match value {
                    Value::Null => rusqlite::types::Value::Null,
                    Value::String(value) => rusqlite::types::Value::Text(value.clone()),
                    Value::Number(value) => {
                        rusqlite::types::Value::Integer(value.as_i64().unwrap())
                    }
                    _ => panic!("unsupported fixture SQL type"),
                })
                .collect::<Vec<_>>();
            transaction
                .execute(&query, rusqlite::params_from_iter(values))
                .unwrap();
        }
    }
    transaction.commit().unwrap();
    assert_eq!(
        connection
            .query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
            .unwrap(),
        7
    );
}
