CREATE TABLE IF NOT EXISTS flow_instances (
    id TEXT PRIMARY KEY,
    def_id TEXT NOT NULL,
    def_version TEXT NOT NULL,
    contract_version TEXT NOT NULL,
    definition_snapshot TEXT NOT NULL CHECK(json_valid(definition_snapshot)),
    input TEXT NOT NULL CHECK(json_valid(input)),
    workspace TEXT NOT NULL,
    status TEXT NOT NULL,
    current_node_ids TEXT NOT NULL CHECK(json_valid(current_node_ids)),
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_event_seq INTEGER NOT NULL,
    last_event_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS node_instances (
    id TEXT PRIMARY KEY,
    flow_instance_id TEXT NOT NULL REFERENCES flow_instances(id) DEFERRABLE INITIALLY DEFERRED,
    node_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK(attempt > 0),
    status TEXT NOT NULL,
    input_snapshot TEXT,
    output_envelope TEXT CHECK(output_envelope IS NULL OR json_valid(output_envelope)),
    resume_token TEXT,
    error_class TEXT,
    started_at TEXT,
    finished_at TEXT,
    last_event_seq INTEGER NOT NULL,
    UNIQUE(flow_instance_id,node_id)
);
CREATE TABLE IF NOT EXISTS event_log (
    seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    ts TEXT NOT NULL,
    flow_instance_id TEXT NOT NULL REFERENCES flow_instances(id) DEFERRABLE INITIALLY DEFERRED,
    node_instance_id TEXT,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL CHECK(json_valid(payload))
);
CREATE INDEX IF NOT EXISTS event_log_flow ON event_log(flow_instance_id,seq);
CREATE INDEX IF NOT EXISTS event_log_node ON event_log(node_instance_id,kind);
CREATE TRIGGER IF NOT EXISTS event_log_no_update BEFORE UPDATE ON event_log
BEGIN SELECT RAISE(ABORT,'event log is append only'); END;
CREATE TRIGGER IF NOT EXISTS event_log_no_delete BEFORE DELETE ON event_log
BEGIN SELECT RAISE(ABORT,'event log is append only'); END;
PRAGMA user_version=1;
