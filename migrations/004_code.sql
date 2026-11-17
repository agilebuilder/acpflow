CREATE TABLE IF NOT EXISTS code_runs (
    node_instance_id TEXT NOT NULL REFERENCES node_instances(id),
    attempt INTEGER NOT NULL CHECK(attempt>0),
    ledger_json TEXT NOT NULL CHECK(json_valid(ledger_json)),
    revision INTEGER NOT NULL CHECK(revision>0),
    last_event_seq INTEGER NOT NULL REFERENCES event_log(seq),
    PRIMARY KEY(node_instance_id,attempt)
);
PRAGMA user_version=4;
