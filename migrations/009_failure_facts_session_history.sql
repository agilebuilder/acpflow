-- Protected immutable facts. Only new executions append these rows; migration
-- does not reconstruct or rewrite any historical business state.
CREATE TABLE node_failure_facts (
 node_instance_id TEXT NOT NULL REFERENCES node_instances(id),
 attempt INTEGER NOT NULL CHECK(attempt>0),
 failed_event_id TEXT NOT NULL UNIQUE REFERENCES event_log(event_id),
 envelope TEXT NOT NULL CHECK(json_valid(envelope)),
 envelope_hash TEXT NOT NULL,
 PRIMARY KEY(node_instance_id,attempt)
);
CREATE TABLE loop_session_history (
 role_key TEXT NOT NULL,
 archived_event_id TEXT NOT NULL REFERENCES event_log(event_id),
 flow_instance_id TEXT NOT NULL REFERENCES flow_instances(id),
 owner_node_id TEXT NOT NULL REFERENCES node_instances(id),
 owner_attempt INTEGER NOT NULL CHECK(owner_attempt>0),
 runtime_fingerprint TEXT NOT NULL,
 resume_token TEXT NOT NULL,
 last_event_seq INTEGER NOT NULL REFERENCES event_log(seq),
 PRIMARY KEY(role_key,archived_event_id)
);
PRAGMA user_version=9;
