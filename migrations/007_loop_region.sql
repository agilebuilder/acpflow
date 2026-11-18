-- New occurrences use reserved physical node keys. No historical rows change.
CREATE TABLE loop_rounds (
 flow_instance_id TEXT NOT NULL REFERENCES flow_instances(id),
 region_id TEXT NOT NULL,
 iteration INTEGER NOT NULL CHECK(iteration>0),
 snapshot TEXT NOT NULL CHECK(json_valid(snapshot)),
 PRIMARY KEY(flow_instance_id,region_id,iteration)
);
CREATE TABLE loop_role_owners (
 role_key TEXT PRIMARY KEY,
 flow_instance_id TEXT NOT NULL REFERENCES flow_instances(id),
 owner_node_id TEXT NOT NULL REFERENCES node_instances(id),
 owner_attempt INTEGER NOT NULL CHECK(owner_attempt>0),
 runtime_fingerprint TEXT NOT NULL,
 resume_token TEXT NOT NULL,
 last_event_seq INTEGER NOT NULL REFERENCES event_log(seq)
);
PRAGMA user_version=7;
