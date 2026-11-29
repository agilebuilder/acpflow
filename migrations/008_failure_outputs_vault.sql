-- Additive only: no historical row, frozen definition or envelope is rewritten.
CREATE TABLE failure_resolutions (
 node_instance_id TEXT NOT NULL REFERENCES node_instances(id),
 attempt INTEGER NOT NULL CHECK(attempt>0),
 action TEXT NOT NULL CHECK(action IN ('route','default_output')),
 edge_id TEXT,
 failed_event_id TEXT NOT NULL REFERENCES event_log(event_id),
 original_output_hash TEXT NOT NULL,
 effective_envelope TEXT CHECK(effective_envelope IS NULL OR json_valid(effective_envelope)),
 effective_hash TEXT,
 event_id TEXT NOT NULL UNIQUE REFERENCES event_log(event_id),
 PRIMARY KEY(node_instance_id,attempt)
);
CREATE TABLE flow_results (
 flow_instance_id TEXT PRIMARY KEY REFERENCES flow_instances(id),
 envelope TEXT NOT NULL CHECK(json_valid(envelope)),
 envelope_hash TEXT NOT NULL,
 sources TEXT NOT NULL CHECK(json_valid(sources)),
 event_id TEXT NOT NULL UNIQUE REFERENCES event_log(event_id)
);
CREATE TABLE loop_role_reset_fences (
 node_instance_id TEXT NOT NULL REFERENCES node_instances(id),
 attempt INTEGER NOT NULL CHECK(attempt>0),
 role_key TEXT NOT NULL,
 failed_event_id TEXT NOT NULL REFERENCES event_log(event_id),
 consumed_event_id TEXT REFERENCES event_log(event_id),
 PRIMARY KEY(node_instance_id,attempt)
);
CREATE TABLE vault_meta (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 vault_uuid TEXT NOT NULL UNIQUE,
 active_epoch INTEGER NOT NULL CHECK(active_epoch>0),
 generation INTEGER NOT NULL CHECK(generation>0)
);
CREATE TABLE vault_epochs (
 epoch INTEGER PRIMARY KEY CHECK(epoch>0),
 state TEXT NOT NULL CHECK(state IN ('active','decrypt_only','retired'))
);
CREATE TABLE vault_revisions (
 revision TEXT PRIMARY KEY,
 name TEXT NOT NULL,
 epoch INTEGER NOT NULL REFERENCES vault_epochs(epoch),
 nonce BLOB,
 ciphertext BLOB,
 ciphertext_hash TEXT NOT NULL,
 tombstone INTEGER NOT NULL DEFAULT 0 CHECK(tombstone IN (0,1))
);
CREATE INDEX vault_revision_names ON vault_revisions(name);
CREATE TABLE vault_names (
 name TEXT PRIMARY KEY,
 revision TEXT NOT NULL REFERENCES vault_revisions(revision)
);
CREATE TABLE secret_bindings (
 flow_instance_id TEXT NOT NULL REFERENCES flow_instances(id),
 node_id TEXT NOT NULL,
 name TEXT NOT NULL,
 vault_uuid TEXT NOT NULL,
 revision TEXT NOT NULL REFERENCES vault_revisions(revision),
 PRIMARY KEY(flow_instance_id,node_id,name)
);
CREATE TABLE secret_pins (
 flow_instance_id TEXT NOT NULL REFERENCES flow_instances(id),
 revision TEXT NOT NULL REFERENCES vault_revisions(revision),
 released INTEGER NOT NULL DEFAULT 0 CHECK(released IN (0,1)),
 PRIMARY KEY(flow_instance_id,revision)
);
CREATE TABLE vault_rotation (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 from_epoch INTEGER NOT NULL REFERENCES vault_epochs(epoch),
 to_epoch INTEGER NOT NULL REFERENCES vault_epochs(epoch),
 state TEXT NOT NULL CHECK(state IN ('rewrapping','complete')),
 CHECK(from_epoch<>to_epoch)
);
CREATE TABLE vault_audit (
 seq INTEGER PRIMARY KEY CHECK(seq>0),
 prev_hash TEXT NOT NULL,
 hash TEXT NOT NULL UNIQUE,
 ts TEXT NOT NULL,
 kind TEXT NOT NULL,
 payload TEXT NOT NULL CHECK(json_valid(payload))
);
CREATE TRIGGER vault_audit_immutable_update BEFORE UPDATE ON vault_audit BEGIN SELECT RAISE(ABORT,'immutable audit'); END;
CREATE TRIGGER vault_audit_immutable_delete BEFORE DELETE ON vault_audit BEGIN SELECT RAISE(ABORT,'immutable audit'); END;
PRAGMA user_version=8;
