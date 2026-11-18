-- Additive only: historical event and frozen-definition bytes are untouched.
CREATE TABLE fan_out_children (
 parent_node_id TEXT NOT NULL REFERENCES node_instances(id),
 parent_attempt INTEGER NOT NULL CHECK(parent_attempt>0),
 item_index INTEGER NOT NULL CHECK(item_index>=0),
 child_flow_id TEXT NOT NULL UNIQUE REFERENCES flow_instances(id),
 PRIMARY KEY(parent_node_id,parent_attempt,item_index)
);
CREATE TABLE fan_out_failures (
 parent_node_id TEXT NOT NULL REFERENCES node_instances(id),
 parent_attempt INTEGER NOT NULL CHECK(parent_attempt>0),
 error_class TEXT NOT NULL CHECK(error_class IN ('transient','permanent')),
 PRIMARY KEY(parent_node_id,parent_attempt)
);
PRAGMA user_version=6;
