CREATE TABLE integration_questions (
 request_id TEXT PRIMARY KEY,
 operation_id TEXT NOT NULL REFERENCES integration_operations(operation_id),
 node_instance_id TEXT NOT NULL REFERENCES node_instances(id),
 attempt INTEGER NOT NULL CHECK(attempt BETWEEN 1 AND 4294967295),
 question_id TEXT NOT NULL,
 logical_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 4294967295),
 source_key BLOB NOT NULL CHECK(length(source_key)=32),
 source_json TEXT NOT NULL CHECK(json_valid(source_json)),
 source_commitment TEXT NOT NULL CHECK(length(source_commitment)=64 AND source_commitment NOT GLOB '*[^0-9a-f]*'),
 requested_seq INTEGER NOT NULL UNIQUE REFERENCES event_log(seq),
 controller_epoch INTEGER NOT NULL CHECK(controller_epoch BETWEEN 1 AND 9007199254740991),
 status TEXT NOT NULL CHECK(status IN ('pending','answered','consumed','invalidated')),
 consumed_seq INTEGER UNIQUE REFERENCES event_log(seq),
 invalidated_seq INTEGER REFERENCES event_log(seq),
 UNIQUE(node_instance_id,attempt,generation),
 UNIQUE(node_instance_id,attempt,question_id,logical_id)
) STRICT;
CREATE TABLE integration_question_answers (
 request_id TEXT PRIMARY KEY REFERENCES integration_questions(request_id),
 answer_key BLOB NOT NULL CHECK(length(answer_key)=32),
 answer_json TEXT NOT NULL CHECK(json_valid(answer_json)),
 answer_commitment TEXT NOT NULL CHECK(length(answer_commitment)=64 AND answer_commitment NOT GLOB '*[^0-9a-f]*'),
 answered_seq INTEGER NOT NULL UNIQUE REFERENCES event_log(seq)
) STRICT;
CREATE TABLE integration_interaction_slots (
 node_instance_id TEXT NOT NULL REFERENCES node_instances(id),
 attempt INTEGER NOT NULL CHECK(attempt BETWEEN 1 AND 4294967295),
 kind TEXT NOT NULL CHECK(kind IN ('approval','permission','question')),
 request_id TEXT NOT NULL UNIQUE,
 generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 4294967295),
 phase TEXT NOT NULL CHECK(phase IN ('pending','answered')),
 PRIMARY KEY(node_instance_id,attempt)
) STRICT;
PRAGMA user_version=11;
