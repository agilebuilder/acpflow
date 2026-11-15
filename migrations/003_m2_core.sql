CREATE TABLE engine_meta (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    database_id TEXT NOT NULL
);
INSERT INTO engine_meta VALUES(1,lower(hex(randomblob(16))));
CREATE TABLE outbox_consumers (
    consumer_id TEXT PRIMARY KEY,
    start_seq INTEGER NOT NULL CHECK(start_seq > 0),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1))
);
INSERT INTO outbox_consumers(consumer_id,start_seq) VALUES('local',1);
CREATE TABLE outbox (
    consumer_id TEXT NOT NULL REFERENCES outbox_consumers(consumer_id),
    event_id TEXT NOT NULL REFERENCES event_log(event_id),
    seq INTEGER NOT NULL REFERENCES event_log(seq),
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','inflight','delivered','dead')),
    cycle INTEGER NOT NULL DEFAULT 1 CHECK(cycle > 0),
    retries INTEGER NOT NULL DEFAULT 0 CHECK(retries BETWEEN 0 AND 8),
    attempts_total INTEGER NOT NULL DEFAULT 0 CHECK(attempts_total >= retries),
    lease_token TEXT,
    lease_until INTEGER,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    delivered_at INTEGER,
    dead_lettered_at INTEGER,
    PRIMARY KEY(consumer_id,event_id),
    UNIQUE(consumer_id,seq)
);
CREATE INDEX outbox_ready ON outbox(consumer_id,status,seq);
INSERT INTO outbox(consumer_id,event_id,seq)
    SELECT 'local',event_id,seq FROM event_log
    WHERE kind NOT IN ('OutboxDeadLettered','OutboxRetried');
CREATE TABLE human_requests (
    request_id TEXT PRIMARY KEY,
    node_instance_id TEXT NOT NULL REFERENCES node_instances(id),
    attempt INTEGER NOT NULL CHECK(attempt > 0),
    kind TEXT NOT NULL CHECK(kind IN ('approval','permission')),
    generation INTEGER NOT NULL CHECK(generation > 0),
    request_json TEXT NOT NULL CHECK(json_valid(request_json)),
    request_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','decided','consumed','cancelled','superseded')),
    decision INTEGER CHECK(decision IN (0,1)),
    comment TEXT,
    decision_hash TEXT,
    requested_at TEXT NOT NULL,
    decided_at TEXT,
    UNIQUE(node_instance_id,attempt,kind,generation)
);
PRAGMA user_version=3;
