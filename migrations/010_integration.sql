-- Explicitly enabled integration metadata; legacy rows are never rewritten.
CREATE TABLE integration_installation (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 installation_id TEXT NOT NULL CHECK(length(CAST(installation_id AS BLOB))=32 AND length(installation_id)=32 AND installation_id NOT GLOB '*[^0-9a-f]*'),
 format_version INTEGER NOT NULL CHECK(format_version=1)
) STRICT;
CREATE TABLE integration_principals (
 principal_id TEXT PRIMARY KEY,
 credential_salt TEXT NOT NULL CHECK(length(CAST(credential_salt AS BLOB))=64 AND length(credential_salt)=64 AND credential_salt NOT GLOB '*[^0-9a-f]*'),
 credential_verifier TEXT NOT NULL CHECK(length(CAST(credential_verifier AS BLOB))=64 AND length(credential_verifier)=64 AND credential_verifier NOT GLOB '*[^0-9a-f]*'),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
) STRICT;
CREATE TABLE integration_catalog (
 workflow_id TEXT NOT NULL CHECK(length(CAST(workflow_id AS BLOB)) BETWEEN 1 AND 128 AND length(workflow_id)=length(CAST(workflow_id AS BLOB)) AND workflow_id GLOB '[A-Za-z0-9]*' AND workflow_id NOT GLOB '*[^A-Za-z0-9_-]*'),
 revision TEXT NOT NULL CHECK(length(CAST(revision AS BLOB))=64 AND length(revision)=64 AND revision NOT GLOB '*[^0-9a-f]*'),
 bundle TEXT NOT NULL CHECK(json_valid(bundle) AND json_type(bundle)='object'),
 PRIMARY KEY(workflow_id,revision)
) STRICT;
CREATE TABLE integration_scopes (
 principal_id TEXT NOT NULL REFERENCES integration_principals(principal_id),
 workflow_id TEXT NOT NULL,
 revision TEXT NOT NULL,
 PRIMARY KEY(principal_id,workflow_id,revision),
 FOREIGN KEY(workflow_id,revision) REFERENCES integration_catalog(workflow_id,revision)
) STRICT;
CREATE TABLE integration_sessions (
 session_id TEXT PRIMARY KEY,
 principal_id TEXT NOT NULL REFERENCES integration_principals(principal_id),
 phase TEXT NOT NULL CHECK(phase IN ('active','revoked')),
 UNIQUE(session_id,principal_id)
) STRICT;
CREATE TABLE integration_operations (
 operation_id TEXT PRIMARY KEY CHECK(length(CAST(operation_id AS BLOB))=35 AND length(operation_id)=35 AND substr(operation_id,1,3)='op_' AND substr(operation_id,4) NOT GLOB '*[^0-9a-f]*'),
 flow_id TEXT NOT NULL UNIQUE REFERENCES flow_instances(id) DEFERRABLE INITIALLY DEFERRED,
 principal_id TEXT NOT NULL REFERENCES integration_principals(principal_id),
 session_id TEXT NOT NULL,
 workflow_id TEXT NOT NULL,
 revision TEXT NOT NULL,
 idempotency_key TEXT NOT NULL CHECK(length(CAST(idempotency_key AS BLOB)) BETWEEN 1 AND 128 AND length(idempotency_key)=length(CAST(idempotency_key AS BLOB)) AND idempotency_key NOT GLOB '*[^!-~]*'),
 request_fingerprint TEXT NOT NULL CHECK(length(CAST(request_fingerprint AS BLOB))=64 AND length(request_fingerprint)=64 AND request_fingerprint NOT GLOB '*[^0-9a-f]*'),
 UNIQUE(principal_id,idempotency_key),
 UNIQUE(operation_id,principal_id),
 FOREIGN KEY(session_id,principal_id) REFERENCES integration_sessions(session_id,principal_id),
 FOREIGN KEY(principal_id,workflow_id,revision) REFERENCES integration_scopes(principal_id,workflow_id,revision)
) STRICT;
CREATE TABLE integration_controllers (
 operation_id TEXT PRIMARY KEY,
 principal_id TEXT NOT NULL,
 session_id TEXT NOT NULL,
 epoch INTEGER NOT NULL CHECK(epoch BETWEEN 1 AND 9007199254740991),
 phase TEXT NOT NULL CHECK(phase IN ('fenced','active','quiescing','detached')),
 FOREIGN KEY(operation_id,principal_id) REFERENCES integration_operations(operation_id,principal_id),
 FOREIGN KEY(session_id,principal_id) REFERENCES integration_sessions(session_id,principal_id)
) STRICT;
CREATE TRIGGER integration_controller_epoch BEFORE UPDATE OF epoch ON integration_controllers
WHEN NEW.epoch<OLD.epoch
BEGIN SELECT RAISE(ABORT,'controller epoch cannot decrease'); END;
PRAGMA user_version=10;
