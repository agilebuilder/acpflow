-- Episode/count/sealed fields extend the versioned ledger JSON projection.
-- Preflight executor compatibility before changing this format version.
-- Existing ledgers and events are not rewritten; Rust replays the new fields.
PRAGMA user_version=5;
