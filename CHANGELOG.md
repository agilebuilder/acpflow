# Changelog

## Unreleased — M2 1.1

- Independent event-reference outbox with consumer leases, acknowledgements, bounded retry and explicit dead-letter recovery.
- Durable approval nodes, CLI decisions, replay validation and cancellation races; human/auto/host permission policies with a mock and injectable asynchronous host interface.
- Suspended-session capacity release, single-use protocol write grants, database-bound session ownership and per-turn attempt usage.
- Schema v3 migration and bounded privacy-preserving process diagnostics before cleanup.
- Independent phase evidence and candidate coverage are recorded in [verification scope](docs/verification.md). M2 as a whole remains incomplete; no release has been made.

## Unreleased — 0.1.0 M1 PoC

- Strict agent/gate YAML, DAG and reference validation, interpolation and local draft-07 schema snapshots.
- JSON-final envelopes, deterministic conditional routing, explicit extraction fallback, and token usage events.
- Official ACP v1 Rust SDK transport, pooled processes, idle TTL, scoped session locks, cancellation and dirty-pipe recovery.
- Three-table SQLite persistence, append-only hash chain, replay idempotency, frozen inputs and crash recovery.
- Atomic raw-update progress checkpoints, resume/rebuild summaries, durable retry deadlines and CLI run/resume/cancel/events/status.
- Real-runtime scenario, force-kill recovery and sequential stability scripts with owned process-tree checks.

This is an unreleased PoC. No registry release or production support commitment exists. Agent execution remains at-least-once; protocol workspace constraints do not restrict Agent-native tools.
