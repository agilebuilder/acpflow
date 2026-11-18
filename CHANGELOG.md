# Changelog

## Unreleased

- CI-AF-01: push/PR requires the default three-platform matrix and public-boundary aggregate gate. Full all-features tests, Clippy and package checks run in `nightly-all-features` at 17:00 UTC daily (02:00 Asia/Tokyo next day); failures remain failures, with no continue-on-error. Test bodies, assertions, limits and existing Windows ignores are unchanged.
- Shared hosted-runner resources can prevent native lease/receipt qualification. The observed macOS Store::open liveness issue is unresolved, not assigned a resource-only cause. Independently verified native Windows source baseline `423572b` passed default 295/8 ignored and AF 383/17 ignored; this local record does not certify new CI binaries or a green three-platform AF matrix. The first scheduled nightly result remains unverified; follow CI-AF-01 in README.

## v0.1.0

Initial source version; registry publication remains disabled. Public visibility and version tags are separate maintainer actions.

- Strict Agent/gate definitions, conditional routing, structured envelopes, frozen local schemas and resumable SQLite event storage.
- Approval nodes and CLI decisions, auto/human/host permission strategies, event-reference outbox acknowledgements and dead-letter recovery.
- Supervised QuickJS-NG code nodes, resource ceilings, atomic execution accounting, versioned secret-provider injection and credential-pattern redaction.
- Bounded fan-out with independent child sessions/usage/failure domains; durable loop regions with current-round inputs, branch plans and explicit role-session ownership transfer.
- Preserves a failed child's terminal outcome during fail-fast cleanup, including recovery between node failure and flow sealing; only unfinished siblings are cancelled.
- Migration checks preserve historical event and frozen-definition bytes. Deterministic failure/recovery tests and separate real-runtime acceptance are included.

Known limits: eight Windows timing-sensitive qualification tests are ignored in ordinary CI, not passed. Further active-cancel sampling, trace observations, grant variants, renewal optimization and precise receipt instrumentation are deferred. Costs may be unknown; Agent execution is at-least-once. There is no visual editor, scheduler, complete secrets vault, flow-level outputs contract or node failure routing in this version. See `docs/verification.md` and `SECURITY.md`.
