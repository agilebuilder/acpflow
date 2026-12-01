# Changelog

## Unreleased

- Separate CI-Q-WIN-06 finite-success qualification from mandatory default
  callback lifetime, held identity completion and standalone credit conservation.
  Retain original strict mode5 and limits; production behavior is unchanged.

- Separate CI-Q-MAC-02 one-owned protocol delivery qualification from mandatory
  complete-frame classification and Engine permanent-decision/credit checks.
  Preserve the original strict body and red, limits and production behavior.

- CI-Q-WIN-04/05: explicitly isolate two Windows sustained-Grant success
  qualifications (native Ready positive and 900KB payload streaming). Their
  original bodies, assertions and limits remain unchanged; both passed locally
  on the diagnostic candidate before isolation. Hosted delivery versus Grant
  continuity remains unresolved. Hard expiry/protocol/accounting/retirement
  checks remain mandatory. Ignored qualifications are not passes.

- Add bounded, typed Agent connection diagnostics at failed RPC/Ready boundaries
  and the existing process-exit event. Preserve callback error precedence,
  closed-scope fences, retry/cancel rules and native cleanup order. Raw error
  bodies, stderr, process arguments/environment and their hashes are excluded.
- Verify trusted SDK error origins, controlled Ready deadlines, delivery races
  and exact metadata redaction exemptions with independent regression fixtures.
  Resolve the actual Python interpreter for EOF fixtures; retain the original
  peer and success/error assertions instead of testing a launcher alias.

- Align native test premises with the approved execution contract: explicitly
  expired dispatch inputs do not qualify as successful Ready positives; the
  original eight-sample bound and all success assertions remain.
- Distinguish zero-owned bootstrap retries from classified protocol failure.
  Keep all 25 actual typed/exit checks and reject owned protocol retries.
- Verify permanent decisions remain terminal after allowed lease-retry prefixes,
  and exact confirmed-close accounting conserves credit even when Timeout leaves
  a refund. Re-drive cannot reopen sealed credit. Add independent negative controls.
  No production code, execution limits, workflow or ignore changes.

- Preserve committed cancellation when a late code dispatch authorization is
  rejected. Return the existing cancellation classification instead of a generic
  transition error. Keep ledger reservations until confirmed-exit recovery;
  other state, identity, storage and corruption errors remain errors.
- Add deterministic cancellation authorization and negative-control regressions.
  Execution limits, driver/recovery logic and test qualifications are unchanged.

- Classify CI-Q-WIN-03: the unchanged 900KB schema success positive requires
  continuous grant progress and is ignored on Windows shared runners. Preserve
  its native passing signatures; mandatory schema enforcement, grant bounds,
  cleanup, accounting and privacy checks remain enabled.
- Permit trusted lease-loss recomputation in the secret privacy fixture while
  requiring every resolution to use exactly the frozen name and revision.
  Keep all six secret variants and original persistence/privacy assertions.
  Production code and resource limits do not change.

- Anchor the native capacity fixture's grant schedule to its captured Ready
  timestamp. Its unchanged 4MiB/exit72 oracle passes focused Linux execution.
- Correct the native timeout test to the existing confirmed-reap refund formula
  and preserve the internal LeaseLost classification independently of the final
  charge. Add six deterministic public Journal/Ledger accounting regressions.
  Production code, execution limits and existing qualification ignores do not change.

- Preserve exact numeric Windows lifecycle failure stages and existing ledger
  evidence before positive assertions. Original assertions and resource limits
  remain unchanged. A focused hosted run passes both the original lifecycle
  and large-schema positives; the earlier full-matrix failures remain retained
  with an unresolved cause. Final full-matrix qualification is separate.

- CI-Q-WIN-01/02: separately declare the Windows large-input and continuous
  full-budget native progress qualifications. Keep original bodies and local
  passing signatures; shared-runner lease-loss causes remain unresolved.
  An unignored native safety test requires exact accounting, one worker,
  confirmed exit and full ledger retirement. No unspent budget is charged.

- CI-Q-MAC-01: retain the duplicate-control timing qualification as an explicit
  macOS ignore with an unchanged native local signature; ordinary discovery is
  not a pass. Preserve its original test body, 200ms lease and exit assertions.
  Use a trusted workspace directory for the root-retirement negative fixture.
- Separate default-test compilation from execution within the existing bounded
  platform job. Node budgets and mandatory resource/security checks are unchanged;
  post-failure limit probes now require explicit opt-in.

- Add authenticated actual-turn metering views for library consumers. Costs
  remain unknown unless an outer application supplies an explicit estimation
  policy; these views do not claim provider billing or model identity.
- Reuse successful event-chain and recovery authentication only within a
  single owned read-only SQLite snapshot. Snapshot exit, errors and unwinding
  discard the private state; later reads authenticate again. Historical database bytes are unchanged. A new explicit read-only snapshot
  callback provides authenticated reuse while existing open APIs retain their
  eager validation behavior.
- Remove redundant hashing inside macOS deployment validation while retaining
  the required complete authentication boundaries. Optimize SHA-256 in local
  development/test builds and select Python 3 for Unix test peers.
- This merge candidate is not a completed M2 release. Current Windows and
  Linux-native default-suite results have independent scoped acceptance;
  earlier failures retain their original records. A separately scoped macOS
  secret-Agent combination passed after a test-profile correction; the original
  native secret-Code qualification and final three-platform remote checks remain open.
  See the current candidate scope in [verification](docs/verification.md).

- Security: require `url` >=2.5.9 for library consumers and lock it with its required `form_urlencoded` 1.2.3 for RUSTSEC-2026-0592. A nested-blob origin regression and ordinary-origin compatibility checks are included. Engine MSRV, schema format and frozen historical data are unchanged; the affected origin API is not called by the existing Engine schema loader.

- Add node failure routing/default outputs, atomic flow outputs, and the local encrypted vault/CLI with frozen named revisions. Windows/Linux lifecycle and arm64 macOS fixed-VM qualification have separate, bounded verification records. macOS secret-Agent execution requires an explicit officially qualified VM profile. See `docs/secrets.md` and `docs/verification.md`. These engine-core additions remain Unreleased; the outer application has separate visual editor, management UI and scheduler implementations whose final M2 acceptance remains open, and these changes are not part of the historical v0.1.0 import.

- Linux late-fan-out and loop-restart binding tests require an explicitly delegated test cgroup root. Ordinary test discovery labels these two capability-required cases ignored; neither that label nor a passing refusal test certifies their positive assertions. These are separate from Windows timing qualifications and private actors.

- T-14: separately isolate the Windows qualification that a newly copied Unicode/space-path worker succeeds within the original 3000ms. The current candidate has not obtained that qualification; only historical positive records exist. The test body, expected result and limit are unchanged, and ignored is not passed. The original eight qualifications remain separate; hard resource ceilings, memory and cleanup checks remain mandatory. No unique environmental cause is claimed.

- Security: update bundled SQLite to 3.54.1 through rusqlite 0.41.0 / libsqlite3-sys 0.39.1 for RUSTSEC-2026-0459. The minimum supported Rust version is now 1.89; database schema and historical event bytes are preserved.

- CI-AF-01: push/PR requires the default three-platform matrix and public-boundary aggregate gate. Full all-features tests, Clippy and package checks run in `nightly-all-features` at 17:00 UTC daily (02:00 Asia/Tokyo next day); failures remain failures, with no continue-on-error. Test bodies, assertions, limits and existing Windows ignores are unchanged.
- Shared hosted-runner resources can prevent native lease/receipt qualification. The observed macOS Store::open liveness issue is unresolved, not assigned a resource-only cause. Independently verified native Windows source baseline `423572b` passed default 295/8 ignored and AF 383/17 ignored; this local record does not certify new CI binaries. The observed scheduled [nightly run 44418535570](https://github.com/agilebuilder/acpflow/actions/runs/44418535570), for `2c55396`, reported successful jobs and steps on all three platforms. The local observation has no raw job logs or test-count audit; this historical result does not resolve the earlier default failure or certify a later working tree. Follow CI-AF-01 in README.

## v0.1.0

Initial source version; registry publication remains disabled. Public visibility and version tags are separate maintainer actions.

- Strict Agent/gate definitions, conditional routing, structured envelopes, frozen local schemas and resumable SQLite event storage.
- Approval nodes and CLI decisions, auto/human/host permission strategies, event-reference outbox acknowledgements and dead-letter recovery.
- Supervised QuickJS-NG code nodes, resource ceilings, atomic execution accounting, versioned secret-provider injection and credential-pattern redaction.
- Bounded fan-out with independent child sessions/usage/failure domains; durable loop regions with current-round inputs, branch plans and explicit role-session ownership transfer.
- Preserves a failed child's terminal outcome during fail-fast cleanup, including recovery between node failure and flow sealing; only unfinished siblings are cancelled.
- Migration checks preserve historical event and frozen-definition bytes. Deterministic failure/recovery tests and separate real-runtime acceptance are included.

Known limits: eight Windows timing-sensitive qualification tests are ignored in ordinary CI, not passed. Further active-cancel sampling, trace observations, grant variants, renewal optimization and precise receipt instrumentation are deferred. Costs may be unknown; Agent execution is at-least-once. There is no visual editor, scheduler, complete secrets vault, flow-level outputs contract or node failure routing in this version. See `docs/verification.md` and `SECURITY.md`.
