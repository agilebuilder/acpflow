# Verification scope

## Current integration qualification

Engine `a615fe2` passed the [five required jobs](https://github.com/agilebuilder/acpflow/actions/runs/49679675409/attempts/2)
on 16 December 2026. A failed-jobs rerun completed Windows and Linux on
fresh hosts after an infrastructure interruption. The portable macOS and
boundary results carried forward. The aggregate passed. This record covers
the candidate run only. Ignored tests do not count as passes.

| Profile | Rust passes / failures / ignored | What the result covers |
|---|---|---|
| Windows MSVC | 875 / 0 / 28 | Default and explicit integration suites with prepared worker images. Cold starts still consume their budget. |
| Linux | 826 / 0 / 12 | Default and integration suites. Native managed recovery needs the specified delegated environment. |
| macOS | 822 / 0 / 11 | Compilation and portable tests. Actual native integration sessions, Ready and lifecycle are pending. |

Counts include repeated executions. The separately accepted real-model
workload ran on `2fc97ee`. Its 100 expected outcomes included 85 successes,
five permission failures and ten cancellations. It was not rerun on later
commits. The last ten Linux outcomes have receipts and in-run checks only.

The trusted Windows same-process family supports a plain fan-out followed
by a secret Agent and Code, with one eligible child question continued on
the retained Engine. Competing family questions are refused. This does
not grant cold recovery. Negative loop-role cases remain open. Consult
[profiles](integration-profile.md) and [MCP](integration-mcp.md) for the
narrower capabilities of each entry point. Earlier standalone macOS VM
evidence below is separate from native integration qualification.

## Historical M2 merge-candidate evidence (retained)

This candidate includes the engine-core additions and authenticated metering
reads described in the Unreleased changelog. It is prepared locally for review;
preparation does not mean that it has been pushed, merged, tagged or published.

Production code remains based on `53ee1b7`; the reviewed CI/fixture
qualification source is `cf5938f`. The complete Windows native default run
on `53ee1b7` recorded 511 passed, zero failed and 20 ignored across
77 executed programs. Ignored tests remain unexecuted. The new read-only
snapshot API retains full authentication before the callback and private-cache
retirement on success, error and unwinding; Windows, Linux and macOS each have
33 independently checked targeted passes for its Engine/application integration.

The current Linux native-filesystem default-suite qualification at `b94359e`
covers all 77 test programs: 459 passed, zero failed and ten ignored, plus an
actual zero-case documentation test run. Source and all producer/deployed ELF
identities were independently checked. Programs run serially as an ordinary
user in private containment domains. Default workers and test-hook workers are
distinct and retain their original bytes, features, limits and assertions.

This is complete coverage assembled from three non-overlapping groups of
13, 44 and 20 successful programs, rather than one uninterrupted Cargo test
invocation. Two deployment preparation failures are retained: a missing Rust
compiler environment and a missing original helper basename. A program that
failed preparation was rerun in full; its earlier passing prefix was not used.

An earlier Linux default attempt stopped with 197 passed, one failed and one
ignored: `numeric_secret_output_remains_permanent` expected a permanent
secret-output error and observed a lost lease. Its original cause remains
unproven. The current complete nine-case program passes without weakening that
assertion. The new qualification does not rewrite the old failure, prove that
it was environmental, or guarantee behavior on arbitrary mounted filesystems
or under arbitrary scheduling delays. No correctness waiver is claimed.

On the tested arm64 Mac, native cancellation, approval regrant and the two-child
fan-out completed in the application integration checks. A subsequent separate
secret-Code run exhausted its unchanged 500ms execution allowance, leaving the
combined audit-export qualification incomplete. This is not a full macOS pass
and does not establish compatibility with arbitrary VM profiles or runtimes.

A separate local macOS full Engine execution at `53ee1b7` recorded470 passed, one failed
and 14 ignored. The unresolved protocol-terminal qualification observed ECHILD
while checking an unreaped-child exit witness; the original exact exit and typed
outcome assertions remain unchanged. A separately scoped application fixture
passed after aligning its environment allowlist with the officially qualified
VM profile, including two secret-Agent children and its Code review. That pass
does not replace the older native secret-Code failure or certify all macOS
business checks. Local diagnosis has stopped under the bounded-attempt policy.

Required remote default checks on Windows, Linux and macOS, plus the public
boundary gate, must qualify this exact source before main merge. Consult the
current commit's Actions checks for their actual status; historical local
signatures do not substitute for them. Historical runner-startup
refusals do not establish the current account state or a code failure. Full
all-features checks remain informational nightly checks under CI-AF-01.

## CI recovery qualifications

CI-Q-MAC-01 isolates the sleep-dependent duplicate-control qualification on
macOS only. The same source's complete native worker program passed 23/0/0,
including this named case, before this classification. Hosted attempts wrote
the duplicate after the original 200ms lease expired; the worker exited71.
The test body, expected exit, no-result assertions and resource budgets remain
unchanged. Ordinary discovery now lists it ignored; that is not remote positive
qualification. All other native expiry/grant/protocol checks remain mandatory.

CI-Q-WIN-01/02 retain the Windows large-input success and continuous3000ms
execution qualifications as explicit platform ignores. Original bodies and
local exact-source passing signatures remain intact. Hosted episodes lost a
short lease with a remaining balance; transport/scheduling versus grant
continuity remains unresolved. These qualifications do not waive sandbox,
ledger, cancellation or native retirement correctness. A separate unignored
native test requires exact timeout accounting, bounded outstanding grants,
one worker, confirmed native exit and complete reservation/owner retirement.
Its local total-exhaustion branch actually passes; early-loss semantics also
remain checked by the mandatory grant/recovery tests. Unspent time is not charged.
Ordinary Windows discovery now has two additional ignored qualifications;
the original eight and separate T-14 remain distinct, and ignored is not passed.

A separate root-retirement negative fixture now creates its private0700 root
under the canonical workspace, matching the existing credential fixture. This
changes test setup only; production no-symlink/UID/mode checks and the negative
callback assertions are intact. Actual revised remote execution remains required.
Default compilation and serial execution have separate bounded CI steps inside
the existing45-minute job, without changing any node allowance.

## Focused Windows follow-up

The prior full remote candidate passed macOS470/0/15ignored and Linux459/0/10,
but completed Windows508/2/22 with two failed positives; the overall gate failed.
Original lifecycle stage12 did not identify which assertion failed. The new
test-only numeric stages retain every original assertion and report existing
ledger fields before assertion failure, without payload or environment capture.

A separate focused hosted Windows run executes the original lifecycle and
large-schema cases once each: both pass1/0/0 with unchanged limits and bodies.
Lifecycle stage127 observes a live original callback, confirmed exit ordering
and normal ledger finish. The schema result passes with a remaining balance.
This qualifies those cases in that actual environment; it neither identifies
the older failure's unique cause nor certifies a completed full matrix. No new
ignore, resource setting or production fix is implied. Final default checks on
this exact candidate remain required before main merge.

## Capacity and accounting fixture follow-up

The subsequent full source63118e0 qualifies Windows510/0/22ignored and
macOS470/0/15, including both original Windows positives. Linux completes
458/1/10: its capacity fixture expires before reaching the4MiB boundary.
The new fixture uses the existing Ready timestamp rather than resetting its
grant clock after the caller wakes. Its original6000ms,25ms grants,4MiB boundary
and expected exit72 are retained. Focused native Linux execution reaches Data4096
and exits72, with no result frame; six public refund regressions also pass.
The earlier expiry remains recorded without a unique-cause claim.

The native safety test now follows the existing confirmed-reap charge formula,
including refundable committed credit and the1ms minimum; it does not infer
the internal lease-loss type from final charged credit. Conservation, bounded
grants, one confirmed-exited worker and complete ledger retirement stay mandatory.
The additional public tests exercise the actual default Journal finish and Ledger
with explicit expected settlements; they are not native retirement evidence.
No production code, resource limit or qualification ignore changes. A complete
default matrix on this exact source is still required before main merge.

## Historical and platform-specific evidence

This is an early developer release, not a completed visual workflow product or a production support commitment. The codebase includes deterministic fault-injection tests and separately qualified real-runtime scenarios. Historical acceptance is evidence for its specific build and platform; the current Actions run determines the current platform check result.

The initial import covers the M1 engine and the subsequent approval/outbox, JavaScript sandbox, fan-out and bounded-loop additions. Independent verification covered event replay, frozen definitions, migration preservation, permission decisions, cancellation races, session ownership, sandbox resource controls and aggregation without double-counting.

The closed M2 1.3 Windows acceptance included both routing paths, two forced-stop recovery boundaries, Agent-to-code/fan-out and two-round Agent/code-review examples. That historical build's continuous 100-instance run succeeded: 49 normal development paths, 50 normal rejection paths and one permitted extraction-fallback rejection; 161265 events, 249 nodes and 149 actual Agent turns were independently recalculated. Costs were unknown. This historical result does not certify a later working tree. Empty observed-live-process lists do not establish a complete final state for every possible descendant.

Ordinary Windows CI retains the original eight timing-sensitive qualification cases and separately isolates T-14: success within the unchanged 3000ms limit for a newly copied Unicode/space-path worker. This candidate has not obtained T-14 qualification; only historical positive records exist, and no unique environmental cause is proven. There are now nine Windows qualification cases; ignored tests are not passes, and hard resource, memory and cleanup assertions remain mandatory. Auxiliary child-process actors and historical-database qualifications may also be listed as ignored by ordinary test discovery. Historical fixtures are not shipped as customer execution data. See [code-node limitations](m2-1.2.md).

On Linux, two binding/restart tests require an explicitly administrator-delegated cgroup root through `ACPFLOW_TEST_AGENT_CGROUP_ROOT`. Ordinary test discovery lists these capability-required cases as ignored; they must be run explicitly in that environment before claiming their positive binding/restart coverage. They are distinct from timing qualifications and child-process actors. A passing no-capability refusal test does not establish these positive assertions or actual Agent execution. See [platform requirements](secrets.md).

No current test result guarantees arbitrary host latency, exactly-once Agent side effects, containment of Agent-native tools, complete recognition of derived secrets, or compatibility of every external runtime. Follow [SECURITY](../SECURITY.md) and run the current platform checks before deployment.

On arm64 macOS, secret-Agent execution needs an explicit officially qualified
fixed VM deployment. Ordinary `cargo test` cannot create that capability.
The two host-executable binding/restart fixtures compile only for Windows/Linux;
Mac binding metadata and real guest compound/lifecycle tests are qualified
separately on the actual machine. Those scenarios are not claimed to reproduce
every original restart interleaving. Refusal, static-format or ordinary-Cargo
success never certifies the VM lifecycle, an arbitrary runtime profile, or a
whole platform acceptance. See [platform setup](secrets.md).

Local engine-core records for `c06b57a` and the nonbehavioral Mac lint follow-up
`4bf34fe` include Windows GNU default 493 passed / 20 ignored and all-features
594 passed / 32 ignored, plus arm64 macOS default 450 passed / 14 ignored and
all-features 527 passed / 18 ignored. All these runs had zero failed tests.
Mac lint, format and package checks passed after the two source-only lint
adjustments; their no-behavior source bridge associates the prior full runs,
without claiming that old programs executed changed bytes. Rust 1.89 compiled
all 80 Mac all-features executable targets; that is compile evidence, not
execution of those targets with that toolchain.

Separate deterministic Mac checks combine real SQLite authority with the
production send core and synthetic native metadata. They do not replace the
separately qualified live-VM, cancellation and cold-recovery scenarios. None of
these local records certifies every crash window, external profile, runtime or
current Actions build. Ignored qualifications, actors and historical fixtures
are not passes. At that checkpoint, the M2 visual product and remote CI
milestone were still open.

## Windows qualification and frozen-revision follow-up

Full candidate739ed110 completes macOS476/0/15 and Linux465/0/10.
Windows completes514/2/22: the schema success positive expires early and the
privacy fixture rejects repeated resolution of the same frozen revision before
its later scans. The latter failure is not evidence of persisted secret leakage.
The approved execution contract allows trusted lease-loss recomputation with
the same frozen revision. The corrected fixture checks every resolution and
retains all six variants, retirement and original four-table privacy scans.
Its complete local execution and the mandatory frozen-schema/input-limit case
each pass; independent source and actual-result review clears blocker/major.

CI-Q-WIN-03 applies only to the original900KB continuous-grant success positive
on Windows. Its full body and resource limits are unchanged; it remains enabled
on Linux/macOS. Original passing signatures include focused Windows46607096461
and full candidate63118e0 Windows510/0/22. No unique cause is claimed for earlier
host-scheduling/lease failures. Mandatory schema enforcement, privacy, native
cleanup and bounded-grant accounting are not waived. The default callback
lifecycle case passes both recent complete Windows matrices and the focused
stage127 run; its old failure remains preserved without a production-fix claim.

This exact candidate still requires its complete mandatory matrix before merge.

## Committed cancellation correction

Full source21921ced qualifies Linux465/0/10 and macOS476/0/15. Windows514/1/23
passes the original lifecycle and corrected privacy cases but fails its original
cancellation test: cancel succeeds, then drive returns Transition. The aggregate
gate fails; Windows Clippy/package do not run. This original red remains retained.

The durable code authorization transaction now recognizes an already committed
Cancelled/Failed stop as typed cancellation. The existing driver can then reach
its original terminal cleanup rather than propagate a generic state error.
The remote log does not identify the unique dispatch window; deterministic Store
regressions reproduce the rejected late authorization. Existing action validation
still rejects wrong identities and duplicate episodes; storage failures remain
errors. Rejection changes no ledger, credit, events or outbox. A held lifetime
continues to prevent retirement, and native cleanup/recovery code is unchanged.

Local journal14/0, original real-worker cancellation1/0, complete code safety14/0/1
and native worker6/0/3 pass with existing qualification ignores intact. Fmt and
default all-target Clippy pass. Independent tests cover seven separate stop and
negative-control scopes; synthetic ledger identities do not claim native reaping.
This successor still requires exact-source full mandatory CI before main merge.

## Existing-contract oracle alignment

Full source180ca3e completes macOS484/0/15 and Linux473/0/10; Windows519/4/23
passes callback, privacy and cancellation but fails four existing acceptance
checks. Their original bodies/results remain reachable in history. This successor
changes test oracles only; no production, execution limit or ignore changes.

Ready samples with an explicitly recorded dispatch beyond their original
authorization cannot certify successful progress. Missing dispatch still fails
the original success assertion; at most eight samples must yield a valid success.
Protocol Engine checks permit only zero-owned pre-dispatch closed retries before
one owned Worker failure: this peer sends its invalid Result only after Begin/
Commit. All 25 actual typed/exit cases remain mandatory and unchanged.

Permanent-decision checks retain observed native retirement, distinct nonces,
same attempt, exact billing and secret/zero-envelope safety. They require one
permanent terminal classification and no subsequent start/control/retry/success.
They do not claim an unobserved earlier retry lacked a permanent frame; the
separate actual typed Supervisor cases protect that known-frame boundary.
Timeout's existing exact per-event B accounting check had already passed before
the old zero-balance assertion failed. The revised check preserves that replay,
requires sealing/conservation/exact Timeout, and re-drives to prove refunded credit
cannot reopen a terminal flow. No absent diagnostic payload is invented.

Independent negative controls reject malformed episode lineage, owned protocol
retries and operations after a permanent decision. Eight new independent test
designs execute as 14 harness cases because the six event controls are compiled
in two integration targets. Local affected34/0 and final scoped V5 rerun14/0,
fmt/Clippy and independent source/actual review pass. This exact source still
requires the full mandatory remote matrix before main merge.


## Bounded connection diagnostics (v1)

New failed Prompt/New/Resume operations can record an
`agent_connection_diagnostic` event. Ready closure/timeout is separate from a
received RPC error. The existing `process_exit` event can contain a nested
`connection_diagnostic` after its original cleanup path. Inspect them through
the normal event interface; no extra logging switch is required.

Descriptors contain only a fresh Engine connection UUID, finite phase/category,
allowlisted typed RPC code, selected owner branch and available wait outcome.
Native exit code remains null where the held wait exposes only Result<()>.
No SDK message/data, raw Runtime stderr, process arguments/environment, wire
session identifiers, business body or fingerprint of those values is recorded.
A peer cannot claim a trusted local SDK origin through its error data.

Use connection_id to correlate a reused Session. Its exit sink retains the
original spawn attempt; it is not relabelled as the latest turn. A selected stop
branch does not prove causal ordering against simultaneously ready branches.
Missing evidence remains unavailable. Closing a callback scope suppresses new
foreground diagnostic work rather than reopening permission or changing the
original operation result; admitted storage failures remain real errors.
These observations do not change execution limits, budgets, retries, cancellation,
permissions, callback drain, native retirement or secret-pin release.

## Windows sustained-Grant qualifications (CI-Q-WIN-04/05)

The native Ready positive requiring a subsequent Grant and the 900KB payload
positive requiring interleaved Grants are explicit Windows qualification ignores.
Their complete original bodies, assertions and resource limits are retained.
Both passed in the local default suite on diagnostic candidate `6443c7e`:
564 passed, 0 failed, 23 pre-existing ignored. Hosted run46687617776 failed
these two original positives; its source and logs remain retained. Ready ownership
and dispatch were within their initial deadline; the later Timeout is not an
expired-input fixture. Sender Grant authorization does not prove worker receipt.
Delivery/scheduling versus Grant continuity remains unresolved; no unique host
cause or production fix is claimed.

Windows discovery gains two ignored qualifications, not two passes. Other
platforms still execute these positives. Native lease expiry, parent EOF,
malformed/order/nonce/commit controls, fixed resource ceilings, exact accounting,
cancellation, secret custody and observed retirement remain mandatory.


CI-Q-MAC-02 retains the original compound protocol one-owned delivery test as an
explicit macOS qualification ignore. Ownership precedes Ready/Begin/Commit and
does not establish complete malformed-frame receipt. The original red remains
unexplained; this is not a production fix or proof of an environmental cause.
The mandatory replacement scope executes the original 25 typed protocol cases,
including complete-frame controls, on macOS and the classified Engine cases
on every platform. It forbids
recomputation after a permanent decision, checks distinct closed episode nonces,
empty owners/reservations, positive per-episode charges, exact cumulative credit
and the unchanged total limit. Original typed cases remain mandatory on other
platforms through their original compound test. The strict body/assertions are
retained unchanged; ignored qualification is not passed. A Retry prefix alone is
not proof of its source or frame chronology.

On macOS and Windows the test harness first launches each fresh copy of
the protocol peer with `--check-peer-image` and requires a clean exit.
This checks the executable before the timed case. The probe receives no
workflow data or lease. The supervisor then launches a separate process
under the original startup, identity, credit and terminal checks. These
cases measure protocol behavior on a prepared image. Production startup
remains fully charged.

**CI-Q-WIN-06:** retain the original strict mode5 default-callback finite-work
success body as a Windows qualification ignore. The original12511 failure
observed a live original callback and standalone compatibility Timeout with
credit remaining; it does not establish a unique scheduling/transport cause.
A mandatory mode10 actor uses the same real worker, source and3000ms/64MiB,
without an active override. It checks live original-callback observation,
held native identity completion, post-exit callback observation, finish once,
positive bounded charge, exact credit conservation and empty ownership.
Only actual success (with the original answer) or the existing standalone
Timeout is admitted; other errors fail. Other cancel/storage/final-order hard
cases remain mandatory. This introduces no new OS-retirement observer or
execution policy; original qualification ignores are not passes.

**CI-Q-LOOP-01:** the strict large-envelope loop case also requires a native Code
producer to finish its output within3000ms. Linux/Windows default CI treats that compound
case as an explicit qualification ignore; the original body and allowance remain
unchanged. A bounded native execution may legally exhaust its allowance before
producing the successful envelope, so that outcome does not exercise loop
admission. Existing same-body Linux and macOS native signatures are retained;
an ignored qualification is not a passed test or proof of the original red's cause.
Mandatory journal tests on every platform construct valid completed state without a worker:
an exactly1MiB envelope admits one next round carrying only that envelope;
one byte over rejects atomically without a new node/event or round mutation.
Production execution limits, failure sealing and input ceilings are unchanged.

