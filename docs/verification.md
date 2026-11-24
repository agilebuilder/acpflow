# Verification scope

This is an early developer release, not a completed visual workflow product or a production support commitment. The codebase includes deterministic fault-injection tests and separately qualified real-runtime scenarios. Historical acceptance is evidence for its specific build and platform; the current Actions run determines the current platform check result.

The initial import covers the M1 engine and the subsequent approval/outbox, JavaScript sandbox, fan-out and bounded-loop additions. Independent verification covered event replay, frozen definitions, migration preservation, permission decisions, cancellation races, session ownership, sandbox resource controls and aggregation without double-counting.

The closed M2 1.3 Windows acceptance included both routing paths, two forced-stop recovery boundaries, Agent-to-code/fan-out and two-round Agent/code-review examples. That historical build's continuous 100-instance run succeeded: 49 normal development paths, 50 normal rejection paths and one permitted extraction-fallback rejection; 161265 events, 249 nodes and 149 actual Agent turns were independently recalculated. Costs were unknown. This historical result does not certify a later working tree. Empty observed-live-process lists do not establish a complete final state for every possible descendant.

Ordinary Windows CI retains the original eight timing-sensitive qualification cases and separately isolates T-14: success within the unchanged 3000ms limit for a newly copied Unicode/space-path worker. This candidate has not obtained T-14 qualification; only historical positive records exist, and no unique environmental cause is proven. CI-Q-02 additionally isolates the direct-supervisor 900k-input success timing control, with an unchanged-body native Windows GNU1.89 signature and explicit ignored invocation. This is not a hosted-MSVC signature. There are now ten Windows qualification cases; ignored tests are not passes, and hard resource, memory and cleanup assertions remain mandatory. Auxiliary child-process actors and historical-database qualifications may also be listed as ignored by ordinary test discovery. Historical fixtures are not shipped as customer execution data. See [code-node limitations](m2-1.2.md).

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
are not passes. The complete M2 visual product and remote-CI milestone remain
open.
