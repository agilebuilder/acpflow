# Verification scope

This is an early developer release, not a completed visual workflow product or a production support commitment. The codebase includes deterministic fault-injection tests and separately qualified real-runtime scenarios. Historical acceptance is evidence for its specific build and platform; the current Actions run determines the current platform check result.

The initial import covers the M1 engine and the subsequent approval/outbox, JavaScript sandbox, fan-out and bounded-loop additions. Independent verification covered event replay, frozen definitions, migration preservation, permission decisions, cancellation races, session ownership, sandbox resource controls and aggregation without double-counting.

The latest Windows acceptance included both routing paths, two forced-stop recovery boundaries, Agent-to-code/fan-out and two-round Agent/code-review examples. A continuous 100-instance run succeeded: 49 normal development paths, 50 normal rejection paths and one permitted extraction-fallback rejection; 161265 events, 249 nodes and 149 actual Agent turns were independently recalculated. Costs were unknown. Empty observed-live-process lists do not establish a complete final state for every possible descendant.

Ordinary Windows CI excludes eight timing-sensitive qualification cases; ignored tests are not passes. Auxiliary child-process actors and historical-database qualifications may also be listed as ignored by ordinary test discovery. Historical fixtures are not shipped as customer execution data. See [code-node limitations](m2-1.2.md).

No current test result guarantees arbitrary host latency, exactly-once Agent side effects, containment of Agent-native tools, complete recognition of derived secrets, or compatibility of every external runtime. Follow [SECURITY](../SECURITY.md) and run the current platform checks before deployment.
