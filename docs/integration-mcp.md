# MCP stdio tools

For a standalone Node CLI consumer with discovery, explicit form decisions,
schema/output/error examples and call interruption, see the
[public MCP example](../examples/mcp/README.md).

Run `acpflow-mcp --profile <absolute protected launch profile>` with the
`integration` Cargo feature. Provision the profile through the existing trusted
`acpflow-acp init` operator command. The token remains in that protected file;
no token argument, environment variable or remote listener is supported.

The server pins MCP `2025-11-25`. Exchange `initialize`, then
`notifications/initialized`, before `tools/list` or `tools/call`. Standard output
contains newline-delimited UTF-8 JSON-RPC only. Each request/response is bounded
at 1 MiB; one call can actively drive per connection. Independent server
connections may inspect/retry the same idempotent operation without taking its
controller.

The noninteractive path exports authorized `read_only_v1` workflows containing
only Code/Gate nodes. Clients negotiating safe form elicitation can also invoke
`approval_v1` Code/Gate/Approval workflows. Each exact workflow/revision has an opaque stable tool name.
`arguments` is exactly `{ "input": <flow input>, "idempotencyKey": <key> }`.
The key is 1–128 printable ASCII bytes without whitespace. Frozen Draft-7 input
and output schemas are embedded into strict object wrappers, with local frozen
references resolved inside those wrappers. Original schema files are not needed
at invocation time. Literal JSON objects in enum/default/example data remain
literal data.

A successful call returns the actual committed final output under
`structuredContent.outputs`, with `version`, `operationId`, `flowId` and
`status: "succeeded"`. Its text content encodes the identical wrapper. Scalar
flow outputs remain nested under `outputs`. A start receipt is never substituted
for final output. Terminal same-key replay returns the same authorized final
snapshot; an unfinished replay returns a typed `operation_pending` tool error,
with the existing operation ID, and does not dispatch again. A changed input on
the same key is refused.

Cancellation, stdin EOF, credential revocation and the 300-second call deadline
quarantine the call's controller and stop/join local work. They do not request a
durable business cancellation. Local join is not proof of native closure,
ledger settlement, Detached, pin release or attach eligibility. The deadline
returns `operation_pending`; cleanup may remain fenced. Oversized final results
return a bounded `output_too_large` tool error without changing the durable
Engine outcome. Protocol errors and tool errors are distinct.
If even a fixed error plus the caller's original opaque request ID cannot fit
the response cap, the carrier closes and runs its owner-stop path. It does not
truncate the ID or emit an oversized error frame.

The profile-only entry remains a limited Code/approval transport. The explicit
host entries below are separate and narrowly scoped. Other interactive profiles, Agent native recovery, complete detach/attach and
their qualification matrix remain mandatory M3 work. No task execution, sampling, URL elicitation,
remote MCP or broader profile capability is advertised. The timer and interruption
paths exist; this document does not claim that their full M3 acceptance evidence
has been completed.

Protocol references: [MCP tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools),
[MCP stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports),
and [Draft-7 reference-object semantics](https://json-schema.org/draft-07/json-schema-core).


## Workflow approval through form elicitation

The server selects its pinned `2025-11-25` version from a valid initialize offer;
a client offering another version must either accept this selected version or
disconnect. This does not enable execution under another protocol version.
MCP form negotiation is separate from Runtime/ACP capabilities. A client must
advertise `capabilities.elicitation.form: {}` or the backward-compatible empty
`capabilities.elicitation: {}`. URL-only support does not authorize form mode.
Unsupported approval workflows are refused before admission.

A real guarded workflow wait produces a server-originated `elicitation/create`
request with explicit `mode: "form"`. Its flat schema contains a required
`decision` string (`approve` or `reject`) and optional `comment`. The comment
limit is 4096 UTF-8 bytes, checked by the server; a schema character count alone
cannot express this byte limit. Never enter passwords, API keys or credentials.
Displayed business details are untrusted content, not a new permission grant.

Only a matching current server request with `result.action: "accept"` and valid
content can invoke the existing sealed workflow decision API. The server then
issues a separate explicit Continue under the same caller, operation, request,
generation and controller epoch. Duplicate, unknown or late server-request IDs
cannot decide another wait. Server-request IDs are monotonically allocated in
their own namespace and never reused within a connection. Queued prompts from
aborted actors cannot move into a later call.

`decline`, `cancel`, a client error, dismissal, stdin loss or a deadline does not
mean the workflow's business decision is `reject` or durable cancellation. Such
an unfinished operation is fenced and remains pending. No auto-approval,
implicit retry, attach or restored controller authority is provided.
While the carrier stays alive, uncertain cleanup retains the actual owner and
its operation lock, even when the workflow is logically terminal. The existing
eight-owner admission bound applies; a full retired set permits authorized
read-only pending/terminal key replays but no new driver admission. Owners are
not evicted by a timer, a completed task, process-count arithmetic or flow status.
After actual carrier-process death the OS releases its handles; durable fenced
state remains unknown and does not certify Detached or attach eligibility.

Standard `_meta` is hop metadata in tool parameters and elicitation results; it
cannot supply decision fields, change the business argument wrapper, alter an
idempotency identity, or create caller/controller authority. A nested request
that cannot fit the complete frame cap closes the carrier and invokes owner
cleanup; it is not rewritten into a fabricated response to its server ID.

See the [pinned elicitation specification](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation)
and [version negotiation](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle).

## Explicit Windows plain-Agent host

This local entry requires independent runtime qualification before deployment.
It does not enable Linux/macOS or cold recovery. It accepts exactly one non-secret
marked Agent, with optional Gate/Approval nodes; Code, secrets, AutoApprove,
fan-out and loop regions are refused. Keep protected files in a dedicated
owner-only directory outside the repository and Runtime workspace.

The database must already have explicit integration-question schema11 and guard2
setup. This entry never creates, migrates or upgrades it. With absolute paths and
an explicitly selected trusted Windows launcher, provision a new frozen catalog:

```text
acpflow-acp plain-host --db ABS_DB --node AGENT_NODE --launcher ABS_LAUNCHER --out ABS_HOST
acpflow-acp init --profile ABS_PROFILE --db ABS_DB --definition ABS_DEFINITION --workspace ABS_WORKSPACE --workflow WORKFLOW --interaction general_input --questions ABS_QUESTION_POLICY --plain-agent-host ABS_HOST
acpflow-mcp --profile ABS_PROFILE --plain-agent-host ABS_HOST
```

The declaration binds the database installation, Agent role and exact launcher
bytes. Both protected files are required. The unchanged v1 profile alone grants
no native host capability. A replacement launcher needs a new declaration,
frozen revision and profile; it cannot widen a running host. Actual dispatch
still validates the native launcher and Ready handshake.

The client must negotiate form elicitation. Declared questions additionally
require the inner Runtime's question-replay support. Missing replay refuses the
question channel while ordinary non-question Agent output remains legal. Late
or unknown form replies never authorize another interaction.

Marked output requires authenticated terminal history, all native launch closure,
current Detached history and released original custody. Logical success remains
pending when native or commit confirmation is unknown. Reading/replaying a key
never performs cleanup or starts a Runtime. Cancellation fences the call without
durably cancelling its business flow. Lifetime close requests stop for all retained
owners within one shared 30-second observation window; uncertain responsibility
stays retained. Process death alone grants no Detached or attach guarantee.

## Explicit Linux plain-Agent host

The opt-in Linux entry uses a protected operator declaration and an explicitly
delegated cgroup domain. The engine must already run inside the delegated domain;
it does not elevate privileges or change host services, mounts or delegation.
Runtime deployment qualification is required. This entry does not enable macOS,
cold recovery, ACP or HTTP/sidecar native execution.

Provision a dedicated protected profile using the trusted Rust
`LinuxPlainLaunchProfile::create_declaration` and
`LinuxPlainLaunchProfile::provision` APIs. The database must already have
schema11 and guard2. Use an empty question policy (`{"v":1,"nodes":{}}`), one
non-secret marked Agent and optional Gate/Approval nodes. The selected launcher,
role, frozen revision, workspace and Linux deployment must agree. This path
does not provision through the Windows `plain-host` command shown above.

With absolute paths to those existing protected files, start the stdio server:

```text
acpflow-mcp --profile ABS_PROFILE --plain-agent-host ABS_LINUX_DECLARATION
```

Clients must negotiate form elicitation before listing or calling marked tools.
Code, declared questions, secrets, workers, fan-out, loop regions, AutoApprove
and broader native shapes are refused before durable Start. The profile-only
entry grants no native host capability; wire requests cannot select a host.

The connection retains its original authenticated session and controller. The
form broker decides the genuine current approval and then explicitly continues;
a key replay never acquires another controller or dispatches work again.
Pending results, approval prompts and final outputs require fresh authorization
for the actual operation and its workflow scope.

EOF, revocation, interruption and deadline fence the original lifetime without
durably cancelling the business flow. Closing the connection includes failed
Start obligations that returned no driver, and visits its incurred owners within
one shared thirty-second confirmation window. If native or persistence closure
remains uncertain, the same process stays in cleanup-only custody. A timer does
not authorize killing the last keeper, publishing success or retrying business.
Final output still requires authenticated terminal history, native Close,
Detached and release of original custody. Deployment-specific recovery and
broader native qualification remain separate requirements.
