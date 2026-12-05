# MCP stdio Code tools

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

This is a limited Code transport checkpoint. Other interactive profiles, Agent native recovery, complete detach/attach and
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
