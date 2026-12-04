# MCP stdio Code tools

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

This implementation exports authorized `read_only_v1` workflows containing only
Code/Gate nodes. Each exact workflow/revision has an opaque stable tool name.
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

This is a limited Code transport checkpoint. Form elicitation, interactive
profiles, Agent native recovery, complete detach/attach and their qualification
matrix remain mandatory M3 work. No task execution, sampling, URL elicitation,
remote MCP or broader profile capability is advertised. The timer and interruption
paths exist; this document does not claim that their full M3 acceptance evidence
has been completed.

Protocol references: [MCP tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools),
[MCP stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports),
and [Draft-7 reference-object semantics](https://json-schema.org/draft-07/json-schema-core).
