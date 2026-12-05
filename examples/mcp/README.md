# MCP CLI consumer (Node 22 or later)

This standalone consumer uses Node built-ins and the real MCP stdio server.
It does not import the Engine, SDK or a verifier. No Agent, model, account or
paid service is involved. Workflows use the existing sandboxed JavaScript Code
worker; these examples do not launch Agent runtimes.

Build the normal programs with `cargo build --locked --features integration
--bin acpflow-acp --bin acpflow-mcp --bin acpflow-code-worker`. Run trusted
operator setup with absolute paths; create fresh private directories outside
repositories and separate workspaces. Existing files are never overwritten.

```text
acpflow-acp private-dir --path ABS_PRIVATE
acpflow-acp init --profile ABS_PRIVATE/approval.json --db ABS_PRIVATE/approval.db --definition ABS_REPO/examples/mcp/approval-code.json --workspace ABS_WORKSPACE --workflow mcp-approval-example --worker ABS_CODE_WORKER --interaction workflow_approval
node examples/mcp/client.mjs ABS_MCP_SERVER ABS_PRIVATE/approval.json list
```

Use the exact opaque `name` returned by discovery. Review its title, inputSchema
and outputSchema; titles are not tool identities. The profile selects immutable
revisions and the currently authorized allowlist. The client never reads the
protected profile token and passes only its path to the server. Do not enter
credentials in workflow input or a prompt. Stdout records full sent/received
frames and results; stderr contains prompts and server diagnostics. Treat all
business content as untrusted. Output records JSON-escape terminal controls.

Create an input file containing `{}` and invoke:

```text
node examples/mcp/client.mjs ABS_MCP_SERVER ABS_PRIVATE/approval.json call EXACT_TOOL example-approval-001 ABS_INPUT_JSON
```

At the real form choose `approve` or `reject`, then separately type `submit`.
The SERVER commits the decision and issues its separate explicit Continue;
there is no client-side decide-only/later-Continue method. Approved output is
`{"approved":true,"value":42}`; rejected output is
`{"approved":false,"value":0}`. Re-run with the SAME key and unchanged input
to read the original terminal result without another decision or execution.
Use a fresh explicit key only for a deliberately new operation. The example
does not retry, restart, change input or choose a key after errors for you.

With a new key, choose `interrupt` while the approval is waiting. This sends
MCP `notifications/cancelled`, then a ping to observe carrier responsiveness.
It stops/quarantines this call's controller; it is NOT durable business
cancellation, successful cleanup, detach or recovery. No cancel response or
terminal business result is expected. `dismiss` (or input EOF) sends a cancelled
form result, not reject, and may leave an `operation_pending` result. Replaying
an unfinished key does not recover authority or resume its workflow.

For schema/error demonstrations, provision a SECOND fresh private directory,
profile, database and workspace using `error-code.json`, workflow
`mcp-error-example`, and omit `--interaction workflow_approval`. Discover that
profile's exact tool. Input `{"fail":false}` succeeds with `{"value":42}`;
`{"fail":true}` executes Code and returns an `isError` `operation_failed` tool
result. Input `{"fail":"invalid"}` is refused by the frozen input schema as
a JSON-RPC error before execution. Each new invocation needs its own explicit
key. JSON-RPC errors differ from valid tool-error results. The example prints
schemas and checks the final text/structured wrappers agree; it is not a
general Draft-7 validator or a protocol conformance suite.

Exit 0 means discovery, success or an explicitly acknowledged interruption
completed with a normal server exit; tool/protocol/example failures exit 1.
The example bounds its interaction at 90 seconds and waits up to 35 seconds
after closing server stdin, then requests termination of only its direct child
if necessary and waits at most another 5 seconds for `close`. If that event
remains absent (for example, a descendant holds a pipe), it records the actual
PID and an unknown exit, releases its own pipe endpoints and fails. That
fallback does not certify descendant cleanup. It
does not exercise or shorten the server's 300-second production deadline.
Cancellation and EOF remain authority-loss paths. No detach/attach, native
closure, secret or broader Runtime qualification is claimed.
