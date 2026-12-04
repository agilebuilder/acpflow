# Current once-only host tool permissions

This optional integration profile maps real Engine permission requests to native
ACP `session/request_permission`. It is distinct from a workflow approval node.
Old read_only_v1 and approval_v1 revisions keep their original deny policy;
no historical rows or frozen definitions are rewritten. The new permission_v1
revision freezes Host execution policy and retains the same no-secret/no-fanout/
no-loop/no-AutoApprove restrictions. Full-profile integration remains later work.

## Operator and client setup

Provision a fresh protected profile with the existing operator init command plus
`--interaction tool_permission`, or use `LaunchProfile::provision_permissions` /
`Integration::register_permission_workflow` in trusted local setup. Registered
Runtime commands and workspaces remain operator-selected. Native Runtime tools
are not OS-sandboxed by this protocol policy.

The client negotiates `_meta["acpflow/integration"]` with v1, workflowApproval,
explicitContinue and toolPermissions all true. Unsupported clients are refused
before this profile creates any flow. The normal read-only setup remains the
default. ACP native forms, questions and active recovery are not advertised.

## One durable request and one decision authority

Under inherited Host policy, the Engine writes HumanRequested before its
PermissionHost hook. That
hook only enqueues a bounded private hint and returns Pending promptly; it never
waits for a human inside the existing three-second window. After the driver has
yielded waiting_human, the controller rereads the authenticated durable request
and sends one native RPC with fresh outer AllowOnce/RejectOnce option IDs.
Neither an inner responder nor a previous inner option ID is forwarded.

The native tool view carries operation, node/attempt, request/generation and
controller epoch in namespaced metadata. It presents untrusted plain-text
operation/paths and current-turn/once scope, excluding protected fingerprints
and raw file content. No AllowAlways/RejectAlways is offered. The existing
workspace checks, one resumed turn, one write per authorized path and optional
content binding remain in force; host choice cannot widen them.

A selected current option is translated into the shared v1 decide command.
The original sealed caller/session and current op/epoch/kind/attempt/generation
are rechecked by the existing guarded decision transaction. Matching duplicates
return the original receipt; conflicting decisions fail. Reading a receipt does
not revive mutation authority. A native response submitted by the browser is
not itself a durable decision receipt: wait for the authenticated operation view.

A stored decision alone executes nothing. Send the shared explicit continue
command through the original session. The actual Engine reissues the inner
operation, consumes only the matching approved permission and allows one write;
a second write is denied. Reject does not create a grant; a node without its
own failure route fails under the existing Engine permission-denied semantics.
This differs from a workflow approval reject, which chooses its reject edge.

Dismiss/cancelled native outcomes, invalid replies, peer errors and the300s native
wait deadline leave the logical request pending without inventing approval or
rejection. The same old request is not automatically re-presented in a loop.
The original authorized facade may decide it explicitly, or the user may cancel.
Future attach/replay work must re-present only after its separate recovery gate.

## Revocation and real writes

Native reply callbacks retain only a bounded channel/permit, not a DB writer.
Late replies after the owning actor exits cannot decide anything. The current
controller consumes the response, and only while its drive is paused.

Protocol filesystem writes also use a typed final WriteFence. Its authority
mutex serializes the DB/current-phase/Running check and actual file write with
explicit cancel and quarantine. A previously consumed in-memory grant cannot
bypass a cancelled/revoked/old-epoch controller through a late write callback.
Already-entered writes finish before that serialized revocation; no active
whole-tree cleanup or new native closure guarantee is inferred from this fence.
The existing secret-Agent native custody and3.2 platform gates remain unchanged.

## Owned browser host

The demo shows a separate Tool permission card with exact scope/paths and native
Allow once / Reject once / Dismiss actions. Its paired cookie, exact Origin and
CSRF header protect every submission. A recorded choice reveals the separate
Continue operation action. A workflow approval, when present later in that same
flow, is a different business decision and cannot grant tool/file access.
Browser/SSE loss retains the Node-owned driver; explicit Cancel is distinct.
Questions, durable replay/load, active detach/recovery, sidecar/SDK and MCP remain
required later integration work, not implied by this profile.
