# Guarded workflow-approval core

With `integration`, trusted Rust setup can register an immutable
`approval_v1` catalog revision using `Integration::register_approval_workflow`.
The ordinary `register_workflow` keeps its unchanged read_only_v1 behavior and
refuses approval nodes. Both profiles still refuse secrets, fan-out, loop regions
and explicit auto approval. Protocol tool permissions remain denied in this
approval-only profile; it grants no generic question or tool authorization.
Schema10, legacy rows and existing frozen catalog bytes are unchanged.

This is a staged embedding core. The ACP executable **refuses** approval_v1
before admission while its actual interaction channel is unavailable. The
current operator CLI and browser demo still provision only read_only_v1.
There is no hidden automatic approval, implicit continuation, attach or unlock.

## Read pending requests

After a real Engine drive yields waiting_human, use
`integration.approvals(&caller, &operation_id)` for an authenticated pending view.
It binds operation/current epoch, node/attempt, request ID and generation, and
marks display content as `untrusted_business_content`. Its authorization scope
is workflow_approval, not a grant to a filesystem tool. Clients must render the
details as plain data without automatic URL activation. Protected fingerprints,
comments, raw event objects and native process details are not projected.

Another authenticated session of the same principal can observe this view; it
does not acquire the original sealed controller. A different/revoked principal
or out-of-scope workflow cannot read it. Inspection never executes a workflow.

## Record a decision

Retain the Controller returned by start and obtain its sealed `control()`.
Parse the strict shared command, then call `control.decide(&caller, &request)`:

```json
{"v":1,"action":"decide","operationId":"<operation>","controllerEpoch":1,"requestId":"<approval request>","generation":1,"decision":"approve","comment":"Reviewed"}
```

The controller requires its original server-minted caller session and exact
operation/epoch. The request must be the current workflow approval, with its
matching node attempt and generation. New decisions recheck authorization and
binding in the same SQLite transaction as the existing HumanInput projection.
A concurrent cancellation wins according to that transaction ordering, without
a second decision authority or extra dialog. Comments are bounded at4096 UTF-8
bytes and are never echoed in the public receipt or event body.

An identical decision plus normalized comment returns the original immutable
`receipt` (including its original decidedAt). A changed choice or comment is
conflict. The sibling `operation` is a current authenticated snapshot and
`continuationRequired` describes its current need for explicit continuation;
those fields can change after cancellation/completion without rewriting the
original receipt. A historical receipt is a read, never revived write authority.
Changed epochs, revoked scope or changed node/generation still refuse it.

The one-shot drive must yield before a **new** decision is accepted. While its
Engine remains active, the facade returns Busy and does not append HumanInput.
This prevents the older drive loop from seeing a decision that changes waiting
back to running and continuing implicitly. The check shares the Engine
registration mutex. Once the drive returns waiting_human, a decision records
Running but does not execute the approval branch or any subsequent node.

Live suspended-driver continuation, transport/form presentation, tool-permission
mapping, generic questions and durable load/replay are subsequent checkpoints.
The current one-shot driver stops its owned Engine resources on return; this
does not promise retained live Runtime sessions or a new continuation API.
Active detach/recovery remains disabled until separately reviewed per-platform
native evidence. Dropping a controller, learning a request ID or reading a
receipt never supplies that proof or releases uncertain capacity.
