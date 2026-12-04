# Guarded workflow-approval core

With `integration`, trusted Rust setup can register an immutable
`approval_v1` catalog revision using `Integration::register_approval_workflow`.
The ordinary `register_workflow` keeps its unchanged read_only_v1 behavior and
refuses approval nodes. Both profiles still refuse secrets, fan-out, loop regions
and explicit auto approval. Protocol tool permissions remain denied in this
approval-only profile; it grants no generic question or tool authorization.
Schema10, legacy rows and existing frozen catalog bytes are unchanged.

The operator CLI can provision approval_v1 with `init --interaction workflow_approval`.
ACP clients must explicitly negotiate the versioned business-approval/continue
channel described below; unnegotiated clients are refused before admission.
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

## Retain the live wait and continue explicitly

Convert the newly admitted Controller with `into_live(&caller, observer, worker)`.
Call `drive_initial()` once; a waiting_human result retains the same Engine and
Runtime pool under the original controller. A new decision is accepted only
after that drive yields. Use its sealed `control().decide(...)`, inspect the
receipt, then call `continue_operation(&caller, &request)` with the shared v1
continue command. It consumes the existing approved/rejected request through
the actual Engine. It creates no second operation, prompt allowance or decision.
Pending approvals, wrong sessions/epochs and concurrent drives refuse. Repeated
terminal continuation is an authenticated read with no new events or usage.

When explicitly cancelling a paused wait, the owner must call
`finish_cancelled()` to drain normal owned resources and finalize the terminal
controller. A cancellation receipt alone is not a cleanup certificate. Dropping
or losing the owner quarantines its authority; it does not cancel the workflow,
claim native whole-tree closure or enable recovery.

## Versioned ACP business-decision channel

The owned host initializes with:

```json
{"protocolVersion":1,"clientCapabilities":{},"_meta":{"acpflow/integration":{"v":1,"workflowApproval":true,"explicitContinue":true}}}
```

This only negotiates transport support. The protected operator profile and
sealed original caller still determine authority. Standard-only clients remain
limited to noninteractive profiles. Native tool permissions, forms and generic
questions are not advertised by this checkpoint.

- `_acpflow/operation`: parameters `{v:1, sessionId, operationId}` return the
  authorized operation/output/actual usage plus pending `approvals` atomically.
- `_acpflow/decision`: parameters `{sessionId, request}` wrap the strict shared
  v1 decide command above and return its immutable receipt/current operation.
- `session/prompt`: one text block with
  `{v:1, action:"continue", operationId, controllerEpoch}` resumes the still-owned
  live operation. A completed start prompt awaiting a decision does not cancel
  or detach it. The response pending flag describes retained ownership.

The first-party browser renders business details as text, shows the limited
workflow-approval scope, and requires a separate Continue operation click after
recording a decision. Its HTTP mutations require the existing host-only cookie,
exact Origin and CSRF header. Browser observer loss retains the Node-owned ACP
connection. Active detach/recovery, durable load/replay, tool-permission mapping,
generic questions and full-profile integration remain required later work;
none is enabled or claimed by this channel.

The separate [permission_v1 profile](integration-permissions.md) includes workflow
approvals plus native once-only tool permissions. It does not change this older
approval-only revision or make a workflow approval into a tool grant.
