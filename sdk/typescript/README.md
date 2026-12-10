# ACPFlow TypeScript client

Private, unpublished Node22+ SDK for the paired local sidecar. It uses the shared
integration facade, never native Node FFI or the private control service. This
checkpoint supports limited catalog profiles; full profiles, authenticated
detach/attach and platform-native recovery remain M3 requirements.

Build with the exact locked TypeScript5.6.3 and Node22 types22.20.7 dependencies:
`npm ci --ignore-scripts && npm run build`. An existing compiler/types cache may
instead be selected without installing dependencies:
`node build.mjs --compiler <absolute-tsc.js> --type-roots <absolute-type-root>`.
No credentials enter either command. The public entry is `dist/client.js`.

An operator first provisions a limited immutable workflow using
`acpflow-acp init`, then pairs a separate caller:

```text
acpflow-acp private-dir --path <new-absolute-private-directory>
acpflow-sidecar pair --db <absolute-db> --file <new-private-client-file> --origin http://127.0.0.1:43123 --workflow <catalog-id> --revision <exact-revision>
acpflow-sidecar serve --db <absolute-db> --listen 127.0.0.1:43123 --worker <absolute-code-worker>
node examples/run.mjs <absolute-private-client-file> <catalog-id> <revision> <reusable-key>
```

The pair command never overwrites a file or prints a credential. The database
retains only a salted verifier. Credentials have an explicit revocation-only
policy, with no implicit clock expiry: an operator's principal revocation blocks
authentication and the service independently fences its drivers. No token
reconstructs Vault unlock. Do not put a token in argv, environment, URL or logs.

`Client.fromCredentialFile(path)` checks the selected owner-only file and parent
before reading. Unix checks owner/mode and Windows checks owner/protected ACLs
using a bounded metadata-only PowerShell child, then checks the opened file's
identity/link count. Windows requires its standard PowerShell executable. The
parent directory must already be protected; the SDK never repairs permissions.
This retains the trusted local OS-owner boundary, not protection from malicious
code running as that same owner. The client never follows HTTP redirects and
accepts only the exact numeric-loopback origin stored in that file.

Use `start`, `inspect`, `events`, `decide`, `answer` and `control`. A decision is
durable state only; `control` with `action:"continue"` explicitly drives it.
Start includes a caller-scoped idempotency key. On lost response use that same
key/input; do not invent a new key as an automatic retry. Progress identities
are `(storeId,flowId,eventId,seq)` and replay is at least once. Deduplicate without
adding replayed usage. Timeouts/observer disconnects do not cancel service work.
`IntegrationError` contains only the fixed machine error and HTTP status.

The service rejects Origin/forwarded authority, wrong Host/port, duplicate
Authorization, ambiguous routes and over-limit requests. This Node SDK has no
browser token mode. Candidate `attach`/`detach` support is limited to explicit
guard2 Approval/Gate-only revisions as described below; all other profiles stay
unsupported. Neither action silently becomes cancel or implicit execution.
Graceful service stop uses
Ctrl-C (Windows also Ctrl-Break) and fences retained drivers; task join is not a
native close receipt. Unexpected process death is not claimed graceful cleanup.

For legitimate retained-history expiration, `events` throws `CursorExpiredError`
(a subclass of `IntegrationError`) with `.view: ExpiredPage`. Its `.detail` remains
the unchanged fixed machine error. The view contains the requested operation/
after, retainedFloor, explicit restart cursor and current replacement snapshot.
Present that snapshot and allow an explicit consumer choice before calling
`events(operationId, error.view.restart)`. The SDK never restarts or performs
another RPC by itself. Replace usage totals; do not add replayed totals.

Only the fixed409 `{v,kind,error,view}` expiration container is accepted. Unknown
or malformed nested fields, wrong operation/after/position, wrong status and an
oversized body refuse. The opaque cursor checksum is verified by the server on
explicit restart, not by a client lacking installation identity. The total1MiB
HTTP cap includes the wrapper; too-large snapshots retain output_too_large.

## Runnable approval and cancellation examples

These examples use only the public SDK and the supplied `examples/approval-code.json`:
one workflow approval, followed by Code returning `{approved:true,value:42}` or
`{approved:false,value:0}`. There are no Agents, models or Vault values. Use this
fixture for the waiting-only cancellation example; an arbitrary workflow may
have performed work before its approval.

Choose a new absolute demo directory outside a Git repository, under an existing
user-private parent. Provision its approval profile, then pair and serve it:

```text
acpflow-acp private-dir --path <new-demo-directory>
acpflow-acp private-dir --path <demo-directory>/workspace
acpflow-acp init --profile <demo-directory>/launch.json --db <demo-directory>/state.db --definition <absolute-sdk-directory>/examples/approval-code.json --workspace <demo-directory>/workspace --workflow sdk-approval-example --worker <absolute-code-worker> --interaction workflow_approval
acpflow-sidecar pair --db <demo-directory>/state.db --file <demo-directory>/client.json --origin http://127.0.0.1:43123 --workflow sdk-approval-example --revision <revision-returned-by-init>
acpflow-sidecar serve --db <demo-directory>/state.db --listen 127.0.0.1:43123 --worker <absolute-code-worker>
```

Build the SDK first, then run from this SDK directory in another terminal:

```text
node examples/approval.mjs <demo-directory>/client.json sdk-approval-example <revision> my-approval-001
node examples/cancel.mjs <demo-directory>/client.json sdk-approval-example <revision> my-cancel-001
```

The approval example displays the current untrusted business content. Type
`approve` or `reject`, then separately type `continue` to run Code. Type `leave`
or close stdin at either prompt to stop observing without a new decision or
Continue. A recorded decision alone does not run Code. To continue that original
recorded decision later, explicitly request it using the same key:

```text
node examples/approval.mjs <demo-directory>/client.json sdk-approval-example <revision> my-approval-001 continue
```

The server validates current owner/epoch and the recorded decision. No pending
request is not proof of success or continuation eligibility; this explicit
command stops on refusal and never attaches. A cancelled or completed same-key
operation is only displayed. The cancel example waits for the fixture's pending
approval, asks for `cancel`, rechecks it, and cancels before Code starts; `leave`
or EOF keeps waiting. This is business cancellation, not native detach/cleanup.

All examples require a caller-chosen, nonsecret, reusable key (1–128 printable
ASCII characters without spaces). Start input is always `{}`. After a lost
response, rerun with the same credential principal, workflow, revision, key and
input; a new key creates another operation. There is no automatic RPC retry,
new-key restart, decision, Continue, cancel or cursor restart. The interactive
examples check a30-second observation deadline between SDK requests; each request
also retains the SDK's own30-second timeout. An outstanding request can delay
exit; this is not a real-time guarantee. Timeout stops observation while the
service retains the operation. `run.mjs` remains the basic read-only-profile events demo;
use the two interactive examples above for this approval fixture. No recovery,
Agent, MCP, secret or full-profile support is implied by these examples.

## Candidate Approval-only recovery

This unreleased consumer is undergoing real HTTP/SDK/platform qualification.
It requires the explicit guard2 upgrade described in the Engine-root guide
`docs/integration-guard-upgrade.md`
and an immutable `approval_v1` workflow whose whole frozen family has only
Approval/Gate nodes, no Code/Agent/native work, secrets, loop region, permission
or generic-question grants. This is separate from ACP Runtime/native recovery.

Use `control` with explicit `action:"detach"` and the current `controllerEpoch`.
Success describes actual confirmed owner cleanup; a status row, terminal flow
or lost response alone does not prove it. Pending/unknown work returns a fixed
error. Inspection does not retry cleanup; a new explicit Detach can continue
the same retained attempt. No user cancellation is emitted by detach.

After known Detached, explicit `action:"attach"` compares the supplied previous
epoch and creates a new Controller epoch. The paired service keeps its existing
authenticated Caller; other operations are not rotated to a different session.
The acquired driver is paused. Decisions do not execute work; send an explicit
current-epoch Continue. Repeating a confirmed installed Attach with its old epoch
can conflict: inspect the current epoch rather than creating another start/CAS.
An unknown original acquisition can resume with that same old-epoch Attach.
No Native/Agent/Code profile or final M3 acceptance is implied by this candidate.
