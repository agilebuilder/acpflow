# Protected local bootstrap and lifecycle controls

This is an experimental Rust foundation for integration transports, available
with `--features integration`. It provides explicit limited ACP Runtime,
paired HTTP sidecar and MCP export entries. Deployment, protocol and native
scope restrictions remain specific to each entry and the MCP guide.

## Operator profile

`integration::profile::LaunchProfile` uses the existing native `PrivateFile`
implementation. The profile and its parent must be owner-only; symlink/reparse,
hard-link and repository namespaces are refused. `create_directory` creates
one new private directory and never repairs an existing user's permissions.
Keep profiles and the integration database in a dedicated owner directory,
separate from the Runtime workspace and source repository.

`provision(profile_path, database_path, registrations, optional_worker_path)`
accepts1–64 distinct workflow IDs with locally loaded definitions and explicit
workspaces. It registers immutable catalog revisions, creates a **disabled**
principal, writes/syncs the protected profile, then enables that principal.
An existing profile is never overwritten. Failure can leave disabled setup
metadata or a disabled protected file; it does not automatically delete or
repair it. Reconcile that owner setup or choose a fresh task directory.
This explicit local setup may create/enable schema10; it is not a wire method.

### Declared-question setup preview

`provision_interactive(profile, database, registrations, questions, worker)` is a
separate explicit owner action. The validated `QuestionPolicy` must refer to Agent
nodes in every supplied registration before a database/profile is created. It
selects schema11 and freezes an `interactive_v1` catalog revision with question
metadata; ordinary provision/approval/permission modes still select10 and omit
that field. Stop old drivers and reopen handles for an explicit format upgrade.

The CLI spelling is `init --interaction general_input --questions <operator-file>`
alongside the existing required profile/db/definition/workspace/workflow flags.
Both new flags must be selected together. The file is bounded to64KiB, parsed
with duplicate-key/schema/sensitive-declaration checks, then validated against
the loaded Agent definitions. Invalid declarations refuse before DB/profile
creation. CLI output remains only workflow/revision catalog entries, not policy
or credential data. Editing the original file does not change a frozen revision.

Setup does not run a prompt. The trusted Rust live controller now connects
[inner Runtime questions](integration-runtime-questions.md). Outer ACP admission
requires explicit native-form and namespace negotiation documented there;
non-negotiating clients still refuse before flow creation. The first-party browser
has scoped form qualification; active detach/Root-process recovery remains gated.
See [question storage](integration-question-storage.md) for the available trusted
Rust core and its separate authority requirements.

The profile stores version1, the selected canonical DB/installation, principal,
random256-bit credential, optional worker and selected workflow revisions.
There is no credential clock-expiry feature: it remains valid until explicit
principal revocation. The token is never a Vault unlock, a restored live grant,
a command argument, environment variable or ordinary prompt field. Debug/error
output omits its value. The file must not be checked into any repository.

`LaunchProfile::open` checks native file security and then verifies installation,
credential/verifier, revocation and catalog scope in an OS-read-only snapshot.
It neither migrates/enables a DB nor creates a session. `connect` rechecks those
facts and returns a server-created `(Integration, Caller)` session. Opening an
existing integration DB uses no-create/read-write flags and verifies schema10/11 without upgrading
on that same connection before returning; wrong/legacy DBs are not migrated.
Missing or unsafe profiles fail closed instead of prompting/unlocking Vault.

## Explicit cancellation versus lost transport

A `Controller` can create a sealed, clonable `control()` handle. Incoming JSON
never constructs this handle or a Caller. `control.cancel(&caller, &request)`
accepts only the strict v1 cancel command for its operation/current epoch and
same authenticated outer session. It writes durable user cancellation and,
while a driver is present, calls that exact Engine's cancellation path. Startup
registration is serialized with pre-drive cancellation so no prompt escapes
through a registration gap. Terminal cancellation receipts are idempotent and
cannot roll back success/failure; `controllerPhase` separately reports cleanup.

A one-shot Controller drives only once. Approval profiles may instead convert it
to a LiveController before driving, retaining the Engine through a yielded human
wait and continuing only explicitly. See [approval lifecycle](integration-approval.md).
Uncertain/quarantined work never gains recovery or a reset allowance this way.

`control.quarantine()` is an **owner transport-lifetime revocation primitive**.
It commits quiescing where possible and revokes callback authority even if the
DB is unavailable. It does not publish user cancellation, success, Detached,
cleanup proof, lock release or resumed authority. `stop_runtime_after_quarantine`
waits for already admitted blocking Code joins and requests owned Runtime-pool
shutdown concurrently; the owner must first stop its async driver. Code joins
remain owned if that wait is dropped or times out, and new blocking admission
is refused after the stop gate closes. ACP retains a strong Engine reference
before aborting its drivers, then bounds the combined stop wait to30 seconds.
If a previously bound Engine has already been lost, the stop call returns Busy;
an unavailable handle cannot certify that its blocking work finished. A
controller that never bound an Engine has no Engine tasks to join.
An OK return is not a native whole-tree/Code closure certificate or a successful
cleanup journal commit. Unknown work
and its capacity remain reserved. Active detach/attach/recovery require the
separate platform-native gates before enabling those transport capabilities.

Observers run in the Engine's committed-event path: enqueue bounded messages
and do not synchronously reenter Store/control methods from an observer.

## Qualification

### Experimental ACP Runtime

Trusted local setup is available through these non-RPC subcommands:

```text
acpflow-acp private-dir --path <new-absolute-private-directory>
acpflow-acp init --profile <protected-file> --db <database> --definition <operator-selected-definition> --workspace <workspace> --workflow <catalog-id> [--worker <code-worker>] [--interaction workflow_approval|tool_permission]
acpflow-acp pair --file <new-protected-pair-file> --origin http://127.0.0.1:<port>
```

Unknown/duplicate flags and preexisting files refuse. Init prints public catalog
metadata only. Pair writes a fresh256-bit code and origin plus createdAt/expiresAt
with exactly300000ms lifetime into a protected owner file; it never prints the
code. The consuming host enforces single use and both expiry and a monotonic
five-minute ceiling, then removes only that newly created pairing file.
Subcommands are trusted operator setup, never RPC methods or browser authority.

Build `cargo build --locked --features integration --bin acpflow-acp` and launch
`acpflow-acp serve --profile <protected-profile>`. Provision the owner-only
profile with `LaunchProfile::provision` before launch; its credential is never a
command-line/environment argument. Bootstrap errors are fixed classifications,
not paths, database details or credential values. Stdout contains only ACP
JSON-lines. The operator profile selects registered immutable workflows,
workspaces, Runtime commands and the Code worker. A client cannot override them.

Initialize negotiates ACP v1 and returns the allowlisted catalog under
`_meta["acpflow/integration"]`. Create a session with no MCP servers; client cwd
is ignored as authority and is never created. There are at most64 outer sessions
per connection and one active operation per session. The existing eight-active-
controller principal limit also applies across connections. This initial profile
supports registered workflows, explicitly negotiated approvals/once-only tool
permissions and declared native questions, without secrets, fan-out or loop
regions. Full-profile integration remains separate required work. Native form
support requires the explicit interactive negotiation above; load, active
attach/recovery and non-text prompt blocks remain unsupported.

Send one text block containing the strict invocation descriptor:

```json
{"v":1,"action":"start","workflow":"demo","revision":"<catalog revision>","input":{"value":10},"idempotencyKey":"one-invocation"}
```

The same caller/key/input reuses the persisted operation, without dispatching a
new turn. A different invocation while that session owns active/uncertain work
is refused. The same session can admit another workflow after proven terminal
driver closure. A prompt waits at most300s; expiration returns the authenticated
current snapshot and pending flag while its already-admitted driver continues
under the still-open connection. It does not cancel, attach or reset allowances.

Progress uses stable node-instance/attempt tool-call IDs and namespaced opaque
store/flow/event identities plus the durable sequence encoded as a decimal
string. Only node start/completion/failure/cancellation status is projected;
raw event payloads, content hashes, process observations and Runtime transcripts
are excluded. Retained-history replay/load is not yet enabled. A final message
contains an authenticated v1 operation snapshot with actual flow status,
separate controller phase, sealed public text/structured output, stop reason,
error class and actual-turn token totals. Unknown usage remains unknown; Code
and transport work do not become model turns. The final message is flushed
before completing its prompt. ACP end_turn alone never means business success.

An oversized final message returns output_too_large and an output-free snapshot;
the committed Engine result is retained. Standard session/cancel invokes the
sealed same-Engine durable cancel path. Stdio EOF and owner-task loss first
serialize admission shutdown with callback revocation, then stop owned work
best-effort. They do not emit CancelRequested or claim whole-tree cleanup,
Detached, release of uncertain capacity or recoverable authority. Full native
detach/recovery remains separately gated. Browser/HTTP observer loss will not
be substituted for this controller-bearing stdio lifetime.

### Bounded ACP carrier prerequisite

With the `integration` feature, `integration::wire::Wire::new` provides an SDK
`Channel`, an `EventSink` and the single-use IO owner. Run the SDK and IO owner
concurrently; `connect_to(...).await` drives the SDK until connection closure,
so awaiting it before starting IO would deadlock bootstrap.

The carrier admits at most32 pending request IDs. IDs remain pending until the
corresponding response is actually written and flushed. Duplicate in-flight IDs,
invalid/batched/truncated JSON and lines over1MiB close the connection. Unknown
notifications and unsolicited client responses are ignored; `session/cancel`
uses a typed synchronous owner-control callback without an SDK queue. Only SDK
responses are permitted on its output channel. Initial capabilities do not
include outbound host requests, permission callbacks or load/attach.

Safe projected `session/update` notifications use `EventSink`, with simultaneous
256-frame and1MiB aggregate budgets. A frame currently blocked in the writer
still consumes both budgets. Overflow closes the connection, rather than
silently dropping progress. A delivery receipt completes only after flush, so
the adapter can order the final snapshot before its prompt response. Writes
have a30s deadline. SDK error message/data/extension fields are replaced with a
fixed machine classification and a new correlation ID, without peer error text.

Every IO return, including EOF, requires the adapter to quarantine its owned
controllers. Dropping the running IO future also closes the event sink. Neither
action is durable user cancellation or evidence of native cleanup, and replay
must never create new authority before the separate recovery gates pass. This
carrier alone is not an executable ACP Runtime or a protocol-host acceptance.

Native profile security and running cancellation have scoped Windows local
tests. Other platforms, actual protocol-host e2e and active native recovery
are separate qualifications. Required CI explicitly runs these feature tests;
no test count or successful mock is substituted for an unsupported capability.

### Opt-in native permission carrier prerequisite

`Wire::with_permissions()` is the bounded native permission transport. The
normal `Wire::new()` remains response-only. The actual ACP serving entry uses
the opt-in carrier, but emits permission requests only for an explicitly
provisioned permission_v1 workflow with negotiated toolPermissions support.
Selecting a carrier alone grants no permission or Engine policy authority;
see [actual permission mapping](integration-permissions.md).

The pinned SDK may send only `session/request_permission` with one or two
nonempty, distinct option IDs of kind AllowOnce/RejectOnce. AllowAlways,
RejectAlways and unrelated filesystem/terminal/form methods are refused. Both
directions share the32 outstanding-request limit. Native permission request
bytes, including encoded framing, retain a separate aggregate1MiB charge until
a matching reply is accepted. This is additional to the unchanged event queue's
256-frame/1MiB budget; request body/frame limits and30s output flush deadlines
remain unchanged. Explicit session cancellation still bypasses the SDK queue.

Only one response for a currently outstanding outbound ID is routed into the
SDK. Unknown/duplicate replies are ignored. Selected options must be from that
request; invalid selections and peer errors become fixed machine errors with no
peer text/data. Valid results are rebuilt without peer metadata or extra fields.
The cancelled outcome remains cancellation, never approval. Carrier correlation
is not the durable interaction's authority: the controller must
bind principal/session/op/epoch/node/attempt/request/generation and recheck them
in the decision transaction, use fresh offered IDs and bound SDK publication
before sending. Timeout/drop may close this carrier; they never supply a grant,
implicit user cancellation or native cleanup proof.

The separate permission_v1 profile supplies the actual Engine mapping and
owned host UI; old read_only_v1/approval_v1 revisions still deny tool permissions.
The permissions-only path does not itself supply native questions or active
detach/recovery. See the separate question and replay guides for those APIs.

## Explicit Windows Plain-Agent ACP carrier

The additive `acpflow-acp serve --profile ABS_PROFILE --plain-agent-host ABS_HOST`
entry reads both owner-protected files before validating the existing database.
Each new Session uses the same frozen role/deployment configuration and its own
authenticated caller. No declaration, credential, command, environment or worker
can be supplied through ACP requests. Supplying a Code worker is refused.

This checkpoint is awaiting independent dynamic qualification. Its scope is one
non-secret Windows Plain Agent with optional gates/approval and declared human
questions, on an already provisioned schema11/guard2 installation. Native load,
cold recovery, Code, secret injection, fan-out and loops remain separate gates.
The old profile-only serving entry and profile-v1 bytes remain unchanged.

An interim human-wait turn keeps the real producer in custody. Answering a form
records its decision; only explicit Continue resumes work. Final output requires
both terminal business and authenticated native cleanup completion. Unknown
cleanup remains pending, including across read-only replays. Canonical delivery
stops before a withheld terminal source and resumes with the same original item
after confirmation; it never invents a replacement terminal event. EOF revokes
all incurred producers, joins cleanup within one shared window, and preserves
unconfirmed ownership. EOF does not request business cancellation.

## Explicit Linux Plain-Agent ACP carrier

The opt-in Linux entry requires an operator-provided protected declaration,
schema11/guard2 and a pre-delegated cgroup domain containing the engine process.
It never elevates privileges or changes host delegation/services/mounts. Runtime
deployment qualification is required before use. Provision existing protected
files with the trusted Rust `LinuxPlainLaunchProfile::create_declaration` and
`LinuxPlainLaunchProfile::provision` APIs, an empty question policy
(`{"v":1,"nodes":{}}`), one non-secret Plain Agent and optional Gate/Approval
nodes. The Windows provisioning command above does not provision this Linux host.

```text
acpflow-acp serve --profile ABS_PROFILE --plain-agent-host ABS_LINUX_DECLARATION
```

Initialize with `_meta["acpflow/integration"]` containing `v:1`,
`workflowApproval:true`, `explicitContinue:true` and `toolPermissions:true`.
Question interaction and native session load/recovery remain disabled; offering
question/form capabilities does not enable them. Code, secrets, workers,
fan-out, loop and unsupported native shapes are refused before durable Start.
The profile-only entry provides no native host privilege, and no wire message
can choose a declaration, Runtime command or workspace.

Create a real Conversation with `session/new`, then send a strict Start request
as the single text block of `session/prompt`. The operation and Conversation
binding are written atomically under the same actual authenticated Caller.
A real approval is exposed in the operation/current view. Submit the existing
`_acpflow/decision` envelope with the actual `sessionId`, request ID, generation
and epoch. This records a decision only. A separate `session/prompt` containing
the strict Continue request drives the original controller.

Final output and terminal canonical history wait for authentic native closure,
Detached and release of original custody. Current operation/workflow scope is
rechecked before replies and each post-wait publication. Notifications already
queued under valid authority can still arrive after a later revocation.
Same-key replay returns an authorized read-only view of the original operation;
it does not acquire a driver or rebind it to a newly created Conversation.

Transport EOF/revocation cleanup fences the original session, including an
uncertain Start that returned no driver. It does not create a user cancellation
or implicit Continue. If the shared thirty-second cleanup observation remains
uncertain, the same process stays in cleanup-only custody instead of returning
success or discarding its last keeper. Native load, detach/recovery, broader
native profiles and macOS remain separately gated. The paired Linux HTTP
entry below retains its own original authenticated session custody.


## Explicit Linux Plain-Agent paired HTTP carrier

The operator must first provision the same protected Linux declaration and
registered interactive catalog described above: schema11/guard2, one non-secret
Plain Agent with optional Gate/Approval, empty question policy, and a delegated
cgroup domain already containing the engine process. No privilege elevation or
host configuration change is performed. Qualify the Runtime deployment before
use. Startup fixes the matching registered native revisions; restart the service
to admit a newly registered revision. Current paired scopes remain live checks.

Choose a numeric loopback address/port, then use the existing protected pairing:

```text
acpflow-sidecar pair --db ABS_DATABASE --file ABS_CREDENTIAL --origin http://127.0.0.1:PORT --workflow WORKFLOW --revision REVISION
acpflow-sidecar serve --db ABS_DATABASE --listen 127.0.0.1:PORT --plain-agent-host ABS_LINUX_DECLARATION
```

The trusted Rust equivalent is
`sidecar::serve_with_plain_host(database, bound_loopback_listener, declaration)`.
The declaration is operator-only, never a request/header/credential option.
Native host selection cannot be combined with `--worker`. The original service
entry does not acquire native execution privileges by opening the same database.

The paired credential supplies the HTTP identity; a provisioning profile's
credential is not substituted for it. Use the existing Rust/TypeScript client
and protected credential-file format. The same authenticated caller and original
execution remain retained across202, a lost response body and new TCP connections.
Reuse the SAME Start key, workflow, revision and input after a lost response to
observe the original operation. No replay starts another producer or silently
attaches/reconstructs an owner.

Observe `/v1/operations/OPERATION` and its `/events` page. A real approval is
submitted to `/decisions` with its current request ID, generation and controller
epoch. That records a decision only. Only a separate `/continue` command resumes
the retained original controller; observation and decisions never drive work.
Ordinary HTTP does not create an ACP Conversation or its Conversation-only
continuation-history event.

Business terminal status can precede native retirement. During that interval
the server preserves real status/controller phase, keeps final output null and
holds terminal event progress behind the original native-release barrier.
Successful final output requires authentic closure, Detached and released
custody, not status alone. Current authorization is checked again after waits;
event-page and expired-cursor snapshots obey the same publication restrictions.
The example waiting helper uses the existing phase/output fields and deadline,
without a new automatic-wait/retry API.

An individual observer/TCP EOF does not end an accepted execution. Principal
revocation and service shutdown close admissions and fence all original incurred
custody, including an uncertain Start with no returned driver. Cleanup fairly
joins native and legacy duties under one shared observation window. Unknown
cleanup leaves the SAME process in cleanup-only custody; it cannot fabricate
success, request business cancellation or discard its last keeper.

Native Attach/Detach, questions, secrets, Code/workers, fan-out/loop and broader
native profiles remain outside this entry. Its finite ordinary Rust HTTP evidence
does not qualify other platforms, Runtime providers or every SDK lifecycle.
