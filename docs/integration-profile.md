# Protected local bootstrap and lifecycle controls

This is an experimental Rust foundation for integration transports, available
with `--features integration`. It does not yet expose an ACP/HTTP/MCP service.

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
existing integration DB uses no-create/read-write flags and verifies schema10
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

A Controller drives only once. Reusing it is refused, including after uncertain
or quarantined work; no recovery, duplicate prompt or allowance reset is implied.

`control.quarantine()` is an **owner transport-lifetime revocation primitive**.
It commits quiescing where possible and revokes callback authority even if the
DB is unavailable. It does not publish user cancellation, success, Detached,
cleanup proof, lock release or resumed authority. `stop_runtime_after_quarantine`
can request owned Runtime-pool shutdown; the owner must also stop its driver.
An OK return is not a native whole-tree/Code closure certificate. Unknown work
and its capacity remain reserved. Active detach/attach/recovery require the
separate platform-native gates before enabling those transport capabilities.

Observers run in the Engine's committed-event path: enqueue bounded messages
and do not synchronously reenter Store/control methods from an observer.

## Qualification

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
