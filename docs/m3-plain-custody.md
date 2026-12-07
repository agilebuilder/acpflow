# Plain Agent custody metadata

The `agent_process::plain_model` API describes value-free Windows Job and Linux
cgroup deployment metadata. This is a metadata preview: it does not enable
plain Agent dispatch, allocate native resources, authorize a prompt, or enable
controller recovery. Existing Agent and secret execution paths are unchanged.

Use `Descriptor::parse` for untrusted metadata bytes. It enforces the 1 MiB
limit, rejects duplicate or unknown keys and floating-point numbers, and checks
closed markers, digest formats, deployment references and backend consistency.
An asset contains only its absolute path, SHA-256 and byte length (1 byte through
1 GiB). It contains no environment values, credentials or Vault references.

`Deployment::validate_local` additionally rejects an executor for another host
platform. Neither shape validation nor local validation opens an asset or proves
that its bytes, native identity or lifetime are trustworthy. Those checks belong
to the qualified native executor before execution is enabled.

## Fingerprints

The model implements the deployment, runtime, scope, node-descriptor and exact
definition-snapshot domains. Each fingerprint is lowercase SHA-256 over the
ASCII domain, one zero byte, and canonical compact UTF-8 JSON. Object keys are
sorted; array order and Unicode spelling are preserved. A definition fingerprint
includes the exact snapshot string, so changing its whitespace changes the hash.
Inherited authentication and environment values are never inputs.

For example:

```rust
use acpflow::{agent_process::plain_model, definition::Runtime};

let runtime = Runtime {
    command: "demo".into(),
    args: vec![],
    idle_ttl: "5m".into(),
    secret_env_allowlist: vec![],
};
assert_eq!(
    plain_model::runtime_fingerprint(&runtime).unwrap(),
    "4d799a99296a5cff53923c1379f5df51ac016d063f210e46c4964cbf94a15136"
);
```

A fingerprint is an identity commitment, not a launch permit or cleanup receipt.
The dynamic request/origin protocol and actual native execution still require
their own implementation and qualification. Frozen catalog preview is described
below. macOS uses a
separate deployment and authentication contract; neither backend above admits it.

## Frozen catalog preview

With the `integration` feature, an operator may install a `PlainAgentSelection`
on an explicitly upgraded guard2 `Integration`. Its role keys must be declared
plain Agent IDs; secret, missing or non-Agent roles are refused. Registration
freezes the complete deployment profiles and hashes after the execution policy
and canonical workspace have been resolved. The selection is a trusted Rust
setup capability, never a Start request parameter or a credential.

The optional `FrozenDefinition.plain_agent_custody` field is omitted for legacy
snapshots. Explicit null, duplicate metadata, oversized raw JSON and inconsistent
runtime/deployment/scope bindings are refused. Reading a valid frozen scope does
not reopen its workspace or assets; this preserves inspection when those external
resources have been removed. It does not prove native cleanup or asset validity.

**Marked execution remains disabled.** A marked catalog can be registered and
inspected, but a fresh Start is refused before allocating an operation or flow.
The core Engine also refuses a marked flow before business execution, including
derived entry paths. It cannot fall back to the ordinary host pool. Unmarked
workflows keep their existing execution and serialization behavior.

## Plain wire metadata preview

`agent_process::plain_protocol` exposes separate closed origin, Ready and authorization codecs for the approved Windows/Linux plain protocols. They enforce bounded integer JSON, metadata limits, namespace and platform consistency, exact request and Close fingerprints. Parsing, hashing and framing establish metadata integrity only. They neither authenticate native objects nor create a launch permit. The Engine and integration dispatch guards remain closed until actual native custody and durable send/recovery gates are independently qualified. Old secret authorization and Mac codecs are unchanged.

## Durable purpose preview

Native Origin and launch records now recognize an optional presence-only plain purpose binding. Old unmarked encodings omit it. Both copies, nonce and physical node/attempt must agree; explicit null is invalid. Windows history recognizes consistent Pending, tagged Owned and Closed records through its separate typed staging path. Linux recognizes Pending only. Original Secret entry points still refuse purpose-bearing input. Parsing or reading a record creates no native proof, launch token or authorization.

## Purpose-separated stored Ready

The durable Ready representation now distinguishes an unchanged legacy object from the closed `{plain_v1: PlainReady}` branch. Legacy consumers use explicit fallible extraction; a plain value is an error, never an absent Pending identity. Close hashes use the appropriate inner object, preserving old legacy hashes and excluding the new stored wrapper for plain identities. Windows has a separate helper ownership/retirement staging path described below. Plain authorization and send permits remain unavailable; other platforms still require their separate native implementation and qualification.

## Database-bound request preview

With `integration`, the trusted Rust host may call
`Integration::plain_request_metadata(caller, operation_id, physical_node_id, nonce)`.
It returns `PlainRequestMetadata` with a role and readonly wire metadata. In one
consistent database snapshot it checks the actual caller/session and scoped
operation, active initial controller epoch, running physical node and attempt,
authenticated birth association, complete stored event chain, frozen deployment
and scope, and the exact raw definition-snapshot commitment. The resulting
request digest is rebuilt from those actual records, without reading inherited
environment/authentication values or opening deployment assets. Duplicate flow
creation preserves the original frozen plain map and stored snapshot bytes.

This is a Rust-only inspection API with no transport endpoint. It creates no
native identity, Started receipt, Accepted object, spawn or send permission.
The initial-epoch limitation is deliberate until authenticated attach history is
implemented. Public marked Start and core dispatch remain refused. Reading valid
metadata does not qualify a helper, native cleanup, family recovery or macOS.
## Windows pre-spawn staging

With `integration` on Windows, `agent_process::plain_custody::PlainPrepared`
prepares an actual private controller endpoint and continuously held empty
lifetime credential from checked request metadata. It does not open a Runtime,
start a helper, read authentication or pin a launcher asset. Actual asset
pinning is performed by the separate helper owner below before helper spawn.

A trusted Rust host with the real connection-private driver Authority may call
`Integration::commit_plain_prepared`. This is a staging API, not a runnable
workflow example or a transport request. Under the current callback gate and
an immediate transaction it rechecks the actual installation, principal,
creation/current session, scope, operation, initial epoch, driver lock,
Running node/attempt, exact frozen raw snapshot and complete request hashes.
Only a fresh known-success Started commit returns `PlainStartedCommitted`.
Duplicates, failed writes and uncertain observations cannot reconstruct it.
Retain the Prepared resources; the receipt alone is neither native Accepted nor
a send permission and has no
serialization or cloning interface. The matching prepared resources and current
driver are required by the separate helper owner below.

Plain Pending history is verified separately from current authorization. It
remains readable after principal/session revocation, quiescing or cancellation;
revoking permission does not erase an incurred responsibility. Dropping Prepared
or observing Ready absence does not close the record. Windows Owned/Closed
writes use the sealed native proof path below. The trusted owner provides the
separate fresh Authorized/send staging methods below; durable Revoke remains
refused for Windows. Public marked Start/dispatch, Detached and attach stay
closed. Linux resource preparation, macOS authentication, real helper/native
retirement and whole-family recovery require their separate actual evidence.

## Windows helper ownership and retirement staging

This Rust-only lifecycle covers helper ownership and retirement. It does not
enable public marked-workflow execution or a completed recovery backend.
`PlainOwner::adopt` consumes the matching Prepared and fresh Started receipt.
The owner retains the actual endpoint, credential and callback scope independently
of the old Secret Context. Before `start`, it checks the actual current driver,
operation lock, scoped database identity and original frozen deployment. The
explicit `.exe` is hashed through its opened handle and kept pinned with its
non-reparse ancestor handles through creation. Aliases, mismatches and replaced
assets refuse creation; no shell or PATH lookup chooses the launcher.

The distinct `--plain` helper mode runs inside its kill-on-close Job, exchanges
closed Prepare/PlainReady frames and is authenticated by kernel peer, birth,
credential, purpose and Job membership/limits. Only that path creates sealed
`PlainAccepted`; `record_owned` persists custody without granting execution.
An unauthorised owner cannot launch a Runtime. The distinct plain payload is
accepted only through the owner's fresh authorization and final send gates.
Original secret helpers and transports keep their separate protocol and types.

Ready acceptance retains a non-inheritable handle to the original authenticated
Job. `retire` seals callbacks and fences the driver, terminates that exact Job,
and requires its ActiveProcesses count to reach zero, the owned helper to exit,
exclusive empty-credential vacancy and callback
drain before writing Closed. Its proof stays held across the exact cleanup
transaction and uncertain-outcome readback. Callback drain and subsequent
asynchronous helper/tree polling each have a30-second bound; a timeout retains
the owner and outstanding responsibility. No resource mutex is held while
polling sleeps. Dropping the caller
handle does not publish Closed: a process-private registry retains incurred
resources until confirmed retirement. No registry/cache/child-join observation
can substitute for the native proof. Actual business callbacks, ACP transport,
Linux/Mac, family cleanup, active attach and cold/double-death recovery remain
separate implementation and qualification gates.

## Windows one-use Runtime staging

After recording actual Owned, a trusted Rust host can call
`PlainOwner::authorize` with the same current integration caller. It rechecks
the live native helper and the actual operation lock, authority, frozen request,
node/attempt and exact Ready under the callback gate and an immediate write
transaction. Only a fresh known-success Authorize commit returns a sealed
`PlainLaunchPermit`. A failed/uncertain attempt is consumed; neither duplicate
calls nor historical readback recreate permission.

`PlainOwner::send` consumes that owner's permit and rechecks current authority
and state under a final immediate transaction. The short callback Scope mark
performs no I/O. Only a known successful final commit precedes the private
authorization frame. Failed or partial sends remain consumed and retained for
explicit retirement; a caller cannot replace the frozen request payload.

The helper validates the closed plain frame against its authenticated Prepare,
then creates the frozen Runtime command/args/workspace in the original Job.
Authentication is inherited through the existing environment; no Vault grant,
secret value injection or environment clearing is used. Private control EOF,
error or unsolicited bytes explicitly terminate the original Job. Natural
Runtime exit keeps the helper, credential and Job alive until actual retirement.
Current staging uses null stdio and is not an ACP/Engine execution endpoint.
Owned asynchronous transport, callbacks, driver integration and all previously
listed family/recovery/platform gates remain mandatory before marked execution.

## Overlapped parent stdio staging

`plain_custody::PlainIo::prepare` creates a one-shot local stdio pair inside an
IO-enabled Tokio runtime. The parent uses overlapped named-pipe handles; the
child receives synchronous stdin/read and stdout/write files suitable for
`Stdio::from`. `take_child_stdio` and `take_parent_streams` each transfer their
pair once. Names stay private; endpoints are owner-only, local, first-instance
byte pipes. Setup starts no helper, background reader or process.

Keep the `PlainIo` owner alive until all stream producers are stopped and joined.
Its clonable `PlainIoRevoker` retains the same objects and explicitly disconnects
both channels, including pending writes, then wakes pending readers/writers.
Revocation is terminal: endpoints cannot be taken or reused afterward. Drop
requests cancellation and never proves a native Closed or callback drain.
Successful writes/flush mean local acceptance, not peer acknowledgment;
`shutdown` explicitly revokes that direction. This is an IO capability only,
with no environment/authentication read or workflow execution authority.

It is not wired into public marked execution or the ACP driver yet. Integrating
these streams with Runtime custody, retained supervisor ownership and business
callbacks requires complete execution evidence. All family/recovery/platform
gates remain separate.

## Retained transport staging

Windows trusted-Rust start_with_io retains an explicitly prepared PlainIo in
the same owner that claims and spawns the helper. Legacy start keeps null
stdio; it cannot consume another call's reserved IO. take_transport requires
fresh caller/controller/operation authority and successful known complete
sending, and hands out each direction once. The private wrappers retain Scope
leases until their inner endpoints are destroyed.

Retirement seals/fences and revokes same-object IO/control/native custody
before draining. A live wrapper prevents Closed, even after cancellation or
shutdown; errors retain ownership. The separate plain helper redirects its own
CRT stdin/stdout descriptors to NUL after Runtime inheritance, synchronizes
Win32 standard handles, and terminates its original Job on failure. Credential
stderr and control/Job custody remain held on natural Runtime exit.

These transport APIs are not actual ACP session/Engine admission or recovery
enablement. Their finite source/native qualification and final consumer
integration are separate gates; no public marked route is opened here.

## Local-origin and operation-wide retirement

Trusted Rust stop_origin seals only this origin's admission and revokes its
retained IO/control/native tree. It is not a drain or Closed receipt.
retire_origin shares the actual bounded native/drain/vacancy algorithm but
preserves shared controller live state, operation lock/epoch and sibling
authority. An active Close requires current guard, identical Context authority,
actual operation lock and exact immutable typed proof; an idempotent Close
must match its original event content. Failed writes retain the owner/proof.

The existing retire staging entry additionally fences the whole operation.
Actual service driver detach/global revocation must explicitly quarantine and
enumerate the entire retained family, including owners already closed locally;
calling a closed owner's idempotent retire is not an operation Fence. The
already-fenced Close path retains the original quiescing-only finite cleanup.
No local retirement publishes Detached or releases operation pins.

Before waiting for callback/producer drain, actual stop is attempted even when
an ordinary guard/Fence persistence error occurs. Missing durable authority or
native proof still forbids Closed. Actual ACP/Engine admission remains gated.

## Known-owner ACP connection

Trusted Rust Integration.connect_plain_agent accepts a real Arc<PlainOwner>
adopted from a known Started receipt, actual Caller, EventSink and shared slot
semaphore. It derives the frozen configuration, registers a separate retained
PlainContext before its first await, performs native start/own/authorize/send,
and connects the official ACP client through the leased overlapped endpoints.
Callback Scope and the integration filesystem write fence exist before any
initialize callback. Question advertisement uses actual declared authority.

Plain SessionReady carries the actual nonce, tagged Ready and matching
purpose/descriptor/snapshot/birth/physical attempt; a legacy missing nonce is
refused. Current controller epoch/guard are checked on writes; replay uses the
historical event-prefix record, preserving history after retirement. Unqualified
role transfer is refused rather than accepted by equal Runtime names.

Session.close requests actual stop and joins the retained protocol worker, but
is not a native Closed receipt. Integration.retire_plain_agent_connections is
the result-bearing same-controller cleanup, including failed initialization,
dropped readiness futures, never-pooled contexts and early adopted owners. It
does not quarantine an operation by itself. Caller cancellation/timeouts retain
worker handles and proof; no failed supervisor is bypassed by direct retirement.
Process-exit diagnostics follow actual typed closure only.

This is a known-adopted-owner ACP interface, not public marked Engine admission.
Upstream unknown Started ownership, actual Pool/Engine integration and the full
platform/family/recovery gates remain required.
