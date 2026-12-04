# Integration v1 implementation status

Build with `--features integration` to use the shared request boundary:

```rust
use acpflow::integration::request::Request;

let bytes = br#"{"v":1,"action":"cancel","operationId":"op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","controllerEpoch":1}"#;
let request = Request::parse(bytes)?;
# Ok::<(), acpflow::integration::request::RequestError>(())
```

`Request::parse` checks the original byte length before JSON parsing. Transports
must use it on their bounded body; generic serde deserialization additionally
validates semantic/encoded bounds but cannot measure discarded whitespace.
Only immutable borrowed commands escape a validated request. Local callers can
use `Request::try_from(Command)` for the same semantic checks. Raw `Command`
construction/deserialization is not admission or caller authentication.

The [request schema](integration-request.schema.json) describes structural
shapes. Runtime validation also enforces UTF-8 byte limits: body1MiB,
comment4KiB, question data4KiB, each question string1024bytes. Unknown top-level
fields and duplicate command fields are rejected. Comment/data omission differs
from explicit null. Question answers never grant native tool permissions.
Question data must additionally match the retained question schema when that
interaction facade is enabled; this parser cannot validate an absent interaction.

Errors and Debug output omit business data. All transports must continue to
avoid logging request bodies, serde raw errors or plaintext credentials.

## Explicit storage setup

A default `Store::open` still creates/upgrades legacy databases only to schema9.
With `integration` enabled, a trusted local operator can explicitly call
`store.enable_integration()?` to add schema10 metadata transactionally. Repeating
setup preserves the installation ID. Read-only setup is refused, and merely
opening or inspecting schema9 never enables integration. Existing frozen data,
events and envelopes are not rewritten. A default-feature binary refuses10.

## Caller-scoped admission

The `integration::facade::Integration` local owner API registers an immutable
workflow revision and canonical workspace, provisions a random principal
credential and allowlisted revisions, then authenticates that protected local
credential into a sealed `Caller`. No incoming JSON field constructs a Caller.
Credential Debug omits its value; persist it only in a protected owner file,
never argv/env, URLs or logs. Transport profile ACL/pairing is a separate rollout
gate; these APIs alone do not expose a server.

`start(&caller, &request)` validates the catalog and input before admission.
The caller/key mapping, frozen flow, controller metadata and control event commit
in one transaction. Identical caller/key/payload reuses the prior operation
without returning a second controller. Changed payload conflicts. A different
principal has an independent key namespace. Private fingerprints never appear
in events/responses; binding events carry server-created opaque IDs/revision.

A fresh start returns an OS-lock-owning `Controller`. `open_store` is a trusted
Rust embedder API for its scoped Store; ordinary unguarded drive/decide/cancel
on a managed flow is refused. SQLite triggers invoke a non-deterministic,
connection-private authority check using current installation/principal/session,
scope, epoch and phase. This also refuses old cached connections that lack the
function. Same-OS owners or Rust code able to patch DBs/functions are outside
the custody boundary, as with the existing trusted Engine API.

The initial catalog admits only no-Vault-secret, protocol-read-only workflows;
explicit auto approval, fan-out and loop regions remain unavailable. Business
approval uses a separate explicitly selected profile described below. This policy does not OS-sandbox
installed Runtime-native tools. Code retains its existing sandbox contract.

`Controller::drive(observer, optional_worker_path).await` owns the actual Engine
and awaits its shutdown. Only a terminal outcome with balanced persisted
process spawn/exit evidence closes that controller and releases its capacity.
It returns the actual Engine outcome, including a genuine failed outcome.
The initial limit is8 active/fenced/quiescing controllers per principal; a
completed, proven-closed controller stops consuming that limit. Same-key replay
consumes no additional slot. Dropping a live handle revokes writes but does not
pretend cleanup, detach, recovered allowance or reusable capacity.

Normal terminal shutdown is supported; active detach, reattach, crash recovery,
secret injection and new platform-native guarantees remain disabled pending
phase3.2 evidence. Missing closure stays busy/quarantined. An experimental ACP
adapter now serves the limited profile described below; sidecar, SDK and MCP
transports remain later checkpoints. Default-feature databases and legacy frozen
history remain unchanged; schema10 setup is explicit.

See [protected bootstrap and lifecycle controls](integration-profile.md) for
owner-only launch profiles, explicit cancellation and quarantine boundaries.

The optional `acpflow-acp` binary connects protected profiles to actual Engine
execution, bounded ACP v1 IO, safe node-status progress and sealed final public
output with actual-turn usage. Standard-only noninteractive clients can use it.
This does not certify complete replay/load, native forms/questions or
active native recovery. A reused caller key with changed input returns the fixed
idempotency_conflict classification; invalid schema input returns invalid_params
before admission. Neither error exposes the original input. The operator CLI
provides private-dir/init for protected local setup and pair for one-use
origin-scoped owner-file pairing; see the profile guide.

The [workflow-approval lifecycle](integration-approval.md) adds a separate
approval_v1 catalog profile and guarded durable decision receipts. An explicitly
negotiated ACP channel and the owned host support retained live waits and a
separate continue command. Standard-only clients are refused before admission.
The separately provisioned [once-only permission profile](integration-permissions.md)
adds guarded native tool permissions; generic questions, active detach/recovery
and durable load remain unavailable. Existing read_only_v1 revisions and default Engine behavior
are preserved.

The [safe event-page guide](integration-replay.md) documents the authenticated
read-only events API, frozen projection1 marker and bounded native ACP extension.
It does not enable complete session/load conversation replay or native recovery.

[Declared question validation](integration-question-validation.md) is the pure
library prerequisite. [Private commitments](integration-question-records.md) and
[guarded persistence/slots](integration-question-storage.md) add explicit schema11
operator setup without reinterpreting old history.

[Runtime questions](integration-runtime-questions.md) documents actual inner
suspension/re-presentation, trusted shared answers and the explicitly negotiated
outer native form/answer route. The first-party local browser host has scoped
question/permission/approval and authority qualification. Complete native conversation/load is described in the replay guide. Full
profiles and active Root recovery remain separate required gates.


## Trusted conversation-origin foundation

The Rust `conversation::Conversation` is a sealed caller-bound view handle.
`new_conversation` references the already authenticated session;
`load_conversation` authenticates an original session's owner using the current
new Caller, without replacing Caller.session or creating old control.
`origin_operations` lists only that original session's authorized operation
views in immutable admission order. Cross-principal/installation/handle reuse
and revoked caller/scope refuse. These calls write no session, flow, event or
usage and expose no submitted answer, key or private binding fingerprint.

The trusted Rust foundation also supports `start_in_conversation`, ordered
`conversation_operations` and versioned `conversation_history`, with atomic
single-active admission, metadata-only association and deterministic retention.
See the [canonical history API and limits](integration-replay.md#trusted-rust-conversation-foundation).
The opaque display ID is not a credential or a native responder. Native
session/load now streams complete retained safe history to a fresh read-only
observer; controller recovery still needs its separate platform-evidence gate.
