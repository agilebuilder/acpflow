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

Default transport configuration admits only no-Vault-secret, protocol-read-only workflows;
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
complete secret profiles and new platform-native guarantees remain disabled pending
phase3.2 evidence. Trusted Rust owners have a separate explicit
[Windows secret-only configuration](integration-secret-native.md); it does not
unlock the CLI, sidecar, MCP or ACP adapter. Explicit narrow Linux Plain-Agent
ACP, MCP and paired HTTP entries are documented in the profile/MCP guides;
their opt-in deployment does not enable broader native profiles or recovery.
Default-feature databases and legacy frozen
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
require their separate profiles/gates. Declared questions use the explicit
schema11 interactive profile; read-only native load is available as described
below and does not acquire a controller. Existing read_only_v1 revisions and default Engine behavior
are preserved.

The [safe event-page guide](integration-replay.md) documents the authenticated
read-only events API, frozen projection1 marker and bounded native ACP extension.
Native session/load now streams the complete retained canonical history; this
does not enable active controller recovery.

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

## Trusted Rust embedding example

[`examples/integration_embed.rs`](../examples/integration_embed.rs) is an actual
local Rust consumer of the public facade. It creates a fresh example directory,
registers an approval→Code workflow, provisions a scoped caller in memory, waits
at a real Engine approval node, records the supplied decision, explicitly
continues, and reads the committed public output and actual-turn usage. A repeated
start with the same key returns the original operation without another driver.
It does not invoke a model, so Agent turns are0; Code/host work is not model usage.

Build from this crate directory:

```sh
cargo build --locked --features integration --bin acpflow-code-worker --example integration_embed
```

On Unix, use a new child inside a private parent directory:

```sh
parent=$(mktemp -d)
cargo run --locked --features integration --example integration_embed -- "$parent/approved" "$PWD/target/debug/acpflow-code-worker" approve
cargo run --locked --features integration --example integration_embed -- "$parent/rejected" "$PWD/target/debug/acpflow-code-worker" reject
```

On Windows PowerShell, select a new directory beneath your private user temp:

```powershell
$worker = (Resolve-Path .\target\debug\acpflow-code-worker.exe).Path
$approved = Join-Path $env:TEMP ("acpflow-embed-" + [guid]::NewGuid().ToString('N'))
cargo run --locked --features integration --example integration_embed -- $approved $worker approve
```

Use your configured target directory instead of `target` if you set
`CARGO_TARGET_DIR`. The executable accepts exactly three arguments:
`NEW_DIRECTORY CODE_WORKER approve|reject`. It refuses an existing directory;
it never replaces a database or deletes the example directory. Each success
prints one JSON object containing a public snapshot and observed lifecycle flags.
Approval yields `{approved:true,value:42}`; rejection yields
`{approved:false,value:0}`. Both are legitimate successful workflow terminals:
the business rejection takes its defined rejection edge, not Engine failure.

The decision commits `HumanInput` and logical status `running`; the retained
driver still needs explicit continuation. Do not interpret `running` alone as
proof that Code has executed. Credentials remain in process memory and are never
printed, placed in arguments/environment, or saved for automatic restart. The
directory retains the example definition/database for inspection. After exit
this sample offers no credential recovery or active reattachment.

This is trusted local operator setup, not an unauthenticated service API. Full
profiles, platform-native detach/recovery, the TS client, paired sidecar and MCP
remain separate requirements. The crate's default-feature executable refuses
this explicit integration database; use a compatible integration build to inspect
it. No registry publication or network service is created by running the example.

Trusted Rust owners can explicitly configure the limited existing Windows
secret-Agent backend; see [native secret ownership](integration-secret-native.md).
This does not enable Agent profiles in transport adapters or claim complete
native recovery, Detached or epoch attach.


## Trusted-local Linux managed family

The selected Linux family shape is Plain fan-out → Secret Agent → Code, with
an empty question policy, schema11/guard2 and the operator-selected delegated
cgroup backend. Configure metadata with `with_same_process_family_setup` and
execution separately with `with_same_process_family_host`; setup never unlocks a
Vault or creates execution authority. The operator supplies the matching unlocked
Vault and current launcher/worker assets. Existing Windows selections are distinct.

Keep the configured `Integration` in `Arc<Mutex<Integration>>` and the actual
authenticated `Caller` in `Arc<Caller>`. Create
`plain_local::LinuxFamilySession::new(api, caller)` before Start. `session.start`
returns existing `LinuxPlainStart::Accepted` with an opaque controller, or
`Replay` with metadata only. Call the controller's explicit `drive_initial`;
inspect sealed results through `session.snapshot`. A replay never creates another
driver or adds model usage.

Always await `session.close`, including when Start returns an error before a
controller is returned. It finishes only obligations already incurred by that
same original session; cleanup remains available after revocation and does not
restore business authority. A failed close retains custody: keep the containing
runtime alive and report the failure. Drop only fences outstanding work; it is
not native retirement or Detached proof. Do not infer cleanup from database
terminal rows or substitute a newly opened Integration for the original session.

This is an in-process Rust entry. Raw `Integration::start` still refuses new
Linux families without an owning retainer; narrow Plain HTTP/ACP/MCP paths keep
their existing shape restrictions. This does not enable a new wire family mode,
Linux loop admission or Mac native support. Mac native lifecycle and the loop
negative-tail qualification remain deferred to M3b, without a passing claim.


The Linux mixed-family native evidence covers an optimized build with
`CARGO_PROFILE_RELEASE_OPT_LEVEL=3`, `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true`,
`CARGO_PROFILE_RELEASE_PANIC=unwind` and `CARGO_PROFILE_RELEASE_DEBUG=0`.
Use these settings for the application and matching helper builds with
`cargo build --release`. An unoptimized qualification timed out; its cause is
unresolved and this evidence does not qualify debug native execution. Portable
compilation/tests do not extend that native qualification.

Cancellation can retire the original response before final usage arrives. Keep
missing usage explicitly unknown; it is neither zero token consumption nor zero
cost. The public cancellation receipt does not promise a private test-peer ACK.
Still await the original managed cleanup; cancellation or terminal database rows
alone do not establish native retirement.
