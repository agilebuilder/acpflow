# Safe event projection pages

With the optional integration feature, `Integration::events(caller, operation,
after, limit)` returns a read-only projection page. It does not drive, decide,
attach, create a model turn or acknowledge an outbox delivery. Its current
snapshot/usage is a replacement authority, never an amount to add per page.

## Source and version

Every newly created operation atomically records IntegrationProjectionFrozen
version1 after its unchanged IntegrationOperationBound event. Only opaque IDs
and the projection version are in that machine event. It does not copy execution
history or change legacy flow creation. Existing catalog/frozen/event bytes are
not rewritten. Old operations without that marker or with unsupported/ambiguous
markers report history_unavailable; a new reader never silently reinterprets
their previous live-only history. Existing inspect/idempotent-start remains.

Projection1 derives node start/complete/failure/cancellation progress directly
from the authenticated Engine source. Live ACP and pages share that projection;
audit-only rows cannot become apparent node completion. Fields are storeId,
flowId,eventId,seq (decimal string),nodeId,attempt and status. Stable identity is
(storeId,flowId,eventId,seq). NodeStart maps to in_progress, NodeComplete to
completed, NodeFailed/NodeCancelled to failed as in native ACP tool statuses;
the actual flow/stop outcome remains separately authoritative in the snapshot.
No raw event objects, hashes, messages, comments, transcripts, argv/env, native
process observations or secret metadata are copied. Parent and authenticated
child source ordering use the underlying sequence; full-profile integration
qualification remains separate.

## Cursor and page semantics

Each page has v1, projectionVersion1, items, cursor, caughtUp and current snapshot.
The item limit is1..128; serialized page including newline is at most1MiB, or it
fails output_too_large without modifying the committed output/status. A page
cursor advances over unprojected control events too, so an empty caught-up page
is valid. A caught-up snapshot does not imply that a running workflow finished.
Reads are at least once: repeat a cursor safely and deduplicate by stable identity.

The opaque cursor is bound to installation, authenticated principal, operation
and actual source position. It is not a bearer credential/MAC. Its v1 checksum
is SHA256 of canonical JSON tuple
`["projection:1", installation, principal, operation, sequence]`; encoding is
`rp1_<lowercase hex checksum>_<decimal sequence>`. Validation still authenticates
caller/scope, checks the complete source/marker and actual position membership.
Editing a position, using another operation/principal or forging an unrelated
source position cannot authorize another resource. Same-principal authenticated
observer sessions may reuse the cursor without acquiring a controller.
Malformed/foreign/non-source positions refuse; a valid bound cursor ahead of its
source returns cursor_ahead. No client string is interpolated into SQL.

## Native ACP read extension

Initialize advertises eventReplay/projectionVersion in namespaced metadata.
After session/new, `_acpflow/events` accepts strict parameters:

```json
{"v":1,"sessionId":"<authenticated outer session>","operationId":"<owned operation>","after":null,"limit":128}
```

Supply the returned cursor as after for the next page. Unknown fields or invalid
sizes refuse. Typed errors are fixed classifications with no raw source/parser
text. This read extension does not advertise loadSession or restore control.

## Remaining boundaries

Progress pages alone are not complete ACP conversation/load or a history UI.
The source log remains append-only; no Engine evidence is physically pruned.
Unmarked ordinary operations keep the original unpruned progress behavior.
Newly conversation-bound operations use the logical window described below.
Damaged/deleted source is not called valid retention or replaced with an
unproven snapshot. Native load is described below. Owned-browser acceptance and active
detach/recovery retain their separate gates.

## Trusted Rust conversation foundation

`new_conversation` mints a non-serializable, current-caller-bound view handle.
`load_conversation` authorizes a fresh caller against the original principal
and every member's frozen scope. Neither restores the old Caller, controller,
permission callbacks or drive capability. `origin_operations` retains its
original-session-only meaning; `conversation_operations` includes later members.

Use `start_in_conversation` for new operations with full canonical history.
Admission atomically freezes identity-only membership and enforces a single
active/fenced/quiescing operation per conversation. Matching principal/key
retries return the original read-only receipt before occupancy checks, even
across caller sessions or conversations; they do not create membership or turns.
Ordinary `start` and existing histories are unchanged.

`conversation_history` derives source-ordered version1 frames: a redacted start,
node/attempt progress, fixed typed interaction notices, accepted explicit
continues and one authoritative root result. Notices contain no submitted
answer, comments, private commitments or hashes. The permanently pinned v1
sanitizer derives start input from the original frozen input; it never copies
business data into a binding event or reads a live Vault. A protected-context
input uses the fixed `[INPUT OMITTED: protected context]` placeholder. This
omission affects presentation only, not the Engine's invocation. Current status
and actual-turn usage remain a separate replacement snapshot.

Retention is a deterministic logical suffix, not deletion of Engine evidence.
Default bounds are1024 items and8MiB of complete canonical JSON-RPC notification
bytes including LF. Trusted operator code may choose smaller positive bounds
using `new_conversation_with_retention`; the first marker freezes them and later
members inherit them. Wire requests cannot supply a policy. Required start
frames exceeding1MiB are rejected in the admission transaction before any run
is committed. Later oversized required frames fail explicitly. Retention never
splits frames. `complete:false` and per-operation `excludedThrough` identify a
real truncated prefix; `require_complete()` returns `HistoryUnavailable`.
Unmarked old histories cannot be presented as complete new-version histories.

The native adapter now uses this foundation for session/load as described below.
Active detach/recovery still requires its separate platform-evidence gate.
Reading history does not drive, decide, acknowledge outbox or accumulate totals.

## Legitimate cursor expiration

For conversation-bound operations, the event-page floor is the greatest excluded
canonical source sequence belonging to that operation/root-child source set.
An absent cursor starts at0. A valid owned cursor below the floor returns typed
`ReplayError::CursorExpired(Box<ExpiredPage>)`: version, operationId, requested
after, retainedFloor, restart and a current replacement OperationSnapshot.
Restart is the existing principal/operation-scoped rp1 cursor at the floor;
requesting exactly that cursor explicitly resumes after the retained boundary.
A floor is never manufactured by deleting events. Ordinary unmarked operations
keep floor0 and are not reinterpreted as canonical conversations.

Malformed/foreign/non-source positions refuse and an owned position ahead of
its actual source remains cursor_ahead. Repeated reads/restarts create no event,
controller, turn or acknowledgement. The same consistent DB snapshot supplies
the floor, source high-water and current output/usage; totals are replacements.

The native `_acpflow/events` extension first writes and fully flushes a bounded
notification named `_acpflow/view`. Its params contain sessionId and the
replacement expiration view under `_meta["acpflow/integration"]`, including v1,
kind cursor_expired, operationId, after, retainedFloor, restart and snapshot.
Only after that flush does the RPC return fixed error -32020/cursor_expired.
The error data retains the existing v/code/correlationId/retryable schema;
no snapshot or arbitrary source text is inserted into it. Queue exhaustion,
write/flush failure or disconnect closes/quarantines the connection rather
than claiming the view/error pair was delivered. Views share the existing
1MiB/256-frame queue and per-write deadline. A client must not treat this
replacement view as a canonical conversation message or add its usage again.

## Complete native session loading

The experimental adapter advertises loadSession and conversationVersion1.
New sessions use the sealed conversation's public ID. Every new native start
uses atomic conversation admission. Live and loaded canonical notifications
use the exact same version1 source codec and JSON-LF bytes. A bounded Notify
publisher coalesces Engine/control changes, rereads committed facts, and streams
one complete frame per flush receipt; it neither copies a raw transcript nor
accumulates historical usage. Current operation, pending interactions and usage
arrive separately in `_acpflow/view` under the integration namespace.

Standard session/load authenticates a new Caller using the protected launch
profile, verifies the original owner and every member's frozen scope/catalog,
and builds one consistent history/current pending view with owned operation
cursors. It preflights the entire retained history and current-view size before
publishing anything. Every required canonical frame and the current view flush
before LoadSessionResponse. Incomplete or unmarked old history returns
history_unavailable; an oversized required frame returns output_too_large.
Stored results and source events are not rewritten to fit the transport.

A loaded session is read-only with an empty control slot. It never inherits the
old Caller, callback responders, grant, controller or epoch. Fresh authentication
may add its own integration_sessions metadata row; loading does not create a
business operation/event/usage or acknowledge outbox. Cancellation of an observer
cannot cancel the original work. Repeated readonly loads on a connection are
allowed; a session already retaining an owned Control returns operation_busy,
so use a fresh observer connection rather than replacing that owner. Client cwd
and MCP-server parameters cannot replace the frozen workspace/runtime; supplied
MCP servers are refused. Revoked principals/unowned or unsupported histories fail.

Matching idempotency keys keep their original operation and conversation. A
cross-conversation receipt is an explicit readonly inspection view, with no new
canonical message, membership or controller-slot replacement. A genuinely new
key after all prior members close may start a new operation in the loaded
conversation using its fresh caller. This is new admission, not old recovery.

Projection limits remain explicit errors. A running prompt's oversized result
uses a bounded projection_error view and fixed output_too_large RPC error; its
committed successful output is unchanged. Load never calls that partial/error
presentation a complete history. Source IDs are stable, notifications are at
least once, and clients deduplicate source identities and replace current totals.
Active detach, epoch acquisition and crash recovery remain disabled until the
required platform-native evidence and review.

## Sidecar expiration and TypeScript

An authenticated HTTP event read whose legitimate cursor expired returns409 with
one fixed replay-only container: `v:1`, `kind:"cursor_expired"`, `error`, `view`.
The nested error matches the unchanged shared error schema, with code
cursor_expired, correlationId, retryable:false and the owned operationId. The
view is the existing ExpiredPage: v, operationId, original after (or null),
retainedFloor, restart and replacement snapshot. No arbitrary error details are
introduced. The complete encoded container shares the1MiB response limit;
wrapping a near-limit view may return413/output_too_large instead.

The Node SDK throws CursorExpiredError, an IntegrationError with that typed view.
It strictly checks the dedicated status/container, nested shapes, requested
operation and after, and canonical floor/restart position. Its error carries no
raw body, token, native observation or private fingerprint. The SDK cannot prove
the cursor's opaque checksum: only the server can validate its installation/
principal/operation binding when the consumer explicitly requests restart.
It makes no automatic restart or extra inspection request. A replacement snapshot
replaces output/usage authority; never add its totals or create a conversation
message from it. Ordinary event pages and fixed machine errors retain their
existing forms; dedicated expiration data cannot masquerade as HTTP200 success.
