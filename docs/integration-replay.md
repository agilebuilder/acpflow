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
unproven snapshot. Complete native load, its live/load equivalence, browser
restoration and active detach/recovery remain separate required gates.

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

This foundation does not enable native `session/load` or active detach/recovery.
Those remain separate implementation and platform-evidence gates. Reading history
does not drive, decide, acknowledge outbox or accumulate replacement usage totals.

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
