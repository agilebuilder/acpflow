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

This is event pagination, not complete ACP conversation/load or a history UI.
The Engine log remains append-only: no pruning/retention anchor was introduced.
A damaged/deleted source is not called a valid pruned history or replaced with
an unproven snapshot. Legitimate retention/cursor_expired behavior, full native
load replay, questions and active detach/recovery remain separate required
integration gates; none is claimed from these pages. Old authentic operations
can still be inspected without retroactively acquiring a projection version.
