# Inner Runtime questions and explicit continuation

The interactive Rust controller can run a declared question through the actual
Engine and inner ACP Runtime. Outer native host/browser forms remain a separate
checkpoint: current `acpflow-acp serve` clients still refuse interactive workflow
admission. This is not active detach/attach or Root-process recovery.

## Compatible Runtime

Only the explicitly interactive pool advertises native form elicitation and
`_meta["acpflow/integration"]={"v":1,"questionReplay":true}` at initialization.
The Runtime must return that same replay promise in its initialize response.
Old pools keep their original capability and transport behavior.

During an active prompt, the Runtime may send this native v1 request, with the
current inner session ID and schema matching the frozen operator declaration:

```json
{"jsonrpc":"2.0","id":"fresh-wire-id","method":"elicitation/create","params":{"mode":"form","sessionId":"current-inner-session","message":"Choose report format","requestedSchema":{"type":"object","properties":{"format":{"type":"string","enum":["brief","full"]}},"required":["format"]},"_meta":{"acpflow/integration":{"v":1,"questionId":"choose","logicalId":"report-format"}}}}
```

Native question frame uniqueness/byte checks run before SDK Value/schema
conversion; the form is then checked without the typed SDK's lossy unknown-field
normalization. URL/request-scoped/unknown/sensitive forms, a wrong session,
unnegotiated Runtime and undeclared or changed source semantics refuse without
collecting an answer/grant. Ordinary Runtime output behavior is retained; this
does not add a new global Runtime output cap or resource sandbox.

The first valid question commits its private descriptor and waiting state, then
returns `{"action":"cancel","_meta":{"acpflow/integration":{"v":1,"pending":true}}}`.
For this explicitly compatible Runtime it means transport suspension, not a
durable user cancel. The existing prompt cancellation path releases its pool
slot before waiting for acknowledgment. The process may remain until idle TTL,
exit, or capacity eviction; no old inner responder is retained.

## Trusted caller and Engine sequence

Use the [explicit setup](integration-profile.md#declared-question-setup-preview),
authenticate a Caller, start its frozen workflow, and keep its `LiveController`:

1. `drive_initial` returns waiting_human. `Integration::questions` is a scoped
   read of message/schema and control identity, never submitted data/key/tag.
   Text is untrusted business content; the scope explicitly grants no tool.
2. `Control::answer_question` accepts the validated answer_question command with
   operationId/controllerEpoch/requestId/generation and accept/decline/cancel.
   Only accept carries schema-valid data. The original caller session and actual
   driver-yield barrier are required. Identical receipts are read-only; changed
   data/outcomes conflict. Answering does not execute a prompt.
3. A separate `continue` command records resumption and dispatches another actual
   prompt. The Runtime re-presents the exact logical question with fresh hop-local
   RPC/session handles. The Engine records one handoff and returns accept/content,
   decline, or cancel to that new responder. Question cancel is not flow cancel.

An uncertain handoff can re-deliver its immutable answer idempotently under the
current active binding, without another Answered/Consumed event. A newer occupied
interaction slot, changed logical ID/message/schema or stale controller prevents
inheritance. A live Root can use the existing resume-unavailable/new-session
matrix if the inner process exits; this does not prove Root double-death recovery.

Known-secret refusal includes sensitive input values and the live known-value
cache, without unlocking a Vault. Store operations also include input-known
values internally, rather than trusting an omitted caller argument. Source and
answer matches refuse before persistence. Neither a question nor its answer is
permission authorization. Approval, tool permission and question slots remain
mutually exclusive through their exact consumption points.

Every actual prompt, including a suspended/reissued one, has its own metered
turn. Reads, receipts and answers create no model turn. Missing cancellation
usage stays unknown. Human waiting is excluded from active elapsed time; Code
allowances and node attempts are not reset by a question.

The immutable event log is authoritative. Engine observer callbacks cover its
own writes; Control's separate guarded transactions do not become a complete
observer transcript. Use authenticated Store history/scoped projections for
durable facts, and publish the resulting current view after a control command.
See [storage](integration-question-storage.md) and [private commitments](integration-question-records.md).

## Opt-in outer form carrier prerequisite

`Wire::with_questions()` admits session-scoped native `elicitation/create` forms
in addition to the existing once-only permissions. `Wire::new()` stays response
only; `Wire::with_permissions()` still refuses forms. This is transport plumbing,
not a serving/profile admission capability or a durable decision authority.

The carrier validates the original raw reply before SDK schema conversion:
duplicate keys, unknown schema keywords, unsupported types, undeclared answer
fields, invalid enum values, oversized or sensitive-pattern content refuse with
a fixed machine error. Only accept carries schema-valid content; decline/cancel
must carry no content. Peer metadata/error bodies are not forwarded. The live
controller still must enforce current known-value and frozen-source checks.

Forms and permissions share the existing32 total in/out request slots and1MiB
outstanding native-request byte budget, charged through a matching reply.
Unknown/duplicate replies have no decision effect. Explicit session cancellation
still bypasses a full SDK ledger. The carrier closing, timing out or losing a
responder does not manufacture a durable question outcome, tool grant or closure
certificate. Actual outer serving/owned-browser mapping remains a separate gate.
