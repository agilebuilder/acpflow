# Declared Runtime questions and explicit continuation

The interactive Rust controller can run a declared question through the actual
Engine and inner ACP Runtime. The outer ACP adapter also supports explicitly
negotiated native forms and a shared guarded answer route. The first-party local
browser host has scoped real Engine/form qualification. This is not active
detach/attach or Root-process recovery.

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

## Retained Windows family child

The trusted Rust `with_same_process_family_setup`/`with_same_process_family_host`
selection supports the qualified Plain fan-out -> Secret Agent -> Code shape.
With schema11/guard2 and frozen declarations, one physical Plain child can ask
while its sibling completes. Keep the actual Controller, LiveController and
original Engine; neither a fresh Engine nor a copied host is continuation authority.

The root operation lists the physical child's request. Answer records data only;
the root collector remains waiting until explicit Continue. `continuationRequired`
uses the same authenticated wait as Answer and Continue. All sibling work must
have yielded before the actual controller is Paused. Exactly one eligible question
and no competing family human slot are permitted; multiple or mixed waits refuse
rather than selecting an arbitrary child. Cancel remains available.

Known values and source identity belong to the actual physical child. The source
must be re-presented through a fresh real RPC. An internal one-use witness binds
the original Engine, host, authority, database, child derivation and question;
it is not a wire token or a cold-recovery record. A pre-D retained terminal
Continue may return Busy without adding facts. Full original native/Code/Q/D
and owner release still precede terminal publication.

This adds no public transport flag, Secret-role question, loop, new-epoch or
other-platform capability. Final milestone/platform acceptance remains separate.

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
certificate. Actual serving separately requires the capability negotiation below. The owned
browser maps its retained widget to the same guarded answer; the receipt precedes
an identical native reply. No browser value supplies operation/epoch authority.

## Actual outer ACP adapter

An interactive client must initialize with native client capability
`elicitation.form={}` and all v1 integration namespace flags:
`workflowApproval:true`, `explicitContinue:true`, `toolPermissions:true`, and
`interactions:true`. The response's interactions flag reflects that negotiated
combination. Missing native/namespace support refuses interactive_v1 admission
before a new flow is created; earlier profiles retain their behavior.

After an interactive `session/prompt` start reaches its durable waiting state,
the actual adapter offers a new native session-scoped `elicitation/create`.
Its namespace contains operationId/controllerEpoch/nodeId/attempt/requestId/
generation, kind question, contentNotice untrusted_business_content and scope
non_secret_question with grants false. Message/schema come from the authenticated
frozen descriptor. No answer value, private fingerprint/key/tag, inner session ID
or old inner responder is included. Native message/RPC and prompt responses can
arrive in either order; clients must keep receiving both directions.

Only a valid explicit accept/decline/cancel response invokes the existing shared
Control::answer_question transaction. It never automatically continues execution.
The current view is published after that transaction; current questions expose
pending/answered identity and source semantics, never the submitted data.
Native timeout/error/drop leaves pending. A malformed raw frame may close the
connection without an answer. A question outcome is neither tool authorization
nor flow cancellation. Explicit session/cancel still wins under the guarded
transaction ordering; a late response cannot revive cancelled work.

The versioned `_acpflow/answer` extension takes exactly
`{"sessionId":"current-outer-session","request":<validated answer_question command>}`.
The original JSON frame is checked for duplicate keys before SDK conversion.
The shared Control checks the original caller session, live paused driver,
operation/epoch/request/generation/kind, known values and frozen schema. Matching
receipts are read-only, conflicting data/outcomes refuse, and a corrected explicit
submission is possible after a failed native answer while the controller remains
active. `_acpflow/operation` returns the current snapshot/continuationRequired;
`session/prompt` with a separate continue command alone dispatches the next turn.
No data is exposed by the immutable receipt.

The adapter uses the pinned SDK's untyped message/Value request after strict
validation to preserve original primitive JSON values, including integers above
i64::MAX, instead of rounding through its typed i64/f64 response union. This does
not bypass the raw/schema/known-value checks or create a new protocol method.
Readonly load/attach and full profile/native recovery remain separately required.

## First-party browser host boundary

The application workspace's local host renders strings, numeric text, booleans,
string enum/oneOf choices and plain untrusted source text. Submission/decline/
question cancel records the corresponding question outcome; it never continues
a prompt implicitly or grants a tool. The existing cookie, exact Origin/Host and
CSRF boundary applies to the retained current widget. GET/SSE/receipts omit
submitted values. Known-value/schema/size refusal keeps the active question
available for a corrected explicit answer.

Raw JSON duplicate-key refusal and exact integer preservation precede Node/browser
serialization. Unsupported client precision is refused, not rounded. Optional
blank string/number/choice fields are omitted; an unchecked checkbox explicitly
sends false. Refresh/observer loss retains the host-owned session, not an obsolete
Root callback or an active recovery capability. Local synthetic-Runtime browser
qualification does not certify real provider behavior or other OS platforms.
Full conversation/load/retention, native recovery and full profiles remain gated.
