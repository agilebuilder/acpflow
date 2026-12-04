# Opt-in question storage

This is a trusted Rust storage API for declared non-secret Agent questions.
It does not advertise native form support, negotiate Runtime replay, connect a
browser form or enable detach/recovery. Those adapters have separate gates.

## Explicit format selection

Normal `Store::open` still creates schema9. `enable_integration` explicitly creates
schema10. A second, separately invoked owner action,
`Store::enable_integration_questions`, upgrades an authenticated schema10 to11.
It refuses schema9 and read-only handles. Opening a database or handling a
request never performs that upgrade. An already11 database is verified rather
than upgraded again; new integration readers accept10/11. Default builds remain
9-only, and previous schema10 executors must refuse11 before mutating it.
Use a quiescent deployment and reopen Store handles after the explicit upgrade;
this method does not coordinate live old drivers or transfer their controllers.

The migration adds separate private question/answer tables and an interaction
slot table. Existing event, frozen definition and catalog strings are retained.
Old catalog bundles omit `questions` entirely. `register_interactive_workflow`
requires11 and a validated operator `QuestionPolicy`; it freezes that metadata
in the catalog revision. Old profiles cannot gain question semantics by lookup.
This initial profile keeps the existing no-secret/no-fan-out/no-loop restriction;
the required full-profile integration is a later acceptance item.

## Trusted Engine sequence

Keep the typed `Controller` alive and use its `open_store` handle. A supplied
operation ID is insufficient to acquire that connection-private authority.

1. `request_question` validates the exact frozen source, creates fresh private
   keyed source evidence and atomically claims the node/attempt interaction slot.
   The Agent and flow enter awaiting_human/waiting_human. The adapter must already
   have verified compatible Runtime negotiation before calling this method.
2. `answer_question` commits accept/decline/cancel and validated data as an
   immutable private answer, then changes the projection back to running. A
   matching duplicate is read-only; a different answer conflicts. Answering does
   not execute the Engine. The outer facade must separately authenticate caller,
   action, request generation and the driver's yielded state.
3. On explicit continuation, `resume_question` records active elapsed resumption.
   Only the exact re-presented Runtime form may then call `consume_question` for
   the first handoff and release the matching slot. An uncertain transport may
   re-read that immutable consumed answer under current active authority and
   exact source semantics, without a second answer/handoff event. A newer
   occupied slot prevents old-answer re-delivery.

Pending and answered-but-unconsumed questions exclude approval and permission
requests on the same node/attempt. Workflow approval releases its slot at
HumanResumed; permission releases it at actual PermissionConsumed. Merely
resuming a prompt cannot release a tool grant. NodeComplete refuses either
occupied phase. Node failure or flow cancellation/failure invalidates waiting
questions and slots atomically, preserving any already committed answer.

## Integrity and observation

QuestionRequested/Answered/Resumed/Consumed expose only bounded machine facts
and opaque commitments. Private keys, messages, schemas and answers never enter
their events. See [record commitments](integration-question-records.md) for the
protected storage and MAC boundary; these records do not provide encryption.

Recovery verifies the original event chain, frozen catalog/runtime/workspace,
canonical private records and keyed commitments, event identity/order/association,
generation and projected status/slot columns. Repeated read/idempotent paths
authenticate the complete current snapshot too, rather than trusting an earlier
open or a MAC against an unauthenticated row tag. Missing/swapped/corrupt records
or projected columns refuse. Read-only recovery does not acquire a controller.

Question pause/resume events extend elapsed accounting; no model usage is
invented. The eventual Runtime adapter must account each actual dispatched turn,
including a suspended/reissued turn. Reading, answering and replay alone do not
create a model turn or change Code execution budgets.
