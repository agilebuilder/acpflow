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

This storage checkpoint deliberately has no admission or authentication API.
Any nonempty integration operation/binding state is refused until the complete
atomic-admission/controller guard is available. Existing integration-enabled
Store mutations recheck the database version and rollout gate in their write
transaction; migration invalidates stale schema9 handles until reopened.

Parsing an action or enabling metadata does not start a service, register a
workflow, mint authority, acquire a controller, run an integration operation,
or enable detach/recovery. Native active-controller capability remains gated.
Do not deploy this intermediate checkpoint as a complete integration service.
