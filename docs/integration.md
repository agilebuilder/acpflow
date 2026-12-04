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

This initial feature only supplies request types. It does not start a service,
create schema10, register workflows, authenticate a caller, acquire a controller,
run an Engine, or enable detach/recovery. Recognizing an action is not advertising
its availability. The default Engine and database schema remain unchanged.
