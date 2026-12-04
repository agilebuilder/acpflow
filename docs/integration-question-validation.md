# Non-secret question validation foundation

The integration feature exposes pure validation for the approved declared-question
contract. This checkpoint does not enable forms, a new Runtime profile, schema11,
private record commitments, question suspension or answer delivery. It performs
no Engine mutation, scheduling, network request or external schema retrieval.

## Operator policy

`QuestionPolicy::parse` accepts at most64KiB of UTF-8 JSON with unique keys,
including inside nested objects. Its validated type is not directly deserializable
as caller authority. Each declaration is explicitly non-secret and maps an
operator-selected Agent node/question ID to an exact form schema:

```json
{"v":1,"nodes":{"work":{"choose_output":{"non_secret":true,"schema":{"type":"object","properties":{"mode":{"type":"string","enum":["draft","final"]},"enabled":{"type":"boolean"}},"required":["mode"]}}}}}
```

Call validate_nodes with the loaded definition before catalog registration;
missing/non-Agent sources refuse. There are at most16 declarations per node.
Declaration and logical IDs use1..128 ASCII alphanumeric, dot, underscore or
hyphen bytes. A policy contains schema data, never a trust claim supplied by a
Runtime. The trusted [catalog and CLI setup](integration-profile.md#declared-question-setup-preview)
uses these checks; [live Runtime form wiring](integration-runtime-questions.md)
is a separate guarded layer.

## Raw schema before SDK conversion

Use raw_value on the bounded raw form, before a permissive SDK can discard an
unknown keyword or sensitive annotation. Duplicate keys, trailing input and
invalid JSON refuse. QuestionSchema permits only an object with at most16
primitive properties: string, number, integer and boolean. Required keys must
refer to declared properties and be unique. No nested object/array, external
reference, unknown schema keyword, password/sensitive format or opaque extension
is accepted as a supported input control. A URI-format string remains plain data;
it is not URL/OAuth elicitation and causes no fetch or automatic activation.

String constraints include length/pattern, supported native formats and at most16
single-select string choices (plain enum or titled oneOf). Pattern syntax must
also pass the existing linear Rust regex compiler. Unsupported syntax refuses;
no constraint is silently dropped. Defaults must satisfy their retained schema.
Descriptions/titles must actually be strings, rather than relying on SDK
DefaultOnError behavior. Numeric/boolean defaults and bounds are validated too.

QuestionPolicy::validate_source checks declared node/question/logical identity,
exact canonical schema and the shared transport byte bound. All source identity
strings, message and schema undergo known-secret/pattern refusal. Reordered
object keys are canonical equivalents; changed schema fields are not inherited.
The first Runtime message is not an operator declaration: exact retained-message/
logical-request matching additionally belongs to the guarded persistence layer.

## Answers and privacy

QuestionSchema::validate_answer requires a declared flat object, no extra keys,
at most16 fields, strings at most1024 UTF-8 bytes and serialized total at most4KiB.
These byte bounds are independent of JSON Schema character-length constraints.
Required fields, enum/oneOf, numeric/string constraints and supported formats
are enforced. Null/nested data refuses. The existing credential-key and known
secret/pattern policy is reused; source/default/answer matches refuse with fixed
machine errors. Neither successful nor refused input is redacted or rewritten
into a different accepted answer, and an error never echoes offending bytes.

No source/answer fingerprint, key, credential or submitted data is emitted to an
event or envelope by this validator. Guarded persistence must independently enforce
the approved current-controller/cross-kind slot/HMAC/recovery rules; successful
validation alone supplies no permission, execution or Vault-unlock authority.
