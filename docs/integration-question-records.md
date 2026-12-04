# Private question record commitments

The opt-in integration library provides `question_record` primitives for the
declared non-secret question contract. This foundation does not enable question
dispatch, schema11, a new profile or native recovery. It does not persist a row,
append an event, acquire a controller or reserve an interaction slot.

## Creating a record

Construct a `RecordBinding` from authoritative frozen Engine values: installation,
operation, flow, actual `flow:node` instance, node/attempt, declaration/logical ID,
generation and the frozen catalog/runtime/workspace digests. A supplied host
operation ID or Runtime form cannot establish these bindings. The later storage
layer must authenticate the associations and current controller transaction.

`QuestionSource::seal` validates the operator policy and exact source semantics
before generating a fresh32-byte OS-random private key. `QuestionAnswer::seal`
binds an independently generated key to the source commitment and exact outcome/
data. Accept requires a schema-valid object; decline/cancel carry no data and
are question outcomes, never flow cancellation or permission grants.

Each record uses RustCrypto `hmac`0.12.1 with SHA256, compatible with the existing
digest0.10 dependency graph. The only new locked package is hmac (MIT OR Apache-2.0).
The framing is three consecutive unsigned64-bit big-endian length-prefixed byte
strings: domain `acpflow/question-record/hmac-sha256/v1`, kind (`source` or
`answer`), and canonical UTF-8 JSON using the existing Engine canonical encoder.
The JSON additionally includes version1, kind, complete binding and exact source
or answer fields. Answer content includes the original source commitment.

## Protected storage and restoration

Only `commitment()` belongs in the corresponding public control event. Store
`key_for_protected_storage()` and `json_for_protected_storage()` exclusively in
the protected private record. The opaque record types cannot be ordinarily
serialized; Debug prints a fixed private marker. Owned key and canonical buffers
use Zeroizing, without claiming that every transient parser/crypto allocation
is wiped. Non-secret form text/data remains private business information.

Restore using the independently authenticated event commitment, exact expected
frozen binding and protected key/JSON. Full-length HMAC verification uses the
library's constant-time verifier. Invalid key/tag lengths, altered bytes, wrong
parent source, wrong binding, duplicate JSON keys, noncanonical JSON, unsupported
version/kind and extra fields refuse. Policy/schema/data and current known-secret
rules are checked again. Answer operations also recheck their retained source
against the current known-secret set, including decline/cancel.

A matching MAC alone does not establish event-chain membership, event order,
one-to-one associations, current epoch, node state or slot ownership. The storage
and recovery layer must independently prove those facts before using a record.
No key/tag is an execution credential. Keys co-located with private values do not
provide encryption or protection from a malicious same-OS database owner. Public
events must contain no original message/schema/data or unkeyed value fingerprint.
