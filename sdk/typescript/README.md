# ACPFlow TypeScript client

Private, unpublished Node22+ SDK for the paired local sidecar. It uses the shared
integration facade, never native Node FFI or the private control service. This
checkpoint supports limited catalog profiles; full profiles, authenticated
detach/attach and platform-native recovery remain M3 requirements.

Build with the exact locked TypeScript5.6.3 and Node22 types22.20.7 dependencies:
`npm ci --ignore-scripts && npm run build`. An existing compiler/types cache may
instead be selected without installing dependencies:
`node build.mjs --compiler <absolute-tsc.js> --type-roots <absolute-type-root>`.
No credentials enter either command. The public entry is `dist/client.js`.

An operator first provisions a limited immutable workflow using
`acpflow-acp init`, then pairs a separate caller:

```text
acpflow-acp private-dir --path <new-absolute-private-directory>
acpflow-sidecar pair --db <absolute-db> --file <new-private-client-file> --origin http://127.0.0.1:43123 --workflow <catalog-id> --revision <exact-revision>
acpflow-sidecar serve --db <absolute-db> --listen 127.0.0.1:43123 --worker <absolute-code-worker>
node examples/run.mjs <absolute-private-client-file> <catalog-id> <revision>
```

The pair command never overwrites a file or prints a credential. The database
retains only a salted verifier. Credentials have an explicit revocation-only
policy, with no implicit clock expiry: an operator's principal revocation blocks
authentication and the service independently fences its drivers. No token
reconstructs Vault unlock. Do not put a token in argv, environment, URL or logs.

`Client.fromCredentialFile(path)` checks the selected owner-only file and parent
before reading. Unix checks owner/mode and Windows checks owner/protected ACLs
using a bounded metadata-only PowerShell child, then checks the opened file's
identity/link count. Windows requires its standard PowerShell executable. The
parent directory must already be protected; the SDK never repairs permissions.
This retains the trusted local OS-owner boundary, not protection from malicious
code running as that same owner. The client never follows HTTP redirects and
accepts only the exact numeric-loopback origin stored in that file.

Use `start`, `inspect`, `events`, `decide`, `answer` and `control`. A decision is
durable state only; `control` with `action:"continue"` explicitly drives it.
Start includes a caller-scoped idempotency key. On lost response use that same
key/input; do not invent a new key as an automatic retry. Progress identities
are `(storeId,flowId,eventId,seq)` and replay is at least once. Deduplicate without
adding replayed usage. Timeouts/observer disconnects do not cancel service work.
`IntegrationError` contains only the fixed machine error and HTTP status.

The service rejects Origin/forwarded authority, wrong Host/port, duplicate
Authorization, ambiguous routes and over-limit requests. This Node SDK has no
browser token mode. `attach` and `detach` currently return explicit unsupported;
neither silently becomes cancel or epoch acquisition. Graceful service stop uses
Ctrl-C (Windows also Ctrl-Break) and fences retained drivers; task join is not a
native close receipt. Unexpected process death is not claimed graceful cleanup.

For legitimate retained-history expiration, `events` throws `CursorExpiredError`
(a subclass of `IntegrationError`) with `.view: ExpiredPage`. Its `.detail` remains
the unchanged fixed machine error. The view contains the requested operation/
after, retainedFloor, explicit restart cursor and current replacement snapshot.
Present that snapshot and allow an explicit consumer choice before calling
`events(operationId, error.view.restart)`. The SDK never restarts or performs
another RPC by itself. Replace usage totals; do not add replayed totals.

Only the fixed409 `{v,kind,error,view}` expiration container is accepted. Unknown
or malformed nested fields, wrong operation/after/position, wrong status and an
oversized body refuse. The opaque cursor checksum is verified by the server on
explicit restart, not by a client lacking installation identity. The total1MiB
HTTP cap includes the wrapper; too-large snapshots retain output_too_large.
