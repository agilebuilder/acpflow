# Local secret vault

The vault stores encrypted values in the engine database. A separate keyring
file is encrypted with your password. Keep that file outside every Git working
tree, in an owner-only directory. Supply its absolute path explicitly.

## Manage values

Replace the path placeholders before running these commands:

```text
acpflow secrets init --db <database> --key-file <absolute-keyring>
acpflow secrets set --db <database> --key-file <absolute-keyring> --name API_TOKEN
acpflow secrets list --db <database> --key-file <absolute-keyring>
acpflow secrets rotate-key --db <database> --key-file <absolute-keyring>
acpflow secrets retire-key --db <database> --key-file <absolute-keyring> --epoch 1
acpflow secrets change-password --db <database> --key-file <absolute-keyring>
```

Passwords and values are entered through a hidden interactive terminal. Piped
stdin, environment variables, and password/value command arguments are not
accepted. There is no plaintext `get` command. `list` returns metadata without
reading the keyring or asking for a password.

Press Enter to finish a password. Initialization and password changes ask for
confirmation. For a value, Enter inserts a newline; Ctrl-D or Ctrl-Z finishes
the value. Ctrl-C cancels input. Backspace removes a complete Unicode character.
CRLF input becomes LF. Passwords are limited to 64 KiB of UTF-8; values must have
at least eight characters and fit in 16 KiB. Remaining queued input is discarded
before the terminal mode is restored.

Setting an existing name creates an immutable revision. New flows bind its new
revision; existing flows keep their frozen revisions, including unselected
branches, retries, loop iterations, and fan-out children. Master-key rotation
rewraps values without changing revisions. Retire an old epoch only after its
rewrapping has completed. Changing the password rewraps the keyring and invalidates
previous unlocked contexts.

## Run a flow

Declare names on a Code node:

```yaml
secrets: [API_TOKEN]
```

Then supply the keyring path to `run` or `resume`:

```text
acpflow run <flow> --input <input-json> --db <database> --id <id> --workspace <directory> --key-file <absolute-keyring>
acpflow resume --db <database> --id <id> --key-file <absolute-keyring>
```

The CLI asks for the password on the first actual value resolution and reuses
the unlocked capability for that invocation. Ordinary flows, already completed
flows, and preparation failures that do not resolve a value do not prompt.
Cancelling the password prompt or failing to unlock leaves the flow recoverable;
start `resume` again to retry. A supplied keyring does not replace a legacy custom
provider's frozen references. The library also accepts an unlocked vault or a
local `vault::Resolver` capability.

Code reads values from its frozen `secrets` object through the worker's private
input channel; it still has no network or host environment access. Returning a
declared value in output is rejected. These protections do not identify every
possible transformation of a secret.

## Agent environment bindings (development)

Declare names with `secrets` on the Agent node and explicitly allow the matching
environment names in its runtime's `secret_env_allowlist`. The revision is frozen
when the flow is created. Values travel through private native IPC after the
launch authorization commits. They are not command arguments or journal data.
Changing bindings changes the connection-pool fingerprint. A resumed logical
session does not authorize reuse of a retired native process.

Windows uses a Job Object and the v1 launch protocol. The Linux implementation
uses cgroup v2 and a separate v2 protocol. Its deployment capability is
qualified separately from ordinary no-delegation tests. On Linux, an administrator must first place the Engine in a
delegated domain with common-ancestor migration permission. Supply that existing
domain with `--agent-cgroup-root <absolute-domain>` to `run` and `resume`, or use
the library's `Engine::with_agent_cgroup_root`. The Engine does not create host
delegations, request root, or install services. Missing capabilities reject value
resolution and dispatch. Ordinary Agents without secret declarations and Code
nodes do not access this domain.

Ordinary fork/exec/setsid/close-FD descendants belong to the contained execution.
This is not an OS sandbox against an Agent deliberately reopening same-UID host
cgroup administration interfaces or asking external services to act for it.
On arm64 macOS, secret Agents require an explicit qualified VM profile and run
inside that fixed Linux guest instead of launching the runtime on the host.
Intel macOS and silent host fallback are unsupported. Ordinary Agents and Code
retain their existing host execution paths. The declared local M2 1.4
engine-core acceptance is complete; a qualified profile alone is not
whole-Engine acceptance or qualification of an arbitrary runtime/profile.

A trusted operator supplies the private profile and its exact executable,
image, kernel, bootstrap and dependency assets. The engine does not download or
install them automatically. Check a new candidate explicitly:

```text
acpflow vm-check --agent-vm-profiles <absolute-candidate-json> --runtime <runtime-name> --out <new-absolute-qualification-json>
```

Only a successful official check publishes a qualification. Refer to that exact
asset in a new production profile, then pass
`--agent-vm-profiles <absolute-production-json>` to `run` or `resume`. The runtime
name, guest command/arguments, manifest, asset hashes, ABI and fixed resources
must match. The command does not automatically update profiles or dispatch a
workflow. An existing or merely visible output file is not proof of success.
Changed assets require a new check. Keep assets/configuration in owner-only
locations outside Git; do not include passwords or secret values in profiles.

Secret bindings are frozen at creation, including fan-out children and loop
rounds. The VM grant is sent once after durable authorization; a cached session
is checked against its original native identity, workspace and frozen bindings.
Cold physical retirement runs before business recovery and does not need an
unlocked vault or the original profile. Use explicit `resume --id <root-id>` to
finish terminal root and descendant cleanup after a driver crash; a bare
all-running-flow scan does not select terminal roots.

Retirement requires native tree exit, an exclusive empty lifetime reference and
callback/factory drain before the durable Closed fact and eventual pin release.
A flow's terminal status alone is insufficient. Linux retains its empty cgroup
until Closed is confirmed; a failed resource deletion can leave an empty cgroup
for maintenance. A later `resume` retries verified empty-resource deletion;
missing or replaced objects never grant kill authority. Unknown or incompatible
nonterminal execution versions are rejected before migration writes.

## Current limits

Completed local acceptance applies only to its reviewed source, platform and
profile combinations. It does not certify current remote CI, every crash window
or arbitrary external runtimes. The complete M2 visual product remains open.
The terminal input channel currently requires a real interactive terminal, so
unattended callers should use a library capability.

The database is not encrypted as a whole. Ordinary workflow input and existing
session state retain their documented storage behavior. Protect the database,
keyring, and password separately.
