# acpflow

The explicit Windows plain-Agent MCP host entry is awaiting independent runtime
qualification. Its narrow profile, protected setup and custody semantics are
documented in the [MCP guide](docs/integration-mcp.md#explicit-windows-plain-agent-host).

A Rust workflow engine for session-level ACP agents. Deterministic control belongs in the graph; agent reasoning belongs in the nodes. Apache-2.0.

[简体中文](README.zh-CN.md)

## Status

M2 is closed for its independently accepted configuration matrix; this remains a developer preview. Native qualifications and limitations are described in [verification](docs/verification.md). The outer product's canvas, execution dashboard, management console, scheduler and enterprise audit are separate from this crate. Candidate qualification does not certify every Actions run or external runtime, and package publication remains disabled.

M3 is in progress. The optional `integration` feature supplies an experimental caller-scoped Rust facade and `acpflow-acp` Runtime with operator setup, immutable catalogs, protected bootstrap, guarded schema10 storage (with a separate explicit schema11 declared-question opt-in) and real noninteractive Engine execution plus explicitly negotiated business approvals and once-only tool permissions. See the [integration guide](docs/integration.md) and [Runtime/profile guide](docs/integration-profile.md) for exact limits. Declared questions support inner Runtime suspension/re-presentation and explicitly negotiated outer native forms/shared answers; the first-party browser host now has scoped local form/authority qualification. The initial host vertical slice has scoped local qualification; complete retained native replay/load has scoped local qualification; restored-browser control checks, full integration profiles, sidecar/TS SDK, MCP and active detach/recovery remain unfinished. A [trusted Rust embedding example](docs/integration.md#trusted-rust-embedding-example) demonstrates actual approval, explicit continuation, Code output and idempotent receipt lookup. A separate [trusted Windows secret-Agent host](docs/integration-secret-native.md) supports explicit same-database Vault ownership and finite native Close bookkeeping for secret-only graphs with no Code/fan-out/loop. Transport defaults do not unlock Vault or enable Agent profiles; Linux/Mac integration, full family cleanup, Detached and epoch attach remain unqualified. The Windows secret-only path retains an already-incurred native Accepted across async parent drop and records late Own without granting Runtime execution.

Implemented: DAG execution, Agent/gate/approval/code nodes, frozen inputs, SQLite event history and recovery, permission policies, tracked outbox delivery, sandboxed JavaScript, bounded fan-out/loops, node-level failure handling, workflow outputs and the local vault core. Unknown YAML fields are rejected.

Guides: [approval, permissions and outbox](docs/m2-1.1.md), [code](docs/m2-1.2.md), [fan-out and loops](docs/m2-1.3.md), [vault and platform requirements](docs/secrets.md), [verification scope](docs/verification.md).

## Build and check

Use Rust stable, minimum **1.89**, and a native C toolchain. SQLite is bundled. Windows needs MSVC Build Tools or complete MinGW; macOS/Linux use their native toolchains. Tests need Python 3.10+ as `python`, with no third-party Python dependencies. Install and authenticate an ACP-compatible Agent separately.

```sh
cargo build --locked --release --bins
cargo fmt --check
cargo build --locked --all-features --bins
```

Deploy matching CLI/helper binaries together. Code needs `acpflow-code-worker`; secret-Agent execution has additional native-launcher and platform prerequisites in the vault guide.

Before Windows lifecycle tests, select the matching worker; adjust for `CARGO_TARGET_DIR`:

```powershell
$env:ACPFLOW_VERIFY_ACTIVE_WORKER = (Resolve-Path target/debug/acpflow-code-worker.exe).Path
```

`scripts/check.ps1` selects it when unset and restores previous configuration. Run tests serially or isolate build directories:

```sh
cargo test --locked -- --test-threads=1
cargo test --locked --all-features -- --test-threads=1
cargo clippy --locked --all-features --all-targets -- -D warnings
python -m unittest discover -s scripts -p 'test_*.py'
```

`test-hooks` enables deterministic peers and fault injection; normal builds have no pause hooks. These tests do not call a model. Capability-required and timing qualifications need their declared environments. Ignored tests are not passes.

## Configure a runtime

The registry supplies `command`, `args`, and `idle_ttl` (default `5m`). Use inline `runtimes` or `runtimes_file`; relative paths resolve against the flow file. Commands launch directly without shell concatenation. The Agent handles authentication/model configuration; the engine is an official Rust SDK ACP v1 stdio client.

Create a registry outside Git and replace the adapter path:

```yaml
runtimes:
  checker: { command: node, args: ["/path/to/adapter.js"], idle_ttl: 5m }
  developer: { command: node, args: ["/path/to/adapter.js"], idle_ttl: 5m }
```

On Windows prefer an executable plus script over a `.cmd` wrapper. Ordinary environment inheritance is distinct from declared vault injection: secret-enabled environments are restricted. Keep registries, credentials, transcripts, databases and execution output outside Git.

## Validate and run

Validation does not start an Agent:

```sh
cargo run --locked --bin acpflow -- validate examples/scenario-a/flow.yaml --input examples/scenario-a/input-ready.json
```

Copy a complete example into a new execution directory and configure its registry. For scenario A, also copy `examples/scenario-a/workspace/README.md` into the instance workspace. After building, use `target/release/acpflow` (`acpflow.exe` on Windows):

```text
acpflow run <flow.yaml> --input <input.json> --db <state.db> --id <instance-id> --workspace <instance-dir> [--events <events.jsonl>] [--output <envelope.json>]
acpflow resume --db <state.db> [--id <instance-id>]
acpflow status --db <state.db> [--id <instance-id>]
acpflow events --db <state.db> [--id <instance-id>] [--after <seq>]
acpflow cancel --db <state.db> --id <instance-id>
acpflow approvals --db <state.db> --id <instance-id>
acpflow decide --db <state.db> --node <node-instance-id> --approve --comment "Reviewed"
```

Choose exactly one of `--approve` and `--reject`; permission decisions also require the request ID. Decisions persist first; `resume` drives execution. See the approval guide for idempotency, cancellation and comment limits. Vault passwords/values use hidden interactive terminal input, never command arguments or environment variables.

Exit codes: success 0, failed/cancelled workflow 2, parameter/configuration/storage error 1. `--output` writes business envelopes, not redacted logs. Ctrl-C and `cancel` persist cancellation before propagation. Library users must await `Engine::shutdown()`.

## Workflow semantics

- `fan_out` belongs to an Agent; `loop_region` is an explicit bounded region. No implicit cycles or subflows.
- Ordered `edges[].when` choose the first matching route. Gate extraction failure follows `fallback_edge` without rerunning a successful Agent. Conditions support comparison, `and`/`or`/`not`, literal-list `in`, `exists` and parentheses; missing/null comparisons are unknown.
- Templates support `{{flow.input.*}}` and `{{nodes.<id>.output.*}}`; missing values fail and inserted values are not expanded again. `json_final` extracts the last JSON fence from accumulated Agent-message text, validates a local draft-07 schema, and excludes thoughts/tools.
- Definition, runtime, schema and input freeze per instance. Transient retry increments the attempt without replacing input. Recovery preserves successful nodes and may resume/reconstruct sessions. Agent side effects are at least once; tasks still need idempotency.
- `on_failure` selects `route` or explicit `default_output`, optionally by error class. Business fallback does not swallow cancellation or storage/control-integrity errors. Code compensation retains the sealed failure with `code_error`/`permanent`/`degraded` markers. Fan-out applies `failure_policy` before parent handling; loop exhaustion is separate from body failure.
- `flow.outputs` is an array of `{name, from}` selectors. Terminal evaluation/schema checks are atomic: missing fields fail instead of publishing success. Older v1 envelopes without `error_class` read as null; historical bytes stay unchanged.

## Persistence, metering and security

SQLite is the source of truth. Schema v9 migrations preserve historical events and frozen definitions. Transactions append events before state changes; external actions follow commit. Event IDs support deduplication; the event chain/anchors are checked on open/recovery. Complete database loss or rewriting the entire chain and all anchors is outside this guarantee.

File locks serialize same-instance drivers on one machine. Different instances can run concurrently, but SQLite writes serialize with bounded waits. Network-filesystem databases and cross-instance/cross-database Agent-session sharing are unsupported. A loop can explicitly transfer its own role's unique session owner.

Use `Store::flow_metering` for actual-turn totals/completeness. `fan_out_metering` is a display grouping, not an additional amount. Unknown token/cost components remain unknown, including missing reports after cancellation. Alerts/panel belong to the next product stage; `limits.budget` is rejected and no financial circuit breaker is implemented.

Stdout/`--events` are observation, not delivery acknowledgement. Outbox leases, acknowledgements and dead letters track event-log delivery by event ID: at least once, not a second log or exactly-once guarantee.

New events redact known secrets and supported credential patterns; arbitrary encodings/derived secrets may escape detection. Old events are not rewritten. New secret-bound Agent business fingerprints are post-redaction; older/non-secret flows retain their original policy and machine references have exact-path exemptions only. The whole database is not encrypted: protect input, envelopes and recovery state with filesystem access controls.

`workdir_policy` constrains protocol filesystem requests and defaults to denying writes; it is not an OS sandbox for Agent-native tools. Undeclared terminal requests are rejected. Secret-Agent lifecycle containment needs an administrator-delegated cgroup domain on Linux or an explicitly qualified fixed VM profile on arm64 macOS. Ordinary Agent/code paths do not imply that capability; Mac secret Agents never silently fall back to host execution. See [SECURITY](SECURITY.md) and the vault guide.

## Acceptance and CI

Real-runtime acceptance uses dedicated new directories and records hashes. It covers scenario A's routes, forced-stop recovery and 100 instances. Probes use PID/creation identity, never argv/environment; unknown identity is not success. Python optimization is rejected. Counts must be positive, timeouts finite and positive.

```text
python scripts/acceptance.py scenario --binary <acpflow> --runtimes <registry> --out <new-directory>
python scripts/acceptance.py stability --binary <acpflow> --runtimes <registry> --out <new-directory> --count 100
python scripts/acceptance.py recovery --binary <test-hooks-acpflow> --runtimes <registry> --out <new-directory>
```

Recovery requires `--features test-hooks`, actual process termination, preservation of completed nodes, and the committed-update/derived-progress crash boundary. These checks do not qualify every external runtime or arbitrary crash window.

**CI-AF-01:** push/PR gates run default three-platform tests, fmt, Python, default Clippy/package and the boundary gate. Building AF helpers there does not run the AF matrix. [nightly-all-features](.github/workflows/nightly-all-features.yml) runs AF tests/Clippy/package daily at 17:00 UTC; failures remain red with no `continue-on-error`.

**CI-Q-MAC-01:** the macOS duplicate-control scheduling qualification is ignored
by ordinary discovery, with its original body and limits preserved. Its local
native signature passed; hosted execution delivered the duplicate after the
200ms lease had expired. Ignored is not passed. Other grant, expiry, protocol
and hard resource checks remain mandatory. Default test compilation and execution
have separate bounded CI steps; node budgets are unchanged.

**CI-Q-WIN-01/02:** Windows large-input success and continuous full-budget
execution are separate native progress qualifications with unchanged local
passing signatures. Hosted runs can lose a short lease before spending the total
budget; transport/scheduling versus grant continuity remains unresolved. Their
original bodies are retained as explicit Windows ignores. Mandatory checks still
require exact accounting, bounded outstanding grants, one worker, native exit,
and complete owner/reservation retirement, including an unignored native timeout
conservation test. No unspent time is charged as consumed.

**CI-Q-WIN-03:** the 900KB frozen-schema standalone success qualification is
also an explicit Windows ignore, retaining its complete original body and local,
focused-hosted and full-hosted passing signatures. Other hosted attempts lose
a short lease with credit left; their cause remains unresolved. Schema enforcement,
resource ceilings, grant accounting and native retirement remain mandatory.
Secret privacy checks permit legitimate repeated resolution only at the same
frozen revision; all persistence and leak assertions still run.

**CI-Q-WIN-04/05:** native Ready/subsequent-Grant and 900KB interleaved-payload
success are explicit Windows qualification ignores with unchanged bodies, limits
and strict local passing signatures on `6443c7e`. Hosted delivery versus Grant
continuity remains unresolved. Other platforms retain these positives; hard
expiry, protocol, accounting, privacy and native retirement remain mandatory.
Ignored qualifications are not passes. See the verification guide for scope.

As observed on 2026-11-23, historical [44418535570](https://github.com/agilebuilder/acpflow/actions/runs/44418535570) succeeded on `2c55396`, but latest observed [45076319759](https://github.com/agilebuilder/acpflow/actions/runs/45076319759) failed its Windows AF test step. These old-revision job/step observations are not current-revision raw test counts or a diagnosed cause. Release qualification remains open. The original eight Windows timing qualifications and separate T-14 remain declared limitations; ignored tests do not count as passes. Local acceptance scopes/source associations are in the verification guide.

**CI-Q-MAC-02:** retains the original compound protocol one-owned delivery test as an
explicit macOS qualification ignore. Ownership precedes Ready/Begin/Commit and
does not establish complete malformed-frame receipt. The original red remains
unexplained; this is not a production fix or proof of an environmental cause.
The mandatory replacement scope executes the original25 typed protocol cases,
including complete-frame controls, on macOS and the classified Engine cases
on every platform. It forbids
recomputation after a permanent decision, checks distinct closed episode nonces,
empty owners/reservations, positive per-episode charges, exact cumulative credit
and the unchanged total limit. Original typed cases remain mandatory on other
platforms through their original compound test. The strict body/assertions are
retained unchanged; ignored qualification is not passed. A Retry prefix alone is
not proof of its source or frame chronology.

**CI-Q-WIN-06:** retain the original strict mode5 default-callback finite-work
success body as a Windows qualification ignore. The original12511 failure
observed a live original callback and standalone compatibility Timeout with
credit remaining; it does not establish a unique scheduling/transport cause.
A mandatory mode10 actor uses the same real worker, source and3000ms/64MiB,
without an active override. It checks live original-callback observation,
held native identity completion, post-exit callback observation, finish once,
positive bounded charge, exact credit conservation and empty ownership.
Only actual success (with the original answer) or the existing standalone
Timeout is admitted; other errors fail. Other cancel/storage/final-order hard
cases remain mandatory. This introduces no new OS-retirement observer or
execution policy; original qualification ignores are not passes.

## Language and releases

English is the primary public documentation and contribution language. Chinese is a companion entry; Unicode fixtures and user data remain multilingual. Do not translate frozen history, protocol keys or behavioral prompts as documentation-only edits.

The source repository remains private and registry publishing disabled (`publish=false`). Stage acceptance, Public visibility, main protection, tags, Releases and crate publishing are separate gates. See [CONTRIBUTING](CONTRIBUTING.md), [CHANGELOG](CHANGELOG.md) and [SECURITY](SECURITY.md). Instructions do not imply that CI or security-reporting channels have been enabled successfully.
