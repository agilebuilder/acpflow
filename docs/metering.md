# Actual-turn metering reads

`Store::metering_view(root_flow_instance_id)` returns read schema version 1.
This is an additive read interface. It does not change execution, the stored
definition or event formats, or Code executor version 0.4.6. Existing
`flow_metering` and `fan_out_metering` remain available.

The view authenticates recovery and event chains, then reads the selected root
and every historical descendant in one consistent snapshot. Missing roots,
unresolvable occurrences, corrupt evidence and checked-count overflow are errors.
Calling the API does not drive execution, resolve credentials, contact a runtime,
or write execution state.

```rust,no_run
use acpflow::store::Store;

let store = Store::open_read_only(std::path::Path::new("workflow.db"))?;
let view = store.metering_view("workflow-instance")?;
assert_eq!(view.read_schema_version, 1);
println!("{} actual turns", view.flow_totals.turns);
# Ok::<(), acpflow::Error>(())
```

## Populations and completeness

Actual turns are keyed by flow instance, physical node instance, numeric attempt
and turn ID. Only an actual prompt dispatch creates a turn. Accepted response or
interrupted-prompt usage replaces that turn's latest snapshot; duplicate reports
do not add turns. Undeclared deltas and reports without an accepted dispatch do
not contribute. Late audit-only usage and earlier attempts remain included.

`known_usage` retains components observed earlier even if the latest accepted
snapshot omits them. Each `complete` bit describes that latest snapshot. Thus a
known partial input count can coexist with `complete.input_tokens = false`.
Missing components are unknown, never assumed zero. Totals expose independent
known sums, completeness and unknown-turn counts with source
`acp_reported_usage`. No model turns means known zero model usage.

`nodes` lists actual persisted physical occurrences and attempts, including
pending rows, verified retry transitions and actual turn attempts. Only the
current persisted attempt carries `current_state`; historical states are null.
Code, gate and approval occurrences have no runtime and no synthetic model turn.
Never-entered branches do not acquire fictional physical rows.

`logical_nodes` includes every root-declared node. Uninstantiated nodes have
zero physical/attempt counts and `instantiated = false`. Logical totals partition
all actual turns across attempts, loop rounds and fan-out children. These are
whole-run logical-node budget scopes, not retry-local budgets.

`runtimes` groups by all five runtime identity fields. Its configuration digest
is definition-scoped and uses frozen definition version, runtime name, only the
applicable node's reference revision metadata, Agent executor and applicable
frozen VM binding. It is not an observed process/session fingerprint or model
identity. It never hashes resolved values or inspects process arguments or the
environment. Different definitions intentionally remain separate.

The conservative unknown-reference identity has a null configuration fingerprint,
the basis `unknown_legacy_reference_binding`, and an occurrence/attempt-scoped
unknown bucket digest. It cannot establish equal configurations or a confirmed
price basis. Existing recovery validation still rejects malformed or unsupported
historical bindings before this view is built; the view never relaxes admission
to manufacture readable legacy data.

`fan_out_groups` is display-only. Its member turns already belong to flow and
logical totals. Never add those display totals to the flow total again. Actual
empty fan-out executions have known-zero groups; unstarted declarations do not.

## Ordering and source time

Turns sort lexically by flow instance, physical node instance, then numerically
by attempt and lexically by turn ID. Nodes use the first three keys. Logical
nodes sort by node ID. Runtime rows sort by name, definition version, nullable
configuration fingerprint, basis and nullable unknown scope. Fan-out groups
sort by parent flow, physical parent and numeric attempt.

`through_seq` is the maximum event sequence in the selected validated scope,
not another flow's watermark. `updated_at` is the original timestamp of the last
reducer-accepted dispatch or usage event by sequence, or null before model
metering. Ignored usage and unrelated lifecycle events do not advance it.
Each turn retains its first dispatch sequence/time and latest accepted usage
sequence/time. A duplicate accepted dispatch can advance the view update time
without replacing the first dispatch time or resetting usage.

Times are original Engine strings (`epochseconds.millisecondsZ`), not request
time or RFC3339. Consumers comparing them to calendar prices must parse typed
instants. Do not compare unlike timestamp strings lexically.

## Consumer boundaries

The view contains metadata and counts, with no prompt, response, envelope body,
approval comment, credential value or resume token. Counts are Rust `u64`;
consumers serving JavaScript must transport them losslessly, such as decimal
strings. Configuration fingerprints identify public frozen metadata and must
not be presented as evidence of an actual runtime model or supplier bill.

The Engine stores no reported amount/currency. Configured price estimation is a
consumer concern: preserve unknowns and explicit immutable price/model premises,
round once per actual turn, and never reconstruct turn costs from flow totals.
Metering reads and alerts do not implement a financial circuit breaker.
