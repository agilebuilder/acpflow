# Plain Agent custody metadata

The `agent_process::plain_model` API describes value-free Windows Job and Linux
cgroup deployment metadata. This is a metadata preview: it does not enable
plain Agent dispatch, allocate native resources, authorize a prompt, or enable
controller recovery. Existing Agent and secret execution paths are unchanged.

Use `Descriptor::parse` for untrusted metadata bytes. It enforces the 1 MiB
limit, rejects duplicate or unknown keys and floating-point numbers, and checks
closed markers, digest formats, deployment references and backend consistency.
An asset contains only its absolute path, SHA-256 and byte length (1 byte through
1 GiB). It contains no environment values, credentials or Vault references.

`Deployment::validate_local` additionally rejects an executor for another host
platform. Neither shape validation nor local validation opens an asset or proves
that its bytes, native identity or lifetime are trustworthy. Those checks belong
to the qualified native executor before execution is enabled.

## Fingerprints

The model implements the deployment, runtime, scope, node-descriptor and exact
definition-snapshot domains. Each fingerprint is lowercase SHA-256 over the
ASCII domain, one zero byte, and canonical compact UTF-8 JSON. Object keys are
sorted; array order and Unicode spelling are preserved. A definition fingerprint
includes the exact snapshot string, so changing its whitespace changes the hash.
Inherited authentication and environment values are never inputs.

For example:

```rust
use acpflow::{agent_process::plain_model, definition::Runtime};

let runtime = Runtime {
    command: "demo".into(),
    args: vec![],
    idle_ttl: "5m".into(),
    secret_env_allowlist: vec![],
};
assert_eq!(
    plain_model::runtime_fingerprint(&runtime).unwrap(),
    "4d799a99296a5cff53923c1379f5df51ac016d063f210e46c4964cbf94a15136"
);
```

A fingerprint is an identity commitment, not a launch permit or cleanup receipt.
The dynamic request/origin protocol, frozen catalog admission and actual native
execution require their own implementation and qualification. macOS uses a
separate deployment and authentication contract; neither backend above admits it.
