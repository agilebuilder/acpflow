# Contributing

Build with Rust stable (1.89 or newer) and the native platform C toolchain. SQLite is bundled.

Python 3 must be available as `python` on the test PATH; ACP wire peers launch that exact command. With the macOS developer-tools launcher, a task-local executable wrapper can run `exec /usr/bin/python3 "$@"`.

Before proposing a change, run:

```sh
cargo fmt --check
cargo build --locked --all-features --bins
cargo test --locked -- --test-threads=1
cargo test --locked --all-features -- --test-threads=1
cargo clippy --locked --all-features --all-targets -- -D warnings
python -m unittest discover -s scripts -p 'test_*.py'
```

The test-hooks feature enables the deterministic official-SDK test Agent and destructive fault tests. These tests do not call a model. Real-runtime acceptance is separate; use the dedicated disposable directories described in README and never point it at a working project.

Preserve strict rejection of unknown or unsupported YAML fields. Changes to persistence must retain append-event → update-state → commit → external-action ordering, hash-chain integrity, frozen input and replay semantics. Add behavioral tests for contract, recovery and path constraints. Passing unit tests alone is not evidence of real runtime compatibility.

Examples must contain synthetic data. Do not include credentials, customer data, transcripts, local runtime configuration, machine-specific paths, or non-public product documents. Keep execution data outside the source repository. The crate file list is deliberately limited; review and update it explicitly when adding publishable files.

Protocol workspace checks do not restrict Agent-native tools. Never describe the working directory as an OS security boundary. Before publishing, configure a verified repository/security channel and actually run the target-platform CI. Contributions use Apache-2.0; see LICENSE and SECURITY.md.

## Documentation and language

English is primary for public guides, source comments, new commit messages and PRs. Keep `README.md` as the English entry and `README.zh-CN.md` as its Chinese companion, with reciprocal links. Update both when changing capability, setup, status or security claims; planned features must not be described as implemented. Add selected translated guides under `docs/zh-CN/` only when maintained. Review public inventory, package includes and links when adding docs.

Preserve multilingual user content and Unicode fixtures. Frozen definitions, historical acceptance and protocol identifiers are not translated. Agent-facing prompts are behavioral inputs: changes need the relevant contract/regression review, not a documentation-only label. Keep historical verification associated with its revision/platform; ignored tests are never passes. Do not apply a blanket ban on non-English characters in tests/examples.

## Releases

Use a local topic branch. Maintainers review a sanitized release candidate after stage acceptance; ordinary development branches are not pushed. Run `python scripts/public_gate.py` and the full platform checks. CI must pass before merging into protected main. Tags, public visibility and registry publication require separate approval; publish remains disabled. Never include internal records or local execution data in source or commit history.
