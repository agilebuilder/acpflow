# Security policy

Do not put credentials, customer data or live execution databases in public issues.

When this repository becomes public, the repository owner must enable GitHub Private vulnerability reporting and verify the **Security → Advisories → Report a vulnerability** channel. Until that channel is visibly available, use an existing confidential channel with the maintainer; do not assume that private reporting has already been enabled. The owner verifies this during the visibility change, separately from the initial private push.

The JavaScript worker has no network, undeclared filesystem or host-environment access and enforces its configured resource controls. These controls do not sandbox Agent-native shell commands or tools. Workspace path validation is not an OS containment boundary and cannot eliminate every race involving another process replacing filesystem objects.

SQLite execution state contains sensitive inputs, outputs, session credentials and progress. Keep it and lifetime-state files outside source control with restricted filesystem access. Redaction is not encrypted storage or a secrets vault; exact matching cannot recognize all encoded or derived values. Requested business output files are not redacted diagnostic logs.

Recovery may resend unfinished work. Agent side effects are at-least-once; use application-level idempotency. Process diagnostics record observed descendants and creation identities and do not constitute full OS containment or a complete exit proof.

This early version has no production support or vulnerability-response SLA. Report the affected source version, platform and a synthetic reproducer without secrets.
