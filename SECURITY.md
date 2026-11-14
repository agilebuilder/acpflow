# Security

This is an unreleased development snapshot. There are no maintained production releases or published support commitments yet.

Workspace path constraints apply only to requests passing through the ACP client's protocol handlers. They do not restrict Agent-native shell commands or other local tools. Path checking also does not eliminate races with another process replacing a filesystem link between validation and access.

Keep runtime configuration and execution data outside the source repository. SQLite recovery state contains plaintext inputs, outputs, session credentials and progress excerpts; restrict filesystem access to it. Audit text/raw tool payloads and recognized sensitive fields are redacted, but this is not encrypted storage or a secrets vault. A requested output-envelope file is business data, not a redacted diagnostic log.

Recovery may resend an unfinished prompt. It does not provide exactly-once Agent side effects. Use task-level idempotency conventions where side effects matter. Process-tree acceptance records observed descendants and creation identities; it is not an OS containment mechanism.

Do not include secrets, customer data, or live credentials in issue reports. A public repository and confidential vulnerability-reporting channel have not been established. Before any public release, maintainers must configure private vulnerability reporting or publish a verified security contact, and update this document. Until then, report sensitive issues only through an existing confidential communication channel with the maintainer.
