# Trusted Windows secret-Agent owner

This Rust embedding configuration is a limited Windows checkpoint. It uses the existing native secret-Agent protocol and an explicitly unlocked Vault; it does not enable Agent workflows in MCP, the sidecar, or ACP transport configuration.

Create an `Arc<UnlockedVault>` for the same physical database, then pass `SecretAgentHost::windows(vault, absolute_launcher_path)` to `Integration::with_secret_agent_host`. This trusted in-process capability is neither serializable nor supplied by catalog data or a bearer token. The database must already have the explicit offline guard2 upgrade. A different database, missing native host, unsupported platform or unsupported graph is rejected before new admission.

Supported graphs must contain a secret Agent, give every Agent a nonempty secret declaration, and contain no Code, fan-out or loop region. Auto-approve Agent permission is refused. Existing Gate/Approval semantics remain guarded. Mixed graphs containing a legacy plain Agent are refused by this capability. These are checkpoint gates; they do not remove the remaining complete integration obligations.

Catalog revisions freeze secret declarations and native deployment metadata. Each newly admitted run freezes authentic Vault references in its creation transaction. Replay verifies the historical frozen reference projection rather than resolving current aliases or changing an old revision. Catalog registration does not unlock the Vault or freeze references for future runs.

Before aborting the async driver, retain the `LiveController`. Internal carrier owners also retain the strong Engine handle before dropping their live driver. Revoke callback authority, stop and join the async driver, then call `Control::stop_runtime_after_quarantine`. The path stops owned local work and the Runtime pool, confirms the durable Fence, and uses the existing authenticated native exit, callback drain and credential-vacancy receipt to write only the exact native Close bookkeeping. An initial Busy Fence is not success; stop retries it after the driver releases the flow lock.

Success of this limited native close keeps the nonterminal business state, operation lock and frozen revision pins. It does not publish Detached, authorize another Runtime, complete an interrupted node, restore live authority or enable attach. Missing proofs and uncertain commits remain fenced. The cleanup receipt and operation lock remain held while an uncertain commit is reconciled against a new authenticated read-only snapshot; staged rows on the writing connection cannot prove durable closure.

The Windows path also retains a genuine Accepted from an already-entered native handshake before releasing that producer's callback Lease. Dropping the async parent cannot discard this identity. After actual kill/wait, credential release and callback drain, same-origin retirement serializes late Own/readback/Close bookkeeping. Own does not grant a Runtime authorization or sending permit. Concurrent cleanup re-reads the committed record instead of applying a stale Own after Close.

Linux revocation, Mac cleanup, their platform-specific late ownership, complete family recovery, cold/double-death, final Detached and epoch attach require their remaining implementation and platform evidence. New plain no-Vault custody has a separate approval boundary.
