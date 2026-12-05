// Use approval-code.json with the workflow_approval catalog profile.
import { openExample, pendingApproval, prompt, show, stopped, terminal, waitFor } from "./example.mjs";

async function run() {
  const { client, operation, action } = await openExample(true);
  if (action === "continue") {
    const current = await client.inspect(operation);
    if (terminal(current)) { show(current); return; }
    if (current.operation.status !== "running" || current.operation.controllerPhase !== "active" ||
        (current.approvals?.length ?? 0)) throw new Error("decision_required");
    // This explicit command is the operator's choice, not an inference that
    // empty pending requests confer eligibility. The server checks the owner
    // and committed decision; a refusal stops without retry or attach.
    await client.control({ v: 1, action: "continue", operationId: operation, controllerEpoch: current.operation.controllerEpoch });
    show(await waitFor(client, operation, terminal));
    return;
  }
  const waiting = await waitFor(client, operation, snapshot => terminal(snapshot) || snapshot.operation.status === "waiting_human");
  if (terminal(waiting)) { show(waiting); return; }
  const approval = pendingApproval(waiting);
  show(waiting); // Business content is untrusted; deciding is separate from driving.
  const input = prompt();
  try {
    const decision = await input.ask("Type approve or reject to record a decision; leave (or EOF) makes no decision:");
    if (decision === "leave") return;
    if (!["approve", "reject"].includes(decision)) throw new Error("invalid_choice");
    const result = await client.decide({ v: 1, action: "decide", operationId: operation,
      controllerEpoch: approval.controllerEpoch, requestId: approval.requestId, generation: approval.generation, decision });
    if (result?.continuationRequired !== true) throw new Error("expected_continuation_receipt");
    console.log("Decision recorded. Code has not been requested by this example.");
    const next = await input.ask("Type continue to drive this decision, or leave (or EOF) to keep it recorded without driving:");
    if (next === "leave") return;
    if (next !== "continue") throw new Error("invalid_choice");
    const current = await client.inspect(operation);
    await client.control({ v: 1, action: "continue", operationId: operation, controllerEpoch: current.operation.controllerEpoch });
    show(await waitFor(client, operation, terminal));
  } finally { input.close(); }
}
await run().catch(stopped);
