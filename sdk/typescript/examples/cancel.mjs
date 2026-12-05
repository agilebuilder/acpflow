// Cancellation is demonstrated only while approval-code.json awaits its first
// decision: its Code node cannot run before that decision and explicit Continue.
import { openExample, pendingApproval, prompt, show, stopped, terminal, waitFor } from "./example.mjs";

async function run() {
  const { client, operation } = await openExample();
  const waiting = await waitFor(client, operation, snapshot => terminal(snapshot) || snapshot.operation.status === "waiting_human");
  if (terminal(waiting)) { show(waiting); return; }
  pendingApproval(waiting);
  show(waiting);
  const input = prompt();
  try {
    const choice = await input.ask("Type cancel to cancel this waiting operation, or leave (or EOF) to keep waiting:");
    if (choice === "leave") return;
    if (choice !== "cancel") throw new Error("invalid_choice");
    const current = await client.inspect(operation);
    pendingApproval(current); // Do not cancel if the decision raced this prompt.
    await client.control({ v: 1, action: "cancel", operationId: operation, controllerEpoch: current.operation.controllerEpoch });
    show(await waitFor(client, operation, snapshot => terminal(snapshot)));
  } finally { input.close(); }
}
await run().catch(stopped);
