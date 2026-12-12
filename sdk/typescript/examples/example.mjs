// Shared only by the public examples. All credentials stay inside the SDK.
import { Client, IntegrationError } from "../dist/client.js";
import { createInterface } from "node:readline";

// Business status alone does not prove native retirement. Successful output is
// deliberately nullable until the retained owner has completed cleanup.
export const terminal = snapshot => snapshot.operation.controllerPhase === "detached" &&
  ["succeeded", "failed", "cancelled"].includes(snapshot.operation.status) &&
  (snapshot.operation.status !== "succeeded" || snapshot.output !== null);

export async function openExample(allowContinue = false) {
  const [file, workflow, revision, key, action, ...extra] = process.argv.slice(2);
  if (!file || !workflow || !revision || !/^[!-~]{1,128}$/.test(key ?? "") || extra.length ||
      (action !== undefined && (!allowContinue || action !== "continue"))) {
    throw new Error("usage: credential-file workflow revision reusable-key" + (allowContinue ? " [continue]" : ""));
  }
  const client = await Client.fromCredentialFile(file);
  // A failed/lost response is not automatically retried. Run again with the
  // SAME key, workflow, revision and input to observe the original operation.
  const started = await client.start({ v: 1, action: "start", workflow, revision, input: {}, idempotencyKey: key });
  console.log(JSON.stringify({ operationId: started.operation.operationId, status: started.operation.status }));
  return { client, operation: started.operation.operationId, action };
}

export function prompt() {
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const lines = input[Symbol.asyncIterator]();
  return {
    async ask(message) {
      console.log(message);
      const line = await lines.next();
      return line.done ? "leave" : line.value.trim().toLowerCase();
    },
    close() { input.close(); },
  };
}

// Observing a timeout never cancels, restarts or attaches an operation.
export async function waitFor(client, operation, predicate) {
  const deadline = Date.now() + 30_000;
  for (;;) {
    const snapshot = await client.inspect(operation);
    if (predicate(snapshot)) return snapshot;
    if (!["active", "fenced", "quiescing", "detached"].includes(snapshot.operation.controllerPhase)) {
      throw new Error("owner_not_active");
    }
    if (Date.now() >= deadline) throw new Error("observation_deadline");
    await new Promise(resolve => setTimeout(resolve, 100));
  }
}

export function pendingApproval(snapshot) {
  if (snapshot.operation.status !== "waiting_human" || !Array.isArray(snapshot.approvals) || snapshot.approvals.length !== 1 ||
      (snapshot.permissions?.length ?? 0) || (snapshot.questions?.length ?? 0)) throw new Error("expected_demo_approval");
  const approval = snapshot.approvals[0];
  if (approval?.kind !== "approval" || approval.status !== "pending" || approval.operationId !== snapshot.operation.operationId ||
      approval.controllerEpoch !== snapshot.operation.controllerEpoch || typeof approval.requestId !== "string" ||
      !Number.isSafeInteger(approval.generation) || approval.generation < 1) throw new Error("expected_demo_approval");
  return approval;
}

export function show(snapshot) {
  console.log(JSON.stringify(snapshot)); // Public snapshot only, never the client or credential.
}

export function stopped(error) {
  if (error instanceof IntegrationError) {
    console.error(`Request refused: ${error.detail.code} (${error.detail.correlationId}).`);
  } else {
    console.error("Example stopped. Check arguments, service and current operation; reuse the original key. No automatic retry or cancellation occurred.");
  }
  process.exitCode = 1;
}
