// node examples/run.mjs <absolute-private-credential-file> <workflow> <revision> <reusable-key>
import { Client } from "../dist/client.js";
const [file, workflow, revision, key, ...extra] = process.argv.slice(2);
if (!file || !workflow || !revision || !/^[!-~]{1,128}$/.test(key ?? "") || extra.length) throw new Error("usage: credential-file workflow revision reusable-key");
const client = await Client.fromCredentialFile(file);
const started = await client.start({ v: 1, action: "start", workflow, revision, input: {}, idempotencyKey: key });
const operation = started.operation.operationId;
let cursor;
for (;;) {
  const page = await client.events(operation, cursor);
  cursor = page.cursor;
  const snapshot = await client.inspect(operation);
  if (["succeeded", "failed", "cancelled", "waiting_human", "waiting_signal"].includes(snapshot.operation.status)) {
    console.log(JSON.stringify(snapshot));
    break;
  }
  await new Promise(resolve => setTimeout(resolve, 100));
}
