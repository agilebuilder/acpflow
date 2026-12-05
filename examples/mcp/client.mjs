// Standalone public consumer. No ACPFlow internals or third-party dependencies.
import { spawn } from "node:child_process";
import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { createInterface } from "node:readline";

const [server, profile, mode, tool, key, inputFile, ...extra] = process.argv.slice(2);
if (!server || !isAbsolute(server) || !profile || !isAbsolute(profile) || extra.length ||
    !["list", "call"].includes(mode) ||
    (mode === "list" ? tool !== undefined : !tool || !/^[!-~]{1,128}$/.test(key ?? "") || !inputFile)) {
  console.error("usage: node client.mjs ABS_SERVER ABS_PROFILE list | call TOOL REUSABLE_KEY INPUT_JSON");
  process.exit(2);
}

const CAP = 1024 * 1024;
const display = value => console.log(JSON.stringify(value));
const human = createInterface({ input: process.stdin, crlfDelay: Infinity });
const lines = human[Symbol.asyncIterator]();
const pending = new Map();
let serial = 0, activeCall, interrupted = false, buffer = Buffer.alloc(0), fatal;
let formInFlight = false;
const child = spawn(server, ["--profile", profile], { stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
display({ serverStarted: child.pid });
// Keep protocol records on stdout. Redirect this example's stdout/stderr to
// retain complete records; do not use secret inputs or enter credentials.
let diagnosticBytes = 0;
child.stderr.on("data", bytes => {
  diagnosticBytes += bytes.length;
  if (diagnosticBytes > CAP) return fail(new Error("diagnostic_limit"));
  process.stderr.write(bytes);
});
function fail(error) {
  fatal ??= error;
  for (const { reject } of pending.values()) reject(fatal);
  pending.clear();
}
child.on("error", () => fail(new Error("server_spawn_failed")));
const exited = new Promise(resolve => child.on("close", (code, signal) => {
  fail(new Error("server_closed")); resolve({ code, signal });
}));
function send(message) {
  if (fatal) throw fatal;
  const frame = JSON.stringify(message) + "\n";
  if (Buffer.byteLength(frame) > CAP) throw new Error("frame_limit");
  display({ sent: message });
  child.stdin.write(frame);
}
child.stdin.on("error", () => fail(new Error("server_input_closed")));
function request(method, params) {
  const id = ++serial;
  const promise = new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
  try { send({ jsonrpc: "2.0", id, method, params }); }
  catch (error) { pending.delete(id); throw error; }
  return { id, promise };
}
async function ask(prompt, choices) {
  process.stderr.write(prompt + "\n");
  const next = await lines.next();
  if (next.done) return undefined;
  const value = next.value.trim();
  if (!choices.includes(value)) throw new Error("invalid_choice");
  return value;
}
let interruptDone;
const interruption = new Promise(resolve => { interruptDone = resolve; });
async function form(message) {
  if (formInFlight || activeCall === undefined || message.params?.mode !== "form" ||
      message.params?.requestedSchema?.properties?.decision?.enum?.join(",") !== "approve,reject") {
    throw new Error("unsupported_form");
  }
  formInFlight = true;
  const decision = await ask("Untrusted business content is in the received form. Never enter credentials. Choose approve / reject / interrupt / dismiss:",
    ["approve", "reject", "interrupt", "dismiss"]);
  if (decision === "interrupt") {
    send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: activeCall } });
    await request("ping", {}).promise;
    interrupted = true;
    interruptDone({ interrupted: true, durableCancellation: false });
  } else if (decision === "approve" || decision === "reject") {
    const confirmation = await ask("Submit this decision and let the SERVER issue its separate Continue? submit / dismiss:", ["submit", "dismiss"]);
    send({ jsonrpc: "2.0", id: message.id, result: confirmation === "submit"
      ? { action: "accept", content: { decision } } : { action: "cancel" } });
  } else {
    send({ jsonrpc: "2.0", id: message.id, result: { action: "cancel" } });
  }
  formInFlight = false;
}
function receive(message) {
  display({ received: message });
  if (message.jsonrpc !== "2.0") throw new Error("invalid_protocol");
  if (message.method) {
    if (message.method !== "elicitation/create" || message.id === undefined) throw new Error("unsupported_server_message");
    void form(message).catch(fail);
    return;
  }
  const waiter = pending.get(message.id);
  if (!waiter || (Object.hasOwn(message, "result") === Object.hasOwn(message, "error"))) throw new Error("unexpected_response");
  pending.delete(message.id);
  waiter.resolve(message);
}
child.stdout.on("data", bytes => {
  try {
    buffer = Buffer.concat([buffer, bytes]);
    for (;;) {
      const newline = buffer.indexOf(10);
      if (newline === -1) break;
      if (newline + 1 > CAP) throw new Error("frame_limit");
      const line = buffer.subarray(0, newline);
      buffer = buffer.subarray(newline + 1);
      receive(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(line)));
    }
    if (buffer.length >= CAP) throw new Error("frame_limit");
  } catch { fail(new Error("invalid_server_frame")); }
});
const timer = setTimeout(() => {
  fail(new Error("example_90s_deadline"));
  child.stdin.end();
  human.close();
}, 90_000);
function result(message) {
  if (message.error) {
    display({ outcome: "protocol_error", code: message.error.code });
    process.exitCode = 1;
    return undefined;
  }
  return message.result;
}
async function observeExit(milliseconds) {
  let deadline;
  try {
    return await Promise.race([exited, new Promise(resolve => {
      deadline = setTimeout(() => resolve(null), milliseconds);
    })]);
  } finally { clearTimeout(deadline); }
}
try {
  const initialized = result(await request("initialize", { protocolVersion: "2025-11-25", capabilities: { elicitation: { form: {} } }, clientInfo: { name: "acpflow-public-mcp-example", version: "1" } }).promise);
  if (initialized?.protocolVersion !== "2025-11-25") throw new Error("version_refused");
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  const catalog = result(await request("tools/list", {}).promise);
  if (!Array.isArray(catalog?.tools)) throw new Error("catalog_unavailable");
  display({ tools: catalog.tools });
  if (mode === "call") {
    if (!catalog.tools.some(entry => entry.name === tool)) throw new Error("tool_not_discovered");
    const handle = await open(inputFile, "r");
    let input;
    try {
      if ((await handle.stat()).size > CAP / 2) throw new Error("input_limit");
      input = JSON.parse(await handle.readFile("utf8"));
    } finally { await handle.close(); }
    const call = request("tools/call", { name: tool, arguments: { input, idempotencyKey: key } });
    activeCall = call.id;
    const response = await Promise.race([call.promise, interruption]);
    if (response.interrupted) display(response);
    else {
      const value = result(response);
      if (value?.isError) { display({ outcome: "tool_error", content: value.content }); process.exitCode = 1; }
      else if (value) {
        const text = value.content?.find(item => item.type === "text")?.text;
        // The server serializes this identical wrapper into its text content.
        if (JSON.stringify(JSON.parse(text)) !== JSON.stringify(value.structuredContent) || value.structuredContent?.status !== "succeeded") throw new Error("invalid_final_output");
        display({ outcome: "succeeded", ...value.structuredContent });
      }
    }
  }
} catch {
  display({ outcome: "example_failed", retryAutomatically: false });
  process.exitCode = 1;
} finally {
  clearTimeout(timer);
  human.close();
  child.stdin.end();
  let terminal = await observeExit(35_000);
  let killRequested = false;
  if (!terminal) {
    killRequested = child.kill();
    terminal = await observeExit(5_000);
    // An inherited pipe can outlive the direct child. Keep its actual PID in
    // the result, release only our pipe endpoints and do not await close again.
    if (!terminal) {
      child.stdin.destroy(); child.stdout.destroy(); child.stderr.destroy();
      child.unref();
    }
    process.exitCode = 1;
  }
  display({ serverExit: terminal, serverPid: child.pid, killRequested, interrupted, cleanupCertified: false });
  if (!terminal || terminal.code !== 0 || buffer.length) process.exitCode = 1;
}
