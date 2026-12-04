import { readProtectedFile } from "./protected-file.js";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type FlowStatus = "pending" | "running" | "waiting_human" | "waiting_signal" | "succeeded" | "failed" | "cancelled";
export interface Operation {
  operationId: string; flowId: string; workflow: string; revision: string;
  status: FlowStatus; controllerEpoch: number;
  controllerPhase: "fenced" | "active" | "quiescing" | "detached";
}
export interface Start { v: 1; action: "start"; workflow: string; revision: string; input: Json; idempotencyKey: string }
export interface Control { v: 1; action: "attach" | "continue" | "cancel" | "detach"; operationId: string; controllerEpoch: number }
export interface Decision { v: 1; action: "decide"; operationId: string; controllerEpoch: number; requestId: string; generation: number; decision: "approve" | "reject"; comment?: string }
export interface Answer { v: 1; action: "answer_question"; operationId: string; controllerEpoch: number; requestId: string; generation: number; outcome: "accept" | "decline" | "cancel"; data?: Record<string, string | number | boolean> }
export interface Snapshot { v: 1; operation: Operation; output: Json; usage: Json; approvals?: Json[]; permissions?: Json[]; questions?: Json[]; continuationRequired?: boolean }
export interface Progress { storeId: string; flowId: string; eventId: string; seq: string; nodeId: string; attempt: number; status: string }
export interface EventPage { v: 1; projectionVersion: 1; items: Progress[]; cursor: string; caughtUp: boolean; snapshot: Snapshot }
export interface ExpiredPage { v: 1; operationId: string; after: string | null; retainedFloor: string; restart: string; snapshot: Snapshot }
export interface MachineError { v: 1; code: string; correlationId: string; retryable: boolean; operationId?: string }
export class IntegrationError extends Error {
  constructor(readonly detail: MachineError, readonly status: number) { super(detail.code); this.name = "IntegrationError"; }
}
/** Authorized replacement view. Reading it never restarts or mutates a flow. */
export class CursorExpiredError extends IntegrationError {
  constructor(detail: MachineError, readonly view: ExpiredPage) { super(detail, 409); this.name = "CursorExpiredError"; }
}
interface Credential { v: 1; origin: string; principal: string; token: string }

function object(value: unknown): value is Record<string, unknown> { return !!value && typeof value === "object" && !Array.isArray(value); }
function keys(value: Record<string, unknown>, required: string[], optional: string[] = []): boolean {
  return required.every(key => Object.hasOwn(value, key)) && Object.keys(value).every(key => required.includes(key) || optional.includes(key));
}
function machineError(value: unknown): value is MachineError {
  return object(value) && keys(value, ["v", "code", "correlationId", "retryable"], ["operationId"]) && value.v === 1 && typeof value.code === "string" && /^[a-z][a-z0-9_]{0,63}$/.test(value.code) && typeof value.correlationId === "string" && /^[a-f0-9]{32}$/.test(value.correlationId) && typeof value.retryable === "boolean" && (value.operationId === undefined || (typeof value.operationId === "string" && /^op_[a-f0-9]{32}$/.test(value.operationId)));
}
const natural = (value: unknown) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
function cursor(value: unknown): value is string {
  return typeof value === "string" && /^rp1_[a-f0-9]{64}_(0|[1-9][0-9]{0,18})$/.test(value) && BigInt(value.slice(value.lastIndexOf("_") + 1)) <= 9223372036854775807n;
}
function jsonValue(value: unknown): boolean {
  const pending = [value];
  while (pending.length) {
    const next = pending.pop();
    if (next === null || typeof next === "string" || typeof next === "boolean") continue;
    if (typeof next === "number") { if (!Number.isFinite(next)) return false; continue; }
    if (Array.isArray(next)) { for (const item of next) pending.push(item); continue; }
    if (object(next)) { for (const item of Object.values(next)) pending.push(item); continue; }
    return false;
  }
  return true;
}
function snapshot(value: unknown, operationId: string): value is Snapshot {
  if (!object(value) || !keys(value, ["v", "operation", "output", "usage"]) || value.v !== 1) return false;
  const operation = value.operation;
  if (!object(operation) || !keys(operation, ["operationId", "flowId", "workflow", "revision", "status", "controllerEpoch", "controllerPhase"]) || operation.operationId !== operationId || typeof operation.flowId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(operation.flowId) || typeof operation.workflow !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(operation.workflow) || typeof operation.revision !== "string" || !/^[a-f0-9]{64}$/.test(operation.revision) || (typeof operation.status !== "string" || !["pending", "running", "waiting_human", "waiting_signal", "succeeded", "failed", "cancelled"].includes(operation.status)) || !natural(operation.controllerEpoch) || (typeof operation.controllerPhase !== "string" || !["fenced", "active", "quiescing", "detached"].includes(operation.controllerPhase))) return false;
  const output = value.output;
  if (output !== null && (!object(output) || !keys(output, ["text", "structured", "stopReason", "errorClass"]) || typeof output.text !== "string" || !jsonValue(output.structured) || (typeof output.stopReason !== "string" || !["end_turn", "max_tokens", "max_turns", "refused", "cancelled", "error", "code_error"].includes(output.stopReason)) || (output.errorClass !== null && (typeof output.errorClass !== "string" || !["transient", "permanent"].includes(output.errorClass))))) return false;
  const usage = value.usage;
  if (!object(usage) || !keys(usage, ["input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "turns"]) || !natural(usage.turns)) return false;
  return ["input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens"].every(key => {
    const total = usage[key];
    return object(total) && keys(total, ["known_sum", "complete", "unknown_turns", "source"]) && natural(total.known_sum) && typeof total.complete === "boolean" && natural(total.unknown_turns) && total.source === "acp_reported_usage";
  });
}
function replayPage(value: unknown, operationId: string): value is EventPage {
  if (!object(value) || !keys(value, ["v", "projectionVersion", "items", "cursor", "caughtUp", "snapshot"]) || value.v !== 1 || value.projectionVersion !== 1 || !Array.isArray(value.items) || value.items.length > 128 || !cursor(value.cursor) || typeof value.caughtUp !== "boolean" || !snapshot(value.snapshot, operationId)) return false;
  return value.items.every(item => object(item) && keys(item, ["storeId", "flowId", "eventId", "seq", "nodeId", "attempt", "status"]) && typeof item.storeId === "string" && /^[a-f0-9]{32}$/.test(item.storeId) && typeof item.flowId === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(item.flowId) && typeof item.eventId === "string" && item.eventId.length > 0 && item.eventId.length <= 512 && typeof item.seq === "string" && /^[1-9][0-9]{0,18}$/.test(item.seq) && BigInt(item.seq) <= 9223372036854775807n && typeof item.nodeId === "string" && item.nodeId.length > 0 && item.nodeId.length <= 512 && natural(item.attempt) && (item.attempt as number) > 0 && (item.attempt as number) <= 4294967295 && typeof item.status === "string" && ["in_progress", "completed", "failed"].includes(item.status));
}
function expiration(value: unknown, operationId: string, after: string | null): value is ExpiredPage {
  if (!object(value) || !keys(value, ["v", "operationId", "after", "retainedFloor", "restart", "snapshot"]) || value.v !== 1 || value.operationId !== operationId || value.after !== after || typeof value.retainedFloor !== "string" || !/^[1-9][0-9]{0,18}$/.test(value.retainedFloor) || BigInt(value.retainedFloor) > 9223372036854775807n || !cursor(value.restart) || value.restart.slice(value.restart.lastIndexOf("_") + 1) !== value.retainedFloor || !snapshot(value.snapshot, operationId)) return false;
  return after === null || (cursor(after) && BigInt(after.slice(after.lastIndexOf("_") + 1)) < BigInt(value.retainedFloor));
}
function origin(value: string): boolean {
  try { const url = new URL(value); const ipv4 = url.hostname.split("."); const local = url.hostname === "[::1]" || (ipv4.length === 4 && ipv4[0] === "127" && ipv4.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)); return url.origin === value && url.protocol === "http:" && local && !!url.port && !url.username && !url.password; } catch { return false; }
}
const id = (value: string) => { if (!/^op_[a-f0-9]{32}$/.test(value)) throw new Error("invalid_request"); return value; };

/** Node22+ client. Tokens come only from an explicitly selected private file. */
export class Client {
  #credential: Credential;
  private constructor(credential: Credential) { this.#credential = credential; }
  static async fromCredentialFile(path: string): Promise<Client> {
    let material: unknown;
    try { material = JSON.parse(await readProtectedFile(path)); } catch { throw new Error("credential_file_refused"); }
    if (!object(material) || Object.keys(material).sort().join(",") !== "origin,principal,token,v" || material.v !== 1 || typeof material.origin !== "string" || !origin(material.origin) || typeof material.principal !== "string" || !/^pr_[a-f0-9]{32}$/.test(material.principal) || typeof material.token !== "string" || !/^[a-f0-9]{64}$/.test(material.token)) throw new Error("credential_file_refused");
    return new Client(material as unknown as Credential);
  }
  async #request<T>(path: string, body?: Start | Control | Decision | Answer, replay?: { operationId: string; after: string | null }): Promise<T> {
    const encoded = body === undefined ? undefined : JSON.stringify(body);
    if (encoded !== undefined && new TextEncoder().encode(encoded).length > 1048576) throw new Error("body_too_large");
    let response: Response;
    try {
      response = await fetch(this.#credential.origin + path, {
        method: body === undefined ? "GET" : "POST", body: encoded,
        headers: { Authorization: `Bearer ${this.#credential.principal}:${this.#credential.token}`, ...(encoded === undefined ? {} : { "Content-Type": "application/json" }) },
        redirect: "error", credentials: "omit", signal: AbortSignal.timeout(30_000),
      });
    } catch { throw new Error("transport_unavailable"); }
    if (!response.body || response.headers.get("content-type") !== "application/json") throw new Error("invalid_response");
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = []; let length = 0;
    try {
      for (;;) { const next = await reader.read(); if (next.done) break; length += next.value.length; if (length > 1048576) throw new Error("output_too_large"); chunks.push(next.value); }
    } finally { await reader.cancel().catch(() => {}); }
    const bytes = new Uint8Array(length); let at = 0; for (const chunk of chunks) { bytes.set(chunk, at); at += chunk.length; }
    let value: unknown; try { value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { throw new Error("invalid_response"); }
    if (object(value) && value.kind === "cursor_expired") {
      if (response.status !== 409 || replay === undefined || !keys(value, ["v", "kind", "error", "view"]) || value.v !== 1 || !machineError(value.error) || value.error.code !== "cursor_expired" || value.error.retryable || value.error.operationId !== replay.operationId || !expiration(value.view, replay.operationId, replay.after)) throw new Error("invalid_response");
      throw new CursorExpiredError(value.error, value.view);
    }
    if (!response.ok) {
      if (!machineError(value) || value.code === "cursor_expired") throw new Error("invalid_response");
      throw new IntegrationError(value, response.status);
    }
    if (replay !== undefined && !replayPage(value, replay.operationId)) throw new Error("invalid_response");
    return value as T;
  }
  start(request: Start): Promise<{ v: 1; operation: Operation }> { return this.#request("/v1/operations", request); }
  inspect(operationId: string): Promise<Snapshot> { return this.#request(`/v1/operations/${id(operationId)}`); }
  events(operationId: string, after?: string): Promise<EventPage> {
    if (after !== undefined && !cursor(after)) throw new Error("invalid_cursor");
    return this.#request(`/v1/operations/${id(operationId)}/events${after === undefined ? "" : `?after=${after}`}`, undefined, { operationId, after: after ?? null });
  }
  control(request: Control): Promise<Snapshot | { v: 1; operation: Operation }> { return this.#request(`/v1/operations/${id(request.operationId)}/${request.action}`, request); }
  decide(request: Decision): Promise<Json> { return this.#request(`/v1/operations/${id(request.operationId)}/decisions`, request); }
  answer(request: Answer): Promise<Json> { return this.#request(`/v1/operations/${id(request.operationId)}/answers`, request); }
}
