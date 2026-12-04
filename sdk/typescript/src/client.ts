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
export interface MachineError { v: 1; code: string; correlationId: string; retryable: boolean; operationId?: string }
export class IntegrationError extends Error {
  constructor(readonly detail: MachineError, readonly status: number) { super(detail.code); this.name = "IntegrationError"; }
}
interface Credential { v: 1; origin: string; principal: string; token: string }

function object(value: unknown): value is Record<string, unknown> { return !!value && typeof value === "object" && !Array.isArray(value); }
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
  async #request<T>(path: string, body?: Start | Control | Decision | Answer): Promise<T> {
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
    if (!response.ok) {
      if (!object(value) || value.v !== 1 || typeof value.code !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(value.code) || typeof value.correlationId !== "string" || !/^[a-f0-9]{32}$/.test(value.correlationId) || typeof value.retryable !== "boolean" || Object.keys(value).some(key => !["v", "code", "correlationId", "retryable", "operationId"].includes(key))) throw new Error("invalid_response");
      throw new IntegrationError(value as unknown as MachineError, response.status);
    }
    return value as T;
  }
  start(request: Start): Promise<{ v: 1; operation: Operation }> { return this.#request("/v1/operations", request); }
  inspect(operationId: string): Promise<Snapshot> { return this.#request(`/v1/operations/${id(operationId)}`); }
  events(operationId: string, after?: string): Promise<EventPage> {
    if (after !== undefined && !/^rp1_[a-f0-9]{64}_\d+$/.test(after)) throw new Error("invalid_cursor");
    return this.#request(`/v1/operations/${id(operationId)}/events${after === undefined ? "" : `?after=${after}`}`);
  }
  control(request: Control): Promise<Snapshot | { v: 1; operation: Operation }> { return this.#request(`/v1/operations/${id(request.operationId)}/${request.action}`, request); }
  decide(request: Decision): Promise<Json> { return this.#request(`/v1/operations/${id(request.operationId)}/decisions`, request); }
  answer(request: Answer): Promise<Json> { return this.#request(`/v1/operations/${id(request.operationId)}/answers`, request); }
}
