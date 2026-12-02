// Shared helpers for MCP tests: request builders for both eras and a deliberately simple, independent
// JSON Schema checker (not the server's own validator), used to check the server's schemas and answers.

import type { Running } from "../http/fixtures.ts";

export const MODERN = "2026-07-28";

export async function post(r: Running, body: unknown, headers: Record<string, string> = {}): Promise<{ status: number; json: any; headers: Headers; text: string }> {
  const res = await fetch(`${r.base}/mcp`, {
    method: "POST",
    headers: { Authorization: `Bearer ${r.token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null, headers: res.headers, text };
}

export function legacy(r: Running, id: number | string | null, method: string, params?: unknown, version?: string) {
  const body: Record<string, unknown> = { jsonrpc: "2.0", method };
  if (id !== null) body.id = id;
  if (params !== undefined) body.params = params;
  return post(r, body, version ? { "MCP-Protocol-Version": version } : {});
}

export function metaFor(client = "test-client", version = MODERN) {
  return {
    "io.modelcontextprotocol/protocolVersion": version,
    "io.modelcontextprotocol/clientInfo": { name: client, version: "1.0.0" },
    "io.modelcontextprotocol/clientCapabilities": {},
  };
}

export function modern(r: Running, id: number | string, method: string, params: Record<string, unknown> = {}, opts: { headers?: Record<string, string>; omit?: string[]; version?: string } = {}) {
  const version = opts.version ?? MODERN;
  const body = { jsonrpc: "2.0", id, method, params: { ...params, _meta: metaFor("test-client", version) } };
  const h: Record<string, string> = { "MCP-Protocol-Version": version, "Mcp-Method": method };
  if (method === "tools/call" || method === "prompts/get") h["Mcp-Name"] = String(params.name);
  if (method === "resources/read") h["Mcp-Name"] = String(params.uri);
  for (const k of opts.omit ?? []) delete h[k];
  return post(r, body, { ...h, ...(opts.headers ?? {}) });
}

// ---------------------------------------------------------------- independent schema checks

const ALLOWED_KEYWORDS = new Set(["type", "description", "properties", "required", "additionalProperties", "items", "enum", "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems", "pattern", "default", "title"]);
const FORBIDDEN = ["$ref", "$defs", "definitions", "oneOf", "anyOf", "allOf", "not", "if", "then", "else"];

/** Problems in an input schema: forbidden keywords, open objects, untyped nodes, arrays without items. */
export function inputSchemaProblems(s: any, path = "$"): string[] {
  const out: string[] = [];
  if (typeof s !== "object" || s === null || Array.isArray(s)) return [`${path}: not an object`];
  for (const k of Object.keys(s)) {
    if (FORBIDDEN.includes(k)) out.push(`${path}: forbidden ${k}`);
    else if (!ALLOWED_KEYWORDS.has(k)) out.push(`${path}: unexpected keyword ${k}`);
  }
  if (!s.type) out.push(`${path}: no type`);
  if (s.type === "object") {
    if (s.additionalProperties !== false) out.push(`${path}: additionalProperties must be false`);
    for (const r of s.required ?? []) if (!s.properties?.[r]) out.push(`${path}: required ${r} not in properties`);
    for (const [k, v] of Object.entries(s.properties ?? {})) out.push(...inputSchemaProblems(v, `${path}.${k}`));
  }
  if (s.type === "array") {
    if (!s.items) out.push(`${path}: array without items`);
    else out.push(...inputSchemaProblems(s.items, `${path}[]`));
  }
  if (s.pattern) {
    try {
      new RegExp(s.pattern, "u");
    } catch {
      out.push(`${path}: bad pattern`);
    }
  }
  return out;
}

function typeOf(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  return typeof v;
}

/** Does value conform to schema (type, required, enum, properties, items)? Returns problems. */
export function conforms(s: any, v: unknown, path = "$"): string[] {
  const out: string[] = [];
  if (s.type) {
    const types: string[] = Array.isArray(s.type) ? s.type : [s.type];
    const t = typeOf(v);
    if (!types.some((x) => x === t || (x === "number" && t === "integer"))) return [`${path}: ${t} is not ${types.join("|")}`];
  }
  if (s.enum && !s.enum.includes(v)) out.push(`${path}: not in enum`);
  if (s.type === "object" || (s.properties && typeOf(v) === "object")) {
    const o = v as Record<string, unknown>;
    for (const r of s.required ?? []) if (!(r in o)) out.push(`${path}.${r}: missing`);
    for (const [k, sub] of Object.entries(s.properties ?? {})) if (k in o) out.push(...conforms(sub, o[k], `${path}.${k}`));
  }
  if (s.items && Array.isArray(v)) v.forEach((x, i) => out.push(...conforms(s.items, x, `${path}[${i}]`)));
  return out;
}

/** Text with every <untrusted_advisory_text>...</untrusted_advisory_text> block removed. */
export function outsideWrappers(t: string): string {
  return t.replace(/<untrusted_advisory_text>[\s\S]*?<\/untrusted_advisory_text>/g, "");
}
