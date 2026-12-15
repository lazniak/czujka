// Streamable HTTP binding for POST /mcp: era detection, header validation (2026-07-28 request metadata),
// mapping JSON-RPC outcomes to HTTP status codes. Uses only the McpModule contract plus the optional
// protocolVersion field our own dispatcher understands.

import type { McpModule } from "../core/contracts.ts";
import type { McpCallContext } from "./index.ts";
import { ALL_VERSIONS, ERR, isKnownVersion, isModernVersion, META_CLIENT_CAPS, META_VERSION } from "./versions.ts";

export interface McpHttpOutcome {
  status: number;
  /** null: no body (202). */
  body: unknown | null;
}

type Json = Record<string, unknown>;

function isObj(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function idOf(body: unknown): string | number | null {
  if (!isObj(body)) return null;
  const id = body.id;
  return typeof id === "string" || (typeof id === "number" && Number.isInteger(id)) ? id : null;
}

function err(body: unknown, status: number, code: number, message: string, data?: unknown): McpHttpOutcome {
  const error: Json = { code, message };
  if (data !== undefined) error.data = data;
  return { status, body: { jsonrpc: "2.0", id: idOf(body), error } };
}

/** Decodes the 2026-07-28 Base64 sentinel "=?base64?...?=". Returns null for malformed input. */
export function decodeHeaderValue(v: string): string | null {
  if (v.startsWith("=?base64?") && v.endsWith("?=") && v.length >= 11) {
    const b64 = v.slice(9, -2);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) return null;
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(b64, "base64"));
    } catch {
      return null;
    }
  }
  // Plain values: visible ASCII and space/tab only (RFC 9110 field values).
  if (!/^[\x20-\x7E\t]*$/.test(v)) return null;
  return v;
}

/** Encodes a value for Mcp-Name / Mcp-Param-* (used by the stdio bridge). */
export function encodeHeaderValue(v: string): string {
  const plain = /^[\x21-\x7E]([\x20-\x7E]*[\x21-\x7E])?$/.test(v) && !(v.startsWith("=?base64?") && v.endsWith("?="));
  return plain ? v : `=?base64?${Buffer.from(v, "utf8").toString("base64")}?=`;
}

/** Version the stdio bridge reports (x-czujka-bridge-version): a short version token, else null (unknown). */
export function bridgeVersionOf(headers: Headers): string | null {
  const v = headers.get("x-czujka-bridge-version");
  return v !== null && /^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$/.test(v) ? v : null;
}

const NAMED_METHODS: Record<string, "name" | "uri"> = { "tools/call": "name", "prompts/get": "name", "resources/read": "uri" };

function isNotificationOrResponse(body: Json): boolean {
  return !("id" in body) || !("method" in body);
}

/**
 * Handles one parsed POST /mcp body. headers: the request headers (Host/Origin/auth already checked).
 * transport and client come from the caller (the stdio bridge marks its requests).
 */
export async function handleMcpPost(mcp: McpModule, body: unknown, headers: Headers, base: { client: string | null; transport: "http" | "stdio"; principal?: string; remote?: string; bridgeVersion?: string | null }): Promise<McpHttpOutcome> {
  const hv = headers.get("mcp-protocol-version");
  const single = isObj(body) ? body : null;
  const params = single && isObj(single.params) ? single.params : null;
  const meta = params && isObj(params._meta) ? params._meta : null;
  const method = single && typeof single.method === "string" ? single.method : null;
  const modern = method !== "initialize" && ((meta !== null && META_VERSION in meta) || isModernVersion(hv) || method === "server/discover");
  if (base.transport === "stdio") base = { ...base, bridgeVersion: bridgeVersionOf(headers) };

  if (modern && single && !isNotificationOrResponse(single)) {
    const metaVersion = meta?.[META_VERSION];
    if (hv === null) return err(body, 400, ERR.HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version header is required");
    if (typeof metaVersion !== "string") return err(body, 400, ERR.INVALID_PARAMS, `Missing required _meta field ${META_VERSION}`);
    if (hv !== metaVersion) return err(body, 400, ERR.HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version header does not match _meta protocolVersion");
    if (!isModernVersion(metaVersion)) return err(body, 400, ERR.UNSUPPORTED_VERSION, "Unsupported protocol version", { supported: [...ALL_VERSIONS], requested: metaVersion.slice(0, 64) });
    if (!isObj(meta?.[META_CLIENT_CAPS])) return err(body, 400, ERR.INVALID_PARAMS, `Missing required _meta field ${META_CLIENT_CAPS}`);
    const hm = headers.get("mcp-method");
    if (hm === null) return err(body, 400, ERR.HEADER_MISMATCH, "Header mismatch: Mcp-Method header is required");
    if (hm !== method) return err(body, 400, ERR.HEADER_MISMATCH, "Header mismatch: Mcp-Method header does not match the body method");
    const field = method ? NAMED_METHODS[method] : undefined;
    if (field) {
      const raw = headers.get("mcp-name");
      if (raw === null) return err(body, 400, ERR.HEADER_MISMATCH, "Header mismatch: Mcp-Name header is required for this method");
      const decoded = decodeHeaderValue(raw);
      if (decoded === null) return err(body, 400, ERR.HEADER_MISMATCH, "Header mismatch: Mcp-Name header has invalid characters or encoding");
      if (decoded !== params?.[field]) return err(body, 400, ERR.HEADER_MISMATCH, `Header mismatch: Mcp-Name header does not match params.${field}`);
    }
    const ctx: McpCallContext = { ...base, protocolVersion: metaVersion };
    const res = await mcp.handle(body, ctx);
    if (res === null) return { status: 202, body: null };
    const code = isObj(res) && isObj(res.error) ? res.error.code : null;
    if (code === ERR.METHOD_NOT_FOUND) return { status: 404, body: res };
    if (code === ERR.HEADER_MISMATCH || code === ERR.UNSUPPORTED_VERSION || code === ERR.MISSING_CLIENT_CAPABILITY || code === ERR.INVALID_REQUEST || code === ERR.PARSE) return { status: 400, body: res };
    if (code === ERR.INVALID_PARAMS && typeof (res as { error: { message?: unknown } }).error.message === "string" && String((res as { error: { message: string } }).error.message).startsWith("Missing required _meta")) return { status: 400, body: res };
    return { status: 200, body: res };
  }

  // Legacy era (initialize handshake, 2024-11-05 .. 2025-11-25), plus notifications and client responses.
  if (hv !== null && !isKnownVersion(hv)) return err(body, 400, ERR.UNSUPPORTED_VERSION, "Unsupported protocol version", { supported: [...ALL_VERSIONS], requested: hv.slice(0, 64) });
  const version = method === "initialize" ? undefined : (hv ?? "2025-03-26");
  const ctx: McpCallContext = version === undefined ? { ...base } : { ...base, protocolVersion: version };
  const res = await mcp.handle(body, ctx);
  if (res === null) return { status: 202, body: null };
  const code = isObj(res) && isObj(res.error) ? res.error.code : null;
  if (code === ERR.INVALID_REQUEST || code === ERR.PARSE) return { status: 400, body: res };
  return { status: 200, body: res };
}
