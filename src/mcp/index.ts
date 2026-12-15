// MCP server: one JSON-RPC dispatcher for both protocol eras (legacy initialize-based and stateless 2026-07-28).
// Transport-neutral: the HTTP binding (http-binding.ts) and the stdio bridge (stdio.ts) feed it messages.
// No server-to-client requests (no sampling, elicitation or roots), no sessions, no subscriptions.

import { APP_NAME, MCP_SERVER_NAME, VERSION } from "../core/config.ts";
import type { McpModule, Modules } from "../core/contracts.ts";
import { logEvent, updateEventData } from "../core/db.ts";
import { CzujkaError } from "../core/types.ts";
import { GUIDE, INSTRUCTIONS, PROMPTS, RESOURCES } from "./content.ts";
import { validate } from "./jsonschema.ts";
import { cleanShort, finalText, isShortToken, sanitizeDeep, shapeAbsPath, shapeLabel, shapeToken } from "./text.ts";
import { TOOLS, UsageError, type Rendered, type ToolDef, type ToolEnv, type ToolOutput } from "./tools.ts";
import { ALL_VERSIONS, ERR, hasStructuredContent, isModernVersion, LATEST_LEGACY, LEGACY_VERSIONS, META_CLIENT_CAPS, META_CLIENT_INFO, META_SERVER_INFO, META_VERSION, allowsBatch } from "./versions.ts";

/** Context the transports pass. Wider than the contract's ctx: protocolVersion comes from the HTTP header. */
export interface McpCallContext {
  client: string | null;
  transport: "http" | "stdio";
  /** Version from the MCP-Protocol-Version header (legacy requests after initialize). */
  protocolVersion?: string;
  /** Who authenticated the request ("token", "anonymous"): part of the rate-limit key. */
  principal?: string;
  /** Address of the connection (always loopback): the other part of the rate-limit key. */
  remote?: string;
  /** stdio bridge only: the version the bridge binary reports; null when it reports none (an older binary). */
  bridgeVersion?: string | null;
}

/** Notification and event code when a client talks through a bridge binary of another version. */
export const OLD_BRIDGE_CODE = "mcp.old_bridge";
/** V-16: summary event once a client (or the daemon) has used its notices of the day. */
export const OLD_BRIDGE_FLOOD_CODE = "mcp.old_bridge_flood";
/** V-16: most old-bridge notifications per client and day, and per day for the whole daemon. */
const OLD_BRIDGE_PER_CLIENT_DAY = 3;
const OLD_BRIDGE_PER_DAY = 20;
/** V-16: most audit events for versions past the caps, per client and day and for the daemon (the log stays bounded). */
const OLD_BRIDGE_AUDIT_CLIENT = 20;
const OLD_BRIDGE_AUDIT_DAY = 100;

/** Total characters of one tool answer (text blocks plus structured JSON). Bigger answers are cut and paged. */
export const MAX_RESULT_CHARS = 60_000;
/**
 * S-18: per credential and connection address (principal + remote address). The client name is declared by the
 * client and never part of the key: a new name per call would be a new bucket. All agents that use the token share
 * one bucket on 127.0.0.1, so the limit is generous; anonymous callers (mcp.requireToken off) get their own.
 */
export const TOOL_CALLS_PER_MINUTE = 1200;
/** Backstop for all callers together. */
export const TOOL_CALLS_PER_MINUTE_TOTAL = 2400;
/** At most this many tracked clients; the least recently seen is forgotten first. */
const MAX_RATE_KEYS = 200;
/** Tools that start a scan: at most one per JSON-RPC batch. */
const HEAVY_TOOLS = new Set(["scan_project", "system_scan"]);
const LIST_TTL_MS = 3_600_000;

type Json = Record<string, unknown>;
type Id = string | number;

function rpcError(id: Id | null, code: number, message: string, data?: unknown): Json {
  return { jsonrpc: "2.0", id, error: data === undefined ? { code, message } : { code, message, data } };
}

function rpcResult(id: Id, result: Json): Json {
  return { jsonrpc: "2.0", id, result };
}

function isObj(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function validId(v: unknown): v is Id {
  return (typeof v === "string" && v.length <= 200) || (typeof v === "number" && Number.isInteger(v));
}

/** Client name for the audit log: letters, digits and . @ + - only (anything else becomes "_"). */
function clientLabel(name: unknown): string | null {
  if (typeof name !== "string" || !name.trim()) return null;
  return cleanShort(name, 64).replace(/[^A-Za-z0-9.@+-]/g, "_");
}

/** Client name shown to a person in the old-bridge notice: letters, digits, spaces and . @ + - _ only. */
function bridgeClient(name: unknown): string | null {
  if (typeof name !== "string" || !name.trim()) return null;
  return cleanShort(name, 64).replace(/[^\p{L}\p{N} .@+_-]/gu, "_").trim() || null;
}

class RpcFailure extends Error {
  constructor(
    public readonly code: number,
    message: string,
    public readonly data?: unknown,
  ) {
    super(message);
  }
}

interface Era {
  modern: boolean;
  version: string;
  client: string;
  /** Rate-limit key: principal + connection address (never the self-declared client name). */
  rateKey: string;
}

export function createMcp(modules: Modules): McpModule {
  const { core } = modules;
  const log = core.log.child("mcp");
  const serverInfo = { name: MCP_SERVER_NAME, title: APP_NAME, version: VERSION };
  const calls = new Map<string, number[]>();
  const allCalls: number[] = [];

  function toolDescriptor(t: ToolDef, version: string): Json {
    const d: Json = { name: t.name, description: t.description, inputSchema: t.inputSchema };
    if (hasStructuredContent(version)) {
      d.title = t.title;
      d.outputSchema = t.outputSchema;
    }
    if (version !== "2024-11-05") d.annotations = t.annotations;
    return d;
  }

  function capabilities(): Json {
    // Honest: static lists, no change notifications, no subscriptions, no logging.
    return { tools: {}, prompts: {}, resources: {} };
  }

  function rateLimited(key: string, now: number): boolean {
    while (allCalls.length && allCalls[0]! < now - 60_000) allCalls.shift();
    let mine = calls.get(key);
    if (mine) calls.delete(key); // re-inserted below: Map order = least recently seen first
    else mine = [];
    while (mine.length && mine[0]! < now - 60_000) mine.shift();
    calls.set(key, mine);
    while (calls.size > MAX_RATE_KEYS) calls.delete(calls.keys().next().value!);
    if (mine.length >= TOOL_CALLS_PER_MINUTE || allCalls.length >= TOOL_CALLS_PER_MINUTE_TOTAL) return true;
    mine.push(now);
    allCalls.push(now);
    return false;
  }

  function measure(r: Rendered): number {
    return r.text.length + JSON.stringify(r.data).length;
  }

  function fit(out: ToolOutput, maxDetail: number): Rendered {
    if (!("list" in out)) {
      const r = { text: out.text, data: sanitizeDeep(out.data, maxDetail) as Json };
      if (measure(r) > MAX_RESULT_CHARS) r.text = r.text.slice(0, Math.max(1000, MAX_RESULT_CHARS - JSON.stringify(r.data).length - 200)) + "\n[answer cut to the size limit]";
      return r;
    }
    const items = out.list.map((x) => sanitizeDeep(x, maxDetail));
    const sane = (r: Rendered): Rendered => ({ text: r.text, data: sanitizeDeep(r.data, maxDetail) as Json });
    const full = sane(out.render(items, null));
    if (measure(full) <= MAX_RESULT_CHARS) return full;
    let lo = 0;
    let hi = items.length - 1;
    let best = sane(out.render([], { shown: 0, total: items.length }));
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const r = sane(out.render(items.slice(0, mid), { shown: mid, total: items.length }));
      if (measure(r) <= MAX_RESULT_CHARS) {
        best = r;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    return best;
  }

  /** code: stable error code for clients and tests (also in the audit log), in _meta. */
  function errorResult(text: string, code?: string): Json {
    return { content: [{ type: "text", text: finalText(text) }], isError: true, ...(code ? { _meta: { "czujka/errorCode": code } } : {}) };
  }

  /**
   * U-25: refusals by the rate limit, one counting row per caller and minute (the rate-limit key, never the declared
   * client name, which may change per call): key|minute -> row id and counts.
   */
  const refused = new Map<string, { id: number; count: number; tools: Record<string, number>; clients: string[] }>();

  function auditRateLimited(era: Era, tool: string, now: number): void {
    const minute = Math.floor(now / 60_000);
    const key = `${era.rateKey}|${minute}`;
    const data = (r: { count: number; tools: Record<string, number>; clients: string[] }) => ({ outcome: "rate_limited", minute: new Date(minute * 60_000).toISOString(), count: r.count, tools: r.tools, clients: r.clients });
    try {
      const row = refused.get(key);
      if (row) {
        row.count++;
        if (Object.keys(row.tools).length < 20 || tool in row.tools) row.tools[tool] = (row.tools[tool] ?? 0) + 1;
        if (row.clients.length < 10 && !row.clients.includes(era.client)) row.clients.push(era.client);
        updateEventData(core.db, row.id, data(row));
        return;
      }
      for (const k of refused.keys()) if (!k.endsWith(`|${minute}`)) refused.delete(k);
      const fresh = { id: 0, count: 1, tools: { [tool]: 1 }, clients: [era.client] };
      fresh.id = logEvent(core.db, "mcp", "mcp.rate_limited", data(fresh), { actor: `mcp:${era.client}`, level: "warn" });
      if (refused.size < MAX_RATE_KEYS) refused.set(key, fresh);
    } catch (e) {
      log.warn("audit_failed", { error: String(e) });
    }
  }

  function audit(client: string, tool: string, ms: number, outcome: string, extra: Json): void {
    try {
      logEvent(core.db, "mcp", "mcp.tool_call", { tool, ms, outcome, ...extra }, { actor: `mcp:${client}`, level: outcome === "internal_error" ? "error" : outcome === "unknown_tool" ? "warn" : "info" });
    } catch (e) {
      log.warn("audit_failed", { error: String(e) });
    }
  }

  /** U-29: calls other than a known tool are logged too (list, resource reads, unknown tools), never their arguments. */
  function auditMethod(era: Era, code: string, data: Json, level: "info" | "warn" = "info"): void {
    try {
      logEvent(core.db, "mcp", code, { client: era.client, ...data }, { actor: `mcp:${era.client}`, level });
    } catch (e) {
      log.warn("audit_failed", { error: String(e) });
    }
  }

  /**
   * Installer case: an AI client keeps the old `czujka mcp` binary (renamed czujka.exe.old-*) and restarts it. The
   * bridge reports its version; another version than this daemon's raises one notification per client and version
   * ("restart the client"), and the first bridge of the current version from that client marks it read.
   */
  const bridgesSeen = new Map<string, string>();
  /** V-16: a day's notices of this kind, in total and per client (a forged client can report any number of versions). */
  const bridgeDay = { day: "", total: 0, suppressed: 0, capped: false, clients: new Map<string, { notified: number; suppressed: number; summarised: boolean }>() };
  function noteBridge(rawClient: string, reported: string | null | undefined): void {
    // V-16: both values come from whoever holds the token: the client name as a short token (shapeActor's rule), the
    // version in a version's shape, and at most one notification per reported version and day
    const client = /^[A-Za-z0-9 .@+_-]{1,64}$/.test(rawClient) && isShortToken(rawClient) ? rawClient : "unknown";
    const version = reported && /^[0-9A-Za-z.+-]{1,32}$/.test(reported) ? reported : "unknown";
    if (bridgesSeen.get(client) === version) return;
    if (bridgesSeen.size > MAX_RATE_KEYS) bridgesSeen.clear();
    bridgesSeen.set(client, version);
    try {
      const now = core.now();
      if (version === VERSION) {
        core.db.run(`UPDATE notification SET read_at = ? WHERE code = ? AND read_at IS NULL AND json_extract(params, '$.client') = ?`, [now, OLD_BRIDGE_CODE, client]);
        return;
      }
      const params = { client, version, current: VERSION };
      const day = new Date(now).toISOString().slice(0, 10);
      if (bridgeDay.day !== day) {
        bridgeDay.day = day;
        bridgeDay.total = 0;
        bridgeDay.suppressed = 0;
        bridgeDay.capped = false;
        bridgeDay.clients.clear();
      }
      // at most OLD_BRIDGE_PER_CLIENT_DAY notices per client and OLD_BRIDGE_PER_DAY in all; the rest is only audited,
      // with one summary event per client (and one for the whole daemon) instead of a notice per version
      let mine = bridgeDay.clients.get(client);
      if (!mine && bridgeDay.clients.size < MAX_RATE_KEYS) {
        mine = { notified: 0, suppressed: 0, summarised: false };
        bridgeDay.clients.set(client, mine);
      }
      const clientCapped = !mine || mine.notified >= OLD_BRIDGE_PER_CLIENT_DAY;
      const dayCapped = bridgeDay.total >= OLD_BRIDGE_PER_DAY;
      if (clientCapped || dayCapped) {
        if (mine && clientCapped && !mine.summarised) {
          mine.summarised = true;
          logEvent(core.db, "mcp", OLD_BRIDGE_FLOOD_CODE, { client, notified: mine.notified, limit: OLD_BRIDGE_PER_CLIENT_DAY }, { actor: `mcp:${client}`, level: "warn" });
        }
        if (dayCapped && !bridgeDay.capped) {
          bridgeDay.capped = true;
          logEvent(core.db, "mcp", OLD_BRIDGE_FLOOD_CODE, { client: "*", notified: bridgeDay.total, limit: OLD_BRIDGE_PER_DAY }, { actor: "mcp:*", level: "warn" });
        }
        if (bridgeDay.suppressed < OLD_BRIDGE_AUDIT_DAY && (!mine || mine.suppressed < OLD_BRIDGE_AUDIT_CLIENT)) {
          bridgeDay.suppressed++;
          if (mine) mine.suppressed++;
          logEvent(core.db, "mcp", OLD_BRIDGE_CODE, { ...params, suppressed: true }, { actor: `mcp:${client}`, level: "warn" });
        }
        return;
      }
      const row = core.db
        .query<{ id: number; ts: number }, [number, string, string, string]>(
          `INSERT INTO notification (ts, level, code, project_id, finding_id, params, read_at, dedupe) VALUES (?, 'warn', ?, NULL, NULL, ?, NULL, ?)
           ON CONFLICT(dedupe) DO NOTHING RETURNING id, ts`,
        )
        .get(now, OLD_BRIDGE_CODE, JSON.stringify(params), `${OLD_BRIDGE_CODE}:${version}:${VERSION}:${day}`);
      if (!row) return;
      mine!.notified++;
      bridgeDay.total++;
      logEvent(core.db, "mcp", OLD_BRIDGE_CODE, params, { actor: `mcp:${client}`, level: "warn" });
      core.bus.emit("notification", { id: row.id, ts: row.ts, level: "warn", code: OLD_BRIDGE_CODE, projectId: null, findingId: null, params, readAt: null });
    } catch (e) {
      log.warn("bridge_note_failed", { error: String(e) });
    }
  }

  async function callTool(params: Json, era: Era): Promise<Json> {
    if (typeof params.name !== "string") {
      audit(era.client, "[invalid]", 0, "unknown_tool", {});
      throw new RpcFailure(ERR.INVALID_PARAMS, "tools/call needs params.name (string)");
    }
    const tool = TOOLS.find((t) => t.name === params.name);
    if (!tool) {
      // the name is the caller's: a short plain token, else a placeholder (the log is read by people and agents)
      audit(era.client, /^[A-Za-z0-9_.-]{1,64}$/.test(params.name) ? params.name : "[invalid]", 0, "unknown_tool", {});
      throw new RpcFailure(ERR.INVALID_PARAMS, `Unknown tool: ${cleanShort(params.name, 100)}`);
    }
    const args = params.arguments === undefined || params.arguments === null ? {} : params.arguments;
    if (!isObj(args)) throw new RpcFailure(ERR.INVALID_PARAMS, "tools/call params.arguments must be an object");
    const started = performance.now();
    const now = core.now();
    const extra: Json = {};
    if (Array.isArray(args.packages)) extra.packages = args.packages.length;
    if (rateLimited(era.rateKey, now)) {
      auditRateLimited(era, tool.name, now);
      return errorResult(`Too many Czujka tool calls (limit ${TOOL_CALLS_PER_MINUTE} per minute). Wait a minute and retry; batch packages into one check_packages call.`, "mcp.rate_limited");
    }
    const issues = validate(tool.inputSchema, args);
    if (issues.length) {
      audit(era.client, tool.name, 0, "invalid_arguments", extra);
      return errorResult(`Invalid arguments for ${tool.name}: ${issues.map((i) => `${i.path} ${i.problem}`).join("; ")}. Fix the arguments and call again (see the tool's inputSchema).`, "tool.invalid_arguments");
    }
    const maxDetail = core.setting("mcp.maxDetailChars");
    const env: ToolEnv = { modules, actor: `mcp:${era.client}`, maxDetail, now };
    try {
      const out = await tool.run(args, env);
      const r = fit(out, maxDetail);
      const project = isObj(r.data.project) && typeof r.data.project.name === "string" ? r.data.project.name : undefined;
      if (project) extra.project = project;
      audit(era.client, tool.name, Math.round(performance.now() - started), "ok", extra);
      const text = finalText(r.text);
      if (hasStructuredContent(era.version)) return { content: [{ type: "text", text }], structuredContent: r.data, isError: false };
      return { content: [{ type: "text", text }, { type: "text", text: JSON.stringify(r.data) }], isError: false };
    } catch (e) {
      const ms = Math.round(performance.now() - started);
      if (e instanceof UsageError) {
        audit(era.client, tool.name, ms, "usage_error", { ...extra, code: e.code });
        return errorResult(e.message, e.code);
      }
      if (e instanceof CzujkaError && e.status < 500) {
        audit(era.client, tool.name, ms, "refused", { ...extra, code: e.code });
        return errorResult(`Czujka refused the request: ${e.code}${Object.keys(e.data).length ? ` ${cleanShort(JSON.stringify(e.data), 300)}` : ""}. Check the arguments; czujka_status shows the server state.`, e.code);
      }
      log.error("tool_failed", { tool: tool.name, error: e instanceof Error ? (e.stack ?? e.message) : String(e) });
      audit(era.client, tool.name, ms, "internal_error", extra);
      return errorResult("Czujka hit an internal error (details are in its local log). Retry once; if it persists, tell the user to run: czujka doctor");
    }
  }

  async function readResource(uri: string, era: Era): Promise<Json> {
    const res = RESOURCES.find((r) => r.uri === uri);
    if (!res) {
      if (era.modern) throw new RpcFailure(ERR.INVALID_PARAMS, "Resource not found", { uri: cleanShort(uri, 300) });
      throw new RpcFailure(ERR.LEGACY_RESOURCE_NOT_FOUND, "Resource not found", { uri: cleanShort(uri, 300) });
    }
    let text: string;
    const maxDetail = core.setting("mcp.maxDetailChars");
    if (res.uri === "czujka://guide") text = GUIDE;
    else if (res.uri === "czujka://status") {
      const status = TOOLS.find((t) => t.name === "czujka_status")!;
      const out = fit(await status.run({}, { modules, actor: `mcp:${era.client}`, maxDetail, now: core.now() }), maxDetail);
      text = JSON.stringify(out.data, null, 2);
    } else {
      // N-08: names and paths come from folder names: shaped or quoted, never bare.
      // U-06: a listing is a status answer too: a stored gate that cannot be shown to be current is never a PASS
      const staleOf = (id: string, kind: string): boolean => {
        if (kind !== "repo") return false;
        try {
          return modules.engine.isStale ? modules.engine.isStale(id) : true;
        } catch {
          return true;
        }
      };
      const projects = modules.engine.listProjects().map((p) => ({ p, stale: staleOf(p.project.id, p.project.kind) })).map(({ p, stale }) => ({
        id: p.project.id,
        name: shapeLabel(p.project.name),
        path: shapeAbsPath(p.project.path),
        kind: p.project.kind,
        light: p.light,
        blocked: p.blocked || stale,
        stale,
        blockReasons: [...(p.blockReasons ?? []), ...(stale ? ["project.stale"] : [])].map((x) => shapeToken(x)),
        lastScanStatus: p.lastScanStatus ?? p.project.lastScanStatus ?? null,
        open: p.open,
        overdue: p.overdue,
        components: p.components,
        lastScanAt: p.project.lastScanAt,
      }));
      text = JSON.stringify(sanitizeDeep({ projects }, maxDetail), null, 2);
    }
    const ttlMs = res.uri === "czujka://guide" ? LIST_TTL_MS : 0;
    return { contents: [{ uri: res.uri, mimeType: res.mimeType, text }], ...(era.modern ? { ttlMs, cacheScope: "private" } : {}) };
  }

  function getPrompt(params: Json): Json {
    const p = PROMPTS.find((x) => x.name === params.name);
    if (!p) throw new RpcFailure(ERR.INVALID_PARAMS, `Unknown prompt: ${cleanShort(String(params.name), 100)}`);
    const raw = params.arguments === undefined ? {} : params.arguments;
    if (!isObj(raw)) throw new RpcFailure(ERR.INVALID_PARAMS, "prompts/get params.arguments must be an object of strings");
    const args: Record<string, string> = {};
    for (const a of p.arguments) {
      const v = raw[a.name];
      if (v === undefined || v === "") {
        if (a.required) throw new RpcFailure(ERR.INVALID_PARAMS, `Missing required argument: ${a.name}`);
        continue;
      }
      if (typeof v !== "string") throw new RpcFailure(ERR.INVALID_PARAMS, `Argument ${a.name} must be a string`);
      args[a.name] = v.slice(0, 2000);
    }
    return { description: p.description, messages: [{ role: "user", content: { type: "text", text: p.render(args) } }] };
  }

  async function dispatch(method: string, params: Json, era: Era): Promise<Json> {
    switch (method) {
      case "tools/list":
        auditMethod(era, "mcp.tools_list", { outcome: "ok", count: TOOLS.length });
        return { tools: TOOLS.map((t) => toolDescriptor(t, era.version)), ...(era.modern ? { ttlMs: LIST_TTL_MS, cacheScope: "private" } : {}) };
      case "tools/call":
        return callTool(params, era);
      case "prompts/list":
        return {
          prompts: PROMPTS.map((p) => ({ name: p.name, ...(hasStructuredContent(era.version) ? { title: p.title } : {}), description: p.description, arguments: p.arguments })),
          ...(era.modern ? { ttlMs: LIST_TTL_MS, cacheScope: "private" } : {}),
        };
      case "prompts/get":
        return getPrompt(params);
      case "resources/list":
        return {
          resources: RESOURCES.map((r) => ({ uri: r.uri, name: r.name, ...(hasStructuredContent(era.version) ? { title: r.title } : {}), description: r.description, mimeType: r.mimeType })),
          ...(era.modern ? { ttlMs: LIST_TTL_MS, cacheScope: "private" } : {}),
        };
      case "resources/templates/list":
        return { resourceTemplates: [], ...(era.modern ? { ttlMs: LIST_TTL_MS, cacheScope: "private" } : {}) };
      case "resources/read": {
        const uri = typeof params.uri === "string" && RESOURCES.some((r) => r.uri === params.uri) ? params.uri : "[unknown]";
        const started = performance.now();
        if (typeof params.uri !== "string") {
          auditMethod(era, "mcp.resource_read", { uri, outcome: "invalid_arguments", ms: 0 }, "warn");
          throw new RpcFailure(ERR.INVALID_PARAMS, "resources/read needs params.uri (string)");
        }
        try {
          const out = await readResource(params.uri, era);
          auditMethod(era, "mcp.resource_read", { uri, outcome: "ok", ms: Math.round(performance.now() - started) });
          return out;
        } catch (e) {
          auditMethod(era, "mcp.resource_read", { uri, outcome: e instanceof RpcFailure ? "not_found" : "internal_error", ms: Math.round(performance.now() - started) }, "warn");
          throw e;
        }
      }
    }
    if (era.modern && method === "server/discover") {
      return { supportedVersions: [...ALL_VERSIONS], capabilities: capabilities(), instructions: INSTRUCTIONS, ttlMs: LIST_TTL_MS, cacheScope: "private" };
    }
    if (!era.modern && method === "ping") return {};
    throw new RpcFailure(ERR.METHOD_NOT_FOUND, `Method not found: ${cleanShort(method, 100)}`);
  }

  async function handleOne(msg: unknown, ctx: McpCallContext): Promise<Json | null> {
    if (!isObj(msg)) return rpcError(null, ERR.INVALID_REQUEST, "Invalid Request: expected a JSON-RPC object");
    const id = msg.id;
    const hasId = "id" in msg;
    if (msg.jsonrpc !== "2.0") return rpcError(hasId && validId(id) ? id : null, ERR.INVALID_REQUEST, 'Invalid Request: jsonrpc must be "2.0"');
    if (!("method" in msg)) {
      // A response from the client (we never send requests, so it is simply accepted).
      if ("result" in msg || "error" in msg) return null;
      return rpcError(hasId && validId(id) ? id : null, ERR.INVALID_REQUEST, "Invalid Request: no method");
    }
    if (typeof msg.method !== "string" || !msg.method) return rpcError(hasId && validId(id) ? id : null, ERR.INVALID_REQUEST, "Invalid Request: method must be a string");
    const method = msg.method;
    if (!hasId) return null; // notifications: initialized, cancelled, anything else is accepted and ignored
    if (!validId(id)) return rpcError(null, ERR.INVALID_REQUEST, "Invalid Request: id must be a string or an integer");
    if (msg.params !== undefined && !isObj(msg.params)) return rpcError(id, ERR.INVALID_PARAMS, "params must be an object");
    const params = (msg.params ?? {}) as Json;
    const meta = isObj(params._meta) ? params._meta : null;

    if (ctx.transport === "stdio") {
      const info = method === "initialize" && isObj(params.clientInfo) ? params.clientInfo : isObj(meta?.[META_CLIENT_INFO]) ? (meta?.[META_CLIENT_INFO] as Json) : {};
      noteBridge(bridgeClient(info.name) ?? bridgeClient(ctx.client) ?? "unknown", ctx.bridgeVersion);
    }

    try {
      if (method === "initialize") {
        const requested = params.protocolVersion;
        const version = typeof requested === "string" && LEGACY_VERSIONS.includes(requested) ? requested : LATEST_LEGACY;
        const info = isObj(params.clientInfo) ? params.clientInfo : {};
        log.info("initialize", { client: clientLabel(info.name) ?? clientLabel(ctx.client) ?? "unknown", requested: typeof requested === "string" ? cleanShort(requested, 32) : null, version });
        return rpcResult(id, { protocolVersion: version, capabilities: capabilities(), serverInfo, instructions: INSTRUCTIONS });
      }

      const modern = (meta !== null && META_VERSION in meta) || isModernVersion(ctx.protocolVersion) || method === "server/discover";
      if (modern) {
        const v = meta?.[META_VERSION];
        if (typeof v !== "string") return rpcError(id, ERR.INVALID_PARAMS, `Missing required _meta field ${META_VERSION}`);
        if (!isModernVersion(v)) return rpcError(id, ERR.UNSUPPORTED_VERSION, "Unsupported protocol version", { supported: [...ALL_VERSIONS], requested: cleanShort(v, 64) });
        if (!isObj(meta?.[META_CLIENT_CAPS])) return rpcError(id, ERR.INVALID_PARAMS, `Missing required _meta field ${META_CLIENT_CAPS}`);
        const info = isObj(meta?.[META_CLIENT_INFO]) ? (meta?.[META_CLIENT_INFO] as Json) : {};
        const client = clientLabel(info.name) ?? clientLabel(ctx.client) ?? "unknown";
        const era: Era = { modern: true, version: v, client, rateKey: `${ctx.principal ?? "anonymous"}|${ctx.remote ?? ctx.transport}` };
        const result = await dispatch(method, params, era);
        return rpcResult(id, { resultType: "complete", ...result, _meta: { ...(isObj(result._meta) ? result._meta : {}), [META_SERVER_INFO]: serverInfo } });
      }

      const client = clientLabel(ctx.client) ?? "unknown";
      const era: Era = { modern: false, version: ctx.protocolVersion ?? "2025-03-26", client, rateKey: `${ctx.principal ?? "anonymous"}|${ctx.remote ?? ctx.transport}` };
      return rpcResult(id, await dispatch(method, params, era));
    } catch (e) {
      if (e instanceof RpcFailure) return rpcError(id, e.code, e.message, e.data);
      log.error("rpc_failed", { method: cleanShort(method, 100), error: e instanceof Error ? (e.stack ?? e.message) : String(e) });
      return rpcError(id, ERR.INTERNAL, "Internal error");
    }
  }

  async function handle(message: unknown, ctx: McpCallContext): Promise<unknown | null> {
    if (Array.isArray(message)) {
      if (!allowsBatch(ctx.protocolVersion ?? "2025-03-26")) return rpcError(null, ERR.INVALID_REQUEST, "Invalid Request: JSON-RPC batches are not supported in this protocol version");
      if (message.length === 0 || message.length > 50) return rpcError(null, ERR.INVALID_REQUEST, "Invalid Request: batch must hold 1 to 50 messages");
      if (message.some((m) => isObj(m) && m.method === "initialize")) return rpcError(null, ERR.INVALID_REQUEST, "Invalid Request: initialize must not be part of a batch");
      const out: Json[] = [];
      let heavy = 0;
      for (const m of message) {
        // S-18: one scan per batch; further scans in the same batch are refused, not queued.
        if (isObj(m) && m.method === "tools/call" && isObj(m.params) && HEAVY_TOOLS.has(String(m.params.name)) && heavy++ > 0) {
          if ("id" in m && validId(m.id)) out.push(rpcError(m.id, ERR.INVALID_REQUEST, "Only one scan_project or system_scan per JSON-RPC batch: send the next scan as its own request"));
          continue;
        }
        const r = await handleOne(m, ctx);
        if (r) out.push(r);
      }
      return out.length ? out : null;
    }
    return handleOne(message, ctx);
  }

  return {
    handle,
    describe() {
      return {
        name: MCP_SERVER_NAME,
        version: VERSION,
        protocolVersions: ALL_VERSIONS,
        instructions: INSTRUCTIONS,
        tools: TOOLS.map((t) => ({ name: t.name, title: t.title, description: t.description, inputSchema: t.inputSchema, outputSchema: t.outputSchema, annotations: t.annotations })),
        prompts: PROMPTS.map((p) => ({ name: p.name, title: p.title, description: p.description, arguments: p.arguments })),
        resources: RESOURCES.map((r) => ({ uri: r.uri, name: r.name, title: r.title, description: r.description, mimeType: r.mimeType })),
      };
    },
  };
}
