// `czujka mcp`: stdio bridge for clients that only speak stdio. One JSON-RPC message per line on stdin,
// forwarded as POST to the local daemon with the right headers; one answer line on stdout.
// stdout carries MCP frames only; logs go to stderr. Exits at stdin EOF after pending requests finish.
// This is the only place outside src/feeds that calls fetch, and it may reach http://127.0.0.1:<port>/mcp only.
// S-05: the token goes out only after the server proved it holds the token (verifyDaemon), at start and again
// after every connection error; an unverified server gets nothing and the client hears "daemon unavailable".

import { createInterface } from "node:readline";
import { BIND_HOST, VERSION } from "../core/config.ts";
import type { Logger } from "../core/log.ts";
import { CzujkaError } from "../core/types.ts";
import { encodeHeaderValue } from "./http-binding.ts";
import { ERR, META_CLIENT_INFO, META_VERSION } from "./versions.ts";

type Json = Record<string, unknown>;

const NOT_RUNNING = "Czujka daemon is not running. Run: czujka start";
const IMPOSTOR = "Another program answers on the Czujka port and could not prove it is Czujka; nothing was sent to it. Run: czujka status";
const REQUEST_TIMEOUT_MS = 15 * 60_000;
const MAX_LINE_BYTES = 4_000_000;

function isObj(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Refuses anything but http://127.0.0.1:<port>/mcp. */
export function checkBridgeUrl(url: string): URL {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new CzujkaError("mcp.bridge_url_refused", 400, { reason: "invalid" });
  }
  if (u.protocol !== "http:" || u.hostname !== BIND_HOST || !u.port || u.pathname !== "/mcp" || u.search || u.hash || u.username || u.password) {
    throw new CzujkaError("mcp.bridge_url_refused", 400, { reason: "not_loopback_mcp" });
  }
  return u;
}

function requestIds(msg: unknown): Array<string | number> {
  const one = (m: unknown): Array<string | number> => (isObj(m) && "method" in m && (typeof m.id === "string" || typeof m.id === "number") ? [m.id] : []);
  return Array.isArray(msg) ? msg.flatMap(one) : one(msg);
}

export async function runStdioBridge(opts: { url: string; token: string; log: Logger; verify?: () => Promise<boolean> }): Promise<void> {
  const target = checkBridgeUrl(opts.url);
  const log = opts.log;
  /** Proven since the last connection error. Without a verify function (tests) the bridge trusts the URL. */
  let verified = !opts.verify;
  let verifying: Promise<boolean> | null = null;
  const ensureVerified = async (): Promise<boolean> => {
    if (verified) return true;
    verifying ??= opts.verify!().finally(() => (verifying = null));
    verified = await verifying;
    return verified;
  };
  /** Version negotiated through initialize (legacy clients); modern clients carry it in _meta. */
  let negotiated: string | null = null;
  let clientName: string | null = null;
  const pending = new Set<Promise<void>>();

  const write = (obj: unknown): void => {
    // JSON.stringify never emits raw newlines, so one message is one line.
    process.stdout.write(JSON.stringify(obj) + "\n");
  };

  const failAll = (msg: unknown, code: number, message: string): void => {
    for (const id of requestIds(msg)) write({ jsonrpc: "2.0", id, error: { code, message } });
  };

  async function forward(msg: unknown): Promise<void> {
    if (!(await ensureVerified())) {
      log.warn("daemon_not_verified", {});
      failAll(msg, ERR.DAEMON_UNAVAILABLE, IMPOSTOR);
      return;
    }
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${opts.token}`,
      "x-czujka-bridge": "1",
      // the daemon tells the user when a client still runs an old binary (renamed czujka.exe.old-* by the installer)
      "x-czujka-bridge-version": VERSION,
    };
    const single = isObj(msg) ? msg : null;
    const params = single && isObj(single.params) ? single.params : null;
    const meta = params && isObj(params._meta) ? params._meta : null;
    const method = single && typeof single.method === "string" ? single.method : null;
    if (single && method === "initialize" && params && isObj(params.clientInfo) && typeof params.clientInfo.name === "string") clientName = params.clientInfo.name;
    if (meta && isObj(meta[META_CLIENT_INFO]) && typeof (meta[META_CLIENT_INFO] as Json).name === "string") clientName = (meta[META_CLIENT_INFO] as Json).name as string;
    if (clientName) headers["x-czujka-client"] = encodeHeaderValue(clientName.slice(0, 64));
    const metaVersion = meta && typeof meta[META_VERSION] === "string" ? (meta[META_VERSION] as string) : null;
    const version = metaVersion ?? (method === "initialize" ? null : negotiated);
    if (version) headers["mcp-protocol-version"] = version;
    if (method) {
      headers["mcp-method"] = method;
      const nameField = method === "resources/read" ? "uri" : method === "tools/call" || method === "prompts/get" ? "name" : null;
      if (nameField && params && typeof params[nameField] === "string") headers["mcp-name"] = encodeHeaderValue(params[nameField] as string);
    }

    let res: Response;
    try {
      res = await fetch(target, { method: "POST", headers, body: JSON.stringify(msg), redirect: "error", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
    } catch (e) {
      // The daemon may have stopped and another program may take the port: prove it again next time.
      if (opts.verify) verified = false;
      log.warn("daemon_unreachable", { error: e instanceof Error ? e.name : String(e) });
      failAll(msg, ERR.DAEMON_UNAVAILABLE, NOT_RUNNING);
      return;
    }
    if (res.status === 202) {
      await res.body?.cancel();
      return;
    }
    let body: unknown;
    try {
      body = await res.json();
    } catch {
      log.warn("daemon_bad_answer", { status: res.status });
      failAll(msg, ERR.INTERNAL, `Czujka daemon answered HTTP ${res.status} without a JSON-RPC body`);
      return;
    }
    // Errors raised before the body was read (401, 403, 413) carry id null: give them the request id back.
    if (isObj(body) && body.id === null && isObj(body.error)) {
      const ids = requestIds(msg);
      if (ids.length) {
        for (const id of ids) write({ ...body, id });
        return;
      }
    }
    if (method === "initialize" && isObj(body) && isObj(body.result) && typeof body.result.protocolVersion === "string") negotiated = body.result.protocolVersion;
    write(body);
  }

  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (Buffer.byteLength(trimmed) > MAX_LINE_BYTES) {
      write({ jsonrpc: "2.0", id: null, error: { code: ERR.INVALID_REQUEST, message: "Message too large" } });
      continue;
    }
    let msg: unknown;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      write({ jsonrpc: "2.0", id: null, error: { code: ERR.PARSE, message: "Parse error" } });
      continue;
    }
    // initialize must finish before later requests so they carry the negotiated version.
    if (isObj(msg) && msg.method === "initialize") {
      await Promise.allSettled([...pending]);
      await forward(msg).catch((e) => log.error("bridge_failed", { error: String(e) }));
      continue;
    }
    const p: Promise<void> = forward(msg)
      .catch((e) => {
        log.error("bridge_failed", { error: String(e) });
        failAll(msg, ERR.INTERNAL, "Internal bridge error");
      })
      .finally(() => pending.delete(p));
    pending.add(p);
  }
  await Promise.allSettled([...pending]);
}
