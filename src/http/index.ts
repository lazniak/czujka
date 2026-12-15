// HTTP server: panel files, REST API, SSE and the MCP endpoint, on 127.0.0.1 only.
// Gate order for every request: method -> Host -> Origin -> Sec-Fetch-Site -> authentication (headers only) ->
// (state-changing REST) Content-Type + X-Czujka -> body: size, concurrency and time limits (S-18) -> JSON without
// prototype keys (S-14) -> credential checked again (U-05) -> handler. Nothing is read from an unauthenticated
// request body. No CORS headers anywhere; OPTIONS is 405.
// U-05: a body may take up to 10 s, and the token can be rotated or the session ended meanwhile, so the credential
// is checked a second time right before the handler runs (token generation, session still active).
// U-02: every JSON body and event sent to a panel session passes a last guard that replaces any spelling of the
// token (tokenNeedles) and records security.token_redacted.

import type { Server } from "bun";
import { ALLOWED_HOSTNAMES, BIND_HOST, DEFAULT_PORT, LIMITS } from "../core/config.ts";
import type { HttpServer, McpModule, Modules } from "../core/contracts.ts";
import { logEvent } from "../core/db.ts";
import { CzujkaError } from "../core/types.ts";
import { decodeHeaderValue, handleMcpPost } from "../mcp/http-binding.ts";
import { ERR } from "../mcp/versions.ts";
import { bearerOf, clearedLegacyCookie, ensureToken, hasLegacyCookie, isValidNonce, LOGIN_FAIL_DELAY_MS, LoginCodes, pingProof, redactNeedles, rotateToken, secretEquals, SESSION_HEADER, SessionStore, StreamTickets, tokenNeedles } from "./auth.ts";
import { empty, errorJson, fromError, json, redirect, securityHeaders } from "./respond.ts";
import { buildRoutes, matchRoute, type Actor, type Route } from "./routes.ts";
import { SseHub } from "./sse.ts";
import { parseJsonSafe, ProtoKeyError } from "./validate.ts";
import { defaultEnv } from "../platform/env.ts";
import { cacheMarkerFile, prepareCacheDir, type CacheDirCheck } from "../platform/harden.ts";
import { createRunner } from "../platform/runner.ts";

const ALLOWED_METHODS = ["GET", "POST", "PATCH", "PUT", "DELETE"];
const MUTATING = new Set(["POST", "PATCH", "PUT", "DELETE"]);
const SECURITY_LOGS_PER_MINUTE = 20;
/** S-18: requests whose body is being read at the same time, and how long one body may take. */
export const MAX_BODY_READERS = 32;
export const BODY_TIMEOUT_MS = 10_000;

type Area = "api" | "mcp" | "login" | "asset";

class BodyTooLarge extends Error {}
class BodyTimeout extends Error {}

async function readBody(req: Request, max: number, timeoutMs = BODY_TIMEOUT_MS): Promise<string> {
  const len = req.headers.get("content-length");
  if (len !== null && (!/^\d+$/.test(len) || Number(len) > max)) throw new BodyTooLarge();
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new BodyTimeout()), timeoutMs);
  });
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), deadline]);
      if (done) break;
      size += value.byteLength;
      if (size > max) throw new BodyTooLarge();
      chunks.push(value);
    }
  } catch (e) {
    await reader.cancel().catch(() => {});
    throw e;
  } finally {
    clearTimeout(timer);
  }
  return new TextDecoder("utf-8").decode(Buffer.concat(chunks));
}

function mcpError(status: number, code: number, message: string, extra: Record<string, string> = {}): Response {
  return json({ jsonrpc: "2.0", id: null, error: { code, message } }, status, extra);
}

function isJsonContentType(v: string | null): boolean {
  if (!v) return false;
  const [type, ...rest] = v.split(";").map((s) => s.trim().toLowerCase());
  if (type !== "application/json") return false;
  return rest.every((p) => p === "" || p === "charset=utf-8");
}

export interface HttpServerOptions {
  port?: number;
  host?: string;
  /** T-07: creates, tightens and checks a new cache folder. Default: prepareCacheDir with the system's runner. */
  prepareCacheDir?: (dir: string) => Promise<CacheDirCheck>;
  /** Tests: ping and credential-check interval of event streams (default 25 s). */
  ssePingMs?: number;
}

export function createHttpServer(modules: Modules, mcp: McpModule, opts: HttpServerOptions = {}): HttpServer {
  const host = opts.host ?? BIND_HOST;
  if (host !== BIND_HOST) throw new CzujkaError("daemon.bind_refused", 500, { host });
  const { core } = modules;
  const log = core.log.child("http");
  let token = ensureToken(core.paths);
  let needles = tokenNeedles(token);
  /** T-02: bumped on every rotation; a stream opened with the token lives while its generation is current. */
  let tokenGen = 0;
  const sessions = new SessionStore(core.db, () => core.now());
  const codes = new LoginCodes(() => core.now());
  const tickets = new StreamTickets(() => core.now());
  const sse = new SseHub(core.bus, opts.ssePingMs, (owner, data) => (owner.startsWith("s:") ? scrubForPanel(data, "/api/v1/stream") : data));
  const prepareCache = opts.prepareCacheDir ?? ((dir: string) => prepareCacheDir(dir, createRunner(), defaultEnv(), { markerFile: cacheMarkerFile(core.paths) }));

  /**
   * T-02, U-05: whether the credential behind a stream owner still holds (sessions: checked without extending them).
   * gen: the token generation at authentication or, for a ticket, at its issue; never the one at stream opening.
   */
  function ownerAlive(owner: string, gen: number): () => boolean {
    if (owner.startsWith("s:")) {
      const h = owner.slice(2);
      return () => sessions.isActive(h);
    }
    return () => gen === tokenGen;
  }

  /** U-05: the credential a request was authenticated with is still valid (checked again after the body). */
  function stillValid(owner: string, gen: number): boolean {
    return ownerAlive(owner, gen)();
  }

  /** U-02: last guard for a panel session: any spelling of the token is replaced and the hit recorded. */
  function scrubForPanel(text: string, path: string): string {
    const r = redactNeedles(text, needles);
    if (!r.hit) return text;
    log.error("security.token_redacted", { path: path.slice(0, 200) });
    securityLog("security.token_redacted", { path: path.slice(0, 200) });
    return r.text;
  }
  let readers = 0;
  let port = opts.port ?? DEFAULT_PORT;
  let allowedHosts = new Set<string>();
  let allowedOrigins = new Set<string>();

  // Security log with a per-code rate limit, so a flood cannot fill the audit log. V-14: the rows have the author
  // "http" (whoever sent the request), a bucket of their own in pruneEvents, so a flood of refused requests never
  // pushes integrity events (feed.cache_tampered, auth.token_foreign_owner) out of the log.
  const secLog = new Map<string, { start: number; count: number; suppressed: number }>();
  function securityEvent(code: string, req: Request, url: URL, extra: Record<string, unknown> = {}): void {
    securityLog(code, { method: req.method, path: url.pathname.slice(0, 200), ...extra });
  }

  function securityLog(code: string, data: Record<string, unknown>): void {
    const t = core.now();
    let s = secLog.get(code);
    if (!s || t - s.start >= 60_000) {
      if (s && s.suppressed) {
        try {
          logEvent(core.db, "security", "security.suppressed", { code, count: s.suppressed }, { level: "warn", actor: "http" });
        } catch {
          // audit log unavailable
        }
      }
      s = { start: t, count: 0, suppressed: 0 };
      secLog.set(code, s);
    }
    if (s.count >= SECURITY_LOGS_PER_MINUTE) {
      s.suppressed++;
      return;
    }
    s.count++;
    try {
      logEvent(core.db, "security", code, data, { level: "warn", actor: "http" });
    } catch {
      // audit log unavailable
    }
  }

  function reject(area: Area, status: number, code: string, req: Request, url: URL, extra: Record<string, unknown> = {}): Response {
    securityEvent(code, req, url, extra);
    if (area === "mcp") return mcpError(status, ERR.BAD_ORIGIN, `Forbidden: ${code}`);
    return errorJson(code, status);
  }

  /**
   * Proof for GET /api/v1/ping?nonce=. No rate limit (N-09): HMAC-SHA256 under a 256-bit key with a domain prefix
   * and the port is no oracle, and a limit let any local process make every client refuse the real daemon.
   */
  function proofFor(nonce: string): string {
    return pingProof(token, nonce, port);
  }

  const routes: Route[] = buildRoutes({
    modules,
    mcp,
    issueLoginCode: () => codes.issue(),
    baseUrl: () => `http://${BIND_HOST}:${port}`,
    pingProof: (nonce) => (isValidNonce(nonce) ? proofFor(nonce) : null),
    issueTicket: (owner, gen) => tickets.issue(owner, gen),
    openStream: (req, owner, gen) => sse.open(req, owner, ownerAlive(owner, gen)),
    prepareCacheDir: (dir) => prepareCache(dir),
    // N-06: a new token ends every panel session and stream ticket too (a session taken with a leaked token must
    // not outlive the rotation); the panel signs in again through `czujka open`.
    // T-02: and every event stream, also those opened with the old token itself.
    rotateToken: (actor) => {
      token = rotateToken(core.paths);
      needles = tokenNeedles(token);
      tokenGen++;
      const sessionsEnded = sessions.revokeAll();
      tickets.clear();
      const streamsClosed = sse.closeWhere(() => true);
      try {
        logEvent(core.db, "admin", "auth.token_rotated", { sessionsEnded, streamsClosed }, { level: "warn", actor });
      } catch {
        // audit log unavailable
      }
    },
  });

  /**
   * Valid bearer token -> "cli"; valid X-Czujka-Session -> "panel"; otherwise null. owner: who holds streams and
   * tickets. gen: the token generation at this moment (U-05: compared again before the handler runs).
   */
  function authenticate(req: Request): { actor: Actor | null; owner: string | null; bearerTried: boolean; gen: number } {
    const gen = tokenGen;
    const b = bearerOf(req);
    if (req.headers.has("authorization")) {
      const ok = b !== null && secretEquals(token, b);
      return { actor: ok ? "cli" : null, owner: ok ? "token" : null, bearerTried: true, gen };
    }
    const h = sessions.check(req.headers.get(SESSION_HEADER));
    if (h) return { actor: "panel", owner: `s:${h}`, bearerTried: false, gen };
    return { actor: null, owner: null, bearerTried: false, gen };
  }

  /** Reads a body inside the concurrency and time limits. Returns a Response when the body is refused. */
  async function body(area: "api" | "mcp", req: Request, url: URL): Promise<string | Response> {
    if (readers >= MAX_BODY_READERS) {
      securityEvent("security.busy", req, url);
      return area === "mcp" ? mcpError(503, ERR.INTERNAL, "Server busy: retry shortly", { "Retry-After": "1" }) : errorJson("request.busy", 503, {}, { "Retry-After": "1" });
    }
    readers++;
    try {
      return await readBody(req, LIMITS.maxBodyBytes);
    } catch (e) {
      if (e instanceof BodyTooLarge) return reject(area, 413, "security.body_too_large", req, url);
      if (e instanceof BodyTimeout) return reject(area, 408, "security.body_timeout", req, url);
      throw e;
    } finally {
      readers--;
    }
  }

  function serveAsset(req: Request, url: URL): Response {
    if (req.method !== "GET") return errorJson("request.method_not_allowed", 405, {}, { Allow: "GET" });
    const segs = url.pathname.split("/").slice(1);
    const clean: string[] = [];
    for (const s of segs) {
      let d: string;
      try {
        d = decodeURIComponent(s);
      } catch {
        return new Response("Not found", { status: 404, headers: securityHeaders(new Headers({ "Content-Type": "text/plain; charset=utf-8" }), "asset") });
      }
      // Also "%" after decoding: a double-encoded name must not be decoded again further down.
      if (d === "." || d === ".." || /[\\/:%\u0000-\u001f]/.test(d)) {
        securityEvent("security.path_rejected", req, url);
        return new Response("Not found", { status: 404, headers: securityHeaders(new Headers({ "Content-Type": "text/plain; charset=utf-8" }), "asset") });
      }
      clean.push(d);
    }
    const path = "/" + clean.join("/");
    const a = modules.ui.asset(path);
    if (!a) return new Response("Not found", { status: 404, headers: securityHeaders(new Headers({ "Content-Type": "text/plain; charset=utf-8" }), "asset") });
    const kind = a.contentType.startsWith("text/html") ? "html" : "asset";
    const h = new Headers({ "Content-Type": a.contentType, ETag: a.etag, "Cache-Control": "no-cache" });
    if (req.headers.get("if-none-match") === a.etag) return new Response(null, { status: 304, headers: securityHeaders(h, kind) });
    return new Response(a.body, { status: 200, headers: securityHeaders(h, kind) });
  }

  /**
   * S-06/S-11: a good code ends in 302 /#k=<session secret>. The fragment never reaches a server log or a Referer;
   * the panel checks it with GET /api/v1/session, keeps it in sessionStorage of this origin (port included) and
   * sends it as X-Czujka-Session.
   * A bad code waits LOGIN_FAIL_DELAY_MS; there is no global lock-out.
   */
  async function handleLogin(req: Request, url: URL): Promise<Response> {
    const ok = codes.redeem(url.searchParams.get("code"));
    if (!ok) {
      securityEvent("security.login_failed", req, url);
      await Bun.sleep(LOGIN_FAIL_DELAY_MS);
      return redirect("/#/locked");
    }
    const raw = sessions.create();
    try {
      logEvent(core.db, "admin", "auth.session_created", {}, { actor: "panel" });
    } catch {
      // audit log unavailable
    }
    return redirect(`/#k=${raw}`);
  }

  async function handleMcp(req: Request, url: URL, server: Server<unknown>): Promise<Response> {
    if (req.method !== "POST") return mcpError(405, ERR.INVALID_REQUEST, "Method not allowed: use POST", { Allow: "POST" });
    // Headers first: an unauthenticated body is never read (S-18).
    const gen = tokenGen;
    const b = bearerOf(req);
    const presented = req.headers.has("authorization");
    const okToken = b !== null && secretEquals(token, b);
    const unauthorized = () => mcpError(401, ERR.UNAUTHORIZED, "Unauthorized: a valid bearer token is required (see czujka connect)", { "WWW-Authenticate": 'Bearer realm="czujka"' });
    if ((presented && !okToken) || (!okToken && core.setting("mcp.requireToken"))) {
      securityEvent("security.auth_failed", req, url, { area: "mcp" });
      return unauthorized();
    }
    if (!isJsonContentType(req.headers.get("content-type"))) return mcpError(415, ERR.INVALID_REQUEST, "Content-Type must be application/json");
    const text = await body("mcp", req, url);
    if (text instanceof Response) return text;
    // U-05: the token may have been rotated (or the token requirement switched back on) while the body came in.
    if ((okToken && gen !== tokenGen) || (!okToken && core.setting("mcp.requireToken"))) {
      securityEvent("security.credential_expired", req, url, { area: "mcp" });
      return unauthorized();
    }
    let parsed: unknown;
    try {
      parsed = parseJsonSafe(text);
    } catch (e) {
      if (e instanceof ProtoKeyError) return reject("mcp", 400, "security.proto_key", req, url);
      return mcpError(400, ERR.PARSE, "Parse error");
    }
    server.timeout(req, 0);
    const rawClient = req.headers.get("x-czujka-client");
    const client = rawClient ? decodeHeaderValue(rawClient) : null;
    // S-18: the rate-limit key is the credential and the connection address, never the self-declared client name.
    const remote = server.requestIP(req)?.address ?? "unknown";
    const out = await handleMcpPost(mcp, parsed, req.headers, { client: client ? client.slice(0, 64) : null, transport: req.headers.get("x-czujka-bridge") === "1" ? "stdio" : "http", principal: okToken ? "token" : "anonymous", remote });
    if (out.body === null) return empty(out.status);
    return json(out.body, out.status);
  }

  async function handleApi(req: Request, url: URL, server: Server<unknown>): Promise<Response> {
    const segs = url.pathname.split("/").filter(Boolean);
    // Logout lives here: it needs the raw session header.
    const isLogout = url.pathname === "/api/v1/logout";
    const { byMethod } = isLogout ? { byMethod: new Map() } : matchRoute(routes, segs);
    if (!isLogout && byMethod.size === 0) return errorJson("route.not_found", 404);
    const hit = byMethod.get(req.method);
    if (!isLogout && !hit) return errorJson("request.method_not_allowed", 405, {}, { Allow: [...byMethod.keys()].join(", ") });
    if (isLogout && req.method !== "POST") return errorJson("request.method_not_allowed", 405, {}, { Allow: "POST" });

    // Authentication from headers, before any body byte is read (S-18).
    const mode = isLogout ? "user" : hit!.route.auth;
    const auth = authenticate(req);
    let owner = auth.owner;
    let gen = auth.gen;
    if (mode === "bearer" && auth.actor !== "cli") {
      securityEvent("security.auth_failed", req, url, { area: "api" });
      return errorJson("auth.required", 401);
    }
    if (mode === "user" && auth.actor === null) {
      if (auth.bearerTried) securityEvent("security.auth_failed", req, url, { area: "api" });
      return errorJson("auth.required", 401);
    }
    if (mode === "ticket" && auth.actor === null) {
      // EventSource cannot send headers: a one-time ticket from POST /api/v1/stream/ticket stands in.
      const grant = tickets.redeem(url.searchParams.get("ticket"));
      // T-02, U-05: a ticket is worth no more than the credential that asked for it, as it was at issue: the session
      // must still be active, a token ticket must come from the current token generation.
      owner = grant && stillValid(grant.owner, grant.gen) ? grant.owner : null;
      gen = grant?.gen ?? gen;
      if (owner === null) {
        securityEvent("security.ticket_rejected", req, url);
        return errorJson("auth.required", 401);
      }
    }

    if (MUTATING.has(req.method) && mode !== "none") {
      if (req.headers.get("x-czujka") !== "1") return errorJson("request.header_missing", 400, { header: "X-Czujka" });
      if (!isJsonContentType(req.headers.get("content-type"))) return errorJson("request.header_missing", 400, { header: "Content-Type" });
    }

    let text = "";
    if (MUTATING.has(req.method)) {
      const t = await body("api", req, url);
      if (t instanceof Response) return t;
      text = t;
    }

    let parsed: unknown = undefined;
    if (text.trim() !== "") {
      try {
        parsed = parseJsonSafe(text);
      } catch (e) {
        if (e instanceof ProtoKeyError) return reject("api", 400, "security.proto_key", req, url);
        return errorJson("request.invalid_json", 400);
      }
    }

    if (isLogout) {
      // T-02: the session's tickets and open event streams end with it.
      const h = sessions.revoke(req.headers.get(SESSION_HEADER));
      if (h) {
        tickets.revokeOwner(`s:${h}`);
        sse.closeWhere((o) => o === `s:${h}`);
      }
      return empty(204);
    }

    // U-05: second look at the credential, right before the handler (the body may have taken seconds). Open routes
    // have none; a ticket was checked at redeem a moment ago with no body in between.
    if (mode !== "none" && owner !== null && !stillValid(owner, gen)) {
      securityEvent("security.credential_expired", req, url, { area: "api" });
      return errorJson("auth.required", 401);
    }

    const route = hit!.route;
    if (route.long) server.timeout(req, 0);
    const ctx = { req, url, params: hit!.params, actor: auth.actor ?? ("cli" as Actor), owner: owner ?? "token", gen, body: parsed };
    if (auth.actor !== "panel") {
      const res = await route.handler(ctx);
      return res instanceof Response ? res : json(res);
    }
    // U-02: a panel session never receives the token, whatever a module put into an answer or an error.
    let res: Response;
    try {
      const out = await route.handler(ctx);
      res = out instanceof Response ? out : json(out);
    } catch (e) {
      if (!(e instanceof CzujkaError)) throw e;
      res = fromError(e);
    }
    return scrubResponse(res, url.pathname);
  }

  /** U-02: JSON answers to a panel session pass through scrubForPanel; streams are scrubbed per event in SseHub. */
  async function scrubResponse(res: Response, path: string): Promise<Response> {
    const type = res.headers.get("content-type") ?? "";
    if (!res.body || type.startsWith("text/event-stream")) return res;
    const text = await res.text();
    const clean = scrubForPanel(text, path);
    return new Response(clean, { status: res.status, statusText: res.statusText, headers: res.headers });
  }

  async function handle(req: Request, server: Server<unknown>): Promise<Response> {
    let url: URL;
    try {
      url = new URL(req.url);
    } catch {
      // V-15: an empty or broken Host header makes no URL; refused as a wrong host (421), never a 500 with a stack
      return reject("asset", 421, "security.host_rejected", req, new URL("http://invalid/"), { host: (req.headers.get("host") ?? "").slice(0, 100) });
    }
    const path = url.pathname;
    const area: Area = path === "/mcp" ? "mcp" : path === "/api" || path.startsWith("/api/") ? "api" : path === "/login" ? "login" : "asset";

    // 1. Method.
    if (!ALLOWED_METHODS.includes(req.method)) {
      return area === "mcp" ? mcpError(405, ERR.INVALID_REQUEST, "Method not allowed: use POST", { Allow: "POST" }) : errorJson("request.method_not_allowed", 405, {}, { Allow: area === "api" ? "GET, POST, PATCH, PUT, DELETE" : "GET" });
    }
    // 2. Host (DNS rebinding).
    const hostHeader = (req.headers.get("host") ?? "").toLowerCase();
    if (!allowedHosts.has(hostHeader)) return reject(area, 421, "security.host_rejected", req, url, { host: hostHeader.slice(0, 100) });
    // 3. Origin, when present, must be our own. "null" (sandboxed frames, file:) is refused for API, MCP and login.
    const origin = req.headers.get("origin");
    if (origin !== null) {
      const o = origin.toLowerCase();
      if (o === "null" ? area !== "asset" : !allowedOrigins.has(o)) return reject(area, 403, "security.origin_rejected", req, url, { origin: origin.slice(0, 100) });
    }
    // 4. Fetch metadata: cross-site requests never reach the API, MCP or login.
    //    One exception: `czujka open` and the tray start the browser on a local redirect file (S-11), and browsers
    //    mark the step from that file to /login as cross-site. A top-level GET navigation to /login is let through:
    //    its credential is the one-time code (128 bits, single use, minted only for the token holder), so another
    //    site gains nothing by sending the browser there. Frames, scripts and requests with an Origin stay refused.
    if (area !== "asset" && req.headers.get("sec-fetch-site") === "cross-site") {
      const topLevelLogin = area === "login" && req.method === "GET" && origin === null && req.headers.get("sec-fetch-mode") === "navigate" && req.headers.get("sec-fetch-dest") === "document";
      if (!topLevelLogin) return reject(area, 403, "security.cross_site", req, url);
    }

    // The earlier-build session cookie is gone: a browser that still sends it is told to delete it.
    const legacy = hasLegacyCookie(req);
    const res = await route(req, url, area, server);
    if (legacy) {
      try {
        res.headers.append("Set-Cookie", clearedLegacyCookie());
      } catch {
        // immutable headers (never ours): nothing to do
      }
    }
    return res;
  }

  async function route(req: Request, url: URL, area: Area, server: Server<unknown>): Promise<Response> {
    const path = url.pathname;
    try {
      if (area === "mcp") return await handleMcp(req, url, server);
      if (area === "api") return await handleApi(req, url, server);
      if (area === "login") return req.method === "GET" ? await handleLogin(req, url) : errorJson("request.method_not_allowed", 405, {}, { Allow: "GET" });
      return serveAsset(req, url);
    } catch (e) {
      if (e instanceof CzujkaError) {
        if (area === "mcp") return mcpError(e.status >= 400 && e.status < 600 ? e.status : 500, ERR.INTERNAL, e.code);
        return fromError(e);
      }
      log.error("request_failed", { method: req.method, path: path.slice(0, 200), error: e instanceof Error ? (e.stack ?? e.message) : String(e) });
      if (area === "mcp") return mcpError(500, ERR.INTERNAL, "Internal error");
      return errorJson("internal", 500);
    }
  }

  let server: Server<unknown>;
  try {
    server = Bun.serve({
      hostname: host,
      port,
      reusePort: false,
      idleTimeout: 120,
      maxRequestBodySize: LIMITS.maxBodyBytes * 2,
      development: false,
      fetch: handle,
      error(e) {
        log.error("server_error", { error: e instanceof Error ? (e.stack ?? e.message) : String(e) });
        return errorJson("internal", 500);
      },
    });
  } catch (e) {
    const code = (e as { code?: string })?.code ?? "";
    const msg = e instanceof Error ? e.message : String(e);
    if (code === "EADDRINUSE" || /EADDRINUSE|address already in use|in use/i.test(msg)) throw new CzujkaError("daemon.port_in_use", 409, { port });
    throw e;
  }
  if (server.hostname !== BIND_HOST && server.hostname !== "localhost") {
    void server.stop(true);
    throw new CzujkaError("daemon.bind_refused", 500, { host: server.hostname ?? null });
  }
  port = server.port ?? port;
  allowedHosts = new Set(ALLOWED_HOSTNAMES.map((h) => `${h}:${port}`));
  allowedOrigins = new Set(ALLOWED_HOSTNAMES.map((h) => `http://${h}:${port}`));
  log.info("listening", { host, port });

  return {
    port,
    url: `http://${BIND_HOST}:${port}`,
    async stop() {
      sse.closeAll();
      await server.stop(true);
    },
    issueLoginCode: () => codes.issue(),
  };
}
