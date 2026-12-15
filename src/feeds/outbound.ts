// The only place in the program that opens outbound connections (rule Z2).
// HTTPS only, host from the allowlist of the calling source, manual redirects (max 3, same allowlist),
// GET/HEAD only, no body, no cookies, fixed User-Agent, size cap counted on the stream, timeouts,
// every request written to the audit log (event kind "outbound").

import { closeSync, fsyncSync, mkdirSync, openSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { randomBytes } from "node:crypto";
import { LIMITS, USER_AGENT } from "../core/config.ts";
import type { Outbound } from "../core/contracts.ts";
import { logEvent, type Db } from "../core/db.ts";
import { CzujkaError } from "../core/types.ts";

export interface OutboundOptions {
  db: Db | null;
  /** Hosts a source may contact. Null = unknown source. */
  hostsFor(sourceId: string): string[] | null;
  /** All hosts of all sources (for allowedHosts()). */
  allHosts(): string[];
  /** Injected for tests. Defaults to globalThis.fetch. */
  transport?: typeof fetch;
  timeoutMs?: number;
  /** No byte received for this long aborts a body read. */
  idleTimeoutMs?: number;
}

/** Default cap for buffered fetch() bodies. Large files go through download(). */
export const FETCH_DEFAULT_MAX_BYTES = 64_000_000;
const MAX_REDIRECTS = 3;
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);
/** Request headers adapters may set. Everything else is refused (cookies, auth, custom identity). */
const ALLOWED_REQUEST_HEADERS = new Set(["if-none-match", "if-modified-since", "accept", "range"]);

export function createOutbound(o: OutboundOptions): Outbound {
  const transport = o.transport ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = o.timeoutMs ?? LIMITS.outboundTimeoutMs;
  const idleMs = o.idleTimeoutMs ?? LIMITS.outboundTimeoutMs;

  const audit = (data: Record<string, unknown>, level: "info" | "warn" = "info") => {
    if (!o.db) return;
    try {
      logEvent(o.db, "outbound", "outbound.get", data, { level });
    } catch {
      // audit write failure must not break the update; the self-check sees missing rows
    }
  };

  const refuse = (code: string, sourceId: string, url: URL | null, extra: Record<string, unknown> = {}): never => {
    if (o.db) {
      try {
        logEvent(o.db, "outbound", "outbound.refused", { reason: code, sourceId, host: url?.hostname ?? null, path: url ? url.pathname : null, ...extra }, { level: "warn" });
      } catch {
        // ignore
      }
    }
    throw new CzujkaError(code, 400, { sourceId, host: url?.hostname ?? null, ...extra });
  };

  /** Validates a URL against the source allowlist. */
  const check = (raw: string, sourceId: string): URL => {
    let u: URL;
    try {
      u = new URL(raw);
    } catch {
      return refuse("outbound.bad_url", sourceId, null);
    }
    if (u.protocol !== "https:") refuse("outbound.https_only", sourceId, u);
    if (u.username || u.password) refuse("outbound.credentials_in_url", sourceId, u);
    if (u.port && u.port !== "443") refuse("outbound.port_refused", sourceId, u);
    const hosts = o.hostsFor(sourceId);
    if (!hosts) refuse("outbound.unknown_source", sourceId, u);
    if (!hosts!.includes(u.hostname.toLowerCase())) refuse("outbound.host_refused", sourceId, u);
    u.hash = "";
    return u;
  };

  const buildHeaders = (sourceId: string, extra?: Record<string, string>): Headers => {
    const h = new Headers();
    for (const [k, v] of Object.entries(extra ?? {})) {
      const key = k.toLowerCase();
      if (!ALLOWED_REQUEST_HEADERS.has(key)) refuse("outbound.header_refused", sourceId, null, { header: key });
      h.set(key, v);
    }
    h.set("user-agent", USER_AGENT);
    if (!h.has("accept")) h.set("accept", "*/*");
    return h;
  };

  /** Sends one request and follows redirects by hand. Returns the final response with its body unread. */
  const send = async (url: string, method: "GET" | "HEAD", sourceId: string, headers: Headers, signal: AbortSignal | undefined): Promise<{ res: Response; url: URL; started: number }> => {
    let current = check(url, sourceId);
    if (method !== "GET" && method !== "HEAD") refuse("outbound.method_refused", sourceId, current);
    for (let hop = 0; ; hop++) {
      if (signal?.aborted) throw new CzujkaError("outbound.aborted", 499, { sourceId, host: current.hostname });
      const started = Date.now();
      const timeout = AbortSignal.timeout(timeoutMs);
      const sig = signal ? AbortSignal.any([signal, timeout]) : timeout;
      let res: Response;
      try {
        res = await transport(current.href, { method, headers, redirect: "manual", signal: sig, credentials: "omit", keepalive: false } as RequestInit);
      } catch (e) {
        const code = signal?.aborted ? "outbound.aborted" : timeout.aborted ? "outbound.timeout" : "outbound.network";
        audit({ host: current.hostname, path: pathOf(current), status: null, bytes: 0, ms: Date.now() - started, sourceId, error: code }, "warn");
        throw new CzujkaError(code, 502, { sourceId, host: current.hostname, detail: errText(e) });
      }
      if (!REDIRECT_STATUS.has(res.status)) return { res, url: current, started };
      // Redirect: log the hop, validate the target against the same source allowlist.
      audit({ host: current.hostname, path: pathOf(current), status: res.status, bytes: 0, ms: Date.now() - started, sourceId });
      try {
        await res.body?.cancel();
      } catch {
        // ignore
      }
      const loc = res.headers.get("location");
      if (!loc) throw new CzujkaError("outbound.redirect_without_location", 502, { sourceId, host: current.hostname });
      if (hop + 1 > MAX_REDIRECTS) throw new CzujkaError("outbound.too_many_redirects", 502, { sourceId, host: current.hostname });
      let next: string;
      try {
        next = new URL(loc, current).href;
      } catch {
        return refuse("outbound.redirect_refused", sourceId, current);
      }
      try {
        current = check(next, sourceId);
      } catch (e) {
        if (e instanceof CzujkaError) throw new CzujkaError("outbound.redirect_refused", 502, { ...e.data, reason: e.code });
        throw e;
      }
    }
  };

  /** Reads a body with a byte cap and an idle timeout. Calls onChunk for each piece. */
  const pump = async (
    body: ReadableStream<Uint8Array>,
    maxBytes: number,
    signal: AbortSignal | undefined,
    onChunk: (chunk: Uint8Array) => void,
    ctx: { sourceId: string; host: string },
  ): Promise<number> => {
    const reader = body.getReader();
    let total = 0;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let idle = false;
    const arm = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        idle = true;
        reader.cancel().catch(() => {});
      }, idleMs);
    };
    const onAbort = () => reader.cancel().catch(() => {});
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      if (signal?.aborted) throw new CzujkaError("outbound.aborted", 499, ctx);
      arm();
      for (;;) {
        const { done, value } = await reader.read();
        if (idle) throw new CzujkaError("outbound.timeout", 502, ctx);
        if (signal?.aborted) throw new CzujkaError("outbound.aborted", 499, ctx);
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new CzujkaError("outbound.too_large", 502, { ...ctx, maxBytes });
        }
        onChunk(value);
        arm();
      }
      return total;
    } catch (e) {
      if (e instanceof CzujkaError) throw e;
      if (idle) throw new CzujkaError("outbound.timeout", 502, ctx);
      if (signal?.aborted) throw new CzujkaError("outbound.aborted", 499, ctx);
      throw new CzujkaError("outbound.network", 502, { ...ctx, detail: errText(e) });
    } finally {
      if (timer) clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    }
  };

  const capOf = (requested: number | undefined, fallback: number) => Math.min(requested ?? fallback, LIMITS.maxDownloadBytes);

  return {
    allowedHosts: () => [...new Set(o.allHosts().map((h) => h.toLowerCase()))].sort(),

    async fetch(url, opts) {
      const sourceId = opts?.sourceId ?? "";
      const method = opts?.method ?? "GET";
      const headers = buildHeaders(sourceId, opts?.headers);
      const { res, url: finalUrl, started } = await send(url, method, sourceId, headers, opts?.signal);
      const ctx = { sourceId, host: finalUrl.hostname };
      const declared = numOrNull(res.headers.get("content-length"));
      const maxBytes = capOf(opts?.maxBytes, FETCH_DEFAULT_MAX_BYTES);
      if (declared !== null && declared > maxBytes && method === "GET") {
        await res.body?.cancel().catch(() => {});
        audit({ host: finalUrl.hostname, path: pathOf(finalUrl), status: res.status, bytes: 0, ms: Date.now() - started, sourceId, error: "outbound.too_large" }, "warn");
        throw new CzujkaError("outbound.too_large", 502, { ...ctx, maxBytes });
      }
      const chunks: Uint8Array[] = [];
      let bytes = 0;
      try {
        if (res.body && method === "GET") bytes = await pump(res.body, maxBytes, opts?.signal, (c) => chunks.push(c), ctx);
        else await res.body?.cancel().catch(() => {});
      } catch (e) {
        audit({ host: finalUrl.hostname, path: pathOf(finalUrl), status: res.status, bytes, ms: Date.now() - started, sourceId, error: e instanceof CzujkaError ? e.code : "outbound.network" }, "warn");
        throw e;
      }
      audit({ host: finalUrl.hostname, path: pathOf(finalUrl), status: res.status, bytes, ms: Date.now() - started, sourceId, method });
      const nullBody = method === "HEAD" || res.status === 204 || res.status === 304;
      const out = new Response(nullBody ? null : concat(chunks, bytes), { status: res.status, statusText: res.statusText, headers: safeResponseHeaders(res.headers) });
      return out;
    },

    async download(url, destFile, opts) {
      const sourceId = opts.sourceId;
      const headers = buildHeaders(sourceId, opts.headers);
      const { res, url: finalUrl, started } = await send(url, "GET", sourceId, headers, opts.signal);
      const ctx = { sourceId, host: finalUrl.hostname };
      const etag = res.headers.get("etag");
      const lastModified = res.headers.get("last-modified");
      const logBase = { host: finalUrl.hostname, path: pathOf(finalUrl), status: res.status, sourceId };
      if (res.status === 304) {
        await res.body?.cancel().catch(() => {});
        audit({ ...logBase, bytes: 0, ms: Date.now() - started });
        return { status: 304, bytes: 0, sha256: "", etag, lastModified };
      }
      if (res.status < 200 || res.status > 299 || !res.body) {
        await res.body?.cancel().catch(() => {});
        audit({ ...logBase, bytes: 0, ms: Date.now() - started, error: "outbound.http_status" }, "warn");
        throw new CzujkaError("outbound.http_status", 502, { ...ctx, status: res.status });
      }
      const maxBytes = capOf(opts.maxBytes, LIMITS.maxDownloadBytes);
      const total = numOrNull(res.headers.get("content-length"));
      if (total !== null && total > maxBytes) {
        await res.body.cancel().catch(() => {});
        audit({ ...logBase, bytes: 0, ms: Date.now() - started, error: "outbound.too_large" }, "warn");
        throw new CzujkaError("outbound.too_large", 502, { ...ctx, maxBytes });
      }
      const tmp = `${destFile}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
      const hasher = new Bun.CryptoHasher("sha256");
      let fd: number | null;
      try {
        mkdirSync(dirname(destFile), { recursive: true });
        fd = openSync(tmp, "wx");
      } catch (e) {
        await res.body.cancel().catch(() => {});
        audit({ ...logBase, bytes: 0, ms: Date.now() - started, error: "outbound.io" }, "warn");
        throw new CzujkaError("outbound.io", 500, { ...ctx, detail: errText(e) });
      }
      let bytes = 0;
      let written = 0;
      let lastProgress = 0;
      try {
        // U-11: the file just created is the one in the checked cache folder (no link, junction or share on the way)
        opts.checkFile?.(fd, tmp);
        bytes = await pump(
          res.body,
          maxBytes,
          opts.signal,
          (chunk) => {
            hasher.update(chunk);
            let off = 0;
            while (off < chunk.byteLength) off += writeSync(fd!, chunk, off, chunk.byteLength - off);
            written += chunk.byteLength;
            const now = Date.now();
            if (opts.onProgress && now - lastProgress > 200) {
              lastProgress = now;
              opts.onProgress(written, total);
            }
          },
          ctx,
        );
        // Content-Length counts encoded bytes; fetch hands us decoded ones. Compare only for identity bodies.
        const encoded = (res.headers.get("content-encoding") ?? "identity").toLowerCase() !== "identity";
        if (total !== null && !encoded && bytes !== total) throw new CzujkaError("outbound.truncated", 502, { ...ctx, expected: total, got: bytes });
        fsyncSync(fd);
        opts.checkFile?.(fd, tmp);
        closeSync(fd);
        fd = null;
        renameSync(tmp, destFile);
      } catch (e) {
        if (fd !== null) {
          try {
            closeSync(fd);
          } catch {
            // ignore
          }
        }
        try {
          unlinkSync(tmp);
        } catch {
          // ignore
        }
        audit({ ...logBase, bytes, ms: Date.now() - started, error: e instanceof CzujkaError ? e.code : "outbound.io" }, "warn");
        if (e instanceof CzujkaError) throw e;
        throw new CzujkaError("outbound.io", 500, { ...ctx, detail: errText(e) });
      }
      opts.onProgress?.(bytes, total);
      audit({ ...logBase, bytes, ms: Date.now() - started });
      return { status: res.status, bytes, sha256: hasher.digest("hex"), etag, lastModified };
    },
  };
}

function pathOf(u: URL): string {
  // Our URLs carry no user data; the query string is kept for completeness.
  return u.pathname + u.search;
}

function numOrNull(v: string | null): number | null {
  if (v === null || !/^\d+$/.test(v)) return null;
  return Number(v);
}

function concat(chunks: Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/** Strips Set-Cookie and similar from what callers see. */
function safeResponseHeaders(h: Headers): Headers {
  const out = new Headers();
  for (const [k, v] of h) {
    if (k === "set-cookie" || k === "set-cookie2") continue;
    out.set(k, v);
  }
  return out;
}

function errText(e: unknown): string {
  return (e instanceof Error ? e.message : String(e)).slice(0, 200);
}
