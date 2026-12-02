// REST client for /api/v1. Errors come back as ApiError with the server code; the panel translates it.
// Every request carries the session header (X-Czujka-Session), never cookies. A 401 ends the session.

import { sessionHeaders, clearSecret } from "./session.js";

export class ApiError extends Error {
  /**
   * @param {number} status
   * @param {string} code
   * @param {Record<string, unknown>} [data]
   */
  constructor(status, code, data = {}) {
    super(code);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.data = data;
  }
}

/** @type {Set<() => void>} */
const lockListeners = new Set();
/** Called on every 401. @param {() => void} fn */
export function onLocked(fn) {
  lockListeners.add(fn);
  return () => lockListeners.delete(fn);
}

/** Forgets the session secret and tells the app to show the locked screen (401, logout). */
export function endSession() {
  clearSecret();
  for (const fn of lockListeners) fn();
}

/** @param {Record<string, unknown> | undefined} q */
function qs(q) {
  if (!q) return "";
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    sp.set(k, Array.isArray(v) ? v.join(",") : v === true ? "true" : String(v));
  }
  const s = sp.toString();
  return s ? "?" + s : "";
}

/** Default limit for reading requests. Long actions (scan, self-check) pass their own or none. */
export const DEFAULT_TIMEOUT_MS = 30_000;

/** True for an aborted request (navigation, a newer filter, a closed view). @param {unknown} e */
export function isAbort(e) {
  return e instanceof DOMException && e.name === "AbortError";
}

/**
 * @param {string} method
 * @param {string} path path after /api/v1
 * @param {{ query?: Record<string, unknown>, body?: unknown, signal?: AbortSignal, timeout?: number }} [opts]
 *   timeout in ms; 0 = none. GET defaults to DEFAULT_TIMEOUT_MS, other methods to none.
 */
export async function request(method, path, opts = {}) {
  /** @type {Record<string, string>} */
  const headers = { Accept: "application/json", ...sessionHeaders() };
  const ctrl = new AbortController();
  const outer = opts.signal;
  const onAbort = () => ctrl.abort();
  if (outer) {
    if (outer.aborted) ctrl.abort();
    else outer.addEventListener("abort", onAbort, { once: true });
  }
  const timeout = opts.timeout ?? (method === "GET" ? DEFAULT_TIMEOUT_MS : 0);
  let timedOut = false;
  const timer = timeout > 0 ? setTimeout(() => { timedOut = true; ctrl.abort(); }, timeout) : undefined;
  /** @type {RequestInit} */
  const init = { method, headers, credentials: "omit", signal: ctrl.signal, cache: "no-store" };
  if (method !== "GET" && method !== "HEAD") {
    headers["Content-Type"] = "application/json";
    headers["X-Czujka"] = "1";
    init.body = JSON.stringify(opts.body ?? {});
  }
  try {
    let res;
    try {
      res = await fetch("/api/v1" + path + qs(opts.query), init);
    } catch (e) {
      if (timedOut) throw new ApiError(0, "timeout", { seconds: Math.round(timeout / 1000) });
      if (isAbort(e)) throw e;
      throw new ApiError(0, "network");
    }
    if (res.status === 401) endSession();
    if (res.status === 204) return null;
    const type = res.headers.get("content-type") ?? "";
    let data = null;
    if (type.includes("json")) {
      try {
        data = await res.json();
      } catch (e) {
        if (timedOut) throw new ApiError(0, "timeout", { seconds: Math.round(timeout / 1000) });
        if (isAbort(e)) throw e;
        data = null;
      }
    }
    if (!res.ok) {
      const err = data && typeof data === "object" && data.error ? data.error : null;
      throw new ApiError(res.status, err?.code ? String(err.code) : "http." + res.status, err?.data ?? {});
    }
    return data;
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener("abort", onAbort);
  }
}

export const api = {
  /** @param {string} p @param {Record<string, unknown>} [q] @param {AbortSignal} [signal] @param {{ timeout?: number }} [o] */
  get: (p, q, signal, o = {}) => request("GET", p, { query: q, signal, timeout: o.timeout }),
  /** @param {string} p @param {unknown} [b] @param {{ timeout?: number, signal?: AbortSignal }} [o] */
  post: (p, b, o = {}) => request("POST", p, { body: b, timeout: o.timeout, signal: o.signal }),
  /** @param {string} p @param {unknown} [b] */
  patch: (p, b) => request("PATCH", p, { body: b }),
  /** @param {string} p @param {unknown} [b] */
  put: (p, b) => request("PUT", p, { body: b }),
  /** @param {string} p */
  del: (p) => request("DELETE", p),
};

/** @param {string} s */
export const enc = (s) => encodeURIComponent(s);
