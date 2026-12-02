// Response helpers and security headers. The server returns codes, never sentences (Z8).

import { CzujkaError } from "../core/types.ts";

/** Exactly as in docs/ARCHITEKTURA.md section 7. */
export const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

export function securityHeaders(h: Headers, kind: "api" | "asset" | "html"): Headers {
  h.set("Content-Security-Policy", CSP);
  h.set("X-Content-Type-Options", "nosniff");
  h.set("Referrer-Policy", "no-referrer");
  h.set("Cross-Origin-Opener-Policy", "same-origin");
  h.set("Cross-Origin-Resource-Policy", "same-origin");
  h.set("X-Frame-Options", "DENY");
  if (!h.has("Cache-Control")) h.set("Cache-Control", kind === "api" ? "no-store" : "no-cache");
  return h;
}

export function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  const h = new Headers({ "Content-Type": "application/json; charset=utf-8", ...extra });
  return new Response(JSON.stringify(body), { status, headers: securityHeaders(h, "api") });
}

export function empty(status: number, extra: Record<string, string> = {}): Response {
  return new Response(null, { status, headers: securityHeaders(new Headers(extra), "api") });
}

export function errorJson(code: string, status: number, data: Record<string, unknown> = {}, extra: Record<string, string> = {}): Response {
  return json({ error: { code, data } }, status, extra);
}

export function fromError(e: CzujkaError): Response {
  const status = e.status >= 400 && e.status <= 599 ? e.status : 500;
  return errorJson(e.code, status, e.data);
}

export function redirect(location: string, extra: Record<string, string> = {}): Response {
  return new Response(null, { status: 302, headers: securityHeaders(new Headers({ Location: location, ...extra }), "api") });
}
