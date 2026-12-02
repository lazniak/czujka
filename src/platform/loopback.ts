// Tiny HTTP/1.1 client for talking to our own daemon on 127.0.0.1. It cannot reach any other host by design:
// Z2 keeps `fetch` inside src/feeds/outbound.ts, and this client refuses every address but the loopback.

import { connect } from "node:net";

export interface LoopbackRequest {
  port: number;
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  path: string;
  headers?: Record<string, string>;
  /** Object is sent as JSON. */
  body?: unknown;
  timeoutMs?: number;
  /** Address to connect to. Only loopback addresses are accepted, except where allowAnyLocalAddress is set (self-check probes). */
  address?: string;
  allowAnyLocalAddress?: boolean;
}

export interface LoopbackResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  json<T = unknown>(): T | null;
}

const LOOPBACK = new Set(["127.0.0.1", "::1"]);

export class LoopbackError extends Error {
  constructor(public readonly code: "connect" | "timeout" | "protocol" | "address") {
    super(code);
  }
}

export function loopbackRequest(req: LoopbackRequest): Promise<LoopbackResponse> {
  const address = req.address ?? "127.0.0.1";
  if (!req.allowAnyLocalAddress && !LOOPBACK.has(address)) return Promise.reject(new LoopbackError("address"));
  if (!Number.isInteger(req.port) || req.port < 1 || req.port > 65535) return Promise.reject(new LoopbackError("address"));
  const method = req.method ?? "GET";
  const body = req.body === undefined ? null : Buffer.from(typeof req.body === "string" ? req.body : JSON.stringify(req.body), "utf8");
  const headers: Record<string, string> = {
    Host: `127.0.0.1:${req.port}`,
    Connection: "close",
    Accept: "application/json",
    ...(body ? { "Content-Type": "application/json", "Content-Length": String(body.length) } : method !== "GET" ? { "Content-Length": "0" } : {}),
    ...(req.headers ?? {}),
  };
  for (const [k, v] of Object.entries(headers)) {
    if (/[\r\n]/.test(k) || /[\r\n]/.test(v)) return Promise.reject(new LoopbackError("protocol"));
  }
  if (!req.path.startsWith("/") || /[\s\r\n]/.test(req.path)) return Promise.reject(new LoopbackError("protocol"));
  const head = `${method} ${req.path} HTTP/1.1\r\n` + Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join("\r\n") + "\r\n\r\n";

  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let done = false;
    const sock = connect({ host: address, port: req.port });
    const fail = (e: LoopbackError) => {
      if (done) return;
      done = true;
      sock.destroy();
      reject(e);
    };
    sock.setTimeout(req.timeoutMs ?? 10_000, () => fail(new LoopbackError("timeout")));
    sock.on("error", () => fail(new LoopbackError("connect")));
    sock.on("connect", () => {
      sock.write(head);
      if (body) sock.write(body);
    });
    sock.on("data", (d: Buffer) => {
      chunks.push(d);
      // Stop early once a Content-Length body is complete (keeps us independent of the server closing).
      const parsed = tryParse(Buffer.concat(chunks), false);
      if (parsed) {
        done = true;
        sock.destroy();
        resolve(parsed);
      }
    });
    sock.on("end", () => {
      if (done) return;
      const parsed = tryParse(Buffer.concat(chunks), true);
      if (parsed) {
        done = true;
        resolve(parsed);
      } else fail(new LoopbackError("protocol"));
    });
    sock.on("close", () => {
      if (done) return;
      const parsed = tryParse(Buffer.concat(chunks), true);
      if (parsed) {
        done = true;
        resolve(parsed);
      } else fail(new LoopbackError(chunks.length ? "protocol" : "connect"));
    });
  });
}

function tryParse(buf: Buffer, ended: boolean): LoopbackResponse | null {
  const sep = buf.indexOf("\r\n\r\n");
  if (sep < 0) return null;
  const headText = buf.subarray(0, sep).toString("latin1");
  const lines = headText.split("\r\n");
  const m = /^HTTP\/1\.[01] (\d{3})/.exec(lines[0] ?? "");
  if (!m) return null;
  const status = Number(m[1]);
  const headers: Record<string, string> = {};
  for (const l of lines.slice(1)) {
    const i = l.indexOf(":");
    if (i > 0) headers[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
  }
  const rest = buf.subarray(sep + 4);
  let body: Buffer | null = null;
  if (status === 204 || status === 304) body = Buffer.alloc(0);
  else if (headers["transfer-encoding"]?.toLowerCase().includes("chunked")) body = dechunk(rest);
  else if (headers["content-length"] !== undefined) {
    const n = Number(headers["content-length"]);
    if (rest.length >= n) body = rest.subarray(0, n);
  } else if (ended) body = rest;
  if (!body) return null;
  const text = body.toString("utf8");
  return {
    status,
    headers,
    body: text,
    json<T>() {
      try {
        return JSON.parse(text) as T;
      } catch {
        return null;
      }
    },
  };
}

/** Decodes a chunked body. Null while incomplete. */
function dechunk(buf: Buffer): Buffer | null {
  const parts: Buffer[] = [];
  let off = 0;
  for (;;) {
    const eol = buf.indexOf("\r\n", off);
    if (eol < 0) return null;
    const size = parseInt(buf.subarray(off, eol).toString("latin1").split(";")[0]!.trim(), 16);
    if (Number.isNaN(size)) return null;
    if (size === 0) return Buffer.concat(parts);
    const start = eol + 2;
    if (buf.length < start + size + 2) return null;
    parts.push(buf.subarray(start, start + size));
    off = start + size + 2;
  }
}
