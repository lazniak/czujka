// Test helpers for the feeds module: a Core on a temp folder, a tiny ZIP writer, a fake network.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync, gzipSync } from "node:zlib";
import { Bus } from "../../src/core/bus.ts";
import { DEFAULT_SETTINGS, type Settings } from "../../src/core/config.ts";
import type { Core } from "../../src/core/contracts.ts";
import { openDb } from "../../src/core/db.ts";
import { createLogger } from "../../src/core/log.ts";
import { resolvePaths } from "../../src/core/paths.ts";

export function makeCore(settings: Partial<Settings> = {}, dbFile = ":memory:"): Core & { cleanup(): void; clock: { now: number } } {
  const home = mkdtempSync(join(tmpdir(), "czujka-feeds-"));
  const paths = resolvePaths(home, join(home, "cache"));
  const db = openDb({ file: dbFile === ":memory:" ? ":memory:" : join(home, dbFile) });
  const s: Settings = { ...DEFAULT_SETTINGS, ...settings };
  const clock = { now: Date.parse("2026-12-02T12:00:00Z") };
  return {
    db,
    bus: new Bus(),
    log: createLogger({ stderr: false }),
    paths,
    setting: (k) => s[k],
    now: () => clock.now,
    clock,
    cleanup: () => {
      try {
        db.close();
      } catch {
        // ignore
      }
      rmSync(home, { recursive: true, force: true });
    },
  };
}

// ---------------------------------------------------------------- ZIP writer (tests only)

export interface ZipIn {
  name: string;
  data: Uint8Array | string;
  method?: 0 | 8;
  /** Lie about the uncompressed size in the central directory. */
  fakeSize?: number;
  fakeCrc?: number;
}

export function buildZip(entries: ZipIn[], opts: { zip64?: boolean } = {}): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const data = typeof e.data === "string" ? Buffer.from(e.data) : Buffer.from(e.data);
    const method = e.method ?? 8;
    const comp = method === 8 ? deflateRawSync(data) : data;
    const crc = e.fakeCrc ?? Bun.hash.crc32(data) >>> 0;
    const name = Buffer.from(e.name, "utf8");
    const size = e.fakeSize ?? data.length;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(opts.zip64 ? 45 : 20, 4);
    local.writeUInt16LE(0x800, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(size, 22);
    local.writeUInt16LE(name.length, 26);
    parts.push(local, name, comp);
    const z64 = !!opts.zip64;
    const extra = z64 ? Buffer.alloc(4 + 24) : Buffer.alloc(0);
    if (z64) {
      extra.writeUInt16LE(0x0001, 0);
      extra.writeUInt16LE(24, 2);
      extra.writeBigUInt64LE(BigInt(size), 4);
      extra.writeBigUInt64LE(BigInt(comp.length), 12);
      extra.writeBigUInt64LE(BigInt(offset), 20);
    }
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0);
    c.writeUInt16LE(45, 4);
    c.writeUInt16LE(z64 ? 45 : 20, 6);
    c.writeUInt16LE(0x800, 8);
    c.writeUInt16LE(method, 10);
    c.writeUInt32LE(crc, 16);
    c.writeUInt32LE(z64 ? 0xffffffff : comp.length, 20);
    c.writeUInt32LE(z64 ? 0xffffffff : size, 24);
    c.writeUInt16LE(name.length, 28);
    c.writeUInt16LE(extra.length, 30);
    c.writeUInt32LE(z64 ? 0xffffffff : offset, 42);
    central.push(c, name, extra);
    offset += 30 + name.length + comp.length;
  }
  const cd = Buffer.concat(central);
  const cdOffset = offset;
  const tail: Buffer[] = [];
  const many = entries.length > 0xffff;
  if (opts.zip64 || many) {
    const z = Buffer.alloc(56);
    z.writeUInt32LE(0x06064b50, 0);
    z.writeBigUInt64LE(44n, 4);
    z.writeUInt16LE(45, 12);
    z.writeUInt16LE(45, 14);
    z.writeBigUInt64LE(BigInt(entries.length), 24);
    z.writeBigUInt64LE(BigInt(entries.length), 32);
    z.writeBigUInt64LE(BigInt(cd.length), 40);
    z.writeBigUInt64LE(BigInt(cdOffset), 48);
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0);
    loc.writeBigUInt64LE(BigInt(cdOffset + cd.length), 8);
    loc.writeUInt32LE(1, 16);
    tail.push(z, loc);
  }
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  const n16 = opts.zip64 || many ? 0xffff : entries.length;
  eocd.writeUInt16LE(n16, 8);
  eocd.writeUInt16LE(n16, 10);
  eocd.writeUInt32LE(opts.zip64 ? 0xffffffff : cd.length, 12);
  eocd.writeUInt32LE(opts.zip64 ? 0xffffffff : cdOffset, 16);
  return Buffer.concat([...parts, cd, ...tail, eocd]);
}

export const gz = (s: string) => gzipSync(Buffer.from(s));

// ---------------------------------------------------------------- fake network (transport for the real Outbound)

export interface Route {
  status?: number;
  body?: Uint8Array | string;
  headers?: Record<string, string>;
  etag?: string;
  lastModified?: string;
}

export class FakeNet {
  routes = new Map<string, Route | ((req: Request) => Response)>();
  calls: Array<{ url: string; method: string; headers: Record<string, string> }> = [];

  set(url: string, r: Route | ((req: Request) => Response)): void {
    this.routes.set(url, r);
  }

  transport = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const req = typeof input === "string" || input instanceof URL ? new Request(String(input), init) : new Request(input, init);
    const headers: Record<string, string> = {};
    req.headers.forEach((v, k) => (headers[k] = v));
    this.calls.push({ url: req.url, method: req.method, headers });
    const r = this.routes.get(req.url);
    if (!r) return new Response("not found", { status: 404 });
    if (typeof r === "function") return r(req);
    const h = new Headers(r.headers ?? {});
    if (r.etag) h.set("etag", r.etag);
    if (r.lastModified) h.set("last-modified", r.lastModified);
    if (r.etag && headers["if-none-match"] === r.etag) return new Response(null, { status: 304, headers: h });
    if (!r.etag && r.lastModified && headers["if-modified-since"] === r.lastModified) return new Response(null, { status: 304, headers: h });
    const body = typeof r.body === "string" ? Buffer.from(r.body) : (r.body ?? new Uint8Array());
    const range = headers["range"];
    const m = range ? /^bytes=(\d+)-(\d+)$/.exec(range) : null;
    if (m && (r.status ?? 200) === 200) {
      const a = Number(m[1]);
      const b = Math.min(Number(m[2]), body.length - 1);
      h.set("content-range", `bytes ${a}-${b}/${body.length}`);
      return new Response(body.slice(a, b + 1), { status: 206, headers: h });
    }
    h.set("content-length", String(body.length));
    return new Response(body, { status: r.status ?? 200, headers: h });
  }) as typeof fetch;
}
