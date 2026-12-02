// Panel: static files. In development they come from src/ui/public on disk; in the compiled binary from
// src/ui/embedded.generated.ts (written by scripts/embed-ui.ts). The app icon lives in assets/icon at the
// repo root and is served under /icons/*.

import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import type { UiModule } from "../core/contracts.ts";

export interface CreateUiOptions {
  /** "auto": disk when src/ui/public exists, otherwise the embedded bundle. */
  mode?: "auto" | "disk" | "embedded";
  publicDir?: string;
  iconDir?: string;
  /** Override for tests: URL path -> bytes. */
  embedded?: Record<string, Uint8Array>;
}

type Asset = { body: Uint8Array; contentType: string; etag: string };

export const MIME: Readonly<Record<string, string>> = {
  html: "text/html; charset=utf-8",
  js: "text/javascript; charset=utf-8",
  mjs: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  json: "application/json; charset=utf-8",
  webmanifest: "application/manifest+json; charset=utf-8",
  svg: "image/svg+xml",
  png: "image/png",
  ico: "image/x-icon",
  webp: "image/webp",
  woff2: "font/woff2",
  woff: "font/woff",
  txt: "text/plain; charset=utf-8",
  map: "application/json; charset=utf-8",
};

export function contentTypeFor(path: string): string {
  const dot = path.lastIndexOf(".");
  const ext = dot < 0 ? "" : path.slice(dot + 1).toLowerCase();
  return MIME[ext] ?? "application/octet-stream";
}

export function etagFor(body: Uint8Array): string {
  return `"${createHash("sha256").update(body).digest("hex").slice(0, 32)}"`;
}

/**
 * Turns a request path into a safe list of segments, or null when the path tries to leave the folder.
 * Rejects: "..", ".", hidden segments, backslashes, NUL, drive letters and alternate data streams (":"),
 * and broken percent-encoding.
 */
export function safeSegments(urlPath: string): string[] | null {
  if (typeof urlPath !== "string" || !urlPath.startsWith("/")) return null;
  const cut = urlPath.search(/[?#]/);
  const raw = cut < 0 ? urlPath : urlPath.slice(0, cut);
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return null;
  }
  if (/[\\\0:]/.test(decoded) || /[\u0001-\u001f\u007f]/.test(decoded)) return null;
  const segs = decoded.split("/").filter((s) => s.length > 0);
  for (const s of segs) {
    if (s === "." || s === ".." || s.startsWith(".")) return null;
  }
  return segs;
}

/** Last segment without an extension: a panel route ("/explore", "/projects/x"), answered with index.html. */
function isRoute(segs: string[]): boolean {
  if (segs.length === 0) return true;
  const last = segs[segs.length - 1] ?? "";
  return !last.includes(".");
}

async function loadEmbedded(): Promise<Record<string, Uint8Array> | null> {
  try {
    // @ts-ignore The generated file is absent in development and created before `bun build --compile`.
    const mod = (await import("./embedded.generated.ts")) as { FILES?: Record<string, string> };
    if (!mod.FILES) return null;
    const out: Record<string, Uint8Array> = {};
    for (const [k, v] of Object.entries(mod.FILES)) out[k] = new Uint8Array(Buffer.from(v, "base64"));
    return out;
  } catch {
    return null;
  }
}

const DEFAULT_PUBLIC = resolve(import.meta.dir, "public");
const DEFAULT_ICONS = resolve(import.meta.dir, "../../assets/icon");
const diskAvailable = existsSync(join(DEFAULT_PUBLIC, "index.html"));
// Top-level await only when there is no source tree (compiled binary).
const EMBEDDED: Record<string, Uint8Array> | null = diskAvailable ? null : await loadEmbedded();

export function createUi(opts: CreateUiOptions = {}): UiModule {
  const publicDir = resolve(opts.publicDir ?? DEFAULT_PUBLIC);
  const iconDir = resolve(opts.iconDir ?? DEFAULT_ICONS);
  const mode = opts.mode ?? "auto";
  const embedded = opts.embedded ?? EMBEDDED;
  const useDisk = mode === "disk" || (mode === "auto" && (opts.publicDir !== undefined || diskAvailable || !embedded));
  const cache = new Map<string, { mtime: number; asset: Asset }>();
  const memo = new Map<string, Asset>();

  function fromDisk(base: string, segs: string[]): Asset | null {
    const file = join(base, ...segs);
    // join() normalises; the segment check above already refuses "..", this is a second fence.
    const rel = relative(base, file);
    if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) return null;
    let st;
    try {
      st = statSync(file);
    } catch {
      return null;
    }
    if (!st.isFile()) return null;
    const hit = cache.get(file);
    if (hit && hit.mtime === st.mtimeMs) return hit.asset;
    const body = new Uint8Array(readFileSync(file));
    const asset = { body, contentType: contentTypeFor(file), etag: etagFor(body) };
    cache.set(file, { mtime: st.mtimeMs, asset });
    return asset;
  }

  function fromEmbedded(key: string): Asset | null {
    const m = memo.get(key);
    if (m) return m;
    const body = embedded?.[key];
    if (!body) return null;
    const asset = { body, contentType: contentTypeFor(key), etag: etagFor(body) };
    memo.set(key, asset);
    return asset;
  }

  function lookup(segs: string[]): Asset | null {
    if (segs[0] === "icons") {
      const rest = segs.slice(1);
      if (rest.length === 0) return null;
      return useDisk ? fromDisk(iconDir, rest) : fromEmbedded("/" + segs.join("/"));
    }
    return useDisk ? fromDisk(publicDir, segs) : fromEmbedded("/" + segs.join("/"));
  }

  return {
    asset(path: string) {
      const segs = safeSegments(path);
      if (!segs) return null;
      if (isRoute(segs)) {
        // Unknown routes without an extension (and "/") get the panel shell. /icons/ never falls back.
        if (segs[0] === "icons") return null;
        return lookup(["index.html"]);
      }
      return lookup(segs);
    },
  };
}
