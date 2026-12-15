// NVD adapter (optional, off by default): the public JSON 2.0 data feeds of NIST, never the per-CVE API.
//
// What is fetched: https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz (2002..this year, whole
// files) and nvdcve-2.0-modified.json.gz (changes of the last eight days), each with its .meta file (SHA-256 and
// sizes). Nothing in a request depends on the user's projects: the same files are fetched on every machine.
//
// Schedule and politeness: one run every 6 hours (NVD asks for the modified feed at most every 2 hours); requests to
// nvd.nist.gov in one run are at least NVD_PACE.gapMs apart (6 s, the pause NVD recommends for its public API, so
// the static feeds are never hit harder than the API allows); a full sweep of the year files runs at most every 7
// days and downloads only the years whose .meta SHA-256 changed; between sweeps only the .meta of the modified feed
// is fetched, and its data only when that hash changed.
//
// Integrity and limits: the cache file is hashed through the descriptor it is read from (openVerified); the
// decompressed JSON must match the SHA-256 in .meta (the hash of the .gz file is accepted too), counted bytes are
// capped, the record count must equal totalResults of the file, records are parsed one at a time from a stream
// (jsonstream.ts) and written in short transactions with the event loop given back in between.
//
// Removal: only a full sweep removes records, and only CVEs of a year file it re-read that are in neither that
// file nor the modified feed; the shrink guard (checkShrink, --accept-shrink) runs before anything is deleted.

import { closeSync, readSync } from "node:fs";
import { createGunzip } from "node:zlib";
import type { Db } from "../core/db.ts";
import { type AdapterResult, type FeedAdapter, type FeedDef, type FeedRun, FeedError, TouchSet, cacheTampered, checkAbort, checkShrink, fileStamp, openVerified, yieldNow } from "./adapter.ts";
import { advisoriesNeedingCveData, cleanText, CVE_LIMITS, CVE_RE, type CveRecord, CveWriter, cpeRangeOf, cveCount, cveIdsOf, downloadGuarded, pushCwe, removeCacheFile, score, summaryOf, timeOf, vector } from "./cve-store.ts";
import { JsonArrayStream } from "./jsonstream.ts";

export const NVD_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0";
export const NVD_FIRST_YEAR = 2002;
/** Minimum time between two requests to nvd.nist.gov within one run. Tests set it to 0. */
export const NVD_PACE = { gapMs: 6_000 };
export const NVD_LIMITS = {
  fullEveryMs: 7 * 86_400_000,
  /** One .json.gz file (the largest year file was 51 MB in December 2026). */
  maxGzBytes: 256_000_000,
  /** Decompressed bytes of one file. */
  maxJsonBytes: 4_000_000_000,
  maxRecordsPerFile: 400_000,
  maxRecords: 2_000_000,
  /** Share of invalid records in one file that fails the run. */
  maxInvalidRatio: 0.3,
} as const;

export function nvdFeedDef(): FeedDef {
  return { id: "nvd", sourceId: "nvd", label: "NVD (JSON 2.0 data feeds)", url: `${NVD_BASE}/nvdcve-2.0-modified.json.gz`, intervalMinutes: 360, defaultEnabled: false, auto: false, adapter: new NvdAdapter() };
}

interface NvdCursor {
  /** Last full sweep of the year files. */
  full: number;
  /** Year -> SHA-256 from .meta of the file last imported. */
  parts: Record<string, string>;
  /** SHA-256 from .meta of the modified feed last imported. */
  modified: string | null;
}

function readCursor(c: unknown): NvdCursor | null {
  if (typeof c !== "object" || c === null) return null;
  const o = c as Record<string, unknown>;
  if (typeof o.full !== "number" || typeof o.parts !== "object" || o.parts === null) return null;
  const parts: Record<string, string> = {};
  for (const [k, v] of Object.entries(o.parts as Record<string, unknown>)) if (/^\d{4}$/.test(k) && typeof v === "string") parts[k] = v;
  return { full: o.full, parts, modified: typeof o.modified === "string" ? o.modified : null };
}

/** Year file of a CVE id: the 2002 file also holds 1999-2001. */
export function nvdPartOf(cveId: string): string {
  const y = Number(cveId.slice(4, 8));
  return y <= NVD_FIRST_YEAR ? String(NVD_FIRST_YEAR) : String(y);
}

export interface NvdMeta {
  sha256: string;
  size: number | null;
  gzSize: number | null;
  lastModified: string | null;
}

export function parseNvdMeta(text: string): NvdMeta {
  const kv = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const i = line.indexOf(":");
    if (i > 0) kv.set(line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim());
  }
  const sha = (kv.get("sha256") ?? "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha)) throw new FeedError("feed.bad_format", { reason: "meta sha256" });
  const num = (k: string) => (/^\d{1,12}$/.test(kv.get(k) ?? "") ? Number(kv.get(k)) : null);
  return { sha256: sha, size: num("size"), gzSize: num("gzsize"), lastModified: (kv.get("lastmodifieddate") ?? "").slice(0, 40) || null };
}

// ---------------------------------------------------------------- record conversion

function pickMetric(list: unknown): { score: number | null; vector: string | null } | null {
  if (!Array.isArray(list) || list.length === 0) return null;
  // NVD's own analysis (type Primary) first, else the first secondary (usually the CNA's own score)
  const items = list.filter((m): m is Record<string, unknown> => typeof m === "object" && m !== null);
  const m = items.find((x) => x.type === "Primary") ?? items[0];
  const d = m?.cvssData as Record<string, unknown> | undefined;
  if (!d) return null;
  return { score: score(d.baseScore), vector: typeof d.vectorString === "string" ? d.vectorString : null };
}

/** One element of "vulnerabilities" ({ cve: {...} }) to a record, or null when it is not usable. */
export function parseNvdItem(item: unknown): CveRecord | null {
  const cve = (item as { cve?: unknown } | null)?.cve as Record<string, unknown> | undefined;
  if (typeof cve !== "object" || cve === null) return null;
  const id = typeof cve.id === "string" ? cve.id.trim().toUpperCase() : "";
  if (!CVE_RE.test(id)) return null;
  const metrics = (typeof cve.metrics === "object" && cve.metrics !== null ? cve.metrics : {}) as Record<string, unknown>;
  const v3 = pickMetric(metrics.cvssMetricV31) ?? pickMetric(metrics.cvssMetricV30);
  const v4 = pickMetric(metrics.cvssMetricV40);
  const cwe: string[] = [];
  if (Array.isArray(cve.weaknesses)) {
    for (const w of cve.weaknesses) for (const d of Array.isArray((w as { description?: unknown })?.description) ? (w as { description: unknown[] }).description : []) pushCwe(cwe, (d as { value?: unknown })?.value);
  }
  let summary: string | null = null;
  if (Array.isArray(cve.descriptions)) {
    const en = cve.descriptions.find((d) => typeof d === "object" && d !== null && String((d as { lang?: unknown }).lang ?? "").toLowerCase().startsWith("en"));
    summary = summaryOf((en as { value?: unknown } | undefined)?.value);
  }
  const cpes: CveRecord["cpes"] = [];
  const seen = new Set<string>();
  outer: for (const conf of Array.isArray(cve.configurations) ? cve.configurations : []) {
    for (const node of Array.isArray((conf as { nodes?: unknown })?.nodes) ? (conf as { nodes: unknown[] }).nodes : []) {
      for (const m of Array.isArray((node as { cpeMatch?: unknown })?.cpeMatch) ? (node as { cpeMatch: unknown[] }).cpeMatch : []) {
        const c = cpeRangeOf(m);
        if (!c) continue;
        const k = [c.vendor, c.product, c.version, c.startIncl, c.startExcl, c.endIncl, c.endExcl].join("\u0000");
        if (seen.has(k)) continue;
        seen.add(k);
        cpes.push(c);
        if (cpes.length >= CVE_LIMITS.cpePerCve) break outer;
      }
    }
  }
  return {
    cveId: id,
    state: cleanText(cve.vulnStatus, 40),
    published: timeOf(cve.published),
    modified: timeOf(cve.lastModified),
    cvss3Score: v3?.score ?? null,
    cvss3Vector: vector(v3?.vector, /^CVSS:3\.[01]\//),
    cvss4Score: v4?.score ?? null,
    cvss4Vector: vector(v4?.vector, /^CVSS:4\.0\//),
    cwe,
    summary,
    cpes,
  };
}

// ---------------------------------------------------------------- the run

/** Keeps requests to one host at least gapMs apart; the wait ends early on cancel. */
class Pacer {
  private last = 0;
  constructor(private signal?: AbortSignal) {}
  async wait(): Promise<void> {
    checkAbort(this.signal);
    const gap = NVD_PACE.gapMs;
    const due = this.last + gap;
    const now = Date.now();
    if (this.last && gap > 0 && due > now) {
      await new Promise<void>((res) => {
        const t = setTimeout(done, due - now);
        const signal = this.signal;
        function done() {
          clearTimeout(t);
          signal?.removeEventListener("abort", done);
          res();
        }
        signal?.addEventListener("abort", done, { once: true });
      });
      checkAbort(this.signal);
    }
    this.last = Date.now();
  }
}

interface FileResult {
  bytes: number;
  records: number;
  invalid: number;
}

class NvdAdapter implements FeedAdapter {
  async run(r: FeedRun): Promise<AdapterResult> {
    const cur = readCursor(r.cursor);
    const pacer = new Pacer(r.signal);
    const full = r.force || !cur || r.now - cur.full >= NVD_LIMITS.fullEveryMs;
    const before = cveCount(r.db, "nvd");
    const writer = new CveWriter(r.db, "nvd", true);
    const parts: Record<string, string> = { ...(cur?.parts ?? {}) };
    const processed = new Set<string>();
    const seen = new Set<string>();
    let bytes = 0;
    let invalid = 0;
    let read = 0;

    if (full) {
      const lastYear = new Date(r.now).getUTCFullYear();
      for (let y = NVD_FIRST_YEAR; y <= lastYear; y++) {
        const name = `nvdcve-2.0-${y}`;
        const meta = await this.meta(r, pacer, name);
        if (!meta) {
          // the file of a new year appears some days into January
          if (y === lastYear) continue;
          throw new FeedError("feed.http_status", { status: 404, file: `${name}.meta` });
        }
        if (!r.force && parts[String(y)] === meta.sha256) continue;
        const res = await this.importFile(r, pacer, name, meta, writer, (id) => seen.add(id));
        processed.add(String(y));
        parts[String(y)] = meta.sha256;
        bytes += res.bytes;
        invalid += res.invalid;
        read += res.records;
        if (read > NVD_LIMITS.maxRecords) throw new FeedError("feed.too_many_records", { records: read, max: NVD_LIMITS.maxRecords });
      }
    }
    // the modified feed last: it is the newest state of every record it holds
    let modified = cur?.modified ?? null;
    const mmeta = await this.meta(r, pacer, "nvdcve-2.0-modified");
    if (mmeta && (r.force || full || mmeta.sha256 !== modified)) {
      const res = await this.importFile(r, pacer, "nvdcve-2.0-modified", mmeta, writer, (id) => seen.add(id));
      modified = mmeta.sha256;
      bytes += res.bytes;
      invalid += res.invalid;
    }

    // removal: CVEs of a re-read year file that no file of this run carries
    let lost = 0;
    if (processed.size) {
      const gone: string[] = [];
      for (const id of await cveIdsOf(r.db, "nvd", r.signal)) if (processed.has(nvdPartOf(id)) && !seen.has(id)) gone.push(id);
      lost = gone.length;
      checkShrink(r, { before, after: before + writer.added - lost, lost });
      await writer.remove(gone, r.signal);
    }
    const touched = new TouchSet();
    await advisoriesNeedingCveData(r.db, writer.touchedCves, touched, r.signal);
    const records = cveCount(r.db, "nvd");
    const changed = writer.added + writer.changed + writer.removed > 0;
    return {
      outcome: changed ? "updated" : "unchanged",
      records,
      added: writer.added,
      changed: writer.changed,
      removed: writer.removed,
      bytes,
      touched: touched.list(),
      touchedTruncated: touched.overflow,
      invalid,
      cursor: { full: full ? r.now : (cur?.full ?? 0), parts, modified } satisfies NvdCursor,
      active: records,
      lost,
    };
  }

  private async meta(r: FeedRun, pacer: Pacer, name: string): Promise<NvdMeta | null> {
    await pacer.wait();
    const res = await r.outbound.fetch(`${NVD_BASE}/${name}.meta`, { sourceId: r.def.sourceId, signal: r.signal, maxBytes: 4096 });
    if (res.status === 404) return null;
    if (res.status !== 200) throw new FeedError("feed.http_status", { status: res.status, file: `${name}.meta` });
    return parseNvdMeta(await res.text());
  }

  /** Downloads, verifies and imports one .json.gz file; the cache copy is removed afterwards. */
  private async importFile(r: FeedRun, pacer: Pacer, name: string, meta: NvdMeta, writer: CveWriter, onId: (id: string) => void): Promise<FileResult> {
    await pacer.wait();
    // the cache guard (U-11) checks the folder before the request and every write; openVerified the read
    const dl = await downloadGuarded(r, `${NVD_BASE}/${name}.json.gz`, `${name}.json.gz`, NVD_LIMITS.maxGzBytes);
    const file = dl.file;
    if (dl.status !== 200) {
      removeCacheFile(r, file);
      throw new FeedError("feed.http_status", { status: dl.status, file: `${name}.json.gz` });
    }
    if (meta.gzSize !== null && meta.gzSize !== dl.bytes) {
      removeCacheFile(r, file);
      throw new FeedError("feed.hash_mismatch", { file: `${name}.json.gz`, reason: "gzSize" });
    }
    let fd: number;
    try {
      fd = await openVerified(r, dl);
    } catch (e) {
      removeCacheFile(r, file);
      throw e;
    }
    // V-18: the file is read again after its hash was checked; a write in place in between (size or time) stops the
    // import before the next rows are stored, like the other adapters
    const stamp = fileStamp(fd);
    const unchanged = () => {
      if (fileStamp(fd) !== stamp) throw cacheTampered(r, file, dl.sha256, "changed-during-import");
    };
    try {
      // Pass 1, before any row is written: integrity (.meta names the hash of the JSON inside, the .gz hash is
      // accepted too) and the content checks of the whole file (totalResults, share of invalid records, limits).
      // Nothing is stored, so a file that fails leaves nothing behind. Memory stays bounded: the records are parsed
      // one at a time and dropped. Pass 2 reads the same verified descriptor and writes.
      r.progress("parse", 0, null);
      unchanged();
      const hashed: Hashing | null = dl.sha256 !== meta.sha256 ? { h: new Bun.CryptoHasher("sha256"), size: 0, done: false } : null;
      let verdict: unknown = null;
      try {
        await parseInto(r, fd, null, () => {}, `${name}.json.gz`, unchanged, hashed);
      } catch (e) {
        verdict = e;
      }
      // a file that is not the published one is hash_mismatch, whatever else is wrong with it (the hash is known
      // only when the whole stream was read); an error before the end (limit, gzip, abort, tampering) is reported as is
      if (hashed?.done && (hashed.h.digest("hex") !== meta.sha256 || (meta.size !== null && meta.size !== hashed.size))) throw new FeedError("feed.hash_mismatch", { file: `${name}.json.gz` });
      if (verdict) throw verdict;
      unchanged();
      const res = await parseInto(r, fd, writer, onId, `${name}.json.gz`, unchanged, null);
      return { bytes: dl.bytes, ...res };
    } finally {
      closeSync(fd);
      removeCacheFile(r, file); // imported: the next run decides by the .meta hash, not by this copy
    }
  }
}

/** Streams the gzip file behind fd from its start, decompressed, chunk by chunk (the event loop runs between chunks). */
async function streamGunzip(fd: number, signal: AbortSignal | undefined, onChunk: (b: Buffer) => void): Promise<void> {
  // positional reads from the verified descriptor (the file is never opened again by name)
  const gz = createGunzip({ chunkSize: 128 * 1024 });
  let failure: unknown = null;
  gz.on("data", (b: Buffer) => {
    if (failure) return;
    try {
      onChunk(b);
    } catch (e) {
      failure = e;
    }
  });
  const ended = new Promise<void>((res, rej) => {
    gz.once("end", () => res());
    gz.once("error", (e) => rej(e));
  });
  ended.catch(() => undefined);
  const buf = Buffer.allocUnsafe(256 * 1024);
  let pos = 0;
  let last = Date.now();
  try {
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, pos);
      if (n <= 0) break;
      pos += n;
      const piece = Buffer.from(buf.subarray(0, n));
      await new Promise<void>((res, rej) => gz.write(piece, (e) => (e ? rej(e) : res())));
      if (failure) throw failure;
      if (Date.now() - last > 20) {
        checkAbort(signal);
        await yieldNow();
        last = Date.now();
      }
    }
    gz.end();
    await ended;
    if (failure) throw failure;
  } catch (e) {
    gz.destroy();
    const err = failure ?? e;
    if (err instanceof FeedError || (err as { name?: string })?.name === "AbortError") throw err;
    throw new FeedError("feed.bad_format", { reason: "gzip" });
  }
}

/** Hash and size of the decompressed JSON, computed while the file is read (pass 1 of importFile). */
interface Hashing {
  h: Bun.CryptoHasher;
  size: number;
  /** True once the whole stream was read: only then is the hash the hash of the file. */
  done: boolean;
}

/**
 * Streams the file and parses its records one at a time. writer null is the checking pass: nothing is stored, only
 * the counts are made and the checks of the whole file run (totalResults, share of invalid records, limits), so
 * the writing pass starts only for a file that holds up. With `hashing` the stream is read to its end even when
 * the JSON is broken, so the hash can be compared first.
 */
async function parseInto(r: FeedRun, fd: number, writer: CveWriter | null, onId: (id: string) => void, file: string, unchanged: () => void = () => {}, hashing: Hashing | null = null): Promise<{ records: number; invalid: number }> {
  let invalid = 0;
  let records = 0;
  let due = false;
  const scanner = new JsonArrayStream("vulnerabilities", (json) => {
    let rec: CveRecord | null = null;
    try {
      rec = parseNvdItem(JSON.parse(json));
    } catch {
      rec = null;
    }
    if (!rec) {
      invalid++;
      return;
    }
    records++;
    if (records > NVD_LIMITS.maxRecordsPerFile) throw new FeedError("feed.too_many_records", { file, max: NVD_LIMITS.maxRecordsPerFile });
    if (writer) {
      onId(rec.cveId);
      if (writer.add(rec)) due = true;
    }
  });
  const decoder = new TextDecoder("utf-8");
  let size = 0;
  let broken: unknown = null;
  await streamGunzip(fd, r.signal, (chunk) => {
    size += chunk.length;
    if (size > NVD_LIMITS.maxJsonBytes) throw new FeedError("feed.too_large", { file });
    if (hashing) {
      hashing.h.update(chunk);
      hashing.size = size;
    }
    if (broken === null) {
      try {
        scanner.push(decoder.decode(chunk, { stream: true }));
      } catch (e) {
        // with a hash to compare the stream is read to the end first; without one the error ends the import now
        if (!hashing) throw e;
        broken = e;
      }
    }
    if (due && writer) {
      unchanged();
      writer.flush();
      due = false;
      r.progress("store", records, null);
    }
  });
  if (hashing) hashing.done = true;
  if (broken !== null) throw broken;
  scanner.push(decoder.decode());
  const head = scanner.finish();
  unchanged();
  if (writer) {
    writer.flush();
    r.progress("store", records, null);
  }
  const total = head.totalResults;
  if (typeof total === "number" && total !== records + invalid) throw new FeedError("feed.bad_format", { file, reason: "totalResults", expected: total, got: records + invalid });
  if (records + invalid > 0 && invalid / (records + invalid) > NVD_LIMITS.maxInvalidRatio) throw new FeedError("feed.invalid_records", { file, invalid, total: records + invalid });
  return { records, invalid };
}

/** NVD rows of one CVE (tests and diagnostics). */
export function nvdRow(db: Db, cveId: string): Record<string, unknown> | null {
  return db.query<Record<string, unknown>, [string]>("SELECT * FROM cve_info WHERE cve_id = ? AND feed_id = 'nvd'").get(cveId) ?? null;
}
